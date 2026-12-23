// Package crypto takes stock of the keys and certificates shipped in an image and grades their
// strength against an embedded policy.
//
// It sits beside the secrets check. Secrets is about exposure: a private key in the image is a
// problem whatever its size. This package is about strength, and lists every key it finds,
// good ones included, the report doubles as a crypto inventory. A private key therefore gets
// its one finding from secrets, and only an inventory row here.
//
// Everything is read from file contents. Nothing is guessed from names or usage. ELF files are
// searched for the keys and certificates compiled into them (see embedded.go); kernel module
// signatures are read by the kconfig check.
package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/pyjson"
)

// Same limits as secrets, both checks see the same files.
const maxBytes = 4 * 1024 * 1024

// A file with more certificates than this is a trust store. Its certificates are counted in one
// finding rather than one each.
const trustStoreMin = 20

var elfMagic = []byte("\x7fELF")

// Info is the strength of one key, for the secrets check to put in its evidence.
type Info struct {
	Alg   string
	Bits  int
	Curve string
	SPKI  string // SHA-256 of the SubjectPublicKeyInfo, "" if unknown
	ID    string // the inventory row's id
	Grade Grade
}

func infoOf(k keyInfo) Info {
	id, spki := k.id()
	return Info{Alg: k.alg, Bits: k.bits, Curve: k.curve, SPKI: spki, ID: id, Grade: GradeKey(k.alg, k.bits, k.curve)}
}

// DescribePrivateKey grades a PEM private key block, from BEGIN to END.
func DescribePrivateKey(text []byte) (Info, bool) {
	blocks := pemBlocks(text)
	if len(blocks) == 0 || !privateLabels[blocks[0].label] {
		return Info{}, false
	}
	k, ok := fromPEM(blocks[0])
	if !ok {
		return Info{}, false
	}
	return infoOf(k), true
}

// DescribePuTTY grades a PuTTY key file's contents, from its first line on.
func DescribePuTTY(text []byte) (Info, bool) {
	keys := puttyKeys(text)
	if len(keys) == 0 {
		return Info{}, false
	}
	return infoOf(keys[0]), true
}

// key is one inventory row: a key merged across every file it appears in.
type key struct {
	id, spki   string
	alg, curve string
	bits       int
	kinds      map[string]bool
	paths      map[string]bool
	forms      map[string]map[string]bool // what holds it at each path, such as "PEM certificate" or "Binary"
	pathKinds  map[string]map[string]bool // what it is at each path: the private key, a certificate, ...
	encrypted  bool
	cert       *certInfo // the first certificate for this key, by path
	certPath   string
	secrets    map[string]bool     // hashes of the secrets.private-key findings for this key
	stores     map[string]bool     // trust store bundles holding it, by content hash
	embedded   map[string][]copyAt // binaries it is compiled into, every copy in each
	pgp        *pgpInfo            // the first OpenPGP packet for this key, by path
	pgpPath    string
	sk         bool   // an SSH key held on a FIDO security key
	keystore   string // "PKCS#12" when it came out of a keystore
	signer     *Signer
}

// copyAt is one copy of a key inside a binary: where it sits, in what form, what it is (the
// private key, a certificate or only the public key), and the hash of its bytes there.
type copyAt struct {
	offset, length       int64
	format, kind, sha256 string
	where                Location
}

// bundle is a trust store file. Copies with the same contents count once.
type bundle struct {
	paths map[string]bool
	keys  []string    // one id per certificate, repeats count
	certs []*certInfo // the certificates themselves, in the same order
}

// sigCert is a certificate whose own signature uses a weak digest.
type sigCert struct {
	cert  *certInfo
	keyID string
	paths map[string]bool
	grade Grade
}

// Signer is a kernel module signing key, as the kconfig check found it.
type Signer struct {
	Name        string // issuer and serial, or the subject key id
	Alg         string
	Bits        int
	Curve       string
	Digest      string
	Modules     int
	Paths       []string // the modules it signed
	Approximate bool
	Grade       Grade
}

// Collector gathers keys across the image. Call Scan for each file, then Finish.
type Collector struct {
	keys    map[string]*key
	bundles map[string]*bundle
	sigs    map[string]*sigCert
	certs   map[string]*sigCert // every certificate, by fingerprint, for its expiry
	now     time.Time           // the scan date that expiry is judged against
}

func NewCollector() *Collector {
	return &Collector{keys: map[string]*key{}, bundles: map[string]*bundle{}, sigs: map[string]*sigCert{},
		certs: map[string]*sigCert{}, now: time.Now().UTC()}
}

// Scan reads one file. imagePath is its path in the image, real where it is on disk. A file
// that trips a bug in a parser is skipped, not allowed to end the scan.
func (c *Collector) Scan(imagePath, real string) {
	defer func() { recover() }()
	if IsELFFile(real) {
		found, sha, _ := scanELF(real)
		keys := make([]keyInfo, len(found))
		form := elfForm(imagePath)
		for i, e := range found {
			keys[i] = e.key
			keys[i].form = form
		}
		c.record(imagePath, keys, sha, func(i int, id string) {
			e := found[i]
			copies := c.keys[id].embedded[imagePath]
			// A keystore's certificate and private key share a row and an offset: one copy, which
			// holds the private key.
			if n := len(copies); n > 0 && copies[n-1].offset == e.Offset {
				if e.key.kind == KindPrivate {
					copies[n-1].kind = KindPrivate
				}
				return
			}
			sum := sha256.Sum256(e.Raw)
			c.keys[id].embedded[imagePath] = append(copies,
				copyAt{e.Offset, e.End - e.Offset, e.Format, e.key.kind, hex.EncodeToString(sum[:]), e.Where})
		})
		return
	}
	fi, err := os.Stat(real)
	if err != nil || fi.Size() > maxBytes {
		return
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return
	}
	sum := sha256.Sum256(data)
	c.record(imagePath, parseFile(imagePath, data), hex.EncodeToString(sum[:]), nil)
}

var sharedObject = regexp.MustCompile(`\.so(\.[0-9]+)*$`)

// elfForm says whether a binary is a shared library or an executable, by its name.
func elfForm(imagePath string) string {
	if sharedObject.MatchString(path.Base(imagePath)) {
		return "Library"
	}
	return "Binary"
}

// record adds what one file held. sha is the file's hash: a file with enough certificates is a
// trust store, a CA bundle file or a library with its roots compiled in, and copies of it count
// once. each, if set, is told the row every item went to.
func (c *Collector) record(imagePath string, found []keyInfo, sha string, each func(i int, id string)) {
	certs := 0
	for _, k := range found {
		if k.kind == KindCert {
			certs++
		}
	}
	store, seen := "", false
	if certs > trustStoreMin {
		store = sha
		b := c.bundles[store]
		if b == nil {
			b = &bundle{paths: map[string]bool{}}
			c.bundles[store] = b
		}
		// Seen this content before: the extra path is noted, but its certificates count once.
		seen = len(b.paths) > 0
		b.paths[imagePath] = true
	}
	for i, k := range found {
		if store != "" && k.kind == KindCert {
			k.form = "Trust store"
		}
		id := c.add(imagePath, k)
		if store != "" && k.kind == KindCert && !seen {
			c.keys[id].stores[store] = true
			b := c.bundles[store]
			b.keys = append(b.keys, id)
			b.certs = append(b.certs, k.cert)
		}
		if each != nil {
			each(i, id)
		}
	}
}

func (c *Collector) add(imagePath string, k keyInfo) string {
	id, spki := k.id()
	row := c.keys[id]
	if row == nil {
		row = &key{id: id, spki: spki, alg: k.alg, bits: k.bits, curve: k.curve,
			kinds: map[string]bool{}, paths: map[string]bool{}, forms: map[string]map[string]bool{}, pathKinds: map[string]map[string]bool{}, secrets: map[string]bool{}, stores: map[string]bool{},
			embedded: map[string][]copyAt{}}
		c.keys[id] = row
	}
	row.kinds[k.kind] = true
	row.paths[imagePath] = true
	if row.pathKinds[imagePath] == nil {
		row.pathKinds[imagePath] = map[string]bool{}
	}
	row.pathKinds[imagePath][k.kind] = true
	if k.form != "" {
		if row.forms[imagePath] == nil {
			row.forms[imagePath] = map[string]bool{}
		}
		row.forms[imagePath][k.form] = true
	}
	row.encrypted = row.encrypted || k.encrypted
	row.sk = row.sk || k.sk
	if k.keystore != "" {
		row.keystore = k.keystore
	}
	if k.pgp != nil && (row.pgp == nil || imagePath < row.pgpPath) {
		row.pgp, row.pgpPath = k.pgp, imagePath
	}
	if k.cert != nil {
		if row.cert == nil || imagePath < row.certPath {
			row.cert, row.certPath = k.cert, imagePath
		}
		ce := c.certs[k.cert.fingerprint]
		if ce == nil {
			ce = &sigCert{cert: k.cert, keyID: id, paths: map[string]bool{}}
			c.certs[k.cert.fingerprint] = ce
		}
		ce.paths[imagePath] = true
		// A self-signed cert's own signature proves nothing, its digest doesn't matter.
		if g, weak := GradeDigest(k.cert.sigHash); weak && !k.cert.selfSigned {
			s := c.sigs[k.cert.fingerprint]
			if s == nil {
				s = &sigCert{cert: k.cert, keyID: id, paths: map[string]bool{}, grade: g}
				c.sigs[k.cert.fingerprint] = s
			}
			s.paths[imagePath] = true
		}
	}
	return id
}

// LinkSecret ties a secrets.private-key finding to its inventory row, the two can be
// matched up in the report.
func (c *Collector) LinkSecret(id, sha string) {
	if row := c.keys[id]; row != nil && sha != "" {
		row.secrets[sha] = true
	}
}

// AddSigner adds a kernel module signing key to the inventory.
func (c *Collector) AddSigner(s Signer) {
	id := "signer:" + s.Name + "|" + s.Alg + "|" + s.Digest
	paths := map[string]bool{}
	for _, p := range s.Paths {
		paths[p] = true
	}
	c.keys[id] = &key{id: id, alg: s.Alg, bits: s.Bits, curve: s.Curve,
		kinds: map[string]bool{KindModuleSigner: true}, paths: paths, forms: map[string]map[string]bool{}, pathKinds: map[string]map[string]bool{},
		secrets: map[string]bool{}, stores: map[string]bool{}, embedded: map[string][]copyAt{}, signer: &s}
}

// IsTestPath says whether a path sits in a test tree. Keys there are tagged, not dropped.
func IsTestPath(p string) bool {
	for _, dir := range []string{"/test/", "/tests/", "/testdata/"} {
		if strings.Contains(p, dir) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func anyList(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// kindOrder decides which kind a row shows when a key turns up as several.
var kindOrder = []string{KindPrivate, KindModuleSigner, KindCert, KindCSR, KindPGPPublic, KindPublic, KindSSHPublic, KindDHParams}

func (k *key) kind() string {
	for _, kind := range kindOrder {
		if k.kinds[kind] {
			return kind
		}
	}
	return ""
}

func (k *key) testMaterial() bool {
	if _, known := KnownTestKey(k.id); known {
		return true
	}
	if len(k.paths) == 0 {
		return false
	}
	for p := range k.paths {
		if !IsTestPath(p) {
			return false
		}
	}
	return true
}

func (k *key) grade() Grade {
	if k.signer != nil {
		return k.signer.Grade
	}
	return GradeKey(k.alg, k.bits, k.curve)
}

func (k *key) label() string { return Label(k.alg, k.bits, k.curve) }

func (k *key) pgpObj() any {
	if k.pgp == nil {
		return nil
	}
	return pyjson.O("fingerprint", k.pgp.fingerprint, "version", k.pgp.version, "uid", orNil(k.pgp.uid),
		"subkey", k.pgp.subkey, "created", k.pgp.created)
}

// noun is what a finding calls the row: DH parameters aren't a key.
func (k *key) noun() string {
	if k.kind() == KindDHParams {
		return "DH parameters"
	}
	return "key"
}

func orNil[T comparable](v T) any {
	var zero T
	if v == zero {
		return nil
	}
	return v
}

// evidence is what every crypto finding about a key carries. Never key material.
func (k *key) evidence(g Grade) *pyjson.Obj {
	paths := sortedKeys(k.paths)
	ev := pyjson.O("kind", k.kind(), "alg", k.alg, "bits", orNil(k.bits), "curve", orNil(k.curve),
		"spki_sha256", orNil(k.spki), "paths", anyList(paths))
	if k.cert != nil {
		ev.Set("self_signed", k.cert.selfSigned)
		ev.Set("is_ca", k.cert.isCA)
		ev.Set("not_after", orNil(k.cert.notAfter))
	} else {
		ev.Set("self_signed", nil)
		ev.Set("is_ca", nil)
		ev.Set("not_after", nil)
	}
	ev.Set("grade", g.Level)
	ev.Set("rule", orNil(g.Rule))
	ev.Set("ref", orNil(g.Ref))
	ev.Set("ref_url", orNil(g.URL))
	ev.Set("test_material", k.testMaterial())
	ev.Set("approximate", k.signer != nil && k.signer.Approximate)
	return ev
}

func knownSource(id string) any {
	if s, ok := KnownTestKey(id); ok {
		return s
	}
	return nil
}

func sectionOffset(l Location) any {
	if l.Section == "" {
		return nil
	}
	return l.SectionOffset
}

// foundIn lists every path the key is at, by path, with what holds it there and what it is
// there, strongest kind first.
func (k *key) foundIn() []any {
	out := []any{}
	for _, p := range sortedKeys(k.paths) {
		kinds := []string{}
		for _, kind := range kindOrder {
			if k.pathKinds[p][kind] {
				kinds = append(kinds, kind)
			}
		}
		out = append(out, pyjson.O("path", p, "forms", anyList(sortedKeys(k.forms[p])), "kinds", anyList(kinds)))
	}
	return out
}

// embeddedIn lists every copy of the key inside a binary, by path and then offset.
func (k *key) embeddedIn() []any {
	out := []any{}
	for _, p := range sortedKeys(k.embedded) {
		for _, c := range k.embedded[p] { // ScanELF returns them in file order
			out = append(out, pyjson.O("path", p, "offset", c.offset, "length", c.length, "format", c.format, "kind", c.kind, "sha256", c.sha256,
				"section", orNil(c.where.Section), "section_offset", sectionOffset(c.where)))
		}
	}
	return out
}

func (k *key) row(g Grade, now time.Time) *pyjson.Obj {
	var cert any
	if k.cert != nil {
		var left any
		expiring := false
		if days, expired, ok := daysLeft(k.cert, now); ok {
			left, expiring = days, !expired && days <= policy.Expiry.WarnDays
		}
		cert = pyjson.O("subject", k.cert.subject, "issuer", k.cert.issuer, "sig_alg", k.cert.sigAlg,
			"sig_hash", orNil(k.cert.sigHash), "self_signed", k.cert.selfSigned, "is_ca", k.cert.isCA,
			"not_after", orNil(k.cert.notAfter), "not_after_time", notAfterTime(k.cert), "days_left", left, "expiring", expiring, "sha256", k.cert.fingerprint, "path", k.certPath)
	}
	kinds := []string{}
	for _, kind := range kindOrder {
		if k.kinds[kind] {
			kinds = append(kinds, kind)
		}
	}
	row := pyjson.O("id", k.id, "kind", k.kind(), "kinds", anyList(kinds), "alg", k.alg,
		"bits", orNil(k.bits), "curve", orNil(k.curve), "label", k.label(),
		"grade", g.Level, "rule", orNil(g.Rule), "ref", orNil(g.Ref), "ref_url", orNil(g.URL),
		"why", orNil(g.Why), "note", orNil(g.Note),
		"quantum_vulnerable", QuantumVulnerable(k.alg), "quantum_safe", QuantumSafe(k.alg), "spki_sha256", orNil(k.spki),
		"paths", anyList(sortedKeys(k.paths)), "found_in", k.foundIn(), "private_key", k.kinds[KindPrivate], "encrypted", k.encrypted,
		"secret_sha256", anyList(sortedKeys(k.secrets)), "test_material", k.testMaterial(),
		"trust_store", len(k.stores) > 0, "certificate", cert, "embedded", k.embeddedIn(),
		"pgp", k.pgpObj(), "security_key", k.sk, "keystore", orNil(k.keystore),
		"known_test_key", knownSource(k.id))
	if k.signer != nil {
		row.Set("signer", k.signer.Name)
		row.Set("digest", k.signer.Digest)
		row.Set("modules", k.signer.Modules)
		row.Set("approximate", k.signer.Approximate)
	}
	return row
}

// Finish dedupes what Scan saw and returns the findings and the report's crypto_inventory.
func (c *Collector) Finish() ([]model.Finding, *pyjson.Obj) {
	rows := make([]*key, 0, len(c.keys))
	for _, k := range c.keys {
		rows = append(rows, k)
	}
	grades := map[string]Grade{}
	for _, k := range rows {
		grades[k.id] = k.grade()
	}
	// Worst first, then by name and path, the report reads the same every run.
	first := func(k *key) string {
		if ps := sortedKeys(k.paths); len(ps) > 0 {
			return ps[0]
		}
		return k.id
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if ra, rb := rank[grades[a.id].Level], rank[grades[b.id].Level]; ra != rb {
			return ra < rb
		}
		if a.label() != b.label() {
			return a.label() < b.label()
		}
		if first(a) != first(b) {
			return first(a) < first(b)
		}
		return a.id < b.id
	})

	var findings []model.Finding
	summary := pyjson.O("keys", 0, Broken, 0, Flagged, 0, Unknown, 0, OK, 0, "private_keys", 0,
		"trust_store", 0, "known_test_keys", 0, "test_material", 0, "expired_certs", 0, "expiring_certs", 0,
		"expiry_warn_days", policy.Expiry.WarnDays)
	bump := func(k string) { summary.Set(k, summary.G(k).(int)+1) }
	keyRows := make([]any, 0, len(rows))
	for _, k := range rows {
		g := grades[k.id]
		keyRows = append(keyRows, k.row(g, c.now))
		if len(k.stores) > 0 && !k.kinds[KindPrivate] {
			bump("trust_store") // counted under its trust store finding instead
			continue
		}
		if _, known := KnownTestKey(k.id); known {
			bump("known_test_keys") // a library's own test key: listed, but not a key the image uses
			continue
		}
		bump("keys")
		bump(g.Level)
		if k.kinds[KindPrivate] {
			bump("private_keys")
		}
		if k.testMaterial() {
			bump("test_material")
		}
		// Private keys get their finding from secrets, and module signers from kconfig.
		if k.kinds[KindPrivate] || k.signer != nil {
			continue
		}
		switch g.Level {
		case Broken:
			findings = append(findings, model.Finding{Check: "crypto.weak-key", Path: first(k),
				Title: "Weak " + k.noun() + " present in image: " + k.label(), Detail: g.Why, Evidence: k.evidence(g)})
		case Flagged:
			title := "Flagged " + k.noun() + " in image: " + k.label()
			if g.Note != "" {
				title += " (" + g.Note + ")"
			}
			findings = append(findings, model.Finding{Check: "crypto.flagged-key", Path: first(k),
				Title: title, Detail: g.Why, Evidence: k.evidence(g)})
		}
	}

	findings = append(findings, c.sigFindings()...)
	expiry := c.expiryFindings()
	for _, f := range expiry {
		if f.Check == "crypto.expired-cert" {
			bump("expired_certs")
		} else {
			bump("expiring_certs")
		}
	}
	findings = append(findings, expiry...)
	stores, storeFindings := c.trustStores(grades)
	findings = append(findings, storeFindings...)
	return findings, pyjson.O("summary", summary, "trust_stores", stores, "keys", keyRows)
}

// notAfterTime is a certificate's full notAfter in RFC 3339, or nil when it couldn't be read.
func notAfterTime(ci *certInfo) any {
	if ci.expires.IsZero() {
		return nil
	}
	return ci.expires.UTC().Format(time.RFC3339)
}

// daysLeft says how many whole days a certificate has left on the scan date, by calendar date,
// and whether its notAfter is before the scan time. An expired certificate gets at most -1. ok is
// false when its notAfter couldn't be read.
func daysLeft(ci *certInfo, now time.Time) (days int, expired, ok bool) {
	if ci == nil || ci.expires.IsZero() {
		return 0, false, false
	}
	days = int(ci.expires.Truncate(24*time.Hour).Sub(now.Truncate(24*time.Hour)).Hours() / 24)
	if expired = ci.expires.Before(now); expired {
		days = min(days, -1)
	}
	return days, expired, true
}

// certPaths lists where a certificate sits outside trust stores. A trust store's certificates
// are counted under its store instead. A known library test key gets no finding.
func (c *Collector) certPaths(s *sigCert) []string {
	if _, known := KnownTestKey(s.keyID); known {
		return nil
	}
	var out []string
	for _, p := range sortedKeys(s.paths) {
		if !c.inStore(p) {
			out = append(out, p)
		}
	}
	return out
}

// inStore says whether a path is a trust store file.
func (c *Collector) inStore(p string) bool {
	for _, b := range c.bundles {
		if b.paths[p] {
			return true
		}
	}
	return false
}

// expiryFindings reports each certificate that has expired or will within the policy's
// warning window.
func (c *Collector) expiryFindings() []model.Finding {
	var out []model.Finding
	for _, fp := range sortedKeys(c.certs) {
		s := c.certs[fp]
		k := c.keys[s.keyID]
		days, expired, ok := daysLeft(s.cert, c.now)
		paths := c.certPaths(s)
		if !ok || len(paths) == 0 || (!expired && days > policy.Expiry.WarnDays) {
			continue
		}
		test := true
		for _, p := range paths {
			test = test && IsTestPath(p)
		}
		ev := k.evidence(k.grade())
		ev.Set("paths", anyList(paths))
		ev.Set("test_material", test)
		ev.Set("self_signed", s.cert.selfSigned)
		ev.Set("is_ca", s.cert.isCA)
		ev.Set("not_after", s.cert.notAfter)
		ev.Set("days_left", days)
		ev.Set("cert_sha256", s.cert.fingerprint)
		subject := ""
		if s.cert.subject != "" {
			subject = ": " + s.cert.subject
		}
		f := model.Finding{Check: "crypto.expiring-cert", Path: paths[0], Evidence: ev,
			Title:  "Certificate expires on " + s.cert.notAfter + subject,
			Detail: fmt.Sprintf("%d days left on the scan date.", days)}
		if expired {
			f.Check, f.Title = "crypto.expired-cert", "Certificate expired on "+s.cert.notAfter+subject
			f.Detail = "Peers that check validity reject it."
		}
		out = append(out, f)
	}
	return out
}

func (c *Collector) sigFindings() []model.Finding {
	fps := make([]string, 0, len(c.sigs))
	for fp := range c.sigs {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	var out []model.Finding
	for _, fp := range fps {
		s := c.sigs[fp]
		k := c.keys[s.keyID]
		paths := c.certPaths(s)
		if len(paths) == 0 {
			continue
		}
		test := true
		for _, p := range paths {
			test = test && IsTestPath(p)
		}
		ev := k.evidence(s.grade)
		ev.Set("paths", anyList(paths))
		ev.Set("test_material", test)
		ev.Set("self_signed", s.cert.selfSigned)
		ev.Set("is_ca", s.cert.isCA)
		ev.Set("not_after", orNil(s.cert.notAfter))
		ev.Set("sig_hash", s.cert.sigHash)
		ev.Set("cert_sha256", s.cert.fingerprint)
		title := fmt.Sprintf("Certificate signed with %s", strings.ToUpper(s.cert.sigHash))
		if s.cert.subject != "" {
			title += ": " + s.cert.subject
		}
		out = append(out, model.Finding{Check: "crypto.weak-cert-signature", Path: paths[0],
			Title: title, Detail: s.grade.Why, Evidence: ev})
	}
	return out
}

func (c *Collector) trustStores(grades map[string]Grade) ([]any, []model.Finding) {
	type entry struct {
		sha   string
		paths []string
	}
	var list []entry
	for sha, b := range c.bundles {
		list = append(list, entry{sha, sortedKeys(b.paths)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].paths[0] < list[j].paths[0] })
	out := []any{}
	var findings []model.Finding
	for _, e := range list {
		b := c.bundles[e.sha]
		byAlg, byGrade := pyjson.NewCounter(), pyjson.NewCounter()
		labels := make([]string, len(b.keys))
		for i, id := range b.keys {
			labels[i] = c.keys[id].label()
		}
		sort.Strings(labels)
		for _, l := range labels {
			byAlg.Add(l, 1)
		}
		for _, g := range []string{Broken, Flagged, Unknown, OK} {
			n := 0
			for _, id := range b.keys {
				if grades[id].Level == g {
					n++
				}
			}
			if n > 0 {
				byGrade.Add(g, n)
			}
		}
		test := true
		for _, p := range e.paths {
			test = test && IsTestPath(p)
		}
		expired := 0
		for _, ci := range b.certs {
			if _, exp, ok := daysLeft(ci, c.now); ok && exp {
				expired++
			}
		}
		obj := pyjson.O("paths", anyList(e.paths), "sha256", e.sha, "certs", len(b.keys), "expired", expired,
			"by_grade", byGrade, "by_alg", byAlg, "test_material", test)
		out = append(out, obj)
		findings = append(findings, model.Finding{Check: "crypto.trust-store", Path: e.paths[0],
			Title:    fmt.Sprintf("Trust store with %d certificates", len(b.keys)),
			Detail:   "Its certificates are counted here rather than reported one by one.",
			Evidence: obj})
	}
	return out, findings
}

// Headline sums up the inventory in a line, such as "23 keys: 2 broken, 9 flagged, 1 private
// key shipped". Trust store certificates are counted apart so a CA bundle doesn't drown it.
func Headline(inv *pyjson.Obj) string {
	s := inv.G("summary").(*pyjson.Obj)
	n := func(k string) int { v, _ := s.G(k).(int); return v }
	plural := func(k int, word string) string {
		if k == 1 {
			return fmt.Sprintf("%d %s", k, word)
		}
		return fmt.Sprintf("%d %ss", k, word)
	}
	parts := []string{fmt.Sprintf("%d broken", n(Broken)), fmt.Sprintf("%d flagged", n(Flagged))}
	if p := n("private_keys"); p > 0 {
		parts = append(parts, plural(p, "private key")+" shipped")
	}
	if e := n("expired_certs"); e > 0 {
		parts = append(parts, plural(e, "certificate")+" expired")
	}
	line := plural(n("keys"), "key") + ": " + strings.Join(parts, ", ")
	var plus []string
	if ts := n("trust_store"); ts > 0 {
		plus = append(plus, fmt.Sprintf("%d in trust stores", ts))
	}
	if kt := n("known_test_keys"); kt > 0 {
		plus = append(plus, plural(kt, "known library test key"))
	}
	if len(plus) > 0 {
		line += " (plus " + strings.Join(plus, ", ") + ")"
	}
	return line
}
