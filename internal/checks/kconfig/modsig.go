package kconfig

// Who signed each kernel module, and with what.
//
// sign-file appends a CMS (PKCS#7) SignedData with no certificates in it, so the signer is only
// named by issuer and serial number, or by subject key id. The key itself isn't there either:
// its size is worked out from the signature. An RSA signature is as long as the modulus, so
// that is exact. An ECDSA one only hints at the curve through the size of r and s, so the curve
// is marked approximate.

import (
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"

	"crypto/x509/pkix"

	cryptocheck "github.com/corefense-security/trowl/internal/checks/crypto"
	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/pyjson"
)

var oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// moduleSigner is what one module's signature says.
type moduleSigner struct {
	signer, alg, curve, digest string
	bits                       int
	approximate                bool
}

// children splits the contents of a constructed ASN.1 value into its elements.
func children(b []byte) ([]asn1.RawValue, bool) {
	var out []asn1.RawValue
	for len(b) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(b, &v)
		if err != nil {
			return nil, false
		}
		out = append(out, v)
		b = rest
	}
	return out, true
}

func isUniversal(v asn1.RawValue, tag int) bool {
	return v.Class == asn1.ClassUniversal && v.Tag == tag
}

// parsePKCS7 reads the first SignerInfo of a SignedData.
func parsePKCS7(der []byte) (moduleSigner, bool) {
	var ci struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(der, &ci); err != nil || !ci.ContentType.Equal(oidSignedData) {
		return moduleSigner{}, false
	}
	// encoding/asn1 keeps the [0] wrapper on a RawValue, so the SignedData is one level in.
	inner, ok := children(ci.Content.Bytes)
	if !ok || len(inner) != 1 {
		return moduleSigner{}, false
	}
	sd, ok := children(inner[0].Bytes)
	if !ok || len(sd) < 4 {
		return moduleSigner{}, false
	}
	// signerInfos is the last field, and the last SET (digestAlgorithms is a SET too).
	last := sd[len(sd)-1]
	if !isUniversal(last, asn1.TagSet) {
		return moduleSigner{}, false
	}
	infos, ok := children(last.Bytes)
	if !ok || len(infos) == 0 {
		return moduleSigner{}, false
	}
	f, ok := children(infos[0].Bytes)
	if !ok || len(f) < 5 {
		return moduleSigner{}, false
	}
	// version, sid, digestAlgorithm, [0] signedAttrs (optional), signatureAlgorithm, signature
	var s moduleSigner
	s.signer = signerName(f[1])
	var digestAlg, sigAlg pkix.AlgorithmIdentifier
	if _, err := asn1.Unmarshal(f[2].FullBytes, &digestAlg); err != nil {
		return moduleSigner{}, false
	}
	i := 3
	if f[i].Class == asn1.ClassContextSpecific && f[i].Tag == 0 {
		i++
	}
	if i+1 >= len(f) || !isUniversal(f[i+1], asn1.TagOctetString) {
		return moduleSigner{}, false
	}
	if _, err := asn1.Unmarshal(f[i].FullBytes, &sigAlg); err != nil {
		return moduleSigner{}, false
	}
	sig := f[i+1].Bytes
	s.digest = cryptocheck.DigestName(digestAlg.Algorithm)
	alg, _ := cryptocheck.SigAlg(sigAlg.Algorithm, sigAlg.Parameters.FullBytes)
	switch alg {
	case "RSA", "RSA-PSS":
		s.alg, s.bits = "RSA", len(sig)*8
	case "ECDSA":
		s.alg = "EC"
		s.curve, s.bits = curveFromSig(sig)
		s.approximate = true
	default:
		s.alg = alg
	}
	return s, true
}

// curveFromSig guesses the curve from the larger of r and s. They can come out a byte or so
// short, but never long, so each is rounded up to the next curve size.
func curveFromSig(sig []byte) (string, int) {
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &rs); err != nil || rs.R == nil || rs.S == nil {
		return "", 0
	}
	n := max(len(rs.R.Bytes()), len(rs.S.Bytes()))
	switch {
	case n <= 32:
		return "P-256", 256
	case n <= 48:
		return "P-384", 384
	default:
		return "P-521", 521
	}
}

// signerName names the signer by issuer and serial, or by subject key id.
func signerName(sid asn1.RawValue) string {
	if sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 {
		return "keyid:" + hex.EncodeToString(sid.Bytes)
	}
	parts, ok := children(sid.Bytes)
	if !ok || len(parts) != 2 {
		return "unknown"
	}
	var rdn pkix.RDNSequence
	var name pkix.Name
	if _, err := asn1.Unmarshal(parts[0].FullBytes, &rdn); err == nil {
		name.FillFromRDNSequence(&rdn)
	}
	return fmt.Sprintf("%s, serial %s", name.String(), hex.EncodeToString(parts[1].Bytes))
}

// signerObj records a parsed signer on a module's signature entry.
func (s moduleSigner) set(sig *pyjson.Obj) {
	sig.Set("signer", s.signer)
	sig.Set("alg", s.alg)
	sig.Set("bits", nilIfZero(s.bits))
	sig.Set("curve", nilIfEmpty(s.curve))
	sig.Set("digest", s.digest)
	sig.Set("approximate", s.approximate)
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// gradeSigner grades the key and the digest, and keeps the worse.
func gradeSigner(alg string, bits int, curveName, digest string) cryptocheck.Grade {
	g := cryptocheck.GradeKey(alg, bits, curveName)
	if d, weak := cryptocheck.GradeDigest(digest); weak {
		g = cryptocheck.Worse(g, d)
	}
	return g
}

// aggregateSigners groups the modules by (signer, alg, digest).
func aggregateSigners(found []moduleSigner) []any {
	type group struct {
		s     moduleSigner
		count int
	}
	groups := map[[3]string]*group{}
	for _, s := range found {
		k := [3]string{s.signer, s.alg, s.digest}
		g := groups[k]
		if g == nil {
			g = &group{s: s}
			groups[k] = g
		}
		g.count++
		if s.bits > g.s.bits { // an ECDSA guess can come out smaller on a few modules
			g.s.bits, g.s.curve = s.bits, s.curve
		}
	}
	keys := make([][3]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if groups[keys[i]].count != groups[keys[j]].count {
			return groups[keys[i]].count > groups[keys[j]].count
		}
		return strings.Join(keys[i][:], "|") < strings.Join(keys[j][:], "|")
	})
	out := []any{}
	for _, k := range keys {
		g := groups[k]
		grade := gradeSigner(g.s.alg, g.s.bits, g.s.curve, g.s.digest)
		out = append(out, pyjson.O("signer", g.s.signer, "alg", g.s.alg, "bits", nilIfZero(g.s.bits),
			"curve", nilIfEmpty(g.s.curve), "digest", g.s.digest, "modules", g.count,
			"approximate", g.s.approximate, "grade", grade.Level, "rule", nilIfEmpty(grade.Rule),
			"why", nilIfEmpty(grade.Why), "note", nilIfEmpty(grade.Note)))
	}
	return out
}

// configMismatch compares the signing choices in the kernel config with what the modules
// actually carry. Modules can be signed by hand after the build, so the two do drift.
func configMismatch(config Config, alg, digest string) string {
	var notes []string
	if want := config["MODULE_SIG_HASH"]; want != "" && digest != "" && !strings.EqualFold(want, digest) {
		notes = append(notes, fmt.Sprintf("CONFIG_MODULE_SIG_HASH is %s, but these modules carry %s", want, digest))
	}
	keyType := ""
	switch {
	case config["MODULE_SIG_KEY_TYPE_RSA"] == "y":
		keyType = "RSA"
	case config["MODULE_SIG_KEY_TYPE_ECDSA"] == "y":
		keyType = "EC"
	}
	if keyType != "" && alg != "" && keyType != alg {
		notes = append(notes, fmt.Sprintf("the config picks %s signing keys, but these modules carry %s", keyType, alg))
	}
	return strings.Join(notes, "; ")
}

// SignerFindings reports each module signing key. Every signer gets one, with its grade, since
// there are rarely more than one or two. Signer findings belong to the crypto inventory, which
// is why they carry the crypto. prefix while coming from here.
func SignerFindings(modules *pyjson.Obj, config Config) []model.Finding {
	signers, _ := modules.G("signers").([]any)
	var out []model.Finding
	for _, x := range signers {
		s := x.(*pyjson.Obj)
		alg, _ := s.G("alg").(string)
		bits, _ := s.G("bits").(int)
		curveName, _ := s.G("curve").(string)
		digest, _ := s.G("digest").(string)
		n := s.G("modules").(int)
		label := cryptocheck.Label(alg, bits, curveName)
		if s.G("approximate") == true {
			label += " (estimated)"
		}
		what := fmt.Sprintf("%s, %s (%d module%s)", label, digest, n, map[bool]string{true: "", false: "s"}[n == 1])
		var title string
		switch s.G("grade") {
		case cryptocheck.Broken:
			title = "Weak module signature in image: " + what
		case cryptocheck.Flagged:
			title = "Flagged module signing key in image: " + what
		default:
			title = "Module signing key: " + what
		}
		mismatch := configMismatch(config, alg, digest)
		detail, _ := s.G("why").(string)
		if mismatch != "" {
			if detail != "" {
				detail += ". "
			}
			detail += mismatch
		}
		ev := pyjson.O("kind", cryptocheck.KindModuleSigner, "alg", alg, "bits", s.G("bits"), "curve", s.G("curve"),
			"spki_sha256", nil, "paths", []any{}, "self_signed", nil, "is_ca", nil, "not_after", nil,
			"rule", s.G("rule"), "test_material", false, "approximate", s.G("approximate"),
			"signer", s.G("signer"), "digest", digest, "modules", n, "grade", s.G("grade"),
			"config_mismatch", nilIfEmpty(mismatch))
		out = append(out, model.Finding{Check: "crypto.module-signer", Title: title, Detail: detail, Evidence: ev})
	}
	return out
}

// Signers turns the kernel section's signers into crypto inventory entries. The modules each one
// signed are only listed in the inventory; here they're read back off the modules' own entries.
func Signers(kernel *pyjson.Obj) []cryptocheck.Signer {
	if kernel == nil {
		return nil
	}
	modules, _ := kernel.G("modules").(*pyjson.Obj)
	if modules == nil {
		return nil
	}
	signed := map[[3]string][]string{}
	items, _ := modules.G("items").([]any)
	for _, m := range items {
		mo := m.(*pyjson.Obj)
		sig, _ := mo.G("signature").(*pyjson.Obj)
		if sig == nil || sig.G("signer") == nil {
			continue
		}
		k := [3]string{sig.G("signer").(string), sig.G("alg").(string), sig.G("digest").(string)}
		signed[k] = append(signed[k], mo.G("path").(string))
	}
	signers, _ := modules.G("signers").([]any)
	var out []cryptocheck.Signer
	for _, x := range signers {
		s := x.(*pyjson.Obj)
		str := func(k string) string { v, _ := s.G(k).(string); return v }
		bits, _ := s.G("bits").(int)
		out = append(out, cryptocheck.Signer{Paths: signed[[3]string{str("signer"), str("alg"), str("digest")}], Name: str("signer"), Alg: str("alg"), Bits: bits, Curve: str("curve"),
			Digest: str("digest"), Modules: s.G("modules").(int), Approximate: s.G("approximate") == true,
			Grade: gradeSigner(str("alg"), bits, str("curve"), str("digest"))})
	}
	return out
}
