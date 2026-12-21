package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/pyjson"
	"github.com/corefense-security/trowl/internal/unpack"
	"golang.org/x/crypto/ssh"
)

// Every key here is made on the fly. None is committed.

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("RSA-%d: %v", bits, err)
	}
	return k
}

func ecKey(t *testing.T, c elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pemOf(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

func pkcs8PEM(t *testing.T, k any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf("PRIVATE KEY", der)
}

func publicPEM(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf("PUBLIC KEY", der)
}

func spkiHash(t *testing.T, pub any) string {
	t.Helper()
	k, ok := fromSPKI(KindPublic, marshalPublic(pub))
	if !ok {
		t.Fatal("no SPKI")
	}
	_, spki := k.id()
	return spki
}

var serial int64

// certDER makes a certificate for pub. With parent nil it is self-signed by signer.
func certDER(t *testing.T, cn string, pub, signer any, parent *x509.Certificate, ca bool, sigAlg x509.SignatureAlgorithm) ([]byte, *x509.Certificate) {
	t.Helper()
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: ca, BasicConstraintsValid: true, SignatureAlgorithm: sigAlg,
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("%s: %v", cn, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, c
}

// sha1Resign re-signs a certificate with SHA-1 and RSA. crypto/x509 won't make SHA-1
// certificates any more, the signature algorithm in the TBS is swapped by hand.
func sha1Resign(t *testing.T, der []byte, key *rsa.PrivateKey) []byte {
	t.Helper()
	cert := seqItems(t, der)
	tbs := seqItems(t, cert[0].FullBytes)
	sha1RSA := mustMarshal(t, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, Parameters: asn1.NullRawValue})
	tbs[2] = asn1.RawValue{FullBytes: sha1RSA} // [0] version, serial, then the signature algorithm
	newTBS := marshalSeq(t, tbs)
	digest := sha1.Sum(newTBS)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, stdcrypto.SHA1, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return marshalSeq(t, []asn1.RawValue{{FullBytes: newTBS}, {FullBytes: sha1RSA},
		{FullBytes: mustMarshal(t, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8})}})
}

// sha1Cert makes a leaf for pub that the CA signed with SHA-1.
func sha1Cert(t *testing.T, cn string, pub any, caKey *rsa.PrivateKey, ca *x509.Certificate) []byte {
	t.Helper()
	der, _ := certDER(t, cn, pub, caKey, ca, false, x509.SHA256WithRSA)
	return sha1Resign(t, der, caKey)
}

// sha1SelfSigned makes a self-signed root whose own signature is SHA-1.
func sha1SelfSigned(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, _ := certDER(t, "SHA-1 root", &key.PublicKey, key, nil, true, x509.SHA256WithRSA)
	return sha1Resign(t, der, key)
}

// seqItems splits a DER SEQUENCE into its elements.
func seqItems(t *testing.T, der []byte) []asn1.RawValue {
	t.Helper()
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		t.Fatal(err)
	}
	var out []asn1.RawValue
	for rest := seq.Bytes; len(rest) > 0; {
		var item asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &item); err != nil {
			t.Fatal(err)
		}
		out = append(out, item)
	}
	return out
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func marshalSeq(t *testing.T, items []asn1.RawValue) []byte {
	t.Helper()
	var body []byte
	for _, it := range items {
		body = append(body, it.FullBytes...)
	}
	return mustMarshal(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
}

func writeFile(t *testing.T, root, p string, data []byte) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func collect(t *testing.T, root string) ([]model.Finding, *pyjson.Obj) {
	t.Helper()
	c := NewCollector()
	c.now = testNow // fixed, for test certificates to stay valid
	unpack.IterFiles(root, c.Scan)
	return c.Finish()
}

// testNow is the scan date tests run at.
var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func rowFor(inv *pyjson.Obj, path string) *pyjson.Obj {
	for _, r := range inv.G("keys").([]any) {
		row := r.(*pyjson.Obj)
		for _, p := range row.G("paths").([]any) {
			if p == path {
				return row
			}
		}
	}
	return nil
}

func byCheck(fs []model.Finding, check string) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

func TestGrades(t *testing.T) {
	for _, tc := range []struct {
		alg   string
		bits  int
		curve string
		level string
		rule  string
	}{
		{"RSA", 1024, "", Broken, "rsa-under-2048"},
		{"RSA", 2048, "", Flagged, "nsa-2026-12"},
		{"RSA", 3072, "", OK, "cnsa-rsa"},
		{"RSA", 4096, "", OK, "cnsa-rsa"},
		{"RSA", 0, "", Unknown, ""},
		{"DSA", 1024, "", Broken, "dsa"},
		{"DSA", 3072, "", Broken, "dsa"},
		{"EC", 192, "P-192", Broken, "ec-under-224"},
		{"EC", 224, "P-224", Flagged, "nsa-2026-12"},
		{"EC", 256, "P-256", Flagged, "nsa-2026-12"},
		{"EC", 256, "secp256k1", Flagged, "nsa-2026-12"},
		{"EC", 256, "brainpoolP256r1", Flagged, "nsa-2026-12"},
		{"EC", 384, "P-384", OK, "cnsa-ec"},
		{"EC", 521, "P-521", OK, "cnsa-ec"},
		{"EC", 384, "brainpoolP384r1", Flagged, "nsa-2026-12"},
		{"Ed25519", 256, "", Flagged, "nsa-2026-12"},
		{"Ed448", 448, "", Flagged, "nsa-2026-12"},
		{"ML-DSA-65", 0, "", OK, "pq-signature"},
		{"SLH-DSA-SHA2-128s", 0, "", OK, "pq-signature"},
		{"ML-KEM-768", 0, "", OK, "pq-kem"},
		{"LMS", 0, "", OK, "stateful-hash"},
		{"XMSS^MT", 0, "", OK, "stateful-hash"},
		{"unknown (encrypted)", 0, "", Unknown, ""},
	} {
		g := GradeKey(tc.alg, tc.bits, tc.curve)
		if g.Level != tc.level || g.Rule != tc.rule {
			t.Errorf("%s %d %s = %s/%s, want %s/%s", tc.alg, tc.bits, tc.curve, g.Level, g.Rule, tc.level, tc.rule)
		}
	}
	if g := GradeKey("RSA", 2048, ""); g.Note != "legacy only" || g.Why != "not on the CNSA 1.0/2.0 list per NSA advisory of 2026-12-02" {
		t.Errorf("RSA-2048 wording: %+v", g)
	}
	for _, d := range []string{"md5", "sha1"} {
		if g, weak := GradeDigest(d); !weak || g.Level != Broken {
			t.Errorf("%s digest = %+v", d, g)
		}
	}
	if _, weak := GradeDigest("sha256"); weak {
		t.Error("sha256 graded weak")
	}
}

func TestPrivateKeyFormats(t *testing.T) {
	r2048, p256, p384, ed := rsaKey(t, 2048), ecKey(t, elliptic.P256()), ecKey(t, elliptic.P384()), edKey(t)
	sec1, err := x509.MarshalECPrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	openssh, err := ssh.MarshalPrivateKey(ed, "")
	if err != nil {
		t.Fatal(err)
	}
	r3072 := rsaKey(t, 3072)
	encrypted, err := ssh.MarshalPrivateKeyWithPassphrase(r3072, "", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		pem       []byte
		alg       string
		bits      int
		curve     string
		pub       any
		encrypted bool
	}{
		{"PKCS#1", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(r2048)), "RSA", 2048, "", &r2048.PublicKey, false},
		{"PKCS#8", pkcs8PEM(t, p256), "EC", 256, "P-256", &p256.PublicKey, false},
		{"SEC1", pemOf("EC PRIVATE KEY", sec1), "EC", 384, "P-384", &p384.PublicKey, false},
		{"OpenSSH", pem.EncodeToMemory(openssh), "Ed25519", 256, "", ed.Public(), false},
		{"encrypted OpenSSH", pem.EncodeToMemory(encrypted), "RSA", 3072, "", &r3072.PublicKey, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blocks := pemBlocks(tc.pem)
			if len(blocks) != 1 {
				t.Fatalf("%d blocks", len(blocks))
			}
			k, ok := fromPEM(blocks[0])
			if !ok || k.kind != KindPrivate || k.alg != tc.alg || k.bits != tc.bits || k.curve != tc.curve || k.encrypted != tc.encrypted {
				t.Fatalf("got %+v", k)
			}
			if _, spki := k.id(); spki != spkiHash(t, tc.pub) {
				t.Error("SPKI hash doesn't match the public key's")
			}
			info, ok := DescribePrivateKey(tc.pem)
			if !ok || info.SPKI == "" || info.Grade.Level == "" {
				t.Errorf("DescribePrivateKey = %+v", info)
			}
		})
	}

	t.Run("encrypted PKCS#8", func(t *testing.T) {
		k, ok := fromPEM(pemBlocks(pemOf("ENCRYPTED PRIVATE KEY", []byte("opaque ciphertext")))[0])
		if !ok || k.alg != "unknown (encrypted)" || !k.encrypted || GradeKey(k.alg, k.bits, k.curve).Level != Unknown {
			t.Fatalf("got %+v", k)
		}
	})

	t.Run("PuTTY", func(t *testing.T) {
		pub, err := ssh.NewPublicKey(&p384.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		b64 := base64.StdEncoding.EncodeToString(pub.Marshal())
		var lines []string
		for len(b64) > 64 {
			lines, b64 = append(lines, b64[:64]), b64[64:]
		}
		lines = append(lines, b64)
		ppk := "PuTTY-User-Key-File-3: ecdsa-sha2-nistp384\nEncryption: aes256-cbc\nComment: test\nPublic-Lines: " +
			string(rune('0'+len(lines))) + "\n" + strings.Join(lines, "\n") + "\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: " + strings.Repeat("a", 64) + "\n"
		info, ok := DescribePuTTY([]byte(ppk))
		if !ok || info.Alg != "EC" || info.Curve != "P-384" || info.SPKI != spkiHash(t, &p384.PublicKey) {
			t.Fatalf("got %+v", info)
		}
	})
}

// rawSPKI builds a PUBLIC KEY block for an algorithm the standard library can't produce.
func rawSPKI(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	der := mustMarshal(t, spkiASN{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: []byte("not a real key"), BitLength: 14 * 8}})
	return pemOf("PUBLIC KEY", der)
}

func TestPostQuantumOIDs(t *testing.T) {
	root := t.TempDir()
	cases := map[string]asn1.ObjectIdentifier{
		"ML-DSA-44":          {2, 16, 840, 1, 101, 3, 4, 3, 17},
		"ML-DSA-87":          {2, 16, 840, 1, 101, 3, 4, 3, 19},
		"SLH-DSA-SHA2-128s":  {2, 16, 840, 1, 101, 3, 4, 3, 20},
		"SLH-DSA-SHAKE-256f": {2, 16, 840, 1, 101, 3, 4, 3, 31},
		"ML-KEM-1024":        {2, 16, 840, 1, 101, 3, 4, 4, 3},
		"LMS":                {1, 2, 840, 113549, 1, 9, 16, 3, 17},
	}
	for alg, oid := range cases {
		writeFile(t, root, "/etc/pq/"+alg+".pem", rawSPKI(t, oid))
	}
	findings, inv := collect(t, root)
	if len(findings) != 0 {
		t.Errorf("post-quantum keys raised findings: %+v", findings)
	}
	for alg := range cases {
		row := rowFor(inv, "/etc/pq/"+alg+".pem")
		if row == nil || row.G("alg") != alg || row.G("grade") != OK || row.G("quantum_vulnerable") != false {
			t.Errorf("%s: %v", alg, pyjson.Default(row))
		}
	}
}

func TestInventoryAndFindings(t *testing.T) {
	root := t.TempDir()
	r1024, r2048, r3072 := rsaKey(t, 1024), rsaKey(t, 2048), rsaKey(t, 3072)
	p256, p384, ed := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P384()), edKey(t)

	// A weak self-signed cert at two paths: one finding, both paths.
	weakDER, _ := certDER(t, "weak", &r1024.PublicKey, r1024, nil, false, x509.SHA256WithRSA)
	writeFile(t, root, "/etc/ssl/weak.pem", pemOf("CERTIFICATE", weakDER))
	writeFile(t, root, "/opt/app/weak-copy.pem", pemOf("CERTIFICATE", weakDER))

	// A CA whose own signature is SHA-1 (ignored, it's self-signed) and a leaf it signed with
	// SHA-1 (reported). The leaf is DER in a .crt file.
	caDER, ca := certDER(t, "Root CA", &r3072.PublicKey, r3072, nil, true, x509.SHA256WithRSA)
	writeFile(t, root, "/etc/ssl/ca.pem", pemOf("CERTIFICATE", caDER))
	writeFile(t, root, "/etc/ssl/root-sha1.pem", pemOf("CERTIFICATE", sha1SelfSigned(t, r2048)))
	writeFile(t, root, "/etc/ssl/leaf.crt", sha1Cert(t, "leaf", &p384.PublicKey, r3072, ca))

	writeFile(t, root, "/etc/ssh/ssh_host_ed25519_key.pub", sshLine(t, ed.Public()))
	writeFile(t, root, "/root/.ssh/authorized_keys", append(sshLine(t, &p384.PublicKey), sshLine(t, &p256.PublicKey)...))
	writeFile(t, root, "/etc/keys/rsa.pub.pem", publicPEM(t, &r2048.PublicKey))
	// Its own key: one shared with a cert would hand the cert's finding to secrets.
	priv := rsaKey(t, 1024)
	writeFile(t, root, "/etc/keys/private.pem", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(priv)))
	writeFile(t, root, "/usr/lib/py/tests/fixture.pem", publicPEM(t, &p256.PublicKey))
	// The weak key again, compiled into a binary: the same row, with the binary as a copy.
	writeFile(t, root, "/usr/bin/app", append([]byte("\x7fELF"), publicPEM(t, &r1024.PublicKey)...))

	findings, inv := collect(t, root)

	weak := byCheck(findings, "crypto.weak-key")
	if len(weak) != 1 || weak[0].Title != "Weak key present in image: RSA-1024" {
		t.Fatalf("weak-key findings: %+v", weak)
	}
	paths := weak[0].Evidence.G("paths").([]any)
	if len(paths) != 3 || paths[0] != "/etc/ssl/weak.pem" || paths[1] != "/opt/app/weak-copy.pem" || paths[2] != "/usr/bin/app" {
		t.Errorf("weak-key paths = %v", paths)
	}
	if weak[0].Evidence.G("self_signed") != true || weak[0].Evidence.G("rule") != "rsa-under-2048" {
		t.Errorf("weak-key evidence = %s", pyjson.Default(weak[0].Evidence))
	}

	sigs := byCheck(findings, "crypto.weak-cert-signature")
	if len(sigs) != 1 || sigs[0].Path != "/etc/ssl/leaf.crt" || sigs[0].Evidence.G("sig_hash") != "sha1" {
		t.Fatalf("weak-cert-signature findings: %+v", sigs)
	}

	flagged := map[string]model.Finding{}
	for _, f := range byCheck(findings, "crypto.flagged-key") {
		flagged[f.Path] = f
	}
	// The RSA-2048 key is the self-signed SHA-1 root's and the PEM public key's; P-256 is in
	// authorized_keys and the test fixture.
	for _, p := range []string{"/etc/ssh/ssh_host_ed25519_key.pub", "/etc/keys/rsa.pub.pem", "/root/.ssh/authorized_keys"} {
		if _, ok := flagged[p]; !ok {
			t.Errorf("no flagged-key finding for %s (have %v)", p, flagged)
		}
	}
	if f := flagged["/etc/keys/rsa.pub.pem"]; !strings.HasSuffix(f.Title, "(legacy only)") {
		t.Errorf("RSA-2048 title = %q", f.Title)
	}
	if len(flagged) != 3 {
		t.Errorf("%d flagged keys, want 3", len(flagged))
	}

	// The private key gets no crypto finding, only a row.
	for _, f := range findings {
		for _, p := range f.Evidence.G("paths").([]any) {
			if p == "/etc/keys/private.pem" {
				t.Errorf("private key raised %s", f.Check)
			}
		}
	}
	if row := rowFor(inv, "/etc/keys/private.pem"); row == nil || row.G("private_key") != true || row.G("grade") != Broken {
		t.Errorf("private key row = %v", pyjson.Default(row))
	}

	if row := rowFor(inv, "/root/.ssh/authorized_keys"); row == nil {
		t.Error("authorized_keys not in the inventory")
	}
	ok := rowFor(inv, "/etc/ssl/leaf.crt")
	if ok == nil || ok.G("grade") != OK || ok.G("label") != "EC P-384" || ok.G("quantum_vulnerable") != true {
		t.Errorf("P-384 row = %v", pyjson.Default(ok))
	}
	// Both P-384 sightings (cert and authorized_keys) are one key.
	if n := len(ok.G("paths").([]any)); n != 2 {
		t.Errorf("P-384 key has %d paths, want 2", n)
	}

	p256Row := rowFor(inv, "/usr/lib/py/tests/fixture.pem")
	if p256Row.G("test_material") != false {
		t.Error("a key also outside the test tree is tagged as test material")
	}
	if row := rowFor(inv, "/usr/bin/app"); row == nil || len(row.G("embedded").([]any)) != 1 {
		t.Errorf("public key compiled into a binary: %v", pyjson.Default(row))
	}

	// Never the key bytes.
	out := pyjson.Default(inv)
	for _, f := range findings {
		out += pyjson.Default(f.Obj())
	}
	if strings.Contains(out, base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(priv))[:40]) ||
		strings.Contains(out, base64.StdEncoding.EncodeToString(weakDER)[:60]) {
		t.Error("key or certificate bytes leaked into the report")
	}
}

func TestTestMaterial(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/usr/share/lib/test/key.pem", publicPEM(t, &rsaKey(t, 1024).PublicKey))
	writeFile(t, root, "/usr/src/x/testdata/ed.pub", sshLine(t, edKey(t).Public()))
	findings, _ := collect(t, root)
	if len(findings) != 2 {
		t.Fatalf("test material should still be reported, got %+v", findings)
	}
	for _, f := range findings {
		if f.Evidence.G("test_material") != true {
			t.Errorf("%s not tagged as test material", f.Path)
		}
	}
}

// TestTrustStore: a bundle of more than 20 certs, a copy of it, the same certs one per file and
// their hash symlinks give one trust store finding and nothing per cert.
func TestTrustStore(t *testing.T) {
	root := t.TempDir()
	weak := rsaKey(t, 1024)
	var bundle []byte
	var single [][]byte
	for i := 0; i < 24; i++ {
		var der []byte
		switch {
		case i == 0:
			der, _ = certDER(t, "weak root", &weak.PublicKey, weak, nil, true, x509.SHA256WithRSA)
		case i%3 == 0:
			k := ecKey(t, elliptic.P384())
			der, _ = certDER(t, "root", &k.PublicKey, k, nil, true, x509.ECDSAWithSHA384)
		default:
			k := ecKey(t, elliptic.P256())
			der, _ = certDER(t, "root", &k.PublicKey, k, nil, true, x509.ECDSAWithSHA256)
		}
		block := pemOf("CERTIFICATE", der)
		bundle = append(bundle, block...)
		single = append(single, block)
	}
	writeFile(t, root, "/etc/ssl/certs/ca-certificates.crt", bundle)
	writeFile(t, root, "/etc/pki/tls/certs/ca-bundle.crt", bundle)
	for i, b := range single {
		name := filepath.Join("/usr/share/ca-certificates/mozilla", "root"+string(rune('a'+i))+".crt")
		writeFile(t, root, name, b)
		link := filepath.Join(root, "/etc/ssl/certs", string(rune('a'+i))+"1b2c3d4.0")
		if err := os.Symlink(filepath.Join(root, name), link); err != nil {
			t.Fatal(err)
		}
	}

	findings, inv := collect(t, root)
	stores := byCheck(findings, "crypto.trust-store")
	if len(findings) != 1 || len(stores) != 1 {
		t.Fatalf("want one trust store finding and nothing else, got %d: %+v", len(findings), findings)
	}
	ev := stores[0].Evidence
	if ev.G("certs") != 24 || len(ev.G("paths").([]any)) != 2 {
		t.Errorf("trust store evidence = %s", pyjson.Default(ev))
	}
	byGrade := ev.G("by_grade").(*pyjson.Counter)
	if byGrade.Get(Broken) != 1 || byGrade.Get(OK) != 7 || byGrade.Get(Flagged) != 16 {
		t.Errorf("by_grade = %s", pyjson.Default(byGrade.Obj()))
	}
	summary := inv.G("summary").(*pyjson.Obj)
	if summary.G("trust_store") != 24 || summary.G("keys") != 0 {
		t.Errorf("summary = %s", pyjson.Default(summary))
	}
	row := rowFor(inv, "/usr/share/ca-certificates/mozilla/roota.crt")
	if row == nil || row.G("trust_store") != true || len(row.G("paths").([]any)) != 3 {
		t.Errorf("single cert row = %s", pyjson.Default(row))
	}
}

func TestSigner(t *testing.T) {
	c := NewCollector()
	g := Worse(GradeKey("RSA", 4096, ""), func() Grade { g, _ := GradeDigest("sha1"); return g }())
	c.AddSigner(Signer{Name: "CN=build key", Alg: "RSA", Bits: 4096, Digest: "sha1", Modules: 2, Grade: g,
		Paths: []string{"/lib/modules/6.6.0/b.ko", "/lib/modules/6.6.0/a.ko"}})
	findings, inv := c.Finish()
	if len(findings) != 0 {
		t.Errorf("signers get their findings from kconfig: %+v", findings)
	}
	row := inv.G("keys").([]any)[0].(*pyjson.Obj)
	if row.G("kind") != KindModuleSigner || row.G("grade") != Broken || row.G("modules") != 2 || row.G("rule") != "sha1-signature" {
		t.Errorf("signer row = %s", pyjson.Default(row))
	}
	if p := row.G("paths").([]any); len(p) != 2 || p[0] != "/lib/modules/6.6.0/a.ko" {
		t.Errorf("signer paths = %v, want the modules sorted", p)
	}
}

func sshLine(t *testing.T, pub any) []byte {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(k)
}

// A private key and a certificate for the same key are one row, and the finding is left to
// secrets even though the certificate alone would raise one.
func TestPrivateKeyOwnsItsKey(t *testing.T) {
	root := t.TempDir()
	k := rsaKey(t, 1024)
	der, _ := certDER(t, "device", &k.PublicKey, k, nil, false, x509.SHA256WithRSA)
	writeFile(t, root, "/etc/device.crt", pemOf("CERTIFICATE", der))
	writeFile(t, root, "/etc/device.key", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)))
	c := NewCollector()
	unpack.IterFiles(root, c.Scan)
	info, _ := DescribePrivateKey(pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)))
	c.LinkSecret(info.ID, "abc123")
	findings, inv := c.Finish()
	if len(findings) != 0 {
		t.Errorf("findings = %+v", findings)
	}
	row := rowFor(inv, "/etc/device.crt")
	if kinds := row.G("kinds").([]any); len(kinds) != 2 || row.G("kind") != KindPrivate {
		t.Errorf("kinds = %v", kinds)
	}
	if s := row.G("secret_sha256").([]any); len(s) != 1 || s[0] != "abc123" {
		t.Errorf("secret link = %v", s)
	}
}

func TestHeadline(t *testing.T) {
	inv := pyjson.O("summary", pyjson.O("keys", 23, Broken, 2, Flagged, 9, "private_keys", 1, "trust_store", 0))
	if got := Headline(inv); got != "23 keys: 2 broken, 9 flagged, 1 private key shipped" {
		t.Errorf("Headline = %q", got)
	}
	inv = pyjson.O("summary", pyjson.O("keys", 1, Broken, 0, Flagged, 1, "private_keys", 0, "trust_store", 140))
	if got := Headline(inv); got != "1 key: 0 broken, 1 flagged (plus 140 in trust stores)" {
		t.Errorf("Headline = %q", got)
	}
}

// A grade names the guidance behind it, with a link where the policy has one.
func TestGradeRefs(t *testing.T) {
	for _, tc := range []struct {
		alg, curve string
		bits       int
		ref, url   string
	}{
		{"RSA", "", 1024, "NIST SP 800-131A", "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final"},
		{"ML-DSA-87", "", 0, "FIPS 204", "https://csrc.nist.gov/pubs/fips/204/final"},
		{"SLH-DSA-SHA2-128s", "", 0, "FIPS 205", "https://csrc.nist.gov/pubs/fips/205/final"},
		{"EC", "P-256", 256, "NSA advisory 2026-12-02", ""},
	} {
		if g := GradeKey(tc.alg, tc.bits, tc.curve); g.Ref != tc.ref || g.URL != tc.url {
			t.Errorf("%s %s: ref %q url %q, want %q %q", tc.alg, tc.curve, g.Ref, g.URL, tc.ref, tc.url)
		}
	}
	if g, _ := GradeDigest("md5"); g.URL != "https://www.rfc-editor.org/rfc/rfc6151" {
		t.Errorf("md5 signature url = %q", g.URL)
	}
}
