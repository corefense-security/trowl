package crypto

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// noPanic runs f and fails the test if it panics.
func noPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panic: %v", name, r)
		}
	}()
	f()
}

// Crafted input must never crash the scan.
func TestCraftedInputs(t *testing.T) {
	big2 := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	odd := new(big.Int).Mul(new(big.Int).Add(big2(600), big.NewInt(1)), big.NewInt(3))
	dhOdd := new(big.Int).Mul(new(big.Int).Add(big2(1100), big.NewInt(1)), big.NewInt(3))
	dsaNegX := mustMarshal(t, opensslDSAKey{0, big2(600), big.NewInt(7), big.NewInt(2), big.NewInt(5), big.NewInt(-1)})
	dsaNegQ := spkiOf(t, oidDSA, mustMarshal(t, struct{ P, Q, G *big.Int }{odd, new(big.Int).Neg(new(big.Int).Add(big2(159), big.NewInt(1))), big.NewInt(3)}), mustMarshal(t, big.NewInt(5)))
	dhNegQ := mustMarshal(t, struct{ P, G, Q *big.Int }{dhOdd, big.NewInt(3), new(big.Int).Neg(big2(200))})
	for name, data := range map[string][]byte{
		"SSH2 armour, END inside BEGIN": []byte("---- BEGIN SSH2 PUBLIC KEY ---- END SSH2 PUBLIC KEY ----"),
		"OpenSSL DSA, negative x":       dsaNegX,
		"DSA SPKI, negative q":          dsaNegQ,
		"X9.42 parameters, negative q":  dhNegQ,
	} {
		noPanic(t, name+", file", func() { parseFile("/etc/x.der", data) })
		noPanic(t, name+", DER", func() { derObject(data) })
		noPanic(t, name+", binary", func() { EmbeddedKeys(elfOf(3, data)) })
	}
}

// A zero modulus must not turn into an unbounded exponentiation. x has to fit in a PEM block
// (pemMaxBlock) for the key to be read at all.
func TestZeroModulus(t *testing.T) {
	params := mustMarshal(t, struct{ P, Q, G *big.Int }{big.NewInt(0), big.NewInt(1), big.NewInt(3)})
	x := new(big.Int).Lsh(big.NewInt(1), 1<<18)
	key := pemOf("PRIVATE KEY", p8Of(t, oidDSA, params, mustMarshal(t, x)))
	dh := pemOf("PRIVATE KEY", p8Of(t, oidDHPKCS3, mustMarshal(t, struct{ P, G *big.Int }{big.NewInt(0), big.NewInt(3)}), mustMarshal(t, x)))
	start := time.Now()
	parseFile("/etc/dsa.pem", key)
	parseFile("/etc/dh.pem", dh)
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
}

// Deep nesting stops at the depth limit instead of overflowing the stack.
func TestDeepSexp(t *testing.T) {
	data := append([]byte("(private-key "), bytes.Repeat([]byte("("), 1<<20)...)
	if _, _, ok := gnupgKey(data); ok {
		t.Error("a million brackets read as a key")
	}
}

// OpenPGP v6: the fingerprint covers the public part only, and S2K usage 254 means encrypted.
func TestPGPv6Secret(t *testing.T) {
	pubBody := append([]byte{6, 0x60, 0, 0, 0, 27, 0, 0, 0, 32}, rnd(32)...)
	secBody := append(append(append([]byte{}, pubBody...), 0xfe), rnd(60)...)
	pub, ok1 := pgpKey(pubBody, false)
	sec, ok2 := pgpKey(secBody, true)
	if !ok1 || !ok2 {
		t.Fatal("v6 key not read")
	}
	h := sha256.New()
	h.Write(binary.BigEndian.AppendUint32([]byte{0x9b}, uint32(len(pubBody))))
	h.Write(pubBody)
	want := strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	if pub.pgp.fingerprint != want || sec.pgp.fingerprint != want {
		t.Errorf("fingerprints %s / %s, want %s", pub.pgp.fingerprint, sec.pgp.fingerprint, want)
	}
	if !sec.encrypted {
		t.Error("encrypted v6 secret key read as unencrypted")
	}
	clear := append(append(append([]byte{}, pubBody...), 0), rnd(32)...)
	if k, _ := pgpKey(clear, true); k.encrypted {
		t.Error("clear v6 secret key read as encrypted")
	}
}

// The report reads the same every run, whatever order the map gives.
func TestStableOrder(t *testing.T) {
	root := t.TempDir()
	var data []byte
	for i := 0; i < 4; i++ {
		data = append(data, publicPEM(t, &rsaKey(t, 1024).PublicKey)...)
	}
	writeFile(t, root, "/etc/keys.pem", data)
	var first string
	for i := 0; i < 20; i++ {
		fs, inv := collect(t, root)
		var ids []string
		for _, r := range inv.G("keys").([]any) {
			ids = append(ids, fmt.Sprint(r.(interface{ G(string) any }).G("id")))
		}
		for _, f := range fs {
			ids = append(ids, fmt.Sprint(f.Evidence.G("spki_sha256")))
		}
		if got := strings.Join(ids, ","); i == 0 {
			first = got
		} else if got != first {
			t.Fatal("order changed between runs")
		}
	}
}

// Objects that straddle a window boundary are found once, not again from inside.
func TestWindowNesting(t *testing.T) {
	defer func(w, o int64) { elfWindow, elfOverlap = w, o }(elfWindow, elfOverlap)
	elfWindow, elfOverlap = 16384, 4096
	step := elfWindow - elfOverlap
	key := pkcs8DER(t, rsaKey(t, 2048))
	ec := ecKey(t, elliptic.P256())
	cert, _ := certDER(t, "leaf", &ec.PublicKey, ec, nil, false, x509.ECDSAWithSHA256)
	data := elfOf(3)
	pad := func(to int64) {
		for int64(len(data)) < to {
			data = append(data, 0x90)
		}
	}
	pad(step - 10) // the PKCS#8 header before the boundary, its PKCS#1 after
	data = append(data, key...)
	pad(2*step - 60) // the certificate before the next boundary, its SPKI after
	data = append(data, cert...)
	pad(4 * elfWindow)
	path := filepath.Join(t.TempDir(), "x.so")
	os.WriteFile(path, data, 0o644)
	got, _ := ScanELF(path)
	if len(got) != 2 {
		for _, e := range got {
			t.Logf("%s %s at %d", e.key.kind, e.Format, e.Offset)
		}
		t.Errorf("found %d objects, want the key and the certificate", len(got))
	}
}

// A key whose size can't be read is unknown, not broken.
func TestUnknownSize(t *testing.T) {
	for _, alg := range []string{"RSA", "EC", "DH", "Elgamal"} {
		if g := GradeKey(alg, 0, ""); g.Level != Unknown {
			t.Errorf("%s with no size: %s", alg, g.Level)
		}
	}
}

// Old-style encryption names the algorithm only for RSA, EC and DSA labels.
func TestEncryptedPEMLabels(t *testing.T) {
	for label, want := range map[string]string{
		"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA",
		"PRIVATE KEY": "unknown (encrypted)", "ED25519 PRIVATE KEY": "unknown (encrypted)",
	} {
		text := "-----BEGIN " + label + "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
			"AAAA\n-----END " + label + "-----\n"
		k, _ := fromPEM(pemBlock{label, []byte(text)})
		if k.alg != want || !k.encrypted {
			t.Errorf("%s: alg %q encrypted %v", label, k.alg, k.encrypted)
		}
	}
}

// RSASSA-PSS with no parameters uses SHA-1, as RFC 4055 says.
func TestPSSDefaultDigest(t *testing.T) {
	if d := pssDigest(nil); d != "sha1" {
		t.Errorf("digest %q", d)
	}
	if _, d := SigAlg(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}, nil); d != "sha1" {
		t.Errorf("SigAlg digest %q", d)
	}
}
