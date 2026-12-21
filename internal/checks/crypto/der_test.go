package crypto

import (
	"crypto/dsa" //nolint:staticcheck // DSA keys still ship in images
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/corefense-security/trowl/internal/pyjson"
)

func rnd(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func p8Of(t *testing.T, oid asn1.ObjectIdentifier, params, inner []byte) []byte {
	t.Helper()
	algo := pkix.AlgorithmIdentifier{Algorithm: oid}
	if params != nil {
		algo.Parameters = asn1.RawValue{FullBytes: params}
	}
	return mustMarshal(t, pkcs8{Version: 0, Algo: algo, PrivateKey: inner})
}

func spkiOf(t *testing.T, oid asn1.ObjectIdentifier, params, pub []byte) []byte {
	t.Helper()
	algo := pkix.AlgorithmIdentifier{Algorithm: oid}
	if params != nil {
		algo.Parameters = asn1.RawValue{FullBytes: params}
	}
	return mustMarshal(t, spkiASN{Algorithm: algo, PublicKey: asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}})
}

func pqOID(arc asn1.ObjectIdentifier, n int) asn1.ObjectIdentifier {
	return append(append(asn1.ObjectIdentifier{}, arc...), n)
}

// derCase is one object as it would be compiled into a binary or saved as a .der file.
type derCase struct {
	name, kind, label string
	der               []byte
}

// derCases builds one of every object der.go accepts: each key format for each algorithm
// family, public keys, certificates, requests and DH parameters.
func derCases(t *testing.T) []derCase {
	t.Helper()
	var cases []derCase
	add := func(name, kind, label string, der []byte) {
		cases = append(cases, derCase{name, kind, label, der})
	}

	r := rsaKey(t, 2048)
	add("RSA PKCS#1", KindPrivate, "RSA-2048", x509.MarshalPKCS1PrivateKey(r))
	add("RSA PKCS#8", KindPrivate, "RSA-2048", pkcs8DER(t, rsaKey(t, 2048)))
	add("RSA-PSS PKCS#8", KindPrivate, "RSA-2048", p8Of(t, oidRSAPSS, nil, x509.MarshalPKCS1PrivateKey(rsaKey(t, 2048))))
	add("RSA SPKI", KindPublic, "RSA-2048", marshalPublic(&rsaKey(t, 2048).PublicKey))
	add("RSA PKCS#1 public", KindPublic, "RSA-3072", x509.MarshalPKCS1PublicKey(&rsaKey(t, 3072).PublicKey))

	add("EC SEC1 P-256", KindPrivate, "EC P-256", ecSEC1(t, elliptic.P256()))
	add("EC PKCS#8 P-384", KindPrivate, "EC P-384", pkcs8DER(t, ecKey(t, elliptic.P384())))
	add("EC SPKI P-521", KindPublic, "EC P-521", marshalPublic(&ecKey(t, elliptic.P521()).PublicKey))
	// Curves Go can't do maths on: d and the point have to be the curve's sizes.
	k1, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 132, 0, 10})
	add("EC SEC1 secp256k1", KindPrivate, "EC secp256k1", mustMarshal(t, ecPrivateKey{Version: 1, PrivateKey: rnd(32),
		Curve: asn1.ObjectIdentifier{1, 3, 132, 0, 10}, PublicKey: asn1.BitString{Bytes: append([]byte{4}, rnd(64)...), BitLength: 65 * 8}}))
	bp, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11})
	add("EC PKCS#8 brainpoolP384r1", KindPrivate, "EC brainpoolP384r1",
		p8Of(t, oidEC, bp, mustMarshal(t, ecPrivateKey{Version: 1, PrivateKey: rnd(48)})))
	add("EC SPKI secp256k1", KindPublic, "EC secp256k1", spkiOf(t, oidEC, k1, append([]byte{3}, rnd(32)...)))

	add("Ed25519 PKCS#8", KindPrivate, "Ed25519", pkcs8DER(t, edKey(t)))
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	add("X25519 PKCS#8", KindPrivate, "X25519", pkcs8DER(t, x))
	add("Ed448 PKCS#8", KindPrivate, "Ed448", p8Of(t, oidEd448, nil, mustMarshal(t, rnd(57))))
	add("X448 PKCS#8", KindPrivate, "X448", p8Of(t, oidX448, nil, mustMarshal(t, rnd(56))))
	add("Ed448 SPKI", KindPublic, "Ed448", spkiOf(t, oidEd448, nil, rnd(57)))
	add("X25519 SPKI", KindPublic, "X25519", marshalPublic(x.PublicKey()))

	// DSA, and X9.42 DH over the same group: q-order subgroup, the maths can be checked.
	var d dsa.PrivateKey
	if err := dsa.GenerateParameters(&d.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	dsa.GenerateKey(&d, rand.Reader)
	add("DSA OpenSSL", KindPrivate, "DSA-1024", mustMarshal(t, struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, d.P, d.Q, d.G, d.Y, d.X}))
	dsaParams := mustMarshal(t, struct{ P, Q, G *big.Int }{d.P, d.Q, d.G})
	add("DSA PKCS#8", KindPrivate, "DSA-1024", p8Of(t, oidDSA, dsaParams, mustMarshal(t, d.X)))
	add("DSA SPKI", KindPublic, "DSA-1024", marshalPublic(&dsa.PublicKey{Parameters: d.Parameters, Y: d.Y}))
	x942 := mustMarshal(t, struct{ P, G, Q *big.Int }{d.P, d.G, d.Q})
	dhX := new(big.Int).Sub(d.Q, big.NewInt(12345))
	add("DH X9.42 PKCS#8", KindPrivate, "DH-1024", p8Of(t, oidDHX942, x942, mustMarshal(t, dhX)))
	add("DH X9.42 SPKI", KindPublic, "DH-1024", dhSPKI(oidDHX942, x942, new(big.Int).Exp(d.G, dhX, d.P)))
	p, g := dhGroup(t, 1024)
	pkcs3 := mustMarshal(t, struct{ P, G *big.Int }{p, g})
	add("DH PKCS#3 PKCS#8", KindPrivate, "DH-1024", p8Of(t, oidDHPKCS3, pkcs3, mustMarshal(t, big.NewInt(987654321))))
	add("DH parameters", KindDHParams, "DH-1024", pkcs3)

	gostParams := mustMarshal(t, struct{ Curve, Digest asn1.ObjectIdentifier }{
		asn1.ObjectIdentifier{1, 2, 643, 7, 1, 2, 1, 1, 1}, asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 2, 2}})
	add("GOST PKCS#8", KindPrivate, "GOST R 34.10-2012", p8Of(t, asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 1, 1}, gostParams, mustMarshal(t, rnd(32))))

	// Post-quantum: every private key form, and public keys of every family.
	seed := rnd(64)
	dk, _ := mlkem.NewDecapsulationKey768(seed)
	add("ML-KEM-768 seed", KindPrivate, "ML-KEM-768", p8Of(t, pqOID(oidKEMPrefix, 2), nil,
		mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: seed})))
	add("ML-KEM-768 SPKI", KindPublic, "ML-KEM-768", spkiOf(t, pqOID(oidKEMPrefix, 2), nil, dk.EncapsulationKey().Bytes()))
	add("ML-KEM-1024 expanded", KindPrivate, "ML-KEM-1024", p8Of(t, pqOID(oidKEMPrefix, 3), nil, mustMarshal(t, mlkemExpanded(4))))
	add("ML-DSA-65 both", KindPrivate, "ML-DSA-65", p8Of(t, pqOID(oidSigPrefix, 18), nil,
		mustMarshal(t, struct{ Seed, Expanded []byte }{rnd(32), rnd(4032)})))
	add("ML-DSA-44 expanded", KindPrivate, "ML-DSA-44", p8Of(t, pqOID(oidSigPrefix, 17), nil, mustMarshal(t, rnd(2560))))
	add("ML-DSA-87 SPKI", KindPublic, "ML-DSA-87", spkiOf(t, pqOID(oidSigPrefix, 19), nil, rnd(2592)))
	slh := rnd(64)
	add("SLH-DSA-SHA2-128s", KindPrivate, "SLH-DSA-SHA2-128s", p8Of(t, pqOID(oidSigPrefix, 20), nil, mustMarshal(t, slh)))
	add("SLH-DSA-SHA2-128s SPKI", KindPublic, "SLH-DSA-SHA2-128s", spkiOf(t, pqOID(oidSigPrefix, 20), nil, slh[32:]))
	add("HashML-DSA-65 SPKI", KindPublic, "HashML-DSA-65", spkiOf(t, pqOID(oidSigPrefix, 33), nil, rnd(1952)))
	add("composite SPKI", KindPublic, "ML-DSA-65+ECDSA-P-384", spkiOf(t, pqOID(oidPKIXAlgs, 46), nil, rnd(1952+97)))
	add("LMS SPKI", KindPublic, "LMS", spkiOf(t, oidLMS, nil, append([]byte{0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 4}, rnd(48)...)))
	add("XMSS SPKI", KindPublic, "XMSS", spkiOf(t, oidXMSS, nil, append([]byte{0, 0, 0, 1}, rnd(64)...)))
	add("Falcon-512 SPKI", KindPublic, "Falcon-512", spkiOf(t, asn1.ObjectIdentifier{1, 3, 9999, 3, 11}, nil, rnd(897)))

	enc := mustMarshal(t, struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: mustMarshal(t, []int{1})}}, rnd(1216)})
	add("encrypted PKCS#8", KindPrivate, "unknown (encrypted)", enc)

	certDERBytes, _ := certDER(t, "device", &ecKey(t, elliptic.P256()).PublicKey, rsaKey(t, 2048), nil, false, x509.SHA256WithRSA)
	add("certificate", KindCert, "EC P-256", certDERBytes)
	add("certificate request", KindCSR, "EC P-256", mustCSR(t, ecKey(t, elliptic.P256())))
	return cases
}

// mlkemExpanded makes an expanded ML-KEM decapsulation key: its encryption key, the
// encapsulation key, that key's SHA3-256, and the rejection value z.
func mlkemExpanded(k int) []byte {
	ek := rnd(384*k + 32)
	h := sha3.Sum256(ek)
	return append(append(append(rnd(384*k), ek...), h[:]...), rnd(32)...)
}

// Every object der.go accepts is found in a binary, at its offset, as the right kind; and the
// same bytes as a standalone file make the same inventory row.
func TestDERObjects(t *testing.T) {
	cases := derCases(t)
	blobs := make([][]byte, len(cases))
	for i, c := range cases {
		blobs[i] = c.der
	}
	data := elfOf(3, blobs...)
	got := EmbeddedKeys(data)
	if len(got) != len(cases) {
		for _, e := range got {
			t.Logf("found %s %s at %d", e.key.kind, Label(e.key.alg, e.key.bits, e.key.curve), e.Offset)
		}
		t.Fatalf("found %d objects in the binary, want %d", len(got), len(cases))
	}
	root := t.TempDir()
	for i, c := range cases {
		e := got[i]
		if e.Format != "DER" || e.key.kind != c.kind || Label(e.key.alg, e.key.bits, e.key.curve) != c.label || string(e.Raw) != string(c.der) {
			t.Errorf("%s: found %s %s (%s), want %s %s", c.name, e.key.kind, Label(e.key.alg, e.key.bits, e.key.curve), e.Format, c.kind, c.label)
		}
		writeFile(t, root, fmt.Sprintf("/etc/der/%02d.key", i), c.der)
	}
	_, inv := collect(t, root)
	for i, c := range cases {
		row := rowFor(inv, fmt.Sprintf("/etc/der/%02d.key", i))
		if row == nil || row.G("label") != c.label || !hasKind(row, c.kind) {
			t.Errorf("%s as a file: %v", c.name, pyjson.Default(row))
		}
	}
}

// Where the public key can be worked out from a post-quantum private key, the two share a row.
func TestPostQuantumKeyPairs(t *testing.T) {
	root := t.TempDir()
	for i, c := range derCases(t) {
		writeFile(t, root, fmt.Sprintf("/etc/der/%02d-%s.der", i, filepath.Base(c.name)), c.der)
	}
	_, inv := collect(t, root)
	for _, alg := range []string{"ML-KEM-768", "SLH-DSA-SHA2-128s"} {
		n := 0
		for _, r := range inv.G("keys").([]any) {
			row := r.(*pyjson.Obj)
			if row.G("alg") == alg {
				n++
				if len(row.G("paths").([]any)) != 2 || row.G("private_key") != true {
					t.Errorf("%s: %v", alg, pyjson.Default(row))
				}
			}
		}
		if n != 1 {
			t.Errorf("%s: %d rows, want the private and public key in one", alg, n)
		}
	}
}

// Look-alikes are turned down: encoder header templates followed by other data, keys that
// contradict themselves, and numbers that only look like a group.
func TestDERLookalikes(t *testing.T) {
	zeros := make([]byte, 1952)
	text := []byte("this is not a key at all, it is a string")
	badKEM := mlkemExpanded(3)
	badKEM[len(badKEM)-40] ^= 1 // the encapsulation key's hash no longer matches
	composite := new(big.Int).Mul(mustPrime(t, 512), mustPrime(t, 512))
	for _, c := range []struct {
		name string
		der  []byte
	}{
		{"ML-DSA SPKI header then zeros", spkiOf(t, pqOID(oidSigPrefix, 18), nil, zeros)},
		{"Ed25519 SPKI header then text", spkiOf(t, oidEd25519, nil, text[:32])},
		{"ML-KEM key with a wrong hash", p8Of(t, pqOID(oidKEMPrefix, 2), nil, mustMarshal(t, badKEM))},
		{"ML-DSA key of the wrong size", p8Of(t, pqOID(oidSigPrefix, 18), nil, mustMarshal(t, rnd(4000)))},
		{"SPKI with an unknown OID", spkiOf(t, asn1.ObjectIdentifier{1, 2, 3, 4}, nil, rnd(64))},
		{"DH parameters with a composite modulus", mustMarshal(t, struct{ P, G *big.Int }{composite, big.NewInt(2)})},
		{"bare RSA public key of an odd size", x509.MarshalPKCS1PublicKey(&rsaKey(t, 1056).PublicKey)},
		{"EC point off its size", spkiOf(t, oidEC, mustMarshal(t, asn1.ObjectIdentifier{1, 3, 132, 0, 10}), append([]byte{4}, rnd(60)...))},
	} {
		if got := EmbeddedKeys(elfOf(3, c.der)); len(got) != 0 {
			t.Errorf("%s: found %s", c.name, got[0].key.alg)
		}
		if _, ok := derObject(c.der); ok {
			t.Errorf("%s: accepted as a file", c.name)
		}
	}
}

func mustPrime(t *testing.T, bits int) *big.Int {
	t.Helper()
	p, err := rand.Prime(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A library with its root certificates compiled in is a trust store, like a CA bundle file;
// a second copy of the same library counts its certificates once.
func TestTrustStoreInBinary(t *testing.T) {
	root := t.TempDir()
	ca := rsaKey(t, 2048)
	var certs [][]byte
	for i := 0; i <= trustStoreMin; i++ {
		der, _ := certDER(t, fmt.Sprintf("Root %d", i), &ecKey(t, elliptic.P384()).PublicKey, ca, nil, true, x509.SHA256WithRSA)
		certs = append(certs, der)
	}
	lib := elfOf(3, certs...)
	writeFile(t, root, "/usr/lib/libroots.so", lib)
	writeFile(t, root, "/opt/app/lib/libroots.so", lib)
	findings, inv := collect(t, root)
	stores := inv.G("trust_stores").([]any)
	if len(stores) != 1 {
		t.Fatalf("trust stores = %v", stores)
	}
	s := stores[0].(*pyjson.Obj)
	if s.G("certs") != trustStoreMin+1 || len(s.G("paths").([]any)) != 2 {
		t.Errorf("trust store = %s", pyjson.Default(s))
	}
	if n := len(byCheck(findings, "crypto.trust-store")); n != 1 {
		t.Errorf("%d trust store findings", n)
	}
	if inv.G("summary").(*pyjson.Obj).G("trust_store") != trustStoreMin+1 {
		t.Errorf("summary = %s", pyjson.Default(inv.G("summary")))
	}
}
