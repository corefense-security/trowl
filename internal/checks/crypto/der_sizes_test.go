package crypto

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA keys still ship in images
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"testing"

	"github.com/corefense-security/trowl/internal/pyjson"
)

func hasKind(row *pyjson.Obj, kind string) bool {
	for _, k := range row.G("kinds").([]any) {
		if k == kind {
			return true
		}
	}
	return false
}

// accepted: der reads as kind and label, as a file and inside a binary.
func accepted(t *testing.T, name string, der []byte, kind, label string) {
	t.Helper()
	k, ok := derObject(der)
	if got := Label(k.alg, k.bits, k.curve); !ok || k.kind != kind || got != label {
		t.Errorf("%s, file: ok=%v %s %q; want %s %q", name, ok, k.kind, got, kind, label)
	}
	data := elfOf(3, der)
	at := int64(bytes.Index(data, der))
	for _, e := range EmbeddedKeys(data) {
		if e.Offset == at {
			if got := Label(e.key.alg, e.key.bits, e.key.curve); e.key.kind != kind || got != label {
				t.Errorf("%s, binary: %s %q; want %s %q", name, e.key.kind, got, kind, label)
			}
			return
		}
	}
	t.Errorf("%s, binary: not found", name)
}

// rejected: der is turned down, as a file and inside a binary. (A valid object nested inside
// it, like the SPKI in a broken certificate, may still be found on its own.)
func rejected(t *testing.T, name string, der []byte) {
	t.Helper()
	if k, ok := derObject(der); ok {
		t.Errorf("%s, file: accepted as %s %s", name, k.kind, Label(k.alg, k.bits, k.curve))
	}
	data := elfOf(3, der)
	at := int64(bytes.Index(data, der))
	for _, e := range EmbeddedKeys(data) {
		if e.Offset == at {
			t.Errorf("%s, binary: accepted as %s %s", name, e.key.kind, Label(e.key.alg, e.key.bits, e.key.curve))
		}
	}
}

func octets(t *testing.T, b []byte) []byte { return mustMarshal(t, b) }

func TestRSASizes(t *testing.T) {
	for _, bits := range []int{1024, 2048, 3072, 4096} {
		k := rsaKey(t, bits)
		label := fmt.Sprintf("RSA-%d", bits)
		accepted(t, label+" PKCS#1", x509.MarshalPKCS1PrivateKey(k), KindPrivate, label)
		accepted(t, label+" PKCS#8", pkcs8DER(t, k), KindPrivate, label)
		accepted(t, label+" SPKI", marshalPublic(&k.PublicKey), KindPublic, label)
		accepted(t, label+" PKCS#1 public", x509.MarshalPKCS1PublicKey(&k.PublicKey), KindPublic, label)
	}
	k := rsaKey(t, 2048)
	pub := x509.MarshalPKCS1PublicKey(&k.PublicKey)

	broken := x509.MarshalPKCS1PrivateKey(k)
	broken[20] ^= 1
	rejected(t, "n != p·q", broken)
	rejected(t, "SPKI without NULL parameters", spkiOf(t, oidRSA, nil, pub))
	even := new(big.Int).Add(k.N, big.NewInt(1))
	rejected(t, "even modulus", spkiOf(t, oidRSA, asn1.NullBytes, mustMarshal(t, struct{ N, E *big.Int }{even, big.NewInt(65537)})))
	rejected(t, "bare public key, unusual exponent", mustMarshal(t, struct{ N, E *big.Int }{k.N, big.NewInt(7)}))
	rejected(t, "truncated", pub[:len(pub)-1])
	// A file must be exactly one object; in a binary, data after a key is normal.
	if _, ok := derObject(append(append([]byte{}, pub...), 0)); ok {
		t.Error("file with a trailing byte accepted")
	}
}

func TestCurves(t *testing.T) {
	for oid, c := range curves {
		curveOID, _ := parseOID(oid)
		params := mustMarshal(t, curveOID)
		label := "EC " + c.name
		size := (c.bits + 7) / 8
		if checkable[c.name] {
			k := ecKey(t, nistCurve(c.name))
			accepted(t, label+" SEC1", ecSEC1(t, nistCurve(c.name)), KindPrivate, label)
			accepted(t, label+" PKCS#8", pkcs8DER(t, k), KindPrivate, label)
			accepted(t, label+" SPKI", marshalPublic(&k.PublicKey), KindPublic, label)
			accepted(t, label+" SPKI compressed", spkiOf(t, oidEC, params, elliptic.MarshalCompressed(k.Curve, k.X, k.Y)), KindPublic, label)
			off := elliptic.Marshal(k.Curve, k.X, k.Y)
			off[len(off)-1] ^= 1
			rejected(t, label+" point off the curve", spkiOf(t, oidEC, params, off))
			continue
		}
		point := append([]byte{4}, rnd(2*size)...)
		sec1 := func(d, pt []byte, withCurve bool) []byte {
			k := ecPrivateKey{Version: 1, PrivateKey: d, PublicKey: asn1.BitString{Bytes: pt, BitLength: 8 * len(pt)}}
			if withCurve {
				k.Curve = curveOID
			}
			return mustMarshal(t, k)
		}
		accepted(t, label+" SEC1", sec1(rnd(size), point, true), KindPrivate, label)
		accepted(t, label+" PKCS#8", p8Of(t, oidEC, params, sec1(rnd(size), nil, false)), KindPrivate, label)
		accepted(t, label+" SPKI", spkiOf(t, oidEC, params, point), KindPublic, label)
		accepted(t, label+" SPKI compressed", spkiOf(t, oidEC, params, append([]byte{2}, rnd(size)...)), KindPublic, label)
		accepted(t, label+" SEC1, d as long as the order", sec1(rnd(orderSize(c)), point, true), KindPrivate, label)
		rejected(t, label+" d too long", sec1(rnd(orderSize(c)+1), point, true))
		rejected(t, label+" point too short", spkiOf(t, oidEC, params, point[:len(point)-1]))
		rejected(t, label+" d all zero", sec1(make([]byte, size), point, true))
	}
	rejected(t, "unknown curve", spkiOf(t, oidEC, mustMarshal(t, asn1.ObjectIdentifier{1, 2, 3}), append([]byte{4}, rnd(64)...)))
}

func TestEdwardsAndMontgomery(t *testing.T) {
	for _, c := range []struct {
		alg  string
		oid  asn1.ObjectIdentifier
		size int
	}{{"Ed25519", oidEd25519, 32}, {"X25519", oidX25519, 32}, {"Ed448", oidEd448, 57}, {"X448", oidX448, 56}} {
		accepted(t, c.alg+" PKCS#8", p8Of(t, c.oid, nil, octets(t, rnd(c.size))), KindPrivate, c.alg)
		accepted(t, c.alg+" SPKI", spkiOf(t, c.oid, nil, rnd(c.size)), KindPublic, c.alg)
		rejected(t, c.alg+" key one byte short", p8Of(t, c.oid, nil, octets(t, rnd(c.size-1))))
		rejected(t, c.alg+" public key one byte long", spkiOf(t, c.oid, nil, rnd(c.size+1)))
		rejected(t, c.alg+" key all zero", p8Of(t, c.oid, nil, octets(t, make([]byte, c.size))))
	}
}

func TestDSAAndDH(t *testing.T) {
	var d dsa.PrivateKey
	if err := dsa.GenerateParameters(&d.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	dsa.GenerateKey(&d, rand.Reader)
	dsaParams := mustMarshal(t, struct{ P, Q, G *big.Int }{d.P, d.Q, d.G})
	openssl := func(y, x *big.Int) []byte {
		return mustMarshal(t, struct {
			Version       int
			P, Q, G, Y, X *big.Int
		}{0, d.P, d.Q, d.G, y, x})
	}
	accepted(t, "DSA OpenSSL", openssl(d.Y, d.X), KindPrivate, "DSA-1024")
	accepted(t, "DSA PKCS#8", p8Of(t, oidDSA, dsaParams, mustMarshal(t, d.X)), KindPrivate, "DSA-1024")
	accepted(t, "DSA SPKI", spkiOf(t, oidDSA, dsaParams, mustMarshal(t, d.Y)), KindPublic, "DSA-1024")
	rejected(t, "DSA y != g^x", openssl(new(big.Int).Add(d.Y, big.NewInt(1)), d.X))
	rejected(t, "DSA x >= q", p8Of(t, oidDSA, dsaParams, mustMarshal(t, d.Q)))
	rejected(t, "DSA y outside the group", spkiOf(t, oidDSA, dsaParams, mustMarshal(t, big.NewInt(3))))
	badQ := mustMarshal(t, struct{ P, Q, G *big.Int }{d.P, new(big.Int).Rsh(d.Q, 1), d.G})
	rejected(t, "DSA q of a non-standard size", p8Of(t, oidDSA, badQ, mustMarshal(t, big.NewInt(5))))

	// X9.42 DH over the DSA group: g has order q.
	x942 := mustMarshal(t, struct{ P, G, Q *big.Int }{d.P, d.G, d.Q})
	x := new(big.Int).Sub(d.Q, big.NewInt(7))
	accepted(t, "DH X9.42 PKCS#8", p8Of(t, oidDHX942, x942, mustMarshal(t, x)), KindPrivate, "DH-1024")
	accepted(t, "DH X9.42 SPKI", spkiOf(t, oidDHX942, x942, mustMarshal(t, new(big.Int).Exp(d.G, x, d.P))), KindPublic, "DH-1024")
	accepted(t, "DH X9.42 parameters", x942, KindDHParams, "DH-1024")
	wrongG := mustMarshal(t, struct{ P, G, Q *big.Int }{d.P, big.NewInt(2), d.Q})
	rejected(t, "DH X9.42 g not of order q", p8Of(t, oidDHX942, wrongG, mustMarshal(t, x)))
	rejected(t, "DH X9.42 y outside the group", spkiOf(t, oidDHX942, x942, mustMarshal(t, big.NewInt(3))))

	for _, bits := range []int{1024, 2048} {
		p, g := dhGroup(t, bits)
		params := mustMarshal(t, struct{ P, G *big.Int }{p, g})
		label := fmt.Sprintf("DH-%d", bits)
		accepted(t, label+" PKCS#3 PKCS#8", p8Of(t, oidDHPKCS3, params, mustMarshal(t, big.NewInt(123456789))), KindPrivate, label)
		accepted(t, label+" PKCS#3 SPKI", spkiOf(t, oidDHPKCS3, params, mustMarshal(t, new(big.Int).Exp(g, big.NewInt(99), p))), KindPublic, label)
		accepted(t, label+" parameters", params, KindDHParams, label)
		rejected(t, label+" x >= p", p8Of(t, oidDHPKCS3, params, mustMarshal(t, p)))
	}
	composite := new(big.Int).Mul(mustPrime(t, 512), mustPrime(t, 512))
	notPrime := mustMarshal(t, struct{ P, G *big.Int }{composite, big.NewInt(2)})
	rejected(t, "DH parameters, modulus not prime", notPrime)
	rejected(t, "DH PKCS#8, modulus not prime", p8Of(t, oidDHPKCS3, notPrime, mustMarshal(t, big.NewInt(5))))
}

func TestGOST(t *testing.T) {
	params := mustMarshal(t, struct{ Curve, Digest asn1.ObjectIdentifier }{
		asn1.ObjectIdentifier{1, 2, 643, 7, 1, 2, 1, 1, 1}, asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 2, 2}})
	for oid, g := range gost {
		o, _ := parseOID(oid)
		size := g.bits / 8
		accepted(t, oid+" PKCS#8", p8Of(t, o, params, octets(t, rnd(size))), KindPrivate, g.name)
		accepted(t, oid+" PKCS#8, bare key", p8Of(t, o, params, rnd(size)), KindPrivate, g.name)
		accepted(t, oid+" SPKI", spkiOf(t, o, params, octets(t, rnd(2*size))), KindPublic, g.name)
		rejected(t, oid+" key of the wrong size", p8Of(t, o, params, octets(t, rnd(size+8))))
		rejected(t, oid+" public key of the wrong size", spkiOf(t, o, params, octets(t, rnd(2*size-2))))
	}
}

// mlkemBoth makes a seed and an expanded ML-KEM key that hold the same encapsulation key.
func mlkemBoth(t *testing.T, k int) (seed, expanded []byte) {
	seed = rnd(64)
	var ek []byte
	switch k {
	case 3:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			t.Fatal(err)
		}
		ek = dk.EncapsulationKey().Bytes()
	case 4:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			t.Fatal(err)
		}
		ek = dk.EncapsulationKey().Bytes()
	default:
		return seed, mlkemExpanded(k)
	}
	h := sha3.Sum256(ek)
	return seed, append(append(append(rnd(384*k), ek...), h[:]...), rnd(32)...)
}

// pqSeed wraps a seed as the [0] choice of an ML-DSA or ML-KEM private key.
func pqSeed(t *testing.T, seed []byte) []byte {
	return mustMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: seed})
}

func TestMLDSAAndMLKEM(t *testing.T) {
	for i, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		oid := pqOID(oidSigPrefix, 17+i)
		hash := pqOID(oidSigPrefix, 32+i)
		s, _ := pqSizes(alg)
		accepted(t, alg+" seed", p8Of(t, oid, nil, pqSeed(t, rnd(32))), KindPrivate, alg)
		accepted(t, alg+" expanded", p8Of(t, oid, nil, octets(t, rnd(s.priv))), KindPrivate, alg)
		accepted(t, alg+" both", p8Of(t, oid, nil, mustMarshal(t, struct{ Seed, Expanded []byte }{rnd(32), rnd(s.priv)})), KindPrivate, alg)
		accepted(t, alg+" bare", p8Of(t, oid, nil, rnd(s.priv)), KindPrivate, alg)
		accepted(t, alg+" bare, with public key", p8Of(t, oid, nil, rnd(s.priv+s.pub)), KindPrivate, alg)
		accepted(t, alg+" SPKI", spkiOf(t, oid, nil, rnd(s.pub)), KindPublic, alg)
		accepted(t, "Hash"+alg+" SPKI", spkiOf(t, hash, nil, rnd(s.pub)), KindPublic, "Hash"+alg)
		rejected(t, alg+" seed one byte short", p8Of(t, oid, nil, pqSeed(t, rnd(31))))
		rejected(t, alg+" expanded one byte short", p8Of(t, oid, nil, octets(t, rnd(s.priv-1))))
		rejected(t, alg+" SPKI one byte long", spkiOf(t, oid, nil, rnd(s.pub+1)))
		rejected(t, alg+" SPKI header then zeros", spkiOf(t, oid, nil, make([]byte, s.pub)))
	}
	for i, alg := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		oid := pqOID(oidKEMPrefix, 1+i)
		s, _ := pqSizes(alg)
		exp := mlkemExpanded(2 + i)
		accepted(t, alg+" seed", p8Of(t, oid, nil, pqSeed(t, rnd(64))), KindPrivate, alg)
		accepted(t, alg+" expanded", p8Of(t, oid, nil, octets(t, exp)), KindPrivate, alg)
		seed, both := mlkemBoth(t, 2+i)
		accepted(t, alg+" both", p8Of(t, oid, nil, mustMarshal(t, struct{ Seed, Expanded []byte }{seed, both})), KindPrivate, alg)
		if alg != "ML-KEM-512" { // the standard library can't expand a 512 seed
			rejected(t, alg+" both, seed and expanded key differ", p8Of(t, oid, nil, mustMarshal(t, struct{ Seed, Expanded []byte }{rnd(64), exp})))
		}
		accepted(t, alg+" SPKI", spkiOf(t, oid, nil, rnd(s.pub)), KindPublic, alg)
		bad := append([]byte{}, exp...)
		bad[len(bad)-40] ^= 1
		rejected(t, alg+" expanded, hash doesn't match", p8Of(t, oid, nil, octets(t, bad)))
		rejected(t, alg+" seed one byte short", p8Of(t, oid, nil, pqSeed(t, rnd(63))))
		rejected(t, alg+" SPKI one byte short", spkiOf(t, oid, nil, rnd(s.pub-1)))
	}
}

func TestSLHDSA(t *testing.T) {
	for i, set := range slhDSA {
		for _, form := range []struct {
			prefix string
			arc    int
		}{{"SLH-DSA-", 20 + i}, {"HashSLH-DSA-", 35 + i}} {
			alg := form.prefix + set
			oid := pqOID(oidSigPrefix, form.arc)
			s, _ := pqSizes(alg)
			accepted(t, alg, p8Of(t, oid, nil, octets(t, rnd(s.priv))), KindPrivate, alg)
			accepted(t, alg+" bare", p8Of(t, oid, nil, rnd(s.priv)), KindPrivate, alg)
			accepted(t, alg+" SPKI", spkiOf(t, oid, nil, rnd(s.pub)), KindPublic, alg)
			rejected(t, alg+" one byte short", p8Of(t, oid, nil, octets(t, rnd(s.priv-1))))
			rejected(t, alg+" SPKI one byte long", spkiOf(t, oid, nil, rnd(s.pub+1)))
		}
	}
}

func TestCompositeAndStateful(t *testing.T) {
	for arc, alg := range compositeMLDSA {
		oid := pqOID(oidPKIXAlgs, arc)
		base, _ := compositeBase(alg)
		accepted(t, alg+" SPKI", spkiOf(t, oid, nil, rnd(base.pub+65)), KindPublic, alg)
		accepted(t, alg+" PKCS#8", p8Of(t, oid, nil, rnd(32+121)), KindPrivate, alg)
		rejected(t, alg+" SPKI with no classical key", spkiOf(t, oid, nil, rnd(base.pub)))
	}
	lmsHeader := []byte{0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 4}
	accepted(t, "LMS n=32", spkiOf(t, oidLMS, nil, append(lmsHeader, rnd(48)...)), KindPublic, "LMS")
	accepted(t, "LMS n=24", spkiOf(t, oidLMS, nil, append(lmsHeader, rnd(40)...)), KindPublic, "LMS")
	rejected(t, "LMS wrong size", spkiOf(t, oidLMS, nil, append(lmsHeader, rnd(44)...)))
	for _, n := range []int{24, 32, 64} {
		for _, c := range []struct {
			alg string
			oid asn1.ObjectIdentifier
		}{{"XMSS", oidXMSS}, {"XMSS^MT", oidXMSSMT}} {
			accepted(t, fmt.Sprintf("%s n=%d", c.alg, n), spkiOf(t, c.oid, nil, append([]byte{0, 0, 0, 1}, rnd(2*n)...)), KindPublic, c.alg)
		}
	}
	rejected(t, "XMSS wrong size", spkiOf(t, oidXMSS, nil, append([]byte{0, 0, 0, 1}, rnd(50)...)))
}

func TestPreStandard(t *testing.T) {
	for _, p := range preStandard {
		oid, _ := parseOID(p.arc)
		accepted(t, p.name+" SPKI", spkiOf(t, oid, nil, rnd(897)), KindPublic, p.name)
		accepted(t, p.name+" PKCS#8", p8Of(t, oid, nil, octets(t, rnd(1281))), KindPrivate, p.name)
		rejected(t, p.name+" SPKI header then zeros", spkiOf(t, oid, nil, make([]byte, 897)))
	}
}

// Key material with no maths behind it has to look random.
func TestLooksRandom(t *testing.T) {
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"random", rnd(1952), true},
		{"empty", nil, false},
		{"zeros", make([]byte, 64), false},
		{"run of six", append(append(rnd(20), 7, 7, 7, 7, 7, 7), rnd(20)...), false},
		{"run of five", append(append([]byte{1, 2, 3}, 7, 7, 7, 7, 7), 9, 8), true},
		{"text", []byte("-----BEGIN nothing in particular here"), false},
		{"many zeros", append(make([]byte, 10), rnd(54)...), false},
	} {
		if got := looksRandom(c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestEncryptedAndCertShapes(t *testing.T) {
	encrypted := func(oid asn1.ObjectIdentifier, n int) []byte {
		return mustMarshal(t, struct {
			Algo pkix.AlgorithmIdentifier
			Data []byte
		}{pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: asn1.NullBytes}}, rnd(n)})
	}
	accepted(t, "PBES2", encrypted(oidPBES2, 1216), KindPrivate, "unknown (encrypted)")
	accepted(t, "PKCS#12 PBE", encrypted(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}, 640), KindPrivate, "unknown (encrypted)")
	rejected(t, "not a PBE scheme", encrypted(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, 640))
	rejected(t, "not whole blocks", encrypted(oidPBES2, 1001))

	k := ecKey(t, elliptic.P256())
	cert, _ := certDER(t, "device", &k.PublicKey, rsaKey(t, 2048), nil, false, x509.SHA256WithRSA)
	accepted(t, "certificate", cert, KindCert, "EC P-256")
	var c rawCert
	asn1.Unmarshal(cert, &c)
	items := seqItems(t, c.TBS.Raw)
	for i, it := range items {
		if bytes.Equal(it.FullBytes, c.TBS.Validity.FullBytes) {
			items[i] = asn1.RawValue{FullBytes: mustMarshal(t, struct{ A, B int }{1, 2})}
		}
	}
	noValidity := mustMarshal(t, struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: marshalSeq(t, items)}, c.SigAlg, c.Sig})
	rejected(t, "certificate without a validity", noValidity)

	csr := mustCSR(t, k)
	accepted(t, "certificate request", csr, KindCSR, "EC P-256")
	bad := append([]byte{}, csr...)
	at := bytes.Index(bad, []byte{0x02, 0x01, 0x00})
	bad[at+2] = 1
	rejected(t, "certificate request, version 1", bad)
}

// OpenSSL 3.0 names an SM2 key by the curve OID; others use id-ecPublicKey. Same key, same row.
func TestSM2(t *testing.T) {
	d, pt := rnd(32), append([]byte{4}, rnd(64)...)
	curve := mustMarshal(t, oidSM2)
	sec1 := mustMarshal(t, ecPrivateKey{Version: 1, PrivateKey: d, PublicKey: asn1.BitString{Bytes: pt, BitLength: 8 * len(pt)}})
	accepted(t, "SM2 PKCS#8, OpenSSL 3.0", p8Of(t, oidSM2, curve, sec1), KindPrivate, "EC SM2")
	accepted(t, "SM2 SPKI, OpenSSL 3.0", spkiOf(t, oidSM2, curve, pt), KindPublic, "EC SM2")
	accepted(t, "SM2 SPKI, id-ecPublicKey", spkiOf(t, oidEC, curve, pt), KindPublic, "EC SM2")
	a, _ := derObject(p8Of(t, oidSM2, curve, sec1))
	b, _ := derObject(spkiOf(t, oidEC, curve, pt))
	if ida, _ := a.id(); ida != func() string { id, _ := b.id(); return id }() {
		t.Error("SM2 private and public keys have different ids")
	}
}
