package crypto

// Keys, certificates, certificate requests and DH parameters found by their DER structure
// alone. Inside a binary nothing marks where an object starts, and a standalone .der file has no
// label, every candidate has to prove what it is. Where Go can do the maths, the maths has to
// hold: RSA n = p·q, an EC point is d·G or lies on its curve, DSA and X9.42 DH values sit in the
// group g generates, a PKCS #3 DH modulus is prime, an ML-KEM key's embedded hash matches.
// Where it can't (post-quantum signatures, curves Go doesn't implement), the algorithm OID must
// be one Trowl knows and every length must be one that algorithm's encoding allows. Random bytes
// get past neither: the OID alone is 5 to 11 exact bytes, inside lengths that must all agree.

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // only to read DSA keys that ship in images
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"time"
)

// derHeader reads a DER tag and length: the content's length and the header's own size.
func derHeader(b []byte) (n, h int, ok bool) {
	if len(b) < 2 {
		return 0, 0, false
	}
	switch l := b[1]; {
	case l < 0x80:
		return int(l), 2, true
	case l == 0x81 && len(b) > 2:
		return int(b[2]), 3, true
	case l == 0x82 && len(b) > 3:
		return int(b[2])<<8 | int(b[3]), 4, true
	case l == 0x83 && len(b) > 4:
		return int(b[2])<<16 | int(b[3])<<8 | int(b[4]), 5, true
	}
	return 0, 0, false
}

// unmarshalAll parses der into v and fails unless it is exactly one element.
func unmarshalAll(der []byte, v any) bool {
	rest, err := asn1.Unmarshal(der, v)
	return err == nil && len(rest) == 0
}

// derObject reads der, which must be exactly one DER SEQUENCE, as whatever key-shaped object it
// is. The first bytes inside say which kinds are worth trying.
func derObject(der []byte) (keyInfo, bool) {
	n, h, ok := derHeader(der)
	if !ok || der[0] != 0x30 || h+n != len(der) || n < 3 {
		return keyInfo{}, false
	}
	in := der[h:]
	switch {
	case in[0] == 0x02 && in[1] == 0x01 && in[2] <= 1: // a version number: a private key
		return privateDER(der)
	case in[0] == 0x02: // a run of big integers: DH parameters or a PKCS #1 RSA public key
		if k, ok := dhParamsDER(der); ok {
			return k, true
		}
		return rsaPublicDER(der)
	case in[0] == 0x30:
		_, h2, ok := derHeader(in)
		if !ok || h2 >= len(in) {
			return keyInfo{}, false
		}
		switch in[h2] {
		case 0x06: // an AlgorithmIdentifier first: a public key, or an encrypted private key
			if k, ok := checkSPKI(KindPublic, der); ok {
				return k, true
			}
			return encryptedPKCS8(der)
		case 0xa0, 0x02: // a TBSCertificate or a CertificationRequestInfo
			if k, ok := checkCert(der); ok {
				return k, true
			}
			return checkCSR(der)
		}
	}
	return keyInfo{}, false
}

// privateDER reads a DER private key in any of its formats and checks it is consistent.
func privateDER(der []byte) (keyInfo, bool) {
	if priv, err := x509.ParsePKCS1PrivateKey(der); err == nil { // validates n = p·q
		return fromPrivate(priv)
	}
	if validDSA(der) { // OpenSSL's own DSA format, with y = g^x mod p
		return opensslDSA(der), true
	}
	var ec ecPrivateKey
	if unmarshalAll(der, &ec) && ec.Version == 1 {
		return sec1OK(der, nil)
	}
	var p oneAsymmetricKey
	if !unmarshalAll(der, &p) || p.Version > 1 {
		return keyInfo{}, false
	}
	return pkcs8OK(der, p)
}

// oneAsymmetricKey is PKCS #8 as RFC 5958 extends it: version 1 may carry the public key.
type oneAsymmetricKey struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attrs      asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

// sec1OK checks a SEC 1 EC private key. On the NIST curves the stored point must be d·G; on
// the rest, d and the point must have the sizes the curve gives them.
func sec1OK(sec1 []byte, curveOID asn1.ObjectIdentifier) (keyInfo, bool) {
	var ec ecPrivateKey
	if !unmarshalAll(sec1, &ec) || ec.Version != 1 {
		return keyInfo{}, false
	}
	if len(ec.Curve) > 0 {
		curveOID = ec.Curve
	}
	c, ok := curves[curveOID.String()]
	if !ok {
		return keyInfo{}, false
	}
	if checkable[c.name] { // the PKCS #8 path checks these itself: here the curve is always in sec1
		priv, err := x509.ParseECPrivateKey(sec1)
		if err != nil || !publicMatches(sec1, priv) {
			return keyInfo{}, false
		}
		return fromPrivate(priv)
	}
	size := (c.bits + 7) / 8
	if len(ec.PrivateKey) < size-1 || len(ec.PrivateKey) > orderSize(c) || !looksRandom(ec.PrivateKey) {
		return keyInfo{}, false
	}
	if pt := ec.PublicKey.Bytes; len(pt) > 0 && !(pointSize(pt, size) && looksRandom(pt[1:])) {
		return keyInfo{}, false
	}
	return parseSEC1(sec1, curveOID), true
}

// SEC 2 curves whose order is a bit longer than the field: d takes one more byte than a coordinate.
var longOrder = map[string]bool{"secp160k1": true, "secp160r1": true, "secp160r2": true, "secp224k1": true}

// orderSize is the most bytes a private key on the curve takes.
func orderSize(c curve) int {
	if longOrder[c.name] {
		return (c.bits+7)/8 + 1
	}
	return (c.bits + 7) / 8
}

// pointSize says whether an encoded EC point has the length its curve gives it.
func pointSize(pt []byte, size int) bool {
	switch pt[0] {
	case 4:
		return len(pt) == 2*size+1
	case 2, 3:
		return len(pt) == size+1
	}
	return false
}

// randomOctets says whether b is an OCTET STRING of n bytes that look like key material.
func randomOctets(b []byte, n int) bool {
	var s []byte
	return unmarshalAll(b, &s) && len(s) == n && looksRandom(s)
}

// pkcs8OK checks an unencrypted PKCS #8 key by its algorithm.
func pkcs8OK(der []byte, p oneAsymmetricKey) (keyInfo, bool) {
	oid, inner := p.Algo.Algorithm, p.PrivateKey
	switch {
	case oid.Equal(oidRSA), oid.Equal(oidRSAPSS):
		priv, err := x509.ParsePKCS1PrivateKey(inner)
		if err != nil {
			return keyInfo{}, false
		}
		return fromPrivate(priv)
	case oid.Equal(oidEC), oid.Equal(oidSM2):
		var named asn1.ObjectIdentifier
		if !unmarshalAll(p.Algo.Parameters.FullBytes, &named) {
			return keyInfo{}, false
		}
		if c := curves[named.String()]; checkable[c.name] {
			priv, err := x509.ParsePKCS8PrivateKey(der)
			ec, isEC := priv.(*ecdsa.PrivateKey)
			if err != nil || !isEC || !publicMatches(inner, ec) {
				return keyInfo{}, false
			}
			return fromPrivate(priv)
		}
		k, ok := sec1OK(inner, named)
		k.raw = der
		return k, ok
	case oid.Equal(oidEd25519), oid.Equal(oidX25519):
		// Any 32 bytes are a valid key; the fixed wrapper around random ones is what makes it
		// certain.
		priv, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil || !randomOctets(inner, 32) {
			return keyInfo{}, false
		}
		return fromPrivate(priv)
	case oid.Equal(oidEd448):
		return parsePKCS8(der), randomOctets(inner, 57)
	case oid.Equal(oidX448):
		return parsePKCS8(der), randomOctets(inner, 56)
	case oid.Equal(oidDSA):
		var params struct{ P, Q, G *big.Int }
		var x *big.Int
		if !unmarshalAll(p.Algo.Parameters.FullBytes, &params) || !unmarshalAll(inner, &x) ||
			!dsaGroup(params.P, params.Q, params.G) || !inRange(x, params.Q) {
			return keyInfo{}, false
		}
		return parsePKCS8(der), true
	case oid.Equal(oidDHX942), oid.Equal(oidDHPKCS3):
		pr, q, ok := checkDHGroup(oid, p.Algo.Parameters.FullBytes)
		if q != nil { // an X9.42 private key lies below the group order
			pr = q
		}
		var x *big.Int
		if !ok || !unmarshalAll(inner, &x) || !inRange(x, pr) {
			return keyInfo{}, false
		}
		return parsePKCS8(der), true
	}
	if g, ok := gost[oid.String()]; ok {
		// Some encoders leave the key bare rather than in an OCTET STRING.
		return parsePKCS8(der), randomOctets(inner, g.bits/8) || len(inner) == g.bits/8 && looksRandom(inner)
	}
	if pq := pqAlg(oid); pq != "" {
		seed, expanded, ok := pqKeyParts(pq, inner)
		if ok {
			_, ok = pqPublic(pq, seed, expanded) // an ML-KEM key's own hash has to match
		}
		return parsePKCS8(der), ok
	}
	return keyInfo{}, false
}

// modulus says whether p is a modulus worth exponentiating with: odd, positive, a real key size.
// Anything else could make big.Int.Exp return nil or run without end.
func modulus(p *big.Int) bool {
	return p != nil && p.Sign() > 0 && p.Bit(0) == 1 && p.BitLen() >= 512 && p.BitLen() <= 16384
}

// No standard DH group is longer than 8192 bits (RFC 3526, RFC 7919). Capping p keeps the
// primality test and the exponentiations on a crafted group short.
const maxDHBits = 8192

// inRange says whether 0 < x < n.
func inRange(x, n *big.Int) bool { return x != nil && n != nil && x.Sign() > 0 && x.Cmp(n) < 0 }

// dsaOrder says whether q is a DSA group order of a FIPS 186 size: 160, 224 or 256 bits.
func dsaOrder(q *big.Int) bool {
	if q == nil || q.Sign() <= 0 {
		return false
	}
	n := q.BitLen()
	return n == 160 || n == 224 || n == 256
}

// dsaGroup checks DSA domain parameters: q is a FIPS 186 size and g generates the order-q group.
func dsaGroup(p, q, g *big.Int) bool {
	if !modulus(p) || !dsaOrder(q) || g == nil {
		return false
	}
	return g.Cmp(big.NewInt(1)) > 0 && g.Cmp(p) < 0 && new(big.Int).Exp(g, q, p).Cmp(big.NewInt(1)) == 0
}

// dhOrder says whether q is a plausible X9.42 group order for p. RFC 5114 groups have a 160 to
// 256-bit q. Safe-prime groups (RFC 3526, RFC 7919) have q = (p-1)/2. Nothing else is accepted.
// Either way the exponentiation with q stays short.
func dhOrder(p, q *big.Int) bool {
	if q == nil || q.Sign() <= 0 || q.Cmp(p) >= 0 {
		return false
	}
	if n := q.BitLen(); n >= 160 && n <= 256 {
		return true
	}
	return new(big.Int).Rsh(p, 1).Cmp(q) == 0 // p is odd: (p-1)/2 is p>>1
}

// checkDHGroup reads and checks DH domain parameters: X9.42 (p, g, q, ...) where g must generate the
// order-q group, or PKCS #3 (p, g, l) where p must be prime. p is at most maxDHBits.
func checkDHGroup(oid asn1.ObjectIdentifier, params []byte) (p, q *big.Int, ok bool) {
	ints := derInts(params)
	if len(ints) < 2 {
		return nil, nil, false
	}
	p, g := ints[0], ints[1]
	if !modulus(p) || p.BitLen() > maxDHBits || g.Cmp(big.NewInt(1)) <= 0 || g.Cmp(p) >= 0 {
		return nil, nil, false
	}
	if oid.Equal(oidDHX942) {
		if len(ints) < 3 || !dhOrder(p, ints[2]) || new(big.Int).Exp(g, ints[2], p).Cmp(big.NewInt(1)) != 0 {
			return nil, nil, false
		}
		return p, ints[2], true
	}
	return p, nil, p.ProbablyPrime(1)
}

// derInts reads the leading INTEGERs of a SEQUENCE that is all of der. Anything after them (the
// X9.42 validation parameters) is allowed, but nothing after the SEQUENCE.
func derInts(der []byte) []*big.Int {
	var seq asn1.RawValue
	if !unmarshalAll(der, &seq) || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil
	}
	var out []*big.Int
	rest := seq.Bytes
	for len(rest) > 0 && rest[0] == 0x02 {
		var n *big.Int
		var err error
		if rest, err = asn1.Unmarshal(rest, &n); err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// pqSize is how long a post-quantum key is in bytes: the public key, the expanded private key,
// and the seed it can be expanded from (0 when the scheme has none).
type pqSize struct{ pub, priv, seed int }

// pqSizes gives the sizes FIPS 203, 204 and 205 fix for each parameter set. The pre-hash forms
// use the same keys as the pure ones.
func pqSizes(alg string) (pqSize, bool) {
	alg = strings.TrimPrefix(alg, "Hash")
	switch alg {
	case "ML-DSA-44":
		return pqSize{1312, 2560, 32}, true
	case "ML-DSA-65":
		return pqSize{1952, 4032, 32}, true
	case "ML-DSA-87":
		return pqSize{2592, 4896, 32}, true
	case "ML-KEM-512":
		return pqSize{800, 1632, 64}, true
	case "ML-KEM-768":
		return pqSize{1184, 2400, 64}, true
	case "ML-KEM-1024":
		return pqSize{1568, 3168, 64}, true
	}
	if strings.HasPrefix(alg, "SLH-DSA-") {
		// The security level n is the parameter set's number in bytes: keys are 2n and 4n.
		for level, n := range map[string]int{"-128": 16, "-192": 24, "-256": 32} {
			if strings.Contains(alg, level) {
				return pqSize{2 * n, 4 * n, 0}, true
			}
		}
	}
	return pqSize{}, false
}

// compositeBase is the ML-DSA half of a composite, whose key comes first in the composite's.
func compositeBase(alg string) (pqSize, bool) {
	base, _, ok := strings.Cut(alg, "+")
	if !ok {
		return pqSize{}, false
	}
	return pqSizes(base)
}

// pqKeyParts reads a post-quantum private key's seed and expanded forms; either may be nil.
// ML-DSA and ML-KEM keys are a CHOICE of the seed ([0]), the expanded key, or both in a
// SEQUENCE; older encoders put the expanded key in bare, sometimes with the public key after it.
// An SLH-DSA key is its 4n bytes. Schemes without fixed sizes only need to be non-empty.
func pqKeyParts(alg string, inner []byte) (seed, expanded []byte, ok bool) {
	s, sized := pqSizes(alg)
	if !sized {
		if c, ok := compositeBase(alg); ok {
			return nil, nil, len(inner) > c.seed && looksRandom(inner[:c.seed]) // the ML-DSA seed, then the classical key
		}
		return nil, nil, looksRandom(inner)
	}
	if len(inner) > 1 {
		var both struct{ Seed, Expanded []byte }
		var octets []byte
		switch n, h, hok := derHeader(inner); {
		case !hok || h+n != len(inner):
		case inner[0] == 0x80 && s.seed > 0 && n == s.seed:
			return inner[h:], nil, looksRandom(inner[h:])
		case inner[0] == 0x04 && unmarshalAll(inner, &octets) && len(octets) == s.priv:
			return nil, octets, looksRandom(octets)
		case inner[0] == 0x30 && s.seed > 0 && unmarshalAll(inner, &both) && len(both.Seed) == s.seed && len(both.Expanded) == s.priv:
			return both.Seed, both.Expanded, looksRandom(both.Seed) && looksRandom(both.Expanded)
		}
	}
	if len(inner) == s.priv || len(inner) == s.priv+s.pub {
		return nil, inner[:s.priv], looksRandom(inner[:s.priv])
	}
	return nil, nil, false
}

// pqPublic works out a post-quantum public key from its private key where that's possible: an
// ML-KEM decapsulation key holds its encapsulation key and that key's SHA3-256, and ML-KEM-768
// and -1024 seeds expand with the standard library; an SLH-DSA key ends with its public key.
// ok is false when the private key contradicts itself: a bad hash, or a seed and an expanded key
// that don't match.
func pqPublic(alg string, seed, expanded []byte) (pub []byte, ok bool) {
	if strings.HasPrefix(alg, "ML-KEM-") && len(expanded) > 0 {
		k := map[string]int{"ML-KEM-512": 2, "ML-KEM-768": 3, "ML-KEM-1024": 4}[alg]
		ek := expanded[384*k : 768*k+32]
		if h := sha3.Sum256(ek); !bytes.Equal(h[:], expanded[768*k+32:768*k+64]) {
			return nil, false
		}
		pub = ek
	}
	var fromSeed []byte
	switch {
	case alg == "ML-KEM-768" && seed != nil:
		if dk, err := mlkem.NewDecapsulationKey768(seed); err == nil {
			fromSeed = dk.EncapsulationKey().Bytes()
		}
	case alg == "ML-KEM-1024" && seed != nil:
		if dk, err := mlkem.NewDecapsulationKey1024(seed); err == nil {
			fromSeed = dk.EncapsulationKey().Bytes()
		}
	case strings.Contains(alg, "SLH-DSA-") && len(expanded) > 0:
		pub = expanded[len(expanded)/2:]
	}
	if fromSeed != nil {
		// A key with both forms has to be one key twice.
		if pub != nil && !bytes.Equal(pub, fromSeed) {
			return nil, false
		}
		pub = fromSeed
	}
	return pub, true
}

// pqPublicOK checks a post-quantum public key's length: fixed by FIPS 203, 204 and 205, longer
// than its ML-DSA half for a composite, RFC 8554's HSS layout for LMS and RFC 8391's for XMSS.
func pqPublicOK(alg string, pub []byte) bool {
	if s, ok := pqSizes(alg); ok {
		return len(pub) == s.pub && looksRandom(pub)
	}
	if c, ok := compositeBase(alg); ok {
		return len(pub) > c.pub && looksRandom(pub[:c.pub])
	}
	switch alg {
	case "LMS": // levels, LMS type, OTS type (12), then I (16) and T[1] (n = 24 or 32)
		return (len(pub) == 52 || len(pub) == 60) && looksRandom(pub[12:])
	case "XMSS", "XMSS^MT": // OID (4), then the root and seed (n = 24, 32 or 64 each)
		return (len(pub) == 52 || len(pub) == 68 || len(pub) == 132) && looksRandom(pub[4:])
	}
	return looksRandom(pub) // a pre-standard scheme, named by its OID alone
}

// looksRandom says whether key material could be what it claims. With no maths to check, a key
// is the output of a hash or a sampler, it has no long runs, few zero bytes, and isn't text.
// That is what tells a real key from an encoder's header template followed by whatever data
// the linker put next: OpenSSL keeps the SPKI and PKCS #8 headers for ML-DSA and ML-KEM as
// tables, and the bytes after one can fill out the right length.
func looksRandom(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	zeros, run, ascii := 0, 1, true
	for i, c := range b {
		if c == 0 {
			zeros++
		}
		if c >= 0x80 {
			ascii = false
		}
		if i > 0 && c == b[i-1] {
			if run++; run >= 6 {
				return false
			}
		} else {
			run = 1
		}
	}
	return zeros <= len(b)/16+2 && !(ascii && len(b) >= 24)
}

// checkSPKI checks a DER SubjectPublicKeyInfo and reads it.
func checkSPKI(kind string, der []byte) (keyInfo, bool) {
	var s spkiASN
	if !unmarshalAll(der, &s) || s.PublicKey.BitLength%8 != 0 || !publicOK(der, s) {
		return keyInfo{}, false
	}
	return fromSPKI(kind, der)
}

var one = big.NewInt(1)

// publicOK checks that an SPKI's key fits its algorithm.
func publicOK(der []byte, s spkiASN) bool {
	oid, params, pub := s.Algorithm.Algorithm, s.Algorithm.Parameters.FullBytes, s.PublicKey.Bytes
	switch {
	case oid.Equal(oidRSA), oid.Equal(oidRSAPSS):
		var k struct{ N, E *big.Int }
		return unmarshalAll(pub, &k) && rsaShape(k.N, k.E) && (!oid.Equal(oidRSA) || bytes.Equal(params, asn1.NullBytes))
	case oid.Equal(oidDSA):
		var p struct{ P, Q, G *big.Int }
		var y *big.Int
		return unmarshalAll(params, &p) && unmarshalAll(pub, &y) && dsaGroup(p.P, p.Q, p.G) &&
			y.Cmp(one) > 0 && y.Cmp(p.P) < 0 && new(big.Int).Exp(y, p.Q, p.P).Cmp(one) == 0
	case oid.Equal(oidEC), oid.Equal(oidSM2):
		var named asn1.ObjectIdentifier
		if !unmarshalAll(params, &named) || len(pub) == 0 {
			return false
		}
		c, ok := curves[named.String()]
		if !ok {
			return false
		}
		if checkable[c.name] { // the point has to lie on the curve
			if pub[0] == 2 || pub[0] == 3 {
				x, _ := elliptic.UnmarshalCompressed(nistCurve(c.name), pub)
				return x != nil
			}
			_, err := x509.ParsePKIXPublicKey(der)
			return err == nil
		}
		return pointSize(pub, (c.bits+7)/8) && looksRandom(pub[1:])
	case oid.Equal(oidEd25519), oid.Equal(oidX25519):
		return len(params) == 0 && len(pub) == 32 && looksRandom(pub)
	case oid.Equal(oidEd448):
		return len(params) == 0 && len(pub) == 57 && looksRandom(pub)
	case oid.Equal(oidX448):
		return len(params) == 0 && len(pub) == 56 && looksRandom(pub)
	case oid.Equal(oidDHX942), oid.Equal(oidDHPKCS3):
		p, q, ok := checkDHGroup(oid, params)
		var y *big.Int
		return ok && unmarshalAll(pub, &y) && y.Cmp(one) > 0 && y.Cmp(p) < 0 &&
			(q == nil || new(big.Int).Exp(y, q, p).Cmp(one) == 0)
	}
	if g, ok := gost[oid.String()]; ok {
		var xy []byte
		return unmarshalAll(pub, &xy) && len(xy) == g.bits/4 && looksRandom(xy) // x and y
	}
	if pq := pqAlg(oid); pq != "" {
		return pqPublicOK(pq, pub)
	}
	return false
}

func nistCurve(name string) elliptic.Curve {
	switch name {
	case "P-224":
		return elliptic.P224()
	case "P-256":
		return elliptic.P256()
	case "P-384":
		return elliptic.P384()
	}
	return elliptic.P521()
}

// rsaShape says whether n and e look like an RSA key: an odd modulus of a real key size and an
// odd public exponent of at most 64 bits.
func rsaShape(n, e *big.Int) bool {
	return n != nil && e != nil && n.Bit(0) == 1 && n.BitLen() >= 512 && n.BitLen() <= 16384 &&
		e.Bit(0) == 1 && e.Cmp(one) > 0 && e.BitLen() <= 64
}

// rsaPublicDER reads a bare PKCS #1 RSA public key (n, e). With no OID to anchor it, it has to
// look like a generated key: a modulus of a standard size and one of the usual exponents.
func rsaPublicDER(der []byte) (keyInfo, bool) {
	var k struct{ N, E *big.Int }
	if !unmarshalAll(der, &k) || !rsaShape(k.N, k.E) || k.N.BitLen() < 1024 || k.N.BitLen()%128 != 0 {
		return keyInfo{}, false
	}
	if e := k.E.Int64(); !k.E.IsInt64() || (e != 3 && e != 17 && e != 65537) {
		return keyInfo{}, false
	}
	return fromSPKI(KindPublic, marshalPublic(&rsa.PublicKey{N: k.N, E: int(k.E.Int64())}))
}

// dhParamsDER reads bare DH parameters. PKCS #3 and X9.42 carry no OID, the modulus must be
// prime, or for X9.42 (with a q) g must generate the order-q group.
func dhParamsDER(der []byte) (keyInfo, bool) {
	ints := derInts(der)
	oid := oidDHPKCS3
	if len(ints) >= 3 && ints[2].Sign() > 0 && ints[2].BitLen() >= 160 && ints[2].Cmp(ints[0]) < 0 {
		oid = oidDHX942
	}
	if _, _, ok := checkDHGroup(oid, der); !ok {
		return keyInfo{}, false
	}
	return fromDHParams(der)
}

// checkCert checks a DER certificate: every TBSCertificate field present, validity times that
// parse, and a public key that fits its algorithm.
func checkCert(der []byte) (keyInfo, bool) {
	var c rawCert
	if !unmarshalAll(der, &c) || len(c.Sig.Bytes) == 0 {
		return keyInfo{}, false
	}
	var v struct{ NotBefore, NotAfter time.Time }
	if !unmarshalAll(c.TBS.Validity.FullBytes, &v) {
		return keyInfo{}, false
	}
	if _, ok := checkSPKI(KindCert, c.TBS.SPKI.FullBytes); !ok {
		return keyInfo{}, false
	}
	return parseCert(der)
}

// checkCSR checks a DER PKCS #10 certificate request.
func checkCSR(der []byte) (keyInfo, bool) {
	var csr csrASN
	if !unmarshalAll(der, &csr) || csr.Info.Version != 0 || len(csr.Sig.Bytes) == 0 {
		return keyInfo{}, false
	}
	if _, ok := checkSPKI(KindCSR, csr.Info.SPKI.FullBytes); !ok {
		return keyInfo{}, false
	}
	return fromCSR(der)
}

// Password-based encryption schemes a PKCS #8 EncryptedPrivateKeyInfo can use: PKCS #5 v1 and
// v2 (PBES2), and PKCS #12's own.
var pbeArcs = []asn1.ObjectIdentifier{{1, 2, 840, 113549, 1, 5}, {1, 2, 840, 113549, 1, 12, 1}}

// encryptedPKCS8 reads an EncryptedPrivateKeyInfo. Only the scheme is in the clear, the key's
// algorithm stays unknown.
func encryptedPKCS8(der []byte) (keyInfo, bool) {
	var e struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}
	if !unmarshalAll(der, &e) || len(e.Data) < 32 || len(e.Data)%8 != 0 {
		return keyInfo{}, false
	}
	for _, arc := range pbeArcs {
		if len(e.Algo.Algorithm) == len(arc)+1 && hasPrefix(e.Algo.Algorithm, arc) {
			return keyInfo{kind: KindPrivate, alg: "unknown (encrypted)", encrypted: true, raw: der}, true
		}
	}
	return keyInfo{}, false
}

// opensslDSAKey is OpenSSL's own DSA private key format.
type opensslDSAKey struct {
	Version       int
	P, Q, G, Y, X *big.Int
}

// opensslDSA reads OpenSSL's own DSA private key format: version, p, q, g, y, x.
func opensslDSA(der []byte) keyInfo {
	var k opensslDSAKey
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return keyInfo{kind: KindPrivate, alg: "DSA", raw: der}
	}
	spki := marshalPublic(&dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y})
	return keyInfo{kind: KindPrivate, alg: "DSA", bits: k.P.BitLen(), spki: spki, raw: der}
}

// DescribeDER grades a standalone file that is one DER private key, for the secrets finding.
func DescribeDER(data []byte) (info Info, encrypted, ok bool) {
	k, ok := derObject(data)
	if !ok || k.kind != KindPrivate {
		return Info{}, false, false
	}
	return infoOf(k), k.encrypted, true
}
