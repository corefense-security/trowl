package crypto

import (
	"encoding/asn1"
	"fmt"
	"strings"
	"sync"
)

// Public key algorithm OIDs. The post-quantum ones come from NIST's CSOR registry, LMS from
// RFC 8708 and XMSS from RFC 9802.
var (
	oidRSA       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidDSA       = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidEC        = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSM2       = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 301} // OpenSSL 3.0 names SM2 keys by their curve
	oidX25519    = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448      = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd25519   = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448     = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidLMS       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}
	oidXMSS      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 34}
	oidXMSSMT    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 35}
	oidSigPrefix = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3} // ML-DSA and SLH-DSA live under here
	oidKEMPrefix = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4}
	oidDHX942    = asn1.ObjectIdentifier{1, 2, 840, 10046, 2, 1}     // dhpublicnumber, X9.42 domain parameters
	oidDHPKCS3   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 3, 1} // dhKeyAgreement, PKCS #3 parameters
)

// Composite ML-DSA, each ML-DSA paired with a classical signature, from the IANA early
// allocation of 2025-10-20 (draft-ietf-lamps-pq-composite-sigs). The arc is id-pkix 6.
var compositeMLDSA = map[int]string{
	37: "ML-DSA-44+RSA-2048-PSS", 38: "ML-DSA-44+RSA-2048-PKCS15", 39: "ML-DSA-44+Ed25519", 40: "ML-DSA-44+ECDSA-P-256",
	41: "ML-DSA-65+RSA-3072-PSS", 42: "ML-DSA-65+RSA-3072-PKCS15", 43: "ML-DSA-65+RSA-4096-PSS", 44: "ML-DSA-65+RSA-4096-PKCS15",
	45: "ML-DSA-65+ECDSA-P-256", 46: "ML-DSA-65+ECDSA-P-384", 47: "ML-DSA-65+ECDSA-brainpoolP256r1", 48: "ML-DSA-65+Ed25519",
	49: "ML-DSA-87+ECDSA-P-384", 50: "ML-DSA-87+ECDSA-brainpoolP384r1", 51: "ML-DSA-87+Ed448", 52: "ML-DSA-87+RSA-3072-PSS",
	53: "ML-DSA-87+RSA-4096-PSS", 54: "ML-DSA-87+ECDSA-P-521",
}

var oidPKIXAlgs = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6}

// Pre-standard post-quantum schemes as oqs-provider encodes them (its ALGORITHMS.md). Each
// arc belongs to one scheme, a prefix names it. These OIDs may still change upstream.
var preStandard = []struct {
	arc  string
	name string
}{
	{"1.3.9999.3.11", "Falcon-512"}, {"1.3.9999.3.14", "Falcon-1024"},
	{"1.3.9999.3.16", "Falcon-padded-512"}, {"1.3.9999.3.19", "Falcon-padded-1024"},
	{"1.3.9999.8.1", "MAYO-1"}, {"1.3.9999.8.2", "MAYO-2"}, {"1.3.9999.8.3", "MAYO-3"}, {"1.3.9999.8.5", "MAYO-5"},
	{"1.3.6.1.4.1.62245.2.1", "CROSS"},
	{"1.3.6.1.4.1.22554.2.14", "UOV"},
	{"1.3.9999.10", "SNOVA"}, {"1.3.6.1.4.1.22554.2.11", "SNOVA"},
	{"1.3.6.1.4.1.22554.2.12", "FAEST"},
	{"1.3.6.1.4.1.22554.2.16", "SDitH"},
	{"1.3.6.1.4.1.22554.2.19", "SQIsign"},
	{"1.3.9999.11", "MQOM"},
	{"1.3.6.1.4.1.22554.2.17", "QR-UOV"}, {"1.3.9999.15", "QR-UOV"},
	{"1.3.6.1.4.1.42235.6", "P-384+ML-KEM-1024"},
}

// PreStandard says whether alg is a post-quantum scheme NIST hasn't standardised.
func PreStandard(alg string) bool {
	for _, p := range preStandard {
		if p.name == alg {
			return true
		}
	}
	return false
}

// slhDSA names the parameter sets at 2.16.840.1.101.3.4.3.20 to .31, in arc order.
var slhDSA = []string{
	"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
	"SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
}

type curve struct {
	name string
	bits int
}

// Named curves: NIST and SEC 2 (prime and binary), X9.62, Brainpool (RFC 5639, both the r1
// and twisted t1 forms), ANSSI's FRP256v1 and China's SM2.
var curves = map[string]curve{
	"1.2.840.10045.3.1.1":     {"P-192", 192},
	"1.2.840.10045.3.1.2":     {"prime192v2", 192},
	"1.2.840.10045.3.1.3":     {"prime192v3", 192},
	"1.2.840.10045.3.1.4":     {"prime239v1", 239},
	"1.2.840.10045.3.1.5":     {"prime239v2", 239},
	"1.2.840.10045.3.1.6":     {"prime239v3", 239},
	"1.3.132.0.33":            {"P-224", 224},
	"1.2.840.10045.3.1.7":     {"P-256", 256},
	"1.3.132.0.34":            {"P-384", 384},
	"1.3.132.0.35":            {"P-521", 521},
	"1.3.132.0.6":             {"secp112r1", 112},
	"1.3.132.0.7":             {"secp112r2", 112},
	"1.3.132.0.28":            {"secp128r1", 128},
	"1.3.132.0.29":            {"secp128r2", 128},
	"1.3.132.0.9":             {"secp160k1", 160},
	"1.3.132.0.8":             {"secp160r1", 160},
	"1.3.132.0.30":            {"secp160r2", 160},
	"1.3.132.0.31":            {"secp192k1", 192},
	"1.3.132.0.32":            {"secp224k1", 224},
	"1.3.132.0.10":            {"secp256k1", 256},
	"1.3.132.0.1":             {"sect163k1", 163},
	"1.3.132.0.2":             {"sect163r1", 163},
	"1.3.132.0.15":            {"sect163r2", 163},
	"1.3.132.0.24":            {"sect193r1", 193},
	"1.3.132.0.25":            {"sect193r2", 193},
	"1.3.132.0.26":            {"sect233k1", 233},
	"1.3.132.0.27":            {"sect233r1", 233},
	"1.3.132.0.3":             {"sect239k1", 239},
	"1.3.132.0.16":            {"sect283k1", 283},
	"1.3.132.0.17":            {"sect283r1", 283},
	"1.3.132.0.36":            {"sect409k1", 409},
	"1.3.132.0.37":            {"sect409r1", 409},
	"1.3.132.0.38":            {"sect571k1", 571},
	"1.3.132.0.39":            {"sect571r1", 571},
	"1.3.36.3.3.2.8.1.1.1":    {"brainpoolP160r1", 160},
	"1.3.36.3.3.2.8.1.1.2":    {"brainpoolP160t1", 160},
	"1.3.36.3.3.2.8.1.1.3":    {"brainpoolP192r1", 192},
	"1.3.36.3.3.2.8.1.1.4":    {"brainpoolP192t1", 192},
	"1.3.36.3.3.2.8.1.1.5":    {"brainpoolP224r1", 224},
	"1.3.36.3.3.2.8.1.1.6":    {"brainpoolP224t1", 224},
	"1.3.36.3.3.2.8.1.1.7":    {"brainpoolP256r1", 256},
	"1.3.36.3.3.2.8.1.1.8":    {"brainpoolP256t1", 256},
	"1.3.36.3.3.2.8.1.1.9":    {"brainpoolP320r1", 320},
	"1.3.36.3.3.2.8.1.1.10":   {"brainpoolP320t1", 320},
	"1.3.36.3.3.2.8.1.1.11":   {"brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.12":   {"brainpoolP384t1", 384},
	"1.3.36.3.3.2.8.1.1.13":   {"brainpoolP512r1", 512},
	"1.3.36.3.3.2.8.1.1.14":   {"brainpoolP512t1", 512},
	"1.2.250.1.223.101.256.1": {"FRP256v1", 256},
	"1.2.156.10197.1.301":     {"SM2", 256},
}

// gost names the Russian GOST signature algorithms, which GnuTLS and some OpenSSL builds carry.
var gost = map[string]curve{
	"1.2.643.2.2.19":    {"GOST R 34.10-2001", 256},
	"1.2.643.7.1.1.1.1": {"GOST R 34.10-2012", 256},
	"1.2.643.7.1.1.1.2": {"GOST R 34.10-2012", 512},
}

// pqAlg names a post-quantum or stateful hash-based algorithm, or "" for any other OID.
func pqAlg(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidLMS):
		return "LMS"
	case oid.Equal(oidXMSS):
		return "XMSS"
	case oid.Equal(oidXMSSMT):
		return "XMSS^MT"
	}
	if len(oid) == len(oidSigPrefix)+1 && hasPrefix(oid, oidSigPrefix) {
		switch n := oid[len(oid)-1]; {
		case n >= 17 && n <= 19:
			return []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}[n-17]
		case n >= 20 && n <= 31:
			return "SLH-DSA-" + slhDSA[n-20]
		case n >= 32 && n <= 34: // pre-hash, with SHA-512
			return []string{"HashML-DSA-44", "HashML-DSA-65", "HashML-DSA-87"}[n-32]
		case n >= 35 && n <= 46: // pre-hash, same order as the pure sets
			return "HashSLH-DSA-" + slhDSA[n-35]
		}
	}
	if len(oid) == len(oidPKIXAlgs)+1 && hasPrefix(oid, oidPKIXAlgs) {
		if name, ok := compositeMLDSA[oid[len(oid)-1]]; ok {
			return name
		}
	}
	dotted := oid.String()
	for _, p := range preStandard {
		if dotted == p.arc || strings.HasPrefix(dotted, p.arc+".") {
			return p.name
		}
	}
	if len(oid) == len(oidKEMPrefix)+1 && hasPrefix(oid, oidKEMPrefix) {
		if n := oid[len(oid)-1]; n >= 1 && n <= 3 {
			return []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}[n-1]
		}
	}
	return ""
}

func hasPrefix(oid, prefix asn1.ObjectIdentifier) bool {
	return len(oid) >= len(prefix) && oid[:len(prefix)].Equal(prefix)
}

// Digest OIDs, as they appear on their own (PKCS#7 digestAlgorithm, RSASSA-PSS parameters).
var digests = map[string]string{
	"1.2.840.113549.2.2":      "md2",
	"1.2.840.113549.2.5":      "md5",
	"1.3.14.3.2.26":           "sha1",
	"2.16.840.1.101.3.4.2.4":  "sha224",
	"2.16.840.1.101.3.4.2.1":  "sha256",
	"2.16.840.1.101.3.4.2.2":  "sha384",
	"2.16.840.1.101.3.4.2.3":  "sha512",
	"2.16.840.1.101.3.4.2.8":  "sha3-256",
	"2.16.840.1.101.3.4.2.9":  "sha3-384",
	"2.16.840.1.101.3.4.2.10": "sha3-512",
	"1.2.156.10197.1.401":     "sm3",
}

// DigestName names a digest OID, or returns the dotted OID when it isn't known.
func DigestName(oid asn1.ObjectIdentifier) string {
	if d, ok := digests[oid.String()]; ok {
		return d
	}
	return oid.String()
}

// sigAlgs maps signature algorithm OIDs to the key algorithm and the digest they use. The
// digest is "" where the scheme has none of its own (EdDSA, ML-DSA, SLH-DSA) or carries it in
// parameters (RSASSA-PSS).
var sigAlgs = map[string][2]string{
	"1.2.840.113549.1.1.1":   {"RSA", ""}, // bare rsaEncryption, as PKCS#7 often writes it
	"1.2.840.113549.1.1.2":   {"RSA", "md2"},
	"1.2.840.113549.1.1.4":   {"RSA", "md5"},
	"1.2.840.113549.1.1.5":   {"RSA", "sha1"},
	"1.3.14.3.2.3":           {"RSA", "md5"},  // OIW md5WithRSA
	"1.3.14.3.2.29":          {"RSA", "sha1"}, // OIW sha1WithRSA
	"1.2.840.113549.1.1.14":  {"RSA", "sha224"},
	"1.2.840.113549.1.1.11":  {"RSA", "sha256"},
	"1.2.840.113549.1.1.12":  {"RSA", "sha384"},
	"1.2.840.113549.1.1.13":  {"RSA", "sha512"},
	"1.2.840.113549.1.1.10":  {"RSA-PSS", ""},
	"1.2.840.10040.4.3":      {"DSA", "sha1"},
	"2.16.840.1.101.3.4.3.1": {"DSA", "sha224"},
	"2.16.840.1.101.3.4.3.2": {"DSA", "sha256"},
	"1.2.840.10045.2.1":      {"ECDSA", ""}, // bare ecPublicKey, as PKCS#7 often writes it
	"1.2.840.10045.4.1":      {"ECDSA", "sha1"},
	"1.2.840.10045.4.3.1":    {"ECDSA", "sha224"},
	"1.2.840.10045.4.3.2":    {"ECDSA", "sha256"},
	"1.2.840.10045.4.3.3":    {"ECDSA", "sha384"},
	"1.2.840.10045.4.3.4":    {"ECDSA", "sha512"},
	"1.3.101.112":            {"Ed25519", ""},
	"1.3.101.113":            {"Ed448", ""},
	"1.2.156.10197.1.501":    {"SM2", "sm3"},
}

// SigAlg returns the key algorithm and digest of a signature algorithm OID. For an OID it
// doesn't know, alg is the dotted OID and digest is "".
func SigAlg(oid asn1.ObjectIdentifier, params []byte) (alg, digest string) {
	if pq := pqAlg(oid); pq != "" {
		return pq, ""
	}
	a, ok := sigAlgs[oid.String()]
	if !ok {
		return oid.String(), ""
	}
	if a[0] == "RSA-PSS" {
		return "RSA-PSS", pssDigest(params)
	}
	return a[0], a[1]
}

// pssDigest reads the hash out of RSASSA-PSS parameters. It defaults to SHA-1, as RFC 4055
// says, when the field is left out.
func pssDigest(params []byte) string {
	var p struct {
		Hash asn1.RawValue `asn1:"optional,explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(params, &p); err != nil || len(p.Hash.Bytes) == 0 {
		return "sha1"
	}
	var id struct{ Algorithm asn1.ObjectIdentifier }
	if _, err := asn1.Unmarshal(p.Hash.Bytes, &id); err != nil {
		return "sha1"
	}
	return DigestName(id.Algorithm)
}

// Label is the short name the report uses for a key, such as "RSA-2048", "EC P-256" or "Ed25519".
func Label(alg string, bits int, curveName string) string {
	switch {
	case alg == "EC" && curveName != "":
		return "EC " + curveName
	case (alg == "RSA" || alg == "DSA" || alg == "DH" || alg == "Elgamal") && bits > 0:
		return fmt.Sprintf("%s-%d", alg, bits)
	}
	return alg
}

// QuantumVulnerable reports whether Shor's algorithm breaks the key's family.
func QuantumVulnerable(alg string) bool {
	switch alg {
	case "RSA", "DSA", "DH", "Elgamal", "EC", "ECDSA", "Ed25519", "Ed448", "X25519", "X448", "SM2",
		"GOST R 34.10-2001", "GOST R 34.10-2012":
		return true
	}
	return false
}

// QuantumSafe reports whether the key's family is built to resist a quantum computer: the NIST
// post-quantum standards, their pre-hash and composite forms, stateful hash-based signatures,
// and the pre-standard schemes. A composite stays safe while its ML-DSA or ML-KEM half holds.
func QuantumSafe(alg string) bool {
	for _, p := range []string{"ML-DSA-", "SLH-DSA-", "ML-KEM-", "HashML-DSA-", "HashSLH-DSA-"} {
		if strings.HasPrefix(alg, p) {
			return true
		}
	}
	switch alg {
	case "LMS", "XMSS", "XMSS^MT":
		return true
	}
	return PreStandard(alg)
}

// sshAlgs maps SSH key type names to the inventory's names, for keys the ssh package can't
// parse (ML-DSA on a Go without crypto/mldsa).
func sshAlg(name string) string {
	switch {
	case strings.HasPrefix(name, "ssh-mldsa-"):
		return "ML-DSA-" + strings.TrimPrefix(name, "ssh-mldsa-")
	case name == "ssh-mldsa44-ed25519":
		return "ML-DSA-44+Ed25519"
	}
	return "unknown (" + name + ")"
}

// algOIDs maps a key algorithm's report name to its OID, built from the tables above. DH and
// Elgamal are left out: DH has two OIDs and Elgamal has none in X.509.
var algOIDs = sync.OnceValue(func() map[string]string {
	m := map[string]string{
		"RSA": oidRSA.String(), "RSA-PSS": oidRSAPSS.String(), "DSA": oidDSA.String(),
		"EC": oidEC.String(), "X25519": oidX25519.String(), "X448": oidX448.String(),
		"Ed25519": oidEd25519.String(), "Ed448": oidEd448.String(),
	}
	add := func(oid asn1.ObjectIdentifier) {
		if name := pqAlg(oid); name != "" {
			if _, ok := m[name]; !ok {
				m[name] = oid.String()
			}
		}
	}
	for _, oid := range []asn1.ObjectIdentifier{oidLMS, oidXMSS, oidXMSSMT} {
		add(oid)
	}
	for n := 17; n <= 46; n++ {
		add(append(append(asn1.ObjectIdentifier{}, oidSigPrefix...), n))
	}
	for n := 1; n <= 3; n++ {
		add(append(append(asn1.ObjectIdentifier{}, oidKEMPrefix...), n))
	}
	for n := range compositeMLDSA {
		add(append(append(asn1.ObjectIdentifier{}, oidPKIXAlgs...), n))
	}
	for _, p := range preStandard {
		if _, ok := m[p.name]; !ok {
			m[p.name] = p.arc
		}
	}
	return m
})

// AlgOID returns the OID of a key algorithm by its report name, or "" when it has none or
// several. GOST picks its OID by key size.
func AlgOID(alg string, bits int) string {
	for oid, g := range gost {
		if g.name == alg && g.bits == bits {
			return oid
		}
	}
	return algOIDs()[alg]
}

// CurveOID returns a named curve's OID by its report name, or "".
func CurveOID(name string) string {
	for oid, c := range curves {
		if c.name == name {
			return oid
		}
	}
	return ""
}

// SigAlgOID returns the OID of a signature algorithm by its key algorithm and digest, or "".
func SigAlgOID(alg, digest string) string {
	best := ""
	for oid, v := range sigAlgs {
		// Prefer the PKCS #1 and X9.62 arcs over the old OIW ones.
		if v[0] == alg && v[1] == digest && (best == "" || !strings.HasPrefix(oid, "1.3.14.")) {
			best = oid
		}
	}
	return best
}
