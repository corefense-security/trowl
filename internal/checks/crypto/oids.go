package crypto

import (
	"encoding/asn1"
	"fmt"
	"strings"
)

// Public key algorithm OIDs. The post-quantum ones come from NIST's CSOR registry, LMS from
// RFC 8708 and XMSS from RFC 9802.
var (
	oidRSA       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidDSA       = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidEC        = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidX25519    = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448      = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd25519   = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448     = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidLMS       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 17}
	oidXMSS      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 34}
	oidXMSSMT    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 35}
	oidSigPrefix = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3} // ML-DSA and SLH-DSA live under here
	oidKEMPrefix = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4}
)

// slhDSA names the parameter sets at 2.16.840.1.101.3.4.3.20 to .31, in arc order.
var slhDSA = []string{
	"SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
	"SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f",
}

type curve struct {
	name string
	bits int
}

var curves = map[string]curve{
	"1.2.840.10045.3.1.1":   {"P-192", 192},
	"1.3.132.0.33":          {"P-224", 224},
	"1.2.840.10045.3.1.7":   {"P-256", 256},
	"1.3.132.0.34":          {"P-384", 384},
	"1.3.132.0.35":          {"P-521", 521},
	"1.3.132.0.10":          {"secp256k1", 256},
	"1.3.132.0.6":           {"secp112r1", 112},
	"1.3.132.0.8":           {"secp160r1", 160},
	"1.3.36.3.3.2.8.1.1.1":  {"brainpoolP160r1", 160},
	"1.3.36.3.3.2.8.1.1.3":  {"brainpoolP192r1", 192},
	"1.3.36.3.3.2.8.1.1.5":  {"brainpoolP224r1", 224},
	"1.3.36.3.3.2.8.1.1.7":  {"brainpoolP256r1", 256},
	"1.3.36.3.3.2.8.1.1.9":  {"brainpoolP320r1", 320},
	"1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", 512},
	"1.2.156.10197.1.301":   {"SM2", 256},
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
	case (alg == "RSA" || alg == "DSA") && bits > 0:
		return fmt.Sprintf("%s-%d", alg, bits)
	}
	return alg
}

// QuantumVulnerable reports whether Shor's algorithm breaks the key's family.
func QuantumVulnerable(alg string) bool {
	switch alg {
	case "RSA", "DSA", "EC", "ECDSA", "Ed25519", "Ed448", "X25519", "X448", "SM2", "GOST R 34.10-2001", "GOST R 34.10-2012":
		return true
	}
	return false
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
