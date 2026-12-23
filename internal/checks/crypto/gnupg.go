package crypto

// GnuPG's agent keeps each secret key in private-keys-v1.d as an S-expression: canonical
// ((21:protected-private-key(3:rsa(1:n257:...))) or the "extended" text form GnuPG 2.2 and
// later write (Key: (private-key (ecc (curve Ed25519)(q #40...#)...))). Protection only covers
// the secret parameters, the algorithm and public key are always readable. That gives the
// key's strength, and its SPKI ties it to the same key in a keyring.

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // only to read DSA keys that ship in images
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// sexp is a parsed S-expression: an atom or a list.
type sexp struct {
	atom   []byte
	list   []sexp
	isList bool
}

// Agent keys nest a few levels deep. Anything deeper isn't one, and recursion must stop somewhere.
const sexpMaxDepth = 32

// sexpParse reads one expression, in canonical or advanced syntax, from b.
func sexpParse(b []byte) (sexp, []byte, bool) { return sexpAt(b, 0) }

func sexpAt(b []byte, depth int) (sexp, []byte, bool) {
	if depth > sexpMaxDepth {
		return sexp{}, nil, false
	}
	b = bytes.TrimLeft(b, " \t\r\n")
	if len(b) == 0 {
		return sexp{}, nil, false
	}
	switch c := b[0]; {
	case c == '(':
		e := sexp{isList: true}
		b = b[1:]
		for {
			b = bytes.TrimLeft(b, " \t\r\n")
			if len(b) == 0 {
				return sexp{}, nil, false
			}
			if b[0] == ')' {
				return e, b[1:], true
			}
			var child sexp
			var ok bool
			if child, b, ok = sexpAt(b, depth+1); !ok {
				return sexp{}, nil, false
			}
			e.list = append(e.list, child)
		}
	case c >= '0' && c <= '9':
		i := bytes.IndexByte(b, ':')
		if i < 0 {
			break
		}
		n, err := strconv.Atoi(string(b[:i]))
		if err != nil || n < 0 || i+1+n > len(b) {
			return sexp{}, nil, false
		}
		return sexp{atom: b[i+1 : i+1+n]}, b[i+1+n:], true
	case c == '#':
		j := bytes.IndexByte(b[1:], '#')
		if j < 0 {
			return sexp{}, nil, false
		}
		v, err := hex.DecodeString(string(bytes.Join(bytes.Fields(b[1:1+j]), nil)))
		if err != nil {
			return sexp{}, nil, false
		}
		return sexp{atom: v}, b[2+j:], true
	case c == '"':
		j := bytes.IndexByte(b[1:], '"')
		if j < 0 {
			return sexp{}, nil, false
		}
		return sexp{atom: b[1 : 1+j]}, b[2+j:], true
	}
	// A bare token runs to whitespace or a bracket.
	end := bytes.IndexAny(b, " \t\r\n()")
	if end < 0 {
		end = len(b)
	}
	if end == 0 {
		return sexp{}, nil, false
	}
	return sexp{atom: b[:end]}, b[end:], true
}

// name is a list's first atom.
func (e sexp) name() string {
	if !e.isList || len(e.list) == 0 || e.list[0].isList {
		return ""
	}
	return string(e.list[0].atom)
}

// param finds the value of (name value) among a list's children.
func (e sexp) param(name string) []byte {
	for _, c := range e.list {
		if c.name() == name && len(c.list) > 1 && !c.list[1].isList {
			return c.list[1].atom
		}
	}
	return nil
}

var gnupgStart = regexp.MustCompile(`\((?:\d+:)?(?:protected-|shadowed-)?private-key\b`)

// gnupgKey reads an agent key file. ok is false when data isn't one.
func gnupgKey(data []byte) (k keyInfo, protected, ok bool) {
	// The extended form puts the key after "Key:"; the canonical one is the whole file.
	loc := gnupgStart.FindIndex(data)
	if loc == nil {
		return keyInfo{}, false, false
	}
	if loc[0] > 0 && !bytes.Contains(data[:loc[0]], []byte("Key:")) {
		return keyInfo{}, false, false
	}
	e, _, ok := sexpParse(data[loc[0]:])
	if !ok || len(e.list) < 2 || !e.list[1].isList {
		return keyInfo{}, false, false
	}
	if e.name() == "shadowed-private-key" {
		return keyInfo{}, false, false // the secret half lives on a smartcard, not in the file
	}
	protected = e.name() == "protected-private-key"
	key := e.list[1]
	k = keyInfo{kind: KindPrivate, encrypted: protected, raw: data}
	switch key.name() {
	case "rsa":
		n, ev := key.param("n"), key.param("e")
		if n == nil {
			return k, protected, true
		}
		N := new(big.Int).SetBytes(n)
		k.alg, k.bits = "RSA", N.BitLen()
		if ev != nil {
			k.spki = marshalPublic(&rsa.PublicKey{N: N, E: int(new(big.Int).SetBytes(ev).Int64())})
		}
	case "dsa":
		k.alg = "DSA"
		p, q, g, y := key.param("p"), key.param("q"), key.param("g"), key.param("y")
		if p != nil {
			k.bits = new(big.Int).SetBytes(p).BitLen()
		}
		if p != nil && q != nil && g != nil && y != nil {
			num := func(b []byte) *big.Int { return new(big.Int).SetBytes(b) }
			k.spki = marshalPublic(&dsa.PublicKey{Parameters: dsa.Parameters{P: num(p), Q: num(q), G: num(g)}, Y: num(y)})
		}
	case "elg":
		k.alg = "Elgamal"
		if p := key.param("p"); p != nil {
			k.bits = new(big.Int).SetBytes(p).BitLen()
		}
	case "ecc", "ecdsa", "eddsa", "ecdh":
		k = gnupgCurveKey(k, string(key.param("curve")), key.param("q"))
	default:
		k.alg = "unknown (" + key.name() + ")"
	}
	return k, protected, true
}

// GnuPG writes curve names its own way: "NIST P-256", "Curve25519", "Ed25519", "brainpoolP256r1".
var gnupgCurves = map[string]string{
	"nist p-256": "P-256", "nistp256": "P-256", "prime256v1": "P-256",
	"nist p-384": "P-384", "nistp384": "P-384", "nist p-521": "P-521", "nistp521": "P-521",
	"secp256k1": "secp256k1", "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
	"brainpoolp512r1": "brainpoolP512r1",
}

func gnupgCurveKey(k keyInfo, curveName string, q []byte) keyInfo {
	native := q
	if len(native) > 0 && native[0] == 0x40 {
		native = native[1:]
	}
	switch strings.ToLower(curveName) {
	case "ed25519":
		k.alg, k.bits = "Ed25519", 256
		if len(native) == ed25519.PublicKeySize {
			k.spki = marshalPublic(ed25519.PublicKey(native))
		}
		return k
	case "curve25519", "cv25519", "x25519":
		k.alg, k.bits = "X25519", 256
		if pub, err := ecdh.X25519().NewPublicKey(native); err == nil {
			k.spki = marshalPublic(pub)
		}
		return k
	case "ed448":
		k.alg, k.bits = "Ed448", 448
		return k
	case "x448", "curve448":
		k.alg, k.bits = "X448", 448
		return k
	}
	k.alg = "EC"
	name := gnupgCurves[strings.ToLower(curveName)]
	for oid, c := range curves {
		if c.name == name && name != "" {
			k.curve, k.bits = c.name, c.bits
			if parsed, err := parseOID(oid); err == nil && len(q) > 0 {
				k.spki = ecSPKI(parsed, q)
			}
			return k
		}
	}
	k.curve = curveName
	return k
}

func parseOID(dotted string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	for _, part := range strings.Split(dotted, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, err
		}
		oid = append(oid, n)
	}
	return oid, nil
}

// DescribeGnuPG grades a GnuPG agent key file for the secrets finding. ok is false when data
// isn't one.
func DescribeGnuPG(data []byte) (info Info, protected, ok bool) {
	k, protected, ok := gnupgKey(data)
	if !ok {
		return Info{}, false, false
	}
	return infoOf(k), protected, true
}
