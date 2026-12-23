package crypto

// Three smaller formats: Dropbear's binary host keys (Yocto's default SSH server), JSON Web
// Keys, and RFC 4716 "SSH2" public keys. Each is recognised by its exact structure.

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // only to read DSA keys that ship in images
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
)

// dropbearKey reads a Dropbear private key: SSH wire-format fields, starting with the key type.
// The whole file has to parse.
func dropbearKey(data []byte) (keyInfo, bool) {
	typ, rest, ok := readSSHString(data)
	if !ok {
		return keyInfo{}, false
	}
	str := func() []byte {
		var s []byte
		if ok {
			s, rest, ok = readSSHString(rest)
		}
		return s
	}
	num := func() *big.Int { return new(big.Int).SetBytes(str()) }
	k := keyInfo{kind: KindPrivate, raw: data}
	switch string(typ) {
	case "ssh-rsa":
		e, n := num(), num()
		for i := 0; i < 3; i++ { // d, p, q
			str()
		}
		if !ok || n.Sign() == 0 {
			return keyInfo{}, false
		}
		k.alg, k.bits = "RSA", n.BitLen()
		k.spki = marshalPublic(&rsa.PublicKey{N: n, E: int(e.Int64())})
	case "ssh-dss":
		p, q, g, y := num(), num(), num(), num()
		str() // x
		if !ok || p.Sign() == 0 {
			return keyInfo{}, false
		}
		k.alg, k.bits = "DSA", p.BitLen()
		k.spki = marshalPublic(&dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: q, G: g}, Y: y})
	case "ssh-ed25519":
		both := str() // seed then public key, 64 bytes
		if !ok || len(both) != 64 {
			return keyInfo{}, false
		}
		k.alg, k.bits = "Ed25519", 256
		k.spki = marshalPublic(ed25519.PublicKey(both[32:]))
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curveName, point := str(), str()
		str() // d
		if !ok {
			return keyInfo{}, false
		}
		oid := map[string]asn1.ObjectIdentifier{
			"nistp256": {1, 2, 840, 10045, 3, 1, 7}, "nistp384": {1, 3, 132, 0, 34}, "nistp521": {1, 3, 132, 0, 35},
		}[string(curveName)]
		if oid == nil {
			return keyInfo{}, false
		}
		c := curves[oid.String()]
		k.alg, k.bits, k.curve = "EC", c.bits, c.name
		k.spki = ecSPKI(oid, point)
	default:
		return keyInfo{}, false
	}
	if len(rest) != 0 {
		return keyInfo{}, false
	}
	return k, true
}

// jwk is the part of a JSON Web Key (RFC 7517) that says what key it is.
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d"`
}

func b64url(s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil
	}
	return b
}

// jwkKeys reads a JSON Web Key or a key set ({"keys": [...]}). A key with "d" is private.
func jwkKeys(data []byte) []keyInfo {
	if !bytes.Contains(data, []byte(`"kty"`)) {
		return nil
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	var one jwk
	var list []jwk
	if json.Unmarshal(data, &set) == nil && len(set.Keys) > 0 {
		list = set.Keys
	} else if json.Unmarshal(data, &one) == nil && one.Kty != "" {
		list = []jwk{one}
	}
	var out []keyInfo
	for _, j := range list {
		k := keyInfo{kind: KindPublic}
		if j.D != "" {
			k.kind = KindPrivate
		}
		switch j.Kty {
		case "RSA":
			n, e := b64url(j.N), b64url(j.E)
			if n == nil || e == nil {
				continue
			}
			N := new(big.Int).SetBytes(n)
			k.alg, k.bits = "RSA", N.BitLen()
			k.spki = marshalPublic(&rsa.PublicKey{N: N, E: int(new(big.Int).SetBytes(e).Int64())})
		case "EC":
			oid := map[string]asn1.ObjectIdentifier{
				"P-256": {1, 2, 840, 10045, 3, 1, 7}, "P-384": {1, 3, 132, 0, 34}, "P-521": {1, 3, 132, 0, 35},
				"secp256k1": {1, 3, 132, 0, 10},
			}[j.Crv]
			x, y := b64url(j.X), b64url(j.Y)
			if oid == nil || x == nil || y == nil {
				continue
			}
			c := curves[oid.String()]
			k.alg, k.bits, k.curve = "EC", c.bits, c.name
			k.spki = ecSPKI(oid, append(append([]byte{4}, x...), y...))
		case "OKP":
			x := b64url(j.X)
			switch j.Crv {
			case "Ed25519":
				if len(x) != ed25519.PublicKeySize {
					continue
				}
				k.alg, k.bits, k.spki = "Ed25519", 256, marshalPublic(ed25519.PublicKey(x))
			case "X25519":
				pub, err := ecdh.X25519().NewPublicKey(x)
				if err != nil {
					continue
				}
				k.alg, k.bits, k.spki = "X25519", 256, marshalPublic(pub)
			case "Ed448", "X448":
				k.alg, k.bits, k.raw = j.Crv, 448, x
			default:
				continue
			}
		default:
			continue // "oct" is a symmetric secret, not a key pair
		}
		out = append(out, k)
	}
	return out
}

// Members can come before "kty": sorted keys put an RSA key's d, dp, dq and e first.
const jwkMaxPrefix = 16 << 10

// jwkObjects finds JSON Web Keys in a binary: the object around each "kty" member, read as
// JSON. Base64url never holds a brace, the nearest "{" before "kty" opens the key. Each key
// has to fit its algorithm, as a DER one would.
func jwkObjects(data []byte, taken [][2]int) []EmbeddedKey {
	var out []EmbeddedKey
	for pos := 0; pos < len(data); {
		i := bytes.Index(data[pos:], []byte(`"kty"`))
		if i < 0 {
			break
		}
		i += pos
		pos = i + 5
		from := max(0, i-jwkMaxPrefix)
		start := bytes.LastIndexByte(data[from:i], '{')
		if start < 0 {
			continue
		}
		start += from
		if inRanges(taken, start) {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(data[start:min(len(data), start+pemMaxBlock)]))
		var obj json.RawMessage
		if dec.Decode(&obj) != nil {
			continue
		}
		end := start + int(dec.InputOffset())
		keys := jwkKeys(obj)
		if len(keys) != 1 || !jwkOK(keys[0]) {
			continue
		}
		out = append(out, EmbeddedKey{Offset: int64(start), End: int64(end), Format: "JWK", Raw: data[start:end], key: keys[0]})
		pos = end
	}
	return out
}

// jwkOK holds a JWK's public key to the checks a DER SPKI gets.
func jwkOK(k keyInfo) bool {
	if k.spki != nil {
		_, ok := checkSPKI(k.kind, k.spki)
		return ok
	}
	size := map[string]int{"Ed448": 57, "X448": 56}[k.alg]
	return size > 0 && len(k.raw) == size && looksRandom(k.raw)
}

func inRanges(ranges [][2]int, i int) bool {
	for _, r := range ranges {
		if i >= r[0] && i < r[1] {
			return true
		}
	}
	return false
}

// ssh2PublicKeys reads RFC 4716 blocks: "---- BEGIN SSH2 PUBLIC KEY ----", headers, base64.
func ssh2PublicKeys(data []byte) []keyInfo {
	const begin, end = "---- BEGIN SSH2 PUBLIC KEY ----", "---- END SSH2 PUBLIC KEY ----"
	var out []keyInfo
	text := string(data)
	for {
		i := strings.Index(text, begin)
		if i < 0 {
			return out
		}
		body := i + len(begin)
		j := strings.Index(text[body:], end)
		if j < 0 {
			return out
		}
		var b64 strings.Builder
		cont := false
		for _, line := range strings.Split(text[body:body+j], "\n") {
			line = strings.TrimSpace(line)
			// A header line has a colon; a trailing backslash continues it onto the next line.
			if cont || strings.Contains(line, ":") {
				cont = strings.HasSuffix(line, "\\")
				continue
			}
			b64.WriteString(line)
		}
		if wire, err := base64.StdEncoding.DecodeString(b64.String()); err == nil {
			if k, ok := fromSSHWire(KindSSHPublic, wire); ok {
				out = append(out, k)
			}
		}
		text = text[body+j+len(end):]
	}
}

// DescribeDropbear grades a Dropbear private key file for the secrets finding.
func DescribeDropbear(data []byte) (Info, bool) {
	k, ok := dropbearKey(data)
	if !ok {
		return Info{}, false
	}
	return infoOf(k), true
}

// DescribeJWK grades each private key in a JSON Web Key file for the secrets findings.
func DescribeJWK(data []byte) []Info {
	var out []Info
	for _, k := range jwkKeys(data) {
		if k.kind == KindPrivate {
			out = append(out, infoOf(k))
		}
	}
	return out
}
