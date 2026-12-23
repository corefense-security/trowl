package crypto

// OpenPGP keys, as package managers keep them: armored blocks (.asc) and binary keyrings
// (apt's trusted.gpg.d, RPM and opkg feed keys, secring.gpg). Packets are read by hand (RFC 9580),
// for versions 3 to 6, old DSA and Elgamal keys and new Ed25519 and post-quantum ones are
// all named. A binary file only counts as a keyring if every packet in it parses.

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // only to read DSA keys that ship in images
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// pgpInfo is what an OpenPGP key packet adds to a key.
type pgpInfo struct {
	fingerprint string // upper-case hex; SHA-1 for v4, SHA-256 for v5 and v6
	version     int
	uid         string // the first user id of its primary key
	subkey      bool
	created     string // YYYY-MM-DD
}

const (
	pgpSecretKey    = 5
	pgpPublicKey    = 6
	pgpSecretSubkey = 7
	pgpUserID       = 13
	pgpPublicSubkey = 14
)

// Packets that may sit in a keyring. Anything else means the file isn't one.
var pgpKeyringTags = map[byte]bool{2: true, 5: true, 6: true, 7: true, 12: true, 13: true, 14: true, 17: true}

// OpenPGP's own names for curves, which differ from X.509's for the 25519 and 448 ones.
var pgpCurves = map[string]struct {
	alg   string
	curve string
	bits  int
}{
	"1.3.6.1.4.1.11591.15.1": {"Ed25519", "", 256},
	"1.3.6.1.4.1.3029.1.5.1": {"X25519", "", 256},
	"1.3.101.110":            {"X25519", "", 256},
	"1.3.101.111":            {"X448", "", 448},
	"1.3.101.112":            {"Ed25519", "", 256},
	"1.3.101.113":            {"Ed448", "", 448},
}

// Post-quantum algorithms from draft-ietf-openpgp-pqc. The draft's IANA table still marks
// these numbers as requested rather than assigned.
var pgpPQ = map[byte]string{
	30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448",
	32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f", 34: "SLH-DSA-SHAKE-256s",
	35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448",
}

// pgpPacket splits off one packet, in either header format.
func pgpPacket(b []byte) (tag byte, body, rest []byte, ok bool) {
	if len(b) < 2 || b[0]&0x80 == 0 {
		return 0, nil, nil, false
	}
	var n, hdr int
	if b[0]&0x40 != 0 { // new format
		tag = b[0] & 0x3f
		switch o := int(b[1]); {
		case o < 192:
			n, hdr = o, 2
		case o < 224 && len(b) > 2:
			n, hdr = (o-192)<<8+int(b[2])+192, 3
		case o == 255 && len(b) > 5:
			n, hdr = int(binary.BigEndian.Uint32(b[2:6])), 6
		default:
			return 0, nil, nil, false // partial lengths never frame a key packet
		}
	} else { // old format
		tag = (b[0] >> 2) & 0x0f
		switch b[0] & 3 {
		case 0:
			n, hdr = int(b[1]), 2
		case 1:
			if len(b) < 3 {
				return 0, nil, nil, false
			}
			n, hdr = int(binary.BigEndian.Uint16(b[1:3])), 3
		case 2:
			if len(b) < 5 {
				return 0, nil, nil, false
			}
			n, hdr = int(binary.BigEndian.Uint32(b[1:5])), 5
		default:
			return 0, nil, nil, false
		}
	}
	if n < 0 || hdr+n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[hdr : hdr+n], b[hdr+n:], true
}

// mpi reads one multiprecision integer: a two-byte bit count, then the bytes.
func mpi(b []byte) (*big.Int, []byte, bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := (int(binary.BigEndian.Uint16(b)) + 7) / 8
	if len(b) < 2+n {
		return nil, nil, false
	}
	return new(big.Int).SetBytes(b[2 : 2+n]), b[2+n:], true
}

// mpiBytes is mpi for an encoded point, keeping its bytes as they are.
func mpiBytes(b []byte) ([]byte, []byte, bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := (int(binary.BigEndian.Uint16(b)) + 7) / 8
	if len(b) < 2+n {
		return nil, nil, false
	}
	return b[2 : 2+n], b[2+n:], true
}

// curveOID reads OpenPGP's length-prefixed curve OID (the content bytes, without a DER tag).
func curveOID(b []byte) (asn1.ObjectIdentifier, []byte, bool) {
	if len(b) < 1 || b[0] == 0 || b[0] == 0xff || len(b) < 1+int(b[0]) {
		return nil, nil, false
	}
	var oid asn1.ObjectIdentifier
	der := append([]byte{0x06, b[0]}, b[1:1+int(b[0])]...)
	if _, err := asn1.Unmarshal(der, &oid); err != nil {
		return nil, nil, false
	}
	return oid, b[1+int(b[0]):], true
}

// pgpKeyMaterial reads an algorithm's public key fields. It returns the key and how many bytes
// they took, the public part of a secret key packet can be fingerprinted.
func pgpKeyMaterial(algo byte, m []byte) (keyInfo, int, bool) {
	var k keyInfo
	rest := m
	var ok bool
	switch algo {
	case 1, 2, 3: // RSA
		var n, e *big.Int
		if n, rest, ok = mpi(rest); !ok {
			return k, 0, false
		}
		if e, rest, ok = mpi(rest); !ok {
			return k, 0, false
		}
		k = keyInfo{alg: "RSA", bits: n.BitLen(), spki: marshalPublic(&rsa.PublicKey{N: n, E: int(e.Int64())})}
	case 16, 20: // Elgamal
		var p *big.Int
		if p, rest, ok = mpi(rest); !ok {
			return k, 0, false
		}
		for i := 0; i < 2 && ok; i++ { // g, y
			_, rest, ok = mpi(rest)
		}
		if !ok {
			return k, 0, false
		}
		k = keyInfo{alg: "Elgamal", bits: p.BitLen()}
	case 17: // DSA
		v := make([]*big.Int, 4) // p, q, g, y
		for i := range v {
			if v[i], rest, ok = mpi(rest); !ok {
				return k, 0, false
			}
		}
		k = keyInfo{alg: "DSA", bits: v[0].BitLen(),
			spki: marshalPublic(&dsa.PublicKey{Parameters: dsa.Parameters{P: v[0], Q: v[1], G: v[2]}, Y: v[3]})}
	case 18, 19, 22: // ECDH, ECDSA, legacy EdDSA
		var oid asn1.ObjectIdentifier
		var point []byte
		if oid, rest, ok = curveOID(rest); !ok {
			return k, 0, false
		}
		if point, rest, ok = mpiBytes(rest); !ok {
			return k, 0, false
		}
		if algo == 18 { // KDF parameters: a length, then that many bytes
			if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
				return k, 0, false
			}
			rest = rest[1+int(rest[0]):]
		}
		k = pgpCurveKey(oid, point)
	case 25, 26, 27, 28: // X25519, X448, Ed25519, Ed448: fixed-length native keys
		size := map[byte]int{25: 32, 26: 56, 27: 32, 28: 57}[algo]
		if len(rest) < size {
			return k, 0, false
		}
		raw := rest[:size]
		rest = rest[size:]
		switch algo {
		case 25:
			k = keyInfo{alg: "X25519", bits: 256}
			if pub, err := ecdh.X25519().NewPublicKey(raw); err == nil {
				k.spki = marshalPublic(pub)
			}
		case 26:
			k = keyInfo{alg: "X448", bits: 448, raw: raw}
		case 27:
			k = keyInfo{alg: "Ed25519", bits: 256, spki: marshalPublic(ed25519.PublicKey(raw))}
		case 28:
			k = keyInfo{alg: "Ed448", bits: 448, raw: raw}
		}
	default:
		// Post-quantum keys and anything newer: the name, and all the material for the id.
		name, known := pgpPQ[algo]
		if !known {
			name = fmt.Sprintf("unknown (OpenPGP algorithm %d)", algo)
		}
		return keyInfo{alg: name, raw: m}, len(m), true
	}
	used := len(m) - len(rest)
	if k.spki == nil && k.raw == nil {
		k.raw = m[:used]
	}
	return k, used, true
}

// pgpCurveKey names an ECC key by its curve and builds an SPKI where X.509 has one.
func pgpCurveKey(oid asn1.ObjectIdentifier, point []byte) keyInfo {
	if c, ok := pgpCurves[oid.String()]; ok {
		k := keyInfo{alg: c.alg, bits: c.bits, raw: point}
		native := point
		if len(native) > 0 && native[0] == 0x40 { // OpenPGP prefixes native points with 0x40
			native = native[1:]
		}
		switch c.alg {
		case "Ed25519":
			if len(native) == ed25519.PublicKeySize {
				k.spki = marshalPublic(ed25519.PublicKey(native))
			}
		case "X25519":
			if pub, err := ecdh.X25519().NewPublicKey(native); err == nil {
				k.spki = marshalPublic(pub)
			}
		}
		return k
	}
	k := keyInfo{alg: "EC", raw: point}
	if c, ok := curves[oid.String()]; ok {
		k.bits, k.curve = c.bits, c.name
		k.spki = ecSPKI(oid, point)
	} else {
		k.curve = oid.String()
	}
	return k
}

// pgpKey reads one key packet. secret marks a secret key packet, whose public part comes first.
func pgpKey(body []byte, secret bool) (keyInfo, bool) {
	if len(body) < 6 {
		return keyInfo{}, false
	}
	version := int(body[0])
	var created uint32
	var algo byte
	var material []byte
	start := 6 // where the key material begins
	switch version {
	case 4:
		created, algo, material = binary.BigEndian.Uint32(body[1:5]), body[5], body[6:]
	case 5, 6:
		if len(body) < 10 {
			return keyInfo{}, false
		}
		n := int(binary.BigEndian.Uint32(body[6:10]))
		if 10+n > len(body) {
			return keyInfo{}, false
		}
		created, algo, material = binary.BigEndian.Uint32(body[1:5]), body[5], body[10:10+n]
		start = 10
	case 2, 3:
		if len(body) < 8 {
			return keyInfo{}, false
		}
		created, algo, material = binary.BigEndian.Uint32(body[1:5]), body[7], body[8:]
		start = 8
	default:
		return keyInfo{}, false
	}
	k, used, ok := pgpKeyMaterial(algo, material)
	if !ok {
		return keyInfo{}, false
	}
	pubEnd := start + used
	pub := body[:pubEnd]
	info := &pgpInfo{version: version, created: time.Unix(int64(created), 0).UTC().Format("2006-01-02")}
	switch version {
	case 4:
		h := sha1.New()
		h.Write([]byte{0x99, byte(len(pub) >> 8), byte(len(pub))})
		h.Write(pub)
		info.fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	case 5, 6:
		h := sha256.New()
		prefix := byte(0x9a)
		if version == 6 {
			prefix = 0x9b
		}
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(pub)))
		h.Write(append([]byte{prefix}, l[:]...))
		h.Write(pub)
		info.fingerprint = strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
	}
	k.pgp = info
	k.kind = KindPGPPublic
	if secret {
		k.kind = KindPrivate
		// The string-to-key usage octet: 0 means the secret part is stored in the clear.
		k.encrypted = pubEnd < len(body) && body[pubEnd] != 0
	}
	return k, true
}

// pgpOpaque says whether a v2 to v4 key packet uses an algorithm whose public fields aren't
// read here. In its secret packet nothing marks where the public part ends.
func pgpOpaque(body []byte) bool {
	var algo byte
	switch {
	case len(body) >= 6 && body[0] == 4:
		algo = body[5]
	case len(body) >= 8 && (body[0] == 2 || body[0] == 3):
		algo = body[7]
	default:
		return false
	}
	switch algo {
	case 1, 2, 3, 16, 17, 18, 19, 20, 22, 25, 26, 27, 28:
		return false
	}
	return true
}

// pgpPackets reads every key in a run of packets. strict demands that the whole run is a
// keyring, which is how a binary file earns being read as one.
func pgpPackets(b []byte, strict bool) []keyInfo {
	keys, _, _ := pgpRun(b, strict)
	return keys
}

// pgpRun is pgpPackets that also says whether the run holds a secret key packet, read or not,
// and whether a strict run parsed.
func pgpRun(b []byte, strict bool) (out []keyInfo, secret, ok bool) {
	primary := -1
	for len(b) > 0 {
		tag, body, rest, ok := pgpPacket(b)
		if !ok || (strict && !pgpKeyringTags[tag]) {
			if strict {
				return nil, false, false
			}
			break
		}
		b = rest
		switch tag {
		case pgpPublicKey, pgpSecretKey, pgpPublicSubkey, pgpSecretSubkey:
			isSecret := tag == pgpSecretKey || tag == pgpSecretSubkey
			secret = secret || isSecret
			if isSecret && pgpOpaque(body) {
				// Its fingerprint and protection can't be read. The public packet, if there is
				// one, gives the key its row.
				if tag == pgpSecretKey {
					primary = -1
				}
				continue
			}
			k, ok := pgpKey(body, isSecret)
			if !ok {
				if strict {
					return nil, false, false
				}
				continue
			}
			k.pgp.subkey = tag == pgpPublicSubkey || tag == pgpSecretSubkey
			if !k.pgp.subkey {
				primary = len(out)
			} else if primary >= 0 {
				k.pgp.uid = out[primary].pgp.uid
			}
			out = append(out, k)
		case pgpUserID:
			if primary >= 0 && out[primary].pgp.uid == "" {
				out[primary].pgp.uid = strings.ToValidUTF8(string(body), "?")
			}
		}
	}
	return out, secret, true
}

// isPGPKeyring says whether data starts with a key packet, the cheap test before a full parse.
func isPGPKeyring(data []byte) bool {
	tag, _, _, ok := pgpPacket(data)
	return ok && (tag == pgpPublicKey || tag == pgpSecretKey)
}

// dearmor decodes an ASCII-armored block: armor headers, a blank line, base64, an optional
// "=XXXX" checksum line.
func dearmor(text []byte) ([]byte, bool) {
	lines := strings.Split(strings.ReplaceAll(string(text), "\r", ""), "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[0], "-----BEGIN PGP ") {
		return nil, false
	}
	i := 1
	for i < len(lines) && strings.Contains(lines[i], ": ") { // armor headers
		i++
	}
	var b64 strings.Builder
	for ; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "-----END PGP ") {
			break
		}
		if strings.HasPrefix(l, "=") && len(l) == 5 { // CRC-24
			continue
		}
		b64.WriteString(l)
	}
	der, err := base64.StdEncoding.DecodeString(b64.String())
	return der, err == nil && len(der) > 0
}

// pgpArmored reads the keys in one armored block.
func pgpArmored(text []byte) []keyInfo {
	if der, ok := dearmor(text); ok {
		return pgpPackets(der, false)
	}
	return nil
}

// PGPSecretKey is one secret key from an armored block or keyring: its strength and whether
// it's protected.
type PGPSecretKey struct {
	Info
	Encrypted bool
}

// PGPSecrets describes each secret key in an armored block or binary keyring, primary and
// subkeys, for the secrets findings.
func PGPSecrets(data []byte) []PGPSecretKey {
	var keys []keyInfo
	if bytes.HasPrefix(data, []byte("-----BEGIN PGP ")) {
		keys = pgpArmored(data)
	} else if isPGPKeyring(data) {
		keys = pgpPackets(data, true)
	}
	var out []PGPSecretKey
	for _, k := range keys {
		if k.kind == KindPrivate {
			out = append(out, PGPSecretKey{infoOf(k), k.encrypted})
		}
	}
	return out
}

// IsPGPSecretKeyring says whether data is a binary OpenPGP keyring holding a secret key.
func IsPGPSecretKeyring(data []byte) bool {
	if !isPGPKeyring(data) {
		return false
	}
	_, secret, ok := pgpRun(data, true)
	return ok && secret
}
