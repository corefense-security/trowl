package crypto

// Keys and certificates compiled into ELF files: executables, libraries and kernel modules.
//
// Two forms can be found for certain. A PEM block is text, it either parses or it doesn't.
// A DER object is raw bytes, a candidate is only kept if der.go can prove what it is, by its
// maths or by an algorithm OID with every length agreeing. A bare key in a C array has no
// structure to check, it isn't attempted.
//
// Private keys are exposure (the secrets check reports them). Public keys and certificates are
// usually meant to be there, but they are what the device verifies updates and peers with,
// their strength goes in the inventory like any other key's.

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"debug/elf"
	"encoding/asn1"
	"encoding/hex"
	"io"
	"math/big"
	"os"
	"sort"

	"golang.org/x/crypto/ssh"
)

// Binaries are read in windows, their size doesn't matter. Windows overlap by more than the
// longest key accepted (a PEM block is at most pemMaxBlock), a key across a boundary is
// still seen whole in one of them.
var (
	elfWindow  int64 = 8 << 20
	elfOverlap int64 = 128 << 10
)

// A safety net for a pathological file. Real binaries have a few dozen DER candidates at most
// (47 in the largest of 1,500 checked), this is never reached in practice.
const maxDERCandidates = 100_000

// EmbeddedKey is a key, certificate, certificate request or set of DH parameters found inside
// an ELF file.
type EmbeddedKey struct {
	Offset, End int64  // byte positions in the file, not addresses
	Format      string // "PEM" or "DER"
	Encrypted   bool
	Raw         []byte // the key's bytes as they sit in the file, for the finding's hash
	Where       Location
	key         keyInfo
}

// Location names the ELF section a key sits in, which says what kind of data it was (a const in
// .rodata, a writable global in .data) and is how objdump and disassemblers find it.
type Location struct {
	Section       string // "" when the file has no section headers, or the key sits outside them
	SectionOffset int64  // from the start of the section
}

// locate finds the section holding a file offset.
func locate(f *elf.File, off int64) Location {
	if f == nil {
		return Location{}
	}
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NOBITS || s.Type == elf.SHT_NULL || s.Size == 0 {
			continue
		}
		if start := int64(s.Offset); off >= start && off < start+int64(s.Size) {
			return Location{Section: s.Name, SectionOffset: off - start}
		}
	}
	return Location{}
}

// Info grades the key, for the secrets finding.
func (e EmbeddedKey) Info() Info { return infoOf(e.key) }

// Private says whether it is a private key, which the secrets check reports.
func (e EmbeddedKey) Private() bool { return e.key.kind == KindPrivate }

// IsELF says whether data starts like an ELF file.
func IsELF(data []byte) bool { return bytes.HasPrefix(data, elfMagic) }

// IsELFFile says whether the file at path starts like an ELF file.
func IsELFFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, len(elfMagic))
	n, _ := io.ReadFull(f, head)
	return IsELF(head[:n])
}

// ScanELF finds the keys and certificates in an ELF file, in file order, reading it a window at
// a time.
func ScanELF(path string) ([]EmbeddedKey, error) {
	found, _, err := scanELF(path)
	return found, err
}

// scanELF is ScanELF that also hashes the file on the way, a binary carrying a CA bundle
// can be told apart from a copy of the same binary.
func scanELF(path string) ([]EmbeddedKey, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	size := fi.Size()
	buf := make([]byte, min(size, elfWindow))
	sum := sha256.New()
	var out []EmbeddedKey
	// Where objects found in earlier windows end. One starting before that is nested in one of
	// them. A keystore's items share an offset, so only earlier windows' objects count.
	claimed := int64(0)
	for base := int64(0); base < size; base += elfWindow - elfOverlap {
		n, err := f.ReadAt(buf, base)
		if err != nil && err != io.EOF {
			return out, "", err
		}
		last := base+int64(n) >= size
		if last {
			sum.Write(buf[:n])
		} else {
			sum.Write(buf[:elfWindow-elfOverlap]) // the overlap is hashed with the next window
		}
		before := claimed
		for _, e := range embeddedKeys(buf[:n]) {
			// A key starting in the overlap is left for the next window, which sees it whole.
			if !last && e.Offset >= elfWindow-elfOverlap {
				continue
			}
			e.Offset += base
			e.End += base
			if e.Offset < before {
				continue
			}
			claimed = max(claimed, e.End)
			e.Raw = append([]byte(nil), e.Raw...)
			out = append(out, e)
		}
		if last {
			break
		}
	}
	if len(out) > 0 {
		// A malformed header just leaves the keys with their file offsets.
		ef, _ := elf.NewFile(f)
		for i := range out {
			out[i].Where = locate(ef, out[i].Offset)
		}
	}
	return out, hex.EncodeToString(sum.Sum(nil)), nil
}

// EmbeddedKeys finds the keys and certificates in an ELF file's contents held in memory.
func EmbeddedKeys(data []byte) []EmbeddedKey {
	if !IsELF(data) {
		return nil
	}
	return embeddedKeys(data)
}

// embeddedKeys searches one stretch of a binary. Offsets are relative to it.
func embeddedKeys(data []byte) []EmbeddedKey {
	var out []EmbeddedKey
	var taken [][2]int // byte ranges already claimed by a PEM block
	pos := 0
	for pos < len(data) {
		loc := pemBegin.FindSubmatchIndex(data[pos:])
		if loc == nil {
			break
		}
		start, bodyStart := pos+loc[0], pos+loc[1]
		label := string(data[pos+loc[2] : pos+loc[3]])
		end := []byte("-----END " + label + "-----")
		i := bytes.Index(data[bodyStart:min(len(data), bodyStart+pemMaxBlock)], end)
		if i < 0 {
			pos = bodyStart
			continue
		}
		stop := bodyStart + i + len(end)
		pos = stop
		var k keyInfo
		var ok bool
		if privateLabels[label] {
			k, ok = validPEM(label, data[start:stop])
		} else {
			// Public keys, certificates, requests, DH parameters: the armour says what it is.
			k, ok = fromPEM(pemBlock{label, data[start:stop]})
		}
		if ok {
			out = append(out, EmbeddedKey{Offset: int64(start), End: int64(stop), Format: "PEM", Encrypted: k.encrypted,
				Raw: data[start:stop], key: k})
			taken = append(taken, [2]int{start, stop})
		}
	}
	jwks := jwkObjects(data, taken)
	for _, e := range jwks {
		taken = append(taken, [2]int{int(e.Offset), int(e.End)})
	}
	out = append(out, jwks...)
	out = append(out, derObjects(data, taken)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	return out
}

// checkable are the key types the standard library can prove consistent.
var checkable = map[string]bool{"P-224": true, "P-256": true, "P-384": true, "P-521": true}

// validPEM parses a private key block and decides whether it is a real key. The armour is
// unambiguous text, a block that parses is kept; where der.go can check it (the maths for
// RSA, the NIST curves, Ed25519 and DSA, the sizes for the rest), a key that fails is dropped
// as corrupt. An encrypted key, or one der.go has no check for, is kept on its structure alone.
func validPEM(label string, text []byte) (keyInfo, bool) {
	b := decodePEM(text)
	if b == nil {
		return keyInfo{}, false
	}
	k := parsePrivatePEM(label, b)
	switch {
	case k.encrypted:
		return k, true
	case k.alg == "unknown":
		return keyInfo{}, false
	case label == "OPENSSH PRIVATE KEY":
		_, err := ssh.ParseRawPrivateKey(append(append([]byte{}, text...), '\n'))
		_, unsupported := err.(*ssh.PassphraseMissingError)
		return k, err == nil || unsupported
	case k.alg == "DSA":
		if label == "DSA PRIVATE KEY" {
			return k, validDSA(b.Bytes)
		}
		return k, k.spki != nil // PKCS#8 DSA: y was worked out from x
	}
	if v, ok := privateDER(b.Bytes); ok {
		return v, true
	}
	// Keys the maths could have confirmed but didn't are corrupt.
	if k.alg == "RSA" || k.alg == "Ed25519" || k.alg == "EC" && checkable[k.curve] {
		return keyInfo{}, false
	}
	return k, true
}

// derObjects looks for DER objects. Each candidate is a SEQUENCE whose first bytes inside fit
// one of the shapes derObject knows, which keeps the candidates few among machine code; each is
// then kept only if derObject can prove what it is. An object longer than the window overlap
// could straddle two windows and be missed in both, none is accepted (no key is that big).
func derObjects(data []byte, taken [][2]int) []EmbeddedKey {
	var out []EmbeddedKey
	candidates := 0
	for i := 0; i+minDER <= len(data); i++ {
		if data[i] != 0x30 {
			continue
		}
		n, h, ok := derHeader(data[i:])
		total := n + h
		if !ok || total < minDER || int64(total) > elfOverlap || i+total > len(data) || !derShape(data[i+h:i+total]) {
			continue
		}
		if inRanges(taken, i) {
			continue
		}
		if candidates++; candidates > maxDERCandidates {
			break
		}
		raw := data[i : i+total]
		if v := data[i+h:]; v[0] == 0x02 && v[1] == 0x01 && v[2] == 3 { // a PKCS #12 keystore
			if items, ok := pfxItems(raw); ok {
				for _, k := range items {
					out = append(out, EmbeddedKey{Offset: int64(i), End: int64(i + total), Format: "PKCS#12",
						Encrypted: k.encrypted, Raw: raw, key: k})
				}
				i += total - 1
			}
			continue
		}
		if k, ok := derObject(raw); ok {
			out = append(out, EmbeddedKey{Offset: int64(i), End: int64(i + total), Format: "DER", Encrypted: k.encrypted,
				Raw: data[i : i+total], key: k})
			i += total - 1
		}
	}
	return out
}

// The smallest object looked for: a compressed secp112 point in an SPKI, 38 bytes.
const minDER = 38

// derShape is derObject's first test, cheap enough to run at every 0x30 in a binary: a version
// INTEGER (a private key, or 3 for a PKCS #12 keystore), a big INTEGER (DH parameters, a PKCS #1 public key), or a SEQUENCE
// opening with an OID (an SPKI, an encrypted key) or a certificate's or request's first field.
func derShape(in []byte) bool {
	if len(in) < 3 {
		return false
	}
	switch {
	case in[0] == 0x02:
		return in[1] == 0x01 && (in[2] <= 1 || in[2] == 3) || in[1] == 0x81 || in[1] == 0x82
	case in[0] == 0x30:
		_, h, ok := derHeader(in)
		return ok && h < len(in) && (in[h] == 0x06 || in[h] == 0xa0 || in[h] == 0x02)
	}
	return false
}

// publicMatches checks a SEC1 key's stored public point against d·G. A key that leaves the
// point out passes: d is in range, which the parser already checked.
func publicMatches(sec1 []byte, priv *ecdsa.PrivateKey) bool {
	var ec ecPrivateKey
	if _, err := asn1.Unmarshal(sec1, &ec); err != nil {
		return false
	}
	if len(ec.PublicKey.Bytes) == 0 {
		return true
	}
	stored := ec.PublicKey.Bytes
	if stored[0] == 2 || stored[0] == 3 { // compressed point
		return bytes.Equal(stored, elliptic.MarshalCompressed(priv.Curve, priv.X, priv.Y))
	}
	return bytes.Equal(stored, elliptic.Marshal(priv.Curve, priv.X, priv.Y))
}

// validDSA checks a DSA key's y = g^x mod p, on a group dsaGroup accepts.
func validDSA(der []byte) bool {
	var k opensslDSAKey
	if _, err := asn1.Unmarshal(der, &k); err != nil || !dsaGroup(k.P, k.Q, k.G) || !inRange(k.X, k.Q) || k.Y == nil {
		return false
	}
	pub := dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y}
	return new(big.Int).Exp(pub.G, k.X, pub.P).Cmp(pub.Y) == 0
}
