package crypto

// Private keys compiled into ELF files: executables, libraries and kernel modules.
//
// Two forms can be found for certain. A PEM block is text, so it either parses or it doesn't.
// A DER key is raw bytes, so a candidate is only kept if the maths holds: for RSA n = p·q (the
// standard library checks this), for EC the stored public point must be d·G, and for DSA
// y = g^x mod p. A bare key in a C array has no structure to check, so it isn't attempted.
// Public keys and certificates in binaries are left alone: they're usually meant to be there.

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"debug/elf"
	"encoding/asn1"
	"io"
	"math/big"
	"os"
	"sort"

	"golang.org/x/crypto/ssh"
)

// Binaries are read in windows, so their size doesn't matter. Windows overlap by more than the
// longest key accepted (a PEM block is at most pemMaxBlock), so a key across a boundary is
// still seen whole in one of them.
var (
	elfWindow  int64 = 8 << 20
	elfOverlap int64 = 128 << 10
)

// A safety net for a pathological file. Real binaries have a few dozen DER candidates at most
// (47 in the largest of 1,500 checked), so this is never reached in practice.
const maxDERCandidates = 100_000

// EmbeddedKey is a private key found inside an ELF file.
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

// ScanELF finds the private keys in an ELF file, in file order, reading it a window at a time.
func ScanELF(path string) ([]EmbeddedKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	buf := make([]byte, min(size, elfWindow))
	var out []EmbeddedKey
	for base := int64(0); base < size; base += elfWindow - elfOverlap {
		n, err := f.ReadAt(buf, base)
		if err != nil && err != io.EOF {
			return out, err
		}
		last := base+int64(n) >= size
		for _, e := range embeddedKeys(buf[:n]) {
			// A key starting in the overlap is left for the next window, which sees it whole.
			if !last && e.Offset >= elfWindow-elfOverlap {
				continue
			}
			e.Offset += base
			e.End += base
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
	return out, nil
}

// EmbeddedKeys finds the private keys in an ELF file's contents held in memory.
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
		if !privateLabels[label] {
			continue
		}
		if k, ok := validPEM(label, data[start:stop]); ok {
			out = append(out, EmbeddedKey{Offset: int64(start), End: int64(stop), Format: "PEM", Encrypted: k.encrypted,
				Raw: data[start:stop], key: k})
			taken = append(taken, [2]int{start, stop})
		}
	}
	out = append(out, derKeys(data, taken)...)
	sort.Slice(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	return out
}

// checkable are the key types the standard library can prove consistent.
var checkable = map[string]bool{"P-224": true, "P-256": true, "P-384": true, "P-521": true}

// validPEM parses a private key block and decides whether it is a real key. The armour is
// unambiguous text, so a block that parses is kept; where the standard library can also check
// the maths (RSA, the NIST curves, Ed25519, DSA), a key that fails is dropped as corrupt. An
// encrypted key, or one on a curve Go doesn't implement, is kept on its structure alone.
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
	case k.alg == "RSA", k.alg == "Ed25519", k.alg == "EC" && checkable[k.curve]:
		v, ok := validDER(b.Bytes)
		return v, ok
	}
	return k, true
}

// derKeys looks for DER private keys. Every format starts with a SEQUENCE and a small version
// INTEGER, which is rare enough in machine code to keep the candidates few.
func derKeys(data []byte, taken [][2]int) []EmbeddedKey {
	var out []EmbeddedKey
	candidates := 0
	inTaken := func(i int) bool {
		for _, r := range taken {
			if i >= r[0] && i < r[1] {
				return true
			}
		}
		return false
	}
	for i := 0; i+8 < len(data); i++ {
		if data[i] != 0x30 {
			continue
		}
		total, hdr := derLength(data[i:])
		if total == 0 || i+total > len(data) {
			continue
		}
		// version INTEGER: 0 for PKCS#1 and PKCS#8, 1 for SEC1
		v := data[i+hdr:]
		if len(v) < 4 || v[0] != 0x02 || v[1] != 0x01 || v[2] > 1 {
			continue
		}
		if inTaken(i) {
			continue
		}
		if candidates++; candidates > maxDERCandidates {
			break
		}
		if k, ok := validDER(data[i : i+total]); ok {
			out = append(out, EmbeddedKey{Offset: int64(i), End: int64(i + total), Format: "DER", Raw: data[i : i+total], key: k})
			i += total - 1
		}
	}
	return out
}

// derLength reads a SEQUENCE header and returns the whole element's length and the header's.
// Keys are at least 46 bytes (Ed25519 in PKCS#8) and well under 16 MiB.
func derLength(b []byte) (total, hdr int) {
	if len(b) < 2 {
		return 0, 0
	}
	n, h := 0, 2
	switch l := b[1]; {
	case l < 0x80:
		n = int(l)
	case l == 0x81 && len(b) > 2:
		n, h = int(b[2]), 3
	case l == 0x82 && len(b) > 3:
		n, h = int(b[2])<<8|int(b[3]), 4
	case l == 0x83 && len(b) > 4:
		n, h = int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
	default:
		return 0, 0
	}
	if n+h < 46 {
		return 0, 0
	}
	return n + h, h
}

// validDER parses a DER private key in any of the three formats and checks it is consistent.
func validDER(der []byte) (keyInfo, bool) {
	if priv, err := x509.ParsePKCS1PrivateKey(der); err == nil { // validates n = p·q
		return fromPrivate(priv)
	}
	if priv, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		switch p := priv.(type) {
		case *ecdsa.PrivateKey:
			var outer pkcs8
			if _, err := asn1.Unmarshal(der, &outer); err != nil || !publicMatches(outer.PrivateKey, p) {
				return keyInfo{}, false
			}
		case *rsa.PrivateKey, ed25519.PrivateKey:
			// RSA is checked by the parser; any 32-byte seed is a valid Ed25519 key, and the
			// fixed PKCS#8 wrapper around it is what makes the match certain.
		default:
			return keyInfo{}, false
		}
		return fromPrivate(priv)
	}
	if priv, err := x509.ParseECPrivateKey(der); err == nil {
		if !publicMatches(der, priv) {
			return keyInfo{}, false
		}
		return fromPrivate(priv)
	}
	return keyInfo{}, false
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

// validDSA checks a DSA key's y = g^x mod p.
func validDSA(der []byte) bool {
	var k struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil || k.P == nil || k.G == nil || k.X == nil || k.Y == nil {
		return false
	}
	pub := dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y}
	return new(big.Int).Exp(pub.G, k.X, pub.P).Cmp(pub.Y) == 0
}
