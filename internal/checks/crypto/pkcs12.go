package crypto

// PKCS #12 keystores (.p12, .pfx): a private key and its certificates in one file, usually
// behind a password. A keystore counts as unprotected only when its MAC checks out with an
// empty password, that's a fact rather than a guess. Contents are read with an empty
// password: the legacy 3DES/RC2 format through x/crypto, and the PBES2/AES format OpenSSL 3
// writes by default here, since x/crypto doesn't do it.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"hash"
	"math/big"

	"crypto/x509/pkix"

	"golang.org/x/crypto/pkcs12"
)

// OpenSSL writes 2,048 iterations, Java 10,000, and Java 11 up to 100,000. The caps keep a
// crafted keystore from making the scan derive keys for seconds. A keystore past maxIterations
// is treated as locked. maxBags counts every bag read and every decryption tried, failed ones
// included. Legacy keystores decoded by x/crypto's ToPEM aren't held to either cap yet.
const (
	maxIterations = 100_000
	maxBags       = 16
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidKeyBag        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedBag   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidX509Cert      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidPBES2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
)

type pfxASN struct {
	Version  int
	AuthSafe struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	MacData asn1.RawValue `asn1:"optional"`
}

type macDataASN struct {
	Mac struct {
		Algorithm pkix.AlgorithmIdentifier
		Digest    []byte
	}
	Salt       []byte
	Iterations int `asn1:"optional,default:1"`
}

type contentInfoASN struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type safeBagASN struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"explicit,tag:0"`
	Attrs asn1.RawValue `asn1:"optional,set"`
}

// pfxKeystore is what a PKCS #12 file gives up.
type pfxKeystore struct {
	keys      []keyInfo
	protected bool // the MAC doesn't verify with an empty password
}

// parsePFX reads a PKCS #12 file, or returns false if data isn't one.
func parsePFX(data []byte) (pfxKeystore, bool) {
	var pfx pfxASN
	if rest, err := asn1.Unmarshal(data, &pfx); err != nil || len(rest) > 0 || pfx.Version != 3 ||
		!pfx.AuthSafe.ContentType.Equal(oidData) {
		return pfxKeystore{}, false
	}
	var authSafe []byte
	if _, err := asn1.Unmarshal(pfx.AuthSafe.Content.Bytes, &authSafe); err != nil || !authSafeOK(authSafe) {
		return pfxKeystore{}, false
	}
	ks := pfxKeystore{}
	if len(pfx.MacData.FullBytes) > 0 {
		var md macDataASN
		if _, err := asn1.Unmarshal(pfx.MacData.FullBytes, &md); err != nil {
			return pfxKeystore{}, false
		}
		ks.protected = !emptyPasswordMAC(md, authSafe)
	}
	if ks.protected {
		return ks, true
	}
	// TODO(next release): ToPEM allows up to 1<<20 iterations per bag and any number of bags. A
	// crafted keystore whose MAC passes under maxIterations can stall the scan here. Fix: walk the
	// legacy bags first and treat the keystore as locked when one is over maxIterations or there
	// are more than maxBags. Later, read the legacy format here (3DES, RC2-40) and drop ToPEM.
	if blocks, err := pkcs12.ToPEM(data, ""); err == nil {
		for _, b := range blocks {
			switch b.Type {
			case "CERTIFICATE":
				if k, ok := parseCert(b.Bytes); ok {
					ks.keys = append(ks.keys, k)
				}
			case "PRIVATE KEY": // ToPEM's label, whatever the encoding (PKCS #1 or SEC 1) inside
				if k, ok := privateDER(b.Bytes); ok {
					ks.keys = append(ks.keys, k)
				}
			}
		}
		return ks, true
	}
	ks.keys = pfxContents(authSafe)
	return ks, true
}

// authSafeOK checks a keystore's contents are PKCS #7 data, encrypted or enveloped data. A MAC
// that fails reads as a password, this is what keeps a broken file from passing as locked.
func authSafeOK(authSafe []byte) bool {
	var infos []contentInfoASN
	if !unmarshalAll(authSafe, &infos) || len(infos) == 0 {
		return false
	}
	for _, ci := range infos {
		if !ci.ContentType.Equal(oidData) && !ci.ContentType.Equal(oidEncryptedData) && !ci.ContentType.Equal(oidEnvelopedData) {
			return false
		}
	}
	return true
}

// pfxItems lists what a keystore holds, each tagged with it. A locked keystore stands as one
// encrypted private key: nothing inside can be read.
func pfxItems(data []byte) ([]keyInfo, bool) {
	ks, ok := parsePFX(data)
	if !ok {
		return nil, false
	}
	var out []keyInfo
	for _, k := range ks.keys {
		k.keystore = "PKCS#12"
		out = append(out, k)
	}
	if ks.protected {
		out = append(out, keyInfo{kind: KindPrivate, alg: "unknown (encrypted PKCS#12)", raw: data,
			encrypted: true, keystore: "PKCS#12"})
	}
	return out, true
}

// emptyPasswordMAC checks the keystore's MAC against an empty password. Tools disagree on
// whether that's a BMPString holding just its terminator or no bytes at all, both are tried.
func emptyPasswordMAC(md macDataASN, authSafe []byte) bool {
	newHash := hashFor(md.Mac.Algorithm.Algorithm)
	if newHash == nil || md.Iterations < 1 || md.Iterations > maxIterations {
		return false
	}
	for _, pw := range [][]byte{{0, 0}, {}} {
		key := pkcs12KDF(newHash, pw, md.Salt, md.Iterations, newHash().Size())
		m := hmac.New(newHash, key)
		m.Write(authSafe)
		if hmac.Equal(m.Sum(nil), md.Mac.Digest) {
			return true
		}
	}
	return false
}

func hashFor(oid asn1.ObjectIdentifier) func() hash.Hash {
	switch DigestName(oid) {
	case "sha1":
		return sha1.New
	case "sha256":
		return sha256.New
	case "sha384":
		return sha512.New384
	case "sha512":
		return sha512.New
	}
	return nil
}

// pkcs12KDF is the key derivation of RFC 7292 appendix B.2, for MAC keys (ID 3).
func pkcs12KDF(newHash func() hash.Hash, pw, salt []byte, iter, size int) []byte {
	h := newHash()
	v := h.BlockSize()
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		out := make([]byte, v*((len(b)+v-1)/v))
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	d := make([]byte, v)
	for i := range d {
		d[i] = 3
	}
	i := append(fill(salt), fill(pw)...)
	var out []byte
	for len(out) < size {
		h.Reset()
		h.Write(d)
		h.Write(i)
		a := h.Sum(nil)
		for j := 1; j < iter; j++ {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		out = append(out, a...)
		if len(out) >= size {
			break
		}
		b := new(big.Int).SetBytes(fill(a)[:v])
		b.Add(b, big.NewInt(1))
		for k := 0; k < len(i); k += v {
			ij := new(big.Int).SetBytes(i[k : k+v])
			ij.Add(ij, b)
			bs := ij.Bytes()
			if len(bs) > v {
				bs = bs[len(bs)-v:]
			}
			copy(i[k:k+v], make([]byte, v))
			copy(i[k+v-len(bs):k+v], bs)
		}
	}
	return out[:size]
}

// pfxContents reads the safe bags with an empty password, for the PBES2 format.
func pfxContents(authSafe []byte) []keyInfo {
	var infos []contentInfoASN
	if _, err := asn1.Unmarshal(authSafe, &infos); err != nil {
		return nil
	}
	var out []keyInfo
	budget := maxBags
	spend := func() bool { budget--; return budget >= 0 }
	for _, ci := range infos {
		var bags []byte
		switch {
		case ci.ContentType.Equal(oidData):
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &bags); err != nil {
				continue
			}
		case ci.ContentType.Equal(oidEncryptedData):
			var ed struct {
				Version int
				Info    struct {
					ContentType asn1.ObjectIdentifier
					Algorithm   pkix.AlgorithmIdentifier
					Content     []byte `asn1:"optional,tag:0"`
				}
			}
			if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err != nil {
				continue
			}
			if !spend() {
				return out
			}
			plain, err := pbes2Decrypt(ed.Info.Algorithm, ed.Info.Content)
			if err != nil {
				continue
			}
			bags = plain
		default:
			continue
		}
		var list []safeBagASN
		if _, err := asn1.Unmarshal(bags, &list); err != nil {
			continue
		}
		for _, bag := range list {
			if !spend() {
				return out
			}
			switch {
			case bag.ID.Equal(oidKeyBag):
				out = append(out, parsePKCS8(bag.Value.Bytes))
			case bag.ID.Equal(oidShroudedBag):
				var epki struct {
					Algorithm pkix.AlgorithmIdentifier
					Data      []byte
				}
				if _, err := asn1.Unmarshal(bag.Value.Bytes, &epki); err != nil {
					continue
				}
				if der, err := pbes2Decrypt(epki.Algorithm, epki.Data); err == nil {
					out = append(out, parsePKCS8(der))
				}
			case bag.ID.Equal(oidCertBag):
				var cb struct {
					ID   asn1.ObjectIdentifier
					Cert []byte `asn1:"explicit,tag:0"`
				}
				if _, err := asn1.Unmarshal(bag.Value.Bytes, &cb); err == nil && cb.ID.Equal(oidX509Cert) {
					if k, ok := parseCert(cb.Cert); ok {
						out = append(out, k)
					}
				}
			}
		}
	}
	return out
}

var errPBES2 = errors.New("not a PBES2 scheme this reads")

// pbes2Decrypt decrypts PBES2 (PBKDF2 with HMAC, then AES-CBC) with an empty password.
func pbes2Decrypt(alg pkix.AlgorithmIdentifier, data []byte) ([]byte, error) {
	if !alg.Algorithm.Equal(oidPBES2) {
		return nil, errPBES2
	}
	var params struct {
		KDF pkix.AlgorithmIdentifier
		Enc pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &params); err != nil || !params.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, errPBES2
	}
	var kdf struct {
		Salt      []byte
		Iter      int
		KeyLength int                      `asn1:"optional"`
		PRF       pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil || kdf.Iter < 1 || kdf.Iter > maxIterations {
		return nil, errPBES2
	}
	prf := sha1.New
	switch kdf.PRF.Algorithm.String() {
	case "", "1.2.840.113549.2.7":
	case "1.2.840.113549.2.9":
		prf = sha256.New
	case "1.2.840.113549.2.10":
		prf = sha512.New384
	case "1.2.840.113549.2.11":
		prf = sha512.New
	default:
		return nil, errPBES2
	}
	keyLen := map[string]int{"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}[params.Enc.Algorithm.String()]
	var iv []byte
	if keyLen == 0 {
		return nil, errPBES2
	}
	if _, err := asn1.Unmarshal(params.Enc.Parameters.FullBytes, &iv); err != nil || len(iv) != aes.BlockSize {
		return nil, errPBES2
	}
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errPBES2
	}
	key, err := pbkdf2.Key(prf, "", kdf.Salt, kdf.Iter, keyLen)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errPBES2
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, data)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > aes.BlockSize {
		return nil, errPBES2
	}
	return out[:len(out)-pad], nil
}

// DescribePFX grades each private key in a PKCS #12 file for the secrets findings. ok is
// false when data isn't a keystore; protected when its password isn't empty, and then nothing
// inside can be read.
func DescribePFX(data []byte) (keys []Info, protected, ok bool) {
	ks, ok := parsePFX(data)
	if !ok {
		return nil, false, false
	}
	for _, k := range ks.keys {
		if k.kind == KindPrivate {
			keys = append(keys, infoOf(k))
		}
	}
	return keys, ks.protected, true
}
