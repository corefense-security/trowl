package crypto

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // only to read DSA keys that ship in images
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// The kinds of thing a key turns up as.
const (
	KindPrivate      = "private-key"
	KindCert         = "certificate"
	KindPublic       = "public-key"
	KindSSHPublic    = "ssh-public-key"
	KindModuleSigner = "module-signer"
	KindCSR          = "certificate-request"
	KindDHParams     = "dh-parameters"
	KindPGPPublic    = "pgp-public-key"
)

// keyInfo is what one key, public key or certificate in a file tells us.
type keyInfo struct {
	kind      string
	alg       string
	bits      int
	curve     string
	spki      []byte // DER SubjectPublicKeyInfo, nil when it can't be worked out
	raw       []byte // hashed for an id when there's no SPKI
	encrypted bool
	cert      *certInfo
	sk        bool     // an SSH key held on a FIDO security key
	pgp       *pgpInfo // set for OpenPGP keys
	keystore  string   // set for keys read out of a PKCS#12 file: its format
	form      string   // what holds it, such as "PEM certificate" or "Service account"
}

type certInfo struct {
	fingerprint     string // SHA-256 of the DER certificate
	subject, issuer string
	sigAlg, sigHash string
	selfSigned      bool
	isCA            bool
	notAfter        string    // YYYY-MM-DD, "" if unreadable
	expires         time.Time // the full notAfter, zero if unreadable
}

// id is how the inventory dedupes keys: the SPKI's SHA-256 when there is one, else a hash of
// whatever bytes we had.
func (k keyInfo) id() (id, spki string) {
	if k.spki != nil {
		s := sha256.Sum256(k.spki)
		h := hex.EncodeToString(s[:])
		return h, h
	}
	s := sha256.Sum256(k.raw)
	return "sha256:" + hex.EncodeToString(s[:]), ""
}

type spkiASN struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// describeSPKI reads the algorithm, size and curve out of a DER SubjectPublicKeyInfo.
func describeSPKI(der []byte) (alg string, bits int, curveName string, ok bool) {
	var s spkiASN
	if rest, err := asn1.Unmarshal(der, &s); err != nil || len(rest) > 0 {
		return "", 0, "", false
	}
	oid, params := s.Algorithm.Algorithm, s.Algorithm.Parameters.FullBytes
	switch {
	case oid.Equal(oidRSA), oid.Equal(oidRSAPSS):
		var k struct{ N, E *big.Int }
		if _, err := asn1.Unmarshal(s.PublicKey.Bytes, &k); err != nil || k.N == nil {
			return "RSA", 0, "", true
		}
		return "RSA", k.N.BitLen(), "", true
	case oid.Equal(oidDSA):
		var p struct{ P, Q, G *big.Int }
		if _, err := asn1.Unmarshal(params, &p); err != nil || p.P == nil {
			return "DSA", 0, "", true
		}
		return "DSA", p.P.BitLen(), "", true
	case oid.Equal(oidEC), oid.Equal(oidSM2):
		var named asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(params, &named); err != nil {
			return "EC", 0, "explicit parameters", true
		}
		if c, ok := curves[named.String()]; ok {
			return "EC", c.bits, c.name, true
		}
		return "EC", 0, named.String(), true
	case oid.Equal(oidEd25519):
		return "Ed25519", 256, "", true
	case oid.Equal(oidX25519):
		return "X25519", 256, "", true
	case oid.Equal(oidEd448):
		return "Ed448", 448, "", true
	case oid.Equal(oidX448):
		return "X448", 448, "", true
	case oid.Equal(oidDHX942), oid.Equal(oidDHPKCS3):
		if p, _ := dhParams(params); p != nil {
			return "DH", p.BitLen(), "", true
		}
		return "DH", 0, "", true
	}
	if g, ok := gost[oid.String()]; ok {
		return g.name, g.bits, "", true
	}
	if pq := pqAlg(oid); pq != "" {
		return pq, 0, "", true
	}
	return "unknown (" + oid.String() + ")", 0, "", true
}

// fromSPKI fills in a keyInfo from an SPKI.
func fromSPKI(kind string, der []byte) (keyInfo, bool) {
	alg, bits, c, ok := describeSPKI(der)
	if !ok {
		return keyInfo{}, false
	}
	return keyInfo{kind: kind, alg: alg, bits: bits, curve: c, spki: sameSPKI(der), raw: der}, true
}

// sameSPKI rewrites an SM2 key named by its curve OID the usual way (id-ecPublicKey, curve as
// parameter), for its id to match the same key written by another encoder.
func sameSPKI(der []byte) []byte {
	var s spkiASN
	if _, err := asn1.Unmarshal(der, &s); err != nil || !s.Algorithm.Algorithm.Equal(oidSM2) {
		return der
	}
	if spki := ecSPKI(oidSM2, s.PublicKey.Bytes); spki != nil {
		return spki
	}
	return der
}

// marshalPublic encodes a public key as an SPKI. The standard library has no DSA encoder,
// that one is built by hand.
func marshalPublic(pub any) []byte {
	if k, ok := pub.(*dsa.PublicKey); ok {
		params, _ := asn1.Marshal(struct{ P, Q, G *big.Int }{k.P, k.Q, k.G})
		y, _ := asn1.Marshal(k.Y)
		der, err := asn1.Marshal(spkiASN{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidDSA, Parameters: asn1.RawValue{FullBytes: params}},
			PublicKey: asn1.BitString{Bytes: y, BitLength: len(y) * 8},
		})
		if err != nil {
			return nil
		}
		return der
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	return der
}

// ecSPKI builds the SPKI for a point on a named curve. Done by hand so curves Go can't do maths
// on (secp256k1, brainpool) still get one.
func ecSPKI(curveOID asn1.ObjectIdentifier, point []byte) []byte {
	params, _ := asn1.Marshal(curveOID)
	der, err := asn1.Marshal(spkiASN{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidEC, Parameters: asn1.RawValue{FullBytes: params}},
		PublicKey: asn1.BitString{Bytes: point, BitLength: len(point) * 8},
	})
	if err != nil {
		return nil
	}
	return der
}

func publicOf(priv any) any {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	case *ecdh.PrivateKey:
		return k.PublicKey()
	}
	return nil
}

// fromPrivate turns a parsed private key into its public half's keyInfo.
func fromPrivate(priv any) (keyInfo, bool) {
	der := marshalPublic(publicOf(priv))
	if der == nil {
		return keyInfo{}, false
	}
	k, ok := fromSPKI(KindPrivate, der)
	return k, ok
}

type ecPrivateKey struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

// parseSEC1 reads an EC private key. curveOID comes from the PKCS#8 wrapper when the inner key
// leaves it out. Without the public point (it's optional) there's no SPKI, but the curve is
// still known.
func parseSEC1(der []byte, curveOID asn1.ObjectIdentifier) keyInfo {
	k := keyInfo{kind: KindPrivate, alg: "EC", raw: der}
	var ec ecPrivateKey
	if _, err := asn1.Unmarshal(der, &ec); err != nil {
		return k
	}
	if len(ec.Curve) > 0 {
		curveOID = ec.Curve
	}
	if c, ok := curves[curveOID.String()]; ok {
		k.bits, k.curve = c.bits, c.name
	} else if len(curveOID) > 0 {
		k.curve = curveOID.String()
	}
	if len(ec.PublicKey.Bytes) > 0 && len(curveOID) > 0 {
		k.spki = ecSPKI(curveOID, ec.PublicKey.Bytes)
	} else if priv, err := x509.ParseECPrivateKey(der); err == nil {
		k.spki = marshalPublic(&priv.PublicKey)
	}
	return k
}

type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// parsePKCS8 reads an unencrypted PKCS#8 key. The standard library handles the common
// algorithms; the rest are read by OID so they still get a name.
func parsePKCS8(der []byte) keyInfo {
	if priv, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if k, ok := fromPrivate(priv); ok {
			return k
		}
	}
	var p pkcs8
	if _, err := asn1.Unmarshal(der, &p); err != nil {
		return keyInfo{kind: KindPrivate, alg: "unknown", raw: der}
	}
	oid := p.Algo.Algorithm
	switch {
	case oid.Equal(oidEC), oid.Equal(oidSM2):
		var named asn1.ObjectIdentifier
		asn1.Unmarshal(p.Algo.Parameters.FullBytes, &named)
		k := parseSEC1(p.PrivateKey, named)
		k.raw = der
		return k
	case oid.Equal(oidDSA):
		var params struct{ P, Q, G *big.Int }
		var x *big.Int
		if _, err := asn1.Unmarshal(p.Algo.Parameters.FullBytes, &params); err == nil && params.P != nil {
			k := keyInfo{kind: KindPrivate, alg: "DSA", bits: params.P.BitLen(), raw: der}
			if _, err := asn1.Unmarshal(p.PrivateKey, &x); err == nil && modulus(params.P) && dsaOrder(params.Q) && inRange(x, params.Q) && params.G != nil {
				// PKCS#8 keeps only x, work out y = g^x mod p for the SPKI. x < q keeps it short.
				y := new(big.Int).Exp(params.G, x, params.P)
				k.spki = marshalPublic(&dsa.PublicKey{Parameters: dsa.Parameters{P: params.P, Q: params.Q, G: params.G}, Y: y})
			}
			return k
		}
		return keyInfo{kind: KindPrivate, alg: "DSA", raw: der}
	case oid.Equal(oidDHX942), oid.Equal(oidDHPKCS3):
		k := keyInfo{kind: KindPrivate, alg: "DH", raw: der}
		params := p.Algo.Parameters.FullBytes
		mod, g := dhParams(params)
		var x *big.Int
		if mod != nil && g != nil {
			k.bits = mod.BitLen()
			bound := mod
			if ints := derInts(params); oid.Equal(oidDHX942) && len(ints) >= 3 {
				bound = ints[2] // x lies below q
			}
			if _, err := asn1.Unmarshal(p.PrivateKey, &x); err == nil && modulus(mod) && mod.BitLen() <= maxDHBits && inRange(x, mod) && inRange(x, bound) {
				// Like DSA, the private key is only x; the SPKI needs y = g^x mod p.
				k.spki = dhSPKI(oid, params, new(big.Int).Exp(g, x, mod))
			}
		}
		return k
	case oid.Equal(oidEd448):
		return keyInfo{kind: KindPrivate, alg: "Ed448", bits: 448, raw: der}
	case oid.Equal(oidX448):
		return keyInfo{kind: KindPrivate, alg: "X448", bits: 448, raw: der}
	case oid.Equal(oidRSA), oid.Equal(oidRSAPSS):
		if priv, err := x509.ParsePKCS1PrivateKey(p.PrivateKey); err == nil {
			if k, ok := fromPrivate(priv); ok {
				return k
			}
		}
		return keyInfo{kind: KindPrivate, alg: "RSA", raw: der}
	}
	if pq := pqAlg(oid); pq != "" {
		// The public key, and so the SPKI that ties this key to its certificate, comes from the
		// key itself where the format allows, else from RFC 5958's optional copy alongside it.
		k := keyInfo{kind: KindPrivate, alg: pq, raw: der}
		var pub []byte
		if seed, expanded, ok := pqKeyParts(pq, p.PrivateKey); ok {
			pub, _ = pqPublic(pq, seed, expanded)
		}
		var v2 oneAsymmetricKey
		if pub == nil && unmarshalAll(der, &v2) && pqPublicOK(pq, v2.PublicKey.Bytes) {
			pub = v2.PublicKey.Bytes
		}
		if pub != nil {
			if spki, err := asn1.Marshal(spkiASN{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
				PublicKey: asn1.BitString{Bytes: pub, BitLength: 8 * len(pub)}}); err == nil {
				k.spki = spki
			}
		}
		return k
	}
	if g, ok := gost[oid.String()]; ok {
		return keyInfo{kind: KindPrivate, alg: g.name, bits: g.bits, raw: der}
	}
	return keyInfo{kind: KindPrivate, alg: "unknown (" + oid.String() + ")", raw: der}
}

// dhParams reads p and g from DH domain parameters, PKCS #3 (p, g, l) or X9.42 (p, g, q, ...).
// Both start with p and g.
func dhParams(der []byte) (p, g *big.Int) {
	ints := derInts(der)
	switch len(ints) {
	case 0:
		return nil, nil
	case 1:
		return ints[0], nil
	}
	return ints[0], ints[1]
}

// dhSPKI builds a DH SubjectPublicKeyInfo, which the standard library can't.
func dhSPKI(oid asn1.ObjectIdentifier, params []byte, y *big.Int) []byte {
	yDER, err := asn1.Marshal(y)
	if err != nil {
		return nil
	}
	der, err := asn1.Marshal(spkiASN{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.RawValue{FullBytes: params}},
		PublicKey: asn1.BitString{Bytes: yDER, BitLength: len(yDER) * 8},
	})
	if err != nil {
		return nil
	}
	return der
}

// fromDHParams reads a "DH PARAMETERS" or "X9.42 DH PARAMETERS" block. Parameters aren't a
// key, but a group under 2048 bits weakens every exchange made with it (Logjam).
func fromDHParams(der []byte) (keyInfo, bool) {
	p, _ := dhParams(der)
	if p == nil {
		return keyInfo{}, false
	}
	return keyInfo{kind: KindDHParams, alg: "DH", bits: p.BitLen(), raw: der}, true
}

// csrASN is a PKCS #10 certificate request.
type csrASN struct {
	Info struct {
		Version int
		Subject asn1.RawValue
		SPKI    asn1.RawValue
		Attrs   asn1.RawValue `asn1:"optional,tag:0"`
	}
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

// fromCSR reads the public key out of a PKCS #10 certificate request.
func fromCSR(der []byte) (keyInfo, bool) {
	var csr csrASN
	if _, err := asn1.Unmarshal(der, &csr); err != nil {
		return keyInfo{}, false
	}
	return fromSPKI(KindCSR, csr.Info.SPKI.FullBytes)
}

// readSSHString reads one length-prefixed string of the SSH wire format.
func readSSHString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// fromSSHWire reads a public key in SSH wire format, as in authorized_keys, PuTTY files and
// the OpenSSH private key header.
func fromSSHWire(kind string, wire []byte) (keyInfo, bool) {
	pk, err := ssh.ParsePublicKey(wire)
	if err != nil {
		name, _, ok := readSSHString(wire)
		if !ok || len(name) == 0 {
			return keyInfo{}, false
		}
		return keyInfo{kind: kind, alg: sshAlg(string(name)), raw: wire}, true
	}
	if c, ok := pk.(*ssh.Certificate); ok {
		pk = c.Key
	}
	sk := strings.HasPrefix(pk.Type(), "sk-") // held on a FIDO security key
	cpk, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return keyInfo{kind: kind, alg: sshAlg(pk.Type()), raw: wire, sk: sk}, true
	}
	der := marshalPublic(cpk.CryptoPublicKey())
	if der == nil {
		return keyInfo{kind: kind, alg: sshAlg(pk.Type()), raw: wire, sk: sk}, true
	}
	k, ok := fromSPKI(kind, der)
	k.sk = sk
	return k, ok
}

const opensshMagic = "openssh-key-v1\x00"

// parseOpenSSH reads the openssh-key-v1 header. The public key sits there in the clear even
// when the private part is encrypted, an encrypted key still gets its algorithm and size.
func parseOpenSSH(der []byte) keyInfo {
	fail := keyInfo{kind: KindPrivate, alg: "unknown", raw: der}
	if !bytes.HasPrefix(der, []byte(opensshMagic)) {
		return fail
	}
	rest := der[len(opensshMagic):]
	cipher, rest, ok := readSSHString(rest)
	if !ok {
		return fail
	}
	for i := 0; i < 2 && ok; i++ { // kdfname, kdfoptions
		_, rest, ok = readSSHString(rest)
	}
	if !ok || len(rest) < 4 {
		return fail
	}
	rest = rest[4:] // number of keys; always 1 in practice
	pub, _, ok := readSSHString(rest)
	if !ok {
		return fail
	}
	k, ok := fromSSHWire(KindPrivate, pub)
	if !ok {
		return fail
	}
	k.encrypted = string(cipher) != "none"
	return k
}

// parsePrivatePEM reads a private key block by its PEM label.
func parsePrivatePEM(label string, b *pem.Block) keyInfo {
	if strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") {
		// Old-style OpenSSL encryption hides everything but the algorithm in the label.
		alg := map[string]string{"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA"}[label]
		if alg == "" {
			alg = "unknown (encrypted)"
		}
		return keyInfo{kind: KindPrivate, alg: alg, encrypted: true, raw: b.Bytes}
	}
	switch label {
	case "RSA PRIVATE KEY":
		if priv, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			if k, ok := fromPrivate(priv); ok {
				return k
			}
		}
		return keyInfo{kind: KindPrivate, alg: "RSA", raw: b.Bytes}
	case "EC PRIVATE KEY":
		return parseSEC1(b.Bytes, nil)
	case "DSA PRIVATE KEY":
		return opensslDSA(b.Bytes)
	case "ENCRYPTED PRIVATE KEY":
		return keyInfo{kind: KindPrivate, alg: "unknown (encrypted)", encrypted: true, raw: b.Bytes}
	case "OPENSSH PRIVATE KEY":
		return parseOpenSSH(b.Bytes)
	}
	return parsePKCS8(b.Bytes) // "PRIVATE KEY", and the odd "ED25519 PRIVATE KEY"
}

type rawCert struct {
	TBS struct {
		Raw      asn1.RawContent
		Version  int `asn1:"optional,explicit,default:0,tag:0"`
		Serial   asn1.RawValue
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity asn1.RawValue
		Subject  asn1.RawValue
		SPKI     asn1.RawValue
	}
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

func nameString(raw []byte) string {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdn); err != nil {
		return ""
	}
	var n pkix.Name
	n.FillFromRDNSequence(&rdn)
	return n.String()
}

// parseCert reads a DER certificate. The fields we grade on are read by hand, certificates
// the standard library rejects (unknown algorithms, odd encodings) are still covered; the
// extras come from crypto/x509 when it can parse them.
func parseCert(der []byte) (keyInfo, bool) {
	var c rawCert
	rest, err := asn1.Unmarshal(der, &c)
	if err != nil {
		return keyInfo{}, false
	}
	der = der[:len(der)-len(rest)] // TRUSTED CERTIFICATE carries extra data after the cert
	k, ok := fromSPKI(KindCert, c.TBS.SPKI.FullBytes)
	if !ok {
		return keyInfo{}, false
	}
	fp := sha256.Sum256(der)
	sigAlg, sigHash := SigAlg(c.SigAlg.Algorithm, c.SigAlg.Parameters.FullBytes)
	ci := &certInfo{
		fingerprint: hex.EncodeToString(fp[:]),
		sigAlg:      sigAlg, sigHash: sigHash,
		selfSigned: bytes.Equal(c.TBS.Issuer.FullBytes, c.TBS.Subject.FullBytes),
	}
	if x, err := x509.ParseCertificate(der); err == nil {
		ci.subject, ci.issuer = x.Subject.String(), x.Issuer.String()
		ci.isCA = x.BasicConstraintsValid && x.IsCA
		ci.expires = x.NotAfter.UTC()
		ci.notAfter = ci.expires.Format("2006-01-02")
		// Same name but a different key id means a cross-signed cert, not a self-signed one.
		if len(x.AuthorityKeyId) > 0 && len(x.SubjectKeyId) > 0 && !bytes.Equal(x.AuthorityKeyId, x.SubjectKeyId) {
			ci.selfSigned = false
		}
	} else {
		ci.subject, ci.issuer = nameString(c.TBS.Subject.FullBytes), nameString(c.TBS.Issuer.FullBytes)
		var v struct{ NotBefore, NotAfter time.Time }
		if _, err := asn1.Unmarshal(c.TBS.Validity.FullBytes, &v); err == nil {
			ci.expires = v.NotAfter.UTC()
			ci.notAfter = ci.expires.Format("2006-01-02")
		}
	}
	k.cert = ci
	return k, true
}

// pemBegin finds BEGIN lines of any label; the matching END is found by hand, as in secrets.
var pemBegin = regexp.MustCompile(`-----BEGIN ([A-Z0-9. ]+)-----`)

const pemMaxBlock = 64 * 1024

var privateLabels = map[string]bool{
	"RSA PRIVATE KEY": true, "EC PRIVATE KEY": true, "DSA PRIVATE KEY": true, "PRIVATE KEY": true,
	"ENCRYPTED PRIVATE KEY": true, "OPENSSH PRIVATE KEY": true, "ED25519 PRIVATE KEY": true,
}

type pemBlock struct {
	label string
	text  []byte // from BEGIN to the end of END
}

func pemBlocks(data []byte) []pemBlock {
	var out []pemBlock
	pos := 0
	for pos < len(data) {
		loc := pemBegin.FindSubmatchIndex(data[pos:])
		if loc == nil {
			break
		}
		start, bodyStart := pos+loc[0], pos+loc[1]
		label := string(data[pos+loc[2] : pos+loc[3]])
		end := []byte("-----END " + label + "-----")
		limit := min(len(data), bodyStart+pemMaxBlock)
		i := bytes.Index(data[bodyStart:limit], end)
		if i < 0 {
			pos = bodyStart
			continue
		}
		stop := bodyStart + i + len(end)
		out = append(out, pemBlock{label, data[start:stop]})
		pos = stop
	}
	return out
}

// decodePEM decodes one block. A key pasted into JSON has its newlines escaped, those are
// put back first.
func decodePEM(text []byte) *pem.Block {
	if !bytes.Contains(text, []byte("\n")) && bytes.Contains(text, []byte(`\n`)) {
		text = bytes.ReplaceAll(text, []byte(`\n`), []byte("\n"))
	}
	if b, _ := pem.Decode(text); b != nil {
		return b
	}
	// Some sources keep a key on one line, base64 run straight into the armour, which
	// pem.Decode won't take. Keys with headers (old-style encryption) always have line breaks.
	m := pemBegin.FindSubmatchIndex(text)
	if m == nil {
		return nil
	}
	label := string(text[m[2]:m[3]])
	end := bytes.LastIndex(text, []byte("-----END "+label+"-----"))
	if end < m[1] {
		return nil
	}
	body := bytes.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, text[m[1]:end])
	der, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil || len(der) == 0 {
		return nil
	}
	return &pem.Block{Type: label, Bytes: der}
}

// fromPEM reads one PEM block, or returns false for labels that aren't keys or certificates.
func fromPEM(blk pemBlock) (keyInfo, bool) {
	b := decodePEM(blk.text)
	if b == nil {
		return keyInfo{}, false
	}
	switch {
	case privateLabels[blk.label]:
		return parsePrivatePEM(blk.label, b), true
	case blk.label == "PUBLIC KEY":
		return fromSPKI(KindPublic, b.Bytes)
	case blk.label == "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(b.Bytes)
		if err != nil {
			return keyInfo{}, false
		}
		return fromSPKI(KindPublic, marshalPublic(pub))
	case blk.label == "CERTIFICATE" || blk.label == "X509 CERTIFICATE" || blk.label == "TRUSTED CERTIFICATE":
		return parseCert(b.Bytes)
	case blk.label == "CERTIFICATE REQUEST" || blk.label == "NEW CERTIFICATE REQUEST":
		return fromCSR(b.Bytes)
	case blk.label == "DH PARAMETERS" || blk.label == "X9.42 DH PARAMETERS":
		return fromDHParams(b.Bytes)
	}
	return keyInfo{}, false
}

var puttyHeader = regexp.MustCompile(`PuTTY-User-Key-File-\d: [\w@.-]+\r?\nEncryption: ([\w-]+)\r?\n(?:Comment: [^\n]*\n)?Public-Lines: (\d+)\r?\n`)

// puttyKeys reads the public half of each PuTTY key, which is never encrypted.
func puttyKeys(data []byte) []keyInfo {
	var out []keyInfo
	for _, loc := range puttyHeader.FindAllSubmatchIndex(data, -1) {
		n, _ := strconv.Atoi(string(data[loc[4]:loc[5]]))
		lines := bytes.SplitN(data[loc[1]:], []byte("\n"), n+1)
		if n <= 0 || len(lines) < n {
			continue
		}
		b64 := bytes.TrimSpace(bytes.Join(lines[:n], nil))
		wire, err := base64.StdEncoding.DecodeString(string(bytes.ReplaceAll(b64, []byte("\r"), nil)))
		if err != nil {
			continue
		}
		k, ok := fromSSHWire(KindPrivate, wire)
		if !ok {
			continue
		}
		k.encrypted = string(data[loc[2]:loc[3]]) != "none"
		out = append(out, k)
	}
	return out
}

// isSSHPublicFile says whether a path holds SSH public keys in authorized_keys form.
func isSSHPublicFile(p string) bool {
	base := path.Base(p)
	return strings.HasSuffix(base, ".pub") || base == "authorized_keys" || base == "authorized_keys2"
}

func sshPublicKeys(data []byte) []keyInfo {
	var out []keyInfo
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			continue
		}
		if k, ok := fromSSHWire(KindSSHPublic, pk.Marshal()); ok {
			out = append(out, k)
		}
	}
	return out
}

var derExts = map[string]bool{".der": true, ".crt": true, ".cer": true}

// parseFile finds every key and certificate in a file's contents.
// nouns name a key's kind in its form: "PEM private key", "DER certificate".
var nouns = map[string]string{KindPrivate: "private key", KindCert: "certificate", KindCSR: "certificate request",
	KindPublic: "public key", KindSSHPublic: "SSH public key", KindPGPPublic: "PGP public key", KindDHParams: "DH parameters"}

var serviceAccount = regexp.MustCompile(`"type"\s*:\s*"service_account"`)

// pemForm says what holds a PEM block: a key pasted into JSON, its newlines escaped, is in a
// service account file or other JSON.
func pemForm(data []byte, b pemBlock, k keyInfo) string {
	if !bytes.Contains(b.text, []byte("\n")) && bytes.Contains(b.text, []byte(`\n`)) {
		if serviceAccount.Match(data) {
			return "Service account"
		}
		return "JSON"
	}
	if b.label == "OPENSSH PRIVATE KEY" {
		return "OpenSSH private key"
	}
	return "PEM " + nouns[k.kind]
}

// formed sets the form of each key read from one source.
func formed(ks []keyInfo, form string) []keyInfo {
	for i := range ks {
		ks[i].form = form
	}
	return ks
}

func parseFile(imagePath string, data []byte) []keyInfo {
	var out []keyInfo
	blocks := pemBlocks(data)
	for _, b := range blocks {
		if strings.HasPrefix(b.label, "PGP ") && strings.HasSuffix(b.label, " KEY BLOCK") {
			out = append(out, formed(pgpArmored(b.text), "PGP armored key")...)
			continue
		}
		if k, ok := fromPEM(b); ok {
			k.form = pemForm(data, b, k)
			out = append(out, k)
		}
	}
	if len(blocks) == 0 && isPGPKeyring(data) {
		out = append(out, formed(pgpPackets(data, true), "PGP keyring")...)
	}
	if k, _, ok := gnupgKey(data); ok {
		k.form = "GnuPG key"
		out = append(out, k)
	}
	if k, ok := dropbearKey(data); ok {
		k.form = "Dropbear key"
		out = append(out, k)
	}
	out = append(out, formed(jwkKeys(data), "JWK")...)
	out = append(out, formed(ssh2PublicKeys(data), "SSH2 public key")...)
	if len(blocks) == 0 && len(data) > 0 && data[0] == 0x30 {
		if items, ok := pfxItems(data); ok {
			return append(out, formed(items, "PKCS#12")...)
		}
	}
	out = append(out, formed(puttyKeys(data), "PuTTY key")...)
	if isSSHPublicFile(imagePath) {
		out = append(out, formed(sshPublicKeys(data), "SSH public key")...)
	}
	if len(blocks) == 0 && len(data) > 0 && data[0] == 0x30 {
		// A file that is exactly one DER object: a private or public key, certificate, request
		// or DH parameters, held to the same checks as one found inside a binary. A certificate
		// those checks turn down (an algorithm Trowl doesn't know) is still read by its extension.
		if k, ok := derObject(data); ok {
			k.form = "DER " + nouns[k.kind]
			out = append(out, k)
		} else if derExts[strings.ToLower(path.Ext(imagePath))] {
			if k, ok := parseCert(data); ok {
				k.form = "DER certificate"
				out = append(out, k)
			}
		}
	}
	return out
}
