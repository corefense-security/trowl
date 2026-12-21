package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/corefense-security/trowl/internal/pyjson"
)

// Keys on curves Go can't do arithmetic on are still named and graded from their OID.
func TestMoreCurves(t *testing.T) {
	root := t.TempDir()
	point := append([]byte{4}, make([]byte, 64)...)
	cases := []struct {
		oid   asn1.ObjectIdentifier
		label string
		grade string
	}{
		{asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 8}, "EC brainpoolP256t1", Flagged},
		{asn1.ObjectIdentifier{1, 3, 132, 0, 1}, "EC sect163k1", Broken},
		{asn1.ObjectIdentifier{1, 3, 132, 0, 32}, "EC secp224k1", Flagged},
		{asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 4}, "EC prime239v1", Flagged},
		{asn1.ObjectIdentifier{1, 2, 250, 1, 223, 101, 256, 1}, "EC FRP256v1", Flagged},
	}
	for i, c := range cases {
		writeFile(t, root, "/etc/c/"+string(rune('a'+i))+".pem", pemOf("PUBLIC KEY", ecSPKI(c.oid, point)))
	}
	_, inv := collect(t, root)
	for i, c := range cases {
		row := rowFor(inv, "/etc/c/"+string(rune('a'+i))+".pem")
		if row == nil || row.G("label") != c.label || row.G("grade") != c.grade {
			t.Errorf("%s: %v", c.label, pyjson.Default(row))
		}
	}
}

// Pre-hash, composite and pre-standard post-quantum OIDs, and GOST public keys.
func TestMorePublicKeyOIDs(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		oid      asn1.ObjectIdentifier
		alg      string
		grade    string
		quantum  bool // quantum safe
		vulnable bool
	}{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 32}, "HashML-DSA-44", OK, true, false},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 46}, "HashSLH-DSA-SHAKE-256f", OK, true, false},
		{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 46}, "ML-DSA-65+ECDSA-P-384", OK, true, false},
		{asn1.ObjectIdentifier{1, 3, 9999, 3, 11}, "Falcon-512", Flagged, true, false},
		{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 22554, 2, 19, 1, 3}, "SQIsign", Flagged, true, false},
		{asn1.ObjectIdentifier{1, 2, 643, 7, 1, 1, 1, 2}, "GOST R 34.10-2012", Flagged, false, true},
	}
	for i, c := range cases {
		writeFile(t, root, "/etc/k/"+string(rune('a'+i))+".pem", rawSPKI(t, c.oid))
	}
	_, inv := collect(t, root)
	for i, c := range cases {
		row := rowFor(inv, "/etc/k/"+string(rune('a'+i))+".pem")
		if row == nil || row.G("alg") != c.alg || row.G("grade") != c.grade ||
			row.G("quantum_safe") != c.quantum || row.G("quantum_vulnerable") != c.vulnable {
			t.Errorf("%s: %v", c.alg, pyjson.Default(row))
		}
	}
}

// dhGroup makes a small prime group. Real groups are fixed primes; any prime does for parsing.
func dhGroup(t *testing.T, bits int) (p, g *big.Int) {
	t.Helper()
	p, err := rand.Prime(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return p, big.NewInt(2)
}

// DH parameters are graded like a key; a DH private key and its public key share a row.
func TestDiffieHellman(t *testing.T) {
	root := t.TempDir()
	p, g := dhGroup(t, 1024)
	params := mustMarshal(t, struct{ P, G *big.Int }{p, g})
	writeFile(t, root, "/etc/ssl/dhparams.pem", pemOf("DH PARAMETERS", params))

	p2, g2 := dhGroup(t, 2048)
	params2 := mustMarshal(t, struct{ P, G *big.Int }{p2, g2})
	x := big.NewInt(0).SetBytes([]byte("a private exponent for the test"))
	xDER := mustMarshal(t, x)
	algo := pkix.AlgorithmIdentifier{Algorithm: oidDHPKCS3, Parameters: asn1.RawValue{FullBytes: params2}}
	priv := mustMarshal(t, pkcs8{Version: 0, Algo: algo, PrivateKey: xDER})
	writeFile(t, root, "/etc/app/dh.key", pemOf("PRIVATE KEY", priv))
	y := new(big.Int).Exp(g2, x, p2)
	writeFile(t, root, "/etc/app/dh.pub", pemOf("PUBLIC KEY", dhSPKI(oidDHPKCS3, params2, y)))

	findings, inv := collect(t, root)
	row := rowFor(inv, "/etc/ssl/dhparams.pem")
	if row == nil || row.G("kind") != KindDHParams || row.G("label") != "DH-1024" || row.G("grade") != Broken {
		t.Fatalf("DH parameters: %v", pyjson.Default(row))
	}
	weak := byCheck(findings, "crypto.weak-key")
	if len(weak) != 1 || weak[0].Title != "Weak DH parameters present in image: DH-1024" {
		t.Errorf("weak findings = %+v", weak)
	}
	key := rowFor(inv, "/etc/app/dh.key")
	if key == nil || len(key.G("paths").([]any)) != 2 || key.G("label") != "DH-2048" || key.G("note") != "legacy only" {
		t.Errorf("DH key and its public key should share a row: %v", pyjson.Default(key))
	}
}

// A certificate request carries a public key; one for a shipped private key joins its row.
func TestCertificateRequest(t *testing.T) {
	root := t.TempDir()
	k := ecKey(t, elliptic.P384())
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "device"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "/etc/app/device.csr", pemOf("CERTIFICATE REQUEST", csr))
	writeFile(t, root, "/etc/app/other.csr", pemOf("NEW CERTIFICATE REQUEST", mustCSR(t, ecKey(t, elliptic.P256()))))
	der, _ := x509.MarshalECPrivateKey(k)
	writeFile(t, root, "/etc/app/device.key", pemOf("EC PRIVATE KEY", der))
	_, inv := collect(t, root)
	row := rowFor(inv, "/etc/app/device.csr")
	if row == nil || row.G("kind") != KindPrivate || !strings.Contains(pyjson.Default(row.G("kinds")), KindCSR) {
		t.Errorf("CSR row = %v", pyjson.Default(row))
	}
	if other := rowFor(inv, "/etc/app/other.csr"); other == nil || other.G("kind") != KindCSR || other.G("label") != "EC P-256" {
		t.Errorf("lone CSR = %v", pyjson.Default(other))
	}
}

func mustCSR(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// sshString encodes one SSH wire-format string.
func sshString(b []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	return append(l[:], b...)
}

// An SSH key on a FIDO security key is named by its algorithm and marked as such.
func TestSSHSecurityKey(t *testing.T) {
	root := t.TempDir()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	wire := append(append(sshString([]byte("sk-ssh-ed25519@openssh.com")), sshString(pub)...), sshString([]byte("ssh:"))...)
	line := "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(wire) + " user@host\n"
	writeFile(t, root, "/root/.ssh/authorized_keys", []byte(line))
	_, inv := collect(t, root)
	row := rowFor(inv, "/root/.ssh/authorized_keys")
	if row == nil || row.G("alg") != "Ed25519" || row.G("security_key") != true {
		t.Errorf("row = %v", pyjson.Default(row))
	}
}

// pgpPacketOf frames a body as a new-format packet.
func pgpPacketOf(tag byte, body []byte) []byte {
	hdr := []byte{0xc0 | tag}
	switch n := len(body); {
	case n < 192:
		hdr = append(hdr, byte(n))
	case n < 8384:
		n -= 192
		hdr = append(hdr, byte(n>>8)+192, byte(n))
	default:
		hdr = append(hdr, 255, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return append(hdr, body...)
}

func mpiOf(n *big.Int) []byte {
	b := n.Bytes()
	return append([]byte{byte(n.BitLen() >> 8), byte(n.BitLen())}, b...)
}

// v4RSA builds a version 4 RSA public key packet body.
func v4RSA(n *big.Int, e int) []byte {
	body := []byte{4, 0x60, 0, 0, 0, 1}
	body = append(body, mpiOf(n)...)
	return append(body, mpiOf(big.NewInt(int64(e)))...)
}

// OpenPGP keys from armored blocks and binary keyrings: names, sizes, fingerprints and user
// ids, with the SPKI shared with the same key elsewhere.
func TestPGPKeys(t *testing.T) {
	root := t.TempDir()
	r := rsaKey(t, 2048)
	pubBody := v4RSA(r.N, r.E)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	edPub := ed.Public().(ed25519.PublicKey)
	// v4 legacy EdDSA subkey: OID 1.3.6.1.4.1.11591.15.1, then 0x40 || point as an MPI.
	edOID := []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01}
	sub := append([]byte{4, 0x60, 0, 0, 0, 22, byte(len(edOID))}, edOID...)
	point := append([]byte{0x40}, edPub...)
	sub = append(sub, byte((len(point)*8-1)>>8), byte(len(point)*8-1))
	sub = append(sub, point...)
	ring := append(pgpPacketOf(6, pubBody), pgpPacketOf(13, []byte("Feed Signing <feed@example.com>"))...)
	ring = append(ring, pgpPacketOf(14, sub)...)
	writeFile(t, root, "/etc/apt/trusted.gpg.d/feed.gpg", ring)

	armored := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: test\n\n" +
		base64.StdEncoding.EncodeToString(ring) + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
	writeFile(t, root, "/etc/keys/feed.asc", []byte(armored))
	writeFile(t, root, "/etc/keys/feed.pem", publicPEM(t, &r.PublicKey))
	// Not a keyring: a key packet followed by junk.
	writeFile(t, root, "/etc/keys/junk.bin", append(pgpPacketOf(6, pubBody), 0x00, 0x01, 0x02))

	_, inv := collect(t, root)
	byAlg := func(alg string) *pyjson.Obj {
		for _, x := range inv.G("keys").([]any) {
			if o := x.(*pyjson.Obj); o.G("alg") == alg {
				return o
			}
		}
		return nil
	}
	row := byAlg("RSA")
	if row == nil || row.G("label") != "RSA-2048" || row.G("kind") != KindPGPPublic {
		t.Fatalf("primary = %v", pyjson.Default(row))
	}
	paths := row.G("paths").([]any)
	if len(paths) != 3 { // the keyring, the armored copy and the PEM public key: one SPKI
		t.Errorf("paths = %v", paths)
	}
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(pubBody) >> 8), byte(len(pubBody))})
	h.Write(pubBody)
	pgp := row.G("pgp").(*pyjson.Obj)
	if pgp.G("fingerprint") != strings.ToUpper(hex.EncodeToString(h.Sum(nil))) || pgp.G("uid") != "Feed Signing <feed@example.com>" ||
		pgp.G("version") != 4 || pgp.G("subkey") != false {
		t.Errorf("pgp = %s", pyjson.Default(pgp))
	}
	subRow := byAlg("Ed25519")
	if subRow == nil || subRow.G("pgp").(*pyjson.Obj).G("subkey") != true ||
		subRow.G("pgp").(*pyjson.Obj).G("uid") != "Feed Signing <feed@example.com>" {
		t.Errorf("subkey = %v", pyjson.Default(subRow))
	}
	for _, p := range paths {
		if p == "/etc/keys/junk.bin" {
			t.Error("a key packet followed by junk isn't a keyring")
		}
	}
}

// A secret key packet is a private key; its S2K usage octet says whether it's protected.
func TestPGPSecret(t *testing.T) {
	r := rsaKey(t, 3072)
	pub := v4RSA(r.N, r.E)
	for _, tc := range []struct {
		usage     byte
		encrypted bool
	}{{0, false}, {254, true}} {
		secret := append(append([]byte{}, pub...), tc.usage, 0xde, 0xad)
		ring := pgpPacketOf(5, secret)
		info, encrypted, ok := PGPSecret(ring)
		if !ok || encrypted != tc.encrypted || info.Alg != "RSA" || info.Bits != 3072 || !IsPGPSecretKeyring(ring) {
			t.Errorf("usage %d: %+v encrypted=%v ok=%v", tc.usage, info, encrypted, ok)
		}
	}
	if IsPGPSecretKeyring(pgpPacketOf(6, pub)) {
		t.Error("a public keyring has no secret key")
	}
}

// pfxBuild lays out a PKCS #12 file around one plain key bag, one PBES2-shrouded key bag and
// a certificate, with a MAC over password pw (nil for none).
func pfxBuild(t *testing.T, plainKey, shroudedKey, cert []byte, pw []byte) []byte {
	t.Helper()
	type bag struct {
		ID    asn1.ObjectIdentifier
		Value asn1.RawValue `asn1:"explicit,tag:0"`
	}
	octets := func(b []byte) asn1.RawValue { return asn1.RawValue{FullBytes: mustMarshal(t, b)} }
	// PBES2 with an empty password: PBKDF2-HMAC-SHA256, AES-256-CBC.
	salt, iv := []byte("saltsalt"), bytes.Repeat([]byte{7}, 16)
	key, _ := pbkdf2.Key(sha256.New, "", salt, 2048, 32)
	pad := 16 - len(shroudedKey)%16
	plain := append(append([]byte{}, shroudedKey...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	enc := make([]byte, len(plain))
	block, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, plain)
	kdf := mustMarshal(t, struct {
		Salt []byte
		Iter int
		PRF  pkix.AlgorithmIdentifier
	}{salt, 2048, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, Parameters: asn1.NullRawValue}})
	scheme := mustMarshal(t, struct {
		KDF pkix.AlgorithmIdentifier
		Enc pkix.AlgorithmIdentifier
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdf}},
		pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, Parameters: octets(iv)}})
	epki := mustMarshal(t, struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: scheme}}, enc})
	certBag := mustMarshal(t, struct {
		ID   asn1.ObjectIdentifier
		Cert []byte `asn1:"explicit,tag:0"`
	}{oidX509Cert, cert})
	// A RawValue given FullBytes is written as is, so the bag's [0] wrapper is spelled out.
	wrap := func(b []byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: b}
	}
	bags := mustMarshal(t, []bag{
		{oidKeyBag, wrap(plainKey)},
		{oidShroudedBag, wrap(epki)},
		{oidCertBag, wrap(certBag)},
	})
	authSafe := mustMarshal(t, []contentInfoASN{{ContentType: oidData,
		Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, bags)}}})
	macSalt := []byte("macsalt!")
	mk := pkcs12KDF(sha256.New, pw, macSalt, 3, 2048, 32)
	m := hmac.New(sha256.New, mk)
	m.Write(authSafe)
	md := macDataASN{Salt: macSalt, Iterations: 2048}
	md.Mac.Algorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, Parameters: asn1.NullRawValue}
	md.Mac.Digest = m.Sum(nil)
	pfx := pfxASN{Version: 3, MacData: asn1.RawValue{FullBytes: mustMarshal(t, md)}}
	pfx.AuthSafe.ContentType = oidData
	pfx.AuthSafe.Content = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, authSafe)}
	return mustMarshal(t, pfx)
}

// A keystore with an empty password gives up its keys; one with a real password is a single
// encrypted private key whose contents can't be read.
func TestPKCS12(t *testing.T) {
	root := t.TempDir()
	r := rsaKey(t, 2048)
	e := ecKey(t, elliptic.P384())
	certDERBytes, _ := certDER(t, "device", &e.PublicKey, e, nil, false, x509.ECDSAWithSHA384)
	open := pfxBuild(t, pkcs8DER(t, r), pkcs8DER(t, e), certDERBytes, []byte{0, 0})
	locked := pfxBuild(t, pkcs8DER(t, rsaKey(t, 2048)), pkcs8DER(t, e), certDERBytes, []byte("s\x00e\x00c\x00r\x00e\x00t\x00\x00\x00"))
	writeFile(t, root, "/etc/app/open.p12", open)
	writeFile(t, root, "/etc/app/locked.pfx", locked)

	_, inv := collect(t, root)
	rsaRow := rowFor(inv, "/etc/app/open.p12")
	if rsaRow == nil {
		t.Fatal("nothing read from the open keystore")
	}
	var labels []string
	for _, x := range inv.G("keys").([]any) {
		o := x.(*pyjson.Obj)
		for _, p := range o.G("paths").([]any) {
			if p == "/etc/app/open.p12" {
				labels = append(labels, o.G("label").(string)+"/"+o.G("kind").(string)+"/"+pyjson.Default(o.G("keystore")))
			}
		}
	}
	got := strings.Join(labels, " ")
	if !strings.Contains(got, `RSA-2048/private-key/"PKCS#12"`) || !strings.Contains(got, `EC P-384/private-key/"PKCS#12"`) {
		t.Errorf("open keystore rows: %s", got)
	}
	lockedRow := rowFor(inv, "/etc/app/locked.pfx")
	if lockedRow == nil || lockedRow.G("alg") != "unknown (encrypted PKCS#12)" || lockedRow.G("encrypted") != true || lockedRow.G("grade") != Unknown {
		t.Errorf("locked keystore = %v", pyjson.Default(lockedRow))
	}

	info, hasKey, protected, ok := DescribePFX(open)
	if !ok || !hasKey || protected || info.Alg != "RSA" {
		t.Errorf("DescribePFX(open) = %+v %v %v %v", info, hasKey, protected, ok)
	}
	if _, hasKey, protected, ok := DescribePFX(locked); !ok || hasKey || !protected {
		t.Errorf("DescribePFX(locked) = %v %v %v", hasKey, protected, ok)
	}
}

// Dropbear host keys, JSON Web Keys and RFC 4716 public keys, each tied by SPKI to the same
// key elsewhere.
func TestSmallerFormats(t *testing.T) {
	root := t.TempDir()
	r := rsaKey(t, 2048)
	ssh := func(fields ...[]byte) []byte {
		var b []byte
		for _, f := range fields {
			b = append(b, sshString(f)...)
		}
		return b
	}
	mp := func(n *big.Int) []byte { return append([]byte{0}, n.Bytes()...) } // SSH mpints carry a sign byte
	dropRSA := ssh([]byte("ssh-rsa"), mp(big.NewInt(int64(r.E))), mp(r.N), mp(r.D), mp(r.Primes[0]), mp(r.Primes[1]))
	writeFile(t, root, "/etc/dropbear/dropbear_rsa_host_key", dropRSA)
	writeFile(t, root, "/etc/app/rsa.pub.pem", publicPEM(t, &r.PublicKey))
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	writeFile(t, root, "/etc/dropbear/dropbear_ed25519_host_key", ssh([]byte("ssh-ed25519"), append(priv.Seed(), pub...)))
	// Junk after a valid key means it isn't a Dropbear file.
	writeFile(t, root, "/etc/dropbear/notakey", append(append([]byte{}, dropRSA...), 1, 2, 3))

	e := ecKey(t, elliptic.P256())
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
	jwk := `{"keys":[{"kty":"EC","crv":"P-256","x":"` + b64(pad(e.X.Bytes())) + `","y":"` + b64(pad(e.Y.Bytes())) +
		`","d":"` + b64(pad(e.D.Bytes())) + `"},{"kty":"oct","k":"c2VjcmV0"}]}`
	writeFile(t, root, "/etc/cloud/device.jwk", []byte(jwk))
	der, _ := x509.MarshalECPrivateKey(e)
	writeFile(t, root, "/etc/cloud/device.pem", pemOf("EC PRIVATE KEY", der))

	edWire := ssh([]byte("ssh-ed25519"), pub)
	ssh2 := "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"256-bit ED25519, a very long comment that \\\ncontinues here\"\n" +
		base64.StdEncoding.EncodeToString(edWire) + "\n---- END SSH2 PUBLIC KEY ----\n"
	writeFile(t, root, "/etc/ssh2/user.pub", []byte(ssh2))

	_, inv := collect(t, root)
	rsaRow := rowFor(inv, "/etc/dropbear/dropbear_rsa_host_key")
	if rsaRow == nil || rsaRow.G("label") != "RSA-2048" || rsaRow.G("kind") != KindPrivate || len(rsaRow.G("paths").([]any)) != 2 {
		t.Errorf("Dropbear RSA = %v", pyjson.Default(rsaRow))
	}
	edRow := rowFor(inv, "/etc/dropbear/dropbear_ed25519_host_key")
	if edRow == nil || edRow.G("alg") != "Ed25519" || len(edRow.G("paths").([]any)) != 2 { // with the SSH2 public key
		t.Errorf("Dropbear Ed25519 = %v", pyjson.Default(edRow))
	}
	if rowFor(inv, "/etc/dropbear/notakey") != nil {
		t.Error("a key followed by junk isn't a Dropbear key")
	}
	jRow := rowFor(inv, "/etc/cloud/device.jwk")
	if jRow == nil || jRow.G("label") != "EC P-256" || jRow.G("kind") != KindPrivate || len(jRow.G("paths").([]any)) != 2 {
		t.Errorf("JWK = %v", pyjson.Default(jRow))
	}
	if info, ok := DescribeJWK([]byte(jwk)); !ok || info.Curve != "P-256" {
		t.Errorf("DescribeJWK = %+v %v", info, ok)
	}
	if info, ok := DescribeDropbear(dropRSA); !ok || info.Bits != 2048 {
		t.Errorf("DescribeDropbear = %+v %v", info, ok)
	}
}
