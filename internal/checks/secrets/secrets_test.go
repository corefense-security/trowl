package secrets

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/pyjson"
)

func TestTokenHashes(t *testing.T) {
	for _, tc := range []struct{ check, value string }{
		{"aws-access-key", "AKIA" + strings.Repeat("A", 16)},
		{"github-token", "ghp_" + strings.Repeat("A", 36)},
		{"github-token", "github_pat_" + strings.Repeat("A", 60)},
		{"gitlab-token", "glpat-" + strings.Repeat("A", 20)},
		{"slack-token", "xoxb-" + strings.Repeat("A", 20)},
		{"google-api-key", "AIza" + strings.Repeat("A", 35)},
	} {
		t.Run(tc.check+tc.value[:4], func(t *testing.T) {
			contents := "before " + tc.value + " after"
			rows := scanText(t, "/etc/app.conf", contents)
			if len(rows) != 1 || rows[0].Check != "secrets."+tc.check {
				t.Fatalf("unexpected findings: %+v", rows)
			}
			requireHash(t, rows[0], []byte(tc.value))
		})
	}
}

func TestPEMHashes(t *testing.T) {
	for _, kind := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "ED25519 PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY"} {
		t.Run(kind, func(t *testing.T) {
			body := "synthetic-key-data"
			if kind == "OPENSSH PRIVATE KEY" {
				body = base64.StdEncoding.EncodeToString([]byte("openssh-key-v1\x00none"))
			}
			key := "-----BEGIN " + kind + "-----\n" + body + "\n-----END " + kind + "-----"
			contents := "before\n" + key + "\nafter"
			rows := scanText(t, "/etc/key.pem", contents)
			if len(rows) != 1 || rows[0].Check != "secrets.private-key" {
				t.Fatalf("unexpected findings: %+v", rows)
			}
			requireHash(t, rows[0], []byte(key))
			if got := rows[0].Evidence.G("encrypted"); got != (kind == "ENCRYPTED PRIVATE KEY") {
				t.Errorf("encrypted = %v", got)
			}
		})
	}
}

func TestPuTTYHashesIncludeEachKeyBody(t *testing.T) {
	first := "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: first\nPublic-Lines: 1\nAAAA\nPrivate-Lines: 1\nBBBB\nPrivate-MAC: " + strings.Repeat("a", 64)
	second := strings.ReplaceAll(strings.ReplaceAll(first, "first", "second"), "BBBB", "CCCC")
	second = strings.Replace(second, "Encryption: none", "Encryption: aes256-cbc", 1)
	contents := "before\n" + first + "\nunrelated text\n" + second + "\nafter"
	rows := scanText(t, "/etc/key.ppk", contents)
	if len(rows) != 2 {
		t.Fatalf("got %d findings, want two keys", len(rows))
	}
	for i, key := range []string{first, second} {
		requireHash(t, rows[i], []byte(key))
		if rows[i].Evidence.G("encrypted") != (i == 1) {
			t.Errorf("key %d: unexpected encryption status", i)
		}
	}
	if rows[0].Evidence.G("sha256") == rows[1].Evidence.G("sha256") {
		t.Error("different PuTTY keys have the same hash")
	}
}

func TestHostKeyHashes(t *testing.T) {
	for _, path := range []string{"/etc/ssh/ssh_host_ed25519_key", "/etc/dropbear/dropbear_ed25519_host_key"} {
		t.Run(path, func(t *testing.T) {
			value := "\x00synthetic binary host key\xff"
			rows := scanText(t, path, value)
			if len(rows) != 1 || rows[0].Check != "secrets.private-key" || rows[0].Evidence.G("host_key") != true {
				t.Fatalf("unexpected findings: %+v", rows)
			}
			requireHash(t, rows[0], []byte(value))
		})
	}
}

// A key in JSON is one finding, hashed over its PEM block with the escapes decoded.
func TestJSONKeysHashThePEMBlock(t *testing.T) {
	keys := []string{
		"-----BEGIN PRIVATE KEY-----\nfirst\n-----END PRIVATE KEY-----\n",
		"-----BEGIN PRIVATE KEY-----\nsecond\n-----END PRIVATE KEY-----\n",
	}
	raw, err := json.Marshal([]map[string]string{{"private_key": keys[0]}, {"private_key": keys[1]}})
	if err != nil {
		t.Fatal(err)
	}
	rows := scanText(t, "/etc/credentials.json", string(raw))
	if len(rows) != len(keys) {
		t.Fatalf("got %d findings, want one per key: %+v", len(rows), rows)
	}
	for i, key := range keys {
		if rows[i].Check != "secrets.private-key-json" {
			t.Errorf("finding %d is %s", i, rows[i].Check)
		}
		requireHash(t, rows[i], []byte(strings.TrimSpace(key)))
	}
	if rows[0].Evidence.G("sha256") == rows[1].Evidence.G("sha256") {
		t.Error("different JSON keys have the same hash")
	}
}

func TestJSONHashesIgnoreSurroundingContent(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\nsynthetic \\\"quoted\\\" key\\path\n-----END PRIVATE KEY-----\n"
	value, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"private_key":` + string(value) + `,"project":"first"}`,
		"{\n  \"project\": \"second\",\n  \"private_key\": " + string(value) + "\n}",
	} {
		rows := scanText(t, "/etc/credentials.json", raw)
		if len(rows) != 1 || rows[0].Check != "secrets.private-key-json" {
			t.Fatalf("want one JSON key finding, got %+v", rows)
		}
		requireHash(t, rows[0], []byte(strings.TrimSpace(key)))
	}
}

// The same key saved on its own, pasted into a service account file and compiled into a binary
// has the same hash in all three, and the same key id.
func TestKeyHashSameInEveryObject(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	account, err := json.Marshal(map[string]string{"type": "service_account", "private_key": string(pemKey)})
	if err != nil {
		t.Fatal(err)
	}
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 600) + string(pemKey) + "\x00"
	var got []model.Finding
	for _, in := range []struct{ path, contents string }{{"/etc/keys/ec.key", string(pemKey)},
		{"/etc/app/service-account.json", string(account)}, {"/usr/bin/fwupdate", elf}} {
		rows := scanText(t, in.path, in.contents)
		if len(rows) != 1 {
			t.Fatalf("%s: want one finding, got %+v", in.path, rows)
		}
		requireHash(t, rows[0], bytes.TrimSpace(pemKey))
		got = append(got, rows[0])
	}
	for _, r := range got {
		if r.Evidence.G("key_id") != got[0].Evidence.G("key_id") || r.Evidence.G("grade") != "flagged" {
			t.Errorf("%s: key_id %v grade %v, want %v flagged", r.Path, r.Evidence.G("key_id"), r.Evidence.G("grade"), got[0].Evidence.G("key_id"))
		}
	}
}

func TestTokenHashIgnoresSurroundingContent(t *testing.T) {
	token := "ghp_" + strings.Repeat("A", 36)
	first := "first config " + token
	second := "second config " + token
	rows := scanText(t, "/etc/first.conf", first)
	other := scanText(t, "/etc/second.conf", second)
	copy := scanText(t, "/etc/copy.conf", first)
	if len(rows) != 1 || len(other) != 1 || len(copy) != 1 {
		t.Fatal("expected one token in each file")
	}
	requireHash(t, rows[0], []byte(token))
	requireHash(t, other[0], []byte(token))
	if rows[0].Evidence.G("sha256") != other[0].Evidence.G("sha256") {
		t.Error("the same token in different files should have the same hash")
	}
	if rows[0].Evidence.G("sha256") != copy[0].Evidence.G("sha256") {
		t.Error("identical contents at different paths should have the same hash")
	}
}

func TestELFContentsSkipped(t *testing.T) {
	contents := "\x7fELF" + "ghp_" + strings.Repeat("A", 36)
	if rows := scanText(t, "/usr/bin/app", contents); len(rows) != 0 {
		t.Fatal("ELF contents should not be scanned for tokens")
	}
}

func TestUnreadHostKeysKeepPathFinding(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "host-key")
		if oversized {
			if err := os.WriteFile(path, bytes.Repeat([]byte("x"), maxBytes+1), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		rows := ScanFile("/etc/ssh/ssh_host_ed25519_key", path)
		if len(rows) != 1 || rows[0].Evidence.G("host_key") != true || rows[0].Evidence.G("sha256") != nil {
			t.Fatalf("unread key should retain a path finding without a hash: %+v", rows)
		}
	}
}

// A real (freshly made) key gets its strength in the evidence, and still only one finding.
func TestPrivateKeyStrength(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	rows := scanText(t, "/etc/app/key.pem", string(key))
	if len(rows) != 1 || rows[0].Check != "secrets.private-key" {
		t.Fatalf("unexpected findings: %+v", rows)
	}
	ev := rows[0].Evidence
	if ev.G("alg") != "EC" || ev.G("bits") != 256 || ev.G("curve") != "P-256" || ev.G("grade") != "flagged" {
		t.Errorf("evidence = %s", pyjson.Default(ev))
	}
	if spki, _ := ev.G("spki_sha256").(string); len(spki) != 64 || ev.G("key_id") != spki {
		t.Errorf("spki_sha256 = %v, key_id = %v", ev.G("spki_sha256"), ev.G("key_id"))
	}
	if ev.G("test_material") != false {
		t.Error("key outside a test tree tagged as test material")
	}
	if rows := scanText(t, "/usr/lib/x/tests/key.pem", string(key)); rows[0].Evidence.G("test_material") != true {
		t.Error("key in a tests directory not tagged")
	}
	requireHash(t, rows[0], bytes.TrimSpace(key)) // the hash covers BEGIN to END, not the newline after
}

// A real host key is one private key finding, flagged as a host key.
func TestHostKeyIsOneFinding(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	rows := scanText(t, "/etc/ssh/ssh_host_ecdsa_key", string(key))
	if len(rows) != 1 || rows[0].Check != "secrets.private-key" || rows[0].Title != hostKeyTitle {
		t.Fatalf("unexpected findings: %+v", rows)
	}
	ev := rows[0].Evidence
	if ev.G("host_key") != true || ev.G("alg") != "EC" || ev.G("key_id") == nil {
		t.Errorf("evidence = %s", pyjson.Default(ev))
	}
	requireHash(t, rows[0], bytes.TrimSpace(key))
	if rows := scanText(t, "/etc/app/key.pem", string(key)); rows[0].Evidence.G("host_key") != nil {
		t.Error("key outside a host key path flagged as a host key")
	}
}

// A key compiled into a binary gets the same one finding as a key file, marked as embedded.
// Tokens aren't looked for in binaries.
func TestEmbeddedPrivateKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 600) + string(der) + "\x00ghp_" + strings.Repeat("A", 36) +
		"\x00" + string(pemKey) + "\x00"
	rows := scanText(t, "/usr/bin/app", elf)
	if len(rows) != 2 {
		t.Fatalf("want the DER and PEM copies, got %+v", rows)
	}
	for _, r := range rows {
		ev := r.Evidence
		if r.Check != "secrets.private-key" || r.Title != "Private key embedded in binary" || ev.G("embedded") != true ||
			ev.G("curve") != "P-384" || ev.G("encrypted") != false {
			t.Errorf("finding = %s %s", r.Title, pyjson.Default(ev))
		}
	}
	if rows[0].Evidence.G("format") != "DER" || rows[0].Evidence.G("offset") != int64(607) {
		t.Errorf("DER finding evidence = %s", pyjson.Default(rows[0].Evidence))
	}
	requireHash(t, rows[0], der)
	requireHash(t, rows[1], bytes.TrimSpace(pemKey))
	if rows[0].Evidence.G("key_id") != rows[1].Evidence.G("key_id") {
		t.Error("both copies are the same key")
	}
	if rows := scanText(t, "/usr/lib/test/libfixture.so", elf); rows[0].Evidence.G("test_material") != true {
		t.Error("key in a test directory not tagged")
	}
	if rows := scanText(t, "/etc/app/key.pem", string(pemKey)); rows[0].Evidence.G("embedded") != false {
		t.Error("a key file isn't embedded")
	}
}

func scanText(t *testing.T, imagePath, contents string) []model.Finding {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return ScanFile(imagePath, path)
}

func requireHash(t *testing.T, finding model.Finding, value []byte) {
	t.Helper()
	sum := sha256.Sum256(value)
	if got := finding.Evidence.G("sha256"); got != hex.EncodeToString(sum[:]) {
		t.Errorf("%s hash = %v, want the hash of the matched content", finding.Check, got)
	}
	for _, field := range finding.Evidence.Keys() {
		if field == "preview" {
			t.Error("finding still contains a preview field")
		}
	}
	if bytes.Contains([]byte(pyjson.Default(finding.Obj())), value) {
		t.Error("finding contains the secret value")
	}
}

// GnuPG agent keys, in the extended text form and the canonical one. A key whose secret half
// lives on a smartcard ("shadowed") isn't a secret in the image.
func TestGnuPGAgentKeys(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extended := "Created: 20260101T000000\nKey: (private-key (ecc (curve Ed25519)(flags eddsa)(q #40" +
		hex.EncodeToString(pub) + "#)\n (d #" + hex.EncodeToString(priv.Seed()) + "#)))\n"
	rows := scanText(t, "/root/.gnupg/private-keys-v1.d/A.key", extended)
	if len(rows) != 1 || rows[0].Title != "Unencrypted GnuPG private key" || rows[0].Evidence.G("alg") != "Ed25519" ||
		rows[0].Evidence.G("grade") != "flagged" {
		t.Fatalf("extended: %+v", rows)
	}

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := k.N.Bytes()
	canonical := fmt.Sprintf("(21:protected-private-key(3:rsa(1:n%d:%s)(1:e3:\x01\x00\x01)(9:protected4:xxxx)))", len(n), n)
	rows = scanText(t, "/root/.gnupg/private-keys-v1.d/B.key", canonical)
	if len(rows) != 1 || rows[0].Title != "Encrypted GnuPG private key" || rows[0].Evidence.G("bits") != 2048 ||
		rows[0].Evidence.G("encrypted") != true {
		t.Fatalf("canonical: %+v", rows)
	}

	shadowed := fmt.Sprintf("(20:shadowed-private-key(3:rsa(1:n%d:%s)(1:e3:\x01\x00\x01)(8:shadowed5:t1-v1)))", len(n), n)
	if rows := scanText(t, "/root/.gnupg/private-keys-v1.d/C.key", shadowed); len(rows) != 0 {
		t.Errorf("a smartcard stub isn't a secret: %+v", rows)
	}
}

// pgpSecretPacket is an unprotected v4 RSA secret key packet, or subkey packet, with junk for
// its secret fields.
func pgpSecretPacket(k *rsa.PrivateKey, subkey bool) []byte {
	mpi := func(n *big.Int) []byte { return append([]byte{byte(n.BitLen() >> 8), byte(n.BitLen())}, n.Bytes()...) }
	body := append([]byte{4, 0x60, 0, 0, 0, 1}, mpi(k.N)...)
	body = append(body, mpi(big.NewInt(int64(k.E)))...)
	body = append(body, 0) // S2K usage 0: unprotected
	tag := byte(0xc5)
	if subkey {
		tag = 0xc7
	}
	if len(body) < 192 {
		return append([]byte{tag, byte(len(body))}, body...)
	}
	n := len(body) - 192
	return append([]byte{tag, byte(n>>8) + 192, byte(n)}, body...)
}

func pgpArmor(packets []byte) string {
	return "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n" + base64.StdEncoding.EncodeToString(packets) +
		"\n=AAAA\n-----END PGP PRIVATE KEY BLOCK-----\n"
}

// An armored OpenPGP private key block, with the strength of its secret key.
func TestPGPPrivateBlock(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	armored := pgpArmor(pgpSecretPacket(k, false))
	rows := scanText(t, "/root/key.asc", armored)
	if len(rows) != 1 || rows[0].Title != "Unencrypted PGP private key" || rows[0].Evidence.G("alg") != "RSA" ||
		rows[0].Evidence.G("bits") != 2048 {
		t.Fatalf("rows = %+v", rows)
	}
	requireHash(t, rows[0], bytes.TrimSpace([]byte(armored)))
}

// A block with a secret subkey gets a finding for each key, and a weak subkey its own grade.
func TestPGPBlockWithSubkey(t *testing.T) {
	primary, _ := rsa.GenerateKey(rand.Reader, 3072)
	sub, _ := rsa.GenerateKey(rand.Reader, 1024)
	armored := pgpArmor(append(pgpSecretPacket(primary, false), pgpSecretPacket(sub, true)...))
	rows := scanText(t, "/root/key.asc", armored)
	if len(rows) != 2 || rows[0].Evidence.G("bits") != 3072 || rows[1].Evidence.G("bits") != 1024 ||
		rows[1].Evidence.G("grade") != "broken" || rows[0].Evidence.G("key_id") == rows[1].Evidence.G("key_id") {
		t.Fatalf("rows = %+v", rows)
	}
	for _, r := range rows {
		requireHash(t, r, bytes.TrimSpace([]byte(armored)))
	}
}

// A block whose key can't be read doesn't claim to be unencrypted.
func TestUnreadablePGPBlock(t *testing.T) {
	rows := scanText(t, "/root/key.asc", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n")
	if len(rows) != 1 || rows[0].Title != "PGP private key" {
		t.Fatalf("rows = %+v", rows)
	}
	if _, ok := rows[0].Evidence.Get("encrypted"); ok {
		t.Errorf("evidence = %s", pyjson.Default(rows[0].Evidence))
	}
}

// A PGP block pasted into JSON is reported once, as a key in JSON.
func TestPGPBlockInJSON(t *testing.T) {
	rows := scanText(t, "/etc/app/key.json", `{"private_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n"}`)
	if len(rows) != 1 || rows[0].Check != "secrets.private-key-json" {
		t.Fatalf("rows = %+v", rows)
	}
}

// Every private key in a JWK set gets its finding, each with its own key id and grade.
func TestJWKSetKeys(t *testing.T) {
	b64 := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	var keys []string
	for range 2 {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		keys = append(keys, `{"kty":"EC","crv":"P-256","x":"`+b64(k.X)+`","y":"`+b64(k.Y)+`","d":"`+b64(k.D)+`"}`)
	}
	set := `{"keys":[` + strings.Join(keys, ",") + `]}`
	rows := scanText(t, "/etc/app/jwks.json", set)
	if len(rows) != 2 || rows[0].Evidence.G("key_id") == rows[1].Evidence.G("key_id") {
		t.Fatalf("rows = %+v", rows)
	}
	for _, r := range rows {
		if r.Title != "Private key in a JSON Web Key" || r.Evidence.G("grade") != "flagged" {
			t.Errorf("finding = %s %s", r.Title, pyjson.Default(r.Evidence))
		}
		requireHash(t, r, []byte(set))
	}
}

// A standalone DER private key is a secret; DER public keys and certificates aren't.
func TestDERKeyFiles(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	rows := scanText(t, "/etc/app/device.key", string(p8))
	if len(rows) != 1 || rows[0].Title != "Unencrypted DER private key" || rows[0].Evidence.G("curve") != "P-256" {
		t.Fatalf("DER key: %+v", rows)
	}
	requireHash(t, rows[0], p8)

	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if rows := scanText(t, "/etc/app/device.pub", string(pub)); len(rows) != 0 {
		t.Errorf("DER public key reported: %+v", rows)
	}
}

// Inside a binary only private keys are secrets.
func TestPublicKeyInBinaryNotASecret(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 600) + string(pub) + "\x00" + string(pubPEM)
	if rows := scanText(t, "/usr/bin/updater", elf); len(rows) != 0 {
		t.Errorf("public key in a binary reported as a secret: %+v", rows)
	}
}

// A private JWK compiled into a binary is a secret; a public one isn't.
func TestJWKInBinary(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b64 := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	pub := `{"kty":"EC","crv":"P-256","x":"` + b64(k.X) + `","y":"` + b64(k.Y) + `"}`
	priv := `{"crv":"P-256","d":"` + b64(k.D) + `","kty":"EC","x":"` + b64(k.X) + `","y":"` + b64(k.Y) + `"}`
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 600) + pub + "\x00" + priv + "\x00"
	rows := scanText(t, "/usr/bin/agent", elf)
	if len(rows) != 1 || rows[0].Title != "Private key embedded in binary" || rows[0].Evidence.G("format") != "JWK" {
		t.Fatalf("rows = %+v", rows)
	}
	requireHash(t, rows[0], []byte(priv))
}

// A PEM key longer than 8 KiB (ML-DSA-87 with its public key) still gets its finding.
func TestLongPEMKey(t *testing.T) {
	inner, _ := asn1.Marshal(randBytes(4896 + 2592))
	der, _ := asn1.Marshal(struct {
		V    int
		Algo struct{ OID asn1.ObjectIdentifier }
		Key  []byte
	}{0, struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}}, inner})
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if len(pemKey) < 8192 {
		t.Fatalf("key is only %d bytes", len(pemKey))
	}
	rows := scanText(t, "/etc/pq/signing.key", string(pemKey))
	if len(rows) != 1 || rows[0].Evidence.G("alg") != "ML-DSA-87" {
		t.Fatalf("rows = %+v", rows)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
