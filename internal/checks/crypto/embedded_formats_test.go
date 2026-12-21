package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/corefense-security/trowl/internal/pyjson"
)

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fixed pads a coordinate to its curve's size, as RFC 7518 requires.
func fixed(n *big.Int, size int) []byte { return n.FillBytes(make([]byte, size)) }

// jsonOf marshals a map; Go sorts the keys, an RSA key's "d" comes before "kty".
func jsonOf(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJWKInBinary(t *testing.T) {
	r := rsaKey(t, 2048)
	r.Precompute()
	rsaPriv := jsonOf(t, map[string]any{"kty": "RSA", "n": b64u(r.N.Bytes()), "e": "AQAB", "d": b64u(r.D.Bytes()),
		"p": b64u(r.Primes[0].Bytes()), "q": b64u(r.Primes[1].Bytes()), "dp": b64u(r.Precomputed.Dp.Bytes()),
		"dq": b64u(r.Precomputed.Dq.Bytes()), "qi": b64u(r.Precomputed.Qinv.Bytes())})
	p256 := ecKey(t, elliptic.P256())
	ecPub := jsonOf(t, map[string]any{"kty": "EC", "crv": "P-256", "x": b64u(fixed(p256.X, 32)), "y": b64u(fixed(p256.Y, 32))})
	p384 := ecKey(t, elliptic.P384())
	ecPriv := jsonOf(t, map[string]any{"kty": "EC", "crv": "P-384", "x": b64u(fixed(p384.X, 48)), "y": b64u(fixed(p384.Y, 48)),
		"d": b64u(fixed(p384.D, 48))})
	k1 := jsonOf(t, map[string]any{"kty": "EC", "crv": "secp256k1", "x": b64u(rnd(32)), "y": b64u(rnd(32))})
	ed := jsonOf(t, map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64u(edKey(t).Public().(ed25519.PublicKey))})
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xPub := jsonOf(t, map[string]any{"kty": "OKP", "crv": "X25519", "x": b64u(x.PublicKey().Bytes())})
	ed448 := jsonOf(t, map[string]any{"kty": "OKP", "crv": "Ed448", "x": b64u(rnd(57)), "d": b64u(rnd(57))})
	x448 := jsonOf(t, map[string]any{"kty": "OKP", "crv": "X448", "x": b64u(rnd(56))})
	// A key set, and a key nested in a config object: each key is found on its own.
	set := []byte(`{"keys":[` + string(ecPub) + `,` + string(xPub) + `]}`)
	nested := []byte(`{"device":{"id":"abc","key":` + string(k1) + `}}`)

	for _, c := range []struct {
		name, kind, label string
		json              []byte
	}{
		{"RSA private, d first", KindPrivate, "RSA-2048", rsaPriv},
		{"EC P-256 public", KindPublic, "EC P-256", ecPub},
		{"EC P-384 private", KindPrivate, "EC P-384", ecPriv},
		{"EC secp256k1 public", KindPublic, "EC secp256k1", k1},
		{"Ed25519 public", KindPublic, "Ed25519", ed},
		{"X25519 public", KindPublic, "X25519", xPub},
		{"Ed448 private", KindPrivate, "Ed448", ed448},
		{"X448 public", KindPublic, "X448", x448},
	} {
		got := EmbeddedKeys(elfOf(3, c.json))
		if len(got) != 1 || got[0].Format != "JWK" || got[0].key.kind != c.kind ||
			Label(got[0].key.alg, got[0].key.bits, got[0].key.curve) != c.label || string(got[0].Raw) != string(c.json) {
			t.Errorf("%s: %d found %+v", c.name, len(got), got)
		}
	}
	if got := EmbeddedKeys(elfOf(3, set)); len(got) != 2 {
		t.Errorf("key set: found %d, want 2", len(got))
	}
	if got := EmbeddedKeys(elfOf(3, nested)); len(got) != 1 || string(got[0].Raw) != string(k1) {
		t.Errorf("nested key: %+v", got)
	}

	offCurve := fixed(p256.Y, 32)
	offCurve[31] ^= 1
	for _, c := range []struct {
		name string
		json string
	}{
		{"kty in plain text", `use "kty" to choose the key type`},
		{"symmetric key", `{"kty":"oct","k":"` + b64u(rnd(32)) + `"}`},
		{"RSA modulus too small", `{"kty":"RSA","n":"` + b64u(rnd(32)) + `","e":"AQAB"}`},
		{"EC coordinate not padded", `{"kty":"EC","crv":"P-256","x":"` + b64u(rnd(31)) + `","y":"` + b64u(rnd(32)) + `"}`},
		{"EC point off the curve", `{"kty":"EC","crv":"P-256","x":"` + b64u(fixed(p256.X, 32)) + `","y":"` + b64u(offCurve) + `"}`},
		{"Ed25519 key one byte short", `{"kty":"OKP","crv":"Ed25519","x":"` + b64u(rnd(31)) + `"}`},
		{"Ed448 key all zero", `{"kty":"OKP","crv":"Ed448","x":"` + b64u(make([]byte, 57)) + `"}`},
		{"bad base64", `{"kty":"OKP","crv":"Ed25519","x":"not base64!"}`},
		{"unterminated", `{"kty":"OKP","crv":"Ed25519","x":"` + b64u(rnd(32))},
	} {
		if got := EmbeddedKeys(elfOf(3, []byte(c.json))); len(got) != 0 {
			t.Errorf("%s: found %s", c.name, got[0].key.alg)
		}
	}
}

func TestPKCS12InBinary(t *testing.T) {
	r := rsaKey(t, 2048)
	e := ecKey(t, elliptic.P384())
	cert, _ := certDER(t, "device", &e.PublicKey, e, nil, false, x509.ECDSAWithSHA384)
	open := pfxBuild(t, pkcs8DER(t, r), pkcs8DER(t, e), cert, []byte{0, 0})
	rCert, _ := certDER(t, "agent", &r.PublicKey, r, nil, false, x509.SHA256WithRSA)
	openRSA := pfxBuild(t, pkcs8DER(t, r), pkcs8DER(t, e), rCert, []byte{0, 0})
	locked := pfxBuild(t, pkcs8DER(t, rsaKey(t, 2048)), pkcs8DER(t, e), cert, []byte("s\x00e\x00c\x00r\x00e\x00t\x00\x00\x00"))

	got := EmbeddedKeys(elfOf(3, open))
	labels := map[string]bool{}
	for _, k := range got {
		if k.Format != "PKCS#12" || string(k.Raw) != string(open) || k.key.keystore != "PKCS#12" {
			t.Errorf("open keystore item: %+v", k)
		}
		labels[k.key.kind+" "+Label(k.key.alg, k.key.bits, k.key.curve)] = true
	}
	for _, want := range []string{"private-key RSA-2048", "private-key EC P-384", "certificate EC P-384"} {
		if !labels[want] {
			t.Errorf("open keystore: no %s in %v", want, labels)
		}
	}
	// Read from disk too: the window logic must keep every item at the keystore's offset.
	path := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(path, elfOf(3, open), 0o644)
	if disk, _ := ScanELF(path); len(disk) != len(got) {
		t.Errorf("ScanELF found %d keystore items, EmbeddedKeys %d", len(disk), len(got))
	}
	got = EmbeddedKeys(elfOf(3, locked))
	if len(got) != 1 || !got[0].Encrypted || got[0].key.alg != "unknown (encrypted PKCS#12)" {
		t.Errorf("locked keystore: %+v", got)
	}

	// The keystore's key is one row with the same key elsewhere.
	root := t.TempDir()
	writeFile(t, root, "/usr/bin/agent", elfOf(3, openRSA))
	writeFile(t, root, "/etc/agent/key.pem", pkcs8PEM(t, r))
	_, inv := collect(t, root)
	row := rowFor(inv, "/etc/agent/key.pem")
	// The certificate in the keystore is the same key: still one copy.
	if row == nil || len(row.G("embedded").([]any)) != 1 || row.G("keystore") != "PKCS#12" {
		t.Errorf("row = %v", pyjson.Default(row))
	}

	// Look-alikes: a version 3 SEQUENCE that isn't a keystore, and a keystore of random bytes
	// with a MAC, which would otherwise read as locked.
	notPFX := mustMarshal(t, struct {
		V int
		A []byte
	}{3, rnd(200)})
	var real pfxASN
	asn1.Unmarshal(open, &real)
	content := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, rnd(300))}
	garbage := mustMarshal(t, struct {
		V        int
		AuthSafe struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue
		}
		Mac asn1.RawValue
	}{3, struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue
	}{oidData, content}, real.MacData})
	for name, b := range map[string][]byte{"not a keystore": notPFX, "random contents": garbage} {
		for _, k := range EmbeddedKeys(elfOf(3, b)) {
			if k.Format == "PKCS#12" {
				t.Errorf("%s: found %s", name, k.key.alg)
			}
		}
	}
}
