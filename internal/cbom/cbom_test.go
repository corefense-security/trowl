package cbom

import (
	"testing"
	"time"

	"github.com/corefense-security/trowl/internal/pyjson"
)

func report(keys ...any) *pyjson.Obj {
	return pyjson.O("image", pyjson.O("path", "/tmp/core-image.tar.zst"),
		"crypto_inventory", pyjson.O("keys", keys))
}

func TestNoCBOMWithoutKeys(t *testing.T) {
	for name, r := range map[string]*pyjson.Obj{
		"sbom only": pyjson.O("crypto_inventory", nil),
		"no keys":   report(),
	} {
		if d, err := Build(r, "0.1.0", time.Now()); err != nil || d != nil {
			t.Errorf("%s: got %v, %v", name, d, err)
		}
	}
}

func TestKeysCertificatesAndAlgorithms(t *testing.T) {
	r := report(
		pyjson.O("id", "aa", "kind", "private-key", "alg", "RSA", "bits", 2048, "label", "RSA-2048",
			"grade", "flagged", "rule", "nsa-2026-12", "private_key", true, "paths", []any{"/usr/bin/fw"},
			"embedded", []any{pyjson.O("path", "/usr/bin/fw", "offset", 4096, "format", "DER", "section", ".rodata")},
			"certificate", pyjson.O("subject", "CN=dev", "issuer", "CN=ca", "sig_alg", "RSA", "sig_hash", "sha256",
				"not_after_time", "2030-01-02T03:04:05Z", "sha256", "cc", "path", "/etc/ssl/dev.pem")),
		pyjson.O("id", "bb", "kind", "public-key", "alg", "ML-DSA-65", "label", "ML-DSA-65",
			"grade", "ok", "paths", []any{"/etc/keys/pq.pub"}),
	)
	d, err := Build(r, "0.1.0", time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil || d == nil {
		t.Fatalf("got %v, %v", d, err)
	}
	if d.SpecVersion != "1.6" || d.Metadata.Component.Name != "core-image.tar.zst" {
		t.Errorf("header: %+v", d.Metadata)
	}
	if a, k, c := d.Counts(); a != 3 || k != 2 || c != 1 {
		t.Fatalf("counts %d algorithms, %d keys, %d certificates", a, k, c)
	}
	byRef := map[string]component{}
	for _, c := range d.Components {
		byRef[c.BOMRef] = c
	}
	rsa := byRef["crypto/algorithm/RSA-2048"].Crypto
	if rsa.OID != "1.2.840.113549.1.1.1" || rsa.Algorithm.ClassicalLevel != 112 || *rsa.Algorithm.NISTQuantumLevel != 0 {
		t.Errorf("RSA-2048: %+v %+v", rsa, rsa.Algorithm)
	}
	if pq := byRef["crypto/algorithm/ML-DSA-65"].Crypto; pq.OID != "2.16.840.1.101.3.4.3.18" || *pq.Algorithm.NISTQuantumLevel != 3 {
		t.Errorf("ML-DSA-65: %+v", pq)
	}
	key := byRef["crypto/key/aa"]
	if m := key.Crypto.Material; m.Type != "private-key" || m.AlgorithmRef != "crypto/algorithm/RSA-2048" || m.Size != 2048 {
		t.Errorf("key: %+v", m)
	}
	if o := key.Evidence.Occurrences; len(o) != 1 || o[0].Location != "/usr/bin/fw" || *o[0].Offset != 4096 {
		t.Errorf("key evidence: %+v", o)
	}
	cert := byRef["crypto/certificate/cc"].Crypto.Certificate
	if cert.SubjectPublicKeyRef != "crypto/key/aa" || cert.SignatureAlgorithmRef != "crypto/algorithm/SHA256withRSA" ||
		cert.NotValidAfter != "2030-01-02T03:04:05Z" {
		t.Errorf("certificate: %+v", cert)
	}
	if sig := byRef["crypto/algorithm/SHA256withRSA"].Crypto; sig.OID != "1.2.840.113549.1.1.11" {
		t.Errorf("signature OID: %q", sig.OID)
	}
}
