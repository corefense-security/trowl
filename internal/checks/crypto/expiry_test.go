package crypto

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/corefense-security/trowl/internal/pyjson"
)

// certUntil makes a self-signed certificate that expires on the given day.
func certUntil(t *testing.T, cn string, notAfter time.Time) []byte {
	t.Helper()
	k := ecKey(t, elliptic.P256())
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: notAfter.AddDate(-1, 0, 0), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func day(offset int) time.Time { return testNow.Truncate(24*time.Hour).AddDate(0, 0, offset) }

func TestCertExpiry(t *testing.T) {
	warn := policy.Expiry.WarnDays
	root := t.TempDir()
	cases := []struct {
		path, check string
		cert        []byte
	}{
		{"/etc/ssl/expired.pem", "crypto.expired-cert", pemOf("CERTIFICATE", certUntil(t, "expired", day(-1)))},
		{"/etc/ssl/midnight.crt", "crypto.expired-cert", certUntil(t, "expired at midnight", day(0))},
		{"/etc/ssl/today.crt", "crypto.expiring-cert", certUntil(t, "last day", day(0).Add(23*time.Hour))},
		{"/etc/ssl/edge.der", "crypto.expiring-cert", certUntil(t, "edge of the window", day(warn))},
		{"/etc/ssl/fine.pem", "", pemOf("CERTIFICATE", certUntil(t, "outside the window", day(warn+1)))},
		{"/usr/bin/agent", "crypto.expired-cert", elfOf(3, certUntil(t, "compiled in", day(-400)))},
		{"/usr/bin/pinned", "crypto.expiring-cert", elfOf(3, pemOf("CERTIFICATE", certUntil(t, "pinned", day(30))))},
	}
	for _, c := range cases {
		writeFile(t, root, c.path, c.cert)
	}
	// An expired root in a CA bundle counts under its store, not as a finding of its own.
	var bundle []byte
	for i := 0; i <= trustStoreMin; i++ {
		until := day(365)
		if i == 0 {
			until = day(-10)
		}
		bundle = append(bundle, pemOf("CERTIFICATE", certUntil(t, fmt.Sprintf("Root %d", i), until))...)
	}
	writeFile(t, root, "/etc/ssl/certs/ca-bundle.crt", bundle)

	findings, inv := collect(t, root)
	got := map[string]string{}
	for _, f := range findings {
		if f.Check == "crypto.expired-cert" || f.Check == "crypto.expiring-cert" {
			got[f.Path] = f.Check
			if f.Evidence.G("cert_sha256") == nil || f.Evidence.G("days_left") == nil {
				t.Errorf("%s evidence: %s", f.Path, pyjson.Default(f.Evidence))
			}
		}
	}
	for _, c := range cases {
		if got[c.path] != c.check {
			t.Errorf("%s: %q, want %q", c.path, got[c.path], c.check)
		}
	}
	if len(got) != 6 {
		t.Errorf("%d expiry findings: %v", len(got), got)
	}
	s := inv.G("summary").(*pyjson.Obj)
	if s.G("expired_certs") != 3 || s.G("expiring_certs") != 3 {
		t.Errorf("summary = %s", pyjson.Default(s))
	}
	store := inv.G("trust_stores").([]any)[0].(*pyjson.Obj)
	if store.G("expired") != 1 {
		t.Errorf("store = %s", pyjson.Default(store))
	}
	row := rowFor(inv, "/etc/ssl/expired.pem")
	if c := row.G("certificate").(*pyjson.Obj); c.G("days_left") != -1 || c.G("expiring") != false {
		t.Errorf("expired row certificate = %s", pyjson.Default(c))
	}
	if c := rowFor(inv, "/etc/ssl/midnight.crt").G("certificate").(*pyjson.Obj); c.G("days_left") != -1 || c.G("expiring") != false {
		t.Errorf("midnight row certificate = %s", pyjson.Default(c))
	}
	if c := rowFor(inv, "/etc/ssl/today.crt").G("certificate").(*pyjson.Obj); c.G("days_left") != 0 || c.G("expiring") != true {
		t.Errorf("last-day row certificate = %s", pyjson.Default(c))
	}
}
