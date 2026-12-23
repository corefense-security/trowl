package scan

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	cryptocheck "github.com/corefense-security/trowl/internal/checks/crypto"
	"github.com/corefense-security/trowl/internal/checks/secrets"
	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/pyjson"
	"github.com/corefense-security/trowl/internal/unpack"
)

// A shipped private key is one secrets finding, linked by hash to its crypto inventory row,
// and the overview counts it.
func TestCryptoInventoryLinksSecrets(t *testing.T) {
	root := t.TempDir()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	if err := os.MkdirAll(filepath.Join(root, "etc/app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/app/server.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}

	keys := cryptocheck.NewCollector()
	var findings []model.Finding
	unpack.IterFiles(root, func(imagePath, real string) {
		keys.Scan(imagePath, real)
		findings = append(findings, secrets.ScanFile(imagePath, real)...)
	})
	inv, cryptoFindings := cryptoInventory(keys, findings, nil)
	if len(findings) != 1 || len(cryptoFindings) != 0 {
		t.Fatalf("want one secrets finding and no crypto one, got %+v / %+v", findings, cryptoFindings)
	}
	row := inv.G("keys").([]any)[0].(*pyjson.Obj)
	if linked := row.G("secret_sha256").([]any); len(linked) != 1 || linked[0] != findings[0].Evidence.G("sha256") {
		t.Errorf("row not linked to the secret: %v", linked)
	}
	if row.G("id") != findings[0].Evidence.G("key_id") {
		t.Error("secret's key_id isn't the row's id")
	}

	facts := cryptoFacts(inv)
	if got := facts.G("Keys and certificates"); got != "1 key: 1 broken, 0 flagged, 1 private key shipped" {
		t.Errorf("headline = %v", got)
	}
	if weak := facts.G("Weak keys present in image").([]any); len(weak) != 1 || !strings.HasPrefix(weak[0].(string), "RSA-1024 at /etc/app/server.key") {
		t.Errorf("weak keys = %v", weak)
	}
}
