package openvex

import (
	"os"
	"path/filepath"
	"testing"
)

const yoctoVEX = "../../tests/sbom/testdata/yocto-vex/core-image-minimal.rootfs.vex.json"

// Yocto's statuses map as its SPDX 3.0 VEX maps them, and each statement sits under its recipe's
// PN and PV, without the epoch.
func TestReadYocto(t *testing.T) {
	doc, err := ReadYocto(yoctoVEX)
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ product, status, justification, impact, notes string }
	got := map[string]want{}
	for _, r := range doc.Yocto {
		for _, s := range r.Statements {
			got[s.Vulnerability.Name] = want{r.Name + "@" + r.Version, s.Status, s.Justification, s.Impact, s.Notes}
		}
	}
	for cve, w := range map[string]want{
		"CVE-2022-48174": {"busybox@1.36.1", "affected", "", "", "vulnerable-investigating: Patch under review"},
		"CVE-2023-42363": {"busybox@1.36.1", "not_affected", "vulnerable_code_not_present", "", "not-applicable-config: The awk applet is disabled"},
		"CVE-2099-0001":  {"busybox@1.36.1", "fixed", "", "", "fixed-version: Fixed in 1.36.0"},
		"CVE-2023-45853": {"zlib@1.3.1", "not_affected", "vulnerable_code_not_present", "", "not-applicable-config: Only affects minizip"},
	} {
		if got[cve] != w {
			t.Errorf("%s = %+v, want %+v", cve, got[cve], w)
		}
	}
	if len(doc.Statements) != 4 {
		t.Errorf("%d statements, want 4", len(doc.Statements))
	}
}

// An Ignored status without a justification Yocto maps keeps its reason as the impact statement,
// which OpenVEX asks for. An unknown status is an error.
func TestReadYoctoEdges(t *testing.T) {
	dir := t.TempDir()
	write := func(text string) string {
		p := filepath.Join(dir, "x.vex.json")
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	doc, err := ReadYocto(write(`{"version":"1","package":[{"name":"curl","version":"8.0","issue":[
		{"id":"CVE-2024-1","status":"Ignored","detail":"disputed","description":"Not a bug"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s := doc.Statements[0]; s.Justification != "" || s.Impact != "disputed: Not a bug" {
		t.Errorf("justification %q, impact %q; want none and the reason", s.Justification, s.Impact)
	}
	if _, err := ReadYocto(write(`{"version":"1","package":[{"name":"curl","version":"8.0","issue":[{"id":"CVE-2024-1","status":"Unknown"}]}]}`)); err == nil {
		t.Error("unknown status: want an error")
	}
	if _, err := ReadYocto(write(`{"version":"1","package":[{"name":"curl","version":"8.0","issue":[]}]}`)); err == nil {
		t.Error("no statuses: want an error")
	}
}

// Only Yocto's form is Yocto: OpenVEX and CycloneDX VEX are not.
func TestIsYocto(t *testing.T) {
	for path, want := range map[string]bool{
		yoctoVEX: true,
		"../../tests/sbom/testdata/openvex/yocto.openvex.json": false,
		"../../tests/sbom/testdata/cyclonedx-split/vex.json":   false,
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if IsYocto(raw) != want {
			t.Errorf("IsYocto(%s) = %v, want %v", path, !want, want)
		}
	}
}
