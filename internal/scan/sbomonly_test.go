package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corefense-security/trowl/internal/checks/kconfig"
	"github.com/corefense-security/trowl/internal/pyjson"
	"github.com/corefense-security/trowl/internal/vex"
)

// yoctoSBOM is a small create-spdx-2.2 set: the busybox recipe and its two packages.
const yoctoSBOM = "../../tests/sbom/testdata/spdx22-yocto"

// An SBOM-only scan reports the SBOM and its CVEs, with nothing read from an image. Without a
// cache dir there is no version match, so the CVEs are the SBOM's own.
func TestRunSBOM(t *testing.T) {
	res, err := RunSBOM(Options{SBOM: yoctoSBOM})
	if err != nil {
		t.Fatal(err)
	}
	r := res.Report
	if res.Mode != ModeSBOM || r.G("mode") != ModeSBOM {
		t.Errorf("mode = %q / %v, want %q", res.Mode, r.G("mode"), ModeSBOM)
	}
	if r.G("image") != nil || r.G("kernel") != nil {
		t.Errorf("image = %v, kernel = %v, want both null", r.G("image"), r.G("kernel"))
	}
	if b := r.G("binaries").([]any); len(b) != 0 {
		t.Errorf("binaries = %v, want none", b)
	}
	for _, k := range res.SbomCounts.Keys() {
		if !strings.HasSuffix(k, ":not-checked") && !strings.HasSuffix(k, ":build-only") {
			t.Errorf("status count %s: want only not-checked or build-only without an image", k)
		}
	}
	cves, _ := r.G("cves").(*pyjson.Obj)
	if cves == nil {
		t.Fatal("no CVE section")
	}
	for _, x := range cves.G("rows").([]any) {
		row := x.(*pyjson.Obj)
		if s := row.G("shipped"); s != "unknown" && s != "build" {
			t.Errorf("%s shipped = %v, want unknown (or build) without an image", row.G("id"), s)
		}
	}
	for _, f := range res.Findings {
		if f.Check == "sbom.package-not-installed" || f.Check == "sbom.package-partial" || f.Check == "sbom.package-modified" {
			t.Errorf("finding %s needs an image", f.Check)
		}
	}
}

// cveRows maps each CVE row's ID to its status and first carrier.
func cveRows(t *testing.T, r *pyjson.Obj) map[string][2]any {
	t.Helper()
	cves, _ := r.G("cves").(*pyjson.Obj)
	if cves == nil {
		t.Fatal("no CVE section")
	}
	out := map[string][2]any{}
	for _, x := range cves.G("rows").([]any) {
		row := x.(*pyjson.Obj)
		out[row.G("id").(string)] = [2]any{row.G("status"), row.G("carriers").([]any)[0]}
	}
	return out
}

// A CycloneDX SBOM with its VEX in a separate file (meta-cyclonedx) needs no image: the VEX sets
// the status of the components' CVEs, and presence is left not-checked.
func TestRunSBOMCycloneDXSplitVEX(t *testing.T) {
	const dir = "../../tests/sbom/testdata/cyclonedx-split"
	res, err := RunSBOM(Options{SBOM: dir + "/bom.json", VEX: dir + "/vex.json"})
	if err != nil {
		t.Fatal(err)
	}
	rows := cveRows(t, res.Report)
	for cve, want := range map[string]string{"CVE-2025-1001": "fixed", "CVE-2025-1002": "not_affected", "CVE-2025-1003": "affected"} {
		got, ok := rows[cve]
		if !ok {
			t.Errorf("%s: no row", cve)
			continue
		}
		if got[0] != want {
			t.Errorf("%s: status %v, want %s", cve, got[0], want)
		}
		if s := got[1].(*pyjson.Obj).G("shipped"); s != "unknown" {
			t.Errorf("%s: shipped %v, want unknown", cve, s)
		}
	}
	for _, k := range res.SbomCounts.Keys() {
		if !strings.HasSuffix(k, ":not-checked") {
			t.Errorf("status count %s: want not-checked only", k)
		}
	}
}

// An OpenVEX file applies to an SBOM-only scan as to an image scan, and the report says so.
func TestRunSBOMOpenVEX(t *testing.T) {
	res, err := RunSBOM(Options{SBOM: yoctoSBOM, VEX: "../../tests/sbom/testdata/openvex/yocto.openvex.json"})
	if err != nil {
		t.Fatal(err)
	}
	row, ok := cveRows(t, res.Report)["CVE-2022-48174"]
	if !ok {
		t.Fatal("CVE-2022-48174: no row")
	}
	if row[0] != "not_affected" {
		t.Errorf("CVE-2022-48174: status %v, want the VEX file's not_affected", row[0])
	}
	vex, _ := res.Report.G("cves").(*pyjson.Obj).G("sources").(*pyjson.Obj).G("vex").(*pyjson.Obj)
	if vex == nil || vex.G("applied") != 2 {
		t.Errorf("sources.vex = %v, want 2 statements applied", vex)
	}
	if res.OpenVEX == nil {
		t.Error("no openvex.json written")
	}
}

// The Overview facts of an SBOM-only scan read the report's own sections, as the LLM overview does.
func TestOverviewFactsSBOM(t *testing.T) {
	res, err := RunSBOM(Options{SBOM: yoctoSBOM})
	if err != nil {
		t.Fatal(err)
	}
	r := res.Report
	sb, _ := r.G("sbom").(*pyjson.Obj)
	cv, _ := r.G("cves").(*pyjson.Obj)
	facts := overviewFacts(nil, nil, nil, sb, cv, false)
	sv, _ := facts.G("1. SBOM and vulnerabilities").(*pyjson.Obj)
	if sv == nil {
		t.Fatal("no SBOM facts")
	}
	if n, _ := sv.G("Packages in the SBOM").(int); n != 2 {
		t.Errorf("Packages in the SBOM = %v, want 2", sv.G("Packages in the SBOM"))
	}
}

// --kernel-config without an image is checked for hardening. Modules come from an image, so
// there are none.
func TestRunSBOMKernelConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config")
	text := "# Linux/x86 6.6.160 Kernel Configuration\nCONFIG_X86_64=y\nCONFIG_MODULES=y\n# CONFIG_STRICT_KERNEL_RWX is not set\n"
	if err := os.WriteFile(cfg, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := RunSBOM(Options{SBOM: yoctoSBOM, KernelConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	kernel, _ := res.Report.G("kernel").(*pyjson.Obj)
	if kernel == nil {
		t.Fatal("no kernel section")
	}
	if src := kernel.G("source").(*pyjson.Obj); src.G("kind") != "--kernel-config" {
		t.Errorf("config source = %v, want --kernel-config", src.G("kind"))
	}
	if kernel.G("modules") != nil || kernel.G("version") != "6.6.160" {
		t.Errorf("modules = %v, version = %v; want null and 6.6.160", kernel.G("modules"), kernel.G("version"))
	}
	hardening := false
	for _, f := range res.Findings {
		hardening = hardening || strings.HasPrefix(f.Check, "kernel.")
	}
	if !hardening {
		t.Error("no kernel config findings")
	}

	if _, err := RunSBOM(Options{SBOM: yoctoSBOM, KernelConfig: cfg + ".missing"}); err == nil {
		t.Error("missing --kernel-config: want an error")
	}
	if _, err := RunSBOM(Options{}); err == nil {
		t.Error("no --sbom: want an error")
	}
}

// Kernel VEX needs both the tree and the config, in either mode. Anything less warns.
func TestKernelVEXMissing(t *testing.T) {
	for _, c := range []struct {
		tree, config, image bool
		want                string // a word the warning must have, "" for none
	}{
		{true, true, true, ""},
		{true, true, false, ""},
		{true, false, true, "the image has none"},
		{true, false, false, "--kernel-config"},
		{false, true, true, "--kernel-tree"},
		{false, true, false, "--kernel-tree"},
		{false, false, true, "--kernel-tree"},
		{false, false, false, "--kernel-config and --kernel-tree"},
	} {
		got := kernelVEXMissing(c.tree, c.config, c.image)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("tree=%v config=%v image=%v: %q, want one with %q", c.tree, c.config, c.image, got, c.want)
		}
	}
}

// With no image the rootfs is "", which must not resolve to the host's /boot and /lib/modules.
func TestNoImageReadsNoHostFiles(t *testing.T) {
	if _, source := kconfig.FindConfig("", ""); source != nil {
		t.Errorf("FindConfig found %v", source)
	}
	if v := kconfig.ModulesVersion(""); v != "" {
		t.Errorf("ModulesVersion = %q", v)
	}
	if items := kconfig.ScanModules("", kconfig.Config{}, "").G("items").([]any); len(items) != 0 {
		t.Errorf("ScanModules found %d modules", len(items))
	}
	if m := vex.ReadModules("", kconfig.ModulesVersion("/")); m != nil {
		t.Errorf("ReadModules read %s", m.Dir)
	}
}
