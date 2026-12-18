package nvd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.3.2", "1.3.2", 0},
		{"1.3.2", "1.3.10", -1},
		{"10.3p1", "10.3", 1},
		{"10.3p1", "10.6", -1},
		{"10.3p1", "10.3p2", -1},
		{"1.0rc1", "1.0", -1},
		{"1.0.1", "1.0rc1", 1},
		{"6.18.52", "6.18.52", 0},
		{"6.18.52", "6.18.6", 1},
		{"2.41.6", "2.42", -1},
		{"1.2.3+git0+abcdef", "1.2.3", 0},
		{"1:2.0", "2.0", 0},
		{"3.51.3", "3.51.03", 0},
		{"1.1.1a", "1.1.1", 1},
		{"1.1.1a", "1.1.1c", -1},
		{"1.1.1a-2", "1.1.1", 1},
		{"1.0a1", "1.0", -1},
		{"1.0b2", "1.0a3", 1},
		{"2.0.0", "2.0", 0},
		{"2.0", "2.0.0", 0},
		{"2.0.1", "2.0", 1},
		{"2.0.0rc1", "2.0", -1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestInRange(t *testing.T) {
	m := cpeMatch{Vulnerable: true, VersionEndExcluding: "10.6"}
	if !inRange("10.3p1", "*", "*", m) {
		t.Error("10.3p1 should be below 10.6")
	}
	if inRange("10.6", "*", "*", m) {
		t.Error("10.6 is the fix")
	}
	if !inRange("10.3p1", "10.3", "p1", cpeMatch{}) {
		t.Error("exact version with update")
	}
	if inRange("10.3p1", "10.3", "p2", cpeMatch{}) {
		t.Error("different update")
	}
	if !inRange("1.2", "*", "*", cpeMatch{}) {
		t.Error("* without a range covers every version")
	}
	if inRange("1.2", "-", "*", cpeMatch{}) {
		t.Error("- is not applicable")
	}
}

func TestKernelAffected(t *testing.T) {
	// Shape of a kernel CNA block: introduced in 4.7, fixed in several stable series.
	b := affectedData{DefaultStatus: "affected", Versions: []cnaVersion{
		{Version: "4.7", Status: "affected"},
		{Version: "0", LessThan: "4.7", VersionType: "semver", Status: "unaffected"},
		{Version: "6.6.157", LessThanOrEqual: "6.6.*", VersionType: "semver", Status: "unaffected"},
		{Version: "6.18.52", LessThanOrEqual: "6.18.*", VersionType: "semver", Status: "unaffected"},
		{Version: "7.3", LessThanOrEqual: "*", VersionType: "original_commit_for_fix", Status: "unaffected"},
	}}
	cases := map[string]bool{
		"4.6":     false, // before it was introduced
		"6.6.100": true,  // before the 6.6 fix
		"6.6.157": false, // the 6.6 fix
		"6.18.51": true,
		"6.18.52": false,
		"6.12.40": true, // no fix in the 6.12 series
		"7.3":     false,
		"7.4.1":   false,
	}
	for v, want := range cases {
		if got := cnaAffected(v, b, true); got != want {
			t.Errorf("cnaAffected(%s) = %v, want %v", v, got, want)
		}
	}
}

func TestSplitCPE(t *testing.T) {
	p := splitCPE(`cpe:2.3:a:openbsd:openssh:10.3:p1:*:*:*:*:*:*`)
	if len(p) != 13 || p[3] != "openbsd" || p[4] != "openssh" || p[5] != "10.3" || p[6] != "p1" {
		t.Errorf("splitCPE: %q", p)
	}
	p = splitCPE(`cpe:2.3:a:foo:bar\:baz:1.0:*:*:*:*:*:*:*`)
	if p[4] != "bar:baz" {
		t.Errorf("escaped colon: %q", p[4])
	}
}

func TestCnaFix(t *testing.T) {
	kernel := []affectedData{{Versions: []cnaVersion{
		{Version: "4.4", Status: "affected"},
		{Version: "0", LessThan: "4.4", Status: "unaffected"},
		{Version: "6.6.40", LessThanOrEqual: "6.6.*", Status: "unaffected"},
		{Version: "6.18.54", LessThanOrEqual: "6.18.*", Status: "unaffected"},
		{Version: "7.1", LessThanOrEqual: "*", Status: "unaffected"},
	}}}
	for v, want := range map[string]string{"6.18.52": "6.18.54", "6.6.1": "6.6.40", "6.12.3": "6.18.54"} {
		if got := cnaFix(v, kernel, true); got != want {
			t.Errorf("kernel %s: got %q, want %q", v, got, want)
		}
	}
	ranged := []affectedData{{Versions: []cnaVersion{{Version: "1.0", LessThan: "1.4", Status: "affected"}}}}
	if got := cnaFix("1.2", ranged, false); got != "1.4" {
		t.Errorf("range: got %q", got)
	}
	github := []affectedData{{Versions: []cnaVersion{{Version: ">= 2.17, < 2.41.6", Status: "affected"}}}}
	if got := cnaFix("2.30", github, false); got != "2.41.6" {
		t.Errorf("constraint: got %q", got)
	}
	for _, junk := range []string{"12.7 in Android 11, 13.1", "35d122a3df8b0cc4082a4d89fdc6ee99f375fe67"} {
		b := []affectedData{{Versions: []cnaVersion{{Version: junk, Status: "unaffected"}}}}
		if got := cnaFix("1.0", b, false); got != "" {
			t.Errorf("%q: got %q, want none", junk, got)
		}
	}
	inclusive := []affectedData{{Versions: []cnaVersion{{Version: ">= 2.17, <= 2.41", Status: "affected"}}}}
	if got := cnaFix("2.30", inclusive, false); got != "" {
		t.Errorf("inclusive end: got %q, want none", got)
	}
}

func TestRecordFixAlreadyPassed(t *testing.T) {
	rec := &record{}
	rec.Affected = append(rec.Affected, struct {
		Source       string         `json:"source"`
		AffectedData []affectedData `json:"affectedData"`
	}{kernelCNA, []affectedData{{Product: "Linux", Versions: []cnaVersion{
		{Version: "6.6.40", LessThanOrEqual: "6.6.*", Status: "unaffected"},
		{Version: "6.18.10", LessThanOrEqual: "6.18.*", Status: "unaffected"},
		{Version: "6.19", LessThanOrEqual: "*", Status: "unaffected"},
	}}}})
	if got := recordFix(rec, Target{Product: "linux_kernel", Version: "6.18.52"}); got != "6.18.10" {
		t.Errorf("own series: got %q", got)
	}
	if got := recordFix(rec, Target{Product: "linux_kernel", Version: "6.20.1"}); got != "6.19" {
		t.Errorf("past every fix: got %q", got)
	}
}

func TestFixDetails(t *testing.T) {
	h1, h2 := strings.Repeat("a", 40), strings.Repeat("b", 40)
	rec := &record{}
	rec.Affected = append(rec.Affected, struct {
		Source       string         `json:"source"`
		AffectedData []affectedData `json:"affectedData"`
	}{kernelCNA, []affectedData{
		{Product: "Linux", Versions: []cnaVersion{
			{Version: "c0ffee", LessThan: h1, Status: "affected", VersionType: "git"},
			{Version: "c0ffee", LessThan: h2, Status: "affected", VersionType: "git"},
		}},
		{Product: "Linux", Versions: []cnaVersion{
			{Version: "0", LessThan: "4.4", Status: "unaffected"},
			{Version: "6.18.54", LessThanOrEqual: "6.18.*", Status: "unaffected"},
			{Version: "7.3", LessThanOrEqual: "*", Status: "unaffected"},
		}},
	}})
	target := Target{Product: "linux_kernel", Version: "6.18.52"}
	got := fixDetails(rec, target, "6.18.54", "")
	if want := (Fix{"6.18.54", h1, true, "7.3", h2, "", ""}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// No fix in 6.12 and nothing from an SBOM gives mainline, with the next stable fix kept alongside.
	got = fixDetails(rec, Target{Product: "linux_kernel", Version: "6.12.1"}, "6.18.54", "")
	if got.Version != "7.3" || got.Backport || got.Commit != h2 || got.Stable != "6.18.54" || got.StableCommit != h1 {
		t.Errorf("want mainline: %+v", got)
	}
	if got := fixDetails(rec, Target{Product: "linux_kernel", Version: "6.12.1"}, "6.12.9", ""); got.Version != "6.12.9" || !got.Backport {
		t.Errorf("a range end in the same series is a backport: %+v", got)
	}
	if got := fixDetails(rec, Target{Product: "linux_kernel", Version: "6.12.1"}, "", "7.2.10"); got.Version != "7.2.10" || got.Backport {
		t.Errorf("no backport: the SBOM's version comes next: %+v", got)
	}
	if got := fixDetails(rec, target, "", "7.2.10"); got.Version != "6.18.54" || !got.Backport {
		t.Errorf("a backport beats the SBOM: %+v", got)
	}
	// With one commit missing, pairing by position would link the wrong one.
	rec.Affected[0].AffectedData[0].Versions = rec.Affected[0].AffectedData[0].Versions[:1]
	if got := fixDetails(rec, target, "6.18.54", ""); got.Commit != "" {
		t.Errorf("uneven lists must not pair: %+v", got)
	}
}

func TestCpeEndSkipsDistroBuilds(t *testing.T) {
	rec := &record{}
	rec.Configurations = append(rec.Configurations, struct {
		Nodes []node `json:"nodes"`
	}{[]node{{CpeMatch: []cpeMatch{
		{Vulnerable: true, Criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", VersionEndExcluding: "4.18.0-193.el8"},
	}}}})
	if got := cpeEnd(rec, Target{Vendor: "linux", Product: "linux_kernel"}); got != "" {
		t.Errorf("got %q, want none", got)
	}
}

func TestCpeHitFix(t *testing.T) {
	rec := &record{}
	rec.Configurations = append(rec.Configurations, struct {
		Nodes []node `json:"nodes"`
	}{[]node{{CpeMatch: []cpeMatch{
		{Vulnerable: true, Criteria: "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", VersionEndExcluding: "8.6.0"},
		{Vulnerable: true, Criteria: "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", VersionEndExcluding: "8.4.0"},
		{Vulnerable: true, Criteria: "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", VersionEndExcluding: "7.0"},
	}}}})
	found, fix := cpeHit(rec, Target{Vendor: "haxx", Product: "curl", Version: "8.1.0"})
	if !found || fix != "8.6.0" {
		t.Errorf("got %v %q", found, fix)
	}
}

func TestKernelFixedInOlderSeries(t *testing.T) {
	// CVE-2021-47645: fixes listed only up to 5.17.2, no mainline entry.
	b := affectedData{DefaultStatus: "affected", Versions: []cnaVersion{
		{Version: "5.10", Status: "affected"},
		{Version: "0", LessThan: "5.10", VersionType: "semver", Status: "unaffected"},
		{Version: "5.15.33", LessThanOrEqual: "5.15.*", VersionType: "semver", Status: "unaffected"},
		{Version: "5.17.2", LessThanOrEqual: "5.17.*", VersionType: "semver", Status: "unaffected"},
	}}
	if cnaAffected("6.18.52", b, true) {
		t.Error("6.18.52 is newer than every fixed series")
	}
	if !cnaAffected("5.15.20", b, true) {
		t.Error("5.15.20 predates the 5.15 fix")
	}
}

func TestCNAUserland(t *testing.T) {
	cases := []struct {
		v    string
		b    affectedData
		want bool
	}{
		{"10.3p1", affectedData{DefaultStatus: "unknown", Versions: []cnaVersion{{Version: "0", LessThanOrEqual: "10.6", VersionType: "custom", Status: "affected"}}}, true},
		{"2.3.2", affectedData{DefaultStatus: "affected", Versions: []cnaVersion{{Version: "0", LessThan: "2.4.0", VersionType: "semver", Status: "affected"}}}, true},
		{"2.4.0", affectedData{DefaultStatus: "unaffected", Versions: []cnaVersion{{Version: "0", LessThan: "2.4.0", VersionType: "semver", Status: "affected"}}}, false},
		{"1.3.2", affectedData{DefaultStatus: "unaffected", Versions: []cnaVersion{{Version: "1.2.11", LessThanOrEqual: "1.3.2", VersionType: "custom", Status: "affected"}}}, true},
		{"1.37.0", affectedData{DefaultStatus: "unknown", Versions: []cnaVersion{{Version: "1.37.0", Status: "affected"}}}, true},
		{"1.36.1", affectedData{DefaultStatus: "unknown", Versions: []cnaVersion{{Version: "1.37.0", Status: "affected"}}}, false},
		{"2.41.6", affectedData{Versions: []cnaVersion{{Version: ">= 2.17, <= 2.41.6", Status: "affected"}}}, true},
		{"2.41.7", affectedData{Versions: []cnaVersion{{Version: ">= 2.17, <= 2.41.6", Status: "affected"}}}, false},
	}
	for _, c := range cases {
		if got := cnaAffected(c.v, c.b, false); got != c.want {
			t.Errorf("cnaAffected(%s, %+v) = %v, want %v", c.v, c.b.Versions, got, c.want)
		}
	}
}

func TestKernelTwoBlocks(t *testing.T) {
	// CVE-2026-93189: per-branch affected ranges in one block, fixed versions in the other.
	branches := affectedData{DefaultStatus: "unaffected", Versions: []cnaVersion{
		{Version: "0", LessThan: "6.18.52", VersionType: "semver", Status: "affected"},
		{Version: "0", LessThan: "7.2.6", VersionType: "semver", Status: "affected"},
	}}
	fixes := affectedData{DefaultStatus: "affected", Versions: []cnaVersion{
		{Version: "6.18.52", LessThanOrEqual: "6.18.*", VersionType: "semver", Status: "unaffected"},
		{Version: "7.2.6", LessThanOrEqual: "7.2.*", VersionType: "semver", Status: "unaffected"},
		{Version: "7.3", LessThanOrEqual: "*", VersionType: "original_commit_for_fix", Status: "unaffected"},
	}}
	if kernelAffected("6.18.52", []affectedData{branches, fixes}) {
		t.Error("6.18.52 carries the 6.18 fix")
	}
	if !kernelAffected("6.18.40", []affectedData{branches, fixes}) {
		t.Error("6.18.40 predates the 6.18 fix")
	}
}

func TestVendorAgrees(t *testing.T) {
	for _, c := range []struct {
		cpe, cna string
		want     bool
	}{{"*", "Ruby", true}, {"gnu", "ruby", false}, {"zlib", "zlib", true}, {"gnu", "GNU", true},
		{"openbsd", "OpenBSD", true}, {"acl_project", "acl project", true}} {
		if got := vendorAgrees(c.cpe, c.cna); got != c.want {
			t.Errorf("vendorAgrees(%q, %q) = %v", c.cpe, c.cna, got)
		}
	}
}

func TestKernelBackportedIntoBranch(t *testing.T) {
	// CVE-2026-72315: introduced in 7.0 and backported into 6.18.20, fixed in 6.18.54. The fixes
	// block's "0 <= v < 7.0 unaffected" is about mainline and must not clear 6.18.52.
	branches := affectedData{DefaultStatus: "unaffected", Versions: []cnaVersion{
		{Version: "6.18.20", LessThan: "6.18.54", VersionType: "semver", Status: "affected"},
	}}
	fixes := affectedData{DefaultStatus: "affected", Versions: []cnaVersion{
		{Version: "7.0", Status: "affected"},
		{Version: "0", LessThan: "7.0", VersionType: "semver", Status: "unaffected"},
		{Version: "6.18.54", LessThanOrEqual: "6.18.*", VersionType: "semver", Status: "unaffected"},
		{Version: "7.2", LessThanOrEqual: "*", VersionType: "original_commit_for_fix", Status: "unaffected"},
	}}
	bs := []affectedData{branches, fixes}
	for v, want := range map[string]bool{"6.18.52": true, "6.18.10": false, "6.18.54": false, "6.12.40": false, "7.1": true, "7.2.1": false} {
		if got := kernelAffected(v, bs); got != want {
			t.Errorf("kernelAffected(%s) = %v, want %v", v, got, want)
		}
	}
}

func TestCNAThatCantDecideFallsBackToCPE(t *testing.T) {
	const cpe = `"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true,
		"criteria": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.0"}]}]}]`
	target := Target{Comp: "curl", Vendor: "haxx", Product: "curl", Version: "8.0"}
	for _, c := range []struct {
		name, block string
		want        int
	}{
		{"another vendor's block", `"vendor": "curl", "versions": [{"version": "0", "lessThan": "7.0", "status": "affected"}]`, 1},
		{"version in words", `"vendor": "haxx", "versions": [{"version": "8.1 and earlier", "status": "affected"}]`, 1},
		{"the vendor's own block clears it", `"vendor": "haxx", "versions": [{"version": "0", "lessThan": "7.0", "status": "affected"}]`, 0},
	} {
		var rec record
		text := `{` + cpe + `, "affected": [{"affectedData": [{"product": "curl", "defaultStatus": "unaffected", ` + c.block + `}]}]}`
		if err := json.Unmarshal([]byte(text), &rec); err != nil {
			t.Fatal(err)
		}
		if hits, _ := affects(&rec, map[string][]Target{"curl": {target}}); len(hits) != c.want {
			t.Errorf("%s: %d hits, want %d", c.name, len(hits), c.want)
		}
	}
}

func TestCNAOnOneCPEDecidesTheComponent(t *testing.T) {
	var rec record
	text := `{"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true,
		"criteria": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", "versionEndExcluding": "8.21.0"}]}]}],
		"affected": [{"affectedData": [{"vendor": "curl", "product": "curl", "defaultStatus": "unaffected",
		"versions": [{"version": "8.17.0", "lessThan": "8.20.1", "status": "affected"}]}]}]}`
	if err := json.Unmarshal([]byte(text), &rec); err != nil {
		t.Fatal(err)
	}
	hits, _ := affects(&rec, map[string][]Target{"curl": {
		{Comp: "curl", Vendor: "curl", Product: "curl", Version: "8.20.0"},
		{Comp: "curl", Vendor: "haxx", Product: "curl", Version: "8.20.0"},
	}})
	if len(hits) != 1 || hits[0].fix != "8.20.1" {
		t.Errorf("got %+v", hits)
	}
}

// A component with CPEs under two products (python:python and *:cpython) is hit once per product.
// The products come from a map in random order, and the merged hit must not depend on it: the match
// is vendored when any CPE names a vendor, and the fix comes from the same hit every time.
func TestDedupeIgnoresOrder(t *testing.T) {
	vendored := hit{comp: "python3", fix: "", target: Target{Comp: "python3", Vendor: "python", Product: "python"}}
	bare := hit{comp: "python3", fix: "3.13.10", target: Target{Comp: "python3", Vendor: "*", Product: "cpython"}}
	other := hit{comp: "zlib", fix: "1.3.1", target: Target{Comp: "zlib", Vendor: "zlib", Product: "zlib"}}
	for _, order := range [][]hit{{vendored, bare, other}, {bare, vendored, other}, {other, bare, vendored}} {
		got := dedupe(append([]hit(nil), order...))
		if len(got) != 2 || got[0].comp != "python3" || got[1].comp != "zlib" {
			t.Fatalf("order %v: got %+v", order, got)
		}
		if p := got[0]; !p.vendored || p.fix != "3.13.10" || p.target.Product != "cpython" {
			t.Errorf("order %v: python3 hit %+v, want vendored with the cpython fix", order, p)
		}
		if z := got[1]; !z.vendored || z.fix != "1.3.1" {
			t.Errorf("order %v: zlib hit %+v", order, z)
		}
	}
	if got := dedupe([]hit{bare}); got[0].vendored {
		t.Error("a hit through a CPE with no vendor is not vendored")
	}
}

func TestADateIsNotAFix(t *testing.T) {
	var rec record
	text := `{"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true,
		"criteria": "cpe:2.3:a:gnu:gcc:*:*:*:*:*:*:*:*", "versionEndExcluding": "2023-09-12"}]}]}]}`
	if err := json.Unmarshal([]byte(text), &rec); err != nil {
		t.Fatal(err)
	}
	if found, fix := cpeHit(&rec, Target{Vendor: "gnu", Product: "gcc", Version: "13.2.0"}); !found || fix != "" {
		t.Errorf("found %v, fix %q", found, fix)
	}
}

// Only the rejected CVEs something lists are kept, and a rejected record never matches.
func TestRejectedOnlyListed(t *testing.T) {
	f := filepath.Join(t.TempDir(), "CVE-2025.json.xz")
	out, err := os.Create(f)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := xz.NewWriter(out)
	w.Write([]byte(`{"cve_items":[{"id":"CVE-2025-1","vulnStatus":"Rejected"},{"id":"CVE-2025-2","vulnStatus":"Rejected"}]}`))
	w.Close()
	out.Close()
	target := Target{Comp: "busybox", Vendor: "busybox", Product: "busybox", Version: "1.37.0"}
	res := match([]string{f}, []Target{target}, map[Match]string{{Comp: "busybox", CVE: "CVE-2025-1"}: ""})
	if !res.Rejected["CVE-2025-1"] || res.Rejected["CVE-2025-2"] {
		t.Errorf("rejected %v, want only the listed CVE-2025-1", res.Rejected)
	}
	if len(res.Matches) != 0 || len(res.InFeed) != 0 {
		t.Errorf("matches %v, in feed %v: a rejected record must match nothing", res.Matches, res.InFeed)
	}
}
