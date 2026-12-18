package sbom

import (
	"testing"

	"github.com/corefense-security/trowl/internal/sbom"
)

// Without an image, presence isn't checked: the recipe and its packages are not-checked, and
// nothing is reported as missing from an image.
func TestDeclaredSpdx22(t *testing.T) {
	sb := load(t, yocto)
	cmp := sbom.Declared(sb)
	for _, id := range []string{recipe, pkg, syslog} {
		if got := cmp.Status.Of(id); got != sbom.NotChecked {
			t.Errorf("%s: status %q, want %q", id, got, sbom.NotChecked)
		}
	}
	if len(cmp.NotPresent) != 0 || len(cmp.Findings) != 0 {
		t.Errorf("not present %v, findings %v: want none", cmp.NotPresent, cmp.Findings)
	}
}

// A recipe that builds no package is build-only from the SBOM alone, and its CVEs are named as
// not in the image.
func TestDeclaredBuildOnly(t *testing.T) {
	sb := load(t, yocto)
	sb.Generates.M[recipe] = nil
	cmp := sbom.Declared(sb)
	if got := cmp.Status.Of(recipe); got != "build-only" {
		t.Fatalf("recipe status %q, want build-only", got)
	}
	if len(sb.Vulns.M[recipe]) > 0 && (len(cmp.NotPresent) != 1 || len(cmp.Findings) != 1 || cmp.Findings[0].Check != "sbom.cves-not-in-image") {
		t.Errorf("not present %v, findings %v: want the recipe's CVEs", cmp.NotPresent, cmp.Findings)
	}
}
