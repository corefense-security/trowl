package sbom

import (
	"slices"

	"github.com/corefense-security/trowl/internal/openvex"
)

// ApplyYoctoVEX records a Yocto .vex.json's statuses on the CVEs of the matching SBOM recipes.
//
// The file has no SBOM IDs, so recipes are looked up by PN and PV in a map built from the SBOM.
// Only recipe components are keyed: a .vex.json entry is a recipe, and Yocto files CVEs under
// recipes, so a binary package that happens to share the name must not match.
//
// Like ApplyOpenVEX, it never adds a CVE. A status for a CVE the recipe doesn't have is counted
// as no_cve. The file comes from the same build, so adding it would be defensible, but on a real
// build every statement matched a CVE in the SBOM, and keeping one rule for all VEX is simpler.
// When two statements cover the same pair, the later one wins.
func (s *Sbom) ApplyYoctoVEX(doc *openvex.Doc) VEXCounts {
	if s.user == nil {
		s.user = map[pair]*UserVEX{}
	}
	recipes := map[[2]string][]*Package{} // PN, PV -> recipes
	for _, id := range s.PackageOrder {
		if p := s.Packages[id]; p.Role == "recipe" {
			k := [2]string{p.Name, p.Version}
			recipes[k] = append(recipes[k], p)
		}
	}
	n := VEXCounts{Statements: len(doc.Statements)}
	for _, r := range doc.Yocto {
		found := recipes[[2]string{r.Name, r.Version}]
		for _, st := range r.Statements {
			if len(found) == 0 {
				n.NoProduct++
				continue
			}
			cve, applied := st.Vulnerability.Name, false
			for _, p := range found {
				if !slices.Contains(s.Vulns.M[p.ID], cve) {
					continue
				}
				// openvex.json names the recipe by its SBOM PURL and CPE, which other tools can
				// resolve, not by the bare PN@PV.
				product, ok := productOf(p)
				if !ok {
					product = openvex.Product{ID: r.Name + "@" + r.Version}
				}
				s.user[pair{cve, p.ID}] = &UserVEX{Stmt: st, Product: product, Link: "recipe"}
				applied = true
			}
			if applied {
				n.Applied++
			} else {
				n.NoCVE++
			}
		}
	}
	return n
}
