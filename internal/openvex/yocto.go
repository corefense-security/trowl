package openvex

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/corefense-security/trowl/internal/py"
)

// Yocto's vex.bbclass writes ${IMAGE_NAME}.vex.json in cve-check's JSON format: one entry per
// recipe in the image, with the CVE statuses from its patches and CVE_STATUS.
//
// Statuses map as spdx30_tasks.py maps them into Yocto's SPDX 3.0 VEX, so both files agree:
// Patched is fixed, Ignored is not_affected and Unpatched is affected. Unpatched also covers
// vulnerable-investigating, which would read better as under_investigation, but matching Yocto
// keeps the two files consistent.
//
// The file carries no SBOM IDs, so a recipe can only be found by PN and PV (sbom.ApplyYoctoVEX).

// YoctoRecipe is one entry of a Yocto .vex.json.
type YoctoRecipe struct {
	Name       string // PN
	Version    string // PV, without the epoch
	Statements []*Statement
}

type yoctoDoc struct {
	Version *string `json:"version"`
	Package []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Issue   []struct {
			ID          string `json:"id"`
			Status      string `json:"status"`
			Detail      string `json:"detail"`
			Description string `json:"description"`
		} `json:"issue"`
	} `json:"package"`
}

var yoctoStatus = map[string]string{"Patched": "fixed", "Unpatched": "affected", "Ignored": "not_affected"}

// The only details cve-check-map.conf gives a CVE_CHECK_VEX_JUSTIFICATION.
var yoctoJustification = map[string]string{
	"not-applicable-config":   "vulnerable_code_not_present",
	"not-applicable-platform": "vulnerable_code_not_present",
}

// vex.bbclass writes the version as EXTENDPE + PV, so netbase with PE 1 is "1_6.5". The SBOM
// has PV alone ("6.5"), so the epoch is dropped before the lookup.
var yoctoEpoch = regexp.MustCompile(`^[0-9]+_`)

// IsYocto reports whether raw has the top-level "version" and "package" keys of cve-check JSON.
func IsYocto(raw []byte) bool {
	var d struct {
		Version json.RawMessage   `json:"version"`
		Package []json.RawMessage `json:"package"`
	}
	return json.Unmarshal(raw, &d) == nil && d.Version != nil && d.Package != nil
}

// ReadYocto loads a Yocto .vex.json. Doc.Yocto groups the statements by recipe for linking;
// Doc.Statements lists them all, for the counts.
func ReadYocto(path string) (*Doc, error) {
	where := py.CleanPath(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var yd yoctoDoc
	if err := json.Unmarshal(raw, &yd); err != nil {
		return nil, fmt.Errorf("%s: not valid Yocto VEX JSON: %w", where, err)
	}
	if yd.Version == nil || yd.Package == nil {
		return nil, fmt.Errorf("%s: not a Yocto VEX file (no version and package list)", where)
	}
	doc := &Doc{Yocto: []*YoctoRecipe{}}
	for _, p := range yd.Package {
		if p.Name == "" {
			return nil, fmt.Errorf("%s: a package has no name", where)
		}
		r := &YoctoRecipe{Name: p.Name, Version: yoctoEpoch.ReplaceAllString(p.Version, "")}
		for _, is := range p.Issue {
			status, ok := yoctoStatus[is.Status]
			if !ok {
				return nil, fmt.Errorf("%s: %s %s has status %q, not Patched, Unpatched or Ignored", where, p.Name, is.ID, is.Status)
			}
			if !strings.HasPrefix(is.ID, "CVE-") {
				continue
			}
			st := &Statement{Vulnerability: Vulnerability{Name: is.ID}, Status: status, Notes: yoctoNotes(is.Detail, is.Description)}
			if status == "not_affected" {
				// OpenVEX requires a justification or an impact statement on not_affected.
				if st.Justification = yoctoJustification[is.Detail]; st.Justification == "" {
					st.Impact = st.Notes
				}
			}
			r.Statements = append(r.Statements, st)
			doc.Statements = append(doc.Statements, st)
		}
		doc.Yocto = append(doc.Yocto, r)
	}
	if len(doc.Statements) == 0 {
		return nil, fmt.Errorf("%s: has no CVE statuses", where)
	}
	return doc, nil
}

// yoctoNotes joins detail and description: "cpe-stable-backport: Fixed in 1.2".
func yoctoNotes(detail, description string) string {
	switch {
	case detail == "":
		return description
	case description == "":
		return detail
	}
	return detail + ": " + description
}
