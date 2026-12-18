package sbom

// One row per CVE the SBOM attaches to a component, for the dashboard's CVE page.
//
// The status comes from the SBOM's VEX, whatever tool wrote it. A CVE counts for the image as
// long as one of the components carrying it ships. This is judged per package, not per file.

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/corefense-security/trowl/internal/pyjson"
)

// Trowl uses the OpenVEX status names. "unknown" means the SBOM lists the CVE without a status.
var statusOfVex = map[string]string{"affected": "affected", "not_affected": "not_affected", "fixed": "fixed",
	"under_investigation": "under_investigation", "": "unknown"}

// Worst first. The row shows the worst status among the carriers that decide it.
// "review" is trowl's own status for a CVE in range whose files the kernel tree couldn't trace
// (see reviewed).
var statusOrder = []string{"affected", "review", "under_investigation", "unknown", "not_affected", "fixed"}

var shippedOfRecipe = map[string]string{"present": "yes", "modified": "yes", "partial": "yes", "build-only": "build",
	"absent": "no", "unknown": "unknown", NotChecked: "unknown"}

// MayShip reports whether a shipped value leaves a CVE in play. "unknown" can't be ruled out.
func MayShip(shipped string) bool { return shipped != "no" && shipped != "build" }

var vectors = map[string]string{"N": "network", "A": "adjacent", "L": "local", "P": "physical"}
var avRe = regexp.MustCompile(`\bAV:([NALP])\b`)

// Fixed CVEs are most of the list (≈20k on a full Linux image) and rarely opened. Their summaries
// are kept short so the self-contained dashboard stays small.
const fixedSummaryChars = 240

// source says where a carrier's status comes from, either the SBOM's own VEX or trowl's
// match of the component's version against the CVE data.
func source(sb *Sbom, cve, comp string) string {
	if sb.Matched(cve, comp) {
		return "version-match"
	}
	return "sbom"
}

func statusIndex(s string) int {
	for i, x := range statusOrder {
		if x == s {
			return i
		}
	}
	return len(statusOrder)
}

func or(m map[string]string, k, def string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return def
}

func trim(text string, n int) string {
	if utf8.RuneCountInString(text) <= n {
		return text
	}
	cut := string([]rune(text)[:n])
	if i := strings.LastIndex(cut, " "); i >= 0 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,.;:") + "…"
}

func severity(score float64, has bool) string {
	switch {
	case !has || score <= 0:
		return "none"
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	}
	return "low"
}

// pickCVSS takes the highest of v3 and v4. It uses v2 only when nothing newer exists.
func pickCVSS(vi *VulnInfo) *pyjson.Obj {
	var best *pyjson.Obj
	var bestScore float64
	for _, ver := range vi.CVSSOrder {
		if ver != "3" && ver != "4" {
			continue
		}
		c := vi.CVSS[ver]
		if best == nil || c.Score > bestScore {
			best = pyjson.O("score", c.Score, "vector", c.Vector, "severity", c.Severity, "version", ver)
			bestScore = c.Score
		}
	}
	if best == nil {
		if c, ok := vi.CVSS["2"]; ok {
			best = pyjson.O("score", c.Score, "vector", c.Vector, "severity", c.Severity, "version", "2")
		}
	}
	return best
}

type carrier struct {
	obj     *pyjson.Obj
	name    string
	shipped string
	status  string
	kernel  bool
}

// reviewed reports whether trowl's judgement makes a pair "Needs review". That is when the CVE
// is in range, trowl couldn't tell whether the kernel compiles its code (a file the tree lacks,
// or a gate that depends on more than the config), and the SBOM didn't itself say affected.
// Needs review replaces an SBOM clear, which trowl can't confirm, and a bare version match. An
// SBOM "affected" stays, as the safer status.
func reviewed(a *Assessment) bool {
	return a != nil && a.Status == "under_investigation" && a.Stated != "affected"
}

// assessmentObj is trowl's VEX judgement as the report carries it.
func assessmentObj(a *Assessment) *pyjson.Obj {
	files := make([]any, len(a.Evidence))
	for i, f := range a.Evidence {
		files[i] = f
	}
	return pyjson.O("status", a.Status, "justification", a.Justification, "detail", a.Detail, "reason", a.Short, "files", files,
		"sbom_status", or(statusOfVex, a.Stated, ""), "sbom_notes", a.StatedNotes, "defies_sbom", a.Defies)
}

// carrierStatus is the status of a CVE on one component, with the --vex statement and Trowl's
// kernel verdict behind it. A --vex statement decides unless --override lets Trowl's verdict
// replace it. Without a statement Trowl's verdict has already replaced the SBOM's where it could
// decide (see Assess).
func carrierStatus(sb *Sbom, cve, comp string) (string, *UserVEX, *Assessment) {
	a := sb.AssessmentOf(cve, comp)
	if u := sb.UserVEXOf(cve, comp); u != nil {
		if sb.Overridden(cve, comp) {
			return a.Status, u, a
		}
		return u.Stmt.Status, u, a
	}
	if reviewed(a) {
		return "review", nil, a
	}
	return or(statusOfVex, sb.Vex(cve, comp), "unknown"), nil, a
}

// userVEXObj is a --vex statement as the report carries it.
func userVEXObj(u *UserVEX, overridden bool) *pyjson.Obj {
	return pyjson.O("status", u.Stmt.Status, "justification", u.Stmt.Justification, "impact", u.Stmt.Impact,
		"action", u.Stmt.Action, "notes", u.Stmt.Notes, "product", firstKey(u.Product), "link", u.Link,
		"overridden", overridden)
}

func BuildCVEs(sb *Sbom, status *Status) []*pyjson.Obj {
	var order []string
	carriers := map[string][]*carrier{}
	for _, comp := range sb.Vulns.Keys {
		pkg, ok := sb.Packages[comp]
		if !ok {
			continue
		}
		recipeStatus := status.Of(comp)
		if recipeStatus == "" {
			recipeStatus = "unknown"
		}
		kernel := pkg.IsKernel()
		for _, cve := range sb.Vulns.M[comp] {
			shipped := or(shippedOfRecipe, recipeStatus, "unknown")
			st, user, a := carrierStatus(sb, cve, comp)
			src := source(sb, cve, comp)
			if user != nil {
				src = "vex"
			}
			fix := sb.FixOf(cve, comp)
			c := &carrier{name: pkg.Name, shipped: shipped, status: st, kernel: kernel,
				obj: pyjson.O("name", pkg.Name, "version", pkg.Version, "shipped", shipped, "status", st,
					"notes", sb.VexNotes(cve, comp), "kernel", kernel, "source", src,
					"name_only", sb.NameOnly(cve, comp) && !kernel, "sbom_unstated", sb.Unstated(cve, comp),
					"fixed_in", fix.Version, "fix_commit", fix.Commit, "backport", fix.Backport,
					"mainline", fix.Mainline, "mainline_commit", fix.MainlineCommit,
					"stable", fix.Stable, "stable_commit", fix.StableCommit)}
			if user != nil {
				c.obj.Set("vex", userVEXObj(user, sb.Overridden(cve, comp)))
			}
			if a != nil {
				ao := assessmentObj(a)
				ao.Set("defies_vex", user != nil && defiesUser(user.Stmt, a.Status))
				c.obj.Set("assessment", ao)
			}
			// Without an SBOM a component's files are where its version was read from (binary
			// fingerprints). An SBOM's own file lists only show presence, so they are left out.
			if sb.Inventory != "" && len(pkg.Files) > 0 {
				paths := make([]string, len(pkg.Files))
				for i, f := range pkg.Files {
					paths[i] = f.Name
				}
				c.obj.Set("found_in", paths)
			}
			if _, ok := carriers[cve]; !ok {
				order = append(order, cve)
			}
			carriers[cve] = append(carriers[cve], c)
		}
	}

	type row struct {
		obj    *pyjson.Obj
		status string
		score  float64
		id     string
	}
	var rows []row
	for _, cve := range order {
		cs := carriers[cve]
		sort.SliceStable(cs, func(i, j int) bool {
			a, b := cs[i].shipped != "yes", cs[j].shipped != "yes"
			if a != b {
				return !a
			}
			return cs[i].name < cs[j].name
		})
		var deciding []*carrier
		for _, c := range cs {
			if MayShip(c.shipped) {
				deciding = append(deciding, c)
			}
		}
		if len(deciding) == 0 {
			deciding = cs
		}
		rowStatus := deciding[0].status
		for _, c := range deciding[1:] {
			if statusIndex(c.status) < statusIndex(rowStatus) {
				rowStatus = c.status
			}
		}
		kinds := map[string]bool{}
		kernel := false
		for _, c := range cs {
			kinds[c.shipped] = true
			kernel = kernel || c.kernel
		}
		var rowShipped string
		for _, k := range []string{"yes", "unknown", "no", "build"} {
			if kinds[k] {
				rowShipped = k
				break
			}
		}
		vi := sb.VulnInfo[cve]
		var cvss *pyjson.Obj
		summary, published := "", ""
		if vi != nil {
			cvss = pickCVSS(vi)
			summary, published = vi.Description, vi.Published
		}
		score, hasScore := 0.0, false
		vector := ""
		var cvssOut any
		if cvss != nil {
			cvssOut = cvss
			score, hasScore = cvss.G("score").(float64), true
			if m := avRe.FindStringSubmatch(cvss.G("vector").(string)); m != nil {
				vector = vectors[m[1]]
			}
		}
		if rowStatus == "fixed" {
			summary = trim(summary, fixedSummaryChars)
		}
		list := make([]any, len(cs))
		for i, c := range cs {
			list[i] = c.obj
		}
		rows = append(rows, row{status: rowStatus, score: score, id: cve, obj: pyjson.O(
			"id", cve, "status", rowStatus, "shipped", rowShipped,
			"cvss", cvssOut, "severity", severity(score, hasScore),
			"vector", vector,
			"summary", summary, // the SBOM's own CVE description
			"published", published,
			"kernel", kernel,
			"rejected", sb.Rejected(cve), // a flag only: the status stays as the SBOM or VEX file set it
			"carriers", list, "kev", nil, "epss", nil, "links", nil)})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if statusIndex(a.status) != statusIndex(b.status) {
			return statusIndex(a.status) < statusIndex(b.status)
		}
		if a.score != b.score {
			return a.score > b.score
		}
		return a.id < b.id
	})
	out := make([]*pyjson.Obj, len(rows))
	for i, r := range rows {
		out[i] = r.obj
	}
	return out
}

func Summary(rows []*pyjson.Obj) *pyjson.Obj {
	var openShipped []*pyjson.Obj
	statusCount, sevCount := pyjson.NewCounter(), pyjson.NewCounter()
	notShipped, high, kev := 0, 0, 0
	for _, r := range rows {
		statusCount.Add(r.G("status").(string), 1)
		if r.G("status") == "affected" {
			if MayShip(r.G("shipped").(string)) {
				openShipped = append(openShipped, r)
			} else {
				notShipped++
			}
		}
	}
	var compOrder []string
	byComp := map[string]*pyjson.Counter{}
	for _, r := range openShipped {
		sev := r.G("severity").(string)
		sevCount.Add(sev, 1)
		if sev == "high" || sev == "critical" {
			high++
		}
		if k := r.G("kev"); k != nil {
			kev++
		}
		for _, c := range r.G("carriers").([]any) {
			co := c.(*pyjson.Obj)
			if MayShip(co.G("shipped").(string)) && co.G("status") == "affected" {
				name := co.G("name").(string)
				if _, ok := byComp[name]; !ok {
					byComp[name] = pyjson.NewCounter()
					compOrder = append(compOrder, name)
				}
				byComp[name].Add(sev, 1)
			}
		}
	}
	total := func(name string) int {
		t := 0
		for _, k := range byComp[name].Keys() {
			t += byComp[name].Get(k)
		}
		return t
	}
	sort.SliceStable(compOrder, func(i, j int) bool { return total(compOrder[i]) > total(compOrder[j]) })
	comps := []any{}
	for _, name := range compOrder {
		o := pyjson.O("name", name)
		for _, k := range byComp[name].Keys() {
			o.Set(k, byComp[name].Get(k))
		}
		comps = append(comps, o)
	}
	return pyjson.O(
		"status", statusCount,
		"affected_shipped", len(openShipped),
		"affected_not_shipped", notShipped,
		"high", high,
		"kev", kev,
		"severity", sevCount,
		"by_component", comps,
	)
}
