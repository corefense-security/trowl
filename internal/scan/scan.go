// Package scan runs every check over an unpacked rootfs and assembles the report.
package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	cryptocheck "github.com/corefense-security/trowl/internal/checks/crypto"
	"github.com/corefense-security/trowl/internal/checks/elfcheck"
	"github.com/corefense-security/trowl/internal/checks/fstab"
	"github.com/corefense-security/trowl/internal/checks/kconfig"
	"github.com/corefense-security/trowl/internal/checks/secrets"
	"github.com/corefense-security/trowl/internal/feeds"
	"github.com/corefense-security/trowl/internal/inventory"
	"github.com/corefense-security/trowl/internal/llm"
	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/nvd"
	"github.com/corefense-security/trowl/internal/openvex"
	"github.com/corefense-security/trowl/internal/py"
	"github.com/corefense-security/trowl/internal/pyjson"
	"github.com/corefense-security/trowl/internal/sbom"
	"github.com/corefense-security/trowl/internal/status"
	"github.com/corefense-security/trowl/internal/unpack"
	"github.com/corefense-security/trowl/internal/vex"
)

type Options struct {
	SBOM         string
	VEX          string // an OpenVEX file, or a CycloneDX VEX kept apart from the SBOM
	Override     bool   // Trowl's kernel verdicts replace the VEX file's statements they contradict
	Network      bool
	CacheDir     string
	Links        string // open | all | none
	Model        string // "" disables the model
	KernelConfig string
	KernelTree   string // source tree of the image's kernel, for the VEX of kernel CVEs
	KernelPolicy string
	Started      time.Time // when the scan began, including unpacking (zero means when Run was called)
}

// The scan modes, as the report's "mode" names them.
const (
	ModeImage = "image" // an image, with or without an SBOM
	ModeSBOM  = "sbom"  // an SBOM (and VEX) without an image
)

type Result struct {
	Report     *pyjson.Obj
	Mode       string
	Findings   []model.Finding
	Files      int
	ELF        *pyjson.Counter // ELF files by kind: executable, library, module, object, other
	Format     string
	SbomCounts *pyjson.Obj  // nil without an SBOM
	OpenVEX    *openvex.Doc // nil when no CVEs were checked
}

// Run scans an unpacked image, with its SBOM when one is given.
func Run(u *unpack.Unpacked, image string, opt Options) (*Result, error) {
	if opt.Started.IsZero() {
		opt.Started = time.Now()
	}
	rootfs := u.Rootfs
	var findings []model.Finding
	binaries := []any{}
	elfKinds := pyjson.NewCounter() // every ELF file by kind, kernel modules included
	fileCount, secretCount := 0, 0
	keys := cryptocheck.NewCollector()

	st := status.Start("trowling binaries")
	unpack.IterFiles(rootfs, func(imagePath, real string) {
		fileCount++
		keys.Scan(imagePath, real)
		found := secrets.ScanFile(imagePath, real)
		secretCount += len(found)
		findings = append(findings, found...)
		props := elfcheck.Analyse(real)
		if props != nil {
			elfKinds.Add(props.G("kind").(string), 1)
		}
		// Kernel modules are only counted: the kernel section describes each one, signature and
		// all, and the hardening checks are for userland.
		if props != nil && props.G("kind") != "module" {
			b := pyjson.O("path", imagePath)
			for _, k := range props.Keys() {
				b.Set(k, props.G(k))
			}
			if p, ok := u.Perms[imagePath]; ok {
				b.Set("mode", p.Mode)
				b.Set("uid", p.UID)
				b.Set("gid", p.GID)
			}
			binaries = append(binaries, b)
			findings = append(findings, elfcheck.FindingsFor(imagePath, props)...)
		}
	})
	if fileCount == 0 {
		st.Fail("")
		return nil, fmt.Errorf("no files found in %s; the image may be corrupt", py.CleanPath(image))
	}
	walked := fmt.Sprintf("%d files, %s, %s", fileCount, ELFSummary(elfKinds), count(secretCount, "secret", "secrets"))
	if len(elfKinds.Keys()) == 0 {
		st.Fail(walked)
	} else {
		st.Ok(walked)
	}

	st = status.Start("checking mounts")
	fstabEntries, fstabFindings := fstab.Check(rootfs)
	findings = append(findings, fstabFindings...)
	if len(fstabFindings) > 0 && fstabFindings[0].Check == "fstab.missing" {
		st.Fail("no /etc/fstab")
	} else {
		st.Ok(fmt.Sprintf("%d in fstab", len(fstabEntries)))
	}

	st = status.Start("digging up kernel config")
	kernelSection, kernelFindings, err := kconfig.Check(rootfs, opt.KernelConfig, opt.KernelPolicy)
	if err != nil {
		st.Fail("")
		return nil, err
	}
	findings = append(findings, kernelFindings...)
	if source, _ := kernelSection.G("source").(*pyjson.Obj); source != nil {
		st.Ok(fmt.Sprint(source.G("path")))
	} else {
		st.Fail("not found")
	}

	cryptoSection, cryptoFindings := cryptoInventory(keys, findings, kernelSection)
	findings = append(findings, cryptoFindings...)

	userVEX, cdxVEX, err := readVEX(opt)
	if err != nil {
		return nil, err
	}

	var sbomSection, cves *pyjson.Obj
	var vexOut *openvex.Doc
	if opt.SBOM != "" {
		sb, err := loadSBOM(opt, cdxVEX)
		if err != nil {
			return nil, err
		}
		st = status.Start("matching SBOM to image")
		if err := checkKernelVersion(sb, kconfig.ModulesVersion(rootfs), "/lib/modules has"); err != nil {
			st.Fail("")
			return nil, err
		}
		cmp := sbom.Compare(sb, rootfs, u.OtherPartitions)
		modulePackages(rootfs, kernelSection, sb)
		findings = append(findings, cmp.Findings...)
		var statusN map[[2]string]int
		sbomSection, statusN = sbomReport(sb, cmp, opt.SBOM)
		// Counted the same way as the Overview. A package with no files can't be seen either way.
		n := func(s string) int { return statusN[[2]string{"package", s}] }
		shipped := n("present") + n("modified") + n("partial")
		inImage := fmt.Sprintf("%d of %d packages in image", shipped, shipped+n("absent"))
		if shipped+n("absent") == 0 {
			// CycloneDX SBOMs often list no files.
			st.Ok("the SBOM lists no files, so presence isn't checked")
		} else if shipped == 0 {
			st.Fail(inImage)
		} else {
			st.Ok(inImage)
		}
		cves, vexOut, err = cveSection(sb, cmp.Status, rootfs, opt, userVEX)
	} else if inv, presence := imageInventory(rootfs, kernelVersion(kernelSection)); inv != nil {
		cves, vexOut, err = cveSection(inv, presence, rootfs, opt, userVEX)
	} else if userVEX != nil {
		status.Warn("no components to check, so the VEX file isn't applied")
	}
	if err != nil {
		return nil, err
	}

	notes := u.Notes
	if notes == nil {
		notes = []string{}
	}
	return assemble(assembly{
		mode:     ModeImage,
		image:    pyjson.O("path", py.CleanPath(image), "format", u.SourceFormat, "files", fileCount, "notes", notes),
		format:   u.SourceFormat,
		files:    fileCount,
		findings: findings, binaries: binaries, elfKinds: elfKinds, fstab: fstabEntries, kernel: kernelSection,
		sbom: sbomSection, cves: cves, vexOut: vexOut, crypto: cryptoSection,
	}, opt), nil
}

// cryptoInventory finishes the crypto inventory. The kernel's module signers join the keys
// found in files, and each secrets.private-key finding is linked to its key's row.
func cryptoInventory(keys *cryptocheck.Collector, findings []model.Finding, kernel *pyjson.Obj) (*pyjson.Obj, []model.Finding) {
	st := status.Start("grading keys")
	for _, s := range kconfig.Signers(kernel) {
		keys.AddSigner(s)
	}
	for _, f := range findings {
		if f.Check != "secrets.private-key" || f.Evidence == nil {
			continue
		}
		id, _ := f.Evidence.G("key_id").(string)
		sha, _ := f.Evidence.G("sha256").(string)
		keys.LinkSecret(id, sha)
	}
	out, inv := keys.Finish()
	st.Ok(cryptocheck.Headline(inv))
	return inv, out
}

// RunSBOM analyses an SBOM, and its VEX when given, without an image. There is nothing to compare
// the SBOM with, so components count as possibly shipped unless the SBOM says they are only used
// at build time. CVEs are matched from the SBOM's CPEs as in an image scan. A kernel config given
// with --kernel-config is checked for hardening and, with --kernel-tree, gives kernel CVEs their VEX.
func RunSBOM(opt Options) (*Result, error) {
	if opt.Started.IsZero() {
		opt.Started = time.Now()
	}
	if opt.SBOM == "" {
		return nil, fmt.Errorf("a scan without an image needs --sbom")
	}
	var findings []model.Finding
	var kernelSection *pyjson.Obj
	if opt.KernelConfig != "" {
		st := status.Start("reading kernel config")
		var kernelFindings []model.Finding
		var err error
		kernelSection, kernelFindings, err = kconfig.Check("", opt.KernelConfig, opt.KernelPolicy)
		if err != nil {
			st.Fail("")
			return nil, err
		}
		if kernelSection.G("source") == nil {
			st.Fail("")
			return nil, fmt.Errorf("--kernel-config: %s is not a file", py.CleanPath(opt.KernelConfig))
		}
		// Modules are read from an image, so there are none to report.
		kernelSection.Set("modules", nil)
		findings = append(findings, kernelFindings...)
		st.Ok(py.CleanPath(opt.KernelConfig))
	}

	userVEX, cdxVEX, err := readVEX(opt)
	if err != nil {
		return nil, err
	}
	sb, err := loadSBOM(opt, cdxVEX)
	if err != nil {
		return nil, err
	}
	if kernelSection != nil {
		// A config for another kernel would judge the wrong build's options and CVEs.
		if err := checkKernelVersion(sb, kernelVersion(kernelSection), "--kernel-config is for"); err != nil {
			return nil, err
		}
	}
	cmp := sbom.Declared(sb)
	findings = append(findings, cmp.Findings...)
	sbomSection, _ := sbomReport(sb, cmp, opt.SBOM)
	cves, vexOut, err := cveSection(sb, cmp.Status, "", opt, userVEX)
	if err != nil {
		return nil, err
	}
	var kernel any
	if kernelSection != nil {
		kernel = kernelSection
	}
	return assemble(assembly{
		mode: ModeSBOM, format: "SBOM",
		findings: findings, binaries: []any{}, elfKinds: pyjson.NewCounter(), fstab: []any{}, kernel: kernel,
		sbom: sbomSection, cves: cves, vexOut: vexOut,
	}, opt), nil
}

// readVEX reads an OpenVEX file or a Yocto .vex.json up front, so a broken file fails before the
// slow part of the scan. It is applied once the CVEs are known. A CycloneDX VEX is returned as
// cdxVEX instead, because it can only be read together with its SBOM.
func readVEX(opt Options) (userVEX *openvex.Doc, cdxVEX string, err error) {
	if opt.VEX == "" {
		return nil, "", nil
	}
	raw, err := os.ReadFile(opt.VEX)
	if err != nil {
		return nil, "", err
	}
	read, kind := openvex.Read, "OpenVEX"
	switch {
	case openvex.Is(raw):
	case openvex.IsYocto(raw):
		read, kind = openvex.ReadYocto, "Yocto VEX"
	case !isCycloneDXVEX(raw):
		return nil, "", fmt.Errorf("%s: not a VEX format Trowl reads (OpenVEX, CycloneDX VEX or Yocto's .vex.json)", py.CleanPath(opt.VEX))
	case opt.SBOM == "":
		return nil, "", fmt.Errorf("%s: a CycloneDX VEX needs its CycloneDX SBOM in --sbom", py.CleanPath(opt.VEX))
	default:
		return nil, opt.VEX, nil
	}
	st := status.Start("reading VEX")
	if userVEX, err = read(opt.VEX); err != nil {
		st.Fail("")
		return nil, "", err
	}
	st.Ok(fmt.Sprintf("%s, %d statements", kind, len(userVEX.Statements)))
	return userVEX, "", nil
}

// isCycloneDXVEX reports whether raw looks like CycloneDX: a bomFormat or a vulnerabilities list.
func isCycloneDXVEX(raw []byte) bool {
	var d struct {
		BomFormat       string            `json:"bomFormat"`
		Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
	}
	return json.Unmarshal(raw, &d) == nil && (d.BomFormat == "CycloneDX" || d.Vulnerabilities != nil)
}

// loadSBOM reads the SBOM, and the CycloneDX VEX kept apart from it when cdxVEX names one.
func loadSBOM(opt Options, cdxVEX string) (*sbom.Sbom, error) {
	st := status.Start("reading SBOM")
	sb, err := sbom.Load(opt.SBOM)
	if err != nil {
		st.Fail("")
		return nil, err
	}
	if len(sb.PackageOrder) == 0 {
		st.Fail("")
		return nil, fmt.Errorf("%s lists no components", py.CleanPath(opt.SBOM))
	}
	format := sb.Format
	if sb.Documents > 0 {
		format += fmt.Sprintf(" (%d documents)", sb.Documents)
	}
	if sb.Producer != "" {
		format += " from " + sb.Producer
	}
	detail := fmt.Sprintf("%s, %d components", format, len(sb.PackageOrder))
	if sb.VEXSkipped > 0 {
		detail += fmt.Sprintf(", %d VEX refs skipped (unlisted component or another BOM)", sb.VEXSkipped)
	}
	st.Ok(detail)
	if cdxVEX != "" {
		st = status.Start("reading VEX")
		res, err := sbom.LoadVEX(sb, cdxVEX)
		if err != nil {
			st.Fail("")
			return nil, err
		}
		detail := fmt.Sprintf("%d statements, %d applied", res.Statements, res.Applied)
		if res.Skipped > 0 {
			detail += fmt.Sprintf(", %d skipped for another BOM or component", res.Skipped)
		}
		st.Ok(detail)
	}
	return sb, nil
}

// sbomReport builds the report's SBOM section. It also returns the number of components per
// role and status.
func sbomReport(sb *sbom.Sbom, cmp *sbom.Comparison, file string) (*pyjson.Obj, map[[2]string]int) {
	roles := pyjson.NewCounter()
	for _, pid := range sb.PackageOrder {
		roles.Add(sb.Packages[pid].Role, 1)
	}
	statusN := map[[2]string]int{}
	for _, pid := range cmp.Status.Keys {
		statusN[[2]string{sb.Packages[pid].Role, cmp.Status.Of(pid)}]++
	}
	keys := make([][2]string, 0, len(statusN))
	for k := range statusN {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	statusCounts := pyjson.New()
	for _, k := range keys {
		statusCounts.Set(k[0]+":"+k[1], statusN[k])
	}
	return pyjson.O(
		"file", py.CleanPath(file),
		"name", sb.Name,
		"format", sb.Format,
		"documents", sb.Documents,
		"producer", sb.Producer,
		"components", roles,
		"status_counts", statusCounts,
		"not_present", cmp.NotPresent,
		"graph", sbom.Graph(sb, cmp.Status),
	), statusN
}

// assembly is what a scan found, for assemble to put in the report.
type assembly struct {
	mode     string
	image    any // the image's path, format, file count and notes; nil without an image
	format   string
	files    int
	findings []model.Finding
	binaries []any           // ELF files other than kernel modules
	elfKinds *pyjson.Counter // every ELF file by kind
	fstab    any
	kernel   any // *pyjson.Obj, or nil
	sbom     *pyjson.Obj
	cves     *pyjson.Obj
	vexOut   *openvex.Doc
	crypto   *pyjson.Obj // the crypto inventory; nil without an image
}

// ELFSummary counts the ELF files the way the dashboard does: executables and libraries are the
// binaries the hardening checks cover, and kernel modules are counted apart. "94 binaries, 1 kernel module".
func ELFSummary(elf *pyjson.Counter) string {
	return fmt.Sprintf("%s, %s", count(elf.Get("executable")+elf.Get("library"), "binary", "binaries"),
		count(elf.Get("module"), "kernel module", "kernel modules"))
}

// count says "1 binary" or "3 binaries".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// assemble sorts the findings, builds the report and writes the Overview summary.
func assemble(a assembly, opt Options) *Result {
	findings := a.findings
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		return a.Path < b.Path
	})
	byCheck := pyjson.NewCounter()
	findingObjs := make([]any, len(findings))
	for i, f := range findings {
		byCheck.Add(f.Check, 1)
		findingObjs[i] = f.Obj()
	}
	var sbomOut, cvesOut, cryptoOut any
	if a.crypto != nil {
		cryptoOut = a.crypto
	}
	if a.sbom != nil {
		sbomOut = a.sbom
	}
	if a.cves != nil {
		cvesOut = a.cves
	}
	kernelObj, _ := a.kernel.(*pyjson.Obj)
	result := pyjson.O(
		"tool", pyjson.O("name", "trowl", "version", model.Version),
		"mode", a.mode,
		"image", a.image,
		"summary", pyjson.O(
			"by_check", byCheck,
			"elf", a.elfKinds,
			"scanned_at", opt.Started.UTC().Format(time.RFC3339),
			"duration_s", nil,
		),
		"findings", findingObjs,
		"binaries", a.binaries,
		"fstab", a.fstab,
		"kernel", a.kernel,
		"sbom", sbomOut,
		"cves", cvesOut,
		"crypto_inventory", cryptoOut,
		"overview", nil,
	)
	if opt.Model != "" && opt.CacheDir != "" {
		st := status.Start("writing overview")
		runner := llm.NewRunner(opt.Model, opt.CacheDir, opt.Network)
		defer runner.Close()
		facts := overviewFacts(findingObjs, a.binaries, kernelObj, a.sbom, a.cves, a.crypto, a.mode == ModeImage)
		if ov := llm.Overview(runner, facts); ov != nil {
			result.Set("overview", ov)
			st.Ok(llm.Models[opt.Model].Label)
		} else {
			st.Fail("no model output")
		}
	}
	result.G("summary").(*pyjson.Obj).Set("duration_s", py.Round2(time.Since(opt.Started).Seconds()))
	res := &Result{Report: result, Mode: a.mode, Findings: findings, Files: a.files, ELF: a.elfKinds,
		Format: a.format, OpenVEX: a.vexOut}
	if a.sbom != nil {
		res.SbomCounts = a.sbom.G("status_counts").(*pyjson.Obj)
	}
	return res
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case string:
		return x != ""
	}
	return true
}

// overviewFacts are the facts the model interprets for the Overview summary. Every number is
// computed here, and the model only explains them. Keys are numbered in the order to cover them.
// Without an image (image false) there are no filesystems, binaries or package presence to cover.
func overviewFacts(findings []any, binaries []any, kernel, sb, cv, inv *pyjson.Obj, image bool) *pyjson.Obj {
	facts := pyjson.New()
	sv := pyjson.New()
	if sb != nil && !image {
		packages := 0
		if c, ok := sb.G("components").(*pyjson.Counter); ok {
			packages = c.Get("package")
		}
		sv.Set("Packages in the SBOM", packages)
		sv.Set("Package presence", "Not checked: the scan had the SBOM without an image, so any package may ship")
	} else if sb != nil {
		sc := sb.G("status_counts").(*pyjson.Obj)
		n := func(k string) int {
			v, _ := sc.G(k).(int)
			return v
		}
		shipped := n("package:present") + n("package:modified") + n("package:partial")
		sv.Set("Packages in the SBOM", shipped+n("package:absent"))
		sv.Set("Packages shipped", shipped)
		sv.Set("SBOM packages not installed", n("package:absent"))
		sv.Set("Packages changed after build", n("package:modified"))
		sv.Set("Packages with files missing", n("package:partial"))
	}
	if cv != nil {
		cveFacts(sv, cv, sb != nil)
	}
	if sv.Len() > 0 {
		facts.Set("1. SBOM and vulnerabilities", sv)
	}
	if kernel != nil && kernel.G("source") != nil {
		exposed, weak := pyjson.New(), pyjson.New()
		for _, e := range kernel.G("entries").([]any) {
			eo := e.(*pyjson.Obj)
			if s := eo.G("status"); s != "fail" && s != "missing" {
				continue
			}
			option := eo.G("option").(string)
			fact := pyjson.O("Why", eo.G("why"), "Fix", kernelFix(option, eo.G("expect")))
			if eo.G("bucket") == "attack_surface" {
				exposed.Set(option, fact)
			} else if eo.G("bucket") == "harden" {
				weak.Set(option, fact)
			}
		}
		facts.Set("2. Kernel", pyjson.O(
			"Kernel", strings.TrimSpace(fmt.Sprintf("Linux %s %s", kernel.G("version"), kernel.G("arch"))),
			"Attack-surface options enabled that should be off", exposed,
			"Hardening options missing that should be on", weak,
		))
	}
	if !image {
		return facts
	}
	mountIssues := []string{}
	var secretPaths []string
	for _, f := range findings {
		fo := f.(*pyjson.Obj)
		check := fo.G("check").(string)
		if strings.HasPrefix(check, "secrets.") {
			secretPaths = append(secretPaths, fo.G("path").(string))
		}
		if check == "fstab.mount-options" {
			mountIssues = append(mountIssues, fo.G("title").(string))
		}
	}
	facts.Set("3. Filesystems", pyjson.O("Insecure mounts (missing a secure flag)", len(mountIssues), "Those mounts", mountIssues,
		"Secrets found per directory", secretDirs(secretPaths, maxSecretDirs)))
	facts.Set("4. Hardening", hardeningFacts(binaries))
	if inv != nil {
		facts.Set("5. Crypto", cryptoFacts(inv))
	}
	return facts
}

// cryptoFacts sums up the key inventory. Strength only: exposed private keys are already under
// the secrets facts, and are just counted here.
func cryptoFacts(inv *pyjson.Obj) *pyjson.Obj {
	weak := []any{}
	for _, r := range inv.G("keys").([]any) {
		row := r.(*pyjson.Obj)
		if row.G("grade") != cryptocheck.Broken || row.G("trust_store") == true || row.G("known_test_key") != nil {
			continue
		}
		where := ""
		if row.G("kind") == cryptocheck.KindModuleSigner {
			where = fmt.Sprintf(" signing %d kernel modules", row.G("modules"))
		} else if paths := row.G("paths").([]any); len(paths) > 0 {
			where = " at " + paths[0].(string)
		}
		if row.G("test_material") == true {
			where += " (test material)"
		}
		weak = append(weak, row.G("label").(string)+where)
	}
	summary := inv.G("summary").(*pyjson.Obj)
	return pyjson.O(
		"Keys and certificates", cryptocheck.Headline(inv),
		"Weak keys present in image", weak[:min(10, len(weak))],
		"Keys only in test directories", summary.G("test_material"),
		"Note", "Flagged means not on the CNSA 1.0/2.0 list per NSA advisory of 2026-12-02, not that the key is weak today.",
	)
}

// kernelFix is the setting that clears a failing option, such as CONFIG_PROC_KCORE=n.
func kernelFix(option string, expect any) string {
	if o, ok := expect.(*pyjson.Obj); ok {
		if m := o.G("min"); m != nil {
			return fmt.Sprintf("CONFIG_%s=%v", option, m)
		}
		return fmt.Sprintf("CONFIG_%s: %s", option, pyjson.Compact(o))
	}
	return fmt.Sprintf("CONFIG_%s=%v", option, expect)
}

// hardeningFacts counts the executables and libraries missing each flag. A stripped static
// binary has no symbols to judge its canary or FORTIFY by, so it isn't counted for those.
func hardeningFacts(binaries []any) *pyjson.Obj {
	missing := pyjson.NewCounter()
	for _, k := range []string{"PIE", "NX", "RELRO", "partial RELRO", "stack canary", "FORTIFY"} {
		missing.Add(k, 0)
	}
	checked, cfChecked := 0, 0
	for _, b := range binaries {
		bo := b.(*pyjson.Obj)
		kind := bo.G("kind")
		if kind != "executable" && kind != "library" {
			continue
		}
		checked++
		if kind == "executable" && bo.G("pie") == false {
			missing.Add("PIE", 1)
		}
		if !truthy(bo.G("nx")) {
			missing.Add("NX", 1)
		}
		switch bo.G("relro") {
		case "none":
			missing.Add("RELRO", 1)
		case "partial":
			missing.Add("partial RELRO", 1)
		}
		if !truthy(bo.G("no_symbols")) {
			if !truthy(bo.G("canary")) {
				missing.Add("stack canary", 1)
			}
			if f, _ := bo.G("fortify").(*pyjson.Obj); f == nil || !truthy(f.G("fortified")) {
				missing.Add("FORTIFY", 1)
			}
		}
		// Only x86 and arm64 ELF notes record these. Other architectures have no cf_protection.
		if cf, _ := bo.G("cf_protection").(*pyjson.Obj); cf != nil {
			cfChecked++
			if !truthy(cf.G("ibt")) && !truthy(cf.G("bti")) {
				missing.Add("CFI", 1)
			}
			if !truthy(cf.G("shstk")) && !truthy(cf.G("pac")) {
				missing.Add("shadow stack or PAC", 1)
			}
		}
	}
	out := pyjson.O(
		"Executables and libraries checked", checked,
		"Note", "A binary can miss several flags, so these numbers overlap and must not be added.",
		"Executables without PIE", missing.Get("PIE"),
		"Without NX", missing.Get("NX"),
		"Without RELRO", missing.Get("RELRO"),
		"With only partial RELRO", missing.Get("partial RELRO"),
		"Without a stack canary", missing.Get("stack canary"),
		"Without FORTIFY", missing.Get("FORTIFY"),
	)
	if cfChecked > 0 {
		out.Set("Without CFI", missing.Get("CFI"))
		out.Set("Without a shadow stack or PAC", missing.Get("shadow stack or PAC"))
	}
	return out
}

// topCVE names the highest-CVSS affected CVE on a shipped package, with its component. With
// userland set it leaves out kernel CVEs. Equal scores go to the lowest id, so the fact is the
// same every run.
func topCVE(rows []any, userland bool) string {
	var best *pyjson.Obj
	top := -1.0
	for _, x := range rows {
		row := x.(*pyjson.Obj)
		cvss, _ := row.G("cvss").(*pyjson.Obj)
		if cvss == nil || !openShipped(row) || (userland && truthy(row.G("kernel"))) {
			continue
		}
		score, _ := cvss.G("score").(float64)
		if score > top || (score == top && row.G("id").(string) < best.G("id").(string)) {
			best, top = row, score
		}
	}
	if best == nil {
		return "none"
	}
	return fmt.Sprintf("%s (CVSS %.1f, %s)", best.G("id"), top, openCarrier(best))
}

func openShipped(row *pyjson.Obj) bool {
	return row.G("status") == "affected" && sbom.MayShip(row.G("shipped").(string))
}

// openCarrier is the first shipped package the CVE affects.
func openCarrier(row *pyjson.Obj) string {
	for _, c := range row.G("carriers").([]any) {
		if co := c.(*pyjson.Obj); sbom.MayShip(co.G("shipped").(string)) && co.G("status") == "affected" {
			return co.G("name").(string)
		}
	}
	return ""
}

// hasBackport reports whether a carrier has the fix in its own stable series.
func hasBackport(row *pyjson.Obj) bool {
	for _, c := range row.G("carriers").([]any) {
		if truthy(c.(*pyjson.Obj).G("backport")) {
			return true
		}
	}
	return false
}

// topEPSS picks the affected CVE on a shipped package with the highest EPSS score.
func topEPSS(rows []any) string {
	var best *pyjson.Obj
	top := -1.0
	for _, x := range rows {
		row := x.(*pyjson.Obj)
		epss, _ := row.G("epss").(*pyjson.Obj)
		if epss == nil || !openShipped(row) {
			continue
		}
		score, _ := epss.G("score").(float64)
		if score > top || (score == top && row.G("id").(string) < best.G("id").(string)) {
			best, top = row, score
		}
	}
	if best == nil {
		return "none"
	}
	return fmt.Sprintf("%s (EPSS %.2f, %s)", best.G("id"), top, openCarrier(best))
}

// topPackages lists the packages with the most critical and then high affected CVEs.
func topPackages(components []any, limit int) []any {
	count := func(o *pyjson.Obj, k string) int {
		v, _ := o.G(k).(int)
		return v
	}
	ranked := []*pyjson.Obj{}
	for _, c := range components {
		if o := c.(*pyjson.Obj); count(o, "critical")+count(o, "high") > 0 {
			ranked = append(ranked, o)
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if count(a, "critical") != count(b, "critical") {
			return count(a, "critical") > count(b, "critical")
		}
		return count(a, "high") > count(b, "high")
	})
	out := []any{}
	for _, o := range ranked[:min(limit, len(ranked))] {
		out = append(out, fmt.Sprintf("%s: %d critical, %d high", o.G("name"), count(o, "critical"), count(o, "high")))
	}
	return out
}

// cveFacts adds the CVE facts for triage. Only affected CVEs on shipped packages count.
func cveFacts(sv, cv *pyjson.Obj, hasSBOM bool) {
	sources := cv.G("sources").(*pyjson.Obj)
	summary := cv.G("summary").(*pyjson.Obj)
	rows := cv.G("rows").([]any)
	if !hasSBOM {
		from := "came from the image's package database"
		switch s, _ := sources.G("inventory").(string); s {
		case "":
		case "kernel only":
			from = "unknown: the image has no package database, so only the kernel was checked"
		case inventory.FromBinaries:
			from = "were read from the image's binaries (it has no package database)"
		default:
			from = "came from the image's " + s + " database"
		}
		sv.Set("SBOM", "Not supplied; package versions "+from)
	}
	found := "Matched by package version; not confirmed as exploitable on this image"
	if !hasSBOM {
		found += ". Backported fixes can't be seen without an SBOM, so some may already be fixed"
	}
	sv.Set("How CVEs were found", found)
	if unmapped, _ := cv.G("unmapped").([]any); len(unmapped) > 0 {
		sv.Set("Packages not checked for CVEs (no CVE product mapping)", len(unmapped))
	}
	severity, _ := summary.G("severity").(*pyjson.Obj)
	bySeverity := pyjson.New()
	for _, k := range []string{"critical", "high", "medium", "low"} {
		if severity != nil && severity.G(k) != nil {
			bySeverity.Set(k, severity.G(k))
		}
	}
	if severity != nil && severity.G("none") != nil {
		bySeverity.Set("no CVSS score yet", severity.G("none"))
	}
	sv.Set("Affected CVEs by severity", bySeverity)
	kernelHigh, userHigh, networkHigh := 0, 0, 0
	kernelTotal, kernelBackport := 0, 0
	kernelNames := map[string]bool{}
	kevRows := []any{}
	for _, x := range rows {
		row := x.(*pyjson.Obj)
		if !openShipped(row) {
			continue
		}
		if truthy(row.G("kernel")) {
			kernelNames[openCarrier(row)] = true
			kernelTotal++
			if hasBackport(row) {
				kernelBackport++
			}
		}
		if row.G("kev") != nil {
			kevRows = append(kevRows, fmt.Sprintf("%s (%s)", row.G("id"), openCarrier(row)))
		}
		if sev := row.G("severity"); sev != "critical" && sev != "high" {
			continue
		}
		if truthy(row.G("kernel")) {
			kernelHigh++
		} else {
			userHigh++
		}
		if row.G("vector") == "network" {
			networkHigh++
		}
	}
	if kernelTotal > 0 {
		sv.Set("Affected kernel CVEs", kernelTotal)
		sv.Set("Affected kernel CVEs with a backport for this kernel's stable series", kernelBackport)
	}
	sv.Set("Critical or high affected CVEs in the kernel", kernelHigh)
	sv.Set("Critical or high affected CVEs in userland", userHigh)
	sv.Set("Critical or high affected CVEs with a network attack vector", networkHigh)
	if components, _ := summary.G("by_component").([]any); len(components) > 0 {
		sv.Set("Packages with the most critical and high affected CVEs", topPackages(components, 5))
		userland := []any{}
		for _, c := range components {
			if !kernelNames[c.(*pyjson.Obj).G("name").(string)] {
				userland = append(userland, c)
			}
		}
		if top := topPackages(userland, 1); len(top) > 0 {
			sv.Set("Userland package most affected", top[0])
		}
	}
	if sources.G("kev") == nil {
		sv.Set("Affected CVEs in the CISA Known Exploited Vulnerabilities list", "not checked")
	} else if len(kevRows) == 0 {
		sv.Set("Affected CVEs in the CISA Known Exploited Vulnerabilities list", "none")
	} else {
		sv.Set("Affected CVEs in the CISA Known Exploited Vulnerabilities list", kevRows[:min(10, len(kevRows))])
	}
	sv.Set("Highest-CVSS affected CVE", topCVE(rows, false))
	sv.Set("Highest-CVSS affected userland CVE", topCVE(rows, true))
	if sources.G("epss") != nil {
		sv.Set("Highest-EPSS affected CVE", topEPSS(rows))
	}
	if n, _ := summary.G("affected_not_shipped").(int); n > 0 {
		sv.Set("Affected CVEs on packages that don't ship", n)
	}
	if d := disagreementFacts(rows); d != nil {
		sv.Set("Kernel CVEs where Trowl's VEX check of the kernel tree disagrees with the SBOM", d)
	}
}

// disagreementFacts counts the kernel CVEs whose status from the kernel tree check differs from
// the SBOM's, by which way they moved. It is nil when no kernel tree was checked or none differ.
func disagreementFacts(rows []any) *pyjson.Obj {
	cleared, affected, review := 0, 0, 0
	for _, x := range rows {
		row := x.(*pyjson.Obj)
		carriers, _ := row.G("carriers").([]any)
		for _, c := range carriers {
			co := c.(*pyjson.Obj)
			a, _ := co.G("assessment").(*pyjson.Obj)
			if !truthy(co.G("kernel")) || a == nil {
				continue
			}
			if truthy(a.G("defies_sbom")) {
				switch a.G("status") {
				case "not_affected":
					cleared++
				case "affected":
					affected++
				default:
					review++
				}
			}
			break
		}
	}
	if cleared+affected+review == 0 {
		return nil
	}
	return pyjson.O("Total", cleared+affected+review,
		"SBOM says affected, but the vulnerable code is not compiled or its module is not shipped (not affected)", cleared,
		"SBOM says not affected or fixed, but the vulnerable code is compiled into this kernel (affected)", affected,
		"SBOM status that the kernel tree check could not confirm (needs review)", review)
}

const maxSecretDirs = 40

// secretDirs counts the secrets per directory, so the model can tell test fixtures from real
// material by path. Past limit it keeps the shallowest directories. Real config sits near the
// root, and deep test trees must not push it out.
func secretDirs(paths []string, limit int) *pyjson.Obj {
	counts := map[string]int{}
	for _, p := range paths {
		counts[path.Dir(p)]++
	}
	dirs := make([]string, 0, len(counts))
	for d := range counts {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool {
		di, dj := strings.Count(dirs[i], "/"), strings.Count(dirs[j], "/")
		if di != dj {
			return di < dj
		}
		return dirs[i] < dirs[j]
	})
	out := pyjson.New()
	for i, d := range dirs {
		if i == limit {
			out.Set("Other directories", len(dirs)-limit)
			break
		}
		out.Set(d, counts[d])
	}
	return out
}

var kernelRelease = regexp.MustCompile(`^\d+(\.\d+)*`)

// checkKernelVersion stops the scan when the SBOM's kernel isn't the given one, found in the
// image's /lib/modules or a kernel config's header, which where names. The SBOM then describes a
// different build, and every CVE from it would be for the wrong kernel.
func checkKernelVersion(sb *sbom.Sbom, modules, where string) error {
	if modules == "" {
		return nil
	}
	versions := map[string]bool{}
	for _, id := range sb.PackageOrder {
		for _, c := range sb.Packages[id].Cpes {
			if f := strings.Split(c, ":"); len(f) > 5 && f[4] == "linux_kernel" {
				// Compare release numbers only, since a CPE may carry a suffix such as 6.6.0+git.
				if v := kernelRelease.FindString(f[5]); v != "" {
					versions[v] = true
				}
			}
		}
	}
	if len(versions) == 0 || versions[modules] {
		return nil
	}
	listed := make([]string, 0, len(versions))
	for v := range versions {
		listed = append(listed, v)
	}
	sort.Strings(listed)
	return fmt.Errorf("kernel version mismatch: the SBOM lists %s but %s %s", strings.Join(listed, ", "), where, modules)
}

// kernelVersion is the version the kernel check found, from the kernel config's header or else
// from /lib/modules.
func kernelVersion(kernel *pyjson.Obj) string {
	v, _ := kernel.G("version").(string)
	return v
}

// imageInventory builds the component list for CVE matching without an SBOM. The kernel is added
// at the version given. The rest come from the image's package database, or from version strings
// in its binaries when it has none. It returns nil when it finds nothing.
func imageInventory(rootfs, kernel string) (*sbom.Sbom, *sbom.Status) {
	st := status.Start("reading package database")
	var comps []sbom.Package
	addKernel := func(v string) {
		comps = append(comps, sbom.Package{Name: "linux", Version: v,
			Cpes: []string{"cpe:2.3:o:linux:linux_kernel:" + v + ":*:*:*:*:*:*:*"}})
	}
	if kernel != "" {
		addKernel(kernel)
	}
	found, source := inventory.Read(rootfs)
	for _, c := range found {
		if !strings.HasPrefix(c.Name, "linux-yocto") && c.Name != "linux" && c.Name != "kernel" {
			comps = append(comps, sbom.Package{Name: c.Name, Version: c.Version})
			continue
		}
		// The package's version is the last resort, for an image with no config or modules.
		if v := kernelRelease.FindString(c.Version); kernel == "" && v != "" {
			kernel = v
			addKernel(v)
		}
	}
	// With no package database, recognise packages from version strings in the binaries
	// (internal/inventory/fingerprints).
	var recognised []inventory.Found
	if source == "" {
		var err error
		if recognised, err = inventory.Fingerprint(rootfs); err != nil {
			status.Warn("reading versions from binaries: %v", err)
		}
		for _, f := range recognised {
			files := make([]sbom.File, len(f.Files))
			for i, p := range f.Files {
				files[i] = sbom.File{Name: p}
			}
			comps = append(comps, sbom.Package{Name: f.Name, Version: f.Version, Cpes: f.CPEs, Files: files})
		}
		if len(recognised) > 0 {
			source = inventory.FromBinaries
		}
	}
	if len(comps) == 0 {
		st.Fail("not found, and no kernel modules; CVEs not checked")
		return nil, nil
	}
	switch source {
	case "":
		st.Fail("not found; only the kernel is checked for CVEs")
		source = "kernel only"
	case inventory.FromBinaries:
		st.Ok(fmt.Sprintf("not found; %d packages recognised from their binaries", len(recognised)))
	default:
		st.Ok(fmt.Sprintf("%s, %d packages", source, len(found)))
	}
	return sbom.FromInventory(source, comps)
}

// cveSection builds the report's CVE section and the OpenVEX document Trowl writes beside it.
func cveSection(sb *sbom.Sbom, presence *sbom.Status, rootfs string, opt Options, userVEX *openvex.Doc) (*pyjson.Obj, *openvex.Doc, error) {
	matched, known, inFeed, feed := versionMatch(sb, opt)
	kernelVex, err := assessKernel(sb, feed, rootfs, opt)
	if err != nil {
		return nil, nil, err
	}
	// The VEX file goes last, so its statements win over the SBOM and Trowl's own verdicts.
	var vexIn any
	if userVEX != nil {
		st := status.Start("applying VEX")
		var n sbom.VEXCounts
		if userVEX.Yocto != nil {
			n = sb.ApplyYoctoVEX(userVEX)
		} else {
			n = sb.ApplyOpenVEX(userVEX)
		}
		if n.NoProduct == n.Statements {
			st.Fail("")
			if userVEX.Yocto != nil {
				return nil, nil, fmt.Errorf("%s: none of its recipes (PN and PV) is in the SBOM; it needs the Yocto SBOM of the same build", py.CleanPath(opt.VEX))
			}
			return nil, nil, fmt.Errorf("%s: none of its %d statements name a component in this image", py.CleanPath(opt.VEX), n.Statements)
		}
		detail := fmt.Sprintf("%d of %d statements applied", n.Applied, n.Statements)
		if n.NoCVE > 0 {
			detail += fmt.Sprintf(", %d for CVEs Trowl didn't find", n.NoCVE)
		}
		if n.NoProduct > 0 {
			detail += fmt.Sprintf(", %d for components not in the image", n.NoProduct)
		}
		st.Ok(detail)
		vexIn = pyjson.O("file", py.CleanPath(opt.VEX), "statements", n.Statements, "applied", n.Applied,
			"no_cve", n.NoCVE, "no_product", n.NoProduct)
	}
	if opt.Override {
		sb.Override = true
		if kernelVex == nil {
			status.Warn("--override has nothing to do without the kernel check: pass --kernel-tree")
		} else {
			status.Start("overriding VEX").Ok(fmt.Sprintf("%d kernel CVE statuses from Trowl's check", sb.CountOverridden()))
		}
	}
	rows := sbom.BuildCVEs(sb, presence)
	stmts, unnamed := sbom.ExportVEX(sb, presence)
	vexOut := openvex.New(stmts, opt.Started, model.Version)
	sources := pyjson.O("kev", nil, "epss", nil, "links", "none", "version_match", matched, "kernel_vex", kernelVex,
		"vex", vexIn, "openvex", pyjson.O("statements", len(stmts), "unnamed", unnamed))
	if opt.CacheDir != "" {
		st := status.Start("loading KEV")
		kev, kevMeta := feeds.KEV(opt.CacheDir, opt.Network)
		if kevMeta != nil {
			st.Ok(fmt.Sprintf("%d entries", len(kev)))
		} else if !opt.Network {
			st.Fail("cache unavailable")
		} else {
			st.Fail("unavailable")
		}
		wanted := map[string]bool{}
		for _, r := range rows {
			wanted[r.G("id").(string)] = true
		}
		st = status.Start("loading EPSS")
		scores, epssMeta := feeds.EPSS(opt.CacheDir, wanted, opt.Network)
		if epssMeta != nil {
			st.Ok(fmt.Sprintf("%d of %d CVEs scored", len(scores), len(wanted)))
		} else if !opt.Network {
			st.Fail("cache unavailable")
		} else {
			st.Fail("unavailable")
		}
		sources.Set("kev", nilIfNone(kevMeta))
		sources.Set("epss", nilIfNone(epssMeta))
		for _, r := range rows {
			id := r.G("id").(string)
			r.Set("kev", nilIfNone(kev[id]))
			r.Set("epss", nilIfNone(scores[id]))
		}
		missingLinks := 0
		if opt.Links != "none" {
			var scope []string
			kernel := map[string]bool{}
			for _, r := range rows {
				id := r.G("id").(string)
				if opt.Links == "all" || r.G("status") != "fixed" {
					scope = append(scope, id)
				}
				if r.G("kernel") == true {
					kernel[id] = true
				}
			}
			found := feeds.CheckLinks(opt.CacheDir, scope, kernel, inFeed, opt.Network)
			for _, id := range scope {
				if _, ok := found[id]; !ok {
					missingLinks++
				}
			}
			for _, r := range rows {
				if l, ok := found[r.G("id").(string)]; ok {
					r.Set("links", l)
				} else {
					r.Set("links", nil)
				}
			}
			sources.Set("links", opt.Links)
			if !opt.Network {
				sources.Set("links_missing", missingLinks)
			}
		}
		if !opt.Network {
			sources.Set("offline", true)
			status.Warn("%s", offlineNote(kevMeta, epssMeta, missingLinks))
		}
	}
	rowsOut := make([]any, len(rows))
	for i, r := range rows {
		rowsOut[i] = r
	}
	out := pyjson.O("summary", sbom.Summary(rows), "sources", sources, "rows", rowsOut)
	if sb.Inventory != "" {
		sources.Set("inventory", sb.Inventory)
		// A component NVD has no product for can't be checked, because its CVEs (if any) are filed
		// under another name. This is only known once the feed has been read.
		unmapped := []any{}
		for _, id := range sb.PackageOrder {
			p := sb.Packages[id]
			// The CPE's product, when the component has one (a fingerprint's), else its name.
			product := strings.ToLower(p.Name)
			if len(p.Cpes) > 0 {
				if f := strings.Split(p.Cpes[0], ":"); len(f) > 4 {
					product = strings.ToLower(f[4])
				}
			}
			if known != nil && !known[product] && p.Name != "linux" {
				unmapped = append(unmapped, pyjson.O("name", p.Name, "version", p.Version))
			}
		}
		out.Set("unmapped", unmapped)
	}
	return out, vexOut, nil
}

// assessKernel sets the VEX status of the kernel's CVEs from the config gates of the files their
// CNA records name. That needs both the kernel's source tree and its config, which comes from the
// image or else --kernel-config (only --kernel-config without an image, when rootfs is ""). When
// either is missing it warns, and the kernel's CVEs stay version matches. It returns what was read
// and what it decided, for the report's sources, or nil when nothing ran. A tree that can't be
// used stops the scan. Otherwise the user asked for a check that didn't run, and the report would
// look as if it had.
func assessKernel(sb *sbom.Sbom, feed *nvd.Result, rootfs string, opt Options) (any, error) {
	if len(sb.KernelComponents()) == 0 {
		return nil, nil
	}
	text, source := kconfig.FindConfig(rootfs, opt.KernelConfig)
	if msg := kernelVEXMissing(opt.KernelTree != "", source != nil, rootfs != ""); msg != "" {
		status.Warn("%s", msg)
		return nil, nil
	}
	if feed == nil {
		status.Warn("no CVE data, so --kernel-tree has no CVE records to check")
		return nil, nil
	}
	st := status.Start("checking kernel config gates")
	ev, err := vex.NewKernel(opt.KernelTree, []byte(text))
	if err != nil {
		st.Fail("")
		return nil, err
	}
	for _, comp := range sb.KernelComponents() {
		// The tree's release must be the kernel's. The gates of another release can clear CVEs
		// this one has.
		if v := kernelRelease.FindString(sb.Packages[comp].Version); v != "" && v != ev.Version() {
			st.Fail("")
			return nil, fmt.Errorf("kernel version mismatch: the tree is %s but the image's kernel is %s", ev.Version(), v)
		}
	}
	// Code the config compiles only into modules is in the image only if the module is.
	modules := vex.ReadModules(rootfs, ev.Version())
	switch {
	case rootfs == "":
		status.Warn("no image to read kernel modules from: code compiled only into modules counts as shipped")
	case modules == nil:
		status.Warn(fmt.Sprintf("no single /lib/modules/%s* in the image: code compiled only into modules counts as shipped", ev.Version()))
	}
	ev.SetModules(modules)
	inRange := map[[2]string]bool{}
	for _, m := range feed.Matches {
		inRange[[2]string{m.Comp, m.CVE}] = true
	}
	n := vex.Apply(sb, ev, feed.ProgramFiles, inRange)
	var modulesDir any
	if modules != nil {
		modulesDir = modules.Dir
	}
	st.Ok(fmt.Sprintf("%d not affected, %d affected, %d undecided, %d without files", n.NotAffected, n.Affected, n.Undecided, n.NoFiles))
	return pyjson.O("tree", py.CleanPath(opt.KernelTree), "version", ev.Version(), "build", ev.Build(), "config", source,
		"modules", modulesDir,
		"sbom_assessed", sb.AssessesKernel(), "not_affected", n.NotAffected, "affected", n.Affected, "undecided", n.Undecided,
		"no_files", n.NoFiles, "defies_sbom", n.Defies), nil
}

// kernelVEXMissing says why kernel CVEs get no VEX from Trowl, which needs both the kernel tree
// and its config, or "" when both are there. image says whether the config could come from an image.
func kernelVEXMissing(tree, config, image bool) string {
	switch {
	case tree && config:
		return ""
	case tree && image:
		return "no kernel VEX: --kernel-tree needs the kernel's config, and the image has none: pass --kernel-config"
	case tree:
		return "no kernel VEX: --kernel-tree needs --kernel-config, the config of the kernel the SBOM lists"
	case config:
		return "no kernel VEX: pass --kernel-tree, the kernel's source tree, to check kernel CVEs against the config"
	case image:
		return "kernel CVEs stay version matches: pass --kernel-tree (and --kernel-config when the image has no config) for a VEX analysis"
	}
	return "kernel CVEs stay version matches: pass --kernel-config and --kernel-tree for a VEX analysis"
}

// offlineNote identifies cached feed dates and missing advisory links.
func offlineNote(kev, epss *pyjson.Obj, missingLinks int) string {
	parts := []string{"KEV cache unavailable", "EPSS cache unavailable"}
	for i, entry := range []struct {
		name, field string
		meta        *pyjson.Obj
	}{{"KEV", "released", kev}, {"EPSS", "date", epss}} {
		if entry.meta == nil {
			continue
		}
		date, _ := entry.meta.G(entry.field).(string)
		if date == "" {
			parts[i] = entry.name + " cached (date unknown)"
		} else {
			parts[i] = entry.name + " from " + date[:min(10, len(date))]
		}
	}
	if missingLinks > 0 {
		parts = append(parts, fmt.Sprintf("%d CVEs without cached advisory links", missingLinks))
	}
	return "--no-network: " + strings.Join(parts, "; ")
}

func nilIfNone(o *pyjson.Obj) any {
	if o == nil {
		return nil
	}
	return o
}

// modulePackages names the SBOM package that ships each kernel module, from the packages' file lists.
func modulePackages(rootfs string, kernel *pyjson.Obj, sb *sbom.Sbom) {
	if kernel == nil {
		return
	}
	mods, _ := kernel.G("modules").(*pyjson.Obj)
	if mods == nil {
		return
	}
	items, _ := mods.G("items").([]any)
	if len(items) == 0 {
		return
	}
	// The SBOM links a package to a module only through the file path it declares, so the join
	// is by path. A plain lookup goes wrong in two ways.
	//   - The spelling may differ from the scan's. On a merged-/usr image the SBOM names the
	//     module /usr/lib/... while the scan read it through the /lib symlink. Both name the
	//     same file, so each side is resolved against the image before comparing.
	//   - A file is usually declared by two packages, its own and the image's (which lists
	//     every file in the image). The one declaring the fewest files is the specific owner.
	real := func(path string) string {
		r := py.InRoot(rootfs, path)
		if rel, err := filepath.Rel(rootfs, r); err == nil {
			return "/" + rel
		}
		return path
	}
	owner := map[string]*sbom.Package{}
	for _, pid := range sb.PackageOrder {
		p := sb.Packages[pid]
		if p.Role != "package" {
			continue
		}
		for _, f := range p.Files {
			if !hasModuleSuffix(f.Name) {
				continue
			}
			key := real(f.Name)
			if cur := owner[key]; cur == nil || len(p.Files) < len(cur.Files) {
				owner[key] = p
			}
		}
	}
	for _, m := range items {
		mo := m.(*pyjson.Obj)
		name := ""
		if p := owner[real(mo.G("path").(string))]; p != nil {
			name = p.Name
		}
		mo.Set("package", name)
	}
}

// hasModuleSuffix reports whether a file name is a kernel module, compressed or not.
func hasModuleSuffix(name string) bool {
	for _, s := range []string{".ko", ".ko.gz", ".ko.xz", ".ko.zst"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// versionMatch adds the CVEs that NVD and the kernel CNA list for each component's version,
// as Trivy and Grype do. The SBOM's own VEX statuses are kept. It returns the data's
// provenance for the report, the products the feed knows, the CVEs it has records for, and
// the match itself as feed. All four are nil when nothing was matched.
func versionMatch(sb *sbom.Sbom, opt Options) (meta any, known, inFeed map[string]bool, feed *nvd.Result) {
	if opt.CacheDir == "" {
		return nil, nil, nil, nil
	}
	st := status.Start("sifting CVEs")
	cpes := sb.MatchTargets()
	if len(cpes) == 0 {
		st.Fail("no components with a CPE")
		return nil, nil, nil, nil
	}
	targets := make([]nvd.Target, len(cpes))
	for i, c := range cpes {
		targets[i] = nvd.Target{Comp: c.Comp, Vendor: c.Vendor, Product: c.Product, Version: c.Version}
	}
	listed := map[nvd.Match]string{}
	for _, p := range sb.Listed() {
		listed[nvd.Match{Comp: p[0], CVE: p[1]}] = sb.StatedFix(p[1], p[0])
	}
	res := nvd.Run(opt.CacheDir, opt.Network, targets, listed)
	if res == nil {
		st.Fail("no NVD data available")
		return nil, nil, nil, nil
	}
	for _, m := range res.Matches {
		var vi *sbom.VulnInfo
		if in := res.Info[m.CVE]; in != nil {
			vi = &sbom.VulnInfo{Description: in.Description, Published: in.Published,
				CVSS: map[string]*sbom.CVSS{}, CVSSOrder: in.CVSSOrder}
			for k, c := range in.CVSS {
				vi.CVSS[k] = &sbom.CVSS{Score: c.Score, Vector: c.Vector, Severity: c.Severity}
			}
		}
		sb.AddMatch(m.Comp, m.CVE, vi)
		// Without an SBOM no package has a vendor, so saying so of each match would say nothing.
		if !res.Vendored[m] && sb.Inventory == "" {
			sb.MarkNameOnly(m.Comp, m.CVE)
		}
	}
	for m, fix := range res.Fixes {
		sb.SetFix(m.Comp, m.CVE, sbom.Fix(fix))
	}
	sb.SetRejected(res.Rejected)
	st.Ok(fmt.Sprintf("%d match(es) for %d component CPE(s)", len(res.Matches), len(cpes)))
	m := pyjson.New()
	for _, k := range []string{"source", "updated", "years"} {
		m.Set(k, res.Meta[k])
	}
	m.Set("matches", len(res.Matches))
	return m, res.Known, res.InFeed, res
}
