import { Check, Download, ExternalLink, TriangleAlert, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { CveAssessment, CveCarrier, CveRow, CveSection, CveStatus, CveVex, FileVerdict } from "../types";
import { Card, Dropdown, NEEDS_IMAGE, SearchBox, Switch, usePage } from "../ui";

const SEV_COLOR: Record<string, string> = {
  critical: "var(--critical)", high: "var(--serious)", medium: "var(--warning)", low: "var(--accent)", none: "var(--neutral)",
};
const SEV_LABEL: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", none: "Unscored" };
const STATUS: Record<CveStatus, { label: string; color: string }> = {
  affected: { label: "Affected", color: "var(--serious)" },
  review: { label: "Needs review", color: "var(--warning)" },
  not_affected: { label: "Not affected", color: "var(--neutral)" },
  fixed: { label: "Fixed", color: "var(--good)" },
  under_investigation: { label: "Under investigation", color: "var(--axis)" },
  unknown: { label: "Unknown", color: "var(--axis)" },
};
const VECTOR: Record<string, string> = {
  network: "Network", adjacent: "Adjacent network", local: "Local", physical: "Physical", "": "Not specified",
};
const OUTSIDE_NOTE = "Not in the SBOM: found by version match (NVD, kernel CNA), possibly published after the build.";
const BACKPORT_NOTE = "Backport: the fix for this kernel's stable series.";
const LINK: Record<string, string> = { nvd: "NVD", osv: "OSV", cve: "CNA", kernel: "Kernel CNA" };

function StatusLabel({ s }: { s: CveStatus }) {
  return <span className="st"><i className="dot" style={{ background: STATUS[s].color }} />{STATUS[s].label}</span>;
}

function Score({ r }: { r: CveRow }) {
  if (!r.cvss) return <span className="muted">–</span>;
  return <span className="st num"><i className="dot" style={{ background: SEV_COLOR[r.severity] }} />{r.cvss.score.toFixed(1)}</span>;
}

function ShippedCell({ r, noImage }: { r: CveRow; noImage: boolean }) {
  // Without an image only build-time components are known not to ship.
  if (noImage && r.shipped !== "build") return <span className="muted" title={NEEDS_IMAGE}>—</span>;
  if (r.shipped === "yes") return <Check size={16} className="ink2" aria-label="shipped" />;
  if (r.shipped === "build") return <span className="bt">Build time</span>;
  if (r.shipped === "no") return <span className="muted">Not in image</span>;
  return <span className="muted">–</span>;
}

// The SBOM's CPE for the component names no vendor (cpe:2.3:a:*:<product>), so the match rests on
// the CPE product alone.
const NAME_ONLY_NOTE = "The SBOM's CPE names no vendor, so this matched on the product name alone and may be another product's CVE.";

/** Every carrier matched by name alone. One carrier with a vendor behind it makes the CVE stand. */
const nameOnly = (r: CveRow) => r.carriers.every((c) => c.name_only);

const REJECTED_NOTE = "NVD has rejected this CVE. The status is still the one the SBOM or VEX file gives.";

/** Styling for the CVE ID: grey if NVD rejected it, else amber if it matched by name alone. */
function idMark(r: CveRow) {
  if (r.rejected) return { className: "cve-rejected", title: REJECTED_NOTE };
  if (nameOnly(r)) return { className: "cve-name-only", title: NAME_ONLY_NOTE };
  return {};
}

/** Whether a CVE's package may be on the device. An unknown one can't be ruled out. */
const onDevice = (r: CveRow) => r.shipped !== "build" && r.shipped !== "no";

/** Where the CVEs on installed packages come from. Each is listed in the SBOM (with its VEX status)
 *  or found only by matching package versions against NVD and the kernel CNA, as Trivy and Grype do. */
function cveSources(rows: CveRow[]) {
  const installed = rows.filter(onDevice);
  const sbom = installed.filter((r) => r.carriers.some((c) => c.source !== "version-match" || c.sbom_unstated)).length;
  return { total: installed.length, sbom, matched: installed.length - sbom };
}

/** The command-line option to pass, in the code font with a dim accent. */
const Opt = ({ children }: { children: string }) => <code className="cmd">{children}</code>;

function SourceNote({ rows, sources, noImage }: { rows: CveRow[]; sources: CveSection["sources"]; noImage: boolean }) {
  const s = cveSources(rows);
  const feed = sources.version_match, inventory = sources.inventory;
  // Without a kernel tree, kernel CVEs are version matches like any other.
  // An image scan reads the config from the image, so only the tree is asked for there.
  const kernelNote = !sources.kernel_vex && rows.some((r) => r.kernel)
    ? noImage
      ? <> · Add <Opt>--kernel-tree</Opt> and <Opt>--kernel-config</Opt> for kernel VEX</>
      : <> · Add <Opt>--kernel-tree</Opt> for kernel VEX</>
    : null;
  if (inventory) {
    const what = inventory === "kernel only" ? "Kernel CVEs only" : inventory === "binaries" ? "Matched by binary version"
      : `Matched by ${inventory} package version`;
    return <span title="Without an SBOM, backported fixes aren't known. Every match counts as Affected unless the kernel check clears it.">
      {what}{kernelNote}</span>;
  }
  return (
    <span title={feed ? `Version match: ${feed.source}, updated ${feed.updated.slice(0, 10)}` : undefined}>
      {s.sbom.toLocaleString()} in the SBOM · {s.matched.toLocaleString()} new by version match{kernelNote}
    </span>
  );
}

/** Says that an offline scan read KEV, EPSS and advisory links from the cache, and how old they are. */
function OfflineNote({ sources }: { sources: CveSection["sources"] }) {
  const parts = [
    sources.kev ? `KEV from ${sources.kev.released.slice(0, 10)}` : "no cached KEV",
    sources.epss ? `EPSS from ${sources.epss.date}` : "no cached EPSS",
  ];
  if (sources.links_missing) parts.push(`${sources.links_missing.toLocaleString()} CVEs without cached advisory links`);
  return (
    <div className="span-12 offline-note" role="note">
      <TriangleAlert size={14} />
      <span><b>Offline scan.</b> KEV, EPSS and advisory links come from the cache: {parts.join(", ")}.</span>
    </div>
  );
}

/** Fixed, Not affected and Affected on installed packages. Below, the Affected share is zoomed
 *  out to show CVSS 7+ and KEV inside it. */
function Attention({ s, rows, sources, noImage }: { s: CveSection["summary"]; rows: CveRow[]; sources: CveSection["sources"]; noImage: boolean }) {
  const kevChecked = !!sources.kev;
  const installed = rows.filter(onDevice);
  const fixed = installed.filter((r) => r.status === "fixed").length;
  const notAffected = installed.filter((r) => r.status === "not_affected").length;
  const open = s.affected_shipped;
  const pct = (n: number) => (open ? (100 * n) / open : 0);
  const openShare = fixed + notAffected + open ? (100 * open) / (fixed + notAffected + open) : 0;
  const lensX = 1000 - (openShare * 10);
  return (
    <Card title={noImage ? "CVEs in SBOM packages" : "CVEs in installed packages"} hint={<SourceNote rows={rows} sources={sources} noImage={noImage} />} className="span-7">
      <div className="ig">
        <div className="ig-row"><span><span><b className="num">{sources.inventory ? "–" : fixed.toLocaleString()}</b>Fixed{sources.inventory && <span className="muted" title="Fixed and backported CVEs come from an SBOM's VEX data"> (SBOM required)</span>}</span>
          {notAffected > 0 && <span className="ig-ign"><b className="num">{notAffected.toLocaleString()}</b>Not affected</span>}</span><span><b className="num">{open.toLocaleString()}</b>Affected</span></div>
        <div className="ig-strip" role="img" aria-label={`${fixed} fixed, ${notAffected} not affected, ${open} affected`}>
          <i style={{ flex: fixed, background: "var(--good-soft)" }} title={`${fixed.toLocaleString()} fixed`} />
          <i style={{ flex: notAffected, background: "var(--neutral)" }} title={`${notAffected.toLocaleString()} not affected`} />
          <i style={{ flex: open, background: "var(--serious-soft-2)", minWidth: open ? 4 : 0 }} title={`${open.toLocaleString()} affected`} />
        </div>
        <svg className="ig-lens" viewBox="0 0 1000 46" preserveAspectRatio="none" aria-hidden="true">
          <path d={`M${lensX} 0 L1000 0 L1000 46 L0 46 Z`} fill="var(--serious-soft)" />
          <path d={`M${lensX} 0 L0 46 M1000 0 L1000 46`} stroke="var(--serious-soft-2)" vectorEffect="non-scaling-stroke" fill="none" />
        </svg>
        {/* The whole bar is the affected set. CVSS 7+ is a band inside it, and KEV is a band
            inside that, so each figure reads as part of the one before. */}
        <div className="ig-big" role="img" aria-label={`${open} affected, of which ${s.high} have CVSS 7 or more and ${s.kev} are known exploited`}>
          <div className="ig-inner">
            <div className="ig-hi" style={{ width: `${pct(s.high)}%` }} title={`${s.high} with CVSS 7.0 or higher`}>
              {pct(s.high) > 14 && <span>{s.high.toLocaleString()} CVSS 7+</span>}
              {s.kev > 0 && <div className="ig-kev" style={{ width: `max(7px, ${(100 * s.kev) / Math.max(1, s.high)}%)` }} title={`${s.kev} in CISA KEV`} />}
            </div>
          </div>
        </div>
        <div className="ig-stats">
          <div><div className="l"><i className="swatch" style={{ background: "var(--serious-soft-2)" }} />Affected</div>
            <div className="n num">{open.toLocaleString()}</div><div className="f">{noImage ? "in SBOM packages" : "in packages that ship"}</div></div>
          <div><div className="l"><i className="swatch" style={{ background: "var(--serious)" }} />CVSS 7+</div>
            <div className="n num">{s.high.toLocaleString()}</div><div className="f">high or critical</div></div>
          <div><div className="l"><i className="swatch" style={{ background: "var(--critical)" }} />Known exploited</div>
            <div className="n num">{kevChecked ? s.kev : "–"}</div><div className="f">{kevChecked ? `in CISA KEV` : "KEV not checked (no network)"}</div></div>
        </div>
        {s.affected_not_shipped > 0 && (
          <p className="muted" style={{ margin: "12px 0 0", fontSize: 12 }}>
            {s.affected_not_shipped} more affected CVE(s) are only on {noImage ? "build-time components" : "packages that don't ship"}, so they're left out.
          </p>
        )}
      </div>
    </Card>
  );
}

function ByComponent({ s }: { s: CveSection["summary"] }) {
  const sevs = ["critical", "high"];
  const total = (x: Record<string, number | string>) => sevs.reduce((n, k) => n + (Number(x[k]) || 0), 0);
  const rows = s.by_component.filter((x) => total(x) > 0).sort((a, b) => total(b) - total(a) || a.name.localeCompare(b.name));
  const top = rows.slice(0, 8);
  const max = Math.max(1, ...top.map(total));
  return (
    <Card title="Affected CVEs by component" className="span-5">
      {top.length === 0 ? <div className="empty">No critical or high affected CVEs on shipped packages.</div> : (
        <>
          <div className="sev-legend">
            {sevs.filter((k) => s.severity[k]).map((k) => (
              <span key={k}><i className="swatch" style={{ background: SEV_COLOR[k] }} />{SEV_LABEL[k]} <b className="num">{s.severity[k]}</b></span>
            ))}
            <span className="muted">CVSS, highest of v3 or v4</span>
          </div>
          {top.map((x) => (
            <div className="sr" key={x.name}>
              <code className="ellipsis" title={x.name}>{x.name}</code>
              {/* Proportional to the largest row, with just enough floor that a segment stays visible. */}
              <div className="stack" style={{ width: `max(${(100 * total(x)) / max}%, ${sevs.filter((k) => x[k]).length * 6}px)` }}>
                {sevs.filter((k) => x[k]).map((k) => (
                  <i key={k} style={{ flex: Number(x[k]), background: SEV_COLOR[k] }} title={`${x[k]} ${SEV_LABEL[k].toLowerCase()}`} />
                ))}
              </div>
              <span className="n num">{total(x)}</span>
            </div>
          ))}
          {rows.length > top.length && <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>+{rows.length - top.length} more components</div>}
        </>
      )}
    </Card>
  );
}

const DEFIES_NOTE = "Trowl's check of the kernel tree and image disagrees with the SBOM's status.";
const DEFIES_VEX_NOTE = "Trowl's check of the kernel tree and image disagrees with the VEX file, whose status is shown.";
const OVERRIDE_NOTE = "Trowl's check of the kernel tree and image overrides the VEX file (--override).";
const DISAGREE_NOTE = "Trowl's check of the kernel tree and image disagrees with the SBOM or the VEX file.";
const UNSTATED_NOTE = "The SBOM lists this CVE without a status. Trowl's version match puts it in range.";

/** The carrier that decides the row's status. */
const decider = (r: CveRow) => r.carriers.find((c) => c.status === r.status) ?? r.carriers[0];
/** The SBOM lists the CVE without a status and trowl's version match set one. */
const unstated = (r: CveRow) => !!decider(r)?.sbom_unstated;

/** trowl's verdict on a kernel CVE (the kernel carrier's), when --kernel-tree ran. */
const assessmentOf = (r: CveRow) => r.carriers.find((c) => c.kernel && c.assessment)?.assessment;

/** Trowl's verdict disagrees with whatever set the status. That is the VEX file when it has a
 *  statement, else the SBOM. */
function defies(r: CveRow) {
  const c = r.carriers.find((x) => x.kernel && x.assessment);
  return c?.vex ? !!c.assessment?.defies_vex : !!c?.assessment?.defies_sbom;
}

/** A VEX statement's reason in a few words. */
const vexReason = (v: CveVex) => v.justification.replace(/_/g, " ") || v.impact || v.notes;


// Colours follow the CVE statuses. Code in the image gets Affected's colour, code absent from
// it gets Not affected's grey, and an undecided file gets Needs review's amber.
const FILE_VERDICT: Record<FileVerdict, { label: string; color: string }> = {
  compiled: { label: "Compiled", color: STATUS.affected.color },
  "module not shipped": { label: "Module not shipped", color: STATUS.not_affected.color },
  "not compiled": { label: "Not compiled", color: STATUS.not_affected.color },
  unknown: { label: "Needs review", color: STATUS.review.color },
};

/** A file's verdict label. Compiled code in a module the image ships reads "Module shipped". */
const fileVerdict = (f: { verdict: FileVerdict; module?: string }) =>
  f.verdict === "compiled" && f.module ? { ...FILE_VERDICT.compiled, label: "Module shipped" } : FILE_VERDICT[f.verdict];

/** The Assessment text for a kernel CVE trowl judged. */
function assessedVerdict(a: CveAssessment) {
  // Keyed on trowl's short reason (see short in internal/vex), so the sentence names where the code is.
  switch (a.reason) {
    case "built in": return <>Required configs enabled, vulnerable code is compiled in. See below.</>;
    case "module in image": return <>Vulnerable code is shipped via a module. See below.</>;
    case "code compiled": return <>Vulnerable code is compiled in. See below.</>;
    case "not compiled": return <>Required configs disabled, vulnerable code not shipped. See below.</>;
    case "module not in image": return <>Vulnerable code is compiled into a module that the image does not ship. See below.</>;
    case "file not in tree": return <>A vulnerable file isn't in the kernel tree, so its configs can't be checked. See below.</>;
    case "gate not decidable": return <>The configs that compile the vulnerable code can't be decided from the kernel config. See below.</>;
    case "file not in any Makefile": return <>No Makefile builds a vulnerable file, so its configs can't be checked. See below.</>;
  }
  // A report from before the short reasons.
  if (a.status === "affected") return <>Vulnerable code is compiled in. See below.</>;
  if (a.status === "under_investigation") return <>Can't tell from the kernel tree whether the vulnerable code is compiled. See below.</>;
  return <>Vulnerable code not shipped. See below.</>;
}

/** The overlay's Status cell, as "<status> (source) · reason". The source is the SBOM or trowl.
 *  The SBOM's reason is its own note, as written. trowl's reason is its verdict in a few words.
 *  When they disagree, both lines stack with trowl's (the row's status) first. */
function StatusCell({ r, a, inventory }: { r: CveRow; a?: CveAssessment; inventory: boolean }) {
  const line = (s: CveStatus, source: string, reason?: string) => (
    <span><StatusLabel s={s} /><span className="muted"> ({source}){reason && ` · ${reason}`}</span></span>
  );
  const carrier = decider(r);
  // With --override Trowl's verdict replaced the file's, so it leads and the file's follows.
  if (carrier?.vex?.overridden && a) {
    return (
      <span className="st-stack" title={OVERRIDE_NOTE}>
        {line(r.status, "Trowl", a.reason)}
        {line(carrier.vex.status, "VEX", vexReason(carrier.vex))}
      </span>
    );
  }
  // A VEX file statement decides. Trowl's verdict only shows when it disagrees.
  if (carrier?.vex) {
    const vex = line(r.status, "VEX", vexReason(carrier.vex));
    if (!a?.defies_vex) return vex;
    return (
      <span className="st-stack" title={DEFIES_VEX_NOTE}>
        {vex}
        {line(a.status as CveStatus, "Trowl", a.reason)}
      </span>
    );
  }
  const trowl = line(r.status, "Trowl", a?.reason || (carrier?.source === "version-match" || inventory ? "version in range" : ""));
  if (a?.defies_sbom) {
    const said = a.sbom_status && a.sbom_status !== "unknown";
    return (
      <span className="st-stack" title={DEFIES_NOTE}>
        {trowl}
        {said ? line(a.sbom_status as CveStatus, "SBOM", a.sbom_notes) : <span className="muted">no SBOM status</span>}
      </span>
    );
  }
  if (!a?.defies_sbom && unstated(r)) {
    return (
      <span className="st-stack" title={UNSTATED_NOTE}>
        {trowl}
        {line("unknown", "SBOM", "no status given")}
      </span>
    );
  }
  if (!inventory && carrier?.source !== "version-match") {
    return line(r.status, "SBOM", carrier?.notes);
  }
  return trowl;
}

/** Each file of the CVE record with its verdict and why. The reason gives the gate's options with
 *  their values and, for compiled code, whether it is built in or in which module. */
function KernelFiles({ a }: { a: CveAssessment }) {
  return <>
    {a.files.map((f) => {
      // The config values that decide the file. Code that is placed (built in, or in a module)
      // has its place as the reason and the values in config. Otherwise the reason is the values,
      // unless the file has no gate or is undecided: then the reason is plain text.
      const values = f.config || (f.verdict !== "unknown" && f.gate ? f.reason : "");
      return (
        <div className="kfile" key={f.path}>
          <div className="kfile-h">
            <code className="kfile-p">{f.path.split("/").map((part, i) => <span key={i}>{i > 0 && <>/<wbr /></>}{part}</span>)}</code>
            <span className="chip"><i className="swatch" style={{ borderRadius: 999, background: fileVerdict(f).color }} />{fileVerdict(f).label}</span>
          </div>
          {f.reason !== values && <div className="kfile-r">{f.reason}</div>}
          {values && <div className="kfile-r" title="The config values that decide where the code goes"><span className="kfile-l">gate:</span> {values}</div>}
          {f.module && <div className="kfile-g" title="Where the module is, or would be, in the image">verify: <code>{f.module}</code></div>}
          {f.verdict === "unknown" && f.gate && <div className="kfile-g" title="The file's config gate, as kcond reads it from the Makefiles">gate: <code>{f.gate}</code></div>}
        </div>
      );
    })}
  </>;
}

function verdict(r: CveRow, treeGiven: boolean, noImage: boolean, notes?: string) {
  const a = assessmentOf(r);
  // The VEX file's statement decides, so it leads. Trowl's verdict follows only to disagree.
  const v = decider(r)?.vex;
  if (v?.overridden && a) {
    const why = vexReason(v);
    return <>Trowl's kernel check overrides the VEX file, which marks this CVE {STATUS[v.status].label.toLowerCase()}{why && ` (${why})`}. {assessedVerdict(a)}</>;
  }
  if (v) {
    const why = vexReason(v);
    return <>
      The VEX file marks this CVE {STATUS[r.status].label.toLowerCase()}{why && ` (${why})`}.
      {v.action && <> {v.action}</>}
      {a?.defies_vex && <> Trowl's kernel check disagrees. {assessedVerdict(a)}</>}
    </>;
  }
  // trowl only judges kernel CVEs the config can decide, never a fixed one, so its verdict leads.
  if (a) return assessedVerdict(a);
  const why = notes ? ` (${notes})` : "";
  if (r.status === "fixed") return <>The SBOM marks this CVE fixed{why}.</>;
  if (r.status === "not_affected") return <>The SBOM marks this CVE not affected{why}.</>;
  if (r.kernel) {
    return treeGiven
      ? <>Version match only. The CVE record names no source files, so the kernel tree couldn't be checked.</>
      : noImage
        ? <>Version match only. Pass <Opt>--kernel-config</Opt> and <Opt>--kernel-tree</Opt> to Trowl for VEX analysis.</>
        : <>Version match only. Pass <Opt>--kernel-tree</Opt> to Trowl for VEX analysis.</>;
  }
  const names = (cs: typeof r.carriers) => cs.map((c) => c.name).join(", ");
  if (noImage && r.shipped !== "build") {
    return <>The SBOM lists <b>{names(r.carriers)}</b>. No image was scanned, so whether it ships wasn't checked.</>;
  }
  const shipped = r.carriers.filter((c) => c.shipped === "yes");
  const missing = r.carriers.filter((c) => c.shipped !== "yes");
  if (shipped.length && missing.length) {
    return <>Vulnerable <b>{names(shipped)}</b> ships in this image; {missing.length === 1 ? "one other carrier isn't" : `${missing.length} other carriers aren't`} installed.</>;
  }
  if (shipped.length) return <>Vulnerable <b>{names(shipped)}</b> ships in this image.</>;
  if (r.shipped === "build") return <><b>{names(r.carriers)}</b> is only used at build time, not shipped. A candidate for VEX <code>not_affected</code> · <code>component_not_present</code>.</>;
  if (r.shipped === "no") return <>None of the files of <b>{names(r.carriers)}</b> are installed. A candidate for VEX <code>not_affected</code> · <code>component_not_present</code>.</>;
  return <>The SBOM doesn't show whether <b>{names(r.carriers)}</b> ships (it declares no files).</>;
}

/** A fix version, linked to its commit when the record gives one. */
function FixLink({ version, commit }: { version: string; commit?: string }) {
  if (!commit) return <code>{version}</code>;
  return <a href={`https://git.kernel.org/stable/c/${commit}`} target="_blank" rel="noreferrer noopener" onClick={(e) => e.stopPropagation()}><code>{version}</code></a>;
}

function FixCell({ c }: { c?: CveCarrier }) {
  if (!c?.fixed_in) return <span className="muted">–</span>;
  return <><FixLink version={c.fixed_in} commit={c.fix_commit} />{c.backport && <sup className="cve-b" title={BACKPORT_NOTE}>B</sup>}</>;
}

/** Kernel CVEs split the fix into the backport for this series and the mainline fix. A userland
 *  CVE has one fix version per carrier, named when there are several. */
function FixRows({ r }: { r: CveRow }) {
  const c = r.carriers.find((x) => x.kernel);
  if (c) {
    return <>
      <span>Backport</span><span>{c.backport ? <FixLink version={c.fixed_in!} commit={c.fix_commit} /> : <span className="muted">none for this series</span>}</span>
      <span>Mainline</span><span>{c.mainline ? <FixLink version={c.mainline} commit={c.mainline_commit} /> : <span className="muted">not in the CVE record</span>}</span>
      {c.stable && <><span>Earliest stable</span><span><FixLink version={c.stable} commit={c.stable_commit} /></span></>}
    </>;
  }
  const fixes = r.carriers.filter((x) => x.fixed_in);
  return <>
    <span>Fixed in</span><span>{!fixes.length ? <span className="muted">not in the CVE record</span>
      : <code>{r.carriers.length === 1 ? fixes[0].fixed_in : fixes.map((x) => `${x.name} ${x.fixed_in}`).join(", ")}</code>}</span>
  </>;
}

function CveSheet({ r, sources, noImage, onClose }: { r: CveRow; sources: CveSection["sources"]; noImage: boolean; onClose: () => void }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  const notes = r.carriers.find((c) => c.status === r.status && c.notes)?.notes;
  const a = assessmentOf(r);
  return (
    <div className="overlay" onClick={onClose}>
      <aside className="sheet cve-sheet" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={r.id}>
        <button className="icon-btn x" onClick={onClose} aria-label="Close"><X size={15} /></button>
        <h3><code {...idMark(r)} style={{ fontSize: 15 }}>{r.id}</code></h3>
        {r.links && r.links.length > 0 && (
          <div className="adv-pills">
            {r.links.map((l) => (
              <a key={l.kind} href={l.url} target="_blank" rel="noreferrer noopener" title={l.url}>
                {LINK[l.kind]}<ExternalLink size={11} />
              </a>
            ))}
          </div>
        )}

        {r.summary && (
          <>
            <h4>Summary</h4>
            <p className="sum">{r.summary}</p>
          </>
        )}

        <h4>Details</h4>
        <div className="kv">
          <span>Status</span>{r.rejected ? (
            // Rejection is a flag, so it goes under the status line like another source's opinion.
            <span className="st-stack" title={REJECTED_NOTE}>
              <StatusCell r={r} a={a} inventory={!!sources.inventory} />
              <span><span className="st"><i className="dot" style={{ background: "var(--neutral)" }} />Rejected</span><span className="muted"> (NVD) · withdrawn</span></span>
            </span>
          ) : <StatusCell r={r} a={a} inventory={!!sources.inventory} />}
          <FixRows r={r} />
          <span>CVSS</span><span>{r.cvss?.vector ? <span className="vs">{r.cvss.vector}</span> : <span className="muted">not scored</span>}</span>
          <span>KEV</span><span>{!sources.kev ? <span className="muted">not checked</span> : r.kev
            ? <><span className="kev-t">KEV</span> added {r.kev.added}{r.kev.ransomware && " · used in ransomware"}</>
            : <span className="muted">not listed</span>}</span>
          <span>EPSS</span><span>{!sources.epss ? <span className="muted">not checked</span> : r.epss
            ? <><span title="Chance of exploitation in the next 30 days">{r.epss.score.toFixed(3)} · {Math.round(r.epss.percentile * 100)}th percentile</span>{" "}
              <a className="muted" href={`https://api.first.org/data/v1/epss?cve=${r.id}`} target="_blank" rel="noreferrer">source</a></>
            : <span className="muted">no score</span>}</span>
          {r.published && <><span>Published</span><span>{r.published.slice(0, 10)}</span></>}
        </div>

        <h4>Carried by</h4>
        {r.carriers.map((c) => (
          <div className="comp" key={`${c.name} ${c.version}`}>
            <div>
              <code>{c.name} <span className="muted">{c.version}</span></code>
              {c.found_in?.length ? (
                <div className="comp-src muted" title={c.found_in.join("\n")}>
                  version read from <code>{c.found_in[0]}</code>{c.found_in.length > 1 && ` and ${c.found_in.length - 1} more`}
                </div>
              ) : null}
            </div>
            {noImage && c.shipped !== "build" ? <span className="chip muted" title={NEEDS_IMAGE}>Shipped —</span> : (
            <span className="chip">
              <i className="swatch" style={{ borderRadius: 999, background: c.shipped === "yes" ? "var(--good)" : c.shipped === "build" ? "var(--neutral)" : c.shipped === "no" ? "var(--critical)" : "var(--axis)" }} />
              {c.shipped === "yes" ? "Shipped" : c.shipped === "build" ? "Build time" : c.shipped === "no" ? "Not in image" : "Unknown"}
            </span>
            )}
          </div>
        ))}

        <h4>Assessment</h4>
        <div className="verdict">
          {verdict(r, !!sources.kernel_vex, noImage, notes)}
          {r.rejected && <> NVD has since rejected this CVE, so it may not be a vulnerability at all.</>}
        </div>

        {a && (
          <>
            <h4>Kernel tree analysis</h4>
            <KernelFiles a={a} />
          </>
        )}
      </aside>
    </div>
  );
}

export default function Cves({ section, noImage = false, params }: { section: CveSection; noImage?: boolean; params: URLSearchParams }) {
  const [q, setQ] = useState("");
  // ?disagree=1 opens on the SBOM disagreements across all statuses. The Overview links here.
  const [disagreeOnly, setDisagreeOnly] = useState(params.get("disagree") === "1");
  const [rejectedOnly, setRejectedOnly] = useState(false);
  const [status, setStatus] = useState<string>(params.get("status") ?? (disagreeOnly ? "all" : "affected"));
  // Set by a link with ?shipped=no. Shows as a chip you can remove.
  // An SBOM-only scan knows of no package that is missing from an image, so it never applies.
  const [offImage, setOffImage] = useState(!noImage && params.get("shipped") === "no");
  const [vector, setVector] = useState<string>("all");
  const [kevOnly, setKevOnly] = useState(false);
  const [kernelOnly, setKernelOnly] = useState(false);
  // Only the CVEs on build-time components such as host tools and anything that ships nothing. They are off
  // the device, so the default view and the counts leave them out. This lists them.
  const [buildTime, setBuildTime] = useState(false);
  const [open, setOpen] = useState<CveRow | null>(null);
  const rows = section.rows;
  const disagreements = useMemo(() => rows.filter(defies).length, [rows]);
  const rejected = useMemo(() => rows.filter((r) => r.rejected).length, [rows]);
  const unmapped = section.unmapped ?? [];
  // Without an SBOM every row is a version match, so the mark would say nothing.
  const outsideSbom = (r: CveRow) => !section.sources.inventory && r.carriers.every((c) => c.source === "version-match" && !c.sbom_unstated);

  const buildRow = (r: CveRow) => r.shipped === "build";
  const buildRows = useMemo(() => rows.filter(buildRow), [rows]);
  // The rows a view can show at all. That is build-time rows with the switch, off-device rows with
  // the Overview's chip, and otherwise everything but build-time rows. The table never mixes
  // build-time rows with the device's, whatever the status filter.
  const inView = (r: CveRow) => (buildTime ? buildRow(r) : offImage ? !onDevice(r) : !buildRow(r));
  // An affected CVE only counts on the device. The ones off it show under the Build time switch
  // or the Overview's "CVEs not in image".
  const inScope = (r: CveRow) => inView(r) && (buildTime || offImage || r.status !== "affected" || onDevice(r));
  const byStatus = useMemo(() => rows.filter((r) => (status === "all" ? inView(r) : r.status === status && inScope(r)) &&
    (!disagreeOnly || defies(r)) && (!rejectedOnly || r.rejected)), [rows, status, offImage, buildTime, disagreeOnly, rejectedOnly]);
  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return byStatus.filter((r) => (vector === "all" || r.vector === vector) && (!kevOnly || r.kev) && (!kernelOnly || r.kernel) &&
      (!needle || r.id.toLowerCase().includes(needle) || r.carriers.some((c) => c.name.includes(needle)) ||
        (r.summary ?? "").toLowerCase().includes(needle)));
  }, [byStatus, vector, kevOnly, kernelOnly, q]);
  const needle = q.trim().toLowerCase();
  const mapRows = status === "all" || status === "unmapped" ? unmapped.filter((c) => !kevOnly && !kernelOnly && vector === "all" && !offImage && !buildTime && c.name.includes(needle)) : [];
  const listed: (CveRow | { name: string; version: string })[] = useMemo(() => [...shown, ...mapRows], [shown, mapRows.length]);
  const page = usePage(listed, listed);

  const scoped = rows.filter(inView);
  const count = (k: CveStatus) => rows.filter((r) => r.status === k && inScope(r)).length;
  const statusOpts = [
    { value: "affected", label: "Affected", n: count("affected") },
    ...(section.sources.inventory ? [] : [
      { value: "not_affected", label: "Not affected", n: count("not_affected") },
      { value: "fixed", label: "Fixed", n: count("fixed") },
    ]),
    ...(count("review") ? [{ value: "review", label: "Needs review", n: count("review") }] : []),
    ...(count("under_investigation") ? [{ value: "under_investigation", label: "Under investigation", n: count("under_investigation") }] : []),
    ...(count("unknown") ? [{ value: "unknown", label: "Unknown", n: count("unknown") }] : []),
    ...(unmapped.length ? [{ value: "unmapped", label: "Needs mapping", n: unmapped.length }] : []),
    { value: "all", label: "All", n: scoped.length + unmapped.length },
  ];
  const vecOpts = [
    { value: "all", label: "All", n: byStatus.length },
    ...["network", "adjacent", "local", "physical", ""].map((v) => ({
      value: v, label: VECTOR[v], n: byStatus.filter((r) => r.vector === v).length,
    })).filter((o) => o.n > 0),
  ];

  return (
    <div className="grid">
      {section.sources.offline && <OfflineNote sources={section.sources} />}
      <Attention s={section.summary} rows={rows} sources={section.sources} noImage={noImage} />
      <ByComponent s={section.summary} />
      <div className="span-12">
        <div className="toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="CVE, package or text" />
          <Dropdown label="Status" value={status} options={statusOpts} onChange={setStatus} />
          <Dropdown label="Vector" value={vector} options={vecOpts} onChange={setVector} />
          <Switch label="Kernel only" on={kernelOnly} onChange={setKernelOnly} title="Only CVEs in the Linux kernel" />
          {buildRows.length > 0 && (
            <Switch label="Build time" on={buildTime} onChange={(v) => { setBuildTime(v); if (v) setOffImage(false); }}
              title={`Only the ${buildRows.length.toLocaleString()} CVEs on build-time components. These are tools that run on the build machine and components that ship nothing. They aren't on the device so the default view and the counts leave them out. Turn this off to see the device's CVEs again.`} />
          )}
          <Switch label="KEV" on={kevOnly} onChange={setKevOnly} disabled={!section.sources.kev}
            title={section.sources.kev ? `CISA KEV catalogue ${section.sources.kev.version}` : "KEV not checked (no network)"} />
          {offImage && (
            <button className="fchip on" onClick={() => setOffImage(false)} title="Show CVEs on every package">
              Not in image <X size={13} className="x-mark" />
            </button>
          )}
          {noImage && (
            <button className="fchip" disabled title={`${NEEDS_IMAGE}, so no package is known to be missing from it`}>
              Not in image <span className="n">—</span>
            </button>
          )}
          {disagreements > 0 && (
            // A disagreement can sit under any status (trowl may have moved it from Not affected to
            // Affected, or to Needs review), so turning this on shows every status.
            <button className={`fchip ${disagreeOnly ? "on" : ""}`} title={DISAGREE_NOTE}
              onClick={() => { if (!disagreeOnly) setStatus("all"); setDisagreeOnly(!disagreeOnly); }}>
              <span className="cve-d">≠</span> Disagreements <span className="n">{disagreements}</span>
              {disagreeOnly && <X size={13} className="x-mark" />}
            </button>
          )}
          {rejected > 0 && (
            // Rejected CVEs can have any status, so turning this on switches to All, as Disagreements does.
            <button className={`fchip ${rejectedOnly ? "on" : ""}`} title={REJECTED_NOTE}
              onClick={() => { if (!rejectedOnly) setStatus("all"); setRejectedOnly(!rejectedOnly); }}>
              Rejected <span className="n">{rejected}</span>
              {rejectedOnly && <X size={13} className="x-mark" />}
            </button>
          )}
          <span className="spacer" />
          <span className="muted num">{shown.length.toLocaleString()} CVEs{mapRows.length > 0 && ` · ${mapRows.length.toLocaleString()} need mapping`}</span>
          {section.sources.openvex && (
            // openvex.json sits beside index.html, so a relative link finds it.
            <a className="fchip" href="openvex.json" download style={{ textDecoration: "none" }}
              title={`Trowl's verdicts as OpenVEX, ${section.sources.openvex.statements.toLocaleString()} statements`}>
              <Download size={13} /> OpenVEX
            </a>
          )}
        </div>
        <div className="table-wrap">
          <table className="cve-table">
            <thead>
              <tr><th>CVE</th><th>Component</th><th title="First upstream version with the fix, from the CVE record. It doesn't show whether the fix was backported.">Fixed in</th><th>Status</th><th>CVSS</th><th>Vector</th><th className="c">Shipped</th><th className="c">KEV</th></tr>
            </thead>
            <tbody ref={page.bodyRef}>
              {page.rows.map((r) => !("id" in r) ? (
                <tr key={`map:${r.name}`}>
                  <td><span className="muted">–</span></td>
                  <td><code>{r.name}</code> <span className="muted">{r.version}</span></td>
                  <td><span className="muted">–</span></td>
                  <td title="No NVD product has this name, so it couldn't be checked for CVEs.">Needs mapping</td>
                  {[0, 1].map((i) => <td key={i}><span className="muted">–</span></td>)}
                  {[0, 1].map((i) => <td key={i} className="c"><span className="muted">–</span></td>)}
                </tr>
              ) : (
                <tr key={r.id} className={`clickable ${open?.id === r.id ? "sel" : ""}`} onClick={() => setOpen(r)}>
                  <td><code {...idMark(r)}>{r.id}</code>{outsideSbom(r) && <span className="cve-star" title={OUTSIDE_NOTE}>*</span>}</td>
                  <td>
                    <code>{r.carriers[0]?.name}</code> <span className="muted">{r.carriers[0]?.version}</span>
                    {r.carriers.length > 1 && <span className="muted"> +{r.carriers.length - 1}</span>}
                  </td>
                  <td><FixCell c={r.carriers[0]} /></td>
                  <td><StatusLabel s={r.status} />{defies(r) && <sup className="cve-d" title={decider(r)?.vex?.overridden ? OVERRIDE_NOTE : decider(r)?.vex ? DEFIES_VEX_NOTE : DEFIES_NOTE}>≠</sup>}</td>
                  <td><Score r={r} /></td>
                  <td>{r.vector ? VECTOR[r.vector] : <span className="muted">–</span>}</td>
                  <td className="c"><ShippedCell r={r} noImage={noImage} /></td>
                  <td className="c">{r.kev ? <span className="kev-t">KEV</span> : <span className="muted">–</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length === 0 && <div className="empty">No CVEs match these filters.</div>}
        </div>
        {shown.some(outsideSbom) && <p className="cve-foot">* {OUTSIDE_NOTE}</p>}
        {shown.some((r) => r.rejected) && <p className="cve-foot"><code className="cve-rejected">CVE-XXXX-YYYY</code> {REJECTED_NOTE}</p>}
        {shown.some((r) => nameOnly(r) && !r.rejected) && <p className="cve-foot"><code className="cve-name-only">CVE-XXXX-YYYY</code> {NAME_ONLY_NOTE}</p>}
        {shown.some((r) => r.carriers[0]?.backport) && <p className="cve-foot">B {BACKPORT_NOTE}</p>}
        {page.pager}
      </div>
      {open && <CveSheet r={open} sources={section.sources} noImage={noImage} onClose={() => setOpen(null)} />}
    </div>
  );
}
