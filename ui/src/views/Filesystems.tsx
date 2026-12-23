import { TriangleAlert } from "lucide-react";
import type { Route } from "../App";
import type { Report } from "../types";
import { secretsOf } from "../secrets";
import { PageHead, usePage } from "../ui";

type Mount = Report["fstab"][number];

/** What each secure mount flag stops. */
const FLAGS: [string, string][] = [
  ["ro", "read-only"],
  ["nosuid", "setuid and setgid bits are ignored"],
  ["nodev", "device files can't be created or opened"],
  ["noexec", "non-executable, prevents malicious code execution"],
  ["hidepid", "=1 restricts access to other users' /proc entries\n=2 hides them entirely"],
];

/** The fstab mount point that holds this path (longest prefix), or "/" if none matches. */
function mountOf(path: string, mounts: Mount[]): string {
  let best = "/";
  for (const m of mounts) {
    const mp = m.mountpoint.replace(/\/+$/, "") || "/";
    if ((mp === "/" || path === mp || path.startsWith(mp + "/")) && mp.length > best.length) best = mp;
  }
  return best;
}

export default function Filesystems({ r, go }: { r: Report; go: (r: Route) => void }) {
  // The secrets themselves are on the Secrets page. Here they're only counted per mount, once
  // for each mount holding a copy.
  const byMount = new Map<string, number>();
  for (const s of secretsOf(r)) {
    for (const m of new Set(s.findings.map((f) => mountOf(f.path, r.fstab)))) byMount.set(m, (byMount.get(m) ?? 0) + 1);
  }

  const mountPage = usePage(r.fstab, null, true);

  return (
    <div className="grid">
      <section className="card span-12">
        <PageHead title="Mount flags" note={<>Read from <code>/etc/fstab</code></>} />
        {r.fstab.length === 0 ? <div className="empty">No fstab entries.</div> : (<>
          <div className="fs-legend">{FLAGS.map(([f, what]) => <div key={f}><code>{f}</code>{what}</div>)}</div>
          <table className="mounts">
            <colgroup>
              <col style={{ width: "20%" }} /><col style={{ width: "14%" }} /><col style={{ width: "22%" }} /><col /><col className="flag" />
            </colgroup>
            <thead>
              <tr>
                <th>Mount point</th><th>Type</th><th>Device</th>
                <th title="Secure mount flags this mount lacks">Missing</th>
                <th className="c" title="Private keys and tokens found under this mount point">Secrets</th>
              </tr>
            </thead>
            <tbody ref={mountPage.bodyRef}>
              {mountPage.rows.map((e) => {
                const missing = e.missing ?? [];
                const n = byMount.get(e.mountpoint.replace(/\/+$/, "") || "/") ?? 0;
                return (
                  <tr key={e.line}>
                    <td><code>{e.mountpoint}</code></td>
                    <td>{e.fstype}</td>
                    <td className="ink2 ellipsis" title={e.spec}>{e.spec}</td>
                    <td title={`Options: ${e.options.join(",")}`}>{missing.length
                      ? <span className="fs-missing"><TriangleAlert size={14} /><span>add: {missing.map((m, i) => <span key={m}>{i > 0 && ", "}<code>{m}</code></span>)}</span></span>
                      : <span className="muted">–</span>}</td>
                    <td className="c">{n
                      ? <button className="fs-count no num" title="Open them on the Secrets page" onClick={() => go("crypto")}>{n}</button>
                      : <span className="muted">–</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {mountPage.pager}
        </>)}
      </section>

    </div>
  );
}
