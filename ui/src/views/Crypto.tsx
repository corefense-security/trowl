import { ChevronRight, Download, TriangleAlert, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { CryptoGrade, CryptoInventory, CryptoKey, CryptoKind, Finding, Report } from "../types";
import { isHostKey, KEY_CHECKS, keyOf, secretsOf, type Secret } from "../secrets";
import { Card, Donut, Dropdown, PageHead, SearchBox, Switch, usePage } from "../ui";

const GRADE: Record<CryptoGrade, { label: string; color: string; hint: string }> = {
  broken: { label: "Broken", color: "var(--critical)", hint: "Under NIST minimums: RSA, DH or Elgamal under 2048 bits, curves under 224 bits, DSA, or MD2, MD5 or SHA-1 signatures" },
  flagged: { label: "Flagged", color: "var(--warning)", hint: "Not in CNSA 1.0 or 2.0, or not in a final NIST standard" },
  unknown: { label: "Unknown", color: "var(--neutral)", hint: "Algorithm or size can't be read, such as an encrypted PKCS#8 key" },
  ok: { label: "OK", color: "var(--good)", hint: "Meets the policy: RSA or DH 3072+, P-384, P-521, ML-KEM, ML-DSA (also composite), SLH-DSA, LMS, XMSS" },
};
const GRADES: CryptoGrade[] = ["broken", "flagged", "unknown", "ok"];

const KIND: Record<CryptoKind, string> = {
  "private-key": "Private key", certificate: "Certificate", "certificate-request": "Certificate request",
  "pgp-public-key": "PGP public key", "public-key": "Public key", "ssh-public-key": "SSH public key",
  "module-signer": "Module signer", "dh-parameters": "DH parameters",
};

/** Where a post-quantum or hash-based algorithm is specified. Shown small beside its name. */
function specFor(k: CryptoKey): { href: string; label: string } | null {
  const a = k.alg;
  const pq = /^(ML-|SLH-|HashML-|HashSLH-)/.test(a);
  if (k.pgp && pq) return { href: "https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/", label: "OpenPGP PQC draft" };
  if (a.startsWith("ML-DSA-") && a.includes("+")) return { href: "https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/", label: "composite ML-DSA draft" };
  if (a.startsWith("ML-KEM-")) return { href: "https://csrc.nist.gov/pubs/fips/203/final", label: "FIPS 203" };
  if (a.startsWith("ML-DSA-") || a.startsWith("HashML-DSA-")) return { href: "https://csrc.nist.gov/pubs/fips/204/final", label: "FIPS 204" };
  if (a.startsWith("SLH-DSA-") || a.startsWith("HashSLH-DSA-")) return { href: "https://csrc.nist.gov/pubs/fips/205/final", label: "FIPS 205" };
  if (a === "LMS") return { href: "https://www.rfc-editor.org/rfc/rfc8554", label: "RFC 8554" };
  if (a.startsWith("XMSS")) return { href: "https://www.rfc-editor.org/rfc/rfc8391", label: "RFC 8391" };
  if (k.quantum_safe) return { href: "https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md", label: "pre-standard, oqs-provider" };
  return null;
}

type Cert = NonNullable<CryptoKey["certificate"]>;

/** Whether a certificate has expired or expires within the policy's window. */
const needsWarning = (c: Cert) => c.days_left != null && (c.days_left < 0 || !!c.expiring);

/** A warning triangle for a certificate that has expired or expires soon, else nothing. */
function ExpiryWarn({ c }: { c: Cert }) {
  const d = c.days_left;
  if (d == null || !needsWarning(c)) return null;
  const why = d < 0 ? `Expired on ${c.not_after}` : `Expires on ${c.not_after}, ${d} day${d === 1 ? "" : "s"} left`;
  return (
    <span className="cr-warn" title={why} role="img" aria-label={why}>
      <TriangleAlert size={14} color={d < 0 ? "var(--critical)" : "var(--warning)"} />
    </span>
  );
}

/** "Expired 12 days ago" or "34 days left". */
function Expiry({ c }: { c: Cert }) {
  if (!c.not_after) return <span className="muted">–</span>;
  const d = c.days_left;
  if (d == null) return <>{c.not_after}</>;
  const note = d < 0 ? `expired ${-d} day${d === -1 ? "" : "s"} ago` : c.expiring ? `${d} day${d === 1 ? "" : "s"} left` : "";
  return (
    <span className="st">
      <ExpiryWarn c={c} />{c.not_after}
      {note && <span className="muted">· {note}</span>}
    </span>
  );
}

/** The certificate a key was found in. */
function CertDetails({ c, weakSig }: { c: Cert; weakSig?: Finding }) {
  return (
    <div className="kv">
      <span>Subject</span><span>{c.subject || <span className="muted">–</span>}</span>
      <span>Issuer</span><span>{c.self_signed ? <span className="muted">self-signed</span> : c.issuer || <span className="muted">–</span>}</span>
      <span>Signature</span><span>{c.sig_alg}{c.sig_hash && ` with ${c.sig_hash.toUpperCase()}`}
        {weakSig && <span title={weakSig.detail}> · <GradeLabel g="broken" />
          <GradeRef name={(weakSig.evidence as { ref?: string }).ref} url={(weakSig.evidence as { ref_url?: string }).ref_url} /></span>}
        {c.self_signed && <span className="muted"> · not graded, self-signed</span>}</span>
      <span>CA</span><span>{c.is_ca ? "Yes" : "No"}</span>
      <span>Expires</span><span><Expiry c={c} /></span>
      <span>SHA-256</span><code className="vs">{c.sha256}</code>
    </div>
  );
}

const TEST_NOTE = "Every copy sits under a test, tests or testdata directory. Probably a fixture, but still shipped.";

function GradeLabel({ g, note }: { g: CryptoGrade; note?: string | null }) {
  return (
    <span className="st" title={GRADE[g].hint}>
      <i className="dot" style={{ background: GRADE[g].color }} />{GRADE[g].label}
      {note && <span className="muted">· {note}</span>}
    </span>
  );
}

/** The guidance a grade follows, as a chip linking to it when the policy names where it is published. */
function GradeRef({ name, url }: { name?: string | null; url?: string | null }) {
  if (!name) return null;
  const title = `The grade follows ${name}`;
  return url
    ? <a className="chip cr-ref" href={url} target="_blank" rel="noreferrer" title={title}>{name} ↗</a>
    : <span className="chip cr-ref" title={title}>{name}</span>;
}

/** The size column. A curve says more than its bit count; post-quantum names carry their own. */
function size(k: Pick<CryptoKey, "bits" | "curve" | "approximate">) {
  if (k.curve) return `${k.curve}${k.approximate ? " (est.)" : ""}`;
  return k.bits ? `${k.bits} bits` : "–";
}

/** Post-quantum or stateful hash-based, and graded ok. A key whose algorithm can't be read is never safe. */
const quantumSafe = (k: CryptoKey) => k.quantum_safe ?? (!k.quantum_vulnerable && k.grade === "ok");

/** Badges under the sheet's heading: whether a large quantum computer breaks the key, none for
 *  a flagged key, and whether it is test material. */
function Badges({ k }: { k: CryptoKey }) {
  const q = k.grade === "flagged" ? null : quantumSafe(k)
    ? <span className="chip cr-q safe" title="Not broken by a large quantum computer">Quantum-safe</span>
    : k.quantum_vulnerable ? <span className="chip cr-q unsafe" title="Broken by a large quantum computer">Quantum-unsafe</span> : null;
  const test = k.known_test_key ? `${k.known_test_key} test key, published with the library's source` : k.test_material ? TEST_NOTE : "";
  if (!q && !test) return null;
  return <div className="cr-flags">{q}{test && <span className="chip cr-q test" title={test}>Test</span>}</div>;
}

/** A key's paths, where its private key sits first, a binary among those first: a copy there is
 *  the worst exposure. A key with no private copy leads with a binary it is compiled into. The
 *  first path is the one the table shows and the sheet details. */
function ordered(k: CryptoKey, priv?: string[]) {
  const bins = [...new Set((k.embedded ?? []).map((e) => e.path))];
  const lead = priv?.length ? [...bins.filter((b) => priv.includes(b)), ...[...priv].sort()] : [];
  return [...new Set([...lead, ...bins, ...k.paths])];
}

/** The Location column. A module signer names the modules it signed, by file name since their
 *  directories are all alike. A trust store member names its own file when it has one, else its
 *  CN within the bundle. */
function Where({ k, store, order }: { k: CryptoKey; store?: { paths: string[] }; order: string[] }) {
  if (k.kind === "module-signer") {
    const more = (k.modules ?? k.paths.length) - 1;
    // Reports from before signers carried their modules only have the count.
    if (!k.paths.length) return <span className="ink2">{k.modules?.toLocaleString()} kernel module{k.modules === 1 ? "" : "s"}</span>;
    return (
      <span title={k.paths.slice(0, 20).join("\n") + (k.paths.length > 20 ? `\n… ${k.paths.length - 20} more` : "")}>
        <code>{k.paths[0].split("/").pop()}</code>{more > 0 && <span className="muted"> +{more.toLocaleString()} module{more === 1 ? "" : "s"}</span>}
      </span>
    );
  }
  const own = order.filter((p) => !store?.paths.includes(p));
  if (!own.length) {
    if (!store) return <span className="muted">–</span>;
    const cn = /(?:^|,)CN=([^,]+)/.exec(k.certificate?.subject ?? "")?.[1] ?? k.certificate?.subject;
    return <span title={k.certificate?.subject}><span className="muted">in bundle · </span>{cn || "certificate"}</span>;
  }
  return (
    <span title={k.paths.join("\n")}>
      <code>{own[0]}</code>{own.length > 1 && <span className="muted"> +{own.length - 1}</span>}
    </span>
  );
}

/** What a secret finding exposes, one group each, worst first. */
const EXPOSURE = [
  { id: "binary", label: "In binaries", color: "var(--critical)", hint: "Private keys compiled into a binary: anyone with the firmware can extract them" },
  { id: "clear", label: "Unencrypted", color: "var(--serious)", hint: "Private key files stored in the clear, including keys pasted into JSON" },
  { id: "token", label: "Tokens", color: "var(--warning)", hint: "API tokens and access keys: AWS, GitHub, GitLab, Slack, Google" },
  { id: "host", label: "Baked host keys", color: "var(--violet)", hint: "SSH host keys generated at build time, shared by every device flashed with the image" },
  { id: "encrypted", label: "Encrypted", color: "var(--neutral)", hint: "Passphrase-protected keys and password-protected keystores" },
] as const;
type Exposure = (typeof EXPOSURE)[number]["id"];

function exposureOf(f: Finding): Exposure {
  const e = f.evidence as { encrypted?: boolean; embedded?: boolean };
  if (isHostKey(f)) return "host";
  if (!KEY_CHECKS.has(f.check)) return "token";
  if (e.embedded) return "binary";
  return e.encrypted ? "encrypted" : "clear";
}

/** A secret with copies exposed in different ways counts under the one hardest to fix. A
 *  passphrase on one copy protects nothing when another sits in the clear. */
const RANK: Exposure[] = ["binary", "host", "clear", "token", "encrypted"];
const exposureOfSecret = (s: Secret) => {
  const xs = s.findings.map(exposureOf);
  return RANK.find((x) => xs.includes(x)) ?? "clear";
};

/** Secrets by what they expose, each counted once, as a donut, and the files holding the most copies. */
function SecretExposure({ list }: { list: Secret[] }) {
  const { n, files, copies } = useMemo(() => {
    const n: Record<Exposure, number> = { binary: 0, clear: 0, token: 0, host: 0, encrypted: 0 };
    const m = new Map<string, number>();
    let copies = 0;
    for (const s of list) {
      n[exposureOfSecret(s)]++;
      for (const f of s.findings) {
        m.set(f.path, (m.get(f.path) ?? 0) + 1);
        copies++;
      }
    }
    const files = [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    return { n, files, copies };
  }, [list]);
  const tests = list.filter((s) => s.findings.every((f) => (f.evidence as SecretEv).test_material)).length;
  const total = list.length;
  const slices = EXPOSURE.map((x) => ({ label: x.label, value: n[x.id], color: x.color }));
  return (
    <Card title="Exposure" className="span-6"
      hint={`${total.toLocaleString()} secret${total === 1 ? "" : "s"} · ${copies.toLocaleString()} cop${copies === 1 ? "y" : "ies"} in ${files.length.toLocaleString()} file${files.length === 1 ? "" : "s"}`}>
      {total === 0 ? <div className="empty">No secrets found.</div> : (
        <Donut slices={slices} center={total.toLocaleString()} centerLabel="Secrets">
          <p className="dn-hint" title={files.slice(0, 10).map(([p, k]) => `${k}  ${p}`).join("\n")}>
            Most copies in {files.slice(0, 2).map(([p, k]) => `${p.split("/").pop()} (${k})`).join(" · ")}
            {tests > 0 && <><br />{tests.toLocaleString()} in test directories</>}
          </p>
        </Donut>
      )}
    </Card>
  );
}

/** Grades as one strip with their counts, then the keys outside trust stores by algorithm. */
function KeyStrength({ inv, keys }: { inv: CryptoInventory; keys: CryptoKey[] }) {
  const s = inv.summary;
  const rows = useMemo(() => {
    const m = new Map<string, Record<CryptoGrade, number>>();
    for (const k of keys) {
      const r = m.get(k.label) ?? { broken: 0, flagged: 0, unknown: 0, ok: 0 };
      r[k.grade]++;
      m.set(k.label, r);
    }
    const total = (r: Record<CryptoGrade, number>) => GRADES.reduce((n, g) => n + r[g], 0);
    return [...m.entries()].map(([label, r]) => ({ label, r, n: total(r) }))
      .sort((a, b) => b.n - a.n || a.label.localeCompare(b.label));
  }, [keys]);
  const top = rows.slice(0, 6);
  const max = Math.max(1, ...top.map((x) => x.n));
  const notes = [
    s.trust_store > 0 && `${s.trust_store.toLocaleString()} in trust stores`,
    !!s.known_test_keys && `${s.known_test_keys.toLocaleString()} library test key${s.known_test_keys === 1 ? "" : "s"}`,
    !!s.expired_certs && `${s.expired_certs.toLocaleString()} certificate${s.expired_certs === 1 ? "" : "s"} expired`,
    !!s.expiring_certs && `${s.expiring_certs.toLocaleString()} expiring within ${s.expiry_warn_days ?? 90} days`,
  ].filter(Boolean);
  return (
    <Card title="Strength" className="span-6" hint={`${s.keys.toLocaleString()} key${s.keys === 1 ? "" : "s"} graded against NIST and CNSA`}>
      <div className="ig">
        <div className="ig-strip" role="img" aria-label={GRADES.map((g) => `${s[g]} ${GRADE[g].label.toLowerCase()}`).join(", ")}>
          {GRADES.map((g) => s[g] > 0 && <i key={g} style={{ flex: s[g], background: GRADE[g].color, minWidth: 4 }} title={`${s[g]} ${GRADE[g].label.toLowerCase()}`} />)}
          {s.keys === 0 && <i style={{ flex: 1, background: "var(--surface-2)" }} />}
        </div>
        <div className="sev-legend" style={{ marginTop: 10 }}>
          {GRADES.filter((g) => s[g] > 0).map((g) => (
            <span key={g} title={GRADE[g].hint}><i className="swatch" style={{ background: GRADE[g].color }} />{GRADE[g].label} <b className="num">{s[g]}</b></span>
          ))}
        </div>
        {top.length === 0 ? <div className="empty">{s.trust_store ? "No keys outside trust stores." : "No keys found."}</div> : (
          <div style={{ marginTop: 12 }}>
            {top.map((x) => (
              <div className="sr" key={x.label}>
                <code className="ellipsis" title={x.label}>{x.label}</code>
                <div className="stack" style={{ width: `max(${(100 * x.n) / max}%, 6px)` }}>
                  {GRADES.filter((g) => x.r[g]).map((g) => <i key={g} style={{ flex: x.r[g], background: GRADE[g].color }} title={`${x.r[g]} ${GRADE[g].label.toLowerCase()}`} />)}
                </div>
                <span className="n num">{x.n}</span>
              </div>
            ))}
            {rows.length > top.length && <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>+{rows.length - top.length} more algorithms</div>}
          </div>
        )}
        {notes.length > 0 && <p className="muted" style={{ margin: "12px 0 0", fontSize: 12 }}>{notes.join(" · ")}</p>}
      </div>
    </Card>
  );
}

type SecretEv = {
  key_id?: string; sha256?: string; test_material?: boolean; offset?: number;
  alg?: string; bits?: number | null; curve?: string | null; grade?: CryptoGrade;
};


const SECRET_KIND: Record<string, string> = {
  "secrets.private-key": "Private key", "secrets.private-key-json": "Private key in JSON",
};

/** The finding a secret with no key shows: its private key finding if it has one. An older
 *  report's host key also has a baked-host-key finding. */
const leadOf = (s: Secret) => s.findings.find((f) => KEY_CHECKS.has(f.check)) ?? s.findings[0];

/** The Kind column: a key finding by its check, a token by its title ("AWS access key ID"). */
const secretKind = (s: Secret) => s.findings.some(isHostKey) ? "Baked host key" : SECRET_KIND[leadOf(s).check] ?? leadOf(s).title;

function useEscape(onClose: () => void) {
  useEffect(() => {
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onClose]);
}

/** A secret that isn't a key we could read: a token, a password, a key we couldn't parse. */
function SecretSheet({ s, onClose }: { s: Secret; onClose: () => void }) {
  useEscape(onClose);
  const f = leadOf(s);
  const e = f.evidence as SecretEv;
  const details = [...new Set(s.findings.map((x) => x.detail).filter(Boolean))];
  return (
    <div className="overlay" onClick={onClose}>
      <aside className="sheet cve-sheet" onClick={(ev) => ev.stopPropagation()} role="dialog" aria-label={f.title}>
        <button className="icon-btn x" onClick={onClose} aria-label="Close"><X size={15} /></button>
        <div className="muted" style={{ fontSize: 12, textTransform: "uppercase", letterSpacing: 0.5 }}>{s.findings.some(isHostKey) ? "Baked host key" : SECRET_KIND[f.check] ?? "Token"}</div>
        <h3>{f.title}</h3>
        <h4>Details</h4>
        <div className="kv">
          <span>Path</span><code className="vs">{f.path}</code>
          {e.offset != null && <><span>Offset</span><span className="num">0x{e.offset.toString(16)} <span className="muted">({e.offset.toLocaleString()})</span></span></>}
          {details.length > 0 && <><span>Detail</span><span>{details.join(" ")}</span></>}
          {e.grade && <><span>Grade</span><span><GradeLabel g={e.grade} /></span></>}
          {e.alg && <><span>Key</span><span>{e.alg}{e.curve || e.bits ? ` · ${size({ bits: e.bits ?? null, curve: e.curve ?? null, approximate: false })}` : ""}</span></>}
          {e.sha256 && <><span>SHA-256</span><code className="vs">{e.sha256}</code></>}
          {e.test_material && <><span>Test</span><span>{TEST_NOTE}</span></>}
        </div>
      </aside>
    </div>
  );
}

/** A small, muted link to where a post-quantum or hash-based algorithm is specified. */
function Spec({ k }: { k: CryptoKey }) {
  const s = specFor(k);
  if (!s) return null;
  return <a className="cr-spec" href={s.href} target="_blank" rel="noreferrer" title={`Specification: ${s.label}`}>{s.label} ↗</a>;
}

/** The key's hash: the SubjectPublicKeyInfo's SHA-256, or for a key with no SPKI (GOST, Ed448,
 *  post-quantum private keys) the SHA-256 of its encoding, which is what its inventory id holds. */
function KeyHash({ k }: { k: CryptoKey }) {
  if (k.spki_sha256) return <><span>SPKI SHA-256</span><code className="vs">{k.spki_sha256}</code></>;
  if (k.id.startsWith("sha256:")) return <><span>Key SHA-256</span><code className="vs" title="No SPKI, this hashes the key's own encoding">{k.id.slice(7)}</code></>;
  return null;
}

/** Shows the first 50 rows, then more in steps of 200: a module signer or a CA can turn up at thousands of paths. */
function usePaged<T>(rows: T[]) {
  const [n, setN] = useState(50);
  const more = rows.length > n && (
    <button className="share-link" onClick={() => setN(n + 200)}>Show {Math.min(200, rows.length - n).toLocaleString()} more</button>
  );
  return { rows: rows.slice(0, n), more };
}

function ModuleList({ k }: { k: CryptoKey }) {
  const page = usePaged(k.paths);
  return (<>
    <h4>Signed modules <span className="num">({k.paths.length.toLocaleString()})</span></h4>
    {page.rows.map((p) => <div key={p} className="cr-path"><code>{p}</code></div>)}
    {page.more}
  </>);
}

/** A kind as a noun in a chip, such as "DER public key". Acronyms keep their case. */
const NOUN: Record<CryptoKind, string> = {
  "private-key": "private key", "public-key": "public key", certificate: "certificate", "certificate-request": "certificate request",
  "dh-parameters": "DH parameters", "pgp-public-key": "PGP public key", "ssh-public-key": "SSH public key", "module-signer": "module signer",
};

/** What holds the key at a path, as chips: its form, what a binary's copies are, then whether
 *  the copy there is encrypted or on a security key. Older reports don't say what holds it. */
function Forms({ k, p, f, skip, copies = [] }: { k: CryptoKey; p: string; f?: Finding; skip?: string[]; copies?: Copy[] }) {
  const forms = k.found_in?.find((x) => x.path === p)?.forms ?? [];
  const tags: [string, string][] = forms.filter((x) => !skip?.includes(x)).map((x) => [x, ""]);
  for (const e of copies) {
    const name = e.kind ? `${e.format} ${NOUN[e.kind]}` : e.format;
    if (!tags.some(([t]) => t === name)) tags.push([name, ""]);
  }
  if ((f?.evidence as { encrypted?: boolean } | undefined)?.encrypted) tags.push(["Encrypted", "Protected by a passphrase or password"]);
  if (k.security_key && forms.some((x) => x.startsWith("SSH"))) tags.push(["Security key", "The private half lives on a FIDO security key, not in the image"]);
  return <>{tags.map(([t, why]) => <span key={t} className="chip" title={why || undefined}>{t}</span>)}</>;
}

type Copy = NonNullable<CryptoKey["embedded"]>[number];

/** One copy of the key inside a binary: what it is, where it sits and the hash of its bytes there. */
function EmbedCopy({ e, k, f, path = true }: { e: Copy; k: CryptoKey; f?: Finding; path?: boolean }) {
  return (
    <div className="kv cr-embed">
      {path && <><span>{isLibrary(k, e.path) ? "Library" : "Binary"}</span>
        <span className="cr-forms"><code className="vs">{e.path}</code><Forms k={k} p={e.path} f={f} skip={["Binary", "Library"]} copies={[e]} /></span></>}
      <span>File offset</span><span className="num" title="Bytes from the start of the file">0x{e.offset.toString(16)} <span className="muted">({e.offset.toLocaleString()})</span></span>
      {e.section && <><span>Section</span><span className="num"><code>{e.section}</code> + 0x{(e.section_offset ?? 0).toString(16)}</span></>}
      <span>Length</span><span className="num">{e.length.toLocaleString()} bytes</span>
      <span>SHA-256</span>{e.sha256 === k.spki_sha256
        ? <span className="muted" title="This copy is the public key's SPKI itself">Same as SPKI SHA-256</span>
        : <code className="vs" title="SHA-256 of the bytes at this offset">{e.sha256}</code>}
    </div>
  );
}

const isLibrary = (k: CryptoKey, p: string) => !!k.found_in?.find((x) => x.path === p)?.forms.includes("Library");

/** "Expired 12 days ago" or "Expires in 30 days", with its warning, for a certificate that needs one. */
function ExpiryLine({ c }: { c: Cert }) {
  const d = c.days_left;
  if (d == null || !needsWarning(c)) return null;
  return (
    <span className="cr-line st"><ExpiryWarn c={c} />
      {d < 0 ? `Expired ${-d} day${d === -1 ? "" : "s"} ago` : `Expires in ${d} day${d === 1 ? "" : "s"}`}</span>
  );
}

/** One place the key also turns up. A binary opens to its copies, the certificate's file to the
 *  certificate. Anything else has nothing more to show. */
function FoundCard({ p, k, f, weakSig }: { p: string; k: CryptoKey; f?: Finding; weakSig?: Finding }) {
  const hash = (f?.evidence as SecretEv | undefined)?.sha256;
  const [open, setOpen] = useState(false);
  const copies = (k.embedded ?? []).filter((e) => e.path === p);
  const cert = k.certificate?.path === p ? k.certificate : null;
  const more = copies.length > 0 || !!cert;
  const toggle = more ? { role: "button", tabIndex: 0, "aria-expanded": open, onClick: () => setOpen(!open),
    onKeyDown: (e: React.KeyboardEvent) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); setOpen(!open); } } } : {};
  return (
    <div className={`comp cr-found ${more ? "clickable" : ""}`} {...toggle}>
      {more && <ChevronRight size={14} className={`cr-chev ${open ? "down" : ""}`} />}
      <code>{p}</code>
      <span className="cr-forms"><Forms k={k} p={p} f={f} copies={copies} /></span>
      {cert && <ExpiryLine c={cert} />}
      {hash && <code className="muted cr-hash" title={`SHA-256 of the key there: ${hash}`}>{hash.slice(0, 12)}…</code>}
      {open && (
        <div className="cr-more" onClick={(e) => e.stopPropagation()}>
          {copies.map((e) => <EmbedCopy key={e.offset} e={e} k={k} path={false} />)}
          {cert && <CertDetails c={cert} weakSig={weakSig} />}
        </div>
      )}
    </div>
  );
}

/** Paths a key turns up at besides the one the sheet details, each named by what holds the key
 *  there, with the hash of the secret found there. */
function AlsoFound({ title, paths, k, linked, weakSig }: { title: string; paths: string[]; k: CryptoKey; linked: Finding[]; weakSig?: Finding }) {
  const page = usePaged(paths);
  return (<>
    <h4>{title} <span className="num">({paths.length.toLocaleString()})</span></h4>
    {page.rows.map((p) => (
      <FoundCard key={p} p={p} k={k} weakSig={weakSig} f={linked.find((f) => f.path === p)} />
    ))}
    {page.more}
  </>);
}

function KeySheet({ k, order, priv, secrets, byId, keys, weakSig, onClose }: {
  k: CryptoKey; order: string[]; priv?: string[]; secrets: Finding[]; byId: Map<string, CryptoKey>; keys: CryptoKey[];
  weakSig?: Finding; onClose: () => void;
}) {
  useEscape(onClose);
  const c = k.certificate;
  const linked = secrets.filter((f) => keyOf(f, byId, keys)?.id === k.id);
  const modules = k.kind === "module-signer";
  // The sheet details the place the table shows, a binary's copies or a file's path. The rest are listed after.
  const first = modules ? undefined : order[0];
  const copies = (k.embedded ?? []).filter((e) => e.path === first);
  const primary = copies.length ? undefined : first;
  // What sits at that place, for its heading. Older reports don't say what a binary copy is.
  // Where the private key sits: its secret findings say, and so does what the key is at each
  // path, which also covers a library's own test key that has no finding.
  const privAt = new Set([...(priv ?? []), ...(k.found_in ?? []).filter((x) => x.kinds?.includes("private-key")).map((x) => x.path),
    ...(k.embedded ?? []).filter((e) => e.kind === "private-key").map((e) => e.path)]);
  const kindAt = first ? k.found_in?.find((x) => x.path === first)?.kinds?.[0] : undefined;
  const holds = first && privAt.has(first) ? "Private key" : kindAt === "dh-parameters" || (!kindAt && k.kind === "dh-parameters") ? "DH parameters" : "Public key";
  const isCert = !!primary && (c?.path === primary || kindAt === "certificate");
  const also = modules ? [] : k.paths.filter((p) => p !== first);
  // A secret's other places split in two: where its private key sits, and where only its public
  // half does. Rotating the key means changing both.
  const privAlso = also.filter((p) => privAt.has(p));
  const pubAlso = also.filter((p) => !privAt.has(p));
  // The certificate opens from its file's card when that is listed, else it gets its own section.
  const certOwn = c && !(c.path && also.includes(c.path)) ? c : null;
  return (
    <div className="overlay" onClick={onClose}>
      <aside className="sheet cve-sheet" onClick={(e) => e.stopPropagation()} role="dialog" aria-label={k.label}>
        <button className="icon-btn x" onClick={onClose} aria-label="Close"><X size={15} /></button>
        <div className="muted" style={{ fontSize: 12, textTransform: "uppercase", letterSpacing: 0.5 }}>{KIND[k.kind]}</div>
        <h3><code style={{ fontSize: 15 }}>{k.label}</code></h3>
        <Badges k={k} />

        <h4>Details</h4>
        <div className="kv">
          <span>Grade</span><span><GradeLabel g={k.grade} note={k.note} />{k.rule && <span className="muted"> ({k.rule})</span>}<GradeRef name={k.ref} url={k.ref_url} /></span>
          {k.why && <><span>Why</span><span>{k.why}</span></>}
          {k.known_test_key && <><span>Known test key</span><span>{k.known_test_key}, published with the library's source</span></>}
          <span>Algorithm</span><span>{k.alg}<Spec k={k} /></span>
          <span>Size</span><span>{size(k)}{k.curve && k.bits ? ` · ${k.bits} bits` : ""}</span>
          {k.kinds.length > 1 && <><span>Found as</span><span>{k.kinds.map((x) => KIND[x]).join(", ")}</span></>}
          <KeyHash k={k} />
        </div>

        {k.pgp && (<>
          <h4>OpenPGP</h4>
          <div className="kv">
            <span>Fingerprint</span><code className="vs">{k.pgp.fingerprint.replace(/(.{4})/g, "$1 ").trim()}</code>
            {k.pgp.uid && <><span>User ID</span><span>{k.pgp.uid}</span></>}
            <span>Version</span><span>v{k.pgp.version}{k.pgp.subkey ? ", subkey" : ""}</span>
            <span>Created</span><span>{k.pgp.created}</span>
          </div>
        </>)}

        {(copies.length > 0 || primary) && (<>
          <h4>{holds} found in{copies.length > 1 && <span className="num"> ({copies.length} copies)</span>}</h4>
          {copies.map((e) => <EmbedCopy key={e.offset} e={e} k={k} f={linked.find((f) => f.path === e.path)} />)}
          {primary && (
            <div className="kv">
              <span>{isCert ? "Certificate" : "File"}</span><span className="cr-forms"><code className="vs">{primary}</code><Forms k={k} p={primary} f={linked.find((f) => f.path === primary)} /></span>
            </div>
          )}
        </>)}

        {certOwn && (<>
          <h4>Certificate</h4>
          <CertDetails c={certOwn} weakSig={weakSig} />
        </>)}

        {k.kind === "module-signer" && (<>
          <h4>Module signing</h4>
          <div className="kv">
            <span>Signer</span><span>{k.signer}</span>
            <span>Digest</span><span>{k.digest}</span>
            {!k.paths.length && <><span>Modules</span><span className="num">{k.modules?.toLocaleString()}</span></>}
            {k.approximate && <><span>Note</span><span>The signature holds no key, the curve is estimated from its size.</span></>}
          </div>
        </>)}

        {privAlso.length > 0 && <AlsoFound title="Private key also in" paths={privAlso} k={k} linked={linked} weakSig={weakSig} />}
        {pubAlso.length > 0 && <AlsoFound title={privAt.size ? "Public key in" : "Also found in"} paths={pubAlso} k={k} linked={linked} weakSig={weakSig} />}
        {modules && k.paths.length > 0 && <ModuleList k={k} />}
      </aside>
    </div>
  );
}

/** A secret with no inventory row. A private key finding still carries the strength it was read with. */
function SecretRow({ s, sel, onOpen }: { s: Secret; sel: boolean; onOpen: () => void }) {
  const f = leadOf(s);
  const e = f.evidence as SecretEv;
  const dash = <span className="muted">–</span>;
  return (
    <tr className={`clickable ${sel ? "sel" : ""}`} onClick={onOpen} title={f.title}>
      <td className="ellipsis" style={{ maxWidth: 360 }}><code>{f.path}</code></td>
      <td>{e.alg ? <code>{e.alg}</code> : dash}</td>
      <td className="ink2">{e.alg ? size({ bits: e.bits ?? null, curve: e.curve ?? null, approximate: false }) : dash}</td>
      <td>{e.grade ? <GradeLabel g={e.grade} /> : dash}</td>
      <td>{secretKind(s)}</td>
    </tr>
  );
}

type Store = CryptoInventory["trust_stores"][number];
type Item =
  | { t: "secret"; s: Secret; i: number }
  | { t: "key"; k: CryptoKey; store?: Store }
  | { t: "store"; s: Store; members: CryptoKey[] };

export default function Crypto({ r }: { r: Report }) {
  const inv = r.crypto_inventory;
  const secrets = useMemo(() => r.findings.filter((f) => f.check.startsWith("secrets.")), [r]);
  const secretList = useMemo(() => secretsOf(r), [r]);
  // Weak certificate signatures by certificate hash, the sheet can show the finding's verdict.
  const weakSigs = useMemo(() => new Map(r.findings.filter((f) => f.check === "crypto.weak-cert-signature")
    .map((f) => [(f.evidence as { cert_sha256?: string }).cert_sha256 ?? "", f])), [r]);
  const keys = useMemo(() => inv?.keys ?? [], [inv]);
  const byId = useMemo(() => new Map(keys.map((k) => [k.id, k])), [keys]);
  // A private key's findings live on its key's row. What's left has no key to show.
  const loose = useMemo(() => secretList.filter((s) => !s.key), [secretList]);
  const [q, setQ] = useState("");
  const [grade, setGrade] = useState("all");
  const [kind, setKind] = useState("all");
  // Secrets: private keys and the other secrets. All: every key and certificate.
  const [scope, setScope] = useState<"secrets" | "all">("secrets");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [sheet, setSheet] = useState<CryptoKey | null>(null);
  const [secret, setSecret] = useState<Secret | null>(null);

  // Where each key's private key sits, from its secret findings. A key's row leads with those.
  const privAt = useMemo(() => {
    const m = new Map<string, string[]>();
    for (const f of secrets) {
      const k = keyOf(f, byId, keys);
      if (k && !m.get(k.id)?.includes(f.path)) m.set(k.id, [...(m.get(k.id) ?? []), f.path]);
    }
    return m;
  }, [secrets, byId, keys]);
  // The Secrets view counts only the places a private key sits, as its sheet lists them.
  const order = (k: CryptoKey) => {
    const priv = privAt.get(k.id);
    const all = ordered(k, priv);
    return scope === "secrets" && priv?.length ? all.filter((p) => priv.includes(p)) : all;
  };
  // A key is a secret when its private key ships, as its secret findings say. A library's own
  // test key has none: it is published with the library's source.
  const isSecret = (k: CryptoKey) => privAt.has(k.id);
  const inScope = (k: CryptoKey) => scope === "all" || isSecret(k);
  const needle = q.trim().toLowerCase();
  const standalone = useMemo(() => keys.filter((k) => !k.trust_store), [keys]);
  // What the headline counts: no trust store members and no libraries' own test keys.
  const counted = useMemo(() => standalone.filter((k) => !k.known_test_key), [standalone]);
  // The table's own rows: keys outside trust stores, and a trust store certificate whose private key ships.
  const listed = useMemo(() => keys.filter((k) => !k.trust_store || privAt.has(k.id)), [keys, privAt]);
  const [qsafe, setQsafe] = useState(false);

  // Trust store members fold under their bundle, a CA bundle reads as one row until opened.
  const items = useMemo(() => {
    const match = (k: CryptoKey) => inScope(k) && (grade === "all" || k.grade === grade) && (kind === "all" || k.kind === kind) &&
      (!qsafe || quantumSafe(k)) &&
      (!needle || k.label.toLowerCase().includes(needle) || k.alg.toLowerCase().includes(needle) ||
        k.paths.some((p) => p.toLowerCase().includes(needle)) || !!k.certificate?.subject.toLowerCase().includes(needle) ||
        !!k.signer?.toLowerCase().includes(needle));
    // A secret's grade is its key's, when it carries one, a grade filter keeps those.
    const matchSecret = (s: Secret) => !qsafe && (grade === "all" || (leadOf(s).evidence as SecretEv).grade === grade) &&
      (kind === "all" || kind === "secret") &&
      (!needle || s.findings.some((f) => f.path.toLowerCase().includes(needle) || f.title.toLowerCase().includes(needle)));
    // What the image itself carries comes first, its secrets before the keys that aren't.
    // Test material, keys in test directories and libraries' own test keys alike, goes last,
    // after the trust stores, whatever its grade.
    const others = loose.map((s, i) => ({ t: "secret" as const, s, i })).filter((x) => matchSecret(x.s));
    const isTest = (x: { s: Secret }) => !!(leadOf(x.s).evidence as SecretEv).test_material;
    const rows = (test: boolean, secret: boolean) => listed.filter((k) => k.test_material === test && isSecret(k) === secret && match(k))
      .map((k) => ({ t: "key" as const, k }));
    const out: Item[] = [...others.filter((x) => !isTest(x)), ...rows(false, true), ...rows(false, false)];
    // The Secrets view leaves trust stores out. A member whose private key ships has its own row above.
    for (const s of scope === "all" ? inv?.trust_stores ?? [] : []) {
      const members = keys.filter((k) => k.trust_store && k.paths.some((p) => s.paths.includes(p)) && match(k));
      if (!members.length) continue;
      out.push({ t: "store", s, members });
      if (open.has(s.sha256)) out.push(...members.map((k) => ({ t: "key" as const, k, store: s })));
    }
    out.push(...rows(true, true), ...rows(true, false), ...others.filter(isTest));
    return out;
  }, [keys, listed, loose, inv, needle, grade, kind, qsafe, open, scope, privAt]);
  const page = usePage(items, `${needle}|${grade}|${kind}|${qsafe}|${scope}`, true); // fixed at 10 rows, pager always shown

  const pool = keys.filter(inScope);
  const count = (f: (k: CryptoKey) => boolean) => pool.filter(f).length;
  const total = pool.length + loose.length;
  const secretCount = secretList.length;
  const gradeOpts = [{ value: "all", label: "All", n: total },
    ...GRADES.map((g) => ({ value: g, label: GRADE[g].label,
      n: count((k) => k.grade === g) + loose.filter((s) => (leadOf(s).evidence as SecretEv).grade === g).length })).filter((o) => o.n > 0)];
  const kindOpts = [{ value: "all", label: "All", n: total },
    ...(Object.keys(KIND) as CryptoKind[]).map((x) => ({ value: x, label: KIND[x], n: count((k) => k.kind === x) })).filter((o) => o.n > 0),
    ...(loose.length ? [{ value: "secret", label: "Others", n: loose.length }] : [])];
  const toggle = (sha: string) => setOpen((o) => { const n = new Set(o); if (n.has(sha)) n.delete(sha); else n.add(sha); return n; });
  // Distinct keys and secrets: a root in two trust stores counts once, as it does in the total.
  const shown = useMemo(() => {
    const ids = new Set<string>();
    let n = 0;
    for (const it of items) {
      if (it.t === "secret") n++;
      else if (it.t === "key") ids.add(it.k.id);
      else for (const k of it.members) ids.add(k.id);
    }
    return n + ids.size;
  }, [items]);
  // An open trust store can run past a page. Its later pages start with a reminder of whose members they are.
  const lead = page.rows[0];
  const continued = lead?.t === "key" ? lead.store : undefined;

  return (
    <div className="grid">
      <section className="card span-12">
        <PageHead title="Secrets" note="Leaked secrets and key strength." />
      </section>
      <SecretExposure list={secretList} />
      {inv && <KeyStrength inv={inv} keys={counted} />}

      <div className="span-12">
        {!inv && <div className="card empty">This report predates the crypto inventory, keys aren't graded. Rescan to see them.</div>}
        <div className="toolbar">
          {inv && (
            <div className="seg" role="group" aria-label="Show">
              <button className={scope === "secrets" ? "on" : ""} aria-pressed={scope === "secrets"} onClick={() => setScope("secrets")}
                title="Private keys, tokens and the other secrets, with only the places a private key sits">
                Secrets <span className="num muted">{secretCount.toLocaleString()}</span></button>
              <button className={scope === "all" ? "on" : ""} aria-pressed={scope === "all"} onClick={() => setScope("all")}
                title="Every key and certificate, public keys included, each led by where its private key sits">
                All <span className="num muted">{(keys.length + loose.length).toLocaleString()}</span></button>
            </div>
          )}
          <SearchBox value={q} onChange={setQ} placeholder="Path, algorithm, subject or signer" />
          <Dropdown label="Grade" value={grade} options={gradeOpts} onChange={setGrade} />
          <Dropdown label="Kind" value={kind} options={kindOpts} onChange={setKind} />
          {inv && <Switch label="Quantum safe" on={qsafe} onChange={setQsafe} title="Only keys built to resist a quantum computer: ML-DSA, SLH-DSA, ML-KEM and their composite forms, LMS, XMSS, and pre-standard schemes such as Falcon" />}
          <span className="spacer" />
          <span className="muted num" title="Keys and secrets; a trust store counts its certificates">{shown.toLocaleString()} of {total.toLocaleString()}</span>
          {r.cbom && (
            // The CBOM sits beside index.html, so a relative link finds it.
            <a className="fchip" href={r.cbom} download style={{ textDecoration: "none" }} title="Every algorithm, key and certificate as a CycloneDX CBOM">
              <Download size={13} /> CBOM
            </a>
          )}
        </div>
        <div className="table-wrap">
          <table className="cr-table">
            <thead>
              <tr><th>Location</th><th>Algorithm</th><th>Size</th><th>Grade</th><th>Kind</th></tr>
            </thead>
            <tbody ref={page.bodyRef}>
              {continued && (
                <tr className="clickable cr-store cr-cont" onClick={() => toggle(continued.sha256)} aria-expanded>
                  <td colSpan={5}>
                    <span className="cr-store-h">
                      <ChevronRight size={14} className="cr-chev down" />
                      <b>Trust store</b><code>{continued.paths[0]}</code><span className="muted">continued</span>
                    </span>
                  </td>
                </tr>
              )}
              {page.rows.map((it) => it.t === "store" ? (
                <tr key={`store:${it.s.sha256}`} className="clickable cr-store" onClick={() => toggle(it.s.sha256)} aria-expanded={open.has(it.s.sha256)}>
                  <td colSpan={5}>
                    <span className="cr-store-h">
                      <ChevronRight size={14} className={`cr-chev ${open.has(it.s.sha256) ? "down" : ""}`} />
                      <b>Trust store</b>
                      <code title={it.s.paths.join("\n")}>{it.s.paths[0]}</code>
                      {it.s.paths.length > 1 && <span className="muted">+{it.s.paths.length - 1} cop{it.s.paths.length === 2 ? "y" : "ies"}</span>}
                      <span className="muted num">{it.members.length.toLocaleString()} of {it.s.certs.toLocaleString()} certificates</span>
                      {GRADES.filter((g) => it.members.some((k) => k.grade === g)).map((g) => (
                        <span key={g} className="st num" title={GRADE[g].hint}><i className="dot" style={{ background: GRADE[g].color }} />{it.members.filter((k) => k.grade === g).length}</span>
                      ))}
                      {!!it.s.expired && <span className="chip" title="Certificates past their notAfter date on the scan date">{it.s.expired} expired</span>}
                      {it.s.test_material && <span className="chip" title={TEST_NOTE}>Test</span>}
                    </span>
                  </td>
                </tr>
              ) : it.t === "secret" ? (
                <SecretRow key={`secret:${it.i}`} s={it.s} sel={secret === it.s} onOpen={() => setSecret(it.s)} />
              ) : (
                <tr key={`${it.store ? "in:" : ""}${it.k.id}`} className={`clickable ${it.store ? "cr-nested" : ""} ${sheet?.id === it.k.id ? "sel" : ""}`} onClick={() => setSheet(it.k)}>
                  <td className="ellipsis" style={{ maxWidth: 360 }}><Where k={it.k} store={it.store} order={order(it.k)} /></td>
                  <td><code>{it.k.alg}</code></td>
                  <td className="ink2">{size(it.k)}</td>
                  <td><GradeLabel g={it.k.grade} note={it.k.note} /></td>
                  <td title={it.k.kinds.map((x) => KIND[x]).join(", ")}>{KIND[it.k.kind]}{it.k.kinds.length > 1 && <span className="muted"> +{it.k.kinds.length - 1}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {items.length === 0 && <div className="empty">{qsafe && total ? "No quantum-safe keys in this image." : total ? "Nothing matches these filters." :
            "No secrets, keys or certificates found."}</div>}
        </div>
        {items.length > 0 && page.pager}
      </div>
      {sheet && <KeySheet k={sheet} order={order(sheet)} priv={privAt.get(sheet.id)} secrets={secrets} byId={byId} keys={keys} weakSig={weakSigs.get(sheet.certificate?.sha256 ?? "")} onClose={() => setSheet(null)} />}
      {secret && <SecretSheet s={secret} onClose={() => setSecret(null)} />}
    </div>
  );
}
