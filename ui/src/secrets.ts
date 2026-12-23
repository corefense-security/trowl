import type { CryptoKey, Finding, Report } from "./types";

/** Findings about a key. Tokens can sit in the same file as a key, but they aren't about it. */
export const KEY_CHECKS = new Set(["secrets.private-key", "secrets.private-key-json"]);

/** Reports from older versions flag a host key with this check, beside its secrets.private-key finding. */
const LEGACY_HOST_KEY = "secrets.baked-host-key";

/** An SSH host key baked into the image. */
export const isHostKey = (f: Finding) => f.check === LEGACY_HOST_KEY || !!(f.evidence as { host_key?: boolean }).host_key;

/** The key a secret finding is about: by key id, or by path for a key we couldn't parse. A trust
 *  store certificate counts too, when its private key ships. */
export function keyOf(f: Finding, byId: Map<string, CryptoKey>, keys: CryptoKey[]) {
  if (!KEY_CHECKS.has(f.check)) return undefined;
  return byId.get((f.evidence as { key_id?: string }).key_id ?? "") ?? keys.find((x) => x.private_key && x.paths.includes(f.path));
}

/** One secret: a key with the findings for each place its private key sits, or a finding with no key, such as a token. */
export type Secret = { key?: CryptoKey; findings: Finding[] };

/** The image's secrets, each counted once however many copies it has. */
export function secretsOf(r: Report): Secret[] {
  const keys = r.crypto_inventory?.keys ?? [];
  const byId = new Map(keys.map((k) => [k.id, k]));
  // Older reports: a host key file's private key findings and its baked-host-key finding are one secret.
  const hostPaths = new Set(r.findings.filter((f) => f.check === LEGACY_HOST_KEY).map((f) => f.path));
  const out: Secret[] = [];
  const at = new Map<string, Secret>();
  const add = (id: string, f: Finding, key?: CryptoKey) => {
    let s = at.get(id);
    if (!s) {
      s = { key, findings: [] };
      at.set(id, s);
      out.push(s);
    }
    s.findings.push(f);
  };
  for (const f of r.findings) {
    if (!f.check.startsWith("secrets.")) continue;
    const key = keyOf(f, byId, keys);
    if (key) add(key.id, f, key);
    else if (hostPaths.has(f.path) && (f.check === LEGACY_HOST_KEY || KEY_CHECKS.has(f.check))) add(`host:${f.path}`, f);
    else out.push({ findings: [f] });
  }
  return out;
}
