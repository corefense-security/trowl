import type { CryptoKey, Finding, Report } from "./types";

/** Findings about a key. Tokens can sit in the same file as a key, but they aren't about it. */
export const KEY_CHECKS = new Set(["secrets.private-key", "secrets.private-key-json", "secrets.baked-host-key"]);

/** The key a secret finding is about: by key id, or by path for a host key finding that carries none. */
export function keyOf(f: Finding, byId: Map<string, CryptoKey>, keys: CryptoKey[]) {
  if (!KEY_CHECKS.has(f.check)) return undefined;
  const k = byId.get((f.evidence as { key_id?: string }).key_id ?? "") ?? keys.find((x) => x.private_key && x.paths.includes(f.path));
  return k && !k.trust_store ? k : undefined;
}

/** One secret: a key with the findings for each place its private key sits, or a finding with no key, such as a token. */
export type Secret = { key?: CryptoKey; findings: Finding[] };

/** The image's secrets, each counted once however many copies it has. */
export function secretsOf(r: Report): Secret[] {
  const keys = r.crypto_inventory?.keys ?? [];
  const byId = new Map(keys.map((k) => [k.id, k]));
  const out: Secret[] = [];
  const at = new Map<string, Secret>();
  for (const f of r.findings) {
    if (!f.check.startsWith("secrets.")) continue;
    const key = keyOf(f, byId, keys);
    if (!key) {
      out.push({ findings: [f] });
      continue;
    }
    let s = at.get(key.id);
    if (!s) {
      s = { key, findings: [] };
      at.set(key.id, s);
      out.push(s);
    }
    s.findings.push(f);
  }
  return out;
}
