export interface Finding {
  check: string;
  path: string;
  title: string;
  detail: string;
  evidence: Record<string, unknown>;
}

export interface Fortify {
  fortified: number;
  unfortified: number;
  checked?: string[];
  mixed?: string[];
  unchecked?: string[];
}

export interface Binary {
  path: string;
  kind: string;
  arch: string;
  static: boolean;
  nx?: boolean;
  pie?: boolean | null;
  relro?: "none" | "partial" | "full";
  canary?: boolean;
  fortify?: Fortify;
  rpath?: string[];
  runpath?: string[];
  stripped?: boolean;
  cf_protection?: Record<string, boolean> | null;
  /** No symbol names to check canary/FORTIFY against. A stripped dynamic binary keeps
   *  .dynsym, so this is almost always a stripped static binary. */
  no_symbols?: boolean;
  /** From the image itself. Absent if it couldn't be read. */
  mode?: number;
  uid?: number;
  gid?: number;
}

export interface GraphNode {
  id: string;
  name: string;
  version: string;
  role: "recipe" | "package";
  purl: string;
  cpes: string[];
  status: string;
  files?: {
    declared: number;
    present: number;
    modified: number;
    missing: number;
    modified_paths: string[];
    missing_paths: string[];
  } | null;
  cves: { id: string; vex: string }[];
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: "generates" | "runtime" | "build";
}

/** trowl sets "review" when the version is in range but the kernel tree couldn't trace the CVE's files. */
/** Trowl uses the OpenVEX status names. "unknown" means the SBOM lists the CVE without a status. */
export type CveStatus = "affected" | "review" | "under_investigation" | "not_affected" | "fixed" | "unknown";
export type Shipped = "yes" | "build" | "no" | "unknown";

export interface CveCarrier {
  name: string;
  version: string;
  shipped: Shipped;
  status: CveStatus;
  notes: string;
  kernel: boolean;
  /** Where the status comes from. That is the SBOM's own VEX, trowl's version match or the --vex file. */
  source?: "sbom" | "version-match" | "vex";
  /** The --vex file's statement. When set it decides the status. */
  vex?: CveVex;
  /** The SBOM lists the CVE without a status and trowl's version match set one. */
  sbom_unstated?: boolean;
  /** Matched by package name alone. The SBOM gives no vendor, so it may be another product. */
  name_only?: boolean;
  /** First upstream version with the fix, from the CVE record. "" if the record gives none. */
  fixed_in?: string;
  /** Kernel only: the commit for fixed_in, whether fixed_in is the backport to this kernel's
   *  stable series, and the mainline fix. */
  fix_commit?: string;
  backport?: boolean;
  mainline?: string;
  mainline_commit?: string;
  /** Earliest stable release with the fix, when it isn't a backport to this series. */
  stable?: string;
  stable_commit?: string;
  /** Kernel only: trowl's own VEX verdict from the kernel tree, set when --kernel-tree ran. */
  assessment?: CveAssessment;
  /** Set when there is no SBOM or package database. The files the version was read from
   *  ("/usr/sbin/sshd"). */
  found_in?: string[];
}

/** A statement from the --vex file (OpenVEX) on this CVE and component. */
export interface CveVex {
  status: "affected" | "not_affected" | "fixed" | "under_investigation";
  justification: string;
  impact: string;
  action: string;
  notes: string;
  /** The product or subcomponent ID the statement named. */
  product: string;
  /** How the statement was linked to the component. "recipe" is a Yocto .vex.json's PN and PV. */
  link: "id" | "purl" | "cpe" | "name" | "recipe";
  /** --override let Trowl's kernel check replace this statement's status. */
  overridden?: boolean;
}

/** The verdict on one file a kernel CVE record names. */
export type FileVerdict = "compiled" | "not compiled" | "module not shipped" | "unknown";

/** trowl's VEX verdict on a kernel CVE, from the config gates of the files its record names
 *  and the modules the image ships. */
export interface CveAssessment {
  status: "affected" | "not_affected" | "under_investigation";
  /** Why not_affected, in OpenVEX's words: vulnerable_code_not_present (the config leaves the
   *  code out) or component_not_present (compiled only into modules the image lacks). */
  justification: string;
  detail: string;
  /** The verdict in a few words, such as "file not in tree" or "module not in image". */
  reason?: string;
  files: {
    path: string;
    verdict: FileVerdict;
    /** The file's config gate, as kcond writes it. "" for a file with none. */
    gate: string;
    /** The gate's options with their values in this config, and where the code goes. */
    reason: string;
    /** The kernel module the verdict rests on, as the image names it. */
    module?: string;
    /** The config values that put the code where reason says, when reason only says where.
     *  For example "CONFIG_IP_SCTP=m && CONFIG_NET=y" beside "sctp.ko not in image". */
    config?: string;
  }[];
  /** The SBOM's own status for the CVE, before trowl's ("" when it gave none). */
  sbom_status: CveStatus | "";
  /** The SBOM's note on that status, such as not-applicable-config ("" when none). */
  sbom_notes?: string;
  /** trowl's verdict contradicts the SBOM's. */
  defies_sbom: boolean;
  /** trowl's verdict contradicts the --vex file's, which still decides the status. */
  defies_vex?: boolean;
}

export interface CveRow {
  id: string;
  status: CveStatus;
  shipped: Shipped;
  cvss: { score: number; vector: string; severity: string; version: string } | null;
  severity: "critical" | "high" | "medium" | "low" | "none";
  vector: "" | "network" | "adjacent" | "local" | "physical";
  summary: string;
  published: string;
  kernel: boolean;
  /** NVD rejected the CVE. The status stays the SBOM's or the VEX file's. Absent in older reports. */
  rejected?: boolean;
  carriers: CveCarrier[];
  kev: { added: string; name: string; ransomware: boolean; due: string } | null;
  epss: { score: number; percentile: number } | null;
  links: { kind: "nvd" | "osv" | "cve" | "kernel"; url: string }[] | null;
}

export interface CveSection {
  summary: {
    status: Partial<Record<CveStatus, number>>;
    affected_shipped: number;
    affected_not_shipped: number;
    high: number;
    kev: number;
    severity: Record<string, number>;
    by_component: ({ name: string } & Record<string, number | string>)[];
  };
  sources: {
    kev: { version: string; released: string; count: number } | null;
    epss: { date: string; model: string } | null;
    links: "open" | "all" | "none";
    /** CVEs matched by component version against NVD and the kernel CNA. null when not run. */
    version_match?: { source: string; updated: string; years: number; matches: number } | null;
    /** Set when there is no SBOM. Where the component list came from: rpm, opkg, dpkg, binaries
     *  (version strings, used when the image has no package database) or kernel only. */
    inventory?: string;
    /** Set when --kernel-tree was given: the tree the kernel CVEs got their VEX status from. */
    kernel_vex?: { tree: string; version: string } | null;
    /** Set when the scan ran with --no-network. KEV, EPSS and links then came from the cache. */
    offline?: boolean;
    /** With offline, the CVEs in the link scope that had no cached advisory links. */
    links_missing?: number;
    /** What happened to the statements of the OpenVEX file given with --vex. */
    vex?: { file: string; statements: number; applied: number; no_cve: number; no_product: number } | null;
    /** The openvex.json written beside the report. unnamed counts CVEs left out because their
     *  component has no PURL or CPE. */
    openvex?: { statements: number; unnamed: number };
  };
  rows: CveRow[];
  /** Components with no product in NVD, so they couldn't be checked. Only without an SBOM. */
  unmapped?: { name: string; version: string }[];
}

/** A crypto inventory grade. Flagged keys aren't weak today but aren't on the CNSA list either. */
export type CryptoGrade = "broken" | "flagged" | "unknown" | "ok";
export type CryptoKind = "private-key" | "module-signer" | "certificate" | "certificate-request" | "pgp-public-key"
  | "public-key" | "ssh-public-key" | "dh-parameters";

/** One key in the crypto inventory, merged across every file it turns up in. */
export interface CryptoKey {
  /** The SPKI's SHA-256, "sha256:<hash of the block>" without one, or "signer:..." for a module signer. */
  id: string;
  /** The strongest form it turns up as (a private key wins over its certificate). */
  kind: CryptoKind;
  kinds: CryptoKind[];
  alg: string;
  bits: number | null;
  curve: string | null;
  /** Short name such as "RSA-2048" or "EC P-256". */
  label: string;
  grade: CryptoGrade;
  rule: string | null;
  /** The guidance behind the grade, such as "NIST SP 800-131A", and where it is published. Absent in older reports. */
  ref?: string | null;
  ref_url?: string | null;
  why: string | null;
  note: string | null;
  /** RSA, DSA, DH, Elgamal, GOST and elliptic curve keys fall to a large quantum computer. An attribute, not a finding. */
  quantum_vulnerable: boolean;
  spki_sha256: string | null;
  paths: string[];
  /** Every path with what holds the key there: "Binary", "Library", "Service account", "JWK", "PEM certificate"... Absent in older reports. */
  found_in?: { path: string; forms: string[]; /** What the key is there, strongest first. Absent in older reports. */ kinds?: CryptoKind[] }[];
  private_key: boolean;
  encrypted: boolean;
  /** Hashes of the secrets.private-key findings for this key. */
  secret_sha256: string[];
  /** Every copy of the key compiled into a binary: where, how long, in what form, and the SHA-256 of its bytes there. */
  embedded?: {
    path: string; offset: number; length: number; format: "PEM" | "DER" | "PKCS#12" | "JWK"; sha256: string;
    /** What the copy is: the private key, a certificate or only the public key. Absent in older reports. */
    kind?: CryptoKind;
    /** The ELF section holding it and the offset within that section. Null when the file has no section headers. */
    section?: string | null; section_offset?: number | null;
  }[];
  /** Set when the key is one a library ships for its own tests, naming whose. */
  known_test_key?: string | null;
  /** Built to resist a quantum computer: the NIST post-quantum standards, their composite and pre-hash forms, LMS/XMSS and pre-standard schemes. Absent in older reports. */
  quantum_safe?: boolean;
  /** For OpenPGP keys. The fingerprint is SHA-1 for v4 keys, SHA-256 for v5 and v6. */
  pgp?: { fingerprint: string; version: number; uid: string | null; subkey: boolean; created: string } | null;
  /** An SSH key held on a FIDO security key. */
  security_key?: boolean;
  /** "PKCS#12" when the key came out of a keystore. */
  keystore?: string | null;
  /** Every path is under a test, tests or testdata directory. */
  test_material: boolean;
  /** Also in a CA bundle, counted under its trust store finding. */
  trust_store: boolean;
  certificate: {
    subject: string; issuer: string; sig_alg: string; sig_hash: string | null;
    self_signed: boolean; is_ca: boolean; not_after: string | null; sha256: string;
    /** The file it was read from. Absent in older reports. */
    path?: string;
    /** Days left on the scan date, negative once expired. Absent in older reports. */
    days_left?: number | null;
    /** Not expired, but within the policy's warning window. */
    expiring?: boolean;
  } | null;
  /** Module signers only. */
  signer?: string;
  digest?: string;
  modules?: number;
  /** The ECDSA curve was estimated from the signature size. */
  approximate?: boolean;
}

export interface CryptoInventory {
  summary: {
    keys: number; broken: number; flagged: number; unknown: number; ok: number;
    private_keys: number; trust_store: number; test_material: number;
    /** Keys libraries ship for their own tests; counted apart, like trust store certificates. Absent in older reports. */
    known_test_keys?: number;
    /** Certificates outside trust stores that have expired, or will within the policy's window. */
    expired_certs?: number; expiring_certs?: number; expiry_warn_days?: number;
  };
  trust_stores: {
    paths: string[]; sha256: string; certs: number; test_material: boolean;
    /** Certificates past their notAfter on the scan date. Absent in older reports. */
    expired?: number;
    by_grade: Partial<Record<CryptoGrade, number>>; by_alg: Record<string, number>;
  }[];
  keys: CryptoKey[];
}

/** A kernel module signing key, grouped by signer, algorithm and digest. */
export interface ModuleSigner {
  signer: string; alg: string; bits: number | null; curve: string | null; digest: string;
  modules: number; approximate: boolean; grade: CryptoGrade; rule: string | null; why: string | null; note: string | null;
}

export interface KernelEntry {
  subsystem: string;
  bucket: "harden" | "attack_surface";
  option: string;
  expect: string | { min: number };
  actual: string | null;
  status: "pass" | "fail" | "missing" | "na" | "accepted";
  why: string;
  ref: string;
  note: string;
}

export interface Report {
  tool: { name: string; version: string };
  /** "sbom" for a scan of an SBOM (and VEX) without an image. Missing in older reports, which
   *  are all image scans. */
  mode?: "image" | "sbom";
  /** null in an SBOM-only scan. */
  image: { path: string; format: string; files: number; notes: string[] } | null;
  summary: {
    scanned_at?: string;
    duration_s: number;
  };
  findings: Finding[];
  binaries: Binary[];
  fstab: { line: number; spec: string; mountpoint: string; fstype: string; options: string[]; missing?: string[] }[];
  sbom: null | {
    file: string;
    name: string;
    /** Detected SBOM format, such as "SPDX 2.2" or "SPDX 3.0.1". Missing in older reports. */
    format?: string;
    /** Number of documents in an SPDX 2.2 set. 0 for a single document. */
    documents?: number;
    /** Tool that wrote the SBOM, from CycloneDX metadata.tools. */
    producer?: string;
    components: Record<string, number>;
    status_counts: Record<string, number>;
    graph: { nodes: GraphNode[]; edges: GraphEdge[] };
  };
  kernel?: {
    source: { kind: string; path: string } | null;
    version: string;
    arch: string;
    entries: KernelEntry[];
    policy?: string | null;
    modules?: {
      mode: "enforced" | "checked" | "off" | "no-modules" | "unknown";
      config: Record<string, string | null>;
      items: {
        path: string; name: string; size: number; compressed?: boolean; signed: boolean | null;
        signature: {
          type: string; length: number;
          /** Read from the PKCS#7 signature, when it is one. */
          signer?: string; alg?: string; bits?: number | null; curve?: string | null; digest?: string; approximate?: boolean;
        } | null;
        vermagic: string; vermagic_match?: boolean;
        package: string;
      }[];
      /** Missing in older reports. */
      signers?: ModuleSigner[];
    };
  } | null;
  cves?: CveSection | null;
  /** Every key and certificate in the image, graded. null without an image; missing in older reports. */
  crypto_inventory?: CryptoInventory | null;
  overview?: { points: { topic: string; text: string }[]; model: string; label: string } | null;
}
