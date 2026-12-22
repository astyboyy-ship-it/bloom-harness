import { canonicalize, HEX64, hashOf, sha256Hex } from "../canonical.ts";
import { agilityProblems, type Pin } from "../agility.ts";
import { isPublicKey, verifySignature } from "../keys.ts";

/**
 * The runtime boundary reads the same `bloom.policy.json` that `bloom-boundary check` reads (schema
 * bloom-boundary-policy/1) and adds no field to it: what the posture check declares (trusted hosts, declared
 * servers, denied capabilities, approvals) is what the runtime enforces. The parser and the policy digest follow
 * bloom-boundary's src/posture/policy.ts; test/runtime-conformance.test.ts compares the two when that
 * repository is checked out beside this one. Budgets are not policy fields: they are flags on `bloom-harness run`.
 */
export const POLICY_SCHEMA = "bloom-boundary-policy/1";
export const CAPS = ["read", "write", "egress", "exec", "secrets", "spend", "untrusted_input"] as const;
export type Cap = (typeof CAPS)[number];
const SEVERITIES = ["info", "low", "medium", "high", "critical"];
export const CONTROL_IDS = ["egress_gated", "exec_gated", "secret_files_unreadable", "bypass_mode_disabled", "project_mcp_approval", "sandbox", "bloom_gate_hooks", "servers_pinned", "endpoints_trusted"] as const;

export type Approval = { code: string; subject: string; digest: string; reason: string; expires?: string };
export type Policy = {
  schema: typeof POLICY_SCHEMA;
  block_at?: string;
  trusted_hosts?: string[];
  servers?: Record<string, { capabilities: Cap[]; reason?: string }>;
  deny_capabilities?: Cap[];
  require_controls?: string[];
  approvals?: Approval[];
};

export class PolicyError extends Error {
  readonly problems: string[];
  /** What a person does about it, when there is one thing to do. */
  readonly hint: string | null;
  constructor(problems: string[], what = "the policy file", hint: string | null = null) {
    super(`${what} has ${problems.length} problem${problems.length > 1 ? "s" : ""}`);
    this.problems = problems;
    this.hint = hint;
  }
}

/** The first 12 characters of a digest, enough to tell two policies apart in a message. */
export const short = (d: unknown): string => (typeof d === "string" ? `${d.slice(0, 12)}…` : "none");

/** What to do when the policy and the Boundary proof no longer name the same digest. */
export const DRIFT_HINT = (signed: unknown, now: string): string =>
  `The policy changed after bloom-boundary signed it (the proof names ${short(signed)}, the policy is now ${short(now)}). Re-run bloom-boundary packet on this policy, then start the session with the new boundary-proof.json.`;

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const DATE = /^\d{4}-\d{2}-\d{2}$/;

/** Every problem, each with its JSON path. Unknown fields are errors: a typo must not silently loosen the gate. */
export function parsePolicy(value: unknown): Policy {
  const p: string[] = [];
  if (!isObj(value)) throw new PolicyError(["$: expected a JSON object"]);
  const known = new Set(["schema", "block_at", "trusted_hosts", "servers", "deny_capabilities", "require_controls", "approvals"]);
  for (const k of Object.keys(value)) if (!known.has(k)) p.push(`$.${k}: unknown field`);
  if (value.schema !== POLICY_SCHEMA) p.push(`$.schema: expected "${POLICY_SCHEMA}"`);
  if (value.block_at !== undefined && !SEVERITIES.includes(value.block_at as string)) p.push(`$.block_at: one of ${SEVERITIES.join(", ")}`);
  const strings = (v: unknown, path: string) => {
    if (v !== undefined && (!Array.isArray(v) || v.some((x) => typeof x !== "string" || !x))) p.push(`${path}: expected a list of non-empty strings`);
  };
  const caps = (v: unknown, path: string) => {
    if (v === undefined) return;
    if (!Array.isArray(v)) return p.push(`${path}: expected a list of capabilities`);
    v.forEach((c, i) => {
      if (!CAPS.includes(c as Cap)) p.push(`${path}[${i}]: "${String(c)}" is not one of ${CAPS.join(", ")}`);
    });
  };
  strings(value.trusted_hosts, "$.trusted_hosts");
  caps(value.deny_capabilities, "$.deny_capabilities");
  strings(value.require_controls, "$.require_controls");
  if (Array.isArray(value.require_controls))
    value.require_controls.forEach((c, i) => {
      if (typeof c === "string" && !(CONTROL_IDS as readonly string[]).includes(c)) p.push(`$.require_controls[${i}]: "${c}" is not a control (${CONTROL_IDS.join(", ")})`);
    });
  if (value.servers !== undefined) {
    if (!isObj(value.servers)) p.push("$.servers: expected an object keyed by server name");
    else
      for (const [name, s] of Object.entries(value.servers)) {
        const path = `$.servers[${JSON.stringify(name)}]`;
        if (!isObj(s)) {
          p.push(`${path}: expected an object`);
          continue;
        }
        for (const k of Object.keys(s)) if (k !== "capabilities" && k !== "reason") p.push(`${path}.${k}: unknown field`);
        if (s.capabilities === undefined) p.push(`${path}.capabilities: required (an empty list declares a server that can do nothing)`);
        caps(s.capabilities, `${path}.capabilities`);
      }
  }
  if (value.approvals !== undefined) {
    if (!Array.isArray(value.approvals)) p.push("$.approvals: expected a list");
    else
      value.approvals.forEach((a, i) => {
        const path = `$.approvals[${i}]`;
        if (!isObj(a)) return p.push(`${path}: expected an object`);
        for (const k of Object.keys(a)) if (!["code", "subject", "digest", "reason", "expires"].includes(k)) p.push(`${path}.${k}: unknown field`);
        for (const k of ["code", "subject", "reason"]) if (typeof a[k] !== "string" || !(a[k] as string).trim()) p.push(`${path}.${k}: required`);
        if (typeof a.digest !== "string" || !HEX64.test(a.digest)) p.push(`${path}.digest: required, the 64-character digest the finding prints (an approval without one would survive any change)`);
        if (a.expires !== undefined && (typeof a.expires !== "string" || !DATE.test(a.expires))) p.push(`${path}.expires: a date such as 2027-01-31`);
      });
  }
  if (p.length) throw new PolicyError(p);
  return value as Policy;
}

/** JSON with comments and trailing commas, as bloom-boundary reads policy files. */
export function parseJsonc(text: string): unknown {
  let out = "";
  let i = 0;
  const s = text.replace(/^﻿/, "");
  while (i < s.length) {
    const c = s[i] as string;
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
      out += s.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && s[i + 1] === "/") {
      while (i < s.length && s[i] !== "\n") i++;
    } else if (c === "/" && s[i + 1] === "*") {
      const end = s.indexOf("*/", i + 2);
      i = end < 0 ? s.length : end + 2;
    } else if (c === ",") {
      let j = i + 1;
      for (;;) {
        while (j < s.length && /\s/.test(s[j] as string)) j++;
        if (s[j] === "/" && s[j + 1] === "/") while (j < s.length && s[j] !== "\n") j++;
        else if (s[j] === "/" && s[j + 1] === "*") j = s.indexOf("*/", j + 2) < 0 ? s.length : s.indexOf("*/", j + 2) + 2;
        else break;
      }
      if (s[j] !== "}" && s[j] !== "]") out += c;
      i++;
    } else {
      out += c;
      i++;
    }
  }
  return JSON.parse(out);
}

/** Parses policy text; a file that is not JSON is a policy problem, never an empty policy. */
export function policyFromText(text: string): Policy {
  let raw: unknown;
  try {
    raw = parseJsonc(text);
  } catch {
    throw new PolicyError(["$: not valid JSON"]);
  }
  return parsePolicy(raw);
}

/** The digest bloom-boundary records as `policy.sha256` in boundary-proof.json. */
export const policyDigest = (p: Policy): string => sha256Hex(canonicalize(p));

/** `*.example.com` matches any subdomain; anything else matches exactly. Hosts compare in lower case. */
export const hostTrusted = (host: string, trusted: string[]): boolean =>
  trusted.some((t) => {
    const p = t.toLowerCase();
    return p.startsWith("*.") ? host.endsWith(p.slice(1)) : host === p;
  });
export const isLoopback = (host: string): boolean => host === "localhost" || host === "[::1]" || host === "::1" || /^127\./.test(host);

export const BOUNDARY_PROOF_SCHEMA = "bloom-boundary-proof/1";
export const BOUNDARY_DOMAIN = "BLOOM-BOUNDARY-PROOF-v1";
/** What the runtime binds from a signed posture proof: which proof, who signed it, and the policy it signed. */
export type BoundaryBinding = { digest: string; signer: string; gate: "PASS"; policy_sha256: string; issued_at: string; /** Only when `run` was told to skip the re-check. */ rechecked?: false };

/**
 * Binds a session to a `boundary-proof.json`: the proof must be intact, signed under Boundary's own domain by a
 * pinned key, record a PASS posture, and name the very policy this run enforces. Anything else refuses the run.
 * It checks the signed content, not the packet beside it: `bloom-boundary verify` is the full check of a proof.
 */
export function bindBoundaryProof(doc: unknown, trust: string[], policySha: string, pins: Map<string, Pin> = new Map(), criteriaSha: string | null = null): BoundaryBinding {
  const p: string[] = [];
  if (!isObj(doc) || doc.schema !== BOUNDARY_PROOF_SCHEMA) throw new PolicyError([`not a ${BOUNDARY_PROOF_SCHEMA} file`], "the Boundary proof");
  const signer = isObj(doc.signer) && isPublicKey(doc.signer.public_key) ? doc.signer.public_key : null;
  const { digest, signature, cosignatures: _cosignatures, ...body } = doc;
  if (!signer) p.push("signer.public_key is missing or not an Ed25519 public key");
  if (typeof digest !== "string" || !HEX64.test(digest)) p.push("digest is missing or malformed");
  else if (hashOf(body) !== digest) p.push("the content does not match the digest: the proof was altered after it was signed");
  else if (signer && !verifySignature(signer, BOUNDARY_DOMAIN, digest, signature)) p.push("the signature does not verify under the signer key and Boundary's domain");
  else p.push(...agilityProblems(doc, BOUNDARY_DOMAIN, digest, "optional", (signer && pins.get(signer)) || null));
  if (!trust.length) p.push("the signer is not pinned: pass --boundary-trust <public key>");
  else if (signer && !trust.includes(signer)) p.push("signed by a key that is not in --boundary-trust");
  const pol = isObj(doc.policy) ? doc.policy : {};
  const drift = pol.sha256 !== policySha;
  if (drift) p.push("the policy this run would enforce is not the policy the proof signed (its digest differs)");
  const gate = isObj(doc.gate) ? doc.gate.result : undefined;
  if (gate !== "PASS") p.push(`the posture check recorded ${String(gate)}, not PASS`);
  const under = isObj(doc.criteria) ? doc.criteria.sha256 : null;
  if (criteriaSha && under !== criteriaSha) p.push(`the proof was made under ${under ? "other acceptance criteria" : "no acceptance criteria"}: lock again with bloom-boundary packet --criteria`);
  if (p.length) throw new PolicyError(p, "the Boundary proof", drift ? DRIFT_HINT(pol.sha256, policySha) : null);
  return { digest: digest as string, signer: signer as string, gate: "PASS", policy_sha256: policySha, issued_at: String(doc.issued_at) };
}
