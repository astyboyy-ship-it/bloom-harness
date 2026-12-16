import { HEX64, hashOf } from "../canonical.ts";
import { agilityProblems } from "../agility.ts";
import { isPublicKey, isSignature, verifySignature } from "../keys.ts";
import type { RuntimeAction } from "./classify.ts";

/**
 * Boundary leases, read call by call. A lease (`bloom-boundary-lease/1`, made by `bloom-boundary lease issue`) is
 * authority handed down from an intent-locked Boundary proof, only ever narrower: some of the counterparty's tools,
 * some scopes, a spend cap and a time window. Boundary checks a lease when it is issued and when `clear` runs; until
 * now nothing checked it while the agent ran. A session started with `run --lease` carries the signed lease in its
 * chained start record, and every call is checked against it as well as against the policy:
 *
 * - the window holds for every call (LEASE_NOT_YET_VALID before not_before, LEASE_EXPIRED from not_after on);
 * - an MCP call (`mcp:<server>/<tool>`) must name a tool the lease grants, whose scopes the lease allows
 *   (OUTSIDE_LEASE). A lease pins the counterparty's tools, which reach the agent as MCP tools; the host's own tools
 *   (Read, Edit, Bash) stay under the policy alone;
 * - spending under a lease whose cap is $0 is OUTSIDE_LEASE. The hook cannot see an amount, so a cap above $0 is
 *   left to the policy (SPEND_UNAPPROVED still needs a person's approval for each call).
 *
 * The codes are the lease's own, never the policy's, and no policy approval lifts them: a policy cannot widen
 * authority someone else handed down. The tool digests a lease pins are of tool definitions, which the hook never
 * sees, so they are not checked call by call here.
 *
 * The format and the integrity rules follow bloom-boundary's src/authority/lease.ts; test/runtime-lease.test.ts
 * checks a lease that Boundary itself issued when that repository is checked out beside this one.
 */
export const LEASE_SCHEMA = "bloom-boundary-lease/1";
export const LEASE_DOMAIN = "BLOOM-BOUNDARY-LEASE-v1";

export type LeaseTool = { name: string; digest: string; scopes: string[] };
export type Lease = {
  schema: typeof LEASE_SCHEMA;
  lease_id: string;
  idempotency_key: string;
  parent: { schema: string; digest: string };
  lock: { digest: string; intent_hash: string; epoch: number };
  epoch: number;
  not_before: string;
  not_after: string;
  tools: LeaseTool[];
  allowed_scopes: string[];
  max_spend_usd: number;
  signer: { kind: string; label: string; public_key: string };
  algs?: string[];
  cosigner_keys?: string[];
  checker?: { name: string; version: string; sha256: string };
  digest: string;
  signature: string;
  cosignatures?: string[];
};

/** The lease's own block codes. None is approvable; LEASE_REVOKED (a company revocation) also halts the session. */
export const LEASE_CODES = ["OUTSIDE_LEASE", "LEASE_NOT_YET_VALID", "LEASE_EXPIRED", "LEASE_REVOKED"] as const;
export const LEASE_TEXT: Record<(typeof LEASE_CODES)[number], string> = {
  OUTSIDE_LEASE: "allowed by the policy, but outside the Boundary lease this session runs under",
  LEASE_NOT_YET_VALID: "the Boundary lease is not in force yet",
  LEASE_EXPIRED: "the Boundary lease has expired",
  LEASE_REVOKED: "the company key that signed the lease revoked it",
};

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
/** An instant in milliseconds, or NaN: the times Boundary writes, compared as instants. */
export const instant = (s: unknown): number => (typeof s === "string" && ISO.test(s) ? Date.parse(s) : Number.NaN);

/** Boundary's idempotency key for a lease: H({ns, parent, lease_id}), never of its terms. */
export const leaseKey = (parentDigest: string, leaseId: string): string => hashOf({ ns: LEASE_SCHEMA, parent: parentDigest, lease_id: leaseId });

/**
 * A lease's integrity, as Boundary's `lease verify` checks it: shape, digest, signature under the lease domain, the
 * agility fields, the idempotency key and the epoch. Who signed it is checked separately (bindLease), against the
 * key the operator pins; replay checks only integrity, and the harness proof's signer attests the pinning.
 */
export function leaseProblems(doc: unknown): string[] {
  const l = doc as Lease;
  if (!isObj(l) || l.schema !== LEASE_SCHEMA) return [`not a ${LEASE_SCHEMA} file`];
  const toolsOk = Array.isArray(l.tools) && l.tools.every((t) => isObj(t) && typeof t.name === "string" && HEX64.test(String(t.digest)) && Array.isArray(t.scopes) && t.scopes.every((s) => typeof s === "string"));
  const lockOk = isObj(l.lock) && HEX64.test(String(l.lock.digest)) && HEX64.test(String(l.lock.intent_hash)) && Number.isInteger(l.lock.epoch);
  if (
    !toolsOk ||
    !lockOk ||
    typeof l.lease_id !== "string" ||
    !isObj(l.parent) ||
    !HEX64.test(String(l.parent.digest)) ||
    !Number.isInteger(l.epoch) ||
    typeof l.max_spend_usd !== "number" ||
    !Number.isFinite(l.max_spend_usd) ||
    Number.isNaN(instant(l.not_before)) ||
    Number.isNaN(instant(l.not_after)) ||
    !Array.isArray(l.allowed_scopes) ||
    !l.allowed_scopes.every((s) => typeof s === "string")
  )
    return ["the lease is malformed"];
  const { digest, signature, cosignatures: _cosignatures, ...body } = l;
  let hash = "";
  try {
    hash = hashOf(body);
  } catch {
    return ["the lease is not plain JSON"];
  }
  if (!HEX64.test(String(digest)) || hash !== digest) return ["its content does not match its digest: edited after signing"];
  if (!isPublicKey(l.signer?.public_key) || !isSignature(signature) || !verifySignature(l.signer.public_key, LEASE_DOMAIN, digest, signature)) return ["its signature does not verify under its signer key and the lease domain"];
  const agility = agilityProblems(l as unknown as Record<string, unknown>, LEASE_DOMAIN, digest);
  if (agility.length) return [`its signatures do not hold: ${agility.join("; ")}`];
  if (l.idempotency_key !== leaseKey(l.parent.digest, l.lease_id)) return ["its idempotency key does not follow from its parent and id"];
  if (l.epoch !== l.lock.epoch) return ["its epoch differs from its lock's epoch"];
  return [];
}

/**
 * What `run --lease` checks before a session starts: integrity, a pinned signer, a window that has not already
 * ended, and, when the session is also bound to a Boundary proof, that the lease was issued under that proof's lock.
 */
export function bindLeaseProblems(doc: unknown, trust: string[], now: string, lockDigest: string | null): string[] {
  const p = leaseProblems(doc);
  if (p.length) return p;
  const l = doc as Lease;
  if (!trust.length) p.push("its signer is not pinned: pass --lease-trust <public key>");
  else if (!trust.includes(l.signer.public_key)) p.push("signed by a key that is not in --lease-trust");
  if (Date.parse(now) >= instant(l.not_after)) p.push(`it expired at ${l.not_after}`);
  if (lockDigest !== null && l.lock.digest !== lockDigest) p.push(`it was issued under lock ${l.lock.digest.slice(0, 12)}…, not the lock of the bound Boundary proof (${lockDigest.slice(0, 12)}…)`);
  return p;
}

/** The MCP tool a call names, `<tool>` of `mcp:<server>/<tool>`, or null for a host tool. */
const mcpTool = (a: RuntimeAction): { server: string; name: string } | null => {
  const m = /^mcp:([^/]*)\/(.*)$/.exec(a.subject);
  return m ? { server: m[1] as string, name: m[2] as string } : null;
};

/** The lease's code for this call at this instant, or null when the call is inside the lease. Pure, for replay. */
export function leaseCode(l: Lease, a: RuntimeAction, at: string): (typeof LEASE_CODES)[number] | null {
  const t = Date.parse(at);
  if (t < instant(l.not_before)) return "LEASE_NOT_YET_VALID";
  if (t >= instant(l.not_after)) return "LEASE_EXPIRED";
  const mcp = mcpTool(a);
  if (mcp) {
    const granted = l.tools.find((x) => x.name === mcp.name || x.name === `${mcp.server}/${mcp.name}` || x.name === a.subject);
    if (!granted || !granted.scopes.every((s) => l.allowed_scopes.includes(s))) return "OUTSIDE_LEASE";
  }
  if (a.caps.includes("spend") && l.max_spend_usd <= 0) return "OUTSIDE_LEASE";
  return null;
}

/** What the proof and the packet state about the lease: enough to find it, not the whole document again. */
export const leaseSummary = (l: Lease) => ({ lease_id: l.lease_id, digest: l.digest, signer: l.signer.public_key, lock: l.lock.digest, not_before: l.not_before, not_after: l.not_after, tools: l.tools.map((t) => t.name) });
