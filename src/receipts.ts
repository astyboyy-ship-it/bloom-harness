import { hashOf, HEX64, isIso } from "./canonical.ts";
import { HALTS, REASONS, type Check, type Counters, type HaltReason, type ReasonCode, type Revocation } from "./clamps.ts";
import { AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, algFields, checkerOf, cosign } from "./agility.ts";
import { DOMAIN, isPublicKey, isSignature, type Signer } from "./keys.ts";
import { fields, int, isObj } from "./shape.ts";

/**
 * The two receipts the harness signs, one hash chain per mandate:
 *
 *   AUTHORIZATION (seq 1, prev GENESIS) → … → AUTHORIZATION (PASS) → … → OUTCOME (names that authorization) → …
 *
 * An AUTHORIZATION is written, and must be stored, before the tool runs: it holds the action exactly as checked,
 * the approval it carried, the revocation read, every check, the cost and the run's counters after the decision.
 * An OUTCOME records what came back: a status, the hash of the output (never the output) or of the error text, and
 * the postcondition checks. Each receipt's hash covers canonical JSON of its body; the harness key signs
 * `domain + "\n" + receipt_hash`.
 */
export type AuthorizationBody = {
  receipt_type: "AUTHORIZATION";
  version: 1;
  mandate_id: string;
  mandate_hash: string;
  seq: number;
  prev_hash: string;
  /** The action exactly as checked, or null when it was not plain JSON within the size limit. */
  action: unknown;
  action_hash: string | null;
  /** The approval the decision read (tools that require one), or null. */
  approval: unknown;
  /** The claims the decision read (tools with requires_claims), as presented. Absent for every other tool. */
  claims?: unknown;
  revocation: Revocation;
  result: "PASS" | "FAIL";
  reason_code: ReasonCode;
  checks: Check[];
  cost_cents: number;
  counters: Counters;
  halt: HaltReason | null;
  issued_at: string;
  harness: string;
} & Agility;
/** Crypto-agility fields (agility.ts). Receipts minted since they were added carry algs and checker; older ones verify without. */
export type Agility = { algs?: string[]; cosigner_keys?: string[]; checker?: { name: string; version: string; sha256: string } };
export type Authorization = AuthorizationBody & { receipt_hash: string; harness_signature: string; cosignatures?: string[] };

export const STATUSES = ["OK", "TOOL_ERROR", "THREW", "TIMEOUT", "OUTPUT_NOT_JSON", "POSTCONDITION_FAILED"] as const;
export type OutcomeStatus = (typeof STATUSES)[number];

export type OutcomeBody = {
  receipt_type: "OUTCOME";
  version: 1;
  mandate_id: string;
  mandate_hash: string;
  seq: number;
  prev_hash: string;
  action_id: string;
  authorization_hash: string;
  status: OutcomeStatus;
  /** Hash of the output's canonical JSON, for OK and POSTCONDITION_FAILED. */
  output_hash: string | null;
  /** Hash of the error text, for TOOL_ERROR and THREW. The text itself is never stored. */
  error_hash: string | null;
  /** Postcondition checks over the output. */
  checks: Check[];
  started_at: string;
  /** Failed outcomes in the run so far, this one included. */
  failures: number;
  halt: HaltReason | null;
  issued_at: string;
  harness: string;
} & Agility;
export type Outcome = OutcomeBody & { receipt_hash: string; harness_signature: string; cosignatures?: string[] };
export type Receipt = Authorization | Outcome;

export class ReceiptInvariantError extends Error {
  readonly code = "RECEIPT_INVARIANT";
}

const SEAL = ["receipt_hash", "harness_signature"];
const AUTH_FIELDS = ["receipt_type", "version", "mandate_id", "mandate_hash", "seq", "prev_hash", "action", "action_hash", "approval", "revocation", "result", "reason_code", "checks", "cost_cents", "counters", "halt", "issued_at", "harness"];
const OUTCOME_FIELDS = ["receipt_type", "version", "mandate_id", "mandate_hash", "seq", "prev_hash", "action_id", "authorization_hash", "status", "output_hash", "error_hash", "checks", "started_at", "failures", "halt", "issued_at", "harness"];
const RUN_HALTS: readonly HaltReason[] = ["REVOKED", "EXPIRED", "CALL_LIMIT_REACHED"];

export const checkProblems = (c: unknown): string | null => {
  if (!isObj(c)) return "a check is not an object";
  const keys = Object.keys(c);
  if (keys.some((k) => !["code", "pass", "blocking", "detail", "reason"].includes(k))) return "a check has an unknown field";
  if (typeof c.code !== "string" || c.code.length === 0 || c.code.length > 64) return "a check's code is not 1-64 characters";
  if (typeof c.pass !== "boolean" || typeof c.blocking !== "boolean") return `check ${c.code}: pass and blocking must be true or false`;
  if (typeof c.detail !== "string") return `check ${c.code}: detail must be text`;
  if (Object.hasOwn(c, "reason") && !(REASONS as readonly unknown[]).includes(c.reason)) return `check ${c.code}: unknown reason`;
  return null;
};

function countersProblems(c: unknown): string | null {
  if (!isObj(c)) return "counters: expected an object";
  const keys = Object.keys(c).sort().join(",");
  if (keys !== "calls,failures,refusals,spend_cents,tool_calls") return "counters: expected calls, spend_cents, refusals, failures and tool_calls";
  if (!["calls", "spend_cents", "refusals", "failures"].every((k) => int(c[k], 0))) return "counters: expected whole numbers, 0 or more";
  if (!isObj(c.tool_calls) || !Object.values(c.tool_calls).every((n) => int(n, 0))) return "counters.tool_calls: expected whole numbers per tool";
  return null;
}

function common(p: string[], r: Record<string, unknown>): void {
  if (r.version !== 1) p.push("version: expected 1");
  if (typeof r.mandate_id !== "string" || r.mandate_id.length === 0) p.push("mandate_id: expected text");
  for (const k of ["mandate_hash", "prev_hash"]) if (typeof r[k] !== "string" || !HEX64.test(r[k] as string)) p.push(`${k}: expected 64 hex characters`);
  if (!int(r.seq, 1)) p.push("seq: expected a whole number of at least 1");
  if (!isIso(r.issued_at)) p.push("issued_at: expected an ISO time");
  if (!isPublicKey(r.harness)) p.push("harness: expected a public key");
  if (!Array.isArray(r.checks)) p.push("checks: expected a list");
  else for (const c of r.checks) {
    const e = checkProblems(c);
    if (e) p.push(e);
  }
  if (r.halt !== null && !(HALTS as readonly unknown[]).includes(r.halt)) p.push("halt: unknown halt reason");
}

/** Structural problems with a receipt (sealed: with its hash and signature). The same rules guard minting. */
export function receiptProblems(r: unknown, sealed = true): string[] {
  if (!isObj(r)) return ["not an object"];
  const p: string[] = [];
  const seal = sealed ? SEAL : [];
  const optional = [...AGILITY_BODY_FIELDS, ...(sealed ? AGILITY_SEAL_FIELDS : [])];
  if (r.receipt_type === "AUTHORIZATION") {
    fields(p, r, "receipt", [...AUTH_FIELDS, "claims", ...seal, ...optional], [...AUTH_FIELDS, ...seal]);
    common(p, r);
    if (Object.hasOwn(r, "claims") && !Array.isArray(r.claims) && r.claims !== null) p.push("claims: expected a list or null");
    if (r.action_hash !== null && (typeof r.action_hash !== "string" || !HEX64.test(r.action_hash))) p.push("action_hash: expected 64 hex characters or null");
    if (r.approval !== null && !isObj(r.approval)) p.push("approval: expected an object or null");
    const rv = r.revocation;
    if (!isObj(rv) || Object.keys(rv).sort().join(",") !== "revoked_at,status") p.push("revocation: expected { status, revoked_at }");
    else if (!(rv.status === "LIVE" && rv.revoked_at === null) && !(rv.status === "UNKNOWN" && rv.revoked_at === null) && !(rv.status === "REVOKED" && isIso(rv.revoked_at)))
      p.push("revocation: status and revoked_at disagree");
    if (r.result !== "PASS" && r.result !== "FAIL") p.push("result: expected PASS or FAIL");
    if (!(REASONS as readonly unknown[]).includes(r.reason_code)) p.push("reason_code: unknown");
    if (!int(r.cost_cents, 0)) p.push("cost_cents: expected whole cents");
    const cp = countersProblems(r.counters);
    if (cp) p.push(cp);
    if (p.length) return p;
    // Invariants: the result follows from the checks, and a PASS can neither halt nor lack its action.
    const firstFail = (r.checks as Check[]).find((c) => c.blocking && !c.pass);
    if (r.result !== (firstFail ? "FAIL" : "PASS")) p.push("result does not follow from the checks");
    if (r.reason_code !== (firstFail ? firstFail.reason : "OK")) p.push("reason_code does not follow from the checks");
    if (r.result === "PASS" && (r.action_hash === null || r.halt !== null || (r.revocation as Revocation).status !== "LIVE")) p.push("a PASS must name its action, be unrevoked and not halt");
    if (r.result === "FAIL" && RUN_HALTS.includes(r.reason_code as HaltReason) && r.halt !== r.reason_code) p.push(`a ${r.reason_code as string} refusal must halt the run`);
    if (r.halt === "FAILURE_LIMIT_REACHED") p.push("an authorization cannot halt for failures");
  } else if (r.receipt_type === "OUTCOME") {
    fields(p, r, "receipt", [...OUTCOME_FIELDS, ...seal, ...optional], [...OUTCOME_FIELDS, ...seal]);
    common(p, r);
    if (typeof r.action_id !== "string" || r.action_id.length === 0) p.push("action_id: expected text");
    if (typeof r.authorization_hash !== "string" || !HEX64.test(r.authorization_hash)) p.push("authorization_hash: expected 64 hex characters");
    if (!(STATUSES as readonly unknown[]).includes(r.status)) p.push("status: unknown");
    for (const k of ["output_hash", "error_hash"]) if (r[k] !== null && (typeof r[k] !== "string" || !HEX64.test(r[k] as string))) p.push(`${k}: expected 64 hex characters or null`);
    if (!isIso(r.started_at)) p.push("started_at: expected an ISO time");
    if (!int(r.failures, 0)) p.push("failures: expected a whole number");
    if (p.length) return p;
    const s = r.status as OutcomeStatus;
    const hasOutput = s === "OK" || s === "POSTCONDITION_FAILED";
    const hasError = s === "TOOL_ERROR" || s === "THREW";
    if (hasOutput !== (r.output_hash !== null)) p.push(`output_hash must be ${hasOutput ? "set" : "null"} for ${s}`);
    if (hasError !== (r.error_hash !== null)) p.push(`error_hash must be ${hasError ? "set" : "null"} for ${s}`);
    const failed = (r.checks as Check[]).some((c) => c.blocking && !c.pass);
    if ((s === "POSTCONDITION_FAILED") !== failed && hasOutput) p.push("status and postcondition checks disagree");
    if (!hasOutput && (r.checks as Check[]).length > 0) p.push(`${s} has no output for postconditions to check`);
    if (Date.parse(r.started_at as string) > Date.parse(r.issued_at as string)) p.push("started_at is after issued_at");
    if (r.halt !== null && (r.halt !== "FAILURE_LIMIT_REACHED" || s === "OK")) p.push("an outcome can only halt the run for failures, on a failure");
  } else return ["receipt_type: expected AUTHORIZATION or OUTCOME"];
  if (sealed) {
    if (typeof r.receipt_hash !== "string" || !HEX64.test(r.receipt_hash)) p.push("receipt_hash: expected 64 hex characters");
    if (!isSignature(r.harness_signature)) p.push("harness_signature: expected an Ed25519 signature");
  }
  return p;
}

export const domainOf = (r: { receipt_type: string }) => (r.receipt_type === "OUTCOME" ? DOMAIN.outcome : DOMAIN.authorization);

function seal<B extends AuthorizationBody | OutcomeBody>(unsealed: B, signer: Signer): B & { receipt_hash: string; harness_signature: string; cosignatures?: string[] } {
  // The algorithm list, any cosigner key and the checker are part of the body, so the hash and signature cover them.
  const body = { ...unsealed, ...algFields(signer), checker: checkerOf() } as B;
  const p = receiptProblems(body, false);
  if (p.length) throw new ReceiptInvariantError(`${body.receipt_type.toLowerCase()} receipt: ${p.join("; ")}`);
  const receipt_hash = hashOf(body);
  return { ...body, receipt_hash, harness_signature: signer.sign(domainOf(body), receipt_hash), ...cosign(signer, domainOf(body), receipt_hash) };
}

export const mintAuthorization = (b: Omit<AuthorizationBody, "receipt_type" | "version" | "harness">, signer: Signer): Authorization =>
  seal({ receipt_type: "AUTHORIZATION", version: 1, ...b, harness: signer.publicKey } as AuthorizationBody, signer);

export const mintOutcome = (b: Omit<OutcomeBody, "receipt_type" | "version" | "harness">, signer: Signer): Outcome =>
  seal({ receipt_type: "OUTCOME", version: 1, ...b, harness: signer.publicKey } as OutcomeBody, signer);
