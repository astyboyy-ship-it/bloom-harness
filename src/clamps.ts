import { actionHash, actionProblems, type Action } from "./action.ts";
import { approvalProblems } from "./approval.ts";
import { byteLength } from "./canonical.ts";
import type { ArgRule, Mandate, ToolRule } from "./mandate.ts";
import { byKey } from "./shape.ts";
import { meetsRequirements, verifyClaim, type CheckerEntry, type Requirement } from "../vendor/bloom-claim/src/bloom-claim.js";

/**
 * The clamps: one pure function from (mandate, action, approval, time, revocation read, run counters) to a
 * decision. No model, no prompt, no I/O: plain comparisons over integers, strings, keys and timestamps. The harness
 * runs it before every call, and the offline verifier runs it again on every receipt, so a decision that does not
 * follow from the mandate is caught even when the harness's own key signed it.
 *
 * Every check is blocking. The first failing check, in the order below, is the reason code. Run-level conditions
 * come first, so once authority is gone every call halts the run.
 */
export const REASONS = [
  "OK",
  "REVOKED",
  "REVOCATION_UNKNOWN",
  "NOT_YET_VALID",
  "EXPIRED",
  "CALL_LIMIT_REACHED",
  "MALFORMED_ACTION",
  "DUPLICATE_ACTION",
  "TOOL_NOT_ALLOWED",
  "ARG_OUT_OF_BOUNDS",
  "TOOL_BUDGET_EXHAUSTED",
  "SPEND_CAP_EXCEEDED",
  "APPROVAL_REQUIRED",
  "APPROVAL_INVALID",
  "HUMAN_DECLINED",
  "CLAIM_MISSING",
] as const;
export type ReasonCode = (typeof REASONS)[number];

/** Why a run stopped for good. After a halt no call is authorized again; outcomes of calls already running are still recorded. */
export const HALTS = ["REVOKED", "EXPIRED", "CALL_LIMIT_REACHED", "REFUSAL_LIMIT_REACHED", "FAILURE_LIMIT_REACHED"] as const;
export type HaltReason = (typeof HALTS)[number];

export type Check = { code: string; pass: boolean; blocking: boolean; detail: string; reason?: ReasonCode };

export type Counters = {
  /** Permitted calls. */
  calls: number;
  /** Cost of permitted calls, in whole cents. */
  spend_cents: number;
  refusals: number;
  failures: number;
  /** Permitted calls per tool. */
  tool_calls: Record<string, number>;
};

/** The revocation registry as read inside the decision. UNKNOWN (the read failed) refuses the call: fail closed. */
export type Revocation = { status: "LIVE" | "REVOKED" | "UNKNOWN"; revoked_at: string | null };

export type Decision = {
  result: "PASS" | "FAIL";
  reason_code: ReasonCode;
  checks: Check[];
  /** What the call costs (or would have cost), in whole cents; 0 when it could not be computed. */
  cost_cents: number;
  /** The run's counters after this decision. */
  counters: Counters;
  halt: HaltReason | null;
  action_hash: string | null;
};

export type DecideInput = {
  mandate: Mandate;
  /** The action as recorded: plain JSON, or null when it was not recordable. */
  action: unknown;
  /** The approval presented with the call, as recorded, or null. Read only for tools that require one. */
  approval: unknown;
  now: Date;
  revocation: Revocation;
  counters: Counters;
  /** action_ids already permitted under this mandate. */
  used: ReadonlySet<string>;
  /** The claims presented with the call, as recorded, or null. Read only for tools with requires_claims. */
  claims?: unknown;
  /** The registry and issuers claims are verified against. The harness and the verifier must be given the same. */
  claimContext?: ClaimContext | null;
};

/** How presented claims are verified: the kernel's checker registry, the trusted issuers, and the checkers' context. */
export type ClaimContext = { checkers: Map<string, CheckerEntry>; trustedIssuers: string[]; context?: Record<string, unknown> };

/**
 * Whether the presented claims meet the tool's requirements. Each claim is verified by the kernel (seal, trusted
 * issuer, its checker re-run offline); only ADMITTED ones count. Pure: the verifier gets the same answer later.
 */
function claimsCheck(reqs: Requirement[], claims: unknown, ctx: ClaimContext | null | undefined, now: Date): Check {
  const code = "CLAIMS_ADMITTED";
  const fail = (detail: string): Check => ({ code, pass: false, blocking: true, reason: "CLAIM_MISSING", detail });
  if (!ctx) return fail("no claim checkers are configured, so no claim can be admitted");
  if (!Array.isArray(claims) || claims.length === 0) return fail(`this tool needs admitted claims: ${reqs.map((r) => r.predicate).join(", ")}`);
  try {
    const verified = claims.map((c) => ({ claim: c, status: verifyClaim(c, { checkers: ctx.checkers, trustedIssuers: ctx.trustedIssuers, context: ctx.context ?? {} }).status }));
    const r = meetsRequirements(reqs, verified as Parameters<typeof meetsRequirements>[1], { now: now.toISOString() });
    if (!r.ok) return fail(r.missing.map((x) => `${x.requirement.predicate}: ${x.reason}`).join("; "));
    return { code, pass: true, blocking: true, reason: "CLAIM_MISSING", detail: `admitted: ${r.used.map((h) => h.slice(0, 12)).join(", ")}` };
  } catch {
    return fail("the claims could not be verified");
  }
}

export const zeroCounters = (): Counters => ({ calls: 0, spend_cents: 0, refusals: 0, failures: 0, tool_calls: {} });

const toolCount = (c: Counters, tool: string): number => (Object.hasOwn(c.tool_calls, tool) ? (c.tool_calls[tool] ?? 0) : 0);

function argProblem(name: string, r: ArgRule, v: unknown): string | null {
  switch (r.type) {
    case "string":
      if (typeof v !== "string") return `${name}: expected a string`;
      if (v.length > r.max_length) return `${name}: ${v.length} characters, the limit is ${r.max_length}`;
      if (r.one_of && !r.one_of.includes(v)) return `${name}: not one of the ${r.one_of.length} allowed values`;
      return null;
    case "integer":
      if (!Number.isSafeInteger(v)) return `${name}: expected a whole number`;
      if ((v as number) < r.min || (v as number) > r.max) return `${name}: ${v} is outside ${r.min}..${r.max}`;
      return null;
    case "boolean":
      return typeof v === "boolean" ? null : `${name}: expected true or false`;
    case "json": {
      const n = byteLength(v);
      return n > r.max_bytes ? `${name}: ${n} bytes, the limit is ${r.max_bytes}` : null;
    }
  }
}

/** Every argument problem, in a stable order: undeclared arguments, then declared ones by name. */
export function argProblems(rule: ToolRule, args: Record<string, unknown>): string[] {
  const p: string[] = [];
  for (const k of Object.keys(args).sort()) if (!Object.hasOwn(rule.args, k)) p.push(`${k}: not an argument of this tool`);
  for (const [k, r] of Object.entries(rule.args).sort(byKey)) {
    if (!Object.hasOwn(args, k)) {
      if (!r.optional) p.push(`${k}: missing`);
      continue;
    }
    const problem = argProblem(k, r, args[k]);
    if (problem) p.push(problem);
  }
  return p;
}

function approvalCheck(approval: unknown, m: Mandate, action_hash: string, now: Date): Check {
  const code = "HUMAN_APPROVED";
  if (approval === null || approval === undefined) return { code, pass: false, blocking: true, reason: "APPROVAL_REQUIRED", detail: `this tool needs a signed approval of action ${action_hash}` };
  const p = approvalProblems(approval, m, action_hash, now);
  if (p.length) return { code, pass: false, blocking: true, reason: "APPROVAL_INVALID", detail: p.join("; ") };
  const a = approval as { approver: string; decision: string; issued_at: string };
  if (a.decision === "DECLINE") return { code, pass: false, blocking: true, reason: "HUMAN_DECLINED", detail: `declined by ${a.approver} at ${a.issued_at}` };
  return { code, pass: true, blocking: true, reason: "APPROVAL_REQUIRED", detail: `approved by ${a.approver} at ${a.issued_at}` };
}

export function decide(i: DecideInput): Decision {
  const m = i.mandate;
  const t = i.now.getTime();
  const checks: Check[] = [];
  const add = (code: string, pass: boolean, reason: ReasonCode, detail: string) => checks.push({ code, pass, blocking: true, reason, detail });

  const rv = i.revocation;
  add(
    "AUTHORITY_NOT_REVOKED",
    rv.status === "LIVE",
    rv.status === "UNKNOWN" ? "REVOCATION_UNKNOWN" : "REVOKED",
    rv.status === "LIVE" ? "not revoked" : rv.status === "UNKNOWN" ? "the revocation registry could not be read" : `revoked at ${rv.revoked_at}`,
  );
  add("MANDATE_STARTED", t >= Date.parse(m.issued_at), "NOT_YET_VALID", `valid from ${m.issued_at}`);
  add("MANDATE_NOT_EXPIRED", t < Date.parse(m.expires_at), "EXPIRED", `valid until ${m.expires_at}`);
  add("CALLS_WITHIN_LIMIT", i.counters.calls < m.limits.max_calls, "CALL_LIMIT_REACHED", `${i.counters.calls} of ${m.limits.max_calls} calls used`);

  const shape = actionProblems(i.action);
  add("ACTION_WELL_FORMED", shape.length === 0, "MALFORMED_ACTION", shape.length ? shape.join("; ") : "action_id, tool and args are well formed");
  let cost = 0;
  let action_hash: string | null = null;
  let tool = "";
  if (shape.length === 0) {
    const a = i.action as Action;
    tool = a.tool;
    action_hash = actionHash(m.mandate_hash, a);
    const dup = i.used.has(a.action_id);
    add("ACTION_ID_UNUSED", !dup, "DUPLICATE_ACTION", dup ? `${a.action_id} already ran under this mandate` : `${a.action_id} has not run before`);
    const rule = Object.hasOwn(m.tools, a.tool) ? m.tools[a.tool] : undefined;
    add("TOOL_ALLOWED", rule !== undefined, "TOOL_NOT_ALLOWED", rule ? `${a.tool} is in the mandate` : `${a.tool} is not in the mandate (allowed: ${Object.keys(m.tools).sort().join(", ")})`);
    if (rule) {
      const argp = argProblems(rule, a.args);
      add("ARGS_WITHIN_RULES", argp.length === 0, "ARG_OUT_OF_BOUNDS", argp.length ? argp.join("; ") : "every argument is within its rule");
      const used = toolCount(i.counters, a.tool);
      add("TOOL_CALLS_WITHIN_BUDGET", used < rule.max_calls, "TOOL_BUDGET_EXHAUSTED", `${used} of ${rule.max_calls} ${a.tool} calls used`);
      if (argp.length === 0) {
        cost = rule.cost_cents + (rule.cost_arg ? (a.args[rule.cost_arg] as number) : 0);
        const after = i.counters.spend_cents + cost;
        add("SPEND_WITHIN_CAP", Number.isSafeInteger(after) && after <= m.limits.max_spend_cents, "SPEND_CAP_EXCEEDED", `${i.counters.spend_cents} + ${cost} = ${after} of ${m.limits.max_spend_cents} cents`);
        if (!Number.isSafeInteger(cost)) cost = 0;
      }
      if (rule.requires_approval) checks.push(approvalCheck(i.approval, m, action_hash, i.now));
      if (rule.requires_claims) checks.push(claimsCheck(rule.requires_claims, i.claims ?? null, i.claimContext, i.now));
    }
  }

  const firstFail = checks.find((c) => c.blocking && !c.pass);
  const result = firstFail ? "FAIL" : "PASS";
  const reason_code: ReasonCode = firstFail?.reason ?? "OK";
  const c: Counters = { ...i.counters, tool_calls: { ...i.counters.tool_calls } };
  if (result === "PASS") {
    c.calls += 1;
    c.spend_cents += cost;
    c.tool_calls[tool] = toolCount(i.counters, tool) + 1;
  } else c.refusals += 1;
  let halt: HaltReason | null = null;
  if (result === "FAIL") {
    if (reason_code === "REVOKED" || reason_code === "EXPIRED" || reason_code === "CALL_LIMIT_REACHED") halt = reason_code;
    else if (c.refusals > m.limits.max_refusals) halt = "REFUSAL_LIMIT_REACHED";
  }
  return { result, reason_code, checks, cost_cents: cost, counters: c, halt, action_hash };
}

/** The failure count and halt after an outcome. A run already halted is not halted again. */
export function settle(m: Mandate, failuresBefore: number, ok: boolean, alreadyHalted: boolean): { failures: number; halt: HaltReason | null } {
  const failures = failuresBefore + (ok ? 0 : 1);
  return { failures, halt: !ok && !alreadyHalted && failures > m.limits.max_failures ? "FAILURE_LIMIT_REACHED" : null };
}
