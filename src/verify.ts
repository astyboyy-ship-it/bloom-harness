import { canonicalize, GENESIS, hashOf } from "./canonical.ts";
import { decide, settle, zeroCounters, type ClaimContext, type Counters, type HaltReason } from "./clamps.ts";
import { agilityProblems, parsePin, type Pin, withoutSeal } from "./agility.ts";
import { verifySignature } from "./keys.ts";
import { pinFor, verifyMandate, type Mandate } from "./mandate.ts";
import { domainOf, receiptProblems, type Authorization, type Outcome, type Receipt } from "./receipts.ts";
import { noticeProblems, type RevocationNotice } from "./revocation.ts";

/**
 * The offline verifier. Given the mandate, the receipts (in chain order) and the keys the auditor trusts, it checks
 * every signature and hash, the chain's linkage, and then replays the run: each AUTHORIZATION's decision is computed
 * again from the mandate with the clamps, each OUTCOME must answer exactly one earlier PASS, and the counters and
 * halts must follow. The facts it returns come from the receipts only; nothing an agent says about its run is input.
 */
export type Facts = {
  receipts: number;
  permitted: number;
  refused: number;
  refusals_by_reason: Record<string, number>;
  calls_by_tool: Record<string, number>;
  spend_cents: number;
  outcomes: Record<string, number>;
  approvals_used: number;
  /** action_ids that were permitted but have no recorded outcome. */
  incomplete: string[];
  halted: HaltReason | null;
};

export type Verdict = { valid: boolean; failures: string[]; facts: Facts };

export type VerifyInput = {
  mandate: unknown;
  receipts: unknown[];
  /** Pinned keys. principal_pq / harness_pq pin their post-quantum keys ("ALG:key"); the mandate's cosigner_pins are used otherwise. */
  trust: { principal: string; harness?: string; principal_pq?: string; harness_pq?: string };
  /** The principal's signed revocation notice, if the mandate was revoked. */
  revocation?: unknown;
  /** For mandates whose tools require claims: the same registry and issuers the harness verified them with. */
  claims?: ClaimContext;
};

const bump = (o: Record<string, number>, k: string, n = 1) => {
  o[k] = (Object.hasOwn(o, k) ? (o[k] ?? 0) : 0) + n;
};

export function verifyRun(input: VerifyInput): Verdict {
  const failures: string[] = [];
  const facts: Facts = { receipts: input.receipts.length, permitted: 0, refused: 0, refusals_by_reason: {}, calls_by_tool: {}, spend_cents: 0, outcomes: {}, approvals_used: 0, incomplete: [], halted: null };
  const mp = verifyMandate(input.mandate, { principal: input.trust.principal, ...(input.trust.principal_pq !== undefined ? { principal_pq: input.trust.principal_pq } : {}) });
  if (mp.length) return { valid: false, failures: mp, facts };
  const m = input.mandate as Mandate;
  if (input.trust.harness !== undefined && input.trust.harness !== m.harness) failures.push("mandate.harness: the mandate names a harness key other than the pinned one");
  let harnessPin: Pin | null = pinFor(m, m.harness);
  if (input.trust.harness_pq !== undefined) {
    try {
      const given = parsePin(input.trust.harness_pq);
      if (harnessPin && (harnessPin.alg !== given.alg || harnessPin.publicKey !== given.publicKey)) failures.push("mandate.cosigner_pins: the harness's pin differs from the pinned one");
      harnessPin = given;
    } catch (e) {
      return { valid: false, failures: [`trust.harness_pq: ${(e as Error).message}`], facts };
    }
  }
  let revokedAt: number | null = null;
  if (input.revocation !== undefined) {
    const np = noticeProblems(input.revocation, m);
    if (np.length) failures.push(...np.map((x) => `revocation notice: ${x}`));
    else revokedAt = Date.parse((input.revocation as RevocationNotice).revoked_at);
  }

  let counters: Counters = zeroCounters();
  const used = new Set<string>();
  const pending = new Map<string, { action_id: string; issued_at: string; seq: number }>();
  const seen = new Set<string>();
  let prev = GENESIS;
  let prevTime = Number.NEGATIVE_INFINITY;
  let halted: HaltReason | null = null;

  input.receipts.forEach((raw, i) => {
    const at = `receipt ${i + 1}`;
    const shape = receiptProblems(raw);
    if (shape.length) {
      failures.push(...shape.map((s) => `${at}: ${s}`));
      const h = (raw as { receipt_hash?: unknown } | null)?.receipt_hash;
      prev = typeof h === "string" ? h : prev; // keep linking, so one bad receipt does not fail every later one
      return;
    }
    const r = raw as Receipt;
    if (r.mandate_id !== m.mandate_id || r.mandate_hash !== m.mandate_hash) failures.push(`${at}: belongs to another mandate`);
    if (hashOf(withoutSeal(r, "receipt_hash", "harness_signature")) !== r.receipt_hash) failures.push(`${at}: receipt_hash does not match its contents (edited after signing)`);
    else if (r.harness !== m.harness || !verifySignature(m.harness, domainOf(r), r.receipt_hash, r.harness_signature)) failures.push(`${at}: not signed by the mandate's harness key`);
    else failures.push(...agilityProblems(r, domainOf(r), r.receipt_hash, "optional", harnessPin).map((x) => `${at}: ${x}`));
    if (seen.has(r.receipt_hash)) failures.push(`${at}: repeats an earlier receipt`);
    seen.add(r.receipt_hash);
    if (r.seq !== i + 1) failures.push(`${at}: seq ${r.seq}, expected ${i + 1} (a receipt is missing, reordered or inserted)`);
    if (r.prev_hash !== prev) failures.push(`${at}: prev_hash does not link to the receipt before it${i === 0 ? " (the first must link to GENESIS)" : ""}`);
    const t = Date.parse(r.issued_at);
    if (t < prevTime) failures.push(`${at}: issued earlier than the receipt before it`);
    prev = r.receipt_hash;
    prevTime = Math.max(prevTime, t);

    if (r.receipt_type === "AUTHORIZATION") {
      const a = r as Authorization;
      if (halted) failures.push(`${at}: a call was decided after the run halted (${halted})`);
      const d = decide({ mandate: m, action: a.action, approval: a.approval, now: new Date(a.issued_at), revocation: a.revocation, counters, used, claims: a.claims ?? null, claimContext: input.claims ?? null });
      const recorded = { result: a.result, reason_code: a.reason_code, checks: a.checks, cost_cents: a.cost_cents, counters: a.counters, halt: a.halt, action_hash: a.action_hash };
      const recomputed = { result: d.result, reason_code: d.reason_code, checks: d.checks, cost_cents: d.cost_cents, counters: d.counters, halt: d.halt, action_hash: d.action_hash };
      if (canonicalize(recorded) !== canonicalize(recomputed)) {
        const differ = Object.keys(recorded).filter((k) => canonicalize(recorded[k as keyof typeof recorded]) !== canonicalize(recomputed[k as keyof typeof recomputed]));
        failures.push(`${at}: the recorded decision does not follow from the mandate (${differ.join(", ")} differ; the mandate gives ${d.result} ${d.reason_code})`);
      }
      if (a.approval !== null && !d.checks.some((c) => c.code === "HUMAN_APPROVED")) failures.push(`${at}: carries an approval the decision does not read`);
      if (Object.hasOwn(a, "claims") !== d.checks.some((c) => c.code === "CLAIMS_ADMITTED")) failures.push(`${at}: ${Object.hasOwn(a, "claims") ? "carries claims the decision does not read" : "omits the claims its decision read"}`);
      if (revokedAt !== null && a.result === "PASS" && t >= revokedAt) failures.push(`${at}: permitted a call at ${a.issued_at}, after the principal revoked the mandate`);
      // Replay what the harness recorded, so one wrong receipt is reported once, not again in every later one.
      counters = structuredClone(a.counters);
      if (a.result === "PASS") {
        const act = a.action as { action_id: string; tool: string };
        used.add(act.action_id);
        pending.set(a.receipt_hash, { action_id: act.action_id, issued_at: a.issued_at, seq: a.seq });
        facts.permitted += 1;
        bump(facts.calls_by_tool, act.tool);
        if (a.checks.some((c) => c.code === "HUMAN_APPROVED" && c.pass)) facts.approvals_used += 1;
      } else {
        facts.refused += 1;
        bump(facts.refusals_by_reason, a.reason_code);
      }
      if (a.halt) halted = a.halt;
    } else {
      const o = r as Outcome;
      const p = pending.get(o.authorization_hash);
      if (!p) failures.push(`${at}: an outcome that answers no earlier permitted call still waiting for one`);
      else {
        if (p.action_id !== o.action_id) failures.push(`${at}: names action ${o.action_id}, but its authorization permitted ${p.action_id}`);
        if (Date.parse(o.started_at) < Date.parse(p.issued_at)) failures.push(`${at}: the call started before it was authorized`);
        pending.delete(o.authorization_hash);
      }
      const s = settle(m, counters.failures, o.status === "OK", halted !== null);
      if (s.failures !== o.failures || s.halt !== o.halt) failures.push(`${at}: the failure count or halt does not follow from the outcomes before it`);
      counters = { ...counters, failures: o.failures };
      bump(facts.outcomes, o.status);
      if (o.halt) halted = o.halt;
    }
  });

  for (const p of pending.values()) {
    failures.push(`incomplete: ${p.action_id} was permitted (receipt ${p.seq}) but no outcome was recorded`);
    facts.incomplete.push(p.action_id);
  }
  facts.spend_cents = counters.spend_cents;
  facts.halted = halted;
  return { valid: failures.length === 0, failures, facts };
}
