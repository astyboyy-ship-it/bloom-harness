import assert from "node:assert/strict";
import { test } from "node:test";
import type { Action } from "../src/action.ts";
import { approve } from "../src/approval.ts";
import { hashOf, without } from "../src/canonical.ts";
import { Harness } from "../src/harness.ts";
import type { Mandate } from "../src/mandate.ts";
import type { Authorization, Receipt } from "../src/receipts.ts";
import { MemoryRevocations, revokeMandate } from "../src/revocation.ts";
import { MemorySink } from "../src/sinks.ts";
import { verifyRun } from "../src/verify.ts";
import { clock, harnessFor, K, mandate, ok, reseal } from "./helpers.ts";

const trust = { principal: K.principal.publicKey, harness: K.harness.publicKey };

/** A mixed run: permitted calls with outcomes, an approval, a refusal, a tool error. Receipts 1-9. */
async function reference(): Promise<{ m: Mandate; receipts: Receipt[] }> {
  const m = mandate();
  const { h, sink } = harnessFor(m, { now: clock() });
  const pay: Action = { action_id: "p1", tool: "payments.send", args: { amount_cents: 1_200 } };
  await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok({ text: "a" })); // 1 A PASS, 2 O OK
  await h.call({ action_id: "x1", tool: "accounts.delete", args: {} }, ok()); // 3 A FAIL
  await h.call(pay, ok({ paid: true }), { approval: approve(m, pay, K.approver, "APPROVE", new Date("2026-03-01T09:00:10.000Z")) }); // 4 A PASS, 5 O OK
  await h.call({ action_id: "e1", tool: "email.send", args: { to: "ops@example.test" } }, () => ({ ok: false, error: "smtp down" })); // 6 A PASS, 7 O TOOL_ERROR
  await h.call({ action_id: "r2", tool: "notes.read", args: { id: "n2" } }, ok()); // 8 A PASS, 9 O OK
  return { m, receipts: sink.receipts };
}

const failuresOf = (m: Mandate, receipts: unknown[], extra: Partial<Parameters<typeof verifyRun>[0]> = {}) => verifyRun({ mandate: m, receipts, trust, ...extra }).failures;
const some = (failures: string[], re: RegExp) => assert.ok(failures.some((f) => re.test(f)), `expected ${re} in:\n${failures.join("\n")}`);

test("a genuine run verifies, and its facts come from the receipts alone", async () => {
  const { m, receipts } = await reference();
  const v = verifyRun({ mandate: m, receipts, trust });
  assert.deepEqual(v.failures, []);
  assert.equal(v.valid, true);
  assert.deepEqual(v.facts, {
    receipts: 9,
    permitted: 4,
    refused: 1,
    refusals_by_reason: { TOOL_NOT_ALLOWED: 1 },
    calls_by_tool: { "notes.read": 2, "payments.send": 1, "email.send": 1 },
    spend_cents: 1_210,
    outcomes: { OK: 3, TOOL_ERROR: 1 },
    approvals_used: 1,
    incomplete: [],
    halted: null,
  });
  assert.equal(verifyRun({ mandate: JSON.parse(JSON.stringify(m)), receipts: JSON.parse(JSON.stringify(receipts)), trust }).valid, true, "survives a JSON round trip");
});

test("editing, re-hashing or re-signing a receipt with another key is caught", async () => {
  const { m, receipts } = await reference();
  const edited = structuredClone(receipts);
  ((edited[3] as Authorization).action as Action).args.amount_cents = 9_000;
  some(failuresOf(m, edited), /receipt 4: receipt_hash does not match its contents/);
  const rehashed = structuredClone(edited);
  rehashed[3] = { ...rehashed[3], receipt_hash: hashOf(without(rehashed[3] as Receipt, "receipt_hash", "harness_signature")) } as Receipt;
  some(failuresOf(m, rehashed), /receipt 4: not signed by the mandate's harness key/);
  some(failuresOf(m, rehashed), /receipt 5: prev_hash does not link/);
  const other = reseal(receipts, 3, { action: { action_id: "p1", tool: "payments.send", args: { amount_cents: 9_000 } } }, K.other);
  some(failuresOf(m, other), /receipt 4: not signed by the mandate's harness key/);
});

test("dropping, reordering, duplicating or truncating receipts is caught", async () => {
  const { m, receipts } = await reference();
  const dropped = receipts.filter((_, i) => i !== 2);
  some(failuresOf(m, dropped), /receipt 3: seq 4, expected 3/);
  some(failuresOf(m, dropped), /receipt 3: prev_hash does not link/);
  const swapped = [receipts[0], receipts[2], receipts[1], ...receipts.slice(3)];
  some(failuresOf(m, swapped), /receipt 2: seq 3, expected 2/);
  const duplicated = [...receipts.slice(0, 2), receipts[1], ...receipts.slice(2)];
  some(failuresOf(m, duplicated), /receipt 3: repeats an earlier receipt/);
  const truncated = receipts.slice(0, -1);
  some(failuresOf(m, truncated), /incomplete: r2 was permitted \(receipt 8\) but no outcome was recorded/);
  assert.deepEqual(verifyRun({ mandate: m, receipts: truncated, trust }).facts.incomplete, ["r2"]);
});

test("even the harness's own key cannot make a decision the mandate does not give", async () => {
  const { m, receipts } = await reference();
  const refused = receipts[2] as Authorization;
  const forgedPass = reseal(receipts, 2, { result: "PASS", reason_code: "OK", checks: refused.checks.map((c) => ({ ...c, pass: true })), counters: { ...refused.counters, calls: refused.counters.calls + 1, refusals: 0 } }, K.harness);
  some(failuresOf(m, forgedPass), /receipt 3: the recorded decision does not follow from the mandate .*the mandate gives FAIL TOOL_NOT_ALLOWED/);
  const cheaper = receipts[3] as Authorization;
  const forgedCounters = reseal(receipts, 3, { counters: { ...cheaper.counters, spend_cents: 0 } }, K.harness);
  some(failuresOf(m, forgedCounters), /receipt 4: the recorded decision does not follow from the mandate \(counters differ/);
  const extraOutcome = reseal([...receipts, { ...(receipts[1] as Receipt), seq: 10 }], 9, { seq: 10, action_id: "x1", authorization_hash: receipts[2]?.receipt_hash }, K.harness);
  some(failuresOf(m, extraOutcome), /receipt 10: an outcome that answers no earlier permitted call/);
  const noApproval = reseal(receipts, 3, { approval: null }, K.harness);
  some(failuresOf(m, noApproval), /receipt 4: the recorded decision does not follow from the mandate .*FAIL APPROVAL_REQUIRED/);
});

test("pinned keys: the wrong principal, the wrong harness, or another mandate's receipts fail", async () => {
  const { m, receipts } = await reference();
  some(verifyRun({ mandate: m, receipts, trust: { principal: K.other.publicKey } }).failures, /untrusted_principal/);
  some(verifyRun({ mandate: m, receipts, trust: { principal: K.principal.publicKey, harness: K.other.publicKey } }).failures, /names a harness key other than the pinned one/);
  const m2 = mandate({ mandate_id: "test-run-2" });
  some(failuresOf(m2, receipts), /receipt 1: belongs to another mandate/);
});

test("a principal's revocation notice catches a harness whose registry never heard of it", async () => {
  const m = mandate();
  const lagging = new MemoryRevocations(); // the principal revoked elsewhere; this registry was never told
  const sink = new MemorySink();
  const h = new Harness({ mandate: m, principal: K.principal.publicKey, signer: K.harness, sink, revocations: lagging, now: clock() });
  await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok());
  await h.call({ action_id: "r2", tool: "notes.read", args: { id: "n2" } }, ok());
  const notice = revokeMandate(m, K.principal, new Date("2026-03-01T09:01:02.500Z"));
  assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust }).valid, true, "without the notice the run looks fine");
  some(failuresOf(m, sink.receipts, { revocation: notice }), /receipt 3: permitted a call at 2026-03-01T09:01:03.000Z, after the principal revoked the mandate/);
  const fake = { ...notice, revoked_at: "2026-03-01T09:00:00.000Z" };
  some(failuresOf(m, sink.receipts, { revocation: fake }), /revocation notice: notice_hash does not match/);
  assert.throws(() => revokeMandate(m, K.other, new Date()), /only the mandate's principal/);
});

test("after a halt, no call may be decided; only outcomes of calls already running may follow", async () => {
  const m = mandate({ limits: { ...mandate().limits, max_refusals: 0 } });
  const { h, sink } = harnessFor(m);
  await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok());
  await h.call({ action_id: "x1", tool: "accounts.delete", args: {} }, ok()).catch(() => undefined);
  assert.equal(h.halted, "REFUSAL_LIMIT_REACHED");
  const extra = reseal([...sink.receipts, { ...(sink.receipts[0] as Receipt), seq: 4 }], 3, { seq: 4, action: { action_id: "r9", tool: "notes.read", args: { id: "n9" } } }, K.harness);
  some(failuresOf(m, extra), /receipt 4: a call was decided after the run halted \(REFUSAL_LIMIT_REACHED\)/);
});

test("garbage in never throws: every malformed receipt is reported with its position", async () => {
  const { m, receipts } = await reference();
  const junk: unknown[] = [null, 7, "x", [], { receipt_type: "AUTHORIZATION" }, { ...receipts[0], seq: -1 }, { ...receipts[1], status: "FINE" }];
  const v = verifyRun({ mandate: m, receipts: junk, trust });
  assert.equal(v.valid, false);
  for (const n of [1, 2, 3, 4, 5, 6, 7]) some(v.failures, new RegExp(`^receipt ${n}: `));
  assert.equal(verifyRun({ mandate: { nope: true }, receipts, trust }).valid, false);
});
