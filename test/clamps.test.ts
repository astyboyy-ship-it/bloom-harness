import assert from "node:assert/strict";
import { test } from "node:test";
import { actionHash, type Action } from "../src/action.ts";
import { approve } from "../src/approval.ts";
import { decide, settle, zeroCounters, type Counters, type DecideInput, type Revocation } from "../src/clamps.ts";
import { DURING, EXPIRES, ISSUED, K, mandate } from "./helpers.ts";

const M = mandate();
const LIVE: Revocation = { status: "LIVE", revoked_at: null };
const act = (tool: string, args: Record<string, unknown>, action_id = "a1"): Action => ({ action_id, tool, args });
const run = (action: unknown, o: Partial<DecideInput> = {}) => decide({ mandate: M, action, approval: null, now: DURING, revocation: LIVE, counters: zeroCounters(), used: new Set(), ...o });
const counters = (o: Partial<Counters>): Counters => ({ ...zeroCounters(), ...o });

test("a call inside the mandate passes, is costed, counted and bound to its action hash", () => {
  const a = act("email.send", { to: "ops@example.test", priority: "high" });
  const d = run(a);
  assert.equal(d.result, "PASS");
  assert.equal(d.reason_code, "OK");
  assert.equal(d.halt, null);
  assert.equal(d.cost_cents, 10);
  assert.deepEqual(d.counters, { calls: 1, spend_cents: 10, refusals: 0, failures: 0, tool_calls: { "email.send": 1 } });
  assert.equal(d.action_hash, actionHash(M.mandate_hash, a));
  assert.ok(d.checks.every((c) => c.pass && c.blocking));
});

test("each clamp refuses on its own, with its reason code, and only run-level ones halt the run", () => {
  const read = act("notes.read", { id: "n1" });
  const cases: [string, unknown, Partial<DecideInput>, string | null][] = [
    ["REVOKED", read, { revocation: { status: "REVOKED", revoked_at: ISSUED } }, "REVOKED"],
    ["REVOCATION_UNKNOWN", read, { revocation: { status: "UNKNOWN", revoked_at: null } }, null],
    ["NOT_YET_VALID", read, { now: new Date(Date.parse(ISSUED) - 1) }, null],
    ["EXPIRED", read, { now: new Date(EXPIRES) }, "EXPIRED"],
    ["CALL_LIMIT_REACHED", read, { counters: counters({ calls: 6 }) }, "CALL_LIMIT_REACHED"],
    ["MALFORMED_ACTION", null, {}, null],
    ["MALFORMED_ACTION", { action_id: "a1", tool: "notes.read", args: [] }, {}, null],
    ["MALFORMED_ACTION", { ...read, sneaky: true }, {}, null],
    ["MALFORMED_ACTION", act("notes.read", { id: "n1" }, " spaces "), {}, null],
    ["DUPLICATE_ACTION", read, { used: new Set(["a1"]) }, null],
    ["TOOL_NOT_ALLOWED", act("accounts.delete", {}), {}, null],
    ["TOOL_NOT_ALLOWED", act("toString", {}), {}, null],
    ["TOOL_NOT_ALLOWED", act("constructor", {}), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("notes.read", { id: "n1", extra: 1 }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("notes.read", {}), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("notes.read", { id: "123456789" }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("notes.read", { id: 7 }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("email.send", { to: "a", priority: "urgent" }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("payments.send", { amount_cents: 10_001 }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("payments.send", { amount_cents: 100.5 }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("payments.send", { amount_cents: 100, urgent: "yes" }), {}, null],
    ["ARG_OUT_OF_BOUNDS", act("payments.send", { amount_cents: 100, memo: { note: "x".repeat(80) } }), {}, null],
    ["TOOL_BUDGET_EXHAUSTED", act("email.send", { to: "a" }), { counters: counters({ calls: 2, tool_calls: { "email.send": 2 } }) }, null],
    ["SPEND_CAP_EXCEEDED", act("email.send", { to: "a" }), { counters: counters({ spend_cents: 14_991 }) }, null],
    ["APPROVAL_REQUIRED", act("payments.send", { amount_cents: 100 }), {}, null],
  ];
  for (const [reason, action, o, halt] of cases) {
    const d = run(action, o);
    assert.equal(d.result, "FAIL", reason);
    assert.equal(d.reason_code, reason, `${reason}: got ${d.reason_code} (${d.checks.find((c) => !c.pass)?.detail})`);
    assert.equal(d.halt, halt, reason);
    assert.equal(d.counters.refusals, (o.counters?.refusals ?? 0) + 1);
    assert.equal(d.counters.calls, o.counters?.calls ?? 0, "a refusal permits nothing");
  }
});

test("boundaries are exact: the spend cap, the expiry instant and the start instant", () => {
  const send = act("email.send", { to: "a" });
  assert.equal(run(send, { counters: counters({ spend_cents: 14_990 }) }).result, "PASS", "exactly at the cap");
  assert.equal(run(send, { counters: counters({ spend_cents: 14_991 }) }).reason_code, "SPEND_CAP_EXCEEDED");
  assert.equal(run(send, { now: new Date(Date.parse(EXPIRES) - 1) }).result, "PASS");
  assert.equal(run(send, { now: new Date(EXPIRES) }).reason_code, "EXPIRED");
  assert.equal(run(send, { now: new Date(ISSUED) }).result, "PASS");
  const huge = run(send, { counters: counters({ spend_cents: Number.MAX_SAFE_INTEGER }) });
  assert.equal(huge.reason_code, "SPEND_CAP_EXCEEDED", "an unsafe sum never passes");
});

test("run-level conditions come first: once authority is gone every call halts, whatever it asks for", () => {
  const bad = act("accounts.delete", {});
  assert.equal(run(bad, { revocation: { status: "REVOKED", revoked_at: ISSUED } }).reason_code, "REVOKED");
  assert.equal(run(bad, { counters: counters({ calls: 6 }) }).halt, "CALL_LIMIT_REACHED");
  assert.equal(run(bad, { now: new Date(EXPIRES) }).halt, "EXPIRED");
});

test("the refusal that goes past max_refusals halts the run", () => {
  const bad = act("accounts.delete", {});
  assert.equal(run(bad, { counters: counters({ refusals: 2 }) }).halt, null);
  assert.equal(run(bad, { counters: counters({ refusals: 3 }) }).halt, "REFUSAL_LIMIT_REACHED");
  const strict = mandate({ limits: { ...M.limits, max_refusals: 0 } });
  assert.equal(decide({ mandate: strict, action: bad, approval: null, now: DURING, revocation: LIVE, counters: zeroCounters(), used: new Set() }).halt, "REFUSAL_LIMIT_REACHED");
});

test("approvals bind one exact action under one mandate, from a named approver, dated before the call", () => {
  const pay = act("payments.send", { amount_cents: 2_500 });
  const before = new Date(Date.parse(DURING.toISOString()) - 1_000);
  const good = approve(M, pay, K.approver, "APPROVE", before);
  const passed = run(pay, { approval: good });
  assert.equal(passed.result, "PASS");
  assert.equal(passed.cost_cents, 2_500, "cost_arg adds the amount");
  const fails = (approval: unknown, action: Action = pay) => run(action, { approval }).checks.find((c) => c.code === "HUMAN_APPROVED");
  assert.equal(fails(approve(M, pay, K.approver, "DECLINE", before))?.reason, "HUMAN_DECLINED");
  assert.match(fails(good, act("payments.send", { amount_cents: 9_999 }))?.detail ?? "", /different action/);
  assert.match(fails(good, act("payments.send", { amount_cents: 2_500 }, "a2"))?.detail ?? "", /different action/, "another action_id is another action");
  assert.match(fails(approve(M, pay, K.other, "APPROVE", before))?.detail ?? "", /not one of the mandate's approvers/);
  assert.match(fails(approve(mandate({ mandate_id: "other-run" }), pay, K.approver, "APPROVE", before))?.detail ?? "", /another mandate/);
  assert.match(fails(approve(M, pay, K.approver, "APPROVE", new Date(DURING.getTime() + 1)))?.detail ?? "", /dated after the call/);
  assert.match(fails(approve(M, pay, K.approver, "APPROVE", new Date(Date.parse(ISSUED) - 1)))?.detail ?? "", /before the mandate was issued/);
  assert.match(fails({ ...good, approver_signature: K.other.sign("BLOOM-HARNESS-APPROVAL-v1", good.approval_hash) })?.detail ?? "", /signature does not verify/);
  assert.match(fails({ ...good, decision: "APPROVE", issued_at: before.toISOString(), action_hash: "0".repeat(64) })?.detail ?? "", /approval_hash does not match/);
  for (const bad of [{ ...good, decision: "MAYBE" }, "approved!", 42]) assert.equal(fails(bad)?.reason, "APPROVAL_INVALID");
  assert.equal(run(act("notes.read", { id: "n" }), { approval: good }).checks.some((c) => c.code === "HUMAN_APPROVED"), false, "tools that need no approval never read one");
});

test("the clamps are pure: same inputs give the same decision, and the counters passed in are never changed", () => {
  const c = counters({ calls: 1, spend_cents: 10, tool_calls: { "email.send": 1 } });
  const frozen = structuredClone(c);
  const a = run(act("email.send", { to: "a" }), { counters: c });
  const b = run(act("email.send", { to: "a" }), { counters: c });
  assert.deepEqual(a, b);
  assert.deepEqual(c, frozen);
});

test("outcomes: failures count, the one past max_failures halts, and a halted run is not halted again", () => {
  assert.deepEqual(settle(M, 0, true, false), { failures: 0, halt: null });
  assert.deepEqual(settle(M, 0, false, false), { failures: 1, halt: null });
  assert.deepEqual(settle(M, 1, false, false), { failures: 2, halt: "FAILURE_LIMIT_REACHED" });
  assert.deepEqual(settle(M, 1, false, true), { failures: 2, halt: null });
});
