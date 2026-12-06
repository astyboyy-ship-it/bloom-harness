import assert from "node:assert/strict";
import { test } from "node:test";
import type { Action } from "../src/action.ts";
import { approve } from "../src/approval.ts";
import { GENESIS, sha256Hex } from "../src/canonical.ts";
import { Harness, RunHalted, type Executor } from "../src/harness.ts";
import { MandateError } from "../src/mandate.ts";
import type { Authorization, Outcome } from "../src/receipts.ts";
import { MemoryRevocations, revokeMandate } from "../src/revocation.ts";
import { MemorySink, type Sink } from "../src/sinks.ts";
import { verifyRun } from "../src/verify.ts";
import { clock, harnessFor, K, mandate, ok, terms } from "./helpers.ts";

const trust = { principal: K.principal.publicKey, harness: K.harness.publicKey };
const read = (id = "r1", note = "n1"): Action => ({ action_id: id, tool: "notes.read", args: { id: note } });
const never: Executor = () => new Promise(() => {});

test("the harness refuses to start under a mandate it cannot trust or enforce", () => {
  const m = mandate();
  const base = { mandate: m, principal: K.principal.publicKey, signer: K.harness, sink: new MemorySink(), revocations: new MemoryRevocations() };
  const why = (o: Partial<typeof base> & Record<string, unknown>) => {
    try {
      new Harness({ ...base, ...o });
      return "started";
    } catch (e) {
      assert.ok(e instanceof MandateError);
      return e.problems.join("; ");
    }
  };
  assert.match(why({ principal: K.other.publicKey }), /untrusted_principal/);
  assert.match(why({ signer: K.other }), /names another harness key/);
  assert.match(why({ mandate: { ...m, limits: { ...m.limits, max_calls: 999 } } }), /mandate_hash does not match/);
  assert.match(why({ postconditions: { "notes.raed": [] } }), /postconditions.notes.raed: not a tool of this mandate/);
  assert.equal(why({}), "started");
});

test("a permitted call is receipted before and after it runs, and the tool gets a copy of the checked arguments", async () => {
  const { h, sink } = harnessFor(mandate());
  const action = read();
  let seen: unknown;
  const r = await h.call(action, (args) => {
    seen = args;
    (args as Record<string, unknown>).id = "mutated by the tool";
    return { ok: true, output: { text: "hello" } };
  });
  assert.ok(r.ok);
  assert.deepEqual(r.output, { text: "hello" });
  assert.deepEqual(seen, { id: "mutated by the tool" });
  const [auth, out] = sink.receipts as [Authorization, Outcome];
  assert.equal(sink.receipts.length, 2);
  assert.deepEqual([auth.receipt_type, auth.seq, auth.prev_hash, auth.result], ["AUTHORIZATION", 1, GENESIS, "PASS"]);
  assert.deepEqual(auth.action, { action_id: "r1", tool: "notes.read", args: { id: "n1" } }, "the receipt holds the action as checked");
  assert.deepEqual([out.receipt_type, out.seq, out.prev_hash, out.authorization_hash, out.status], ["OUTCOME", 2, auth.receipt_hash, auth.receipt_hash, "OK"]);
  assert.equal(verifyRun({ mandate: h.mandate, receipts: sink.receipts, trust }).valid, true);
});

test("a refused call never reaches the tool; the refusal is receipted and the run goes on", async () => {
  const { h, sink } = harnessFor(mandate());
  let ran = 0;
  const r = await h.call({ action_id: "x1", tool: "accounts.delete", args: {} }, () => {
    ran++;
    return { ok: true, output: null };
  });
  assert.equal(ran, 0);
  assert.ok(!r.ok);
  assert.match(r.error, /^refused \(TOOL_NOT_ALLOWED\): accounts.delete is not in the mandate/);
  assert.equal(r.outcome, null);
  assert.equal((sink.receipts[0] as Authorization).result, "FAIL");
  assert.ok((await h.call(read(), ok())).ok, "the run continues");
});

test("the refusal past max_refusals halts the run: that call throws with its receipt, later calls throw with none", async () => {
  const { h, sink } = harnessFor(mandate({ limits: { ...terms().limits, max_refusals: 1 } }));
  const bad = (id: string): Action => ({ action_id: id, tool: "accounts.delete", args: {} });
  assert.ok(!(await h.call(bad("x1"), ok())).ok);
  const e = await h.call(bad("x2"), ok()).catch((x: unknown) => x);
  assert.ok(e instanceof RunHalted);
  assert.equal(e.reason, "REFUSAL_LIMIT_REACHED");
  assert.equal((e.receipt as Authorization).halt, "REFUSAL_LIMIT_REACHED");
  let ran = 0;
  const later = await h.call(read(), () => {
    ran++;
    return { ok: true, output: null };
  }).catch((x: unknown) => x);
  assert.ok(later instanceof RunHalted && later.receipt === null);
  assert.equal(ran, 0);
  assert.equal(sink.receipts.length, 2, "nothing is recorded after the halt");
  assert.equal(h.halted, "REFUSAL_LIMIT_REACHED");
});

test("approval: refused without one, permitted with one for that exact action, and never twice for one action_id", async () => {
  const m = mandate();
  const { h } = harnessFor(m, { now: clock() });
  const pay: Action = { action_id: "p1", tool: "payments.send", args: { amount_cents: 2_000 } };
  const first = await h.call(pay, ok());
  assert.ok(!first.ok && first.authorization.reason_code === "APPROVAL_REQUIRED");
  const approval = approve(m, pay, K.approver, "APPROVE", new Date("2026-03-01T09:00:30.000Z"));
  const second = await h.call(pay, ok({ paid: 2_000 }), { approval });
  assert.ok(second.ok, "the same action_id, now approved, is permitted");
  assert.deepEqual(second.authorization.approval, approval, "the receipt carries the approval it relied on");
  const again = await h.call(pay, ok(), { approval });
  assert.equal(again.ok ? "PASS" : again.authorization.reason_code, "DUPLICATE_ACTION", "an approval authorizes one execution");
  const other = await h.call({ ...pay, action_id: "p2" }, ok(), { approval });
  assert.equal(other.ok ? "PASS" : other.authorization.reason_code, "APPROVAL_INVALID", "it does not carry over to another action");
  assert.equal(h.counters.spend_cents, 2_000);
});

test("revocation: a call after the principal revokes halts the run; a registry that cannot be read refuses the call", async () => {
  const m = mandate();
  const { h, sink, revocations } = harnessFor(m);
  assert.ok((await h.call(read("r1"), ok())).ok);
  // The first call's receipts are stamped 09:01:00-09:01:02 by the test clock; the next call comes at 09:01:03.
  const notice = revokeMandate(m, K.principal, new Date("2026-03-01T09:01:02.500Z"));
  revocations.revoke(m.mandate_id, new Date(notice.revoked_at));
  const e = await h.call(read("r2"), ok()).catch((x: unknown) => x);
  assert.ok(e instanceof RunHalted && e.reason === "REVOKED");
  assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust, revocation: notice }).valid, true);

  const flaky = { revokedAt: () => Promise.reject(new Error("registry down")) };
  const { h: h2 } = harnessFor(m, { revocations: flaky });
  let ran = 0;
  const r = await h2.call(read(), () => {
    ran++;
    return { ok: true, output: null };
  });
  assert.ok(!r.ok && r.authorization.reason_code === "REVOCATION_UNKNOWN" && h2.halted === null);
  assert.equal(ran, 0, "fail closed");
  const garbage = { revokedAt: () => "yesterday" };
  const { h: h3 } = harnessFor(m, { revocations: garbage });
  assert.equal((await h3.call(read(), ok())).ok, false);
});

test("expiry and the call limit halt the run", async () => {
  const m = mandate();
  const { h } = harnessFor(m, { now: clock(Date.parse(m.expires_at)) });
  assert.equal(((await h.call(read(), ok()).catch((x: unknown) => x)) as RunHalted).reason, "EXPIRED");
  const { h: h2 } = harnessFor(mandate({ limits: { ...terms().limits, max_calls: 2 } }));
  await h2.call(read("r1"), ok());
  await h2.call(read("r2"), ok());
  assert.equal(((await h2.call(read("r3"), ok()).catch((x: unknown) => x)) as RunHalted).reason, "CALL_LIMIT_REACHED");
});

test("what came back is classified and only its hash is kept: tool errors, throws, bad returns, non-JSON output", async () => {
  const { h, sink } = harnessFor(mandate({ limits: { ...terms().limits, max_failures: 10 } }));
  const cases: [string, Executor, string][] = [
    ["e1", () => ({ ok: false, error: "card declined" }), "TOOL_ERROR"],
    ["e2", () => {
      throw new Error("socket hang up");
    }, "THREW"],
    ["e3", () => Promise.reject("plain string"), "THREW"],
    ["e4", () => "not an outcome" as never, "THREW"],
    ["e5", () => ({ ok: true, output: new Date(0) }), "OUTPUT_NOT_JSON"],
  ];
  for (const [id, fn, status] of cases) {
    const r = await h.call(read(id), fn);
    assert.ok(!r.ok);
    assert.equal(r.outcome?.status, status, id);
  }
  const outcomes = sink.receipts.filter((r) => r.receipt_type === "OUTCOME") as Outcome[];
  assert.equal(outcomes[0]?.error_hash, sha256Hex("card declined"));
  assert.ok(!JSON.stringify(sink.receipts).includes("card declined"), "error text is never stored, only its hash");
  assert.equal(outcomes[4]?.output_hash, null);
  assert.equal(verifyRun({ mandate: h.mandate, receipts: sink.receipts, trust }).valid, true);
});

test("a call that outlives timeout_ms is recorded as TIMEOUT, its signal is aborted, and a late result is ignored", async () => {
  const { h, sink } = harnessFor(mandate({ limits: { ...terms().limits, timeout_ms: 30 } }));
  let signal: AbortSignal | undefined;
  let finish: (v: unknown) => void = () => {};
  const r = await h.call(read(), (_args, ctx) => {
    signal = ctx.signal;
    return new Promise((resolve) => {
      finish = resolve as (v: unknown) => void;
    });
  });
  assert.ok(!r.ok && r.outcome?.status === "TIMEOUT");
  assert.match(r.error, /may still take effect/);
  assert.equal(signal?.aborted, true);
  finish({ ok: true, output: { late: true } });
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(sink.receipts.length, 2, "the late result changes nothing");
  const { h: h2 } = harnessFor(mandate({ limits: { ...terms().limits, timeout_ms: 20 } }));
  assert.equal(((await h2.call(read(), never)) as { outcome: Outcome }).outcome.status, "TIMEOUT");
});

test("postconditions are deterministic checks on the output; a failing one withholds the output", async () => {
  const short = (out: unknown) => ({ code: "SHORT_TEXT", pass: String((out as { text: string }).text).length <= 5, blocking: true, detail: "text is at most 5 characters" });
  const boom = () => {
    throw new Error("bad check");
  };
  const { h, sink } = harnessFor(mandate({ limits: { ...terms().limits, max_failures: 5 } }), { postconditions: { "notes.read": [short] } });
  const good = await h.call(read("r1"), ok({ text: "hi" }));
  assert.ok(good.ok && good.outcome.checks[0]?.pass === true);
  const long = await h.call(read("r2"), ok({ text: "far too long" }));
  assert.ok(!long.ok && long.outcome?.status === "POSTCONDITION_FAILED" && !("output" in long));
  assert.match(long.error, /SHORT_TEXT/);
  const { h: h2 } = harnessFor(mandate(), { postconditions: { "notes.read": [boom, () => "nonsense" as never] } });
  const r = await h2.call(read(), ok({ text: "x" }));
  assert.ok(!r.ok);
  assert.deepEqual(r.outcome?.checks.map((c) => [c.code, c.pass]), [["POSTCONDITION_1", false], ["POSTCONDITION_2", false]]);
  assert.equal(verifyRun({ mandate: h.mandate, receipts: sink.receipts, trust }).valid, true);
});

test("the failure past max_failures halts the run after its outcome is recorded", async () => {
  const { h } = harnessFor(mandate());
  const fail = () => ({ ok: false as const, error: "nope" });
  const first = await h.call(read("r1"), fail);
  assert.ok(!first.ok && !first.halted);
  const second = await h.call(read("r2"), fail);
  assert.ok(!second.ok && second.halted && second.outcome?.halt === "FAILURE_LIMIT_REACHED");
  assert.ok((await h.call(read("r3"), ok()).catch((x: unknown) => x)) instanceof RunHalted);
});

test("evidence first: if the authorization cannot be stored the tool never runs; if the outcome cannot, the run halts and shows incomplete", async () => {
  const failing = (n: number): Sink & { stored: unknown[] } => {
    const stored: unknown[] = [];
    let calls = 0;
    return {
      stored,
      append(r) {
        if (++calls === n) throw new Error("disk full");
        stored.push(structuredClone(r));
      },
    };
  };
  let ran = 0;
  const tool: Executor = () => {
    ran++;
    return { ok: true, output: null };
  };
  const s1 = failing(1);
  const { h } = harnessFor(mandate(), { sink: s1 });
  const e = await h.call(read(), tool).catch((x: unknown) => x);
  assert.ok(e instanceof RunHalted && e.reason === "EVIDENCE_LOST");
  assert.equal(ran, 0);
  assert.deepEqual(h.receipts, []);
  assert.ok((await h.call(read("r2"), tool).catch((x: unknown) => x)) instanceof RunHalted);

  const s2 = failing(2);
  const { h: h2 } = harnessFor(mandate(), { sink: s2 });
  const e2 = await h2.call(read(), tool).catch((x: unknown) => x);
  assert.ok(e2 instanceof RunHalted && e2.reason === "EVIDENCE_LOST");
  assert.equal(ran, 1, "the call ran; its result could not be recorded");
  const v = verifyRun({ mandate: h2.mandate, receipts: s2.stored, trust });
  assert.equal(v.valid, false);
  assert.deepEqual(v.facts.incomplete, ["r1"]);
});

test("budgets hold exactly under concurrent calls, and the chain stays linear and verifiable", async () => {
  const m = mandate({
    tools: { work: { args: {}, max_calls: 100, cost_cents: 10, requires_approval: false } },
    approvers: [],
    limits: { max_calls: 100, max_spend_cents: 55, max_refusals: 100, max_failures: 0, timeout_ms: 1_000 },
  });
  const { h, sink } = harnessFor(m);
  let running = 0;
  let peak = 0;
  const slow: Executor = async () => {
    running++;
    peak = Math.max(peak, running);
    await new Promise((r) => setTimeout(r, 5));
    running--;
    return { ok: true, output: null };
  };
  const results = await Promise.all(Array.from({ length: 10 }, (_, i) => h.call({ action_id: `w${i}`, tool: "work", args: {} }, slow)));
  assert.equal(results.filter((r) => r.ok).length, 5, "5 x 10 cents fit under 55");
  assert.equal(results.filter((r) => !r.ok && r.authorization.reason_code === "SPEND_CAP_EXCEEDED").length, 5);
  assert.ok(peak > 1, "permitted tools ran concurrently");
  assert.equal(h.counters.spend_cents, 50);
  const v = verifyRun({ mandate: m, receipts: sink.receipts, trust });
  assert.deepEqual([v.valid, v.failures], [true, []]);

  const capped = mandate({ ...terms(), tools: m.tools, approvers: [], limits: { ...m.limits, max_calls: 3, max_spend_cents: 10_000 } });
  const { h: h2, sink: s2 } = harnessFor(capped);
  const settled = await Promise.allSettled(Array.from({ length: 8 }, (_, i) => h2.call({ action_id: `c${i}`, tool: "work", args: {} }, slow)));
  assert.equal(settled.filter((s) => s.status === "fulfilled" && s.value.ok).length, 3);
  assert.ok(settled.filter((s) => s.status === "rejected").every((s) => (s as PromiseRejectedResult).reason instanceof RunHalted));
  assert.equal(verifyRun({ mandate: capped, receipts: s2.receipts, trust }).valid, true, "outcomes of calls already running are recorded after the halt");
});

test("deterministic: the same calls on the same clock give byte-identical receipts", async () => {
  const script = async () => {
    const m = mandate();
    const { h, sink } = harnessFor(m, { now: clock() });
    await h.call(read("r1"), ok({ a: 1 }));
    await h.call({ action_id: "x", tool: "accounts.delete", args: {} }, ok());
    await h.call({ action_id: "p", tool: "payments.send", args: { amount_cents: 5 } }, ok());
    return JSON.stringify(sink.receipts);
  };
  assert.equal(await script(), await script());
});

test("the action is copied before the decision: changing it during the call changes neither the receipt nor the tool's input", async () => {
  const { h, sink } = harnessFor(mandate());
  const action = read("r1", "n1");
  let toolSaw = "";
  const pending = h.call(action, async (args) => {
    await new Promise((r) => setTimeout(r, 5));
    toolSaw = String(args.id);
    return { ok: true, output: null };
  });
  action.args.id = "changed";
  action.tool = "accounts.delete";
  await pending;
  assert.equal(toolSaw, "n1");
  assert.deepEqual((sink.receipts[0] as Authorization).action, { action_id: "r1", tool: "notes.read", args: { id: "n1" } });
});

test("receipt times never go backwards, even when the clock does", async () => {
  const times = [10, 20, 5, 30, 1].map((s) => new Date(Date.parse("2026-03-01T10:00:00.000Z") + s * 1000));
  let i = 0;
  const { h, sink } = harnessFor(mandate(), { now: () => times[Math.min(i++, times.length - 1)] as Date });
  await h.call(read("r1"), ok());
  await h.call(read("r2"), ok());
  const issued = sink.receipts.map((r) => Date.parse(r.issued_at));
  assert.deepEqual(issued, [...issued].sort((a, b) => a - b));
  assert.equal(verifyRun({ mandate: h.mandate, receipts: sink.receipts, trust }).valid, true);
});
