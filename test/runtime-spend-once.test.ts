import assert from "node:assert/strict";
import test from "node:test";
import { approvalsFor } from "../src/runtime/approvals.ts";
import { decide, initState, replay, type TraceRecord } from "../src/runtime/decide.ts";
import type { Approval } from "../src/runtime/policy.ts";
import { act, at, policyOf, rechain, simulate, startOf } from "./runtime-helpers.ts";

const pay = act({ tool: "mcp__pay__charge", subject: "mcp:pay/charge", caps: ["spend"], target: "", digest: "b".repeat(64) });
const line = (over: Partial<Approval> = {}): Approval => ({ code: "SPEND_UNAPPROVED", subject: pay.subject, digest: pay.digest as string, reason: "invoice 7", ...over });
const run = (approvals: Approval[], actions = [pay, pay, pay], spendOnce = true) => simulate(policyOf({ approvals }), actions, { close: "exit", spendOnce });
const said = (t: TraceRecord[]) => t.flatMap((r) => (r.kind === "action" ? [r.decision === "allow" ? "allow" : r.findings.filter((f) => f.approved === undefined).map((f) => f.code).join()] : []));

test("one approval lets one payment through; the same payment again is blocked", () => {
  const t = run([line()]);
  assert.deepEqual(said(t), ["allow", "APPROVAL_USED", "APPROVAL_USED"]);
  assert.deepEqual(replay(t).problems, []);
});

test("one more line, the same or with another reason, approves one more payment", () => {
  assert.deepEqual(said(run([line(), line()])), ["allow", "allow", "APPROVAL_USED"]);
  assert.deepEqual(said(run([line(), line({ reason: "invoice 8" })])), ["allow", "allow", "APPROVAL_USED"]);
});

test("a blocked payment uses nothing up, and an expired line never counts", () => {
  const denied = { ...pay, facts: ["protected_path" as const] };
  assert.deepEqual(said(run([line()], [denied, pay, pay])), ["PROTECTED_PATH", "allow", "APPROVAL_USED"]);
  assert.deepEqual(said(run([line({ expires: "2026-05-31" }), line({ reason: "invoice 8" })])), ["allow", "APPROVAL_USED", "APPROVAL_USED"]);
  assert.deepEqual(said(run([line({ expires: "2026-05-31" })], [pay])), ["SPEND_UNAPPROVED"]);
});

test("other approvals still hold for each identical call", () => {
  const sh = act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: "c".repeat(64) });
  assert.deepEqual(said(run([{ code: "EXEC_UNAPPROVED", subject: "Bash", digest: sh.digest as string, reason: "tests" }], [sh, sh])), ["allow", "allow"]);
});

test("a used-up approval says which line a person would add", () => {
  const p = policyOf({ approvals: [line()] });
  const s = initState({ ...startOf(p), spend_once: true });
  s.spent?.set(JSON.stringify({ code: "SPEND_UNAPPROVED", digest: pay.digest, reason: "invoice 7", subject: pay.subject }), 1);
  assert.deepEqual(approvalsFor(pay, decide(s, pay, at(1))), { entries: [{ code: "SPEND_UNAPPROVED", subject: pay.subject, digest: pay.digest }], cannot: null });
});

test("a trace from before this rule verifies as it did, and the rule cannot be dropped from a new one", () => {
  const old = run([line()], [pay, pay], false);
  assert.deepEqual(said(old), ["allow", "allow"]);
  assert.deepEqual(replay(old).problems, []);
  const { spend_once: _, ...start } = run([line()])[0] as TraceRecord & { spend_once?: true };
  assert.ok(replay(rechain([start as TraceRecord, ...run([line()]).slice(1)])).problems.length > 0);
});
