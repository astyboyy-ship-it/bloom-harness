import assert from "node:assert/strict";
import { test } from "node:test";
import type { Action } from "../src/action.ts";
import { guardTools } from "../src/adapter.ts";
import { approve, type Approval } from "../src/approval.ts";
import { RunHalted, type ToolOutcome } from "../src/harness.ts";
import { verifyRun } from "../src/verify.ts";
import { harnessFor, K, mandate, terms } from "./helpers.ts";

/** Tools in the common tool-definition shape: a name, a description, and execute(raw) -> ToolOutcome. */
type Tool = { name: string; description: string; execute: (raw: unknown) => Promise<ToolOutcome> };
const tools: Tool[] = [
  { name: "notes.read", description: "Read a note", execute: async (raw) => ({ ok: true, output: { text: `note ${(raw as { id: string }).id}` } }) },
  { name: "payments.send", description: "Send a payment", execute: async (raw) => ({ ok: true, output: { sent: (raw as { amount_cents: number }).amount_cents } }) },
  { name: "accounts.delete", description: "Not in the mandate", execute: async () => ({ ok: true, output: { deleted: true } }) },
];

test("wrapped tools keep their shape; permitted calls run, refusals come back as tool errors the model can read", async () => {
  const { h, sink } = harnessFor(mandate());
  const guarded = guardTools(h, tools);
  assert.deepEqual(guarded.map((t) => [t.name, t.description]), tools.map((t) => [t.name, t.description]));
  const [read, , del] = guarded as [Tool, Tool, Tool];
  assert.deepEqual(await read.execute({ id: "n1" }), { ok: true, output: { text: "note n1" } });
  const refused = await del.execute({ account: "C-1" });
  assert.ok(!refused.ok && /refused \(TOOL_NOT_ALLOWED\)/.test(refused.error));
  assert.deepEqual(await read.execute("not an object"), { ok: false, error: "refused (MALFORMED_ACTION): args: expected an object" });
  assert.deepEqual(
    sink.receipts.map((r) => r.receipt_type === "AUTHORIZATION" && (r.action as Action | null)?.action_id),
    ["notes.read:1", false, "accounts.delete:2", "notes.read:3"],
  );
  assert.equal(verifyRun({ mandate: h.mandate, receipts: sink.receipts, trust: { principal: K.principal.publicKey } }).valid, true);
});

test("tool_use ids and an approvals inbox: refused, approved by a human, retried under the same id", async () => {
  const m = mandate();
  const { h } = harnessFor(m);
  const inbox = new Map<string, Approval>();
  // An orchestrator loop knows the tool_use id of the block it is executing; the adapter reads it through idFor.
  let toolUseId = "";
  const pay = guardTools(h, tools, { idFor: () => toolUseId, approvalFor: (a) => inbox.get(a.action_id) })[1] as Tool;
  toolUseId = "toolu_01";
  const first = await pay.execute({ amount_cents: 700 });
  assert.ok(!first.ok && /APPROVAL_REQUIRED/.test(first.error));
  const action: Action = { action_id: "toolu_01", tool: "payments.send", args: { amount_cents: 700 } };
  inbox.set("toolu_01", approve(m, action, K.approver, "APPROVE", new Date("2026-03-01T09:00:30.000Z")));
  assert.deepEqual(await pay.execute({ amount_cents: 700 }), { ok: true, output: { sent: 700 } }, "the retry, under the same id, is approved");
  const twice = await pay.execute({ amount_cents: 700 });
  assert.ok(!twice.ok && /DUPLICATE_ACTION/.test(twice.error), "the approval paid once");
});

test("a halt ends the orchestrator's loop: the wrapped tool throws RunHalted", async () => {
  const { h } = harnessFor(mandate({ limits: { ...terms().limits, max_refusals: 0 } }));
  const del = guardTools(h, tools)[2] as Tool;
  await assert.rejects(del.execute({}), RunHalted);
  await assert.rejects((guardTools(h, tools)[0] as Tool).execute({ id: "n1" }), RunHalted);
});
