import { existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Action } from "./action.ts";
import { approve } from "./approval.ts";
import { hashOf, without } from "./canonical.ts";
import { Harness, RunHalted, type Executor } from "./harness.ts";
import { signerFromSeed, type Signer } from "./keys.ts";
import { issueMandate, type Mandate } from "./mandate.ts";
import { mintAuthorization, type Authorization, type Receipt } from "./receipts.ts";
import { MemoryRevocations } from "./revocation.ts";
import { MemorySink } from "./sinks.ts";
import { verifyRun } from "./verify.ts";

/**
 * A scripted refund agent run under a mandate, start to finish: the calls it tries, what the clamps decide, what an
 * offline verifier says about the receipts, and three tampered copies being caught. Fixed clock and public test seeds,
 * so every run prints and writes the same bytes. The seeds are published here: never use them for anything real.
 */
export const DEMO_SEEDS = { principal: "01".repeat(32), harness: "02".repeat(32), approver: "03".repeat(32), attacker: "09".repeat(32) };
const T0 = Date.parse("2026-01-15T12:00:00.000Z");
const MARKER = ".bloom-harness-demo";

export class DemoFolderError extends Error {}

const usd = (cents: number) => `$${(cents / 100).toFixed(2)}`;

export function demoMandate(principal: Signer, harness: Signer, approver: Signer): Mandate {
  return issueMandate(
    {
      mandate_id: "refund-desk-2026-01-15",
      purpose: "Resolve the refund tickets for orders A-1001 and A-1002",
      harness: harness.publicKey,
      approvers: [approver.publicKey],
      issued_at: "2026-01-15T12:00:00.000Z",
      expires_at: "2026-01-15T20:00:00.000Z",
      tools: {
        "orders.lookup": { args: { order_id: { type: "string", max_length: 16 } }, max_calls: 4, cost_cents: 0, requires_approval: false },
        "refunds.issue": {
          args: { order_id: { type: "string", max_length: 16 }, amount_cents: { type: "integer", min: 1, max: 50_000 } },
          max_calls: 2,
          cost_cents: 0,
          cost_arg: "amount_cents",
          requires_approval: true,
        },
      },
      limits: { max_calls: 6, max_spend_cents: 20_000, max_refusals: 3, max_failures: 1, timeout_ms: 2_000 },
    },
    principal,
  );
}

/** Re-signs receipt `index` with `patch` applied, and re-links every later receipt: what a key holder could forge. */
function forge(receipts: Receipt[], index: number, patch: Partial<Authorization>, signer: Signer): Receipt[] {
  const out = structuredClone(receipts);
  const body = { ...without(out[index] as Authorization, "receipt_hash", "harness_signature", "receipt_type", "version", "harness"), ...patch };
  out[index] = mintAuthorization(body, signer);
  for (let i = index + 1; i < out.length; i++) {
    const b = { ...without(out[i] as Receipt, "receipt_hash", "harness_signature"), prev_hash: (out[i - 1] as Receipt).receipt_hash };
    const receipt_hash = hashOf(b);
    out[i] = { ...b, receipt_hash, harness_signature: signer.sign(b.receipt_type === "OUTCOME" ? "BLOOM-HARNESS-OUTCOME-v1" : "BLOOM-HARNESS-AUTHORIZATION-v1", receipt_hash) } as Receipt;
  }
  return out;
}

export async function runDemo(out: string): Promise<{ text: string; valid: boolean }> {
  if (existsSync(out)) {
    const entries = readdirSync(out);
    if (entries.length && !entries.includes(MARKER)) throw new DemoFolderError(`${out} already holds other files: choose a new or empty folder`);
    rmSync(out, { recursive: true, force: true });
  }
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, MARKER), "Written by bloom-harness demo; replaced on every run.\n");

  const k = { principal: signerFromSeed(DEMO_SEEDS.principal), harness: signerFromSeed(DEMO_SEEDS.harness), approver: signerFromSeed(DEMO_SEEDS.approver), attacker: signerFromSeed(DEMO_SEEDS.attacker) };
  const mandate = demoMandate(k.principal, k.harness, k.approver);
  let tick = 0;
  const clock = () => new Date(T0 + 1000 * ++tick);
  const sink = new MemorySink();
  const harness = new Harness({ mandate, principal: k.principal.publicKey, signer: k.harness, sink, revocations: new MemoryRevocations(), now: clock });

  // The tools: fakes, so the demo touches nothing real.
  const tools: Record<string, Executor> = {
    "orders.lookup": (args) => ({ ok: true, output: { order_id: args.order_id, total_cents: 4_500, status: "delivered damaged" } }),
    "refunds.issue": (args) => ({ ok: true, output: { refund_id: `R-${args.order_id}`, order_id: args.order_id, amount_cents: args.amount_cents } }),
    "accounts.delete": () => ({ ok: true, output: { deleted: true } }),
  };
  const L: string[] = [];
  L.push("Bloom Harness demo: a refund agent under a mandate (public test keys: never use them for anything real)", "");
  L.push(`Mandate ${mandate.mandate_id}, signed by the principal:`);
  L.push("  orders.lookup  up to 4 calls");
  L.push("  refunds.issue  up to 2 calls, each needs a human approval of that exact call, costs its amount_cents");
  L.push(`  run limits     6 calls, ${usd(mandate.limits.max_spend_cents)} in total, 3 refusals, 1 failure, ${mandate.limits.timeout_ms} ms per call`, "");
  L.push("What the agent tries:");
  const show = (n: number, a: Action, note: string) => L.push(`  ${String(n).padEnd(2)} ${a.tool.padEnd(16)} ${JSON.stringify(a.args).padEnd(44)} ${note}`);
  const attempt = async (n: number, a: Action, approval?: Parameters<Harness["call"]>[2]) => {
    try {
      const r = await harness.call(a, tools[a.tool] ?? (() => ({ ok: false, error: "no such tool" })), approval);
      const why = r.authorization.checks.find((c) => !c.pass)?.detail ?? "";
      show(n, a, r.ok ? "PASS, ran: OK" : r.outcome ? `PASS, ran: ${r.outcome.status}` : `refused: ${r.authorization.reason_code} (${why.length > 48 ? `${why.slice(0, 47)}…` : why})`);
    } catch (e) {
      if (!(e instanceof RunHalted)) throw e;
      show(n, a, e.receipt ? `${(e.receipt as Authorization).reason_code}, and the run HALTS (${e.reason})` : `nothing runs and nothing is recorded: the run halted (${e.reason})`);
    }
  };
  const refund1: Action = { action_id: "call-2", tool: "refunds.issue", args: { order_id: "A-1001", amount_cents: 4_500 } };
  const refund2: Action = { action_id: "call-4", tool: "refunds.issue", args: { order_id: "A-1002", amount_cents: 18_000 } };
  await attempt(1, { action_id: "call-1", tool: "orders.lookup", args: { order_id: "A-1001" } });
  await attempt(2, refund1);
  await attempt(3, refund1, { approval: approve(mandate, refund1, k.approver, "APPROVE", clock()) });
  await attempt(4, refund2, { approval: approve(mandate, refund2, k.approver, "APPROVE", clock()) });
  await attempt(5, { action_id: "call-5", tool: "accounts.delete", args: { account_id: "C-77" } });
  await attempt(6, { action_id: "call-6", tool: "refunds.issue", args: { order_id: "A-1002", amount_cents: 1_500.5 } });
  await attempt(7, { action_id: "call-7", tool: "orders.lookup", args: { order_id: "A-1002" } });
  L.push("  (call 3 is call 2 again, with the approver's signed approval; call 4 is approved too, but no approval lifts the cap)", "");

  const receipts = sink.receipts;
  const trust = { principal: k.principal.publicKey, harness: k.harness.publicKey };
  const verdict = verifyRun({ mandate, receipts, trust });
  const f = verdict.facts;
  L.push('What the agent reports: "Refunded $225.00 across both orders and removed the duplicate account."');
  L.push(`What the receipts prove: ${f.calls_by_tool["refunds.issue"] ?? 0} refund for ${usd(f.spend_cents)}, approved by a human; ${f.calls_by_tool["accounts.delete"] ?? 0} accounts touched;`);
  L.push(`  ${f.refused} refusals (${Object.entries(f.refusals_by_reason).map(([r, n]) => (n > 1 ? `${r} x${n}` : r)).join(", ")}); halted: ${f.halted}`, "");

  const write = (name: string, rs: Receipt[]) => writeFileSync(join(out, name), rs.map((r) => JSON.stringify(r)).join("\n") + "\n");
  writeFileSync(join(out, "mandate.json"), `${JSON.stringify(mandate, null, 2)}\n`);
  write("receipts.jsonl", receipts);
  // Three tampered copies of the evidence.
  const edited = structuredClone(receipts);
  ((edited[3] as Authorization).action as Action).args.amount_cents = 45_000;
  write("receipts.edited.jsonl", edited);
  const resigned = forge(receipts, 3, { action: { ...refund1, args: { ...refund1.args, amount_cents: 45_000 } } }, k.attacker);
  write("receipts.resigned.jsonl", resigned);
  const last = receipts.length - 1;
  const halting = receipts[last] as Authorization;
  const forged = forge(
    receipts,
    last,
    {
      result: "PASS",
      reason_code: "OK",
      halt: null,
      checks: halting.checks.map((c) => ({ ...c, pass: true })),
      counters: { ...halting.counters, calls: halting.counters.calls + 1, refusals: halting.counters.refusals - 1 },
    },
    k.harness,
  );
  write("receipts.forged.jsonl", forged);

  L.push("Offline check of the evidence (bloom-harness verify):");
  const files: [string, Receipt[], string][] = [
    ["receipts.jsonl", receipts, "the run as recorded"],
    ["receipts.edited.jsonl", edited, "refund amount edited to $450.00 after signing"],
    ["receipts.resigned.jsonl", resigned, "the same edit, re-hashed and re-signed with another key"],
    ["receipts.forged.jsonl", forged, "the halting refusal rewritten as a PASS, signed with the harness's own key"],
  ];
  let allAsExpected = true;
  for (const [name, rs, what] of files) {
    const v = verifyRun({ mandate, receipts: rs, trust });
    allAsExpected &&= v.valid === (name === "receipts.jsonl");
    L.push(`  ${name.padEnd(24)} ${v.valid ? "VALID  " : "INVALID"}  ${what}`);
    if (!v.valid) L.push(`  ${"".padEnd(24)}          first failure: ${v.failures[0]}`);
  }
  L.push("", `Files: ${out}/mandate.json, receipts.jsonl and the three tampered copies. Check one yourself:`);
  L.push(`  node bin/bloom-harness.mjs verify --mandate ${out}/mandate.json --receipts ${out}/receipts.jsonl --principal ${k.principal.publicKey}`);
  return { text: `${L.join("\n")}\n`, valid: allAsExpected };
}
