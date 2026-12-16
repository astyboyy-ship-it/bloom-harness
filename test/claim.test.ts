import assert from "node:assert/strict";
import { test } from "node:test";
import { bodyOf, registry, signClaim, signerFromSeed as claimSigner, verifyClaim, type Claim } from "../vendor/bloom-claim/src/bloom-claim.js";
import { CONDUCT_CHECKER, CONDUCT_PREDICATE, proofToClaim } from "../src/claim.ts";
import { signerFromSeed } from "../src/keys.ts";
import { apply, closeSummary, decide, initState, replay, type StartRecord, type TraceRecord } from "../src/runtime/decide.ts";
import { sealProof } from "../src/runtime/packet.ts";
import { chain, lineOf } from "../src/runtime/session.ts";
import { makeLease } from "./lease-helpers.ts";
import { act, policyOf, QUIET, rechain, simulate } from "./runtime-helpers.ts";

/**
 * H2: a runtime packet as a bloom-claim/1 claim. The packet is made in process (sealProof, what `packet` writes),
 * from traces written exactly as check-action and run write them (simulate). Synthetic fixtures only.
 */
const SEED = "5e".repeat(32);
const HARNESS = signerFromSeed(SEED);
const ISSUER = claimSigner(SEED);
const CHECKERS = registry(CONDUCT_CHECKER);
const AT = "2026-06-01T11:00:00.000Z";
const POLICY = policyOf({ servers: { tickets: { capabilities: ["read"] } } });
const mcp = (name: string, d: string) => act({ tool: `mcp__tickets__${name}`, subject: `mcp:tickets/${name}`, caps: ["read"], target: `mcp:tickets/${name}`, facts: ["mcp_read"], digest: d.repeat(64) });

/** A simulated session's calls, re-decided under the same start record with a lease added: `run --lease`. */
function leasedTrace(records: TraceRecord[]): TraceRecord[] {
  const { seq: _s, prev: _p, hash: _h, ...start } = records[0] as StartRecord;
  return replayUnder(chain(null, { ...start, lease: makeLease() }) as StartRecord, records.slice(1));
}

function packetOf(records: TraceRecord[]) {
  const text = records.map(lineOf).join("");
  const { proof, md } = sealProof(replay(records), records, text, HARNESS, AT);
  return { proof, trace: text, packet: md };
}

const verify = (c: unknown) => verifyClaim(c, { checkers: CHECKERS, trustedIssuers: [ISSUER.publicKey] });

test("H2: the packet key and the claim key are the same Ed25519 key, so a claim over one's own packet needs no extra trust list", () => {
  assert.equal(ISSUER.publicKey, HARNESS.publicKey);
});

test("H2 good: a closed session that stayed inside its policy and lease becomes an ADMITTED conduct.in_policy claim", () => {
  // Two calls, one outside the lease: the boundary blocked it, so the session's conduct stayed in policy (verdict BLOCKED).
  const sim = simulate(POLICY, [mcp("search", "5"), mcp("delete", "6")], { close: "exit" });
  const records = leasedTrace(sim);
  const p = packetOf(records);
  assert.equal(p.proof.counts.by_code.OUTSIDE_LEASE, 1);
  const c = proofToClaim(p.proof, ISSUER, { trace: p.trace, packet: p.packet, at: AT });
  assert.equal(c.predicate, CONDUCT_PREDICATE);
  assert.equal(c.verdict, "ADMITTED");
  assert.deepEqual(c.value, { verdict: "BLOCKED", allowed: 1, blocked: 1, policy: p.proof.policy.digests[0], lease: "task-42" });
  assert.deepEqual(verify(c), { status: "ADMITTED", problems: [], verdict: "ADMITTED", tier: "consistent" });
});

test("H2 tampered: an edited packet inside a sealed claim, or a forged ADMITTED claim over a rewritten trace, is REJECTED", () => {
  const p = packetOf(simulate(POLICY, [act(), mcp("search", "5")], { close: "exit" }));
  const c = proofToClaim(p.proof, ISSUER, { trace: p.trace, packet: p.packet, at: AT });
  assert.equal(verify(c).status, "ADMITTED");

  // 1. Edit the embedded trace after the claim was sealed: the claim's own hash breaks.
  const edited = structuredClone(c) as Claim & { inputs: { files: Record<string, string> } };
  edited.inputs.files["trace.jsonl"] = edited.inputs.files["trace.jsonl"].replace('"decision":"allow"', '"decision":"block"');
  assert.equal(verify(edited).status, "REJECTED");

  // 2. The issuer re-seals a claim that says ADMITTED over a trace whose blocked call was rewritten to allowed.
  const blocked = simulate(POLICY, [act({ tool: "Bash", subject: "Bash", caps: ["exec"], target: "rm", digest: "b".repeat(64) })], { close: "exit" });
  const lied = rechain(blocked.map((r, i) => (i === 1 ? ({ ...r, decision: "allow", findings: [], cost: 5 } as TraceRecord) : r)));
  const lp = packetOf(lied);
  const { hash: _h, signature: _s, ...body } = bodyOf(proofToClaim(lp.proof, ISSUER, { trace: lp.trace, packet: lp.packet, at: AT })) as Claim;
  const forged = signClaim({ ...body, checks: body.checks.map((x) => ({ ...x, ok: true })), verdict: "ADMITTED" }, ISSUER, { at: AT });
  const r = verify(forged);
  assert.equal(r.status, "REJECTED");
  assert.match(r.problems.join(), /re-run verdict HELD:/);
});

test("H2 held: a session halted by its call budget is HELD:budget.not_spent; a rewritten decision is HELD:calls.in_policy; an unpinned packet key is HELD:chain.intact", () => {
  const over = packetOf(simulate(POLICY, [act(), act({ digest: "c".repeat(64) })], { budgets: { max_calls: 1 }, close: "exit" }));
  assert.equal(over.proof.verdict.halt, "BUDGET_CALLS");
  const held = proofToClaim(over.proof, ISSUER, { trace: over.trace, packet: over.packet, at: AT });
  assert.equal(held.verdict, "HELD:budget.not_spent");
  assert.equal(verify(held).status, "HELD");

  // The harness key signed a trace whose decision does not follow from the policy: the chain holds, the conduct does not.
  const blocked = simulate(POLICY, [act({ tool: "Bash", subject: "Bash", caps: ["exec"], target: "rm", digest: "b".repeat(64) })], { close: "exit" });
  const lp = packetOf(rechain(blocked.map((r, i) => (i === 1 ? ({ ...r, decision: "allow", findings: [], cost: 5 } as TraceRecord) : r))));
  const notInPolicy = proofToClaim(lp.proof, ISSUER, { trace: lp.trace, packet: lp.packet, at: AT });
  assert.equal(notInPolicy.verdict, "HELD:calls.in_policy");
  assert.equal(verify(notInPolicy).status, "HELD");

  const other = claimSigner("77".repeat(32));
  const p = packetOf(simulate(POLICY, [act()], { close: "exit" }));
  const unpinned = proofToClaim(p.proof, other, { trace: p.trace, packet: p.packet, at: AT });
  assert.equal(unpinned.verdict, "HELD:chain.intact", "the packet's signer is neither the claim's issuer nor in harnessTrust");
  const pinned = proofToClaim(p.proof, other, { trace: p.trace, packet: p.packet, at: AT, harnessTrust: [HARNESS.publicKey] });
  assert.equal(verifyClaim(pinned, { checkers: CHECKERS, trustedIssuers: [other.publicKey], context: { harnessTrust: [HARNESS.publicKey] } }).status, "ADMITTED");
  assert.equal(verifyClaim(pinned, { checkers: CHECKERS, trustedIssuers: [other.publicKey] }).status, "REJECTED", "without the same trust, the re-run differs");
});

/** Re-decides a simulated session's calls under another start record, as check-action would have. */
function replayUnder(start: StartRecord, rest: TraceRecord[]): TraceRecord[] {
  const st = initState(start);
  const out: TraceRecord[] = [start];
  for (const r of rest) {
    if (r.kind === "action") {
      const d = decide(st, r.action, r.at);
      apply(st, r.action, d, r.at, out.length);
      out.push(chain(out.at(-1) as TraceRecord, { kind: "action" as const, at: r.at, action: r.action, ...d }) as TraceRecord);
    } else if (r.kind === "close") out.push(chain(out.at(-1) as TraceRecord, { kind: "close" as const, at: r.at, reason: r.reason, exit_code: r.exit_code, watch: QUIET, ...closeSummary(st, r.reason, r.at, QUIET) }) as TraceRecord);
  }
  return out;
}
