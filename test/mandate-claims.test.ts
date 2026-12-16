import assert from "node:assert/strict";
import { test } from "node:test";
import { registry, signerFromSeed as claimSigner, type Claim } from "../vendor/bloom-claim/src/bloom-claim.js";
import { CONDUCT_CHECKER, proofToClaim } from "../src/claim.ts";
import type { ClaimContext } from "../src/clamps.ts";
import { signerFromSeed } from "../src/keys.ts";
import { issueMandate } from "../src/mandate.ts";
import type { Authorization } from "../src/receipts.ts";
import { replay, type TraceRecord } from "../src/runtime/decide.ts";
import { sealProof } from "../src/runtime/packet.ts";
import { lineOf } from "../src/runtime/session.ts";
import { verifyRun } from "../src/verify.ts";
import { harnessFor, K, mandate, ok, reseal, terms } from "./helpers.ts";
import { act, policyOf, simulate } from "./runtime-helpers.ts";

/**
 * H6, mandates citing claims: a tool rule may require bloom-claim/1 claims to be admitted before the tool runs. Here
 * the cited claim is a Harness conduct claim (H2): "pay the vendor only once its agent's session is admitted as
 * having stayed in policy". Synthetic sessions and keys only.
 */
const VENDOR = signerFromSeed("7a".repeat(32)); // the vendor's harness key, which signs its packet and its claim
const VENDOR_CLAIMS = claimSigner("7a".repeat(32));
const CTX: ClaimContext = { checkers: registry(CONDUCT_CHECKER), trustedIssuers: [VENDOR_CLAIMS.publicKey] };
const REQ = { predicate: "conduct.in_policy", label: "the vendor agent's session stayed in policy" };

function conductClaim(budgets = {}, signer = VENDOR_CLAIMS): Claim {
  const records: TraceRecord[] = simulate(policyOf(), [act(), act({ digest: "c".repeat(64) })], { budgets, close: "exit" });
  const text = records.map(lineOf).join("");
  const { proof, md } = sealProof(replay(records), records, text, VENDOR, "2026-03-01T08:00:00.000Z");
  return proofToClaim(proof, signer, { trace: text, packet: md, at: "2026-03-01T08:30:00.000Z", ...(signer === VENDOR_CLAIMS ? {} : { harnessTrust: [VENDOR.publicKey] }) });
}
const ADMITTED = conductClaim();
const HELD = conductClaim({ max_calls: 1 });

const payTerms = () =>
  terms({
    tools: {
      "notes.read": { args: { id: { type: "string", max_length: 8 } }, max_calls: 5, cost_cents: 0, requires_approval: false },
      "vendor.pay": { args: { amount_cents: { type: "integer", min: 1, max: 10_000 } }, max_calls: 3, cost_cents: 0, cost_arg: "amount_cents", requires_approval: false, requires_claims: [REQ] },
    },
  });
const pay = (id: string) => ({ action_id: id, tool: "vendor.pay", args: { amount_cents: 500 } });

test("H6: a mandate may cite claims a tool needs; a malformed requirement is refused when the mandate is issued", () => {
  assert.doesNotThrow(() => issueMandate(payTerms(), K.principal));
  const bad = payTerms();
  const set = (v: unknown) => ((bad.tools["vendor.pay"] as { requires_claims: unknown }).requires_claims = v);
  const problems = () => {
    try {
      issueMandate(bad, K.principal);
      return "";
    } catch (e) {
      return String((e as Error).message);
    }
  };
  set([{ predicate: "Not Dotted" }]);
  assert.match(problems(), /requires_claims\[0\]/);
  set([]);
  assert.match(problems(), /requires_claims/);
  set("conduct.in_policy");
  assert.match(problems(), /requires_claims/);
});

test("H6: the tool runs only once an admitted claim meets the requirement; a held, untrusted or missing claim refuses it (CLAIM_MISSING)", async () => {
  assert.equal(ADMITTED.verdict, "ADMITTED");
  assert.equal(HELD.verdict, "HELD:budget.not_spent");
  const m = mandate(payTerms());
  const { h } = harnessFor(m, { claims: CTX });
  const ran: string[] = [];
  const exec = (id: string) => () => (ran.push(id), { ok: true as const, output: { paid: true } });

  const none = await h.call(pay("p1"), exec("p1"));
  assert.deepEqual([none.ok, none.authorization.reason_code], [false, "CLAIM_MISSING"]);
  const held = await h.call(pay("p2"), exec("p2"), { claims: [HELD] });
  assert.match(held.authorization.checks.find((c) => c.code === "CLAIMS_ADMITTED")?.detail ?? "", /no admitted claim/);
  const stranger = await h.call(pay("p3"), exec("p3"), { claims: [conductClaim({}, claimSigner("99".repeat(32)))] });
  assert.equal(stranger.authorization.reason_code, "CLAIM_MISSING", "admitted by its checker, but its issuer is not trusted");
  const good = await h.call(pay("p4"), exec("p4"), { claims: [HELD, ADMITTED] });
  assert.deepEqual([good.ok, good.authorization.reason_code], [true, "OK"]);
  assert.deepEqual(ran, ["p4"], "the tool ran only with an admitted claim");
  assert.equal((good.authorization as Authorization & { claims: unknown[] }).claims.length, 2, "the receipt keeps the claims the decision read");

  const read = await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok(), { claims: [ADMITTED] });
  assert.equal(Object.hasOwn(read.authorization, "claims"), false, "a tool that cites no claims records none");

  const v = verifyRun({ mandate: m, receipts: h.receipts, trust: { principal: K.principal.publicKey, harness: K.harness.publicKey }, claims: CTX });
  assert.deepEqual([v.valid, v.facts.permitted, v.facts.refusals_by_reason], [true, 2, { CLAIM_MISSING: 3 }], v.failures.join("\n"));
  const blind = verifyRun({ mandate: m, receipts: h.receipts, trust: { principal: K.principal.publicKey } });
  assert.equal(blind.valid, false, "the verifier must be given the same claim registry and issuers");
});

test("H6: with no claim registry configured, a tool that cites claims is always refused (fail closed)", async () => {
  const { h } = harnessFor(mandate(payTerms()));
  const r = await h.call(pay("p1"), ok(), { claims: [ADMITTED] });
  assert.match(r.authorization.checks.find((c) => c.code === "CLAIMS_ADMITTED")?.detail ?? "", /no claim checkers are configured/);
});

test("H6: a harness key that swaps in a held claim and re-signs a PASS is caught offline", async () => {
  const m = mandate(payTerms());
  const { h } = harnessFor(m, { claims: CTX });
  await h.call(pay("p1"), ok(), { claims: [ADMITTED] });
  const forged = reseal(h.receipts, 0, { claims: [HELD] }, K.harness);
  const v = verifyRun({ mandate: m, receipts: forged, trust: { principal: K.principal.publicKey }, claims: CTX });
  assert.equal(v.valid, false);
  assert.match(v.failures.join("\n"), /receipt 1: the recorded decision does not follow from the mandate .*CLAIM_MISSING/);
  const dropped = reseal(h.receipts, 0, { claims: undefined }, K.harness);
  assert.match(verifyRun({ mandate: m, receipts: JSON.parse(JSON.stringify(dropped)), trust: { principal: K.principal.publicKey }, claims: CTX }).failures.join("\n"), /receipt 1: .*CLAIM_MISSING|omits the claims/);
});
