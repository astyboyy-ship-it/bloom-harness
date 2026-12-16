import assert from "node:assert/strict";
import test from "node:test";
import { agilityProblems, checkerOf, newCosigner, runtimeSupports, type Cosigner } from "../src/agility.ts";
import { approvalProblems, approve } from "../src/approval.ts";
import { actionHash } from "../src/action.ts";
import { hashOf, without } from "../src/canonical.ts";
import { DOMAIN, withCosigner } from "../src/keys.ts";
import { verifyMandate, type Mandate } from "../src/mandate.ts";
import { noticeProblems, revokeMandate } from "../src/revocation.ts";
import { verifyRun } from "../src/verify.ts";
import { DURING, harnessFor, K, mandate, ok } from "./helpers.ts";

const trust = { principal: K.principal.publicKey, harness: K.harness.publicKey };

/** Re-signs a mandate's body with Ed25519 alone, as a key holder could: lets a test set any agility fields. */
function resignMandate(m: Mandate, patch: Record<string, unknown>, drop: string[] = []): Mandate {
  const body: Record<string, unknown> = { ...without(m, "mandate_hash", "principal_signature", "cosignatures"), ...patch };
  for (const k of drop) delete body[k];
  const mandate_hash = hashOf(body);
  return { ...body, mandate_hash, principal_signature: K.principal.sign(DOMAIN.mandate, mandate_hash) } as Mandate;
}

async function run(m: Mandate) {
  const { h, sink } = harnessFor(m);
  await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok({ text: "hi" }));
  return sink.receipts;
}

test("new mandates, receipts, approvals and notices name their algorithm; receipts also name the checker that judged them", async () => {
  const m = mandate();
  assert.deepEqual(m.algs, ["Ed25519"]);
  assert.equal(Object.hasOwn(m, "cosignatures"), false);
  const receipts = await run(m);
  for (const r of receipts) {
    assert.deepEqual(r.algs, ["Ed25519"]);
    assert.deepEqual(r.checker, checkerOf());
    assert.match(r.checker!.sha256, /^[0-9a-f]{64}$/);
  }
  assert.equal(verifyRun({ mandate: m, receipts, trust }).valid, true);
  const a = approve(m, { action_id: "p1", tool: "payments.send", args: { amount_cents: 5 } }, K.approver, "APPROVE", DURING);
  assert.deepEqual(a.algs, ["Ed25519"]);
  assert.deepEqual(approvalProblems(a, m, actionHash(m.mandate_hash, { action_id: "p1", tool: "payments.send", args: { amount_cents: 5 } }), DURING), []);
  const n = revokeMandate(m, K.principal, DURING);
  assert.deepEqual(n.algs, ["Ed25519"]);
  assert.deepEqual(noticeProblems(n, m), []);
});

test("an older mandate and its receipts, signed before these fields existed, still verify as Ed25519 alone", async () => {
  const legacy = resignMandate(mandate(), {}, ["algs"]);
  assert.equal(Object.hasOwn(legacy, "algs"), false);
  assert.deepEqual(verifyMandate(legacy, trust), []);
  const receipts = (await run(legacy)).map((r) => {
    const body = without(r, "receipt_hash", "harness_signature", "algs", "checker") as Record<string, unknown>;
    const receipt_hash = hashOf(body);
    return { ...body, receipt_hash, harness_signature: K.harness.sign(r.receipt_type === "OUTCOME" ? DOMAIN.outcome : DOMAIN.authorization, receipt_hash) };
  });
  // Re-link the chain the way the older harness wrote it.
  for (let i = 1; i < receipts.length; i++) {
    const body: Record<string, unknown> = { ...without(receipts[i] as Record<string, unknown>, "receipt_hash", "harness_signature"), prev_hash: receipts[i - 1]!.receipt_hash };
    if (body.receipt_type === "OUTCOME") body.authorization_hash = receipts[i - 1]!.receipt_hash;
    const receipt_hash = hashOf(body);
    receipts[i] = { ...body, receipt_hash, harness_signature: K.harness.sign(body.receipt_type === "OUTCOME" ? DOMAIN.outcome : DOMAIN.authorization, receipt_hash) };
  }
  const v = verifyRun({ mandate: legacy, receipts, trust });
  assert.deepEqual(v.failures, []);
  assert.equal(v.valid, true);
});

test("an unknown algorithm is refused, not skipped, even when the Ed25519 signature is good", () => {
  const p = verifyMandate(resignMandate(mandate(), { algs: ["Ed25519", "FALCON-512"], cosigner_keys: ["AAAA"] }), trust);
  assert.ok(p.some((x) => /unknown signature algorithm "FALCON-512"/.test(x)), p.join("; "));
  const q = verifyMandate(resignMandate(mandate(), { algs: ["RSA-PSS"] }), trust);
  assert.ok(q.some((x) => /unknown signature algorithm "RSA-PSS"/.test(x)), q.join("; "));
});

test("algs must start with Ed25519, hold at most two entries and list none twice", () => {
  for (const algs of [["ML-DSA-65", "Ed25519"], ["Ed25519", "ML-DSA-65", "SLH-DSA-SHA2-128s"], ["Ed25519", "Ed25519"], [], "Ed25519"]) {
    assert.notDeepEqual(verifyMandate(resignMandate(mandate(), { algs }), trust), [], JSON.stringify(algs));
  }
});

test("a second algorithm with its cosignature stripped is refused; so is a cosignature with no algs list", () => {
  const stripped = resignMandate(mandate(), { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: ["AAAA"] });
  assert.ok(verifyMandate(stripped, trust).some((x) => /cosignatures: expected 1/.test(x)));
  const smuggled = { ...resignMandate(mandate(), {}, ["algs"]), cosignatures: ["AAAA"] };
  assert.ok(verifyMandate(smuggled, trust).some((x) => /cosignatures without an algs list/.test(x)));
  const extra = { ...mandate(), cosignatures: ["AAAA"] };
  assert.ok(verifyMandate(extra, trust).some((x) => /must be absent when algs lists only Ed25519/.test(x)));
});

test("a mandate that lists a second algorithm cannot be downgraded: dropping it breaks the hash", () => {
  const two = resignMandate(mandate(), { algs: ["Ed25519", "ML-DSA-65"], cosigner_keys: ["AAAA"] });
  const downgraded = { ...two, algs: ["Ed25519"] } as Mandate;
  delete (downgraded as Record<string, unknown>).cosigner_keys;
  assert.ok(verifyMandate(downgraded, trust).some((x) => /mandate_hash does not match/.test(x)));
});

test("a checker that is not { name, version, sha256 } is refused", () => {
  for (const checker of [{ name: "x", version: "1" }, { name: "x", version: "1", sha256: "zz" }, "bloom-harness", { name: "x", version: "1", sha256: "0".repeat(64), extra: 1 }]) {
    assert.notDeepEqual(agilityProblems({ algs: ["Ed25519"], checker }, DOMAIN.outcome, "0".repeat(64)), [], JSON.stringify(checker));
  }
  assert.deepEqual(agilityProblems({ checker: checkerOf() }, DOMAIN.outcome, "0".repeat(64)), []);
  assert.deepEqual(agilityProblems({}, DOMAIN.outcome, "0".repeat(64), "required"), ["checker: missing"]);
});

if (runtimeSupports("ML-DSA-65")) {
  test("ML-DSA-65 (FIPS 204) cosignature: carried, checked, and a wrong one is refused", async () => {
    const { cosigner } = newCosigner("ML-DSA-65");
    const principal = withCosigner(K.principal, cosigner);
    const harness = withCosigner(K.harness, newCosigner("ML-DSA-65").cosigner);
    const m = mandate({}, principal);
    assert.deepEqual(m.algs, ["Ed25519", "ML-DSA-65"]);
    assert.equal(m.cosignatures?.length, 1);
    assert.deepEqual(verifyMandate(m, trust), []);
    const { h, sink } = harnessFor(m, { signer: harness });
    await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok({ text: "hi" }));
    assert.ok(sink.receipts.every((r) => r.cosignatures?.length === 1));
    assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust }).valid, true);
    const flipped = { ...m, cosignatures: [`${m.cosignatures![0]!.slice(0, -4)}AAAA`] };
    assert.ok(verifyMandate(flipped, trust).some((x) => /ML-DSA-65 signature does not verify/.test(x)));
    const swapped = { ...m, cosignatures: [newCosigner("ML-DSA-65").cosigner.sign(`${DOMAIN.mandate}\n${m.mandate_hash}`)] };
    assert.ok(verifyMandate(swapped, trust).some((x) => /does not verify/.test(x)), "a cosignature by another ML-DSA key is refused");
  });
} else {
  test("on a runtime that cannot check ML-DSA, an object carrying an ML-DSA cosignature is refused (fail closed)", async () => {
    const fake: Cosigner = { alg: "ML-DSA-65", publicKey: Buffer.from("not an ML-DSA key").toString("base64url"), sign: () => Buffer.from("sig").toString("base64url") };
    const principal = withCosigner(K.principal, fake);
    const m = mandate({}, principal);
    assert.deepEqual(m.algs, ["Ed25519", "ML-DSA-65"]);
    assert.equal(m.cosignatures?.length, 1, "the second signature is carried");
    const p = verifyMandate(m, trust);
    assert.ok(p.some((x) => /cannot check ML-DSA-65|ML-DSA-65 signature does not verify/.test(x)), p.join("; "));
    assert.throws(() => newCosigner("ML-DSA-65"), /cannot make ML-DSA-65 keys/);
  });
}
