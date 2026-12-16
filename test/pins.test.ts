import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { newCosigner, pinsFromFlags, pinText, runtimeSupports } from "../src/agility.ts";
import { actionHash } from "../src/action.ts";
import { approvalProblems, approve } from "../src/approval.ts";
import { DEMO_SEEDS } from "../src/demo.ts";
import { signerFromSeed, withCosigner } from "../src/keys.ts";
import { issueMandate, MandateError, verifyMandate } from "../src/mandate.ts";
import { verifyRun } from "../src/verify.ts";
import { DURING, harnessFor, K, mandate, ok, terms } from "./helpers.ts";

const PQ = runtimeSupports("ML-DSA-65");
/** A well-formed pin for a key nobody holds: enough to test pin rules on any runtime. */
const FAKE = `ML-DSA-65:${Buffer.alloc(64, 7).toString("base64url")}`;
const PAY = { action_id: "p1", tool: "payments.send", args: { amount_cents: 5 } };
const trust = { principal: K.principal.publicKey, harness: K.harness.publicKey };

test("a pin refuses an Ed25519-only object from a pinned signer as a downgrade (mandate, receipts, approval)", async () => {
  const m = mandate();
  assert.match(verifyMandate(m, { principal: K.principal.publicKey, principal_pq: FAKE }).join("\n"), /pinned, but the object carries no ML-DSA-65 signature: refused as a downgrade/);
  const { h, sink } = harnessFor(m);
  await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok({ text: "hi" }));
  const v = verifyRun({ mandate: m, receipts: sink.receipts, trust: { ...trust, harness_pq: FAKE } });
  assert.equal(v.valid, false);
  assert.match(v.failures.join("\n"), /refused as a downgrade/);
  assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust: { ...trust, harness_pq: "ML-DSA-65" } }).valid, false, "a malformed pin fails");

  const pinned = mandate({ cosigner_pins: { [K.approver.publicKey]: FAKE } });
  const a = approve(pinned, { action_id: "p1", tool: "payments.send", args: { amount_cents: 5 } }, K.approver, "APPROVE", DURING);
  assert.match(approvalProblems(a, pinned, actionHash(pinned.mandate_hash, PAY), DURING).join("\n"), /refused as a downgrade/);
});

test("cosigner_pins: only the mandate's own parties, only known algorithms; the principal must cosign with its own pinned key", () => {
  assert.throws(() => mandate({ cosigner_pins: { [K.other.publicKey]: FAKE } }), (e: unknown) => e instanceof MandateError && /not the principal, the harness or an approver/.test(e.message));
  assert.throws(() => mandate({ cosigner_pins: { [K.harness.publicKey]: "RSA:AAAA" } }), MandateError);
  assert.throws(() => mandate({ cosigner_pins: { [K.principal.publicKey]: FAKE } }), /principal is not signing with that key/);
  assert.throws(() => harnessFor(mandate({ cosigner_pins: { [K.harness.publicKey]: FAKE } })), /does not cosign with it; nothing would verify/);
});

test("pins on a command line: bare when one key is trusted, key=pin otherwise", () => {
  const one = pinsFromFlags([FAKE], [K.harness.publicKey]);
  assert.equal(one.get(K.harness.publicKey)?.alg, "ML-DSA-65");
  assert.throws(() => pinsFromFlags([FAKE], [K.harness.publicKey, K.other.publicKey]), /more than one --trust key/);
  assert.equal(pinsFromFlags([`${K.other.publicKey}=${FAKE}`], [K.harness.publicKey, K.other.publicKey]).size, 1);
  assert.throws(() => pinsFromFlags([`${K.approver.publicKey}=${FAKE}`], [K.harness.publicKey]), /not in --trust/);
});

test("pinned post-quantum keys: the right key verifies; a wrong key or a stripped cosignature does not", { skip: PQ ? false : "this runtime cannot make ML-DSA keys" }, async () => {
  const principal = withCosigner(K.principal, newCosigner("ML-DSA-65").cosigner);
  const harnessPq = newCosigner("ML-DSA-65").cosigner;
  const approverPq = newCosigner("ML-DSA-65").cosigner;
  const m = issueMandate(terms({ cosigner_pins: { [K.principal.publicKey]: pinText(principal.cosigner!), [K.harness.publicKey]: pinText(harnessPq), [K.approver.publicKey]: pinText(approverPq) } }), principal);
  assert.deepEqual(verifyMandate(m, { principal: K.principal.publicKey }), []);
  assert.deepEqual(verifyMandate(m, { principal: K.principal.publicKey, principal_pq: pinText(principal.cosigner!) }), []);
  assert.match(verifyMandate(m, { principal: K.principal.publicKey, principal_pq: pinText(newCosigner("ML-DSA-65").cosigner) }).join("\n"), /not the ML-DSA-65 key pinned|differs from the pinned one/);

  const { h, sink } = harnessFor(m, { signer: withCosigner(K.harness, harnessPq) });
  await h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok({ text: "hi" }));
  assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust }).valid, true);
  assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust: { ...trust, harness_pq: pinText(harnessPq) } }).valid, true);
  assert.equal(verifyRun({ mandate: m, receipts: sink.receipts, trust: { ...trust, harness_pq: pinText(newCosigner("ML-DSA-65").cosigner) } }).valid, false, "another post-quantum key");
  assert.throws(() => harnessFor(m, { signer: withCosigner(K.harness, newCosigner("ML-DSA-65").cosigner) }), /does not cosign with it/);

  const a = approve(m, { action_id: "p1", tool: "payments.send", args: { amount_cents: 5 } }, withCosigner(K.approver, approverPq), "APPROVE", DURING);
  assert.deepEqual(approvalProblems(a, m, actionHash(m.mandate_hash, PAY), DURING), []);
  const wrong = approve(m, { action_id: "p1", tool: "payments.send", args: { amount_cents: 5 } }, withCosigner(K.approver, newCosigner("ML-DSA-65").cosigner), "APPROVE", DURING);
  assert.match(approvalProblems(wrong, m, actionHash(m.mandate_hash, PAY), DURING).join("\n"), /not the ML-DSA-65 key pinned for this signer/);
});

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "bloom-harness.mjs");
const env = { ...process.env };
delete env.NODE_TEST_CONTEXT;
delete env.NODE_OPTIONS;
const cli = (args: string[], cwd: string) => spawnSync(process.execPath, [BIN, ...args], { cwd, env, encoding: "utf8" });

test("kernel verify takes --principal-pq and --harness-pq; a pin the receipts do not carry fails them", () => {
  const dir = mkdtempSync(join(tmpdir(), "harness-pins-"));
  assert.equal(cli(["demo", "--out", "out"], dir).status, 0);
  const base = ["verify", "--mandate", "out/mandate.json", "--receipts", "out/receipts.jsonl", "--principal", signerFromSeed(DEMO_SEEDS.principal).publicKey];
  assert.equal(cli(base, dir).status, 0);
  const bad = cli([...base, "--harness-pq", "not-a-pin"], dir);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /--harness-pq must be ALG:public-key/);
  const pinned = cli([...base, "--harness-pq", FAKE], dir);
  assert.equal(pinned.status, 1);
  assert.match(pinned.stdout, /refused as a downgrade/);
  assert.match(cli([...base, "--principal-pq", FAKE], dir).stdout, /refused as a downgrade/);
});
