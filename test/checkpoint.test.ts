import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { signerFromSeed } from "../src/keys.ts";
import { CheckpointError, countersign, extendsCheckpoint, makeCheckpoint, verifyCheckpoint, type Checkpoint } from "../src/runtime/checkpoint.ts";
import type { TraceRecord } from "../src/runtime/decide.ts";
import { act, at, cli, openSession, payload, policyOf, rechain, simulate, workspace } from "./runtime-helpers.ts";

/** H7: a signed log head a third party can countersign, verified offline. Synthetic sessions and keys only. */
const OWNER = signerFromSeed("4b".repeat(32));
const WITNESS = signerFromSeed("5c".repeat(32));
const AUDITOR = signerFromSeed("6d".repeat(32));
const STRANGER = signerFromSeed("7e".repeat(32));
const acts = [act(), act({ digest: "c".repeat(64) }), act({ digest: "d".repeat(64) })];
const full = simulate(policyOf(), acts, { close: "exit" });
const midRun = full.slice(0, 3); // the start record and two actions: an open session
const trust = { issuer: [OWNER.publicKey], witnesses: [WITNESS.publicKey, AUDITOR.publicKey] };

test("H7: a mid-run checkpoint is small, signed, and verifies offline; countersignatures count only from trusted witnesses", () => {
  const cp = makeCheckpoint(midRun, OWNER, at(10));
  assert.deepEqual([cp.size, cp.closed, cp.head], [3, false, (midRun[2] as TraceRecord).hash]);
  assert.ok(JSON.stringify(cp).length < 600, "small enough to hand to a third party");
  assert.deepEqual(verifyCheckpoint(cp, trust), { valid: true, problems: [], trustedWitnesses: [] });
  assert.equal(verifyCheckpoint(cp, { ...trust, minWitnesses: 1 }).valid, false, "no countersignature yet");

  const once = countersign(JSON.parse(JSON.stringify(cp)), WITNESS, at(11), OWNER.publicKey);
  const twice = countersign(countersign(once, STRANGER, at(12), OWNER.publicKey), AUDITOR, at(13), OWNER.publicKey);
  const r = verifyCheckpoint(twice, { ...trust, minWitnesses: 2 });
  assert.deepEqual([r.valid, r.trustedWitnesses], [true, [WITNESS.publicKey, AUDITOR.publicKey]], r.problems.join("\n"));
  assert.equal(verifyCheckpoint(twice, { ...trust, minWitnesses: 3 }).valid, false, "the stranger's countersignature is checked but does not count");
  assert.equal(verifyCheckpoint(twice, { issuer: [STRANGER.publicKey] }).valid, false, "the issuer is pinned");
  assert.throws(() => countersign(once, WITNESS, at(14), OWNER.publicKey), /already countersigned/);
  assert.throws(() => countersign(cp, WITNESS, at(14), STRANGER.publicKey), /different key/);
});

test("H7: an edited checkpoint, a moved or forged countersignature, and a backdated one are refused", () => {
  const cp = countersign(makeCheckpoint(midRun, OWNER, at(10)), WITNESS, at(11), OWNER.publicKey);
  const edited = { ...cp, size: 2 };
  assert.match(verifyCheckpoint(edited, trust).problems.join("\n"), /edited after it was signed/);
  const other = makeCheckpoint(full, OWNER, at(20));
  const moved = { ...other, witnesses: cp.witnesses } as Checkpoint;
  assert.match(verifyCheckpoint(moved, trust).problems.join("\n"), /witnesses\[0\]: the witness's signature does not verify/);
  const forged = { ...cp, witnesses: [{ key: AUDITOR.publicKey, at: at(11), signature: (cp.witnesses as Checkpoint["witnesses"] & object)[0].signature }] };
  assert.match(verifyCheckpoint(forged, trust).problems.join("\n"), /does not verify/);
  assert.throws(() => countersign(cp, AUDITOR, at(9), OWNER.publicKey), /no earlier than the checkpoint/);
  assert.equal(verifyCheckpoint({ ...cp, extra: 1 }, trust).valid, false);
});

test("H7: a trace handed over later must extend the checkpoint; a rewritten or truncated history is caught", () => {
  const cp = countersign(makeCheckpoint(midRun, OWNER, at(10)), WITNESS, at(11), OWNER.publicKey);
  assert.deepEqual(extendsCheckpoint(cp, full), [], "the closed session extends the mid-run checkpoint");
  assert.deepEqual(extendsCheckpoint(cp, midRun), []);

  // The owner rewrites the second action and re-chains everything after it, so the trace verifies on its own.
  const rewritten = simulate(policyOf(), [act(), act({ digest: "e".repeat(64) }), act({ digest: "d".repeat(64) })], { close: "exit" });
  assert.match(extendsCheckpoint(cp, rewritten).join("\n"), /record 2 does not hash to the checkpoint's head/);
  // Dropping a record and re-chaining.
  const dropped = rechain([full[0], full[1]] as TraceRecord[]);
  assert.match(extendsCheckpoint(cp, dropped).join("\n"), /fewer than the 3/);
  // A closed checkpoint admits no later records.
  const closedCp = makeCheckpoint(full, OWNER, at(20));
  assert.deepEqual(extendsCheckpoint(closedCp, full), []);
  assert.match(extendsCheckpoint(closedCp, [...full, { ...(full.at(-1) as TraceRecord) }]).join("\n"), /trace: /);
});

test("H7: a trace that does not verify is never checkpointed", () => {
  const broken = full.map((r) => ({ ...r })) as TraceRecord[];
  (broken[1] as { at: string }).at = at(1).replace("10:00:01", "10:00:02");
  assert.throws(() => makeCheckpoint(broken, OWNER, at(20)), CheckpointError);
  assert.throws(() => makeCheckpoint(midRun, OWNER, at(1)), /earlier than the last record/);
});

test("H7 CLI: checkpoint a live session, countersign it as a third party, verify offline, then catch a rewritten trace", () => {
  const ws = workspace();
  const dir = openSession(ws);
  const x = mkdtempSync(join(tmpdir(), "harness-cp-")); // keys and files exchanged with the witness, outside the workspace
  const f = (name: string) => join(x, name);
  assert.equal(cli(["check-action", "--session", dir], ws, { input: payload("Read", { file_path: join(ws, "src", "a.ts") }, ws) }).status, 0);
  const keyOf = (out: string) => {
    const k = out.trim().split("\n").at(-1) as string;
    assert.match(k, /^[A-Za-z0-9_-]{43}$/);
    return k;
  };
  const owner = keyOf(cli(["keygen", "--out", f("owner2.pem")], ws).stdout);
  const witness = keyOf(cli(["keygen", "--out", f("witness2.pem")], ws).stdout);

  assert.match(cli(["checkpoint", "--key", f("owner2.pem")], ws).stdout, /"schema": "bloom-harness-checkpoint\/1"/);
  const made = cli(["checkpoint", "--key", f("owner2.pem"), "--out", f("cp.json")], ws);
  assert.equal(made.status, 0, made.stderr);
  assert.equal(cli(["checkpoint", "--key", f("owner2.pem"), "--out", f("cp.json")], ws).status, 2, "never overwrites");
  const signed = cli(["countersign", f("cp.json"), "--issuer", owner, "--key", f("witness2.pem"), "--out", f("cp-w.json")], ws);
  assert.equal(signed.status, 0, signed.stderr);
  assert.equal(cli(["countersign", f("cp.json"), "--issuer", witness, "--key", f("witness2.pem"), "--out", f("cp-x.json")], ws).status, 1, "a witness refuses a checkpoint from an unexpected key");

  // The session goes on; the later trace still extends the checkpoint.
  assert.equal(cli(["check-action", "--session", dir], ws, { input: payload("Read", { file_path: join(ws, "src", "a.ts"), offset: 2 }, ws) }).status, 0);
  const trace = join(dir, "trace.jsonl");
  const ok = cli(["verify-checkpoint", f("cp-w.json"), "--trust", owner, "--witness", witness, "--min-witnesses", "1", "--trace", trace], ws);
  assert.equal(ok.status, 0, ok.stdout);
  assert.match(ok.stdout, /VALID; 1 trusted countersignature\(s\); the trace extends it/);
  assert.equal(cli(["verify-checkpoint", f("cp.json"), "--trust", owner, "--min-witnesses", "1"], ws).status, 1, "the bare checkpoint has no countersignature");

  // The owner rewrites the first action record and re-chains the rest: the trace verifies alone, not against the checkpoint.
  const records = readFileSync(trace, "utf8").trim().split("\n").map((l) => JSON.parse(l) as TraceRecord);
  const rewritten = rechain(records.map((r, i) => (i === 1 ? ({ ...r, action: { ...(r as { action: object }).action, digest: "f".repeat(64) } } as TraceRecord) : r)));
  writeFileSync(f("rewritten.jsonl"), rewritten.map((r) => `${JSON.stringify(r)}\n`).join(""));
  const bad = cli(["verify-checkpoint", f("cp-w.json"), "--trust", owner, "--trace", f("rewritten.jsonl")], ws);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /INVALID\n  - trace: record 1 does not hash to the checkpoint's head \(the history was rewritten\)\n$/);
});
