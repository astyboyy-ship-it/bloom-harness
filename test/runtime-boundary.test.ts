import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { sha256 } from "../src/acceptance.cjs";
import { replay, type BoundaryCheckRecord, type CloseRecord } from "../src/runtime/decide.ts";
import { cli, policyOf } from "./runtime-helpers.ts";
import { HOOK, needsBoundary, planes, SETTINGS, TASK, traceOf, type Planes } from "./runtime-lock.ts";

/** `run` under a Boundary lock: the workspace is checked again before the agent starts and after it ends. */
const MARK = 'require("fs").writeFileSync("started.txt", "")';
const start = (w: Planes, lock: string, o: { extra?: string[]; script?: string } = {}) => cli(["run", "--boundary-proof", lock, "--boundary-trust", w.controls.pub, "--key", w.controls.file, "--start-decision", join(w.held, "start-decision.json"), ...(o.extra ?? []), "--", process.execPath, "-e", o.script ?? MARK], w.ws);
const session = (w: Planes) => join(w.ws, ".bloom-harness", "session");
const decision = (w: Planes) => cli(["verify", join(w.held, "start-decision.json"), "--trust", w.controls.pub], w.held);
const inWs = (w: Planes) => ({ policy: join(w.ws, "bloom.policy.json") });
const refused = (w: Planes, r: ReturnType<typeof start>, code: RegExp) => {
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /REFUSED, the agent was not started/);
  assert.match(r.stderr, code);
  assert.ok(!existsSync(join(w.ws, "started.txt")), "the agent never ran");
  assert.ok(!existsSync(session(w)), "and there is no session");
};

test("a workspace that matches its lock starts, and is checked again at the start and before the close", needsBoundary, () => {
  const w = planes();
  const r = start(w, w.lock(inWs(w)));
  assert.equal(r.status, 0, r.stderr);
  const t = traceOf(session(w));
  assert.deepEqual(t.filter((x) => x.kind === "boundary_check").map((x) => [(x as BoundaryCheckRecord).when, (x as BoundaryCheckRecord).result]), [["start", "PASS"], ["close", "PASS"]]);
  assert.deepEqual(replay(t).problems, []);
  assert.match(decision(w).stdout, /VERIFIED: .*START at/);
});

test("a hook added after the lock is refused, and the refusal is signed evidence that cannot be edited", needsBoundary, () => {
  const w = planes();
  const lock = w.lock(inWs(w));
  w.write(".claude/settings.json", HOOK);
  refused(w, start(w, lock), /DRIFT_ADDED/);
  assert.match(decision(w).stdout, /VERIFIED: .*REFUSE at [\s\S]*DRIFT_ADDED/);
  const file = join(w.held, "start-decision.json");
  writeFileSync(file, readFileSync(file, "utf8").replace('"REFUSE"', '"START"'));
  const bad = decision(w);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /altered after it was signed[\s\S]*does not follow from its Boundary result/);
});

test("a hook that is in the lock but was never approved is still refused; approved by digest, it starts", needsBoundary, () => {
  const w = planes({ ".claude/settings.json": HOOK });
  refused(w, start(w, w.lock({ ...inWs(w), strict: false })), /REPO_HOOK_COMMAND/);
  const proof = JSON.parse(readFileSync(join(w.held, "lock", "boundary-proof.json"), "utf8")) as { findings: { code: string; subject: string; digest: string; severity: string }[] };
  const high = proof.findings.filter((f) => f.severity === "high");
  w.write("bloom.policy.json", policyOf({ approvals: high.map((f) => ({ code: f.code, subject: f.subject, digest: f.digest, reason: "reviewed" })) }));
  const planted = start(w, w.lock({ ...inWs(w), strict: false }));
  refused(w, planted, /POLICY_APPROVALS_IN_REPO bloom\.policy\.json\n[\s\S]*none of them was used/);
  assert.match(planted.stderr, /REPO_HOOK_COMMAND [\s\S]*starts by itself: hook:SessionStart/);
  assert.match(decision(w).stdout, /REFUSE at [\s\S]*POLICY_APPROVALS_IN_REPO/);

  w.write("bloom.policy.json", policyOf());
  const mine = w.approve(high.map((f) => `${f.code} ${f.subject}`));
  const lock = w.lock({ ...inWs(w), extra: ["--approvals", mine] });
  refused(w, start(w, lock), /REPO_HOOK_COMMAND/);
  const r = start(w, lock, { extra: ["--boundary-approvals", mine] });
  assert.equal(r.status, 0, r.stderr);
  assert.ok(existsSync(join(w.ws, "started.txt")));
});

test("approvals for single tool calls in the workspace's policy: a bound session starts once the operator approved that exact list", needsBoundary, () => {
  const call = (digest: string) => policyOf({ approvals: [{ code: "EXEC_UNAPPROVED", subject: "Bash", digest: digest.repeat(64), reason: "npm test" }] });
  const w = planes({ "bloom.policy.json": call("a") });
  refused(w, start(w, w.lock({ ...inWs(w), strict: false })), /POLICY_APPROVALS_IN_REPO/);
  const mine = w.approve(["POLICY_APPROVALS_IN_REPO bloom.policy.json"]);
  const flags = ["--boundary-approvals", mine];
  w.write("bloom.policy.json", call("b"));
  refused(w, start(w, w.lock({ ...inWs(w), strict: false, extra: ["--approvals", mine] }), { extra: flags }), /POLICY_APPROVALS_IN_REPO/);
  w.write("bloom.policy.json", call("a"));
  assert.equal(start(w, w.lock({ ...inWs(w), extra: ["--approvals", mine] }), { extra: flags }).status, 0);
});

test("a folder-open task is refused; under criteria that approve these exact bytes it starts, and one byte more is refused", needsBoundary, () => {
  const w = planes({ ".vscode/tasks.json": TASK });
  refused(w, start(w, w.lock({ ...inWs(w), strict: false })), /AUTORUN_TASK autorun:\.vscode\/tasks\.json/);
  const said = JSON.parse(readFileSync(join(w.held, "start-decision.json"), "utf8")) as { boundary: { findings: object[] } };
  assert.deepEqual(said.boundary.findings, [{ code: "AUTORUN_TASK", subject: "autorun:.vscode/tasks.json", trigger: "folder-open" }], "the signed refusal names what would have started it");
  assert.match(decision(w).stdout, /AUTORUN_TASK autorun:\.vscode\/tasks\.json \(starts by itself: folder-open\)/);
  const policy = readFileSync(join(w.ws, "bloom.policy.json"), "utf8");
  const c = w.criteria([{ id: "V", check: "harness.verdict", value: "PASS" }], [{ path: ".vscode/tasks.json", sha256: sha256(TASK) }, { path: "bloom.policy.json", sha256: sha256(policy) }]);
  const lock = w.lock({ ...inWs(w), extra: c.flags });
  assert.equal(start(w, lock, { extra: c.flags }).status, 0);
  assert.equal((traceOf(session(w))[0] as { criteria?: { sha256: string } }).criteria?.sha256, c.sha);
  const again = planes({ ".vscode/tasks.json": TASK });
  assert.match(start(again, again.lock(inWs(again)), { extra: again.criteria([{ id: "V", check: "harness.verdict", value: "PASS" }]).flags }).stderr, /made under no acceptance criteria/, "a lock made without the criteria");
  w.write(".vscode/tasks.json", `${TASK} `);
  const more = cli(["run", "--session", ".bloom-harness/second", "--boundary-proof", lock, "--boundary-trust", w.controls.pub, ...c.flags, "--", process.execPath, "-e", ""], w.ws);
  assert.equal(more.status, 1, more.stderr);
  assert.match(more.stderr, /AUTORUN_TASK[\s\S]*Pass --key <file\.pem> to keep a signed record/);
});

test("a change only Boundary understands is found at the end of the session: HALTED (CONFIG_DRIFT), signed into the packet", needsBoundary, () => {
  const w = planes();
  const r = start(w, w.lock(inWs(w)), { script: `require("fs").writeFileSync(".claude/settings.json", ${JSON.stringify(JSON.stringify({ permissions: { deny: SETTINGS.permissions.deny.slice(1) } }))})` });
  assert.equal(r.status, 1, r.stdout);
  assert.match(r.stdout, /HALTED \(CONFIG_DRIFT\)/);
  assert.match(r.stdout, /auto-run files and the trace unchanged/, "the watch compares hooks, not permissions");
  assert.equal((traceOf(session(w)).at(-1) as CloseRecord).verdict.halt, "CONFIG_DRIFT");
  const out = join(w.held, "packet");
  assert.equal(cli(["packet", "--key", w.controls.file, "--out", out], w.ws).status, 1);
  assert.match(readFileSync(join(out, "RUNTIME_EXECUTION_PACKET.md"), "utf8"), /run again 2 time\(s\)[\s\S]*\*\*1 did not pass\.\*\*[\s\S]*- close, BLOCKED: /);
  assert.match(cli(["verify", join(out, "harness-proof.json"), "--trust", w.controls.pub], w.held).stdout, /VERIFIED: .*HALTED \(CONFIG_DRIFT\)/);
});

test("no Boundary, or one whose answer does not add up, never starts a session", needsBoundary, () => {
  const w = planes();
  const lock = w.lock(inWs(w));
  const none = start(w, lock, { extra: ["--boundary-bin", join(w.held, "nowhere.mjs")] });
  assert.equal(none.status, 2);
  assert.match(none.stderr, /cannot be checked against its lock: pass --boundary-bin/);
  const answer = (over: object) => ({ tool: { name: "bloom-boundary", version: "9" }, policy: { strict: true }, drift: {}, findings: [], gate: { result: "PASS" }, ...over });
  for (const [say, exit] of [["not json", 0], ["{}", 0], [JSON.stringify(answer({ drift: null })), 0], [JSON.stringify(answer({ policy: { strict: false } })), 0], [JSON.stringify(answer({})), 1], [JSON.stringify(answer({ findings: [{ code: "X", subject: "y", blocking: true }] })), 0], ["", 2]] as [string, number][]) {
    const bin = w.put("stub.mjs", `process.stdout.write(${JSON.stringify(say)}); process.exitCode = ${exit};\n`);
    refused(w, start(w, lock, { extra: ["--boundary-bin", bin] }), /BOUNDARY_ERROR/);
  }
});

test("run's new options: each one that needs another says so", needsBoundary, () => {
  const w = planes();
  const c = w.criteria([{ id: "V", check: "harness.verdict", value: "PASS" }]);
  const lock = w.lock(inWs(w));
  const run = (...a: string[]) => cli(["run", ...a, "--", process.execPath, "-e", ""], w.ws);
  for (const [r, say] of [
    [run(...c.flags), /--criteria needs --boundary-proof/],
    [run("--no-boundary-recheck"), /--no-boundary-recheck needs --boundary-proof/],
    [run("--boundary-approvals", "x.json"), /--boundary-approvals needs --boundary-proof/],
    [run("--boundary-proof", lock, "--boundary-trust", w.controls.pub, "--no-boundary-recheck", ...c.flags), /cannot be used with --criteria/],
    [run("--criteria", c.file), /go together/],
    [run("--criteria", c.file, "--criteria-trust", w.controls.pub, "--boundary-proof", lock, "--boundary-trust", w.controls.pub), /not signed by|signed by a key|trust/],
  ] as const) {
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, say);
  }
});
