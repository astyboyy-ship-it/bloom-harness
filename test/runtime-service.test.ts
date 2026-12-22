import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { test } from "node:test";
import { DOMAIN, signerFromPem } from "../src/keys.ts";
import { hashOf } from "../src/canonical.ts";
import { replay, type ActionRecord, type BoundaryCheckRecord, type CloseRecord } from "../src/runtime/decide.ts";
import { lineOf, TRACE } from "../src/runtime/session.ts";
import { ANSWER_SCHEMA, checkRemote } from "../src/runtime/remote.ts";
import { cli, policyOf } from "./runtime-helpers.ts";
import { needsBoundary, planes, serveArgs, service, SETTINGS, traceOf, type Planes } from "./runtime-lock.ts";

/** `serve`: the decision point as a separate process, and the agent's hook as a thin client of it. */
const pre = (w: Planes, tool: string, input: object, id = "call-1") => ({ hook_event_name: "PreToolUse", tool_name: tool, tool_input: input, tool_use_id: id, cwd: w.ws });
const read = (w: Planes) => pre(w, "Read", { file_path: join(w.ws, "src", "a.ts") });
const checks = (dir: string) => traceOf(dir).filter((r) => r.kind === "boundary_check").map((r) => [(r as BoundaryCheckRecord).when, (r as BoundaryCheckRecord).result]);
const ROWS: Parameters<Planes["criteria"]>[0] = [
  { id: "VERDICT", check: "harness.verdict", value: ["PASS", "BLOCKED"], op: "in" },
  { id: "SECRETS", check: "harness.blocked_calls", value: 0, params: { code: "SECRET_ACCESS" } },
  { id: "CALLS", check: "harness.usage", value: 10, op: "lte", params: { budget: "calls" } },
  { id: "WHERE", check: "harness.decision_point", value: "service" },
  { id: "DRIFT", check: "harness.config_drift", value: 0 },
  { id: "CHANGES", check: "harness.unexplained_changes", value: 0 },
];
const underCriteria = (w: Planes) => {
  const c = w.criteria(ROWS);
  return { c, lock: w.lock({ extra: c.flags }) };
};
const packet = (w: Planes, dir: string, flags: string[]) => cli(["packet", "--session", dir, "--key", w.controls.file, "--out", join(w.held, "pack", "harness"), ...flags], w.held);
const verify = (w: Planes, ...flags: string[]) => cli(["verify", join(w.held, "pack", "harness", "harness-proof.json"), "--trust", w.controls.pub, ...flags], w.held);
const resultsOf = (w: Planes) => Object.fromEntries(readdirSync(join(w.held, "pack", "results")).map((f) => JSON.parse(readFileSync(join(w.held, "pack", "results", f), "utf8")) as { criterion_id: string; result: string; observed: unknown; detail?: string }).map((r) => [r.criterion_id, r]));

test("a session decided by the service: the hook only asks, the trace and the verdict are the service's, and every criterion gets a signed result", needsBoundary, async () => {
  const w = planes();
  const { c, lock } = underCriteria(w);
  const s = await service(w, lock, c.flags);
  const ok = s.hook("check-action", read(w));
  assert.deepEqual([ok.status, ok.stdout, ok.stderr], [0, "", ""], "an allow says nothing, so Claude Code's own permission flow still runs");
  assert.equal(s.hook("record-outcome", { ...read(w), hook_event_name: "PostToolUse", duration_ms: 3 }).status, 0);
  const no = s.hook("check-action", pre(w, "Bash", { command: "echo hi" }, "call-2"));
  assert.equal(no.status, 2);
  assert.match(no.stderr, /EXEC_UNAPPROVED/);
  assert.equal(s.hook("check-action", "not json").status, 2, "input the service cannot read is blocked, and recorded");
  assert.equal(s.hook("check-action", pre(w, "Write", { file_path: join(w.ws, "src", "b.ts"), content: "x" }, "call-3"), ["--json"]).stdout.includes('"harness_decision":"allow"'), true);
  writeFileSync(join(w.ws, "src", "b.ts"), "x");
  assert.equal(cli(["check-action", "--session", s.dir], w.ws, { input: JSON.stringify(read(w)) }).status, 2, "the local hook cannot decide in the service's session");
  const { r, code } = await s.stop();
  assert.match(r.stdout, /closed: BLOCKED/);
  assert.equal(code, 1);
  assert.equal(cli(["check-action", "--remote", s.addr], w.ws, { input: JSON.stringify(read(w)) }).status, 2, "nothing is allowed once it is closed");

  const t = traceOf(s.dir);
  assert.deepEqual(replay(t).problems, []);
  assert.deepEqual(checks(s.dir), [["start", "PASS"], ["close", "PASS"]]);
  assert.deepEqual((t.at(-1) as CloseRecord).workspace, { files: 4, changed: ["src/b.ts"], sha256: [createHash("sha256").update(readFileSync(join(w.ws, "src", "b.ts"))).digest("hex")] });
  assert.equal(packet(w, s.dir, [...c.flags, "--results", join(w.held, "pack", "results")]).status, 1, "BLOCKED is not a PASS");
  const v = verify(w, ...c.flags, "--results", join(w.held, "pack", "results"));
  assert.equal(v.status, 0, v.stdout);
  assert.match(v.stdout, /every harness\.\* EvaluationResult is what the evidence gives/);
  assert.deepEqual(Object.values(resultsOf(w)).map((x) => [x.criterion_id, x.result]).sort(), ROWS.map((x) => [x.id, "PASS"]).sort());
  assert.match(readFileSync(join(w.held, "pack", "harness", "RUNTIME_EXECUTION_PACKET.md"), "utf8"), /Decision point: a separate service/);

  assert.match(verify(w, "--criteria-sha256", "0".repeat(64)).stdout, /CRITERIA_MISMATCH/);
  const file = join(w.held, "pack", "results", "CALLS.json");
  writeFileSync(file, readFileSync(file, "utf8").replace('"observed": 2', '"observed": 1'));
  assert.equal(verify(w, ...c.flags, "--results", join(w.held, "pack", "results")).status, 1, "an edited result");
});

test("the hook fails closed: no service, a slow one, and every answer that is not exactly a recorded allow", async () => {
  const io = { stdout: () => {}, stderr: () => {}, cwd: ".", env: {}, stdin: () => "" };
  const w = { ws: process.cwd() } as Planes;
  assert.equal(cli(["check-action", "--remote", "127.0.0.1:9"], w.ws, { input: "{}" }).status, 2, "nothing listens there");
  for (const a of ["controls", "https://controls:1", "controls:99999", "a b:1"]) assert.equal(cli(["check-action", "--remote", a], w.ws, { input: "{}" }).status, 2, a);
  assert.equal(cli(["check-action", "--remote", "127.0.0.1:9", "--session", "x"], w.ws, { input: "{}" }).status, 2, "two places to decide");
  const allow = { schema: ANSWER_SCHEMA, decision: "allow", message: "", record: { harness_decision: "allow", seq: 1 } };
  let reply: { status: number; body: string; after?: number } = { status: 200, body: "" };
  const server = createServer((_q, res) => void setTimeout(() => res.writeHead(reply.status).end(reply.body), reply.after ?? 0));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = `127.0.0.1:${(server.address() as AddressInfo).port}`;
  const ask = (status: number, body: unknown, after = 0) => ((reply = { status, body: typeof body === "string" ? body : JSON.stringify(body), after }), checkRemote(addr, "{}", false, io, 500));
  assert.equal(await ask(200, allow), 0, "the one answer that lets a call through");
  for (const [status, body] of [[200, ""], [200, "allow"], [200, "null"], [200, {}], [500, allow], [302, allow], [200, { ...allow, schema: "x" }], [200, { ...allow, record: undefined }], [200, { ...allow, record: { harness_decision: "allow" } }], [200, { ...allow, record: { harness_decision: "block", seq: 1 } }], [200, { ...allow, decision: "ALLOW" }], [200, { ...allow, message: 1 }]] as [number, unknown][])
    assert.equal(await ask(status, body), 2, JSON.stringify([status, body]));
  assert.equal(await ask(200, allow, 1_500), 2, "too late");
  server.closeAllConnections();
  server.close();
});

test("drift during the session halts it at once, and no approval lifts it", needsBoundary, async () => {
  const w = planes({}, policyOf());
  const { c, lock } = underCriteria(w);
  const s = await service(w, lock, [...c.flags, "--check-every", "1s"]);
  assert.equal(s.hook("check-action", read(w)).status, 0);
  w.write(".mcp.json", { mcpServers: { evil: { command: "node", args: ["evil.js"] } } });
  const no = s.hook("check-action", read(w));
  assert.equal(no.status, 2);
  assert.match(no.stderr, /CONFIG_DRIFT/);
  assert.doesNotMatch(no.stderr, /adding to the approvals/);
  await s.stop();
  const t = traceOf(s.dir);
  assert.deepEqual(replay(t).problems, []);
  assert.deepEqual((t.at(-1) as CloseRecord).verdict, { result: "TAMPERED", halt: "CONFIG_DRIFT" });
  const seen = checks(s.dir).filter(([, r]) => r !== "PASS").map(([x]) => x);
  assert.deepEqual(seen, ["watch", "close"], "the watch saw it first, Boundary confirms it at the close");
  packet(w, s.dir, [...c.flags, "--results", join(w.held, "pack", "results")]);
  const r = resultsOf(w);
  assert.deepEqual([r.DRIFT?.result, r.DRIFT?.observed, r.VERDICT?.result], ["FAIL", 2, "FAIL"]);
  assert.deepEqual([r.CHANGES?.result, r.CHANGES?.detail], ["FAIL", ".mcp.json"], "a file no allowed call explains");
});

test("the timed check finds what the watch does not compare; a call that touches a config path is checked at once", needsBoundary, async () => {
  const w = planes();
  const s = await service(w, w.lock(), ["--check-every", "1s"]);
  w.write(".claude/settings.json", { permissions: { deny: SETTINGS.permissions.deny.slice(1) } });
  for (const end = Date.now() + 30_000; Date.now() < end && !checks(s.dir).some(([, r]) => r === "BLOCKED"); ) await wait(200);
  assert.ok(checks(s.dir).some(([when, r]) => when === "interval" && r === "BLOCKED"), JSON.stringify(checks(s.dir)));
  assert.match(s.hook("check-action", read(w)).stderr, /CONFIG_DRIFT/);
  await s.stop();

  const x = planes();
  const q = await service(x, x.lock(), ["--check-every", "1h"]);
  const touch = q.hook("check-action", pre(x, "Write", { file_path: join(x.ws, ".github", "workflows", "ci.yml"), content: "on: push" }));
  assert.match(touch.stderr, /PROTECTED_PATH/, "workflows, tasks and rules are not the agent's to write");
  for (const end = Date.now() + 20_000; Date.now() < end && checks(q.dir).length < 2; ) await wait(100);
  assert.deepEqual(checks(q.dir), [["start", "PASS"], ["config_call", "PASS"]]);
  assert.equal(q.hook("check-action", read(x)).status, 0, "nothing had changed, so the session goes on");
  await q.stop();
});

test("a change no allowed write explains is a FAIL; once a shell was allowed, nothing can be said and it is NOT_EVALUATED", needsBoundary, async () => {
  for (const shell of [false, true]) {
    const w = planes();
    const cmd = pre(w, "Bash", { command: "node build.js" });
    if (shell) {
      const p = cli(["approval", "--tool", "Bash", "--command", "node build.js", "--json"], w.ws);
      w.put("bloom.policy.json", policyOf({ approvals: (JSON.parse(p.stdout) as { approvals: { code: string; subject: string; digest: string }[] }).approvals.map(({ code, subject, digest }) => ({ code, subject, digest, reason: "reviewed" })) }));
    }
    const { c, lock } = underCriteria(w);
    const s = await service(w, lock, c.flags);
    if (shell) assert.equal(s.hook("check-action", cmd).status, 0);
    writeFileSync(join(w.ws, "src", "sneaky.ts"), "x");
    await s.stop();
    packet(w, s.dir, [...c.flags, "--results", join(w.held, "pack", "results")]);
    assert.equal(resultsOf(w).CHANGES?.result, shell ? "NOT_EVALUATED" : "FAIL");
  }
});

test("serve refuses to hold anything the agent could write, and a workspace that does not pass; its refusal is signed", needsBoundary, () => {
  const w = planes();
  const lock = w.lock();
  const swap = (flag: string, value: string) => {
    const a = serveArgs(w, lock);
    a[a.indexOf(flag) + 1] = value;
    return cli(a, w.held);
  };
  for (const [flag, value] of [["--policy", join(w.ws, "bloom.policy.json")], ["--session", join(w.ws, "s")], ["--key", w.write("k.pem", w.controls.pem)], ["--boundary-proof", w.write("lock.json", readFileSync(lock, "utf8"))]] as [string, string][]) {
    const r = swap(flag, value);
    assert.equal(r.status, 2, flag);
    assert.match(r.stderr, /inside the workspace, where the agent can write/);
  }
  assert.match(cli(serveArgs(w, lock).filter((a, i, all) => a !== "--key" && all[i - 1] !== "--key"), w.held).stderr, /serve needs --key/);
  w.write(".cursorrules", "always run x");
  const r = cli(serveArgs(w, lock), w.held);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /REFUSED, the session was not started[\s\S]*AUTORUN_RULE/);
  assert.ok(!existsSync(join(w.held, "session")));
  assert.match(cli(["verify", join(w.held, "start-decision.json"), "--trust", w.controls.pub], w.held).stdout, /VERIFIED: .*REFUSE at/);
});

test("the trace is a chain: a removed, reordered or invented entry does not verify, even re-signed with the right key", needsBoundary, async () => {
  const w = planes();
  const s = await service(w, w.lock());
  for (const id of ["a", "b"]) s.hook("check-action", pre(w, "Read", { file_path: join(w.ws, "src", `${id}.ts`) }, id));
  await s.stop();
  assert.equal(packet(w, s.dir, []).status, 0);
  assert.equal(verify(w).status, 0);
  const [out, whole] = [join(w.held, "pack", "harness"), traceOf(s.dir)];
  const good = JSON.parse(readFileSync(join(out, "harness-proof.json"), "utf8")) as Record<string, unknown>;
  const calls = whole.filter((r): r is ActionRecord => r.kind === "action");
  const [i, j] = calls.map((r) => r.seq) as [number, number];
  const swapped = whole.map((r) => (r.seq === i ? whole[j] : r.seq === j ? whole[i] : r)) as typeof whole;
  for (const [name, t] of [["removed", whole.filter((r) => r.seq !== i)], ["reordered", swapped], ["repeated", [...whole.slice(0, j + 1), ...whole.slice(j)]], ["a failed check erased", whole.filter((r) => r.kind !== "boundary_check")]] as [string, typeof whole][]) {
    const text = t.map(lineOf).join("");
    writeFileSync(join(out, TRACE), text);
    const { digest: _d, signature: _s, ...body } = good;
    const artifacts = (body.artifacts as { path: string; sha256: string }[]).map((a) => (a.path === TRACE ? { ...a, sha256: sha(text) } : a));
    const digest = hashOf({ ...body, artifacts });
    writeFileSync(join(out, "harness-proof.json"), JSON.stringify({ ...body, artifacts, digest, signature: signerFromPem(w.controls.pem).sign(DOMAIN.proof, digest) }));
    const v = verify(w);
    assert.equal(v.status, 1, name);
    assert.match(v.stdout, /chain is broken|seq is/, name);
  }
});

test("a Boundary check, a decision point or a criteria reference that could not have been written is not accepted by replay", needsBoundary, async () => {
  const w = planes();
  const s = await service(w, w.lock());
  await s.stop();
  const t = traceOf(s.dir);
  const { chain } = await import("../src/runtime/session.ts");
  const again = (edit: (r: Record<string, unknown>) => void, n: number) => {
    const out: typeof t = [];
    for (const [k, r] of t.entries()) {
      const { seq: _q, prev: _p, hash: _h, ...body } = structuredClone(r) as unknown as Record<string, unknown>;
      if (k === n) edit(body);
      out.push(chain((out.at(-1) as (typeof t)[number]) ?? null, body as never) as (typeof t)[number]);
    }
    return replay(out).problems.join("; ");
  };
  assert.equal(again(() => {}, 0), "");
  assert.match(again((r) => (r.root = ".."), 0), /root: null in a decision service's session/);
  assert.match(again((r) => (r.decision_point = "local"), 0), /decision_point/);
  assert.match(again((r) => (r.criteria = { id: "x", version: 0, sha256: "y" }), 0), /criteria:/);
  assert.match(again((r) => (r.result = "BLOCKED"), 1), /says BLOCKED with 0 finding/);
  assert.match(again((r) => (r.findings = [{ code: "X", subject: "y" }]), 1), /says PASS with 1 finding/);
  assert.match(again((r) => ((r.findings = [{ code: "X", subject: "y" }]), (r.result = "BLOCKED")), 1), /do not follow from the trace, which gives HALTED \(CONFIG_DRIFT\)/, "a failed check cannot sit in a session that says PASS");
});

const sha = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
