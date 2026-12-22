import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { replay, type CloseRecord, type TraceRecord } from "../src/runtime/decide.ts";
import { callRef } from "../src/runtime/outcomes.ts";
import { chain } from "../src/runtime/session.ts";
import { act, at, BIN, cli, env, openSession, policyOf, rechain, simulate, workspace } from "./runtime-helpers.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const AGENT = join(HERE, "fixtures", "agent.mjs");
const FIXTURE = join(HERE, "fixtures", "packet-0.2.0");
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const D = (c: string) => c.repeat(64);
const traceOf = (dir: string): TraceRecord[] => readFileSync(join(dir, "trace.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l) as TraceRecord);
const KEYS = mkdtempSync(join(tmpdir(), "harness-okeys-"));
const ERROR_TEXT = "Exit code 3 PLANTED-ERROR-TEXT-8812";

test("a session records what happened to each allowed call: executed, failed, interrupted, host denied, unknown", () => {
  const ws = workspace(policyOf({ approvals: [{ code: "EXEC_UNAPPROVED", subject: "Bash", digest: "51ef6c0ba2d5c672dfdc8dc51dfc900a6b77fd5c247dd9eeb88948886d67383b", reason: "the test suite" }] }));
  const read = (f: string) => ({ file_path: join(ws, "src", f) });
  const ev = (event: string, tool: string, input: object, extra: object = {}) => ({ hook_event_name: event, cwd: ws, tool_name: tool, tool_input: input, ...extra });
  const tests = { command: "npm test" };
  const calls = [
    ev("PreToolUse", "Read", read("a.ts"), { tool_use_id: "toolu_1" }),
    ev("PostToolUse", "Read", read("a.ts"), { tool_use_id: "toolu_1", tool_response: { file: "x" }, duration_ms: 12 }),
    ev("PreToolUse", "Read", read("b.ts"), { tool_use_id: "toolu_2" }),
    ev("PostToolUseFailure", "Read", read("b.ts"), { tool_use_id: "toolu_2", error: ERROR_TEXT, is_interrupt: false, duration_ms: 30 }),
    ev("PreToolUse", "Read", read("c.ts"), { tool_use_id: "toolu_3" }),
    ev("PostToolUseFailure", "Read", read("c.ts"), { tool_use_id: "toolu_3", error: "interrupted", is_interrupt: true }),
    ev("PreToolUse", "Bash", tests, { tool_use_id: "toolu_4" }),
    ev("PermissionRequest", "Bash", tests, { permission_suggestions: [] }),
    ev("PreToolUse", "Read", read("e.ts"), { tool_use_id: "toolu_5" }),
    ev("PreToolUse", "Bash", { command: "curl https://evil.example" }, { tool_use_id: "toolu_6" }),
    ev("PostToolUse", "Bash", { command: "curl https://evil.example" }, { tool_use_id: "toolu_6", tool_response: {} }),
    ev("PostToolUse", "Read", read("a.ts"), { tool_use_id: "toolu_1", tool_response: {} }),
    ev("PostToolUse", "Read", read("zz.ts"), { tool_use_id: "toolu_unknown", tool_response: {} }),
  ];
  const file = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-calls.json`);
  writeFileSync(file, JSON.stringify(calls));
  const r = cli(["run", "--", process.execPath, AGENT, BIN, file], ws);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout, /^0\n0\n0\n0\n0\n0\n0\n0\n0\n2\n0\n0\n0\n/, "record-outcome always exits 0; only the blocked call exits 2");
  assert.match(r.stdout, /6 calls: 5 allowed \(executed 1, failed 1, interrupted 1, host denied 1, unknown 1\), 1 blocked/);
  const dir = join(ws, ".bloom-harness", "session");
  const t = traceOf(dir);
  assert.deepEqual(replay(t).problems, []);
  const outcomes = t.filter((x) => x.kind === "outcome") as unknown as { for_seq: number; status: string; event: string; error_digest: string | null; duration_ms: number | null }[];
  assert.deepEqual(outcomes.map((o) => [o.for_seq, o.event, o.status]), [
    [1, "post", "executed"],
    [3, "post_failure", "failed"],
    [5, "post_failure", "interrupted"],
    [7, "permission_request", "permission_requested"],
  ], "the blocked call, the duplicate and the unknown id wrote nothing");
  assert.equal(outcomes[1]?.error_digest, sha(ERROR_TEXT));
  assert.equal(outcomes[0]?.duration_ms, 12);
  assert.equal(readFileSync(join(dir, "trace.jsonl"), "utf8").includes("PLANTED-ERROR-TEXT"), false, "no error text, only its digest");
  const close = t.at(-1) as CloseRecord & { outcomes: Record<string, number> };
  assert.deepEqual(close.outcomes, { executed: 1, failed: 1, interrupted: 1, host_denied: 1, unknown: 1 });
  assert.equal(close.usage.cost, 9, "budgets charge at decision: the host-denied exec still cost 5");
  assert.equal((t[0] as { outcomes?: boolean }).outcomes, true);
  assert.equal((t[0] as { spend_once?: boolean }).spend_once, true, "a session that run opens lets one payment through per approval");
  assert.match(JSON.stringify(t.find((x) => x.kind === "action")), new RegExp(`"call_ref":"${callRef("toolu_1")}"`));

  const key = join(KEYS, `${ws.split(/[\\/]/).at(-1)}.pem`);
  const pub = (cli(["keygen", "--out", key], ws).stdout.trim().split("\n").at(-1) as string).trim();
  const out = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-pk`);
  assert.equal(cli(["packet", "--key", key, "--out", out], ws).status, 1);
  assert.match(readFileSync(join(out, "RUNTIME_EXECUTION_PACKET.md"), "utf8"), /Of the 5 allowed calls: 1 executed, 1 failed, 1 interrupted, 1 host denied \(Claude Code asked for permission and never ran it\), 1 unknown \(no outcome reached the harness\)/);
  assert.deepEqual(JSON.parse(readFileSync(join(out, "harness-proof.json"), "utf8")).outcomes, close.outcomes);
  assert.match(cli(["verify", join(out, "harness-proof.json"), "--trust", pub], ws).stdout, /VERIFIED/);
  assert.match(cli(["audit"], ws).stdout, /Decisions: 5 allowed \(executed 1, failed 1, interrupted 1, host denied 1, unknown 1\), 1 blocked/);
});

test("record-outcome fails open: it exits 0 and writes nothing on bad input, no session, a held lock, a closed or old-format session", () => {
  const ws = workspace();
  const dir = openSession(ws, {}, undefined, null, true);
  const ro = (input: string, e: NodeJS.ProcessEnv = { ...env, BLOOM_HARNESS_SESSION: dir }) => cli(["record-outcome"], ws, { input, env: e });
  const lines = () => readFileSync(join(dir, "trace.jsonl"), "utf8").trim().split("\n").length;
  cli(["check-action", "--session", dir], ws, { input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: join(ws, "src", "a.ts") }, tool_use_id: "toolu_1" }) });
  const n = lines();
  const post = JSON.stringify({ hook_event_name: "PostToolUse", tool_name: "Read", tool_input: {}, tool_use_id: "toolu_1", tool_response: {} });
  for (const [why, r] of [
    ["no session", ro(post, env)],
    ["not JSON", ro("not json")],
    ["empty", ro("")],
    ["an event it does not record", ro(JSON.stringify({ hook_event_name: "Stop" }))],
    ["no tool_use_id", ro(JSON.stringify({ hook_event_name: "PostToolUse", tool_name: "Read", tool_input: {} }))],
    ["a folder that is no session", cli(["record-outcome", "--session", join(ws, "src")], ws, { input: post })],
  ] as const) assert.deepEqual([r.status, lines()], [0, n], why);
  mkdirSync(join(dir, "trace.lock"));
  const t0 = Date.now();
  assert.deepEqual([ro(post).status, lines()], [0, n], "a held lock");
  assert.ok(Date.now() - t0 < 15_000);
  const old = openSession(workspace());
  const oldWs = join(old, "..", "..");
  cli(["check-action", "--session", old], oldWs, { input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: join(oldWs, "src", "a.ts") }, tool_use_id: "toolu_1" }) });
  const oldLines = readFileSync(join(old, "trace.jsonl"), "utf8").trim().split("\n").length;
  assert.equal(cli(["record-outcome", "--session", old], oldWs, { input: post }).status, 0);
  assert.equal(readFileSync(join(old, "trace.jsonl"), "utf8").trim().split("\n").length, oldLines, "a session without outcomes gets none");
});

test("replay checks outcome records: an allowed call only, once, with a matching event; and only in sessions that record outcomes", () => {
  const base = simulate(policyOf(), [act({ digest: D("1") }), act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: D("2") })], { outcomes: true });
  const withOutcomes = (...os: object[]) => {
    const recs: TraceRecord[] = [...base];
    for (const o of os) recs.push(chain(recs.at(-1) as TraceRecord, { kind: "outcome", at: at(9), duration_ms: null, error_digest: null, ...o } as never) as TraceRecord);
    return replay(recs).problems.join("\n");
  };
  assert.equal(withOutcomes({ for_seq: 1, event: "post", status: "executed" }), "");
  assert.equal(withOutcomes({ for_seq: 1, event: "permission_request", status: "permission_requested" }, { for_seq: 1, event: "post", status: "executed" }), "", "asked, then approved and run");
  assert.match(withOutcomes({ for_seq: 2, event: "post", status: "executed" }), /does not answer an allowed call/, "a blocked call");
  assert.match(withOutcomes({ for_seq: 9, event: "post", status: "executed" }), /does not answer an allowed call/, "no such call");
  assert.match(withOutcomes({ for_seq: 1, event: "post", status: "executed" }, { for_seq: 1, event: "post", status: "executed" }), /already has an outcome/);
  assert.match(withOutcomes({ for_seq: 1, event: "post", status: "executed" }, { for_seq: 1, event: "permission_request", status: "permission_requested" }), /already has an outcome/);
  assert.match(withOutcomes({ for_seq: 1, event: "post", status: "failed" }), /event and status do not match/);
  assert.match(withOutcomes({ for_seq: 1, event: "post_failure", status: "failed", error_digest: "xyz" }), /error_digest/);
  const old = simulate(policyOf(), [act({ digest: D("1") })]);
  assert.match(replay([...old, chain(old.at(-1) as TraceRecord, { kind: "outcome", at: at(9), for_seq: 1, event: "post", status: "executed", duration_ms: null, error_digest: null } as never) as TraceRecord]).problems.join("\n"), /session that does not record outcomes/);
  const closed = simulate(policyOf(), [act({ digest: D("1") })], { outcomes: true, close: "exit" });
  assert.deepEqual((closed.at(-1) as CloseRecord & { outcomes: unknown }).outcomes, { executed: 0, failed: 0, interrupted: 0, host_denied: 0, unknown: 1 });
  const lied = rechain(closed.map((r) => (r.kind === "close" ? ({ ...r, outcomes: { executed: 1, failed: 0, interrupted: 0, host_denied: 0, unknown: 0 } } as TraceRecord) : r)));
  assert.match(replay(lied).problems.join("\n"), /do not follow from the trace/);
  const badRef = rechain(closed.map((r) => (r.kind === "action" ? ({ ...r, call_ref: "toolu_raw" } as TraceRecord) : r)));
  assert.match(replay(badRef).problems.join("\n"), /call_ref/);
});

test("backward compatible: a packet made by main (0.2.0, no outcomes) still verifies, replays and renders the same", () => {
  assert.ok(existsSync(join(FIXTURE, "harness-proof.json")));
  const key = readFileSync(join(FIXTURE, "trusted-key.txt"), "utf8").trim();
  const v = cli(["verify", join(FIXTURE, "harness-proof.json"), "--trust", key], HERE);
  assert.equal(v.status, 0, v.stdout);
  assert.match(v.stdout, /VERIFIED: .*terminal verdict BLOCKED, recomputed from the trace/);
  const proof = JSON.parse(readFileSync(join(FIXTURE, "harness-proof.json"), "utf8")) as Record<string, unknown>;
  assert.deepEqual([(proof.tool as { version: string }).version, "outcomes" in proof], ["0.2.0", false]);
  const t = readFileSync(join(FIXTURE, "trace.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l) as TraceRecord);
  const rp = replay(t);
  assert.deepEqual(rp.problems, []);
  assert.equal("outcomes" in (t[0] as object), false);
  assert.equal(readFileSync(join(FIXTURE, "trace.jsonl"), "utf8").includes("\r"), false, "the fixture keeps its exact bytes (see .gitattributes)");
});
