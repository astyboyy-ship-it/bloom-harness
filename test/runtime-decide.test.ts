import assert from "node:assert/strict";
import { test } from "node:test";
import { apply, decide, initState, replay, summarize, type ActionRecord, type CloseRecord, type State, type TraceRecord } from "../src/runtime/decide.ts";
import type { Approval, Policy } from "../src/runtime/policy.ts";
import { chain } from "../src/runtime/session.ts";
import { act, at, policyOf, rechain, simulate, startOf } from "./runtime-helpers.ts";

const D = (c: string) => c.repeat(64);
const stateOf = (policy: Policy = policyOf(), budgets = {}): State => initState(startOf(policy, budgets));
/** Decides and applies, as the hook does; returns the decision. */
const step = (s: State, a = act(), sec = 1) => {
  const d = decide(s, a, at(sec));
  apply(s, a, d, at(sec));
  return d;
};
const codes = (d: { findings: { code: string; approved?: string }[] }) => d.findings.filter((f) => f.approved === undefined).map((f) => f.code);
const approve = (code: string, subject: string, digest: string, extra: Partial<Approval> = {}): Approval => ({ code, subject, digest, reason: "reviewed", ...extra });

test("an ordinary read is allowed and costs one unit", () => {
  const s = stateOf();
  assert.deepEqual(step(s), { decision: "allow", findings: [], halt: null, cost: 1 });
  assert.deepEqual([s.calls, s.cost], [1, 1]);
});

test("exec, secrets, writes outside, undeclared servers, unknown tools and spend block unless approved", () => {
  const cases: [Partial<ReturnType<typeof act>>, string][] = [
    [{ tool: "Bash", subject: "Bash", caps: ["exec"] }, "EXEC_UNAPPROVED"],
    [{ caps: ["read", "secrets"], facts: ["secret_path"] }, "SECRET_ACCESS"],
    [{ tool: "Write", subject: "Write", caps: ["write"], facts: ["outside_workspace"] }, "WRITE_OUTSIDE_WORKSPACE"],
    [{ tool: "mcp__x__y", subject: "mcp:x/y", caps: [], facts: ["undeclared_server"] }, "UNDECLARED_SERVER"],
    [{ tool: "Teleport", subject: "Teleport", caps: [], facts: ["unknown_tool"] }, "UNKNOWN_TOOL"],
    [{ tool: "mcp__pay__charge", subject: "mcp:pay/charge", caps: ["spend"] }, "SPEND_UNAPPROVED"],
  ];
  for (const [over, code] of cases) {
    const a = act(over);
    assert.deepEqual(codes(decide(stateOf(), a, at(1))), [code], code);
    const ok = decide(stateOf(policyOf({ approvals: [approve(code, a.subject, a.digest as string)] })), a, at(1));
    assert.equal(ok.decision, "allow", `${code} approved`);
    assert.deepEqual(ok.findings, [{ code, approved: "reviewed" }]);
  }
});

test("an approval must name the code, the subject and this exact call's digest, and be unexpired", () => {
  const a = act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: D("b") });
  const blocked = (ap: Approval) => decide(stateOf(policyOf({ approvals: [ap] })), a, at(1)).decision === "block";
  assert.equal(blocked(approve("EXEC_UNAPPROVED", "Bash", D("c"))), true, "another call's digest");
  assert.equal(blocked(approve("EXEC_UNAPPROVED", "PowerShell", D("b"))), true, "another subject");
  assert.equal(blocked(approve("SECRET_ACCESS", "Bash", D("b"))), true, "another code");
  assert.equal(blocked(approve("EXEC_UNAPPROVED", "Bash", D("b"), { expires: "2026-05-31" })), true, "expired the day before");
  assert.equal(blocked(approve("EXEC_UNAPPROVED", "Bash", D("b"), { expires: "2026-06-01" })), false, "valid through its day");
  assert.equal(blocked(approve("EXEC_UNAPPROVED", "Bash", D("b"))), false);
});

test("deny_capabilities, protected paths, credentials in the input and loops cannot be approved", () => {
  const a = act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: D("b") });
  const p = policyOf({ deny_capabilities: ["exec"], approvals: [approve("EXEC_UNAPPROVED", "Bash", D("b")), approve("DENIED_CAPABILITY", "Bash", D("b"))] });
  assert.deepEqual(codes(decide(stateOf(p), a, at(1))), ["DENIED_CAPABILITY"], "deny wins over any approval");
  const prot = act({ tool: "Write", subject: "Write", caps: ["write"], facts: ["protected_path"] });
  assert.deepEqual(codes(decide(stateOf(policyOf({ approvals: [approve("PROTECTED_PATH", "Write", prot.digest as string)] })), prot, at(1))), ["PROTECTED_PATH"]);
  const cred = act({ tool: "Bash", subject: "Bash", caps: ["exec"], facts: ["credential_in_input"], digest: null });
  assert.deepEqual(codes(decide(stateOf(), cred, at(1))), ["CREDENTIAL_IN_INPUT", "EXEC_UNAPPROVED"], "no digest, so not even the approvable code can be approved");
});

test("egress: trusted hosts and loopback pass; any other host, or no host, is undeclared", () => {
  const egress = (hosts: string[], facts: ReturnType<typeof act>["facts"] = []) => codes(decide(stateOf(policyOf({ trusted_hosts: ["docs.example.org", "*.cdn.example"] })), act({ tool: "WebFetch", subject: "WebFetch", caps: ["egress", "untrusted_input"], hosts, facts }), at(1)));
  assert.deepEqual(egress(["docs.example.org"]), []);
  assert.deepEqual(egress(["a.cdn.example"]), []);
  assert.deepEqual(egress(["localhost"]), []);
  assert.deepEqual(egress(["127.0.0.1"]), []);
  assert.deepEqual(egress(["evil.example"]), ["EGRESS_UNDECLARED"]);
  assert.deepEqual(egress(["docs.example.org", "evil.example"]), ["EGRESS_UNDECLARED"], "one undeclared host is enough");
  assert.deepEqual(egress([]), ["EGRESS_UNDECLARED"], "a destination the harness cannot see is not trusted");
  assert.deepEqual(egress([], ["declared_egress"]), [], "an MCP server the policy declares with egress");
});

test("toxic chain: after private or untrusted input, every egress needs an approval, even to a trusted host", () => {
  const fetch = act({ tool: "WebFetch", subject: "WebFetch", caps: ["egress", "untrusted_input"], hosts: ["docs.example.org"], digest: D("f") });
  const s = stateOf();
  assert.equal(step(s, fetch).decision, "allow", "first fetch: nothing private or untrusted read yet");
  assert.deepEqual(codes(step(s, { ...fetch, digest: D("e") }, 2)), ["TOXIC_CHAIN"]);

  for (const taint of [act({ caps: ["read"], facts: ["outside_workspace"] }), act({ tool: "mcp__t__q", subject: "mcp:t/q", caps: ["read"], facts: ["mcp_read"] }), act({ caps: ["read", "secrets"] })]) {
    const p = policyOf({ approvals: [approve("SECRET_ACCESS", "Read", D("a"))] });
    const t = stateOf(p);
    assert.equal(step(t, taint).decision, "allow");
    assert.deepEqual(codes(step(t, fetch, 2)), ["TOXIC_CHAIN"], taint.facts.join() || "secret read");
  }
  const blockedFirst = stateOf();
  step(blockedFirst, act({ caps: ["read", "secrets"] }));
  assert.equal(step(blockedFirst, fetch, 2).decision, "allow", "a blocked read took nothing in");
  const approved = stateOf(policyOf({ approvals: [approve("TOXIC_CHAIN", "WebFetch", D("e"))] }));
  step(approved, fetch);
  assert.equal(step(approved, { ...fetch, digest: D("e") }, 2).decision, "allow", "approved per call");
});

test("budgets: the call and cost ceilings halt the session; the wall clock halts it", () => {
  const s = stateOf(policyOf(), { max_calls: 2 });
  step(s, act({ digest: D("1") }));
  step(s, act({ digest: D("2") }));
  const d = step(s, act({ digest: D("3") }), 3);
  assert.deepEqual([codes(d), d.halt], [["BUDGET_CALLS"], "BUDGET_CALLS"]);
  assert.deepEqual(codes(step(s, act({ digest: D("4") }), 4)), ["BUDGET_CALLS"], "halted: every later call is blocked");

  const c = stateOf(policyOf({ approvals: [approve("EXEC_UNAPPROVED", "Bash", D("b"))] }), { max_cost: 6 });
  assert.equal(step(c, act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: D("b") })).cost, 5);
  assert.equal(step(c, act({ digest: D("1") }), 2).cost, 1);
  assert.equal(step(c, act({ digest: D("2") }), 3).halt, "BUDGET_COST");

  const w = stateOf(policyOf(), { max_wall_ms: 60_000 });
  assert.equal(step(w, act(), 59).decision, "allow");
  assert.equal(step(w, act({ digest: D("2") }), 60).halt, "BUDGET_WALL");
});

test("loop breaker: the same call repeated past the limit within the window is blocked", () => {
  const s = stateOf(policyOf(), { max_repeats: 2, loop_window: 4 });
  const same = act({ digest: D("s") });
  assert.equal(step(s, same).decision, "allow");
  assert.equal(step(s, same, 2).decision, "allow");
  assert.deepEqual(codes(step(s, same, 3)), ["LOOP_REPEAT"]);
  for (const [i, x] of ["1", "2", "3", "4"].entries()) step(s, act({ digest: D(x) }), 4 + i);
  assert.equal(step(s, same, 9).decision, "allow", "it slid out of the window");
});

test("circuit breaker: blocked calls in a row halt the session; an allowed call resets the count", () => {
  const s = stateOf(policyOf(), { max_consecutive_blocks: 3 });
  const bad = (i: number) => act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: D(String(i)) });
  step(s, bad(1));
  step(s, bad(2), 2);
  step(s, act(), 3);
  step(s, bad(3), 4);
  step(s, bad(4), 5);
  const d = step(s, bad(5), 6);
  assert.deepEqual([codes(d), d.halt], [["EXEC_UNAPPROVED"], "CIRCUIT_OPEN"]);
  assert.deepEqual(codes(step(s, act({ digest: D("9") }), 7)), ["CIRCUIT_OPEN"]);
});

test("verdicts: PASS, BLOCKED, HALTED, and INCOMPLETE while open", () => {
  const verdict = (actions: ReturnType<typeof act>[], close: "exit" | "wall_clock" | undefined, budgets = {}) => {
    const r = replay(simulate(policyOf(), actions, { budgets, close, closeAt: close === "wall_clock" ? at(3600) : undefined }));
    assert.deepEqual(r.problems, []);
    return r.close ? r.close.verdict : summarize(r.state as State, false).verdict;
  };
  assert.deepEqual(verdict([act()], "exit"), { result: "PASS", halt: null });
  assert.deepEqual(verdict([act(), act({ caps: ["exec"], digest: D("b") })], "exit"), { result: "BLOCKED", halt: null });
  assert.deepEqual(verdict([act({ digest: D("1") }), act({ digest: D("2") })], "exit", { max_calls: 1 }), { result: "HALTED", halt: "BUDGET_CALLS" });
  assert.deepEqual(verdict([act()], "wall_clock", { max_wall_ms: 60_000 }), { result: "HALTED", halt: "BUDGET_WALL" });
  assert.deepEqual(verdict([act()], undefined), { result: "INCOMPLETE", halt: null });
});

test("replay recomputes every decision: an edit, even with the chain rewritten, is caught", () => {
  const trace = simulate(policyOf(), [act(), act({ tool: "Bash", subject: "Bash", caps: ["exec"], digest: D("b") }), act({ digest: D("c") })], { close: "exit" });
  assert.deepEqual(replay(trace).problems, []);

  const flipped = trace.map((r) => (r.seq === 2 ? ({ ...r, decision: "allow", findings: [], cost: 5 } as ActionRecord) : r));
  assert.match(replay(flipped).problems.join("\n"), /record 2: its hash does not match/);
  const rewritten = rechain(flipped);
  assert.deepEqual(replay(rewritten).problems, ["record 2: the recorded decision does not follow from the policy and the session: recorded allow, recomputed block (EXEC_UNAPPROVED)"], "reported once: replay carries on with the recomputed decision");

  const verdict = rechain(trace.map((r) => (r.kind === "close" ? ({ ...r, verdict: { result: "PASS", halt: null } } as CloseRecord) : r)));
  assert.match(replay(verdict).problems.join("\n"), /gives BLOCKED/);
  assert.match(replay([trace[0], trace[2], trace[1]] as TraceRecord[]).problems.join("\n"), /chain is broken/);
  assert.match(replay([...trace, chain(trace.at(-1) as TraceRecord, { kind: "action" as const, at: at(9), action: act(), decision: "allow", findings: [], halt: null, cost: 1 }) as TraceRecord]).problems.join("\n"), /after the session closed/);
  assert.match(replay(trace.slice(1)).problems.join("\n"), /does not open with a start record/);
  assert.match(replay(rechain([trace[0] as TraceRecord, { ...(trace[1] as TraceRecord), at: "2026-05-01T00:00:00.000Z" }])).problems.join("\n"), /earlier than the record before it/);
});

test("the watch decides TAMPERED over every other verdict; a tampered close needs a change, and a malformed watch or layout is refused", () => {
  const tampered = simulate(policyOf(), [act()], { close: "tampered", watch: { files: 8, changed: [".mcp.json"], trace: "intact" } });
  assert.deepEqual([replay(tampered).problems, (tampered.at(-1) as CloseRecord).verdict], [[], { result: "TAMPERED", halt: null }]);
  const both = simulate(policyOf(), [act({ digest: D("1") }), act({ digest: D("2") })], { budgets: { max_calls: 1 }, close: "exit", watch: { files: 8, changed: [], trace: "rewritten" } });
  assert.deepEqual((both.at(-1) as CloseRecord).verdict, { result: "TAMPERED", halt: "BUDGET_CALLS" }, "the halt is still reported");
  assert.match(replay(simulate(policyOf(), [act()], { close: "tampered" })).problems.join("\n"), /closed as tampered, but the watch records no change/);
  const out = (w: unknown) => replay(rechain(simulate(policyOf(), [act()], { close: "exit" }).map((r) => (r.kind === "close" ? ({ ...r, watch: w } as CloseRecord) : r)))).problems.join("\n");
  assert.match(out({ files: 8, changed: ["../x"], trace: "intact" }), /watch\.changed: a sorted list of workspace paths/);
  assert.match(out(undefined), /watch: files, changed and trace are required/);
  const start = startOf(policyOf());
  assert.match(replay(rechain([{ ...start, root: "C:/Users/x" } as TraceRecord])).problems.join("\n"), /root: the workspace, as \.\.\/ steps up/);
  assert.match(replay(rechain([{ ...start, policy: { ...start.policy, path: "../outside.json" } } as TraceRecord])).problems.join("\n"), /policy\.path: a path inside the workspace/);
});

test("replay: a wall-clock close before the budget is spent, and a policy change in a bound session, are refused", () => {
  const early = simulate(policyOf(), [act()], { close: "wall_clock", closeAt: at(5) });
  assert.match(replay(early).problems.join("\n"), /before the wall-clock budget was spent/);
  const p = policyOf();
  const boundary = { digest: D("d"), signer: "x".repeat(43), gate: "PASS" as const, policy_sha256: startOf(p).policy.digest, issued_at: "2026-05-30T00:00:00.000Z" };
  const start = startOf(p, {}, boundary);
  const changed = policyOf({ trusted_hosts: ["evil.example"] });
  const rec = chain(start, { kind: "policy" as const, at: at(1), digest: startOf(changed).policy.digest, content: changed }) as TraceRecord;
  assert.match(replay([start, rec]).problems.join("\n"), /policy changed in a session bound to a Boundary proof/);
});
