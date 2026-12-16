import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { RunHalted } from "../src/harness.ts";
import { companyNoticeProblems, companySource, noticeProblems, revokeCompany, type CompanyNotice } from "../src/revocation.ts";
import { apply, decide, initState, replay, type StartRecord, type TraceRecord } from "../src/runtime/decide.ts";
import { chain, lineOf, TRACE } from "../src/runtime/session.ts";
import { verifyRun } from "../src/verify.ts";
import { harnessFor, K, mandate, ok } from "./helpers.ts";
import { COMPANY, makeLease, OTHER } from "./lease-helpers.ts";
import { act, at, cli, payload, policyOf, startOf, workspace } from "./runtime-helpers.ts";

/**
 * H4, the company-wide circuit breaker: one notice signed by a company key stops every agent (mandates whose principal
 * is that key) and every session (run under a lease that key signed). Synthetic keys and fixtures only.
 */
const NOTICE = revokeCompany(COMPANY, new Date("2026-03-01T10:00:00.000Z"), "key compromise drill");
/** For the kernel tests, whose clock starts at 09:01 (test/helpers.ts): revoked before any of their calls. */
const KNOTICE = revokeCompany(COMPANY, new Date("2026-03-01T09:00:30.000Z"), "key compromise drill");
const POLICY = policyOf({ servers: { tickets: { capabilities: ["read"] } } });

test("H4: a company notice verifies under its own key only, and an edit to it fails", () => {
  assert.deepEqual(companyNoticeProblems(NOTICE), []);
  assert.match(companyNoticeProblems({ ...NOTICE, revoked_at: "2027-01-01T00:00:00.000Z" }).join(), /notice_hash does not match/);
  const forged = { ...revokeCompany(OTHER, new Date(NOTICE.revoked_at), "x"), company: COMPANY.publicKey };
  assert.ok(companyNoticeProblems(forged).length > 0, "another key cannot revoke in the company's name");
});

test("H4 kernel: one notice halts every agent whose mandate the company key signed, and verifyRun takes it as evidence", async () => {
  // Issued after each agent's first call (09:01:00, outcome 09:01:01) and before its second (09:01:02).
  const LIVE = revokeCompany(COMPANY, new Date("2026-03-01T09:01:01.500Z"), "stop every agent");
  const registry: unknown[] = [];
  const agents = ["agent-a", "agent-b"].map((id) => {
    const m = mandate({ mandate_id: id }, COMPANY);
    return { m, ...harnessFor(m, { principal: COMPANY.publicKey, revocations: companySource(m, () => registry) }) };
  });
  const bystander = mandate({ mandate_id: "other-co" });
  const other = harnessFor(bystander, { revocations: companySource(bystander, () => registry) });
  for (const a of agents) assert.equal((await a.h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok())).ok, true);

  registry.push({ garbage: true }, LIVE); // the registry is shared; only the company key's notice counts
  for (const a of agents) {
    await assert.rejects(a.h.call({ action_id: "r2", tool: "notes.read", args: { id: "n2" } }, ok()), (e: unknown) => e instanceof RunHalted && e.reason === "REVOKED");
    const v = verifyRun({ mandate: a.m, receipts: a.h.receipts, trust: { principal: COMPANY.publicKey, harness: K.harness.publicKey }, revocation: LIVE });
    assert.deepEqual([v.valid, v.facts.halted], [true, "REVOKED"], v.failures.join("\n"));
  }
  assert.equal((await other.h.call({ action_id: "r2", tool: "notes.read", args: { id: "n2" } }, ok())).ok, true, "another principal's agent runs on");
  assert.match(noticeProblems(LIVE, bystander).join(), /another company key/);

  const unreadable = mandate({ mandate_id: "agent-c" }, COMPANY);
  const c = harnessFor(unreadable, { principal: COMPANY.publicKey, revocations: companySource(unreadable, () => { throw new Error("registry down"); }) });
  assert.equal((await c.h.call({ action_id: "r1", tool: "notes.read", args: { id: "n1" } }, ok())).authorization.reason_code, "REVOCATION_UNKNOWN", "a registry that cannot be read refuses the call");
});

test("H4 kernel: a harness that kept permitting after the company revoked is caught offline with the same notice", async () => {
  const m = mandate({ mandate_id: "laggard" }, COMPANY);
  const { h } = harnessFor(m, { principal: COMPANY.publicKey }); // its registry never heard of the notice
  for (const id of ["a", "b", "c"]) await h.call({ action_id: id, tool: "notes.read", args: { id } }, ok());
  const v = verifyRun({ mandate: m, receipts: h.receipts, trust: { principal: COMPANY.publicKey }, revocation: KNOTICE });
  assert.equal(v.valid, false);
  assert.match(v.failures.join("\n"), /after the principal revoked the mandate/);
});

/** A leased session's start record with the breaker file, as `run --lease ... --breaker revoked.jsonl` writes it. */
const startWith = (when: string): StartRecord => {
  const { seq: _s, prev: _p, hash: _h, ...body } = startOf(POLICY, {}, null, when, true);
  return chain(null, { ...body, lease: makeLease(), breaker: "revoked.jsonl" }) as StartRecord;
};

test("H4 runtime: a recorded company notice halts the leased session with LEASE_REVOKED, and replay recomputes it", () => {
  const start = startWith("2026-03-01T09:59:00.000Z");
  const st = initState(start);
  const records: TraceRecord[] = [start];
  const step = (sec: number) => {
    const t = new Date(Date.parse(start.at) + sec * 1000).toISOString();
    const d = decide(st, act(), t);
    apply(st, act(), d, t, records.length);
    records.push(chain(records.at(-1) as TraceRecord, { kind: "action" as const, at: t, action: act(), ...d }) as TraceRecord);
    return d;
  };
  assert.equal(step(1).decision, "allow");
  records.push(chain(records.at(-1) as TraceRecord, { kind: "revocation" as const, at: records.at(-1)?.at as string, notice: NOTICE }) as TraceRecord);
  const s2 = replay(records).state;
  assert.equal(s2?.revoked_at, NOTICE.revoked_at);
  Object.assign(st, { revoked_at: NOTICE.revoked_at, notices: [NOTICE.notice_hash] });
  assert.equal(step(30).decision, "allow", "before revoked_at the session runs on");
  assert.deepEqual(step(61), { decision: "block", findings: [{ code: "LEASE_REVOKED" }], halt: "LEASE_REVOKED", cost: 0 }, "from revoked_at on");
  assert.equal(step(62).halt, "LEASE_REVOKED", "and every call after");
  assert.deepEqual(replay(records).problems, []);
  const otherKey = [...records.slice(0, 2), chain(records[1] as TraceRecord, { kind: "revocation" as const, at: records[1]?.at as string, notice: revokeCompany(OTHER, new Date(NOTICE.revoked_at), "x") }) as TraceRecord];
  assert.match(replay(otherKey).problems.join(), /signed by another key than the lease's/);
  const { seq: _s, prev: _p, hash: _h, ...noLease } = startOf(POLICY);
  assert.match(replay([chain(null, noLease) as TraceRecord, chain(chain(null, noLease) as TraceRecord, { kind: "revocation" as const, at: at(1), notice: NOTICE }) as TraceRecord]).problems.join(), /runs under no lease/);
});

test("H4 end to end: the next call after the company drops its notice into the breaker file is blocked LEASE_REVOKED, and the packet verifies", () => {
  const ws = workspace(POLICY);
  writeFileSync(join(ws, "revoked.jsonl"), "");
  const dir = join(ws, ".bloom-harness", "session");
  mkdirSync(dir, { recursive: true });
  const start = startWith(new Date(Date.now() - 1_000).toISOString());
  writeFileSync(join(dir, TRACE), lineOf(start));
  const check = (p: string) => cli(["check-action", "--session", dir], ws, { input: p });
  const read = payload("Read", { file_path: join(ws, "src", "a.ts") }, ws);
  assert.equal(check(read).status, 0, "nothing revoked yet");
  assert.equal(check(payload("Edit", { file_path: join(ws, "revoked.jsonl"), old_string: "", new_string: "x" }, ws)).status, 2, "the agent cannot edit the breaker file");

  const now = revokeCompany(COMPANY, new Date(Date.now() - 500), "stop every agent");
  writeFileSync(join(ws, "revoked.jsonl"), `${JSON.stringify(revokeCompany(OTHER, new Date(), "not ours"))}\n${JSON.stringify(now)}\n`);
  const r = check(read);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /LEASE_REVOKED \(the company key that signed the lease revoked it\)/);
  assert.match(r.stderr, /The session is halted \(LEASE_REVOKED/);
  const trace = readFileSync(join(dir, TRACE), "utf8").trim().split("\n").map((l) => JSON.parse(l) as TraceRecord);
  assert.deepEqual(trace.map((x) => x.kind), ["start", "action", "action", "revocation", "action"], "only the lease key's notice is recorded");
  assert.equal((trace[3] as { notice: CompanyNotice }).notice.notice_hash, now.notice_hash);

  writeFileSync(join(ws, "revoked.jsonl"), "not json\n");
  assert.match(check(read).stderr, /LEASE_REVOKED/, "once recorded, emptying or breaking the file changes nothing");

  const key = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-k.pem`);
  const pub = (cli(["keygen", "--out", key], ws).stdout.trim().split("\n").at(-1) as string).trim();
  const out = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-packet`);
  const pk = cli(["packet", "--key", key, "--session", dir, "--out", out], ws);
  assert.match(pk.stdout + pk.stderr, /INCOMPLETE|HALTED/, pk.stderr);
  const v = cli(["verify", join(out, "harness-proof.json"), "--trust", pub], ws);
  assert.deepEqual([v.status, /VERIFIED/.test(v.stdout)], [0, true], v.stdout);
});

test("H4: an unreadable breaker file blocks every call (BREAKER_ERROR), and run refuses --breaker without a lease or outside the workspace", () => {
  const ws = workspace(POLICY);
  const dir = join(ws, ".bloom-harness", "session");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, TRACE), lineOf(startWith(new Date(Date.now() - 1_000).toISOString())));
  const r = cli(["check-action", "--session", dir], ws, { input: payload("Read", { file_path: join(ws, "src", "a.ts") }, ws) });
  assert.deepEqual([r.status, /revoked\.jsonl cannot be read/.test(r.stderr)], [2, true], r.stderr);
  assert.match(readFileSync(join(dir, TRACE), "utf8"), /BREAKER_ERROR/);

  const ws2 = workspace(POLICY);
  writeFileSync(join(ws2, "revoked.jsonl"), "");
  assert.match(cli(["run", "--breaker", "revoked.jsonl", "--", process.execPath, "-e", "0"], ws2).stderr, /--breaker needs --lease/);
  const lf = join(ws2, "..", `${ws2.split(/[\\/]/).at(-1)}-lease.json`);
  writeFileSync(lf, JSON.stringify(makeLease()));
  assert.match(cli(["run", "--lease", lf, "--lease-trust", COMPANY.publicKey, "--breaker", lf, "--", process.execPath, "-e", "0"], ws2).stderr, /--breaker must be a file inside the workspace/);
  const ok = cli(["run", "--lease", lf, "--lease-trust", COMPANY.publicKey, "--breaker", "revoked.jsonl", "--", process.execPath, "-e", "0"], ws2);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(readFileSync(join(ws2, ".bloom-harness", "session", TRACE), "utf8").split("\n")[0] as string).breaker, "revoked.jsonl");
});
