import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { apply, decide, initState, replay, type ActionRecord, type StartRecord, type TraceRecord } from "../src/runtime/decide.ts";
import { bindLeaseProblems, leaseProblems, type Lease } from "../src/runtime/lease.ts";
import { chain, TRACE } from "../src/runtime/session.ts";
import { act, at, BIN, cli, policyOf, rechain, startOf, workspace, payload } from "./runtime-helpers.ts";
import { COMPANY, D, makeLease, OTHER } from "./lease-helpers.ts";

const AGENT = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "agent.mjs");
const POLICY = policyOf({ servers: { tickets: { capabilities: ["read"] } } });
const mcp = (name: string) => act({ tool: `mcp__tickets__${name}`, subject: `mcp:tickets/${name}`, caps: ["read"], target: `mcp:tickets/${name}`, facts: ["mcp_read"], digest: D(name === "search" ? "5" : "6") });
const leased = (lease: Lease | null, policy = POLICY): StartRecord => {
  const s = startOf(policy);
  return lease ? (chain(null, { ...stripSeal(s), lease }) as StartRecord) : s;
};
const stripSeal = (s: StartRecord) => {
  const { seq: _s, prev: _p, hash: _h, ...body } = s;
  return body;
};
const codes = (d: { findings: { code: string; approved?: string }[] }) => d.findings.filter((f) => f.approved === undefined).map((f) => f.code);

test("H1: a call the policy allows but the lease does not is blocked with the lease's own code, which no approval lifts", () => {
  const lease = makeLease();
  const outside = mcp("delete");
  assert.equal(decide(initState(leased(null)), outside, at(1)).decision, "allow", "the policy alone allows it: the server is declared read");
  const d = decide(initState(leased(lease)), outside, at(1));
  assert.deepEqual([d.decision, codes(d)], ["block", ["OUTSIDE_LEASE"]]);
  assert.deepEqual(decide(initState(leased(lease)), mcp("search"), at(1)), { decision: "allow", findings: [], halt: null, cost: 1 }, "the tool the lease grants");
  assert.deepEqual(decide(initState(leased(lease)), act(), at(1)).decision, "allow", "a host tool stays under the policy alone");
  const withApproval = policyOf({ servers: { tickets: { capabilities: ["read"] } }, approvals: [{ code: "OUTSIDE_LEASE", subject: outside.subject, digest: outside.digest as string, reason: "trying" }] });
  assert.deepEqual(codes(decide(initState(leased(lease, withApproval)), outside, at(1))), ["OUTSIDE_LEASE"], "a policy cannot widen a lease");
});

test("H1: the lease's window, scopes and a $0 spend cap hold call by call", () => {
  const s = (l: Lease) => initState(leased(l));
  assert.deepEqual(codes(decide(s(makeLease(COMPANY, { not_before: "2026-06-01T10:00:05.000Z" })), act(), at(1))), ["LEASE_NOT_YET_VALID"]);
  assert.deepEqual(codes(decide(s(makeLease(COMPANY, { not_after: "2026-06-01T10:00:05.000Z" })), act(), at(5))), ["LEASE_EXPIRED"], "from not_after on, even for a host tool");
  const wide = makeLease(COMPANY, { tools: [{ name: "search", digest: D("3"), scopes: ["tickets:read", "tickets:write"] }] });
  assert.deepEqual(codes(decide(s(wide), mcp("search"), at(1))), ["OUTSIDE_LEASE"], "a granted tool whose scopes the lease does not allow");
  const pay = act({ tool: "mcp__pay__charge", subject: "mcp:pay/charge", caps: ["spend"], target: "mcp:pay/charge", digest: D("7") });
  assert.deepEqual(codes(decide(s(makeLease(COMPANY, { tools: [{ name: "charge", digest: D("3"), scopes: [] }] })), pay, at(1))), ["OUTSIDE_LEASE", "SPEND_UNAPPROVED"], "a $0 cap");
  assert.deepEqual(codes(decide(s(makeLease(COMPANY, { max_spend_usd: 5, tools: [{ name: "charge", digest: D("3"), scopes: [] }] })), pay, at(1))), ["SPEND_UNAPPROVED"], "under a cap, spending is the policy's to approve");
});

test("H1: replay checks the embedded lease and recomputes every lease decision", () => {
  const lease = makeLease();
  const start = leased(lease);
  const st = initState(start);
  const records: TraceRecord[] = [start];
  for (const [i, a] of [mcp("search"), mcp("delete")].entries()) {
    const d = decide(st, a, at(i + 1));
    apply(st, a, d, at(i + 1), i + 1);
    records.push(chain(records.at(-1) as TraceRecord, { kind: "action" as const, at: at(i + 1), action: a, ...d }) as TraceRecord);
  }
  assert.deepEqual(replay(records).problems, []);
  assert.deepEqual((records[2] as ActionRecord).findings, [{ code: "OUTSIDE_LEASE" }], "the record names the lease's code");

  const lied = rechain(records.map((r, i) => (i === 2 ? ({ ...r, decision: "allow", findings: [], cost: 1 } as TraceRecord) : r)));
  assert.match(replay(lied).problems.join("\n"), /record 2: the recorded decision does not follow .* recomputed block \(OUTSIDE_LEASE\)/);
  const widened = rechain(records.map((r, i) => (i === 0 ? ({ ...r, lease: { ...lease, tools: [...lease.tools, { name: "delete", digest: D("4"), scopes: ["tickets:read"] }] } } as TraceRecord) : r)));
  assert.match(replay(widened).problems.join("\n"), /record 0: lease: its content does not match its digest/, "a lease widened after signing");
  const dropped = rechain(records.map((r, i) => (i === 0 ? (stripLease(r as StartRecord) as TraceRecord) : r)));
  assert.match(replay(dropped).problems.join("\n"), /record 2: the recorded decision does not follow/, "removing the lease does not make its block go away");
});
const stripLease = (s: StartRecord) => {
  const { lease: _l, ...rest } = s;
  return rest;
};

test("H1 end to end: run --lease blocks the outside call with OUTSIDE_LEASE, the trace records it, and the packet verifies", () => {
  const ws = workspace(POLICY);
  writeFileSync(join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-lease.json`), JSON.stringify(makeLease()));
  const leaseFile = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-lease.json`);
  const calls = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-calls.json`);
  writeFileSync(calls, JSON.stringify([JSON.parse(payload("mcp__tickets__search", { q: "x" }, ws)), JSON.parse(payload("mcp__tickets__delete", { id: 1 }, ws))]));
  const r = cli(["run", "--lease", leaseFile, "--lease-trust", COMPANY.publicKey, "--", process.execPath, AGENT, BIN, calls], ws);
  assert.equal(r.stdout.split("\n").slice(0, 2).join(","), "0,2", r.stdout + r.stderr);
  assert.match(r.stdout, /BLOCKED[\s\S]*OUTSIDE_LEASE 1/);
  const trace = readFileSync(join(ws, ".bloom-harness", "session", TRACE), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(trace[0].lease.lease_id, "task-42");
  assert.deepEqual(trace.filter((x: ActionRecord) => x.kind === "action").map((x: ActionRecord) => x.findings.map((f) => f.code).join("+") || "allow"), ["allow", "OUTSIDE_LEASE"]);

  const key = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-key.pem`);
  const kg = cli(["keygen", "--out", key], ws);
  const pub = (kg.stdout.trim().split("\n").at(-1) as string).trim();
  const out = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-packet`);
  assert.equal(cli(["packet", "--key", key, "--out", out], ws).status, 1, "BLOCKED packets exit 1");
  const md = readFileSync(join(out, "RUNTIME_EXECUTION_PACKET.md"), "utf8");
  assert.match(md, /Run under the Boundary lease `task-42`/);
  assert.match(md, /\| OUTSIDE_LEASE \| 1 \| allowed by the policy, but outside the Boundary lease .* \| no \|/);
  const v = cli(["verify", join(out, "harness-proof.json"), "--trust", pub], ws);
  assert.deepEqual([v.status, /VERIFIED/.test(v.stdout)], [0, true], v.stdout);
  const proof = JSON.parse(readFileSync(join(out, "harness-proof.json"), "utf8"));
  assert.equal(proof.policy.lease.signer, COMPANY.publicKey);
});

test("H1: run refuses a lease that is tampered, unpinned, signed by another key, expired, or from another lock", () => {
  const ws = workspace(POLICY);
  const write = (l: unknown) => {
    const f = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-l.json`);
    writeFileSync(f, JSON.stringify(l));
    return f;
  };
  const go = (l: unknown, trust: string[] = ["--lease-trust", COMPANY.publicKey]) => cli(["run", "--lease", write(l), ...trust, "--", process.execPath, "-e", "0"], ws);
  const cases: [unknown, string[] | undefined, RegExp][] = [
    [{ ...makeLease(), max_spend_usd: 100 }, undefined, /does not match its digest/],
    [makeLease(), [], /not pinned: pass --lease-trust/],
    [makeLease(OTHER), undefined, /not in --lease-trust/],
    [makeLease(COMPANY, { not_after: "2026-01-02T00:00:00.000Z" }), undefined, /it expired at/],
    [{ schema: "bloom-boundary-proof/1" }, undefined, /not a bloom-boundary-lease\/1 file/],
  ];
  for (const [l, trust, re] of cases) {
    const r = go(l, trust);
    assert.deepEqual([r.status, re.test(r.stderr), existsSync(join(ws, ".bloom-harness"))], [2, true, false], r.stderr);
  }
  assert.match(cli(["run", "--lease-trust", COMPANY.publicKey, "--", process.execPath, "-e", "0"], ws).stderr, /--lease-trust needs --lease/);
  const now = "2026-06-01T00:00:00.000Z";
  assert.deepEqual(bindLeaseProblems(makeLease(), [COMPANY.publicKey], now, D("1")), [], "issued under the bound proof's lock");
  assert.match(bindLeaseProblems(makeLease(), [COMPANY.publicKey], now, D("9")).join(), /not the lock of the bound Boundary proof/);
});

/** Boundary's own lease issuer, when bloom-boundary is checked out beside this repo. */
const BOUNDARY_LEASE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "bloom-boundary", "src", "authority", "lease.ts");

test("H1 conformance: a lease that bloom-boundary itself issued passes Harness's integrity check, and an edit to it fails", { skip: existsSync(BOUNDARY_LEASE) ? false : "bloom-boundary is not checked out beside this repo" }, async () => {
  const b = (await import(pathToFileURL(BOUNDARY_LEASE).href)) as { issueLease: (parent: unknown, req: unknown, signer: unknown) => Lease; parseLeaseRequest: (v: unknown) => unknown };
  const proof = (await import(pathToFileURL(join(dirname(BOUNDARY_LEASE), "..", "posture", "proof.ts")).href)) as { signerFromPem: (pem: string, domain: string) => unknown };
  const { pemOf } = await import("./lease-helpers.ts");
  const signer = proof.signerFromPem(pemOf(), "BLOOM-BOUNDARY-LEASE-v1");
  const lock = { digest: D("1"), intent_hash: D("2"), epoch: 0 };
  const bounds = { tools: [{ name: "search", digest: D("3"), scopes: ["tickets:read"] }, { name: "delete", digest: D("4"), scopes: ["tickets:write"] }], allowed_scopes: ["tickets:read", "tickets:write"], max_spend_usd: 1, not_before: null, not_after: null, epoch: 0, lock };
  const req = b.parseLeaseRequest({ schema: "bloom-boundary-lease-request/1", lease_id: "task-42", tools: ["search"], allowed_scopes: ["tickets:read"], max_spend_usd: 0, not_before: "2026-01-01T00:00:00Z", not_after: "2030-01-01T00:00:00Z", epoch: 0 });
  const lease = b.issueLease({ schema: "bloom-boundary-proof/1", digest: D("1"), bounds }, req, signer);
  assert.deepEqual(leaseProblems(lease), []);
  assert.deepEqual(codes(decide(initState(leased(lease)), mcp("delete"), at(1))), ["OUTSIDE_LEASE"]);
  assert.match(leaseProblems({ ...lease, lease_id: "task-43" }).join(), /does not match its digest/);
});
