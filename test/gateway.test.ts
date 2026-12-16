import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkAction, recordOutcome } from "../src/runtime/commands.ts";
import type { ActionRecord, OutcomeRecord, StartRecord, TraceRecord } from "../src/runtime/decide.ts";
import { BLOCKED_ERROR, Gateway } from "../src/runtime/gateway.ts";
import { chain, lineOf, TRACE } from "../src/runtime/session.ts";
import type { Lease } from "../src/runtime/lease.ts";
import { COMPANY, D, makeLease } from "./lease-helpers.ts";
import { BIN, cli, env, policyOf, startOf, workspace } from "./runtime-helpers.ts";

/**
 * H5, MCP gateway mode. Built and tested against an in-process fake MCP server and a fixture server over real stdio
 * pipes (test/fixtures/mcp-server.mjs), not against a live MCP client.
 */
const SERVER = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "mcp-server.mjs");
const POLICY = policyOf({ servers: { tickets: { capabilities: ["read"] } } });

/** A session folder as `run --lease` writes it (outcomes on), without starting an agent. */
function leasedSession(lease: boolean | Lease = true) {
  const ws = workspace(POLICY);
  const dir = join(ws, ".bloom-harness", "session");
  mkdirSync(dir, { recursive: true });
  const { seq: _s, prev: _p, hash: _h, ...body } = startOf(POLICY, {}, null, new Date(Date.now() - 1_000).toISOString(), true);
  writeFileSync(join(dir, TRACE), lineOf(chain(null, { ...body, ...(lease ? { lease: lease === true ? makeLease() : lease } : {}) }) as StartRecord));
  return { ws, dir };
}
const traceOf = (dir: string) => readFileSync(join(dir, TRACE), "utf8").trim().split("\n").map((l) => JSON.parse(l) as TraceRecord);

/** An in-process fake MCP server: answers synchronously, and remembers every tools/call that reached it. */
function fakeServer(reply: (line: string) => void) {
  const ran: string[] = [];
  return {
    ran,
    receive(line: string) {
      const m = JSON.parse(line);
      if (m.method === "initialize") reply(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} } } }));
      else if (m.method === "tools/call") {
        ran.push(m.params.name);
        if (m.id !== undefined) reply(JSON.stringify(m.params.name === "boom" ? { jsonrpc: "2.0", id: m.id, error: { code: -32000, message: "it broke" } } : { jsonrpc: "2.0", id: m.id, result: { content: [], isError: m.params.name === "fail" } }));
      } else if (m.id !== undefined) reply(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: {} }));
    },
  };
}

function gatewayFor(session: { ws: string; dir: string } | null, ws: string) {
  const toClient: unknown[] = [];
  let g: Gateway;
  const server = fakeServer((l) => g.fromServer(l));
  g = new Gateway({ server: "tickets", session: session?.dir ?? null, cwd: ws, env, hooks: { check: checkAction, outcome: recordOutcome }, toServer: (l) => server.receive(l), toClient: (l) => toClient.push(JSON.parse(l)) });
  const call = (id: unknown, name: string, args: unknown = { q: "x" }) => g.fromClient(JSON.stringify({ jsonrpc: "2.0", ...(id === undefined ? {} : { id }), method: "tools/call", params: { name, arguments: args } }));
  return { g, server, toClient, call };
}

test("H5: a call allowed by policy and lease is forwarded; one outside the lease gets a JSON-RPC error and never reaches the server", () => {
  const s = leasedSession();
  const { g, server, toClient, call } = gatewayFor(s, s.ws);
  g.fromClient(JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize", params: {} }));
  call(1, "search");
  call(2, "delete");
  assert.deepEqual(server.ran, ["search"], "the blocked call never reached the server");
  assert.deepEqual(toClient[0], { jsonrpc: "2.0", id: 0, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} } } }, "everything else passes through");
  assert.deepEqual((toClient[1] as { id: number }).id, 1);
  const err = toClient[2] as { id: number; error: { code: number; message: string; data: { codes: string[]; harness_decision: string } } };
  assert.equal(err.id, 2);
  assert.equal(err.error.code, BLOCKED_ERROR);
  assert.deepEqual(err.error.data.codes, ["OUTSIDE_LEASE"]);
  assert.match(err.error.message, /bloom-harness blocked mcp__tickets__delete .*OUTSIDE_LEASE/);

  const t = traceOf(s.dir);
  const actions = t.filter((r): r is ActionRecord => r.kind === "action");
  assert.deepEqual(actions.map((a) => [a.action.subject, a.decision]), [["mcp:tickets/search", "allow"], ["mcp:tickets/delete", "block"]], "the same receipts the hook writes");
  const outcomes = t.filter((r): r is OutcomeRecord => r.kind === "outcome");
  assert.deepEqual(outcomes.map((o) => [o.for_seq, o.status]), [[actions[0]?.seq, "executed"]], "the server's answer is the allowed call's outcome");
});

test("H5: the policy decides through the gateway exactly as through the hook: an undeclared server and a host-side error are blocked", () => {
  const s = leasedSession(false);
  const toClient: { error?: { data: { codes: string[] } } }[] = [];
  let g: Gateway;
  const server = fakeServer((l) => g.fromServer(l));
  g = new Gateway({ server: "billing", session: s.dir, cwd: s.ws, env, hooks: { check: checkAction, outcome: recordOutcome }, toServer: (l) => server.receive(l), toClient: (l) => toClient.push(JSON.parse(l)) });
  g.fromClient(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "charge", arguments: { amount: 5 } } }));
  assert.deepEqual([server.ran, toClient[0]?.error?.data.codes], [[], ["UNDECLARED_SERVER"]]);
  g.fromClient(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "charge", arguments: "not an object" } }));
  assert.deepEqual(toClient[1]?.error?.data.codes, ["INPUT_ERROR"], "arguments that are not an object cannot be decided");
});

test("H5 fail closed: no session blocks every call; non-JSON, batches with a call and blocked notifications are never forwarded", () => {
  const ws = workspace(POLICY);
  const none = gatewayFor(null, ws);
  none.call(1, "search");
  assert.deepEqual(none.server.ran, []);
  assert.match((none.toClient[0] as { error: { message: string } }).error.message, /no harness session/);

  const s = leasedSession(makeLease(COMPANY, { tools: ["search", "fail", "boom"].map((name) => ({ name, digest: D("3"), scopes: ["tickets:read"] })) }));
  const { g, server, toClient, call } = gatewayFor(s, s.ws);
  g.fromClient('{"jsonrpc":"2.0","id":5,"method":"tools/call", oops');
  g.fromClient(JSON.stringify([{ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "search" } }, { jsonrpc: "2.0", id: 7, method: "ping" }]));
  call(undefined, "delete");
  call(8, "fail");
  call(9, "boom");
  assert.deepEqual(server.ran, ["fail", "boom"], "only well-formed single calls inside the lease reach the server");
  assert.deepEqual(toClient.slice(0, 3).map((m) => (m as { id: unknown; error: { code: number } }).error.code), [-32700, -32600, -32600]);
  const outcomes = traceOf(s.dir).filter((r): r is OutcomeRecord => r.kind === "outcome");
  assert.deepEqual(outcomes.map((o) => o.status), ["failed", "failed"], "an isError result and a JSON-RPC error are failures");
  assert.equal(g.pending, 0);
});

test("H5 over stdio: bloom-harness gateway sits between a client and a real server process, and the packet verifies", () => {
  const s = leasedSession();
  const lines = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "search", arguments: { q: "renewal" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "delete", arguments: { id: 1 } } },
  ];
  const r = spawnSync(process.execPath, [BIN, "gateway", "--server", "tickets", "--session", s.dir, "--", process.execPath, SERVER], { cwd: s.ws, env, encoding: "utf8", input: lines.map((l) => JSON.stringify(l)).join("\n") + "\n" });
  assert.equal(r.status, 0, r.stderr);
  const out = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(out.length, 4, "one answer per request");
  assert.deepEqual(Object.fromEntries(out.map((m) => [m.id, m.error ? m.error.data.codes : "ok"])), { 1: "ok", 2: "ok", 3: "ok", 4: ["OUTSIDE_LEASE"] });
  assert.match(r.stderr, /ran search/);
  assert.doesNotMatch(r.stderr, /ran delete/, "the server process never saw the blocked call");

  const key = join(s.ws, "..", `${s.ws.split(/[\\/]/).at(-1)}-k.pem`);
  const pub = (cli(["keygen", "--out", key], s.ws).stdout.trim().split("\n").at(-1) as string).trim();
  const pkt = join(s.ws, "..", `${s.ws.split(/[\\/]/).at(-1)}-packet`);
  cli(["packet", "--key", key, "--session", s.dir, "--out", pkt], s.ws);
  const v = cli(["verify", join(pkt, "harness-proof.json"), "--trust", pub], s.ws);
  assert.deepEqual([v.status, /VERIFIED/.test(v.stdout)], [0, true], v.stdout);
  assert.match(readFileSync(join(pkt, "RUNTIME_EXECUTION_PACKET.md"), "utf8"), /1 executed/);
});
