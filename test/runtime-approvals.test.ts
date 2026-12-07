import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { approvalsFor, entryLine } from "../src/runtime/approvals.ts";
import { act, cli, openSession, payload, policyOf, workspace } from "./runtime-helpers.ts";

const D = (c: string) => c.repeat(64);
const check = (ws: string, dir: string, p: string) => cli(["check-action", "--session", dir], ws, { input: p });
const withApprovals = (ws: string, lines: string[]) => writeFileSync(join(ws, "bloom.policy.json"), JSON.stringify(policyOf({ approvals: lines.map((l) => ({ ...JSON.parse(l.trim()), reason: "approved in a test" })) })));
const entriesIn = (text: string): string[] => text.split("\n").filter((l) => /^\s*(?:approve: )?\{"code": /.test(l)).map((l) => l.replace(/^\s*(?:approve: )?/, ""));

test("approvalsFor: one entry per open approvable code; none, with the reason, when a code is hard or the digest is withheld", () => {
  const exec = act({ tool: "Bash", subject: "Bash", caps: ["egress", "exec"], hosts: ["evil.example"], digest: D("b") });
  const two = approvalsFor(exec, { decision: "block", findings: [{ code: "EXEC_UNAPPROVED" }, { code: "EGRESS_UNDECLARED" }], halt: null, cost: 0 });
  assert.deepEqual(two, { entries: [{ code: "EXEC_UNAPPROVED", subject: "Bash", digest: D("b") }, { code: "EGRESS_UNDECLARED", subject: "Bash", digest: D("b") }], cannot: null });
  const half = approvalsFor(exec, { decision: "block", findings: [{ code: "EXEC_UNAPPROVED", approved: "ok" }, { code: "EGRESS_UNDECLARED" }], halt: null, cost: 0 });
  assert.deepEqual(half.entries.map((e) => e.code), ["EGRESS_UNDECLARED"], "an approved finding needs no new entry");
  const hard = approvalsFor(exec, { decision: "block", findings: [{ code: "PROTECTED_PATH" }, { code: "EXEC_UNAPPROVED" }], halt: null, cost: 0 });
  assert.deepEqual([hard.entries, hard.cannot], [[], "PROTECTED_PATH"]);
  const cred = approvalsFor({ ...exec, digest: null }, { decision: "block", findings: [{ code: "EXEC_UNAPPROVED" }], halt: null, cost: 0 });
  assert.match(cred.cannot as string, /carried a credential/);
  assert.deepEqual(approvalsFor(exec, { decision: "allow", findings: [], halt: null, cost: 5 }), { entries: [], cannot: null });
  assert.equal(entryLine({ code: "EXEC_UNAPPROVED", subject: "Bash", digest: D("b") }), `{"code": "EXEC_UNAPPROVED", "subject": "Bash", "digest": "${D("b")}", "reason": "<why>"}`);
  assert.equal(JSON.parse(entryLine({ code: "X", subject: 'mcp:a"b/c', digest: D("c") })).subject, 'mcp:a"b/c', "every value is JSON-escaped");
});

test("audit prints the approval line for each approvable block; pasted verbatim it lets exactly that call through, and a variant stays blocked", () => {
  const ws = workspace();
  const dir = openSession(ws);
  const tests = payload("Bash", { command: "npm test", description: "run the tests" }, ws);
  const hook = check(ws, dir, tests);
  check(ws, dir, payload("Write", { file_path: join(ws, "bloom.policy.json"), content: "{}" }, ws));
  const a = cli(["audit", "--session", dir], ws);
  const fromAudit = entriesIn(a.stdout);
  assert.equal(fromAudit.length, 1, a.stdout);
  assert.deepEqual(fromAudit, entriesIn(hook.stderr), "the hook message and audit print the same entry");
  assert.match(a.stdout, /#1 Bash npm: EXEC_UNAPPROVED\n\s+approve: \{"code": "EXEC_UNAPPROVED", "subject": "Bash", "digest": "[0-9a-f]{64}", "reason": "<why>"\}/);
  assert.match(a.stdout, /#2 Write bloom\.policy\.json: PROTECTED_PATH\n\s+cannot be approved: PROTECTED_PATH\n/);
  withApprovals(ws, fromAudit);
  assert.equal(check(ws, dir, tests).status, 0, "the same call, approved");
  assert.equal(check(ws, dir, payload("Bash", { command: "npm test -- --watch" }, ws)).status, 2, "a variant command: another digest");
  assert.equal(check(ws, dir, payload("PowerShell", { command: "npm test" }, ws)).status, 2, "the same text in another shell: another digest");
});

test("audit --json lists approvals and the blocks that cannot be approved; nothing in it is a machine path", () => {
  const ws = workspace();
  const dir = openSession(ws);
  check(ws, dir, payload("Bash", { command: "npm test" }, ws));
  check(ws, dir, payload("Read", { file_path: join(ws, ".env") }, ws));
  check(ws, dir, payload("Bash", { command: `echo ${["ghp", "_", "Q".repeat(36)].join("")}` }, ws));
  const j = JSON.parse(cli(["audit", "--session", dir, "--json"], ws).stdout) as { approvals: Record<string, unknown>[]; not_approvable: Record<string, unknown>[] };
  assert.deepEqual(
    j.approvals.map((x) => [x.seq, x.tool, x.target, x.code, x.subject]),
    [
      [1, "Bash", "npm", "EXEC_UNAPPROVED", "Bash"],
      [2, "Read", ".env", "SECRET_ACCESS", "Read"],
    ],
  );
  assert.ok(j.approvals.every((x) => /^[0-9a-f]{64}$/.test(x.digest as string)));
  assert.deepEqual(j.not_approvable.map((x) => [x.seq, x.codes]), [[3, ["CREDENTIAL_IN_INPUT", "EXEC_UNAPPROVED"]]]);
  assert.ok(!JSON.stringify(j).includes(ws) && !JSON.stringify(j).includes(ws.replaceAll("\\", "/")));
});

test("bloom-harness approval previews the hook: PowerShell npm test is 412addbe..., and its entry approves exactly that call", () => {
  const ws = workspace();
  const pre = cli(["approval", "--tool", "PowerShell", "--command", "npm test"], ws);
  assert.equal(pre.status, 0, pre.stderr);
  assert.match(pre.stdout, /digest 412addbe3aaf4f3dbcca28f25e9cb33d5320a3558bd578fb9821992c27118ad2/);
  assert.match(pre.stdout, /would be blocked: EXEC_UNAPPROVED/);
  const lines = entriesIn(pre.stdout);
  assert.deepEqual(lines, ['{"code": "EXEC_UNAPPROVED", "subject": "PowerShell", "digest": "412addbe3aaf4f3dbcca28f25e9cb33d5320a3558bd578fb9821992c27118ad2", "reason": "<why>"}']);
  assert.match(cli(["approval", "--tool", "Bash", "--command", "npm test"], ws).stdout, /digest 51ef6c0ba2d5c672dfdc8dc51dfc900a6b77fd5c247dd9eeb88948886d67383b/, "the same text under Bash");
  withApprovals(ws, lines);
  const dir = openSession(ws);
  assert.equal(check(ws, dir, payload("PowerShell", { command: "npm test", description: "any description" }, ws)).status, 0);
  assert.equal(check(ws, dir, payload("PowerShell", { command: "npm test", timeout: 60000 }, ws)).status, 2, "an extra field is another call");
  assert.match(cli(["approval", "--tool", "PowerShell", "--command", "npm test"], ws).stdout, /would be allowed \(EXEC_UNAPPROVED approved: approved in a test\)/);
});

test("an option value may start with --: one generated key in about 4,096 does, and --trust, --boundary-trust and --principal take it", async () => {
  const { signerFromSeed } = await import("../src/keys.ts");
  const dash = signerFromSeed("2677bbdb40a220c7be4187229691ae9d470bf8ab9c79fbc6a98c90bf9e9e5923").publicKey;
  assert.equal(dash, "--uSalG6VVQ7o8-o_M3Dhvpics2vQGWLJ6GLJL8vtoc");
  const ws = workspace();
  const fixture = join(import.meta.dirname, "fixtures", "packet-0.2.0", "harness-proof.json");
  const v = cli(["verify", fixture, "--trust", dash], ws);
  assert.deepEqual([v.status, /signed by a key that is not in --trust/.test(v.stdout)], [1, true], v.stderr);
  assert.match(cli(["run", "--boundary-trust", dash, "--", process.execPath, "-e", ""], ws).stderr, /--boundary-trust needs --boundary-proof/);
  assert.doesNotMatch(cli(["verify", "--mandate", "m.json", "--receipts", "r.jsonl", "--principal", dash], ws).stderr, /needs a value/, "the mandate kernel's parser too");
  assert.match(cli(["verify", fixture, "--trust", "--json"], ws).stderr, /--trust needs a value/, "an option name is still not a value");
  assert.match(cli(["verify", "--mandate", "m.json", "--receipts", "r.jsonl", "--principal", "--json"], ws).stderr, /--principal needs a value/);
});

test("bloom-harness approval agrees with the hook for any tool input, and says what cannot be approved", () => {
  const ws = workspace();
  const dir = openSession(ws);
  const input = { file_path: join(ws, "notes.md"), content: "hello" };
  const j = JSON.parse(cli(["approval", "--tool", "Write", "--input", JSON.stringify(input), "--json"], ws).stdout) as { digest: string; would: string; codes: string[]; approvals: unknown[] };
  check(ws, dir, payload("Write", input, ws));
  const rec = readFileSync(join(dir, "trace.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).at(-1);
  assert.deepEqual([j.digest, j.would, j.codes, j.approvals], [rec.action.digest, "allow", [], []]);
  const hard = cli(["approval", "--tool", "Write", "--input", JSON.stringify({ file_path: join(ws, ".mcp.json"), content: "{}" })], ws);
  assert.match(hard.stdout, /would be blocked: PROTECTED_PATH/);
  assert.match(hard.stdout, /cannot be approved: PROTECTED_PATH/);
  assert.equal(entriesIn(hard.stdout).length, 0);
  const out = cli(["approval", "--tool", "Read", "--input", JSON.stringify({ file_path: join(ws, "..", "outside.txt") })], ws).stdout;
  assert.ok(!out.includes(ws) && !out.includes(ws.replaceAll("\\", "/")), "targets are redacted");
  assert.equal(cli(["approval", "--tool", "Bash"], ws).status, 2, "needs --command or --input");
  assert.equal(cli(["approval", "--tool", "Bash", "--input", "[1]"], ws).status, 2, "the input must be a JSON object");
});
