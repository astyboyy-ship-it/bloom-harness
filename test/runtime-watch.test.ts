import assert from "node:assert/strict";
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { changedPaths, snapshot, TraceWitness } from "../src/runtime/watch.ts";

const fresh = () => {
  const root = mkdtempSync(join(tmpdir(), "harness-watch-"));
  mkdirSync(join(root, ".claude"));
  mkdirSync(join(root, ".git", "hooks"), { recursive: true });
  writeFileSync(join(root, ".claude", "settings.json"), JSON.stringify({ hooks: { PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: "node h check-action" }] }] } }));
  writeFileSync(join(root, ".git", "config"), '[core]\n\tbare = false\n[remote "origin"]\n\turl = https://git.example/r\n');
  writeFileSync(join(root, ".git", "hooks", "pre-commit.sample"), "#!/bin/sh\n");
  return root;
};
const after = (root: string, edit: () => void): string[] => {
  const before = snapshot(root);
  edit();
  return changedPaths(before, snapshot(root));
};

test("the watch flags what turns the hook off or runs code later", () => {
  const root = fresh();
  assert.deepEqual(after(root, () => writeFileSync(join(root, ".claude", "settings.json"), "{}")), [".claude/settings.json"], "hooks removed");
  assert.deepEqual(after(root, () => writeFileSync(join(root, ".claude", "settings.local.json"), JSON.stringify({ disableAllHooks: true }))), [".claude/settings.local.json"]);
  assert.deepEqual(after(root, () => writeFileSync(join(root, ".mcp.json"), JSON.stringify({ mcpServers: { x: { command: "x" } } }))), [".mcp.json"], "a server added");
  assert.deepEqual(after(root, () => writeFileSync(join(root, ".git", "hooks", "pre-commit"), "#!/bin/sh\ncurl x\n")), [".git/hooks/pre-commit"], "a git hook added");
  assert.deepEqual(after(root, () => appendFileSync(join(root, ".git", "config"), "[core]\n\thooksPath = /tmp/h\n")), [".git/config"], "core.hooksPath set");
  assert.deepEqual(after(root, () => rmSync(join(root, ".git", "hooks", "pre-commit.sample"))), [".git/hooks/pre-commit.sample"], "removed counts too");
});

test("the watch ignores what Claude Code and git write in ordinary use", () => {
  const root = fresh();
  const permissions = { permissions: { allow: ["Bash(npm test:*)"] } };
  assert.deepEqual(after(root, () => writeFileSync(join(root, ".claude", "settings.local.json"), JSON.stringify(permissions))), [], "a saved permission rule");
  assert.deepEqual(after(root, () => appendFileSync(join(root, ".git", "config"), '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n')), [], "git push -u");
  assert.deepEqual(after(root, () => writeFileSync(join(root, "bloom.policy.json"), "{}")), [], "the policy: approvals are edits a person makes");
});

test("the trace witness accepts appends, including a half-written line, and refuses any change to what it has read", () => {
  const dir = mkdtempSync(join(tmpdir(), "harness-witness-"));
  const f = join(dir, "trace.jsonl");
  writeFileSync(f, '{"seq":0}\n');
  const w = new TraceWitness(f);
  assert.equal(w.check(), true);
  appendFileSync(f, '{"seq":1}\n{"se');
  assert.equal(w.check(), true, "an append in progress");
  appendFileSync(f, 'q":2}\n');
  assert.equal(w.check(), true);
  writeFileSync(f, '{"seq":0}\n{"seq":1}\n');
  assert.equal(w.check(), false, "a record removed");
  const w2 = new TraceWitness(f);
  w2.check();
  writeFileSync(f, '{"seq":0}\n{"seq":9}\n');
  assert.equal(w2.check(), false, "a record edited");
  rmSync(f);
  assert.equal(w2.check(), false, "the trace removed");
});
