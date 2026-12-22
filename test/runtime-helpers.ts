import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { RuntimeAction } from "../src/runtime/classify.ts";
import { apply, closeSummary, decide, DEFAULT_BUDGETS, initState, type Budgets, type StartRecord, type TraceRecord, type Watch } from "../src/runtime/decide.ts";
import { policyDigest, POLICY_SCHEMA, type BoundaryBinding, type Policy } from "../src/runtime/policy.ts";
import { chain, lineOf, TOOL, TRACE } from "../src/runtime/session.ts";

export const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "bloom-harness.mjs");
export const T0 = "2026-06-01T10:00:00.000Z";
export const at = (sec: number): string => new Date(Date.parse(T0) + sec * 1000).toISOString();

export const policyOf = (over: Partial<Policy> = {}): Policy => ({ schema: POLICY_SCHEMA, trusted_hosts: ["docs.example.org"], ...over });

/** A start record. `outcomes` marks a session whose allowed calls get execution outcomes (version 0.3.0 on). */
export function startOf(policy: Policy, budgets: Partial<Budgets> = {}, boundary: BoundaryBinding | null = null, when = T0, outcomes = false, spendOnce = false): StartRecord {
  return chain(null, { kind: "start" as const, at: when, session_id: "0123456789abcdef", tool: { ...TOOL }, root: "../..", policy: { path: "bloom.policy.json", digest: policyDigest(policy), content: policy, boundary }, budgets: { ...DEFAULT_BUDGETS, ...budgets }, ...(outcomes ? { outcomes: true as const } : {}), ...(spendOnce ? { spend_once: true as const } : {}) }) as StartRecord;
}

export const act = (over: Partial<RuntimeAction> = {}): RuntimeAction => ({ tool: "Read", subject: "Read", caps: ["read"], target: "src/a.ts", hosts: [], facts: [], digest: "a".repeat(64), ...over });

/** A trace written exactly as check-action and run write one: decide, apply, chain; then an optional close. */
/** A watch that saw nothing change. */
export const QUIET: Watch = { files: 8, changed: [], trace: "intact" };

export function simulate(policy: Policy, actions: RuntimeAction[], o: { budgets?: Partial<Budgets>; close?: "exit" | "wall_clock" | "tampered"; closeAt?: string; watch?: Watch; outcomes?: boolean; spendOnce?: boolean } = {}): TraceRecord[] {
  const start = startOf(policy, o.budgets, null, T0, o.outcomes ?? false, o.spendOnce ?? false);
  const st = initState(start);
  const out: TraceRecord[] = [start];
  actions.forEach((a, i) => {
    const t = at(i + 1);
    const d = decide(st, a, t);
    apply(st, a, d, t, i + 1);
    out.push(chain(out.at(-1) as TraceRecord, { kind: "action" as const, at: t, action: a, ...d }) as TraceRecord);
  });
  if (o.close) {
    const t = o.closeAt ?? at(actions.length + 1);
    out.push(chain(out.at(-1) as TraceRecord, { kind: "close" as const, at: t, reason: o.close, exit_code: 0, watch: o.watch ?? QUIET, ...closeSummary(st, o.close, t, o.watch ?? QUIET) }) as TraceRecord);
  }
  return out;
}

/** Re-chains records after an edit, as someone rewriting the whole tail would. */
export function rechain(records: TraceRecord[]): TraceRecord[] {
  const out: TraceRecord[] = [];
  for (const r of records) {
    const { seq: _s, prev: _p, hash: _h, ...body } = r;
    out.push(chain((out.at(-1) as TraceRecord) ?? null, body as Omit<TraceRecord, "seq" | "prev" | "hash">) as TraceRecord);
  }
  return out;
}

export const env = (() => {
  const e = { ...process.env };
  for (const k of ["NODE_TEST_CONTEXT", "NODE_OPTIONS", "BLOOM_HARNESS_SESSION", "CLAUDECODE"]) delete e[k];
  return e;
})();

export const cli = (args: string[], cwd: string, o: { input?: string; env?: NodeJS.ProcessEnv } = {}) => spawnSync(process.execPath, [BIN, ...args], { cwd, env: o.env ?? env, encoding: "utf8", input: o.input ?? "" });

/** A fresh workspace with a policy, in the real (link-resolved) temp folder. */
export function workspace(policy: Policy | string = policyOf()): string {
  const ws = realpathSync.native(mkdtempSync(join(tmpdir(), "harness-rt-")));
  mkdirSync(join(ws, "src"));
  writeFileSync(join(ws, "src", "a.ts"), "export const a = 1;\n");
  writeFileSync(join(ws, "bloom.policy.json"), typeof policy === "string" ? policy : `${JSON.stringify(policy, null, 2)}\n`);
  return ws;
}

/** An open session folder, as `run` writes it, without starting an agent: for driving check-action directly. */
export function openSession(ws: string, budgets: Partial<Budgets> = {}, policy?: Policy, boundary: BoundaryBinding | null = null, outcomes = false): string {
  const dir = join(ws, ".bloom-harness", "session");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, TRACE), lineOf(startOf(policy ?? policyOf(), budgets, boundary, new Date().toISOString(), outcomes, true))); // spend_once, as run and serve open one
  return dir;
}

export const payload = (tool: string, input: Record<string, unknown>, cwd?: string): string => JSON.stringify({ hook_event_name: "PreToolUse", tool_name: tool, tool_input: input, ...(cwd ? { cwd } : {}) });
