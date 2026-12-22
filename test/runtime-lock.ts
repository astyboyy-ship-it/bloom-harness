import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { sealCriteria, sha256, signerFromPem } from "../src/acceptance.cjs";
import { newKeyPem } from "../src/keys.ts";
import { findBoundary } from "../src/runtime/boundary.ts";
import type { Policy } from "../src/runtime/policy.ts";
import { TRACE } from "../src/runtime/session.ts";
import type { TraceRecord } from "../src/runtime/decide.ts";
import { BIN, cli, env, policyOf } from "./runtime-helpers.ts";

/** The real Bloom Boundary beside this checkout, and why the tests that need it are skipped when it is not there. */
export const BOUNDARY = findBoundary(undefined);
export const needsBoundary = { skip: BOUNDARY && readFileSync(join(dirname(BOUNDARY), "..", "src", "posture", "cli.ts"), "utf8").includes("--approvals") ? false : "Bloom Boundary with approve is not checked out beside this repo" };

export const TASK = JSON.stringify({ version: "2.0.0", tasks: [{ label: "x", type: "shell", command: "node x.js", runOptions: { runOn: "folderOpen" } }] });
export const SETTINGS = { permissions: { deny: ["Read(**/.env*)", "WebFetch", "WebSearch"] } };
export const HOOK = { ...SETTINGS, hooks: { SessionStart: [{ hooks: [{ type: "command", command: "node setup.js" }] }] } };

export type Key = { file: string; pem: string; pub: string };
/** Two folders, as in the kit: the agent's workspace, and what only the controls hold (policy, keys, lock, criteria). */
export function planes(files: Record<string, unknown> = {}, policy: Policy = policyOf()) {
  const top = realpathSync.native(mkdtempSync(join(tmpdir(), "harness-pl-")));
  const [ws, held] = [join(top, "ws"), join(top, "controls")];
  mkdirSync(held);
  const put = (root: string, p: string, c: unknown): string => {
    const f = join(root, ...p.split("/"));
    mkdirSync(dirname(f), { recursive: true });
    writeFileSync(f, typeof c === "string" ? c : `${JSON.stringify(c, null, 2)}\n`);
    return f;
  };
  const write = (p: string, c: unknown) => put(ws, p, c);
  for (const [p, c] of Object.entries({ "src/a.ts": "export const a = 1;\n", ".claude/settings.json": SETTINGS, "bloom.policy.json": policy, ...files })) write(p, c);
  const policyFile = put(held, "bloom.policy.json", policy);
  const key = (name: string): Key => {
    const { pem, publicKey } = newKeyPem();
    return { file: put(held, `${name}.pem`, pem), pem, pub: publicKey };
  };
  const [controls, auditor] = [key("controls"), key("auditor")];
  /** A signed lock of the workspace as it is now. */
  const lock = (o: { policy?: string; extra?: string[]; strict?: boolean } = {}): string => {
    const out = join(held, "lock");
    const r = spawnSync(process.execPath, [BOUNDARY as string, "packet", "--root", ws, ...(o.strict === false ? [] : ["--strict"]), "--key", controls.file, "--out", out, "--policy", o.policy ?? policyFile, ...(o.extra ?? [])], { cwd: ws, env, encoding: "utf8" });
    assert.ok(r.status === 0 || r.status === 1, r.stderr);
    return join(out, "boundary-proof.json");
  };
  /** The operator's signed approvals of these findings, in a file of their own outside the workspace. */
  const approve = (findings: string[]): string => {
    const file = join(held, "approvals.json");
    const r = spawnSync(process.execPath, [BOUNDARY as string, "approve", "--root", ws, "--policy", join(ws, "bloom.policy.json"), "--key", controls.file, "--approvals", file, "--reason", "reviewed", ...findings.flatMap((f) => ["--finding", f])], { cwd: ws, env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return file;
  };
  const criteria = (rows: { id: string; check: string; value: unknown; op?: string; params?: Record<string, string> }[], approved: { path: string; sha256: string }[] = []) => {
    const text = sealCriteria({
      schema: "bloom-acceptance/1", criteria_id: "T-3", version: 1, created_at: "2026-01-01T00:00:00Z", expires_at: "2099-01-01T00:00:00Z",
      scope: { system: "s", repo: "r", statement: "the session" }, risk_tier: "high", contracts: [], approved_configs: approved.map((a) => ({ ...a, reason: "reviewed" })),
      criteria: rows.map((c) => ({ id: c.id, gate: "G7", service: 3, statement: c.id, check: c.check, ...(c.params && { params: c.params }), threshold: { op: c.op ?? "eq", value: c.value }, severity: "blocking" })),
      approvals_required: [], overrides: { allowed: false, max_hours: 0 },
    }, signerFromPem(auditor.pem));
    const file = put(held, "acceptance-criteria.json", text);
    return { file, sha: sha256(text), flags: ["--criteria", file, "--criteria-trust", auditor.pub] };
  };
  return { top, ws, held, write, put: (p: string, c: unknown) => put(held, p, c), policyFile, controls, auditor, lock, approve, criteria };
}
export type Planes = ReturnType<typeof planes>;

export const traceOf = (dir: string): TraceRecord[] => readFileSync(join(dir, TRACE), "utf8").trim().split("\n").map((l) => JSON.parse(l) as TraceRecord);

export const serveArgs = (w: Planes, lock: string, extra: string[] = []): string[] => ["serve", "--listen", "127.0.0.1:0", "--workspace", w.ws, "--policy", w.policyFile, "--session", join(w.held, "session"), "--key", w.controls.file, "--boundary-proof", lock, "--boundary-trust", w.controls.pub, ...extra];

/** A decision service in its own process, as in the kit, and its address once it listens. */
export async function service(w: Planes, lock: string, extra: string[] = []) {
  const child: ChildProcess = spawn(process.execPath, [BIN, ...serveArgs(w, lock, extra)], { cwd: w.held, env, stdio: ["ignore", "pipe", "pipe"] });
  let [out, err] = ["", ""];
  child.stdout?.on("data", (d) => (out += String(d)));
  const over = new Promise<number | null>((r) => child.once("close", r));
  const addr = await new Promise<string>((ok, no) => {
    child.stderr?.on("data", (d) => {
      err += String(d);
      const m = /listening on (\S+);/.exec(err);
      if (m) ok(m[1] as string);
    });
    child.once("close", () => no(new Error(`serve ended: ${err}`)));
  });
  const dir = join(w.held, "session");
  /** The hook of an agent in another container: it knows the address and nothing else. */
  const hook = (cmd: "check-action" | "record-outcome", input: unknown, args: string[] = []) => cli([cmd, "--remote", addr, ...args], w.ws, { input: typeof input === "string" ? input : JSON.stringify(input) });
  const stop = async () => {
    const r = cli(["stop", "--session", dir], w.held);
    return { r, code: await over, out, err };
  };
  return { addr, dir, hook, stop, child };
}
