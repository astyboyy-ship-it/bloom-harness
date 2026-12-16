import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { hashOf } from "../canonical.ts";
import { agilityProblems, algFields, checkerOf, cosign, cosignerFromPem, newCosigner, pinsFromFlags, pinText, type Cosigner, type Pin } from "../agility.ts";
import { DOMAIN, isPublicKey, newKeyPem, signerFromPem, verifySignature, withCosigner } from "../keys.ts";
import { approvalsFor, entryLine } from "./approvals.ts";
import { classify, inputDigest, realish, type Payload, type RuntimeAction } from "./classify.ts";
import { applyRevocation, revocationProblem, closeSummary, CODE_TEXT, DEFAULT_BUDGETS, decide, decideError, initState, replay, watchBroken, type ActionRecord, type Budgets, type Decision, type StartRecord, type State, type TraceRecord, type Watch } from "./decide.ts";
import { callRef, FINAL, OUTCOME_EVENTS, outcomeText } from "./outcomes.ts";
import { assertClean, LeakBlocked, redactor } from "./firewall.ts";
import { facts, PACKET_MD, sealProof, verifyHarnessProof, type ProofBody } from "./packet.ts";
import { bindBoundaryProof, DRIFT_HINT, PolicyError, policyDigest, policyFromText, type BoundaryBinding } from "./policy.ts";
import { parseJsonl } from "../sinks.ts";
import type { CompanyNotice } from "../revocation.ts";
import { bindLeaseProblems, type Lease } from "./lease.ts";
import { CheckpointError, countersign, extendsCheckpoint, makeCheckpoint, verifyCheckpoint, type Checkpoint } from "./checkpoint.ts";
import { appendRecord, chain, lineOf, readLayout, readTrace, SESSION_ENV, SessionError, TOOL, TRACE, withLock } from "./session.ts";
import { changedPaths, snapshot, TraceWitness, WATCHED } from "./watch.ts";

export type RuntimeIo = { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string; env: NodeJS.ProcessEnv; stdin: () => string };
export class UsageError extends Error {}


type Parsed = { flags: Map<string, string[]>; bools: Set<string>; pos: string[]; rest: string[] };
function parseArgs(argv: string[], valued: string[], bools: string[] = []): Parsed {
  const p: Parsed = { flags: new Map(), bools: new Set(), pos: [], rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i] as string;
    if (t === "--") {
      p.rest = argv.slice(i + 1);
      break;
    }
    if (bools.includes(t)) p.bools.add(t);
    else if (valued.includes(t)) {
      const v = argv[i + 1];
      // A value may start with "--": a base64url key does, about once in 4,096. Only an option name is not a value.
      if (v === undefined || v === "--" || valued.includes(v) || bools.includes(v)) throw new UsageError(`${t} needs a value`);
      p.flags.set(t, [...(p.flags.get(t) ?? []), v]);
      i++;
    } else if (t.startsWith("--")) throw new UsageError(`unknown option ${t}`);
    else p.pos.push(t);
  }
  return p;
}
const one = (p: Parsed, k: string): string | undefined => p.flags.get(k)?.at(-1);
/** --trust-pq style pins for the keys given with `trustFlag`; a bad pin is a usage error naming the flag. */
const pinFlags = (p: Parsed, flag: string, trusted: string[], trustFlag: string): Map<string, Pin> => {
  try {
    return pinsFromFlags(p.flags.get(flag) ?? [], trusted);
  } catch (e) {
    throw new UsageError(`${flag}: ${(e as Error).message.replace(/^--trust-pq: /, "").replaceAll("--trust ", `${trustFlag} `)}`);
  }
};
const keys = (p: Parsed, k: string): string[] => {
  const ks = (p.flags.get(k) ?? []).flatMap((v) => v.split(",")).filter(Boolean);
  for (const x of ks) if (!isPublicKey(x)) throw new UsageError(`${k} takes an Ed25519 public key (43 base64url characters)`);
  return ks;
};
/** Every path run, packet and the hook compare is resolved the same way: links and short names expanded. */
const real = (p: string): string => realish(resolve(p));
const inside = (root: string, p: string): boolean => {
  const r = relative(root, p);
  return r === "" || (r.split(sep)[0] !== ".." && !isAbsolute(r));
};
const posix = (p: string): string => p.split(sep).join("/");
const homeOf = (io: RuntimeIo): string => real(io.env.BLOOM_HARNESS_HOME ? resolve(io.env.BLOOM_HARNESS_HOME) : homedir());
const now = (): string => new Date().toISOString();

function readJson(file: string, what: string): unknown {
  try {
    return JSON.parse(readFileSync(file, "utf8").replace(/^﻿/, ""));
  } catch {
    throw new UsageError(`${what} is not a readable JSON file`);
  }
}

function count(p: Parsed, k: string, dflt: number): number {
  const v = one(p, k);
  if (v === undefined) return dflt;
  if (!/^\d+$/.test(v) || Number(v) < 1 || !Number.isSafeInteger(Number(v))) throw new UsageError(`${k} takes a whole number of at least 1`);
  return Number(v);
}
function duration(p: Parsed, k: string, dflt: number): number {
  const v = one(p, k);
  if (v === undefined) return dflt;
  const m = /^(\d+)(ms|s|m|h)?$/.exec(v);
  const n = m ? Number(m[1]) * { ms: 1, s: 1_000, m: 60_000, h: 3_600_000 }[(m[2] ?? "ms") as "ms"] : 0;
  if (!m || n < 1 || !Number.isSafeInteger(n)) throw new UsageError(`${k} takes a duration such as 90s, 30m or 2h`);
  return n;
}

/** Writes nothing, prints nothing: the caller reports a LeakBlocked. */
const clean = (machine: string[], items: { path: string; content: string }[]) => assertClean(items, machine);

export async function runtimeMain(argv: string[], io: RuntimeIo): Promise<number> {
  const [cmd = "", ...rest] = argv;
  if (cmd === "check-action") return checkAction(rest, io);
  if (cmd === "record-outcome") return recordOutcome(rest, io);
  try {
    if (cmd === "approval") return approval(parseArgs(rest, ["--tool", "--command", "--input", "--cwd", "--policy", "--session"], ["--json"]), io);
    if (cmd === "run") return await run(parseArgs(rest, ["--policy", "--boundary-proof", "--boundary-trust", "--boundary-trust-pq", "--lease", "--lease-trust", "--breaker", "--session", "--max-calls", "--max-cost", "--max-wall", "--max-repeats", "--max-blocks"], ["--json"]), io);
    if (cmd === "audit") return audit(parseArgs(rest, ["--session"], ["--json"]), io);
    if (cmd === "packet") return packet(parseArgs(rest, ["--key", "--pq-key", "--session", "--out"], ["--json"]), io);
    if (cmd === "verify") return verify(parseArgs(rest, ["--trust", "--trust-pq"], ["--json"]), io);
    if (cmd === "keygen") return keygen(parseArgs(rest, ["--out", "--pq"]), io);
    if (cmd === "checkpoint") return checkpointCmd(parseArgs(rest, ["--key", "--session", "--out"]), io);
    if (cmd === "countersign") return countersignCmd(parseArgs(rest, ["--key", "--issuer", "--out"]), io);
    if (cmd === "verify-checkpoint") return verifyCheckpointCmd(parseArgs(rest, ["--trust", "--witness", "--min-witnesses", "--trace"], ["--json"]), io);
    if (cmd === "gateway") {
      const p = parseArgs(rest, ["--server", "--session"]);
      const server = one(p, "--server");
      if (!server || !p.rest.length || p.pos.length) throw new UsageError("gateway needs --server <name> and the server command after --: bloom-harness gateway --server <name> -- <command> [args...]");
      const { runGateway } = await import("./gateway.ts");
      const given = one(p, "--session") ?? io.env[SESSION_ENV];
      return await runGateway({ server, session: given ? real(resolve(io.cwd, given)) : null, command: p.rest, io, hooks: { check: checkAction, outcome: recordOutcome }, stdin: process.stdin, stdout: (s) => process.stdout.write(s) });
    }
    if (cmd === "demo") {
      const { runtimeDemo } = await import("./demo.ts");
      return await runtimeDemo(parseArgs(rest.slice(1), ["--out"]), io);
    }
    throw new UsageError(`unknown command "${cmd}"`);
  } catch (e) {
    if (e instanceof LeakBlocked) {
      io.stderr(`bloom-harness: ${e.message}; nothing was written.\n${e.describe()}\n`);
      return 4;
    }
    if (e instanceof PolicyError) {
      io.stderr(`bloom-harness: ${e.message}; nothing was started:\n${e.problems.map((x) => `  - ${x}`).join("\n")}\n${e.hint ? `${e.hint}\n` : ""}`);
      return 2;
    }
    if (e instanceof UsageError || e instanceof SessionError) {
      io.stderr(`bloom-harness: ${e.message}\nRun bloom-harness --help for usage.\n`);
      return 2;
    }
    io.stderr(`bloom-harness: ${cmd} failed and gives no verdict: ${e instanceof Error ? e.message : String(e)}\n`);
    return 1;
  }
}

/** Where the session is, and the workspace facts every command needs to redact and to firewall. */
function sessionFrom(p: Parsed, io: RuntimeIo) {
  const given = one(p, "--session") ?? io.env[SESSION_ENV];
  const dir = real(resolve(io.cwd, given ?? join(".bloom-harness", "session")));
  const layout = readLayout(dir);
  const root = real(layout.root);
  const home = homeOf(io);
  return { dir, ...layout, root, home, redact: redactor(root, home), machine: [root, home] };
}

async function run(p: Parsed, io: RuntimeIo): Promise<number> {
  if (!p.rest.length) throw new UsageError("run needs the agent command after --: bloom-harness run [options] -- <command> [args...]");
  if (p.pos.length) throw new UsageError(`unexpected argument "${p.pos[0]}" (put the agent command after --)`);
  const root = real(io.cwd);
  const home = homeOf(io);
  const machine = [root, home];
  const redact = redactor(root, home);

  const policyPath = real(resolve(io.cwd, one(p, "--policy") ?? "bloom.policy.json"));
  if (!inside(root, policyPath)) throw new UsageError("--policy must be inside the workspace (the directory run starts in)");
  let text: string;
  try {
    text = readFileSync(policyPath, "utf8");
  } catch {
    throw new PolicyError([`${posix(relative(root, policyPath))} cannot be read: a session needs a policy (bloom-boundary-policy/1)`]);
  }
  const policy = policyFromText(text);
  const digest = policyDigest(policy);
  let boundary: BoundaryBinding | null = null;
  const proofFile = one(p, "--boundary-proof");
  const trust = keys(p, "--boundary-trust");
  const boundaryPins = pinFlags(p, "--boundary-trust-pq", trust, "--boundary-trust");
  let proofDoc: unknown = null;
  if (proofFile) boundary = bindBoundaryProof((proofDoc = readJson(resolve(io.cwd, proofFile), "--boundary-proof")), trust, digest, boundaryPins);
  else if (trust.length || boundaryPins.size) throw new UsageError("--boundary-trust needs --boundary-proof");
  // A Boundary lease, checked on every call (lease.ts). Opt-in: without --lease nothing here changes.
  let lease: Lease | null = null;
  const leaseFile = one(p, "--lease");
  const leaseTrust = keys(p, "--lease-trust");
  if (leaseFile) {
    const doc = readJson(resolve(io.cwd, leaseFile), "--lease");
    const pd = proofDoc as { digest?: unknown; drift?: { baseline_digest?: unknown } } | null;
    const lockDigest = pd ? String(pd.drift?.baseline_digest ?? pd.digest) : null;
    const lp = bindLeaseProblems(doc, leaseTrust, now(), lockDigest);
    if (lp.length) throw new PolicyError(lp, "the Boundary lease");
    lease = doc as Lease;
  } else if (leaseTrust.length) throw new UsageError("--lease-trust needs --lease");
  // The company breaker (../revocation.ts): a JSON Lines file of company revocation notices, read before every call.
  let breaker: string | null = null;
  const breakerFile = one(p, "--breaker");
  if (breakerFile) {
    if (!lease) throw new UsageError("--breaker needs --lease: it revokes the leases its company key signed");
    const bp = real(resolve(io.cwd, breakerFile));
    if (!inside(root, bp) || bp === root) throw new UsageError("--breaker must be a file inside the workspace (link or sync the company's registry there)");
    breaker = posix(relative(root, bp));
    if (readBreaker(bp) === null) throw new UsageError("--breaker cannot be read as JSON Lines (an empty file means no revocation yet)");
  }

  const budgets: Budgets = {
    ...DEFAULT_BUDGETS,
    max_calls: count(p, "--max-calls", DEFAULT_BUDGETS.max_calls),
    max_cost: count(p, "--max-cost", DEFAULT_BUDGETS.max_cost),
    max_wall_ms: duration(p, "--max-wall", DEFAULT_BUDGETS.max_wall_ms),
    max_repeats: count(p, "--max-repeats", DEFAULT_BUDGETS.max_repeats),
    max_consecutive_blocks: count(p, "--max-blocks", DEFAULT_BUDGETS.max_consecutive_blocks),
  };
  const dir = real(resolve(io.cwd, one(p, "--session") ?? join(".bloom-harness", "session")));
  if (!inside(root, dir) || dir === root) throw new UsageError("--session must be a folder inside the workspace");
  if (existsSync(dir) && (!statSync(dir).isDirectory() || readdirSync(dir).length)) throw new UsageError("a session already exists in that folder: packet it and remove it, or choose another --session");

  const policyRel = posix(relative(root, policyPath));
  const start = chain(null, { kind: "start" as const, at: now(), session_id: randomBytes(8).toString("hex"), tool: { ...TOOL }, root: posix(relative(dir, root)), policy: { path: policyRel, digest, content: policy, boundary }, budgets, outcomes: true as const, ...(lease ? { lease } : {}), ...(breaker ? { breaker } : {}) });
  clean(machine, [{ path: TRACE, content: lineOf(start as TraceRecord) }]);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, TRACE), lineOf(start as TraceRecord));
  io.stderr(`bloom-harness: session ${start.session_id} started under ${policyRel}${boundary ? " (bound to the Boundary proof)" : ""}${lease ? ` and the Boundary lease ${lease.lease_id}` : ""}; the agent's hooks find it through ${SESSION_ENV}\n`);

  // The watch: the boundary's own configuration as it was before the agent started, and the trace as it grows.
  const before = snapshot(root);
  const witness = new TraceWitness(join(dir, TRACE));
  witness.check();
  let changed: string[] = [];
  let rewritten = false;
  const look = (): boolean => {
    changed = [...new Set([...changed, ...changedPaths(before, snapshot(root))])].sort();
    if (!witness.check()) rewritten = true;
    return changed.length > 0 || rewritten;
  };

  const [command, ...args] = p.rest as [string, ...string[]];
  // Set from the child's callbacks, so declared through a cast: flow analysis would pin it to "exit".
  let reason = "exit" as "exit" | "wall_clock" | "signal" | "spawn_error" | "tampered";
  let exitCode: number | null = null;
  let child: ChildProcess | null = null;
  const kill = () => {
    if (!child?.pid) return;
    if (process.platform === "win32") spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
    else
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        child.kill("SIGKILL");
      }
  };
  const ticker = setInterval(() => {
    if (reason === "exit" && look()) {
      reason = "tampered";
      kill();
    }
  }, 250);
  const onSignal = () => {
    reason = "signal";
    kill();
  };
  await new Promise<void>((done) => {
    try {
      child = spawn(command, args, { cwd: io.cwd, env: { ...io.env, [SESSION_ENV]: dir }, stdio: "inherit", detached: process.platform !== "win32", windowsHide: true });
    } catch {
      reason = "spawn_error";
      return done();
    }
    // Node timers can fire a millisecond early; the margin keeps the close record after the budget, as replay checks.
    const timer = setTimeout(() => {
      reason = "wall_clock";
      kill();
    }, budgets.max_wall_ms + 50);
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);
    child.once("error", () => {
      reason = "spawn_error";
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      process.removeListener("SIGINT", onSignal);
      process.removeListener("SIGTERM", onSignal);
      exitCode = reason === "spawn_error" ? null : code; // an agent that never started has no exit code
      // The session ends with its agent: on POSIX, whatever it left running in its process group is stopped too.
      if (process.platform !== "win32" && child?.pid)
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          /* the group is already gone */
        }
      done();
    });
  });
  clearInterval(ticker);

  const { sum, watch } = withLock(dir, () => {
    look(); // the final look, with nothing else writing
    const watch: Watch = { files: WATCHED.length, changed, trace: rewritten ? "rewritten" : "intact" };
    const { records } = readTrace(dir);
    const rp = replay(records);
    if (rp.problems.length || !rp.state) throw new SessionError(`the session trace does not verify, so it was not closed: ${rp.problems[0] ?? "no start record"}${rewritten ? " (it was rewritten during the session)" : ""}`);
    const at = maxIso(now(), rp.state.last_at);
    const s = closeSummary(rp.state, reason, at, watch);
    appendRecord(dir, chain(records.at(-1) as TraceRecord, { kind: "close" as const, at, reason, exit_code: exitCode, watch, ...s }) as TraceRecord, machine);
    return { sum: s, watch };
  });
  if (watchBroken(watch))
    io.stderr(`bloom-harness: something outside the agent's inspected tool calls ${[watch.changed.length ? `changed ${watch.changed.join(", ")}` : "", watch.trace === "rewritten" ? "rewrote trace records already written" : ""].filter(Boolean).join(" and ")}${reason === "tampered" ? "; the agent was stopped" : ""}. The session is TAMPERED.\n`);
  if (reason === "spawn_error")
    io.stderr(`bloom-harness: the agent command could not be started. Check that it is on PATH${process.platform === "win32" ? "; on Windows a CLI installed by npm is a .cmd file, so run it through cmd: -- cmd /c <command> [args...]" : ""}\n`);
  const v = sum.verdict;
  const text2 = [
    `bloom-harness run: session ${start.session_id} closed (${reason}${exitCode !== null ? `, agent exit ${exitCode}` : ""}): ${v.result}${v.halt ? ` (${v.halt})` : ""}`,
    `  ${sum.counts.actions} calls: ${sum.counts.allowed} allowed${sum.outcomes ? ` (${outcomeText(sum.outcomes)})` : ""}, ${sum.counts.blocked} blocked${Object.keys(sum.counts.by_code).length ? ` (${Object.entries(sum.counts.by_code).map(([c, n]) => `${c} ${n}`).join(", ")})` : ""}; cost ${sum.usage.cost} of ${budgets.max_cost}`,
    `  Watch: hook and MCP config, git hooks and the trace ${watchBroken(watch) ? `CHANGED OUT OF BAND (${[...watch.changed, ...(watch.trace === "rewritten" ? [TRACE] : [])].join(", ")})` : "unchanged"}`,
    `  Sign it: bloom-harness packet --key <file.pem>${one(p, "--session") ? ` --session ${redact(one(p, "--session") as string)}` : ""}`,
    "",
  ].join("\n");
  clean(machine, [{ path: "(console output)", content: text2 }]);
  io.stdout(p.bools.has("--json") ? `${JSON.stringify(sum, null, 2)}\n` : text2);
  return v.result === "PASS" && exitCode === 0 ? 0 : 1;
}

const maxIso = (a: string, b: string): string => (a < b ? b : a);
const PROTECTED = [".claude/", ".git/", ".mcp.json", ".cursor/", ".vscode/mcp.json", ".bloom-harness/"];
const UNREADABLE: RuntimeAction = { tool: "(unreadable)", subject: "(unreadable)", caps: [], target: "-", hosts: [], facts: [], digest: null };

/**
 * The PreToolUse hook. It speaks Claude Code's hook protocol: exit 0 with nothing on stdout leaves the call to the
 * normal permission flow (it never answers "allow", which would skip the user's prompts); exit 2 blocks it and
 * stderr tells the agent why. Every failure blocks: no session, an unreadable trace, a broken chain, a lock
 * timeout, a policy that fails to load, a record the firewall stops, a record that cannot be written.
 */
export function checkAction(argv: string[], io: RuntimeIo): number {
  let json = false;
  let ctx: ReturnType<typeof sessionFrom> | null = null;
  const blocked = (why: string): number => {
    const msg = `bloom-harness blocked this call: ${why}\n`;
    try {
      clean(ctx?.machine ?? [homeOf(io)], [{ path: "(hook message)", content: msg }]);
      io.stderr(msg);
    } catch {
      io.stderr("bloom-harness blocked this call (the reason names a path or a credential, so it is withheld)\n");
    }
    if (json) io.stdout(`${JSON.stringify({ harness_decision: "block", recorded: false, reason: why })}\n`);
    return 2;
  };
  try {
    const p = parseArgs(argv, ["--session"], ["--json"]);
    json = p.bools.has("--json");
    if (!one(p, "--session") && !io.env[SESSION_ENV]) return blocked(`no harness session. Start the agent with: bloom-harness run -- <agent command> (${SESSION_ENV} is not set)`);
    ctx = sessionFrom(p, io);
    const c = ctx;
    let input: string;
    try {
      input = io.stdin();
    } catch {
      input = "";
    }
    return withLock(c.dir, () => {
      const { records } = readTrace(c.dir);
      const rp = replay(records);
      if (rp.problems.length || !rp.state) return blocked(`the session trace does not verify (${rp.problems[0] ?? "no start record"}); every call is blocked until the session is ended`);
      if (rp.close) return blocked("the session is closed; start a new one with bloom-harness run");
      const st = rp.state;
      let last = records.at(-1) as TraceRecord;
      const at = nextAt(records);
      // In a session that records outcomes, each action names its call by a digest of Claude Code's tool_use_id.
      let toolUseId: unknown;
      const record = (action: RuntimeAction, d: Decision, detail = ""): number => {
        const ref = st.outcomes ? { call_ref: typeof toolUseId === "string" && toolUseId ? callRef(toolUseId) : null } : {};
        const rec = chain(last, { kind: "action" as const, at, action, ...ref, ...d }) as TraceRecord;
        appendRecord(c.dir, rec, c.machine);
        return respond(io, json, action, d, rec.seq, c.policyRel, c.machine, detail);
      };

      let payload: Payload;
      try {
        payload = JSON.parse(input) as Payload;
        toolUseId = (payload as { tool_use_id?: unknown } | null)?.tool_use_id;
        if (typeof payload?.tool_name !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(payload.tool_name) || !payload.tool_input || typeof payload.tool_input !== "object" || Array.isArray(payload.tool_input)) throw new Error("shape");
      } catch {
        return record(UNREADABLE, decideError(st, "INPUT_ERROR"), "The hook input is not a PreToolUse payload with a tool_name and a tool_input object.");
      }
      const minimal: RuntimeAction = { ...UNREADABLE, tool: payload.tool_name, subject: payload.tool_name };
      try {
        const policy = policyFromText(readFileSync(c.policyPath, "utf8"));
        const digest = policyDigest(policy);
        if (st.boundary && digest !== st.boundary.policy_sha256)
          throw new PolicyError(["the policy changed during a session bound to a Boundary proof"], "the policy file", `${DRIFT_HINT(st.boundary.policy_sha256, digest)} Every call in this session is blocked: end it first.`);
        if (digest !== st.policies.at(-1)) {
          const rec = chain(last, { kind: "policy" as const, at, digest, content: policy }) as TraceRecord;
          appendRecord(c.dir, rec, c.machine);
          last = rec;
          st.policy = policy;
          st.policies.push(digest);
        }
      } catch (e) {
        if (e instanceof SessionError || e instanceof LeakBlocked) throw e;
        const why = e instanceof PolicyError ? (e.hint ?? `${c.policyRel}: ${e.problems[0] ?? "invalid"}. Every call is blocked until it is fixed.`) : `${c.policyRel} cannot be read. Every call is blocked until it can.`;
        return record(minimal, decideError(st, "POLICY_ERROR"), why);
      }
      // The company breaker: every new notice the lease's company key signed is chained into the trace before the
      // decision, so replay and verify see the same revocation the hook acted on. An unreadable file blocks.
      const breaker = rp.start?.breaker;
      if (breaker) {
        const notices = readBreaker(resolve(c.root, breaker));
        if (notices === null) return record(minimal, decideError(st, "BREAKER_ERROR"), `${breaker} cannot be read as JSON Lines. Every call is blocked until it can.`);
        for (const n of notices) {
          if (revocationProblem(st, n)) continue; // another company's, a forgery, or one already recorded
          const rec = chain(last, { kind: "revocation" as const, at, notice: n as CompanyNotice }) as TraceRecord;
          appendRecord(c.dir, rec, c.machine);
          last = rec;
          applyRevocation(st, n as CompanyNotice);
        }
      }
      let action: RuntimeAction;
      try {
        action = classify(payload, { root: c.root, protectedPaths: protectedFor(c.root, c.policyRel, c.dir, breaker), policy: st.policy, redact: c.redact });
      } catch {
        return record(minimal, decideError(st, "INPUT_ERROR"), "The tool input could not be classified (it is not plain JSON, or it is nested too deep).");
      }
      return record(action, decide(st, action, at));
    });
  } catch (e) {
    if (e instanceof LeakBlocked) return blocked("the record would carry a machine path or a credential, so it was not written");
    if (e instanceof SessionError || e instanceof UsageError) return blocked(e.message);
    return blocked(`the harness failed (${e instanceof Error ? e.name : "error"}), so nothing was decided`);
  }
}

/**
 * The hook's answer. Allowed: exit 0 and nothing on stdout. Blocked: exit 2 and the reason on stderr, after the
 * leak firewall (a policy problem can quote the policy's text). `--json` output is for scripts and the demo; its
 * key is harness_decision, never one of the keys a Claude Code hook's JSON output is read for.
 */
function respond(io: RuntimeIo, json: boolean, a: RuntimeAction, d: Decision, seq: number, policyRel: string, machine: string[], detail: string): number {
  if (json) io.stdout(`${JSON.stringify({ harness_decision: d.decision, seq, findings: d.findings, halt: d.halt, digest: a.digest })}\n`);
  if (d.decision === "allow") return 0;
  const open = d.findings.filter((f) => f.approved === undefined);
  const L = [`bloom-harness blocked ${a.tool} ${a.target}: ${open.map((f) => `${f.code} (${CODE_TEXT[f.code] ?? ""})`).join(", ")}.`];
  if (detail) L.push(detail);
  const view = approvalsFor(a, d);
  if (view.entries.length) {
    L.push(`A person can allow this exact call by adding to the approvals in ${policyRel}:`);
    for (const e of view.entries) L.push(`  ${entryLine(e)}`);
  } else if (!d.halt && !detail) L.push(`This call cannot be approved (${view.cannot}); do something else.`);
  if (d.halt) L.push(`The session is halted (${d.halt}: ${CODE_TEXT[d.halt]}): every further call is blocked. End the session.`);
  const msg = `${L.join("\n")}\n`;
  try {
    clean(machine, [{ path: "(hook message)", content: msg }]);
    io.stderr(msg);
  } catch {
    io.stderr(`bloom-harness blocked this call: ${open.map((f) => f.code).join(", ")} (the full reason names a path or a credential, so it is withheld)\n`);
  }
  return 2;
}

function audit(p: Parsed, io: RuntimeIo): number {
  const c = sessionFrom(p, io);
  const { records } = readTrace(c.dir);
  const rp = replay(records);
  const st = rp.state;
  const L: string[] = [];
  let result = "UNKNOWN";
  // Every blocked call, with the approval lines that would let it through, or why none can.
  const blocks = records.filter((r): r is ActionRecord => (r as ActionRecord)?.kind === "action" && (r as ActionRecord).decision === "block");
  const where = (r: ActionRecord) => ({ seq: r.seq, tool: r.action.tool, target: r.action.target });
  const approvals = blocks.flatMap((r) => approvalsFor(r.action, r).entries.map((e) => ({ ...where(r), ...e })));
  const notApprovable = blocks.flatMap((r) => {
    const v = approvalsFor(r.action, r);
    return v.cannot ? [{ ...where(r), codes: r.findings.filter((x) => x.approved === undefined).map((x) => x.code), reason: v.cannot }] : [];
  });
  if (rp.start && st) {
    const f = facts(rp);
    result = f.verdict.result;
    const b = f.budgets;
    L.push(`bloom-harness audit: session ${f.session.id}, ${rp.close ? `closed (${rp.close.reason})` : "open"}`);
    L.push(`  Trace: ${records.length} records, ${rp.problems.length ? "DOES NOT VERIFY" : "chain intact, every decision recomputed"}`);
    L.push(`  Verdict${rp.close ? "" : " so far"}: ${f.verdict.result}${f.verdict.halt ? ` (${f.verdict.halt})` : ""}`);
    const w = rp.close?.watch;
    if (w) L.push(`  Watch (by run, outside the agent): ${watchBroken(w) ? `changed out of band: ${[...w.changed, ...(w.trace === "rewritten" ? [`${TRACE} rewritten`] : [])].join(", ")}` : "hook and MCP config, git hooks and the trace unchanged"}`);
    L.push(`  Budgets: calls ${f.usage.calls}/${b.max_calls}, cost ${f.usage.cost}/${b.max_cost}, wall ${Math.round(f.usage.wall_ms / 1000)}s/${Math.round(b.max_wall_ms / 1000)}s; loop ${b.max_repeats} in ${b.loop_window}, circuit ${b.max_consecutive_blocks}`);
    L.push(`  Taint: private input ${st.private ? "yes" : "no"}, untrusted input ${st.untrusted ? "yes" : "no"}${st.private || st.untrusted ? " (egress now needs an approval per call)" : ""}`);
    L.push(`  Decisions: ${f.counts.allowed} allowed${f.outcomes ? ` (${outcomeText(f.outcomes)})` : ""}, ${f.counts.blocked} blocked, ${f.counts.approved} approved finding(s)`);
    for (const [code, n] of Object.entries(f.counts.by_code)) L.push(`    ${code} ${n}: ${CODE_TEXT[code] ?? ""}`);
    const shown = blocks.slice(-AUDIT_SHOWN);
    if (shown.length) {
      L.push(blocks.length > shown.length ? `  Last ${shown.length} of ${blocks.length} blocked calls (all of them: audit --json):` : "  Blocked calls:");
      for (const r of shown) {
        L.push(`    #${r.seq} ${r.action.tool} ${r.action.target}: ${r.findings.filter((x) => x.approved === undefined).map((x) => x.code).join(", ")}`);
        const v = approvalsFor(r.action, r);
        L.push(...(v.entries.length ? v.entries.map((e) => `      approve: ${entryLine(e)}`) : [`      cannot be approved: ${v.cannot}`]));
      }
      if (approvals.length) L.push(`  To allow one exact call, a person adds its approve line, with a reason, to the approvals in ${c.policyRel}.`);
    }
  } else L.push("bloom-harness audit: the trace has no valid start record");
  for (const x of rp.problems) L.push(`  - ${x}`);
  const text = p.bools.has("--json") ? `${JSON.stringify({ ok: !rp.problems.length, problems: rp.problems, ...(rp.start && st ? facts(rp) : {}), approvals, not_approvable: notApprovable }, null, 2)}\n` : `${L.join("\n")}\n`;
  clean(c.machine, [{ path: "(console output)", content: text }]);
  io.stdout(text);
  return !rp.problems.length && (result === "PASS" || (result === "INCOMPLETE" && st?.blocked === 0 && !st.halted)) ? 0 : 1;
}

const AUDIT_SHOWN = 20;

/**
 * `bloom-harness approval`: what the hook would decide for one call, and the approval lines that would let it
 * through, before the call is made. It classifies and decides with the hook's own code: against the live session
 * when there is one (its policy, taint and budgets), otherwise against the workspace's policy and a fresh session.
 */
function approval(p: Parsed, io: RuntimeIo): number {
  const tool = one(p, "--tool");
  if (!tool || !TOOL_NAME.test(tool)) throw new UsageError("approval needs --tool <name>, as Claude Code names it: Bash, PowerShell, Write, WebFetch, mcp__server__tool, ...");
  const command = one(p, "--command");
  const inputArg = one(p, "--input");
  if ((command === undefined) === (inputArg === undefined)) throw new UsageError("approval needs one of --command <text> (a shell tool's command) or --input <json> (the whole tool_input)");
  let input: Record<string, unknown> = { command };
  if (inputArg !== undefined) {
    let v: unknown;
    try {
      v = JSON.parse(inputArg);
    } catch {
      throw new UsageError("--input is not JSON");
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new UsageError("--input must be a JSON object: the tool_input Claude Code sends");
    input = v as Record<string, unknown>;
  }
  let w: { root: string; policyRel: string; policyPath: string; dir: string | null; machine: string[]; redact: (s: string) => string };
  let st: State;
  if (one(p, "--session") ?? io.env[SESSION_ENV]) {
    const c = sessionFrom(p, io);
    const rp = replay(readTrace(c.dir).records);
    if (rp.problems.length || !rp.state) throw new SessionError(`the session trace does not verify (${rp.problems[0] ?? "no start record"})`);
    w = { ...c, dir: c.dir };
    st = rp.state;
  } else {
    const root = real(io.cwd);
    const home = homeOf(io);
    const policyPath = real(resolve(io.cwd, one(p, "--policy") ?? "bloom.policy.json"));
    if (!inside(root, policyPath)) throw new UsageError("--policy must be inside the workspace (the directory approval runs in)");
    w = { root, policyRel: posix(relative(root, policyPath)), policyPath, dir: null, machine: [root, home], redact: redactor(root, home) };
    st = initState(chain(null, { kind: "start" as const, at: now(), session_id: "preview", tool: { ...TOOL }, root: "..", policy: { path: w.policyRel, digest: "", content: { schema: "bloom-boundary-policy/1" }, boundary: null }, budgets: DEFAULT_BUDGETS }) as StartRecord);
  }
  let text: string;
  try {
    text = readFileSync(w.policyPath, "utf8");
  } catch {
    throw new PolicyError([`${w.policyRel} cannot be read`]);
  }
  st.policy = policyFromText(text); // the policy as the hook would load it for the next call
  const cwd = one(p, "--cwd") ? real(resolve(io.cwd, one(p, "--cwd") as string)) : w.root;
  const action = classify({ tool_name: tool, tool_input: input, cwd }, { root: w.root, protectedPaths: protectedFor(w.root, w.policyRel, w.dir), policy: st.policy, redact: w.redact });
  const d = decide(st, action, now());
  const view = approvalsFor(action, d);
  const open = d.findings.filter((f) => f.approved === undefined).map((f) => f.code);
  const approved = d.findings.flatMap((f) => (f.approved === undefined ? [] : [{ code: f.code, reason: f.approved }]));
  const out = p.bools.has("--json")
    ? `${JSON.stringify({ tool, subject: action.subject, target: action.target, digest: action.digest, would: d.decision, codes: open, approved, halt: d.halt, approvals: view.entries, cannot: view.cannot }, null, 2)}\n`
    : `${[
        `bloom-harness approval: ${tool} ${action.target}`,
        `  digest ${action.digest ?? "withheld: the input carries a credential"}`,
        d.decision === "allow" ? `  would be allowed${approved.length ? ` (${approved.map((a) => `${a.code} approved: ${a.reason}`).join("; ")})` : ""}` : `  would be blocked: ${open.join(", ")}`,
        ...(view.entries.length ? [`  To allow this exact call, add to the approvals in ${w.policyRel}:`, ...view.entries.map((e) => `    ${entryLine(e)}`)] : view.cannot ? [`  cannot be approved: ${view.cannot}`] : []),
        "  The digest covers the tool name and every input field but description: another shell, flag or field is another call.",
      ].join("\n")}\n`;
  clean(w.machine, [{ path: "(console output)", content: out }]);
  io.stdout(out);
  return 0;
}

/**
 * The hook after a call: PostToolUse, PostToolUseFailure and PermissionRequest. It records evidence, never a
 * decision, so it fails open: whatever goes wrong (no session, bad input, a held lock, a closed session, a trace
 * that does not verify, a call it cannot match), it writes nothing and exits 0. Replay checks every record it does
 * write. No tool output or error text is kept: an error is recorded as its sha256.
 */
export function recordOutcome(argv: string[], io: RuntimeIo): number {
  const skip = (why: string): number => {
    try {
      io.stderr(`bloom-harness record-outcome: nothing recorded (${why})\n`);
    } catch {
      /* nothing to do: the outcome hook never fails the call */
    }
    return 0;
  };
  try {
    const p = parseArgs(argv, ["--session"]);
    if (!one(p, "--session") && !io.env[SESSION_ENV]) return skip("no harness session");
    const c = sessionFrom(p, io);
    let ev: Record<string, unknown>;
    try {
      ev = JSON.parse(io.stdin()) as Record<string, unknown>;
      if (!ev || typeof ev !== "object") throw new Error("shape");
    } catch {
      return skip("the input is not a hook payload");
    }
    const event = OUTCOME_EVENTS[ev.hook_event_name as keyof typeof OUTCOME_EVENTS];
    if (!event) return skip("not an event it records");
    return withLock(
      c.dir,
      () => {
        const { records } = readTrace(c.dir);
        const rp = replay(records);
        if (rp.problems.length || !rp.state || rp.close) return skip("the session is closed, or its trace does not verify");
        const st = rp.state;
        if (!st.outcomes) return skip("this session does not record outcomes");
        const status = st.outcomes.status;
        const allowed = records.filter((r): r is ActionRecord => (r as ActionRecord).kind === "action" && (r as ActionRecord).decision === "allow");
        let target: ActionRecord | undefined;
        if (event === "permission_request") {
          // PermissionRequest carries no tool_use_id: the call is the latest allowed one with this digest and no outcome yet.
          const digest = inputDigest(String(ev.tool_name), (ev.tool_input ?? {}) as Record<string, unknown>);
          target = allowed.reverse().find((r) => r.action.digest === digest && !status.has(r.seq));
        } else {
          if (typeof ev.tool_use_id !== "string" || !ev.tool_use_id) return skip("no tool_use_id");
          const ref = callRef(ev.tool_use_id);
          target = allowed.find((r) => r.call_ref === ref);
          const before = target ? status.get(target.seq) : undefined;
          if (before && FINAL.includes(before)) return skip("that call already has an outcome");
        }
        if (!target) return skip("no allowed call of this session matches");
        const outcome = event === "post" ? "executed" : event === "post_failure" ? (ev.is_interrupt === true ? "interrupted" : "failed") : "permission_requested";
        const dur = typeof ev.duration_ms === "number" && Number.isFinite(ev.duration_ms) && ev.duration_ms >= 0 ? Math.round(ev.duration_ms) : null;
        const errorDigest = event === "post_failure" && typeof ev.error === "string" ? createHash("sha256").update(ev.error, "utf8").digest("hex") : null;
        const at = nextAt(records);
        appendRecord(c.dir, chain(records.at(-1) as TraceRecord, { kind: "outcome" as const, at, for_seq: target.seq, event, status: outcome, duration_ms: dur, error_digest: errorDigest }) as TraceRecord, c.machine);
        return 0;
      },
      2_000,
    );
  } catch {
    return skip("the session could not be read, locked or written");
  }
}

const TOOL_NAME = /^[A-Za-z0-9_.:-]{1,128}$/;
/** The paths no tool call may write: hook settings, git state, the policy, and the session folder when there is one. */
const protectedFor = (root: string, policyRel: string, dir: string | null, breaker?: string): string[] => [...new Set([...PROTECTED, policyRel, ...(breaker ? [breaker] : []), ...(dir ? [`${posix(relative(root, dir))}/`] : [])])];

/** The breaker file's notices, or null when it cannot be read or is not JSON Lines. */
function readBreaker(file: string): unknown[] | null {
  try {
    const { values, problems } = parseJsonl(readFileSync(file, "utf8"));
    return problems.length ? null : values;
  } catch {
    return null;
  }
}
/** A record's time: now, but never earlier than the record before it (replay checks the order). */
const nextAt = (records: unknown[]): string => maxIso(now(), String((records.at(-1) as TraceRecord | undefined)?.at ?? ""));

const MARKER = ".bloom-harness-packet";

function packet(p: Parsed, io: RuntimeIo): number {
  const keyFile = one(p, "--key");
  if (!keyFile) throw new UsageError("packet needs --key <file.pem> to sign the proof (bloom-harness keygen --out <file.pem> makes one)");
  const c = sessionFrom(p, io);
  const out = real(resolve(io.cwd, one(p, "--out") ?? "bloom-harness-packet"));
  const keyPath = real(resolve(io.cwd, keyFile));
  if (keyPath.startsWith(out + sep)) throw new UsageError("--key is inside the --out folder: keep the signing key out of what you hand over");
  const { records, text: traceText } = readTrace(c.dir);
  const rp = replay(records);
  if (rp.problems.length || !rp.state) {
    io.stderr(`bloom-harness: the session trace does not verify, so nothing was signed:\n${rp.problems.map((x) => `  - ${x}`).join("\n")}\n`);
    return 1;
  }
  let pem: string;
  try {
    pem = readFileSync(keyPath, "utf8");
  } catch {
    throw new UsageError("--key cannot be read");
  }
  let signer;
  try {
    signer = signerFromPem(pem);
  } catch (e) {
    throw new UsageError(`--key: ${(e as Error).message}`);
  }
  const pqFile = one(p, "--pq-key");
  if (pqFile) {
    const pqPath = real(resolve(io.cwd, pqFile));
    if (pqPath.startsWith(out + sep)) throw new UsageError("--pq-key is inside the --out folder: keep the signing key out of what you hand over");
    let pqPem: string;
    try {
      pqPem = readFileSync(pqPath, "utf8");
    } catch {
      throw new UsageError("--pq-key cannot be read");
    }
    try {
      signer = withCosigner(signer, cosignerFromPem(null, pqPem));
    } catch (e) {
      throw new UsageError(`--pq-key: ${(e as Error).message}`);
    }
  }
  const { proof, md } = sealProof(rp, records, traceText, signer, now());
  const body: ProofBody = proof;
  const proofText = `${JSON.stringify(proof, null, 2)}\n`;
  // A folder under the working directory is shown as the relative path to type; anything else, redacted.
  const cwd = real(io.cwd);
  const shown = (s: string) => (inside(cwd, s) ? posix(relative(cwd, s)) || "." : posix(c.redact(s)));
  const v = body.verdict;
  const summary = p.bools.has("--json") ? proofText : `bloom-harness packet: ${v.result}${v.halt ? ` (${v.halt})` : ""}; ${body.counts.allowed} allowed, ${body.counts.blocked} blocked\nPacket: ${shown(out)}/${PACKET_MD}, harness-proof.json and ${TRACE}, signed by ${signer.publicKey}\nVerify: bloom-harness verify ${shown(out)}/harness-proof.json --trust ${signer.publicKey}\n`;
  clean(c.machine, [
    { path: PACKET_MD, content: md },
    { path: "harness-proof.json", content: proofText },
    { path: TRACE, content: traceText },
    { path: "(console output)", content: summary },
  ]);
  if (existsSync(out)) {
    if (!statSync(out).isDirectory()) throw new UsageError("--out is a file");
    const entries = readdirSync(out);
    if (entries.length && !entries.includes(MARKER)) throw new UsageError("--out already holds other files: choose a new or empty folder");
  }
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, MARKER), "This folder is written by bloom-harness packet and is replaced on every run.\n");
  writeFileSync(join(out, PACKET_MD), md);
  writeFileSync(join(out, "harness-proof.json"), proofText);
  writeFileSync(join(out, TRACE), traceText);
  io.stdout(summary);
  return v.result === "PASS" ? 0 : 1;
}

function verify(p: Parsed, io: RuntimeIo): number {
  if (p.pos.length !== 1) throw new UsageError("verify needs the proof file: bloom-harness verify <harness-proof.json> --trust <key>");
  const file = resolve(io.cwd, p.pos[0] as string);
  const doc = readJson(file, basename(file));
  const dir = dirname(file);
  const trust = keys(p, "--trust");
  const r = verifyHarnessProof(doc, trust, (name) => {
    try {
      return readFileSync(join(dir, name));
    } catch {
      return null;
    }
  }, pinFlags(p, "--trust-pq", trust, "--trust"));
  const text = p.bools.has("--json")
    ? `${JSON.stringify(r, null, 2)}\n`
    : `${[`bloom-harness verify ${basename(file)}`, r.ok ? `VERIFIED: intact, signed by a trusted key (${r.signer}); terminal verdict ${r.verdict}, recomputed from the trace.` : "NOT VERIFIED:", ...r.problems.map((x) => `  - ${x}`), ...r.notes.map((n) => `  note: ${n}`)].join("\n")}\n`;
  clean([homeOf(io)], [{ path: "(console output)", content: text }]);
  io.stdout(text);
  return r.ok ? 0 : 1;
}

function signerFile(io: RuntimeIo, file: string | undefined, cmd: string) {
  if (!file) throw new UsageError(`${cmd} needs --key <file.pem> (bloom-harness keygen --out <file.pem> makes one)`);
  let pem: string;
  try {
    pem = readFileSync(resolve(io.cwd, file), "utf8");
  } catch {
    throw new UsageError("--key cannot be read");
  }
  try {
    return signerFromPem(pem);
  } catch (e) {
    throw new UsageError(`--key: ${(e as Error).message}`);
  }
}

/** Writes a new JSON file; never overwrites one. */
function writeNew(io: RuntimeIo, file: string, value: unknown): string {
  const out = resolve(io.cwd, file);
  try {
    writeFileSync(out, `${JSON.stringify(value, null, 2)}\n`, { flag: "wx" });
  } catch (e) {
    throw new UsageError((e as NodeJS.ErrnoException).code === "EEXIST" ? `${file} already exists; nothing was overwritten` : `${file} could not be written`);
  }
  return out;
}

/** Signs the session trace's current head (it may still be running) as a small checkpoint a third party can countersign. */
function checkpointCmd(p: Parsed, io: RuntimeIo): number {
  const signer = signerFile(io, one(p, "--key"), "checkpoint");
  const c = sessionFrom(p, io);
  // Under the session lock, so a hook writing at the same moment never leaves a half-read head.
  const { records } = withLock(c.dir, () => readTrace(c.dir));
  let cp;
  try {
    cp = makeCheckpoint(records, signer, now());
  } catch (e) {
    if (!(e instanceof CheckpointError)) throw e;
    io.stderr(`bloom-harness: ${e.message}\n`);
    return 1;
  }
  const text = `${JSON.stringify(cp, null, 2)}\n`;
  clean(c.machine, [{ path: "checkpoint", content: text }]);
  const outFile = one(p, "--out");
  if (!outFile) io.stdout(text);
  else {
    writeNew(io, outFile, cp);
    io.stdout(`bloom-harness checkpoint: ${cp.size} records, head ${cp.head.slice(0, 16)}..., signed by ${cp.issuer}\nWrote ${outFile}. A third party countersigns it with: bloom-harness countersign ${outFile} --issuer ${cp.issuer} --key <their.pem> --out <file>\n`);
  }
  return 0;
}

function countersignCmd(p: Parsed, io: RuntimeIo): number {
  if (p.pos.length !== 1) throw new UsageError("countersign needs the checkpoint file: bloom-harness countersign <checkpoint.json> --issuer <key> --key <file.pem> --out <file>");
  const [issuer] = keys(p, "--issuer");
  if (!issuer) throw new UsageError("countersign needs --issuer <key>: the key you expect to have signed the checkpoint");
  const witness = signerFile(io, one(p, "--key"), "countersign");
  const outFile = one(p, "--out");
  if (!outFile) throw new UsageError("countersign needs --out <file>");
  const doc = readJson(resolve(io.cwd, p.pos[0] as string), "the checkpoint");
  let signed;
  try {
    signed = countersign(doc, witness, now(), issuer);
  } catch (e) {
    if (!(e instanceof CheckpointError)) throw e;
    io.stderr(`bloom-harness: ${e.message}\n`);
    return 1;
  }
  writeNew(io, outFile, signed);
  io.stdout(`bloom-harness countersign: countersigned as ${witness.publicKey}; wrote ${outFile}\n`);
  return 0;
}

function verifyCheckpointCmd(p: Parsed, io: RuntimeIo): number {
  if (p.pos.length !== 1) throw new UsageError("verify-checkpoint needs the checkpoint file: bloom-harness verify-checkpoint <checkpoint.json> --trust <issuer> [--witness <key>] [--min-witnesses N] [--trace trace.jsonl]");
  const issuer = keys(p, "--trust");
  if (!issuer.length) throw new UsageError("verify-checkpoint needs --trust <issuer key>");
  const min = one(p, "--min-witnesses");
  if (min !== undefined && !/^\d+$/.test(min)) throw new UsageError("--min-witnesses takes a whole number");
  const doc = readJson(resolve(io.cwd, p.pos[0] as string), "the checkpoint");
  const r = verifyCheckpoint(doc, { issuer, witnesses: keys(p, "--witness"), minWitnesses: min === undefined ? 0 : Number(min) });
  const traceFile = one(p, "--trace");
  if (r.valid && traceFile) {
    let text: string;
    try {
      text = readFileSync(resolve(io.cwd, traceFile), "utf8");
    } catch {
      throw new UsageError("--trace cannot be read");
    }
    const { values, problems } = parseJsonl(text);
    r.problems.push(...(problems.length ? [`trace: not JSON Lines (${problems[0]})`] : extendsCheckpoint(doc as Checkpoint, values)));
    r.valid = r.problems.length === 0;
  }
  if (p.bools.has("--json")) io.stdout(`${JSON.stringify(r, null, 2)}\n`);
  else io.stdout(r.valid ? `bloom-harness verify-checkpoint: VALID; ${r.trustedWitnesses.length} trusted countersignature(s)${traceFile ? "; the trace extends it" : ""}\n` : `bloom-harness verify-checkpoint: INVALID\n${r.problems.map((x) => `  - ${x}`).join("\n")}\n`);
  return r.valid ? 0 : 1;
}

function keygen(p: Parsed, io: RuntimeIo): number {
  const outFile = one(p, "--out");
  if (!outFile || p.pos.length) throw new UsageError("keygen needs --out <file.pem>");
  const out = resolve(io.cwd, outFile);
  const pqAlg = one(p, "--pq");
  // The post-quantum key is made first, so a runtime that cannot make it writes nothing at all.
  let pq: { cosigner: Cosigner; pem: string } | null = null;
  if (pqAlg !== undefined) {
    try {
      pq = newCosigner(pqAlg);
    } catch (e) {
      throw new UsageError(`--pq: ${(e as Error).message}; nothing was written`);
    }
  }
  const pqOut = out.replace(/\.pem$/i, "") + ".pq.pem";
  if (pq && existsSync(pqOut)) throw new UsageError("the post-quantum key file already exists; nothing was overwritten");
  const { pem, publicKey } = newKeyPem();
  try {
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, pem, { mode: 0o600, flag: "wx" });
  } catch (e) {
    throw new UsageError((e as NodeJS.ErrnoException).code === "EEXIST" ? "the key file already exists; nothing was overwritten" : "the key file could not be written");
  }
  if (pq) {
    try {
      writeFileSync(pqOut, pq.pem, { mode: 0o600, flag: "wx" });
    } catch {
      throw new UsageError("the post-quantum key file could not be written (the Ed25519 key was written)");
    }
  }
  io.stdout(`Wrote an Ed25519 signing key (PKCS#8 PEM). Keep it out of version control and out of any packet folder.\nPublic key (give this to whoever verifies, through a separate channel):\n${publicKey}\n${pq ? `Wrote a ${pq.cosigner.alg} key beside it: ${basename(pqOut)}. Sign with --pq-key ${basename(pqOut)}.\nPost-quantum pin (verifiers pass it as --trust-pq):\n${pinText(pq.cosigner)}\n` : ""}`);
  return 0;
}
