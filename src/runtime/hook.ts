import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { approvalsFor, entryLine } from "./approvals.ts";
import { clean, homeOf, now, one, parseArgs, posix, real, UsageError, type Parsed, type RuntimeIo } from "./args.ts";
import { classify, inputDigest, type Payload, type RuntimeAction } from "./classify.ts";
import { CODE_TEXT, decide, decideError, replay, type ActionRecord, type Decision, type TraceRecord } from "./decide.ts";
import { LeakBlocked, redactor } from "./firewall.ts";
import { callRef, FINAL, OUTCOME_EVENTS } from "./outcomes.ts";
import { DRIFT_HINT, PolicyError, policyDigest, policyFromText } from "./policy.ts";
import { checkRemote, outcomeRemote } from "./remote.ts";
import { appendRecord, chain, readLayout, readTrace, SESSION_ENV, SessionError, withLock } from "./session.ts";

/** Where the session is, and the workspace facts every command needs to redact and to firewall. */
export function sessionFrom(p: Parsed, io: RuntimeIo) {
  const given = one(p, "--session") ?? io.env[SESSION_ENV];
  const dir = real(resolve(io.cwd, given ?? join(".bloom-harness", "session")));
  const layout = readLayout(dir);
  const root = real(layout.root);
  const home = homeOf(io);
  return { dir, ...layout, root, home, redact: redactor(root, home), machine: [root, home] };
}
/** A session, wherever it is decided: by the local hook, or by the decision service that holds it. */
export type Session = ReturnType<typeof sessionFrom>;

export const maxIso = (a: string, b: string): string => (a < b ? b : a);
/** Every path the watch compares (watch.ts) is here, so a change it sees never came from an inspected tool call. */
const PROTECTED = [".claude/", ".git/", ".mcp.json", ".cursor/", ".cursorrules", ".vscode/mcp.json", ".vscode/tasks.json", ".github/workflows/", ".github/actions/", ".bloom-harness/"];
const UNREADABLE: RuntimeAction = { tool: "(unreadable)", subject: "(unreadable)", caps: [], target: "-", hosts: [], facts: [], digest: null };

/**
 * The PreToolUse hook. It speaks Claude Code's hook protocol: exit 0 with nothing on stdout leaves the call to the
 * normal permission flow (it never answers "allow", which would skip the user's prompts); exit 2 blocks it and
 * stderr tells the agent why. Every failure blocks: no session, an unreadable trace, a broken chain, a lock
 * timeout, a policy that fails to load, a record the firewall stops, a record that cannot be written.
 */
export function checkAction(argv: string[], io: RuntimeIo): number | Promise<number> {
  let json = false;
  let machine: string[] | null = null;
  try {
    const p = parseArgs(argv, ["--session", "--remote"], ["--json"]);
    json = p.bools.has("--json");
    const remote = one(p, "--remote");
    if (remote !== undefined) {
      if (one(p, "--session")) return blocked(io, json, null, "--remote and --session are two different places to decide: give one");
      return checkRemote(remote, stdinOf(io), json, io);
    }
    if (!one(p, "--session") && !io.env[SESSION_ENV]) return blocked(io, json, null, `no harness session. Start the agent with: bloom-harness run -- <agent command> (${SESSION_ENV} is not set)`);
    const c = sessionFrom(p, io);
    machine = c.machine;
    if (c.service) return blocked(io, json, machine, "this session belongs to a decision service: the hook is check-action --remote <address>");
    return decideCall(c, stdinOf(io), json, io);
  } catch (e) {
    if (e instanceof SessionError || e instanceof UsageError) return blocked(io, json, machine, e.message);
    return blocked(io, json, machine, `the harness failed (${e instanceof Error ? e.name : "error"}), so nothing was decided`);
  }
}

const stdinOf = (io: RuntimeIo): string => {
  try {
    return io.stdin();
  } catch {
    return "";
  }
};

/** Exit 2, and why. The reason passes the leak firewall like everything else the harness prints. */
export function blocked(io: RuntimeIo, json: boolean, machine: string[] | null, why: string): number {
  const msg = `bloom-harness blocked this call: ${why}\n`;
  try {
    clean(machine ?? [homeOf(io)], [{ path: "(hook message)", content: msg }]);
    io.stderr(msg);
  } catch {
    io.stderr("bloom-harness blocked this call (the reason names a path or a credential, so it is withheld)\n");
  }
  if (json) io.stdout(`${JSON.stringify({ harness_decision: "block", recorded: false, reason: why })}\n`);
  return 2;
}

/** One call decided and recorded, under the session's lock: the same code for the local hook and the decision service. */
export function decideCall(c: Session, input: string, json: boolean, io: RuntimeIo): number {
  const no = (why: string) => blocked(io, json, c.machine, why);
  try {
    return withLock(c.dir, () => {
      const { records } = readTrace(c.dir);
      const rp = replay(records);
      if (rp.problems.length || !rp.state) return no(`the session trace does not verify (${rp.problems[0] ?? "no start record"}); every call is blocked until the session is ended`);
      if (rp.close) return no("the session is closed; start a new one with bloom-harness run");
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
      let action: RuntimeAction;
      try {
        action = classify(payload, { root: c.root, protectedPaths: protectedFor(c.root, c.policyRel, c.dir), policy: st.policy, redact: c.redact });
      } catch {
        return record(minimal, decideError(st, "INPUT_ERROR"), "The tool input could not be classified (it is not plain JSON, or it is nested too deep).");
      }
      return record(action, decide(st, action, at));
    });
  } catch (e) {
    if (e instanceof LeakBlocked) return no("the record would carry a machine path or a credential, so it was not written");
    if (e instanceof SessionError || e instanceof UsageError) return no(e.message);
    return no(`the harness failed (${e instanceof Error ? e.name : "error"}), so nothing was decided`);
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

/**
 * The hook after a call: PostToolUse, PostToolUseFailure and PermissionRequest. It records evidence, never a
 * decision, so it fails open: whatever goes wrong (no session, bad input, a held lock, a closed session, a trace
 * that does not verify, a call it cannot match), it writes nothing and exits 0. Replay checks every record it does
 * write. No tool output or error text is kept: an error is recorded as its sha256.
 */
export function recordOutcome(argv: string[], io: RuntimeIo): number | Promise<number> {
  try {
    const p = parseArgs(argv, ["--session", "--remote"]);
    const remote = one(p, "--remote");
    if (remote !== undefined) return outcomeRemote(remote, stdinOf(io)).then((why) => (why ? skipped(io, why) : 0));
    if (!one(p, "--session") && !io.env[SESSION_ENV]) return skipped(io, "no harness session");
    const c = sessionFrom(p, io);
    if (c.service) return skipped(io, "this session belongs to a decision service");
    return recordCall(c, stdinOf(io), io);
  } catch {
    return skipped(io, "the session could not be read, locked or written");
  }
}

const skipped = (io: RuntimeIo, why: string): number => {
  try {
    io.stderr(`bloom-harness record-outcome: nothing recorded (${why})\n`);
  } catch {
    /* nothing to do: the outcome hook never fails the call */
  }
  return 0;
};

/** One outcome matched to its allowed call and recorded, for the local hook and the decision service. */
export function recordCall(c: Session, input: string, io: RuntimeIo): number {
  const skip = (why: string): number => skipped(io, why);
  try {
    let ev: Record<string, unknown>;
    try {
      ev = JSON.parse(input) as Record<string, unknown>;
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

/** The paths no tool call may write: hook settings, git state, the policy, and the session folder when there is one. */
export const protectedFor = (root: string, policyRel: string, dir: string | null): string[] => [...new Set([...PROTECTED, policyRel, ...(dir ? [`${posix(relative(root, dir))}/`] : [])])];
/** A record's time: now, but never earlier than the record before it (replay checks the order). */
export const nextAt = (records: unknown[]): string => maxIso(now(), String((records.at(-1) as TraceRecord | undefined)?.at ?? ""));
