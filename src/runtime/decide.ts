import { canonicalize, GENESIS, HEX64, hashOf, isIso, without } from "../canonical.ts";
import { FACTS, type RuntimeAction } from "./classify.ts";
import { countOutcomes, FINAL, STATUS_FOR, type OutcomeCounts, type OutcomeEvent, type OutcomeStatus } from "./outcomes.ts";
import { companyNoticeProblems, type CompanyNotice } from "../revocation.ts";
import { LEASE_TEXT, leaseCode, leaseProblems, type Lease } from "./lease.ts";
import { CAPS, hostTrusted, isLoopback, parsePolicy, policyDigest, type BoundaryBinding, type Cap, type Policy } from "./policy.ts";

/**
 * The runtime decision, as a pure function of the session so far, the policy and one classified action. The live
 * hook (`check-action`), `audit`, `packet` and the offline verifier all run this same code over the trace, so a
 * recorded decision that does not follow from the policy and the earlier records is caught, not trusted.
 */

/** Block, and no approval lifts them. */
export const HARD = ["DENIED_CAPABILITY", "PROTECTED_PATH", "CREDENTIAL_IN_INPUT", "LOOP_REPEAT"] as const;
/** Block unless the policy's approvals name this code, this subject and this action's digest. */
export const APPROVABLE = ["EXEC_UNAPPROVED", "SECRET_ACCESS", "EGRESS_UNDECLARED", "TOXIC_CHAIN", "WRITE_OUTSIDE_WORKSPACE", "UNDECLARED_SERVER", "UNKNOWN_TOOL", "SPEND_UNAPPROVED"] as const;
/** End the session: every later call is blocked. */
export const HALTS = ["BUDGET_CALLS", "BUDGET_COST", "BUDGET_WALL", "CIRCUIT_OPEN"] as const;
/** Fail-closed errors the hook could still record: the call is blocked because it could not be decided. */
export const ERRORS = ["INPUT_ERROR", "POLICY_ERROR", "BREAKER_ERROR"] as const;

export const CODE_TEXT: Record<string, string> = {
  DENIED_CAPABILITY: "a capability the policy's deny_capabilities never allows",
  PROTECTED_PATH: "touches hook settings, git state, the policy or the session itself",
  CREDENTIAL_IN_INPUT: "the tool input carries a credential",
  LOOP_REPEAT: "the same call, repeated past the loop limit",
  EXEC_UNAPPROVED: "runs a shell or subprocess",
  SECRET_ACCESS: "reads or references a credential file or secret variable",
  EGRESS_UNDECLARED: "sends data to a host that is not in trusted_hosts",
  TOXIC_CHAIN: "egress after the session took in private or untrusted input",
  WRITE_OUTSIDE_WORKSPACE: "writes outside the workspace",
  UNDECLARED_SERVER: "an MCP server the policy does not declare",
  UNKNOWN_TOOL: "a tool the harness does not know",
  SPEND_UNAPPROVED: "spends money",
  BUDGET_CALLS: "the tool-call budget is spent",
  BUDGET_COST: "the cost budget is spent",
  BUDGET_WALL: "the wall-clock budget is spent",
  CIRCUIT_OPEN: "too many blocked calls in a row",
  INPUT_ERROR: "the hook input could not be read",
  POLICY_ERROR: "the policy could not be loaded, or is not the one the session is bound to",
  BREAKER_ERROR: "the company revocation file (--breaker) could not be read",
  ...LEASE_TEXT,
};

export type Budgets = {
  max_calls: number;
  max_wall_ms: number;
  max_cost: number;
  /** A call whose digest already appears this many times among the last loop_window calls is a loop. */
  max_repeats: number;
  loop_window: number;
  /** This many blocked calls in a row open the circuit. */
  max_consecutive_blocks: number;
  /** Cost units of one allowed call: the largest weight among its capabilities, at least 1. */
  weights: Record<Cap, number>;
};
export const DEFAULT_BUDGETS: Budgets = {
  max_calls: 200,
  max_wall_ms: 30 * 60_000,
  max_cost: 500,
  max_repeats: 5,
  loop_window: 20,
  max_consecutive_blocks: 5,
  weights: { read: 1, untrusted_input: 1, write: 2, egress: 3, exec: 5, secrets: 5, spend: 10 },
};

export type Finding = { code: string; approved?: string };
export type Decision = { decision: "allow" | "block"; findings: Finding[]; halt: string | null; cost: number };

type Base = { seq: number; prev: string; at: string; hash: string };
/**
 * The start record is the session's only layout file: `root` is the workspace, relative to the session folder,
 * and `policy.path` the policy, relative to the workspace. check-action reads both from here, inside the chain,
 * so neither can be redirected without rewriting the trace (which `run` watches).
 */
export type StartRecord = Base & {
  kind: "start";
  session_id: string;
  tool: { name: string; version: string };
  root: string;
  policy: { path: string; digest: string; content: Policy; boundary: BoundaryBinding | null };
  budgets: Budgets;
  /** Set by sessions from 0.3.0 on: allowed calls get outcome records. Absent in older traces, which verify as before. */
  outcomes?: true;
  /** The signed Boundary lease the session runs under (`run --lease`), checked on every call. Absent otherwise. */
  lease?: Lease;
  /** The company revocation file (`run --breaker`), relative to the workspace, read before every call. Needs a lease. */
  breaker?: string;
};
export type PolicyRecord = Base & { kind: "policy"; digest: string; content: Policy };
/** A company revocation notice the hook read from the breaker file, signed by the key that signed the lease. */
export type RevocationRecord = Base & { kind: "revocation"; notice: CompanyNotice };
/** `call_ref`, in sessions that record outcomes: the digest of Claude Code's tool_use_id, or null when there was none. */
export type ActionRecord = Base & { kind: "action"; action: RuntimeAction; call_ref?: string | null } & Decision;
/** What happened to an allowed call after the decision (see outcomes.ts). Never a raw output: an error is a digest. */
export type OutcomeRecord = Base & { kind: "outcome"; for_seq: number; event: OutcomeEvent; status: OutcomeStatus; duration_ms: number | null; error_digest: string | null };
export const CLOSE_REASONS = ["exit", "wall_clock", "signal", "spawn_error", "tampered"] as const;
/**
 * What `run` saw from outside the agent: how many of the boundary's own configuration files it watched, which of
 * them changed during the session, and whether every trace record it had read was still there, byte for byte.
 */
export type Watch = { files: number; changed: string[]; trace: "intact" | "rewritten" };
export type CloseRecord = Base & { kind: "close"; reason: (typeof CLOSE_REASONS)[number]; exit_code: number | null; watch: Watch } & Summary;
export const watchBroken = (w: Watch): boolean => w.changed.length > 0 || w.trace !== "intact";
export type TraceRecord = StartRecord | PolicyRecord | RevocationRecord | ActionRecord | OutcomeRecord | CloseRecord;

export type State = {
  started_at: string;
  last_at: string;
  budgets: Budgets;
  policy: Policy;
  boundary: BoundaryBinding | null;
  lease: Lease | null;
  /** The earliest time a recorded company notice revokes the lease, and the hashes of the notices recorded. */
  revoked_at: string | null;
  notices: string[];
  policies: string[];
  calls: number;
  cost: number;
  private: boolean;
  untrusted: boolean;
  recent: string[];
  consecutive: number;
  halted: string | null;
  actions: number;
  allowed: number;
  blocked: number;
  approved: number;
  by_code: Record<string, number>;
  /** Sessions that record outcomes: the seq of every allowed call, and the latest outcome of each. */
  outcomes: { allowed: number[]; status: Map<number, OutcomeStatus> } | null;
};

export function initState(start: StartRecord): State {
  return { started_at: start.at, last_at: start.at, budgets: start.budgets, policy: start.policy.content, boundary: start.policy.boundary, lease: start.lease ?? null, revoked_at: null, notices: [], policies: [start.policy.digest], calls: 0, cost: 0, private: false, untrusted: false, recent: [], consecutive: 0, halted: null, actions: 0, allowed: 0, blocked: 0, approved: 0, by_code: {}, outcomes: start.outcomes === true ? { allowed: [], status: new Map() } : null };
}

const block = (code: string): Decision => ({ decision: "block", findings: [{ code }], halt: code, cost: 0 });

export function decide(s: State, a: RuntimeAction, at: string): Decision {
  if (s.halted) return block(s.halted);
  if (Date.parse(at) - Date.parse(s.started_at) >= s.budgets.max_wall_ms) return block("BUDGET_WALL");
  // The company breaker: from the revocation's time on, the session is over, whatever the call.
  if (s.revoked_at !== null && Date.parse(at) >= Date.parse(s.revoked_at)) return block("LEASE_REVOKED");
  const p = s.policy;
  const codes: string[] = [];
  // The lease first: it is authority handed down from elsewhere, so its code is reported as its own and no policy
  // approval can lift it (it is not in APPROVABLE).
  const lc = s.lease ? leaseCode(s.lease, a, at) : null;
  if (lc) codes.push(lc);
  if (a.caps.some((c) => p.deny_capabilities?.includes(c))) codes.push("DENIED_CAPABILITY");
  if (a.facts.includes("protected_path")) codes.push("PROTECTED_PATH");
  if (a.facts.includes("credential_in_input")) codes.push("CREDENTIAL_IN_INPUT");
  if (a.digest && s.recent.filter((d) => d === a.digest).length >= s.budgets.max_repeats) codes.push("LOOP_REPEAT");
  if (a.caps.includes("exec")) codes.push("EXEC_UNAPPROVED");
  if (a.caps.includes("secrets")) codes.push("SECRET_ACCESS");
  if (a.caps.includes("egress")) {
    const undeclared = a.hosts.length ? a.hosts.some((h) => !isLoopback(h) && !hostTrusted(h, p.trusted_hosts ?? [])) : !a.facts.includes("declared_egress");
    if (undeclared) codes.push("EGRESS_UNDECLARED");
    if (s.private || s.untrusted) codes.push("TOXIC_CHAIN");
  }
  if (a.caps.includes("write") && a.facts.includes("outside_workspace")) codes.push("WRITE_OUTSIDE_WORKSPACE");
  if (a.facts.includes("undeclared_server")) codes.push("UNDECLARED_SERVER");
  if (a.facts.includes("unknown_tool")) codes.push("UNKNOWN_TOOL");
  if (a.caps.includes("spend")) codes.push("SPEND_UNAPPROVED");

  const day = at.slice(0, 10);
  const findings: Finding[] = codes.map((code) => {
    if (!(APPROVABLE as readonly string[]).includes(code) || !a.digest) return { code };
    const ok = (p.approvals ?? []).find((x) => x.code === code && x.subject === a.subject && x.digest === a.digest && (!x.expires || x.expires >= day));
    return ok ? { code, approved: ok.reason } : { code };
  });
  let halt: string | null = null;
  let cost = 0;
  if (findings.every((f) => f.approved !== undefined)) {
    cost = Math.max(1, ...a.caps.map((c) => s.budgets.weights[c]));
    if (s.calls + 1 > s.budgets.max_calls) halt = "BUDGET_CALLS";
    else if (s.cost + cost > s.budgets.max_cost) halt = "BUDGET_COST";
    if (halt) findings.push({ code: halt });
  }
  const blocked = findings.some((f) => f.approved === undefined);
  if (blocked && !halt && s.consecutive + 1 >= s.budgets.max_consecutive_blocks) halt = "CIRCUIT_OPEN";
  return { decision: blocked ? "block" : "allow", findings, halt, cost: blocked ? 0 : cost };
}

/** A call the hook could not decide is blocked; it still counts toward the circuit breaker. */
export function decideError(s: State, code: string): Decision {
  if (s.halted) return block(s.halted);
  return { decision: "block", findings: [{ code }], halt: s.consecutive + 1 >= s.budgets.max_consecutive_blocks ? "CIRCUIT_OPEN" : null, cost: 0 };
}

/** Why a company notice cannot revoke this session's lease, or null when it does (from its revoked_at on). */
export function revocationProblem(s: State, n: unknown): string | null {
  if (!s.lease) return "a revocation in a session that runs under no lease";
  const p = companyNoticeProblems(n);
  if (p.length) return `the notice does not verify: ${p[0]}`;
  const c = n as CompanyNotice;
  if (c.company !== s.lease.signer.public_key) return "the notice is signed by another key than the lease's";
  if (s.notices.includes(c.notice_hash)) return "the notice was already recorded";
  return null;
}
export function applyRevocation(s: State, n: CompanyNotice): void {
  s.notices.push(n.notice_hash);
  if (s.revoked_at === null || Date.parse(n.revoked_at) < Date.parse(s.revoked_at)) s.revoked_at = n.revoked_at;
}

export function apply(s: State, a: RuntimeAction, d: Decision, at: string, seq = -1): void {
  s.actions++;
  if (d.decision === "allow") s.outcomes?.allowed.push(seq);
  s.last_at = at;
  s.recent = [...s.recent, a.digest ?? ""].slice(-s.budgets.loop_window);
  s.approved += d.findings.filter((f) => f.approved !== undefined).length;
  if (d.decision === "allow") {
    s.allowed++;
    s.calls++;
    s.cost += d.cost;
    s.consecutive = 0;
    // A shell can read anything and bring anything back, so an allowed exec taints the session both ways.
    if (a.caps.includes("exec") || a.caps.includes("secrets") || (a.caps.includes("read") && a.facts.includes("outside_workspace")) || a.facts.includes("mcp_read")) s.private = true;
    if (a.caps.includes("exec") || a.caps.includes("untrusted_input")) s.untrusted = true;
  } else {
    s.blocked++;
    s.consecutive++;
    for (const f of d.findings) if (f.approved === undefined) s.by_code[f.code] = (s.by_code[f.code] ?? 0) + 1;
  }
  if (d.halt) s.halted = d.halt;
}

/** TAMPERED: something outside the inspected tool calls changed the boundary's configuration or the trace. */
export type Verdict = { result: "PASS" | "BLOCKED" | "HALTED" | "TAMPERED" | "INCOMPLETE"; halt: string | null };
/** `outcomes` only in sessions that record them, so older close records and proofs compare unchanged. */
export type Summary = { verdict: Verdict; usage: { calls: number; cost: number; wall_ms: number }; counts: { actions: number; allowed: number; blocked: number; approved: number; by_code: Record<string, number> }; outcomes?: OutcomeCounts };

export function summarize(s: State, closed: boolean, watch: Watch | null = null): Summary {
  const result = !closed ? "INCOMPLETE" : watch && watchBroken(watch) ? "TAMPERED" : s.halted ? "HALTED" : s.blocked ? "BLOCKED" : "PASS";
  return {
    verdict: { result, halt: s.halted },
    usage: { calls: s.calls, cost: s.cost, wall_ms: Date.parse(s.last_at) - Date.parse(s.started_at) },
    counts: { actions: s.actions, allowed: s.allowed, blocked: s.blocked, approved: s.approved, by_code: s.by_code },
    ...(s.outcomes ? { outcomes: countOutcomes(s.outcomes.allowed, s.outcomes.status) } : {}),
  };
}

/** The session's last state: a run stopped by the wall clock is halted for it, if nothing halted it before. */
export function closeSummary(s: State, reason: string, at: string, watch: Watch): Summary {
  if (reason === "wall_clock") s.halted ??= "BUDGET_WALL";
  s.last_at = at;
  return summarize(s, true, watch);
}

export const recordHash =(r: Omit<TraceRecord, "hash"> | TraceRecord): string => hashOf(without(r as TraceRecord, "hash"));

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const posInt = (v: unknown): boolean => Number.isSafeInteger(v) && (v as number) > 0;

export function budgetProblems(b: unknown): string[] {
  if (!isObj(b)) return ["budgets: expected an object"];
  const p: string[] = [];
  for (const k of ["max_calls", "max_wall_ms", "max_cost", "max_repeats", "loop_window", "max_consecutive_blocks"]) if (!posInt(b[k])) p.push(`budgets.${k}: expected a positive whole number`);
  if (!isObj(b.weights) || CAPS.some((c) => !Number.isSafeInteger((b.weights as Record<string, unknown>)[c]) || ((b.weights as Record<string, number>)[c] as number) < 0) || Object.keys(b.weights).length !== CAPS.length) p.push("budgets.weights: a whole-number weight for each capability");
  return p;
}

/** `..`, `../..`: the session folder sits inside the workspace, so the way back is only steps up. */
export const relativeUp = (s: unknown): s is string => typeof s === "string" && /^\.\.(?:\/\.\.)*$/.test(s);
/** A forward-slash path inside the workspace: no drive, no leading slash, no `..` segment. */
export const relativePath = (s: unknown): s is string => typeof s === "string" && s.length > 0 && !/^[A-Za-z]:|^\/|\\/.test(s) && !s.split("/").some((x) => x === ".." || x === "");

function watchProblems(w: unknown): string | null {
  if (!isObj(w) || !Number.isSafeInteger(w.files) || (w.files as number) < 0 || (w.trace !== "intact" && w.trace !== "rewritten")) return "watch: files, changed and trace are required";
  const c = w.changed;
  if (!Array.isArray(c) || !c.every(relativePath) || canonicalize(c) !== canonicalize([...new Set(c)].sort())) return "watch.changed: a sorted list of workspace paths";
  return null;
}

/** An outcome answers one earlier allowed call, once it has run at most once, with the status its event allows. */
function outcomeProblem(st: State, r: OutcomeRecord): string | null {
  if (!st.outcomes) return "an outcome record in a session that does not record outcomes";
  if (!Number.isSafeInteger(r.for_seq) || !st.outcomes.allowed.includes(r.for_seq)) return "the outcome does not answer an allowed call";
  if (!(r.event in STATUS_FOR) || !STATUS_FOR[r.event].includes(r.status)) return "the outcome's event and status do not match";
  const before = st.outcomes.status.get(r.for_seq);
  if (before && (FINAL.includes(before) || r.status === "permission_requested")) return `call ${r.for_seq} already has an outcome (${before})`;
  if (r.duration_ms !== null && (typeof r.duration_ms !== "number" || !Number.isFinite(r.duration_ms) || r.duration_ms < 0)) return "duration_ms is a number of milliseconds or null";
  if (r.error_digest !== null && (r.event !== "post_failure" || typeof r.error_digest !== "string" || !HEX64.test(r.error_digest))) return "error_digest is a digest, on a failure only, or null";
  return null;
}

function actionProblems(a: unknown): string[] {
  if (!isObj(a)) return ["action: expected an object"];
  const p: string[] = [];
  const sortedSet = (v: unknown, allowed: readonly string[] | null) => Array.isArray(v) && v.every((x) => typeof x === "string" && (!allowed || allowed.includes(x))) && canonicalize(v) === canonicalize([...new Set(v as string[])].sort());
  if (typeof a.tool !== "string" || typeof a.subject !== "string" || typeof a.target !== "string") p.push("action: tool, subject and target must be strings");
  if (!sortedSet(a.caps, CAPS)) p.push("action.caps: a sorted list of capabilities");
  if (!sortedSet(a.facts, FACTS)) p.push("action.facts: a sorted list of known facts");
  if (!sortedSet(a.hosts, null)) p.push("action.hosts: a sorted list of hosts");
  if (a.digest !== null && (typeof a.digest !== "string" || !HEX64.test(a.digest))) p.push("action.digest: null or a sha256 digest");
  return p;
}

export type Replay = { state: State | null; start: StartRecord | null; close: CloseRecord | null; head: string; problems: string[] };

/**
 * Checks the chain and recomputes every decision, the close record and its verdict. Problems name the record;
 * after a wrong decision it carries on with the recomputed one, so one edit is reported once, not cascaded.
 */
export function replay(records: unknown[]): Replay {
  const problems: string[] = [];
  let s: State | null = null;
  let start: StartRecord | null = null;
  let close: CloseRecord | null = null;
  let prev = GENESIS;
  let lastAt = "";
  records.forEach((raw, i) => {
    const at = `record ${i}`;
    if (!isObj(raw)) return problems.push(`${at}: not an object`);
    const r = raw as TraceRecord;
    if (r.seq !== i) problems.push(`${at}: seq is ${String(r.seq)}, expected ${i}`);
    if (r.prev !== prev) problems.push(`${at}: does not link to the record before it (the chain is broken)`);
    if (typeof r.hash !== "string" || recordHash(r) !== r.hash) problems.push(`${at}: its hash does not match its content (edited after it was written)`);
    prev = typeof r.hash === "string" ? r.hash : prev;
    if (!isIso(r.at) || r.at < lastAt) problems.push(`${at}: its time is missing or earlier than the record before it`);
    else lastAt = r.at;
    if (close) return problems.push(`${at}: written after the session closed`);
    if (i === 0) {
      if (r.kind !== "start") return problems.push(`${at}: the trace does not open with a start record`);
      const b = budgetProblems(r.budgets);
      if (!relativeUp(r.root)) b.push("root: the workspace, as ../ steps up from the session folder");
      if (!relativePath(r.policy?.path)) b.push("policy.path: a path inside the workspace");
      if (r.outcomes !== undefined && r.outcomes !== true) b.push("outcomes: true when present");
      let digestOk = false;
      try {
        digestOk = policyDigest(parsePolicy(r.policy?.content)) === r.policy.digest;
      } catch {
        b.push("policy.content is not a valid policy");
      }
      if (!digestOk) b.push("policy.digest does not match policy.content");
      if (r.policy?.boundary && r.policy.boundary.policy_sha256 !== r.policy.digest) b.push("the bound Boundary proof names a different policy");
      if (r.lease !== undefined) b.push(...leaseProblems(r.lease).map((x) => `lease: ${x}`));
      if (r.breaker !== undefined && (!relativePath(r.breaker) || r.lease === undefined)) b.push("breaker: a path inside the workspace, in a session with a lease");
      if (b.length) return problems.push(...b.map((x) => `${at}: ${x}`));
      start = r;
      s = initState(r);
      return;
    }
    if (!s) return;
    const st: State = s;
    if (r.kind === "policy") {
      let ok = false;
      try {
        ok = policyDigest(parsePolicy(r.content)) === r.digest;
      } catch {
        /* reported below */
      }
      if (!ok) return problems.push(`${at}: the policy record's content is not a valid policy matching its digest`);
      if (st.boundary) problems.push(`${at}: the policy changed in a session bound to a Boundary proof`);
      st.policy = r.content;
      st.policies.push(r.digest);
    } else if (r.kind === "revocation") {
      const rp = revocationProblem(st, r.notice);
      if (rp) return problems.push(`${at}: ${rp}`);
      applyRevocation(st, r.notice);
    } else if (r.kind === "action") {
      const ap = actionProblems(r.action);
      if (ap.length) return problems.push(...ap.map((x) => `${at}: ${x}`));
      const err = r.findings?.length === 1 && (ERRORS as readonly string[]).includes(r.findings[0]?.code as string) ? (r.findings[0] as Finding).code : null;
      const d = err ? decideError(st, err) : decide(st, r.action, r.at);
      const got = { decision: r.decision, findings: r.findings, halt: r.halt, cost: r.cost };
      if (canonicalize(got) !== canonicalize(d)) problems.push(`${at}: the recorded decision does not follow from the policy and the session: recorded ${String(r.decision)}${codesOf(r.findings)}, recomputed ${d.decision}${codesOf(d.findings)}`);
      if (r.call_ref !== undefined && (!st.outcomes || (r.call_ref !== null && (typeof r.call_ref !== "string" || !HEX64.test(r.call_ref))))) problems.push(`${at}: call_ref is a digest or null, and only in sessions that record outcomes`);
      apply(st, r.action, d, r.at, r.seq);
    } else if (r.kind === "outcome") {
      const op = outcomeProblem(st, r);
      if (op) return problems.push(`${at}: ${op}`);
      st.outcomes?.status.set(r.for_seq, r.status);
    } else if (r.kind === "close") {
      if (!(CLOSE_REASONS as readonly string[]).includes(r.reason)) problems.push(`${at}: unknown close reason`);
      if (r.reason === "wall_clock" && Date.parse(r.at) - Date.parse(st.started_at) < st.budgets.max_wall_ms) problems.push(`${at}: closed for the wall clock before the wall-clock budget was spent`);
      const wp = watchProblems(r.watch);
      if (wp) return problems.push(`${at}: ${wp}`);
      if (r.reason === "tampered" && !watchBroken(r.watch)) problems.push(`${at}: closed as tampered, but the watch records no change`);
      const sum = closeSummary(st, r.reason, r.at, r.watch);
      if (canonicalize({ verdict: r.verdict, usage: r.usage, counts: r.counts, outcomes: r.outcomes }) !== canonicalize(sum)) problems.push(`${at}: the recorded verdict or counts do not follow from the trace, which gives ${sum.verdict.result}${sum.verdict.halt ? ` (${sum.verdict.halt})` : ""}`);
      close = r;
    } else problems.push(`${at}: unknown record kind`);
  });
  if (!records.length) problems.push("the trace is empty");
  return { state: s, start, close, head: prev, problems };
}

const codesOf = (f: unknown): string => (Array.isArray(f) && f.length ? ` (${f.map((x: Finding) => x?.code + (x?.approved !== undefined ? " approved" : "")).join(", ")})` : "");
