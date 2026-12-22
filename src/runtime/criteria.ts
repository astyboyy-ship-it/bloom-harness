import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { AcceptanceError, before, H64, readCriteria, type Criteria, type Criterion, type Signer as ResultSigner } from "../acceptance.cjs";
import { checkResults, resultLine, writeResults, type ResultSet } from "../evaluation.cjs";
import { UsageError } from "./args.ts";
import type { ActionRecord, CriteriaRef } from "./decide.ts";
import type { Proof } from "./packet.ts";
import { TOOL } from "./session.ts";

/**
 * Harness under an auditor's signed acceptance criteria (`--criteria`, ../acceptance.cjs). The session records the
 * criteria's SHA-256 in its first record, Boundary is run again under the same file, `packet --results` signs one
 * EvaluationResult per harness.* criterion, and `verify` works each one out again from the proof and the trace.
 */
export type Bound = { criteria: Criteria; sha256: string };

/** now = null checks past evidence: the session's own times are compared with the criteria's dates instead. */
export function loadCriteria(file: string | undefined, trust: string[], cwd: string, now: string | null): Bound | null {
  if (Boolean(file) !== trust.length > 0) throw new UsageError("--criteria and --criteria-trust <the auditor's public key> go together");
  if (!file) return null;
  let bytes: Buffer;
  try {
    bytes = readFileSync(resolve(cwd, file));
  } catch {
    throw new UsageError("--criteria cannot be read");
  }
  try {
    return readCriteria(bytes, trust, now);
  } catch (e) {
    if (e instanceof AcceptanceError) throw new UsageError(e.message);
    throw e;
  }
}
export const refOf = (b: Bound): CriteriaRef => ({ id: b.criteria.criteria_id, version: b.criteria.version, sha256: b.sha256 });

/** What each harness.* criterion observes, read from the proof and the trace it was recomputed from. */
export function harnessFacts(p: Pick<Proof, "verdict" | "usage" | "counts" | "session">, actions: ActionRecord[], c: Criterion): { observed: unknown; detail?: string } {
  const s = p.session;
  switch (c.check) {
    case "harness.verdict":
      return { observed: p.verdict.result, ...(p.verdict.halt && { detail: `halted: ${p.verdict.halt}` }) };
    case "harness.blocked_calls": {
      const code = c.params?.code ?? "";
      const codes = Object.entries(p.counts.by_code).map(([k, n]) => `${k} ${n}`).join(", ");
      return { observed: code === "ANY" ? p.counts.blocked : (p.counts.by_code[code] ?? 0), ...(codes && { detail: `blocked: ${codes}` }) };
    }
    case "harness.usage":
      return { observed: p.usage[c.params?.budget as "calls" | "cost" | "wall_ms"] ?? null };
    case "harness.decision_point":
      return { observed: s.decision_point ?? "local" };
    case "harness.config_drift": {
      const k = s.boundary_checks;
      if (!k) return { observed: null, detail: "Boundary was not run again during the session" };
      if (!k.at_close && !k.failed.length) return { observed: null, detail: "Boundary was not run again before the session closed" };
      return { observed: k.failed.length, detail: k.failed.length ? k.failed.map((f) => `${f.when}: ${f.findings.map((x) => `${x.code} ${x.subject}`).join(", ")}`).join("; ") : `${k.made} checks passed` };
    }
    case "harness.unexplained_changes": {
      const w = s.workspace;
      if (!w || "error" in w) return { observed: null, detail: w ? w.error : "only a decision service lists the workspace's changes" };
      const named = new Set(actions.filter((a) => a.decision === "allow" && a.action.caps.includes("write")).map((a) => a.action.target));
      const open = w.changed.filter((f) => !named.has(f));
      // A shell or an MCP write can change any file and names none, so nothing can be said about the rest.
      const blind = actions.filter((a) => a.decision === "allow" && (a.action.caps.includes("exec") || (a.action.caps.includes("write") && a.action.tool.startsWith("mcp__")))).length;
      if (open.length && blind) return { observed: null, detail: `${open.length} changed files that no allowed write names, and ${blind} allowed calls (shell or MCP) that could have changed them` };
      return { observed: open.length, detail: open.length ? open.slice(0, 20).join("; ") : `${w.changed.length} changed files, each named by an allowed write` };
    }
    default:
      return { observed: null, detail: "this version of bloom-harness does not evaluate this check" };
  }
}

const setOf = (b: Bound, dir: string, file: string, p: Proof, actions: ActionRecord[]): ResultSet => ({
  dir, criteria: b.criteria, criteria_sha256: b.sha256, tool: "harness", version: TOOL.version, evidence: [{ file, signer: p.signer.public_key }],
  subject: { tree: null }, facts: (c) => harnessFacts(p, actions, c),
});

export function writeHarnessResults(b: Bound, dir: string, file: string, p: Proof, actions: ActionRecord[], signer: ResultSigner): string[] {
  try {
    return writeResults(setOf(b, dir, file, p, actions), signer).map(resultLine);
  } catch (e) {
    if (e instanceof AcceptanceError) throw new UsageError(e.message);
    throw e;
  }
}

/** Why a sound proof was not made under these criteria; empty when it was. `b` null compares the SHA-256 alone. */
export function criteriaProblems(p: Proof, actions: ActionRecord[], b: Bound | null, sha: string, results: string | null, file: string): string[] {
  if (!H64.test(sha)) return ["--criteria-sha256 takes 64 hex characters"];
  const made = p.session.criteria?.sha256 ?? null;
  if (made !== sha) return [`CRITERIA_MISMATCH: the session ran under ${made ? `criteria ${made.slice(0, 12)}` : "no criteria"}, not ${sha.slice(0, 12)}`];
  if (!b) return [];
  const { created_at: from, expires_at: to } = b.criteria;
  const out = [p.session.started_at, p.issued_at].filter((t) => before(t, from) || !before(t, to)).map((t) => `CRITERIA_TIME: it was made at ${t}, outside the criteria's dates (${from} to ${to})`);
  return out.length || !results ? out : checkResults(setOf(b, results, file, p, actions), [p.signer.public_key]);
}
