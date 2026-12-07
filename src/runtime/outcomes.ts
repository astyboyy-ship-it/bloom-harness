import { createHash } from "node:crypto";

/**
 * What happened to an allowed call after the harness allowed it. "allow" is a policy decision, not a fact about
 * the call: Claude Code's own permission rules can still refuse it, it can fail, or it can be interrupted. Claude
 * Code reports each case through its own hook (observed on 2.1.334):
 *
 * - PostToolUse: the call ran (matched by tool_use_id);
 * - PostToolUseFailure: it ran and failed, or was interrupted (is_interrupt), matched by tool_use_id;
 * - PermissionRequest: Claude Code asked for permission (no tool_use_id: matched by the call's digest). If nothing
 *   follows, the host did not permit the call: in a non-interactive session it cannot ask anyone.
 *
 * `bloom-harness record-outcome` writes one outcome record per event. At close each allowed call has a final
 * status: executed, failed, interrupted, host_denied (permission asked, never run) or unknown (no event reached the
 * harness). Outcomes are evidence only: they never change a decision, and budgets stay charged at decision time.
 */
export const OUTCOME_EVENTS = { PostToolUse: "post", PostToolUseFailure: "post_failure", PermissionRequest: "permission_request" } as const;
export type OutcomeEvent = (typeof OUTCOME_EVENTS)[keyof typeof OUTCOME_EVENTS];
export type OutcomeStatus = "executed" | "failed" | "interrupted" | "permission_requested";
/** The statuses each event can record. */
export const STATUS_FOR: Record<OutcomeEvent, readonly OutcomeStatus[]> = { post: ["executed"], post_failure: ["failed", "interrupted"], permission_request: ["permission_requested"] };
/** A call with one of these has run: no later outcome may be recorded for it. */
export const FINAL: readonly OutcomeStatus[] = ["executed", "failed", "interrupted"];

export type OutcomeCounts = { executed: number; failed: number; interrupted: number; host_denied: number; unknown: number };

/** The trace keeps a digest of Claude Code's tool_use_id, enough to match an outcome to its call. */
export const callRef = (toolUseId: string): string => createHash("sha256").update(`bloom-harness:tool_use_id:${toolUseId}`, "utf8").digest("hex");

/** The final status of every allowed call, counted. A permission asked for and never followed by a run is host_denied. */
export function countOutcomes(allowed: number[], status: Map<number, OutcomeStatus>): OutcomeCounts {
  const c: OutcomeCounts = { executed: 0, failed: 0, interrupted: 0, host_denied: 0, unknown: 0 };
  for (const seq of allowed) {
    const s = status.get(seq);
    if (s === "executed" || s === "failed" || s === "interrupted") c[s]++;
    else if (s === "permission_requested") c.host_denied++;
    else c.unknown++;
  }
  return c;
}

/** "executed 1, failed 0, interrupted 0, host denied 1, unknown 2" */
export const outcomeText = (c: OutcomeCounts): string => `executed ${c.executed}, failed ${c.failed}, interrupted ${c.interrupted}, host denied ${c.host_denied}, unknown ${c.unknown}`;
