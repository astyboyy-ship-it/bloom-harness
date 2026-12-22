import type { RuntimeAction } from "./classify.ts";
import { APPROVABLE, type Decision } from "./decide.ts";

/**
 * What a person adds to the policy's approvals to let one blocked call through. The hook's block message, `audit`
 * and `bloom-harness approval` all build their lines here, so the three always print the same entry for the same
 * call. An entry names a code, the call's subject and its digest: it approves that exact call and nothing else.
 */
export type ApprovalEntry = { code: string; subject: string; digest: string };
/** `cannot` says why there is no entry: the codes no approval lifts, or a digest withheld. Null when entries exist. */
export type ApprovalView = { entries: ApprovalEntry[]; cannot: string | null };

export function approvalsFor(action: RuntimeAction, d: Decision): ApprovalView {
  if (d.decision === "allow") return { entries: [], cannot: null };
  // A payment whose approval is used up needs one more line, for the same call.
  const open = d.findings.filter((f) => f.approved === undefined).map((f) => (f.code === "APPROVAL_USED" ? "SPEND_UNAPPROVED" : f.code));
  const hard = open.filter((c) => !(APPROVABLE as readonly string[]).includes(c));
  if (hard.length) return { entries: [], cannot: hard.join(", ") };
  if (!action.digest) return { entries: [], cannot: "the input carried a credential, so the call has no digest to approve" };
  return { entries: open.map((code) => ({ code, subject: action.subject, digest: action.digest as string })), cannot: null };
}

/** One paste-ready line for the policy's approvals list. Every value is JSON-escaped; `<why>` is for the person. */
export const entryLine = (e: ApprovalEntry): string => `{"code": ${JSON.stringify(e.code)}, "subject": ${JSON.stringify(e.subject)}, "digest": ${JSON.stringify(e.digest)}, "reason": "<why>"}`;
