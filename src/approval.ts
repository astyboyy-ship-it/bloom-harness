import { actionHash, type Action } from "./action.ts";
import { hashOf, HEX64, isIso } from "./canonical.ts";
import { AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, agilityProblems, algFields, cosign, withoutSeal } from "./agility.ts";
import { DOMAIN, isPublicKey, verifySignature, type Signer } from "./keys.ts";
import { pinFor, type Mandate } from "./mandate.ts";
import { fields, isObj } from "./shape.ts";

/**
 * A human decision on one exact action under one mandate, signed by an approver the mandate names. It binds the
 * action's hash (mandate, action_id, tool and arguments), so it cannot approve a different amount, a different
 * tool or a second run of the same action: an action_id runs at most once per mandate.
 */
export type ApprovalBody = {
  approval_type: "BLOOM_HARNESS_APPROVAL";
  version: 1;
  mandate_hash: string;
  action_hash: string;
  approver: string;
  decision: "APPROVE" | "DECLINE";
  issued_at: string;
  algs?: string[];
  cosigner_keys?: string[];
};
export type Approval = ApprovalBody & { approval_hash: string; approver_signature: string; cosignatures?: string[] };

const FIELDS = ["approval_type", "version", "mandate_hash", "action_hash", "approver", "decision", "issued_at", "approval_hash", "approver_signature"];

export function approve(mandate: Mandate, action: Action, approver: Signer, decision: "APPROVE" | "DECLINE" = "APPROVE", at: Date = new Date()): Approval {
  const body: ApprovalBody = {
    approval_type: "BLOOM_HARNESS_APPROVAL",
    version: 1,
    mandate_hash: mandate.mandate_hash,
    action_hash: actionHash(mandate.mandate_hash, action),
    approver: approver.publicKey,
    decision,
    issued_at: at.toISOString(),
    ...algFields(approver),
  };
  const approval_hash = hashOf(body);
  return { ...body, approval_hash, approver_signature: approver.sign(DOMAIN.approval, approval_hash), ...cosign(approver, DOMAIN.approval, approval_hash) };
}

/**
 * Why this approval does not cover this action under this mandate at `now`; empty when it does. A DECLINE is a
 * valid decision, not a problem: the clamp reads it and refuses the action as HUMAN_DECLINED.
 */
export function approvalProblems(a: unknown, mandate: Mandate, action_hash: string, now: Date): string[] {
  if (!isObj(a)) return ["the approval is not an object"];
  const p: string[] = [];
  fields(p, a, "approval", [...FIELDS, ...AGILITY_BODY_FIELDS, ...AGILITY_SEAL_FIELDS], FIELDS);
  if (a.approval_type !== "BLOOM_HARNESS_APPROVAL" || a.version !== 1) p.push("it is not a version 1 approval");
  if (a.decision !== "APPROVE" && a.decision !== "DECLINE") p.push("decision: expected APPROVE or DECLINE");
  if (!isIso(a.issued_at)) p.push("issued_at: expected an ISO time");
  if (!isPublicKey(a.approver)) p.push("approver: expected a public key");
  for (const k of ["mandate_hash", "action_hash", "approval_hash"]) if (typeof a[k] !== "string" || !HEX64.test(a[k] as string)) p.push(`${k}: expected 64 hex characters`);
  if (p.length) return p;
  let hash = "";
  try {
    hash = hashOf(withoutSeal(a, "approval_hash", "approver_signature"));
  } catch {
    return ["the approval is not plain JSON"];
  }
  if (hash !== a.approval_hash) p.push("approval_hash does not match the approval");
  else if (!verifySignature(a.approver, DOMAIN.approval, hash, a.approver_signature)) p.push("the approver's signature does not verify");
  else p.push(...agilityProblems(a, DOMAIN.approval, hash, "optional", typeof a.approver === "string" ? pinFor(mandate, a.approver) : null));
  if (!mandate.approvers.includes(a.approver as string)) p.push("the approver is not one of the mandate's approvers");
  if (a.mandate_hash !== mandate.mandate_hash) p.push("it approves an action under another mandate");
  if (a.action_hash !== action_hash) p.push("it approves a different action (the action_hash does not match)");
  const t = Date.parse(a.issued_at as string);
  if (t < Date.parse(mandate.issued_at)) p.push("it was signed before the mandate was issued");
  if (t > now.getTime()) p.push("it is dated after the call");
  return p;
}
