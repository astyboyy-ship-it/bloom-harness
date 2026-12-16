import { hashOf, HEX64, isIso } from "./canonical.ts";
import { AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, agilityProblems, algFields, cosign, type Pin, withoutSeal } from "./agility.ts";
import { DOMAIN, verifySignature, type Signer } from "./keys.ts";
import { pinFor, type Mandate } from "./mandate.ts";
import { fields, isObj } from "./shape.ts";

/**
 * Revocation, two ways. Live: the harness reads a RevocationSource before every call, and a call that cannot read
 * it is refused (fail closed). Offline: the principal signs a RevocationNotice, and the verifier checks that no call
 * was permitted at or after its time, which catches a harness whose registry lagged behind the principal.
 */
export interface RevocationSource {
  /** When the mandate was revoked (an ISO time), or null. May throw: the harness treats that as unknown. */
  revokedAt(mandate_id: string): string | null | Promise<string | null>;
}

/** For tests and single-process runs. A production source reads a shared registry. */
export class MemoryRevocations implements RevocationSource {
  readonly #at = new Map<string, string>();
  revoke(mandate_id: string, at: Date): void {
    if (!this.#at.has(mandate_id)) this.#at.set(mandate_id, at.toISOString());
  }
  revokedAt(mandate_id: string): string | null {
    return this.#at.get(mandate_id) ?? null;
  }
}

export type RevocationNoticeBody = {
  notice_type: "BLOOM_HARNESS_REVOCATION";
  version: 1;
  mandate_id: string;
  mandate_hash: string;
  revoked_at: string;
  principal: string;
};
export type RevocationNotice = RevocationNoticeBody & { algs?: string[]; cosigner_keys?: string[]; notice_hash: string; principal_signature: string; cosignatures?: string[] };

const FIELDS = ["notice_type", "version", "mandate_id", "mandate_hash", "revoked_at", "principal", "notice_hash", "principal_signature"];

/** The principal's signed statement that the mandate is revoked from `at` on. */
export function revokeMandate(m: Mandate, principal: Signer, at: Date): RevocationNotice {
  if (principal.publicKey !== m.principal) throw new Error("revokeMandate: only the mandate's principal can revoke it");
  const body = { notice_type: "BLOOM_HARNESS_REVOCATION", version: 1, mandate_id: m.mandate_id, mandate_hash: m.mandate_hash, revoked_at: at.toISOString(), principal: m.principal, ...algFields(principal) } as RevocationNoticeBody;
  const notice_hash = hashOf(body);
  return { ...body, notice_hash, principal_signature: principal.sign(DOMAIN.revocation, notice_hash), ...cosign(principal, DOMAIN.revocation, notice_hash) };
}

export function noticeProblems(n: unknown, m: Mandate, pin: Pin | null = pinFor(m, m.principal)): string[] {
  if (!isObj(n)) return ["the notice is not an object"];
  const p: string[] = [];
  fields(p, n, "notice", [...FIELDS, ...AGILITY_BODY_FIELDS, ...AGILITY_SEAL_FIELDS], FIELDS);
  if (n.notice_type !== "BLOOM_HARNESS_REVOCATION" || n.version !== 1) p.push("it is not a version 1 revocation notice");
  if (!isIso(n.revoked_at)) p.push("revoked_at: expected an ISO time");
  if (typeof n.notice_hash !== "string" || !HEX64.test(n.notice_hash)) p.push("notice_hash: expected 64 hex characters");
  if (p.length) return p;
  let hash = "";
  try {
    hash = hashOf(withoutSeal(n, "notice_hash", "principal_signature"));
  } catch {
    return ["the notice is not plain JSON"];
  }
  if (hash !== n.notice_hash) p.push("notice_hash does not match the notice");
  else if (!verifySignature(n.principal, DOMAIN.revocation, hash, n.principal_signature)) p.push("the principal's signature does not verify");
  else p.push(...agilityProblems(n, DOMAIN.revocation, hash, "optional", pin));
  if (n.principal !== m.principal) p.push("it is not signed by the mandate's principal");
  if (n.mandate_hash !== m.mandate_hash || n.mandate_id !== m.mandate_id) p.push("it revokes another mandate");
  return p;
}
