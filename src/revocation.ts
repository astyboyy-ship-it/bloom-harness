import { hashOf, HEX64, isIso } from "./canonical.ts";
import { AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, agilityProblems, algFields, cosign, type Pin, withoutSeal } from "./agility.ts";
import { DOMAIN, isPublicKey, verifySignature, type Signer } from "./keys.ts";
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
  // A company notice revokes every mandate its key signed as principal (see the company breaker below).
  if (n.notice_type === COMPANY_NOTICE) {
    const p = companyNoticeProblems(n);
    if (!p.length && n.company !== m.principal) p.push("it is signed by another company key than the mandate's principal");
    return p;
  }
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

/**
 * The company-wide circuit breaker: one notice, signed by a company key, that stops every agent and every session
 * under that key from `revoked_at` on. "Under" means a mandate whose principal is that key (the mandate kernel), and
 * a runtime session run under a Boundary lease that key signed (`run --lease ... --breaker <file>`). It is checked
 * before every call: the kernel halts with REVOKED, the runtime hook halts with LEASE_REVOKED. The same notice is
 * evidence offline: verifyRun takes it as `revocation`, and a runtime trace records each notice it saw.
 *
 * It names no mandate and no lease on purpose: revoking a company's authority should not need a list of everything
 * it ever signed. It cannot be taken back; a company that resumes signs new mandates and leases with a new key.
 */
export const COMPANY_NOTICE = "BLOOM_HARNESS_COMPANY_REVOCATION";
export type CompanyNoticeBody = { notice_type: typeof COMPANY_NOTICE; version: 1; company: string; revoked_at: string; reason: string };
export type CompanyNotice = CompanyNoticeBody & { algs?: string[]; cosigner_keys?: string[]; notice_hash: string; company_signature: string; cosignatures?: string[] };
const COMPANY_FIELDS = ["notice_type", "version", "company", "revoked_at", "reason", "notice_hash", "company_signature"];

export function revokeCompany(company: Signer, at: Date, reason: string): CompanyNotice {
  const body = { notice_type: COMPANY_NOTICE, version: 1, company: company.publicKey, revoked_at: at.toISOString(), reason: reason.slice(0, 500), ...algFields(company) } as CompanyNoticeBody;
  const notice_hash = hashOf(body);
  return { ...body, notice_hash, company_signature: company.sign(DOMAIN.revocation, notice_hash), ...cosign(company, DOMAIN.revocation, notice_hash) };
}

/** Shape, hash and signature by the key the notice names. Whose key that must be is the caller's check. */
export function companyNoticeProblems(n: unknown): string[] {
  if (!isObj(n)) return ["the notice is not an object"];
  const p: string[] = [];
  fields(p, n, "notice", [...COMPANY_FIELDS, ...AGILITY_BODY_FIELDS, ...AGILITY_SEAL_FIELDS], COMPANY_FIELDS);
  if (n.notice_type !== COMPANY_NOTICE || n.version !== 1) p.push("it is not a version 1 company revocation notice");
  if (!isPublicKey(n.company)) p.push("company: expected a public key");
  if (!isIso(n.revoked_at)) p.push("revoked_at: expected an ISO time");
  if (typeof n.reason !== "string") p.push("reason: expected text");
  if (typeof n.notice_hash !== "string" || !HEX64.test(n.notice_hash)) p.push("notice_hash: expected 64 hex characters");
  if (p.length) return p;
  let hash = "";
  try {
    hash = hashOf(withoutSeal(n, "notice_hash", "company_signature"));
  } catch {
    return ["the notice is not plain JSON"];
  }
  if (hash !== n.notice_hash) p.push("notice_hash does not match the notice");
  else if (!verifySignature(n.company, DOMAIN.revocation, hash, n.company_signature)) p.push("the company's signature does not verify");
  else p.push(...agilityProblems(n, DOMAIN.revocation, hash));
  return p;
}

/**
 * The earliest time a verified notice revokes `company`, among notices read from a shared registry, or null. A
 * notice for another company, or one whose signature fails, is not this company's revocation and is passed over:
 * anyone can write to a registry, but only the company key can revoke. A registry that cannot be read is the
 * caller's to treat as unknown (the kernel then refuses the call).
 */
export function companyRevokedAt(notices: unknown[], company: string): { at: string; notice: CompanyNotice } | null {
  let best: { at: string; notice: CompanyNotice } | null = null;
  for (const n of notices) {
    if (!isObj(n) || n.company !== company || companyNoticeProblems(n).length) continue;
    const c = n as CompanyNotice;
    if (!best || Date.parse(c.revoked_at) < Date.parse(best.at)) best = { at: c.revoked_at, notice: c };
  }
  return best;
}

/**
 * The breaker as the kernel's RevocationSource for one mandate: before every call it reads the registry (`read`, for
 * example the lines of a shared JSON Lines file) and reports the company revocation of the mandate's principal, or
 * what `also` reports for the mandate itself, whichever comes first. If `read` throws, so does this, and the
 * harness records UNKNOWN and refuses the call (fail closed).
 */
export function companySource(mandate: Mandate, read: () => unknown[], also?: RevocationSource): RevocationSource {
  return {
    async revokedAt(mandate_id: string): Promise<string | null> {
      const own = also ? await also.revokedAt(mandate_id) : null;
      const co = mandate_id === mandate.mandate_id ? companyRevokedAt(read(), mandate.principal) : null;
      if (own === null) return co?.at ?? null;
      if (co === null || !isIso(own)) return own;
      return Date.parse(co.at) < Date.parse(own) ? co.at : own;
    },
  };
}
