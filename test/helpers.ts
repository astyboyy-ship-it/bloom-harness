import { hashOf, without } from "../src/canonical.ts";
import { Harness, type HarnessOptions } from "../src/harness.ts";
import { DOMAIN, signerFromSeed, type Signer } from "../src/keys.ts";
import { issueMandate, type Mandate, type MandateTerms } from "../src/mandate.ts";
import type { Receipt } from "../src/receipts.ts";
import { MemoryRevocations } from "../src/revocation.ts";
import { MemorySink } from "../src/sinks.ts";

/** Fixed test keys. The seeds are public: they sign nothing but test fixtures. */
export const K = {
  principal: signerFromSeed("11".repeat(32)),
  harness: signerFromSeed("22".repeat(32)),
  approver: signerFromSeed("33".repeat(32)),
  other: signerFromSeed("44".repeat(32)),
};

export const ISSUED = "2026-03-01T09:00:00.000Z";
export const EXPIRES = "2026-03-01T17:00:00.000Z";
export const DURING = new Date("2026-03-01T10:00:00.000Z");

/** A clock that moves forward `step` ms on every read, from `start`. */
export function clock(start = Date.parse(ISSUED) + 60_000, step = 1_000): () => Date {
  let t = start - step;
  return () => new Date((t += step));
}

export function terms(over: Partial<MandateTerms> = {}): MandateTerms {
  return {
    mandate_id: "test-run-1",
    purpose: "Unit tests",
    harness: K.harness.publicKey,
    approvers: [K.approver.publicKey],
    issued_at: ISSUED,
    expires_at: EXPIRES,
    tools: {
      "notes.read": { args: { id: { type: "string", max_length: 8 } }, max_calls: 5, cost_cents: 0, requires_approval: false },
      "email.send": {
        args: {
          to: { type: "string", max_length: 64 },
          subject: { type: "string", max_length: 80, optional: true },
          priority: { type: "string", max_length: 6, one_of: ["low", "high"], optional: true },
        },
        max_calls: 2,
        cost_cents: 10,
        requires_approval: false,
      },
      "payments.send": {
        args: { amount_cents: { type: "integer", min: 1, max: 10_000 }, memo: { type: "json", max_bytes: 64, optional: true }, urgent: { type: "boolean", optional: true } },
        max_calls: 3,
        cost_cents: 0,
        cost_arg: "amount_cents",
        requires_approval: true,
      },
    },
    limits: { max_calls: 6, max_spend_cents: 15_000, max_refusals: 3, max_failures: 1, timeout_ms: 200 },
    ...over,
  };
}

export const mandate = (over: Partial<MandateTerms> = {}, principal: Signer = K.principal): Mandate => issueMandate(terms(over), principal);

export function harnessFor(m: Mandate, o: Partial<HarnessOptions> = {}) {
  const opts: HarnessOptions = { mandate: m, principal: K.principal.publicKey, signer: K.harness, sink: new MemorySink(), revocations: new MemoryRevocations(), now: clock(), ...o };
  return { h: new Harness(opts), sink: opts.sink as MemorySink, revocations: opts.revocations as MemoryRevocations };
}

export const ok =
  (output: unknown = { done: true }) =>
  () => ({ ok: true as const, output });

/** Re-signs receipt `index` with `patch` applied, then re-links and re-signs every later one: a key holder's forgery. */
export function reseal(receipts: Receipt[], index: number, patch: Record<string, unknown>, signer: Signer): Receipt[] {
  const out = structuredClone(receipts);
  const sign = (body: Record<string, unknown>) => {
    const receipt_hash = hashOf(body);
    return { ...body, receipt_hash, harness_signature: signer.sign(body.receipt_type === "OUTCOME" ? DOMAIN.outcome : DOMAIN.authorization, receipt_hash) } as Receipt;
  };
  out[index] = sign({ ...without(out[index] as Receipt, "receipt_hash", "harness_signature"), ...patch });
  for (let i = index + 1; i < out.length; i++) out[i] = sign({ ...without(out[i] as Receipt, "receipt_hash", "harness_signature"), prev_hash: (out[i - 1] as Receipt).receipt_hash });
  return out;
}
