import { generateKeyPairSync } from "node:crypto";
import { hashOf } from "../src/canonical.ts";
import { signerFromSeed, type Signer } from "../src/keys.ts";
import { LEASE_DOMAIN, LEASE_SCHEMA, leaseKey, type Lease } from "../src/runtime/lease.ts";

/**
 * Synthetic Boundary leases for the tests: the same bytes `bloom-boundary lease issue` writes (a body, its canonical
 * digest, an Ed25519 signature over "BLOOM-BOUNDARY-LEASE-v1\n" + digest). test/runtime-lease.test.ts also checks a
 * lease that Boundary itself issued, when that repository is checked out beside this one.
 */
export const D = (c: string): string => c.repeat(64);
/** A fixed "company" key: the operator key that issues leases (and, in H4, revokes them). */
export const COMPANY = signerFromSeed("c0".repeat(32));
export const OTHER = signerFromSeed("0e".repeat(32));
export const pemOf = (): string => generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }).toString();

export type LeaseTerms = Partial<Pick<Lease, "lease_id" | "not_before" | "not_after" | "tools" | "allowed_scopes" | "max_spend_usd" | "epoch">> & { lock?: string };

export function makeLease(signer: Signer = COMPANY, t: LeaseTerms = {}): Lease {
  const lease_id = t.lease_id ?? "task-42";
  const parent = { schema: "bloom-boundary-proof/1", digest: t.lock ?? D("1") };
  const epoch = t.epoch ?? 0;
  const body = {
    schema: LEASE_SCHEMA,
    lease_id,
    idempotency_key: leaseKey(parent.digest, lease_id),
    parent,
    lock: { digest: t.lock ?? D("1"), intent_hash: D("2"), epoch },
    epoch,
    not_before: t.not_before ?? "2026-01-01T00:00:00.000Z",
    not_after: t.not_after ?? "2030-01-01T00:00:00.000Z",
    tools: t.tools ?? [{ name: "search", digest: D("3"), scopes: ["tickets:read"] }],
    allowed_scopes: t.allowed_scopes ?? ["tickets:read"],
    max_spend_usd: t.max_spend_usd ?? 0,
    signer: { kind: "key-file", label: "Ed25519 key file (--key)", public_key: signer.publicKey },
  };
  const digest = hashOf(body);
  return { ...body, digest, signature: signer.sign(LEASE_DOMAIN as never, digest) } as Lease;
}
