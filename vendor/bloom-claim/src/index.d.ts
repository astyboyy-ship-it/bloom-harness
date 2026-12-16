export * from "./bloom-claim.js";
export * as contract from "./contract-checks.js";
import type { Claim, CheckerEntry, Reader, Signer } from "./bloom-claim.js";
export function admitContractField(
  input: { subject: { kind: string; sha256: string; label?: string }; predicate: string; readers: Reader[]; inputs?: unknown; sources: Record<string, { pages: string[] }>; siblings?: Claim[] },
  signer: Signer,
  opts?: { at?: string; prev?: string },
): Claim;
export function defaultRegistry(...more: CheckerEntry[]): Map<string, CheckerEntry>;
