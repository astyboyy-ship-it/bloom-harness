// @bloom-exchange/claim: the bloom-claim/1 kernel, the contract checker and the helpers that tie them together.
export * from "./bloom-claim.js";
export * as contract from "./contract-checks.js";
import { judge, registry, signClaim } from "./bloom-claim.js";
import { candidateFrom, contractChecker } from "./contract-checks.js";

/**
 * The verify-first pipeline for one contract field: readers propose, the checker decides, the issuer signs.
 * Returns a sealed claim whose verdict is ADMITTED or HELD:<check>. Nothing a reader says is trusted: the value,
 * the quotes and the agreement are all re-checked against the pages in `sources`.
 */
export function admitContractField({ subject, predicate, readers, inputs, sources, siblings = [] }, signer, opts = {}) {
  const refs = siblings.filter((c) => c?.subject?.sha256 === subject.sha256 && c.predicate !== predicate).map((c) => c.hash);
  const withRefs = refs.length ? { ...(inputs ?? {}), cross_refs: refs } : inputs;
  const candidate = candidateFrom({ subject, predicate, readers, inputs: withRefs });
  const decided = judge(contractChecker, candidate, { sources, siblings });
  return signClaim({ ...candidate, ...decided }, signer, opts);
}

/** A registry holding the contract checker plus any others (Gate, Harness, Boundary, Exchange adapters). */
export const defaultRegistry = (...more) => registry(contractChecker, ...more);
