import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { judge, signClaim, type CheckerEntry, type Claim, type ClaimBody, type Signer as ClaimSigner } from "../vendor/bloom-claim/src/bloom-claim.js";
import { canonicalize } from "./canonical.ts";
import { PACKET_MD, verifyHarnessProof, type Proof } from "./runtime/packet.ts";
import { TRACE } from "./runtime/session.ts";

/**
 * The Harness adapter to the shared claim kernel (vendor/bloom-claim): a runtime session's signed packet becomes a
 * bloom-claim/1 claim, `conduct.in_policy`, about that session. The claim carries the packet itself (the proof, the
 * trace and the rendered packet) in `inputs`, so the checker below needs nothing but the claim: it re-verifies the
 * packet with Harness's own verifier (verifyHarnessProof, the same code `bloom-harness verify` runs) and reports:
 *
 *   chain.intact       the proof's signature, its pinned signer, the sha256 of both files and the trace's hash chain;
 *   calls.in_policy    every recorded decision, recomputed from the policy, the lease and the records before it,
 *                      and the counts and verdict recomputed from the trace (an allowed call outside the policy or
 *                      the lease fails here);
 *   session.closed     `run` closed the session and its watch saw nothing change out of band;
 *   budget.not_spent   no call, cost or wall-clock budget halted the session;
 *   lease.held         the lease the session ran under was not revoked by its company key;
 *   value.matches      the claim's subject and value are what the packet says.
 *
 * Who is trusted to have signed the packet: the keys in context.harnessTrust, or else the claim's own issuer (so a
 * claim signed with the same key as the packet is pinned by the kernel's trustedIssuers). A claim issued by anyone
 * else over a packet signed by an unpinned key fails chain.intact. The checker is pure and offline.
 */
export const CONDUCT_PREDICATE = "conduct.in_policy";

/** The code that judges: this file and the runtime verifier it calls, hashed at load like agility's checkerOf. */
const JUDGING = ["claim.ts", "canonical.ts", "keys.ts", "agility.ts", "sinks.ts", ...["packet", "decide", "lease", "policy", "classify", "outcomes", "session", "firewall"].map((f) => `runtime/${f}.ts`)];
const SRC = dirname(fileURLToPath(import.meta.url));
const checkerSha = (() => {
  const h = createHash("sha256");
  for (const f of [...JUDGING].sort()) h.update(`${f}\0${createHash("sha256").update(readFileSync(join(SRC, f))).digest("hex")}\n`);
  return h.digest("hex");
})();

export type ConductValue = { verdict: string; allowed: number; blocked: number; policy: string; lease: string | null };
export type ConductInputs = { proof: Proof; files: { [TRACE]: string; [PACKET_MD]: string } };

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const BUDGET = ["BUDGET_CALLS", "BUDGET_COST", "BUDGET_WALL"];
/** Problems the verifier reports when a recorded decision, count or verdict does not follow from the trace. */
const DECISION = /recorded decision does not follow|recorded verdict or counts do not follow|recorded verdict does not follow|session, policy or budgets in the proof do not match/;

export const valueOf = (p: Proof): ConductValue => ({ verdict: p.verdict.result, allowed: p.counts.allowed, blocked: p.counts.blocked, policy: p.policy.digests[0] as string, lease: p.policy.lease?.lease_id ?? null });

function run(claim: ClaimBody, context: Record<string, unknown>): { checks: { id: string; ok: boolean }[] } {
  const inputs = claim.inputs as ConductInputs | undefined;
  const proof = isObj(inputs) && isObj(inputs.proof) ? (inputs.proof as Proof) : null;
  const files = isObj(inputs) && isObj(inputs.files) ? (inputs.files as Record<string, unknown>) : {};
  const trust = Array.isArray(context.harnessTrust) ? (context.harnessTrust as string[]) : [claim.issuer];
  const r = proof ? verifyHarnessProof(proof, trust, (name) => (typeof files[name] === "string" ? Buffer.from(files[name] as string, "utf8") : null)) : null;
  const decisionProblems = r ? r.problems.filter((x) => DECISION.test(x)) : [];
  const chainOk = !!r && r.problems.length === decisionProblems.length;
  const verified = !!r && r.ok;
  const v = verified ? (proof as Proof) : null;
  return {
    checks: [
      { id: "chain.intact", ok: chainOk },
      { id: "calls.in_policy", ok: verified },
      { id: "session.closed", ok: !!v && v.session.closed_at !== null && v.verdict.result !== "TAMPERED" && v.verdict.result !== "INCOMPLETE" },
      { id: "budget.not_spent", ok: !!v && !BUDGET.includes(v.verdict.halt ?? "") },
      { id: "lease.held", ok: !!v && v.verdict.halt !== "LEASE_REVOKED" },
      { id: "value.matches", ok: !!v && claim.subject?.sha256 === v.digest && canonicalize(claim.value) === canonicalize(valueOf(v)) },
    ],
  };
}

/** The checker registry entry, for registry(...) and verifyClaim / verifyBundle. */
export const CONDUCT_CHECKER: CheckerEntry = { name: "bloom.harness.conduct", version: "1.0.0", sha256: checkerSha, predicates: [CONDUCT_PREDICATE], run };

/**
 * A signed runtime packet as a claim. The signer is a kernel signer (bloom-claim's signerFromPem or signerFromSeed);
 * the same Ed25519 key that signed the packet gives a claim that verifies with no extra trust list. The verdict is
 * what the checker finds, never what the caller wants: a packet over budget is signed HELD:budget.not_spent.
 */
export function proofToClaim(proof: Proof, signer: ClaimSigner, o: { trace: string; packet: string; at?: string; prev?: string; harnessTrust?: string[] }): Claim {
  const fields = {
    subject: { kind: "harness-session", sha256: proof.digest, label: `session ${proof.session.id}` },
    predicate: CONDUCT_PREDICATE,
    value: valueOf(proof),
    evidence: [{ sha256: proof.digest, ref: "harness-proof.json" }, ...proof.artifacts.map((a) => ({ sha256: a.sha256, ref: a.path }))],
    inputs: { proof, files: { [TRACE]: o.trace, [PACKET_MD]: o.packet } },
  };
  const candidate = { ...fields, issuer: signer.publicKey } as unknown as ClaimBody;
  const j = judge(CONDUCT_CHECKER, candidate, o.harnessTrust ? { harnessTrust: o.harnessTrust } : {});
  return signClaim({ ...fields, ...j }, signer, { ...(o.at ? { at: o.at } : {}), ...(o.prev ? { prev: o.prev } : {}) });
}
