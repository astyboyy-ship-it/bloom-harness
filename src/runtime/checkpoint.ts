/**
 * Signed checkpoints of a session's trace head (opt-in): a small object a third party (a "witness") can countersign,
 * and anyone can verify offline. A checkpoint says "this session's hash-chained trace had `size` records ending in
 * `head` at `at`". Once a witness holds a countersigned checkpoint, the session's owner cannot later hand over a
 * trace that rewrites or drops any of those records without the mismatch showing (`extendsCheckpoint`).
 *
 * Limits, stated plainly: a checkpoint proves nothing about records written after it, and a witness only attests that
 * it saw this checkpoint at its time, not that it read the trace. Nothing here publishes checkpoints or talks to a
 * witness: the exchange is files. Witness signatures are Ed25519 only (no post-quantum cosignature). Built and tested
 * against fixture sessions, not verified with a live third-party witness service.
 */
import { agilityProblems, algFields, cosign } from "../agility.ts";
import { HEX64, hashOf, isIso, without } from "../canonical.ts";
import { DOMAIN, isPublicKey, isSignature, verifySignature, type Signer } from "../keys.ts";
import { replay } from "./decide.ts";

export const CHECKPOINT_SCHEMA = "bloom-harness-checkpoint/1";
export const MAX_WITNESSES = 16;

export type CheckpointBody = {
  schema: typeof CHECKPOINT_SCHEMA;
  session_id: string;
  /** How many trace records the head covers. */
  size: number;
  /** The hash of record `size - 1`, which chains back to every record before it. */
  head: string;
  /** Whether the session had closed when the checkpoint was taken. */
  closed: boolean;
  at: string;
  issuer: string;
  algs?: string[];
  cosigner_keys?: string[];
};
export type Witness = { key: string; at: string; signature: string };
export type Checkpoint = CheckpointBody & { digest: string; signature: string; cosignatures?: string[]; witnesses?: Witness[] };

const BODY = ["schema", "session_id", "size", "head", "closed", "at", "issuer"];
const OPTIONAL = ["algs", "cosigner_keys", "cosignatures", "witnesses"];
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const digestOf = (cp: Checkpoint): string => hashOf(without(cp, "digest", "signature", "cosignatures", "witnesses"));
/** What a witness signs: the checkpoint's digest, its own key and its own time, so a countersignature cannot be moved. */
const witnessHash = (digest: string, key: string, at: string): string => hashOf({ schema: `${CHECKPOINT_SCHEMA}#witness`, checkpoint: digest, key, at });

export class CheckpointError extends Error {}

/**
 * Signs the head of a trace. The whole trace is replayed first (chain and every decision); a trace that does not
 * verify is never checkpointed. An open session can be checkpointed: that is the point, mid-run.
 */
export function makeCheckpoint(records: unknown[], signer: Signer, at: string): Checkpoint {
  if (!isIso(at)) throw new CheckpointError("at: expected an ISO time");
  const rp = replay(records);
  if (rp.problems.length || !rp.start) throw new CheckpointError(`the trace does not verify, so no checkpoint was signed: ${rp.problems[0] ?? "no start record"}`);
  const last = records[records.length - 1] as { at: string };
  if (Date.parse(at) < Date.parse(last.at)) throw new CheckpointError("at: earlier than the last record it covers");
  const body: CheckpointBody = { schema: CHECKPOINT_SCHEMA, session_id: rp.start.session_id, size: records.length, head: rp.head, closed: rp.close !== null, at, issuer: signer.publicKey, ...algFields(signer) };
  const digest = hashOf(body);
  return { ...body, digest, signature: signer.sign(DOMAIN.checkpoint, digest), ...cosign(signer, DOMAIN.checkpoint, digest) };
}

/** Problems with the checkpoint itself and with each countersignature on it. Empty when everything verifies. */
function sealProblems(cp: unknown): string[] {
  if (!isObj(cp)) return ["checkpoint: expected an object"];
  const p: string[] = [];
  for (const k of BODY) if (!Object.hasOwn(cp, k)) p.push(`checkpoint.${k}: missing`);
  for (const k of ["digest", "signature"]) if (!Object.hasOwn(cp, k)) p.push(`checkpoint.${k}: missing`);
  for (const k of Object.keys(cp)) if (![...BODY, ...OPTIONAL, "digest", "signature"].includes(k)) p.push(`checkpoint.${k}: not a checkpoint field`);
  if (p.length) return p;
  if (cp.schema !== CHECKPOINT_SCHEMA) p.push(`checkpoint.schema: expected "${CHECKPOINT_SCHEMA}"`);
  if (typeof cp.session_id !== "string" || cp.session_id.length === 0 || cp.session_id.length > 128) p.push("checkpoint.session_id: expected 1 to 128 characters");
  if (!Number.isSafeInteger(cp.size) || (cp.size as number) < 1) p.push("checkpoint.size: expected a whole number of at least 1");
  if (typeof cp.head !== "string" || !HEX64.test(cp.head)) p.push("checkpoint.head: expected 64 hex characters");
  if (typeof cp.closed !== "boolean") p.push("checkpoint.closed: expected true or false");
  if (!isIso(cp.at)) p.push("checkpoint.at: expected an ISO time");
  if (!isPublicKey(cp.issuer)) p.push("checkpoint.issuer: expected an Ed25519 public key");
  if (typeof cp.digest !== "string" || !HEX64.test(cp.digest) || !isSignature(cp.signature)) p.push("checkpoint.digest/signature: malformed");
  if (p.length) return p;
  const c = cp as Checkpoint;
  if (digestOf(c) !== c.digest) return ["checkpoint.digest: does not match the checkpoint's content (edited after it was signed)"];
  if (!verifySignature(c.issuer, DOMAIN.checkpoint, c.digest, c.signature)) return ["checkpoint.signature: the issuer's signature does not verify"];
  p.push(...agilityProblems(c as unknown as Record<string, unknown>, DOMAIN.checkpoint, c.digest).map((x) => `checkpoint.${x}`));
  if (Object.hasOwn(c, "witnesses")) {
    if (!Array.isArray(c.witnesses) || c.witnesses.length > MAX_WITNESSES) return [...p, `checkpoint.witnesses: expected a list of at most ${MAX_WITNESSES}`];
    const seen = new Set<string>();
    c.witnesses.forEach((w, i) => {
      const at = `checkpoint.witnesses[${i}]`;
      if (!isObj(w) || Object.keys(w).sort().join(",") !== "at,key,signature") return p.push(`${at}: expected { key, at, signature }`);
      if (!isPublicKey(w.key) || !isIso(w.at) || !isSignature(w.signature)) return p.push(`${at}: malformed`);
      if (seen.has(w.key)) p.push(`${at}: this witness is listed twice`);
      seen.add(w.key);
      if (Date.parse(w.at) < Date.parse(c.at)) p.push(`${at}: countersigned before the checkpoint was taken`);
      if (!verifySignature(w.key, DOMAIN.witness, witnessHash(c.digest, w.key, w.at), w.signature)) p.push(`${at}: the witness's signature does not verify`);
    });
  }
  return p;
}

/**
 * A third party countersigns a checkpoint. It refuses a checkpoint that does not verify, or whose issuer it was not
 * told to expect. Returns a copy with the countersignature added; earlier countersignatures are kept.
 */
export function countersign(cp: unknown, witness: Signer, at: string, expectIssuer: string): Checkpoint {
  const p = sealProblems(cp);
  if (p.length) throw new CheckpointError(`the checkpoint does not verify, so it was not countersigned: ${p[0]}`);
  const c = cp as Checkpoint;
  if (c.issuer !== expectIssuer) throw new CheckpointError("the checkpoint is signed by a different key than the one expected");
  if (!isIso(at) || Date.parse(at) < Date.parse(c.at)) throw new CheckpointError("at: an ISO time no earlier than the checkpoint");
  if (c.witnesses?.some((w) => w.key === witness.publicKey)) throw new CheckpointError("this witness has already countersigned");
  const signature = witness.sign(DOMAIN.witness, witnessHash(c.digest, witness.publicKey, at));
  return { ...structuredClone(c), witnesses: [...(c.witnesses ?? []), { key: witness.publicKey, at, signature }] };
}

export type CheckpointTrust = {
  /** The key(s) allowed to have issued the checkpoint. */
  issuer: string[];
  /** Witness keys the verifier trusts. Countersignatures by other keys are checked but do not count. */
  witnesses?: string[];
  /** How many trusted witnesses must have countersigned. Default 0. */
  minWitnesses?: number;
};
export type CheckpointResult = { valid: boolean; problems: string[]; trustedWitnesses: string[] };

/** Verifies a checkpoint offline: its digest, the issuer's signature against the pinned keys, and its countersignatures. */
export function verifyCheckpoint(cp: unknown, trust: CheckpointTrust): CheckpointResult {
  const problems = sealProblems(cp);
  const trustedWitnesses: string[] = [];
  if (!problems.length) {
    const c = cp as Checkpoint;
    if (!trust.issuer.includes(c.issuer)) problems.push("checkpoint.issuer: not one of the trusted issuer keys");
    for (const w of c.witnesses ?? []) if (trust.witnesses?.includes(w.key)) trustedWitnesses.push(w.key);
  }
  const min = trust.minWitnesses ?? 0;
  if (!problems.length && trustedWitnesses.length < min) problems.push(`checkpoint.witnesses: ${trustedWitnesses.length} trusted countersignature(s), ${min} needed`);
  return { valid: problems.length === 0, problems, trustedWitnesses };
}

/**
 * Whether a trace handed over later is consistent with a checkpoint: the trace verifies on its own, belongs to the
 * same session, has at least `size` records, and record `size - 1` hashes to `head`. Because each record chains to
 * the one before it, any edit, removal or reordering of the first `size` records breaks this. Records after the
 * checkpoint are only as good as the trace's own chain. Call verifyCheckpoint on the checkpoint first.
 */
export function extendsCheckpoint(cp: Checkpoint, records: unknown[]): string[] {
  const rp = replay(records);
  const p = rp.problems.map((x) => `trace: ${x}`);
  if (rp.start && rp.start.session_id !== cp.session_id) p.push("trace: a different session from the checkpoint's");
  if (records.length < cp.size) p.push(`trace: ${records.length} records, fewer than the ${cp.size} the checkpoint covers (records were dropped)`);
  else if ((records[cp.size - 1] as { hash?: unknown })?.hash !== cp.head) p.push(`trace: record ${cp.size - 1} does not hash to the checkpoint's head (the history was rewritten)`);
  if (cp.closed && records.length !== cp.size) p.push("trace: records after a close the checkpoint saw");
  return p;
}
