// bloom-claim/1: one signed claim format and one offline verifier kernel for every Bloom product.
//
// Plain JavaScript (ES modules), no dependencies beyond node:crypto, so the same file runs in bloom-exchange
// (TypeScript, vitest), bloom-harness, bloom-boundary and bloom-scout (Node's own TypeScript) and bloom-gate
// (plain JavaScript). The other repositories carry a byte-identical copy under vendor/bloom-claim/ and a test that
// pins its SHA-256, so the copies can never drift silently.
//
// The rule it encodes: readers, models, agents and rules may PROPOSE anything; a claim reaches a person, an agent or
// a settlement only when a fixed, model-free checker re-runs offline and reaches the same verdict.
//
// A claim, as stored (every member except the seal is hashed and signed):
//   schema         "bloom-claim/1"
//   subject        { kind, sha256, label? }   the thing the claim is about: a PDF, a git tree, a room, an agent key
//   predicate      dotted lower-case name, e.g. "contract.notice_period", "tests.pass", "deal.within_mandates"
//   value          any plain JSON; null means "not stated" (only an absence proof may admit it)
//   evidence       [{ sha256, span?, quote?, page?, ref? }]   where the value came from
//   inputs         optional plain JSON the checker needs to replay a derivation (e.g. a start date and a term)
//   readers        optional [{ id, family, value, quote?, span? }]   which independent readers proposed what
//   checker        { name, version, sha256 }   the exact code that judged it (same shape as crypto-agility's checker)
//   checks         [{ id, ok }]   the named checks the checker ran, in order
//   verdict        "ADMITTED" or "HELD:<check id>"   a hold always names the check that failed
//   tier           "consistent" | "reconciled" | "human_reviewed" | "dual_human"
//   issuer         Ed25519 public key, base64url (43 characters)
//   at             RFC 3339 time with milliseconds, UTC
//   prev           SHA-256 of the issuer's previous claim, or 64 zeros
//   algs, cosigner_keys   crypto-agility fields (see the crypto-agility README); optional
// Seal (beside the body):
//   hash           SHA-256 of the canonical JSON of the body
//   signature      Ed25519 over "BLOOM-CLAIM-v1\n" + hash, base64url
//   cosignatures   optional post-quantum signatures over the same message, one per extra alg
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";

export const SCHEMA = "bloom-claim/1";
export const DOMAIN = "BLOOM-CLAIM-v1";
export const KERNEL_VERSION = "1.0.0";
export const GENESIS = "0".repeat(64);
export const TIERS = Object.freeze(["consistent", "reconciled", "human_reviewed", "dual_human"]);
export const BODY_FIELDS = Object.freeze([
  "schema", "subject", "predicate", "value", "evidence", "inputs", "readers", "checker", "checks", "verdict", "tier",
  "issuer", "at", "prev", "algs", "cosigner_keys",
]);
export const SEAL_FIELDS = Object.freeze(["hash", "signature", "cosignatures"]);

const HEX64 = /^[0-9a-f]{64}$/;
const PREDICATE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const VERDICT = /^(ADMITTED|HELD:[a-z][a-z0-9_.-]*)$/;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const PUBLIC_KEY = /^[A-Za-z0-9_-]{43}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX_DEPTH = 64;
const MAX_EVIDENCE = 64;
const MAX_READERS = 16;

// ---------------------------------------------------------------------------------------------------------------
// Canonical JSON (byte for byte the encoding of bloom-exchange core/canonical.ts and bloom-harness canonical.ts)
// ---------------------------------------------------------------------------------------------------------------

export class ClaimError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new ClaimError("NOT_PLAIN_JSON", "non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : canonicalize(v))).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
  }
  throw new ClaimError("NOT_PLAIN_JSON", `${typeof value} is not JSON`);
}

/** Refuses anything that would hash differently from how it serializes (Date, Map, class instances, getters). */
export function assertPlainJson(value, path = "$", depth = 0) {
  if (depth > MAX_DEPTH) throw new ClaimError("NOT_PLAIN_JSON", `${path}: nested deeper than ${MAX_DEPTH} levels`);
  if (value === null || value === undefined || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new ClaimError("NOT_PLAIN_JSON", `${path}: non-finite number`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertPlainJson(v, `${path}[${i}]`, depth + 1));
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new ClaimError("NOT_PLAIN_JSON", `${path}: not a plain object`);
    for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
      if (!d.enumerable) continue;
      if (d.get || d.set) throw new ClaimError("NOT_PLAIN_JSON", `${path}.${k}: accessor property`);
      assertPlainJson(d.value, `${path}.${k}`, depth + 1);
    }
    return;
  }
  throw new ClaimError("NOT_PLAIN_JSON", `${path}: ${typeof value} is not JSON`);
}

export const sha256Hex = (data) => createHash("sha256").update(data).digest("hex");
export const hashOf = (value) => {
  assertPlainJson(value);
  return sha256Hex(canonicalize(value));
};

// ---------------------------------------------------------------------------------------------------------------
// Keys: Ed25519 as a raw public key in base64url, signatures over domain + "\n" + hash (as every Bloom repo does)
// ---------------------------------------------------------------------------------------------------------------

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const canonicalB64 = (s, bytes, shape) =>
  typeof s === "string" && shape.test(s) && Buffer.from(s, "base64url").length === bytes && Buffer.from(s, "base64url").toString("base64url") === s;
export const isPublicKey = (s) => canonicalB64(s, 32, PUBLIC_KEY);
export const isSignature = (s) => canonicalB64(s, 64, SIGNATURE);
export const signingMessage = (hash) => `${DOMAIN}\n${hash}`;

function signerOf(key, cosigner) {
  const { x } = createPublicKey(key).export({ format: "jwk" });
  return { publicKey: x, sign: (message) => sign(null, Buffer.from(message, "utf8"), key).toString("base64url"), cosigner };
}
export const newSigner = () => signerOf(generateKeyPairSync("ed25519").privateKey);
export function signerFromSeed(seedHex) {
  if (!/^[0-9a-f]{64}$/i.test(String(seedHex))) throw new ClaimError("BAD_SEED", "the seed must be 64 hex characters");
  return signerOf(createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(seedHex, "hex")]), format: "der", type: "pkcs8" }));
}
export function signerFromPem(pem) {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new ClaimError("BAD_KEY", "an Ed25519 private key is needed");
  return signerOf(key);
}
export function verifyEd25519(publicKey, message, signature) {
  if (!isPublicKey(publicKey) || !isSignature(signature)) return false;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" });
    return verify(null, Buffer.from(message, "utf8"), key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Crypto-agility (same rules as the crypto-agility patches): algs[0] is Ed25519, at most one post-quantum cosigner
// ---------------------------------------------------------------------------------------------------------------

export const PRIMARY_ALG = "Ed25519";
export const SECOND_ALGS = Object.freeze({
  "ML-DSA-44": "ml-dsa-44", "ML-DSA-65": "ml-dsa-65", "ML-DSA-87": "ml-dsa-87",
  "SLH-DSA-SHA2-128s": "slh-dsa-sha2-128s", "SLH-DSA-SHA2-256s": "slh-dsa-sha2-256s",
  "SLH-DSA-SHAKE-128s": "slh-dsa-shake-128s", "SLH-DSA-SHAKE-256s": "slh-dsa-shake-256s",
});

export function runtimeSupports(alg) {
  if (alg === PRIMARY_ALG) return true;
  if (!SECOND_ALGS[alg]) return false;
  try {
    generateKeyPairSync(SECOND_ALGS[alg]);
    return true;
  } catch {
    return false;
  }
}

/** A post-quantum cosigner (Node 24.7+ on OpenSSL 3.5). Throws where the runtime cannot make the key. */
export function newCosigner(alg = "ML-DSA-65") {
  if (!SECOND_ALGS[alg]) throw new ClaimError("UNKNOWN_ALG", `unknown signature algorithm "${alg}"`);
  let privateKey;
  try {
    ({ privateKey } = generateKeyPairSync(SECOND_ALGS[alg]));
  } catch {
    throw new ClaimError("ALG_UNSUPPORTED", `this runtime cannot make ${alg} keys (Node 24.7+ on OpenSSL 3.5 can)`);
  }
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).toString("base64url");
  return { alg, publicKey, sign: (message) => sign(null, Buffer.from(message, "utf8"), privateKey).toString("base64url") };
}

/** The same Ed25519 signer, plus a post-quantum cosigner whose signature every claim it signs will also carry. */
export const withCosigner = (signer, cosigner) => ({ publicKey: signer.publicKey, sign: signer.sign, cosigner });

function verifyCosignature(alg, publicKey, message, signature) {
  if (!SECOND_ALGS[alg] || !runtimeSupports(alg)) return false;
  if (typeof publicKey !== "string" || !B64URL.test(publicKey) || typeof signature !== "string" || !B64URL.test(signature)) return false;
  try {
    const key = createPublicKey({ key: Buffer.from(publicKey, "base64url"), format: "der", type: "spki" });
    if (key.asymmetricKeyType !== SECOND_ALGS[alg]) return false;
    return verify(null, Buffer.from(message, "utf8"), key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Making and signing claims
// ---------------------------------------------------------------------------------------------------------------

export const isIso = (s) => typeof s === "string" && ISO_MS.test(s) && !Number.isNaN(Date.parse(s)) && new Date(s).toISOString() === s;
export const tierRank = (t) => TIERS.indexOf(t);
export const tierAtLeast = (have, need) => tierRank(have) >= 0 && tierRank(need) >= 0 && tierRank(have) >= tierRank(need);
export const isAdmitted = (claim) => claim?.verdict === "ADMITTED";
export const heldCheck = (claim) => (typeof claim?.verdict === "string" && claim.verdict.startsWith("HELD:") ? claim.verdict.slice(5) : null);

/** The body a claim's hash and signatures cover: every member except the seal, in canonical order. */
export function bodyOf(claim) {
  const out = {};
  for (const k of Object.keys(claim)) if (!SEAL_FIELDS.includes(k)) out[k] = claim[k];
  return out;
}
export const claimHash = (claim) => hashOf(bodyOf(claim));

/**
 * Seals a claim body: fills schema, issuer, at, prev and the agility fields, then hashes and signs it.
 * `signer` is { publicKey, sign(message), cosigner? } as newSigner() returns.
 */
export function signClaim(fields, signer, { at = new Date().toISOString(), prev = GENESIS } = {}) {
  const body = { ...fields, schema: SCHEMA, issuer: signer.publicKey, at: fields.at ?? at, prev: fields.prev ?? prev };
  if (signer.cosigner) {
    body.algs = [PRIMARY_ALG, signer.cosigner.alg];
    body.cosigner_keys = [signer.cosigner.publicKey];
  }
  const problems = bodyProblems(body);
  if (problems.length) throw new ClaimError("BAD_CLAIM", `cannot sign: ${problems.join("; ")}`);
  const hash = hashOf(body);
  const message = signingMessage(hash);
  const sealed = { ...body, hash, signature: signer.sign(message) };
  if (signer.cosigner) sealed.cosignatures = [signer.cosigner.sign(message)];
  return sealed;
}

/** Signs a sequence of claims from one issuer, each pointing at the hash of the one before (a hash chain). */
export function signChain(fieldsList, signer, { at, prev = GENESIS } = {}) {
  const out = [];
  let last = prev;
  for (const fields of fieldsList) {
    const c = signClaim({ ...fields, prev: last }, signer, { at });
    out.push(c);
    last = c.hash;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Structural checks
// ---------------------------------------------------------------------------------------------------------------

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isNonEmptyString = (v, max = 4096) => typeof v === "string" && v.length > 0 && v.length <= max;

function checkerProblems(c, path) {
  if (!isObj(c)) return [`${path} must be { name, version, sha256 }`];
  const p = [];
  if (!isNonEmptyString(c.name, 128)) p.push(`${path}.name must be a non-empty string`);
  if (!isNonEmptyString(c.version, 64)) p.push(`${path}.version must be a non-empty string`);
  if (typeof c.sha256 !== "string" || !HEX64.test(c.sha256)) p.push(`${path}.sha256 must be 64 lower-case hex characters`);
  for (const k of Object.keys(c)) if (!["name", "version", "sha256"].includes(k)) p.push(`${path}.${k} is not a checker field`);
  return p;
}

/** Every problem with a claim body's shape, or [] when it is well formed. Never throws. */
export function bodyProblems(body) {
  const p = [];
  if (!isObj(body)) return ["a claim must be a JSON object"];
  try {
    assertPlainJson(body);
  } catch (e) {
    return [`not plain JSON: ${e.message}`];
  }
  for (const k of Object.keys(body)) if (!BODY_FIELDS.includes(k) && !SEAL_FIELDS.includes(k)) p.push(`unknown field "${k}"`);
  if (body.schema !== SCHEMA) p.push(`schema must be "${SCHEMA}"`);
  if (!isObj(body.subject)) p.push("subject must be { kind, sha256 }");
  else {
    if (!isNonEmptyString(body.subject.kind, 64)) p.push("subject.kind must be a non-empty string");
    if (typeof body.subject.sha256 !== "string" || !HEX64.test(body.subject.sha256)) p.push("subject.sha256 must be 64 lower-case hex characters");
    for (const k of Object.keys(body.subject)) if (!["kind", "sha256", "label"].includes(k)) p.push(`subject.${k} is not a subject field`);
    if (body.subject.label !== undefined && !isNonEmptyString(body.subject.label, 512)) p.push("subject.label must be a short string");
  }
  if (typeof body.predicate !== "string" || !PREDICATE.test(body.predicate) || body.predicate.length > 128) p.push("predicate must be dotted lower-case, e.g. contract.notice_period");
  if (!("value" in body)) p.push("value is required (null means not stated)");
  if (!Array.isArray(body.evidence) || body.evidence.length > MAX_EVIDENCE) p.push(`evidence must be an array of at most ${MAX_EVIDENCE}`);
  else
    body.evidence.forEach((e, i) => {
      if (!isObj(e)) return void p.push(`evidence[${i}] must be an object`);
      if (typeof e.sha256 !== "string" || !HEX64.test(e.sha256)) p.push(`evidence[${i}].sha256 must be 64 hex characters`);
      if (e.span !== undefined && !(Array.isArray(e.span) && e.span.length === 2 && e.span.every(Number.isSafeInteger) && e.span[0] >= 0 && e.span[1] >= e.span[0]))
        p.push(`evidence[${i}].span must be [start, end] with 0 <= start <= end`);
      if (e.quote !== undefined && !isNonEmptyString(e.quote, 8192)) p.push(`evidence[${i}].quote must be a non-empty string`);
      if (e.page !== undefined && !(Number.isSafeInteger(e.page) && e.page >= 1)) p.push(`evidence[${i}].page must be a page number from 1`);
      for (const k of Object.keys(e)) if (!["sha256", "span", "quote", "page", "ref"].includes(k)) p.push(`evidence[${i}].${k} is not an evidence field`);
    });
  if (body.readers !== undefined) {
    if (!Array.isArray(body.readers) || body.readers.length > MAX_READERS) p.push(`readers must be an array of at most ${MAX_READERS}`);
    else
      body.readers.forEach((r, i) => {
        if (!isObj(r) || !isNonEmptyString(r.id, 128) || !isNonEmptyString(r.family, 128) || !("value" in r)) p.push(`readers[${i}] must be { id, family, value }`);
      });
  }
  p.push(...checkerProblems(body.checker, "checker"));
  if (!Array.isArray(body.checks) || body.checks.some((c) => !isObj(c) || !isNonEmptyString(c.id, 64) || typeof c.ok !== "boolean")) p.push("checks must be [{ id, ok }]");
  if (typeof body.verdict !== "string" || !VERDICT.test(body.verdict)) p.push('verdict must be "ADMITTED" or "HELD:<check>"');
  else if (Array.isArray(body.checks)) {
    const failed = body.checks.find((c) => c && c.ok === false);
    if (body.verdict === "ADMITTED" && failed) p.push(`verdict ADMITTED but check "${failed.id}" failed`);
    if (body.verdict !== "ADMITTED" && (!failed || `HELD:${failed.id}` !== body.verdict)) p.push("a HELD verdict must name the first failed check");
  }
  if (!TIERS.includes(body.tier)) p.push(`tier must be one of ${TIERS.join(", ")}`);
  if (!isPublicKey(body.issuer)) p.push("issuer must be an Ed25519 public key in base64url");
  if (!isIso(body.at)) p.push("at must be an ISO time with milliseconds, UTC");
  if (typeof body.prev !== "string" || !HEX64.test(body.prev)) p.push("prev must be 64 hex characters");
  if (body.algs !== undefined) {
    if (!Array.isArray(body.algs) || body.algs.length < 1 || body.algs.length > 2 || body.algs[0] !== PRIMARY_ALG) p.push(`algs must start with "${PRIMARY_ALG}" and hold at most 2 entries`);
    else if (body.algs.length === 2 && !SECOND_ALGS[body.algs[1]]) p.push(`unknown signature algorithm "${body.algs[1]}"`);
    const extra = Array.isArray(body.algs) ? body.algs.length - 1 : 0;
    if (extra > 0 && !(Array.isArray(body.cosigner_keys) && body.cosigner_keys.length === extra)) p.push("cosigner_keys must hold one key per extra alg");
    if (extra === 0 && body.cosigner_keys !== undefined) p.push("cosigner_keys without a second alg");
  } else if (body.cosigner_keys !== undefined) p.push("cosigner_keys without algs");
  return p;
}

/**
 * Every problem with a sealed claim: shape, hash, Ed25519 signature and any post-quantum cosignature. A known
 * post-quantum algorithm this runtime cannot check is a problem (fail closed), never skipped.
 */
export function sealProblems(claim) {
  const p = bodyProblems(claim);
  if (p.length) return p;
  let hash;
  try {
    hash = claimHash(claim);
  } catch (e) {
    return [`cannot hash: ${e.message}`];
  }
  if (claim.hash !== hash) return ["hash does not match the body (the claim was changed after signing)"];
  const message = signingMessage(hash);
  if (!verifyEd25519(claim.issuer, message, claim.signature)) p.push("Ed25519 signature does not verify");
  const extra = Array.isArray(claim.algs) ? claim.algs.slice(1) : [];
  if (claim.cosignatures !== undefined && extra.length === 0) p.push("cosignatures without a second alg");
  extra.forEach((alg, i) => {
    const sig = Array.isArray(claim.cosignatures) ? claim.cosignatures[i] : undefined;
    if (sig === undefined) p.push(`missing ${alg} cosignature`);
    else if (!runtimeSupports(alg)) p.push(`${alg} cannot be checked on this runtime (refused, not skipped)`);
    else if (!verifyCosignature(alg, claim.cosigner_keys[i], message, sig)) p.push(`${alg} cosignature does not verify`);
  });
  return p;
}

/** Problems with a chain of claims from one issuer: each prev must be the hash of the claim before it. */
export function chainProblems(claims, { start = GENESIS } = {}) {
  const p = [];
  let prev = start;
  claims.forEach((c, i) => {
    if (c?.prev !== prev) p.push(`claim ${i}: prev does not link to the claim before it`);
    if (i > 0 && c?.issuer !== claims[0]?.issuer) p.push(`claim ${i}: a different issuer in one chain`);
    prev = c?.hash;
  });
  return p;
}

// ---------------------------------------------------------------------------------------------------------------
// The verifier: re-run the registered checker offline and require the same verdict
// ---------------------------------------------------------------------------------------------------------------

/**
 * A checker registry entry: { name, version, sha256, predicates: string[], run(claim, context) -> { checks, verdict, tier? } }.
 * `run` must be pure: the same claim and context give the same result on any machine, with no model and no network.
 */
export function registry(...entries) {
  const map = new Map();
  for (const e of entries.flat()) {
    if (checkerProblems({ name: e.name, version: e.version, sha256: e.sha256 }, "checker").length || typeof e.run !== "function")
      throw new ClaimError("BAD_CHECKER", `checker "${e?.name}" needs name, version, sha256 and run()`);
    map.set(`${e.name}@${e.version}`, e);
  }
  return map;
}

/** Runs a registered checker over a candidate and returns the body fields it decides: checks, verdict and tier. */
export function judge(entry, candidate, context = {}) {
  const r = entry.run(candidate, context);
  const checks = r.checks.map((c) => ({ id: c.id, ok: c.ok === true }));
  const failed = checks.find((c) => !c.ok);
  return {
    checker: { name: entry.name, version: entry.version, sha256: entry.sha256 },
    checks,
    verdict: failed ? `HELD:${failed.id}` : "ADMITTED",
    tier: r.tier ?? "consistent",
  };
}

/**
 * Verifies one claim offline. Status is one of:
 *   REJECTED   the seal or shape is wrong, the issuer is not trusted, the checker is unknown or another version, or
 *              re-running the checker gave a different verdict or tier
 *   ADMITTED   the seal holds and the re-run checker admitted it
 *   HELD       the seal holds and the re-run checker held it, naming the failed check
 *   UNCHECKED  the seal holds but no checker registry was given (allowed only when asked: { allowUnchecked: true })
 */
export function verifyClaim(claim, { checkers, context = {}, trustedIssuers, allowUnchecked = false } = {}) {
  const problems = sealProblems(claim);
  if (problems.length) return { status: "REJECTED", problems };
  if (trustedIssuers && !trustedIssuers.includes(claim.issuer)) return { status: "REJECTED", problems: ["issuer is not in the trusted list"] };
  if (!checkers) {
    return allowUnchecked
      ? { status: "UNCHECKED", problems: [], verdict: claim.verdict }
      : { status: "REJECTED", problems: ["no checker registry given, and unchecked claims were not allowed"] };
  }
  const entry = checkers.get(`${claim.checker.name}@${claim.checker.version}`);
  if (!entry) return { status: "REJECTED", problems: [`checker ${claim.checker.name}@${claim.checker.version} is not registered`] };
  if (entry.sha256 !== claim.checker.sha256) return { status: "REJECTED", problems: ["checker hash differs from the registered code"] };
  if (entry.predicates && !entry.predicates.includes(claim.predicate)) return { status: "REJECTED", problems: [`checker ${entry.name} does not judge ${claim.predicate}`] };
  let again;
  try {
    again = judge(entry, claim, context);
  } catch (e) {
    return { status: "REJECTED", problems: [`checker threw: ${e.message}`] };
  }
  if (again.verdict !== claim.verdict) return { status: "REJECTED", problems: [`re-run verdict ${again.verdict} differs from the claim's ${claim.verdict}`] };
  if (canonicalize(again.checks) !== canonicalize(claim.checks)) return { status: "REJECTED", problems: ["re-run checks differ from the claim's"] };
  if (tierRank(claim.tier) > tierRank(again.tier) && !(entry.allowsHigherTier && entry.allowsHigherTier(claim, context)))
    return { status: "REJECTED", problems: [`claimed tier ${claim.tier} is above what the checks support (${again.tier})`] };
  return { status: claim.verdict === "ADMITTED" ? "ADMITTED" : "HELD", problems: [], verdict: claim.verdict, tier: claim.tier };
}

/** Verifies a bundle: every claim, plus each issuer's hash chain. */
export function verifyBundle(claims, options = {}) {
  const results = claims.map((c) => ({ hash: c?.hash, predicate: c?.predicate, ...verifyClaim(c, options) }));
  const byIssuer = new Map();
  for (const c of claims) {
    if (!c || typeof c !== "object") continue;
    if (!byIssuer.has(c.issuer)) byIssuer.set(c.issuer, []);
    byIssuer.get(c.issuer).push(c);
  }
  const chain = [];
  if (options.checkChains !== false) for (const [issuer, list] of byIssuer) for (const q of chainProblems(list)) chain.push(`${String(issuer).slice(0, 8)}…: ${q}`);
  const counts = { ADMITTED: 0, HELD: 0, REJECTED: 0, UNCHECKED: 0 };
  for (const r of results) counts[r.status]++;
  return { ok: counts.REJECTED === 0 && chain.length === 0, counts, results, chain };
}

// ---------------------------------------------------------------------------------------------------------------
// Requirements: how a mandate, a lease or a payment condition asks for claims
// ---------------------------------------------------------------------------------------------------------------

/**
 * A requirement: { predicate, subject_sha256?, min_tier?, value? } where value is one of
 *   { eq: x } | { in: [..] } | { gte: n } | { lte: n } | { after: "YYYY-MM-DD" } | { before: "YYYY-MM-DD" } | { not_null: true }
 * Durations ({ n, unit }) compare in days; dates compare as YYYY-MM-DD strings.
 */
export function requirementProblems(req) {
  const p = [];
  if (!isObj(req)) return ["a requirement must be an object"];
  if (typeof req.predicate !== "string" || !PREDICATE.test(req.predicate)) p.push("requirement.predicate must be a dotted predicate");
  if (req.subject_sha256 !== undefined && !HEX64.test(String(req.subject_sha256))) p.push("requirement.subject_sha256 must be 64 hex characters");
  if (req.min_tier !== undefined && !TIERS.includes(req.min_tier)) p.push(`requirement.min_tier must be one of ${TIERS.join(", ")}`);
  if (req.value !== undefined) {
    const ks = isObj(req.value) ? Object.keys(req.value) : [];
    if (ks.length !== 1 || !["eq", "in", "gte", "lte", "after", "before", "not_null"].includes(ks[0])) p.push("requirement.value must hold exactly one of eq, in, gte, lte, after, before, not_null");
  }
  for (const k of Object.keys(req)) if (!["predicate", "subject_sha256", "min_tier", "value", "label"].includes(k)) p.push(`requirement.${k} is not a requirement field`);
  return p;
}

export const durationDays = (v) => {
  if (!isObj(v) || typeof v.n !== "number") return null;
  const per = { day: 1, days: 1, week: 7, weeks: 7, month: 30, months: 30, year: 365, years: 365 }[v.unit];
  return per ? v.n * per : null;
};
const comparable = (v) => (typeof v === "number" ? v : durationDays(v));

export function valueMeets(value, test) {
  if (!test) return true;
  if ("eq" in test) return canonicalize(value) === canonicalize(test.eq);
  if ("in" in test) return Array.isArray(test.in) && test.in.some((x) => canonicalize(x) === canonicalize(value));
  if ("not_null" in test) return value !== null && value !== undefined;
  if ("gte" in test) return comparable(value) !== null && comparable(value) >= test.gte;
  if ("lte" in test) return comparable(value) !== null && comparable(value) <= test.lte;
  if ("after" in test) return typeof value === "string" && value > test.after;
  if ("before" in test) return typeof value === "string" && value < test.before;
  return false;
}

/**
 * Whether a set of already verified claims meets every requirement. `verified` is [{ claim, status }] (from
 * verifyBundle results zipped with the claims), so this never re-verifies and never trusts an unverified claim.
 * Returns { ok, missing: [{ requirement, reason }], used: [hash] }.
 */
export function meetsRequirements(requirements, verified, { now } = {}) {
  const missing = [];
  const used = [];
  for (const req of requirements) {
    const bad = requirementProblems(req);
    if (bad.length) {
      missing.push({ requirement: req, reason: bad.join("; ") });
      continue;
    }
    const test = req.value && "after" in req.value && req.value.after === "$now" ? { after: (now ?? new Date().toISOString()).slice(0, 10) } : req.value;
    const candidates = verified.filter(({ claim, status }) => status === "ADMITTED" && claim.predicate === req.predicate && (!req.subject_sha256 || claim.subject.sha256 === req.subject_sha256));
    if (candidates.length === 0) {
      missing.push({ requirement: req, reason: "no admitted claim for this predicate" });
      continue;
    }
    const tiered = candidates.filter(({ claim }) => tierAtLeast(claim.tier, req.min_tier ?? "consistent"));
    if (tiered.length === 0) {
      missing.push({ requirement: req, reason: `admitted, but below tier ${req.min_tier}` });
      continue;
    }
    const hit = tiered.find(({ claim }) => valueMeets(claim.value, test));
    if (!hit) {
      missing.push({ requirement: req, reason: "admitted, but the value does not meet the requirement" });
      continue;
    }
    used.push(hit.claim.hash);
  }
  return { ok: missing.length === 0, missing, used };
}

// ---------------------------------------------------------------------------------------------------------------
// Human review: a held claim becomes human_reviewed only through a second signed claim by a person's key
// ---------------------------------------------------------------------------------------------------------------

export const REVIEW_CHECKER = Object.freeze({ name: "bloom.review", version: "1.0.0", sha256: sha256Hex("bloom.review/1: a person's signed confirm or fix of one claim") });

/** A person's signed decision on a claim: { decision: "confirm" | "fix", claim: hash, fixed_value? }. */
export function reviewClaim(claim, reviewer, { decision = "confirm", fixedValue, at, prev } = {}) {
  if (!["confirm", "fix"].includes(decision)) throw new ClaimError("BAD_REVIEW", 'decision must be "confirm" or "fix"');
  return signClaim(
    {
      subject: claim.subject,
      predicate: claim.predicate,
      value: decision === "fix" ? (fixedValue ?? null) : claim.value,
      evidence: claim.evidence,
      inputs: { review_of: claim.hash, decision },
      checker: { ...REVIEW_CHECKER },
      checks: [{ id: "person_signed", ok: true }],
      verdict: "ADMITTED",
      tier: "human_reviewed",
      ...(at ? { at } : {}),
      ...(prev ? { prev } : {}),
    },
    reviewer,
  );
}

/** The registry entry for reviews: admits a review only when its issuer is a listed reviewer key. */
export function reviewChecker(reviewerKeys) {
  return {
    ...REVIEW_CHECKER,
    run: (claim) => ({ checks: [{ id: "person_signed", ok: reviewerKeys.includes(claim.issuer) && typeof claim.inputs?.review_of === "string" }], tier: "human_reviewed" }),
  };
}
