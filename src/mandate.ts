import { ID, MAX_ACTION_BYTES, TOOL_NAME } from "./action.ts";
import { hashOf, HEX64, isIso } from "./canonical.ts";
import { AGILITY_BODY_FIELDS, AGILITY_SEAL_FIELDS, agilityProblems, algFields, cosign, isPinText, parsePin, type Pin, withoutSeal } from "./agility.ts";
import { DOMAIN, isPublicKey, isSignature, verifySignature, type Signer } from "./keys.ts";
import { fields, int, isObj } from "./shape.ts";

/**
 * The mandate: what a principal allows one run to do, signed by the principal. It is data, not code: the clamps
 * (clamps.ts) read it the same way in the harness and in the offline verifier. It is strict by default: a tool lists
 * every argument it may receive with a bound, and every limit is an explicit whole number.
 */
export type ArgRule =
  | { type: "string"; max_length: number; one_of?: string[]; optional?: boolean }
  | { type: "integer"; min: number; max: number; optional?: boolean }
  | { type: "boolean"; optional?: boolean }
  /** Any plain JSON value up to max_bytes of canonical JSON, for structured arguments the rules cannot describe. */
  | { type: "json"; max_bytes: number; optional?: boolean }
  /**
   * Text the receipts must not hold. The caller passes a string; the receipt holds its SHA-256 and length (screen.ts).
   * With withhold_cap the harness also signs whether the text states limits.max_spend_cents, and refuses the call
   * when it does (LIMIT_DISCLOSED). offer_arg names the integer argument holding the amount the same call offers.
   */
  | { type: "sealed_text"; max_length: number; withhold_cap?: boolean; offer_arg?: string; optional?: boolean };

export type ToolRule = {
  /** Every argument the tool may receive. An argument not listed is refused; use {} for a tool without arguments. */
  args: Record<string, ArgRule>;
  /** The most calls of this tool the run may make. */
  max_calls: number;
  /** What one call costs, in whole cents, counted against limits.max_spend_cents. */
  cost_cents: number;
  /** A required integer argument (min >= 0) whose value is added to the cost, such as amount_cents. */
  cost_arg?: string;
  /** Each call needs an approval of that exact action, signed by one of the mandate's approvers. */
  requires_approval: boolean;
};

export type Limits = {
  /** Permitted calls in the whole run. Reaching it halts the run at the next call. */
  max_calls: number;
  /** Total cost of permitted calls, in whole cents. */
  max_spend_cents: number;
  /** Refused calls the run tolerates; the next refusal halts it. */
  max_refusals: number;
  /** Failed outcomes the run tolerates; the next failure halts it. */
  max_failures: number;
  /** How long a call may take before its result is ignored and recorded as TIMEOUT. */
  timeout_ms: number;
};

export type MandateTerms = {
  mandate_id: string;
  /** What the run is for, in a sentence, for whoever audits it. */
  purpose: string;
  /** The public key of the harness that may enforce this mandate and sign its receipts. */
  harness: string;
  /** Public keys that may approve calls of tools with requires_approval. */
  approvers: string[];
  issued_at: string;
  expires_at: string;
  tools: Record<string, ToolRule>;
  limits: Limits;
  /**
   * Optional: the post-quantum key ("ALG:spki-base64url") each signer named here also signs with, keyed by its
   * Ed25519 key (the principal, the harness or an approver). A pinned signer's receipts, approvals and notices
   * must carry that exact second signature; an Ed25519-only one is refused as a downgrade.
   */
  cosigner_pins?: Record<string, string>;
};
export type MandateBody = MandateTerms & { mandate_type: "BLOOM_HARNESS_MANDATE"; version: 1; principal: string; algs?: string[]; cosigner_keys?: string[] };
export type Mandate = MandateBody & { mandate_hash: string; principal_signature: string; cosignatures?: string[] };

export class MandateError extends Error {
  readonly code = "INVALID_MANDATE";
  readonly problems: string[];
  constructor(problems: string[]) {
    super(`invalid mandate: ${problems.join("; ")}`);
    this.problems = problems;
  }
}

const BODY = ["mandate_type", "version", "mandate_id", "purpose", "principal", "harness", "approvers", "issued_at", "expires_at", "tools", "limits"];
const SEAL = ["mandate_hash", "principal_signature"];
const LIMITS = ["max_calls", "max_spend_cents", "max_refusals", "max_failures", "timeout_ms"];
/** "__proto__" is excluded: in a JavaScript object literal it sets the prototype instead of naming a property. */
export const ARG_NAME = /^(?!__proto__$)[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const MAX_TOOLS = 64;
const MAX_ARGS = 32;
const MAX_APPROVERS = 16;
const MAX_STRING = 65_536;
const MAX_ONE_OF = 256;
const MAX_TIMEOUT_MS = 3_600_000;

function argRuleProblems(p: string[], r: unknown, path: string): void {
  if (!isObj(r)) {
    p.push(`${path}: expected an argument rule object`);
    return;
  }
  if (Object.hasOwn(r, "optional") && typeof r.optional !== "boolean") p.push(`${path}.optional: expected true or false`);
  const has = (k: string) => Object.hasOwn(r, k);
  switch (r.type) {
    case "string":
      fields(p, r, path, ["type", "max_length", "one_of", "optional"], ["type", "max_length"]);
      if (has("max_length") && !int(r.max_length, 0, MAX_STRING)) p.push(`${path}.max_length: expected a whole number from 0 to ${MAX_STRING}`);
      if (has("one_of")) {
        const o = r.one_of;
        if (!Array.isArray(o) || o.length === 0 || o.length > MAX_ONE_OF || o.some((x) => typeof x !== "string") || new Set(o).size !== o.length)
          p.push(`${path}.one_of: expected 1 to ${MAX_ONE_OF} distinct strings`);
        else if (int(r.max_length, 0) && o.some((x: string) => x.length > (r.max_length as number))) p.push(`${path}.one_of: a value is longer than max_length`);
      }
      return;
    case "integer":
      fields(p, r, path, ["type", "min", "max", "optional"], ["type", "min", "max"]);
      for (const k of ["min", "max"]) if (has(k) && !Number.isSafeInteger(r[k])) p.push(`${path}.${k}: expected a whole number`);
      if (Number.isSafeInteger(r.min) && Number.isSafeInteger(r.max) && (r.min as number) > (r.max as number)) p.push(`${path}: min is greater than max`);
      return;
    case "boolean":
      fields(p, r, path, ["type", "optional"], ["type"]);
      return;
    case "json":
      fields(p, r, path, ["type", "max_bytes", "optional"], ["type", "max_bytes"]);
      if (has("max_bytes") && !int(r.max_bytes, 1, MAX_ACTION_BYTES)) p.push(`${path}.max_bytes: expected a whole number from 1 to ${MAX_ACTION_BYTES}`);
      return;
    case "sealed_text":
      fields(p, r, path, ["type", "max_length", "withhold_cap", "offer_arg", "optional"], ["type", "max_length"]);
      if (has("max_length") && !int(r.max_length, 0, MAX_STRING)) p.push(`${path}.max_length: expected a whole number from 0 to ${MAX_STRING}`);
      if (has("withhold_cap") && typeof r.withhold_cap !== "boolean") p.push(`${path}.withhold_cap: expected true or false`);
      if (has("offer_arg") && (typeof r.offer_arg !== "string" || !ARG_NAME.test(r.offer_arg))) p.push(`${path}.offer_arg: expected an argument name`);
      if (has("offer_arg") && r.withhold_cap !== true) p.push(`${path}.offer_arg: only read with withhold_cap`);
      return;
    default:
      p.push(`${path}.type: expected "string", "integer", "boolean", "json" or "sealed_text"`);
  }
}

function toolRuleProblems(p: string[], r: unknown, path: string): void {
  if (!isObj(r)) {
    p.push(`${path}: expected a tool rule object`);
    return;
  }
  fields(p, r, path, ["args", "max_calls", "cost_cents", "cost_arg", "requires_approval"], ["args", "max_calls", "cost_cents", "requires_approval"]);
  if (Object.hasOwn(r, "max_calls") && !int(r.max_calls, 1)) p.push(`${path}.max_calls: expected a whole number of at least 1`);
  if (Object.hasOwn(r, "cost_cents") && !int(r.cost_cents, 0)) p.push(`${path}.cost_cents: expected whole cents, 0 or more`);
  if (Object.hasOwn(r, "requires_approval") && typeof r.requires_approval !== "boolean") p.push(`${path}.requires_approval: expected true or false`);
  if (Object.hasOwn(r, "args")) {
    if (!isObj(r.args)) p.push(`${path}.args: expected an object of argument rules ({} for none)`);
    else {
      const names = Object.keys(r.args);
      if (names.length > MAX_ARGS) p.push(`${path}.args: at most ${MAX_ARGS} arguments`);
      for (const n of names) {
        if (!ARG_NAME.test(n)) p.push(`${path}.args.${n}: not a valid argument name`);
        argRuleProblems(p, r.args[n], `${path}.args.${n}`);
        const rule = r.args[n];
        if (isObj(rule) && rule.type === "sealed_text" && typeof rule.offer_arg === "string") {
          const o = Object.hasOwn(r.args, rule.offer_arg) ? r.args[rule.offer_arg] : undefined;
          if (!isObj(o) || o.type !== "integer") p.push(`${path}.args.${n}.offer_arg: must name an integer argument of this tool`);
        }
      }
    }
  }
  if (Object.hasOwn(r, "cost_arg")) {
    const a = typeof r.cost_arg === "string" && isObj(r.args) && Object.hasOwn(r.args, r.cost_arg) ? r.args[r.cost_arg] : undefined;
    if (!isObj(a) || a.type !== "integer" || a.optional === true || !int(a.min, 0)) p.push(`${path}.cost_arg: must name a required integer argument of this tool with min 0 or more`);
  }
}

/** Every problem with a mandate (or, with `sealed`, a signed one), each with its path. Empty when well formed. */
export function mandateProblems(m: unknown, sealed = false): string[] {
  if (!isObj(m)) return ["mandate: expected an object"];
  const p: string[] = [];
  const keys = sealed ? [...BODY, ...SEAL] : BODY;
  fields(p, m, "mandate", [...keys, "cosigner_pins", ...AGILITY_BODY_FIELDS, ...(sealed ? AGILITY_SEAL_FIELDS : [])], keys);
  if (Object.hasOwn(m, "cosigner_pins")) {
    const pins = m.cosigner_pins;
    if (!isObj(pins)) p.push("mandate.cosigner_pins: expected an object of Ed25519 key -> ALG:public-key");
    else
      for (const [k, v] of Object.entries(pins)) {
        if (k !== m.principal && k !== m.harness && !(Array.isArray(m.approvers) && m.approvers.includes(k))) p.push("mandate.cosigner_pins: pins a key that is not the principal, the harness or an approver");
        if (!isPinText(v)) p.push("mandate.cosigner_pins: expected ALG:public-key with a known post-quantum algorithm");
      }
  }
  const has = (k: string) => Object.hasOwn(m, k);
  if (has("mandate_type") && m.mandate_type !== "BLOOM_HARNESS_MANDATE") p.push('mandate.mandate_type: expected "BLOOM_HARNESS_MANDATE"');
  if (has("version") && m.version !== 1) p.push("mandate.version: expected 1");
  if (has("mandate_id") && (typeof m.mandate_id !== "string" || !ID.test(m.mandate_id))) p.push("mandate.mandate_id: expected 1-128 letters, digits, _ . : or -");
  if (has("purpose") && (typeof m.purpose !== "string" || m.purpose.length === 0 || m.purpose.length > 200)) p.push("mandate.purpose: expected 1 to 200 characters");
  for (const k of ["principal", "harness"]) if (has(k) && !isPublicKey(m[k])) p.push(`mandate.${k}: expected an Ed25519 public key (43 base64url characters)`);
  const approvers: unknown[] = Array.isArray(m.approvers) ? m.approvers : [];
  if (has("approvers") && !Array.isArray(m.approvers)) p.push("mandate.approvers: expected a list of public keys");
  if (approvers.length > MAX_APPROVERS) p.push(`mandate.approvers: at most ${MAX_APPROVERS}`);
  approvers.forEach((a, i) => {
    if (!isPublicKey(a)) p.push(`mandate.approvers[${i}]: expected an Ed25519 public key`);
  });
  if (new Set(approvers).size !== approvers.length) p.push("mandate.approvers: a key is listed twice");
  for (const k of ["issued_at", "expires_at"]) if (has(k) && !isIso(m[k])) p.push(`mandate.${k}: expected an ISO time such as 2026-01-15T12:00:00.000Z`);
  if (isIso(m.issued_at) && isIso(m.expires_at) && Date.parse(m.expires_at) <= Date.parse(m.issued_at)) p.push("mandate.expires_at: must be after issued_at");
  if (has("tools")) {
    if (!isObj(m.tools)) p.push("mandate.tools: expected an object of tool rules");
    else {
      const names = Object.keys(m.tools);
      if (names.length === 0 || names.length > MAX_TOOLS) p.push(`mandate.tools: needs 1 to ${MAX_TOOLS} tools`);
      for (const n of names) {
        if (!TOOL_NAME.test(n)) p.push(`mandate.tools.${n}: not a valid tool name`);
        toolRuleProblems(p, m.tools[n], `mandate.tools.${n}`);
      }
      if (Object.values(m.tools).some((r) => isObj(r) && r.requires_approval === true) && approvers.length === 0)
        p.push("mandate.approvers: a tool requires approval, so at least one approver is needed");
    }
  }
  if (has("limits")) {
    const l = m.limits;
    if (!isObj(l)) p.push("mandate.limits: expected an object");
    else {
      fields(p, l, "mandate.limits", LIMITS);
      const bad = (k: string, min: number, max?: number) => Object.hasOwn(l, k) && !int(l[k], min, max);
      if (bad("max_calls", 1)) p.push("mandate.limits.max_calls: expected a whole number of at least 1");
      for (const k of ["max_spend_cents", "max_refusals", "max_failures"]) if (bad(k, 0)) p.push(`mandate.limits.${k}: expected a whole number, 0 or more`);
      if (bad("timeout_ms", 1, MAX_TIMEOUT_MS)) p.push(`mandate.limits.timeout_ms: expected a whole number from 1 to ${MAX_TIMEOUT_MS}`);
    }
  }
  if (sealed) {
    if (has("mandate_hash") && (typeof m.mandate_hash !== "string" || !HEX64.test(m.mandate_hash))) p.push("mandate.mandate_hash: expected 64 hex characters");
    if (has("principal_signature") && !isSignature(m.principal_signature)) p.push("mandate.principal_signature: expected an Ed25519 signature");
  }
  return p;
}

/** Validates the terms and signs them as the principal. Throws MandateError listing every problem. */
export function issueMandate(terms: MandateTerms, principal: Signer): Mandate {
  const own = terms.cosigner_pins?.[principal.publicKey];
  if (own !== undefined && (!principal.cosigner || own !== `${principal.cosigner.alg}:${principal.cosigner.publicKey}`))
    throw new MandateError(["mandate.cosigner_pins: pins the principal's post-quantum key, but the principal is not signing with that key"]);
  const body = { ...structuredClone(terms), mandate_type: "BLOOM_HARNESS_MANDATE", version: 1, principal: principal.publicKey, ...algFields(principal) } as MandateBody;
  const problems = mandateProblems(body);
  if (problems.length) throw new MandateError(problems);
  const mandate_hash = hashOf(body);
  return { ...body, mandate_hash, principal_signature: principal.sign(DOMAIN.mandate, mandate_hash), ...cosign(principal, DOMAIN.mandate, mandate_hash) };
}

/** The post-quantum pin the mandate states for `key`, or null. */
export const pinFor = (m: Mandate, key: string): Pin | null => {
  const t = m.cosigner_pins?.[key];
  return typeof t === "string" && isPinText(t) ? parsePin(t) : null;
};

/**
 * Problems with a signed mandate: shape, hash, the principal's signature, and the principal against the pinned key.
 * `principal_pq` pins the principal's post-quantum key out of band ("ALG:key"); a pin for the principal inside the
 * mandate binds the mandate's own cosignature too.
 */
export function verifyMandate(m: unknown, trust: { principal: string; principal_pq?: string }): string[] {
  const shape = mandateProblems(m, true);
  if (shape.length) return shape;
  const mm = m as Mandate;
  const p: string[] = [];
  if (hashOf(withoutSeal(mm, "mandate_hash", "principal_signature")) !== mm.mandate_hash) p.push("mandate.hash: mandate_hash does not match the mandate's terms");
  else if (!verifySignature(mm.principal, DOMAIN.mandate, mm.mandate_hash, mm.principal_signature)) p.push("mandate.signature: the principal's signature does not verify");
  else {
    let pin: Pin | null = null;
    try {
      pin = trust.principal_pq !== undefined ? parsePin(trust.principal_pq) : pinFor(mm, mm.principal);
    } catch (e) {
      p.push(`mandate.trust: ${(e as Error).message}`);
    }
    const inner = pinFor(mm, mm.principal);
    if (pin && inner && (inner.alg !== pin.alg || inner.publicKey !== pin.publicKey)) p.push("mandate.cosigner_pins: the principal's pin differs from the pinned one");
    p.push(...agilityProblems(mm, DOMAIN.mandate, mm.mandate_hash, "optional", pin).map((x) => `mandate.${x}`));
  }
  if (mm.principal !== trust.principal) p.push("mandate.untrusted_principal: signed by a key that is not the pinned principal");
  return p;
}
