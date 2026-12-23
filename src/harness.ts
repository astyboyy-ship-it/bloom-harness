import { recordable, type Action } from "./action.ts";
import type { Approval } from "./approval.ts";
import { assertPlainJson, GENESIS, hashOf, isIso, sha256Hex } from "./canonical.ts";
import { decide, settle, zeroCounters, type Check, type Counters, type HaltReason, type Revocation } from "./clamps.ts";
import type { Signer } from "./keys.ts";
import { MandateError, pinFor, verifyMandate, type Mandate } from "./mandate.ts";
import { checkProblems, mintAuthorization, mintOutcome, type Authorization, type Outcome, type OutcomeStatus, type Receipt } from "./receipts.ts";
import type { RevocationSource } from "./revocation.ts";
import { sealText } from "./screen.ts";
import { errorText, isObj } from "./shape.ts";
import type { Sink } from "./sinks.ts";

/** What a tool returns: { ok: true, output } or { ok: false, error }. */
export type ToolOutcome = { ok: true; output: unknown } | { ok: false; error: string };
export type Executor = (args: Record<string, unknown>, ctx: { signal: AbortSignal; action: Action }) => Promise<ToolOutcome> | ToolOutcome;
/** A deterministic check over a tool's output, run after the call. A failing blocking one withholds the output. */
export type Postcondition = (output: unknown, action: Action) => Check;

export type HarnessOptions = {
  mandate: Mandate;
  /** The principal key this harness trusts. A mandate signed by any other key is refused. */
  principal: string;
  /** Optional: the principal's pinned post-quantum key ("ALG:key"). */
  principal_pq?: string;
  /** The harness's own key: it must be the key the mandate names, and it signs every receipt. */
  signer: Signer;
  sink: Sink;
  revocations: RevocationSource;
  now?: () => Date;
  postconditions?: Record<string, Postcondition[]>;
};

export type HaltState = HaltReason | "EVIDENCE_LOST";

export type CallResult =
  | { ok: true; output: unknown; authorization: Authorization; outcome: Outcome }
  | { ok: false; error: string; authorization: Authorization; outcome: Outcome | null; halted: boolean };

/**
 * Thrown when the run is over: by the call whose refusal halted it, and by every call after that. A call already
 * running when the run halts still gets its OUTCOME recorded. EVIDENCE_LOST means a receipt could not be stored.
 */
export class RunHalted extends Error {
  readonly code = "RUN_HALTED";
  readonly reason: HaltState;
  readonly receipt: Receipt | null;
  constructor(reason: HaltState, receipt: Receipt | null, message: string) {
    super(message);
    this.name = "RunHalted";
    this.reason = reason;
    this.receipt = receipt;
  }
}

type Ran = { status: OutcomeStatus; output?: unknown; output_hash: string | null; error_hash: string | null; checks: Check[]; message: string };

function deepFreeze<T>(v: T): T {
  if (v && typeof v === "object") {
    Object.freeze(v);
    for (const x of Object.values(v)) deepFreeze(x);
  }
  return v;
}

const isToolOutcome = (v: unknown): v is ToolOutcome => isObj(v) && (v.ok === true || (v.ok === false && typeof v.error === "string"));

/**
 * Sealed-text arguments, taken out of the action before anything is checked or recorded. The copy that is checked,
 * signed and stored holds each one's seal (screen.ts); `plain` holds the strings, for the tool alone. A sealed-text
 * argument that is not a string becomes null in the recorded copy, which the clamps refuse.
 */
function sealAction(m: Mandate, action: unknown): { recorded: unknown; plain: Record<string, string> } {
  const plain: Record<string, string> = {};
  if (!isObj(action) || typeof action.tool !== "string" || !Object.hasOwn(m.tools, action.tool) || !isObj(action.args)) return { recorded: action, plain };
  const rules = Object.entries(m.tools[action.tool]!.args).filter(([k, r]) => r.type === "sealed_text" && Object.hasOwn(action.args as object, k));
  if (!rules.length) return { recorded: action, plain };
  const args: Record<string, unknown> = { ...action.args };
  for (const [k, r] of rules) {
    const v = args[k];
    if (typeof v !== "string" || r.type !== "sealed_text") {
      args[k] = null;
      continue;
    }
    const offer = r.offer_arg !== undefined && Number.isSafeInteger(args[r.offer_arg]) ? (args[r.offer_arg] as number) : null;
    args[k] = sealText(v, r.withhold_cap === true ? { cents: m.limits.max_spend_cents, offer } : null);
    plain[k] = v;
  }
  return { recorded: { ...action, args }, plain };
}

/**
 * The action as the harness will check and record it: every sealed-text argument replaced by its seal. An approver of
 * a tool that takes sealed text signs this form (approve(mandate, sealedForm(mandate, action), ...)), not the text.
 */
export const sealedForm = (m: Mandate, action: Action): Action => recordable(sealAction(m, action).recorded) as Action;

const refusal = (a: Authorization): string => {
  const c = a.checks.find((x) => x.blocking && !x.pass);
  return `refused (${a.reason_code}): ${c?.detail ?? "no detail"}`;
};

function runPostcondition(fn: Postcondition, output: unknown, a: Action, i: number): Check {
  const code = `POSTCONDITION_${i + 1}`;
  try {
    const c = fn(structuredClone(output), structuredClone(a)) as unknown;
    if (checkProblems(c) || Object.hasOwn(c as object, "reason")) return { code, pass: false, blocking: true, detail: "did not return a check { code, pass, blocking, detail }" };
    const k = c as Check;
    return { code: k.code, pass: k.pass, blocking: k.blocking, detail: k.detail.slice(0, 2000) };
  } catch (e) {
    return { code, pass: false, blocking: true, detail: `threw: ${errorText(e)}` };
  }
}

/**
 * The gate at the tool-call boundary. For each call it: decides under the mandate (clamps.ts), signs an
 * AUTHORIZATION and stores it, runs the tool only on PASS (with the checked copy of the arguments, under the
 * mandate's timeout), then signs and stores an OUTCOME. Decisions and receipts are serialized, so budgets hold
 * exactly under concurrent calls and the chain stays linear; the tools themselves may run concurrently.
 *
 * What it cannot do: stop a tool from doing more than its name says, or undo a call that timed out. It governs
 * whether a call runs and proves what was asked and what came back; tools must be the only path to side effects.
 */
export class Harness {
  readonly mandate: Mandate;
  readonly #signer: Signer;
  readonly #sink: Sink;
  readonly #revocations: RevocationSource;
  readonly #now: () => Date;
  readonly #post: Record<string, Postcondition[]>;
  readonly #used = new Set<string>();
  readonly #chain: Receipt[] = [];
  #head = GENESIS;
  #seq = 0;
  #last = 0;
  #counters: Counters = zeroCounters();
  #halted: HaltState | null = null;
  #queue: Promise<unknown> = Promise.resolve();

  constructor(o: HarnessOptions) {
    const problems = verifyMandate(o.mandate, { principal: o.principal, ...(o.principal_pq !== undefined ? { principal_pq: o.principal_pq } : {}) });
    if (!problems.length && o.signer.publicKey !== o.mandate.harness) problems.push("mandate.harness: the mandate names another harness key than this harness's signer");
    const pin = problems.length ? null : pinFor(o.mandate, o.mandate.harness);
    if (pin && (o.signer.cosigner?.alg !== pin.alg || o.signer.cosigner.publicKey !== pin.publicKey))
      problems.push(`mandate.cosigner_pins: the mandate pins this harness's ${pin.alg} key, but the signer does not cosign with it; nothing would verify`);
    for (const t of Object.keys(o.postconditions ?? {})) if (!problems.length && !Object.hasOwn(o.mandate.tools, t)) problems.push(`postconditions.${t}: not a tool of this mandate`);
    if (problems.length) throw new MandateError(problems);
    this.mandate = deepFreeze(structuredClone(o.mandate));
    this.#signer = o.signer;
    this.#sink = o.sink;
    this.#revocations = o.revocations;
    this.#now = o.now ?? (() => new Date());
    this.#post = { ...(o.postconditions ?? {}) };
  }

  /** Why the run stopped, or null while it runs. */
  get halted(): HaltState | null {
    return this.#halted;
  }
  get counters(): Counters {
    return structuredClone(this.#counters);
  }
  /** Every receipt stored so far, in chain order. */
  get receipts(): Receipt[] {
    return structuredClone(this.#chain);
  }

  async call(action: Action, execute: Executor, opts: { approval?: Approval } = {}): Promise<CallResult> {
    if (this.#halted) throw this.#stopped();
    const sealed = sealAction(this.mandate, action);
    const recorded = recordable(sealed.recorded);
    const approval = opts.approval === undefined ? null : recordable(opts.approval);
    const auth = await this.#exclusive(() => this.#authorize(recorded, approval));
    if (auth.result === "FAIL") {
      if (auth.halt) throw new RunHalted(auth.halt, auth, `run halted (${auth.halt}): ${refusal(auth)}`);
      return { ok: false, error: refusal(auth), authorization: auth, outcome: null, halted: false };
    }
    const a = recorded as Action;
    const started_at = this.#clock().toISOString();
    const ran = await this.#run(a, execute, sealed.plain);
    const outcome = await this.#exclusive(() => this.#record(a, auth, started_at, ran));
    if (ran.status === "OK") return { ok: true, output: ran.output, authorization: auth, outcome };
    return { ok: false, error: ran.message, authorization: auth, outcome, halted: outcome.halt !== null };
  }

  /** Serializes decisions and receipt writes; a failed step does not block the ones queued after it. */
  #exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(fn);
    this.#queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  /** Never earlier than a time already used, so receipt times only move forward even if the clock steps back. */
  #clock(): Date {
    this.#last = Math.max(this.#now().getTime(), this.#last);
    return new Date(this.#last);
  }

  #stopped(): RunHalted {
    return new RunHalted(this.#halted as HaltState, null, `run halted (${this.#halted}): no further calls run under mandate ${this.mandate.mandate_id}`);
  }

  async #readRevocation(now: Date): Promise<Revocation> {
    try {
      const at = await this.#revocations.revokedAt(this.mandate.mandate_id);
      if (at === null) return { status: "LIVE", revoked_at: null };
      if (!isIso(at)) return { status: "UNKNOWN", revoked_at: null };
      return Date.parse(at) <= now.getTime() ? { status: "REVOKED", revoked_at: at } : { status: "LIVE", revoked_at: null };
    } catch {
      return { status: "UNKNOWN", revoked_at: null };
    }
  }

  async #authorize(action: unknown, approval: unknown): Promise<Authorization> {
    if (this.#halted) throw this.#stopped();
    const now = this.#clock();
    const revocation = await this.#readRevocation(now);
    const d = decide({ mandate: this.mandate, action, approval, now, revocation, counters: this.#counters, used: this.#used });
    const receipt = mintAuthorization(
      {
        mandate_id: this.mandate.mandate_id,
        mandate_hash: this.mandate.mandate_hash,
        seq: this.#seq + 1,
        prev_hash: this.#head,
        action,
        action_hash: d.action_hash,
        approval: d.checks.some((c) => c.code === "HUMAN_APPROVED") ? approval : null,
        revocation,
        result: d.result,
        reason_code: d.reason_code,
        checks: d.checks,
        cost_cents: d.cost_cents,
        counters: d.counters,
        halt: d.halt,
        issued_at: now.toISOString(),
      },
      this.#signer,
    );
    await this.#append(receipt);
    this.#counters = d.counters;
    if (d.result === "PASS") this.#used.add((action as Action).action_id);
    if (d.halt) this.#halted = d.halt;
    return receipt;
  }

  /** `plain`: the text of each sealed argument, which only the tool gets. The receipts and `ctx.action` keep the seal. */
  async #run(a: Action, execute: Executor, plain: Record<string, string> = {}): Promise<Ran> {
    const ms = this.mandate.limits.timeout_ms;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<"timeout">((resolve) => {
      timer = setTimeout(() => {
        controller.abort(new Error(`timed out after ${ms} ms`));
        resolve("timeout");
      }, ms);
    });
    const work = (async (): Promise<{ value: unknown } | { error: unknown }> => {
      try {
        return { value: await execute({ ...structuredClone(a.args), ...plain }, { signal: controller.signal, action: structuredClone(a) }) };
      } catch (error) {
        return { error };
      }
    })();
    const first = await Promise.race([work, timedOut]);
    clearTimeout(timer);
    const none = { output_hash: null, error_hash: null, checks: [] };
    if (first === "timeout") return { ...none, status: "TIMEOUT", message: `no result within ${ms} ms; the call may still take effect` };
    if ("error" in first) {
      const msg = errorText(first.error);
      return { ...none, status: "THREW", error_hash: sha256Hex(msg), message: `the tool threw: ${msg}` };
    }
    const v = first.value;
    if (!isToolOutcome(v)) {
      const msg = "the tool returned neither { ok: true, output } nor { ok: false, error }";
      return { ...none, status: "THREW", error_hash: sha256Hex(msg), message: msg };
    }
    if (!v.ok) return { ...none, status: "TOOL_ERROR", error_hash: sha256Hex(v.error), message: v.error };
    let output: unknown;
    try {
      assertPlainJson(v.output);
      output = structuredClone(v.output ?? null);
    } catch {
      return { ...none, status: "OUTPUT_NOT_JSON", message: "the tool's output is not plain JSON, so it cannot be receipted; it was withheld" };
    }
    const output_hash = hashOf(output);
    const checks = (this.#post[a.tool] ?? []).map((fn, i) => runPostcondition(fn, output, a, i));
    const failed = checks.filter((c) => c.blocking && !c.pass);
    if (failed.length) return { status: "POSTCONDITION_FAILED", output_hash, error_hash: null, checks, message: `postcondition failed (${failed.map((c) => `${c.code}: ${c.detail}`).join("; ")}); the output was withheld` };
    return { status: "OK", output, output_hash, error_hash: null, checks, message: "" };
  }

  async #record(a: Action, auth: Authorization, started_at: string, ran: Ran): Promise<Outcome> {
    const now = this.#clock();
    const s = settle(this.mandate, this.#counters.failures, ran.status === "OK", this.#halted !== null);
    const receipt = mintOutcome(
      {
        mandate_id: this.mandate.mandate_id,
        mandate_hash: this.mandate.mandate_hash,
        seq: this.#seq + 1,
        prev_hash: this.#head,
        action_id: a.action_id,
        authorization_hash: auth.receipt_hash,
        status: ran.status,
        output_hash: ran.output_hash,
        error_hash: ran.error_hash,
        checks: ran.checks,
        started_at,
        failures: s.failures,
        halt: s.halt,
        issued_at: now.toISOString(),
      },
      this.#signer,
    );
    await this.#append(receipt);
    this.#counters = { ...this.#counters, failures: s.failures };
    if (s.halt) this.#halted = s.halt;
    return receipt;
  }

  /** Stores the receipt, then advances the chain. If it cannot be stored, nothing advances and the run halts. */
  async #append(r: Receipt): Promise<void> {
    try {
      await this.#sink.append(structuredClone(r));
    } catch (e) {
      this.#halted = "EVIDENCE_LOST";
      throw new RunHalted("EVIDENCE_LOST", null, `run halted (EVIDENCE_LOST): receipt ${r.seq} could not be stored (${errorText(e)}); nothing more runs under mandate ${this.mandate.mandate_id}`);
    }
    this.#chain.push(r);
    this.#head = r.receipt_hash;
    this.#seq = r.seq;
  }
}
