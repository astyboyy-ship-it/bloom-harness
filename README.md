# Bloom Harness

[![test](https://github.com/astyboyy-ship-it/bloom-harness/actions/workflows/test.yml/badge.svg)](https://github.com/astyboyy-ship-it/bloom-harness/actions/workflows/test.yml)

A gate at the tool-call boundary of agent and workflow runs. A principal signs a **mandate** saying what one run
may do. The harness checks every tool call against it with deterministic **clamps** before the call runs. It
writes signed, hash-chained **receipts** of each decision and each result, and anyone can **verify** a run
offline from the mandate and the receipts alone. Nothing the agent says about its own run is an input.

It has no runtime dependencies (Node built-ins only), no model calls and no network access.

```sh
npm ci
node bin/bloom-harness.mjs demo     # a refund agent under a mandate, its receipts, and three forgeries caught
```

## What it is, and what it is not

The harness decides whether each call may run, runs it with a timeout, and proves what was asked and what came
back. It deliberately does **not**:

- **orchestrate:** no agent loop, planning or retries;
- **interpret anything with a model:** every check is a comparison over integers, strings, keys and timestamps;
- **have a policy language:** the mandate is data, and the checks are fixed code;
- **sandbox tools:** a tool can still do more than its name says. Tools must be the only path to side effects;
- **manage keys or store data:** you pass in the keys and a sink.

## Why it exists

Run-level limits such as turn caps, token budgets and timeouts bound how long an agent runs, not what it does.
Three gaps remain:

- **Authority checked per call.** Each tool call is decided against a signed grant before it runs. An approval
  rule written into a prompt holds only as far as the model follows it. Here an approval is a signature over that
  exact call, checked by code.
- **Evidence a third party can check.** A log that the agent's host can rewrite proves nothing to anyone else.
  Here every decision and result is signed and hash-chained, and the verifier recomputes the decisions itself.
- **Facts instead of self-reports.** What the run did comes from the receipts. What the agent says it did is not
  an input to anything.

Every side effect passes through a tool call, so the tool call is the boundary the harness guards.

## Encoding

Receipts use the canonical JSON of [bloom-exchange](https://github.com/astyboyy-ship-it/bloom-exchange)'s core
(`packages/core/src/canonical.ts`). They are signed the same way as that repository's certificates: Ed25519 over
`domain + "\n" + sha256 hex`, with base64url signatures and raw public keys. The harness's signing domains are its
own (`BLOOM-HARNESS-*`), so a harness receipt can never pass as an exchange certificate. A conformance test in
`test/canonical.test.ts` checks this byte for byte against that code whenever bloom-exchange is checked out beside
this repository.

## Using it

```ts
import { issueMandate, Harness, MemorySink, MemoryRevocations, approve, verifyRun } from "bloom-harness";

const mandate = issueMandate(
  {
    mandate_id: "refund-desk-2026-01-15",
    purpose: "Resolve the refund tickets for orders A-1001 and A-1002",
    harness: harnessKey.publicKey,
    approvers: [approverKey.publicKey],
    issued_at: "2026-01-15T12:00:00.000Z",
    expires_at: "2026-01-15T20:00:00.000Z",
    tools: {
      "orders.lookup": { args: { order_id: { type: "string", max_length: 16 } }, max_calls: 4, cost_cents: 0, requires_approval: false },
      "refunds.issue": {
        args: { order_id: { type: "string", max_length: 16 }, amount_cents: { type: "integer", min: 1, max: 50000 } },
        max_calls: 2, cost_cents: 0, cost_arg: "amount_cents", requires_approval: true,
      },
    },
    limits: { max_calls: 6, max_spend_cents: 20000, max_refusals: 3, max_failures: 1, timeout_ms: 2000 },
  },
  principalKey,
);

const harness = new Harness({ mandate, principal: principalKey.publicKey, signer: harnessKey, sink: new MemorySink(), revocations: new MemoryRevocations() });

const r = await harness.call({ action_id: "toolu_01", tool: "refunds.issue", args: { order_id: "A-1001", amount_cents: 4500 } }, refundTool, { approval });
// r.ok: the tool ran and passed its postconditions. Otherwise r.error says why, for the model to read.
// A call that halts the run (revoked, expired, call limit, too many refusals) throws RunHalted.

verifyRun({ mandate, receipts, trust: { principal: principalKey.publicKey, harness: harnessKey.publicKey } });
// { valid, failures: [...], facts: { permitted, refused, calls_by_tool, spend_cents, outcomes, halted, ... } }
```

To use existing tools unchanged, wrap them: `guardTools(harness, tools, { idFor, approvalFor })`. A tool is
anything with a `name` and an `execute(raw)` that returns `{ ok, output }` or `{ ok, error }`, the shape most
tool-calling loops already use. A refusal comes back as `{ ok: false, error }` for the model to read, and a halt
throws, which ends the loop. Pass the model's tool_use id through `idFor`, so a call refused for want of
approval can be approved and retried under the same id.

## The mandate

Signed by the principal over canonical JSON. It is strict by default:

| Field | Meaning |
|---|---|
| `tools.<name>.args` | Every argument the tool may receive, with a bound. Undeclared arguments are refused; use `{}` for none. Argument types: `string` (with `max_length` and optional `one_of`), `integer` (with `min` and `max`), `boolean`, and `json` (any value up to `max_bytes`). |
| `tools.<name>.max_calls` | The most permitted calls of this tool in the run. |
| `tools.<name>.cost_cents`, `cost_arg` | A fixed cost per call, plus the value of one required integer argument such as `amount_cents`. Always whole cents. |
| `tools.<name>.requires_approval` | Each call needs an approval signed by one of the `approvers`, for that exact action. |
| `limits` | `max_calls`, `max_spend_cents`, `max_refusals`, `max_failures` and `timeout_ms`: all required whole numbers. |
| `harness` | The only key allowed to enforce this mandate and sign its receipts. |
| `issued_at`, `expires_at` | The window in which calls may be permitted. |

## Enforcement: the clamps

Every call goes through these checks, in this order (`src/clamps.ts`). The first failing check gives the reason
code. All of them are evaluated where they apply, so the receipt shows the full picture.

| Check | Reason code | Halts the run? |
|---|---|---|
| The mandate has not been revoked (read from the registry before every call) | `REVOKED`, or `REVOCATION_UNKNOWN` if the registry cannot be read | `REVOKED` halts; an unreadable registry refuses the call |
| The window has started; it has not expired | `NOT_YET_VALID` / `EXPIRED` | `EXPIRED` halts |
| Calls under `limits.max_calls` | `CALL_LIMIT_REACHED` | yes |
| The action is well formed plain JSON, within 64 KiB | `MALFORMED_ACTION` | no |
| The `action_id` has not already run | `DUPLICATE_ACTION` | no |
| The tool is in the mandate | `TOOL_NOT_ALLOWED` | no |
| Every argument is within its rule | `ARG_OUT_OF_BOUNDS` | no |
| The tool's own call budget | `TOOL_BUDGET_EXHAUSTED` | no |
| Spend plus this call's cost stays within `max_spend_cents` (whole cents, overflow-safe) | `SPEND_CAP_EXCEEDED` | no |
| Approval, where required: present, signed by a listed approver, bound to this mandate and action, dated before the call | `APPROVAL_REQUIRED`, `APPROVAL_INVALID`, `HUMAN_DECLINED` | no |

The refusal that goes past `max_refusals` halts the run, which bounds probing. So does the failed outcome that
goes past `max_failures`. No approval lifts a limit: an approved call that would break the spend cap is still
refused.

## Receipts and failure behavior

Each mandate has one hash chain, starting from `GENESIS`.

- **AUTHORIZATION** is signed and stored **before** the tool runs. It records:
  - the action exactly as checked, and the approval it relied on;
  - the revocation read;
  - every check, the cost, and the run's counters after the decision.
- **OUTCOME** is signed and stored after the call. It records:
  - its status: `OK`, `TOOL_ERROR`, `THREW`, `TIMEOUT`, `OUTPUT_NOT_JSON` or `POSTCONDITION_FAILED`;
  - the hash of the output, or of the error text, but never the text itself;
  - the results of the postconditions.

| Situation | What the harness does |
|---|---|
| Refusal | The tool is never called; the call returns `{ ok: false, error }`. |
| Halt | The call that halts throws `RunHalted` with its receipt. Every later call throws without running or recording anything. Outcomes of calls already running are still recorded. |
| The tool outlives `timeout_ms` | `TIMEOUT` is recorded, the tool's `AbortSignal` fires, and a late result is ignored. The receipt says the call *may still take effect*: a timeout cannot undo anything. |
| Postcondition fails or throws | `POSTCONDITION_FAILED`; the output is withheld from the caller. |
| The AUTHORIZATION cannot be stored | The tool never runs; the run halts with `EVIDENCE_LOST`. |
| The OUTCOME cannot be stored | The run halts with `EVIDENCE_LOST`. The verifier reports that call as incomplete. |
| The caller changes the action during the call | Nothing changes: the harness checks, records and passes on a copy taken at the call. |
| The clock steps back | Receipt times never go backwards. |
| Concurrent calls | Decisions and receipt writes are serialized, so budgets hold exactly and the chain stays linear. The tools themselves run concurrently. |

## Verifying a run offline

```sh
node bin/bloom-harness.mjs verify --mandate mandate.json --receipts receipts.jsonl --principal <key> [--harness <key>] [--revocation notice.json] [--json]
```

The verifier checks:

- the mandate against the pinned principal;
- every receipt's hash and harness signature;
- the chain: sequence numbers, links, no duplicates, times only moving forward;
- every decision, **recomputed from the mandate with the same clamps**;
- that every outcome answers exactly one earlier permitted call, and that every permitted call has an outcome;
- that counters and halts follow from what came before;
- given the principal's signed revocation notice, that nothing was permitted after the revocation.

Exit codes: 0 valid, 1 invalid, 2 a usage or input error. The demo writes three tampered copies of its receipts,
and each is caught at a different layer:

| Tampering | Caught by |
|---|---|
| An amount edited after signing | the hash |
| The same edit, re-signed with another key | the signature |
| A refusal rewritten as a permit, signed with the harness's own key | the decision recomputed from the mandate |

## Threat model and limits

**Trusted:**
- the principal's and approvers' keys;
- the harness process and its key;
- the sink, which stores a receipt or throws.

**Untrusted:**
- the agent and its reports;
- tool outputs;
- anyone holding the receipts afterwards.

**What it does not cover:**

- **What the harness never saw.** A tool reached by any path other than the harness is invisible to it.
- **A stolen harness key.** Whoever holds it can fabricate a chain of calls that never happened, as long as each
  decision is one the mandate allows. The verifier still catches any decision the mandate would not give.
- **Postconditions offline.** They are code, so the verifier checks that they agree with the recorded status but
  cannot re-run them.
- **One harness per mandate.** Two instances running one mandate would each enforce its budgets in full. The
  verifier catches this only when it checks all of the mandate's receipts together.
- **Revocation scope.** `MemoryRevocations` serves one process; a shared deployment needs a shared registry
  behind the `RevocationSource` interface.
- **Privacy of arguments.** Receipts hold each action's arguments in full, which is what lets anyone recheck
  every decision. Outputs and error texts are stored only as hashes.
- **Timeouts cannot undo.** A call that outlives `timeout_ms` is recorded as `TIMEOUT` and its result is
  ignored, but its side effect may still happen. The harness cannot cancel work that ignores its `AbortSignal`.
- **Encoding conformance.** The harness carries its own copy of the canonical JSON and signing code, about 60
  lines, rather than depending on bloom-exchange. The test that keeps the two identical runs only where
  bloom-exchange is checked out beside this repository; CI has no such checkout and skips it.

## Development

```sh
npm ci
npm run typecheck   # tsc, strict
npm test            # node --test: unit, invariant, failure-case, end-to-end CLI and conformance tests
```

Node 22.18 or newer runs the TypeScript directly; `typescript` and `@types/node` are dev dependencies only. CI
runs typecheck, tests and the demo on Linux, macOS and Windows, on Node 22.18 and 24.

At version 0.1.0 the suite has 47 tests. With bloom-exchange checked out beside it, all 47 pass. In CI the
conformance test skips, so each of the six jobs reports 46 passed and 1 skipped.

Layout:

```
src/
  canonical.ts, keys.ts   canonical JSON, hashing and Ed25519 (see Encoding)
  action.ts               the action and what the harness records of it
  mandate.ts              terms, validation, issue and verify
  approval.ts             human decisions bound to one action
  clamps.ts               the pure decision function, shared by the harness and the verifier
  receipts.ts             the two receipt types, their invariants, minting
  harness.ts              the runtime: decide, record, run, record
  verify.ts               the offline verifier
  revocation.ts           the live registry interface and signed revocation notices
  sinks.ts                memory and JSON Lines sinks
  adapter.ts              wrapping existing tool lists
  cli.ts, demo.ts         `bloom-harness verify` and `bloom-harness demo`
```
