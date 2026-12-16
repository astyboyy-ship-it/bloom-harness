import { createHash } from "node:crypto";
import { canonicalize, HEX64, hashOf } from "../canonical.ts";
import { agilityProblems, algFields, checkerOf, cosign, type Pin } from "../agility.ts";
import { DOMAIN, isPublicKey, isSignature, verifySignature, type Signer } from "../keys.ts";
import { parseJsonl } from "../sinks.ts";
import { CODE_TEXT, HALTS, HARD, replay, summarize, watchBroken, type ActionRecord, type Budgets, type Replay, type Summary, type Watch } from "./decide.ts";
import { LEASE_CODES, leaseSummary } from "./lease.ts";
import { BOUNDARY_PROOF_SCHEMA, type BoundaryBinding } from "./policy.ts";
import { TOOL, TRACE } from "./session.ts";

/**
 * `harness-proof.json`: one signed statement of a runtime session. It binds the policy (and the Boundary proof,
 * when the session was bound to one), the budgets, the counts, the terminal verdict, and the exact bytes of the
 * trace and the packet beside it. `verify` recomputes all of it from the trace, offline.
 */
export const PROOF_SCHEMA = "bloom-harness-proof/1";
export const PACKET_MD = "RUNTIME_EXECUTION_PACKET.md";

export type Proof = Summary & {
  schema: typeof PROOF_SCHEMA;
  tool: { name: string; version: string };
  issued_at: string;
  session: { id: string; started_at: string; closed_at: string | null; close_reason: string | null; exit_code: number | null; watch: Watch | null };
  /** `lease` only in sessions run under a Boundary lease, so older proofs compare unchanged. */
  policy: { path: string; digests: string[]; boundary: BoundaryBinding | null; lease?: ReturnType<typeof leaseSummary> };
  budgets: Budgets;
  trace: { file: typeof TRACE; records: number; head: string };
  artifacts: { path: string; sha256: string }[];
  signer: { kind: "key-file"; label: string; public_key: string };
  /** Crypto-agility (../agility.ts): absent on proofs made before it, which verify as Ed25519 alone. */
  algs?: string[];
  cosigner_keys?: string[];
  checker?: { name: string; version: string; sha256: string };
  digest: string;
  signature: string;
  cosignatures?: string[];
};
export type ProofBody = Omit<Proof, "artifacts" | "digest" | "signature" | "cosignatures">;

const sha256 = (s: string | Buffer): string => createHash("sha256").update(s).digest("hex");

/** Everything the proof states about the session, read from a replayed trace. */
export function facts(rp: Replay): Omit<ProofBody, "schema" | "tool" | "issued_at" | "signer" | "trace"> {
  const st = rp.state;
  const start = rp.start;
  if (!st || !start) throw new Error("the trace has no valid start record");
  const close = rp.close;
  const sum: Summary = close ? { verdict: close.verdict, usage: close.usage, counts: close.counts, ...(close.outcomes ? { outcomes: close.outcomes } : {}) } : summarize(st, false);
  return {
    session: { id: start.session_id, started_at: start.at, closed_at: close?.at ?? null, close_reason: close?.reason ?? null, exit_code: close?.exit_code ?? null, watch: close?.watch ?? null },
    policy: { path: start.policy.path, digests: st.policies, boundary: start.policy.boundary, ...(start.lease ? { lease: leaseSummary(start.lease) } : {}) },
    budgets: start.budgets,
    ...sum,
  };
}

/** What `run` saw from outside the agent, in one sentence. */
function watchLine(w: Watch | null): string {
  if (!w) return "No watch result: the session was not closed by `bloom-harness run`.";
  if (!watchBroken(w)) return "While the agent ran, `bloom-harness run` watched the hook and MCP configuration, the git hooks and the trace from outside it: none of them changed out of band.";
  const what = [...w.changed.map((c) => `\`${c}\``), ...(w.trace === "rewritten" ? ["trace records already written"] : [])].join(", ");
  return `**Changed outside the inspected tool calls: ${what}.** A tool call that names these paths is always blocked, so the change came from somewhere the hook cannot see: a script an approved command ran, a process it started, or another process.`;
}

const ms = (n: number): string => (n < 1_000 ? `${n} ms` : n < 60_000 ? `${(n / 1_000).toFixed(1)} s` : `${(n / 60_000).toFixed(1)} min`);
const cell = (s: string): string => s.replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");

/** The human-readable packet. Deterministic from the proof body and the trace, so `verify` re-renders it. */
export function renderPacket(p: ProofBody, actions: ActionRecord[]): string {
  const v = p.verdict;
  const L: string[] = [
    "# Runtime execution packet",
    "",
    `Bloom Harness ${p.tool.version}, session \`${p.session.id}\`, signed ${p.issued_at} by \`${p.signer.public_key}\`.`,
    "",
    `**Verdict: ${v.result}${v.halt ? ` (${v.halt}: ${CODE_TEXT[v.halt] ?? ""})` : ""}.** ${p.session.closed_at ? `The session closed (${p.session.close_reason}) at ${p.session.closed_at}.` : "The session never closed: the run that owned it did not finish."}`,
    "",
    "| Budget | Used | Limit |",
    "|---|---|---|",
    `| Tool calls allowed | ${p.usage.calls} | ${p.budgets.max_calls} |`,
    `| Cost units | ${p.usage.cost} | ${p.budgets.max_cost} |`,
    `| Wall clock | ${ms(p.usage.wall_ms)} | ${ms(p.budgets.max_wall_ms)} |`,
    `| Same call repeated (loop) | - | ${p.budgets.max_repeats} in the last ${p.budgets.loop_window} |`,
    `| Blocked calls in a row (circuit) | - | ${p.budgets.max_consecutive_blocks} |`,
    "",
    `Policy \`${p.policy.path}\`, digest \`${p.policy.digests[0]}\`${p.policy.digests.length > 1 ? `, changed ${p.policy.digests.length - 1} time(s) during the session (each version is in the trace)` : ""}.`,
    ...(p.policy.lease ? [`Run under the Boundary lease \`${p.policy.lease.lease_id}\` (digest \`${p.policy.lease.digest}\`, signed by \`${p.policy.lease.signer}\`, in force ${p.policy.lease.not_before} to ${p.policy.lease.not_after}, tools: ${p.policy.lease.tools.join(", ") || "none"}): every call was checked against it too, and its blocks carry its own codes.`] : []),
    p.policy.boundary ? `Bound to the Boundary proof \`${p.policy.boundary.digest}\` (posture PASS, issued ${p.policy.boundary.issued_at}, signed by \`${p.policy.boundary.signer}\`): this run enforced the policy that proof signed.` : "Not bound to a Boundary proof.",
    "",
    watchLine(p.session.watch),
    "",
    "## Decisions",
    "",
    `${p.counts.actions} calls: ${p.counts.allowed} allowed, ${p.counts.blocked} blocked; ${p.counts.approved} finding(s) lifted by an approval in the policy.`,
    ...(p.outcomes ? ["", `Of the ${p.counts.allowed} allowed calls: ${p.outcomes.executed} executed, ${p.outcomes.failed} failed, ${p.outcomes.interrupted} interrupted, ${p.outcomes.host_denied} host denied (Claude Code asked for permission and never ran it), ${p.outcomes.unknown} unknown (no outcome reached the harness). Allowed is the harness's decision; these are what happened next.`] : []),
    "",
  ];
  const codes = Object.keys(p.counts.by_code).sort();
  if (codes.length) {
    L.push("| Code | Blocked | Why | Approvable |", "|---|---|---|---|");
    for (const c of codes) L.push(`| ${c} | ${p.counts.by_code[c]} | ${CODE_TEXT[c] ?? ""} | ${(HARD as readonly string[]).includes(c) || (HALTS as readonly string[]).includes(c) || (LEASE_CODES as readonly string[]).includes(c) ? "no" : c.endsWith("_ERROR") ? "-" : "yes, per call"} |`);
    L.push("");
  }
  const blocked = actions.filter((a) => a.decision === "block");
  if (blocked.length) {
    L.push("## Blocked calls", "", "| # | Tool | Target | Codes |", "|---|---|---|---|");
    for (const a of blocked.slice(0, 100)) L.push(`| ${a.seq} | ${cell(a.action.tool)} | ${cell(a.action.target)} | ${a.findings.filter((f) => f.approved === undefined).map((f) => f.code).join(", ")}${a.halt && a.halt !== a.findings[0]?.code ? `; halts ${a.halt}` : ""} |`);
    if (blocked.length > 100) L.push(`| | | ${blocked.length - 100} more in trace.jsonl | |`);
    L.push("");
  }
  L.push(
    "## Check it",
    "",
    "```sh",
    `bloom-harness verify harness-proof.json --trust ${p.signer.public_key}`,
    "```",
    "",
    "Offline and with no repository: the signature under the harness proof domain, the pinned signer, the sha256 of",
    "trace.jsonl and of this file, the trace's hash chain, every decision recomputed from the policy and the records",
    "before it, and the counts and verdict recomputed from the trace.",
    "",
    "## What it does not prove",
    "",
    "- Decisions are recomputed from the recorded actions. The raw tool input is not recorded (only a digest, withheld",
    "  when the input carried a credential), so how a call was classified is attested by the signer, not recomputed.",
    "- It covers the calls that reached the hook. A process the agent started outside its tools is not seen.",
    "- The trace is tamper-evident once signed. Before that, tool calls cannot write the session folder, an edit to a",
    "  record breaks the chain, and `run` (outside the agent) stops the session if a record it has read changes, even",
    "  with the chain rewritten. A process of the same user that reads `run`'s memory, or edits a record before `run`",
    "  reads it (it looks every 250 ms), is not caught.",
    "",
  );
  return L.join("\n");
}

/**
 * Signs a replayed session: the proof body from the trace, the packet rendered from it, and the sha256 of both files.
 * `packet` writes what this returns; the claim adapter (../claim.ts) and the tests sign in process with it.
 */
export function sealProof(rp: Replay, records: unknown[], traceText: string, signer: Signer, issued_at: string): { proof: Proof; md: string } {
  const body: ProofBody = { schema: PROOF_SCHEMA, tool: { ...TOOL }, issued_at, ...facts(rp), trace: { file: TRACE, records: records.length, head: rp.head }, signer: { kind: "key-file", label: "Ed25519 key file (--key)", public_key: signer.publicKey }, ...algFields(signer), checker: checkerOf() };
  const md = renderPacket(body, records.filter((r): r is ActionRecord => (r as ActionRecord).kind === "action"));
  const unsigned = { ...body, artifacts: [{ path: PACKET_MD, sha256: sha256(Buffer.from(md, "utf8")) }, { path: TRACE, sha256: sha256(Buffer.from(traceText, "utf8")) }] };
  const digest = hashOf(unsigned);
  const proof: Proof = { ...unsigned, digest, signature: signer.sign(DOMAIN.proof, digest), ...cosign(signer, DOMAIN.proof, digest) };
  if (!verifySignature(proof.signer.public_key, DOMAIN.proof, digest, proof.signature) || agilityProblems(proof as unknown as Record<string, unknown>, DOMAIN.proof, digest).length)
    throw new Error("the signature does not verify under the key it was made with; nothing was written");
  return { proof, md };
}

export type VerifyResult = { ok: boolean; trusted: boolean; problems: string[]; notes: string[]; signer: string | null; verdict: string | null };

export function verifyHarnessProof(doc: unknown, trust: string[], read: (name: string) => Buffer | null, pins: Map<string, Pin> = new Map()): VerifyResult {
  try {
    return check(doc, trust, read, pins);
  } catch (e) {
    return { ok: false, trusted: false, problems: [`the proof is malformed (${e instanceof Error ? e.message : String(e)})`], notes: [], signer: null, verdict: null };
  }
}

const FOREIGN: Record<string, string> = { [BOUNDARY_PROOF_SCHEMA]: "a Bloom Boundary proof: check it with bloom-boundary verify", "bloom-gate-attestation/1": "a Bloom Gate attestation: check it with gate verify" };

function check(doc: unknown, trust: string[], read: (name: string) => Buffer | null, pins: Map<string, Pin>): VerifyResult {
  const problems: string[] = [];
  const notes: string[] = [];
  const d = doc as Proof;
  if (!d || typeof d !== "object" || d.schema !== PROOF_SCHEMA) {
    const kind = d && typeof d === "object" ? FOREIGN[String((d as { schema?: unknown }).schema)] : undefined;
    return { ok: false, trusted: false, problems: [`not a ${PROOF_SCHEMA} file${kind ? `: this is ${kind}` : ""}`], notes, signer: null, verdict: null };
  }
  const signer = isPublicKey(d.signer?.public_key) ? d.signer.public_key : null;
  if (!signer) problems.push("signer.public_key is missing or not an Ed25519 public key");
  const { digest, signature, cosignatures: _cosignatures, ...body } = d;
  if (typeof digest !== "string" || !HEX64.test(digest)) problems.push("digest is missing or malformed");
  else if (hashOf(body) !== digest) problems.push("the content does not match the digest: the proof was altered after it was signed");
  if (!isSignature(signature)) problems.push("signature is missing or malformed");
  else if (signer && typeof digest === "string" && !verifySignature(signer, DOMAIN.proof, digest, signature)) problems.push("the signature does not verify under the signer key and the harness proof domain");
  else if (typeof digest === "string") problems.push(...agilityProblems(d as unknown as Record<string, unknown>, DOMAIN.proof, digest, "optional", (signer && pins.get(signer)) || null));

  const files = new Map<string, Buffer>();
  const names = Array.isArray(d.artifacts) ? d.artifacts.map((a) => a?.path) : [];
  if (canonicalize([...names].sort()) !== canonicalize([PACKET_MD, TRACE].sort())) problems.push(`artifacts must list exactly ${PACKET_MD} and ${TRACE}`);
  for (const a of Array.isArray(d.artifacts) ? d.artifacts : []) {
    if (a?.path !== PACKET_MD && a?.path !== TRACE) continue;
    const bytes = read(a.path);
    if (!bytes) problems.push(`${a.path} is missing beside the proof`);
    else if (sha256(bytes) !== a.sha256) problems.push(`${a.path} was changed: its sha256 does not match the proof`);
    else files.set(a.path, bytes);
  }

  const traceBytes = files.get(TRACE);
  if (traceBytes) {
    const { values, problems: jp } = parseJsonl(traceBytes.toString("utf8"));
    if (jp.length) problems.push(`trace: ${jp[0]}`);
    const rp = replay(values);
    problems.push(...rp.problems.map((x) => `trace: ${x}`));
    if (!rp.problems.length && rp.state) {
      if (d.trace?.head !== rp.head || d.trace?.records !== values.length || d.trace?.file !== TRACE) problems.push("the proof's trace head or record count does not match trace.jsonl");
      const f = facts(rp);
      if (canonicalize({ session: d.session, policy: d.policy, budgets: d.budgets }) !== canonicalize({ session: f.session, policy: f.policy, budgets: f.budgets })) problems.push("the session, policy or budgets in the proof do not match the trace");
      if (canonicalize({ verdict: d.verdict, usage: d.usage, counts: d.counts, outcomes: d.outcomes }) !== canonicalize({ verdict: f.verdict, usage: f.usage, counts: f.counts, outcomes: f.outcomes }))
        problems.push(`the recorded verdict does not follow from the trace: recorded ${String(d.verdict?.result)}, the trace gives ${f.verdict.result}${f.verdict.halt ? ` (${f.verdict.halt})` : ""}`);
      const md = files.get(PACKET_MD);
      const actions = values.filter((r): r is ActionRecord => (r as ActionRecord)?.kind === "action");
      if (md && md.toString("utf8") !== renderPacket(body as ProofBody, actions)) problems.push(`${PACKET_MD} does not say what the proof and the trace say`);
    }
  }

  let trusted = false;
  if (signer && trust.length) {
    trusted = trust.includes(signer);
    if (!trusted) problems.push("signed by a key that is not in --trust");
  } else if (signer) problems.push("the signer is not pinned: pass --trust <public key> (a valid signature from an unknown key proves only that someone with that key signed it)");
  if (d.tool?.name !== TOOL.name) notes.push(`made by ${String(d.tool?.name)}`);
  return { ok: problems.length === 0, trusted, problems, notes, signer, verdict: d.verdict?.result ? `${d.verdict.result}${d.verdict.halt ? ` (${d.verdict.halt})` : ""}` : null };
}
