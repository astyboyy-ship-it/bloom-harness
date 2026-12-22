import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { hashOf, HEX64 } from "../canonical.ts";
import { DOMAIN, isPublicKey, isSignature, verifySignature, type Signer } from "../keys.ts";
import type { BoundaryCheck } from "./decide.ts";
import { TOOL } from "./session.ts";

/**
 * Bloom Boundary, run again by the harness on the workspace as it is now: `diff --strict` against the signed lock.
 * A proof says what the configuration was when it was signed; this says whether it still is. The harness reads only
 * the result. It never decides what counts as drift, and a check that cannot be completed is an ERROR, not a PASS.
 */
export type BoundaryArgs = { bin: string; root: string; lock: string; policy: string; flags: string[] };

/** One finding of a Boundary check, as a line for a person. */
export const findingLine = (f: BoundaryCheck["findings"][number]): string => `  ${f.code} ${f.subject}${f.trigger ? ` (starts by itself: ${f.trigger})` : ""}`;

/** `--boundary-bin`, or a Bloom Boundary checkout beside this one. */
export function findBoundary(given: string | undefined): string | null {
  if (given) return existsSync(given) ? given : null;
  const beside = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
  return ["bloom-boundary-kit", "bloom-boundary"].map((d) => join(beside, d, "bin", "boundary.mjs")).find((f) => existsSync(f)) ?? null;
}

/** `why` is Boundary's own sentence for each finding, for the person at the terminal; the signed record holds the codes. */
export type Checked = BoundaryCheck & { version: string | null; message: string; why?: string[] };
export function runBoundary(a: BoundaryArgs): Checked {
  const r = spawnSync(process.execPath, [a.bin, "diff", "--root", a.root, "--strict", "--json", "--baseline", a.lock, "--policy", a.policy, ...a.flags], { cwd: a.root, encoding: "utf8", windowsHide: true, timeout: 60_000, maxBuffer: 64 * 1024 * 1024 });
  const error = (why: string): Checked => ({ result: "ERROR", findings: [{ code: "BOUNDARY_ERROR", subject: why }], version: null, message: (r.stderr ?? "").trim() });
  if (r.error || (r.status !== 0 && r.status !== 1)) return error(r.error ? "Bloom Boundary could not be run to the end" : `Bloom Boundary gave no verdict (exit ${String(r.status)})`);
  let p: { tool?: { name?: unknown; version?: unknown }; gate?: { result?: unknown }; drift?: unknown; policy?: { strict?: unknown }; findings?: { code: string; subject: string; blocking?: boolean; trigger?: unknown; message?: unknown }[] };
  try {
    p = JSON.parse(r.stdout) as typeof p;
  } catch {
    return error("Bloom Boundary's answer is not JSON");
  }
  if (p?.tool?.name !== "bloom-boundary" || !p.drift || p.policy?.strict !== true || !Array.isArray(p.findings)) return error("the answer is not a strict Bloom Boundary check against a lock");
  const open = p.findings.filter((f) => f.blocking);
  const findings = open.map((f) => ({ code: String(f.code), subject: String(f.subject), ...(typeof f.trigger === "string" && { trigger: f.trigger }) }));
  const version = String(p.tool.version);
  if (p.gate?.result === "PASS" && r.status === 0 && !findings.length) return { result: "PASS", findings: [], version, message: "" };
  if (p.gate?.result === "BLOCKED" && r.status === 1 && findings.length) return { result: "BLOCKED", findings, version, message: "", why: open.map((f) => String(f.message ?? "")) };
  return error("Bloom Boundary's result, exit code and findings do not agree");
}

/**
 * `bloom-harness-start/1`: the signed answer to "may this session start here, now?", written whether it starts or
 * not. A refusal is evidence too, and there is no session to hold it.
 */
export const START_SCHEMA = "bloom-harness-start/1";
export type StartBody = { schema: typeof START_SCHEMA; tool: { name: string; version: string }; at: string; lock: { digest: string; signer: string }; policy_sha256: string; criteria_sha256: string | null; boundary: BoundaryCheck & { version: string | null }; decision: "START" | "REFUSE" };
export type StartDecision = StartBody & { signer: { public_key: string }; digest: string; signature: string };

export function signStart(o: Omit<StartBody, "schema" | "tool" | "decision">, signer: Signer): StartDecision {
  const body = { schema: START_SCHEMA as typeof START_SCHEMA, tool: { ...TOOL }, ...o, decision: o.boundary.result === "PASS" ? ("START" as const) : ("REFUSE" as const), signer: { public_key: signer.publicKey } };
  const digest = hashOf(body);
  return { ...body, digest, signature: signer.sign(DOMAIN.start, digest) };
}

/** Problems with a start decision: empty when it is intact, signed by a pinned key, and follows from its findings. */
export function startProblems(doc: unknown, trust: string[]): string[] {
  const d = doc as StartDecision;
  const { digest, signature, ...body } = d;
  const p: string[] = [];
  const signer = isPublicKey(d.signer?.public_key) ? d.signer.public_key : null;
  if (typeof digest !== "string" || !HEX64.test(digest) || hashOf(body) !== digest) p.push("the content does not match the digest: it was altered after it was signed");
  else if (!signer || !isSignature(signature) || !verifySignature(signer, DOMAIN.start, digest, signature)) p.push("the signature does not verify under the signer key and the start-decision domain");
  if (!trust.length) p.push("the signer is not pinned: pass --trust <public key>");
  else if (signer && !trust.includes(signer)) p.push("signed by a key that is not in --trust");
  const passed = d.boundary?.result === "PASS" && d.boundary.findings?.length === 0;
  if (d.decision !== (passed ? "START" : "REFUSE")) p.push(`it says ${String(d.decision)}, which does not follow from its Boundary result (${String(d.boundary?.result)})`);
  return p;
}
