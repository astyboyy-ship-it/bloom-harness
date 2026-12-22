import { appendFileSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { GENESIS } from "../canonical.ts";
import { parseJsonl } from "../sinks.ts";
import { recordHash, relativePath, relativeUp, type TraceRecord } from "./decide.ts";
import { assertClean } from "./firewall.ts";

/**
 * A session is a folder inside the workspace holding one file, trace.jsonl: the hash-chained records. Its start
 * record says where the workspace and the policy are, so there is no unchained file to redirect.
 * `bloom-harness run` creates it and names it to the agent's process tree in BLOOM_HARNESS_SESSION. Each
 * `check-action` takes the lock, replays the trace, decides, and appends one record. Tool calls cannot write here:
 * the folder is a protected path, and `run` watches that the trace only grows.
 */
export const TOOL = { name: "bloom-harness", version: "0.3.0" } as const;
export const SESSION_ENV = "BLOOM_HARNESS_SESSION";
export const TRACE = "trace.jsonl";
const LOCK = "trace.lock";

/** The session cannot be read, locked or written: every call it would have decided is blocked. */
export class SessionError extends Error {}

/** Where the workspace and the policy are, from the start record. Replay checks the record itself, under the lock. */
export function readLayout(dir: string): { root: string; policyPath: string; policyRel: string; service: boolean } {
  let first: { kind?: unknown; root?: unknown; decision_point?: unknown; policy?: { path?: unknown } };
  try {
    first = JSON.parse(readFileSync(join(dir, TRACE), "utf8").split("\n", 1)[0] as string) as typeof first;
  } catch {
    throw new SessionError("no harness session there (trace.jsonl is missing or does not start with a record)");
  }
  // A decision service's session has no workspace beside it: it can be audited and signed here, never decided in.
  if (first?.kind === "start" && first.decision_point === "service" && first.root === null && relativePath(first.policy?.path)) return { root: dir, policyPath: "", policyRel: first.policy.path, service: true };
  if (first?.kind !== "start" || !relativeUp(first.root) || !relativePath(first.policy?.path)) throw new SessionError("trace.jsonl does not open with a valid start record");
  const root = resolve(dir, first.root);
  return { root, policyPath: resolve(root, first.policy.path), policyRel: first.policy.path, service: false };
}

export function readTrace(dir: string): { records: unknown[]; text: string } {
  let text: string;
  try {
    text = readFileSync(join(dir, TRACE), "utf8");
  } catch {
    throw new SessionError("the session trace cannot be read");
  }
  const { values, problems } = parseJsonl(text);
  if (problems.length) throw new SessionError(`the session trace is not JSON Lines (${problems[0]})`);
  return { records: values, text };
}

/** The next record in the chain: its sequence number, the previous hash, and its own hash. */
export function chain<R extends Omit<TraceRecord, "seq" | "prev" | "hash">>(last: { seq: number; hash: string } | null, body: R): R & { seq: number; prev: string; hash: string } {
  const r = { ...body, seq: last ? last.seq + 1 : 0, prev: last ? last.hash : GENESIS };
  return { ...r, hash: recordHash(r as unknown as TraceRecord) };
}

export const lineOf = (r: TraceRecord): string => `${JSON.stringify(r)}\n`;

/** Appends one record after the leak firewall passes it; a record that cannot be written is never half-written. */
export function appendRecord(dir: string, r: TraceRecord, machinePaths: string[]): void {
  const line = lineOf(r);
  assertClean([{ path: TRACE, content: line }], machinePaths);
  try {
    appendFileSync(join(dir, TRACE), line, { encoding: "utf8", flag: "a" });
  } catch (e) {
    throw new SessionError(`the trace could not be written (${(e as NodeJS.ErrnoException).code ?? "error"})`);
  }
}

const pause = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** One decision at a time per session, across processes: parallel tool calls queue here. */
export function withLock<T>(dir: string, fn: () => T, waitMs = 5_000): T {
  const lock = join(dir, LOCK);
  const until = Date.now() + waitMs;
  for (;;) {
    try {
      mkdirSync(lock);
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw new SessionError(`the session lock cannot be taken (${(e as NodeJS.ErrnoException).code ?? "error"})`);
      try {
        if (Date.now() - statSync(lock).mtimeMs > 30_000) {
          rmSync(lock, { recursive: true, force: true }); // left by a call that died mid-decision
          continue;
        }
      } catch {
        continue; // released between the two calls
      }
      if (Date.now() > until) throw new SessionError("the session is locked by another call for too long");
      pause(15);
    }
  }
  try {
    return fn();
  } finally {
    rmSync(lock, { recursive: true, force: true });
  }
}
