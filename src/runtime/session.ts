import { appendFileSync, mkdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { GENESIS } from "../canonical.ts";
import { parseJsonl } from "../sinks.ts";
import { recordHash, type TraceRecord } from "./decide.ts";
import { assertClean } from "./firewall.ts";

/**
 * A session is a folder inside the workspace: session.json (where the workspace and the policy are, as relative
 * paths) and trace.jsonl (the hash-chained records). `bloom-harness run` creates it and names it to the agent's
 * process tree in BLOOM_HARNESS_SESSION; each `check-action` takes the lock, replays the trace, decides, and
 * appends one record. Tool calls cannot write here: the folder is a protected path.
 */
export const TOOL = { name: "bloom-harness", version: "0.2.0" } as const;
export const SESSION_ENV = "BLOOM_HARNESS_SESSION";
export const TRACE = "trace.jsonl";
export const META = "session.json";
const LOCK = "trace.lock";
const META_SCHEMA = "bloom-harness-session/1";

export type Meta = { schema: typeof META_SCHEMA; root: string; policy: string };

/** The session cannot be read, locked or written: every call it would have decided is blocked. */
export class SessionError extends Error {}

export const metaFor = (root: string, policy: string): Meta => ({ schema: META_SCHEMA, root, policy });

export function readMeta(dir: string): { root: string; policyPath: string; policyRel: string } {
  let m: Partial<Meta>;
  try {
    m = JSON.parse(readFileSync(join(dir, META), "utf8")) as Partial<Meta>;
  } catch {
    throw new SessionError("no readable harness session there (session.json is missing or not JSON)");
  }
  const rel = (s: unknown) => typeof s === "string" && !isAbsolute(s) && !/^[A-Za-z]:/.test(s);
  if (m.schema !== META_SCHEMA || !rel(m.root) || !rel(m.policy)) throw new SessionError("session.json is not a bloom-harness session file");
  const root = resolve(dir, m.root as string);
  return { root, policyPath: resolve(root, m.policy as string), policyRel: m.policy as string };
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
