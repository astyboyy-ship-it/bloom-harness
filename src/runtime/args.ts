import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { pinsFromFlags, type Pin } from "../agility.ts";
import { isPublicKey } from "../keys.ts";
import { realish } from "./classify.ts";
import { DEFAULT_BUDGETS, type Budgets } from "./decide.ts";
import { assertClean } from "./firewall.ts";

/** Options, paths and output checks shared by the runtime commands and the decision service. */
export type RuntimeIo = { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string; env: NodeJS.ProcessEnv; stdin: () => string };
export class UsageError extends Error {}

export type Parsed = { flags: Map<string, string[]>; bools: Set<string>; pos: string[]; rest: string[] };
export function parseArgs(argv: string[], valued: string[], bools: string[] = []): Parsed {
  const p: Parsed = { flags: new Map(), bools: new Set(), pos: [], rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i] as string;
    if (t === "--") {
      p.rest = argv.slice(i + 1);
      break;
    }
    if (bools.includes(t)) p.bools.add(t);
    else if (valued.includes(t)) {
      const v = argv[i + 1];
      // A value may start with "--": a base64url key does, about once in 4,096. Only an option name is not a value.
      if (v === undefined || v === "--" || valued.includes(v) || bools.includes(v)) throw new UsageError(`${t} needs a value`);
      p.flags.set(t, [...(p.flags.get(t) ?? []), v]);
      i++;
    } else if (t.startsWith("--")) throw new UsageError(`unknown option ${t}`);
    else p.pos.push(t);
  }
  return p;
}
export const one = (p: Parsed, k: string): string | undefined => p.flags.get(k)?.at(-1);
/** --trust-pq style pins for the keys given with `trustFlag`; a bad pin is a usage error naming the flag. */
export const pinFlags = (p: Parsed, flag: string, trusted: string[], trustFlag: string): Map<string, Pin> => {
  try {
    return pinsFromFlags(p.flags.get(flag) ?? [], trusted);
  } catch (e) {
    throw new UsageError(`${flag}: ${(e as Error).message.replace(/^--trust-pq: /, "").replaceAll("--trust ", `${trustFlag} `)}`);
  }
};
export const keys = (p: Parsed, k: string): string[] => {
  const ks = (p.flags.get(k) ?? []).flatMap((v) => v.split(",")).filter(Boolean);
  for (const x of ks) if (!isPublicKey(x)) throw new UsageError(`${k} takes an Ed25519 public key (43 base64url characters)`);
  return ks;
};
/** Every path run, packet and the hook compare is resolved the same way: links and short names expanded. */
export const real = (p: string): string => realish(resolve(p));
export const inside = (root: string, p: string): boolean => {
  const r = relative(root, p);
  return r === "" || (r.split(sep)[0] !== ".." && !isAbsolute(r));
};
export const posix = (p: string): string => p.split(sep).join("/");
export const homeOf = (io: RuntimeIo): string => real(io.env.BLOOM_HARNESS_HOME ? resolve(io.env.BLOOM_HARNESS_HOME) : homedir());
export const now = (): string => new Date().toISOString();

export function readJson(file: string, what: string): unknown {
  try {
    return JSON.parse(readFileSync(file, "utf8").replace(/^﻿/, ""));
  } catch {
    throw new UsageError(`${what} is not a readable JSON file`);
  }
}

export function count(p: Parsed, k: string, dflt: number): number {
  const v = one(p, k);
  if (v === undefined) return dflt;
  if (!/^\d+$/.test(v) || Number(v) < 1 || !Number.isSafeInteger(Number(v))) throw new UsageError(`${k} takes a whole number of at least 1`);
  return Number(v);
}
export function duration(p: Parsed, k: string, dflt: number): number {
  const v = one(p, k);
  if (v === undefined) return dflt;
  const m = /^(\d+)(ms|s|m|h)?$/.exec(v);
  const n = m ? Number(m[1]) * { ms: 1, s: 1_000, m: 60_000, h: 3_600_000 }[(m[2] ?? "ms") as "ms"] : 0;
  if (!m || n < 1 || !Number.isSafeInteger(n)) throw new UsageError(`${k} takes a duration such as 90s, 30m or 2h`);
  return n;
}

/** Writes nothing, prints nothing: the caller reports a LeakBlocked. */
export const clean = (machine: string[], items: { path: string; content: string }[]) => assertClean(items, machine);

export const BUDGET_FLAGS = ["--max-calls", "--max-cost", "--max-wall", "--max-repeats", "--max-blocks"];
export const budgetsFrom = (p: Parsed): Budgets => ({
  ...DEFAULT_BUDGETS,
  max_calls: count(p, "--max-calls", DEFAULT_BUDGETS.max_calls),
  max_cost: count(p, "--max-cost", DEFAULT_BUDGETS.max_cost),
  max_wall_ms: duration(p, "--max-wall", DEFAULT_BUDGETS.max_wall_ms),
  max_repeats: count(p, "--max-repeats", DEFAULT_BUDGETS.max_repeats),
  max_consecutive_blocks: count(p, "--max-blocks", DEFAULT_BUDGETS.max_consecutive_blocks),
});
export const sha256 = (b: string | Buffer): string => createHash("sha256").update(b).digest("hex");
