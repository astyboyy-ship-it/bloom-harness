import { createHash } from "node:crypto";

/**
 * Canonical JSON and hashing. Every hash and signature in Bloom Harness covers this encoding: object keys sorted by
 * UTF-16 code units, no whitespace, undefined object members dropped and undefined array items written as null.
 * It is the canonical JSON of bloom-exchange's core (packages/core/src/canonical.ts); test/canonical.test.ts checks
 * the two byte for byte when that repository is checked out beside this one.
 */

export class NotJsonError extends Error {
  readonly code = "NOT_PLAIN_JSON";
}

export function canonicalize(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new NotJsonError("non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : canonicalize(v))).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
  }
  throw new NotJsonError(`${typeof value} is not JSON`);
}

export const MAX_DEPTH = 64;

/**
 * Hashed values must be plain JSON: null, booleans, strings, finite numbers, arrays and plain objects of data
 * properties. A Date, Map, class instance, getter, function or BigInt would hash differently from how it
 * serializes, so a receipt holding one could never verify after a JSON round trip. Refused, never coerced.
 */
export function assertPlainJson(value: unknown, path = "$", depth = 0): void {
  if (depth > MAX_DEPTH) throw new NotJsonError(`${path}: nested deeper than ${MAX_DEPTH} levels`);
  if (value === null || value === undefined || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new NotJsonError(`${path}: non-finite number`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => assertPlainJson(v, `${path}[${i}]`, depth + 1));
    return;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new NotJsonError(`${path}: ${proto?.constructor?.name ?? "non-plain"} object is not JSON`);
    for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(value))) {
      if (!d.enumerable) continue;
      if (d.get || d.set) throw new NotJsonError(`${path}.${k}: accessor property is not JSON`);
      assertPlainJson(d.value, `${path}.${k}`, depth + 1);
    }
    return;
  }
  throw new NotJsonError(`${path}: ${typeof value} is not JSON`);
}

export const sha256Hex = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

export const hashOf = (value: unknown): string => {
  assertPlainJson(value);
  return sha256Hex(canonicalize(value));
};

export const byteLength = (value: unknown): number => Buffer.byteLength(canonicalize(value), "utf8");

/** The value exactly as a verifier will see it after a JSON round trip: what the harness checks and records. */
export const normalized = (value: unknown): unknown => JSON.parse(canonicalize(value));

export const GENESIS = "0".repeat(64);
export const HEX64 = /^[0-9a-f]{64}$/;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** Exactly what `Date#toISOString` prints for a real instant: "2027-02-30T…" (normalized to March) is refused. */
export const isIso = (s: unknown): s is string => typeof s === "string" && ISO_MS.test(s) && !Number.isNaN(Date.parse(s)) && new Date(s).toISOString() === s;

/** Removes the named members, for hashing the body an artifact's own hash and signature are computed over. */
export function without<T extends object, K extends keyof T>(obj: T, ...keys: K[]): Omit<T, K> {
  const out: Record<string, unknown> = { ...(obj as Record<string, unknown>) };
  for (const k of keys) delete out[k as string];
  return out as Omit<T, K>;
}
