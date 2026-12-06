/** Small structural helpers shared by the validators. Every validator returns problems; none of them throws. */

export const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export const int = (v: unknown, min: number, max = Number.MAX_SAFE_INTEGER): v is number =>
  Number.isSafeInteger(v) && (v as number) >= min && (v as number) <= max;

/** Reports each field that is not allowed and each required field that is missing, with its path. */
export function fields(p: string[], o: Record<string, unknown>, path: string, allowed: readonly string[], required: readonly string[] = allowed): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) p.push(`${path}.${k}: unknown field`);
  for (const k of required) if (!Object.hasOwn(o, k)) p.push(`${path}.${k}: missing`);
}

/** Sorts entries by key in UTF-16 code-unit order, the order canonical JSON uses. */
export const byKey = <T>([a]: [string, T], [b]: [string, T]): number => (a < b ? -1 : a > b ? 1 : 0);

export const errorText = (e: unknown): string => (e instanceof Error ? e.message : typeof e === "string" ? e : "a non-Error value was thrown").slice(0, 500);
