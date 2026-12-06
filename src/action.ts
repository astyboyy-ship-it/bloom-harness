import { assertPlainJson, byteLength, hashOf, normalized } from "./canonical.ts";
import { isObj } from "./shape.ts";

/** One tool call, as an agent or a workflow step asks for it. `args` must be plain JSON. */
export type Action = { action_id: string; tool: string; args: Record<string, unknown> };

export const ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
export const TOOL_NAME = /^[A-Za-z][A-Za-z0-9_.:-]{0,63}$/;
/** The largest action the harness will record, in bytes of canonical JSON. A bigger one is refused unread. */
export const MAX_ACTION_BYTES = 65_536;

/**
 * The value the harness checks, records and hands to the tool: the input after a canonical JSON round trip, or
 * null when it is not plain JSON within MAX_ACTION_BYTES. Checking this copy, never the caller's object, means the
 * caller cannot change the action between the check and the call, and the verifier re-checks the same bytes.
 */
export function recordable(value: unknown): unknown {
  if (value === undefined) return null;
  try {
    assertPlainJson(value); // also bounds nesting depth, so a cyclic or hostile value is refused, not recursed into
    if (byteLength(value) > MAX_ACTION_BYTES) return null;
    return normalized(value);
  } catch {
    return null;
  }
}

export function actionProblems(a: unknown): string[] {
  if (a === null) return [`the action is missing, or is not plain JSON within ${MAX_ACTION_BYTES} bytes`];
  if (!isObj(a)) return ["the action is not an object"];
  const p: string[] = [];
  for (const k of Object.keys(a).sort()) if (!["action_id", "tool", "args"].includes(k)) p.push(`${k}: unknown field`);
  if (typeof a.action_id !== "string" || !ID.test(a.action_id)) p.push("action_id: expected 1-128 letters, digits, _ . : or -, starting with a letter or digit");
  if (typeof a.tool !== "string" || !TOOL_NAME.test(a.tool)) p.push("tool: expected a tool name");
  if (!isObj(a.args)) p.push("args: expected an object");
  return p;
}

/** What an approval signs and a receipt names: the action bound to one mandate. */
export const actionHash = (mandate_hash: string, a: Action): string => hashOf({ mandate_hash, action_id: a.action_id, tool: a.tool, args: a.args });
