import type { Action } from "./action.ts";
import type { Approval } from "./approval.ts";
import type { Harness, ToolOutcome } from "./harness.ts";

/**
 * Drop-in wrapping for tool lists. ToolLike is the shape most tool-calling loops already use: a name and
 * execute(raw) returning { ok, output } or { ok, error }. A wrapped tool goes through the harness on every call.
 * A refusal comes back as { ok: false, error } so the model sees why and can change course; a halt throws
 * RunHalted, which ends the loop.
 */
export type ToolLike = { name: string; execute: (raw: unknown, signal?: AbortSignal) => Promise<ToolOutcome> };

export type GuardOptions = {
  /**
   * The action_id for a call. Pass the model's tool_use id, so a call refused for want of approval can be approved
   * and retried under the same id. The default, "<tool>:<n>", gives every call a new id.
   */
  idFor?: (tool: string, raw: unknown) => string;
  /** The approval to present with a call, if one exists (for example, from an approvals inbox keyed by action). */
  approvalFor?: (action: Action) => Approval | undefined;
};

export function guardTools<T extends ToolLike>(harness: Harness, tools: readonly T[], o: GuardOptions = {}): T[] {
  let n = 0;
  return tools.map(
    (t) =>
      ({
        ...t,
        execute: async (raw: unknown): Promise<ToolOutcome> => {
          const action: Action = { action_id: o.idFor ? o.idFor(t.name, raw) : `${t.name}:${++n}`, tool: t.name, args: raw as Record<string, unknown> };
          const r = await harness.call(action, (args, ctx) => t.execute(args, ctx.signal), { approval: o.approvalFor?.(action) });
          return r.ok ? { ok: true, output: r.output } : { ok: false, error: r.error };
        },
      }) as T,
  );
}
