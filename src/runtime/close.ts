import { closeSummary, replay, watchBroken, type Budgets, type CloseRecord, type Summary, type TraceRecord, type Watch, type WorkspaceChanges } from "./decide.ts";
import { LeakBlocked } from "./firewall.ts";
import { maxIso, type Session } from "./hook.ts";
import { now } from "./args.ts";
import { outcomeText } from "./outcomes.ts";
import { appendRecord, chain, readTrace, SessionError, TRACE, withLock } from "./session.ts";
import { WATCHED } from "./watch.ts";

/** The end of a session, for `run` and `serve` alike: one last look, then the close record and its verdict. */
export type Closing = { reason: CloseRecord["reason"]; exitCode: number | null; look: () => { changed: string[]; rewritten: boolean }; workspace?: WorkspaceChanges };
export type Closed = { sum: Summary; watch: Watch; budgets: Budgets };

export function closeSession(c: Pick<Session, "dir" | "machine">, o: Closing): Closed {
  return withLock(c.dir, () => {
    const { changed, rewritten } = o.look(); // the final look, with nothing else writing
    const watch: Watch = { files: WATCHED.length, changed, trace: rewritten ? "rewritten" : "intact" };
    const { records } = readTrace(c.dir);
    const rp = replay(records);
    if (rp.problems.length || !rp.state) throw new SessionError(`the session trace does not verify, so it was not closed: ${rp.problems[0] ?? "no start record"}${rewritten ? " (it was rewritten during the session)" : ""}`);
    const at = maxIso(now(), rp.state.last_at);
    const budgets = rp.state.budgets;
    const sum = closeSummary(rp.state, o.reason, at, watch);
    const write = (workspace?: WorkspaceChanges) => appendRecord(c.dir, chain(records.at(-1) as TraceRecord, { kind: "close" as const, at, reason: o.reason, exit_code: o.exitCode, watch, ...(workspace ? { workspace } : {}), ...sum }) as TraceRecord, c.machine);
    try {
      write(o.workspace);
    } catch (e) {
      if (!(e instanceof LeakBlocked) || !o.workspace) throw e;
      write({ error: "a changed file's name looks like a machine path or a credential, so the list is withheld" });
    }
    return { sum, watch, budgets };
  });
}

export function closeText({ sum, watch, budgets }: Closed, headline: string, sign: string): string {
  const v = sum.verdict;
  return [
    `${headline}: ${v.result}${v.halt ? ` (${v.halt})` : ""}`,
    `  ${sum.counts.actions} calls: ${sum.counts.allowed} allowed${sum.outcomes ? ` (${outcomeText(sum.outcomes)})` : ""}, ${sum.counts.blocked} blocked${Object.keys(sum.counts.by_code).length ? ` (${Object.entries(sum.counts.by_code).map(([c, n]) => `${c} ${n}`).join(", ")})` : ""}; cost ${sum.usage.cost} of ${budgets.max_cost}`,
    `  Watch: hook and MCP config, git hooks, auto-run files and the trace ${watchBroken(watch) ? `CHANGED OUT OF BAND (${[...watch.changed, ...(watch.trace === "rewritten" ? [TRACE] : [])].join(", ")})` : "unchanged"}`,
    `  ${sign}`,
    "",
  ].join("\n");
}
