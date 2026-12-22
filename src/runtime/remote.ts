import { request } from "node:http";
import { UsageError, type RuntimeIo } from "./args.ts";
import { blocked } from "./hook.ts";

/**
 * The generator's side of the decision service: `check-action --remote` and `record-outcome --remote`. It forwards
 * the hook's payload and repeats the answer. It reads no policy, holds no key and writes no trace, so there is
 * nothing here for the agent to change that would turn a block into an allow. For check-action every doubt is a
 * block: no answer, a late one, another status, or an answer that is not exactly the service's own shape.
 */
export const ANSWER_SCHEMA = "bloom-harness-answer/1";
export const MAX_BODY = 16 * 1024 * 1024;
/** Longer than a Boundary re-check takes, shorter than the 60 s Claude Code gives a hook. */
const WAIT_MS = 40_000;

export function addressOf(text: string): { host: string; port: number } {
  const m = /^(?:http:\/\/)?(\[[0-9a-f:.]+\]|[A-Za-z0-9.-]+):(\d{1,5})\/?$/i.exec(text);
  const port = Number(m?.[2]);
  if (!m || port > 65_535) throw new UsageError("an address is <host>:<port>, such as controls:7070 (plain http, for an internal network only)");
  return { host: (m[1] as string).replace(/^\[|\]$/g, ""), port };
}

function post(to: { host: string; port: number }, path: string, body: string, ms: number): Promise<unknown> {
  return new Promise((done, fail) => {
    const req = request({ ...to, path, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) }, signal: AbortSignal.timeout(ms) }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (d: string) => {
        text += d;
        if (text.length > 1024 * 1024) req.destroy(new Error("the answer is too long"));
      });
      res.on("error", fail);
      res.on("end", () => {
        try {
          if (res.statusCode !== 200) throw new Error(`it answered with status ${String(res.statusCode)}`);
          done(JSON.parse(text));
        } catch (e) {
          fail(e instanceof SyntaxError ? new Error("its answer is not JSON") : e);
        }
      });
    });
    req.on("error", fail);
    req.end(body);
  });
}

const why = (e: unknown): string => {
  const c = e as NodeJS.ErrnoException;
  return c?.name === "AbortError" || c?.name === "TimeoutError" ? "it did not answer in time" : c?.code ? `it cannot be reached (${c.code})` : c instanceof Error ? c.message : "it failed";
};

export async function checkRemote(address: string, input: string, json: boolean, io: RuntimeIo, ms = WAIT_MS): Promise<number> {
  try {
    const a = (await post(addressOf(address), "/v1/check", input, ms)) as { schema?: unknown; decision?: unknown; message?: unknown; record?: { harness_decision?: unknown; seq?: unknown } } | null;
    if (a?.schema !== ANSWER_SCHEMA || typeof a.message !== "string" || a.record?.harness_decision !== a.decision) throw new Error("its answer is not a decision");
    if (json) io.stdout(`${JSON.stringify(a.record)}\n`);
    // Only one exact answer lets a call through: an allow, recorded in the service's trace.
    if (a.decision === "allow" && Number.isSafeInteger(a.record?.seq)) return 0;
    if (a.decision !== "block") throw new Error("its answer is not a decision");
    io.stderr(a.message.slice(0, 16_384) || "bloom-harness blocked this call\n");
    return 2;
  } catch (e) {
    return blocked(io, false, null, e instanceof UsageError ? e.message : `the decision service gave no decision: ${why(e)}`);
  }
}

/** Null when the outcome was recorded, else why not. It never fails the call: the call has already happened. */
export async function outcomeRemote(address: string, input: string, ms = 5_000): Promise<string | null> {
  try {
    const a = (await post(addressOf(address), "/v1/outcome", input, ms)) as { schema?: unknown; recorded?: unknown; message?: unknown } | null;
    return a?.schema === ANSWER_SCHEMA && a.recorded === true ? null : typeof a?.message === "string" ? a.message.slice(0, 500).trim() : "the decision service gave no answer it can read";
  } catch (e) {
    return e instanceof UsageError ? e.message : `the decision service: ${why(e)}`;
  }
}
