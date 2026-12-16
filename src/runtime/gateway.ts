import { spawn } from "node:child_process";
import type { RuntimeIo } from "./commands.ts";

/**
 * MCP gateway mode: the boundary without a host hook. `bloom-harness gateway --server <name> -- <server command>`
 * is what an MCP client is configured to start instead of the server. It starts the real server and sits between the
 * two on stdio (JSON-RPC 2.0, one message per line, as MCP's stdio transport sends them):
 *
 * - every `tools/call` from the client is rendered as the PreToolUse payload a host would send for the MCP tool
 *   `mcp__<server>__<tool>`, and decided by `check-action` itself (the same function, in process): the same policy,
 *   lease, breaker, budgets, codes and trace record. Allowed: forwarded unchanged. Blocked: the server never sees
 *   it, and the client gets a JSON-RPC error naming the codes;
 * - the server's answer to an allowed call is recorded as its outcome by `record-outcome` itself (a result is
 *   executed, an error or a result with isError is failed), then forwarded unchanged;
 * - everything else (initialize, tools/list, notifications, the server's own requests) passes through unchanged.
 *
 * Fail closed: a client line that is not JSON is answered with a parse error and never forwarded (a lenient server
 * might read it as a call); a batch (a JSON array) holding a tools/call is refused whole. A notification-style
 * tools/call (no id) is checked like any other and dropped when blocked.
 *
 * Built and tested against an in-process fake MCP server and a fixture server over real stdio pipes, not verified
 * against a live MCP client. Under a host that also runs the PreToolUse hook (Claude Code), an MCP call through the
 * gateway is decided twice, once by each; use one or the other for a server.
 */
export const BLOCKED_ERROR = -32001;

type Msg = { jsonrpc?: unknown; id?: unknown; method?: unknown; params?: unknown; result?: unknown; error?: unknown };
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const SERVER_NAME = /^[A-Za-z0-9_.:-]{1,64}$/;

export type GatewayHooks = {
  /** check-action's argv and io: it reads the payload from stdin and, with --json, prints its decision. */
  check: (argv: string[], io: RuntimeIo) => number;
  outcome: (argv: string[], io: RuntimeIo) => number;
};
export type GatewayOptions = { server: string; session: string | null; cwd: string; env: NodeJS.ProcessEnv; toServer: (line: string) => void; toClient: (line: string) => void; log?: (s: string) => void; hooks: GatewayHooks };

export class Gateway {
  readonly #o: GatewayOptions;
  /** Allowed calls waiting for the server's answer: JSON-RPC id (canonical text) to the tool_use_id given the hook. */
  readonly #pending = new Map<string, { tool: string; ref: string; started: number }>();
  #n = 0;

  constructor(o: GatewayOptions) {
    if (!SERVER_NAME.test(o.server)) throw new Error("--server: 1 to 64 letters, digits, dots, colons, dashes or underscores");
    this.#o = o;
  }

  /** One line from the client. */
  fromClient(line: string): void {
    if (!line.trim()) return;
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      this.#reply(null, { code: -32700, message: "bloom-harness gateway: not JSON; nothing was forwarded" });
      return;
    }
    if (Array.isArray(msg)) {
      if (msg.some((m) => isObj(m) && m.method === "tools/call")) {
        for (const m of msg) if (isObj(m) && m.id !== undefined) this.#reply(m.id, { code: -32600, message: "bloom-harness gateway: a batch holding tools/call is refused; send each call on its own" });
        return;
      }
      this.#o.toServer(line);
      return;
    }
    if (!isObj(msg) || msg.method !== "tools/call") {
      this.#o.toServer(line);
      return;
    }
    this.#call(msg as Msg, line);
  }

  /** One line from the server. */
  fromServer(line: string): void {
    if (line.trim()) {
      try {
        const msg = JSON.parse(line) as unknown;
        if (isObj(msg) && msg.method === undefined && msg.id !== undefined) this.#answered(msg as Msg);
      } catch {
        /* not ours to judge: the client sees what the server sent */
      }
    }
    this.#o.toClient(line);
  }

  /** Calls allowed and still waiting for the server: their outcome stays unknown in the trace. */
  get pending(): number {
    return this.#pending.size;
  }

  #call(msg: Msg, line: string): void {
    const p = isObj(msg.params) ? msg.params : {};
    const name = typeof p.name === "string" ? p.name : "";
    const tool = `mcp__${this.#o.server}__${name}`;
    const ref = `mcp-gateway:${this.#o.server}:${++this.#n}:${JSON.stringify(msg.id ?? null)}`;
    const payload = { hook_event_name: "PreToolUse", tool_name: tool, tool_input: p.arguments === undefined ? {} : p.arguments, tool_use_id: ref, cwd: this.#o.cwd };
    let out = "";
    let err = "";
    let code: number;
    try {
      code = this.#o.hooks.check([...this.#session(), "--json"], { cwd: this.#o.cwd, env: this.#o.env, stdout: (s) => (out += s), stderr: (s) => (err += s), stdin: () => JSON.stringify(payload) });
    } catch {
      code = 2; // the hook never throws; if it ever did, the call is blocked
    }
    let decision: Record<string, unknown> = {};
    try {
      decision = JSON.parse(out.trim().split("\n").at(-1) ?? "{}") as Record<string, unknown>;
    } catch {
      /* blocked below */
    }
    if (code === 0 && decision.harness_decision === "allow") {
      if (msg.id !== undefined) this.#pending.set(JSON.stringify(msg.id), { tool, ref, started: Date.now() });
      this.#o.toServer(line);
      return;
    }
    this.#o.log?.(err);
    if (msg.id === undefined) return; // a notification: nothing to answer, and it was not forwarded
    const codes = Array.isArray(decision.findings) ? (decision.findings as { code: string; approved?: string }[]).filter((f) => f.approved === undefined).map((f) => f.code) : [];
    this.#reply(msg.id, { code: BLOCKED_ERROR, message: (err.trim().split("\n")[0] ?? "") || "bloom-harness blocked this call", data: { harness_decision: "block", codes, halt: decision.halt ?? null, seq: decision.seq ?? null, recorded: decision.recorded !== false } });
  }

  #answered(msg: Msg): void {
    const key = JSON.stringify(msg.id);
    const p = this.#pending.get(key);
    if (!p) return;
    this.#pending.delete(key);
    const failed = msg.error !== undefined || (isObj(msg.result) && msg.result.isError === true);
    const error = isObj(msg.error) && typeof msg.error.message === "string" ? msg.error.message : failed ? "the tool reported an error" : undefined;
    const ev = { hook_event_name: failed ? "PostToolUseFailure" : "PostToolUse", tool_name: p.tool, tool_use_id: p.ref, duration_ms: Date.now() - p.started, ...(error ? { error } : {}) };
    try {
      this.#o.hooks.outcome(this.#session(), { cwd: this.#o.cwd, env: this.#o.env, stdout: () => {}, stderr: () => {}, stdin: () => JSON.stringify(ev) });
    } catch {
      /* an outcome is evidence after the call; it never changes what the client gets */
    }
  }

  /** No session given: the hook finds none either, and blocks every call, as it does outside `run`. */
  #session(): string[] {
    return this.#o.session ? ["--session", this.#o.session] : [];
  }

  #reply(id: unknown, error: { code: number; message: string; data?: unknown }): void {
    this.#o.toClient(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error }));
  }
}

/** Splits a stream into lines, as MCP's stdio transport delimits messages. */
export function lineReader(onLine: (line: string) => void): { push: (chunk: Buffer | string) => void; end: () => void } {
  let buf = "";
  return {
    push(chunk) {
      buf += chunk.toString();
      let i = buf.indexOf("\n");
      while (i >= 0) {
        onLine(buf.slice(0, i).replace(/\r$/, ""));
        buf = buf.slice(i + 1);
        i = buf.indexOf("\n");
      }
    },
    end() {
      if (buf) onLine(buf);
      buf = "";
    },
  };
}

/**
 * The process: starts the server, pipes the client's stdin through the gateway to it and its stdout back. It ends
 * when the server exits, with the server's exit code; the client closing stdin closes the server's.
 */
export function runGateway(o: { server: string; session: string | null; command: string[]; io: RuntimeIo; hooks: GatewayHooks; stdin: NodeJS.ReadableStream; stdout: (s: string) => void }): Promise<number> {
  const [cmd, ...args] = o.command as [string, ...string[]];
  const child = spawn(cmd, args, { cwd: o.io.cwd, env: o.io.env, stdio: ["pipe", "pipe", "inherit"], windowsHide: true });
  const g = new Gateway({ server: o.server, session: o.session, cwd: o.io.cwd, env: o.io.env, hooks: o.hooks, toServer: (l) => child.stdin.write(`${l}\n`), toClient: (l) => o.stdout(`${l}\n`), log: (s) => o.io.stderr(s) });
  const fromServer = lineReader((l) => g.fromServer(l));
  const fromClient = lineReader((l) => g.fromClient(l));
  child.stdout.on("data", (c: Buffer) => fromServer.push(c));
  o.stdin.on("data", (c: Buffer) => fromClient.push(c));
  o.stdin.on("end", () => {
    fromClient.end();
    child.stdin.end();
  });
  child.stdin.on("error", () => {
    /* the server went away; its exit ends the gateway */
  });
  return new Promise((done) => {
    child.on("error", () => done(1));
    child.on("close", (code) => {
      fromServer.end();
      if (g.pending) o.io.stderr(`bloom-harness gateway: ${g.pending} allowed call(s) got no answer from the server; their outcome stays unknown\n`);
      done(code ?? 1);
    });
  });
}
