import { createHash } from "node:crypto";
import { appendFileSync } from "node:fs";
import { createServer, request as plain, type IncomingHttpHeaders } from "node:http";
import { request as secure } from "node:https";
import type { AddressInfo } from "node:net";
import { resolve } from "node:path";
import { one, UsageError, type Parsed, type RuntimeIo } from "./args.ts";
import { addressOf } from "./remote.ts";

/**
 * `bloom-harness relay`: the one way out for an agent that needs a hosted model. The agent's container has no route to
 * the internet and no model key. It talks to this process, in the controls plane, which forwards to one fixed origin
 * under allowed paths, puts the key on, and takes off any credential the agent sent. It follows no redirect.
 *
 * What it does not do: read the traffic. Whatever the agent can read it can send to the model's provider in a prompt,
 * so this is a way out to that one party. `--log` keeps one line per request: time, path, status, sizes and the
 * SHA-256 of the request, never the content.
 */
export const RELAY_FLAGS = ["--listen", "--upstream", "--path", "--key-env", "--key-header", "--log"];
const MAX_REQUEST = 32 * 1024 * 1024;
const DROP = new Set(["host", "connection", "keep-alive", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "expect", "content-length", "authorization", "x-api-key", "api-key", "x-goog-api-key", "cookie", "set-cookie", "forwarded", "x-forwarded-for", "x-forwarded-host"]);
const LOCAL = new Set(["127.0.0.1", "localhost", "[::1]"]);

export function relayConfig(p: Parsed, env: NodeJS.ProcessEnv): { origin: URL; paths: string[]; key: [string, string] | null } {
  const text = one(p, "--upstream");
  if (!text) throw new UsageError("relay needs --upstream <origin>, the one address it forwards to, such as https://api.example.com");
  let origin: URL;
  try {
    origin = new URL(text);
  } catch {
    throw new UsageError("--upstream is not a URL");
  }
  if (origin.pathname !== "/" || origin.search || origin.hash || origin.username || origin.password) throw new UsageError("--upstream is an origin only: a scheme, a host and perhaps a port. Paths go in --path");
  if (origin.protocol !== "https:" && !(origin.protocol === "http:" && LOCAL.has(origin.hostname))) throw new UsageError("--upstream must be https (http only to this same machine)");
  const paths = p.flags.get("--path") ?? ["/v1/"];
  if (!paths.every((x) => /^\/[\w./-]*$/.test(x) && !x.includes("..") && !x.includes("//"))) throw new UsageError("--path is the start of an allowed path, such as /v1/messages");
  const name = one(p, "--key-env");
  const header = (one(p, "--key-header") ?? "authorization").toLowerCase();
  if (!name) return { origin, paths, key: null };
  const value = env[name];
  if (!value) throw new UsageError(`--key-env: ${name} is not set here`);
  if (!/^[a-z][a-z0-9-]*$/.test(header)) throw new UsageError("--key-header is not a header name");
  return { origin, paths, key: [header, header === "authorization" ? `Bearer ${value}` : value] };
}

const kept = (h: IncomingHttpHeaders) => Object.fromEntries(Object.entries(h).filter(([k, v]) => v !== undefined && !DROP.has(k)));
/** The path as sent, or null: nothing encoded or relative may lead out of the allowed starts. */
export function allowedPath(url: string | undefined, paths: string[]): string | null {
  if (!url || !/^\/[!-~]*$/.test(url)) return null;
  const path = url.split("?")[0] as string;
  if (path.includes("//") || path.includes("\\") || /%(2e|2f|5c|00)/i.test(path) || path.split("/").some((s) => s === "." || s === "..")) return null;
  return paths.some((a) => path === a || path.startsWith(a.endsWith("/") ? a : `${a}/`)) ? path : null;
}

export async function relay(p: Parsed, io: RuntimeIo, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const at = one(p, "--listen");
  if (!at) throw new UsageError("relay needs --listen <host:port>");
  const listen = addressOf(at);
  const { origin, paths, key } = relayConfig(p, env);
  const log = one(p, "--log");
  const file = log ? resolve(io.cwd, log) : null;
  const send = origin.protocol === "https:" ? secure : plain;

  const server = createServer((req, res) => {
    const started = new Date().toISOString();
    const hash = createHash("sha256");
    let [sent, got] = [0, 0];
    const path = allowedPath(req.url, paths);
    const note = (status: number) => file && appendFileSync(file, `${JSON.stringify({ at: started, method: req.method, path: path ?? "(refused)", status, request_bytes: sent, request_sha256: sent ? hash.digest("hex") : null, response_bytes: got })}\n`);
    const refuse = (status: number, why: string) => {
      note(status);
      if (res.headersSent) return res.destroy();
      res.writeHead(status, { "content-type": "application/json", connection: "close" });
      res.end(JSON.stringify({ error: { type: "relay_refused", message: why } }));
    };
    if (!path) return refuse(403, "this path is not one the relay forwards");
    if (req.method !== "POST" && req.method !== "GET") return refuse(405, "only GET and POST are forwarded");
    const parts: Buffer[] = [];
    let tooLong = false;
    req.on("data", (d: Buffer) => {
      sent += d.length;
      tooLong ||= sent > MAX_REQUEST;
      if (tooLong) return;
      hash.update(d);
      parts.push(d);
    });
    req.on("end", () => {
      if (tooLong) return refuse(413, "the request is too long");
      const body = Buffer.concat(parts);
      const headers = { ...kept(req.headers), host: origin.host, "content-length": String(body.length), ...(key ? { [key[0]]: key[1] } : {}) };
      const up = send(new URL(req.url as string, origin), { method: req.method, headers, timeout: 600_000 }, (r) => {
        const { location: _l, ...back } = kept(r.headers);
        res.writeHead(r.statusCode ?? 502, back);
        r.on("data", (d: Buffer) => (got += d.length));
        r.on("end", () => note(r.statusCode ?? 502));
        r.on("error", () => res.destroy());
        r.pipe(res);
      });
      up.on("timeout", () => up.destroy(new Error("timeout")));
      up.on("error", () => refuse(502, "the upstream did not answer"));
      res.on("close", () => res.writableFinished || up.destroy());
      up.end(body);
    });
    req.on("error", () => res.destroy());
  });
  server.requestTimeout = 0;
  await new Promise<void>((ok, fail) => server.once("error", (e: NodeJS.ErrnoException) => fail(new UsageError(`--listen: ${e.code ?? "it cannot listen there"}`))).listen(listen.port, listen.host, ok));
  io.stderr(`bloom-harness relay: listening on port ${(server.address() as AddressInfo).port}; forwards ${paths.join(", ")} to ${origin.origin} only${key ? `, with its own ${key[0]} header` : ""}\n`);
  await new Promise<void>((done) => {
    process.once("SIGINT", done);
    process.once("SIGTERM", done);
  });
  server.close();
  server.closeAllConnections();
  return 0;
}
