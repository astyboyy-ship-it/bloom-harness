import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer, request, type IncomingHttpHeaders } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseArgs, UsageError } from "../src/runtime/args.ts";
import { allowedPath, RELAY_FLAGS, relayConfig } from "../src/runtime/relay.ts";

/** `relay`: an agent without a route or a key reaches one model provider, and nothing else, through the controls plane. */
const BIN = join(dirname(), "..", "bin", "bloom-harness.mjs");
function dirname() {
  return fileURLToPath(new URL(".", import.meta.url));
}
const ask = (port: number, path: string, o: { method?: string; headers?: Record<string, string>; body?: string } = {}) =>
  new Promise<{ status: number; headers: IncomingHttpHeaders; text: string }>((ok, no) => {
    const r = request({ host: "127.0.0.1", port, path, method: o.method ?? "POST", headers: o.headers ?? {} }, (res) => {
      let text = "";
      res.on("data", (d: Buffer) => (text += d.toString()));
      res.on("end", () => ok({ status: res.statusCode ?? 0, headers: res.headers, text }));
    });
    r.on("error", no);
    r.end(o.body ?? "");
  });

test("relay: one origin, its own key, the agent's credentials taken off, streaming kept, no redirect followed, no content logged", async () => {
  const seen: { url?: string; headers: IncomingHttpHeaders; body: string }[] = [];
  const upstream = createServer((q, a) => {
    let body = "";
    q.on("data", (d: Buffer) => (body += d.toString()));
    q.on("end", () => {
      seen.push({ url: q.url, headers: q.headers, body });
      if (q.url === "/v1/moved") return a.writeHead(302, { location: "https://elsewhere.example/", "set-cookie": "a=b" }).end();
      a.writeHead(200, { "content-type": "text/event-stream" });
      a.write("data: one\n\n");
      setTimeout(() => a.end("data: two\n\n"), 20);
    });
  });
  await new Promise<void>((ok) => upstream.listen(0, "127.0.0.1", ok));
  const log = join(mkdtempSync(join(tmpdir(), "relay-")), "relay.jsonl");
  const child = spawn(process.execPath, [BIN, "relay", "--listen", "127.0.0.1:0", "--upstream", `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`, "--key-env", "TEST_MODEL_KEY", "--key-header", "x-api-key", "--log", log], { env: { ...process.env, TEST_MODEL_KEY: "the-real-key" }, stdio: ["ignore", "ignore", "pipe"] });
  let said = "";
  try {
    const port = await new Promise<number>((ok, no) => {
      child.stderr.on("data", (d: Buffer) => {
        said += d.toString();
        const m = /listening on port (\d+)/.exec(said);
        if (m) ok(Number(m[1]));
      });
      child.on("close", () => no(new Error(said)));
    });
    const r = await ask(port, "/v1/messages?beta=true", { headers: { "content-type": "application/json", "x-api-key": "from-the-agent", authorization: "Bearer from-the-agent", cookie: "c=1", "anthropic-version": "2023-06-01" }, body: '{"secret":"prompt text"}' });
    assert.deepEqual([r.status, r.text], [200, "data: one\n\ndata: two\n\n"]);
    const up = seen[0];
    assert.deepEqual([up?.url, up?.body, up?.headers["x-api-key"], up?.headers.authorization, up?.headers.cookie, up?.headers["anthropic-version"]], ["/v1/messages?beta=true", '{"secret":"prompt text"}', "the-real-key", undefined, undefined, "2023-06-01"]);
    const moved = await ask(port, "/v1/moved");
    assert.deepEqual([moved.status, moved.headers.location, moved.headers["set-cookie"]], [302, undefined, undefined]);
    for (const path of ["/", "/admin", "/v1/../admin", "/v1/%2e%2e/admin", "/v1//x", "http://elsewhere.example/v1/x"]) assert.equal((await ask(port, path)).status, 403, path);
    assert.equal((await ask(port, "/v1/messages", { method: "DELETE" })).status, 405);
    assert.equal(seen.length, 2, "nothing refused reached the upstream");
    upstream.close();
    upstream.closeAllConnections();
    assert.equal((await ask(port, "/v1/messages", { body: "x" })).status, 502);
    const lines = readFileSync(log, "utf8");
    assert.equal(lines.trim().split("\n").length, 10);
    assert.doesNotMatch(lines + said, /the-real-key|prompt text|from-the-agent/);
    assert.match(lines, /"path":"\/v1\/messages","status":200,"request_bytes":24,"request_sha256":"[0-9a-f]{64}","response_bytes":22/);
  } finally {
    child.kill();
    upstream.close();
  }
});

test("relay: the upstream is https and an origin, the key comes from the environment, and paths stay under their start", () => {
  const config = (...a: string[]) => () => relayConfig(parseArgs(a, RELAY_FLAGS), { K: "v" });
  for (const bad of [[], ["--upstream", "x"], ["--upstream", "http://api.example.com"], ["--upstream", "https://api.example.com/v1"], ["--upstream", "https://u:p@api.example.com"], ["--upstream", "https://api.example.com", "--key-env", "MISSING"], ["--upstream", "https://api.example.com", "--path", "/v1/../"], ["--upstream", "https://api.example.com", "--key-env", "K", "--key-header", "a b"]]) assert.throws(config(...bad), UsageError, bad.join(" "));
  assert.deepEqual(config("--upstream", "https://api.example.com", "--key-env", "K")().key, ["authorization", "Bearer v"]);
  assert.equal(allowedPath("/v1/messages/count", ["/v1/messages"]), "/v1/messages/count");
  assert.equal(allowedPath("/v1/messagesX", ["/v1/messages"]), null);
});
