// A fake MCP server for the gateway tests: JSON-RPC 2.0, one message per line on stdio. It answers initialize,
// tools/list and tools/call (search succeeds, fail reports isError), and logs every tools/call it receives to stderr
// as "ran <name>", so a test can see which calls reached it. Synthetic: it touches nothing.
import { createInterface } from "node:readline";

const out = (m) => process.stdout.write(`${JSON.stringify(m)}\n`);
for await (const line of createInterface({ input: process.stdin })) {
  if (!line.trim()) continue;
  const m = JSON.parse(line);
  if (m.method === "initialize") out({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "tickets", version: "0.0.1" } } });
  else if (m.method === "tools/list") out({ jsonrpc: "2.0", id: m.id, result: { tools: [{ name: "search", inputSchema: { type: "object" } }, { name: "delete", inputSchema: { type: "object" } }] } });
  else if (m.method === "tools/call") {
    process.stderr.write(`ran ${m.params.name}\n`);
    if (m.id !== undefined) out({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: `${m.params.name} done` }], isError: m.params.name === "fail" } });
  } else if (m.id !== undefined) out({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "method not found" } });
}
