// A stand-in agent for the runtime tests: `node agent.mjs <bloom-harness bin> <payloads.json>`. For each PreToolUse
// payload it does what Claude Code does before a tool call (pipe it into check-action) and prints the exit code.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const [bin, file] = process.argv.slice(2);
for (const p of JSON.parse(readFileSync(file, "utf8"))) {
  const r = spawnSync(process.execPath, [bin, "check-action"], { input: JSON.stringify(p), encoding: "utf8" });
  process.stdout.write(`${r.status}\n`);
}
