// A stand-in agent for the runtime tests: `node agent.mjs <bloom-harness bin> <payloads.json>`. It does what Claude
// Code does with each hook payload: a PreToolUse payload goes to check-action (before the call), any other event
// (PostToolUse, PostToolUseFailure, PermissionRequest) to record-outcome. It prints each exit code.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const [bin, file] = process.argv.slice(2);
for (const p of JSON.parse(readFileSync(file, "utf8"))) {
  const cmd = !p.hook_event_name || p.hook_event_name === "PreToolUse" ? "check-action" : "record-outcome";
  const r = spawnSync(process.execPath, [bin, cmd], { input: JSON.stringify(p), encoding: "utf8" });
  process.stdout.write(`${r.status}\n`);
}
