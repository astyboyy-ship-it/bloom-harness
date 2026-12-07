#!/usr/bin/env node
// Entry point. Plain JavaScript on purpose: on a Node too old to run TypeScript directly, this still says what to do.
// Every failure of check-action exits 2, the code that blocks a Claude Code hook: a crash must never let a call through.
// Every failure of record-outcome exits 0: it records evidence after the call and must never change what happens to it.
const cmd = process.argv[2];
const failCode = cmd === "check-action" ? 2 : cmd === "record-outcome" ? 0 : 1;
const what = { 2: "the call is blocked", 0: "nothing was recorded", 1: "no verdict" }[failCode];
// Anything that escapes main (an error thrown later, a closed pipe on write) ends the process with the same code.
const fail = (e) => {
  try {
    process.stderr.write(`bloom-harness: failed (${e instanceof Error ? e.name : "error"}); ${what}\n`);
  } finally {
    process.exit(failCode);
  }
};
process.on("uncaughtException", fail);
process.on("unhandledRejection", fail);
const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 18)) {
  process.stderr.write(`bloom-harness: Node ${process.versions.node} cannot run TypeScript directly; install Node 22.18+ or 24\n`);
  process.exit(cmd === "record-outcome" ? 0 : 2);
}
try {
  const { main } = await import("../src/cli.ts");
  process.exitCode = await main(process.argv.slice(2), { stdout: (s) => process.stdout.write(s), stderr: (s) => process.stderr.write(s), cwd: process.cwd() });
} catch (e) {
  fail(e);
}
