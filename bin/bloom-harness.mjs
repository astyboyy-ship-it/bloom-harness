#!/usr/bin/env node
// Entry point. Plain JavaScript on purpose: on a Node too old to run TypeScript directly, this still says what to do.
const [major, minor] = process.versions.node.split(".").map(Number);
if (major < 22 || (major === 22 && minor < 18)) {
  process.stderr.write(`bloom-harness: Node ${process.versions.node} cannot run TypeScript directly; install Node 22.18+ or 24\n`);
  process.exit(2);
}
const { main } = await import("../src/cli.ts");
process.exitCode = await main(process.argv.slice(2), { stdout: (s) => process.stdout.write(s), stderr: (s) => process.stderr.write(s), cwd: process.cwd() });
