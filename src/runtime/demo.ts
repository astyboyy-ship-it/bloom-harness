import { spawnSync } from "node:child_process";
import { createPrivateKey, sign } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hashOf } from "../canonical.ts";
import { DOMAIN, generateSigner, newKeyPem } from "../keys.ts";
import { assertClean } from "./firewall.ts";
import { BOUNDARY_DOMAIN } from "./policy.ts";

type Parsed = { flags: Map<string, string[]>; pos: string[] };
type Io = { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string; env: NodeJS.ProcessEnv };

const HERE = dirname(fileURLToPath(import.meta.url));
const BIN = resolve(HERE, "..", "..", "bin", "bloom-harness.mjs");
const AGENT = join(HERE, "demo-agent.ts");
const MARKER = ".bloom-harness-demo";

const POLICY = {
  schema: "bloom-boundary-policy/1",
  trusted_hosts: ["docs.example.org"],
  servers: { tickets: { capabilities: ["read", "untrusted_input"], reason: "the issue tracker, read-only; its tickets are private" } },
  deny_capabilities: ["spend"],
};

/**
 * `bloom-harness demo runtime`: a workspace with a policy, a scripted agent under `bloom-harness run` whose every
 * call goes through `check-action`, the session signed by `packet` with a fresh key, verified offline, and four
 * altered copies refused. Only Node is needed: no install, no network, no model.
 */
export async function runtimeDemo(p: Parsed, io: Io): Promise<number> {
  if (p.pos.length) throw new Error(`unexpected argument "${p.pos[0]}"`);
  const outArg = p.flags.get("--out")?.at(-1) ?? "harness-runtime-demo";
  const out = resolve(io.cwd, outArg);
  if (existsSync(out)) {
    if (!statSync(out).isDirectory() || (readdirSync(out).length && !readdirSync(out).includes(MARKER))) {
      io.stderr(`bloom-harness: --out ${outArg} already holds other files: choose a new or empty folder\n`);
      return 2;
    }
    rmSync(out, { recursive: true, force: true });
  }
  const ws = join(out, "workspace");
  mkdirSync(join(ws, "src"), { recursive: true });
  writeFileSync(join(out, MARKER), "Written by bloom-harness demo runtime; replaced on every run.\n");
  writeFileSync(join(ws, "README.md"), "# Demo service\n");
  writeFileSync(join(ws, "src", "app.js"), 'export const version = "v1";\n');
  writeFileSync(join(ws, "bloom.policy.json"), `${JSON.stringify(POLICY, null, 2)}\n`);
  const { pem, publicKey } = newKeyPem();
  writeFileSync(join(out, "demo-key.pem"), pem, { mode: 0o600 });

  const env = { ...io.env };
  for (const k of ["BLOOM_HARNESS_SESSION", "NODE_OPTIONS", "NODE_TEST_CONTEXT"]) delete env[k];
  const cli = (args: string[], cwd = ws) => spawnSync(process.execPath, [BIN, ...args], { cwd, env, encoding: "utf8" });
  const show = (s: string) => s.replaceAll(out, outArg).replaceAll(out.replaceAll("\\", "/"), outArg);
  const L: string[] = [
    "Bloom Harness runtime demo: a scripted agent runs under `bloom-harness run`; before each tool call it pipes the",
    "PreToolUse payload into `bloom-harness check-action`, as a Claude Code hook would. The session is then signed and",
    "checked offline. No install, no network, no model.",
    "",
    "Policy (bloom-boundary-policy/1): trusted host docs.example.org; MCP server `tickets` declared read +",
    "untrusted_input; spend denied. Budgets: 20 calls; 3 repeats of one call is a loop; 5 blocks in a row open the circuit.",
    "",
  ];

  const run = cli(["run", "--max-calls", "20", "--max-repeats", "3", "--max-blocks", "5", "--", process.execPath, AGENT, BIN]);
  L.push(show(run.stdout).trimEnd(), "");
  const pk = cli(["packet", "--key", join("..", "demo-key.pem"), "--out", join("..", "packet")]);
  if (pk.status !== 0 && pk.status !== 1) {
    io.stderr(show(pk.stderr));
    return 1;
  }
  const proofFile = join(out, "packet", "harness-proof.json");
  const genuine = JSON.parse(readFileSync(proofFile, "utf8")) as Record<string, unknown> & { digest: string; signature: string };

  const copy = (name: string, edit: (dir: string) => void): string => {
    const dir = join(out, name);
    cpSync(join(out, "packet"), dir, { recursive: true });
    edit(dir);
    return join(dir, "harness-proof.json");
  };
  const tamperedTrace = copy("tampered-trace", (dir) => {
    const f = join(dir, "trace.jsonl");
    writeFileSync(f, readFileSync(f, "utf8").replace('"decision":"block"', '"decision":"allow"'));
  });
  const attacker = generateSigner();
  const resigned = copy("tampered-verdict", (dir) => {
    const { digest: _d, signature: _s, ...body } = { ...genuine, verdict: { result: "PASS", halt: null }, signer: { ...(genuine.signer as object), public_key: attacker.publicKey } };
    const digest = hashOf(body);
    writeFileSync(join(dir, "harness-proof.json"), `${JSON.stringify({ ...body, digest, signature: attacker.sign(DOMAIN.proof, digest) }, null, 2)}\n`);
  });
  const crossDomain = copy("boundary-domain", (dir) => {
    const signature = sign(null, Buffer.from(`${BOUNDARY_DOMAIN}\n${genuine.digest}`, "utf8"), createPrivateKey(pem)).toString("base64url");
    writeFileSync(join(dir, "harness-proof.json"), `${JSON.stringify({ ...genuine, signature }, null, 2)}\n`);
  });

  const checks: [string, string[], boolean][] = [
    ["the signed packet, --trust <its key>", [proofFile, "--trust", publicKey], true],
    ["trace.jsonl edited (a block turned into allow)", [tamperedTrace, "--trust", publicKey], false],
    ["verdict rewritten to PASS, re-signed by another key", [resigned, "--trust", publicKey], false],
    ["the signed packet, no --trust", [proofFile], false],
    ["signed under Bloom Boundary's domain", [crossDomain, "--trust", publicKey], false],
  ];
  L.push(`Packet: ${outArg}/packet/RUNTIME_EXECUTION_PACKET.md, harness-proof.json, trace.jsonl (key ${publicKey})`, "");
  let ok = run.status === 1 && /HALTED \(CIRCUIT_OPEN\)/.test(run.stdout);
  for (const [label, args, expect] of checks) {
    const v = cli(["verify", ...args], io.cwd);
    const first = v.stdout.split("\n").find((l) => l.startsWith("  - "))?.slice(4) ?? "";
    L.push(`  ${label.padEnd(52)} ${v.status === 0 ? "VERIFIED" : `NOT VERIFIED: ${first}`}`);
    if ((v.status === 0) !== expect) ok = false;
  }
  L.push("", ok ? "Every boundary held, and every altered copy was refused." : "UNEXPECTED: the demo did not come out as designed (see above).", "");
  const text = show(L.join("\n"));
  assertClean([{ path: "(console output)", content: text }], [io.cwd, homedir()]);
  io.stdout(text);
  return ok ? 0 : 1;
}
