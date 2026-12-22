import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { DemoFolderError, runDemo } from "./demo.ts";
import { isPinText } from "./agility.ts";
import { isPublicKey } from "./keys.ts";
import { parseJsonl } from "./sinks.ts";
import { verifyRun } from "./verify.ts";

export const USAGE = `bloom-harness: a gate at the tool-call boundary of agent and workflow runs.

Runtime boundary: a policy-bound session around an agent, decided per tool call, signed at the end.
  bloom-harness run [options] -- <agent command> [args...]   start a session, run the agent in it, close it
  bloom-harness serve --listen <host:port> --workspace <dir> --policy <file> --session <dir> --key <pem>
      --boundary-proof <file> --boundary-trust <key> [--check-every <30s>] [options]
                                                              the decision point as a separate service, outside the
                                                              agent's container: it holds the policy, trace and key
  bloom-harness stop --session <dir>                         ends a service's session and waits for its verdict
  bloom-harness relay --listen <host:port> --upstream <https origin> [--path /v1/messages] [--key-env <NAME>]
      [--key-header x-api-key] [--log <file>]                the agent's one way out, to a hosted model: one origin,
                                                              the key put on here, the agent's own credentials taken off
  bloom-harness check-action [--session <dir> | --remote <host:port>] [--json]
                                                              the PreToolUse hook: one call on stdin; exit 0 leaves
                                                              it to the normal permission flow, exit 2 blocks it.
                                                              --remote asks a service; any doubt is a block
  bloom-harness record-outcome [--session <dir> | --remote <host:port>]
                                                              the PostToolUse, PostToolUseFailure and
                                                              PermissionRequest hook: what happened to an allowed
                                                              call (executed, failed, host denied); always exits 0
  bloom-harness approval --tool <name> (--command <text> | --input <json>) [--cwd <dir>] [--policy <file>] [--json]
                                                              preview: the hook's decision for one call, and the
                                                              approval lines that would let exactly it through
  bloom-harness audit [--session <dir>] [--json]             replay the live trace: chain, decisions, budgets,
                                                              and the approval line for every approvable block
  bloom-harness packet --key <pem> [--pq-key <pem>] [--session <dir>] [--out ./bloom-harness-packet]
                                                              sign the session: RUNTIME_EXECUTION_PACKET.md,
                                                              harness-proof.json and a copy of trace.jsonl
  bloom-harness verify <harness-proof.json> --trust <key> [--trust-pq <ALG:key>]
                                                              offline: signature, pinned key, files, chain, verdict;
                                                              also reads a start-decision.json
  bloom-harness keygen --out <file.pem> [--pq <ALG>]         an Ed25519 key (bloom-boundary keygen keys work too);
                                                              --pq ML-DSA-65 also writes <file>.pq.pem and prints its pin

Post-quantum second signature (optional): --pq-key <pem> adds an ML-DSA or SLH-DSA signature beside the Ed25519
one; --trust-pq pins it ("ALG:key", or "<ed25519 key>=ALG:key" with several --trust keys), so a proof without it
is refused as a downgrade. Needs Node 24.7 or later (OpenSSL 3.5); older Node refuses such proofs rather than
half-check them.
  bloom-harness demo runtime [--out ./harness-runtime-demo]  a scripted agent under the boundary, signed, checked

Options for run and serve:
  --policy <file>            bloom-boundary-policy/1 (default ./bloom.policy.json). No policy, no session.
  --boundary-proof <file>    bind to a signed bloom-boundary proof: it must name this exact policy and record PASS
  --boundary-trust <key>     the Ed25519 public key that proof must be signed by
  --boundary-trust-pq <ALG:key>  that signer's pinned post-quantum key (the proof must carry its cosignature)
                             Boundary is then run again, strict and against that lock, before the agent starts and
                             before the session closes. Anything but PASS: nothing starts, or the session is halted
  --boundary-approvals <file>  the operator's signed approvals (default: the ones bloom-boundary approve keeps in the
                             home folder). Approvals inside the workspace approve nothing
  --boundary-bin <file>      Bloom Boundary's bin/boundary.mjs (default: a checkout beside this one)
  --no-boundary-recheck      run only: start without checking the workspace again; the trace and the packet say so
  --key <file.pem>           sign start-decision.json, whether the session starts or not (required by serve)
  --start-decision <file>    where to write it (default: beside the session folder)
  --criteria <file>          the auditor's signed acceptance criteria (bloom-acceptance/1), with --criteria-trust <key>,
                             the auditor's public key. The Boundary proof must have been made under the same file
  --session <dir>            inside the workspace (default ./.bloom-harness/session); must be new or empty. For serve,
                             outside the workspace, like the policy, the key, the lock and the criteria
  --max-calls <n> (200)   --max-cost <units> (500)   --max-wall <90s|30m|2h> (30m)
  --max-repeats <n> (5)   --max-blocks <n> (5): blocked calls in a row that open the circuit

packet and verify take --criteria and --criteria-trust too, and --results <dir>: one signed EvaluationResult per
harness.* criterion, which verify works out again. verify --criteria-sha256 <hex> compares the SHA-256 alone.

Exit codes: 0 pass, allowed or verified; 1 blocked, refused, halted or not verified; 2 usage, policy or session error,
and every check-action block (2 is the code that blocks a Claude Code hook); 4 the leak firewall stopped a write.

Mandate kernel: a principal-signed mandate, clamps on every call, signed receipts.
  bloom-harness verify --mandate <file.json> --receipts <file.jsonl> --principal <public key>
                       [--harness <public key>] [--principal-pq <ALG:key>] [--harness-pq <ALG:key>]
                       [--revocation <notice.json>] [--json]
  bloom-harness demo [--out <folder>]

verify  Checks a run offline: the mandate against the pinned principal key, every receipt's hash and signature,
        the chain, every decision recomputed from the mandate, and that every permitted call has an outcome.
        Exit 0 valid, 1 invalid, 2 usage or input error.
demo    Runs a scripted refund agent under a mandate (public test keys), verifies its receipts, and shows three
        tampered copies being caught. Writes mandate.json and receipts*.jsonl into a new or empty folder
        (default ./harness-demo).
`;

export type Io = { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string; env?: NodeJS.ProcessEnv; stdin?: () => string };

/** Commands of the runtime boundary (src/runtime): everything except the mandate kernel's verify and demo. */
const isRuntime = (argv: string[]): boolean => {
  const [cmd, first] = argv;
  return ["run", "serve", "stop", "relay", "check-action", "record-outcome", "approval", "audit", "packet", "keygen"].includes(cmd ?? "") || (cmd === "verify" && first !== undefined && !first.startsWith("--")) || (cmd === "demo" && first === "runtime");
};

class UsageError extends Error {}

const KERNEL_OPTIONS = ["--mandate", "--receipts", "--principal", "--harness", "--principal-pq", "--harness-pq", "--revocation", "--json", "--out"];

function parse(argv: string[]): { cmd: string; flags: Map<string, string | true> } {
  const [cmd = "", ...rest] = argv;
  const flags = new Map<string, string | true>();
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i] as string;
    if (!t.startsWith("--")) throw new UsageError(`unexpected argument "${t}"`);
    if (t === "--json") flags.set(t, true);
    else {
      const v = rest[i + 1];
      // A value may start with "--": a base64url key does, about once in 4,096. Only an option name is not a value.
      if (v === undefined || v === "--" || KERNEL_OPTIONS.includes(v)) throw new UsageError(`${t} needs a value`);
      flags.set(t, v);
      i++;
    }
  }
  return { cmd, flags };
}

function readJson(file: string, what: string): unknown {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    throw new UsageError(`${what} ${file} cannot be read`);
  }
  try {
    return JSON.parse(text.replace(/^﻿/, ""));
  } catch (e) {
    throw new UsageError(`${what} ${file} is not valid JSON (${(e as Error).message})`);
  }
}

export async function main(argv: string[], io: Io): Promise<number> {
  if (isRuntime(argv)) {
    const { runtimeMain } = await import("./runtime/commands.ts");
    return runtimeMain(argv, { ...io, env: io.env ?? process.env, stdin: io.stdin ?? (() => readFileSync(0, "utf8")) });
  }
  try {
    const { cmd, flags } = parse(argv);
    const allow = (ok: string[]) => {
      for (const k of flags.keys()) if (!ok.includes(k)) throw new UsageError(`unknown option ${k} for ${cmd}`);
    };
    if (cmd === "" || cmd === "-h" || cmd === "--help" || cmd === "help") {
      io.stdout(USAGE);
      return 0;
    }
    if (cmd === "demo") {
      allow(["--out"]);
      const out = String(flags.get("--out") ?? "harness-demo");
      const r = await runDemo(resolve(io.cwd, out));
      io.stdout(r.text.replaceAll(resolve(io.cwd, out), out));
      return r.valid ? 0 : 1;
    }
    if (cmd === "verify") {
      allow(["--mandate", "--receipts", "--principal", "--harness", "--principal-pq", "--harness-pq", "--revocation", "--json"]);
      const need = (k: string) => {
        const v = flags.get(k);
        if (typeof v !== "string") throw new UsageError(`verify needs ${k}`);
        return v;
      };
      const mandatePath = need("--mandate");
      const file = resolve(io.cwd, need("--receipts"));
      const principal = need("--principal");
      if (!isPublicKey(principal)) throw new UsageError("--principal must be an Ed25519 public key (43 base64url characters)");
      const harness = flags.get("--harness");
      if (harness !== undefined && !isPublicKey(harness)) throw new UsageError("--harness must be an Ed25519 public key (43 base64url characters)");
      const pq: { principal_pq?: string; harness_pq?: string } = {};
      for (const [flag, k] of [["--principal-pq", "principal_pq"], ["--harness-pq", "harness_pq"]] as const) {
        const v = flags.get(flag);
        if (v === undefined) continue;
        if (!isPinText(v)) throw new UsageError(`${flag} must be ALG:public-key, as keygen --pq prints it`);
        pq[k] = v as string;
      }
      const mandate = readJson(resolve(io.cwd, mandatePath), "mandate");
      let text: string;
      try {
        text = readFileSync(file, "utf8");
      } catch {
        throw new UsageError(`receipts ${file} cannot be read`);
      }
      const { values, problems } = parseJsonl(text.replace(/^﻿/, ""));
      if (problems.length) throw new UsageError(`receipts ${file}: ${problems.join("; ")}`);
      const rev = flags.get("--revocation");
      const v = verifyRun({ mandate, receipts: values, trust: { principal, ...(typeof harness === "string" ? { harness } : {}), ...pq }, ...(typeof rev === "string" ? { revocation: readJson(resolve(io.cwd, rev), "revocation notice") } : {}) });
      if (flags.has("--json")) io.stdout(`${JSON.stringify(v, null, 2)}\n`);
      else {
        const f = v.facts;
        io.stdout(`${v.valid ? "VALID" : "INVALID"}: ${f.receipts} receipts, ${f.permitted} permitted, ${f.refused} refused, ${(f.spend_cents / 100).toFixed(2)} spent${f.halted ? `, halted ${f.halted}` : ""}\n`);
        for (const x of v.failures) io.stdout(`  - ${x}\n`);
      }
      return v.valid ? 0 : 1;
    }
    throw new UsageError(`unknown command "${cmd}"`);
  } catch (e) {
    if (e instanceof UsageError || e instanceof DemoFolderError) {
      io.stderr(`bloom-harness: ${e.message}\nRun bloom-harness --help for usage.\n`);
      return 2;
    }
    throw e;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv.slice(2), { stdout: (s) => process.stdout.write(s), stderr: (s) => process.stderr.write(s), cwd: process.cwd() });
}
