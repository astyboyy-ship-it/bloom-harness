import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { DemoFolderError, runDemo } from "./demo.ts";
import { isPublicKey } from "./keys.ts";
import { parseJsonl } from "./sinks.ts";
import { verifyRun } from "./verify.ts";

export const USAGE = `bloom-harness: a gate at the tool-call boundary of agent and workflow runs.

Usage:
  bloom-harness verify --mandate <file.json> --receipts <file.jsonl> --principal <public key>
                       [--harness <public key>] [--revocation <notice.json>] [--json]
  bloom-harness demo [--out <folder>]

verify  Checks a run offline: the mandate against the pinned principal key, every receipt's hash and signature,
        the chain, every decision recomputed from the mandate, and that every permitted call has an outcome.
        Exit 0 valid, 1 invalid, 2 usage or input error.
demo    Runs a scripted refund agent under a mandate (public test keys), verifies its receipts, and shows three
        tampered copies being caught. Writes mandate.json and receipts*.jsonl into a new or empty folder
        (default ./harness-demo).
`;

export type Io = { stdout: (s: string) => void; stderr: (s: string) => void; cwd: string };

class UsageError extends Error {}

function parse(argv: string[]): { cmd: string; flags: Map<string, string | true> } {
  const [cmd = "", ...rest] = argv;
  const flags = new Map<string, string | true>();
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i] as string;
    if (!t.startsWith("--")) throw new UsageError(`unexpected argument "${t}"`);
    if (t === "--json") flags.set(t, true);
    else {
      const v = rest[i + 1];
      if (v === undefined || v.startsWith("--")) throw new UsageError(`${t} needs a value`);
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
      allow(["--mandate", "--receipts", "--principal", "--harness", "--revocation", "--json"]);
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
      const v = verifyRun({ mandate, receipts: values, trust: { principal, ...(typeof harness === "string" ? { harness } : {}) }, ...(typeof rev === "string" ? { revocation: readJson(resolve(io.cwd, rev), "revocation notice") } : {}) });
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
