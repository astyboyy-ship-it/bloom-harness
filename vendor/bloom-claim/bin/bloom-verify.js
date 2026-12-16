#!/usr/bin/env node
// bloom-verify: checks bloom-claim/1 claims offline. No network, no model.
//
//   bloom-verify <claims.json | claims.jsonl> [--sources <dir>] [--trust <key>]... [--chain] [--unchecked] [--json]
//
// --sources <dir>  folder of source files (PDF text as .txt pages, or a .pages.json [string, ...]); each is known
//                  to the verifier by the SHA-256 of its content, so a claim can only cite a file you supplied
// --trust <key>    accept claims only from these issuer keys (repeatable)
// --chain          also require each issuer's claims to form one hash chain, in file order
// --unchecked      check seals only, without re-running checkers (status UNCHECKED, never ADMITTED)
// Exit 0: every claim verified (ADMITTED or HELD, both are honest outcomes). Exit 1: a claim was REJECTED or a
// chain is broken. Exit 2: usage or input error.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex, verifyBundle } from "../src/bloom-claim.js";
import { defaultRegistry } from "../src/index.js";

function usage(msg) {
  if (msg) process.stderr.write(`bloom-verify: ${msg}\n`);
  process.stderr.write("usage: bloom-verify <claims.json|claims.jsonl> [--sources <dir>] [--trust <key>]... [--chain] [--unchecked] [--json]\n");
  process.exit(2);
}

const args = process.argv.slice(2);
let file;
let sourcesDir;
const trust = [];
let unchecked = false;
let chain = false;
let json = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--sources") sourcesDir = args[++i] ?? usage("--sources needs a folder");
  else if (a === "--trust") trust.push(args[++i] ?? usage("--trust needs a key"));
  else if (a === "--unchecked") unchecked = true;
  else if (a === "--chain") chain = true;
  else if (a === "--json") json = true;
  else if (a === "-h" || a === "--help") usage();
  else if (a.startsWith("--")) usage(`unknown option ${a}`);
  else if (file) usage("one claims file at a time");
  else file = a;
}
if (!file) usage();

let claims;
try {
  const text = readFileSync(file, "utf8").trim();
  claims = text.startsWith("[") ? JSON.parse(text) : text.split("\n").filter(Boolean).map((l) => JSON.parse(l));
  if (!Array.isArray(claims)) claims = [claims];
} catch (e) {
  usage(`cannot read ${file}: ${e.message}`);
}

const sources = {};
if (sourcesDir) {
  for (const name of readdirSync(sourcesDir)) {
    const p = join(sourcesDir, name);
    if (!statSync(p).isFile()) continue;
    const raw = readFileSync(p);
    if (name.endsWith(".pages.json")) {
      const pages = JSON.parse(raw.toString("utf8"));
      // A pages file stands for the original document: it is keyed by the "sha256" it names, and the pages
      // themselves are hashed into "pages_sha256" so a changed page is caught.
      if (pages && typeof pages.sha256 === "string" && Array.isArray(pages.pages)) {
        if (pages.pages_sha256 && pages.pages_sha256 !== sha256Hex(JSON.stringify(pages.pages))) usage(`${name}: pages_sha256 does not match its pages`);
        sources[pages.sha256] = { pages: pages.pages };
      }
    } else sources[sha256Hex(raw)] = { pages: raw.toString("utf8").split("\f") };
  }
}

const result = verifyBundle(claims, {
  checkers: unchecked ? undefined : defaultRegistry(),
  allowUnchecked: unchecked,
  context: { sources, siblings: claims },
  trustedIssuers: trust.length ? trust : undefined,
  checkChains: chain,
});

if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
else {
  for (const r of result.results) {
    const line = `${r.status.padEnd(9)} ${String(r.predicate).padEnd(28)} ${String(r.hash).slice(0, 12)}`;
    process.stdout.write(r.problems.length ? `${line}  ${r.problems.join("; ")}\n` : `${line}${r.verdict && r.status !== "ADMITTED" ? `  ${r.verdict}` : ""}\n`);
  }
  for (const c of result.chain) process.stdout.write(`CHAIN     ${c}\n`);
  const k = result.counts;
  process.stdout.write(`${claims.length} claims: ${k.ADMITTED} admitted, ${k.HELD} held, ${k.REJECTED} rejected, ${k.UNCHECKED} unchecked${result.chain.length ? `, ${result.chain.length} chain problems` : ""}\n`);
}
process.exit(result.ok ? 0 : 1);
