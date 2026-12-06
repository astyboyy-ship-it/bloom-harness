import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { DEMO_SEEDS } from "../src/demo.ts";
import { signerFromSeed } from "../src/keys.ts";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "bloom-harness.mjs");
const env = { ...process.env };
delete env.NODE_TEST_CONTEXT;
delete env.NODE_OPTIONS;
const cli = (args: string[], cwd = tmpdir()) => spawnSync(process.execPath, [BIN, ...args], { cwd, env, encoding: "utf8" });
const PRINCIPAL = signerFromSeed(DEMO_SEEDS.principal).publicKey;

test("demo: the run, the verdicts and the files are the same on every run; the genuine run verifies and every tampered copy fails", () => {
  const a = mkdtempSync(join(tmpdir(), "harness-cli-"));
  const b = mkdtempSync(join(tmpdir(), "harness-cli-"));
  const ra = cli(["demo", "--out", "out"], a);
  const rb = cli(["demo", "--out", "out"], b);
  assert.equal(ra.status, 0, ra.stderr);
  assert.equal(ra.stdout, rb.stdout);
  assert.match(ra.stdout, /receipts\.jsonl\s+VALID/);
  for (const f of ["edited", "resigned", "forged"]) assert.match(ra.stdout, new RegExp(`receipts\\.${f}\\.jsonl\\s+INVALID`));
  assert.match(ra.stdout, /What the receipts prove: 1 refund for \$45\.00/);
  for (const f of ["mandate.json", "receipts.jsonl", "receipts.forged.jsonl"]) assert.equal(readFileSync(join(a, "out", f), "utf8"), readFileSync(join(b, "out", f), "utf8"), f);
  assert.equal(cli(["demo", "--out", "out"], a).status, 0, "its own folder is replaced");

  const verify = (file: string, extra: string[] = []) => cli(["verify", "--mandate", "out/mandate.json", "--receipts", `out/${file}`, "--principal", PRINCIPAL, ...extra], a);
  const good = verify("receipts.jsonl");
  assert.equal(good.status, 0, good.stdout + good.stderr);
  assert.match(good.stdout, /^VALID: 8 receipts, 2 permitted, 4 refused, 45\.00 spent, halted REFUSAL_LIMIT_REACHED/);
  for (const f of ["receipts.edited.jsonl", "receipts.resigned.jsonl", "receipts.forged.jsonl"]) assert.equal(verify(f).status, 1, f);
  const json = JSON.parse(verify("receipts.jsonl", ["--json"]).stdout);
  assert.equal(json.valid, true);
  assert.equal(json.facts.spend_cents, 4_500);
  assert.equal(cli(["verify", "--mandate", "out/mandate.json", "--receipts", "out/receipts.jsonl", "--principal", signerFromSeed("77".repeat(32)).publicKey], a).status, 1, "another principal key");
});

test("usage and input errors exit 2 with the reason", () => {
  const dir = mkdtempSync(join(tmpdir(), "harness-cli-"));
  writeFileSync(join(dir, "mine.txt"), "keep");
  writeFileSync(join(dir, "bad.jsonl"), '{"ok":1}\nnot json\n');
  writeFileSync(join(dir, "m.json"), "{}");
  const cases: [string[], RegExp][] = [
    [["launch"], /unknown command "launch"/],
    [["verify", "--mandate", "m.json"], /verify needs --receipts/],
    [["verify", "--mandate", "m.json", "--receipts", "bad.jsonl", "--principal", "short"], /--principal must be an Ed25519 public key/],
    [["verify", "--mandate", "m.json", "--receipts", "bad.jsonl", "--principal", PRINCIPAL], /line 2: not valid JSON/],
    [["verify", "--mandate", "missing.json", "--receipts", "bad.jsonl", "--principal", PRINCIPAL], /mandate .*missing\.json cannot be read/],
    [["verify", "--bogus", "1"], /unknown option --bogus/],
    [["demo", "--out", "."], /already holds other files/],
  ];
  for (const [args, re] of cases) {
    const r = cli(args, dir);
    assert.equal(r.status, 2, `${args.join(" ")}: ${r.stdout}${r.stderr}`);
    assert.match(r.stderr, re, args.join(" "));
  }
  assert.equal(readFileSync(join(dir, "mine.txt"), "utf8"), "keep");
  assert.equal(cli(["--help"]).status, 0);
});
