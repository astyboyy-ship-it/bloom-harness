import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { signerFromPem } from "../src/keys.ts";
import { isSecretPath } from "../src/runtime/classify.ts";
import { scan, TOKEN_PATTERNS } from "../src/runtime/firewall.ts";
import { bindBoundaryProof, hostTrusted, isLoopback, parseJsonc, parsePolicy, policyDigest } from "../src/runtime/policy.ts";
import { cli, policyOf, workspace } from "./runtime-helpers.ts";

/**
 * The runtime reads Boundary's policy format and applies Boundary's leak firewall, and its proofs must not pass as
 * Boundary's or Gate's. These tests run the sibling repositories' own code beside ours when they are checked out
 * next to this one (as in local development); in CI they skip, like the bloom-exchange conformance test.
 */
const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = join(["bloom-boundary", "bloom-boundary-kit"].map((n) => join(HERE, "..", "..", n)).find((d) => existsSync(d)) ?? join(HERE, "..", "..", "bloom-boundary"), "src", "posture");
const GATE = join(HERE, "..", "..", "bloom-gate", "src", "attest.js");
const skipKit = existsSync(join(KIT, "policy.ts")) ? false : "bloom-boundary is not checked out beside this repo";
const skipGate = existsSync(GATE) ? false : "bloom-gate is not checked out beside this repo";
const kit = async <T>(file: string): Promise<T> => (await import(pathToFileURL(join(KIT, file)).href)) as T;
const outcome = (f: () => unknown) => {
  try {
    f();
    return "ok";
  } catch (e) {
    return (e as { problems?: string[] }).problems ?? String(e);
  }
};

const POLICIES: unknown[] = [
  policyOf(),
  { schema: "bloom-boundary-policy/1", block_at: "high", trusted_hosts: ["*.example.org"], servers: { db: { capabilities: ["read", "secrets"], reason: "x" } }, deny_capabilities: ["spend"], require_controls: ["egress_gated", "sandbox"], approvals: [{ code: "EXEC_UNAPPROVED", subject: "Bash", digest: "a".repeat(64), reason: "tests", expires: "2027-01-31" }] },
  { schema: "bloom-boundary-policy/2" },
  { schema: "bloom-boundary-policy/1", max_calls: 3 },
  { schema: "bloom-boundary-policy/1", trusted_hosts: "all", deny_capabilities: ["teleport"], servers: { x: { caps: [] } } },
  { schema: "bloom-boundary-policy/1", approvals: [{ code: "X", subject: "", digest: "short", reason: "r", expires: "soon", extra: 1 }], require_controls: ["nope"] },
  [],
  null,
];

test("conformance with bloom-boundary: the same policy parser, JSONC reader and policy digest", { skip: skipKit }, async () => {
  const k = await kit<{ parsePolicy: (v: unknown) => unknown }>("policy.ts");
  const p = await kit<{ sha256Hex: (s: string) => string; canonicalize: (v: unknown) => string }>("proof.ts");
  const d = await kit<{ parseJsonc: (s: string) => unknown }>("discover.ts");
  for (const v of POLICIES) assert.deepEqual(outcome(() => parsePolicy(v)), outcome(() => k.parsePolicy(v)), JSON.stringify(v));
  for (const v of POLICIES.slice(0, 2)) assert.equal(policyDigest(parsePolicy(v)), p.sha256Hex(p.canonicalize(v)), "the digest a Boundary proof records as policy.sha256");
  for (const t of ['{"a": 1, // c\n "b": [1, 2,],}', '/* x */ {"s": "// not a comment", "t": "a,]"}', '\uFEFF{"x": "\\"//"}']) assert.deepEqual(parseJsonc(t), d.parseJsonc(t), t);
});

test("conformance with bloom-boundary: the same credential shapes, firewall hits, .env rule and host trust", { skip: skipKit }, async () => {
  const s = await kit<{ TOKEN_PATTERNS: { name: string; re: RegExp }[] }>("secrets.ts");
  const f = await kit<{ scan: (a: { path: string; content: string }[], i: { canaries: string[]; paths: string[] }) => unknown[] }>("firewall.ts");
  const dsc = await kit<{ isEnvFile: (p: string) => boolean }>("discover.ts");
  const cap = await kit<{ hostTrusted: (h: string, t: string[]) => boolean; isLoopback: (h: string) => boolean }>("capabilities.ts");
  assert.deepEqual(TOKEN_PATTERNS.map((p) => [p.name, p.re.source, p.re.flags]), s.TOKEN_PATTERNS.map((p) => [p.name, p.re.source, p.re.flags]));
  const tok = (a: string, b: string, n: number) => `${a}${b}${"Q".repeat(n)}`;
  const content = [
    "C:\\Users\\someone\\x",
    "C:/Users/<HOME>/x",
    "/home/someone/x and /Users/someone/x and /c/Users/someone/x",
    "/srv/app/data/x",
    `key ${tok("ghp", "_", 36)} and ${tok("sk", "-ant-", 30)}`,
    `${tok("AKIA", "", 16)} Bearer ${"t".repeat(24)}`,
    "https://user:pass@host.example/x",
    "signature AAghp_" + "Q".repeat(40),
    "an ordinary line about ~/.ssh and .env",
  ].join("\n");
  const paths = ["/srv/app", "C:\\work\\repo"];
  assert.deepEqual(scan([{ path: "a", content }], paths), f.scan([{ path: "a", content }], { canaries: [], paths }));
  for (const n of [".env", ".env.local", "prod.env", ".envrc", ".env.example", "env.sample", ".env.template", "x.env.dist", "envfile"]) assert.equal(isSecretPath(n), dsc.isEnvFile(n), n);
  for (const [h, t] of [["docs.example.org", ["docs.example.org"]], ["a.example.org", ["*.example.org"]], ["example.org", ["*.example.org"]], ["evil.example", ["*.example.org"]]] as const) assert.equal(hostTrusted(h, [...t]), cap.hostTrusted(h, [...t]), h);
  for (const h of ["localhost", "127.0.0.1", "::1", "[::1]", "10.0.0.1"]) assert.equal(isLoopback(h), cap.isLoopback(h), h);
});

test("conformance with bloom-boundary: its keys sign for the harness; its proofs bind a session; its verifier refuses a harness proof", { skip: skipKit }, async () => {
  type KeyPem = { pem: string; publicKey: string };
  const p = await kit<{ newKeyPem: () => KeyPem; signerFromPem: (pem: string) => { publicKey: string; sign: (d: string) => string }; proofDigest: (d: Record<string, unknown>) => string }>("proof.ts");
  const v = await kit<{ verifyProof: (doc: unknown, trust: string[], read: (n: string) => Buffer | null) => { ok: boolean; problems: string[] } }>("verify.ts");
  const key = p.newKeyPem();
  assert.equal(signerFromPem(key.pem).publicKey, key.publicKey, "a bloom-boundary keygen key is a harness signing key");

  const policy = policyOf();
  const kitSigner = p.signerFromPem(key.pem);
  const body = { schema: "bloom-boundary-proof/1", issued_at: "2026-06-01T09:00:00.000Z", policy: { path: "bloom.policy.json", sha256: policyDigest(policy), block_at: "critical", strict: false }, gate: { result: "PASS", threshold: "critical", drift_threshold: null, blocking: [] }, signer: { kind: "key-file", label: "k", public_key: key.publicKey } };
  const digest = p.proofDigest(body);
  const proof = { ...body, digest, signature: kitSigner.sign(digest) };
  assert.equal(bindBoundaryProof(proof, [key.publicKey], policyDigest(policy)).digest, digest, "signed by the kit's own code");

  const ws = workspace(policy);
  const keyFile = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}.pem`);
  writeFileSync(keyFile, key.pem);
  cli(["run", "--", process.execPath, "-e", ""], ws);
  const out = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-pk`);
  assert.equal(cli(["packet", "--key", keyFile, "--out", out], ws).status, 0);
  const harness = JSON.parse(readFileSync(join(out, "harness-proof.json"), "utf8")) as Record<string, unknown>;
  const read = (n: string) => (existsSync(join(out, n)) ? readFileSync(join(out, n)) : null);
  assert.deepEqual(v.verifyProof(harness, [key.publicKey], read).problems, ["not a bloom-boundary-proof/1 file"]);
  const relabeled = v.verifyProof({ ...harness, schema: "bloom-boundary-proof/1" }, [key.publicKey], read);
  assert.equal(relabeled.ok, false);
  assert.ok(relabeled.problems.some((x) => /digest|signature/.test(x)), relabeled.problems.join("; "));
});

test("conformance with bloom-gate: its attestation check refuses a harness proof", { skip: skipGate }, () => {
  const gate = createRequire(import.meta.url)(GATE) as { check: (doc: unknown, o: { trust: string[] }) => { problems: string[] } };
  const ws = workspace();
  cli(["run", "--", process.execPath, "-e", ""], ws);
  const keyFile = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-g.pem`);
  const pub = (cli(["keygen", "--out", keyFile], ws).stdout.trim().split("\n").at(-1) as string).trim();
  const out = join(ws, "..", `${ws.split(/[\\/]/).at(-1)}-gpk`);
  cli(["packet", "--key", keyFile, "--out", out], ws);
  const doc = JSON.parse(readFileSync(join(out, "harness-proof.json"), "utf8")) as Record<string, unknown>;
  assert.ok(gate.check(doc, { trust: [pub] }).problems.length > 0);
  assert.ok(gate.check({ ...doc, schema: "bloom-gate-attestation/1" }, { trust: [pub] }).problems.length > 0);
});
