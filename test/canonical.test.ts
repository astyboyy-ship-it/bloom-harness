import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { MAX_ACTION_BYTES, recordable } from "../src/action.ts";
import { assertPlainJson, canonicalize, hashOf, isIso, NotJsonError, sha256Hex } from "../src/canonical.ts";
import { DOMAIN, isPublicKey, isSignature, signerFromSeed, signingMessage, verifySignature } from "../src/keys.ts";

const VECTORS: unknown[] = [
  null,
  true,
  0,
  -0,
  0.1,
  1e21,
  -12.5,
  "",
  "é ☃   😀 \"quoted\" \\ back",
  [],
  [1, "2", null, [3]],
  { b: 1, a: 2, A: 3, _: 4, "10": 5, "9": 6, é: 7, z: { y: [{ x: 1, w: 2 }] } },
  { skipped: undefined, kept: [undefined, 1] },
];

test("canonical JSON: sorted keys, no whitespace, undefined members dropped and array holes as null", () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, "x"], c: { e: 1, d: 2 } }), '{"a":[true,null,"x"],"b":1,"c":{"d":2,"e":1}}');
  assert.equal(canonicalize({ skipped: undefined, kept: [undefined, 1] }), '{"kept":[null,1]}');
  assert.equal(canonicalize({ b: 1, B: 2, é: 3, a: 4 }), '{"B":2,"a":4,"b":1,"é":3}');
  assert.equal(canonicalize(-0), "0");
  assert.equal(canonicalize(1e21), "1e+21");
  assert.equal(hashOf({ a: 1, b: 2 }), hashOf({ b: 2, a: 1 }));
});

test("only plain JSON is hashed: dates, maps, class instances, getters, functions, big integers, non-finite numbers and deep nesting are refused", () => {
  class Money {
    cents = 1;
  }
  const getter = Object.defineProperty({}, "x", { get: () => 1, enumerable: true });
  let deep: unknown = 1;
  for (let i = 0; i < 70; i++) deep = [deep];
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  for (const bad of [new Date(0), new Map(), new Money(), getter, () => 1, 10n, Number.NaN, Number.POSITIVE_INFINITY, Symbol("s"), deep, cyclic])
    assert.throws(() => assertPlainJson(bad), NotJsonError, String(bad?.constructor?.name ?? typeof bad));
  assert.doesNotThrow(() => assertPlainJson(Object.create(null)));
});

test("what the harness records is the input after a JSON round trip, or null when it is not plain JSON or too big", () => {
  assert.deepEqual(recordable({ b: undefined, a: [undefined, 1] }), { a: [null, 1] });
  assert.equal(recordable({ when: new Date(0) }), null);
  assert.equal(recordable(undefined), null);
  assert.equal(recordable({ big: "x".repeat(MAX_ACTION_BYTES) }), null);
  const input = { args: { n: 1 } };
  const copy = recordable(input) as typeof input;
  input.args.n = 2;
  assert.equal(copy.args.n, 1, "a copy, not a reference");
});

test("ISO times: only what Date#toISOString prints for a real instant", () => {
  assert.ok(isIso("2026-01-15T12:00:00.000Z"));
  for (const bad of ["2026-01-15T12:00:00Z", "2026-02-30T00:00:00.000Z", "2026-01-15 12:00:00.000Z", 0, null]) assert.ok(!isIso(bad), String(bad));
});

test("keys: a seed gives a fixed key; signatures are domain-separated and have exactly one valid spelling", () => {
  const s = signerFromSeed("ab".repeat(32));
  assert.equal(s.publicKey, signerFromSeed("AB".repeat(32)).publicKey);
  assert.ok(isPublicKey(s.publicKey));
  const h = hashOf({ x: 1 });
  const sig = s.sign(DOMAIN.authorization, h);
  assert.ok(isSignature(sig));
  assert.ok(verifySignature(s.publicKey, DOMAIN.authorization, h, sig));
  assert.ok(!verifySignature(s.publicKey, DOMAIN.outcome, h, sig), "a signature for one artifact type is not valid for another");
  assert.ok(!verifySignature(s.publicKey, DOMAIN.authorization, hashOf({ x: 2 }), sig));
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = sig.at(-1) as string;
  const twin = sig.slice(0, -1) + (B64[B64.indexOf(last) ^ 1] as string); // same bytes, other spelling (unused low bits)
  assert.deepEqual(Buffer.from(twin, "base64url"), Buffer.from(sig, "base64url"));
  assert.ok(!verifySignature(s.publicKey, DOMAIN.authorization, h, twin));
  assert.throws(() => signerFromSeed("not hex"), /64 hex characters/);
});

/** bloom-exchange's core canonical JSON and certificate signing input: a public file with no imports of its own. */
const CORE_CANONICAL = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "bloom-exchange", "packages", "core", "src", "canonical.ts");

test(
  "conformance with bloom-exchange core: the same canonical bytes and hashes, and the same key, signature and signed-message form as its certificates",
  { skip: existsSync(CORE_CANONICAL) ? false : "bloom-exchange is not checked out beside this repo" },
  async () => {
    const core = (await import(pathToFileURL(CORE_CANONICAL).href)) as { canonicalize: (v: unknown) => string; signingInput: (digest: string) => string };
    for (const v of VECTORS) {
      assert.equal(canonicalize(v), core.canonicalize(v), JSON.stringify(v));
      if (v !== null && typeof v === "object") assert.equal(hashOf(v), sha256Hex(core.canonicalize(v)));
    }
    const digest = hashOf({ n: 1 });
    assert.equal(signingMessage("BLOOM-XCH-SIG-v1", digest), core.signingInput(digest), "the same signed-message form");
    // A certificate-style signature, made the way core makes one, verifies with the harness's verifier...
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const { x } = publicKey.export({ format: "jwk" }) as { x: string };
    const certificate = sign(null, Buffer.from(core.signingInput(digest), "utf8"), privateKey).toString("base64url");
    assert.ok(isPublicKey(x) && isSignature(certificate), "the same key and signature encodings");
    assert.ok(verifySignature(x, "BLOOM-XCH-SIG-v1", digest, certificate));
    // ...and never under a harness domain: a certificate cannot pass as a receipt, nor a receipt as a certificate.
    for (const d of Object.values(DOMAIN)) assert.ok(!verifySignature(x, d, digest, certificate), d);
  },
);
