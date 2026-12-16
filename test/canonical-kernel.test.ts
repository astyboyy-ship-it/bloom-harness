import assert from "node:assert/strict";
import { test } from "node:test";
import * as K from "../vendor/bloom-claim/src/bloom-claim.js";
import { assertPlainJson, canonicalize, hashOf, sha256Hex } from "../src/canonical.ts";
import { isPublicKey, isSignature, signerFromSeed, signingMessage, verifySignature } from "../src/keys.ts";

/**
 * H3. Bloom Harness carries its own copy of canonical JSON and Ed25519 signing (src/canonical.ts, src/keys.ts). The
 * test that keeps that copy equal to bloom-exchange's core (test/canonical.test.ts) is skipped wherever bloom-exchange
 * is not checked out beside this repo, which includes CI. This one compares against the claim kernel vendored in this
 * repo (vendor/bloom-claim, pinned and byte-identical), so it always runs. It checks equality only: if the two ever
 * differ, the fix is decided in the open, never by silently changing what Harness writes to disk.
 */
const hole = [1, , 3]; // a sparse array, written below as it is: see the note at the end
const VECTORS: [string, unknown][] = [
  ["null", null],
  ["true", true],
  ["zero and negative zero", [0, -0]],
  ["number forms", [1e21, 1e-7, 5e-324, 2 ** 53 + 1, 0.1 + 0.2, -12.5, 1.5e300, 123456789012345680000]],
  ["empty string", ""],
  ["escapes", "\"quoted\" \\ back /slash \b\f\n\r\t"],
  ["control characters and DEL", "\u0000\u0001\u001f\u007f"],
  ["line and paragraph separators", "  "],
  ["a lone surrogate", "\ud800 and \udfff"],
  ["astral and combining", "😀 é é ☃ \u{10FFFF}"],
  ["key order by UTF-16 code unit, not code point", { "ﬁ": 1, "\u{1F600}": 2, a: 3, "": 4, "10": 5, "9": 6, Z: 7, "é": 8, "é": 9, _: 10, A: 11 }],
  ["nested objects and arrays", { z: { y: [{ x: 1, w: [2, { v: 3, u: [] }] }], t: {} }, a: [[[]]] }],
  ["undefined members dropped, undefined items as null", { skipped: undefined, kept: [undefined, 1] }],
  ["__proto__ as a plain key (as JSON.parse makes it)", JSON.parse('{"__proto__": {"x": 1}, "a": 1}')],
  ["a null-prototype object", Object.assign(Object.create(null) as object, { b: 1, a: 2 })],
  ["deep nesting within the limit", JSON.parse(`${"[".repeat(60)}1${"]".repeat(60)}`)],
  ["a receipt-shaped body", { receipt_type: "AUTHORIZATION", version: 1, seq: 1, prev_hash: "0".repeat(64), counters: { calls: 1, tool_calls: { refund: 1 } }, checks: [{ code: "OK", pass: true, blocking: true, detail: "ünïcode" }] }],
  ["a sparse array", hole],
];

test("H3: Harness's canonical JSON and hash equal the vendored claim kernel's, byte for byte, on tricky inputs", () => {
  for (const [name, v] of VECTORS) {
    assert.equal(canonicalize(v), K.canonicalize(v), name);
    assert.equal(sha256Hex(canonicalize(v)), K.sha256Hex(K.canonicalize(v)), name);
    if (v !== null && typeof v === "object") assert.equal(hashOf(v), K.hashOf(v), name);
  }
});

test("H3: both refuse the same values as not plain JSON", () => {
  class Money {
    cents = 1;
  }
  let deep: unknown = 1;
  for (let i = 0; i < 70; i++) deep = [deep];
  const bad: [string, unknown][] = [
    ["Date", new Date(0)],
    ["Map", new Map()],
    ["class instance", new Money()],
    ["getter", Object.defineProperty({}, "x", { get: () => 1, enumerable: true })],
    ["function", () => 1],
    ["BigInt", 10n],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["nested too deep", deep],
  ];
  for (const [name, v] of bad) {
    assert.throws(() => assertPlainJson(v), name);
    assert.throws(() => K.assertPlainJson(v), name);
  }
  for (const v of [Number.NaN, Number.NEGATIVE_INFINITY, 10n, Symbol("s")]) {
    assert.throws(() => canonicalize(v));
    assert.throws(() => K.canonicalize(v));
  }
});

test("H3: the same seed gives the same key, the same signed-message form and signatures each side verifies", () => {
  const seed = "4b".repeat(32);
  const h = signerFromSeed(seed);
  const k = K.signerFromSeed(seed);
  assert.equal(h.publicKey, k.publicKey);
  const digest = hashOf({ n: 1 });
  assert.equal(signingMessage(K.DOMAIN, digest), K.signingMessage(digest), "domain, newline, hex digest");
  // A claim seal made by the kernel verifies with Harness's verifier under the claim domain, and only there.
  const claimSig = k.sign(K.signingMessage(digest));
  assert.ok(verifySignature(h.publicKey, K.DOMAIN, digest, claimSig));
  assert.ok(!verifySignature(h.publicKey, "BLOOM-HARNESS-PROOF-v1", digest, claimSig));
  // A Harness signature verifies with the kernel's verifier over the same message.
  const proofSig = h.sign("BLOOM-HARNESS-PROOF-v1", digest);
  assert.ok(K.verifyEd25519(k.publicKey, `BLOOM-HARNESS-PROOF-v1\n${digest}`, proofSig));
  // Deterministic Ed25519: the same key and message give the same bytes on both sides.
  assert.equal(h.sign(K.DOMAIN as never, digest), claimSig);
  // The same single-spelling rule for keys and signatures.
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const twin = claimSig.slice(0, -1) + (B64[B64.indexOf(claimSig.at(-1) as string) ^ 1] as string);
  for (const s of [claimSig, twin, `${claimSig}=`, claimSig.slice(1)]) assert.equal(isSignature(s), K.isSignature(s), s);
  for (const s of [h.publicKey, `${h.publicKey}=`, h.publicKey.slice(1), "A".repeat(43)]) assert.equal(isPublicKey(s), K.isPublicKey(s), s);
});

test("H3 note: a sparse array canonicalizes to invalid JSON in both copies, the same way; it cannot come from JSON.parse", () => {
  // Recorded, not fixed here: changing it would change what Harness hashes. What Harness hashes is read with
  // JSON.parse or normalized through a JSON round trip (recordable, normalized), and neither ever makes a hole.
  assert.equal(canonicalize(hole), "[1,,3]");
  assert.equal(K.canonicalize(hole), "[1,,3]");
  assert.deepEqual(JSON.parse(JSON.stringify(hole)), [1, null, 3]);
});
