// bloom-claim/1 conformance: every copy of the kernel must reach the expected status on every shared vector, and
// every vendored copy must be byte-identical to the pinned files. Runs under node --test in every Bloom repository.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as K from "../src/bloom-claim.js";
import { contractChecker } from "../src/contract-checks.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const V = JSON.parse(readFileSync(join(root, "vectors", "vectors.json"), "utf8"));
const sources = Object.fromEntries(Object.entries(V.sources).map(([k, pages]) => [k, { pages }]));
const checkers = K.registry(contractChecker, K.reviewChecker(V.reviewers));

test("bloom-claim conformance: the contract checker is the exact code the vectors were made with", () => {
  assert.deepEqual({ name: contractChecker.name, version: contractChecker.version, sha256: contractChecker.sha256 }, V.checker);
});

test("bloom-claim conformance: every vector reaches its expected status", () => {
  for (const { name, claim, expect } of V.vectors) {
    const r = K.verifyClaim(claim, { checkers, context: { sources, siblings: V.vectors.map((x) => x.claim) } });
    const got = r.status === "HELD" ? claim.verdict : r.status;
    assert.equal(got, expect, `${name}: ${r.problems.join("; ")}`);
  }
});

test("bloom-claim conformance: requirements are met only by admitted claims at the needed tier", () => {
  const verified = V.vectors.map(({ claim }) => ({ claim, status: K.verifyClaim(claim, { checkers, context: { sources } }).status }));
  for (const { name, requirement, expect } of V.requirements) assert.equal(K.meetsRequirements([requirement], verified).ok, expect, name);
});

test("bloom-claim conformance: a vendored copy matches its pins", (t) => {
  let pins;
  try {
    pins = JSON.parse(readFileSync(join(root, "PINNED.json"), "utf8"));
  } catch {
    t.skip("canonical package (no PINNED.json): nothing to compare");
    return;
  }
  for (const [file, sha] of Object.entries(pins.files)) assert.equal(K.sha256Hex(readFileSync(join(root, file))), sha, `${file} differs from bloom-exchange packages/claim at ${pins.from}`);
});
