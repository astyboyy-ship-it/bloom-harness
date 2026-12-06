import assert from "node:assert/strict";
import { test } from "node:test";
import { hashOf, without } from "../src/canonical.ts";
import { DOMAIN } from "../src/keys.ts";
import { issueMandate, MandateError, mandateProblems, verifyMandate, type Mandate, type MandateTerms } from "../src/mandate.ts";
import { K, mandate, terms } from "./helpers.ts";

const problemsOf = (t: unknown): string[] => {
  try {
    issueMandate(t as MandateTerms, K.principal);
    return [];
  } catch (e) {
    assert.ok(e instanceof MandateError);
    return e.problems;
  }
};

test("a mandate is issued over its terms and verifies against the pinned principal", () => {
  const m = mandate();
  assert.equal(m.mandate_type, "BLOOM_HARNESS_MANDATE");
  assert.equal(m.principal, K.principal.publicKey);
  assert.deepEqual(verifyMandate(m, { principal: K.principal.publicKey }), []);
  assert.deepEqual(verifyMandate(JSON.parse(JSON.stringify(m)), { principal: K.principal.publicKey }), [], "survives a JSON round trip");
});

test("every problem in the terms is reported at once, with its path", () => {
  const t = terms() as unknown as Record<string, any>;
  t.extra = 1;
  t.limits.timeout_ms = 0;
  delete t.limits.max_failures;
  t.expires_at = t.issued_at;
  t.tools["bad name"] = { args: {}, max_calls: 1, cost_cents: 0, requires_approval: false };
  t.tools["notes.read"].args.id = { type: "string" };
  t.tools["email.send"].args.priority.one_of = ["low", "very-high"];
  t.tools["payments.send"].args.amount_cents = { type: "integer", min: 5, max: 1 };
  const p = problemsOf(t);
  for (const want of [
    "mandate.extra: unknown field",
    "mandate.limits.timeout_ms: expected a whole number from 1 to 3600000",
    "mandate.limits.max_failures: missing",
    "mandate.expires_at: must be after issued_at",
    "mandate.tools.bad name: not a valid tool name",
    "mandate.tools.notes.read.args.id.max_length: missing",
    "mandate.tools.email.send.args.priority.one_of: a value is longer than max_length",
    "mandate.tools.payments.send.args.amount_cents: min is greater than max",
  ])
    assert.ok(p.includes(want), `missing "${want}" in:\n${p.join("\n")}`);
});

test("strict by default: a tool must declare its arguments, and costs and approvals must be well defined", () => {
  const noArgs = terms() as unknown as Record<string, any>;
  delete noArgs.tools["notes.read"].args;
  assert.ok(problemsOf(noArgs).includes("mandate.tools.notes.read.args: missing"));
  for (const amount of [{ type: "integer", min: 1, max: 9, optional: true }, { type: "integer", min: -1, max: 9 }, { type: "string", max_length: 9 }]) {
    const t = terms() as unknown as Record<string, any>;
    t.tools["payments.send"].args.amount_cents = amount;
    assert.ok(problemsOf(t).includes("mandate.tools.payments.send.cost_arg: must name a required integer argument of this tool with min 0 or more"), JSON.stringify(amount));
  }
  assert.ok(problemsOf(terms({ approvers: [] })).includes("mandate.approvers: a tool requires approval, so at least one approver is needed"));
  assert.ok(problemsOf(terms({ approvers: [K.approver.publicKey, K.approver.publicKey] })).includes("mandate.approvers: a key is listed twice"));
  const proto = JSON.parse('{"__proto__": {"type": "boolean"}}');
  const t = terms() as unknown as Record<string, any>;
  t.tools["notes.read"].args = proto;
  assert.ok(problemsOf(t).includes("mandate.tools.notes.read.args.__proto__: not a valid argument name"));
});

test("a signed mandate cannot be changed, re-signed by someone else, or trusted from an unpinned principal", () => {
  const m = mandate();
  const trust = { principal: K.principal.publicKey };
  const raised: Mandate = { ...m, limits: { ...m.limits, max_spend_cents: m.limits.max_spend_cents * 10 } };
  assert.deepEqual(verifyMandate(raised, trust), ["mandate.hash: mandate_hash does not match the mandate's terms"]);
  const rehashed = { ...raised, mandate_hash: hashOf(without(raised, "mandate_hash", "principal_signature")) };
  assert.deepEqual(verifyMandate(rehashed, trust), ["mandate.signature: the principal's signature does not verify"]);
  const resigned = { ...rehashed, principal_signature: K.other.sign(DOMAIN.mandate, rehashed.mandate_hash) };
  assert.deepEqual(verifyMandate(resigned, trust), ["mandate.signature: the principal's signature does not verify"]);
  const theirs = mandate({}, K.other);
  assert.deepEqual(verifyMandate(theirs, trust), ["mandate.untrusted_principal: signed by a key that is not the pinned principal"]);
  assert.ok(mandateProblems(null).length === 1);
  assert.ok(verifyMandate({ ...m, principal_signature: "x" }, trust).includes("mandate.principal_signature: expected an Ed25519 signature"));
});
