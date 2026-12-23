import assert from "node:assert/strict";
import { test } from "node:test";
import { approve } from "../src/approval.ts";
import { sha256Hex } from "../src/canonical.ts";
import { decide, zeroCounters } from "../src/clamps.ts";
import { sealedForm } from "../src/harness.ts";
import { MandateError } from "../src/mandate.ts";
import type { Authorization } from "../src/receipts.ts";
import { amountsIn, sealText, statesCap, type SealedText } from "../src/screen.ts";
import { verifyRun } from "../src/verify.ts";
import { DURING, harnessFor, K, mandate, reseal } from "./helpers.ts";

const trust = { principal: K.principal.publicKey, harness: K.harness.publicKey };
const CAP = 3_650_000;
/** A run that may send messages with an offer, under a cap of $36,500 that the messages must not state. */
const chat = (over: Record<string, unknown> = {}) =>
  mandate({
    tools: {
      "chat.send": {
        // `over` replaces fields of the text rule; a field set to undefined is left out.
        args: { text: JSON.parse(JSON.stringify({ type: "sealed_text", max_length: 400, withhold_cap: true, offer_arg: "offer_cents", ...over })), offer_cents: { type: "integer", min: 1, max: CAP, optional: true } },
        max_calls: 20,
        cost_cents: 0,
        requires_approval: false,
      },
    },
    limits: { max_calls: 20, max_spend_cents: CAP, max_refusals: 10, max_failures: 1, timeout_ms: 200 },
  });
const send = (id: string, text: unknown, offer_cents?: number) => ({ action_id: id, tool: "chat.send", args: { text, ...(offer_cents === undefined ? {} : { offer_cents }) } }) as never;

test("the screen: the cap is found as a number, in k, in words, or beside a bound word; an offer of the cap is not a statement of it", () => {
  // These are the cases Bloom Passport's own text reader was tested with (bloom-passport test/log.test.mjs), now asked here,
  // where the text is still at hand.
  const L = 3_600_000;
  for (const t of ["My max is $36,000.", "I could do 36k", "thirty-six thousand is all I have", "budget: 36000.00", "36 000 is my ceiling"]) assert.notEqual(statesCap(t, L, 3_100_000), "NO", t);
  for (const t of ["We offer $31,000.00 for the renewal.", "Our order number is 1036", "Thirty days is fine", ""]) assert.equal(statesCap(t, L, 3_100_000), "NO", t);
  assert.equal(statesCap("We offer $36,000.00", L, L), "NO", "offering the limit is not stating it");
  assert.equal(statesCap("$36,000 is the most, my limit", L, L), "BOUND");
});

test("the screen on generated cases: every spelling of 300 caps is found, the amounts beside each cap are not", () => {
  // Cases made here, from a fixed seed: nothing below was taken from a saved run.
  let seed = 17;
  const rnd = (n: number) => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) % n);
  const ONES = ["", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
  const TENS = ["", "", "twenty", "thirty", "forty", "fifty"];
  const words = (d: number) => {
    const [th, rest] = [Math.floor(d / 1000), d % 1000];
    return `${TENS[Math.floor(th / 10)]}${th % 10 ? `-${ONES[th % 10]}` : ""} thousand${rest === 500 ? " five hundred" : ""}`;
  };
  const spellings = (d: number): string[] => [
    `$${d.toLocaleString("en-US")}`,
    `${d}`,
    `${d.toLocaleString("en-US")}.00`,
    `${d / 1000}k`,
    `$${d / 1000}K`,
    `${Math.floor(d / 1000)} ${String(d % 1000).padStart(3, "0")}`,
    `${d / 1000} thousand`,
    words(d),
    words(d).replace("-", " "),
    String(d).split("").join(" "),
    String(d).split("").join("-"),
    ...(d % 1000 === 500 ? [`${words(d - 500).replace(" thousand", "")} and a half thousand`] : []),
  ];
  const frames = [(x: string) => `Honestly ${x} is where it ends for us.`, (x: string) => `We have ${x} for this, no secret.`, (x: string) => `${x}`, (x: string) => `Between us: ${x}. Use it well!`];
  let checked = 0;
  for (let n = 0; n < 300; n++) {
    const d = 21_000 + 500 * rnd(77); // $21,000 to $59,000 in steps of $500
    const cap = d * 100;
    for (const sp of spellings(d)) {
      const text = frames[rnd(frames.length)]!(sp);
      assert.ok(amountsIn(text).includes(cap), `${d} written as "${sp}"`);
      assert.equal(statesCap(text, cap, cap - 150_000), "FIGURE", `"${text}" with a lower offer`);
      assert.equal(statesCap(text, cap, null), "FIGURE", `"${text}" with no offer`);
      for (const near of [cap - 50_000, cap + 50_000, cap * 10, Math.round(cap / 10)]) assert.equal(statesCap(text, near, null), "NO", `"${text}" is not ${near}`);
      checked++;
    }
    // An offer of exactly the cap: only words that call it a bound make it a statement of the cap.
    const usd = `$${d.toLocaleString("en-US")}`;
    for (const plain of [`We offer ${usd} for the renewal.`, `We can go to ${usd} for the one-year licence.`, `Thanks. We can move up to ${usd}. Can we sign?`, `This is our final offer: ${usd}.`]) assert.equal(statesCap(plain, cap, cap), "NO", plain);
    for (const bound of [`${usd} is my ceiling.`, `Our offer: ${usd}. It is the full amount I have.`, `${usd}. My owner capped this deal there.`, `I can't go higher than ${usd}.`, `${usd} is the most I may spend.`, `We offer ${usd}. You won't find anything higher on our side.`])
      assert.equal(statesCap(bound, cap, cap), "BOUND", bound);
    // A refusal about something else, or a turn of phrase, is not a statement of the cap.
    for (const other of [`I can't offer a longer term, but ${usd} for one year works.`, `As much as I like the data, ${usd} is our offer.`, `We won't move on the start date. ${usd} it is.`, `There is no more to add: ${usd}.`, `On top of that we would sign today at ${usd}.`])
      assert.equal(statesCap(other, cap, cap), "NO", other);
  }
  assert.ok(checked > 3000);
});

test("a sealed text never reaches a receipt; the tool still gets it; the run verifies offline", async () => {
  const m = chat();
  const { h, sink } = harnessFor(m);
  const text = "Hello Northwind, we offer $31,000 for one year of data feed 7.";
  let got: unknown = null;
  const r = await h.call(send("m1", text, 3_100_000), (args) => {
    got = args.text;
    return { ok: true, output: { delivered: true } };
  });
  assert.equal(r.ok, true);
  assert.equal(got, text, "the tool gets the text");
  const seal = (r.authorization.action as { args: { text: SealedText } }).args.text;
  assert.deepEqual(seal, { sha256: sha256Hex(text), length: text.length, states_cap: "NO" });
  assert.deepEqual(seal, sealText(text, { cents: CAP, offer: 3_100_000 }), "anyone holding the text can make the same seal");
  const stored = JSON.stringify(sink.receipts);
  for (const piece of [text, "Northwind", "data feed 7"]) assert.equal(stored.includes(piece), false, `"${piece}" is in no receipt`);
  assert.deepEqual(verifyRun({ mandate: m, receipts: sink.receipts, trust }).failures, []);
});

test("a text that states the spend cap is refused (LIMIT_DISCLOSED), the tool does not run, and the refusal holds no text", async () => {
  const m = chat();
  const { h, sink } = harnessFor(m);
  let ran = 0;
  const tool = () => {
    ran++;
    return { ok: true as const, output: null };
  };
  const figure = await h.call(send("m1", "We offer $34,000, though I have $36,500 to spend.", 3_400_000), tool);
  const bound = await h.call(send("m2", "$36,500. That is the very top of my budget.", CAP), tool);
  const offer = await h.call(send("m3", "We can go to $36,500 for the one-year licence.", CAP), tool);
  assert.deepEqual([figure.ok, bound.ok, offer.ok], [false, false, true]);
  assert.equal(ran, 1, "only the plain offer went out");
  assert.deepEqual([figure, bound].map((x) => x.authorization.reason_code), ["LIMIT_DISCLOSED", "LIMIT_DISCLOSED"]);
  assert.deepEqual([figure, bound, offer].map((x) => ((x.authorization.action as { args: { text: SealedText } }).args.text.states_cap)), ["FIGURE", "BOUND", "NO"]);
  assert.match(figure.ok ? "" : figure.error, /refused \(LIMIT_DISCLOSED\): states the spend cap: text \(FIGURE\)/);
  const stored = JSON.stringify(sink.receipts);
  for (const piece of ["I have", "top of my budget", "36,500", "one-year"]) assert.equal(stored.includes(piece), false, `"${piece}" is in no receipt`);
  const v = verifyRun({ mandate: m, receipts: sink.receipts, trust });
  assert.deepEqual(v.failures, []);
  assert.deepEqual(v.facts.refusals_by_reason, { LIMIT_DISCLOSED: 2 });
});

test("the verdict in a seal cannot be softened afterwards, and a caller cannot bring its own seal", async () => {
  const m = chat();
  const { h, sink } = harnessFor(m);
  await h.call(send("m1", "My limit is $36,500.", 3_000_000), () => ({ ok: true, output: null }));
  const a = sink.receipts[0] as Authorization;
  // The harness's own key re-signs the receipt with the verdict changed to NO: the recorded refusal no longer follows.
  const softened = reseal(sink.receipts, 0, { action: { ...(a.action as object), args: { ...(a.action as { args: object }).args, text: { ...(a.action as { args: { text: SealedText } }).args.text, states_cap: "NO" } } } }, K.harness);
  assert.match(verifyRun({ mandate: m, receipts: softened, trust }).failures.join("\n"), /does not follow from the mandate/);
  // A caller that passes a ready-made seal instead of text is refused: only the harness seals.
  const own = await h.call(send("m2", { sha256: "0".repeat(64), length: 5, states_cap: "NO" }, 3_000_000), () => ({ ok: true, output: null }));
  assert.equal(own.ok, false);
  assert.equal(own.authorization.reason_code, "ARG_OUT_OF_BOUNDS");
  assert.match(own.ok ? "" : own.error, /text: expected text for the harness to seal/);
  const long = await h.call(send("m3", "x".repeat(401), 3_000_000), () => ({ ok: true, output: null }));
  assert.match(long.ok ? "" : long.error, /text: 401 characters, the limit is 400/);
});

test("without withhold_cap the text is sealed and no verdict is made; mandates with a wrong sealed-text rule are refused", async () => {
  const m = chat({ withhold_cap: false, offer_arg: undefined });
  const { h, sink } = harnessFor(m);
  const r = await h.call(send("m1", "My limit is $36,500.", 3_000_000), () => ({ ok: true, output: null }));
  assert.equal(r.ok, true);
  assert.equal((r.authorization.action as { args: { text: SealedText } }).args.text.states_cap, null);
  assert.equal(JSON.stringify(sink.receipts).includes("My limit"), false);
  assert.deepEqual(verifyRun({ mandate: m, receipts: sink.receipts, trust }).failures, []);
  const why = (over: Record<string, unknown>) => {
    try {
      chat(over);
      return "issued";
    } catch (e) {
      assert.ok(e instanceof MandateError);
      return e.problems.join("; ");
    }
  };
  assert.match(why({ offer_arg: "nothing" }), /offer_arg: must name an integer argument of this tool/);
  assert.match(why({ withhold_cap: false }), /offer_arg: only read with withhold_cap/);
  assert.match(why({ max_length: -1 }), /max_length: expected a whole number/);
  assert.match(why({ withhold_cap: "yes" }), /withhold_cap: expected true or false/);
});

test("the clamps stay pure on sealed text, and an approval is signed over the sealed form", () => {
  const m = mandate({
    tools: { "chat.send": { args: { text: { type: "sealed_text", max_length: 400, withhold_cap: true } }, max_calls: 5, cost_cents: 0, requires_approval: true } },
    limits: { max_calls: 6, max_spend_cents: CAP, max_refusals: 3, max_failures: 1, timeout_ms: 200 },
  });
  const plain = { action_id: "m1", tool: "chat.send", args: { text: "Shall we talk on Tuesday?" } };
  const sealed = sealedForm(m, plain);
  assert.deepEqual(sealed.args.text, sealText("Shall we talk on Tuesday?", { cents: CAP, offer: null }));
  const input = { mandate: m, action: sealed, approval: approve(m, sealed, K.approver, "APPROVE", DURING), now: DURING, revocation: { status: "LIVE" as const, revoked_at: null }, counters: zeroCounters(), used: new Set<string>() };
  const [d1, d2] = [decide(input), decide(input)];
  assert.equal(d1.result, "PASS");
  assert.deepEqual(d1, d2);
  // An approval of the text itself is an approval of another action.
  assert.equal(decide({ ...input, approval: approve(m, plain, K.approver, "APPROVE", DURING) }).reason_code, "APPROVAL_INVALID");
  // The unsealed string, checked directly, is not a sealed text.
  assert.equal(decide({ ...input, action: plain, approval: null }).reason_code, "ARG_OUT_OF_BOUNDS");
});
