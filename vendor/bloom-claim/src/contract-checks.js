// bloom-claim/1 checker for renewal facts read from contracts (Bloom Ledger): the seven named checks of the
// verify-first architecture, with no model inside.
//
//   source_known       every evidence file is one the verifier was given, by SHA-256
//   quote_on_page      each quote matches the page text at its span, after whitespace and hyphen clean-up
//   value_from_quote   a typed parser turns the quotes into the value ("sixty (60) days" -> { n: 60, unit: "days" })
//   derivation_replays date math (start + term, optionally minus one day) is recomputed from its inputs
//   clause_type        the quoted sentence sits in a term or renewal clause, not arbitration, confidentiality,
//                      warranty, payment or dispute language (the check that stops "the arbitration period shall be
//                      automatically extended")
//   cross_field        notice is shorter than the renewal term; the end date is after the start date (only
//                      against sibling claims named by hash in inputs.cross_refs)
//   agreement          with two or more readers: at least two model families agree, and none proposes another value
// For "not stated" (value null), the checks are instead:
//   source_known, text_readable (every page has real text), absence_search (no language for this field anywhere),
//   agreement (at least two readers from two families all say not stated)
//
// A claim is held when a check fails, never because a reader felt unsure, and the hold names the check.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { canonicalize, sealProblems, sha256Hex } from "./bloom-claim.js";

export const NAME = "bloom.contract.renewal";
export const VERSION = "1.0.0";
export const SHA256 = sha256Hex(readFileSync(fileURLToPath(import.meta.url)));
export const PREDICATES = Object.freeze(["contract.expiration_date", "contract.renewal_term", "contract.notice_period", "contract.auto_renew", "contract.effective_date"]);

// ---------------------------------------------------------------------------------------------------------------
// Text clean-up
// ---------------------------------------------------------------------------------------------------------------

/** Joins words split across a line break by a hyphen, unifies quotes and dashes, and collapses whitespace. */
export function normalizeText(s) {
  return String(s)
    .replace(/­/g, "")
    .replace(/(\w)-\s*\n\s*(\w)/g, "$1$2")
    .replace(/[‘’′]/g, "'")
    .replace(/[“”″]/g, '"')
    .replace(/[‐-―]/g, "-")
    .replace(/\s+/g, " ")
    .trim();
}

// ---------------------------------------------------------------------------------------------------------------
// Typed parsers
// ---------------------------------------------------------------------------------------------------------------

const ONES = { zero: 0, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12, thirteen: 13, fourteen: 14, fifteen: 15, sixteen: 16, seventeen: 17, eighteen: 18, nineteen: 19 };
const TENS = { twenty: 20, thirty: 30, forty: 40, fifty: 50, sixty: 60, seventy: 70, eighty: 80, ninety: 90 };
const NUMWORD = `(?:${[...Object.keys(TENS), ...Object.keys(ONES), "hundred", "a", "an"].join("|")})`;
const NUMPHRASE = `(?:${NUMWORD}(?:[\\s-]+(?:and[\\s-]+)?${NUMWORD})*)`;

/** "one hundred and twenty" -> 120; "sixty" -> 60; "a" -> 1. Returns null when it is not a number phrase. */
export function wordsToNumber(phrase) {
  const words = phrase.toLowerCase().split(/[\s-]+/).filter((w) => w && w !== "and");
  // "a one (1) year": a leading article before a number word is an article, not the number one.
  if (words.length > 1 && (words[0] === "a" || words[0] === "an") && words[1] !== "hundred") words.shift();
  if (!words.length) return null;
  let total = 0;
  let current = 0;
  for (const w of words) {
    if (w === "a" || w === "an") current += 1;
    else if (w in ONES) current += ONES[w];
    else if (w in TENS) current += TENS[w];
    else if (w === "hundred") current = (current || 1) * 100;
    else return null;
  }
  return total + current;
}

const UNIT = "(business\\s+days?|calendar\\s+days?|days?|weeks?|months?|years?)";
const DURATION_RE = new RegExp(
  `\\b(?:(${NUMPHRASE})\\s*\\(\\s*(\\d{1,4})\\s*\\)|(\\d{1,4})|(${NUMPHRASE}))[\\s-]*(?:\\(\\s*\\d{1,4}\\s*\\)[\\s-]*)?${UNIT}\\b`,
  "gi",
);

const unitOf = (u) => {
  const s = u.toLowerCase().replace(/\s+/g, " ");
  if (s.startsWith("business")) return "business_days";
  if (s.includes("day")) return "days";
  if (s.startsWith("week")) return "weeks";
  if (s.startsWith("month")) return "months";
  return "years";
};

/** Every duration in a text, with where it sits: [{ n, unit, index, end, text }]. */
export function parseDurations(text) {
  const out = [];
  const s = normalizeText(text);
  for (const m of s.matchAll(DURATION_RE)) {
    let n;
    if (m[2] !== undefined) {
      n = Number(m[2]);
      const w = wordsToNumber(m[1]);
      if (w !== null && w !== n) continue; // "sixty (90) days" is contradictory: not a value
    } else if (m[3] !== undefined) n = Number(m[3]);
    else n = wordsToNumber(m[4]);
    if (n === null || !Number.isFinite(n) || n <= 0) continue;
    out.push({ n, unit: unitOf(m[5]), index: m.index, end: m.index + m[0].length, text: m[0] });
  }
  return out;
}

/** Whether two durations mean the same length: years and months compare in months, days and weeks in days. */
export function durationEquals(a, b) {
  if (!a || !b) return false;
  const months = (d) => (d.unit === "years" ? d.n * 12 : d.unit === "months" ? d.n : null);
  const days = (d) => (d.unit === "weeks" ? d.n * 7 : d.unit === "days" ? d.n : null);
  if (a.unit === "business_days" || b.unit === "business_days") return a.unit === b.unit && a.n === b.n;
  if (months(a) !== null && months(b) !== null) return months(a) === months(b);
  if (days(a) !== null && days(b) !== null) return days(a) === days(b);
  return false;
}

/** Approximate length in days, only for ordering two durations (cross-field checks). */
export const approxDays = (d) => (d ? { days: 1, business_days: 1.4, weeks: 7, months: 30.44, years: 365.25 }[d.unit] * d.n : null);

const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
const MON = "(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\\.?";
const monthIndex = (m) => MONTHS.findIndex((full) => full.startsWith(m.toLowerCase().replace(/\.$/, "").slice(0, 3))) + 1;
const pad = (n) => String(n).padStart(2, "0");

export function isoDate(y, m, d) {
  if (!(y >= 1900 && y <= 2200 && m >= 1 && m <= 12 && d >= 1 && d <= 31)) return null;
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return null;
  return `${y}-${pad(m)}-${pad(d)}`;
}

/** Every calendar date in a text, as YYYY-MM-DD, with where it sits. Numeric dates are read month first (US). */
export function parseDates(text) {
  const s = normalizeText(text);
  const out = [];
  const push = (iso, m) => iso && out.push({ iso, index: m.index, end: m.index + m[0].length, text: m[0] });
  for (const m of s.matchAll(new RegExp(`\\b${MON}\\s+(\\d{1,2})(?:st|nd|rd|th)?,?\\s+(\\d{4})\\b`, "gi"))) push(isoDate(+m[3], monthIndex(m[1]), +m[2]), m);
  for (const m of s.matchAll(new RegExp(`\\b(\\d{1,2})(?:st|nd|rd|th)?\\s+(?:day\\s+of\\s+)?${MON},?\\s+(\\d{4})\\b`, "gi"))) push(isoDate(+m[3], monthIndex(m[2]), +m[1]), m);
  for (const m of s.matchAll(/\b(\d{4})-(\d{2})-(\d{2})\b/g)) push(isoDate(+m[1], +m[2], +m[3]), m);
  for (const m of s.matchAll(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/g)) push(isoDate(+m[3], +m[1], +m[2]), m);
  return out.sort((a, b) => a.index - b.index);
}

/** start + term (calendar arithmetic; a day that does not exist in the target month clamps to its last day). */
export function addTerm(startIso, term, { minusOneDay = false } = {}) {
  const [y, m, d] = startIso.split("-").map(Number);
  let dt;
  if (term.unit === "years" || term.unit === "months") {
    const months = term.unit === "years" ? term.n * 12 : term.n;
    const ty = y + Math.floor((m - 1 + months) / 12);
    const tm = ((m - 1 + months) % 12) + 1;
    const last = new Date(Date.UTC(ty, tm, 0)).getUTCDate();
    dt = new Date(Date.UTC(ty, tm - 1, Math.min(d, last)));
  } else if (term.unit === "days" || term.unit === "weeks") {
    dt = new Date(Date.UTC(y, m - 1, d + term.n * (term.unit === "weeks" ? 7 : 1)));
  } else return null;
  if (minusOneDay) dt = new Date(dt.getTime() - 86400000);
  return dt.toISOString().slice(0, 10);
}

const AUTO_RENEW_YES = /\b(automatic(?:ally)?\s+(?:be\s+)?(?:renew|extend)\w*|renew\w*\s+automatically|auto[- ]?renew\w*|evergreen|(?:shall|will)\s+(?:thereafter\s+)?(?:be\s+)?(?:renewed|extended)\s+(?:for|on)\s+(?:successive|additional|consecutive))/i;
const AUTO_RENEW_NO = /\b((?:shall|will)\s+not\s+(?:be\s+)?(?:automatically\s+)?(?:renew|extend)\w*|no\s+automatic\s+renewal|not\s+(?:be\s+)?automatically\s+renew\w*|(?:may|shall)\s+(?:only\s+)?be\s+renewed\s+(?:only\s+)?(?:by|upon)\s+(?:the\s+)?mutual\s+(?:written\s+)?agreement)/i;

// Words a duration must sit near (within the same clause) to be read as that field.
const ROLE = {
  "contract.notice_period": /notice/i,
  "contract.renewal_term": /renew|successive|additional|extend|extension|consecutive/i,
  "contract.expiration_date": /term|expire|expiration|period|until|effect/i,
};

function roleDurations(predicate, quote) {
  const s = normalizeText(quote);
  const all = parseDurations(s);
  if (all.length <= 1 || !ROLE[predicate]) return all;
  const near = all.filter((d) => {
    const before = s.slice(Math.max(0, d.index - 80), d.index);
    const after = s.slice(d.end, d.end + 60);
    if (predicate === "contract.notice_period") return /notice/i.test(after.slice(0, 40)) || /notice\s*(?:of|at least|not less than|no less than|in writing)?[^.]{0,30}$/i.test(before);
    if (predicate === "contract.renewal_term") return /(renew\w*|successive|additional|consecutive|extend\w*|extension)[^.]{0,40}$/i.test(before) || /^\s*(renewal|extension|successive)/i.test(after);
    return ROLE[predicate].test(before + after);
  });
  return near.length ? near : all;
}

/** What a set of quotes states for a field: { durations, dates, auto } as the parsers read them. */
export function readValue(predicate, quotes) {
  const durations = quotes.flatMap((q) => roleDurations(predicate, q));
  const dates = quotes.flatMap((q) => parseDates(q).map((d) => d.iso));
  const text = quotes.map(normalizeText).join(" ");
  const auto = AUTO_RENEW_NO.test(text) ? false : AUTO_RENEW_YES.test(text) ? true : null;
  return { durations, dates, auto };
}

// ---------------------------------------------------------------------------------------------------------------
// Clause type: which kind of clause holds the quote
// ---------------------------------------------------------------------------------------------------------------

export const WRONG_CLAUSE = /\b(arbitrat\w*|arbitral|mediat\w*|dispute\s+resolution|confidential\w*|non-?disclosure|indemnif\w*|warrant(?:y|ies)|invoice\w*|late\s+(?:payment|fee|charge)|interest\s+(?:at|of)\s+\d|governing\s+law|statute\s+of\s+limitations|force\s+majeure|cure\s+period|limitation\s+of\s+liability|insurance)\b/i;
const RIGHT_CLAUSE = {
  "contract.expiration_date": /\b(term|expir\w*|terminat\w*|in\s+(?:full\s+)?(?:force\s+and\s+)?effect|until|commenc\w*)\b/i,
  "contract.effective_date": /\b(effective|commenc\w*|dated|entered\s+into|as\s+of)\b/i,
  "contract.renewal_term": /\b(renew\w*|extend\w*|extension|successive|consecutive)\b/i,
  "contract.notice_period": /\bnotice\b/i,
  "contract.auto_renew": /\b(renew\w*|extend\w*|extension|evergreen)\b/i,
};
const NOTICE_SCOPE = /\b(renew\w*|non-?renewal|expir\w*|term\b|extend\w*|extension)\b/i;

/** The sentence around [start, end) of a page, cut at sentence ends or blank lines. */
export function sentenceAround(page, start, end) {
  const before = page.slice(0, start);
  const cut = Math.max(before.search(/[.;]\s+[^.;]*$/) + 1, before.lastIndexOf("\n\n") + 1, 0);
  const rest = page.slice(end);
  const stop = rest.search(/[.;](\s|$)|\n\n/);
  return page.slice(cut, stop === -1 ? page.length : end + stop + 1);
}

export function clauseKind(predicate, sentence) {
  const s = normalizeText(sentence);
  if (WRONG_CLAUSE.test(s)) return { ok: false, why: `the sentence is ${s.match(WRONG_CLAUSE)[0].toLowerCase()} language, not a term or renewal clause` };
  const right = RIGHT_CLAUSE[predicate];
  if (right && !right.test(s)) return { ok: false, why: "the sentence has no term or renewal language" };
  if (predicate === "contract.notice_period" && !NOTICE_SCOPE.test(s)) return { ok: false, why: "the notice is not about renewal or the end of the term" };
  return { ok: true };
}

// ---------------------------------------------------------------------------------------------------------------
// Absence: is there any language for this field anywhere in the document
// ---------------------------------------------------------------------------------------------------------------

export const ABSENCE_PATTERNS = Object.freeze({
  "contract.auto_renew": /\b(renew\w*|evergreen|extend\w*\s+(?:automatically|for\s+(?:successive|additional|consecutive)))\b/i,
  "contract.renewal_term": /\b(renew\w*|successive\s+(?:term|period)s?|additional\s+(?:term|period)s?|extension\s+(?:term|period))\b/i,
  "contract.notice_period": /\b(non-?renew\w*|notice\s+of\s+(?:its\s+)?(?:intent(?:ion)?\s+)?(?:not\s+to\s+renew|termination)|(?:renew\w*|expir\w*)[^.]{0,160}\bnotice\b|\bnotice\b[^.]{0,160}(?:renew\w*|expir\w*))\b/i,
  "contract.expiration_date": /\b(term\s+of\s+this|initial\s+term|expir\w*|shall\s+(?:continue|remain)\s+in\s+(?:full\s+)?(?:force|effect)|until\s+(?:terminated|the)|for\s+a\s+(?:period|term)\s+of)\b/i,
  "contract.effective_date": /\b(effective\s+date|dated\s+as\s+of|entered\s+into\s+(?:as\s+of|on))\b/i,
});

/** Every page has real text: at least 40 letters and at least half of its visible characters letters or digits. */
export function pageReadable(page) {
  const visible = String(page).replace(/\s+/g, "");
  if (visible.length < 40) return false;
  const good = (visible.match(/[A-Za-z0-9]/g) || []).length;
  return good / visible.length >= 0.5 && (visible.match(/[A-Za-z]/g) || []).length >= 40;
}

// ---------------------------------------------------------------------------------------------------------------
// The checker
// ---------------------------------------------------------------------------------------------------------------

const sameValue = (predicate, a, b) => {
  if (a === null || b === null) return a === b;
  if (predicate === "contract.notice_period" || predicate === "contract.renewal_term") return durationEquals(a, b);
  return canonicalize(a) === canonicalize(b);
};

function runChecks(claim, context) {
  const { predicate, value, evidence, inputs, readers } = claim;
  const sources = context.sources ?? {};
  const checks = [];
  const reasons = {};
  const add = (id, ok, why) => {
    checks.push({ id, ok: !!ok });
    if (!ok && why) reasons[id] = why;
    return !!ok;
  };
  const doc = sources[claim.subject.sha256];
  const known = !!doc && Array.isArray(doc.pages) && evidence.every((e) => e.sha256 === claim.subject.sha256 || !!sources[e.sha256]);
  if (!add("source_known", known, "the verifier was not given this file")) return { checks, reasons };

  const multi = Array.isArray(readers) && readers.length >= 2;
  const families = (pred) => new Set((readers ?? []).filter(pred).map((r) => r.family));

  if (value === null) {
    // Absence proof.
    add("text_readable", doc.pages.length > 0 && doc.pages.every(pageReadable), "a page has no readable text, so the field may be on it");
    const pattern = ABSENCE_PATTERNS[predicate];
    const hit = doc.pages.map((p) => normalizeText(p)).find((p) => pattern.test(p));
    add("absence_search", !hit, hit ? `found "${hit.match(pattern)[0]}"` : undefined);
    const allNull = multi && readers.every((r) => r.value === null);
    add("agreement", allNull && families((r) => r.value === null).size >= 2, "not stated needs two readers from two model families who both found nothing");
    return { checks, reasons, tier: "reconciled" };
  }

  const pageText = (e) => {
    const src = sources[e.sha256] ?? doc;
    return e.page ? src.pages[e.page - 1] : src.pages.join("\n\n");
  };
  const quoted = evidence.filter((e) => typeof e.quote === "string");
  const onPage =
    quoted.length > 0 &&
    quoted.every((e) => {
      const t = pageText(e);
      return typeof t === "string" && Array.isArray(e.span) && e.span[1] <= t.length && normalizeText(t.slice(e.span[0], e.span[1])) === normalizeText(e.quote);
    });
  add("quote_on_page", onPage, "a quote is not on the page at its stated place");

  const quotes = quoted.map((e) => e.quote);
  const read = readValue(predicate, quotes);
  const derivation = inputs?.derivation;
  let fromQuote = false;
  if (predicate === "contract.notice_period" || predicate === "contract.renewal_term") fromQuote = read.durations.some((d) => durationEquals(d, value));
  else if (predicate === "contract.auto_renew") fromQuote = typeof value === "boolean" && read.auto === value;
  else if (predicate === "contract.expiration_date" || predicate === "contract.effective_date") {
    if (derivation) fromQuote = read.dates.includes(derivation.start) && parseDurations(quotes.join(" ")).some((d) => durationEquals(d, derivation.term));
    else fromQuote = read.dates.includes(value);
  }
  add("value_from_quote", fromQuote, "the parsers do not read this value from the quotes");

  let replays = true;
  if (derivation) {
    replays =
      derivation.rule === "start_plus_term" &&
      typeof derivation.start === "string" &&
      derivation.term &&
      addTerm(derivation.start, derivation.term, { minusOneDay: derivation.minus_one_day === true }) === value;
  }
  add("derivation_replays", replays, "recomputing the date from its inputs gives another date");

  const kinds = quoted.map((e) => {
    const t = pageText(e);
    return Array.isArray(e.span) && typeof t === "string" ? clauseKind(predicate, sentenceAround(t, e.span[0], e.span[1])) : { ok: false, why: "no span" };
  });
  const badKind = kinds.find((k) => !k.ok);
  add("clause_type", kinds.length > 0 && !badKind, badKind?.why);

  // Cross-field checks use only the sibling claims this claim names in inputs.cross_refs (by hash), so the verdict
  // depends on the claim and its sources alone, never on whatever else a verifier happens to hold.
  const refs = Array.isArray(inputs?.cross_refs) ? inputs.cross_refs : [];
  const given = refs.map((h) => (context.siblings ?? []).find((c) => c?.hash === h && sealProblems(c).length === 0)).filter(Boolean);
  const sib = (p) => given.find((c) => c.subject?.sha256 === claim.subject.sha256 && c.predicate === p && c.value !== null);
  let cross = given.length === refs.length;
  let crossWhy = cross ? undefined : "a sibling claim this claim cites was not given to the verifier";
  if (predicate === "contract.notice_period") {
    const term = sib("contract.renewal_term");
    if (term && approxDays(value) >= approxDays(term.value)) [cross, crossWhy] = [false, "the notice period is not shorter than the renewal term"];
  }
  if (predicate === "contract.renewal_term") {
    const notice = sib("contract.notice_period");
    if (notice && approxDays(notice.value) >= approxDays(value)) [cross, crossWhy] = [false, "the renewal term is not longer than the notice period"];
  }
  if (predicate === "contract.expiration_date") {
    const start = sib("contract.effective_date");
    if (start && !(value > start.value)) [cross, crossWhy] = [false, "the end date is not after the start date"];
  }
  add("cross_field", cross, crossWhy);

  let tier = "consistent";
  if (multi) {
    const agreeing = families((r) => r.value !== null && sameValue(predicate, r.value, value));
    const dissent = readers.some((r) => r.value !== null && !sameValue(predicate, r.value, value));
    add("agreement", agreeing.size >= 2 && !dissent, dissent ? "a reader proposed a different value" : "fewer than two model families agree");
    tier = "reconciled";
  }
  return { checks, reasons, tier };
}

/** The registry entry for bloom-claim's verifier. */
export const contractChecker = Object.freeze({
  name: NAME,
  version: VERSION,
  sha256: SHA256,
  predicates: PREDICATES,
  run: (claim, context) => {
    const r = runChecks(claim, context);
    return { checks: r.checks, tier: r.tier ?? "consistent" };
  },
});

/** Why each check failed, in plain words, for the hold screen. */
export function explain(claim, context) {
  return runChecks(claim, context).reasons;
}

// ---------------------------------------------------------------------------------------------------------------
// From reader outputs to one candidate claim
// ---------------------------------------------------------------------------------------------------------------

/**
 * Groups reader outputs by normalized value and builds one candidate: the value most readers support (ties go to
 * the value more model families support, then to "stated" over "not stated", then to the earliest reader). Each
 * reader is { id, family, value, quote?, page?, span? }. The candidate still has to pass the checker.
 */
export function candidateFrom({ subject, predicate, readers, inputs }) {
  if (!PREDICATES.includes(predicate)) throw new Error(`no checker for ${predicate}`);
  const groups = [];
  readers.forEach((r, order) => {
    const g = groups.find((x) => sameValue(predicate, x.value, r.value));
    if (g) g.readers.push(r);
    else groups.push({ value: r.value, readers: [r], order });
  });
  groups.sort(
    (a, b) =>
      b.readers.length - a.readers.length ||
      new Set(b.readers.map((r) => r.family)).size - new Set(a.readers.map((r) => r.family)).size ||
      (a.value === null) - (b.value === null) ||
      a.order - b.order,
  );
  const top = groups[0];
  const evidence = top.readers
    .filter((r) => typeof r.quote === "string" && Array.isArray(r.span))
    .map((r) => ({ sha256: subject.sha256, quote: r.quote, span: r.span, ...(r.page ? { page: r.page } : {}) }))
    .filter((e, i, all) => all.findIndex((x) => x.quote === e.quote && x.span[0] === e.span[0]) === i);
  return {
    subject,
    predicate,
    value: top.value,
    evidence,
    ...(inputs ? { inputs } : {}),
    readers: readers.map((r) => ({ id: r.id, family: r.family, value: r.value })),
  };
}

/** Finds a quote on a page and returns its span, so a reader that only returns text can still be checked. */
export function locate(page, quote) {
  const exact = page.indexOf(quote);
  if (exact >= 0) return [exact, exact + quote.length];
  // Whitespace-tolerant search: build a regex from the quote's words.
  const words = normalizeText(quote).split(" ").map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const m = new RegExp(words.join("[\\s-]*\\s*"), "").exec(page);
  return m ? [m.index, m.index + m[0].length] : null;
}
