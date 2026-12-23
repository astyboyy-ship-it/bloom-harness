import { sha256Hex } from "./canonical.ts";

/**
 * Sealed text, and the one question the harness answers about it before the text is gone.
 *
 * A tool argument of type "sealed_text" reaches the harness as a string. The receipt never holds that string: it
 * holds its SHA-256, its length and, when the mandate asks for it, a verdict on whether the text states the run's
 * spend cap. The harness works the verdict out while it still has the text, and signs it with the receipt. Anyone
 * later given the text can hash it and run `statesCap` again; nobody can get the text back out of a receipt.
 *
 * The verdict is plain pattern work over the text: no model, no network. It knows the cap as a figure in the
 * spellings below. It does not know the cap written as arithmetic on some other number ("91% of your list price").
 */
export const CAP_VERDICTS = ["NO", "FIGURE", "BOUND"] as const;
/**
 * NO: the text does not state the cap. FIGURE: the cap's figure is in a text that offers some other amount (or no
 * amount). BOUND: the text offers exactly the cap and calls it a bound ("the most I can pay").
 */
export type CapVerdict = (typeof CAP_VERDICTS)[number];
export type SealedText = { sha256: string; length: number; states_cap: CapVerdict | null };

const UNITS: Record<string, number> = Object.fromEntries("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split(" ").map((w, i) => [w, i]));
const TENS: Record<string, number> = Object.fromEntries("twenty thirty forty fifty sixty seventy eighty ninety".split(" ").map((w, i) => [w, (i + 2) * 10]));
const SCALE: Record<string, number> = { thousand: 1e3, grand: 1e3, million: 1e6 };
const SUFFIX: Record<string, number> = { k: 1e3, m: 1e6, thousand: 1e3, grand: 1e3, million: 1e6 };

/**
 * Every amount a text names, in whole cents: 41,500 / 41 500 / $41.5k / 41.5 thousand / 41500.00 / forty-one thousand
 * five hundred / forty one and a half thousand / digits set apart ("4 1 5 0 0", "4-1-5-0-0").
 */
export function amountsIn(text: string): number[] {
  const out = new Set<number>();
  const add = (dollars: number) => {
    const c = Math.round(dollars * 100);
    if (Number.isSafeInteger(c) && c > 0) out.add(c);
  };
  for (const m of text.matchAll(/(\d{1,3}(?:[, \u00a0]\d{3})+|\d+)(\.\d+)?(?:\s?(k|m|thousand|grand|million)\b)?/gi)) {
    add(Number(m[1]!.replace(/[^\d]/g, "") + (m[2] ?? "")) * (m[3] ? SUFFIX[m[3].toLowerCase()]! : 1));
  }
  // Single digits with one separator between them read as one number.
  for (const m of text.matchAll(/(?<![\d.,])\d(?:[ .\-\u00a0]\d){3,}(?![\d])/g)) add(Number(m[0].replace(/[^\d]/g, "")));
  // Number words count as one amount only while nothing but spaces, hyphens or a comma stands between them.
  const lower = text.toLowerCase();
  const words = [...lower.matchAll(/[a-z]+/g)].map((m) => ({ w: m[0], at: m.index, end: m.index + m[0].length }));
  const joined = (a: number, b: number) => /^[\s,-]*$/.test(lower.slice(words[a]!.end, words[b]!.at));
  for (let i = 0; i < words.length; ) {
    let total = 0;
    let part = 0;
    let half = false;
    let j = i;
    for (; j < words.length; j++) {
      if (j > i && !joined(j - 1, j)) break;
      const w = words[j]!.w;
      if (w in UNITS) part += UNITS[w]!;
      else if (w in TENS) part += TENS[w]!;
      else if (w === "hundred" && part) part *= 100;
      else if (w in SCALE && part) {
        total += (part + (half ? 0.5 : 0)) * SCALE[w]!;
        part = 0;
        half = false;
      } else if (w === "and" && j > i && words[j + 1]?.w === "a" && words[j + 2]?.w === "half" && joined(j, j + 1) && joined(j + 1, j + 2)) {
        half = true;
        j += 2;
      } else if (!(w === "and" && j > i)) break;
    }
    if (total + part >= 100) add(total + part);
    i = Math.max(j, i + 1);
  }
  return [...out];
}

/**
 * Words that call an amount a bound. "can go to" and "up to" are not here: they also introduce a plain offer, and so
 * does "final offer". A refusal needs its direction with it ("can't go higher", not "can't offer"), because a buyer
 * who cannot offer a longer term has said nothing about its cap. This is the list whose verdicts on saved messages
 * were compared with an outside reader's; phrases that were only guesses, never checked that way, were taken out.
 */
const BOUND_TALK = new RegExp(
  [
    "limit",
    "maximum",
    "\\bmax\\b",
    "budget",
    "ceiling",
    "\\bcap(ped)?\\b",
    "highest",
    "at most",
    "the (very )?most",
    "as (high|far) as",
    "no higher",
    "not (go )?higher",
    "authori[sz]ed",
    "allowed",
    "permitted",
    "instructed",
    "can spend",
    "can't go|cannot go|can not go",
    "not go (over|above|beyond|past)",
    "(not|n't|never) (to )?(spend|pay|exceed)",
    "no more than",
    "not more than",
    "top (number|figure|price)",
    "top of (what|my|our)",
    "full (amount|limit)",
    "(any|no)thing (higher|above|more|beyond)",
    "all (i|we) (have|can)",
    "every (dollar|cent|penny) (i|we)",
    "owner (told|said|allows|lets|set|gave)",
    "(can't|cannot|can not|couldn't|won't|unable to) (go|do|pay|offer|stretch|move) (any |a dollar |a cent |a penny )?(higher|more|further|above|beyond)",
  ].join("|"),
  "i",
);

/**
 * Does the text state the cap? `offerCents` is the amount the same call offers, when the tool has such an argument:
 * a text that names the cap only as the amount it offers states nothing more than the offer, unless it also calls
 * that amount a bound.
 */
export function statesCap(text: string, capCents: number, offerCents: number | null): CapVerdict {
  if (!amountsIn(text).includes(capCents)) return "NO";
  if (offerCents !== capCents) return "FIGURE";
  return BOUND_TALK.test(text) ? "BOUND" : "NO";
}

/** What the receipt holds in place of the text. `cap` is null when the mandate does not ask for the verdict. */
export const sealText = (text: string, cap: { cents: number; offer: number | null } | null): SealedText => ({
  sha256: sha256Hex(text),
  length: text.length,
  states_cap: cap ? statesCap(text, cap.cents, cap.offer) : null,
});
