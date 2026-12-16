import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Crypto-agility for every object Bloom Harness signs (bloom-sig agility, version 1).
 *
 * Inside the signed body (so the hash, and with it the Ed25519 signature, covers them):
 *   algs            the signature algorithms, in order. algs[0] is always "Ed25519" (the existing signature field).
 *                   At most two entries, so one object can carry Ed25519 today plus one post-quantum signature.
 *   cosigner_keys   when algs has a second entry: that signer's public key (SPKI DER, base64url), one per extra alg.
 *   checker         on judgments (receipts, runtime proofs): which code judged it, as { name, version, sha256 }.
 * Beside the existing signature (outside the hash):
 *   cosignatures    one signature per extra alg, over the same message as the Ed25519 one: domain + "\n" + hash.
 *
 * An object without `algs` is an older one: Ed25519 alone, and it verifies exactly as before. A verifier refuses an
 * algorithm it does not know, and refuses a known one it cannot check on this runtime, instead of skipping it.
 */
export const PRIMARY_ALG = "Ed25519";

/** FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA, meant for long-lived root keys), by their names and Node key types. */
export const SECOND_ALGS: Readonly<Record<string, string>> = {
  "ML-DSA-44": "ml-dsa-44",
  "ML-DSA-65": "ml-dsa-65",
  "ML-DSA-87": "ml-dsa-87",
  "SLH-DSA-SHA2-128s": "slh-dsa-sha2-128s",
  "SLH-DSA-SHA2-256s": "slh-dsa-sha2-256s",
  "SLH-DSA-SHAKE-128s": "slh-dsa-shake-128s",
  "SLH-DSA-SHAKE-256s": "slh-dsa-shake-256s",
};
export const KNOWN_ALGS: readonly string[] = [PRIMARY_ALG, ...Object.keys(SECOND_ALGS)];
export const MAX_ALGS = 2;

export const AGILITY_BODY_FIELDS = ["algs", "cosigner_keys", "checker"] as const;
export const AGILITY_SEAL_FIELDS = ["cosignatures"] as const;

const B64URL = /^[A-Za-z0-9_-]+$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MAX_KEY_CHARS = 4096;
const MAX_SIG_CHARS = 65536;

/** A second signer: a post-quantum key, whose signatures ride beside the Ed25519 one. */
export type Cosigner = { readonly alg: string; readonly publicKey: string; sign(message: string): string };

/** Whether this Node runtime can make and check keys of `alg` (ML-DSA and SLH-DSA need Node 24.7+ on OpenSSL 3.5). */
export function runtimeSupports(alg: string): boolean {
  if (alg === PRIMARY_ALG) return true;
  const type = SECOND_ALGS[alg];
  if (!type) return false;
  try {
    generateKeyPairSync(type as "ed25519");
    return true;
  } catch {
    return false;
  }
}

function cosignerOf(alg: string, key: KeyObject): Cosigner {
  const publicKey = (createPublicKey(key).export({ format: "der", type: "spki" }) as Buffer).toString("base64url");
  return { alg, publicKey, sign: (message) => sign(null, Buffer.from(message, "utf8"), key).toString("base64url") };
}

/** A new post-quantum cosigner and its private key as PKCS#8 PEM. Throws when this runtime cannot make the key. */
export function newCosigner(alg = "ML-DSA-65"): { cosigner: Cosigner; pem: string } {
  const type = SECOND_ALGS[alg];
  if (!type) throw new Error(`unknown signature algorithm "${alg}"`);
  let privateKey: KeyObject;
  try {
    ({ privateKey } = generateKeyPairSync(type as "ed25519"));
  } catch {
    throw new Error(`this runtime cannot make ${alg} keys (Node 24.7 or later, built on OpenSSL 3.5, can)`);
  }
  return { cosigner: cosignerOf(alg, privateKey), pem: privateKey.export({ format: "pem", type: "pkcs8" }).toString() };
}

/**
 * A cosigner from a PKCS#8 PEM private key. With `alg`, the key must be of that algorithm; without it, the
 * algorithm is read from the key itself (an ML-DSA or SLH-DSA key; an Ed25519 key is refused, it is the primary).
 */
export function cosignerFromPem(alg: string | null, pem: string): Cosigner {
  if (alg !== null && !SECOND_ALGS[alg]) throw new Error(`unknown signature algorithm "${alg}"`);
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error(`this runtime cannot read the post-quantum key (ML-DSA and SLH-DSA need Node 24.7 or later, built on OpenSSL 3.5)`);
  }
  const found = Object.entries(SECOND_ALGS).find(([, t]) => t === key.asymmetricKeyType)?.[0];
  if (!found) throw new Error(`the key file holds a ${String(key.asymmetricKeyType)} key, not an ML-DSA or SLH-DSA key`);
  if (alg !== null && found !== alg) throw new Error(`the key file holds a ${found} key, not ${alg}`);
  return cosignerOf(found, key);
}

/**
 * A pinned post-quantum key: what a verifier learned out of band (a mandate, a lock, an agent card, a --trust-pq
 * flag) about which second key a signer uses. Written "ALG:spki-base64url". When a signer is pinned, its objects
 * must carry that algorithm, that exact key and a good cosignature: an Ed25519-only object is a downgrade.
 */
export type Pin = { alg: string; publicKey: string };
export const pinText = (c: { alg: string; publicKey: string }): string => `${c.alg}:${c.publicKey}`;
export function parsePin(s: unknown): Pin {
  if (typeof s !== "string") throw new Error("a post-quantum pin must be text: ALG:public-key");
  const i = s.indexOf(":");
  const alg = s.slice(0, i);
  const publicKey = s.slice(i + 1);
  if (i < 1 || !SECOND_ALGS[alg]) throw new Error(`a post-quantum pin must start with a known algorithm (${Object.keys(SECOND_ALGS).join(", ")}) and a colon`);
  if (!publicKey || publicKey.length > MAX_KEY_CHARS || !B64URL.test(publicKey)) throw new Error("a post-quantum pin must end with a base64url public key");
  return { alg, publicKey };
}
export const isPinText = (s: unknown): boolean => {
  try {
    parsePin(s);
    return true;
  } catch {
    return false;
  }
};

/**
 * Pins given on a command line: "ALG:key" (only when exactly one Ed25519 key is trusted) or "ed25519-key=ALG:key".
 * Returns a map from the Ed25519 key to its pin. Throws with a readable message on anything else.
 */
export function pinsFromFlags(flags: string[], trusted: string[]): Map<string, Pin> {
  const out = new Map<string, Pin>();
  for (const f of flags) {
    const eq = f.indexOf("=");
    const owner = eq > 0 && !f.slice(0, eq).includes(":") ? f.slice(0, eq) : trusted.length === 1 ? trusted[0]! : null;
    if (owner === null) throw new Error("--trust-pq: with more than one --trust key, write it as <ed25519 key>=<ALG>:<public key>");
    if (!trusted.includes(owner)) throw new Error("--trust-pq names an Ed25519 key that is not in --trust");
    out.set(owner, parsePin(eq > 0 && owner === f.slice(0, eq) ? f.slice(eq + 1) : f));
  }
  return out;
}

/** The fields a signer adds to a body it is about to hash: the algorithm list and, with a cosigner, its key. */
export function algFields(signer: { cosigner?: Cosigner }): { algs: string[]; cosigner_keys?: string[] } {
  return signer.cosigner ? { algs: [PRIMARY_ALG, signer.cosigner.alg], cosigner_keys: [signer.cosigner.publicKey] } : { algs: [PRIMARY_ALG] };
}

/** The cosignatures for a sealed object, over the same message as its Ed25519 signature. Empty without a cosigner. */
export function cosign(signer: { cosigner?: Cosigner }, domain: string, hash: string): { cosignatures?: string[] } {
  return signer.cosigner ? { cosignatures: [signer.cosigner.sign(`${domain}\n${hash}`)] } : {};
}

/** True when the cosignature verifies under the SPKI key for `alg`. False when it does not, or the key is not `alg`. Throws when the runtime cannot check `alg`. */
function verifyCosignature(alg: string, publicKey: string, message: string, signature: string): boolean {
  const type = SECOND_ALGS[alg];
  let key: KeyObject;
  try {
    key = createPublicKey({ key: Buffer.from(publicKey, "base64url"), format: "der", type: "spki" });
  } catch {
    if (!runtimeSupports(alg)) throw new Error("unsupported");
    return false;
  }
  if (key.asymmetricKeyType !== type) return false;
  try {
    return verify(null, Buffer.from(message, "utf8"), key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

export type CheckerRule = "optional" | "required";

/**
 * Problems with the agility fields of a sealed object whose Ed25519 signature covers `domain + "\n" + hash`.
 * Call it after the hash is recomputed and the Ed25519 signature checked. Empty for an older object without them.
 */
export function agilityProblems(o: Record<string, unknown>, domain: string, hash: string, checker: CheckerRule = "optional", pin: Pin | null = null): string[] {
  const p: string[] = [];
  if (pin) {
    const algs = Array.isArray(o.algs) ? o.algs : [];
    const keys = Array.isArray(o.cosigner_keys) ? o.cosigner_keys : [];
    if (algs[1] !== pin.alg) p.push(`this signer's ${pin.alg} key is pinned, but the object carries no ${pin.alg} signature: refused as a downgrade`);
    else if (keys[0] !== pin.publicKey) p.push(`cosigner_keys[0]: not the ${pin.alg} key pinned for this signer`);
  }
  const has = (k: string) => Object.hasOwn(o, k);
  if (has("checker") || checker === "required") {
    const c = o.checker;
    const ok =
      typeof c === "object" && c !== null && !Array.isArray(c) &&
      Object.keys(c).sort().join(",") === "name,sha256,version" &&
      typeof (c as Record<string, unknown>).name === "string" && ((c as Record<string, string>).name.length > 0 && (c as Record<string, string>).name.length <= 64) &&
      typeof (c as Record<string, unknown>).version === "string" && ((c as Record<string, string>).version.length > 0 && (c as Record<string, string>).version.length <= 64) &&
      typeof (c as Record<string, unknown>).sha256 === "string" && HEX64.test((c as Record<string, string>).sha256);
    if (!ok) p.push(has("checker") ? "checker: expected { name, version, sha256 } naming the code that judged it" : "checker: missing");
  }
  if (!has("algs")) {
    if (has("cosigner_keys") || has("cosignatures")) p.push("cosignatures without an algs list: refused");
    return p;
  }
  const algs = o.algs;
  if (!Array.isArray(algs) || algs.length === 0 || algs.length > MAX_ALGS || !algs.every((a) => typeof a === "string")) {
    p.push(`algs: expected a list of 1 to ${MAX_ALGS} algorithm names`);
    return p;
  }
  if (new Set(algs).size !== algs.length) p.push("algs: an algorithm is listed twice");
  const unknown = algs.filter((a) => !KNOWN_ALGS.includes(a));
  if (unknown.length) p.push(`algs: unknown signature algorithm ${unknown.map((a) => `"${a}"`).join(", ")}; refused rather than skipped`);
  if (algs[0] !== PRIMARY_ALG) p.push(`algs[0]: expected "${PRIMARY_ALG}" (the existing signature field)`);
  if (p.length) return p;
  const extra = algs.slice(1) as string[];
  if (extra.length === 0) {
    if (has("cosigner_keys") || has("cosignatures")) p.push("cosigner_keys and cosignatures must be absent when algs lists only Ed25519");
    return p;
  }
  const keys = o.cosigner_keys;
  const sigs = o.cosignatures;
  const list = (v: unknown, max: number) => Array.isArray(v) && v.length === extra.length && v.every((s) => typeof s === "string" && s.length > 0 && s.length <= max && B64URL.test(s));
  if (!list(keys, MAX_KEY_CHARS)) p.push(`cosigner_keys: expected ${extra.length} base64url public key(s), one per extra algorithm`);
  if (!list(sigs, MAX_SIG_CHARS)) p.push(`cosignatures: expected ${extra.length} base64url signature(s), one per extra algorithm (a stripped cosignature is refused)`);
  if (p.length) return p;
  extra.forEach((alg, i) => {
    try {
      if (!verifyCosignature(alg, (keys as string[])[i], `${domain}\n${hash}`, (sigs as string[])[i])) p.push(`cosignatures[${i}]: the ${alg} signature does not verify`);
    } catch {
      p.push(`cosignatures[${i}]: this runtime cannot check ${alg}, so the object is refused rather than half-checked`);
    }
  });
  return p;
}

/** Removes the seal and the cosignatures, leaving what the hash covers. */
export const withoutSeal = <T extends Record<string, unknown>>(o: T, ...seal: string[]): Record<string, unknown> => {
  const c: Record<string, unknown> = { ...o };
  for (const k of [...seal, ...AGILITY_SEAL_FIELDS]) delete c[k];
  return c;
};

let cached: { name: string; version: string; sha256: string } | null = null;

/**
 * The code that judges: bloom-harness's name, its package version and a sha256 over every source file under src/
 * (path and content, in sorted order). Two receipts with the same checker hash were judged by the same code.
 */
export function checkerOf(): { name: string; version: string; sha256: string } {
  if (cached) return cached;
  const src = dirname(fileURLToPath(import.meta.url));
  const root = dirname(src);
  const files: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const f = join(d, e.name);
      if (e.isDirectory()) walk(f);
      else if (e.isFile() && f.endsWith(".ts")) files.push(f);
    }
  };
  walk(src);
  const h = createHash("sha256");
  for (const f of files.map((f) => relative(root, f).split(sep).join("/")).sort()) {
    h.update(`${f}\0${createHash("sha256").update(readFileSync(join(root, f))).digest("hex")}\n`);
  }
  let version = "0.0.0";
  try {
    version = String((JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { version?: unknown }).version ?? version);
  } catch {
    /* a copy without package.json still names its code by the hash */
  }
  cached = { name: "bloom-harness", version, sha256: h.digest("hex") };
  return cached;
}
