import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import type { Cosigner } from "./agility.ts";

/**
 * Ed25519 keys and signatures, in the form bloom-exchange's certificates use: a party is its raw public key in
 * base64url (43 characters, the JWK `x` value), and a signature covers `domain + "\n" + hash`, in base64url. The
 * domains below are Bloom Harness's own, so a signature over one artifact type can never be replayed as another,
 * nor as an exchange certificate (domain BLOOM-XCH-SIG-v1).
 */
export const DOMAIN = {
  mandate: "BLOOM-HARNESS-MANDATE-v1",
  approval: "BLOOM-HARNESS-APPROVAL-v1",
  revocation: "BLOOM-HARNESS-REVOCATION-v1",
  authorization: "BLOOM-HARNESS-AUTHORIZATION-v1",
  outcome: "BLOOM-HARNESS-OUTCOME-v1",
  /** A signed runtime session: harness-proof.json. Distinct from Boundary's and Gate's proof domains. */
  proof: "BLOOM-HARNESS-PROOF-v1",
  /** A signed log head (runtime/checkpoint.ts), and a third party's countersignature of one. */
  checkpoint: "BLOOM-HARNESS-CHECKPOINT-v1",
  witness: "BLOOM-HARNESS-CHECKPOINT-WITNESS-v1",
} as const;
export type Domain = (typeof DOMAIN)[keyof typeof DOMAIN];

export const signingMessage = (domain: string, hash: string): string => `${domain}\n${hash}`;

const PUBLIC_KEY = /^[A-Za-z0-9_-]{43}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;

/** Only the encoder's own base64url output is accepted, so a key or signature has exactly one spelling. */
const canonicalB64 = (s: string, bytes: number, shape: RegExp): boolean =>
  shape.test(s) && Buffer.from(s, "base64url").length === bytes && Buffer.from(s, "base64url").toString("base64url") === s;
export const isPublicKey = (s: unknown): s is string => typeof s === "string" && canonicalB64(s, 32, PUBLIC_KEY);
export const isSignature = (s: unknown): s is string => typeof s === "string" && canonicalB64(s, 64, SIGNATURE);

export type Signer = {
  readonly publicKey: string;
  /** Signs `domain + "\n" + hash`. */
  sign(domain: Domain, hash: string): string;
  /** An optional second, post-quantum signer (agility.ts): its signature rides beside the Ed25519 one. */
  readonly cosigner?: Cosigner;
};

/** The same Ed25519 signer, plus a post-quantum cosigner whose signature every sealed object will also carry. */
export const withCosigner = (signer: Signer, cosigner: Cosigner): Signer => ({ publicKey: signer.publicKey, sign: (d, h) => signer.sign(d, h), cosigner });

// PKCS#8 DER prefix of an Ed25519 private key; the 32-byte seed follows it.
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

function fromPrivate(key: KeyObject): Signer {
  const { x } = createPublicKey(key).export({ format: "jwk" }) as { x: string };
  return { publicKey: x, sign: (domain, hash) => sign(null, Buffer.from(signingMessage(domain, hash), "utf8"), key).toString("base64url") };
}

export const generateSigner = (): Signer => fromPrivate(generateKeyPairSync("ed25519").privateKey);

/** A signer from a 32-byte seed (64 hex characters): deterministic keys for fixtures and configured services. */
export function signerFromSeed(seedHex: string): Signer {
  if (!/^[0-9a-f]{64}$/i.test(seedHex)) throw new Error("signerFromSeed: the seed must be 64 hex characters");
  return fromPrivate(createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(seedHex, "hex")]), format: "der", type: "pkcs8" }));
}

/** A signer from a PKCS#8 PEM file, as `bloom-harness keygen` and `bloom-boundary keygen` write it. */
export function signerFromPem(pem: string): Signer {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    throw new Error("the key file is not a PEM private key");
  }
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`the key file holds a ${String(key.asymmetricKeyType)} key; an Ed25519 key is needed (bloom-harness keygen makes one)`);
  return fromPrivate(key);
}

/** A new Ed25519 key as PKCS#8 PEM, and its public key. */
export function newKeyPem(): { pem: string; publicKey: string } {
  const { privateKey } = generateKeyPairSync("ed25519");
  return { pem: privateKey.export({ format: "pem", type: "pkcs8" }).toString(), publicKey: fromPrivate(privateKey).publicKey };
}

export function verifySignature(publicKey: unknown, domain: string, hash: string, signature: unknown): boolean {
  if (!isPublicKey(publicKey) || !isSignature(signature)) return false;
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" });
    return verify(null, Buffer.from(signingMessage(domain, hash), "utf8"), key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}
