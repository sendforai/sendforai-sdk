import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { canonicalString, formatSignatureHeader, dnsRecordFor, parseToken, MAX_TOKEN_LIFETIME_SECONDS, SANDBOX_SUFFIX, TOKEN_PREFIX, type DnsKeyRecord, type TokenPayload } from "./protocol.js";

/** DER prefix for an Ed25519 SubjectPublicKeyInfo. Raw 32-byte key follows. */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface Keypair {
  /** PKCS#8 PEM. Keep this secret. */
  privateKeyPem: string;
  /** Raw 32-byte Ed25519 public key, base64. This is what goes in DNS. */
  publicKeyBase64: string;
}

export function generateKeypair(): Keypair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyBase64: rawPublicKeyBase64(publicKey),
  };
}

export function rawPublicKeyBase64(publicKey: KeyObject): string {
  const der = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  return der.subarray(der.length - 32).toString("base64");
}

export function publicKeyFromRawBase64(publicKeyBase64: string): KeyObject {
  const raw = Buffer.from(publicKeyBase64, "base64");
  if (raw.length !== 32) throw new Error("Ed25519 public key must be 32 bytes");
  return createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
}

export function privateKeyFromPem(pem: string): KeyObject {
  return createPrivateKey(pem);
}

export function publicKeyForPrivate(privateKeyPem: string): string {
  return rawPublicKeyBase64(createPublicKey(createPrivateKey(privateKeyPem)));
}

export function sha256Hex(body: string | Uint8Array): string {
  return createHash("sha256").update(body).digest("hex");
}

export interface SignedHeaders {
  "sendforai-domain": string;
  "sendforai-timestamp": string;
  "sendforai-signature": string;
}

export function signRequest(input: {
  domain: string;
  privateKeyPem: string;
  method: string;
  path: string;
  body?: string;
  timestamp?: number;
}): SignedHeaders {
  const timestamp = input.timestamp ?? Math.floor(Date.now() / 1000);
  const data = canonicalString({
    method: input.method,
    path: input.path,
    timestamp,
    domain: input.domain,
    bodySha256Hex: sha256Hex(input.body ?? ""),
  });
  const sig = sign(null, Buffer.from(data, "utf8"), privateKeyFromPem(input.privateKeyPem));
  return {
    "sendforai-domain": input.domain,
    "sendforai-timestamp": String(timestamp),
    "sendforai-signature": formatSignatureHeader(sig.toString("base64")),
  };
}

export function verifySignature(input: {
  publicKeyBase64: string;
  method: string;
  path: string;
  timestamp: string | number;
  domain: string;
  body?: string;
  signatureBase64: string;
}): boolean {
  const data = canonicalString({
    method: input.method,
    path: input.path,
    timestamp: input.timestamp,
    domain: input.domain,
    bodySha256Hex: sha256Hex(input.body ?? ""),
  });
  try {
    return verify(
      null,
      Buffer.from(data, "utf8"),
      publicKeyFromRawBase64(input.publicKeyBase64),
      Buffer.from(input.signatureBase64, "base64"),
    );
  } catch {
    return false;
  }
}

export function dnsRecordForKeypair(domain: string, keypair: Pick<Keypair, "publicKeyBase64">): DnsKeyRecord {
  return dnsRecordFor(domain, keypair.publicKeyBase64);
}

/** The sandbox identity name for a public key. No DNS needed: the name commits to the key. */
export function sandboxDomainFor(publicKeyBase64: string): string {
  const raw = Buffer.from(publicKeyBase64, "base64");
  if (raw.length !== 32) throw new Error("Ed25519 public key must be 32 bytes");
  return `k${createHash("sha256").update(raw).digest("hex").slice(0, 24)}.${SANDBOX_SUFFIX}`;
}

/**
 * Mint a connection token: a bearer credential signed locally with the identity key, for
 * clients that cannot sign each request (hosted MCP, curl, no-code tools). Nothing is
 * stored server-side; it expires on its own (90 days at most) and dies if the key is rotated.
 */
export function mintToken(input: { domain: string; privateKeyPem: string; expiresInSeconds?: number; now?: number }): string {
  const iat = input.now ?? Math.floor(Date.now() / 1000);
  const life = Math.min(input.expiresInSeconds ?? 30 * 24 * 60 * 60, MAX_TOKEN_LIFETIME_SECONDS);
  const domain = input.domain.trim().toLowerCase();
  const payload: TokenPayload = { d: domain, iat, exp: iat + life };
  if (domain.endsWith(`.${SANDBOX_SUFFIX}`)) payload.p = publicKeyForPrivate(input.privateKeyPem);
  const signed = `${TOKEN_PREFIX}.${Buffer.from(JSON.stringify(payload), "utf8").toString("base64url")}`;
  const sig = sign(null, Buffer.from(signed, "utf8"), privateKeyFromPem(input.privateKeyPem));
  return `${signed}.${sig.toString("base64url")}`;
}

/** Check a token's signature against a public key. Expiry is the caller's job. */
export function verifyToken(token: string, publicKeyBase64: string): boolean {
  const t = parseToken(token);
  if (!t) return false;
  try {
    return verify(null, Buffer.from(t.signed, "utf8"), publicKeyFromRawBase64(publicKeyBase64), Buffer.from(t.signatureBase64Url, "base64url"));
  } catch {
    return false;
  }
}
