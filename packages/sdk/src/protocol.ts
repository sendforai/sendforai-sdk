/**
 * SendForAI wire protocol: domain-as-identity request signing ("sfa1").
 *
 * The agent generates an Ed25519 keypair, publishes the public key in a DNS TXT
 * record at `_sendforai.<domain>`, and signs every request. Control of the
 * domain proves the right to send from it. No API keys are ever issued.
 *
 * This module is dependency-free and shared by the client and the server so the
 * canonical signing string can never drift between them.
 */

export const PROTOCOL_VERSION = "sfa1";
export const DNS_LABEL = "_sendforai";
export const HEADER_DOMAIN = "sendforai-domain";
export const HEADER_TIMESTAMP = "sendforai-timestamp";
export const HEADER_SIGNATURE = "sendforai-signature";
/** Sandbox identities only: the raw base64 public key, sent so the server can check it against the sandbox name. */
export const HEADER_PUBLIC_KEY = "sendforai-public-key";
/**
 * Sandbox identities need no DNS: the name is derived from the key itself,
 * `k<first 24 hex of sha256(raw public key)>.sandbox.sendforai.com`. A sandbox can use
 * the whole API against the simulator; real mail needs a domain you control.
 */
export const SANDBOX_SUFFIX = "sandbox.sendforai.com";
/** Connection tokens: `sfat1.<base64url JSON payload>.<base64url Ed25519 signature>`, signed locally by the identity key. */
export const TOKEN_PREFIX = "sfat1";
/** Longest lifetime the server accepts for a connection token. */
export const MAX_TOKEN_LIFETIME_SECONDS = 90 * 24 * 60 * 60;

export function isSandboxDomain(domain: string): boolean {
  return normalizeDomain(domain).endsWith(`.${SANDBOX_SUFFIX}`);
}

export interface TokenPayload {
  /** Identity domain the token acts as. */
  d: string;
  /** Issued at, Unix seconds. */
  iat: number;
  /** Expires at, Unix seconds. */
  exp: number;
  /** Sandbox identities only: raw base64 public key. */
  p?: string;
}

/** Split and decode a connection token without verifying it. Returns null if malformed. */
export function parseToken(token: string): { payload: TokenPayload; signed: string; signatureBase64Url: string } | null {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) return null;
  try {
    const payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as TokenPayload;
    if (typeof payload.d !== "string" || typeof payload.iat !== "number" || typeof payload.exp !== "number") return null;
    return { payload, signed: `${parts[0]}.${parts[1]}`, signatureBase64Url: parts[2]! };
  } catch {
    return null;
  }
}
/** Requests older or newer than this many seconds are rejected. */
export const MAX_CLOCK_SKEW_SECONDS = 300;

export interface DnsKeyRecord {
  /** Fully qualified record name, e.g. `_sendforai.example.com` */
  name: string;
  type: "TXT";
  /** Record value, e.g. `v=sfa1; k=ed25519; p=<base64 raw public key>` */
  value: string;
}

export function dnsRecordName(domain: string): string {
  return `${DNS_LABEL}.${normalizeDomain(domain)}`;
}

export function dnsRecordValue(publicKeyBase64: string): string {
  return `v=${PROTOCOL_VERSION}; k=ed25519; p=${publicKeyBase64}`;
}

export function dnsRecordFor(domain: string, publicKeyBase64: string): DnsKeyRecord {
  return { name: dnsRecordName(domain), type: "TXT", value: dnsRecordValue(publicKeyBase64) };
}

/**
 * Delegation record: published on an extra sending domain to authorize an account's
 * identity domain to send from it, e.g. `_sendforai.news.example.org` TXT
 * `v=sfa1; delegate=example.com`. One key (the identity domain's) then covers many domains.
 */
export function delegationRecordFor(domain: string, identityDomain: string): DnsKeyRecord {
  return { name: dnsRecordName(domain), type: "TXT", value: `v=${PROTOCOL_VERSION}; delegate=${normalizeDomain(identityDomain)}` };
}

/** Parse a delegation TXT value. Returns the identity domain it delegates to, or null. */
export function parseDelegationValue(value: string): { delegate: string } | null {
  const parts = parseParts(value);
  if (parts["v"] !== PROTOCOL_VERSION) return null;
  const d = parts["delegate"];
  if (!d || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d)) return null;
  return { delegate: normalizeDomain(d) };
}

function parseParts(value: string): Record<string, string> {
  return Object.fromEntries(
    value
      .split(";")
      .map((kv) => kv.trim())
      .filter(Boolean)
      .map((kv) => {
        const i = kv.indexOf("=");
        return i === -1 ? [kv, ""] : [kv.slice(0, i).trim(), kv.slice(i + 1).trim()];
      }),
  ) as Record<string, string>;
}

/** Parse a TXT record value. Returns the raw base64 public key, or null if not a sfa1 record. */
export function parseDnsRecordValue(value: string): { publicKeyBase64: string } | null {
  const parts = parseParts(value);
  if (parts["v"] !== PROTOCOL_VERSION) return null;
  if ((parts["k"] ?? "ed25519") !== "ed25519") return null;
  const p = parts["p"];
  if (!p || !/^[A-Za-z0-9+/=]+$/.test(p)) return null;
  return { publicKeyBase64: p };
}

export function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.$/, "");
}

/**
 * The canonical string that is signed. Includes the method, the path (with
 * query), the timestamp, and a SHA-256 of the body so a signature cannot be
 * replayed against a different request.
 */
export function canonicalString(input: {
  method: string;
  path: string;
  timestamp: number | string;
  bodySha256Hex: string;
  domain: string;
}): string {
  return [
    PROTOCOL_VERSION,
    input.method.toUpperCase(),
    input.path,
    String(input.timestamp),
    normalizeDomain(input.domain),
    input.bodySha256Hex,
  ].join("\n");
}

export function formatSignatureHeader(signatureBase64: string): string {
  return `${PROTOCOL_VERSION}=${signatureBase64}`;
}

export function parseSignatureHeader(value: string): string | null {
  const m = /^sfa1=([A-Za-z0-9+/=]+)$/.exec(value.trim());
  return m?.[1] ?? null;
}
