import { describe, expect, it } from "vitest";
import { generateKeypair, signRequest, verifySignature, publicKeyForPrivate, dnsRecordForKeypair } from "./keys.js";
import { parseDnsRecordValue, parseSignatureHeader } from "./protocol.js";

describe("sfa1 signing", () => {
  const kp = generateKeypair();

  it("round-trips a signature", () => {
    const body = JSON.stringify({ to: "a@example.com" });
    const h = signRequest({ domain: "Example.com", privateKeyPem: kp.privateKeyPem, method: "post", path: "/v1/emails", body });
    const sig = parseSignatureHeader(h["sendforai-signature"]);
    expect(sig).toBeTruthy();
    expect(
      verifySignature({
        publicKeyBase64: kp.publicKeyBase64,
        method: "POST",
        path: "/v1/emails",
        timestamp: h["sendforai-timestamp"],
        domain: "example.com",
        body,
        signatureBase64: sig!,
      }),
    ).toBe(true);
  });

  it("rejects a tampered body", () => {
    const h = signRequest({ domain: "example.com", privateKeyPem: kp.privateKeyPem, method: "POST", path: "/v1/emails", body: "{}" });
    expect(
      verifySignature({
        publicKeyBase64: kp.publicKeyBase64,
        method: "POST",
        path: "/v1/emails",
        timestamp: h["sendforai-timestamp"],
        domain: "example.com",
        body: '{"x":1}',
        signatureBase64: parseSignatureHeader(h["sendforai-signature"])!,
      }),
    ).toBe(false);
  });

  it("derives the same public key from the private key", () => {
    expect(publicKeyForPrivate(kp.privateKeyPem)).toBe(kp.publicKeyBase64);
  });

  it("produces a parseable DNS record", () => {
    const rec = dnsRecordForKeypair("example.com", kp);
    expect(rec.name).toBe("_sendforai.example.com");
    expect(parseDnsRecordValue(rec.value)?.publicKeyBase64).toBe(kp.publicKeyBase64);
  });
});

import { mintToken, sandboxDomainFor, verifyToken } from "./keys.js";
import { isSandboxDomain, parseToken } from "./protocol.js";

describe("connection tokens and sandbox identities", () => {
  it("mints a token that verifies only against its own key", () => {
    const a = generateKeypair();
    const b = generateKeypair();
    const token = mintToken({ domain: "Example.com", privateKeyPem: a.privateKeyPem, expiresInSeconds: 3600, now: 1000 });
    expect(parseToken(token)?.payload).toEqual({ d: "example.com", iat: 1000, exp: 4600 });
    expect(verifyToken(token, a.publicKeyBase64)).toBe(true);
    expect(verifyToken(token, b.publicKeyBase64)).toBe(false);
    const [h, p, s] = token.split(".");
    const forged = `${h}.${Buffer.from(JSON.stringify({ d: "evil.com", iat: 1000, exp: 4600 })).toString("base64url")}.${s}`;
    expect(verifyToken(forged, a.publicKeyBase64)).toBe(false);
    expect(p).toBeTruthy();
  });

  it("caps token lifetime at 90 days", () => {
    const a = generateKeypair();
    const t = parseToken(mintToken({ domain: "example.com", privateKeyPem: a.privateKeyPem, expiresInSeconds: 10 ** 9, now: 0 }));
    expect(t?.payload.exp).toBe(90 * 86400);
  });

  it("derives a stable sandbox name from the key and embeds the key in sandbox tokens", () => {
    const a = generateKeypair();
    const name = sandboxDomainFor(a.publicKeyBase64);
    expect(name).toMatch(/^k[0-9a-f]{24}\.sandbox\.sendforai\.com$/);
    expect(sandboxDomainFor(a.publicKeyBase64)).toBe(name);
    expect(isSandboxDomain(name)).toBe(true);
    expect(isSandboxDomain("example.com")).toBe(false);
    expect(parseToken(mintToken({ domain: name, privateKeyPem: a.privateKeyPem }))?.payload.p).toBe(a.publicKeyBase64);
  });
});
