import { describe, expect, it } from "vitest";
import { cloudflareDns, type DnsProvider, type DnsRecord, dnsProviderFromEnv, type DnsType, vercelDns } from "./dns.js";
import { setupDomainDns } from "./dns-setup.js";
import type { SendForAI } from "./client.js";

/** In-memory zone that also answers DNS-over-HTTPS lookups, so propagation checks pass instantly. */
function memoryDns(initial: Array<[string, DnsType, string]> = []) {
  const rows = initial.map(([name, type, value]) => ({ name, type, value, priority: undefined as number | undefined }));
  const provider: DnsProvider = {
    name: "vercel",
    async list(name, type) {
      return rows.filter((r) => r.name === name && r.type === type).map((r) => r.value);
    },
    async upsert(rec: DnsRecord, owns) {
      const same = rows.filter((r) => r.name === rec.name && r.type === rec.type);
      if (same.some((r) => r.value === rec.value)) return "unchanged";
      const mine = same.filter((r) => owns(r.value) || rec.type === "CNAME");
      for (const r of mine) rows.splice(rows.indexOf(r), 1);
      rows.push({ name: rec.name, type: rec.type, value: rec.value, priority: rec.priority });
      return mine.length ? "updated" : "created";
    },
  };
  const doh: typeof fetch = async (input) => {
    const u = new URL(String(input));
    const name = u.searchParams.get("name")!;
    const type = u.searchParams.get("type") as DnsType;
    const code = type === "TXT" ? 16 : type === "CNAME" ? 5 : 15;
    const Answer = rows.filter((r) => r.name === name && r.type === type).map((r) => ({ type: code, data: type === "TXT" ? `"${r.value}"` : r.value }));
    return new Response(JSON.stringify({ Answer }), { status: 200 });
  };
  return { provider, doh, rows };
}

function fakeClient(domain: string) {
  const ses = (d: string) => ({
    status: "pending" as const,
    dkim_records: ["a", "b", "c"].map((t) => ({ name: `${t}._domainkey.${d}`, type: "CNAME" as const, value: `${t}.dkim.amazonses.com` })),
    mail_from_records: [
      { name: `mail.${d}`, type: "MX" as const, value: "10 feedback-smtp.us-east-1.amazonses.com" },
      { name: `mail.${d}`, type: "TXT" as const, value: "v=spf1 include:amazonses.com ~all" },
    ],
  });
  const added: string[] = [];
  const sfa = {
    domain,
    domains: {
      add: async (name: string) => (added.push(name), { domain: name, status: "added", fix: "" }),
      verify: async (name = domain) => ({ domain: name, ses: ses(name) }),
      status: async (name = domain) => ({ domain: name, ses: ses(name) }),
    },
  } as unknown as SendForAI;
  return { sfa, added };
}

const fast = { propagationMs: 50, verificationMs: 50, intervalMs: 1 };

describe("automatic DNS setup", () => {
  it("publishes identity, DKIM, MAIL FROM and DMARC, and is idempotent", async () => {
    const dns = memoryDns([["example.com", "TXT", "google-site-verification=keep-me"]]);
    const { sfa } = fakeClient("example.com");
    const first = await setupDomainDns(sfa, "PUBKEY", { provider: dns.provider, fetch: dns.doh, timeouts: fast });
    expect(first.role).toBe("identity");
    expect(first.steps.map((s) => [s.record.name, s.record.type, s.result])).toEqual([
      ["_sendforai.example.com", "TXT", "created"],
      ["a._domainkey.example.com", "CNAME", "created"],
      ["b._domainkey.example.com", "CNAME", "created"],
      ["c._domainkey.example.com", "CNAME", "created"],
      ["mail.example.com", "MX", "created"],
      ["mail.example.com", "TXT", "created"],
      ["_dmarc.example.com", "TXT", "created"],
    ]);
    expect(dns.rows.find((r) => r.type === "MX")).toMatchObject({ value: "feedback-smtp.us-east-1.amazonses.com", priority: 10 });
    const again = await setupDomainDns(sfa, "PUBKEY", { provider: dns.provider, fetch: dns.doh, timeouts: fast });
    expect(again.steps.filter((s) => s.result !== "unchanged" && s.result !== "skipped")).toEqual([]);
    expect(dns.rows.some((r) => r.value === "google-site-verification=keep-me")).toBe(true);
  });

  it("rotates only the sfa1 record and never overwrites an existing DMARC policy", async () => {
    const dns = memoryDns([
      ["_sendforai.example.com", "TXT", "v=sfa1; k=ed25519; p=OLDKEY"],
      ["_dmarc.example.com", "TXT", "v=DMARC1; p=reject"],
    ]);
    const { sfa } = fakeClient("example.com");
    const res = await setupDomainDns(sfa, "NEWKEY", { provider: dns.provider, fetch: dns.doh, timeouts: fast });
    expect(res.steps[0]).toMatchObject({ result: "updated" });
    expect(dns.rows.filter((r) => r.name === "_sendforai.example.com").map((r) => r.value)).toEqual(["v=sfa1; k=ed25519; p=NEWKEY"]);
    expect(res.steps.at(-1)).toMatchObject({ result: "skipped", note: "DMARC already set" });
    expect(dns.rows.find((r) => r.name === "_dmarc.example.com")?.value).toBe("v=DMARC1; p=reject");
  });

  it("adds another domain by delegation", async () => {
    const dns = memoryDns();
    const { sfa, added } = fakeClient("example.com");
    const res = await setupDomainDns(sfa, "PUBKEY", { provider: dns.provider, domain: "news.example.org", fetch: dns.doh, timeouts: fast });
    expect(res.role).toBe("delegated");
    expect(res.steps[0]?.record).toEqual({ name: "_sendforai.news.example.org", type: "TXT", value: "v=sfa1; delegate=example.com" });
    expect(added).toEqual(["news.example.org"]);
    expect(res.steps.some((s) => s.record.name === "a._domainkey.news.example.org")).toBe(true);
  });

  it("stops and says so when public DNS has not caught up", async () => {
    const dns = memoryDns();
    const never: typeof fetch = async () => new Response(JSON.stringify({}), { status: 200 });
    const { sfa } = fakeClient("example.com");
    const res = await setupDomainDns(sfa, "PUBKEY", { provider: dns.provider, fetch: never, timeouts: fast });
    expect(res.steps).toHaveLength(1);
    expect(res.next).toMatch(/does not show it yet/);
  });
});

describe("providers", () => {
  it("Cloudflare: finds the zone, never proxies DKIM, quotes TXT", async () => {
    const calls: Array<{ method: string; url: string; body?: Record<string, unknown> }> = [];
    const f: typeof fetch = async (input, init) => {
      const url = String(input);
      calls.push({ method: init?.method ?? "GET", url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.includes("/zones?name=a._domainkey.example.com") || url.includes("/zones?name=_domainkey.example.com")) return Response.json({ success: true, result: [] });
      if (url.includes("/zones?name=example.com")) return Response.json({ success: true, result: [{ id: "z1" }] });
      if (url.includes("/dns_records?")) return Response.json({ success: true, result: [] });
      return Response.json({ success: true, result: { id: "r1" } });
    };
    const cf = cloudflareDns({ token: "t", fetch: f });
    await cf.upsert({ name: "a._domainkey.example.com", type: "CNAME", value: "a.dkim.amazonses.com" }, () => true);
    await cf.upsert({ name: "_sendforai.example.com", type: "TXT", value: "v=sfa1; delegate=x.com" }, () => true);
    const posts = calls.filter((c) => c.method === "POST");
    expect(posts[0]?.body).toMatchObject({ type: "CNAME", proxied: false, content: "a.dkim.amazonses.com" });
    expect(posts[1]?.body).toMatchObject({ type: "TXT", content: '"v=sfa1; delegate=x.com"' });
  });

  it("Vercel: writes relative names into the right zone and replaces only owned TXT", async () => {
    const calls: Array<{ method: string; url: string; body?: Record<string, unknown> }> = [];
    const f: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (method === "GET" && url.includes("/v5/domains/example.com")) return Response.json({ domain: { name: "example.com" } });
      if (method === "GET" && url.includes("/v5/domains/")) return Response.json({ error: { message: "not found" } }, { status: 404 });
      if (method === "GET" && url.includes("/records"))
        return Response.json({
          records: [
            { id: "keep", name: "_sendforai", type: "TXT", value: "something-else" },
            { id: "old", name: "_sendforai", type: "TXT", value: "v=sfa1; k=ed25519; p=OLD" },
          ],
          pagination: {},
        });
      return Response.json({ uid: "new" });
    };
    const v = vercelDns({ token: "t", teamId: "team_1", fetch: f });
    const r = await v.upsert({ name: "_sendforai.example.com", type: "TXT", value: "v=sfa1; k=ed25519; p=NEW" }, (val) => val.startsWith("v=sfa1"));
    expect(r).toBe("updated");
    expect(calls.filter((c) => c.method === "DELETE").map((c) => c.url)).toEqual([expect.stringContaining("/v2/domains/example.com/records/old?teamId=team_1")]);
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({ name: "_sendforai", type: "TXT", value: "v=sfa1; k=ed25519; p=NEW" });
  });

  it("Vercel: refuses a domain whose DNS is hosted elsewhere", async () => {
    const f: typeof fetch = async () => Response.json({ domain: { name: "example.com", serviceType: "external" } });
    const v = vercelDns({ token: "t", fetch: f });
    await expect(v.upsert({ name: "_sendforai.example.com", type: "TXT", value: "v=sfa1; delegate=x.com" }, () => true)).rejects.toThrow(/hosted elsewhere/);
  });

  it("chooses a provider from env tokens", () => {
    expect(dnsProviderFromEnv({ VERCEL_TOKEN: "v" })?.name).toBe("vercel");
    expect(dnsProviderFromEnv({ CLOUDFLARE_API_TOKEN: "c" })?.name).toBe("cloudflare");
    expect(dnsProviderFromEnv({ VERCEL_TOKEN: "v", CLOUDFLARE_API_TOKEN: "c", SENDFORAI_DNS_PROVIDER: "cloudflare" })?.name).toBe("cloudflare");
    expect(dnsProviderFromEnv({})).toBeNull();
  });
});
