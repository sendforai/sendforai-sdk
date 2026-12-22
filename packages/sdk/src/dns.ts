/**
 * Automatic DNS setup. Runs on the agent's side: the DNS provider token is used here and never
 * sent to SendForAI. Supports Vercel DNS and Cloudflare.
 *
 * Every write is an idempotent upsert that only touches what SendForAI owns at that name:
 * the `_sendforai` TXT (identity or delegation), the three DKIM CNAMEs, and the MX + SPF TXT at
 * the MAIL FROM subdomain. A `_dmarc` record is added only when the domain has none.
 */

export type DnsType = "TXT" | "CNAME" | "MX";

export interface DnsRecord {
  /** Fully qualified name, e.g. "_sendforai.example.com". */
  name: string;
  type: DnsType;
  /** For MX, the host only (priority is separate). */
  value: string;
  priority?: number;
}

export type UpsertResult = "created" | "updated" | "unchanged";

export interface DnsProvider {
  readonly name: "vercel" | "cloudflare";
  /** Create or replace the record. `owns` decides which existing values at that name/type this record may replace. */
  upsert(record: DnsRecord, owns: (existingValue: string) => boolean): Promise<UpsertResult>;
  /** Values currently at name/type in this provider (empty when none). */
  list(name: string, type: DnsType): Promise<string[]>;
}

type Fetch = typeof fetch;

const unquote = (v: string) => v.replace(/^"(.*)"$/s, "$1").replace(/"\s*"/g, "");
const norm = (v: string) => unquote(v.trim()).replace(/\.$/, "").toLowerCase();

/** Candidate zones for a name, most specific first: a.b.example.com -> [a.b.example.com, b.example.com, example.com]. */
function zoneCandidates(name: string): string[] {
  const labels = name.replace(/\.$/, "").toLowerCase().split(".");
  const out: string[] = [];
  for (let i = 0; i < labels.length - 1; i++) out.push(labels.slice(i).join("."));
  return out;
}

class DnsApiError extends Error {
  constructor(
    readonly provider: string,
    readonly status: number,
    message: string,
  ) {
    super(`${provider} DNS API ${status}: ${message}`);
  }
}

// ---------------------------------------------------------------- Vercel

/** Vercel DNS. `token` needs access to the domain; pass `teamId` when the domain belongs to a team. */
export function vercelDns(opts: { token: string; teamId?: string; fetch?: Fetch }): DnsProvider {
  const f = opts.fetch ?? fetch;
  const qs = opts.teamId ? `?teamId=${encodeURIComponent(opts.teamId)}` : "";
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await f(`https://api.vercel.com${path}${path.includes("?") ? qs.replace("?", "&") : qs}`, {
      method,
      headers: { authorization: `Bearer ${opts.token}`, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    if (!res.ok) throw new DnsApiError("Vercel", res.status, String((json["error"] as { message?: string })?.message ?? text.slice(0, 200)));
    return json;
  };
  const zones = new Map<string, string | null>();
  async function zoneFor(name: string): Promise<string> {
    for (const z of zoneCandidates(name)) {
      if (!zones.has(z)) {
        try {
          const found = await call("GET", `/v5/domains/${z}`);
          const serviceType = (found["domain"] as { serviceType?: string } | undefined)?.serviceType;
          if (serviceType === "external") {
            throw new DnsApiError(
              "Vercel",
              409,
              `${z} is on this Vercel account but its DNS is hosted elsewhere (nameservers are not Vercel's), so records written here would not go live. Use that DNS provider's token, or publish the records by hand (GET /v1/domains/{domain} lists them).`,
            );
          }
          zones.set(z, z);
        } catch (e) {
          if (e instanceof DnsApiError && (e.status === 404 || e.status === 403)) zones.set(z, null);
          else throw e;
        }
      }
      if (zones.get(z)) return z;
    }
    throw new DnsApiError("Vercel", 404, `No domain on this Vercel account covers ${name}. Add it in Vercel (and use Vercel's nameservers), or set records manually.`);
  }
  const rel = (name: string, zone: string) => (name === zone ? "" : name.slice(0, -(zone.length + 1)));
  type VRecord = { id: string; name: string; type: string; value: string; mxPriority?: number };
  async function records(zone: string): Promise<VRecord[]> {
    const out: VRecord[] = [];
    let until: number | undefined;
    for (let page = 0; page < 20; page++) {
      const r = await call("GET", `/v4/domains/${zone}/records?limit=100${until ? `&until=${until}` : ""}`);
      out.push(...((r["records"] as VRecord[]) ?? []));
      const next = (r["pagination"] as { next?: number } | undefined)?.next;
      if (!next) break;
      until = next;
    }
    return out;
  }
  return {
    name: "vercel",
    async list(name, type) {
      const zone = await zoneFor(name);
      return (await records(zone)).filter((r) => r.type === type && r.name === rel(name, zone)).map((r) => r.value);
    },
    async upsert(record, owns) {
      const zone = await zoneFor(record.name);
      const sub = rel(record.name, zone);
      const same = (await records(zone)).filter((r) => r.type === record.type && r.name === sub);
      if (same.some((r) => norm(r.value) === norm(record.value) && (record.type !== "MX" || r.mxPriority === record.priority))) return "unchanged";
      const mine = same.filter((r) => owns(unquote(r.value)) || record.type === "CNAME");
      for (const r of mine) await call("DELETE", `/v2/domains/${zone}/records/${r.id}`);
      await call("POST", `/v2/domains/${zone}/records`, {
        name: sub,
        type: record.type,
        value: record.value,
        ttl: 300,
        ...(record.type === "MX" ? { mxPriority: record.priority ?? 10 } : {}),
      });
      return mine.length > 0 ? "updated" : "created";
    },
  };
}

// ---------------------------------------------------------------- Cloudflare

/** Cloudflare DNS. `token` needs Zone:Read and DNS:Edit on the zone. */
export function cloudflareDns(opts: { token: string; fetch?: Fetch }): DnsProvider {
  const f = opts.fetch ?? fetch;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await f(`https://api.cloudflare.com/client/v4${path}`, {
      method,
      headers: { authorization: `Bearer ${opts.token}`, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const json = (await res.json()) as { success: boolean; result: unknown; errors?: { message: string }[] };
    if (!res.ok || !json.success) throw new DnsApiError("Cloudflare", res.status, json.errors?.map((e) => e.message).join("; ") || "request failed");
    return json.result;
  };
  const zones = new Map<string, string | null>();
  async function zoneId(name: string): Promise<string> {
    for (const z of zoneCandidates(name)) {
      if (!zones.has(z)) {
        const found = (await call("GET", `/zones?name=${encodeURIComponent(z)}`)) as { id: string }[];
        zones.set(z, found[0]?.id ?? null);
      }
      const id = zones.get(z);
      if (id) return id;
    }
    throw new DnsApiError("Cloudflare", 404, `No zone this token can see covers ${name}.`);
  }
  type CRecord = { id: string; content: string; priority?: number };
  const find = async (zid: string, name: string, type: DnsType) =>
    (await call("GET", `/zones/${zid}/dns_records?type=${type}&name=${encodeURIComponent(name)}&per_page=100`)) as CRecord[];
  return {
    name: "cloudflare",
    async list(name, type) {
      return (await find(await zoneId(name), name, type)).map((r) => r.content);
    },
    async upsert(record, owns) {
      const zid = await zoneId(record.name);
      const same = await find(zid, record.name, record.type);
      if (same.some((r) => norm(r.content) === norm(record.value) && (record.type !== "MX" || r.priority === record.priority))) return "unchanged";
      const body = {
        type: record.type,
        name: record.name,
        content: record.type === "TXT" ? `"${record.value}"` : record.value,
        ttl: 300,
        // DKIM CNAMEs must resolve to amazonses.com, so never proxy.
        ...(record.type === "CNAME" ? { proxied: false } : {}),
        ...(record.type === "MX" ? { priority: record.priority ?? 10 } : {}),
        comment: "SendForAI",
      };
      const mine = same.filter((r) => owns(unquote(r.content)) || record.type === "CNAME");
      if (mine[0]) {
        await call("PUT", `/zones/${zid}/dns_records/${mine[0].id}`, body);
        for (const r of mine.slice(1)) await call("DELETE", `/zones/${zid}/dns_records/${r.id}`);
        return "updated";
      }
      await call("POST", `/zones/${zid}/dns_records`, body);
      return "created";
    },
  };
}

/**
 * Pick a provider from the environment. Tokens are read here so they never pass through a tool
 * call or a prompt: VERCEL_TOKEN (+ VERCEL_TEAM_ID), or CLOUDFLARE_API_TOKEN.
 * SENDFORAI_DNS_PROVIDER=vercel|cloudflare chooses when both are set.
 */
export function dnsProviderFromEnv(env: Record<string, string | undefined> = process.env, fetchImpl?: Fetch): DnsProvider | null {
  const want = env["SENDFORAI_DNS_PROVIDER"]?.toLowerCase();
  const cf = env["CLOUDFLARE_API_TOKEN"];
  const vc = env["VERCEL_TOKEN"];
  if ((want === "cloudflare" || (!want && cf && !vc)) && cf) return cloudflareDns({ token: cf, fetch: fetchImpl });
  if ((want === "vercel" || !want) && vc) return vercelDns({ token: vc, teamId: env["VERCEL_TEAM_ID"], fetch: fetchImpl });
  if (cf) return cloudflareDns({ token: cf, fetch: fetchImpl });
  return null;
}

// ---------------------------------------------------------------- public DNS checks

/** Resolve via DNS-over-HTTPS (works in Node, Bun, Deno, edge runtimes). */
export async function publicLookup(name: string, type: DnsType, fetchImpl: Fetch = fetch): Promise<string[]> {
  const res = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" } });
  if (!res.ok) return [];
  const json = (await res.json()) as { Answer?: { type: number; data: string }[] };
  const code = type === "TXT" ? 16 : type === "CNAME" ? 5 : 15;
  return (json.Answer ?? []).filter((a) => a.type === code).map((a) => unquote(a.data).replace(/\.$/, ""));
}

export async function waitForRecord(
  name: string,
  type: DnsType,
  match: (value: string) => boolean,
  opts: { timeoutMs?: number; intervalMs?: number; fetch?: Fetch } = {},
): Promise<boolean> {
  const end = Date.now() + (opts.timeoutMs ?? 180_000);
  for (;;) {
    const values = await publicLookup(name, type, opts.fetch).catch(() => []);
    if (values.some(match)) return true;
    if (Date.now() > end) return false;
    await new Promise((r) => setTimeout(r, opts.intervalMs ?? 5_000));
  }
}

/** Which existing values at a name each kind of SendForAI record may replace. */
export const owners = {
  sendforai: (v: string) => /^v=sfa1\b/i.test(v.trim()),
  spf: (v: string) => /^v=spf1\b/i.test(v.trim()),
  any: () => true,
  none: () => false,
};
