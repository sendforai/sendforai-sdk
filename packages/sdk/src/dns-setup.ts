import type { SendForAI } from "./client.js";
import { type DnsProvider, type DnsRecord, owners, publicLookup, type UpsertResult, waitForRecord } from "./dns.js";
import { delegationRecordFor, dnsRecordFor, normalizeDomain } from "./protocol.js";
import type { DomainStatus } from "./types.js";

export interface DnsSetupOptions {
  provider: DnsProvider;
  /** A domain to set up. Defaults to the client's identity domain; any other domain is added by delegation. */
  domain?: string;
  /** Wait for SES to report the domain verified (DKIM is usually checked within minutes). Default false. */
  waitForVerification?: boolean;
  /** Add `v=DMARC1; p=none` at _dmarc when the domain has no DMARC record. Default true. */
  dmarc?: boolean;
  /** Override timing (mainly for tests). */
  timeouts?: { propagationMs?: number; verificationMs?: number; intervalMs?: number };
  fetch?: typeof fetch;
}

export interface DnsSetupStep {
  record: DnsRecord;
  result: UpsertResult | "skipped";
  note?: string;
}

export interface DnsSetupResult {
  domain: string;
  role: "identity" | "delegated";
  provider: DnsProvider["name"];
  steps: DnsSetupStep[];
  ses_status: DomainStatus["ses"]["status"];
  next: string;
}

/** "10 feedback-smtp.us-east-1.amazonses.com" -> { priority: 10, host } */
function parseMx(value: string): { priority: number; host: string } {
  const m = /^(\d+)\s+(.+)$/.exec(value.trim());
  return m ? { priority: Number(m[1]), host: m[2]!.replace(/\.$/, "") } : { priority: 10, host: value.trim() };
}

/**
 * Publish everything a domain needs, using the agent's own DNS provider token:
 * identity (or delegation) TXT, then SES's DKIM CNAMEs and MAIL FROM MX/SPF, plus DMARC if missing.
 */
export async function setupDomainDns(sfa: SendForAI, publicKeyBase64: string, opts: DnsSetupOptions): Promise<DnsSetupResult> {
  const p = opts.provider;
  const domain = normalizeDomain(opts.domain ?? sfa.domain);
  const role = domain === sfa.domain ? "identity" : "delegated";
  const t = { propagationMs: 180_000, verificationMs: 600_000, intervalMs: 5_000, ...(opts.timeouts ?? {}) };
  const steps: DnsSetupStep[] = [];
  const put = async (record: DnsRecord, owns: (v: string) => boolean, note?: string) => {
    steps.push({ record, result: await p.upsert(record, owns), ...(note ? { note } : {}) });
  };

  // 1. The record that ties this domain to the account.
  const id = role === "identity" ? dnsRecordFor(domain, publicKeyBase64) : delegationRecordFor(domain, sfa.domain);
  await put({ name: id.name, type: "TXT", value: id.value }, owners.sendforai, role === "identity" ? "identity key" : `delegates to ${sfa.domain}`);

  // 2. Wait until public DNS serves it, so SendForAI can see it.
  const visible = await waitForRecord(id.name, "TXT", (v) => v.trim() === id.value, { timeoutMs: t.propagationMs, intervalMs: t.intervalMs, fetch: opts.fetch });
  if (!visible) {
    return {
      domain,
      role,
      provider: p.name,
      steps,
      ses_status: "not_started",
      next: `Published ${id.name}, but public DNS does not show it yet. Wait a few minutes and run setup again; it is safe to repeat.`,
    };
  }

  // 3. Create (or fetch) the SES identity and its records.
  let status: DomainStatus;
  if (role === "delegated") {
    const added = await sfa.domains.add(domain);
    if (added.status !== "added") {
      return { domain, role, provider: p.name, steps, ses_status: "not_started", next: added.fix };
    }
  }
  status = await sfa.domains.verify(domain);
  for (const r of status.ses.dkim_records) await put({ name: r.name, type: "CNAME", value: r.value }, owners.any, "DKIM");
  for (const r of status.ses.mail_from_records) {
    if (r.type === "MX") {
      const mx = parseMx(r.value);
      await put({ name: r.name, type: "MX", value: mx.host, priority: mx.priority }, owners.any, "MAIL FROM bounces");
    } else {
      await put({ name: r.name, type: "TXT", value: r.value }, owners.spf, "MAIL FROM SPF");
    }
  }

  // 4. DMARC, only if there is none (never overwrite an existing policy).
  if (opts.dmarc ?? true) {
    const dmarcName = `_dmarc.${domain}`;
    const existing = [...(await p.list(dmarcName, "TXT").catch(() => [])), ...(await publicLookup(dmarcName, "TXT", opts.fetch).catch(() => []))];
    if (existing.some((v) => /^v=DMARC1/i.test(v.trim()))) {
      steps.push({ record: { name: dmarcName, type: "TXT", value: "(existing record kept)" }, result: "skipped", note: "DMARC already set" });
    } else {
      await put({ name: dmarcName, type: "TXT", value: "v=DMARC1; p=none" }, owners.none, "DMARC monitoring policy");
    }
  }

  // 5. Optionally wait for SES.
  if (opts.waitForVerification) {
    const end = Date.now() + t.verificationMs;
    while (status.ses.status !== "verified" && Date.now() < end) {
      await new Promise((r) => setTimeout(r, Math.max(t.intervalMs, 1_000) * 3));
      status = await sfa.domains.status(domain);
    }
  }
  return {
    domain,
    role,
    provider: p.name,
    steps,
    ses_status: status.ses.status,
    next:
      status.ses.status === "verified"
        ? `${domain} is verified. Send from any address at ${domain}.`
        : `Records are published. SES usually verifies within a few minutes; check GET /v1/domains/${domain} (or run setup with waitForVerification).`,
  };
}
