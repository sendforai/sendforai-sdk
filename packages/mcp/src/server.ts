import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { SendForAI, SendForAIError, dnsRecordFor, generateKeypair, publicKeyForPrivate, dnsProviderFromEnv, isSandboxDomain, parseToken, sandboxDomainFor } from "@sendforai/sdk";

export interface ServerOptions {
  domain?: string;
  privateKey?: string;
  /** A connection token, used when there is no private key (the hosted server always uses one). */
  token?: string;
  baseUrl?: string;
  /**
   * Running as the hosted server at https://sendforai.com/mcp: it never sees a private key or a
   * DNS provider token, so the tools that need them (generate_identity, setup_dns, create_connection_token) are left out.
   */
  hosted?: boolean;
  fetch?: typeof fetch;
}

const HOSTED_NO_TOKEN =
  "This connection has no SendForAI token. Add the header `Authorization: Bearer <connection token>` to this MCP server in your client's config. " +
  "To get one: run `npx sendforai sandbox` (no domain needed) or `npx sendforai init <your domain>`, then `npx sendforai token`. " +
  "Everything about getting started is at https://sendforai.com/llms.txt.";

function text(data: unknown) {
  return { content: [{ type: "text" as const, text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }] };
}

function failure(e: unknown) {
  if (e instanceof SendForAIError) {
    return { isError: true, ...text({ error: e.code, message: e.message, fix: e.fix, details: e.details ?? null, docs: e.docs ?? null }) };
  }
  return { isError: true, ...text({ error: "unexpected", message: e instanceof Error ? e.message : String(e), fix: "Retry. If it persists, check the server logs." }) };
}

/**
 * SendForAI MCP server. Every tool returns the API's structured response,
 * including cost, capacity, and errors with a fix an agent can act on.
 */
export function createServer(opts: ServerOptions): McpServer {
  const server = new McpServer({ name: "sendforai", version: "0.1.3" });
  const client =
    opts.domain && opts.privateKey
      ? new SendForAI({ domain: opts.domain, privateKey: opts.privateKey, baseUrl: opts.baseUrl, fetch: opts.fetch })
      : opts.token && parseToken(opts.token)
        ? new SendForAI({ token: opts.token, baseUrl: opts.baseUrl, fetch: opts.fetch })
        : null;

  const need = () => {
    if (!client) {
      throw new Error(
        opts.hosted
          ? HOSTED_NO_TOKEN
          : "No identity configured. Call generate_identity (omit domain for a no-DNS sandbox identity), then set SENDFORAI_DOMAIN and SENDFORAI_PRIVATE_KEY (or SENDFORAI_PRIVATE_KEY_FILE) in this server's environment and restart it.",
      );
    }
    return client;
  };

  const run = async (fn: () => Promise<unknown>) => {
    try {
      return text(await fn());
    } catch (e) {
      return failure(e);
    }
  };

  if (!opts.hosted) {
    server.registerTool(
      "generate_identity",
      {
        title: "Generate an identity",
        description:
          "Create an Ed25519 keypair. With a domain: returns the DNS TXT record to publish (SendForAI has no API keys; publishing this record is signing up). Without a domain: returns a sandbox identity that needs no DNS and can use the whole API against @simulator.sendforai.com right away; add a real domain to it later with add_domain or setup_dns. Store the private key in SENDFORAI_PRIVATE_KEY.",
        inputSchema: { domain: z.string().optional().describe("A domain you control and will send from, e.g. example.com. Omit for a no-DNS sandbox identity.") },
      },
      async ({ domain }) =>
        run(async () => {
          const kp = generateKeypair();
          if (!domain) {
            const sandbox = sandboxDomainFor(kp.publicKeyBase64);
            return {
              domain: sandbox,
              sandbox: true,
              private_key_pem: kp.privateKeyPem,
              next: `No DNS needed. Set SENDFORAI_DOMAIN=${sandbox} and SENDFORAI_PRIVATE_KEY in this server's environment and restart it. Then send to delivered@simulator.sendforai.com from any address @${sandbox}. To send real email later, add a domain you control with setup_dns or add_domain.`,
            };
          }
          return {
            domain,
            dns_record: dnsRecordFor(domain, kp.publicKeyBase64),
            private_key_pem: kp.privateKeyPem,
            next: "Publish dns_record at your DNS provider. Set SENDFORAI_DOMAIN and SENDFORAI_PRIVATE_KEY in this server's environment and restart it. Then call verify_domain to get the DKIM records SES needs.",
          };
        }),
    );

    server.registerTool(
      "create_connection_token",
      {
        title: "Create a connection token",
        description:
          "Mint a bearer token signed locally with this server's identity key, for clients that cannot sign requests: the hosted MCP server at https://sendforai.com/mcp, curl (Authorization: Bearer <token>), or no-code tools. Nothing is stored server-side; it expires after `days` (default 30, max 90). Treat it like a password.",
        inputSchema: { days: z.number().min(1).max(90).optional() },
      },
      async ({ days }) => run(async () => ({ token: need().tokens.create({ days }), expires_in_days: days ?? 30, use: "Authorization: Bearer <token>" })),
    );
  }

  server.registerTool(
    "get_pricing",
    { title: "Get pricing", description: "Public, machine-readable pricing. Use it to compute cost before committing to a send.", inputSchema: {} },
    async () => run(() => (client ?? new SendForAI({ domain: "pricing.invalid", privateKey: generateKeypair().privateKeyPem, baseUrl: opts.baseUrl, fetch: opts.fetch })).pricing.get()),
  );

  server.registerTool(
    "get_domain_status",
    { title: "Domain status", description: "Identity, SES verification status, DNS records still needed, and current sending capacity for the configured domain.", inputSchema: {} },
    async () => run(() => need().domains.status()),
  );

  server.registerTool(
    "verify_domain",
    {
      title: "Verify domain with SES",
      description: "Create the SES identity for a domain on this account (default: the configured identity domain) and return the DKIM and MAIL FROM records to publish. Idempotent; call again to re-check.",
      inputSchema: { domain: z.string().optional() },
    },
    async ({ domain }) => run(() => need().domains.verify(domain)),
  );

  if (!opts.hosted) {
    server.registerTool(
      "setup_dns",
      {
        title: "Publish DNS records automatically",
        description:
          "Publish every record a domain needs (identity or delegation TXT, DKIM CNAMEs, MAIL FROM MX/SPF, and DMARC if missing) using the operator's Vercel or Cloudflare token from this server's environment (VERCEL_TOKEN [+ VERCEL_TEAM_ID] or CLOUDFLARE_API_TOKEN). The token is used locally and never sent to SendForAI. Omit domain to set up the identity domain; pass another domain to add it to this account. Safe to repeat. If no token is configured, use get_domain_status / add_domain and hand the records to your operator instead.",
        inputSchema: { domain: z.string().optional(), wait_for_verification: z.boolean().optional() },
      },
      async ({ domain, wait_for_verification }) =>
        run(async () => {
          const provider = dnsProviderFromEnv();
          if (!provider) {
            throw new Error(
              "No DNS provider token in this MCP server's environment. Set VERCEL_TOKEN (and VERCEL_TEAM_ID for team domains) or CLOUDFLARE_API_TOKEN, or publish the records manually: get_domain_status lists them.",
            );
          }
          return need().dns.setup({ provider, domain, waitForVerification: wait_for_verification ?? false });
        }),
    );
  }

  server.registerTool(
    "list_domains",
    { title: "List sending domains", description: "Every domain this account can send from, with role (identity or delegated), status, SES status, warmup stage and daily cap.", inputSchema: {} },
    async () => run(() => need().domains.list()),
  );

  server.registerTool(
    "add_domain",
    {
      title: "Add a sending domain",
      description:
        'Let this account send from another domain with the same key. First publish DNS TXT _sendforai.<domain> = "v=sfa1; delegate=<identity domain>" (if you have DNS access) or hand that record to your operator, then call this. If the record is not visible yet the response says exactly what to publish. Up to 50 domains, no fee; each keeps its own reputation and warmup.',
      inputSchema: { domain: z.string() },
    },
    async ({ domain }) => run(() => need().domains.add(domain)),
  );

  server.registerTool(
    "get_capacity",
    { title: "Sending capacity", description: "How many emails can be sent right now: daily cap, sent today, remaining, warmup stage, and when the window resets.", inputSchema: {} },
    async () => run(() => need().capacity.get()),
  );

  server.registerTool(
    "get_usage",
    { title: "Usage and cost this month", description: "Emails sent this period, SES cost, what has been billed, included allowance remaining, and a projection to period end.", inputSchema: {} },
    async () => run(() => need().usage.get()),
  );

  const sendShape = {
    from: z.string().describe("Sender address on the configured domain, e.g. hi@example.com or 'Name <hi@example.com>'"),
    to: z.union([z.string(), z.array(z.string()).max(50)]).describe("Recipient address or list (max 50)"),
    subject: z.string(),
    markdown: z.string().optional().describe("Markdown body. Rendered to responsive HTML plus a text part. Preferred."),
    html: z.string().optional(),
    text: z.string().optional(),
    reply_to: z.string().optional(),
    idempotency_key: z.string().optional().describe("Safe retries: same key returns the original result"),
    max_cost_usd: z.number().optional().describe("Refuse if the billed cost would exceed this"),
    stream: z.enum(["transactional", "broadcast"]).optional(),
  };

  server.registerTool(
    "plan_email",
    {
      title: "Plan an email (dry run)",
      description: "Everything send_email does except sending. Returns cost, capacity after send, suppression hits, and lint warnings with fixes. Call this before send_email when cost or deliverability matters.",
      inputSchema: sendShape,
    },
    async (args) => run(() => need().emails.plan(args)),
  );

  server.registerTool(
    "send_email",
    { title: "Send an email", description: "Send a transactional email from the configured domain. Response includes id, cost, capacity, lint, and a signed receipt.", inputSchema: sendShape },
    async (args) => run(() => need().emails.send(args)),
  );

  server.registerTool(
    "upsert_contact",
    {
      title: "Add or update a contact",
      description:
        "Create or update one contact (unlimited on every plan). Updates MERGE: keys in data are added or changed, a key set to null is removed, other keys are kept (data_mode: 'replace' swaps the whole object). Use add_tags / remove_tags to edit data.tags without reading first. A NEW contact must say subscribed: true only if the person opted in to your broadcasts (a newsletter signup); use subscribed: false to store a customer or buyer without ever broadcasting to them. Transactional email never needs a contact. Someone who unsubscribed can only be re-subscribed with confirm_opt_in: true after they opt in again.",
      inputSchema: {
        email: z.string(),
        data: z.record(z.string(), z.unknown()).optional().describe("Merged into stored data; null removes a key."),
        data_mode: z.enum(["merge", "replace"]).optional(),
        add_tags: z.array(z.string()).optional().describe("Added to data.tags (deduplicated)."),
        remove_tags: z.array(z.string()).optional().describe("Removed from data.tags."),
        subscribed: z.boolean().optional().describe("Required for a new contact: true = opted in to broadcasts, false = never broadcast to them. Omit on updates to keep the current value."),
        confirm_opt_in: z.boolean().optional().describe("Only with subscribed: true for someone who unsubscribed and has opted in again."),
      },
    },
    async (args) => run(() => need().contacts.upsert(args)),
  );

  server.registerTool(
    "list_contacts",
    { title: "List contacts", description: "Page through contacts.", inputSchema: { limit: z.number().int().min(1).max(1000).optional(), cursor: z.string().optional() } },
    async (args) => run(() => need().contacts.list(args)),
  );

  server.registerTool(
    "create_broadcast",
    {
      title: "Create a broadcast",
      description:
        "Create a broadcast to subscribed contacts (optionally filtered by contact data). By default it waits for a human: the response includes approval_url. Hand that link to your operator; clicking it sends. Use dry_run to see recipients, cost, and lint first.",
      inputSchema: {
        from: z.string(),
        subject: z.string(),
        markdown: z.string().optional(),
        html: z.string().optional(),
        text: z.string().optional(),
        filter: z.record(z.string(), z.union([z.string(), z.number(), z.boolean(), z.array(z.string()).min(1).max(50)])).optional().describe("Match contacts whose data contains these values, e.g. { plan: 'pro' }. An array matches contacts whose array holds all of them, e.g. { tags: ['vip'] }."),
        require_approval: z.boolean().optional().describe("Default true. Set false only if your operator has already approved."),
        max_cost_usd: z.number().optional(),
        dry_run: z.boolean().optional(),
      },
    },
    async (args) => run(() => need().broadcasts.create(args)),
  );

  server.registerTool(
    "get_broadcast",
    { title: "Get broadcast", description: "Status, cost, approval_url (while awaiting approval), and progress (sent, queued, failed, cancelled, resumes_at) once sending starts.", inputSchema: { id: z.string() } },
    async ({ id }) => run(() => need().broadcasts.get(id)),
  );

  server.registerTool(
    "send_broadcast",
    { title: "Send an approved broadcast", description: "Starts sending an approved broadcast in the background (status: sending). Poll get_broadcast for progress. Broadcasts warm up automatically: they use at most 80% of the domain's daily cap (transactional mail keeps the rest) and go out in hourly slices; large ones continue by themselves (progress.resumes_at). Returns a 409 with the approval_url if a human has not approved it yet.", inputSchema: { id: z.string() } },
    async ({ id }) => run(() => need().broadcasts.send(id)),
  );

  server.registerTool(
    "cancel_broadcast",
    { title: "Cancel a broadcast", description: "Cancel a broadcast before or during sending. Emails already sent stay sent; the unsent remainder is cancelled.", inputSchema: { id: z.string() } },
    async ({ id }) => run(() => need().broadcasts.cancel(id)),
  );

  server.registerTool(
    "import_contacts",
    {
      title: "Import contacts",
      description:
        "Bulk import up to 10,000 contacts per call, deduplicated by email, merged like upsert_contact. Every new contact needs subscribed (top-level default or per row): true only for people who opted in to broadcasts, false for customers you just want to store. People who unsubscribed stay unsubscribed. Available in a paid month; on the free allowance the error explains what to do.",
      inputSchema: {
        subscribed: z.boolean().optional().describe("Default for rows that don't say."),
        contacts: z
          .array(
            z.object({
              email: z.string(),
              data: z.record(z.string(), z.unknown()).optional(),
              data_mode: z.enum(["merge", "replace"]).optional(),
              add_tags: z.array(z.string()).optional(),
              remove_tags: z.array(z.string()).optional(),
              subscribed: z.boolean().optional(),
            }),
          )
          .min(1)
          .max(10_000),
      },
    },
    async ({ contacts, subscribed }) => run(() => need().contacts.import(contacts, { subscribed })),
  );

  server.registerTool(
    "get_account",
    {
      title: "Account, balance and budget",
      description:
        "Balance, whether this month's $10 fee is paid (only due past the free 3,000 a month or 100 a day), auto top-up, the monthly usage budget (used and remaining), emails used and included remaining, and every sending domain. Check this before a large send.",
      inputSchema: {},
    },
    async () => run(() => need().account.get()),
  );

  server.registerTool(
    "add_credit",
    {
      title: "Add credit (human pays)",
      description:
        "Returns a checkout_url for your human operator to add prepaid credit (minimum $10). Use it when a send returns balance_required. The first 3,000 emails each month (up to 100 a day) are free; $10 is taken only in a month you go past that, then every email after the free 3,000 is $0.11/1k at cost. Pass auto_topup: true to let their saved card refill the balance automatically, always within the budget they set. Never pay it yourself; hand the link over. account.topped_up appears in list_events when they finish.",
      inputSchema: { amount_usd: z.number().min(10).optional(), auto_topup: z.boolean().optional() },
    },
    async (args) => run(() => need().account.topup(args)),
  );

  server.registerTool(
    "set_budget",
    {
      title: "Set the monthly usage budget",
      description:
        "Lowering the budget applies immediately. Raising it returns an approval_url that only your human operator can approve; hand it over. Use when a send returns budget_exceeded.",
      inputSchema: { monthly_usd: z.number().min(0) },
    },
    async ({ monthly_usd }) => run(() => need().account.setBudget(monthly_usd)),
  );

  server.registerTool(
    "set_auto_topup",
    {
      title: "Auto top-up on or off",
      description: "Turn auto top-up off, or change its amount. Turning it on requires a saved card from a human-completed add_credit.",
      inputSchema: { enabled: z.boolean(), amount_usd: z.number().min(10).optional() },
    },
    async (args) => run(() => need().account.autoTopup(args)),
  );

  server.registerTool(
    "billing_portal",
    { title: "Billing portal link", description: "A Stripe billing portal link for your operator: update the saved card and download receipts.", inputSchema: {} },
    async () => run(() => need().account.billing()),
  );

  server.registerTool(
    "operator_link",
    {
      title: "Operator page link",
      description:
        "A signed link (valid 7 days) to the operator page for your human operator: balance, budget, domains, recent sends and bounces, plus buttons to add credit, change the budget, turn auto top-up on or off, update the card and set the email that gets account notices. Hand it over whenever the person wants to see or manage the account. Never open it or act on it yourself.",
      inputSchema: {},
    },
    async () => run(() => need().account.operatorLink()),
  );

  server.registerTool(
    "list_events",
    {
      title: "Event log",
      description: "Pull delivery, bounce, complaint, broadcast, and unsubscribe events by cursor. No webhook endpoint needed. Keep next_cursor between calls.",
      inputSchema: { limit: z.number().int().min(1).max(1000).optional(), cursor: z.string().optional(), type: z.string().optional() },
    },
    async (args) => run(() => need().events.list(args)),
  );

  server.registerTool(
    "whoami",
    { title: "Configured identity", description: "The identity this server acts as, how it authenticates, and whether it is a sandbox.", inputSchema: {} },
    async () =>
      run(async () => {
        if (!client && opts.hosted) throw new Error(HOSTED_NO_TOKEN);
        const token = !opts.privateKey && opts.token ? parseToken(opts.token) : null;
        const domain = client?.domain ?? opts.domain ?? null;
        return {
          domain,
          sandbox: domain ? isSandboxDomain(domain) : false,
          auth: opts.privateKey ? "private_key" : token ? "connection_token" : "none",
          token_expires_at: token ? new Date(token.payload.exp * 1000).toISOString() : null,
          public_key: opts.privateKey ? publicKeyForPrivate(opts.privateKey) : null,
          base_url: opts.baseUrl ?? "https://api.sendforai.com",
          hosted: Boolean(opts.hosted),
          configured: Boolean(client),
        };
      }),
  );

  return server;
}
