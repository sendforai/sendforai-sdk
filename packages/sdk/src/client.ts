import { setupDomainDns, type DnsSetupOptions, type DnsSetupResult } from "./dns-setup.js";
import { generateKeypair, mintToken, publicKeyForPrivate, sandboxDomainFor, signRequest } from "./keys.js";
import { HEADER_PUBLIC_KEY, isSandboxDomain, parseToken } from "./protocol.js";
import type {
  Account,
  AccountDomain,
  AddDomainResponse,
  BillingResponse,
  OperatorLinkResponse,
  BudgetResponse,
  TopupResponse,
  ApiErrorBody,
  Broadcast,
  Capacity,
  Contact,
  ContactImportResult,
  ContactUpsert,
  CreateBroadcastRequest,
  DomainSetup,
  DomainStatus,
  EventRecord,
  Pricing,
  SendEmailRequest,
  SendEmailResponse,
  Usage,
} from "./types.js";

export interface SendForAIOptions {
  /** Your identity: a domain you control, e.g. "example.com", or a sandbox name. Optional with `token`. */
  domain?: string;
  /** PKCS#8 PEM private key whose public half is published in DNS. Signs every request. */
  privateKey?: string;
  /** A connection token (see `tokens.create`) used instead of a private key, sent as a bearer credential. */
  token?: string;
  /** Defaults to https://api.sendforai.com */
  baseUrl?: string;
  fetch?: typeof fetch;
}

export class SendForAIError extends Error {
  readonly status: number;
  readonly code: string;
  readonly fix: string;
  readonly docs?: string;
  readonly details?: Record<string, unknown>;
  constructor(status: number, body: ApiErrorBody["error"]) {
    super(body.message);
    this.name = "SendForAIError";
    this.status = status;
    this.code = body.code;
    this.fix = body.fix;
    this.docs = body.docs;
    this.details = body.details;
  }
}

export class SendForAI {
  readonly domain: string;
  private readonly privateKey?: string;
  private readonly token?: string;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: SendForAIOptions) {
    const domain = opts.domain ?? (opts.token ? parseToken(opts.token)?.payload.d : undefined);
    if (!domain) throw new Error("SendForAI needs a domain (or a token that names one).");
    if (!opts.privateKey && !opts.token) throw new Error("SendForAI needs a privateKey or a token.");
    this.domain = domain.trim().toLowerCase();
    this.privateKey = opts.privateKey;
    this.token = opts.token;
    this.baseUrl = (opts.baseUrl ?? "https://api.sendforai.com").replace(/\/$/, "");
    this.fetchImpl = opts.fetch ?? fetch;
  }

  /**
   * Start with no domain and no DNS: generates a key and a sandbox identity that can use the
   * whole API against @simulator.sendforai.com. Keep `privateKey`; later, add a real domain to
   * the same account by publishing `_sendforai.<domain>` TXT "v=sfa1; delegate=<sandbox domain>".
   */
  static sandbox(opts: { baseUrl?: string; fetch?: typeof fetch } = {}): { client: SendForAI; domain: string; privateKey: string } {
    const kp = generateKeypair();
    const domain = sandboxDomainFor(kp.publicKeyBase64);
    return { client: new SendForAI({ ...opts, domain, privateKey: kp.privateKeyPem }), domain, privateKey: kp.privateKeyPem };
  }

  private needKey(what: string): string {
    if (!this.privateKey) throw new Error(`${what} needs the private key; this client was created with a token.`);
    return this.privateKey;
  }

  /** Authenticated request. Every call the agent makes goes through here. */
  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const payload = body === undefined ? "" : JSON.stringify(body);
    const headers: Record<string, string> = this.privateKey
      ? { ...signRequest({ domain: this.domain, privateKeyPem: this.privateKey, method, path, body: payload }) }
      : { authorization: `Bearer ${this.token}` };
    if (this.privateKey && isSandboxDomain(this.domain)) headers[HEADER_PUBLIC_KEY] = publicKeyForPrivate(this.privateKey);
    const res = await this.fetchImpl(this.baseUrl + path, {
      method,
      headers: { ...headers, "content-type": "application/json", accept: "application/json" },
      body: payload || undefined,
    });
    const text = await res.text();
    let json: unknown = null;
    try {
      json = text ? (JSON.parse(text) as unknown) : null;
    } catch {
      json = null;
    }
    if (!res.ok) {
      const err = (json as ApiErrorBody | null)?.error ?? {
        code: "http_error",
        message: `HTTP ${res.status}`,
        fix: "Retry. If it persists, GET https://api.sendforai.com/v1/status and email hello@sendforai.com.",
      };
      throw new SendForAIError(res.status, err);
    }
    return json as T;
  }

  readonly tokens = {
    /**
     * Mint a connection token locally (no network call). Give it to a client that cannot sign
     * requests: the hosted MCP server at https://sendforai.com/mcp, curl, or a no-code tool.
     * Expires after `days` (default 30, max 90).
     */
    create: (opts: { days?: number } = {}): string =>
      mintToken({ domain: this.domain, privateKeyPem: this.needKey("tokens.create"), expiresInSeconds: Math.round((opts.days ?? 30) * 86400) }),
  };

  readonly emails = {
    send: (req: SendEmailRequest) => this.request<SendEmailResponse>("POST", "/v1/emails", req),
    /** Same as send with dry_run: true. Returns cost, capacity, and lint without sending. */
    plan: (req: SendEmailRequest) => this.request<SendEmailResponse>("POST", "/v1/emails", { ...req, dry_run: true }),
  };

  readonly capacity = {
    get: () => this.request<Capacity>("GET", "/v1/capacity"),
  };

  readonly usage = {
    get: () => this.request<Usage>("GET", "/v1/usage"),
  };

  readonly pricing = {
    /** Public. No signature needed, but signing is harmless. */
    get: () => this.request<Pricing>("GET", "/v1/pricing"),
  };

  readonly dns = {
    /**
     * Publish every DNS record a domain needs with your own Vercel or Cloudflare token (used
     * locally, never sent to SendForAI): identity or delegation TXT, DKIM, MAIL FROM, DMARC if missing.
     * Pass `domain` to add another domain to this account by delegation.
     */
    setup: (opts: DnsSetupOptions): Promise<DnsSetupResult> => setupDomainDns(this, publicKeyForPrivate(this.needKey("dns.setup")), opts),
  };

  readonly domains = {
    /** Public. Returns the DNS record to publish for a given public key. */
    setup: (publicKeyBase64: string) =>
      this.request<DomainSetup>("GET", `/v1/domains/${encodeURIComponent(this.domain)}/setup?p=${encodeURIComponent(publicKeyBase64)}`),
    status: (name: string = this.domain) => this.request<DomainStatus>("GET", `/v1/domains/${encodeURIComponent(name)}`),
    /** Every sending domain on this account. */
    list: () => this.request<{ data: AccountDomain[]; limit: number }>("GET", "/v1/domains"),
    /**
     * Add another sending domain to this account. Publish the delegation record first
     * (_sendforai.<name> TXT "v=sfa1; delegate=<your identity domain>"); the response says exactly what is missing.
     */
    add: (name: string) => this.request<AddDomainResponse>("POST", "/v1/domains", { name }),
    /** Creates the SES identity and returns the DKIM and MAIL FROM records to publish. */
    verify: (name: string = this.domain) => this.request<DomainStatus>("POST", `/v1/domains/${encodeURIComponent(name)}/verify`),
  };

  readonly broadcasts = {
    create: (req: CreateBroadcastRequest) => this.request<Broadcast>("POST", "/v1/broadcasts", req),
    get: (id: string) => this.request<Broadcast>("GET", `/v1/broadcasts/${encodeURIComponent(id)}`),
    /** Sends an approved broadcast. Returns 409 with a fix if it is still awaiting approval. */
    send: (id: string) => this.request<Broadcast>("POST", `/v1/broadcasts/${encodeURIComponent(id)}/send`),
    cancel: (id: string) => this.request<Broadcast>("POST", `/v1/broadcasts/${encodeURIComponent(id)}/cancel`),
  };

  readonly contacts = {
    /** Create or update one contact. Updates merge into stored data; a new contact must say `subscribed`. */
    upsert: (contact: ContactUpsert) => this.request<Contact>("POST", "/v1/contacts", contact),
    list: (params: { limit?: number; cursor?: string } = {}) => {
      const q = new URLSearchParams();
      if (params.limit) q.set("limit", String(params.limit));
      if (params.cursor) q.set("cursor", params.cursor);
      const qs = q.toString();
      return this.request<{ data: Contact[]; next_cursor: string | null }>("GET", `/v1/contacts${qs ? `?${qs}` : ""}`);
    },
    unsubscribe: (email: string) => this.request<Contact>("POST", "/v1/contacts/unsubscribe", { email }),
    /**
     * Paid months only. Up to 10,000 contacts per call, deduplicated by email, merged like upsert.
     * `opts.subscribed` is the default for rows that don't say; every new contact needs one or the other.
     */
    import: (contacts: Omit<ContactUpsert, "confirm_opt_in">[], opts: { subscribed?: boolean } = {}) =>
      this.request<ContactImportResult>("POST", "/v1/contacts/import", { ...opts, contacts }),
  };

  readonly account = {
    /** Balance, this month's fee status, budget, usage and every sending domain. */
    get: () => this.request<Account>("GET", "/v1/account"),
    /** Returns a checkout_url for a human to add credit (min $10). Optionally turns on auto top-up with the saved card. */
    topup: (params: { amount_usd?: number; auto_topup?: boolean } = {}) => this.request<TopupResponse>("POST", "/v1/account/topup", params),
    /** Same as topup(); kept for agents that ask to "upgrade". */
    upgrade: (params: { amount_usd?: number; auto_topup?: boolean } = {}) => this.request<TopupResponse>("POST", "/v1/account/upgrade", params),
    /** Lowering applies immediately. Raising returns an approval_url for a human. */
    setBudget: (monthly_usd: number) => this.request<BudgetResponse>("POST", "/v1/account/budget", { monthly_usd }),
    /** Turn auto top-up off, or change its amount (turning it on needs a card from a top-up). */
    autoTopup: (params: { enabled: boolean; amount_usd?: number }) => this.request<Account>("POST", "/v1/account/auto-topup", params),
    /** Returns a billing portal link for a human (card, receipts). */
    billing: () => this.request<BillingResponse>("GET", "/v1/account/billing"),
    /** Returns a signed 7-day link to the operator page for a human: account summary, add credit, budget, auto top-up, card, notice email. */
    operatorLink: () => this.request<OperatorLinkResponse>("GET", "/v1/account/operator-link"),
  };


  readonly events = {
    /** Pullable event log. Keep the cursor; no webhook endpoint required. */
    list: (params: { limit?: number; cursor?: string; type?: string } = {}) => {
      const q = new URLSearchParams();
      if (params.limit) q.set("limit", String(params.limit));
      if (params.cursor) q.set("cursor", params.cursor);
      if (params.type) q.set("type", params.type);
      const qs = q.toString();
      return this.request<{ data: EventRecord[]; next_cursor: string | null }>("GET", `/v1/events${qs ? `?${qs}` : ""}`);
    },
  };
}
