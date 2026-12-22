/** Shared API types. The server returns exactly these shapes. */

export type Plan = "free" | "member";
export type Stream = "transactional" | "broadcast";

export interface Cost {
  emails: number;
  /** What Amazon charges us for these emails, in USD. */
  ses_usd: number;
  /** What you are billed, in USD. Zero while inside your free emails this month. */
  billed_usd: number;
  /** Free emails left this month after this send. */
  included_remaining: number;
  /** Plain-language explanation of the charge. */
  note: string;
  /** Set when this send starts a paid month: the monthly fee taken from your balance first. */
  month_fee_usd?: number;
}

export interface Capacity {
  domain: string;
  plan: Plan;
  status: "pending" | "verified" | "paused";
  warmup_stage: number;
  daily_cap: number;
  sent_today: number;
  remaining_today: number;
  monthly_cap: number | null;
  sent_this_month: number;
  remaining_this_month: number | null;
  /** ISO timestamp when the daily window resets (UTC midnight). */
  resets_at: string;
}

export interface SendEmailRequest {
  from: string;
  to: string | string[];
  subject: string;
  html?: string;
  text?: string;
  /** Markdown body. Rendered to responsive HTML plus a text part for you. */
  markdown?: string;
  reply_to?: string;
  headers?: Record<string, string>;
  /** Safe to retry: the same key returns the original result. */
  idempotency_key?: string;
  /** Plan without sending. Returns cost, capacity, and lint. */
  dry_run?: boolean;
  /** Refuse if the billed cost would exceed this. */
  max_cost_usd?: number;
  /** Defaults to transactional. Broadcast stream adds List-Unsubscribe. */
  stream?: Stream;
}

export interface LintWarning {
  code: string;
  message: string;
  fix: string;
}

/**
 * Whether the balance and budget cover a planned send. Present on dry runs. When `ok` is false,
 * hand `checkout_url` (add credit) or `approval_url` (raise the budget) to your operator.
 */
export interface Funding {
  ok: boolean;
  balance_usd: number;
  /** Month fee (if this send starts a paid month) plus usage. */
  needed_usd: number;
  balance_after_usd: number;
  budget_remaining_usd: number;
  /** What would stop the real send. */
  blocker?: "balance" | "budget";
  /** Stripe Checkout link for a person to add credit (expires in 24 hours). */
  checkout_url?: string;
  /** Link for a person to raise the monthly budget (expires in 7 days). */
  approval_url?: string;
  /** True when the saved card will be charged automatically to cover the shortfall. */
  auto_topup?: boolean;
  note: string;
}

/** The one thing to do next for this account, if anything. */
export interface NextAction {
  code: "add_domain" | "add_credit" | "raise_budget";
  message: string;
  call: string;
}

export interface SendEmailResponse {
  id: string | null;
  dry_run: boolean;
  status: "sent" | "planned" | "suppressed";
  ses_message_id: string | null;
  recipients: { to: string; status: "accepted" | "suppressed" | "failed"; reason?: string }[];
  cost: Cost;
  capacity: Capacity;
  lint: LintWarning[];
  /** HMAC receipt over (id, recipients, cost, timestamp). Verifiable by the operator. */
  receipt: string | null;
  /** True when every recipient was @simulator.sendforai.com: nothing was delivered or billed. */
  simulated?: boolean;
  /** Dry runs only: whether the balance and budget cover this send, with links to fix it if not. */
  funding?: Funding;
}

export interface DomainSetup {
  domain: string;
  /** Publish this and you have an account. */
  identity_record: { name: string; type: "TXT"; value: string };
  next: string;
}

export interface DomainStatus {
  domain: string;
  identity: { found: boolean; record: string; public_key: string | null };
  ses: {
    status: "not_started" | "pending" | "verified" | "failed";
    dkim_records: { name: string; type: "CNAME"; value: string }[];
    mail_from_records: { name: string; type: "MX" | "TXT"; value: string }[];
  };
  capacity: Capacity | null;
  next: string;
}

export interface Usage {
  domain: string;
  plan: Plan;
  period_start: string;
  period_end: string;
  emails_sent: number;
  included_emails: number;
  included_remaining: number;
  ses_usd: number;
  billed_usd: number;
  /** Straight-line projection to period end. */
  projected_emails: number;
  projected_billed_usd: number;
}

export type BroadcastStatus =
  | "draft"
  | "awaiting_approval"
  | "approved"
  | "rejected"
  | "sending"
  | "sent"
  | "cancelled";

export interface CreateBroadcastRequest {
  from: string;
  subject: string;
  html?: string;
  markdown?: string;
  text?: string;
  /** JSON filter over contact data, e.g. { "plan": "pro" }, or { "tags": ["vip"] } for contacts whose tags include "vip". Omit for all subscribed contacts. */
  filter?: Record<string, string | number | boolean | string[]>;
  /** Default true. A human must click the approval link before it sends. */
  require_approval?: boolean;
  max_cost_usd?: number;
  dry_run?: boolean;
}

export interface Broadcast {
  id: string;
  status: BroadcastStatus;
  from: string;
  subject: string;
  recipient_count: number;
  cost: Cost;
  /** Hand this to a human. Clicking it approves or rejects the send. */
  approval_url: string | null;
  lint: LintWarning[];
  created_at: string;
  approved_at: string | null;
  sent_at: string | null;
  /** Dry runs only: whether the balance and budget cover this broadcast. */
  funding?: Funding;
  /** Present once sending starts. Large broadcasts send in the background and respect the domain's daily cap. */
  progress?: BroadcastProgress;
}

export interface BroadcastProgress {
  sent: number;
  queued: number;
  failed: number;
  cancelled: number;
  /** When the remainder is waiting on tomorrow's daily cap, the time sending resumes. */
  /** When the remainder is waiting (on the hourly pace, the transactional reserve, or tomorrow's daily cap), the time sending resumes. */
  resumes_at: string | null;
}

export interface Contact {
  id: string;
  email: string;
  /** Opted in to broadcasts. Broadcasts also skip anyone in `suppressed`. */
  subscribed: boolean;
  /** Why broadcasts skip this address, if they do: they unsubscribed, bounced, complained, or you suppressed them. */
  suppressed?: "unsubscribe" | "bounce" | "complaint" | "manual" | null;
  data: Record<string, unknown>;
  created_at: string;
  updated_at?: string;
  /** Upsert only: true when this call created the contact. */
  created?: boolean;
  note?: string;
}

/**
 * One contact write. `data` merges into what is stored (null removes a key) unless data_mode is "replace";
 * add_tags / remove_tags edit data.tags. A new contact must say `subscribed`: true only if they opted in to
 * broadcasts, false to store a customer without broadcasting to them.
 */
export interface ContactUpsert {
  email: string;
  data?: Record<string, unknown>;
  data_mode?: "merge" | "replace";
  add_tags?: string[];
  remove_tags?: string[];
  subscribed?: boolean;
  /** Re-subscribe someone who unsubscribed, because they opted in again. */
  confirm_opt_in?: boolean;
}

export interface ContactImportResult {
  imported: number;
  created: number;
  updated: number;
  /** Rows that asked for subscribed: true for someone who had unsubscribed; their data was updated, their opt-out kept. */
  kept_unsubscribed: number;
  deduplicated: number;
}

export interface EventRecord {
  id: string;
  type: string;
  message_id: string | null;
  broadcast_id: string | null;
  data: Record<string, unknown>;
  created_at: string;
}

export interface Pricing {
  currency: "usd";
  updated: string;
  ses_per_1k_usd: number;
  free: {
    monthly_emails: number;
    daily_emails: number;
    domains: number;
    /** Free sends reach anyone, from a verified domain, within the free monthly and daily limits. */
    recipients: "anyone";
    /** Sends to any address at this domain are simulated: free, uncapped, never delivered. */
    simulator_domain: string;
    note: string;
  };
  /** Charged only in months you send more than the free allowance; the first free emails stay free and quiet months cost nothing. */
  member: { monthly_usd: number; included_emails: number; billed: "per_sending_month"; note: string };
  /** Prepaid balance: top up, optionally refill automatically, capped by a human-set monthly budget. */
  prepaid: { min_topup_usd: number; default_auto_topup_usd: number; default_monthly_budget_usd: number; note: string };
  /** Sending domains per account, any plan, no per-domain fee. Soft limit, raised on request. */
  domains_per_account: number;
  /** Rate for every email beyond the included allowance, at published cost. */
  usage_per_1k_usd: number;
  usage_breakdown: { ses_usd: number; ses_tenant_usd: number; card_processing_usd: number; rounding_usd: number; note: string };
  over_1m_per_month: { dedicated_ip_monthly_usd: number; infra_per_1k_over_1m_usd: number; note: string };
  markup: string;
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    /** What to do about it. Written for an agent to act on. */
    fix: string;
    docs?: string;
    details?: Record<string, unknown>;
  };
}


/** A signed link to the operator page, where a person sees the account and manages money. */
export interface OperatorLinkResponse {
  /** Hand this to your operator (a person). Anyone with it can manage this account's money until it expires. */
  url: string;
  expires_at: string;
  fix: string;
}

export interface BillingResponse {
  plan: Plan;
  subscription_status: string | null;
  interval: "month" | "year" | null;
  billing_url: string;
  fix: string;
}

export interface Account {
  id: string;
  /** "member" in a month the $10 fee has been paid; otherwise "free" (the free 3,000 a month, 100 a day). */
  plan: Plan;
  month: string;
  month_fee_paid: boolean;
  balance_usd: number;
  auto_topup: { enabled: boolean; amount_usd: number; card_on_file: boolean };
  budget: { monthly_usd: number; used_usd: number; remaining_usd: number };
  usage: { emails_this_month: number; included_remaining: number };
  identity_domain: string;
  domains: AccountDomain[];
  domain_limit: number;
  /** What to do before sending past the free allowance, or null when nothing is needed. */
  next_action: NextAction | null;
}

export interface AccountDomain {
  name: string;
  /** "identity" signs requests; "delegated" authorizes the identity via DNS. */
  role: "identity" | "delegated";
  status: "pending" | "verified" | "paused";
  ses_status: string;
  warmup_stage: number;
  daily_cap: number;
}

export interface TopupResponse {
  status: "awaiting_payment";
  checkout_url: string;
  expires_at: string;
  amount_usd: number;
  auto_topup: boolean;
  fix: string;
}

export interface BudgetResponse {
  status: "updated" | "awaiting_approval";
  monthly_usd: number;
  /** Raising the budget needs a human: hand this link to your operator. */
  approval_url?: string;
  fix?: string;
}

export interface AddDomainResponse {
  domain: string;
  status: "added" | "awaiting_dns";
  /** The delegation record to publish (when awaiting_dns). */
  record?: DnsKeyRecordLike;
  /** SES records (DKIM, MAIL FROM) to publish so the domain can send. */
  ses?: DomainStatus["ses"];
  fix: string;
}

export interface DnsKeyRecordLike {
  name: string;
  type: "TXT";
  value: string;
}
