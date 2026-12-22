import { existsSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import {
  dnsProviderFromEnv,
  dnsRecordFor,
  generateKeypair,
  isSandboxDomain,
  parseToken,
  sandboxDomainFor,
  SendForAI,
  SendForAIError,
  type CreateBroadcastRequest,
  type DnsProvider,
  type SendEmailRequest,
} from "@sendforai/sdk";
import { contactsFromCsv, contactsFromJson, type ImportContact } from "./csv.js";
import { helpFor, VERSION } from "./help.js";
import {
  cleanDomain,
  CliError,
  expandPath,
  keyPathFor,
  publicKeyOf,
  readConfig,
  readKeyFile,
  resolveIdentity,
  writeConfig,
  writeKeyFile,
  type CliIO,
  type Identity,
} from "./identity.js";

export { CliError, type CliIO } from "./identity.js";
export { contactsFromCsv, contactsFromJson, parseCsv } from "./csv.js";

const HOSTED_MCP_URL = "https://sendforai.com/mcp";
const SIMULATOR = "delivered@simulator.sendforai.com";

const OPTIONS = {
  help: { type: "boolean", short: "h" },
  version: { type: "boolean", short: "v" },
  domain: { type: "string" },
  "key-file": { type: "string" },
  "base-url": { type: "string" },
  "print-key": { type: "boolean" },
  dns: { type: "boolean" },
  wait: { type: "boolean" },
  from: { type: "string" },
  to: { type: "string", multiple: true },
  subject: { type: "string" },
  markdown: { type: "string" },
  text: { type: "string" },
  html: { type: "string" },
  "markdown-file": { type: "string" },
  "html-file": { type: "string" },
  "text-file": { type: "string" },
  "reply-to": { type: "string" },
  stream: { type: "string" },
  "max-cost": { type: "string" },
  "idempotency-key": { type: "string" },
  "dry-run": { type: "boolean" },
  amount: { type: "string" },
  "auto-topup": { type: "boolean" },
  data: { type: "string" },
  filter: { type: "string" },
  "no-approval": { type: "boolean" },
  name: { type: "string" },
  cursor: { type: "string" },
  type: { type: "string" },
  limit: { type: "string" },
  days: { type: "string" },
  subscribed: { type: "boolean" },
  unsubscribed: { type: "boolean" },
  "add-tag": { type: "string", multiple: true },
  "remove-tag": { type: "string", multiple: true },
  replace: { type: "boolean" },
  "confirm-opt-in": { type: "boolean" },
} as const;

type Values = ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>>["values"];

interface Ctx {
  io: CliIO;
  values: Values;
  args: string[];
  baseUrl?: string;
}

/** --subscribed / --unsubscribed -> { subscribed }. New contacts need one of them (the API says so if missing). */
function subscribedFlag(ctx: Ctx): { subscribed?: boolean } {
  if (ctx.values.subscribed && ctx.values.unsubscribed) throw usage("Pass --subscribed or --unsubscribed, not both.", "contacts");
  if (ctx.values.subscribed) return { subscribed: true };
  if (ctx.values.unsubscribed) return { subscribed: false };
  return {};
}

const usage = (message: string, command: string): CliError =>
  new CliError("invalid_usage", message, `Run \`sendforai ${command} --help\` for usage and examples.`);

function num(name: string, value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  const n = Number(value);
  if (value.trim() === "" || !Number.isFinite(n)) throw new CliError("invalid_argument", `${name} must be a number, got "${value}".`, `Pass a plain number, e.g. ${name} 10.`);
  return n;
}

function json(name: string, value: string | undefined): Record<string, unknown> | undefined {
  if (value === undefined) return undefined;
  try {
    const v = JSON.parse(value) as unknown;
    if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>;
  } catch {
    /* fall through */
  }
  throw new CliError("invalid_argument", `${name} must be a JSON object.`, `Quote it for the shell, e.g. ${name} '{"plan":"pro"}'.`);
}

function readText(io: CliIO, path: string, flag: string): string {
  const full = expandPath(io, path);
  try {
    return readFileSync(full, "utf8");
  } catch (e) {
    throw new CliError("file_unreadable", `Cannot read ${full} (${flag}): ${(e as Error).message}`, "Check the path; relative paths resolve from the current directory.", { path: full });
  }
}

function need(ctx: Ctx, flag: "from" | "subject", command: string): string {
  const v = ctx.values[flag];
  if (!v) throw usage(`--${flag} is required.`, command);
  return v;
}

function clientFor(ctx: Ctx, id: Identity): SendForAI {
  return new SendForAI({ domain: id.domain, privateKey: id.privateKey, token: id.token, baseUrl: ctx.baseUrl, fetch: ctx.io.fetch });
}

function identity(ctx: Ctx): Identity {
  return resolveIdentity(ctx.io, { domain: ctx.values.domain, keyFile: ctx.values["key-file"] });
}

function connect(ctx: Ctx): { id: Identity; client: SendForAI } {
  const id = identity(ctx);
  return { id, client: clientFor(ctx, id) };
}

function needKey(id: Identity, what: string): string {
  if (!id.privateKey) {
    throw new CliError("private_key_required", `${what} needs the private key; this identity is using a connection token.`, "Run it where the key file lives, or set SENDFORAI_PRIVATE_KEY_FILE (or --key-file) instead of SENDFORAI_TOKEN.", { domain: id.domain });
  }
  return id.privateKey;
}

/** Body flags shared by `send` and `broadcasts create`. */
function bodyFrom(ctx: Ctx, command: string): { markdown?: string; html?: string; text?: string } {
  const v = ctx.values;
  const pick = (inline: string | undefined, file: string | undefined, name: string): string | undefined => {
    if (inline !== undefined && file !== undefined) throw usage(`Pass --${name} or --${name}-file, not both.`, command);
    return inline ?? (file !== undefined ? readText(ctx.io, file, `--${name}-file`) : undefined);
  };
  const markdown = pick(v.markdown, v["markdown-file"], "markdown");
  const html = pick(v.html, v["html-file"], "html");
  const text = pick(v.text, v["text-file"], "text");
  if (markdown === undefined && html === undefined && text === undefined) {
    throw usage("A body is required: --markdown, --text, --html, --markdown-file, --html-file or --text-file.", command);
  }
  if (markdown !== undefined && (html !== undefined || text !== undefined)) throw usage("Use --markdown on its own; it renders both the HTML and the text part.", command);
  return { ...(markdown !== undefined ? { markdown } : {}), ...(html !== undefined ? { html } : {}), ...(text !== undefined ? { text } : {}) };
}

function requireProvider(io: CliIO): DnsProvider {
  const provider = dnsProviderFromEnv(io.env, io.fetch);
  if (!provider) {
    throw new CliError(
      "no_dns_provider",
      "No DNS provider token found in the environment.",
      "Set VERCEL_TOKEN (plus VERCEL_TEAM_ID for a team) or CLOUDFLARE_API_TOKEN and run again; SENDFORAI_DNS_PROVIDER=vercel|cloudflare picks one when both are set. With another DNS host, publish the records by hand: `sendforai init <domain>` prints the identity record and `sendforai domains verify` the rest.",
    );
  }
  return provider;
}

function tokenInfo(token: string) {
  const exp = parseToken(token)?.payload.exp;
  return { token, expires_at: exp ? new Date(exp * 1000).toISOString() : null };
}

type Handler = (ctx: Ctx) => Promise<unknown> | unknown;

const commands: Record<string, Handler> = {
  async sandbox(ctx) {
    const { io } = ctx;
    const config = readConfig(io);
    let domain: string;
    let keyFile: string;
    let pem: string;
    let reused = false;
    const existing = config.domain && config.key_file && isSandboxDomain(config.domain) ? expandPath(io, config.key_file) : undefined;
    if (existing && existsSync(existing)) {
      [domain, keyFile, pem, reused] = [cleanDomain(config.domain!), existing, readKeyFile(io, existing, "~/.sendforai/config.json").pem, true];
    } else {
      const kp = generateKeypair();
      domain = sandboxDomainFor(kp.publicKeyBase64);
      pem = kp.privateKeyPem;
      keyFile = writeKeyFile(io, domain, pem);
      writeConfig(io, { ...config, domain, key_file: keyFile });
    }
    const client = new SendForAI({ domain, privateKey: pem, baseUrl: ctx.baseUrl, fetch: io.fetch });
    try {
      await client.account.get();
    } catch (e) {
      if (e instanceof SendForAIError) {
        throw new CliError(e.code, e.message, e.fix, { ...(e.details ?? {}), status: e.status, domain, key_file: keyFile, identity_saved: true });
      }
      throw e;
    }
    return {
      domain,
      key_file: keyFile,
      ...(reused ? { reused: true } : {}),
      ...(!reused && config.domain ? { previous_default_domain: config.domain } : {}),
      ...(ctx.values["print-key"] ? { private_key: pem } : {}),
      next: `Send now: sendforai send --from agent@${domain} --to ${SIMULATOR} --subject Hi --text Hello. Sandbox mail only reaches @simulator.sendforai.com (free, never delivered). To send real mail, add a domain you control to this account: \`sendforai dns setup --domain <yours>\` (with VERCEL_TOKEN or CLOUDFLARE_API_TOKEN set) or \`sendforai domains add <yours>\`.`,
    };
  },

  async init(ctx) {
    const { io } = ctx;
    const raw = ctx.args[0] ?? ctx.values.domain;
    if (!raw) throw usage("init needs a domain: sendforai init <domain>.", "init");
    const domain = cleanDomain(raw);
    if (isSandboxDomain(domain)) throw new CliError("invalid_domain", "Sandbox identities are derived from a key, not initialized by name.", "Run `sendforai sandbox`.");
    const provider = ctx.values.dns ? requireProvider(io) : undefined;
    const config = readConfig(io);
    let keyFile = ctx.values["key-file"] ? expandPath(io, ctx.values["key-file"]) : keyPathFor(io, domain);
    let pem: string;
    let reused = false;
    if (ctx.values["key-file"] || existsSync(keyFile)) {
      pem = readKeyFile(io, keyFile, ctx.values["key-file"] ? "--key-file" : "~/.sendforai").pem;
      reused = true;
    } else {
      pem = generateKeypair().privateKeyPem;
      keyFile = writeKeyFile(io, domain, pem);
    }
    const publicKey = publicKeyOf(pem);
    writeConfig(io, { ...config, domain, key_file: keyFile });
    const record = dnsRecordFor(domain, publicKey);
    const out: Record<string, unknown> = {
      domain,
      key_file: keyFile,
      reused_key: reused,
      ...(config.domain && config.domain !== domain ? { previous_default_domain: config.domain } : {}),
      ...(ctx.values["print-key"] ? { private_key: pem } : {}),
      dns_record: record,
    };
    if (provider) {
      const client = new SendForAI({ domain, privateKey: pem, baseUrl: ctx.baseUrl, fetch: io.fetch });
      const dns = await client.dns.setup({ provider, domain, waitForVerification: Boolean(ctx.values.wait), fetch: io.fetch });
      out["dns"] = dns;
      out["next"] = dns.next;
    } else {
      out["next"] = `Publish the TXT record ${record.name} with the value in dns_record (or run \`sendforai dns setup\` with VERCEL_TOKEN or CLOUDFLARE_API_TOKEN set to publish everything). Then run \`sendforai domains verify\` for the DKIM and MAIL FROM records, and \`sendforai domains status\` to check progress.`;
    }
    return out;
  },

  async dns(ctx) {
    if (ctx.args[0] !== "setup") throw usage("Unknown dns subcommand. Use: sendforai dns setup.", "dns");
    const provider = requireProvider(ctx.io);
    const target = ctx.values.domain ? cleanDomain(ctx.values.domain) : undefined;
    // --domain names the domain to set up; the identity comes from env/config, or is --domain itself when there is none.
    let id: Identity;
    try {
      id = resolveIdentity(ctx.io, { keyFile: ctx.values["key-file"] });
    } catch (e) {
      if (!(e instanceof CliError && e.code === "no_identity" && target)) throw e;
      id = identity(ctx);
    }
    needKey(id, "dns setup");
    const domain = target ?? id.domain;
    if (isSandboxDomain(domain)) {
      throw new CliError("domain_required", "A sandbox identity has no DNS of its own to set up.", "Pass the domain you control: `sendforai dns setup --domain <yours>`. It is added to this account by delegation.", { identity_domain: id.domain });
    }
    return clientFor(ctx, id).dns.setup({ provider, domain, waitForVerification: Boolean(ctx.values.wait), fetch: ctx.io.fetch });
  },

  send(ctx) {
    const v = ctx.values;
    const to = (v.to ?? []).flatMap((t) => t.split(",")).map((t) => t.trim()).filter(Boolean);
    if (to.length === 0) throw usage("--to is required (repeat it or pass a comma list).", "send");
    if (v.stream !== undefined && v.stream !== "transactional" && v.stream !== "broadcast") throw usage("--stream must be transactional or broadcast.", "send");
    const maxCost = num("--max-cost", v["max-cost"]);
    const req: SendEmailRequest = {
      from: need(ctx, "from", "send"),
      to,
      subject: need(ctx, "subject", "send"),
      ...bodyFrom(ctx, "send"),
      ...(v["reply-to"] ? { reply_to: v["reply-to"] } : {}),
      ...(v.stream ? { stream: v.stream } : {}),
      ...(maxCost !== undefined ? { max_cost_usd: maxCost } : {}),
      ...(v["idempotency-key"] ? { idempotency_key: v["idempotency-key"] } : {}),
      ...(v["dry-run"] ? { dry_run: true } : {}),
    };
    return connect(ctx).client.emails.send(req);
  },

  account: (ctx) => connect(ctx).client.account.get(),
  capacity: (ctx) => connect(ctx).client.capacity.get(),
  usage: (ctx) => connect(ctx).client.usage.get(),

  async pricing(ctx) {
    let id: Identity | undefined;
    try {
      id = identity(ctx);
    } catch {
      id = undefined; // pricing is public
    }
    if (id) return clientFor(ctx, id).pricing.get();
    const base = (ctx.baseUrl ?? "https://api.sendforai.com").replace(/\/$/, "");
    const res = await (ctx.io.fetch ?? fetch)(`${base}/v1/pricing`, { headers: { accept: "application/json" } });
    const body = (await res.json().catch(() => null)) as { error?: { code: string; message: string; fix: string } } | null;
    if (!res.ok) throw new SendForAIError(res.status, body?.error ?? { code: "http_error", message: `HTTP ${res.status}`, fix: "Retry in a moment." });
    return body;
  },

  topup(ctx) {
    const amount = num("--amount", ctx.values.amount);
    return connect(ctx).client.account.topup({
      ...(amount !== undefined ? { amount_usd: amount } : {}),
      ...(ctx.values["auto-topup"] ? { auto_topup: true } : {}),
    });
  },

  budget(ctx) {
    const usd = num("budget", ctx.args[0]);
    if (usd === undefined) throw usage("budget needs an amount: sendforai budget <usd>.", "budget");
    return connect(ctx).client.account.setBudget(usd);
  },

  billing: (ctx) => connect(ctx).client.account.billing(),

  operator: (ctx) => connect(ctx).client.account.operatorLink(),

  domains(ctx) {
    const [sub, name] = ctx.args;
    const target = name ? cleanDomain(name) : undefined;
    switch (sub) {
      case "list":
        return connect(ctx).client.domains.list();
      case "add":
        if (!target) throw usage("domains add needs a name: sendforai domains add <name>.", "domains");
        return connect(ctx).client.domains.add(target);
      case "status":
        return connect(ctx).client.domains.status(target);
      case "verify":
        return connect(ctx).client.domains.verify(target);
      default:
        throw usage(sub ? `Unknown domains subcommand "${sub}".` : "domains needs a subcommand: list, add, status or verify.", "domains");
    }
  },

  contacts(ctx) {
    const [sub, arg] = ctx.args;
    switch (sub) {
      case "add": {
        if (!arg) throw usage("contacts add needs an email.", "contacts");
        const v = ctx.values;
        const data = json("--data", v.data) as Record<string, unknown> | undefined;
        return connect(ctx).client.contacts.upsert({
          email: arg,
          ...(data ? { data } : {}),
          ...(v.replace ? { data_mode: "replace" as const } : {}),
          ...(v["add-tag"]?.length ? { add_tags: v["add-tag"] } : {}),
          ...(v["remove-tag"]?.length ? { remove_tags: v["remove-tag"] } : {}),
          ...subscribedFlag(ctx),
          ...(v["confirm-opt-in"] ? { confirm_opt_in: true } : {}),
        });
      }
      case "list": {
        const limit = num("--limit", ctx.values.limit);
        return connect(ctx).client.contacts.list({ limit, cursor: ctx.values.cursor });
      }
      case "unsubscribe":
        if (!arg) throw usage("contacts unsubscribe needs an email.", "contacts");
        return connect(ctx).client.contacts.unsubscribe(arg);
      case "import": {
        if (!arg) throw usage("contacts import needs a file: sendforai contacts import <file.json|file.csv>.", "contacts");
        const text = readText(ctx.io, arg, "import file");
        let contacts: ImportContact[];
        try {
          contacts = /\.json$/i.test(arg) || /^\s*[[{]/.test(text) ? contactsFromJson(text) : contactsFromCsv(text);
        } catch (e) {
          throw new CliError("invalid_import_file", `${arg}: ${(e as Error).message}`, "Use a JSON array of emails or { email, data } objects, or a CSV with a header row that has an email column.");
        }
        if (contacts.length === 0) throw new CliError("invalid_import_file", `${arg} has no contacts.`, "Add at least one row with an email.");
        return connect(ctx).client.contacts.import(contacts, subscribedFlag(ctx));
      }
      default:
        throw usage(sub ? `Unknown contacts subcommand "${sub}".` : "contacts needs a subcommand: add, list, unsubscribe or import.", "contacts");
    }
  },

  broadcasts(ctx) {
    const [sub, id] = ctx.args;
    const v = ctx.values;
    switch (sub) {
      case "create": {
        const maxCost = num("--max-cost", v["max-cost"]);
        const filter = json("--filter", v.filter) as CreateBroadcastRequest["filter"];
        const req: CreateBroadcastRequest & { name?: string } = {
          from: need(ctx, "from", "broadcasts"),
          subject: need(ctx, "subject", "broadcasts"),
          ...bodyFrom(ctx, "broadcasts"),
          ...(v.name ? { name: v.name } : {}),
          ...(filter ? { filter } : {}),
          ...(v["no-approval"] ? { require_approval: false } : {}),
          ...(maxCost !== undefined ? { max_cost_usd: maxCost } : {}),
          ...(v["dry-run"] ? { dry_run: true } : {}),
        };
        return connect(ctx).client.broadcasts.create(req);
      }
      case "get":
      case "send":
      case "cancel":
        if (!id) throw usage(`broadcasts ${sub} needs an id.`, "broadcasts");
        return connect(ctx).client.broadcasts[sub](id);
      default:
        throw usage(sub ? `Unknown broadcasts subcommand "${sub}".` : "broadcasts needs a subcommand: create, get, send or cancel.", "broadcasts");
    }
  },

  events(ctx) {
    const limit = num("--limit", ctx.values.limit);
    return connect(ctx).client.events.list({ limit, cursor: ctx.values.cursor, type: ctx.values.type });
  },

  token(ctx) {
    const { id, client } = connect(ctx);
    needKey(id, "token");
    const t = tokenInfo(client.tokens.create({ days: num("--days", ctx.values.days) }));
    return { ...t, use: { header: `Authorization: Bearer ${t.token}`, mcp_url: HOSTED_MCP_URL } };
  },

  whoami(ctx) {
    const id = identity(ctx);
    return {
      domain: id.domain,
      public_key: id.publicKey ?? parseToken(id.token ?? "")?.payload.p ?? null,
      key_file: id.keyFile ?? null,
      sandbox: id.sandbox,
      auth: id.auth,
      source: id.source,
      base_url: ctx.baseUrl ?? "https://api.sendforai.com",
      ...(id.token ? { token_expires_at: tokenInfo(id.token).expires_at } : {}),
      ...(ctx.values["print-key"] && id.privateKey ? { private_key: id.privateKey } : {}),
    };
  },

  mcp(ctx) {
    const { id, client } = connect(ctx);
    const t = tokenInfo(id.privateKey ? client.tokens.create({ days: num("--days", ctx.values.days) }) : id.token!);
    const local = id.privateKey
      ? {
          mcpServers: {
            sendforai: {
              command: "npx",
              args: ["-y", "@sendforai/mcp"],
              env: {
                SENDFORAI_DOMAIN: id.domain,
                SENDFORAI_PRIVATE_KEY_FILE: id.keyFile ?? "<path to your private key PEM file>",
                ...(ctx.baseUrl ? { SENDFORAI_BASE_URL: ctx.baseUrl } : {}),
              },
            },
          },
        }
      : null;
    return {
      local,
      hosted: { mcpServers: { sendforai: { type: "http", url: HOSTED_MCP_URL, headers: { Authorization: `Bearer ${t.token}` } } } },
      token_expires_at: t.expires_at,
      note: `Paste one of "local" or "hosted" into your MCP client config. local signs every request with the key file and never expires${local ? "" : " (unavailable here: this identity only has a token)"}. hosted needs no install; its token expires at ${t.expires_at}, run \`sendforai mcp\` again for a fresh one.`,
    };
  },
};

function errorBody(e: unknown): Record<string, unknown> {
  if (e instanceof SendForAIError) {
    return { code: e.code, message: e.message, fix: e.fix, details: e.details, status: e.status, ...(e.docs ? { docs: e.docs } : {}) };
  }
  if (e instanceof CliError) return { code: e.code, message: e.message, fix: e.fix, details: e.details };
  const err = e instanceof Error ? e : new Error(String(e));
  const code = (err as { code?: unknown }).code;
  if (typeof code === "string" && code.startsWith("ERR_PARSE_ARGS")) {
    return { code: "invalid_usage", message: err.message.split("\n")[0], fix: "Run `sendforai --help` or `sendforai <command> --help` for the accepted options. A value that starts with - must be written --flag=value." };
  }
  if (err instanceof TypeError && /fetch/i.test(err.message)) {
    const cause = (err as { cause?: { message?: string } }).cause?.message;
    return { code: "network_error", message: `Could not reach the API: ${cause ?? err.message}`, fix: "Check the network and SENDFORAI_BASE_URL / --base-url, then retry." };
  }
  return { code: "cli_error", message: err.message, fix: "Run `sendforai --help`. If this looks like a bug, email hello@sendforai.com with the command you ran." };
}

async function main(argv: string[], io: CliIO): Promise<void> {
  const { values, positionals } = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  if (values.version) return io.stdout(VERSION + "\n");
  let [command, ...args] = positionals;
  let wantHelp = Boolean(values.help) || command === undefined;
  if (command === "help") {
    wantHelp = true;
    command = args[0];
  }
  if (command !== undefined && !Object.hasOwn(commands, command)) {
    throw new CliError("unknown_command", `Unknown command "${command}".`, "Run `sendforai --help` for the list of commands.", { commands: Object.keys(commands) });
  }
  if (wantHelp) return io.stdout(helpFor(command) ?? helpFor()!);
  const baseUrl = values["base-url"] ?? io.env["SENDFORAI_BASE_URL"] ?? undefined;
  const result = await commands[command!]!({ io, values, args, baseUrl: baseUrl || undefined });
  io.stdout(JSON.stringify(result ?? null, null, 2) + "\n");
}

/** Run the CLI. Returns the process exit code: 0 on success, 1 after printing a JSON error to stderr. */
export async function run(argv: string[], io: CliIO): Promise<number> {
  try {
    await main(argv, io);
    return 0;
  } catch (e) {
    io.stderr(JSON.stringify({ error: errorBody(e) }, null, 2) + "\n");
    return 1;
  }
}
