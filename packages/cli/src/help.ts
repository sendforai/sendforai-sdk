export const VERSION = "0.1.3";

const ROOT = `sendforai ${VERSION} - email API for AI agents. Every command prints JSON to stdout.
Errors print {"error":{code,message,fix,details}} to stderr and exit 1. Nothing ever prompts.

Usage: sendforai <command> [options]

Start
  sandbox                 Create an identity with no domain and no DNS (simulator only)
  init <domain>           Create (or reuse) a key for your domain; --dns publishes the records
  dns setup               Publish all DNS records via VERCEL_TOKEN or CLOUDFLARE_API_TOKEN
  whoami                  Show the identity in use (no network)

Send
  send                    Send an email (--dry-run to plan cost without sending)
  broadcasts <sub>        create | get <id> | send <id> | cancel <id>
  contacts <sub>          add <email> --subscribed|--unsubscribed | list | unsubscribe <email> | import <file>
  events                  Pull delivery events (keep the cursor)

Account
  account                 Balance, budget, usage, domains
  capacity | usage | pricing
  topup                   Checkout link for a human to add credit
  budget <usd>            Set the monthly budget
  billing                 Billing portal link for a human
  operator                Operator page link for a human (see and manage the account)
  domains <sub>           list | add <name> | status [name] | verify [name]

Connect other clients
  token                   Mint a connection token (bearer) for curl or hosted MCP
  mcp                     Print ready-to-paste MCP client config

Global options
  --domain <d>            Identity domain (env SENDFORAI_DOMAIN)
  --key-file <path>       Private key PEM (env SENDFORAI_PRIVATE_KEY_FILE or SENDFORAI_PRIVATE_KEY)
  --base-url <url>        API URL (env SENDFORAI_BASE_URL)
  -h, --help              Help for any command    -v, --version

Identity order: flags, then env (SENDFORAI_DOMAIN, SENDFORAI_PRIVATE_KEY, SENDFORAI_PRIVATE_KEY_FILE,
SENDFORAI_TOKEN), then ~/.sendforai/config.json written by init/sandbox.

Examples
  npx sendforai sandbox
  npx sendforai send --from me@<sandbox domain> --to delivered@simulator.sendforai.com --subject Hi --text Hello
  npx sendforai init example.com --dns
`;

const COMMANDS: Record<string, string> = {
  sandbox: `Usage: sendforai sandbox [--print-key]

Generate a keypair and a sandbox identity (k<hash>.sandbox.sendforai.com). No domain, no DNS.
Saves the key to ~/.sendforai/<domain>.key (0600), writes ~/.sendforai/config.json, and makes one
API call to create the account. Sandbox mail only reaches @simulator.sendforai.com.
Output: { domain, key_file, next }. The private key is printed only with --print-key.

Example
  sendforai sandbox
`,
  init: `Usage: sendforai init <domain> [--dns] [--wait] [--key-file path] [--print-key]

Generate a key for a domain you control (or reuse ~/.sendforai/<domain>.key if it exists; a key is
never overwritten), save it, and make it the default identity.
Output: { domain, key_file, reused_key, dns_record, next }. Publish dns_record as a TXT record.
  --dns     Also publish every record with your DNS token (see: sendforai dns setup --help)
  --wait    With --dns, wait for the domain to verify

Examples
  sendforai init example.com
  VERCEL_TOKEN=... sendforai init example.com --dns --wait
`,
  dns: `Usage: sendforai dns setup [--domain d] [--wait]

Publish every DNS record a domain needs (identity or delegation TXT, DKIM, MAIL FROM, DMARC if
missing) using your own DNS provider token. The token is used locally, never sent to SendForAI.
  Env: VERCEL_TOKEN (+ VERCEL_TEAM_ID) or CLOUDFLARE_API_TOKEN; SENDFORAI_DNS_PROVIDER=vercel|cloudflare
       chooses when both are set.
  --domain d   Domain to set up. Defaults to the identity domain. Any other domain is added to the
               account by delegation. Required when the identity is a sandbox. Here --domain names
               the target; the identity comes from env/config (or --domain itself if there is none).
  --wait       Wait until the domain is verified (can take minutes)
Safe to run again. Requires the private key.

Examples
  CLOUDFLARE_API_TOKEN=... sendforai dns setup
  VERCEL_TOKEN=... sendforai dns setup --domain news.example.org --wait
`,
  send: `Usage: sendforai send --from a@d --to b@x --subject s (--markdown s | --text s | --html s |
                      --markdown-file path | --html-file path | --text-file path) [options]

  --to <addr>              Repeat, or pass a comma list
  --reply-to <addr>
  --stream <s>             transactional (default) | broadcast
  --max-cost <usd>         Refuse if the billed cost would exceed this
  --idempotency-key <k>    Safe retry: the same key returns the original result
  --dry-run                Plan only: cost, capacity and lint, nothing is sent
A body that starts with "-" must be written --text="- like this", or use a file.

Examples
  sendforai send --from me@example.com --to delivered@simulator.sendforai.com --subject Hi --text Hello
  sendforai send --from me@example.com --to a@x.com,b@y.com --subject Report --markdown-file report.md --dry-run
`,
  account: `Usage: sendforai account\n\nBalance, this month's fee status, budget, usage and every sending domain.\n`,
  capacity: `Usage: sendforai capacity\n\nDaily and monthly sending caps and what is left.\n`,
  usage: `Usage: sendforai usage\n\nEmails sent and cost this period, with a projection.\n`,
  pricing: `Usage: sendforai pricing\n\nPublished pricing. Works without an identity.\n`,
  topup: `Usage: sendforai topup [--amount 10] [--auto-topup]

Returns a checkout_url for a human to add prepaid credit (minimum $10).
  --amount <usd>   Amount to add
  --auto-topup     Also refill automatically with the saved card

Example
  sendforai topup --amount 10 --auto-topup
`,
  budget: `Usage: sendforai budget <usd>

Set the monthly budget. Lowering applies immediately; raising returns an approval_url for a human.

Example
  sendforai budget 20
`,
  billing: `Usage: sendforai billing\n\nReturns a billing portal link for a human (card, receipts).\n`,
  operator: `Usage: sendforai operator

Returns a signed link to the operator page, valid 7 days. Hand it to the person who runs this
account: they see balance, budget, domains and recent sends, and can add credit, change the
budget, turn auto top-up on or off, update the card and set the email that gets account notices.
`,
  domains: `Usage: sendforai domains list
       sendforai domains add <name>
       sendforai domains status [name]
       sendforai domains verify [name]

add     Add another sending domain. Publish _sendforai.<name> TXT "v=sfa1; delegate=<identity domain>"
        first (the response says exactly what is missing), or use: sendforai dns setup --domain <name>
status  Identity and SES verification state, with the next step. Defaults to the identity domain.
verify  Create the SES identity and return the DKIM and MAIL FROM records to publish.

Example
  sendforai domains add news.example.org
`,
  contacts: `Usage: sendforai contacts add <email> (--subscribed | --unsubscribed) [--data '{"plan":"pro"}'] [--add-tag t] [--remove-tag t]
       sendforai contacts list [--limit n] [--cursor c]
       sendforai contacts unsubscribe <email>
       sendforai contacts import <file.json|file.csv> [--subscribed | --unsubscribed]

add     Creates or updates one contact. --data MERGES into what is stored (a key set to null is removed;
        --replace swaps the whole object). --add-tag / --remove-tag edit data.tags (repeatable).
        A new contact needs --subscribed (they opted in to your broadcasts) or --unsubscribed (store a
        customer without ever broadcasting to them). On updates, leave both out to keep the current value.
        Someone who unsubscribed is only re-subscribed with --subscribed --confirm-opt-in.
import  JSON: an array of emails or { email, data?, subscribed? } objects.
        CSV: a header row with an email column; every other column goes into data.
        --subscribed / --unsubscribed sets the default for rows that don't say. Updates merge like add;
        people who unsubscribed stay unsubscribed.

Examples
  sendforai contacts add ada@example.com --subscribed --data '{"plan":"pro"}'
  sendforai contacts add buyer@example.com --unsubscribed --add-tag buyer
  sendforai contacts add ada@example.com --add-tag vip --remove-tag trial
  sendforai contacts import newsletter-signups.csv --subscribed
`,
  broadcasts: `Usage: sendforai broadcasts create --from a@d --subject s (--markdown s | --markdown-file path |
                                  --html-file path | --html s | --text s) [options]
       sendforai broadcasts get <id>
       sendforai broadcasts send <id>
       sendforai broadcasts cancel <id>

create options
  --filter <json>      Only contacts whose data matches, e.g. '{"plan":"pro"}' or '{"tags":["vip"]}'. Default: all subscribed
  --max-cost <usd>     Refuse if the billed cost would exceed this
  --no-approval        Skip the human approval link (default: a human must approve)
  --dry-run            Plan only: recipient count, cost and lint
create returns an approval_url to hand to a human; send returns 409 with a fix until it is approved.

Example
  sendforai broadcasts create --from news@example.com --subject "March update" --markdown-file update.md
`,
  events: `Usage: sendforai events [--cursor c] [--type t] [--limit n]

Pull the event log (sent, delivered, bounced, ...). Keep next_cursor and pass it next time.

Example
  sendforai events --type bounced --limit 50
`,
  token: `Usage: sendforai token [--days 30]

Mint a connection token locally (no network call) for clients that cannot sign requests: curl, the
hosted MCP server, no-code tools. Max 90 days. Requires the private key.
Output: { token, expires_at, use: { header, mcp_url } }

Example
  sendforai token --days 7
`,
  whoami: `Usage: sendforai whoami [--print-key]

The identity in use: domain, public key, key_file, sandbox, auth mode. No network call.
`,
  mcp: `Usage: sendforai mcp [--days 30]

Print ready-to-paste MCP client config: "local" (npx -y @sendforai/mcp, signs with your key file)
and "hosted" (https://sendforai.com/mcp with a freshly minted bearer token).
`,
};

export function helpFor(command?: string): string | undefined {
  if (!command) return ROOT;
  return COMMANDS[command];
}
