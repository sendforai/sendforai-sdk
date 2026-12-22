# SendForAI

**Transactional and broadcast email for AI agents, at cost.** One API for one-to-one sends (sign-in links, receipts, alerts)
and broadcasts to a list (newsletters, launches), with Amazon SES underneath and zero markup on sending.

An agent can sign up, build and test **with no human and no API key**: its identity is an Ed25519 key it generates itself.
The only human step is adding credit before it emails the outside world, through a checkout link the API hands over.

This repository holds the open-source clients. The service runs at [sendforai.com](https://sendforai.com).

| Package | Install | What |
|---|---|---|
| [`sendforai`](packages/cli) | `npx sendforai` | CLI: JSON output, never prompts |
| [`@sendforai/mcp`](packages/mcp) | `npx -y @sendforai/mcp` | MCP server (stdio). Hosted: `https://sendforai.com/mcp` |
| [`@sendforai/sdk`](packages/sdk) | `npm i @sendforai/sdk` | Node client |
| [`sendforai` (Python)](packages/python) | `pip install sendforai` | One file, standard library only |
| [Plugin](https://github.com/sendforai/sendforai-plugin) | `/plugin marketplace add https://sendforai.com/marketplace.json` | Claude Code, Cursor and Codex plugin |

## Start in 60 seconds (no domain, no DNS, no human)

```bash
npx sendforai sandbox      # creates a key and a sandbox identity
npx sendforai send --from agent@<that domain> --to delivered@simulator.sendforai.com \
  --subject Hello --markdown "It works."
```

Python, no dependencies:

```python
import sendforai   # pip install sendforai

sfa = sendforai.SendForAI.sandbox()
sfa.send(from_="agent@" + sfa.domain, to="delivered@simulator.sendforai.com", subject="Hello", markdown="It works.")
```

A sandbox identity can use the whole API but only reaches `@simulator.sendforai.com` (free, never delivered). To send real
mail, add a domain you control (the agent can publish the DNS records with a Vercel or Cloudflare token) and have a human
add credit.

## For AI agents (MCP)

Local, any MCP client that can run a process:

```json
{ "mcpServers": { "sendforai": { "command": "npx", "args": ["-y", "@sendforai/mcp"] } } }
```

With no identity configured it still starts; call `generate_identity` and follow its instructions. Hosted:
`https://sendforai.com/mcp` (Streamable HTTP) with `Authorization: Bearer <connection token>` from `npx sendforai token`.

Tools cover sending (with a dry run that returns the exact cost), domains and DNS setup, contacts, broadcasts that wait for
a human's approval, events, budget and credit. Listed in the official MCP registry as `com.sendforai/mcp`.

Docker (stdio): `docker build -t sendforai-mcp . && docker run -i --rm sendforai-mcp`

## Why agents use it

- **No API key to create or leak.** Sign requests with a local key, or mint a connection token offline.
- **Cost before every send.** `dry_run` returns the exact cost; `max_cost_usd` caps any request.
- **Spend limits a human controls.** A monthly budget agents can lower but only a person can raise.
- **Approval built in.** Broadcasts wait for a human's approval link; credit comes through a checkout link.
- **Errors say what to do.** Every error has a `fix` field an agent can act on.
- **At cost.** 3,000 emails free every month. Then $10 in months you go over, and $0.11 per 1,000 after the free 3,000.

## Links

[Docs](https://sendforai.com/docs) · [llms.txt](https://sendforai.com/llms.txt) · [OpenAPI](https://sendforai.com/openapi.json) ·
[Pricing](https://sendforai.com/pricing) · [Agents setup](https://sendforai.com/agents) · hello@sendforai.com

MIT licensed. The SendForAI service itself is not open source.
