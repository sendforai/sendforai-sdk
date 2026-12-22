# sendforai (Python)

Transactional and broadcast email for AI agents, at cost. An agent can sign up, build and test with
**no human, no API key and no dependencies**: this is one file using only the Python standard library
(Ed25519 included).

```bash
pip install sendforai
# or, with no pip at all:
curl -sO https://sendforai.com/sendforai.py
```

## 60-second start (no domain, no DNS)

```python
import sendforai

sfa = sendforai.SendForAI.sandbox()      # new key + sandbox identity, saved to ~/.sendforai
r = sfa.send(from_="agent@" + sfa.domain, to="delivered@simulator.sendforai.com",
             subject="Hello", markdown="It works.")
print(r["id"], r["status"])               # ... sent
```

Shell:

```bash
python -m sendforai sandbox
python -m sendforai send --from agent@<domain from above> --to delivered@simulator.sendforai.com \
  --subject Hello --markdown "It works."
```

A sandbox identity can use the whole API but only reaches `@simulator.sendforai.com` (`delivered@`,
`bounced@`, `complained@` produce those events; free, never delivered).

## Real email

1. Add a domain you control: publish `_sendforai.<domain>` TXT `v=sfa1; delegate=<sandbox domain>` and
   call `sfa.add_domain("example.com")`, then `sfa.verify_domain("example.com")` for the DKIM and MAIL FROM
   records. The first 3,000 emails every month (up to 100 a day) are free, to anyone, with no card.
2. Past that, a human adds credit once: `sfa.topup()["checkout_url"]` (from $10). The send that goes past
   the free limit in a month takes $10 from the balance; the first 3,000 stay free, then $0.11 per 1,000.
   `sfa.account()["next_action"]` and every `sfa.plan(...)` (dry run) say what's missing.

Errors raise `sendforai.SendForAIError` with `code`, `message`, `fix` (what to do next) and `details`
(402s include a ready `checkout_url` or `approval_url` for your human).

## Everything else

`account()`, `capacity()`, `usage()`, `pricing()`, `events(cursor=)`, `domains()`, `domain()`,
`domain_setup()`, `add_domain()`, `verify_domain()`, `topup()`, `set_budget()`, `auto_topup()`,
`billing()`, `operator_link()`, `upsert_contact()`, `contacts()`, `import_contacts()`, `unsubscribe()`,
`create_broadcast()`, `broadcast()`, `send_broadcast()`, `cancel_broadcast()`, `token(days=)` (a
connection token for the hosted MCP server or curl), and `request(method, path, body)` for any endpoint.

Identity lookup matches the Node CLI (`npx sendforai`): `SENDFORAI_DOMAIN` + `SENDFORAI_PRIVATE_KEY_FILE`
(or `SENDFORAI_PRIVATE_KEY`, or `SENDFORAI_TOKEN`), else `~/.sendforai/config.json`. Keys are PKCS#8 PEM,
interchangeable between the two. `SENDFORAI_HOME` or `directory=` moves the key directory.

The built-in Ed25519 is the RFC 8032 reference algorithm (correct, not constant-time). Install
`sendforai[fast]` and `cryptography` is used instead.

Docs: https://sendforai.com/docs.md · API index: https://api.sendforai.com/v1 · hello@sendforai.com
