# @sendforai/sdk

Email at cost. 3,000 emails free every month (up to 100 a day, to anyone), plus unlimited simulated test sends to `@simulator.sendforai.com`. In a month you send more, $10 comes from a prepaid balance and every email after the free 3,000 is $0.11 per 1,000 at published cost. An API designed for agents.

## Identity is your domain

There are no API keys. Generate a keypair, publish the public key in DNS, sign requests.

```ts
import { generateKeypair, dnsRecordForKeypair } from "@sendforai/sdk";

const kp = generateKeypair();
console.log(dnsRecordForKeypair("example.com", kp));
// { name: "_sendforai.example.com", type: "TXT", value: "v=sfa1; k=ed25519; p=..." }
// Store kp.privateKeyPem somewhere safe. Publish the record. You now have an account.
```

## Send

```ts
import { SendForAI } from "@sendforai/sdk";

const pp = new SendForAI({ domain: "example.com", privateKey: process.env.SENDFORAI_PRIVATE_KEY! });

const plan = await pp.emails.plan({ from: "hi@example.com", to: "you@example.org", subject: "Hello", markdown: "# Hi\n\nWelcome." });
// plan.cost, plan.capacity, plan.lint — decide before you send

const sent = await pp.emails.send({ from: "hi@example.com", to: "you@example.org", subject: "Hello", markdown: "# Hi\n\nWelcome.", max_cost_usd: 0.01 });
```

Every response carries `cost` and `capacity`. Every error carries a `fix`.

## Broadcasts need a human

```ts
const b = await pp.broadcasts.create({ from: "news@example.com", subject: "September", markdown: "..." });
// b.status === "awaiting_approval"; hand b.approval_url to a person
await pp.broadcasts.send(b.id); // works once approved
```

## Start without a domain

```ts
import { SendForAI } from "@sendforai/sdk";

const { client, domain, privateKey } = SendForAI.sandbox(); // keep privateKey
await client.emails.send({ from: `agent@${domain}`, to: "delivered@simulator.sendforai.com", subject: "Hello", markdown: "It works." });
```

A sandbox identity needs no DNS and can use the whole API, but only reaches `@simulator.sendforai.com`. Add a real domain to the same account later with `client.dns.setup({ provider, domain })` or `client.domains.add(domain)`.

## Connection tokens

For clients that cannot sign each request (curl, other languages, the hosted MCP server at `https://sendforai.com/mcp`):

```ts
const token = sfa.tokens.create({ days: 30 }); // signed locally, max 90 days, nothing stored server-side
// Authorization: Bearer <token>
const viaToken = new SendForAI({ token });
```

Full reference: https://sendforai.com/docs.md
