import { mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { isSandboxDomain, parseToken, publicKeyForPrivate, sandboxDomainFor, verifySignature, verifyToken } from "@sendforai/sdk";
import { contactsFromCsv, parseCsv, run, type CliIO } from "../src/run.js";

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "sendforai-cli-"));
});
afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

function harness(respond: (call: Call) => { status?: number; body: unknown } = () => ({ body: {} }), env: Record<string, string> = {}) {
  const calls: Call[] = [];
  let out = "";
  let err = "";
  const fakeFetch = (async (url: unknown, init?: RequestInit) => {
    const call: Call = { url: String(url), method: init?.method ?? "GET", headers: (init?.headers ?? {}) as Record<string, string>, body: typeof init?.body === "string" ? init.body : "" };
    calls.push(call);
    const r = respond(call);
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  const io: CliIO = { env, stdout: (t) => void (out += t), stderr: (t) => void (err += t), fetch: fakeFetch, homeDir: home };
  return {
    calls,
    io,
    exec: async (...argv: string[]) => {
      out = "";
      err = "";
      const code = await run(argv, io);
      return { code, out, err, json: () => JSON.parse(out) as Record<string, any>, error: () => (JSON.parse(err) as { error: Record<string, any> }).error };
    },
  };
}

const mode = (path: string) => statSync(path).mode & 0o777;

describe("sandbox", () => {
  it("creates a 0600 key file and config, calls the API once, and never prints the key", async () => {
    const h = harness(() => ({ body: { id: "acct_1" } }));
    const r = await h.exec("sandbox");
    expect(r.code).toBe(0);
    expect(r.err).toBe("");
    const out = r.json();
    expect(isSandboxDomain(out.domain)).toBe(true);
    expect(out.key_file).toBe(join(home, ".sendforai", `${out.domain}.key`));
    expect(out.next).toContain("delivered@simulator.sendforai.com");
    expect(out.next).toContain("sendforai dns setup --domain");
    expect(mode(out.key_file)).toBe(0o600);
    expect(mode(join(home, ".sendforai"))).toBe(0o700);
    const pem = readFileSync(out.key_file, "utf8");
    expect(sandboxDomainFor(publicKeyForPrivate(pem))).toBe(out.domain);
    expect(r.out).not.toContain("PRIVATE KEY");
    expect(JSON.parse(readFileSync(join(home, ".sendforai", "config.json"), "utf8"))).toEqual({ domain: out.domain, key_file: out.key_file });

    expect(h.calls).toHaveLength(1);
    expect(h.calls[0]!.url).toBe("https://api.sendforai.com/v1/account");
    expect(h.calls[0]!.headers["sendforai-domain"]).toBe(out.domain);
    expect(h.calls[0]!.headers["sendforai-public-key"]).toBe(publicKeyForPrivate(pem));

    // A second run reuses the same sandbox instead of minting another identity.
    const again = (await h.exec("sandbox")).json();
    expect(again.domain).toBe(out.domain);
    expect(again.reused).toBe(true);
  });

  it("surfaces an API failure as JSON on stderr with exit 1, keeping the saved identity", async () => {
    const h = harness(() => ({ status: 401, body: { error: { code: "unknown_domain", message: "nope", fix: "do x" } } }));
    const r = await h.exec("sandbox");
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    const e = r.error();
    expect(e).toMatchObject({ code: "unknown_domain", message: "nope", fix: "do x" });
    expect(e.details.status).toBe(401);
    expect(statSync(e.details.key_file).isFile()).toBe(true);
  });

  it("prints the key only with --print-key", async () => {
    const r = await harness().exec("sandbox", "--print-key");
    expect(r.json().private_key).toContain("BEGIN PRIVATE KEY");
  });
});

describe("init", () => {
  it("writes key, config and the DNS record without any network call", async () => {
    const h = harness();
    const out = (await h.exec("init", "Example.com")).json();
    expect(out.domain).toBe("example.com");
    expect(out.reused_key).toBe(false);
    expect(mode(out.key_file)).toBe(0o600);
    const pub = publicKeyForPrivate(readFileSync(out.key_file, "utf8"));
    expect(out.dns_record).toEqual({ name: "_sendforai.example.com", type: "TXT", value: `v=sfa1; k=ed25519; p=${pub}` });
    expect(h.calls).toHaveLength(0);
  });

  it("reuses an existing key and never overwrites it", async () => {
    const h = harness();
    const first = (await h.exec("init", "example.com")).json();
    const pem = readFileSync(first.key_file, "utf8");
    const second = (await h.exec("init", "example.com")).json();
    expect(second.reused_key).toBe(true);
    expect(second.key_file).toBe(first.key_file);
    expect(second.dns_record).toEqual(first.dns_record);
    expect(readFileSync(first.key_file, "utf8")).toBe(pem);
  });

  it("--dns without a provider token fails before touching disk, naming the env vars", async () => {
    const r = await harness().exec("init", "example.com", "--dns");
    expect(r.code).toBe(1);
    expect(r.error().code).toBe("no_dns_provider");
    expect(r.error().fix).toMatch(/VERCEL_TOKEN.*CLOUDFLARE_API_TOKEN/);
    expect(() => statSync(join(home, ".sendforai"))).toThrow();
  });

  it("rejects names that are not domains", async () => {
    const r = await harness().exec("init", "../../etc/passwd");
    expect(r.code).toBe(1);
    expect(r.error().code).toBe("invalid_domain");
  });
});

describe("send", () => {
  it("builds the request body and signs it with the stored key", async () => {
    const h = harness(() => ({ body: { id: "em_1", status: "sent" } }));
    const init = (await h.exec("init", "example.com")).json();
    const r = await h.exec(
      "send", "--from", "me@example.com", "--to", "a@x.com,b@y.com", "--to", "c@z.com", "--subject", "Hi", "--markdown", "# Hello",
      "--reply-to", "r@example.com", "--stream", "broadcast", "--max-cost", "0.5", "--idempotency-key", "k1", "--dry-run",
    );
    expect(r.code).toBe(0);
    expect(r.json()).toEqual({ id: "em_1", status: "sent" });
    expect(r.out).toBe(JSON.stringify({ id: "em_1", status: "sent" }, null, 2) + "\n");
    const call = h.calls[0]!;
    expect(call.method).toBe("POST");
    expect(call.url).toBe("https://api.sendforai.com/v1/emails");
    expect(JSON.parse(call.body)).toEqual({
      from: "me@example.com",
      to: ["a@x.com", "b@y.com", "c@z.com"],
      subject: "Hi",
      markdown: "# Hello",
      reply_to: "r@example.com",
      stream: "broadcast",
      max_cost_usd: 0.5,
      idempotency_key: "k1",
      dry_run: true,
    });
    expect(call.headers["sendforai-domain"]).toBe("example.com");
    expect(call.headers["sendforai-public-key"]).toBeUndefined();
    expect(call.headers["authorization"]).toBeUndefined();
    expect(
      verifySignature({
        publicKeyBase64: publicKeyForPrivate(readFileSync(init.key_file, "utf8")),
        method: "POST",
        path: "/v1/emails",
        timestamp: call.headers["sendforai-timestamp"]!,
        domain: "example.com",
        body: call.body,
        signatureBase64: call.headers["sendforai-signature"]!.replace(/^sfa1=/, ""),
      }),
    ).toBe(true);
  });

  it("reads --markdown-file and honors SENDFORAI_BASE_URL", async () => {
    const h = harness(undefined, { SENDFORAI_BASE_URL: "http://localhost:3000/" });
    await h.exec("init", "example.com");
    const file = join(home, "body.md");
    writeFileSync(file, "# From file\n");
    const r = await h.exec("send", "--from", "me@example.com", "--to", "a@x.com", "--subject", "s", "--markdown-file", file);
    expect(r.code).toBe(0);
    expect(h.calls[0]!.url).toBe("http://localhost:3000/v1/emails");
    expect(JSON.parse(h.calls[0]!.body).markdown).toBe("# From file\n");
  });

  it("requires a body and a recipient", async () => {
    const h = harness();
    await h.exec("init", "example.com");
    const noBody = await h.exec("send", "--from", "me@example.com", "--to", "a@x.com", "--subject", "s");
    expect(noBody.code).toBe(1);
    expect(noBody.error().code).toBe("invalid_usage");
    const noTo = await h.exec("send", "--from", "me@example.com", "--subject", "s", "--text", "x");
    expect(noTo.error().message).toContain("--to");
    expect(h.calls).toHaveLength(0);
  });
});

describe("identity", () => {
  it("missing identity is a JSON error with a fix", async () => {
    const h = harness();
    const r = await h.exec("account");
    expect(r.code).toBe(1);
    expect(r.out).toBe("");
    const e = r.error();
    expect(e.code).toBe("no_identity");
    expect(e.fix).toContain("sendforai sandbox");
    expect(e.fix).toContain("sendforai init <domain>");
    expect(h.calls).toHaveLength(0);
  });

  it("env key with literal \\n beats the config file; flags beat env", async () => {
    const h = harness();
    const a = (await h.exec("init", "a.example.com")).json();
    const b = (await h.exec("init", "b.example.com")).json();
    const pemA = readFileSync(a.key_file, "utf8");
    h.io.env["SENDFORAI_DOMAIN"] = "a.example.com";
    h.io.env["SENDFORAI_PRIVATE_KEY"] = pemA.replace(/\n/g, "\\n");
    const viaEnv = (await h.exec("whoami")).json();
    expect(viaEnv).toMatchObject({ domain: "a.example.com", public_key: publicKeyForPrivate(pemA), key_file: null, sandbox: false, auth: "private_key" });
    const viaFlags = (await h.exec("whoami", "--domain", "b.example.com", "--key-file", b.key_file)).json();
    expect(viaFlags).toMatchObject({ domain: "b.example.com", key_file: b.key_file });
    expect(viaFlags.public_key).not.toBe(viaEnv.public_key);
  });

  it("SENDFORAI_TOKEN authenticates with a bearer header when there is no key", async () => {
    const h = harness();
    await h.exec("init", "example.com");
    const { token } = (await h.exec("token")).json();
    rmSync(join(home, ".sendforai"), { recursive: true });
    h.io.env["SENDFORAI_TOKEN"] = token;
    expect((await h.exec("whoami")).json()).toMatchObject({ domain: "example.com", auth: "token", key_file: null });
    await h.exec("capacity");
    expect(h.calls[0]!.headers["authorization"]).toBe(`Bearer ${token}`);
    const t = await h.exec("token");
    expect(t.code).toBe(1);
    expect(t.error().code).toBe("private_key_required");
  });

  it("unknown commands and options are JSON errors", async () => {
    const h = harness();
    expect((await h.exec("frobnicate")).error().code).toBe("unknown_command");
    expect((await h.exec("account", "--nope")).error().code).toBe("invalid_usage");
  });
});

describe("token and mcp", () => {
  it("token output parses with parseToken and verifies against the key", async () => {
    const h = harness();
    const init = (await h.exec("init", "example.com")).json();
    const out = (await h.exec("token", "--days", "7")).json();
    const parsed = parseToken(out.token);
    expect(parsed?.payload.d).toBe("example.com");
    expect(parsed!.payload.exp - parsed!.payload.iat).toBe(7 * 86400);
    expect(out.expires_at).toBe(new Date(parsed!.payload.exp * 1000).toISOString());
    expect(out.use).toEqual({ header: `Authorization: Bearer ${out.token}`, mcp_url: "https://sendforai.com/mcp" });
    expect(verifyToken(out.token, publicKeyForPrivate(readFileSync(init.key_file, "utf8")))).toBe(true);
    expect(h.calls).toHaveLength(0);
  });

  it("mcp prints local and hosted configs", async () => {
    const h = harness();
    const init = (await h.exec("init", "example.com")).json();
    const out = (await h.exec("mcp")).json();
    expect(out.local.mcpServers.sendforai).toEqual({
      command: "npx",
      args: ["-y", "@sendforai/mcp"],
      env: { SENDFORAI_DOMAIN: "example.com", SENDFORAI_PRIVATE_KEY_FILE: init.key_file },
    });
    const hosted = out.hosted.mcpServers.sendforai;
    expect(hosted.url).toBe("https://sendforai.com/mcp");
    expect(parseToken(hosted.headers.Authorization.replace("Bearer ", ""))?.payload.d).toBe("example.com");
  });
});

describe("contacts import", () => {
  it("parses quoted CSV fields, CRLF and escaped quotes", () => {
    expect(parseCsv('a,b\r\n"x, y","say ""hi"""\n\n1,2')).toEqual([["a", "b"], ["x, y", 'say "hi"'], ["1", "2"]]);
  });

  it("maps the email column and puts the other columns into data", () => {
    expect(contactsFromCsv('﻿Name,Email,plan\n"Lovelace, Ada",ada@example.com,pro\nGrace,grace@example.com,\n,,\n')).toEqual([
      { email: "ada@example.com", data: { Name: "Lovelace, Ada", plan: "pro" } },
      { email: "grace@example.com", data: { Name: "Grace" } },
    ]);
    expect(() => contactsFromCsv("name\nAda\n")).toThrow(/email/);
  });

  it("imports a csv file through the API", async () => {
    const h = harness(() => ({ body: { imported: 2, deduplicated: 0 } }));
    await h.exec("init", "example.com");
    mkdirSync(join(home, "data"));
    const file = join(home, "data", "list.csv");
    writeFileSync(file, "email,plan\na@x.com,pro\nb@y.com,free\n");
    const r = await h.exec("contacts", "import", file);
    expect(r.json()).toEqual({ imported: 2, deduplicated: 0 });
    expect(h.calls[0]!.url).toBe("https://api.sendforai.com/v1/contacts/import");
    expect(JSON.parse(h.calls[0]!.body)).toEqual({ contacts: [{ email: "a@x.com", data: { plan: "pro" } }, { email: "b@y.com", data: { plan: "free" } }] });
    await h.exec("contacts", "import", file, "--subscribed");
    expect(JSON.parse(h.calls[1]!.body).subscribed).toBe(true);
  });
});

describe("contacts add", () => {
  it("sends consent, merge and tag options", async () => {
    const h = harness(() => ({ body: {} }));
    await h.exec("init", "example.com");
    await h.exec("contacts", "add", "buyer@x.com", "--unsubscribed", "--add-tag", "buyer", "--add-tag", "2026", "--remove-tag", "lead");
    expect(JSON.parse(h.calls[0]!.body)).toEqual({ email: "buyer@x.com", add_tags: ["buyer", "2026"], remove_tags: ["lead"], subscribed: false });
    await h.exec("contacts", "add", "ada@x.com", "--subscribed", "--confirm-opt-in", "--data", '{"plan":"pro"}', "--replace");
    expect(JSON.parse(h.calls[1]!.body)).toEqual({ email: "ada@x.com", data: { plan: "pro" }, data_mode: "replace", subscribed: true, confirm_opt_in: true });
    await h.exec("contacts", "add", "ada@x.com", "--data", '{"name":null}');
    expect(JSON.parse(h.calls[2]!.body)).toEqual({ email: "ada@x.com", data: { name: null } });
  });

  it("refuses --subscribed with --unsubscribed", async () => {
    const h = harness();
    await h.exec("init", "example.com");
    const r = await h.exec("contacts", "add", "a@x.com", "--subscribed", "--unsubscribed");
    expect(r.code).not.toBe(0);
    expect(h.calls).toHaveLength(0);
  });
});

describe("help", () => {
  it("prints plain-text usage for the root and for each command", async () => {
    const h = harness();
    const root = await h.exec("--help");
    expect(root.code).toBe(0);
    expect(root.out).toContain("Usage: sendforai <command>");
    for (const c of ["sandbox", "init", "dns", "send", "account", "capacity", "usage", "pricing", "topup", "budget", "billing", "domains", "contacts", "broadcasts", "events", "token", "whoami", "mcp"]) {
      const r = await h.exec(c, "--help");
      expect(r.code).toBe(0);
      expect(r.out).toContain(`Usage: sendforai ${c}`);
    }
    expect(h.calls).toHaveLength(0);
  });
});
