import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { isSandboxDomain, normalizeDomain, parseToken, publicKeyForPrivate } from "@sendforai/sdk";

export interface CliIO {
  env: Record<string, string | undefined>;
  stdout(text: string): void;
  stderr(text: string): void;
  fetch?: typeof fetch;
  homeDir: string;
}

/** An error the CLI raises itself. Printed as {"error":{code,message,fix,details}}. */
export class CliError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly fix: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "CliError";
  }
}

export interface Config {
  domain?: string;
  key_file?: string;
}

export interface Identity {
  domain: string;
  privateKey?: string;
  token?: string;
  /** Path the key was read from; undefined when it came inline from SENDFORAI_PRIVATE_KEY. */
  keyFile?: string;
  publicKey?: string;
  sandbox: boolean;
  auth: "private_key" | "token";
  source: { domain: string; credential: string };
}

const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

export function cleanDomain(input: string): string {
  const d = normalizeDomain(input);
  if (!DOMAIN_RE.test(d)) {
    throw new CliError("invalid_domain", `"${input}" is not a domain name.`, "Pass a bare domain such as example.com (no scheme, no path, no @).");
  }
  return d;
}

export const configDir = (io: CliIO): string => join(io.homeDir, ".sendforai");
export const configPath = (io: CliIO): string => join(configDir(io), "config.json");
export const keyPathFor = (io: CliIO, domain: string): string => join(configDir(io), `${cleanDomain(domain)}.key`);

export function expandPath(io: CliIO, p: string): string {
  if (p === "~") return io.homeDir;
  if (p.startsWith("~/")) return join(io.homeDir, p.slice(2));
  return isAbsolute(p) ? p : resolve(p);
}

export function readConfig(io: CliIO): Config {
  try {
    const parsed = JSON.parse(readFileSync(configPath(io), "utf8")) as Config;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function ensureDir(io: CliIO): void {
  const dir = configDir(io);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
}

export function writeConfig(io: CliIO, config: Config): void {
  ensureDir(io);
  writeFileSync(configPath(io), JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });
  chmodSync(configPath(io), 0o600);
}

/** Writes a new key file with mode 0600. Fails rather than overwrite: an existing key is never replaced. */
export function writeKeyFile(io: CliIO, domain: string, pem: string): string {
  ensureDir(io);
  const path = keyPathFor(io, domain);
  writeFileSync(path, pem, { mode: 0o600, flag: "wx" });
  chmodSync(path, 0o600);
  return path;
}

export function readKeyFile(io: CliIO, path: string, from: string): { pem: string; path: string } {
  const full = expandPath(io, path);
  try {
    return { pem: readFileSync(full, "utf8"), path: full };
  } catch (e) {
    throw new CliError("key_file_unreadable", `Cannot read the private key file ${full} (from ${from}): ${(e as Error).message}`, "Point --key-file or SENDFORAI_PRIVATE_KEY_FILE at a PKCS#8 PEM file, or run `sendforai init <domain>` to create one.", { key_file: full });
  }
}

export function publicKeyOf(pem: string): string {
  try {
    return publicKeyForPrivate(pem);
  } catch {
    throw new CliError("invalid_private_key", "The private key is not a valid PKCS#8 PEM Ed25519 key.", "Use the key file written by `sendforai init` or `sendforai sandbox`. In SENDFORAI_PRIVATE_KEY, newlines may be written as literal \\n.");
  }
}

const MISSING_FIX =
  "No domain yet: run `sendforai sandbox`. Have a domain: run `sendforai init <domain>`. Or set SENDFORAI_DOMAIN and SENDFORAI_PRIVATE_KEY_FILE (or SENDFORAI_TOKEN), or pass --domain and --key-file.";

/**
 * Resolution order: flags (--domain, --key-file), then env (SENDFORAI_DOMAIN, SENDFORAI_PRIVATE_KEY,
 * SENDFORAI_PRIVATE_KEY_FILE, SENDFORAI_TOKEN), then ~/.sendforai/config.json, then ~/.sendforai/<domain>.key.
 */
export function resolveIdentity(io: CliIO, flags: { domain?: string; keyFile?: string }): Identity {
  const env = io.env;
  const config = readConfig(io);
  let privateKey: string | undefined;
  let keyFile: string | undefined;
  let token: string | undefined;
  let credential = "";

  const inline = env["SENDFORAI_PRIVATE_KEY"];
  if (flags.keyFile) {
    const k = readKeyFile(io, flags.keyFile, "--key-file");
    [privateKey, keyFile, credential] = [k.pem, k.path, "flag:--key-file"];
  } else if (inline) {
    privateKey = inline.includes("\\n") ? inline.replace(/\\n/g, "\n") : inline;
    credential = "env:SENDFORAI_PRIVATE_KEY";
  } else if (env["SENDFORAI_PRIVATE_KEY_FILE"]) {
    const k = readKeyFile(io, env["SENDFORAI_PRIVATE_KEY_FILE"], "SENDFORAI_PRIVATE_KEY_FILE");
    [privateKey, keyFile, credential] = [k.pem, k.path, "env:SENDFORAI_PRIVATE_KEY_FILE"];
  } else if (env["SENDFORAI_TOKEN"]) {
    token = env["SENDFORAI_TOKEN"].trim();
    credential = "env:SENDFORAI_TOKEN";
    if (!parseToken(token)) {
      throw new CliError("invalid_token", "SENDFORAI_TOKEN is not a SendForAI connection token.", "Mint one with `sendforai token` on a machine that has the private key; it looks like sfat1.<payload>.<signature>.");
    }
  }

  let domain: string | undefined;
  let domainSource = "";
  if (flags.domain) [domain, domainSource] = [flags.domain, "flag:--domain"];
  else if (env["SENDFORAI_DOMAIN"]) [domain, domainSource] = [env["SENDFORAI_DOMAIN"], "env:SENDFORAI_DOMAIN"];
  else if (token) [domain, domainSource] = [parseToken(token)!.payload.d, "token"];
  else if (config.domain) [domain, domainSource] = [config.domain, "config"];

  if (!domain) {
    throw new CliError("no_identity", "No SendForAI identity is configured: no domain was found in flags, environment, or ~/.sendforai/config.json.", MISSING_FIX);
  }
  domain = cleanDomain(domain);

  if (!privateKey && !token) {
    if (config.key_file && config.domain && normalizeDomain(config.domain) === domain) {
      const k = readKeyFile(io, config.key_file, "~/.sendforai/config.json");
      [privateKey, keyFile, credential] = [k.pem, k.path, "config"];
    } else if (existsSync(keyPathFor(io, domain))) {
      const k = readKeyFile(io, keyPathFor(io, domain), "~/.sendforai");
      [privateKey, keyFile, credential] = [k.pem, k.path, "default_key_file"];
    }
  }
  if (!privateKey && !token) {
    throw new CliError("no_credentials", `No private key or token was found for ${domain}.`, MISSING_FIX, { domain, looked_for: keyPathFor(io, domain) });
  }

  return {
    domain,
    privateKey,
    token: privateKey ? undefined : token,
    keyFile,
    publicKey: privateKey ? publicKeyOf(privateKey) : undefined,
    sandbox: isSandboxDomain(domain),
    auth: privateKey ? "private_key" : "token",
    source: { domain: domainSource, credential },
  };
}
