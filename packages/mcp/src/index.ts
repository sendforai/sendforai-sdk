#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.js";

function loadPrivateKey(): string | undefined {
  const inline = process.env["SENDFORAI_PRIVATE_KEY"];
  if (inline) return inline.includes("\\n") ? inline.replace(/\\n/g, "\n") : inline;
  const file = process.env["SENDFORAI_PRIVATE_KEY_FILE"];
  if (file) return readFileSync(file, "utf8");
  return undefined;
}

const server = createServer({
  domain: process.env["SENDFORAI_DOMAIN"],
  privateKey: loadPrivateKey(),
  token: process.env["SENDFORAI_TOKEN"],
  baseUrl: process.env["SENDFORAI_BASE_URL"],
});

await server.connect(new StdioServerTransport());
