#!/usr/bin/env node
import { homedir } from "node:os";
import { run } from "./run.js";

process.exitCode = await run(process.argv.slice(2), {
  env: process.env,
  stdout: (text) => void process.stdout.write(text),
  stderr: (text) => void process.stderr.write(text),
  homeDir: homedir(),
});
