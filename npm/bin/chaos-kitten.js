#!/usr/bin/env node
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { constants } from "node:os";

import { extrasFor, MISSING_RUNNER, requirement, runners } from "../lib/launcher.js";

const SETUP_ERROR = 2; // the scanner's own exit code for usage and config errors

function run({ command, args }) {
  return new Promise((resolve, reject) => {
    // No shell: arguments reach the scanner exactly as typed.
    const child = spawn(command, args, { stdio: "inherit", shell: false });
    // Ctrl+C reaches the scanner through the terminal. It stops cleanly and
    // writes partial reports, so wait for it instead of leaving first.
    const ignore = () => {};
    const forward = (signal) => child.kill(signal);
    process.on("SIGINT", ignore);
    process.on("SIGTERM", forward);
    const done = (settle, value) => {
      process.off("SIGINT", ignore);
      process.off("SIGTERM", forward);
      settle(value);
    };
    child.on("error", (error) => done(reject, error));
    child.on("exit", (code, signal) =>
      done(resolve, code ?? 128 + (constants.signals[signal] ?? 0)),
    );
  });
}

async function main() {
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  );
  const args = process.argv.slice(2);
  const spec = requirement(version, extrasFor(args, process.env));
  for (const runner of runners(spec, args)) {
    try {
      return await run(runner);
    } catch (error) {
      if (error.code !== "ENOENT") throw error; // found, but it could not start
    }
  }
  process.stderr.write(MISSING_RUNNER);
  return SETUP_ERROR;
}

try {
  process.exitCode = await main();
} catch (error) {
  process.stderr.write(`chaos-kitten: ${error.message}\n`);
  process.exitCode = SETUP_ERROR;
}
