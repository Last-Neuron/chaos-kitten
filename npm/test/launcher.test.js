import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { extrasFor, pythonVersion, requirement, runners } from "../lib/launcher.js";

const bin = fileURLToPath(new URL("../bin/chaos-kitten.js", import.meta.url));
const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const posix = { skip: process.platform === "win32" && "uses shell-script stand-ins" };

/** A directory holding stand-ins for uvx or pipx, used as the whole PATH. */
function fakePath(scripts) {
  const dir = mkdtempSync(path.join(tmpdir(), "ck-npm-"));
  for (const [name, body] of Object.entries(scripts)) {
    writeFileSync(path.join(dir, name), `#!/bin/sh\n${body}\n`);
    chmodSync(path.join(dir, name), 0o755);
  }
  return dir;
}

const launch = (args, PATH, env = {}) =>
  spawnSync(process.execPath, [bin, ...args], { env: { PATH, ...env }, encoding: "utf8" });

test("maps npm versions to PyPI versions", () => {
  assert.equal(pythonVersion("1.0.0"), "1.0.0");
  assert.equal(pythonVersion("1.1.0-rc.1"), "1.1.0rc1");
  assert.equal(pythonVersion("2.0.0-b.12"), "2.0.0b12");
});

test("adds only the extras a subcommand needs", () => {
  assert.deepEqual(extrasFor(["mcp"]), ["mcp"]);
  assert.deepEqual(extrasFor(["demo", "--port", "5001"]), ["demo"]);
  assert.deepEqual(extrasFor(["scan", "--demo"]), []);
  assert.deepEqual(extrasFor(["scan", "mcp"]), []);
  assert.deepEqual(extrasFor(["mcp"], { CHAOS_KITTEN_EXTRAS: "ai, mfa,," }), ["ai", "mcp", "mfa"]);
});

test("refuses extras that could change the requirement", () => {
  assert.throws(() => extrasFor([], { CHAOS_KITTEN_EXTRAS: "ai] @ https://x.test" }), /not an extra/);
});

test("always pins the exact version", () => {
  assert.equal(requirement("1.0.0", []), "chaos-kitten==1.0.0");
  for (const runner of runners(requirement("1.0.0", ["mcp"]), ["mcp"])) {
    assert.ok(runner.args.includes("chaos-kitten[mcp]==1.0.0"));
  }
});

test("runs uvx with the arguments untouched and returns its exit code", posix, () => {
  const PATH = fakePath({ uvx: 'printf "%s\\n" "$@"; exit 3' });
  const result = launch(["scan", "--header", "X: a b; $(id)"], PATH);
  assert.equal(result.status, 3);
  assert.deepEqual(result.stdout.trimEnd().split("\n"), [
    "--python", ">=3.10", "--from", `chaos-kitten==${pythonVersion(version)}`,
    "chaos-kitten", "scan", "--header", "X: a b; $(id)",
  ]);
});

test("falls back to pipx", posix, () => {
  const result = launch(["--version"], fakePath({ pipx: 'echo "pipx $1"' }));
  assert.equal(result.status, 0);
  assert.equal(result.stdout, "pipx run\n");
});

test("does not try pipx when uvx ran and failed", posix, () => {
  const result = launch(["scan"], fakePath({ uvx: "exit 1", pipx: "echo no" }));
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
});

test("explains what to install when there is no runner", () => {
  const result = launch(["scan"], fakePath({}));
  assert.equal(result.status, 2);
  assert.match(result.stderr, /Install uv/);
  assert.equal(result.stdout, "");
});

test("passes SIGTERM on and waits for the scanner to finish", posix, async () => {
  const PATH = fakePath({ uvx: 'trap "echo stopped; exit 130" TERM; echo ready; while :; do :; done' });
  const child = spawn(process.execPath, [bin, "scan"], { env: { PATH } });
  let out = "";
  child.stdout.on("data", (chunk) => {
    out += chunk;
    if (String(chunk).includes("ready")) child.kill("SIGTERM");
  });
  const code = await new Promise((resolve) => child.on("close", resolve));
  assert.equal(code, 130);
  assert.match(out, /stopped/);
});
