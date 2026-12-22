// Works out how to start the Python release of Chaos Kitten that matches this
// npm package. No dependencies, no install script, no downloads of its own:
// uv or pipx fetches `chaos-kitten` from PyPI at exactly this version.

/** npm's SemVer to the PEP 440 version on PyPI: 1.1.0-rc.1 -> 1.1.0rc1. */
export function pythonVersion(version) {
  return version.replace(/-(a|b|rc)\.(\d+)$/, "$1$2");
}

/** Extras for this run: what the subcommand needs, plus CHAOS_KITTEN_EXTRAS. */
export function extrasFor(args, env = {}) {
  const extras = new Set();
  // Only the first argument names the subcommand; `scan --demo` needs no extra.
  if (args[0] === "mcp" || args[0] === "demo") extras.add(args[0]);
  for (const raw of (env.CHAOS_KITTEN_EXTRAS ?? "").split(",")) {
    const extra = raw.trim();
    if (!extra) continue;
    if (!/^[a-z][a-z0-9-]*$/.test(extra)) {
      throw new Error(`CHAOS_KITTEN_EXTRAS: ${JSON.stringify(extra)} is not an extra name`);
    }
    extras.add(extra);
  }
  return [...extras].sort();
}

/** The exact requirement to run, e.g. chaos-kitten[mcp]==1.0.0. */
export function requirement(version, extras) {
  const suffix = extras.length ? `[${extras.join(",")}]` : "";
  return `chaos-kitten${suffix}==${pythonVersion(version)}`;
}

/** Ways to start it, in order of preference. uv can also fetch Python itself. */
export function runners(spec, args) {
  return [
    {
      command: "uvx",
      args: ["--python", ">=3.10", "--from", spec, "chaos-kitten", ...args],
    },
    { command: "pipx", args: ["run", "--spec", spec, "chaos-kitten", ...args] },
  ];
}

export const MISSING_RUNNER = `chaos-kitten: this npm package starts the Python scanner through uv or pipx, and neither is installed.

Install uv (it also fetches Python when you have none), then run the same command again:
  https://docs.astral.sh/uv/getting-started/installation/

Or use the container image, which needs only Docker:
  docker run --rm -v "$PWD:/work" ghcr.io/last-neuron/chaos-kitten --help
`;
