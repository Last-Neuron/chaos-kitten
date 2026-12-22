<p align="center">
  <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/brand/banner-light.png" width="860" alt="Chaos Kitten: API security testing that knocks things over before attackers do">
</p>

# chaos-kitten

Run [Chaos Kitten](https://chaos-kitten.vercel.app), the open-source security
scanner for REST and GraphQL APIs, MCP servers and LLM endpoints, with `npx`.

Only scan systems you own or have permission to test.

```bash
npx chaos-kitten demo          # terminal 1: a deliberately vulnerable lab on 127.0.0.1:5000
npx chaos-kitten scan --demo   # terminal 2: scan it
```

## What this package is

The scanner is written in Python and published on PyPI. This package is a small
launcher for people who already have Node.js. It runs the PyPI release with the
**same version number**, through [uv](https://docs.astral.sh/uv/) or, if uv is
not installed, [pipx](https://pipx.pypa.io/).

- You need uv or pipx. uv also fetches Python when you have none.
- It has no dependencies and no install script. `npm install` runs no code.
- Arguments, output and exit codes are the scanner's own.

If you use Python, skip the launcher: `pipx install chaos-kitten`.

## Use it from a coding agent

`npx -y chaos-kitten mcp` starts the MCP server that lets Claude Code, Cursor,
VS Code and other clients scan the API they are building:

```json
{
  "mcpServers": {
    "chaos-kitten": { "command": "npx", "args": ["-y", "chaos-kitten", "mcp"] }
  }
}
```

By default the agent can reach only loopback and private-network addresses. See
[Coding agents](https://chaos-kitten.vercel.app/docs/guides/coding-agents/).

## Extras

`mcp` and `demo` pull in what they need. For the other
[optional extras](https://chaos-kitten.vercel.app/docs/getting-started/installation/#optional-extras),
set `CHAOS_KITTEN_EXTRAS`, for example `CHAOS_KITTEN_EXTRAS=ai,mfa`.

## Check where it came from

Releases are built and published by the repository's
[release workflow](https://github.com/Last-Neuron/chaos-kitten/blob/main/.github/workflows/release.yml),
with a provenance statement you can check with `npm audit signatures`.

MIT licensed. Report security problems as described in
[SECURITY.md](https://github.com/Last-Neuron/chaos-kitten/blob/main/SECURITY.md).
