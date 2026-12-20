# Chaos Kitten for coding agents

Ready-to-copy files that connect a coding agent to `chaos-kitten mcp`, the
Chaos Kitten MCP server, and tell it to scan, fix and re-scan the API before it
opens a pull request. The full guide is
[docs/guides/coding-agents.md](../../docs/guides/coding-agents.md).

Install the server first:

```bash
pip install 'chaos-kitten[mcp]'   # or: pipx install 'chaos-kitten[mcp]'
chaos-kitten doctor               # the "mcp" extra should be listed as installed
```

## Register the server

| Client | File here | Copy it to |
| --- | --- | --- |
| Claude Code | [`claude-code/mcp.json`](claude-code/mcp.json) | `.mcp.json` in the repository root, or run `claude mcp add --scope project chaos-kitten -- chaos-kitten mcp` |
| Cursor | [`cursor/mcp.json`](cursor/mcp.json) | `.cursor/mcp.json` in the repository (or `~/.cursor/mcp.json`) |
| VS Code | [`vscode/mcp.json`](vscode/mcp.json) | `.vscode/mcp.json` in the repository |

The server reads spec and config files only from its workspace: the directory
it was started in, or `--workspace`. The Cursor and VS Code files pass the
open folder as the workspace.

## Tell the agent to use it

| Agent | File here | Copy its section into |
| --- | --- | --- |
| Claude Code | [`CLAUDE.md`](CLAUDE.md) | `CLAUDE.md` |
| Codex, Cursor, and other agents that read `AGENTS.md` | [`AGENTS.md`](AGENTS.md) | `AGENTS.md` |

Adjust the start command (`uvicorn app.main:app --port 8000`), the port and
the spec path (`openapi.yaml`) to your project.

## Limits are yours, not the agent's

The command line of `chaos-kitten mcp` decides what the agent may scan. Add
options to the `args` list, for example:

```json
"args": [
  "mcp",
  "--allow-target", "api.staging.example.com",
  "--max-requests", "2000",
  "--config", "chaos-kitten.yaml"
]
```

Relative paths such as `chaos-kitten.yaml` are resolved from the directory the
client starts the server in; in Cursor and VS Code you can write
`${workspaceFolder}/chaos-kitten.yaml`.

Without `--allow-target` the agent can scan only loopback and private-network
addresses. Destructive checks need `--allow-destructive`. Tool arguments can
narrow these limits but never widen them. Keep secrets out of these files: put
`${ENV}` references in the `--config` file and set the variables in the
environment the client starts the server in.
