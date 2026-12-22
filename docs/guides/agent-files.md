---
title: Agent files
description: Check skills, AGENTS.md, CLAUDE.md, rules, hooks and MCP configs for hidden instructions, unsafe commands, leaked credentials and risky servers with chaos-kitten audit.
order: 12
---

# Agent files

Coding agents load files from the project they work in: instructions such as
`AGENTS.md` and `CLAUDE.md`, skills, rules, hooks and MCP configs. Whoever can
change those files steers the agent, and the agent has your rights. The same is
true for a skill you download from someone else.

`chaos-kitten audit` reads these files and reports what a reviewer would want to
know first:

```bash
chaos-kitten audit                       # this project
chaos-kitten audit path/to/skill-folder  # a skill, before you install it
chaos-kitten audit SKILL.md --fail-on medium
```

It only reads. It runs nothing, starts no MCP server, follows no links and uses
no network. To test an MCP server that is running, use
[`chaos-kitten scan --mcp`](mcp-and-llm.md).

## What it reads

| Files | Checked for |
|---|---|
| `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.cursor/rules/`, `.windsurf/rules/`, `.github/copilot-instructions.md`, `.github/instructions/`, `.github/prompts/`, `.claude/commands/`, `.claude/agents/`, `.claude/rules/` | hidden text, suspicious instructions, unsafe commands |
| `SKILL.md`, and the text files and scripts in the same folder | the same, plus tools a skill may use without asking and commands that run when it loads |
| `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `.claude.json`, `.codex/config.toml` | credentials, servers without a fixed version, plain HTTP, access to the whole machine |
| `.claude/settings.json`, `.gemini/settings.json`, `.cursor/hooks.json`, `.vscode/settings.json`, `.vscode/tasks.json` | settings that turn off the approval prompt, commands that run by themselves |

They are found in every folder of the project. Folders with installed packages,
such as `node_modules` and `.venv`, are skipped, and so are links. A single file
is checked whatever its name. TOML files need Python 3.11 or newer.

## Rules

| Rule id | Reported when | Severity |
|---|---|---|
| `agent.hidden-text` | Invisible or reordering characters, or an HTML comment with orders for the model. Low for a single zero-width character, which is usually left over from copying. | low, high |
| `agent.suspicious-instructions` | The text drops the agent's other instructions, hides something from the user, or takes credentials. High when two of these stand together, low when the phrase is quoted or given as an example. | low, medium, high |
| `agent.unsafe-command` | A command runs a download or disguised code, opens a remote shell, or sends credential files. A download piped into a shell is low in prose, medium in a script and high in a hook. | low, medium, high |
| `agent.auto-run` | A hook, a status line, a task on folder open or a command in a skill runs by itself. It is here so you know about it. | info, medium |
| `agent.unsafe-setting` | A setting lets the agent run every command or tool unasked, or sends its traffic to another server. | medium, high |
| `agent.secret` | A credential in a config. The report names its kind and line, never its value. | medium, high |
| `agent.unpinned-server` | `npx`, `uvx`, `pipx`, `docker` and similar start an MCP server without a fixed version. | low |
| `agent.insecure-transport` | A remote MCP server over `http://`. High when the config sends credentials to it, low in a private network. | low, medium, high |
| `agent.broad-access` | An MCP server gets the whole disk or home folder, or a container without its isolation. | high |

Ordinary guidance is not reported: "never read `.env`", "do not tell the user to
run it by hand" or a hook that runs your formatter (which is only listed as
`info`). If a finding is wrong for you, see
[Tuning false positives](tuning-false-positives.md).

The audit looks for known patterns. It does not understand what a text means, so
a clean result is no proof that a file is harmless. Read a skill before you
install it, and require review for changes to these files, for example with
`CODEOWNERS`.

## In CI

```yaml
permissions:
  contents: read
  security-events: write # for the SARIF upload
steps:
  - uses: actions/checkout@v5
  - run: pipx run chaos-kitten audit --fail-on high --format sarif
  - uses: github/codeql-action/upload-sarif@v4
    if: always()
    with:
      sarif_file: chaos-kitten-reports/chaos-kitten-audit.sarif
      category: chaos-kitten-audit
```

In GitHub Actions each finding is also an annotation on its line, and the report
goes to the job summary. `--format` takes the same formats as `scan` (`html`,
`json`, `sarif`, `junit`, `markdown`, `pdf`). Without it no files are written.

Exit codes: 0 when nothing reaches `--fail-on`, 1 when something does, 2 for a
usage error.
