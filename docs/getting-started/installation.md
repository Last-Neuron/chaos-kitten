---
title: Installation
description: Install Chaos Kitten with pipx, pip, npx, Docker or from source, choose optional extras, and check the install with chaos-kitten doctor.
order: 1
---

# Installation

Chaos Kitten needs **Python 3.10, 3.11, 3.12 or 3.13**. It runs on Linux,
macOS and Windows. The Docker image needs nothing but Docker.

> [!NOTE]
> 1.0.0 is not on PyPI, npm or the container registry yet. Until it is,
> [install from source](#from-source).

## pipx (recommended)

[pipx](https://pipx.pypa.io/) installs the `chaos-kitten` command in its own
virtual environment, so it does not clash with your project's packages:

```bash
pipx install chaos-kitten
```

Add extras in brackets, for example the LLM assistant and the demo lab:

```bash
pipx install "chaos-kitten[ai,demo]"
```

To add an extra later, reinstall with `pipx install --force "chaos-kitten[...]"`.

## pip

Use a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install "chaos-kitten[ai]"
```

## npx (Node.js)

If you already have Node.js, the `chaos-kitten` npm package starts the same
scanner without a separate install step:

```bash
npx chaos-kitten --version
```

The package is a small launcher with no dependencies and no install script. It
runs the PyPI release with the same version number through
[uv](https://docs.astral.sh/uv/getting-started/installation/) or, if uv is
missing, pipx, so you need one of the two. uv also fetches Python when you have
none. The `demo` and `mcp` commands add the extra they need. Name any others in
`CHAOS_KITTEN_EXTRAS`:

```bash
CHAOS_KITTEN_EXTRAS=ai npx chaos-kitten scan
```

## Optional extras

The core install scans APIs (including MCP servers and LLM endpoints) and
writes HTML, JSON, SARIF, JUnit and Markdown reports, and serves the dashboard.
Extras add the rest:

| Extra | Adds | Needed for |
| --- | --- | --- |
| `ai` | `anthropic`, `openai` | The [LLM assistant](../guides/llm-assistant.md) (Anthropic, OpenAI or a local Ollama model). |
| `mfa` | `pyotp` | Login flows that need a TOTP code (`totp_secret`). |
| `pdf` | `weasyprint` | PDF reports. WeasyPrint also needs Pango from your OS package manager; see the [WeasyPrint install guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html). |
| `demo` | `flask` | The vulnerable lab started by `chaos-kitten demo`. |
| `mcp` | `mcp` (the MCP Python SDK 2.x) | `chaos-kitten mcp`, the MCP server that lets [coding agents](../guides/coding-agents.md) run scans. Scanning an MCP server (`--mcp /mcp`) does not need it. |
| `all` | all of the above | |

Without an extra, the feature that needs it fails with a message that names
the extra to install. Nothing else is affected.

## Docker

Images for `linux/amd64` and `linux/arm64` are published to the GitHub
Container Registry:

```bash
docker pull ghcr.io/last-neuron/chaos-kitten:1
```

Tags: `1.0.0` (exact), `1.0`, `1`, `latest` and `sha-<commit>`. Pin at least
the major version in CI.

The image's entrypoint is `chaos-kitten`, its working directory is `/work` and
it runs as user `10001`. Mount your project at `/work` and run as your own
user so the reports are yours:

```bash
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD:/work" \
  -e CHAOS_KITTEN_HOME=/work/.chaos-kitten \
  ghcr.io/last-neuron/chaos-kitten:1 \
  scan -c chaos-kitten.yaml
```

`docker stop` and CI job timeouts send SIGTERM. The scan then stops as it does
on Ctrl+C: it writes partial reports and the JSON summary and exits `130`, so
you need no `--init` flag or tini. A second signal abandons the scan. A
container that is killed outright (`docker kill`, out of memory) leaves its
scan listed as `running`. It turns `incomplete` once its heartbeat is 10
minutes old, or at once when the same container restarts.
`chaos-kitten scans delete --force <id>` removes it right away.

The published image contains the core install only. To bake extras in, build
it yourself with the `EXTRAS` build argument:

```bash
docker build --build-arg EXTRAS=ai,mfa -t chaos-kitten:ai .
```

To scan a service on your host from inside the container, use
`--network host` on Linux or `host.docker.internal` on Docker Desktop, and
remember that the target URL must then be in scope (see
[Scope and safety](../guides/scope-and-safety.md)).

## From source

For development or to run unreleased changes:

```bash
git clone https://github.com/Last-Neuron/chaos-kitten.git
cd chaos-kitten
make dev        # creates .venv with uv and installs ".[dev,ai,mfa]" plus pre-commit
make dev EXTRAS=dev,ai,mfa,mcp   # also the MCP server extra (tests/mcp_server)
source .venv/bin/activate
```

Without `make` or `uv`:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,ai,mfa,mcp]"
```

The dashboard is a separate web app. `make dashboard` builds it into
`chaos_kitten/server/static/` (needs Node.js 22). See
[Development](../development.md).

## Check the install

```bash
chaos-kitten doctor
```

`doctor` prints the Python and Chaos Kitten versions, checks the core
dependencies, lists which extras are installed, says whether an LLM provider
is usable, and shows the data directory. Missing extras are information, not
errors: it exits `0` unless the core install is broken. Use `--json` for
machine-readable output and `--no-network` to skip reachability checks.

```bash
chaos-kitten --version
python -m chaos_kitten --version   # same CLI, without the script on PATH
```

## Check where a release came from

Releases are built by a public
[GitHub Actions workflow](https://github.com/Last-Neuron/chaos-kitten/blob/main/.github/workflows/release.yml),
not on anyone's laptop, and no publishing password is stored for PyPI or npm.
Each file carries a signed statement of the commit and workflow that built it:

```bash
gh attestation verify chaos_kitten-1.0.0-py3-none-any.whl --repo Last-Neuron/chaos-kitten
gh attestation verify oci://ghcr.io/last-neuron/chaos-kitten:1.0.0 --repo Last-Neuron/chaos-kitten
npm audit signatures   # in a project that has chaos-kitten installed from npm
```

The [release page](https://github.com/Last-Neuron/chaos-kitten/releases) also
lists a `SHA256SUMS` file.

## Upgrade and uninstall

```bash
pipx upgrade chaos-kitten
pipx uninstall chaos-kitten
```

Scan history lives in the data directory (see
[Environment variables](../reference/environment-variables.md)), not in the
install, so it survives upgrades. Delete that directory to remove it.

Next: [Quickstart](quickstart.md).
