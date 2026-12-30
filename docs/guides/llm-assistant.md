---
title: LLM assistant
description: The optional AI assistant. What it can do in a scan, what it sends to Anthropic, OpenAI or a local Ollama model, and what it can never do.
order: 7
---

# LLM assistant

Chaos Kitten works without any LLM. The detectors, the planner and the reports
are deterministic code. The optional assistant adds three things on top:

| Feature | Config | What it does |
| --- | --- | --- |
| Focus | `scan.goal` | Ranks endpoints by relevance to a plain-language goal, so the most relevant ones are tested first. |
| Payload suggestions | `llm.augment_planning` | Suggests up to five extra payloads per injection point, tailored to the parameter. |
| Triage | `llm.triage_findings` | Reviews each finding's evidence. It may lower the confidence of a likely false positive and improve the description and remediation. |

This page is about scans. To have a model read skills, `AGENTS.md` and other agent files, see
[`chaos-kitten smart-audit`](agent-files.md#let-a-model-read-the-files), which also works with
the Claude Code on your computer.

## Set it up

Install the `ai` extra and set an API key:

```bash
pipx install "chaos-kitten[ai]"
export ANTHROPIC_API_KEY=...      # or OPENAI_API_KEY
```

```yaml
llm:
  provider: auto        # none | auto | anthropic | openai | ollama
  # model: ...          # optional, see the defaults below
  max_calls: 50         # hard budget per scan
```

With `provider: auto`, Chaos Kitten uses Anthropic when `ANTHROPIC_API_KEY`
(or `ANTHROPIC_AUTH_TOKEN`) is set and the `anthropic` package is installed,
otherwise OpenAI when `OPENAI_API_KEY` is set and `openai` is installed,
otherwise nothing. `auto` never picks Ollama.

| Provider | Default model | Key |
| --- | --- | --- |
| `anthropic` | `claude-opus-5-5` | `ANTHROPIC_API_KEY` |
| `openai` | `gpt-5.4-mini` | `OPENAI_API_KEY` |
| `ollama` | `llama3.1` | none |

### Local models with Ollama

```yaml
llm:
  provider: ollama
  model: llama3.1
  base_url: http://localhost:11434     # default; /v1 is added if missing
```

Ollama is reached through its OpenAI-compatible API, so the `ai` extra is
still needed. The address is `llm.base_url` when it is set; otherwise the
`OLLAMA_BASE_URL` environment variable is used, and otherwise
`http://localhost:11434`. Ollama is only used with `provider: ollama` (never
picked by `auto`). Any other OpenAI-compatible server works with
`provider: openai` and `base_url`.

### Per run

```bash
chaos-kitten scan --goal "find ways for a normal user to read other users' orders"
chaos-kitten scan --llm-provider ollama
chaos-kitten scan --no-llm
```

`--no-llm` (or `provider: none`, or `max_calls: 0`) turns the assistant off.
The GitHub Action turns it off unless you set `llm-provider`.

## What it can and cannot do

- **Budget.** All features share `llm.max_calls`. At most four calls run at
  once.
- **Never breaks a scan.** A timeout, a bad answer or a provider error means
  the scan continues without that suggestion. After a fatal error (bad key,
  unknown model) or three failures in a row, the assistant switches itself off
  for the rest of the scan.
- **Answers are data.** Every answer is validated against a strict schema;
  anything else is dropped. Model output is never executed or evaluated.
- **Suggested payloads are filtered** before they are sent: no data- or
  system-destroying statements or commands, no real third-party hosts (only
  reserved names such as `example.com`, loopback, cloud metadata addresses and
  your allowed hosts), at most 512 characters. They then go through the same
  scope and safety checks as every other request.
- **Triage can only lower confidence**, from `firm` or `certain` to
  `tentative`. It never removes a finding, never raises or lowers severity and
  never changes evidence. Triaged findings are tagged `ai-triaged`, and
  changed ones `ai-confidence-lowered` or `ai-edited`.
- **Focus reorders, it does not filter.** Endpoints relevant to the goal are
  tested first, so they get the request budget first. Every endpoint is still
  planned.

## What is sent to the provider

Only what each feature needs:

- **Focus:** the goal, and for each endpoint its method, path, summary, tags
  and whether it needs authentication.
- **Payload suggestions:** the endpoint's method, path, summary and
  description; the parameter's name, location, type, schema and example (or
  the body schema); the profile's id, name, description and existing
  payloads.
- **Triage:** the finding's rule, title, category, severity, confidence, CWE,
  endpoint, parameter, payload, description and remediation; the evidence
  summary and matched strings; up to two attack exchanges and the baseline
  (method, URL, request body, status, content type, timing and a response
  excerpt, each body cut to 1,500 characters).

Before anything is sent:

- known credentials, and anything shaped like a private key, JWT, cloud or
  service API key, or bearer/basic credential, are replaced with a placeholder;
- text from the target or the spec is wrapped in a delimited block, with
  control characters removed and the delimiter neutralized, and the model is
  told to treat it as data, not instructions;
- long text is truncated.

Response excerpts from your API can still contain business data. If that must
not leave your network, use a local model through Ollama, or `provider: none`.
