---
title: Your first real scan
description: Write a chaos-kitten.yaml for your own API, add credentials, set the scope, run a careful first scan and read the results.
order: 3
---

# Your first real scan

This page takes you from nothing to a useful scan of your own API. Use a
staging or test environment that you are allowed to test, with test accounts
and test data.

You need:

- the API's base URL, for example `https://staging.example.com`;
- an API description: an OpenAPI 2.0/3.0/3.1 file, a Postman collection, or a
  GraphQL schema (see [Inputs](../guides/inputs.md));
- credentials for one test user, and ideally a second one.

## 1. Create a config file

```bash
chaos-kitten init
```

`init` asks for the base URL, the spec, whether the API needs a bearer token
(and which environment variables hold it) and the intensity, and writes a
commented `chaos-kitten.yaml` in the current directory. In scripts, pass
everything as flags:

```bash
chaos-kitten init --yes --target https://staging.example.com --spec ./openapi.yaml
```

`--force` overwrites an existing file. You can also write the file by hand.
The smallest useful config is:

```yaml
version: 1
target:
  base_url: https://staging.example.com
  spec: ./openapi.yaml
```

Relative paths are resolved against the directory you run `chaos-kitten` in.
[`examples/chaos-kitten.example.yaml`](../../examples/chaos-kitten.example.yaml)
lists every key with a comment, and the
[configuration reference](../reference/configuration.md) documents them all.

> [!TIP]
> Add `# yaml-language-server: $schema=https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/schemas/chaos-kitten.schema.json`
> as the first line to get completion and validation in VS Code and other
> editors with the YAML language server.

## 2. Add credentials

Most API bugs hide behind a login. Add an identity named `default` and keep
the secret in an environment variable:

```yaml
auth:
  identities:
    default:
      type: bearer
      token: ${API_TOKEN}
```

```bash
export API_TOKEN='...'   # a token for a test user
```

Add a second, ordinary user as `user_b`. With two identities, Chaos Kitten can
check whether one user can read the other's objects (BOLA), which is the most
common serious API flaw:

```yaml
    user_b:
      type: bearer
      token: ${API_TOKEN_USER_B}
```

Basic auth, API keys, cookies, OAuth2 client credentials and scripted logins
(with TOTP) work too. See [Authentication](../guides/authentication.md).

## 3. Set the scope and the limits

By default Chaos Kitten only talks to the target host, never sends `DELETE`,
and stops after 10,000 requests. Tighten it for a first run:

```yaml
safety:
  exclude_paths:
    - /logout
    - /api/*/billing/*
  max_requests: 2000
  max_duration: 900          # seconds

executor:
  rate_limit: 5              # requests per second
```

`exclude_paths` keeps the scanner away from endpoints that would end your
session or cost money. Read [Scope and safety](../guides/scope-and-safety.md)
before you scan anything shared with other people.

## 4. Run it

Check the plan without sending anything:

```bash
chaos-kitten scan --dry-run
```

A dry run loads the spec, plans every attack and records each request it would
send, but sends none of them and no identity logs in (only a spec given as a
URL is downloaded). It catches spec and config errors early.

Then scan at low intensity first:

```bash
chaos-kitten scan --intensity low
```

`scan` reads `./chaos-kitten.yaml` (or the file in `$CHAOS_KITTEN_CONFIG`, or
`-c path`). Command-line flags override the file, and the file overrides the
defaults. For example, `--max-requests 500` or `--profile sqli` apply to one
run without editing the config.

Exit codes tell scripts what happened: `0` done, `1` findings at or above
`--fail-on`, `2` a config, spec or authentication problem, `3` an incomplete
scan or an endpoint that the two-user test could not answer for. See [Exit codes](../reference/exit-codes.md).

## 5. Read the results

Reports are written to `./chaos-kitten-reports/` as
`chaos-kitten-report.html` and `chaos-kitten-report.json` by default. Choose
other formats with `-f`:

```bash
chaos-kitten scan -f html -f sarif -f markdown -o ./security-reports
```

For each finding, check three things:

1. **Confidence.** `certain` means the problem was demonstrated (for example a
   file was read). `firm` means strong evidence. `tentative` needs a human to
   confirm.
2. **Evidence.** Compare the attack response with the baseline response.
3. **Reproduction.** Run the `curl` command from the report. Credentials in it
   are placeholders such as `$CHAOS_TOKEN`; export your token first.

The status line matters too. A scan that ran out of budget or time ends as
`incomplete` and lists what it skipped.

## 6. Tune and repeat

- Noise from one rule or endpoint? See
  [Tuning false positives](../guides/tuning-false-positives.md).
- Clean at `low`? Run the default `medium`, then `high` before a release.
  `high` adds time-based SQL injection and rate-limit tests, and sends more
  payloads per parameter.
- Only care about some areas? Select profiles:
  `chaos-kitten scan --profile injection --profile bola`. List them with
  `chaos-kitten profiles list`.
- Ready for CI? See [GitHub Actions](../guides/ci/github-actions.md).
