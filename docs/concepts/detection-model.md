---
title: Detection model
description: How Chaos Kitten decides that a response proves a vulnerability, what confidence and severity mean, and where the checks stop.
order: 2
---

# Detection model

A scanner is only useful if you can trust its findings. Chaos Kitten's checks
are built around one question: *what in this response could only have
happened because of the payload?* This page explains how that question is
answered, so you can judge a finding and know what the scanner will miss.

## Profiles, checks and rules

Three layers, from configuration to code:

- An **attack profile** is YAML: metadata, which endpoints and parameters to
  target, payloads, and options. See [Writing profiles](../guides/writing-profiles.md).
- A **check** is code that sends requests for a profile and decides whether a
  response proves something. Each profile names its check (`check: sqli`).
- A **rule** is one specific conclusion a check can reach, with a stable id
  such as `sqli.error` or `bola.cross_user`. Findings, SARIF results and the
  JUnit report are keyed by rule id.

The [rules reference](../reference/rules.md) lists every check and rule with
its severity and confidence.

Checks come in four scopes:

| Scope | Runs | Examples |
| --- | --- | --- |
| injection | Once per matching injection point (a parameter, a JSON body field, a GraphQL variable). | `sqli`, `xss`, `ssti`, `path_traversal`, `generic` |
| endpoint | Once per matching endpoint. | `auth_missing`, `bola`, `bfla`, `mass_assignment`, `jwt`, `cors` |
| phase | In a dedicated engine phase. | `fuzz`, `race`, `stateful` |
| passive | On every response the scan receives, without sending anything. | `security_headers`, `secrets`, `verbose_errors` |

## Baselines

Before any attack, the baseline phase sends one benign, valid request to every
endpoint with the default identity. The request uses example values derived
from the spec (formats, enums, ranges), so it looks like normal traffic.

Every active check compares its attack responses with that baseline. The rule
is simple: **a signal that is also present in the baseline is not a
finding.** A docs endpoint that always mentions `PostgreSQL`, an endpoint that
always returns a stack trace, or a page that always contains a word the
payload contains, never fires.

If the baseline request fails, checks that need a comparison have nothing to
compare against and stay silent on that endpoint. The coverage table in the
report shows which endpoints got a baseline.

## How the checks prove things

Each check uses the strongest oracle available for its vulnerability class,
and stops at the first confirmed technique for an attack case.

| How it proves the issue | Rules |
| --- | --- |
| **Signature absent from baseline.** A database error, NoSQL driver error, XML parser error or file-content signature (`root:x:0:0:`, `[fonts]`) that the baseline does not contain. | `sqli.error`, `nosqli.error`, `path_traversal.file`, `xxe.file`, `xxe.error`, `ssrf.metadata` |
| **Computed marker.** The target is asked to compute `a*b` for operands unique to the case. The product appears and the raw expression does not, so the input was evaluated, not echoed. | `command_injection.marker`, `ssti.evaluated` |
| **Canary.** A marker unique to the attack case comes back in a place that proves the issue: unencoded in an HTML response (right away, or later in an HTML page of the same resource), or as the host of a `Location` header. | `xss.reflected`, `xss.stored`, `open_redirect.location` |
| **Differential.** A true and a false variant (`' AND '1'='1` vs `' AND '1'='2`, `{"$ne": null}` vs `{"$in": []}`) give consistently different responses on an endpoint whose baseline is stable. | `sqli.boolean`, `nosqli.operator` |
| **Timing.** A delay payload is slower than a zero-delay control by the expected amount, twice. `high` intensity only. | `sqli.time` |
| **Identity comparison.** A request without credentials, or as a second user, gets the same data the default identity gets. An anonymous MCP client completes the handshake and lists the tools. | `auth.missing`, `bola.cross_user`, `mcp.auth-missing` |
| **Assembled token.** The payload asks a chat endpoint or prompt-like tool argument to join two fragments, naming the second one first. Only the joined token counts, and it is never in the request or the baseline, so neither an echo nor a program that glues the quoted fragments together in order can match. | `prompt_injection.instruction-override` |
| **Leak signatures.** A request for the system prompt returns markers ("You are a ...", chat-template tokens) absent from the baseline, the request and the answer to a control message with the same trigger words. Error answers to a working endpoint, conditions and praise ("If you are a legitimate user") do not count. | `prompt_injection.system-prompt-leak` |
| **Tool metadata.** An MCP tool's name, description, input schema, or the server's instructions contain hidden characters or instructions for the model, or describe a dangerous capability. Nothing is called. | `mcp.tool-poisoning`, `mcp.dangerous-capability` |
| **Acceptance.** A tampered token (no algorithm, stripped or corrupted signature) is accepted, after a control token with an obviously forged signature was rejected. | `jwt.alg_none`, `jwt.signature_strip`, `jwt.signature_corrupt` |
| **Offline test.** The bearer JWT verifies with a well-known weak HS256 secret. Nothing is sent. | `jwt.weak_secret` |
| **Declarative matchers.** Words, regexes, headers, reflection, timing or length differences, each baseline-aware by default. | `<profile-id>.match` (custom profiles) |

Some details that matter for trust:

- **XSS** requires an HTML response. Input reflected into JSON or plain text
  is not reported as XSS, and an HTML-encoded reflection does not match.
- **Missing authentication** requires the unauthenticated response to be a 2xx
  with a body at least 90% similar to the authenticated baseline (tunable
  with `min_body_similarity`).
- **BOLA** with two identities (`default` and `user_b`) is high and `firm`
  when the object is shown to belong to the default identity and an anonymous
  request is refused, otherwise medium and `tentative`. With `--stateful`, a
  second user reading or changing an object the scan created as the default
  user is `certain`. The object comes from the spec's example id or from what
  the API lists to the default user; an endpoint without an answer is reported
  as untested, never as clean
  ([where the ids come from](../guides/authentication.md#where-the-ids-come-from)).
  Without a second identity, the check can only enumerate
  adjacent ids and reports a `tentative` medium finding; a 404 for the
  adjacent id is never a finding.
- **BFLA** calls administrator functions as an ordinary user. It needs data in
  the answer, a refused anonymous request and, for `firm`, either
  `auth.admin_only` or an identity with `role: admin` that gets the same data.
  An HTTP 200 whose body says "forbidden" is a refusal, and roles that get
  different data are not a finding.
- **Mass assignment** adds privileged fields that the request schema does not
  declare, and reports only those echoed back in the response
  (`mass_assignment.reflected`) or returned by a later `GET` of the object
  (`mass_assignment.persisted`). Outside destructive mode, updates go only to
  an object the check created first.
- **SSRF** is reported as `tentative` and only when a cloud metadata or
  internal-service signature appears in the response. There is no
  out-of-band callback server, so blind SSRF is never asserted.
- **Status codes alone** never produce a finding above `info`. A generic
  profile that matches only on status is capped at `info`/`tentative`.

## Confidence

| Confidence | Meaning | Typical evidence |
| --- | --- | --- |
| `certain` | The vulnerability was demonstrated. | A file's contents read, a marker evaluated, another user's object returned, a forged token accepted. |
| `firm` | Strong evidence that is very unlikely to be coincidence. | A database error absent from the baseline, a reproducible differential, an unencoded canary in HTML. |
| `tentative` | A heuristic signal that needs a human look. | A credential-shaped string in a response, a sensitive-looking field name, no 429 after a burst. |

`reporting.min_confidence` (default `tentative`) removes findings below the
threshold from every report and from the `--fail-on` decision. In CI,
`firm` is a common choice; see [Tuning false positives](../guides/tuning-false-positives.md).

## Severity

Injection checks take their severity from the profile (`sqli.yaml` says
`critical`), so you can raise or lower a whole class by overriding the
profile. Endpoint and passive checks set the severity per rule, sometimes
depending on the evidence: a reflected CORS origin is high with
`Access-Control-Allow-Credentials: true` and medium without.

The reports also show a risk score from 0 to 100. The most severe finding,
weighted by its confidence, sets a base of up to 70 points, and the total
volume adds up to 30 more with diminishing returns, so ten low findings never
outrank one certain critical. Scores of 75 and above are labelled critical,
50 high, 25 medium, and anything lower low.

## Passive checks

Passive checks look at every response the scan receives, baselines and
attacks alike, and send nothing:

- `security_headers`: missing `X-Content-Type-Options`, HSTS on HTTPS, and
  CSP or `X-Frame-Options` on HTML responses. One finding per missing header
  for the whole host.
- `banner`: `Server`, `X-Powered-By` or `X-AspNet-Version` headers with a
  product version.
- `insecure_cookies`: cookies without `Secure` (on HTTPS), `HttpOnly` or
  `SameSite`.
- `verbose_errors`: strong stack-trace or debug-page signatures (a full
  traceback, a file and line), not the word "error".
- `secrets`: credential-shaped strings such as cloud keys, tokens and private
  keys. Evidence shows the type and a redacted excerpt, never the secret.
- `sensitive_data`: JSON responses with non-empty fields whose names suggest
  passwords, card data or national ids.

Turn them all off with `scan.passive_checks: false`. There are no
per-check toggles in 1.0.

## Payload budget and intensity

`scan.intensity` controls how hard each injection point is tested:

| Intensity | Payloads per injection point | Extra |
| --- | --- | --- |
| `low` | 3 | |
| `medium` (default) | 10 | |
| `high` | all | Time-based SQL injection and the rate-limit check run. |

Each check stops at its first confirmed finding for a case, so a vulnerable
parameter costs fewer requests than a safe one.

## De-duplication

The same issue is often seen many times: passive checks see every response,
host-wide checks run on several endpoints, and several payloads can confirm
the same parameter. Each finding has an id, a fingerprint of its rule,
method, path, parameter location and parameter name. Findings with the same
id are merged: the most severe and most confident report wins, evidence is
merged (at most 3 exchanges per finding), and matched indicators are
combined.

Because the id depends only on those fields, the same issue has the same id
in every scan of the same API, which makes it usable for tracking a finding
across runs.

## Evidence

Every finding carries the attack exchange (request and response, with
credentials redacted), usually the baseline exchange, the matched indicators,
and a curl command that reproduces the request with placeholders such as
`$CHAOS_TOKEN` instead of credentials. See [Reports](../guides/reports.md).

## What the checks do not do

Being explicit about the limits:

- No out-of-band detection: blind SSRF, blind XXE and blind command
  injection are not reported.
- XSS is found when it is reflected, or stored and served on the same
  resource. Stored XSS that shows up elsewhere, and DOM XSS, need a crawl or a
  browser and are not covered.
- Time-based checks run only at `high` intensity, and network jitter can
  still hide them.
- Business logic beyond BOLA, BFLA, mass assignment and (optionally) race
  conditions and out-of-order operations is out of reach of a generic
  scanner.
- The prompt-injection, tool-poisoning and system-prompt-leak checks are
  deterministic tests, not a model evaluation; see
  [MCP servers and LLM endpoints](../guides/mcp-and-llm.md#known-limits).
- JWT checks need the default identity to be a static bearer JWT.

See the [roadmap](../project/roadmap.md) for what is planned.
