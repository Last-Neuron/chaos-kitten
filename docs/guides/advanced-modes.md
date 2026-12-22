---
title: Advanced modes
description: Schema-aware fuzzing, stateful CRUD-chain tests and race-condition bursts. What each mode does, when it runs and what it may change.
order: 8
---

# Advanced modes

Three optional engine phases go beyond one-request-at-a-time testing. They are
off by default because they send more traffic, and two of them change state.

| Mode | Config | Flag | Changes state? |
| --- | --- | --- | --- |
| Fuzzing | `scan.fuzz`, `scan.fuzz_level` | `--fuzz`, `--fuzz-level N` | Like a normal scan: invalid values go into creates, and into updates of objects the scan created; destructive-looking operations are skipped. |
| Stateful | `scan.stateful` | `--stateful` | Creates resources; updates only its own; deletes only in destructive mode. |
| Race | `scan.race` | `--race` | Yes. Runs only with `--allow-destructive`. |

All three use the same scope, safety, budget and rate limits as the rest of
the scan. What the default non-destructive mode does and does not prevent is
listed in [Scope and safety](scope-and-safety.md#what-non-destructive-means).

On the bundled lab (`chaos-kitten scan --demo` plus the flag), each mode found
what it is meant to find, with no false positives on the lab's control
endpoints:

| Run | Findings | Requests | Time |
| --- | --- | --- | --- |
| Default scan | 27 | 1,418 | 28 s |
| `--fuzz --fuzz-level 3` | 35 (8 `fuzz.unhandled-error`) | 1,919 | 38 s |
| `--stateful` | 28 (1 more `bola.cross_user`: notes can be changed too) | 1,432 | 28 s |
| `--race --allow-destructive` | 28 (1 `race.condition`, coupon redeem) | 1,505 | 30 s |

## Fuzzing

```bash
chaos-kitten scan --fuzz --fuzz-level 3
```

Sends schema-aware invalid input to every path, query, form and JSON field
and every GraphQL variable: type confusion, boundary and overflowing numbers,
very long strings, Unicode edge cases (right-to-left overrides, zero-width
characters, a lone surrogate), NUL and control characters, `null`, empty
values, deep nesting, values outside the schema's `enum`, range, length or
format, and missing required fields. A few whole-body probes follow
(malformed JSON, a wrong content type, an empty body). Bodies are serialized
by Chaos Kitten itself, so odd values reach the server unchanged. The values
are fixed, not random: the same scan sends the same requests.

- `fuzz_level` (1 to 5) sets how many inputs are tried per field, how many
  fields and probes per endpoint, and how large long strings and deep
  structures get.
- A finding (`fuzz.unhandled-error`) needs a `5xx` (other than `501`, `503`
  or `505`) that happens again when the same input is re-sent, while the
  endpoint's benign request still answers below `500` right afterwards. It is
  `low` severity, or `medium` when the response leaks a stack trace or a
  database error that the baseline does not contain. One finding per endpoint
  and field.
- An input that times out twice while the benign request stays fast is
  reported as `fuzz.slow-response` (info, tentative). Other timeouts and
  client-side errors are never findings.
- Operations that look destructive are fuzzed only in destructive mode, and
  even then the id in a `DELETE` path is never mutated.
- Outside destructive mode, `PUT` and `PATCH` operations are fuzzed on a
  resource the scan first creates with the collection's `POST`, never on the
  spec's example id, and that resource's id is never mutated. Without such a
  `POST` they are skipped, as are GraphQL mutations that change existing
  data. The coverage notes say why.

Fuzzing finds robustness bugs and information leaks, which are often the
first sign of a real vulnerability. Expect it to multiply the request count:
raise `safety.max_requests` accordingly.

## Stateful testing

```bash
chaos-kitten scan --stateful
```

Builds create-read-update-delete chains from the spec: `POST /orders` creates
an order, then `GET`, `PUT` and `PATCH /orders/{id}` use the id from the
create response. With that, it checks:

- **Cross-user access to fresh objects** (needs a second identity such as
  `user_b`). The object created as `default` is read as `user_b`; then
  `user_b` writes a canary into it with `PUT` or `PATCH`. If `user_b` gets the
  object, or the owner reads the canary back, that is a `bola.cross_user`
  finding with `certain` confidence. This catches BOLA on objects that the
  spec's examples would never reach.
- **Out-of-order steps**, only where one step really depends on another: a
  dependent `POST` (`POST /orders/{id}/approve`) sent for an id that was never
  created must not succeed (`stateful.out-of-order`).
- **Read after delete** (destructive mode only): the scan deletes the object
  it created, and it should then be gone (`stateful.read-after-delete`).

`GET` and `POST` are always sent. `PUT` and `PATCH` go only to resources the
scan created itself, unless destructive mode is on, and `DELETE` only in
destructive mode and only to the scan's own resources. Plain reads never
produce findings on their own. GraphQL operations are not chained.

## Race conditions

```bash
chaos-kitten scan --race --allow-destructive
```

Sends ten identical requests at the same moment to endpoints that look like
single-use or balance-changing actions, and checks whether more than one
succeeds where only one should.

- Only `POST`, `PUT` and `PATCH` endpoints whose path, operation id or
  summary names an action such as redeem, coupon, voucher, transfer,
  withdraw, apply, vote, like, purchase, checkout, claim or invite.
- The burst size is the `race` profile's `options.burst` (default 10).
- **Only in destructive mode**, because every attempt really executes the
  action. Without it, the endpoints are listed as skipped with the reason.
- A finding (`race.condition`, high, firm) needs more than one `2xx` in the
  burst where a sequential repeat shows the action is single-use (for example
  a `409` the second time).

Run race tests against an environment you can reset, with test accounts and
test balances.
