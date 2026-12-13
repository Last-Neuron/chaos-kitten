---
title: Advanced modes
description: Schema-aware fuzzing, stateful CRUD-chain tests and race-condition bursts. What each mode does, when it runs and what it may change.
order: 8
---

# Advanced modes

Three optional engine phases go beyond one-request-at-a-time testing. They are
off by default because they send more traffic, and two of them change state.

> [!NOTE]
> These phases are part of the 1.0 engine and have not been verified against a
> release yet. Flags and rule ids may still change before 1.0.0.

| Mode | Config | Flag | Changes state? |
| --- | --- | --- | --- |
| Fuzzing | `scan.fuzz`, `scan.fuzz_level` | `--fuzz`, `--fuzz-level N` | Like a normal scan (no `DELETE` unless destructive mode). |
| Stateful | `scan.stateful` | `--stateful` | Creates resources; deletes only in destructive mode. |
| Race | `scan.race` | `--race` | Yes. Runs only in destructive mode. |

All three use the same scope, safety, budget and rate limits as the rest of
the scan.

## Fuzzing

```bash
chaos-kitten scan --fuzz --fuzz-level 3
```

Sends schema-aware invalid input to every JSON field and query parameter:
type confusion, boundary numbers, very long strings, Unicode and
right-to-left text, `null`, empty values, deep nesting, a wrong content type
and missing required fields. Bodies are serialized by Chaos Kitten itself, so
odd values reach the server unchanged.

- `fuzz_level` (1 to 5) sets how many inputs are tried per field. Long-string
  sizes grow with the level.
- A finding (`fuzz.unhandled-error`) needs a `5xx` response where the baseline
  was `2xx` or `4xx`. It is `low` severity, or `medium` when the response
  contains a stack trace or database error. One finding per endpoint and
  field.
- Timeouts and client-side errors are not reported as vulnerabilities.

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

- **Cross-user access to fresh objects.** The object created as `default` is
  requested as `user_b`. If `user_b` gets it, that is a certain BOLA finding.
  This catches BOLA on objects that the spec's examples would never reach.
- **Read after delete** (destructive mode only): a deleted object should be
  gone.
- **Out-of-order steps**, only where one step really depends on another.

`PUT` and `PATCH` are only sent to resources the scan created itself, unless
destructive mode is on. Plain reads never produce findings on their own.

## Race conditions

```bash
chaos-kitten scan --race --allow-destructive
```

Sends ten identical requests at the same moment to endpoints that look like
single-use or balance-changing actions, and checks whether more than one
succeeds where only one should.

- Only `POST`, `PUT` and `PATCH` endpoints whose path or summary mentions
  actions such as redeem, coupon, voucher, transfer, withdraw, apply, vote,
  like, purchase, checkout, claim or invite.
- **Only in destructive mode**, because every attempt really executes the
  action. Without it, the endpoints are listed as skipped with the reason.
- A finding (`race.condition`, high, firm) needs more than one `2xx` in the
  burst where a sequential repeat shows the action is single-use (for example
  a `409` the second time).

Run race tests against an environment you can reset, with test accounts and
test balances.
