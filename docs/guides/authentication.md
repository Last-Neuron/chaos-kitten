---
title: Authentication
description: Configure identities (bearer, basic, API key, cookie, OAuth2 client credentials, scripted login with TOTP) a second user for BOLA checks and an administrator for BFLA checks.
order: 1
---

# Authentication

Chaos Kitten sends requests as one or more **identities**, defined under
`auth.identities` in `chaos-kitten.yaml`. Each identity has a name and a
`type`.

- `default` is used for normal requests and baselines.
- The first other identity (by convention `user_b`) enables the cross-user
  BOLA check: it tries to read objects that belong to `default`.
- An identity with `role: admin` is an administrator. It confirms which
  functions the others must not be able to call, and is never the second user.
- The missing-authentication check sends requests with no identity at all.

Keep secrets out of the file with `${ENV_VAR}` references. If a required
secret's variable is unset, the config does not validate, so a missing token
is an error and not a silent anonymous scan.

## Identity types

### Bearer token

```yaml
auth:
  identities:
    default:
      type: bearer
      token: ${API_TOKEN}
```

Sent as `Authorization: Bearer <token>`. For a one-off run, `--token` sets the
`default` bearer token from the command line.

### Basic

```yaml
    default:
      type: basic
      username: alice
      password: ${ALICE_PASSWORD}
```

### API key

```yaml
    default:
      type: api_key
      name: X-API-Key
      value: ${API_KEY}
      location: header        # header | query | cookie
```

### Static cookies

```yaml
    default:
      type: cookie
      cookies:
        session: ${SESSION_COOKIE}
```

### OAuth2 client credentials

```yaml
    service:
      type: oauth2_client_credentials
      token_url: https://auth.example.com/oauth/token
      client_id: chaos-kitten
      client_secret: ${OAUTH_CLIENT_SECRET}
      scope: "read write"
```

The client secret is sent in the form body (`client_secret_post`). The token
is cached until 30 seconds before it expires (one hour if the server does not
say). `token_url` may be on another host, for example your identity provider,
but never on a cloud metadata address.

### Scripted login

For APIs where you post a username and password and get a token back:

```yaml
    default:
      type: login
      login:
        method: POST
        path: /api/login
        body:
          username: alice
          password: ${ALICE_PASSWORD}
        token_path: data.access_token     # where the token is in the JSON response
        header_name: Authorization
        header_prefix: "Bearer "
```

- The body is sent as JSON to `path`, which is relative to `target.base_url`
  and must be in scope. The login request follows the scan's
  [safety rules](scope-and-safety.md): it is never sent to a path in
  `safety.exclude_paths` and, in non-destructive mode, never as `DELETE` or
  `PURGE`. A refused login fails the scan.
- `token_path` is a dot path into the JSON response. A leading `$.` and list
  indexes (`items.0.token`) are allowed.
- Session cookies set by the login response are kept too, so cookie-based
  logins work without a `token_path` match. If the response has neither a
  token nor a cookie, the login fails.
- Non-secret `target.headers` are sent with the login request.

#### MFA with TOTP

Install the `mfa` extra and add the identity's base32 TOTP secret:

```yaml
    default:
      type: login
      login:
        path: /api/login
        body: {username: alice, password: "${ALICE_PASSWORD}"}
        totp_field: otp                   # defaults to "code"
      totp_secret: ${ALICE_TOTP_SECRET}
```

A fresh code is generated for every login.

## Two users for BOLA

Broken object level authorization (OWASP API1) is the classic API bug: user
B reads user A's order by changing an id. To test it properly, give Chaos
Kitten two ordinary users:

```yaml
auth:
  identities:
    default:
      type: bearer
      token: ${ALICE_TOKEN}
    user_b:
      type: bearer
      token: ${BOB_TOKEN}
```

The BOLA check fetches an object as `default`, then fetches the same object as
`user_b`. If `user_b` gets the same data back, that is a `bola.cross_user`
finding: high and `firm` when the response shows the object belongs to
`default` and an anonymous request for it is refused, otherwise medium and
`tentative` (it may be data every user may read). The stateful phase
(`--stateful`) proves it on objects the scan created itself and reports
`certain`. Without a second identity, the check can only try neighbouring ids
(`bola.enumeration`, `tentative`), which cannot prove who owns what.

### Where the ids come from

You do not have to put real ids in the spec. The check starts with the spec's example
id. When that object does not exist, or nothing shows whose it is, it looks for one of
`default`'s own, with `GET` requests to operations that you did not exclude:

1. the user's own id from `GET /me` and similar, for paths such as `/users/{id}`;
2. the pages that list the objects, such as `GET /orders` for `/orders/{id}`;
3. the object that the scan's own `POST /orders` created.

It tries at most three objects per endpoint. An object counts as `default`'s own when it
carries that user's id, name or e-mail address (from `GET /me` or a JWT), or when the scan
created it and the API does not list it to `user_b`. Without a `GET /me`, an owner field
such as `owner_id` counts too, when it is the same on everything listed to `default` and
different on everything listed to `user_b`, with at least two objects each. What the API
lists to both users, with no owner in it, is shared and not reported.

### Endpoints without an answer

When the check cannot test an endpoint, or cannot tell whose object it read, the console,
every report and `--json-output` say so, with the reason. With `--fail-on` set, the scan
then exits `3`, because no finding there is not a pass. What helps:

- Give `default` some data: one order is enough.
- Add an example id to the spec that belongs to `default`.
- Check the credentials of `user_b`: expired ones are refused everywhere.
- List what every signed-in user may read, and it is not tested for BOLA:

  ```yaml
  auth:
    shared: ["GET /products/*"]
  ```

- Or let the build pass anyway with `reporting.fail_on_untested: false`.

`PUT`, `PATCH` and `POST` on somebody's object are named too, but never fail the build:
safe mode leaves them out on purpose. `--stateful` tests updates on an object it made.

Use two users with the same role. An admin as `user_b` reads everything by
design and makes every object look vulnerable. Give it `role: admin` instead.

## An administrator for BFLA

Broken function level authorization (OWASP API5) is the other classic: the API
checks that a caller is signed in, but not whether they may use an administrator
function. The `bfla` check calls such functions as an ordinary user. Tell it who
the administrator is, and which functions are for administrators:

```yaml
auth:
  identities:
    default:
      type: bearer
      token: ${ALICE_TOKEN}
    admin:
      type: bearer
      token: ${ADMIN_TOKEN}
      role: admin
  admin_only:
    - "* /internal/*"
    - "POST /users/{id}/ban"
```

Both are optional. Without `admin_only`, operations count as administrator-only
when their path, OAuth scope or tag has the word `admin` (or `backoffice`,
`superuser` and the like), or their operation id starts with it.

If the ordinary user gets data and an anonymous request does not, that is a
`bfla.admin_function` finding. It is high and `firm` when `admin_only` lists the
operation or the administrator gets the same data, otherwise medium and
`tentative`, since `default` may be an administrator. Nothing is reported when the
two get different data: then each role has its own view. The administrator's
credentials are used only for this comparison, on operations found this way.

In the default non-destructive mode, operations that change something are not
replayed as another user. Their baseline request, which the scan sends as
`default` anyway, can still give a `tentative` finding.

## How credentials are handled

- **Fail closed.** If an identity cannot log in, the scan stops with an
  authentication error (exit code `2`) instead of scanning anonymously.
- **Re-login.** A `login` or `oauth2_client_credentials` identity that gets a
  `401` logs in again once and retries. It does not log in again within 30
  seconds of the previous login, so a broken login cannot loop.
- **Separate sessions.** Each identity has its own cookie jar.
- **Redaction.** Tokens, passwords, API keys, client secrets, cookie values
  and the values of headers with secret-sounding names (containing `token`,
  `secret`, `auth`, `session`, `password` and similar) are replaced by
  `[REDACTED]` in reports,
  the dashboard and logs, including tokens obtained at runtime.
  `Authorization` headers keep their scheme (`Bearer [REDACTED]`). The `curl`
  commands in reports use placeholders such as `$CHAOS_TOKEN`.
- **Dry runs** do not log in.

### Credentials in a URL

A target, a spec URL or an MCP endpoint may carry HTTP Basic credentials, for
example `https://user:password@api.example.com`. Chaos Kitten takes them out of
the URL and sends them as `Authorization: Basic …` only to that URL's origin and
only with the default identity: never with another identity, never on
unauthenticated probes, never across origins. An explicit `Authorization`
header (in `target.headers` or the identity) takes precedence.

The credentials are never stored or shown. Results, events, logs, reports, the
server API and the dashboard show the bare URL or
`https://user:***@api.example.com`, and the password is masked in recorded
evidence like any other configured secret. A key passed as the username, with no
password or a placeholder one shorter than 4 characters
(`https://KEY:@api.example.com`), is treated as the secret instead: the URL
shows as `https://***@api.example.com`. Stored scans keep no credentials, so
re-running a scan from the dashboard needs them again. For anything
long-lived, prefer `auth.identities` with `${ENV}` references.

## Extra headers that are not credentials

Headers every request needs, such as a tenant id, go under `target.headers`:

```yaml
target:
  base_url: https://staging.example.com
  headers:
    X-Tenant-Id: ${TENANT_ID}
```

From the command line, `--header "X-Tenant-Id: acme"` (repeatable) does the
same. Headers with secret-sounding names are redacted in reports.

## Checks that depend on identities

| Check | Needs |
| --- | --- |
| `auth_missing` | A `default` identity, and endpoints the spec marks as secured. |
| `bola` (cross-user) | `default` plus a second identity. |
| `bfla` | An identity without `role: admin`. One with it, or `auth.admin_only`, for a `firm` result. |
| `jwt` | A `default` identity of type `bearer` whose token is a JWT. |
| `mass_assignment` | Usually a `default` identity, to reach write endpoints. |

Everything else works without credentials, but only reaches public endpoints.
