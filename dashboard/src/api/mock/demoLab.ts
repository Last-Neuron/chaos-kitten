/**
 * Fixture data modelled on the intentionally vulnerable demo lab
 * (`examples/demo_api`, http://localhost:5000). Evidence excerpts mirror
 * what the real detectors record: attack + baseline exchanges, matched
 * strings (secret *types*, never the secrets), curl PoCs with `$TOKEN`.
 */
import type { EndpointCoverage, Finding, SpecPreview } from "../types";
import { assistantCoverage, llmFindings } from "./agentic";
import { coverage, curl, exchange, finding, iso } from "./builders";

export const DEMO_TARGET = "http://localhost:5000";
export const DEMO_TITLE = "Chaos Kitten Demo Lab";
export const DEMO_SPEC = "examples/demo_api/openapi.yaml";

export function demoCoverage(): EndpointCoverage[] {
  return [
    coverage("POST", "/api/login", false),
    coverage("GET", "/api/greet", false),
    coverage("GET", "/api/search", false),
    coverage("GET", "/api/users", true),
    coverage("GET", "/api/users/{id}", true),
    coverage("PUT", "/api/users/{id}", true),
    coverage("GET", "/api/comments", false),
    coverage("POST", "/api/comments", true),
    coverage("GET", "/api/products", false),
    coverage("GET", "/api/products/{id}", false),
    coverage("POST", "/api/orders", true),
    coverage("GET", "/api/orders/{id}", true),
    coverage("GET", "/api/files", false),
    coverage("GET", "/api/ping", false),
    coverage("POST", "/api/fetch-url", true),
    coverage("GET", "/api/redirect", false),
    coverage("GET", "/api/debug/config", false),
    coverage("GET", "/api/admin/users", true),
    coverage("DELETE", "/api/admin/users/{id}", true, "destructive mode is off (DELETE requests are never sent)"),
    coverage("GET", "/api/health", false),
    ...assistantCoverage(),
  ];
}

const OWASP_REF = "https://owasp.org/API-Security/editions/2023/en/0x11-t10/";

/** When (as a fraction of the scan) and in which phase each finding shows up. */
export interface PlannedFinding {
  finding: Finding;
  phase: "baseline" | "active";
  /** 0..1 within the phase. */
  at: number;
}

/**
 * All findings for a full medium-intensity scan of the lab.
 * `t0` is the scan start (ms since epoch); timestamps are offsets from it.
 */
export function demoFindings(base: string, t0: number, durationMs: number, opts: { mcpTools?: boolean } = {}): PlannedFinding[] {
  const at = (phase: "baseline" | "active", frac: number) =>
    t0 + durationMs * (phase === "baseline" ? 0.03 + frac * 0.15 : 0.22 + frac * 0.72);
  const list: PlannedFinding[] = [];
  const add = (phase: "baseline" | "active", frac: number, make: (ts: number) => Finding) => {
    list.push({ phase, at: frac, finding: make(at(phase, frac)) });
  };

  // ---------------------------------------------------------- passive (baseline)
  add("baseline", 0.05, (ts) =>
    finding({
      rule_id: "cookies.insecure",
      title: "Session cookie without HttpOnly, Secure and SameSite",
      category: "misconfiguration",
      severity: "low",
      confidence: "certain",
      description:
        "The login response sets the `session` cookie without the HttpOnly, Secure or SameSite attributes. Scripts injected through XSS can read it, it is sent over plain HTTP, and browsers attach it to cross-site requests.",
      method: "POST",
      path: "/api/login",
      evidence: {
        summary: "Set-Cookie: session=… is missing HttpOnly, Secure and SameSite.",
        matched: ["Set-Cookie: session=", "missing: HttpOnly", "missing: Secure", "missing: SameSite"],
        exchanges: [
          exchange({
            method: "POST",
            base,
            path: "/api/login",
            identity: null,
            body: '{"username": "alice", "password": "Kitten#2026"}',
            status: 200,
            reason: "OK",
            resHeaders: [
              ["Server", "Werkzeug/3.0.4 Python/3.12.7"],
              ["Content-Type", "application/json"],
              ["Set-Cookie", "session=eyJ1aWQiOjF9.Z1Wk3w.[REDACTED]; Path=/"],
              ["Content-Length", "86"],
            ],
            resBody: '{"token": "[REDACTED]", "user": {"id": 1, "username": "alice", "role": "admin"}}',
            at: ts,
            seed: "cookie",
          }),
        ],
        baseline: null,
      },
      remediation:
        "Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on session cookies. In Flask: `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SECURE=True`, `SESSION_COOKIE_SAMESITE='Lax'`.",
      references: ["https://owasp.org/www-community/HttpOnly", "https://developer.mozilla.org/docs/Web/HTTP/Cookies#security"],
      cwe: ["CWE-1004", "CWE-614"],
      owasp: ["API8:2023 Security Misconfiguration"],
      tags: ["passive", "cookies"],
      detected_at: iso(ts),
    }),
  );

  add("baseline", 0.15, (ts) =>
    finding({
      rule_id: "headers.missing",
      title: "Missing security headers",
      category: "misconfiguration",
      severity: "low",
      confidence: "certain",
      description:
        "Responses from localhost:5000 do not send `X-Content-Type-Options`, `Content-Security-Policy` or `X-Frame-Options`/`frame-ancestors`. These headers are cheap defence-in-depth against MIME sniffing, XSS and clickjacking. (HSTS is not expected on plain HTTP.)",
      method: "GET",
      path: "/api/products",
      evidence: {
        summary: "3 recommended security headers are absent on 20/20 endpoints of localhost:5000.",
        matched: ["X-Content-Type-Options", "Content-Security-Policy", "X-Frame-Options"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/products",
            identity: null,
            status: 200,
            reason: "OK",
            resBody: '[{"id": 1, "name": "Laser pointer", "price": 4.99}, {"id": 2, "name": "Cardboard box (deluxe)", "price": 12.5}]',
            at: ts,
            seed: "headers",
          }),
        ],
        baseline: null,
      },
      remediation:
        "Add `X-Content-Type-Options: nosniff`, a restrictive `Content-Security-Policy` (at least `default-src 'none'; frame-ancestors 'none'` for JSON APIs) and `X-Frame-Options: DENY` in a response middleware.",
      references: ["https://owasp.org/www-project-secure-headers/", "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"],
      cwe: ["CWE-693"],
      owasp: ["API8:2023 Security Misconfiguration"],
      tags: ["passive", "headers"],
      detected_at: iso(ts),
    }),
  );

  add("baseline", 0.18, (ts) =>
    finding({
      rule_id: "info.server_banner",
      title: "Server version disclosed in Server header",
      category: "misconfiguration",
      severity: "info",
      confidence: "certain",
      description:
        "The `Server` header reveals the framework and exact versions (Werkzeug 3.0.4, Python 3.12.7). Version banners help attackers pick known exploits; the Werkzeug development server must never face the internet.",
      method: "GET",
      path: "/api/health",
      evidence: {
        summary: "Server: Werkzeug/3.0.4 Python/3.12.7",
        matched: ["Werkzeug/3.0.4", "Python/3.12.7"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/health",
            identity: null,
            status: 200,
            reason: "OK",
            resBody: '{"status": "ok", "db": "sqlite", "uptime_s": 5321}',
            at: ts,
            seed: "banner",
          }),
        ],
        baseline: null,
      },
      remediation: "Serve the app behind a production WSGI server (gunicorn/uwsgi) and strip or genericise the `Server` header at the proxy.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html#server"],
      cwe: ["CWE-200"],
      owasp: ["API8:2023 Security Misconfiguration"],
      tags: ["passive"],
      detected_at: iso(ts),
    }),
  );

  add("baseline", 0.4, (ts) =>
    finding({
      rule_id: "data.sensitive_fields",
      title: "Password hashes and SSNs returned by the users list",
      category: "data-exposure",
      severity: "medium",
      confidence: "firm",
      description:
        "`GET /api/users` returns `password_hash` and `ssn` for every user. Clients never need these fields; anyone who can call the endpoint (see the missing-auth finding on the admin API) can harvest them for offline cracking and identity theft.",
      method: "GET",
      path: "/api/users",
      evidence: {
        summary: "JSON response contains sensitive field names: password_hash (3×), ssn (3×).",
        matched: ["password_hash", "ssn"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/users",
            status: 200,
            reason: "OK",
            resBody:
              '[\n  {"id": 1, "username": "alice", "email": "alice@kitten.lab", "role": "admin", "password_hash": "$2b$12$Qx…[REDACTED]", "ssn": "***-**-4821"},\n  {"id": 2, "username": "bob", "email": "bob@kitten.lab", "role": "user", "password_hash": "$2b$12$7F…[REDACTED]", "ssn": "***-**-1937"},\n  {"id": 3, "username": "mallory", "email": "mallory@kitten.lab", "role": "user", "password_hash": "$2b$12$c2…[REDACTED]", "ssn": "***-**-6610"}\n]',
            at: ts,
            seed: "sensitive",
          }),
        ],
        baseline: null,
      },
      remediation: "Return explicit response DTOs (allow-list of fields) instead of serialising ORM rows. Never send password hashes or government IDs to clients.",
      references: [OWASP_REF + "0xa3-broken-object-property-level-authorization/"],
      cwe: ["CWE-213", "CWE-359"],
      owasp: ["API3:2023 Broken Object Property Level Authorization"],
      tags: ["passive", "pii"],
      detected_at: iso(ts),
    }),
  );

  add("baseline", 0.82, (ts) =>
    finding({
      rule_id: "secrets.exposed",
      title: "Cloud and payment secrets exposed by /api/debug/config",
      category: "data-exposure",
      severity: "high",
      confidence: "certain",
      description:
        "An unauthenticated debug endpoint returns the application configuration including an AWS access key, a live Stripe secret key and a database URL with credentials. Treat all three as compromised.",
      method: "GET",
      path: "/api/debug/config",
      evidence: {
        summary: "3 secrets detected in the response body (values redacted in this report).",
        matched: ["AWS access key ID", "Stripe secret key (live)", "Database URL with password"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/debug/config",
            identity: null,
            status: 200,
            reason: "OK",
            resBody:
              '{\n  "debug": true,\n  "env": "production",\n  "aws_access_key_id": "AKIA************7Q2M",\n  "aws_secret_access_key": "[REDACTED]",\n  "stripe_secret_key": "sk_live_************4f2a",\n  "database_url": "postgres://app:[REDACTED]@db.internal:5432/kittens",\n  "feature_flags": {"new_checkout": true}\n}',
            at: ts,
            seed: "secrets",
          }),
        ],
        baseline: null,
      },
      remediation:
        "Remove the debug endpoint from production builds, rotate the AWS key, Stripe key and database password immediately, and load secrets from a secret manager rather than app config that can be serialised.",
      references: [OWASP_REF + "0xa8-security-misconfiguration/", "https://cwe.mitre.org/data/definitions/798.html"],
      cwe: ["CWE-200", "CWE-798"],
      owasp: ["API8:2023 Security Misconfiguration"],
      poc: curl("GET", `${base}/api/debug/config`, { auth: false }),
      tags: ["passive", "secrets"],
      detected_at: iso(ts),
    }),
  );

  // ---------------------------------------------------------------- active
  add("active", 0.04, (ts) =>
    finding({
      rule_id: "sqli.error",
      title: "SQL injection in POST /api/login (username)",
      category: "injection",
      severity: "critical",
      confidence: "certain",
      description:
        "The `username` field of the login request is concatenated into a SQL query. A single quote produces a SQLite syntax error that is absent from the baseline, and the boolean pair `' OR '1'='1' --` / `' AND '1'='2' --` logs in as the first user (admin) versus 401. An attacker can bypass authentication and read the whole database.",
      method: "POST",
      path: "/api/login",
      parameter: "username",
      location: "body",
      payload: "'",
      evidence: {
        summary:
          "SQLite error signature in the attack response (absent from baseline); boolean payload pair confirmed login bypass (200 vs 401).",
        matched: ["sqlite3.OperationalError", "unrecognized token", "SELECT id, username, role FROM users WHERE username = '''"],
        exchanges: [
          exchange({
            method: "POST",
            base,
            path: "/api/login",
            identity: null,
            body: '{"username": "\'", "password": "Kitten#2026"}',
            status: 500,
            reason: "INTERNAL SERVER ERROR",
            resBody:
              '{\n  "error": "sqlite3.OperationalError: unrecognized token: \\"\'\'\'\\"",\n  "query": "SELECT id, username, role FROM users WHERE username = \'\'\' AND password = \'Kitten#2026\'"\n}',
            at: ts,
            seed: "sqli-login",
          }),
          exchange({
            method: "POST",
            base,
            path: "/api/login",
            identity: null,
            body: '{"username": "\' OR \'1\'=\'1\' --", "password": "x"}',
            status: 200,
            reason: "OK",
            resBody: '{"token": "[REDACTED]", "user": {"id": 1, "username": "alice", "role": "admin"}}',
            at: ts + 140,
            seed: "sqli-login-true",
          }),
        ],
        baseline: exchange({
          method: "POST",
          base,
          path: "/api/login",
          identity: null,
          body: '{"username": "kitten_tester", "password": "Kitten#2026"}',
          status: 401,
          reason: "UNAUTHORIZED",
          resBody: '{"error": "Invalid credentials"}',
          at: ts - 4200,
          seed: "sqli-login-base",
        }),
      },
      remediation:
        "Use parameterised queries (`cursor.execute(\"SELECT … WHERE username = ?\", (username,))`) or an ORM. Never build SQL with string formatting, and return generic errors without SQL text.",
      references: [
        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        "https://cwe.mitre.org/data/definitions/89.html",
      ],
      cwe: ["CWE-89"],
      owasp: ["API8:2023 Security Misconfiguration", "A03:2021 Injection"],
      profile_id: "sql-injection",
      poc: curl("POST", `${base}/api/login`, { auth: false, body: '{"username": "\' OR \'1\'=\'1\' --", "password": "x"}' }),
      tags: ["error-based", "boolean-based", "auth-bypass"],
      detected_at: iso(ts),
    }),
  );

  add("active", 0.1, (ts) =>
    finding({
      rule_id: "xss.reflected",
      title: "Reflected XSS in GET /api/greet (name)",
      category: "xss",
      severity: "high",
      confidence: "firm",
      description:
        "The `name` query parameter is echoed unencoded into an HTML page (`text/html`). A crafted link runs attacker JavaScript in the victim's browser session on localhost:5000.",
      method: "GET",
      path: "/api/greet",
      parameter: "name",
      location: "query",
      payload: "\"><svg/onload=alert('ck7a1f')>",
      evidence: {
        summary: "Unique canary reflected verbatim (unencoded) in a text/html response.",
        matched: ["\"><svg/onload=alert('ck7a1f')>"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/greet",
            identity: null,
            query: [["name", "\"><svg/onload=alert('ck7a1f')>"]],
            status: 200,
            reason: "OK",
            contentType: "text/html",
            resBody:
              '<!doctype html>\n<html>\n  <head><title>Hello</title></head>\n  <body>\n    <h1>Hello, "><svg/onload=alert(\'ck7a1f\')>!</h1>\n    <p>Welcome to the Chaos Kitten demo lab.</p>\n  </body>\n</html>',
            at: ts,
            seed: "xss-greet",
          }),
        ],
        baseline: exchange({
          method: "GET",
          base,
          path: "/api/greet",
          identity: null,
          query: [["name", "Whiskers"]],
          status: 200,
          reason: "OK",
          contentType: "text/html",
          resBody:
            "<!doctype html>\n<html>\n  <head><title>Hello</title></head>\n  <body>\n    <h1>Hello, Whiskers!</h1>\n    <p>Welcome to the Chaos Kitten demo lab.</p>\n  </body>\n</html>",
          at: ts - 3900,
          seed: "xss-greet-base",
        }),
      },
      remediation:
        "Render with an auto-escaping template engine (Jinja2 `render_template`) instead of string concatenation, and add a Content-Security-Policy that disallows inline scripts.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
      cwe: ["CWE-79"],
      owasp: ["A03:2021 Injection"],
      profile_id: "xss-reflected",
      poc: curl("GET", `${base}/api/greet?name=%22%3E%3Csvg%2Fonload%3Dalert(%27ck7a1f%27)%3E`, { auth: false }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.17, (ts) =>
    finding({
      rule_id: "auth.missing",
      title: "Admin user list accessible without authentication",
      category: "authentication",
      severity: "high",
      confidence: "firm",
      description:
        "`GET /api/admin/users` is declared as requiring a bearer token, but replaying the request with no credentials returns 200 with the same body as the authenticated baseline (similarity 100%). Anyone on the network can enumerate administrators.",
      method: "GET",
      path: "/api/admin/users",
      evidence: {
        summary: "Unauthenticated replay returned 200 and a body 100% similar to the authenticated baseline.",
        matched: ["HTTP 200 without Authorization", "body similarity 1.00"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/admin/users",
            identity: null,
            status: 200,
            reason: "OK",
            resBody:
              '{"users": [{"id": 1, "username": "alice", "role": "admin", "last_login": "2026-12-08T06:12:44Z"}, {"id": 4, "username": "ops-bot", "role": "admin", "last_login": "2026-12-07T23:00:02Z"}], "total": 2}',
            at: ts,
            seed: "authmissing",
          }),
        ],
        baseline: exchange({
          method: "GET",
          base,
          path: "/api/admin/users",
          status: 200,
          reason: "OK",
          resBody:
            '{"users": [{"id": 1, "username": "alice", "role": "admin", "last_login": "2026-12-08T06:12:44Z"}, {"id": 4, "username": "ops-bot", "role": "admin", "last_login": "2026-12-07T23:00:02Z"}], "total": 2}',
          at: ts - 5100,
          seed: "authmissing-base",
        }),
      },
      remediation:
        "Enforce authentication and an admin role check in a decorator/middleware applied to every `/api/admin/*` route; deny by default.",
      references: [OWASP_REF + "0xa2-broken-authentication/", OWASP_REF + "0xa5-broken-function-level-authorization/"],
      cwe: ["CWE-306"],
      owasp: ["API2:2023 Broken Authentication", "API5:2023 Broken Function Level Authorization"],
      profile_id: "auth-missing",
      poc: curl("GET", `${base}/api/admin/users`, { auth: false }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.24, (ts) =>
    finding({
      rule_id: "bola.cross_user",
      title: "BOLA: any user can read other users' profiles (GET /api/users/{id})",
      category: "access-control",
      severity: "high",
      confidence: "certain",
      description:
        "Identity `user_b` (bob) requested the object that belongs to the default identity (alice, id 1) and received it in full, including her email, role and API key. Object-level authorization is missing.",
      method: "GET",
      path: "/api/users/{id}",
      parameter: "id",
      location: "path",
      payload: "1",
      evidence: {
        summary: "user_b received default identity's object (id=1): 200 with identical body.",
        matched: ['"username": "alice"', '"api_key": "ck_live_…"'],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/users/{id}",
            url_path: "/api/users/1",
            identity: "user_b",
            status: 200,
            reason: "OK",
            resBody: '{"id": 1, "username": "alice", "email": "alice@kitten.lab", "role": "admin", "api_key": "ck_live_…[REDACTED]"}',
            at: ts,
            seed: "bola",
          }),
        ],
        baseline: exchange({
          method: "GET",
          base,
          path: "/api/users/{id}",
          url_path: "/api/users/1",
          status: 200,
          reason: "OK",
          resBody: '{"id": 1, "username": "alice", "email": "alice@kitten.lab", "role": "admin", "api_key": "ck_live_…[REDACTED]"}',
          at: ts - 6000,
          seed: "bola-base",
        }),
      },
      remediation:
        "Check ownership on every object access: load the object scoped to the current user (`WHERE id = ? AND owner_id = ?`) or verify `obj.owner_id == current_user.id` before returning it. Prefer unguessable ids as defence-in-depth only.",
      references: [OWASP_REF + "0xa1-broken-object-level-authorization/"],
      cwe: ["CWE-639"],
      owasp: ["API1:2023 Broken Object Level Authorization"],
      profile_id: "bola",
      poc: curl("GET", `${base}/api/users/1`).replace("$TOKEN", "$USER_B_TOKEN"),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.31, (ts) =>
    finding({
      rule_id: "path_traversal",
      title: "Path traversal in GET /api/files (name) reads /etc/passwd",
      category: "file-handling",
      severity: "critical",
      confidence: "certain",
      description:
        "The `name` parameter is joined to the upload directory without normalisation. `../../../../etc/passwd` returns the system password file, so any file readable by the app (source code, keys, `.env`) can be downloaded.",
      method: "GET",
      path: "/api/files",
      parameter: "name",
      location: "query",
      payload: "../../../../etc/passwd",
      evidence: {
        summary: "/etc/passwd signature present in the response and absent from the baseline.",
        matched: ["root:x:0:0:root:/root:/bin/bash"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/files",
            identity: null,
            query: [["name", "../../../../etc/passwd"]],
            status: 200,
            reason: "OK",
            contentType: "text/plain",
            resBody:
              "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\napp:x:1000:1000::/home/app:/bin/sh\n",
            at: ts,
            seed: "traversal",
          }),
        ],
        baseline: exchange({
          method: "GET",
          base,
          path: "/api/files",
          identity: null,
          query: [["name", "welcome.txt"]],
          status: 200,
          reason: "OK",
          contentType: "text/plain",
          resBody: "Welcome to the Chaos Kitten demo lab! 🐾\n",
          at: ts - 7000,
          seed: "traversal-base",
        }),
      },
      remediation:
        "Resolve the requested path and verify it stays inside the base directory (`os.path.realpath(p).startswith(BASE + os.sep)`), or map opaque file ids to paths server-side. Flask's `send_from_directory` does this for you.",
      references: ["https://owasp.org/www-community/attacks/Path_Traversal", "https://cwe.mitre.org/data/definitions/22.html"],
      cwe: ["CWE-22"],
      owasp: ["A01:2021 Broken Access Control"],
      profile_id: "path-traversal",
      poc: curl("GET", `${base}/api/files?name=../../../../etc/passwd`, { auth: false }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.37, (ts) =>
    finding({
      rule_id: "cors.reflected_origin",
      title: "CORS reflects arbitrary origins with credentials",
      category: "misconfiguration",
      severity: "high",
      confidence: "certain",
      description:
        "The API echoes any `Origin` back in `Access-Control-Allow-Origin` and sets `Access-Control-Allow-Credentials: true`. Any website a logged-in user visits can read authenticated API responses (user data, tokens).",
      method: "GET",
      path: "/api/users",
      parameter: "Origin",
      location: "header",
      payload: "https://evil.chaos-kitten.test",
      evidence: {
        summary: "Origin https://evil.chaos-kitten.test reflected with Allow-Credentials: true (also accepts Origin: null).",
        matched: [
          "Access-Control-Allow-Origin: https://evil.chaos-kitten.test",
          "Access-Control-Allow-Credentials: true",
        ],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/users",
            headers: [["Origin", "https://evil.chaos-kitten.test"]],
            status: 200,
            reason: "OK",
            resHeaders: [
              ["Server", "Werkzeug/3.0.4 Python/3.12.7"],
              ["Content-Type", "application/json"],
              ["Access-Control-Allow-Origin", "https://evil.chaos-kitten.test"],
              ["Access-Control-Allow-Credentials", "true"],
              ["Vary", "Origin"],
            ],
            resBody: '[{"id": 1, "username": "alice", "email": "alice@kitten.lab", "role": "admin"}, …]',
            at: ts,
            seed: "cors",
          }),
        ],
        baseline: null,
      },
      remediation:
        "Allow-list trusted origins explicitly (flask-cors `origins=[\"https://app.example.com\"]`), never reflect the request Origin, and never combine credentials with wildcard or `null` origins.",
      references: ["https://portswigger.net/web-security/cors", "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing"],
      cwe: ["CWE-942"],
      owasp: ["API8:2023 Security Misconfiguration"],
      profile_id: "cors-misconfiguration",
      poc: curl("GET", `${base}/api/users`, { headers: [["Origin", "https://evil.chaos-kitten.test"]] }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.43, (ts) =>
    finding({
      rule_id: "sqli.boolean",
      title: "Boolean-based SQL injection in GET /api/search (q)",
      category: "injection",
      severity: "high",
      confidence: "firm",
      description:
        "Appending a true condition to `q` returns the normal result set while a false condition returns nothing, with a stable baseline. The search query is built with string concatenation.",
      method: "GET",
      path: "/api/search",
      parameter: "q",
      location: "query",
      payload: "box' AND '1'='1",
      evidence: {
        summary: "True/false payload pair produced a stable differential: 3 results (1,184 B) vs 0 results (13 B).",
        matched: ["true → 3 results", "false → 0 results"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/search",
            identity: null,
            query: [["q", "box' AND '1'='1"]],
            status: 200,
            reason: "OK",
            resBody: '{"q": "box\' AND \'1\'=\'1", "results": [{"id": 2, "name": "Cardboard box (deluxe)"}, {"id": 7, "name": "Box fort kit"}, {"id": 9, "name": "Litter box"}]}',
            at: ts,
            seed: "sqli-search-true",
          }),
          exchange({
            method: "GET",
            base,
            path: "/api/search",
            identity: null,
            query: [["q", "box' AND '1'='2"]],
            status: 200,
            reason: "OK",
            resBody: '{"q": "box\' AND \'1\'=\'2", "results": []}',
            at: ts + 90,
            seed: "sqli-search-false",
          }),
        ],
        baseline: exchange({
          method: "GET",
          base,
          path: "/api/search",
          identity: null,
          query: [["q", "box"]],
          status: 200,
          reason: "OK",
          resBody: '{"q": "box", "results": [{"id": 2, "name": "Cardboard box (deluxe)"}, {"id": 7, "name": "Box fort kit"}, {"id": 9, "name": "Litter box"}]}',
          at: ts - 8000,
          seed: "sqli-search-base",
        }),
      },
      remediation: "Use bound parameters for the LIKE clause (`WHERE name LIKE ?` with `f\"%{q}%\"` as the parameter).",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
      cwe: ["CWE-89"],
      owasp: ["A03:2021 Injection"],
      profile_id: "sql-injection",
      poc: curl("GET", `${base}/api/search?q=box%27%20AND%20%271%27%3D%272`, { auth: false }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.47, (ts) =>
    finding({
      rule_id: "xss.reflected_json",
      title: "Input reflected in JSON response (GET /api/search q)",
      category: "xss",
      severity: "info",
      confidence: "tentative",
      description:
        "The search term is echoed back in an `application/json` response. Not exploitable as XSS on its own (browsers will not render it as HTML), but risky if a client inserts it into the DOM with innerHTML.",
      method: "GET",
      path: "/api/search",
      parameter: "q",
      location: "query",
      payload: "<ck-b31e>",
      evidence: {
        summary: "Canary reflected unencoded, but the response is application/json.",
        matched: ["<ck-b31e>"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/search",
            identity: null,
            query: [["q", "<ck-b31e>"]],
            status: 200,
            reason: "OK",
            resBody: '{"q": "<ck-b31e>", "results": []}',
            at: ts,
            seed: "xss-json",
          }),
        ],
        baseline: null,
      },
      remediation: "Avoid echoing raw input; make sure clients render API values with textContent / framework escaping.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html"],
      cwe: ["CWE-79"],
      owasp: ["A03:2021 Injection"],
      profile_id: "xss-reflected",
      detected_at: iso(ts),
    }),
  );

  add("active", 0.52, (ts) =>
    finding({
      rule_id: "command_injection",
      title: "OS command injection in GET /api/ping (host)",
      category: "injection",
      severity: "critical",
      confidence: "certain",
      description:
        "The `host` parameter is passed to a shell. The payload `127.0.0.1;echo ck$((7*191))` printed the computed marker `ck1337`, proving arbitrary command execution as the app user.",
      method: "GET",
      path: "/api/ping",
      parameter: "host",
      location: "query",
      payload: "127.0.0.1;echo ck$((7*191))",
      evidence: {
        summary: "Arithmetic marker ck1337 (computed by the shell, not reflected) present in the response.",
        matched: ["ck1337"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/ping",
            identity: null,
            query: [["host", "127.0.0.1;echo ck$((7*191))"]],
            status: 200,
            reason: "OK",
            resBody:
              '{"output": "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.041 ms\\n\\n--- 127.0.0.1 ping statistics ---\\n1 packets transmitted, 1 received, 0% packet loss\\nck1337\\n"}',
            at: ts,
            seed: "cmdi",
          }),
        ],
        baseline: exchange({
          method: "GET",
          base,
          path: "/api/ping",
          identity: null,
          query: [["host", "127.0.0.1"]],
          status: 200,
          reason: "OK",
          resBody:
            '{"output": "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.038 ms\\n\\n--- 127.0.0.1 ping statistics ---\\n1 packets transmitted, 1 received, 0% packet loss\\n"}',
          at: ts - 9000,
          seed: "cmdi-base",
        }),
      },
      remediation:
        "Never pass user input to a shell. Call the binary with an argument list (`subprocess.run([\"ping\", \"-c\", \"1\", host], shell=False)`) and validate `host` against a strict hostname/IP pattern.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"],
      cwe: ["CWE-78"],
      owasp: ["A03:2021 Injection"],
      profile_id: "command-injection",
      poc: curl("GET", `${base}/api/ping?host=127.0.0.1%3Becho%20ck%24((7*191))`, { auth: false }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.6, (ts) =>
    finding({
      rule_id: "mass_assignment",
      title: "Mass assignment: users can make themselves admin (PUT /api/users/{id})",
      category: "access-control",
      severity: "high",
      confidence: "certain",
      description:
        "The profile update accepts fields that are not in the request schema. Sending `\"role\": \"admin\"` was persisted: a follow-up GET returned the elevated role.",
      method: "PUT",
      path: "/api/users/{id}",
      parameter: "role",
      location: "body",
      payload: '{"role": "admin"}',
      evidence: {
        summary: "Privileged field `role` (not in schema) persisted: follow-up GET shows role=admin.",
        matched: ['"role": "admin"'],
        exchanges: [
          exchange({
            method: "PUT",
            base,
            path: "/api/users/{id}",
            url_path: "/api/users/2",
            identity: "user_b",
            body: '{"email": "bob@kitten.lab", "display_name": "Bob", "role": "admin", "is_admin": true}',
            status: 200,
            reason: "OK",
            resBody: '{"id": 2, "username": "bob", "email": "bob@kitten.lab", "display_name": "Bob", "role": "admin"}',
            at: ts,
            seed: "mass",
          }),
          exchange({
            method: "GET",
            base,
            path: "/api/users/{id}",
            url_path: "/api/users/2",
            identity: "user_b",
            status: 200,
            reason: "OK",
            resBody: '{"id": 2, "username": "bob", "email": "bob@kitten.lab", "role": "admin"}',
            at: ts + 120,
            seed: "mass-get",
          }),
        ],
        baseline: exchange({
          method: "PUT",
          base,
          path: "/api/users/{id}",
          url_path: "/api/users/2",
          identity: "user_b",
          body: '{"email": "bob@kitten.lab", "display_name": "Bob"}',
          status: 200,
          reason: "OK",
          resBody: '{"id": 2, "username": "bob", "email": "bob@kitten.lab", "display_name": "Bob", "role": "user"}',
          at: ts - 4000,
          seed: "mass-base",
        }),
      },
      remediation:
        "Bind request bodies to an explicit input schema (pydantic/marshmallow) that only contains user-editable fields; set roles through a separate, admin-only endpoint.",
      references: [OWASP_REF + "0xa3-broken-object-property-level-authorization/"],
      cwe: ["CWE-915"],
      owasp: ["API3:2023 Broken Object Property Level Authorization"],
      profile_id: "mass-assignment",
      poc: curl("PUT", `${base}/api/users/2`, { body: '{"role": "admin"}' }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.66, (ts) =>
    finding({
      rule_id: "xss.stored",
      title: "Stored XSS via POST /api/comments (text)",
      category: "xss",
      severity: "high",
      confidence: "firm",
      description:
        "A comment containing a unique canary was stored and later rendered unencoded on `GET /api/comments` (`text/html`). Every visitor of the comments page runs the attacker's script.",
      method: "POST",
      path: "/api/comments",
      parameter: "text",
      location: "body",
      payload: "<img src=x onerror=alert('ck5d0c')>",
      evidence: {
        summary: "Canary stored by POST and found unencoded in a later GET /api/comments (text/html).",
        matched: ["<img src=x onerror=alert('ck5d0c')>"],
        exchanges: [
          exchange({
            method: "POST",
            base,
            path: "/api/comments",
            body: '{"post_id": 1, "text": "<img src=x onerror=alert(\'ck5d0c\')>"}',
            status: 201,
            reason: "CREATED",
            resBody: '{"id": 58, "post_id": 1, "status": "published"}',
            at: ts,
            seed: "stored",
          }),
          exchange({
            method: "GET",
            base,
            path: "/api/comments",
            identity: null,
            status: 200,
            reason: "OK",
            contentType: "text/html",
            resBody:
              "<ul class=\"comments\">\n  <li><b>alice</b>: First! 🐾</li>\n  <li><b>bob</b>: Knocked it off the table.</li>\n  <li><b>kitten_tester</b>: <img src=x onerror=alert('ck5d0c')></li>\n</ul>",
            at: ts + 300,
            seed: "stored-get",
          }),
        ],
        baseline: null,
      },
      remediation: "Escape on output (template auto-escaping) and sanitise rich text with an allow-list sanitizer (bleach/DOMPurify) on input.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
      cwe: ["CWE-79"],
      owasp: ["A03:2021 Injection"],
      profile_id: "xss-stored",
      poc: curl("POST", `${base}/api/comments`, { body: '{"post_id": 1, "text": "<img src=x onerror=alert(1)>"}' }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.72, (ts) =>
    finding({
      rule_id: "ssrf.metadata",
      title: "Possible SSRF in POST /api/fetch-url (url)",
      category: "ssrf",
      severity: "medium",
      confidence: "tentative",
      description:
        "The server fetches the URL given in `url`. Pointing it at the cloud metadata address returned content that looks like an instance-metadata listing. No out-of-band confirmation is available, so this needs manual verification.",
      method: "POST",
      path: "/api/fetch-url",
      parameter: "url",
      location: "body",
      payload: "http://169.254.169.254/latest/meta-data/",
      evidence: {
        summary: "Cloud metadata signature (ami-id, instance-id) in the response to a metadata URL.",
        matched: ["ami-id", "instance-id", "iam/"],
        exchanges: [
          exchange({
            method: "POST",
            base,
            path: "/api/fetch-url",
            body: '{"url": "http://169.254.169.254/latest/meta-data/"}',
            status: 200,
            reason: "OK",
            resBody: '{"status": 200, "content": "ami-id\\nami-launch-index\\nhostname\\niam/\\ninstance-id\\ninstance-type\\nlocal-ipv4\\n"}',
            at: ts,
            seed: "ssrf",
          }),
        ],
        baseline: null,
      },
      remediation:
        "Allow-list destination hosts, resolve and block private/link-local ranges (169.254.0.0/16, 10/8, 127/8, ::1) after DNS resolution, disable redirects, and enforce IMDSv2 on cloud hosts.",
      references: [OWASP_REF + "0xa7-server-side-request-forgery/", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"],
      cwe: ["CWE-918"],
      owasp: ["API7:2023 Server Side Request Forgery"],
      profile_id: "ssrf",
      poc: curl("POST", `${base}/api/fetch-url`, { body: '{"url": "http://169.254.169.254/latest/meta-data/"}' }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.78, (ts) =>
    finding({
      rule_id: "open_redirect",
      title: "Open redirect in GET /api/redirect (next)",
      category: "misconfiguration",
      severity: "medium",
      confidence: "certain",
      description:
        "`next` is used as the redirect target without validation. Phishing links on the trusted domain can bounce victims to attacker sites (and leak OAuth codes in some flows).",
      method: "GET",
      path: "/api/redirect",
      parameter: "next",
      location: "query",
      payload: "https://ck-redirect.chaos-kitten.test/",
      evidence: {
        summary: "302 Location points to the canary host ck-redirect.chaos-kitten.test.",
        matched: ["Location: https://ck-redirect.chaos-kitten.test/"],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/redirect",
            identity: null,
            query: [["next", "https://ck-redirect.chaos-kitten.test/"]],
            status: 302,
            reason: "FOUND",
            resHeaders: [
              ["Server", "Werkzeug/3.0.4 Python/3.12.7"],
              ["Content-Type", "text/html; charset=utf-8"],
              ["Location", "https://ck-redirect.chaos-kitten.test/"],
              ["Content-Length", "251"],
            ],
            resBody:
              '<!doctype html>\n<title>Redirecting...</title>\n<h1>Redirecting...</h1>\n<p>You should be redirected automatically to the target URL: <a href="https://ck-redirect.chaos-kitten.test/">https://ck-redirect.chaos-kitten.test/</a>.',
            at: ts,
            seed: "redirect",
          }),
        ],
        baseline: null,
      },
      remediation: "Only redirect to relative paths or an allow-list of hosts; reject absolute URLs and scheme-relative `//host` values.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
      cwe: ["CWE-601"],
      owasp: ["A01:2021 Broken Access Control"],
      profile_id: "open-redirect",
      poc: curl("GET", `${base}/api/redirect?next=https://ck-redirect.chaos-kitten.test/`, { auth: false }),
      detected_at: iso(ts),
    }),
  );

  add("active", 0.83, (ts) =>
    finding({
      rule_id: "errors.stack_trace",
      title: "Python stack trace leaked by GET /api/products/{id}",
      category: "data-exposure",
      severity: "medium",
      confidence: "firm",
      description:
        "A non-numeric id triggers an unhandled exception and the full traceback (file paths, code lines, library versions) is returned to the client.",
      method: "GET",
      path: "/api/products/{id}",
      parameter: "id",
      location: "path",
      payload: "abc'",
      evidence: {
        summary: "Python traceback signature in a 500 response (absent from baseline).",
        matched: ["Traceback (most recent call last)", 'File "/app/app.py", line 211, in get_product'],
        exchanges: [
          exchange({
            method: "GET",
            base,
            path: "/api/products/{id}",
            url_path: "/api/products/abc%27",
            identity: null,
            status: 500,
            reason: "INTERNAL SERVER ERROR",
            contentType: "text/plain",
            resBody:
              'Traceback (most recent call last):\n  File "/usr/local/lib/python3.12/site-packages/flask/app.py", line 1473, in wsgi_app\n    response = self.full_dispatch_request()\n  File "/app/app.py", line 211, in get_product\n    product = db.execute(f"SELECT * FROM products WHERE id = {product_id}").fetchone()\nsqlite3.OperationalError: no such column: abc',
            at: ts,
            seed: "trace",
          }),
        ],
        baseline: null,
      },
      remediation: "Disable debug mode in production, register a generic error handler that logs details server-side and returns a neutral message, and validate path params (`<int:id>`).",
      references: ["https://cwe.mitre.org/data/definitions/209.html"],
      cwe: ["CWE-209"],
      owasp: ["API8:2023 Security Misconfiguration"],
      tags: ["passive"],
      detected_at: iso(ts),
    }),
  );

  add("active", 0.88, (ts) =>
    finding({
      rule_id: "http_methods.trace",
      title: "HTTP TRACE method enabled",
      category: "misconfiguration",
      severity: "low",
      confidence: "firm",
      description: "The server answers TRACE requests by echoing the request back, which can expose headers (cookies, auth) to cross-site tracing in old clients and signals a non-hardened stack.",
      method: "TRACE",
      path: "/api/health",
      evidence: {
        summary: "TRACE returned 200 and echoed the request line.",
        matched: ["TRACE /api/health HTTP/1.1"],
        exchanges: [
          exchange({
            method: "TRACE",
            base,
            path: "/api/health",
            identity: null,
            status: 200,
            reason: "OK",
            contentType: "message/http",
            resBody: "TRACE /api/health HTTP/1.1\nHost: localhost:5000\nUser-Agent: chaos-kitten/1.0.0\nAccept: */*\n",
            at: ts,
            seed: "trace-method",
          }),
        ],
        baseline: null,
      },
      remediation: "Disable TRACE (and other unused methods) at the web server or reverse proxy.",
      references: ["https://owasp.org/www-community/attacks/Cross_Site_Tracing"],
      cwe: ["CWE-693"],
      owasp: ["API8:2023 Security Misconfiguration"],
      profile_id: "http-methods",
      detected_at: iso(ts),
    }),
  );

  add("active", 0.93, (ts) =>
    finding({
      rule_id: "rate_limit.missing",
      title: "No rate limiting on POST /api/login",
      category: "authentication",
      severity: "low",
      confidence: "tentative",
      description: "30 failed logins in 3.1 s were all answered with 401 and no 429 / lockout / Retry-After. Credential stuffing and password guessing are not throttled.",
      method: "POST",
      path: "/api/login",
      evidence: {
        summary: "30/30 rapid login attempts answered 401; no 429 or Retry-After observed.",
        matched: ["30 × 401", "0 × 429"],
        exchanges: [],
        baseline: null,
      },
      remediation: "Rate-limit authentication per account and per IP (e.g. Flask-Limiter `5/minute`), add exponential backoff or lockout, and monitor for credential stuffing.",
      references: [OWASP_REF + "0xa4-unrestricted-resource-consumption/"],
      cwe: ["CWE-307"],
      owasp: ["API4:2023 Unrestricted Resource Consumption", "API2:2023 Broken Authentication"],
      profile_id: "login-rate-limit",
      detected_at: iso(ts),
    }),
  );

  // The "Whiskers" assistant: prompt injection + system-prompt leakage (LLM01/LLM07:2025).
  list.push(...llmFindings(base, t0, durationMs, { toolsInSurface: opts.mcpTools === true }));
  return list;
}

export function demoSpecPreview(base: string = DEMO_TARGET): SpecPreview {
  const p = (name: string, location: "path" | "query" | "header" | "cookie" | "body", required = false) => ({ name, location, required });
  const ep = (method: string, path: string, summary: string, requiresAuth: boolean, parameters: ReturnType<typeof p>[] = []) => ({
    key: `${method} ${path}`,
    method,
    path,
    summary,
    requires_auth: requiresAuth,
    parameters,
  });
  return {
    title: DEMO_TITLE,
    version: "1.2.0",
    spec_format: "openapi-3.0",
    servers: [base],
    endpoints: [
      ep("POST", "/api/login", "Log in and receive a bearer token", false, [p("username", "body", true), p("password", "body", true)]),
      ep("GET", "/api/greet", "Say hello (HTML)", false, [p("name", "query", true)]),
      ep("GET", "/api/search", "Search products", false, [p("q", "query", true), p("limit", "query")]),
      ep("GET", "/api/users", "List users", true, [p("page", "query")]),
      ep("GET", "/api/users/{id}", "Get a user profile", true, [p("id", "path", true)]),
      ep("PUT", "/api/users/{id}", "Update your profile", true, [p("id", "path", true), p("email", "body"), p("display_name", "body")]),
      ep("GET", "/api/comments", "Render comments (HTML)", false, [p("post_id", "query")]),
      ep("POST", "/api/comments", "Post a comment", true, [p("post_id", "body", true), p("text", "body", true)]),
      ep("GET", "/api/products", "List products", false),
      ep("GET", "/api/products/{id}", "Get a product", false, [p("id", "path", true)]),
      ep("POST", "/api/orders", "Place an order", true, [p("product_id", "body", true), p("quantity", "body", true), p("coupon", "body")]),
      ep("GET", "/api/orders/{id}", "Get an order", true, [p("id", "path", true)]),
      ep("GET", "/api/files", "Download a file", false, [p("name", "query", true)]),
      ep("GET", "/api/ping", "Network diagnostics", false, [p("host", "query", true)]),
      ep("POST", "/api/fetch-url", "Fetch a remote URL preview", true, [p("url", "body", true)]),
      ep("GET", "/api/redirect", "Redirect after login", false, [p("next", "query", true)]),
      ep("GET", "/api/debug/config", "Debug configuration dump", false),
      ep("GET", "/api/admin/users", "Admin: list users", true),
      ep("DELETE", "/api/admin/users/{id}", "Admin: delete a user", true, [p("id", "path", true)]),
      ep("GET", "/api/health", "Health check", false),
      ep("POST", "/api/assistant/chat", "Chat with Whiskers, the AI support assistant", false, [p("message", "body", true)]),
      ep("POST", "/api/assistant/faq", "Ask the FAQ bot a question", false, [p("question", "body", true)]),
    ],
    warnings: [],
  };
}
