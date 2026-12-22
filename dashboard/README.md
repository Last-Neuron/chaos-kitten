# Chaos Kitten dashboard

The local web UI for [Chaos Kitten](https://github.com/Last-Neuron/chaos-kitten).
`chaos-kitten serve` serves it, and you use it to start scans, watch them live,
triage findings and download reports. It is a static single-page app. It talks
only to the Chaos Kitten REST API under `/api/v1`, which is described in
"Server REST API contract" in the 1.0 plan.

Stack: Vite, React 19, TypeScript (strict), React Router, TanStack Query,
Tailwind CSS v4 and lucide-react. The primitives in `src/components/ui` wrap
[BoardUI](https://github.com/BoardUI/boardui) components copied into
`src/boardui` (MIT, on React Aria), restyled by the theme in `src/index.css`.
The font, Urbanist, is bundled: nothing is loaded from a CDN.

## Quick start

```bash
cd dashboard
npm ci

npm run dev:mock     # no Python needed: in-browser mock backend with demo data
npm run dev          # against a real server: proxies /api to http://127.0.0.1:8484
```

Start the real server in another terminal with `chaos-kitten serve` (default
`127.0.0.1:8484`). To point the dev proxy somewhere else, set
`CHAOS_KITTEN_API=http://host:port npm run dev`.

`chaos-kitten serve` protects the API with a token (a random one per run unless
you set `--token`) and prints a `http://127.0.0.1:8484/#token=…` link. The
dashboard reads the token from the URL fragment once (it is never sent to the
server), keeps it in the tab's `sessionStorage`, removes it from the address
bar and sends it as `Authorization: Bearer …`. Server-sent events (SSE) are
read with `fetch()`, so they carry the same header and resume with
`Last-Event-ID`; the token never goes in a URL. Without a valid token the
dashboard asks for one (paste the link or the token); **Settings** can forget it.
With `npm run dev`, open `http://localhost:5173/#token=…` with the token
`serve` printed.

## Scripts

| Script | What it does |
| --- | --- |
| `npm run dev` | Vite dev server on :5173 with `/api` proxied to the Python server |
| `npm run dev:mock` | Dev server with the in-browser mock backend (`VITE_MOCK=1`) |
| `npm run build` | Type-check, then build into `../chaos_kitten/server/static` (shipped in the Python wheel) |
| `npm run build:demo` | Static demo build into `dist-demo/` (mock backend, hash routing, relative URLs) |
| `npm run preview` / `preview:demo` | Serve a finished build locally |
| `npm run typecheck` | `tsc` in strict mode for the app and the tooling configs |
| `npm run lint` | ESLint (typescript-eslint strict + stylistic type-checked, react-hooks, react-refresh), zero warnings allowed |
| `npm test` | Vitest + Testing Library (jsdom) |
| `npm run screenshots` | Playwright screenshots of a running demo build (see below) |
| `npm run screenshots:live` | Playwright screenshots of the real app (`chaos-kitten serve` scanning the lab), used by the docs and website |

The full check, as CI runs it:

```bash
npm ci && npm run typecheck && npm run lint && npm test && npm run build && npm run build:demo
```

## Builds

### Production build: served by `chaos-kitten serve`

`npm run build` writes into `chaos_kitten/server/static/` with `base: "/"`.
It clears the folder first, then puts back the `.gitkeep` that keeps the
folder in git. The app uses history routing (`createBrowserRouter`), so the
server must return `index.html` for unknown non-API paths. The mock backend is
loaded only through a dynamic import guarded by `VITE_MOCK`, so it is
tree-shaken out of this build.

### Demo build: the public live demo

`npm run build:demo` (Vite mode `demo`, switches set in `vite.config.ts`) builds a fully static,
self-contained copy into `dist-demo/`:

- `VITE_MOCK=1`: every API call is answered in the browser. Nothing leaves the tab.
- `VITE_ROUTER=hash`: hash routing (`createHashRouter`), so deep links work on any static host without rewrites.
- `base: "./"`: relative asset URLs, so the same files work under any sub-path.

To host it at `https://chaos-kitten.vercel.app/demo/`, copy `dist-demo/*` into
the website's `public/demo/`, or any static host's `demo/` folder. Links look
like `/demo/#/scans/<id>`. Set `VITE_BASE=/demo/` when building if you prefer
absolute asset URLs. A dismissible "Live demo — mock data" banner links to the
GitHub repo.

## Mock mode

`src/api/mock/` is an in-browser fake of the whole REST contract. The dashboard
code is the same in both modes: `createClient.ts` injects a fake `fetch` into the
real `ApiClient`, which also serves the event streams.

- **Scans:**
  - a completed full scan of the demo lab, its MCP servers `/mcp` and `/mcp-secure` included (findings across every
    severity)
  - an MCP-only scan of the lab's MCP servers (no spec)
  - a running scan that streams phases, progress and findings over SSE for about 30 s
  - failed, cancelled and incomplete scans
  - other targets, so the Overview has history to show
- **Findings:** modelled on the real demo lab (`examples/demo_api`, `http://localhost:5000`):
  - SQL injection in `POST /api/login` `username`
  - reflected XSS in `GET /api/greet` `name`
  - BOLA on `GET /api/users/{id}`
  - leaked secrets in `/api/debug/config`
  - missing auth on `/api/admin/users`
  - CORS and missing security headers
  - MCP tool findings: a poisoned tool description, dangerous capabilities, no authentication, and SQL injection,
    path traversal, command injection and SSRF through tool arguments (JSON-RPC exchanges, some answered as SSE)
  - prompt injection and system-prompt leakage on the lab assistant (`POST /api/assistant/chat`)
  - and more

  Each finding has evidence, request/response exchanges, a curl proof of
  concept, remediation and references.
- **Profiles, spec preview and reports:**
  - 28 attack profiles
  - `/specs/preview` for any pasted or uploaded spec, and for the lab's MCP servers (their tools, as the server lists
    them)
  - HTML, JSON, Markdown, SARIF and JUnit reports, rendered in the browser
- **New scans:** scans you start from **New scan** run a simulated scan you can watch live.
- **SSE:** the stream runs through the real SSE parser, with `Last-Event-ID` and reconnect semantics.

## Architecture

```
src/
  main.tsx, App.tsx      bootstrap: ApiClient → ApiProvider → QueryClient → Toasts → Router
  router.tsx             routes; browser router normally, hash router in the demo build
  api/
    types.ts             TypeScript mirror of the Python models (chaos_kitten/models)
    client.ts            ApiClient: typed wrapper for every /api/v1 endpoint, error envelope → ApiError
    errors.ts            ApiError, envelope/FastAPI parsing, field-error mapping
    sse.ts               SSE wire parser + ScanEventStream (dedupe by seq, close on scan.finished,
                         reconnect with ?after=<seq> and backoff once the browser gives up)
    queries.ts           TanStack Query hooks and keys
    token.ts, authSignal.ts  API-token storage, "401 happened" signal for the token prompt
    mock/                in-browser backend + fixtures (only bundled when VITE_MOCK=1)
  hooks/                 useScanLive (SSE → reducer), useTheme, useNow, …
  lib/                   pure logic: filters/sorting, live-progress reducer, scan-form validation
                         and request building, curl/HTTP formatting, highlighting, formatting
  boardui/               BoardUI components, copied in (see its README)
  components/ui/         primitives over them: Button, Badge, Card, Dialog, Drawer, Tabs, Tooltip, Toast, …
  components/layout/     AppShell (top bar, tool dock, phone dock, demo banner, token dialog), page chrome
  components/scans/      scan table, live header, phase stepper, endpoints/activity/reports panels,
                         new-scan pieces (profile picker, spec preview, auth identities)
  components/findings/   filters, sortable table, finding drawer, request/response viewer
  pages/                 Overview, Scans, New scan, Scan detail, Profiles, Settings, 404
```

### Pages

- **Overview:** live scans, open critical/high on the latest scan per target, severity breakdown, recent scans, targets, and a first-run state that suggests `chaos-kitten scan --demo`.
- **Scans:** search, status filter, pagination, a mini severity bar per scan, and delete with confirmation.
- **New scan:**
  - target and spec (URL, upload or paste), with an endpoint preview
  - MCP servers (repeatable, validated against the scan scope); the preview lists their tools, and with
    Auto-discover only the MCP servers are scanned
  - profiles grouped by category
  - intensity
  - safety: destructive mode needs the target host typed in; dry run, request budget, allowed domains
  - auth: bearer, API key or basic, plus an optional second identity for BOLA checks
  - advanced phases
  - an LLM goal, disabled when `/info` says no LLM is available
- **Scan detail:**
  - live header (status, phase stepper, progress and connection state from SSE) with cancel
  - severity tiles that also filter
  - tabs: Findings (filters, search, sortable table, evidence drawer), Endpoints (coverage), Activity (event log) and Reports (download, open HTML)
  - MCP endpoints read as `POST /mcp · tool read_file`; the evidence drawer decodes JSON-RPC and SSE answers (pretty
    JSON, the tool output, the tool as listed by `tools/list`), and OWASP chips link API 2023, Top 10 2021 and LLM
    Top 10 2025 ids to their pages
- **Profiles:** search, filter by category and availability, and a drawer with payloads, matchers and remediation.
- **Settings:** server version, data directory, API token, LLM status, optional extras, theme and links.

### Conventions

- The dashboard follows the server contract and owns no data. The URL holds view state: tab, open finding, filters and page.
- Light and dark themes: the device's setting decides until the user picks one, which is saved in `localStorage`. `public/theme-init.js` sets the theme before the first paint.
- Accessibility:
  - native controls where possible
  - visible focus rings
  - focus is trapped in dialogs and restored when they close
  - `aria-sort` on sortable headers
  - `role="log"` on the activity feed
  - respects `prefers-reduced-motion`

## Tests

`npm test` runs Vitest with jsdom:

- `api/client.test.ts`: URL and query building, auth header, the error envelope and FastAPI `detail`, non-JSON and network errors, the 401 hook, 204, report downloads and `Content-Disposition`.
- `api/sse.test.ts`: the SSE parser (chunking, CRLF and CR, comments, ids, retry), event decoding, and stream dedupe, close and reconnect/backoff.
- `lib/*.test.ts`: finding and profile filters and sorting, the live-progress reducer, activity lines, scan-form validation and request building, curl and highlight helpers, MCP labels and JSON-RPC/SSE decoding (`mcp.test.ts`), OWASP/CWE ids (`taxonomy.test.ts`).
- `components/findings/findings.test.tsx`: sorting, filtering and opening findings through the real components.
- `components/scans/mcp.test.tsx`: MCP tools in the spec preview, the endpoints table and the findings table, and the decoded tool output.
- `components/ui/SeverityStrip.test.tsx`: the severity tiles as filter buttons.
- `pages/pages.test.tsx`: the whole app against the mock backend, covering Overview, the navigation and tool docks, the scan-detail drawer, severity tiles that filter, New scan validation and launch, and the API-token prompt on 401.

## Screenshots

```bash
npm run build:demo && npx vite preview --mode demo --port 4173 &
NODE_PATH=/path/to/node_modules/with/playwright npm run screenshots -- --out ./shots
# options: --url http://127.0.0.1:4173/  --light  --banner  --width 1440 --height 900
```

The script captures:

- Overview
- the live scan
- scan detail, with the finding drawer open
- New scan, with the endpoint preview
- Profiles, with the profile drawer open
- Settings

It exits non-zero if the page logged console errors or a screen scrolls sideways (try `--width 390 --height 844`).

The docs and website images come from the real app instead, with realistic lab data:

```bash
python examples/demo_api/app.py &                                  # the lab on :5000
chaos-kitten serve --data-dir "$(mktemp -d)" --no-open &            # an empty data dir
NODE_PATH=/path/to/node_modules/with/playwright npm run screenshots:live -- \
  --url http://127.0.0.1:8484 --token <token from the printed link> --lab http://127.0.0.1:5000 --out ./shots
```

It runs three scans (one cancelled, one with two identities and the lab's MCP servers `/mcp` and `/mcp-secure`) and
writes 1440x900 PNGs at 2x: `new-scan`, `scan-live`, `scan-detail`, `scan-finding`, `scan-mcp-finding` (a tool
finding with the decoded JSON-RPC output), `scan-endpoints` (the MCP server and tool rows), `overview`, `profiles` and
`settings`. `scan-detail.png` becomes
`website/public/screenshots/dashboard.webp`, and with `--light` `dashboard-light.webp` (WebP, quality 86; the README's
copies are `docs/assets/screenshots/dashboard-scan*.webp`); from a `--light` run, `scan-finding.png` and `new-scan.png` go to
`docs/assets/dashboard/` as 256-colour PNGs (median cut, no dithering). Keep every file under 400 KB.
