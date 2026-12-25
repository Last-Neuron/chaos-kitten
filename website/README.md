# chaos-kitten.vercel.app

The marketing site and documentation for [Chaos Kitten](https://github.com/Last-Neuron/chaos-kitten).
It is a fully static Next.js export: no server, no analytics, no third-party scripts, fonts or CSS.

- **Stack:** Next.js 16 (App Router, `output: "export"`), React 19, TypeScript (strict), Tailwind CSS v4, lucide-react icons.
- **Fonts:** Inter and JetBrains Mono, self-hosted with `next/font/local` from the `@fontsource-variable/*` packages.
- **Brand:** the design tokens in `src/app/globals.css` mirror `dashboard/src/index.css`: soft glass panes on a pale backdrop, ink for controls, pastel tiles for numbers, in a dark and a light theme. The kitten's source drawings are in `docs/assets/brand/`.

## Develop

```bash
cd website
npm ci
npm run dev        # http://localhost:3000 (runs prepare-content first)
```

| Script | What it does |
| --- | --- |
| `npm run dev` | Dev server. `predev` copies the dashboard demo and the docs images into `public/` and checks `public/llms.txt`. |
| `npm run build` | Static export to `out/` (`prebuild` runs the same steps). |
| `npm run build:vercel` | Builds the dashboard demo first (`../dashboard`, `npm run build:demo`), then the site. A failed dashboard build is not fatal: `/demo/` then shows a fallback page. |
| `npm start` | Serves `out/` locally with `serve`. |
| `npm run lint` | ESLint (`eslint-config-next`) with `--max-warnings 0`. |
| `npm run typecheck` | `tsc --noEmit`. |
| `npm run check` | Lint, type-check and build. |
| `npm run screenshots:report` / `screenshots:dashboard` / `og-image` | Regenerate the product screenshots and the social card (see [Screenshots](#screenshots-and-social-card)). |

Environment variables (all optional):

| Variable | Effect |
| --- | --- |
| `GITHUB_TOKEN` | Raises the GitHub API rate limit for the build-time contributors list. |
| `CHAOS_KITTEN_OFFLINE=1` | Skip the GitHub API call; the contributors section shows a link instead of avatars. |
| `CHAOS_KITTEN_DEMO_DIR` | Use another dashboard demo build instead of `../dashboard/dist-demo`. |
| `NODE_USE_ENV_PROXY=1` | Make Node's `fetch` honour `HTTPS_PROXY` (Node 22.21+/24+), for builds behind a proxy. |

## Where things live

```
website/
├─ docs.config.json          which ../docs files are published and in what order
├─ vercel.json               build command, redirects, security headers, caching
├─ scripts/                  prebuild copy and check steps, screenshot and social-card generators
├─ content/learn/            the /learn guides (Markdown)
├─ public/llms.txt           the site summary for LLMs and coding agents (llmstxt.org format)
├─ public/brand/             kitten drawings (svg)      public/screenshots/  product screenshots
└─ src/
   ├─ lib/site.ts            ← version, install methods, commands, links, nav: edit copy here
   ├─ lib/docs.ts            docs discovery, sidebar, prev/next, aliases
   ├─ lib/markdown.tsx       Markdown → React pipeline (shared by /docs and /changelog)
   ├─ lib/metadata.ts        per-page canonical / Open Graph / Twitter metadata
   ├─ lib/github.ts          build-time contributors fetch (with offline fallback)
   ├─ app/                   layout, globals.css, icons, OG image, robots, sitemap, 404
   │  └─ (marketing)/        /, /docs, /docs/[...slug], /compare, /changelog, /security, /privacy, /terms, /demo fallback
   └─ components/            header, footer, code blocks, terminal, home/ sections, docs/ shell
```

**Single source of truth.** The version, install commands, CLI commands, the GitHub Action snippet,
the MCP client config and tool list, the safety config sample, the benchmark numbers and every outbound
link are defined once in `src/lib/site.ts`. They follow the 1.0 CLI contract (`chaos-kitten demo`,
`scan --demo`, `init`, `scan -c`, `serve`, `mcp`, `diff`, `--fail-on`, `--min-confidence`, `--no-llm`).
Change them there, not in components.

`PRE_RELEASE_INSTALL` in the same file is the install-from-a-clone command shown while the current version
is not on PyPI (the hero's quick start and the final call to action). Set it to `null` once
`pip install chaos-kitten` installs the release.

## llms.txt

`public/llms.txt` is a short Markdown summary of the product for LLMs and coding agents, in the
[llmstxt.org](https://llmstxt.org/) format, with absolute links to the docs. It repeats facts from
`src/lib/site.ts` (version, install, commands, the Action snippet), so update both together.
`scripts/check-llms-txt.mjs` runs before every dev and production build and fails it when a docs link
does not match a published page (honouring `docs.config.json`), lacks its trailing slash, or the
`Version` line differs from `VERSION`.

## Docs rendering

`/docs` is generated at build time from the repository's `../docs/**/*.md`:

- **Published files.** Everything except the folders and patterns in `docs.config.json`
  (`internal/`, `reviews/` and `*_prd.md` today) and pages with `draft: true` in frontmatter.
- **URLs.** `docs/guides/ci.md` becomes `/docs/guides/ci/`. `index.md` or `README.md` becomes the folder URL,
  and `docs/index.md` becomes `/docs/` (without it, `/docs/` is a generated overview).
- **Titles and order.** The title comes from frontmatter `title`, else the first `# H1`, else the file name.
  Frontmatter `sidebar_label`, `description` and `order` are honoured.
  - Pages are sorted by `order`, then by `leadingPages`, then by file name.
  - Top-level folders become sidebar sections, ordered by `sectionOrder`.
- **Markdown features.**
  - GitHub-flavoured Markdown and raw HTML, sanitized with GitHub's allow-list.
  - Shiki syntax highlighting for light and dark, with copy buttons.
  - Heading anchors, an in-page table of contents, and `> [!NOTE]`-style callouts.
  - Prev/next links and an "Edit this page on GitHub" link.
- **Links.**
  - Relative links to other published `.md` files become site links.
  - Links to anything else in the repository go to GitHub.
  - Images are copied by `scripts/copy-docs-assets.mjs` to `public/docs-assets/<path under docs/>` and get explicit sizes.
- **Notices and aliases.**
  - While `rewriteNotice` is `true` in `docs.config.json`, every docs page shows a notice that the docs are being rewritten for 1.0. Set it to `false` when `docs/` is current.
  - `/quickstart` redirects (in `vercel.json`) to `/docs/getting-started/quickstart/`. Until that page exists, an alias page at that URL forwards to the closest match (`DOC_ALIASES` in `src/lib/docs.ts`).

The same pipeline renders `../CHANGELOG.md` on `/changelog` (a placeholder is shown if the file is missing).

## The `/demo` route

`/demo/` is the dashboard's static demo build (`../dashboard`, `npm run build:demo` → `dist-demo/`, sample data, no backend).

- `scripts/copy-demo.mjs` runs before every build and copies it to `public/demo/`, which is gitignored.
- When no demo build exists, `next.config.ts` adds `fallback.tsx` to `pageExtensions`, so
  `src/app/(marketing)/demo/page.fallback.tsx` renders a friendly page with local instructions instead.
- Links to `/demo/` are plain `<a>` tags (`src/components/site-link.tsx`), because it is a separate app and must not be prefetched as a Next.js route.

## Deploy (Vercel)

The Vercel project uses **Root Directory = `website`** and **Framework = Next.js**. `vercel.json` sets the build command to
`npm run build:vercel`. The build reads `../docs`, `../CHANGELOG.md` and `../dashboard`, so keep
"Include source files outside of the Root Directory in the Build Step" enabled (the default for new projects).

`vercel.json` also defines:

- **Redirects:** `/quickstart` → `/docs/getting-started/quickstart/` and `/privacy-policy` → `/privacy/`.
- **Security headers on every route:**
  - Content-Security-Policy: `default-src 'self'`; images from self, `data:`, `contrib.rocks` and `avatars.githubusercontent.com`; no third-party scripts, styles or fonts; `frame-ancestors 'none'`. `'unsafe-inline'` is required for Next's inline bootstrap scripts in a static export.
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, a restrictive `Permissions-Policy`, `X-Frame-Options: DENY` and `Cross-Origin-Opener-Policy: same-origin`.
- **Docs images:** `/docs-assets/*` gets a sandboxing CSP, so an SVG opened directly cannot run script.
- **Caching:** `/_next/static/*` and `/demo/assets/*` are content-hashed and cached for a year (`immutable`).

## SEO

- **Metadata:** `metadataBase` is `https://chaos-kitten.vercel.app`, with the title template `%s · Chaos Kitten`. Every page has a canonical URL, Open Graph and Twitter `summary_large_image` metadata (`src/lib/metadata.ts`).
- **Generated files:** `robots.txt` and `sitemap.xml` (including every guide and docs page) are generated at build time. Only guides carry a `lastmod`, from their `updated` date: the build time is not a real change date.
- **Guides:** `/learn` renders `content/learn/*.md`, one page per question people search for. `scripts/check-learn.mjs` fails the build on a title over 60 or a description over 160 characters, a missing share card, a broken link or a guide that `llms.txt` does not list. After changing a `heading`, run `npm run learn-cards`. State only what the scanner does today and say what it does not do.
- **Images:** square icons and a 1200×630 social card are committed in `src/app/` (Next.js file conventions).
- **Structured data** (`src/lib/structured-data.tsx`): `SoftwareApplication`, `SoftwareSourceCode`, `WebSite` and `Organization` on the home page, `TechArticle` and `BreadcrumbList` on guides and docs.

## Screenshots and social card

The screenshots in `public/screenshots/` are WebP at 2× density, each under 400 KB. They are made with Playwright, which is not
a dependency of this package. Point `NODE_PATH` at an install of it, e.g. `npm i -g playwright && npx playwright install chromium`.

```bash
# HTML report: report-overview.webp (1440x900 @2x) and one image per finding, expanded.
# Run it twice, with --theme dark and --theme light (light adds a -light suffix to every file).
# The element ids (finding-N) come from the report: pick the command_injection.marker finding on
# run_diagnostics, an mcp.tool-poisoning finding and the prompt_injection.instruction-override finding.
NODE_PATH=$(npm root -g) npm run screenshots:report -- --report chaos-kitten-reports/chaos-kitten-report.html \
  --theme dark --finding finding-1=report-finding --finding finding-N=report-finding-mcp --finding finding-M=report-finding-llm

# Dashboard: build the site (so out/demo exists), serve it, then capture dashboard.webp
npm run build && npx serve@14 out -l 4173
NODE_PATH=$(npm root -g) npm run screenshots:dashboard -- --url http://127.0.0.1:4173/demo/

# Social card: src/app/opengraph-image.png + twitter-image.png (1200x630), from docs/assets/brand/social.svg
NODE_PATH=$(npm root -g) npm run og-image
```

The hero terminal (`src/components/terminal.tsx`) is the end of a real `chaos-kitten scan --demo` run, shortened to
the first five findings: the same transcript as the README's Quickstart. It is hidden from screen readers, which get a
text summary instead.

### Release checks

The report images (dark and light) come from a 1.0.0 `scan --demo` run; `dashboard.webp` and `dashboard-light.webp` come from
`chaos-kitten serve` with a lab scan loaded (`npm run screenshots:live` in `dashboard/`, with and without `--light`, see
`dashboard/scripts/screenshots-live.mjs`). Before tagging a release:

- [ ] Install the release, run `chaos-kitten demo` and, in another terminal, `chaos-kitten scan --demo`.
- [ ] If the numbers changed, update `BENCHMARK` in `src/lib/site.ts`, the terminal transcript, the README and the
  severity tiles in `docs/assets/brand/` (`social.svg`, then `npm run og-image`, and both banners) together
  (`scripts/check_benchmark.py` in the repository root scores a run).
- [ ] Re-capture the report images in both themes (above) and update the alt text in `src/components/home/hero.tsx`,
  `how-it-works.tsx`, `agent-surface.tsx` and `dashboard.tsx` (risk score, counts, request totals).
- [ ] Re-check every command in `src/lib/site.ts` and `public/llms.txt` against `chaos-kitten --help`, and the
  `ACTION_WORKFLOW` snippet with `actionlint`.
- [ ] Once the version is on PyPI, GHCR (`ghcr.io/last-neuron/chaos-kitten`) and the Action's major tag, set
  `PRE_RELEASE_INSTALL` to `null` and remove the "not on PyPI yet" note from `public/llms.txt`.

## Accessibility and performance checklist

- **Structure:** landmarks (`header`, `nav`, `main`, `footer`) and a skip link.
  - Exactly one `h1` per page, with a logical heading order.
  - Visible `:focus-visible` rings.
- **Interactive pieces:**
  - Mobile menu: `aria-expanded`/`aria-controls`; Escape closes it and returns focus; it also closes on outside click and on resize.
  - Install-method tabs follow the WAI-ARIA tabs pattern (arrow keys, Home and End).
  - Copy buttons announce through a live region.
- **Motion and colour:**
  - `prefers-reduced-motion` turns off transitions and smooth scrolling.
  - Colour pairs meet WCAG AA in both themes, and `forced-colors` is supported.
- **Images:** every image has explicit dimensions and alt text (decorative ones use `alt=""`). Only above-the-fold images (header logo, hero screenshot) load eagerly; the rest lazy-load.
