/**
 * Single source of truth for product facts shown on the website.
 *
 * Everything a release can change (version, install commands, CLI invocations,
 * the GitHub Action reference) lives here so it can be switched in one place at
 * release time. Commands follow the CLI contract in the 1.0 plan.
 */

export const SITE_URL = "https://chaos-kitten.vercel.app";
export const SITE_NAME = "Chaos Kitten";

/** Shown in the header, hero badge, JSON-LD and the OG alt text. */
export const VERSION = "1.0.0";

export const TAGLINE =
  "Open-source API security scanner for developers and CI. Finds broken auth, BOLA, injection and misconfigurations in REST & GraphQL APIs — safe by default, works offline, AI optional.";

export const SHORT_DESCRIPTION =
  "Open-source API security scanner for REST & GraphQL. Safe by default, CI-native, works offline — AI optional.";

export const REPO_OWNER = "Last-Neuron";
export const REPO_NAME = "chaos-kitten";
export const REPO_SLUG = `${REPO_OWNER}/${REPO_NAME}`;
export const REPO_URL = `https://github.com/${REPO_SLUG}`;
export const ORG_URL = `https://github.com/${REPO_OWNER}`;
export const DEFAULT_BRANCH = "main";

export const LINKS = {
  repo: REPO_URL,
  releases: `${REPO_URL}/releases`,
  issues: `${REPO_URL}/issues`,
  newIssue: `${REPO_URL}/issues/new/choose`,
  discussions: `${REPO_URL}/discussions`,
  contributors: `${REPO_URL}/graphs/contributors`,
  license: `${REPO_URL}/blob/${DEFAULT_BRANCH}/LICENSE`,
  contributing: `${REPO_URL}/blob/${DEFAULT_BRANCH}/CONTRIBUTING.md`,
  changelogFile: `${REPO_URL}/blob/${DEFAULT_BRANCH}/CHANGELOG.md`,
  securityPolicy: `${REPO_URL}/security/policy`,
  securityFile: `${REPO_URL}/blob/${DEFAULT_BRANCH}/SECURITY.md`,
  reportVulnerability: `${REPO_URL}/security/advisories/new`,
  demoLab: `${REPO_URL}/tree/${DEFAULT_BRANCH}/examples/demo_api`,
  goodFirstIssues: `${REPO_URL}/labels/good%20first%20issue`,
} as const;

/** GitHub "edit this file" / "view this file" URL builders for repo-relative paths. */
export const editUrl = (repoPath: string) =>
  `${REPO_URL}/edit/${DEFAULT_BRANCH}/${encodeRepoPath(repoPath)}`;
export const blobUrl = (repoPath: string) =>
  `${REPO_URL}/blob/${DEFAULT_BRANCH}/${encodeRepoPath(repoPath)}`;

function encodeRepoPath(repoPath: string) {
  return repoPath
    .split("/")
    .filter(Boolean)
    .map((part) => encodeURIComponent(part))
    .join("/");
}

export type InstallMethod = {
  id: string;
  label: string;
  command: string;
  note: string;
  /** Optional follow-up command shown under the note. */
  then?: string;
};

export const INSTALL_METHODS: readonly InstallMethod[] = [
  {
    id: "pipx",
    label: "pipx",
    command: "pipx install chaos-kitten",
    note: "Recommended: an isolated install of the CLI. Python 3.10+.",
  },
  {
    id: "pip",
    label: "pip",
    command: "pip install chaos-kitten",
    note: "Into the current virtual environment. Python 3.10+.",
  },
  {
    id: "docker",
    label: "Docker",
    command: "docker pull ghcr.io/last-neuron/chaos-kitten",
    note: "No Python needed. The image runs as a non-root user; mount your spec and config at /work:",
    then: 'docker run --rm -v "$PWD:/work" ghcr.io/last-neuron/chaos-kitten scan -c chaos-kitten.yaml',
  },
  {
    id: "source",
    label: "From source",
    command: "pipx install git+https://github.com/Last-Neuron/chaos-kitten",
    note: "Tracks the main branch.",
  },
] as const;

export const COMMANDS = {
  install: "pipx install chaos-kitten",
  installDemo: 'pipx install "chaos-kitten[demo]"',
  installAi: 'pipx install "chaos-kitten[ai]"',
  demoLab: "chaos-kitten demo",
  scanDemo: "chaos-kitten scan --demo",
  init: "chaos-kitten init",
  scanConfig: "chaos-kitten scan -c chaos-kitten.yaml",
  serve: "chaos-kitten serve",
} as const;

/** Where `chaos-kitten serve` listens by default. */
export const DASHBOARD_URL = "http://127.0.0.1:8484";

export const ACTION_REF = `${REPO_SLUG}@v1`;

/** The GitHub Actions workflow shown on the home page and in the CI section. */
export const ACTION_WORKFLOW = `name: API security
on: [pull_request]

permissions:
  contents: read
  security-events: write  # SARIF upload

jobs:
  chaos-kitten:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Start the API under test
        run: docker compose up -d --wait api
      - uses: ${ACTION_REF}
        with:
          target: http://localhost:8080
          spec: openapi.yaml
          fail-on: high         # high or critical
          min-confidence: firm  # skip tentative
`;

/** The safety section of a config file, shown in "Safe by default". */
export const SAFETY_CONFIG = `version: 1
target:
  base_url: https://staging.example.com
  spec: openapi.yaml
auth:
  identities:  # user_b enables BOLA checks
    default: { type: bearer, token: \${API_TOKEN} }
    user_b: { type: bearer, token: \${API_TOKEN_B} }
safety:
  allowed_domains: []      # target host only
  destructive_mode: false  # no DELETE
  max_requests: 10000      # hard budget
  max_duration: 900        # seconds
  exclude_paths: ["/logout", "/admin/*"]
executor:
  rate_limit: 10           # req/s per host
llm:
  provider: none           # never call a model
`;

export const INPUT_FORMATS = ["OpenAPI 2.0", "OpenAPI 3.0", "OpenAPI 3.1", "Postman 2.1", "GraphQL"] as const;
export const OUTPUT_FORMATS = ["HTML", "JSON", "Markdown", "SARIF 2.1.0", "JUnit", "PDF"] as const;

export type NavLink = { href: string; label: string };

export const PRIMARY_NAV: readonly NavLink[] = [
  { href: "/#features", label: "Features" },
  { href: "/docs/", label: "Docs" },
  { href: "/compare/", label: "Compare" },
  { href: "/demo/", label: "Live demo" },
  { href: "/changelog/", label: "Changelog" },
];

export const FOOTER_NAV: ReadonlyArray<{ title: string; links: ReadonlyArray<NavLink & { external?: boolean }> }> = [
  {
    title: "Product",
    links: [
      { href: "/#features", label: "What it finds" },
      { href: "/#how-it-works", label: "How it works" },
      { href: "/#safety", label: "Safe by default" },
      { href: "/#ci", label: "CI integration" },
      { href: "/demo/", label: "Live demo" },
      { href: "/compare/", label: "Compare" },
    ],
  },
  {
    title: "Resources",
    links: [
      { href: "/docs/", label: "Documentation" },
      { href: "/changelog/", label: "Changelog" },
      { href: LINKS.releases, label: "Releases", external: true },
      { href: LINKS.discussions, label: "Discussions", external: true },
      { href: LINKS.newIssue, label: "Report an issue", external: true },
    ],
  },
  {
    title: "Project",
    links: [
      { href: LINKS.repo, label: "GitHub", external: true },
      { href: LINKS.contributing, label: "Contributing", external: true },
      { href: "/security/", label: "Security" },
      { href: "/privacy/", label: "Privacy" },
      { href: "/terms/", label: "Terms" },
    ],
  },
];
