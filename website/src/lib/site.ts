/**
 * Single source of truth for product facts shown on the website.
 *
 * Everything a release can change (version, install commands, CLI invocations,
 * the GitHub Action snippet, benchmark numbers) lives here so it can be
 * switched in one place. Every command below was run against the 1.0.0 CLI
 * (see "Release checks" in website/README.md before changing one). The same
 * facts are repeated in public/llms.txt: keep the two in step.
 */

export const SITE_URL = "https://chaos-kitten.vercel.app";
export const SITE_NAME = "Chaos Kitten";

/** chaos_kitten/_version.py. Shown in the header, hero badge, JSON-LD and footer. */
export const VERSION = "1.0.0";

export const TAGLINE =
  "Open-source API security scanner for the agentic era. It finds broken authorization, injection and leaks in the APIs AI helps you write, gates agent-authored pull requests in CI, runs inside your coding agent, and tests MCP servers and LLM endpoints. Deterministic, safe by default, works offline. AI optional.";

/** The home page's <title>, also the default title and the share-card title. */
export const HOME_TITLE = `${SITE_NAME}: open-source API, MCP and LLM security scanner`;

export const SHORT_DESCRIPTION =
  "Free, open-source security scanner for REST and GraphQL APIs, MCP servers and LLM endpoints. Runs locally, safe by default, with evidence for every finding.";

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
  labGroundTruth: `${REPO_URL}/blob/${DEFAULT_BRANCH}/examples/demo_api/expected_findings.yaml`,
  agentPrGate: `${REPO_URL}/blob/${DEFAULT_BRANCH}/examples/ci/agent-pr-gate.yml`,
  agentExamples: `${REPO_URL}/tree/${DEFAULT_BRANCH}/examples/agents`,
  goodFirstIssues: `${REPO_URL}/labels/good%20first%20issue`,
} as const;

/** Docs pages the marketing pages link to (rendered from ../docs). */
export const DOCS = {
  installation: "/docs/getting-started/installation/",
  quickstart: "/docs/getting-started/quickstart/",
  codingAgents: "/docs/guides/coding-agents/",
  mcpAndLlm: "/docs/guides/mcp-and-llm/",
  githubActions: "/docs/guides/ci/github-actions/",
  specDiff: "/docs/guides/ci/spec-diff/",
  scopeAndSafety: "/docs/guides/scope-and-safety/",
  llmAssistant: "/docs/guides/llm-assistant/",
  rules: "/docs/reference/rules/",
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
};

/**
 * Install methods for the quick start. The `demo` extra adds the lab's web
 * server (Flask) and `mcp` the official MCP SDK for `chaos-kitten mcp`; the
 * scanner itself needs neither.
 */
export const INSTALL_METHODS: readonly InstallMethod[] = [
  {
    id: "pipx",
    label: "pipx",
    command: 'pipx install "chaos-kitten[demo,mcp]"',
    note: "Recommended: an isolated install of the CLI. Python 3.10+. The extras add the practice lab and the MCP server for coding agents.",
  },
  {
    id: "uv",
    label: "uv",
    command: 'uv tool install "chaos-kitten[demo,mcp]"',
    note: "The same isolated install with uv. Python 3.10+.",
  },
  {
    id: "pip",
    label: "pip",
    command: 'pip install "chaos-kitten[demo,mcp]"',
    note: "Into the current virtual environment. Python 3.10+.",
  },
] as const;

/**
 * 1.0.0 is not on PyPI yet (the README's Quickstart says the same), so the
 * commands above do not work until it is published. Until then the quick start
 * shows this install from a clone. Set it to null once `pip install
 * chaos-kitten` installs 1.0.0.
 */
export const PRE_RELEASE_INSTALL: string | null = `git clone ${REPO_URL} && pip install "./chaos-kitten[demo,mcp]"`;

/** The container image, for CI runners and machines without Python. */
export const DOCKER = {
  image: "ghcr.io/last-neuron/chaos-kitten:1",
  /** Run as your own user so the reports and scan history are yours. */
  run: `docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -e CHAOS_KITTEN_HOME=/work/.chaos-kitten ghcr.io/last-neuron/chaos-kitten:1 scan -c chaos-kitten.yaml`,
} as const;

export const COMMANDS = {
  install: 'pipx install "chaos-kitten[demo,mcp]"',
  installAi: 'pipx install "chaos-kitten[ai]"',
  demoLab: "chaos-kitten demo",
  scanDemo: "chaos-kitten scan --demo",
  init: "chaos-kitten init",
  scanConfig: "chaos-kitten scan -c chaos-kitten.yaml",
  serve: "chaos-kitten serve",
  /** Scan the lab's MCP server only (the lab must be running). */
  scanMcp: "chaos-kitten scan -t http://127.0.0.1:5000 --mcp /mcp",
  /** Register the MCP server with Claude Code. */
  claudeMcpAdd: "claude mcp add chaos-kitten -- chaos-kitten mcp",
  /** The human sets the target allowlist on the command line. */
  mcpAllowTarget: "chaos-kitten mcp --allow-target staging.example.com",
  specDiff: "chaos-kitten diff old.yaml new.yaml --fail-on-breaking-security",
} as const;

/** Where `chaos-kitten serve` listens by default. */
export const DASHBOARD_URL = "http://127.0.0.1:8484";

export const ACTION_REF = `${REPO_SLUG}@v1`;

/**
 * The GitHub Actions workflow shown in the CI section. Its inputs were run
 * through action.yml's scan step against the lab (status completed, exit code 1
 * at fail-on high, SARIF written) and the file passes actionlint 1.7.
 */
export const ACTION_WORKFLOW = `name: API security
on: pull_request

permissions:
  contents: read

jobs:
  chaos-kitten:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # SARIF upload
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - name: Start the API under test
        run: docker compose up -d --wait api
      - uses: ${ACTION_REF}
        with:
          target: http://127.0.0.1:8080
          spec: openapi.yaml
          mcp-endpoints: /mcp   # optional: its MCP server
          fail-on: high         # high or critical fails
          min-confidence: firm  # tentative is skipped
`;

/** The project-scope file `claude mcp add --scope project chaos-kitten -- chaos-kitten mcp` writes. */
export const MCP_CLIENT_CONFIG = `{
  "mcpServers": {
    "chaos-kitten": {
      "type": "stdio",
      "command": "chaos-kitten",
      "args": ["mcp"]
    }
  }
}
`;

/** The tools `chaos-kitten mcp` exposes (tools/list of the 1.0.0 server). */
export const MCP_TOOLS = [
  "scan_api",
  "get_scan",
  "cancel_scan",
  "list_scans",
  "list_findings",
  "get_finding",
  "list_profiles",
  "diff_specs",
  "validate_config",
] as const;

/** The safety section of a config file, shown in "Safe by default". Validated with load_config(). */
export const SAFETY_CONFIG = `version: 1
target:
  base_url: https://staging.example.com
  spec: openapi.yaml
auth:
  identities:  # a second one enables BOLA checks
    default: { type: bearer, token: "\${API_TOKEN}" }
    user_b: { type: bearer, token: "\${API_TOKEN_B}" }
safety:
  allowed_domains: []      # target host only
  destructive_mode: false  # default: no DELETE
  max_requests: 10000      # hard budget
  max_duration: 900        # seconds
  exclude_paths: ["/logout", "/admin/*"]
executor:
  rate_limit: 10           # req/s per host
llm:
  provider: none           # never call a model
`;

/** docs/guides/inputs.md. GraphQL is an SDL file, an introspection result or live introspection. */
export const INPUT_FORMATS = ["OpenAPI 2.0", "OpenAPI 3.0", "OpenAPI 3.1", "Postman 2.0/2.1", "GraphQL"] as const;
export const OUTPUT_FORMATS = ["HTML", "JSON", "Markdown", "SARIF 2.1.0", "JUnit", "PDF"] as const;

/**
 * The default `chaos-kitten scan --demo` run of the README's Benchmark table
 * (1.0.0, 2026-12-20), scored with scripts/check_benchmark.py against
 * examples/demo_api/expected_findings.yaml. Re-measured for this page on the
 * same day: 23/23, 0 false positives, 25 findings, 1,403 requests, 27.8 s.
 * Change these only together with the README.
 */
export const BENCHMARK = {
  /** Expected findings that need no opt-in mode (VULN-01 to VULN-21). */
  expected: 23,
  found: 23,
  /** Safe control endpoints (16) and MCP tools (1) that must stay clean. */
  controls: 17,
  falsePositives: 0,
  findings: 25,
  requests: 1403,
  durationSeconds: 28,
  /** Expected findings that need --stateful or --race with destructive mode; not part of the default run. */
  optInOnly: 3,
} as const;

export type NavLink = { href: string; label: string };

export const PRIMARY_NAV: readonly NavLink[] = [
  { href: "/#features", label: "Features" },
  { href: "/#coding-agents", label: "Agents" },
  { href: "/docs/", label: "Docs" },
  { href: "/compare/", label: "Compare" },
  { href: "/demo/", label: "Live demo" },
  { href: "/learn/", label: "Learn" },
];

export const FOOTER_NAV: ReadonlyArray<{ title: string; links: ReadonlyArray<NavLink & { external?: boolean }> }> = [
  {
    title: "Product",
    links: [
      { href: "/#features", label: "What it finds" },
      { href: "/#ci", label: "Gate agent PRs in CI" },
      { href: "/#coding-agents", label: "Inside coding agents" },
      { href: "/#agent-surface", label: "MCP & LLM endpoints" },
      { href: "/#safety", label: "Safe by default" },
      { href: "/demo/", label: "Live demo" },
      { href: "/compare/", label: "Compare" },
    ],
  },
  {
    title: "Resources",
    links: [
      { href: "/docs/", label: "Documentation" },
      { href: "/learn/", label: "Security guides" },
      { href: "/changelog/", label: "Changelog" },
      { href: "/llms.txt", label: "llms.txt" },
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
