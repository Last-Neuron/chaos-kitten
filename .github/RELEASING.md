# Releasing Chaos Kitten

Releases are tag-driven. Pushing a tag `vX.Y.Z` on `main` runs
[`.github/workflows/release.yml`](workflows/release.yml), which:

1. **verify**: checks that the tag equals `chaos_kitten/_version.py`, that
   `npm/package.json` has the same version, that `CHANGELOG.md`
   has a dated `## [X.Y.Z] - YYYY-MM-DD` section and that the commit is on `main`
   (`scripts/release_check.py`);
2. **dashboard**: builds the React dashboard into `chaos_kitten/server/static/`;
3. **build**: `uv build` (sdist + wheel with the dashboard), `twine check`, `npm pack` of
   the launcher in `npm/`, and a signed build-provenance attestation for every file;
4. **pypi**: publishes to PyPI with Trusted Publishing (environment `pypi`, no token).
   Pre-releases (`vX.Y.ZrcN`, `aN`, `bN`) go to **TestPyPI** instead (environment `testpypi`);
5. **npm**: publishes the npx launcher with npm Trusted Publishing (environment `npm`, no
   token), after PyPI because it starts the PyPI release with its own version. Final
   releases only;
6. **clean-install**: installs both from the registries on clean Linux, macOS and Windows
   machines;
7. **image**: builds `ghcr.io/last-neuron/chaos-kitten` for `linux/amd64` and `linux/arm64`
   with provenance and SBOM attestations, tagged `X.Y.Z`, `X.Y`, `X`, `latest` and
   `sha-<commit>` (pre-releases only get their exact tag);
8. **github-release**: creates the GitHub release with the CHANGELOG section as notes, and
   the sdist, wheel, npm tarball and `SHA256SUMS` attached;
9. **major-tag**: moves `vX` (e.g. `v1`) to the release so `uses: Last-Neuron/chaos-kitten@v1`
   picks it up (final releases only).

Versions follow [SemVer](https://semver.org) and are written in PEP 440 form
(`1.2.0`, `1.2.0rc1`; npm spells the second one `1.2.0-rc.1`). Tags are `v` + the version: `v1.2.0`, `v1.2.0rc1`.

## Cutting a release

1. Make sure `main` is green (CI, CodeQL) and the e2e benchmark passes.
2. On a branch, bump the version in `chaos_kitten/_version.py`, then give npm the same one
   (the release stops if they differ):

   ```bash
   (cd npm && npm version 1.2.0 --no-git-tag-version)
   ```

3. In `CHANGELOG.md`, turn the pending section into the release section with today's
   date (UTC), and keep the link reference at the bottom up to date:

   ```markdown
   ## [1.2.0] - 2027-01-15
   ```

   For a release candidate (`1.2.0rc1`) the `## [1.2.0]` section may still say `Unreleased`.
4. Check locally:

   ```bash
   python scripts/release_check.py v1.2.0
   python scripts/gen_schema.py --check
   make check build
   ```

5. Open a PR (`chore(release): 1.2.0`), get it reviewed and merged.
6. Tag the merge commit on `main` and push the tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -a v1.2.0 -m "Chaos Kitten 1.2.0"
   git push origin v1.2.0
   ```

7. Approve the `pypi` and `npm` environment deployments when the workflow asks (required reviewers).
8. Afterwards: check https://pypi.org/project/chaos-kitten/, https://www.npmjs.com/package/chaos-kitten, `docker pull ghcr.io/last-neuron/chaos-kitten:1.2.0`,
   the GitHub release page, and that `v1` points at the new tag. Add a fresh
   `## [Unreleased]` section to `CHANGELOG.md` for the next cycle.

For 1.0.0 only, also remove the "not on PyPI yet" notes in the same PR: `README.md`,
`docs/getting-started/installation.md`, `website/public/llms.txt`, and
`PRE_RELEASE_INSTALL` in `website/src/lib/site.ts` (set it to `null`).

If a job fails after PyPI accepted the upload, do **not** re-tag the same version (PyPI
and npm never accept a version twice): fix forward with `X.Y.(Z+1)`. A failed `npm`,
`clean-install`, `image`, `github-release` or `major-tag` job can be re-run from the Actions page.

## One-time setup (repository owner)

These steps need admin rights and are done once:

- [ ] **PyPI Trusted Publishing.** On https://pypi.org/manage/account/publishing/ add a
      *pending publisher*: project `chaos-kitten`, owner `Last-Neuron`, repository
      `chaos-kitten`, workflow `release.yml`, environment `pypi`. This does not reserve
      the name: PyPI gives it to whoever publishes first, so release soon after.
- [ ] **TestPyPI Trusted Publishing.** Same on https://test.pypi.org with environment `testpypi`.
- [ ] **npm Trusted Publishing.** npm can only trust a workflow for a package that exists,
      and a new trust setting expires unless it publishes within two days. So do this on
      release day, with an npm account that has two-factor authentication, in a clone:

      ```bash
      cd npm
      npm login
      npm version 0.0.1 --no-git-tag-version
      npm publish --tag setup          # claims the name; asks for the second factor
      npm trust github chaos-kitten --file release.yml \
        --repo Last-Neuron/chaos-kitten --env npm --allow-publish   # npm 11.15 or newer
      git checkout package.json
      ```

      After the first real release, run `npm deprecate chaos-kitten@0.0.1 "Use 1.0.0 or newer"`,
      then choose "Require two-factor authentication and disallow tokens" in the package's
      settings on npmjs.com.
- [ ] **Environments** (Settings > Environments): create `pypi` and `npm` (required
      reviewers = maintainers; deployment branches and tags: `v*`) and `testpypi`.
- [ ] **GHCR**: after the first image push, open the package settings of
      `ghcr.io/last-neuron/chaos-kitten`, link it to this repository, make it **public**
      and give the repository's Actions *write* access.
- [ ] **Tag protection** (Settings > Rules > Rulesets): protect `v*` tags against deletion
      and non-maintainer creation. If the ruleset also blocks updates, add GitHub Actions
      as a bypass actor so the `major-tag` job can move `v1`.
- [ ] **Branch protection** for `main`: require PR review and the `CI` checks (`Lint &
      type-check`, `Tests (...)`, `E2E benchmark (demo lab)`, `Package (sdist + wheel)`,
      `Docker image (build + smoke test)`, `Workflow lint (actionlint + zizmor)`,
      `Secret scan (gitleaks)`), CodeQL and `Dependency review`; require linear history.
- [ ] **Security**: enable private vulnerability reporting, Dependabot alerts and security
      updates, secret scanning with push protection, and code scanning (CodeQL workflow).
- [x] **Pin actions to commit SHAs**: done, and enforced by `"*": hash-pin` in `.github/zizmor.yml`.
      Dependabot keeps the SHAs and their version comments current.
- [ ] **Repository metadata**: description "Open-source API security scanner (DAST) for
      REST & GraphQL: safe by default, CI-native, optional AI"; website
      https://chaos-kitten.vercel.app; topics `api-security dast openapi graphql
      security-scanner owasp-api-top-10 sarif github-actions devsecops python`.
- [ ] **Labels** used by `.github/release.yml` and the issue forms: `bug`, `enhancement`,
      `false-positive`, `profile`, `detection`, `security`, `breaking-change`,
      `documentation`, `dependencies`, `ci`, `dashboard`, `reports`, `triage`,
      `skip-changelog`.
- [ ] **GitHub Marketplace**: publish the action from the first release page
      ("Publish this Action to the GitHub Marketplace").
