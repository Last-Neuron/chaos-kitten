---
title: GitLab and other CI
description: Run Chaos Kitten in GitLab CI, Jenkins, Azure Pipelines or any system that can run a container or Python.
order: 2
---

# GitLab and other CI systems

Outside GitHub Actions, run the CLI directly, either from the container
image or from a Python install. Every CI system needs the same four things:

1. a way to reach the API under test (a staging URL, or a service started in
   the job);
2. the token or credentials as a masked CI secret, passed through the
   environment;
3. the report directory saved as an artifact;
4. a decision on what fails the build (`--fail-on`).

## GitLab CI

```yaml
# .gitlab-ci.yml
stages:
  - security

api-security:
  stage: security
  image:
    name: ghcr.io/last-neuron/chaos-kitten:1
    entrypoint: [""]   # the image's entrypoint is `chaos-kitten`; GitLab needs a shell
  variables:
    TARGET_URL: https://staging.example.com
    CHAOS_KITTEN_HOME: "$CI_PROJECT_DIR/.chaos-kitten"
  script:
    - >
      chaos-kitten scan
      --target "$TARGET_URL"
      --spec openapi.yaml
      --token "$STAGING_API_TOKEN"
      --format junit --format sarif --format html --format json --format markdown
      --output chaos-kitten-reports
      --fail-on high
      --min-confidence firm
      --no-llm
      --quiet
  artifacts:
    when: always
    expire_in: 30 days
    paths:
      - chaos-kitten-reports/
    reports:
      junit: chaos-kitten-reports/chaos-kitten-report.junit.xml
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_PIPELINE_SOURCE == "schedule"
```

The same file, with comments, is
[`examples/ci/gitlab-ci.yml`](../../../examples/ci/gitlab-ci.yml).

- Define `STAGING_API_TOKEN` as a masked, protected CI/CD variable.
- The JUnit report shows each finding as a failed test case in the merge
  request widget.
- `CHAOS_KITTEN_HOME` keeps the scan history inside the project directory,
  where the job can write.
- To report findings without blocking the pipeline, add
  `allow_failure: {exit_codes: [1]}`. Configuration and spec errors (exit
  code 2) still fail the job.

GitLab's own security dashboard expects its own report schema, which
Chaos Kitten does not produce in 1.0. Use the JUnit report and the HTML
artifact.

## Any CI with Docker

[`examples/ci/docker.sh`](../../../examples/ci/docker.sh) runs a scan with
nothing but Docker:

```bash
TARGET_URL=https://staging.example.com SPEC=openapi.yaml API_TOKEN="$STAGING_API_TOKEN" \
  ./examples/ci/docker.sh
```

It mounts the current directory at `/work`, runs as your user, passes the
token through the environment (not the command line), and writes
`chaos-kitten-reports/chaos-kitten-report.{sarif,html,json,junit.xml}`.
`FAIL_ON` (default `high`) and `CHAOS_KITTEN_IMAGE` change the threshold and
the image.

The core of it, if you want to write your own step:

```bash
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD:/work" \
  -e CHAOS_KITTEN_HOME=/work/.chaos-kitten \
  ghcr.io/last-neuron/chaos-kitten:1 \
  scan --target https://staging.example.com --spec /work/openapi.yaml \
    --output /work/chaos-kitten-reports --format junit --format html \
    --fail-on high --no-llm --quiet
```

`docker stop` and CI job timeouts send SIGTERM. The scan then stops as it does
on Ctrl+C: it writes partial reports and the JSON summary and exits `130`, so
you need no `--init` flag or tini.

## Jenkins

```groovy
pipeline {
  agent any
  stages {
    stage('API security') {
      steps {
        withCredentials([string(credentialsId: 'staging-api-token', variable: 'API_TOKEN')]) {
          sh '''
            TARGET_URL=https://staging.example.com SPEC=openapi.yaml ./examples/ci/docker.sh
          '''
        }
      }
    }
  }
  post {
    always {
      junit allowEmptyResults: true, testResults: 'chaos-kitten-reports/chaos-kitten-report.junit.xml'
      archiveArtifacts artifacts: 'chaos-kitten-reports/**', allowEmptyArchive: true
    }
  }
}
```

## Azure Pipelines

```yaml
steps:
  - script: ./examples/ci/docker.sh
    displayName: Chaos Kitten scan
    env:
      TARGET_URL: https://staging.example.com
      SPEC: openapi.yaml
      API_TOKEN: $(STAGING_API_TOKEN)
  - task: PublishTestResults@2
    condition: always()
    inputs:
      testResultsFormat: JUnit
      testResultsFiles: chaos-kitten-reports/chaos-kitten-report.junit.xml
  - publish: chaos-kitten-reports
    artifact: chaos-kitten-reports
    condition: always()
```

## Without Docker

Install into a virtual environment and run the same command:

```bash
python -m venv .ck
.ck/bin/pip install "chaos-kitten==1.*"
.ck/bin/chaos-kitten scan -c chaos-kitten.yaml --fail-on high --quiet
```

## Exit codes and flags for CI

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at or above `--fail-on`. |
| 1 | At least one finding at or above `--fail-on`. |
| 2 | Usage, config, spec or authentication error. |
| 3 | The scan did not complete (budget, time limit, nothing to test, unreachable target) or hit an internal error, or an endpoint got [no answer from the two-user test](../authentication.md#endpoints-without-an-answer). |
| 130 | Interrupted. |

Useful flags in CI:

- `--quiet`: no progress display.
- `--no-llm`: never call an LLM, even if a key happens to be set.
- `--json-output`: print a one-line JSON summary (status, counts, report
  paths) to standard output for scripts to parse.
- `--max-requests` and `safety.max_duration`: keep the job within its time
  slot. A scan that hits either limit exits with code 3 and still writes its
  reports.

See [Exit codes](../../reference/exit-codes.md) for the full list.
