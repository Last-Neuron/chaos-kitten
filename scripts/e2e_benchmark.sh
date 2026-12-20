#!/usr/bin/env bash
# End-to-end benchmark: scan the Vulnerable Kitten Lab and score the result.
#
#   scripts/e2e_benchmark.sh                 # starts the lab if needed, scans, scores
#   OUT=out scripts/e2e_benchmark.sh         # report directory (default: chaos-kitten-reports/e2e)
#
# Steps: (1) start examples/demo_api/app.py on 127.0.0.1:5000 unless something
# already answers /api/health there (CI starts it in an earlier step), (2) run
# `chaos-kitten scan` with the lab's config, (3) check_benchmark.py against
# expected_findings.yaml, (4) check_sarif.py on the SARIF report.
# Needs the package installed with the `dev` extra (flask, jsonschema).
set -euo pipefail

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python}"
CHAOS_KITTEN="${CHAOS_KITTEN:-chaos-kitten}"
LAB_URL="http://127.0.0.1:5000"
OUT="${OUT:-chaos-kitten-reports/e2e}"
lab_pid=""

cleanup() {
  if [[ -n "$lab_pid" ]]; then
    kill "$lab_pid" 2>/dev/null || true
    wait "$lab_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT

lab_up() { curl -fsS --max-time 2 "$LAB_URL/api/health" >/dev/null 2>&1; }

if lab_up; then
  echo "==> Using the lab already running at $LAB_URL"
else
  echo "==> Starting the lab at $LAB_URL"
  "$PYTHON" examples/demo_api/app.py >"${TMPDIR:-/tmp}/chaos-kitten-lab.log" 2>&1 &
  lab_pid=$!
  for _ in $(seq 1 30); do lab_up && break; sleep 1; done
  lab_up || { echo "lab did not start:"; cat "${TMPDIR:-/tmp}/chaos-kitten-lab.log"; exit 1; }
fi

echo "==> Scanning"
mkdir -p "$OUT"
set +e
"$CHAOS_KITTEN" scan \
  --config examples/demo_api/chaos-kitten.demo.yaml \
  --target "$LAB_URL" \
  --spec examples/demo_api/openapi.yaml \
  --output "$OUT" \
  --format json --format sarif --format html --format junit --format markdown \
  --fail-on none --no-llm --quiet --json-output >"$OUT/summary.json"
scan_exit=$?
set -e
echo "scan exit code: $scan_exit"
cat "$OUT/summary.json"
echo
if [[ "$scan_exit" -ne 0 ]]; then
  echo "scan failed (exit $scan_exit)"
  exit "$scan_exit"
fi

echo "==> Benchmark"
summary_args=()
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then summary_args=(--markdown "$GITHUB_STEP_SUMMARY"); fi
"$PYTHON" scripts/check_benchmark.py "$OUT/chaos-kitten-report.json" \
  examples/demo_api/expected_findings.yaml ${summary_args[@]+"${summary_args[@]}"}

echo "==> SARIF"
"$PYTHON" scripts/check_sarif.py "$OUT/chaos-kitten-report.sarif"
