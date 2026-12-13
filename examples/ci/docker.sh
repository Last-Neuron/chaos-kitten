#!/usr/bin/env bash
# Run a Chaos Kitten scan from any CI system (or your laptop) with Docker only.
#
#   TARGET_URL=https://staging.example.com SPEC=openapi.yaml API_TOKEN=... ./docker.sh
#
# Reports land in ./chaos-kitten-reports/chaos-kitten-report.{sarif,html,json,junit.xml}.
# Exit codes: 0 ok, 1 findings at or above FAIL_ON, 2 config/spec/auth error, 3 incomplete.
# Only scan APIs you own or are authorised to test.
set -euo pipefail

: "${TARGET_URL:?set TARGET_URL to the API base URL}"
SPEC="${SPEC:-openapi.yaml}"               # relative to the current directory, or a URL
FAIL_ON="${FAIL_ON:-high}"
IMAGE="${CHAOS_KITTEN_IMAGE:-ghcr.io/last-neuron/chaos-kitten:1}"

case "$SPEC" in
  http://*|https://*) spec_arg="$SPEC" ;;
  *) spec_arg="/work/$SPEC" ;;
esac

mkdir -p chaos-kitten-reports

# Pass the token through the environment (`-e API_TOKEN`), not on the docker
# command line, so it does not show up in `ps` on the CI host.
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD:/work" \
  -e CHAOS_KITTEN_HOME=/work/.chaos-kitten \
  -e API_TOKEN \
  --entrypoint sh \
  "$IMAGE" -c '
    set -e
    set -- scan --target "$0" --spec "$1" --fail-on "$2" --output /work/chaos-kitten-reports \
      --format sarif --format html --format json --format junit --no-llm --quiet
    if [ -n "${API_TOKEN:-}" ]; then set -- "$@" --token "$API_TOKEN"; fi
    exec chaos-kitten "$@"
  ' "$TARGET_URL" "$spec_arg" "$FAIL_ON"
