#!/usr/bin/env bash
# Smoke-test the Chaos Kitten container image.
#
#   scripts/smoke_docker.sh                    # build chaos-kitten:smoke, then test it
#   SKIP_BUILD=1 scripts/smoke_docker.sh IMG   # test an existing image (CI)
#
# Checks: non-root uid/gid 10001, workdir and data dir, the CLI runs (help +
# version), the package data is present (profiles, report templates, dashboard),
# and `serve` answers /api/v1/health and turns "healthy" under HEALTHCHECK.
set -euo pipefail

IMAGE="${1:-chaos-kitten:smoke}"
PORT="${SMOKE_PORT:-18484}"
TOKEN="smoke-$RANDOM-$RANDOM"
NAME="chaos-kitten-smoke-$$"
failures=0

pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; failures=$((failures + 1)); }
expect() { # expect <description> <command...>
  local desc="$1"
  shift
  if "$@"; then pass "$desc"; else fail "$desc"; fi
}
quiet() { "$@" >/dev/null 2>&1; }
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

cd "$(dirname "$0")/.."
expected_version="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' chaos_kitten/_version.py)"

if [[ -z "${SKIP_BUILD:-}" ]]; then
  echo "==> Building $IMAGE"
  docker build -f docker/Dockerfile -t "$IMAGE" .
fi

echo "==> Image facts"
uid="$(docker run --rm --entrypoint id "$IMAGE" -u)"
gid="$(docker run --rm --entrypoint id "$IMAGE" -g)"
expect "runs as uid 10001 (got $uid)" test "$uid" = 10001
expect "runs as gid 10001 (got $gid)" test "$gid" = 10001
cfg="$(docker image inspect --format '{{.Config.WorkingDir}}|{{json .Config.Entrypoint}}|{{json .Config.ExposedPorts}}' "$IMAGE")"
expect "workdir /work, entrypoint chaos-kitten, port 8484 (got $cfg)" \
  test "$cfg" = '/work|["chaos-kitten"]|{"8484/tcp":{}}'
home="$(docker run --rm --entrypoint sh "$IMAGE" -c 'echo "$CHAOS_KITTEN_HOME"; test -w /data && echo writable')"
expect "CHAOS_KITTEN_HOME=/data is writable (got ${home//$'\n'/ })" test "$home" = $'/data\nwritable'
size="$(docker image inspect --format '{{.Size}}' "$IMAGE")"
echo "  info image size: $((size / 1024 / 1024)) MiB"

echo "==> CLI"
expect "chaos-kitten --help" quiet docker run --rm "$IMAGE" --help
version_out="$(docker run --rm "$IMAGE" version 2>&1 || true)"
if [[ "$version_out" == *"$expected_version"* ]]; then
  pass "chaos-kitten version reports $expected_version"
else
  fail "chaos-kitten version: $version_out"
fi

echo "==> Package data"
if docker run --rm -i --entrypoint python "$IMAGE" - <<'PY'
import importlib.resources as r
import sys
import chaos_kitten

pkg = r.files("chaos_kitten")
checks = {
    "builtin profiles": [p for p in pkg.joinpath("profiles", "builtin").iterdir() if p.name.endswith(".yaml")],
    "report templates": list(pkg.joinpath("reporting", "templates").iterdir()),
    "dashboard index.html": [pkg.joinpath("server", "static", "index.html")] if pkg.joinpath("server", "static", "index.html").is_file() else [],
    "py.typed": [pkg.joinpath("py.typed")] if pkg.joinpath("py.typed").is_file() else [],
}
missing = [name for name, found in checks.items() if not found]
for name, found in checks.items():
    print(f"    {name}: {len(found)}")
sys.exit(1 if missing else 0)
PY
then pass "package data present"; else fail "package data missing"; fi

echo "==> serve + health"
docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8484" \
  -e CHAOS_KITTEN_SERVER_TOKEN="$TOKEN" "$IMAGE" serve --host 0.0.0.0 --port 8484 >/dev/null
healthy_http=""
for _ in $(seq 1 30); do
  if curl -fsS -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then
    healthy_http=1
    break
  fi
  sleep 1
done
if [[ -n "$healthy_http" ]]; then pass "GET /api/v1/health"; else fail "server did not answer /api/v1/health"; docker logs "$NAME" 2>&1 | tail -20; fi
status=""
for _ in $(seq 1 30); do
  status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$NAME" 2>/dev/null || true)"
  [[ "$status" == "healthy" || "$status" == "unhealthy" ]] && break
  sleep 2
done
expect "HEALTHCHECK reports healthy (got '${status:-none}')" test "$status" = healthy

echo
if ((failures > 0)); then
  echo "Docker smoke test: $failures check(s) failed"
  exit 1
fi
echo "Docker smoke test: all checks passed"
