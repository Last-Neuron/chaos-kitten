# syntax=docker/dockerfile:1.7
#
# Chaos Kitten container image: ghcr.io/last-neuron/chaos-kitten
#
#   docker build -f docker/Dockerfile -t chaos-kitten .   # from the repository root
#   docker run --rm chaos-kitten version
#   docker run --rm -v "$PWD:/work" chaos-kitten scan --target https://staging.example.com \
#       --spec /work/openapi.yaml -o /work/chaos-kitten-reports
#   docker run --rm -p 127.0.0.1:8484:8484 -v chaos-kitten-data:/data \
#       chaos-kitten serve --host 0.0.0.0    # then open the printed .../#token=... link
#   (a random API token is generated per start; -e CHAOS_KITTEN_SERVER_TOKEN=... sets a stable one)
#
# Build args:
#   EXTRAS     optional extras to install, e.g. "ai" or "ai,mfa" (default: none)
#   VERSION / REVISION   OCI labels (set by the release workflow)
#
# Base images are pinned by digest; Dependabot (docker ecosystem) keeps them current.

# ----------------------------------------------------------------- 1. dashboard (SPA)
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS dashboard
WORKDIR /src/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund
COPY dashboard/ ./
# vite writes the bundle to ../chaos_kitten/server/static (= /src/chaos_kitten/server/static)
RUN npm run build && test -f /src/chaos_kitten/server/static/index.html

# ------------------------------------------------------------ 2. wheel + virtualenv
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=ghcr.io/astral-sh/uv:0.11@sha256:77280f2f771df71f90786c314fe1bbc1e023feac652969bbf139c280babf2eb7 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY chaos_kitten/ chaos_kitten/
COPY --from=dashboard /src/chaos_kitten/server/static/ chaos_kitten/server/static/
ARG EXTRAS=""
RUN --mount=type=cache,target=/root/.cache/uv \
    uv build --wheel --out-dir /dist \
 && uv venv /opt/venv \
 && wheel="$(ls /dist/chaos_kitten-*.whl)" \
 && if [ -n "$EXTRAS" ]; then spec="chaos-kitten[${EXTRAS}] @ file://${wheel}"; else spec="${wheel}"; fi \
 && uv pip install --python /opt/venv/bin/python "$spec" \
 && /opt/venv/bin/python -c "import chaos_kitten; print('chaos-kitten', chaos_kitten.__version__)"

# --------------------------------------------------------------------- 3. runtime
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

ARG VERSION=""
ARG REVISION=""
LABEL org.opencontainers.image.title="Chaos Kitten" \
      org.opencontainers.image.description="Open-source API security scanner (DAST) for REST and GraphQL APIs" \
      org.opencontainers.image.url="https://chaos-kitten.vercel.app" \
      org.opencontainers.image.documentation="https://chaos-kitten.vercel.app/docs" \
      org.opencontainers.image.source="https://github.com/Last-Neuron/chaos-kitten" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Chaos Kitten contributors" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH \
    CHAOS_KITTEN_HOME=/data \
    CHAOS_KITTEN_PORT=8484

RUN groupadd --gid 10001 kitten \
 && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/kitten \
        --shell /usr/sbin/nologin kitten \
 && mkdir -p /data /work \
 && chown 10001:10001 /data /work

COPY --from=build /opt/venv /opt/venv

WORKDIR /work
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8484

# Exits 0 for one-shot commands (scan, report, ...); probes /api/v1/health for `serve`.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-m", "chaos_kitten.server.healthcheck"]

ENTRYPOINT ["chaos-kitten"]
CMD ["--help"]
