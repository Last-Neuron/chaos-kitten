# Chaos Kitten developer tasks. `make help` lists them.
# Python tools run from ./.venv when it exists (created by `make dev`), else from PATH.

SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help

UV     ?= uv
VENV   ?= .venv
BIN    := $(if $(wildcard $(VENV)/bin/python),$(VENV)/bin/,)
PYTHON := $(BIN)python
IMAGE  ?= chaos-kitten:local
EXTRAS ?= dev,ai,mfa

.PHONY: help install dev lint fmt typecheck test test-e2e check schema lab demo \
        dashboard build docker smoke-docker compose-scan website clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(VENV)/bin/python:
	$(UV) venv $(VENV)

install: $(VENV)/bin/python ## Install the package (editable) into .venv
	$(UV) pip install --python $(VENV)/bin/python -e .

dev: $(VENV)/bin/python ## Install with dev/test extras and the pre-commit hooks
	$(UV) pip install --python $(VENV)/bin/python -e ".[$(EXTRAS)]"
	$(VENV)/bin/pre-commit install

lint: ## Lint (ruff)
	$(BIN)ruff check .

fmt: ## Format and auto-fix (ruff)
	$(BIN)ruff format .
	$(BIN)ruff check --fix .

typecheck: ## Type-check (mypy --strict, configured in pyproject.toml)
	$(BIN)mypy

test: ## Run the test suite
	$(PYTHON) -m pytest -q

test-e2e: ## Scan the demo lab and score it against expected_findings.yaml
	PYTHON=$(PYTHON) CHAOS_KITTEN=$(BIN)chaos-kitten scripts/e2e_benchmark.sh

check: lint typecheck test ## lint + typecheck + test (run before opening a PR)
	$(PYTHON) scripts/gen_schema.py --check
	$(PYTHON) scripts/gen_docs.py --check
	$(PYTHON) scripts/gen_dashboard_profiles.py --check
	$(PYTHON) scripts/check_benchmark.py --self-test

schema: ## Regenerate schemas/chaos-kitten.schema.json
	$(PYTHON) scripts/gen_schema.py

lab: ## Run the intentionally vulnerable demo lab on 127.0.0.1:5000
	$(PYTHON) examples/demo_api/app.py

demo: ## Scan the demo lab (start it first with `make lab`)
	$(BIN)chaos-kitten scan --demo

dashboard: ## Build the dashboard into chaos_kitten/server/static
	cd dashboard && npm ci --no-audit --no-fund && npm run build

build: dashboard ## Build sdist + wheel (with the dashboard) into dist/
	$(UV) build

docker: ## Build the container image (IMAGE=chaos-kitten:local)
	docker build -f docker/Dockerfile -t $(IMAGE) .

smoke-docker: docker ## Smoke-test the container image
	SKIP_BUILD=1 scripts/smoke_docker.sh $(IMAGE)

compose-scan: ## Start the lab with docker compose and scan it as your user
	CK_UID=$$(id -u) CK_GID=$$(id -g) docker compose -f docker/docker-compose.yaml --profile scan run --rm scan

website: ## Build the website (Next.js)
	cd website && npm ci --no-audit --no-fund && npm run build

clean: ## Remove build output and caches
	rm -rf build dist .pytest_cache .mypy_cache .ruff_cache .coverage coverage.xml htmlcov
	find . -path ./$(VENV) -prune -o -path ./dashboard/node_modules -prune \
	  -o -path ./website/node_modules -prune -o -type d -name __pycache__ -print \
	  | xargs rm -rf
