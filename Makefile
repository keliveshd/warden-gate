.PHONY: help install run test lint fmt build up down logs e2e vapid clean

PY ?= python3
HOST ?= 127.0.0.1
PORT ?= 3200

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-12s\033[0m %s\n", $$1, $$2}'

install: ## Install dev dependencies
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r broker/requirements-dev.txt

run: ## Run the broker locally (needs .env exported)
	env $$(grep -v '^#' .env | xargs) $(PY) broker/app.py

test: ## Run the unit tests
	$(PY) -m pytest -q

lint: ## Static checks (ruff + pyright-free syntax check)
	$(PY) -m ruff check broker tests
	$(PY) -m compileall -q broker

fmt: ## Auto-format
	$(PY) -m ruff format broker tests
	$(PY) -m ruff check --fix broker tests

vapid: ## Generate a VAPID key pair (append the output to .env)
	$(PY) broker/gen-vapid.py

build: ## Build the container image
	docker compose build

up: ## Start broker (and ntfy when PROFILE=notify)
	docker compose ${PROFILE:+--profile $(PROFILE)} up -d --build
	@echo "healthz: http://$(HOST):$(PORT)/healthz"

down: ## Stop the stack
	docker compose down

logs: ## Follow broker logs
	docker compose logs -f --tail=100 vault-broker

e2e: ## Run the end-to-end smoke script against a running broker
	./scripts/e2e.sh

clean: ## Remove build artefacts and caches
	rm -rf .pytest_cache .ruff_cache **/__pycache__ broker/*.pyc
