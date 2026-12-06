.PHONY: help build check fmt image up down logs test test-legacy clean

CARGO ?= cargo
PY ?= python3
HOST ?= 127.0.0.1
PORT ?= 3200

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Compile the Rust server (debug)
	cd rust && $(CARGO) build

image: ## Build the container image
	docker compose build

check: ## Type/borrow check without linking
	cd rust && $(CARGO) check --all-targets

fmt: ## Format the Rust sources
	cd rust && $(CARGO) fmt

test: ## Run the Rust test suite
	cd rust && $(CARGO) test

flows: ## Run the black-box flow suite (needs docker; IMAGE=... to override)
	IMAGE=$(IMAGE) ./scripts/flows.sh

publish: ## Push the built image (REPO=you/warden-gate; DRY=1 to preview)
	REPO=$(REPO) ./scripts/publish.sh $(if $(DRY),--dry-run,)

test-legacy: ## Run the legacy Python broker tests
	$(PY) -m pytest -q

up: ## Start the gate
	docker compose up -d --build
	@echo "healthz: http://$(HOST):$(PORT)/healthz"

down: ## Stop the gate
	docker compose down

logs: ## Follow the gate logs
	docker compose logs -f --tail=100 warden-gate

clean: ## Remove build artefacts
	rm -rf rust/target .pytest_cache .ruff_cache
