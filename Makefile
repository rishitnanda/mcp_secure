.PHONY: help install install-eval test test-benchmark lint reproduce serve demo docker-up docker-down datasets clean

VENV   ?= venv
PYTHON  = $(shell [ -x $(VENV)/bin/python ] && echo $(VENV)/bin/python || echo python3)
PIP     = $(PYTHON) -m pip
PYTEST  = $(PYTHON) -m pytest

help:                     ## Show this help
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

install:                  ## Editable install of mcp_shield + test deps
	$(PIP) install -e ".[test]"

install-eval:             ## Everything needed to reproduce the evaluation
	$(PIP) install -e ".[test,eval]"

datasets:                 ## Download the external corpora (see scripts/fetch_datasets.sh)
	bash scripts/fetch_datasets.sh all

test:                     ## Unit + integration tests
	$(PYTEST) tests/ -v

test-benchmark:           ## The authored synthetic MPS suite (35 multi-turn cases)
	$(PYTEST) benchmark/test_synthetic_benchmark.py -v

reproduce:                ## Run every evaluation stage into benchmark/results/
	$(PYTHON) -m benchmark.reproduce_all

serve:                    ## Run the gateway on 127.0.0.1:8000
	$(PYTHON) -m uvicorn mcp_shield.gateway:app --reload --host 127.0.0.1 --port 8000

demo:                     ## Fire the attack payloads at a running stack
	bash scripts/demo.sh

docker-up:                ## Gateway + trusted + adversarial mock servers
	docker compose up -d --build

docker-down:              ## Tear the stack down
	docker compose down

artifact:                 ## Refresh the anonymized review bundle (snapshot: re-run before uploading)
	bash scripts/anonymize_artifact.sh --force

clean:                    ## Remove caches and build artefacts
	find . -path ./venv -prune -o -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -path ./venv -prune -o -type f -name "*.py[cod]" -delete 2>/dev/null || true
	rm -rf .pytest_cache .mypy_cache build dist *.egg-info src/*.egg-info
