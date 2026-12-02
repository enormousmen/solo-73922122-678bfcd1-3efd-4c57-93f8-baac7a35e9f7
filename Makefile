# Root rotation drill — convenience targets.
# Python tooling is expected in the active environment or a venv at .venv.

PYTHON ?= python3
VENV ?= .venv
COMPOSE ?= docker compose

.PHONY: help install pki up build down logs ps demo ocsp-demo test e2e local-up local-down clean

help:
	@echo "Root-rotation drill targets:"
	@echo "  make install     create .venv and install service requirements"
	@echo "  make pki         generate PKI into pki/out (also done by pki-init in Compose)"
	@echo "  make up          docker compose up --build -d"
	@echo "  make ps          docker compose ps"
	@echo "  make logs        follow compose logs"
	@echo "  make down        docker compose down"
	@echo "  make demo        run demo/demo.sh against http://127.0.0.1:8000"
	@echo "  make ocsp-demo   run demo/ocsp_demo.sh (OpenSSL OCSP verify + revoke before/after)"
	@echo "  make test        run pytest tests"
	@echo "  make e2e         run tests/e2e_check.py against a live stack"
	@echo "  make local-up    start the stack natively via scripts/run_local.sh"
	@echo "  make local-down  stop the native stack"
	@echo "  make clean       remove generated PKI/state/caches"

install:
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install -r services/web/requirements.txt -r services/drill/requirements.txt

pki:
	$(PYTHON) pki/generate_pki.py --out pki/out

up:
	$(COMPOSE) up --build -d

build:
	$(COMPOSE) build

ps:
	$(COMPOSE) ps

logs:
	$(COMPOSE) logs -f

down:
	$(COMPOSE) down

demo:
	./demo/demo.sh

ocsp-demo:
	./demo/ocsp_demo.sh

test:
	$(PYTHON) -m pytest tests -q

e2e:
	$(PYTHON) tests/e2e_check.py

local-up:
	PYTHON="$(PYTHON)" ./scripts/run_local.sh

local-down:
	./scripts/stop_local.sh

clean:
	rm -rf pki/out .drill-state .pytest_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
