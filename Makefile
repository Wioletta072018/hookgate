.PHONY: help lock audit install lint format typecheck test test-pg check migrate demo serve load up down

PG_URL ?= postgresql+psycopg://postgres:postgres@localhost:5432/hookgate_test
PORT ?= 8000
LOAD_ARGS ?=
DEMO_DB := demo/hookgate.db
# demo.sh creates this file last, so a half-built or empty demo/hookgate.db never passes for a demo.
DEMO_READY := demo/.ready
SRC := src tests migrations
# The demo receivers run on this machine over plain HTTP; production keeps both refused.
DEMO_ENV = HOOKGATE_DATABASE_URL=sqlite:///$(DEMO_DB) HOOKGATE_SECRET_KEY="$$(cat demo/secret.key)" \
    HOOKGATE_PUBLIC_BASE_URL=http://127.0.0.1:$(PORT) \
    HOOKGATE_ALLOW_PRIVATE_DESTINATIONS=true HOOKGATE_ALLOW_HTTP_DESTINATIONS=true

# The project runs from its own environment .venv: no need to activate anything, and packages
# installed globally are never used.
VENV := .venv
BIN := $(VENV)/bin
INSTALLED := $(VENV)/.installed
# Python that creates .venv: the first 3.11+ of python3.13, python3.12, python3.11, python3.14
# and python3.
BASE_PYTHON ?= $(shell for p in python3.13 python3.12 python3.11 python3.14 python3; do \
    $$p -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1 && { echo $$p; break; }; done)

help:  ## Список команд
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

$(BIN)/python:
	@test -n "$(BASE_PYTHON)" || { echo "Потрібен Python 3.11 або новіший: python3.11, python3.12, python3.13 чи python3.14." >&2; exit 1; }
	$(BASE_PYTHON) -m venv $(VENV)

install: $(BIN)/python  ## Середовище .venv і залежності з lock-файлу (інші команди викликають це самі)
	@$(BIN)/python -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "У $(VENV) Python, старіший за 3.11: видаліть теку (rm -rf $(VENV)) і повторіть make install." >&2; exit 1; }
	$(BIN)/python -m pip install --disable-pip-version-check --require-hashes -r requirements-dev.lock
	$(BIN)/python -m pip install --disable-pip-version-check --no-deps -e .
	@touch $(INSTALLED)

$(INSTALLED): requirements-dev.lock pyproject.toml
	@$(MAKE) --no-print-directory install

lock:  ## Оновити lock-файли (потрібен uv)
	uv pip compile pyproject.toml --universal --python-version 3.11 --generate-hashes --quiet --custom-compile-command "make lock" -o requirements.lock
	uv pip compile pyproject.toml --extra dev --universal --python-version 3.11 --generate-hashes --quiet --custom-compile-command "make lock" -o requirements-dev.lock

audit:  ## Відомі вразливості в зафіксованих залежностях (потрібен pip-audit)
	pip-audit -r requirements.lock --require-hashes --disable-pip --progress-spinner off

lint: $(INSTALLED)  ## Ruff: помилки та форматування
	$(BIN)/ruff check $(SRC)
	$(BIN)/ruff format --check $(SRC)

format: $(INSTALLED)  ## Відформатувати код
	$(BIN)/ruff check --fix $(SRC)
	$(BIN)/ruff format $(SRC)

typecheck: $(INSTALLED)  ## Mypy
	$(BIN)/mypy src tests

test: $(INSTALLED)  ## Тести на SQLite з покриттям
	$(BIN)/pytest --cov --cov-report=term-missing:skip-covered

test-pg: $(INSTALLED)  ## Тести на PostgreSQL (зокрема кілька воркерів): make test-pg PG_URL=...
	HOOKGATE_TEST_DATABASE_URL=$(PG_URL) $(BIN)/pytest

check: lint typecheck test  ## Усе, що запускає CI (крім PostgreSQL)

migrate: $(INSTALLED)  ## Застосувати міграції до HOOKGATE_DATABASE_URL
	$(BIN)/alembic upgrade head

demo: $(INSTALLED)  ## Демо: LiqPay, monobank, Standard Webhooks → повтори, мертві листи, 410
	PATH="$(CURDIR)/$(BIN):$$PATH" bash scripts/demo.sh
	@echo "Панель із цими даними: make serve"

serve: $(INSTALLED)  ## Панель і прийом вебхуків на http://127.0.0.1:8000 (інший порт: make serve PORT=8001)
	@test -f $(DEMO_READY) && test -f $(DEMO_DB) || { echo "Демо-даних ще немає: створюю їх (кілька секунд)."; PATH="$(CURDIR)/$(BIN):$$PATH" bash scripts/demo.sh; }
	@echo "Панель: http://127.0.0.1:$(PORT)   ключ для входу: $$(cat demo/admin-key.txt)"
	@$(DEMO_ENV) $(BIN)/hookgate serve --port $(PORT) --worker

load: $(INSTALLED)  ## Навантажувальний тест: прийом, доставка зі збоями отримувача, дублі (кілька хвилин)
	$(BIN)/python -m hookgate.loadtest $(LOAD_ARGS)

up:  ## Стенд у Docker: PostgreSQL, прийом, 2 воркери доставки, очищення старих подій
	@bash scripts/init-env.sh
	docker compose up --build -d
	@echo "Готово: http://127.0.0.1:8000/health. Ключ для панелі й API: docker compose exec web hookgate create-key --name admin"

down:  ## Зупинити стенд (дані в томі pgdata лишаються)
	docker compose down
