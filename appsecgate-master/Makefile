# Test-only Makefile: PostgreSQL/RLS/RBAC release conformance (MASTER-PG-01).
# Запуск из корня репозитория: make -C appsecgate-master test-postgres-conformance

COMPOSE_TEST := docker compose -f docker-compose.test.yml -p appsecgate-master-pg-test
PG_TEST_DSN  := postgresql://appsecgate_test:appsecgate_test@127.0.0.1:55432/appsecgate_test

PG_TESTS := tests/test_postgres.py tests/test_rls_parity.py tests/test_postgres_conformance.py tests/test_postgres_operational_views.py

.PHONY: test-postgres-up test-postgres-down test-postgres-conformance

test-postgres-up: ## Поднять изолированный одноразовый PostgreSQL 16 (tmpfs, порт 55432)
	$(COMPOSE_TEST) up -d --wait

test-postgres-down: ## Остановить и удалить test PostgreSQL вместе с данными
	$(COMPOSE_TEST) down -v

test-postgres-conformance: test-postgres-up ## PostgreSQL conformance: lifecycle БД + тесты (teardown всегда)
	@status=0; \
	APPSECGATE_TEST_POSTGRES_URL=$(PG_TEST_DSN) uv run pytest $(PG_TESTS) -v || status=$$?; \
	$(COMPOSE_TEST) down -v; \
	exit $$status
