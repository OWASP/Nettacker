.PHONY: check package pre-commit test test-integration test-integration-down test-integration-up test-package test-unit

check: pre-commit test

package:
	rm -rf dist
	poetry build --no-interaction

pre-commit:
	pre-commit run --all-files

test: test-unit test-package

test-integration: test-integration-up
	poetry run pytest tests/integration --no-cov -o addopts= -n0; status=$$?; \
	$(MAKE) test-integration-down || exit $$?; \
	exit $$status

test-integration-down:
	docker compose -f tests/integration/docker-compose.yml down -v --remove-orphans

test-integration-up:
	docker compose -f tests/integration/docker-compose.yml up -d --build --wait

test-package: package
	poetry run pytest tests/package --no-cov -o addopts=

test-unit:
	poetry run pytest tests/unit
