.PHONY: check package pre-commit test test-integration test-package test-unit

check: pre-commit test

package:
	rm -rf dist
	poetry build --no-interaction

pre-commit:
	pre-commit run --all-files

test: test-unit test-package

test-integration:
	docker compose -f tests/integration/docker-compose.yml up -d --build --wait
	poetry run pytest tests/integration --no-cov -o addopts= -n0

test-package: package
	poetry run pytest tests/package --no-cov -o addopts=

test-unit:
	poetry run pytest tests/unit
