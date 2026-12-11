.PHONY: install test sast audit security docker-build docker-up docker-down clean

install:
	pip install -r requirements.txt

test:
	python -m pytest -v

sast:
	bandit -r src -f txt

audit:
	pip-audit -r requirements-app.txt

security: test sast audit

docker-build:
	docker compose build

docker-up:
	docker compose up -d

docker-down:
	docker compose down

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	rm -rf .pytest_cache
