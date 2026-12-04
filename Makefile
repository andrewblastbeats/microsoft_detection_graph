.PHONY: venv install test lint build generate-offline docker-build docker-run clean

venv:
	python3 -m venv .venv
	@echo "created .venv"

install: venv
	. .venv/bin/activate && pip install --upgrade pip && pip install -e . && pip install pytest 'ruff>=0.15,<0.16' build

test:
	python -m pytest -q

lint:
	python -m ruff check .

build:
	python -m build

generate-offline:
	python examples/generate_offline.py

docker-build:
	docker build -t detection-graph .

docker-run:
	docker run --rm -p 8000:8000 detection-graph

clean:
	rm -rf .venv build dist *.egg-info examples/coverage_offline.html
