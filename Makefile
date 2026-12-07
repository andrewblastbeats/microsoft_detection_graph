.PHONY: venv install test lint build generate-offline docker-build docker-run clean

PYTHON := .venv/bin/python

venv:
	python3 -m venv .venv
	@echo "created .venv"

install: venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -e .
	$(PYTHON) -m pip install pytest 'ruff>=0.15,<0.16' build

test:
	$(PYTHON) -m pytest -q

lint:
	$(PYTHON) -m ruff check .

build:
	$(PYTHON) -m build

generate-offline:
	$(PYTHON) examples/generate_offline.py

docker-build:
	docker build -t detection-graph .

docker-run:
	docker run --rm -p 8000:8000 detection-graph

clean:
	rm -rf .venv build dist *.egg-info examples/coverage_offline.html
