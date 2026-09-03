# detection-graph

Quickstart — run locally (venv) or with Docker.

Requirements
- Python 3.12+
- git, docker (optional)

Clone

```bash
git clone <repo-url>
cd microsoft_detection_graph
```

Venv (recommended for contributors)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
# Generate embedded offline HTML
python examples/generate_offline.py
# Serve examples and open browser
python -m http.server 8000 --directory examples
```

Docker (recommended for reproducible demos)

Build and run (serves `examples/` on port 8000):

```bash
docker build -t detection-graph .
docker run --rm -p 8000:8000 detection-graph
# then open http://localhost:8000/coverage_offline.html
```

Files of interest
- `examples/coverage_offline.html` — generated embedded HTML containing vendored JS
- `examples/generate_offline.py` — helper script to build the example
- `Dockerfile` — builds image and generates the offline example during build
- `Makefile` — common targets for venv, tests, build and docker

If you want I can also create a GitHub Actions CI workflow for building/tests and publishing to TestPyPI.
# detection-graph

Small prototype of a detection coverage graph for Microsoft security detections.

Quickstart (developer):

1. Create a virtualenv and install in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

2. Generate an example HTML using fixtures:

```bash
python - <<'PY'
from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.graph import DetectionGraph

sentinel = SentinelProvider.from_json('tests/fixtures/sentinel_rules.json').get_rules()
defender = DefenderProvider.from_json('tests/fixtures/defender_rules.json').get_rules()

DG = DetectionGraph.from_attack_json('tests/fixtures/attack.json')
DG.add_rules(sentinel)
DG.add_rules(defender)
DG.export_html('examples/coverage.html', renderer='sigma', bundle='cdn')
print('Wrote examples/coverage.html')
PY
```

3. Open `examples/coverage.html` in your browser.

Use the CLI directly (module) as an alternative:

```bash
python -m detection_graph.cli build --provider sentinel --input tests/fixtures/sentinel_rules.json --attack-data tests/fixtures/attack.json --output output/coverage.html
```

Use `analyze` to print coverage by technique:

```bash
python -m detection_graph.cli analyze --provider sentinel --input tests/fixtures/sentinel_rules.json --attack-data tests/fixtures/attack.json
```

Notes:
- The default HTML renderer uses Sigma.js via CDN. Use `bundle='embed'` after vendoring static JS for offline use.
- To vendor Graphology/Sigma, run `python dev_scripts/vendor_sigma.py` and commit the files in `src/detection_graph/static/`.

# microsoft_detection_graph