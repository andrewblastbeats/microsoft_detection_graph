FROM python:3.13-slim
WORKDIR /app
COPY . /app

# Install package and build offline example
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir . \
 && python - <<'PY'
from pathlib import Path
from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.graph import DetectionGraph
Path('examples').mkdir(exist_ok=True)
sent = SentinelProvider.from_json('tests/fixtures/sentinel_rules.json').get_rules()
defn = DefenderProvider.from_json('tests/fixtures/defender_rules.json').get_rules()
DG = DetectionGraph.from_attack_json('tests/fixtures/attack.json')
DG.add_rules(sent); DG.add_rules(defn)
DG.export_html('examples/coverage_offline.html', renderer='sigma', bundle='embed', seed=42)
print('Wrote examples/coverage_offline.html')
PY

EXPOSE 8000
CMD ["python", "-m", "http.server", "8000", "--directory", "examples"]
FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
RUN pip install --no-cache-dir poetry && \
    poetry export -f requirements.txt --without-hashes -o requirements.txt || true && \
    pip install --no-cache-dir -r requirements.txt || true

COPY . /app

ENTRYPOINT ["python", "-m", "detection_graph.cli"]
