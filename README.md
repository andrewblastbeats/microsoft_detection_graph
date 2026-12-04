# Microsoft Detection Graph

Microsoft Detection Graph builds an interactive MITRE ATT&CK coverage graph
from local Microsoft Sentinel or Microsoft Defender detection exports.

## Quickstart

Requires Python 3.12 or newer.

```bash
git clone https://github.com/andrewblastbeats/microsoft_detection_graph.git
cd microsoft_detection_graph
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Build a graph from JSON exports that match the documented input shape below:

```bash
detection-graph build \
  --provider sentinel \
  --input sentinel-rules.json \
  --attack-data attack-reference.json \
  --output output/coverage.html \
  --bundle embed
```

Analyze coverage without producing HTML:

```bash
detection-graph analyze \
  --provider sentinel \
  --input sentinel-rules.json \
  --attack-data attack-reference.json
```

`--input-path` and `--attack-path` remain supported as explicit aliases.
Use `detection-graph --version` to report the installed version.

### Input JSON

Provider exports must contain a `rules` array. Rule fields include `id`
(Sentinel also accepts `ruleId` or `name`), `name` or `displayName`,
`tactics`, `techniques`, and optional metadata such as `severity`,
`description`, `query`, `enabled`, and `tags`.

The ATT&CK reference file must contain `tactics` and `techniques` arrays.
Each technique has an `id`, `name`, and a `tactics` array listing its tactic
IDs. For example:

```json
{
  "tactics": [{"id": "initial-access", "name": "Initial Access"}],
  "techniques": [{
    "id": "T1078",
    "name": "Valid Accounts",
    "tactics": ["initial-access"]
  }]
}
```

The tool expects normalized JSON exports; it does not download current
ATT&CK data or convert arbitrary vendor export formats automatically.

## Docker demo

The image generates a deterministic, offline example during the build and
serves it as an unprivileged user:

```bash
docker build -t detection-graph .
docker run --rm --publish 8000:8000 detection-graph
```

Open <http://localhost:8000/coverage_offline.html>.

## Supported scope

The beta CLI reads local JSON exports for Sentinel and Defender. Direct Azure
cloud ingestion is not part of this release; the Azure provider modules are
experimental and have not been validated against a live tenant. This keeps
the initial release reproducible and avoids presenting Defender alerts as
authoritative detection-rule coverage.

## Development

```bash
make install
make lint
make test
make build
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) for pull request guidance.

The CI workflow tests Python 3.12 and 3.13, lints the source, builds the
package, and smoke-tests the container. Vendored browser assets are kept in
`src/detection_graph/static/`; regenerate them with
`python dev_scripts/vendor_sigma.py` when upgrading the visualizer.

## Project status

This is a beta release. Before publishing:

1. Enable private vulnerability reporting under **Settings → Security →
   Code security and analysis**.
2. Register a PyPI trusted publisher for owner `andrewblastbeats`, repository
   `microsoft_detection_graph`, workflow `release.yml`, environment `pypi`.
   Create the PyPI project/publisher registration first if the project does
   not yet exist.
3. Ensure GitHub Actions has permission to use the `pypi` environment.

The project is released under the MIT License.
