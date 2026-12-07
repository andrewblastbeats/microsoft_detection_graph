# Microsoft Detection Graph

Microsoft Detection Graph builds an interactive MITRE ATT&CK coverage graph
from local Microsoft Sentinel or Microsoft Defender detection exports.

## Quickstart

Requires Python 3.12 or newer. This installs the published package and uses
small sample JSON files so you can build a graph before preparing your own
exports.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install detection-graph
curl --fail --location --remote-name https://raw.githubusercontent.com/andrewblastbeats/microsoft_detection_graph/main/examples/try-sentinel-rules.json
curl --fail --location --remote-name https://raw.githubusercontent.com/andrewblastbeats/microsoft_detection_graph/main/examples/try-attack-reference.json
```

Build and open the sample graph:

```bash
detection-graph build \
  --provider sentinel \
  --input try-sentinel-rules.json \
  --attack-data try-attack-reference.json \
  --output coverage.html \
  --bundle embed
open coverage.html
```

`--bundle embed` puts the browser libraries in the HTML, so the generated
graph works offline. To print a text coverage report instead:

```bash
detection-graph analyze \
  --provider sentinel \
  --input try-sentinel-rules.json \
  --attack-data try-attack-reference.json
```

`--input-path` and `--attack-path` remain supported as explicit aliases.
Use `detection-graph --version` to report the installed version.

### Use your own data

The examples above are normalized input files, not raw files exported
automatically from a Microsoft tenant. To use your own data, convert your
detection rules into a JSON object with a top-level `rules` array. Each rule
needs an `id`, a `name` or `displayName`, and `tactics` and `techniques` arrays.
Optional fields include `severity`, `description`, `query`, `enabled`, and
`tags`. Sentinel also accepts `ruleId` in place of `id`.

The ATT&CK reference file must have top-level `tactics` and `techniques`
arrays. Each tactic and technique needs an `id` and `name`; each technique
also needs a `tactics` array listing its tactic IDs. The included sample
files demonstrate the complete shape. The tool does not download current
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
Maintainers should follow the [release process](./docs/releasing.md).

The CI workflow tests Python 3.12 and 3.13, lints the source, builds the
package, and smoke-tests the container. Vendored browser assets are kept in
`src/detection_graph/static/`; regenerate them with
`python dev_scripts/vendor_sigma.py` when upgrading the visualizer.

## Project status

This is beta software. The current published release supports local normalized
JSON input for Sentinel and Defender. Direct Azure cloud ingestion is not part
of the supported CLI; the Azure provider modules are experimental and have
not been validated against a live tenant. Do not treat Defender alerts as
authoritative detection-rule coverage.

The project is released under the MIT License.
