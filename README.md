# Microsoft Detection Graph

Microsoft Detection Graph builds an interactive MITRE ATT&CK coverage graph
from local exports or directly from Microsoft Sentinel and Defender XDR tenants.

## Quickstart

Requires Python 3.12 or newer. This installs the published package and uses
small sample JSON files so you can build a graph before preparing your own
exports.

### macOS and Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install detection-graph
curl --fail --location --remote-name https://raw.githubusercontent.com/andrewblastbeats/microsoft_detection_graph/main/examples/try-sentinel-rules.json

detection-graph build \
  --provider sentinel \
  --input try-sentinel-rules.json \
  --output coverage.html \
  --bundle embed
open coverage.html
```

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install detection-graph
Invoke-WebRequest `
  -Uri https://raw.githubusercontent.com/andrewblastbeats/microsoft_detection_graph/main/examples/try-sentinel-rules.json `
  -OutFile try-sentinel-rules.json
detection-graph build `
  --provider sentinel `
  --input try-sentinel-rules.json `
  --output coverage.html `
  --bundle embed
Start-Process coverage.html
```

`--bundle embed` puts the browser libraries in the HTML, so the generated
graph works offline. To print a text coverage report instead:

```bash
detection-graph analyze \
  --provider sentinel \
  --input try-sentinel-rules.json
```

For draggable nodes and interactive layout controls, select the PyVis renderer:

```bash
detection-graph build \
  --provider sentinel \
  --input try-sentinel-rules.json \
  --output coverage-pyvis.html \
  --renderer pyvis
open coverage-pyvis.html
```

PyVis embeds its browser resources in the HTML, so it works offline; do not add
`--bundle` (that option applies to Sigma). Its configuration panel lets you
adjust physics settings such as gravity, and zoom and pan are available in the
graph by default. On Windows PowerShell, open the generated file with
`Start-Process coverage-pyvis.html`.

`--input-path` and `--attack-path` remain supported as explicit aliases.
The ATT&CK reference is optional; when omitted, the CLI downloads the current
MITRE ATT&CK Enterprise STIX data and caches it under `~/.cache/detection-graph`.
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
files demonstrate the complete shape. In local-file mode, the tool does not
convert arbitrary vendor export formats automatically. To combine both
providers, pass `--provider both` and repeat `--input` in Sentinel-then-Defender
order:

```bash
detection-graph build \
  --provider both \
  --input sentinel-rules.json \
  --input defender-rules.json \
  --output coverage.html \
  --bundle embed
```

## Connect to a Microsoft tenant

Tenant mode signs you in through your browser. It reads Sentinel analytics
rules or Microsoft Defender XDR custom detection rules directly; no detection
rules JSON export is needed. The ATT&CK reference is downloaded and cached
automatically unless `--attack-data` is supplied.

### One-time Entra app setup

Create an app registration in Microsoft Entra ID for this local CLI:

1. Register a **public client** and add the **Mobile and desktop applications**
   platform with redirect URI `http://localhost`.
2. Add the delegated API permissions:
   - **Microsoft Graph**: `CustomDetection.Read.All` (for Defender XDR
     [custom detection rules](https://learn.microsoft.com/graph/api/security-rulesroot-list-detectionrules?view=graph-rest-1.0)).
   - **Azure Service Management**: `user_impersonation` (for Sentinel).
3. Grant admin consent if your organization requires it.
4. Assign the signed-in user read access in the tenant:
   - Sentinel: **Microsoft Sentinel Reader** at the workspace or a parent scope.
   - Defender: a supported Microsoft Defender XDR read role, such as **Security
     Reader**, and any workload-specific read permissions required by the rule.

Set the tenant and app registration IDs. These are identifiers, not secrets:

```bash
export AZURE_TENANT_ID="<your-tenant-id>"
export DETECTION_GRAPH_CLIENT_ID="<your-app-client-id>"
```

Build from Sentinel analytics rules:

```bash
detection-graph build \
  --source tenant \
  --provider sentinel \
  --workspace-resource-id "/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.OperationalInsights/workspaces/<workspace-name>" \
  --output sentinel-coverage.html \
  --bundle embed
```

Build from Defender XDR custom detection rules:

```bash
detection-graph build \
  --source tenant \
  --provider defender \
  --output defender-coverage.html \
  --bundle embed
```

Build one combined graph from both tenant sources:

```bash
detection-graph build \
  --source tenant \
  --provider both \
  --workspace-resource-id "/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.OperationalInsights/workspaces/<workspace-name>" \
  --output combined-coverage.html \
  --bundle embed
```

The CLI opens a browser to sign in for each selected provider and requests only
the delegated permission needed for that provider. You can also pass
`--tenant-id` and `--client-id` instead of setting environment variables.
Tenant IDs, client IDs, and workspace resource IDs are not credentials; the
tool does not ask for or store a client secret.

## Docker demo

The image generates a deterministic, offline example during the build and
serves it as an unprivileged user:

```bash
docker build -t detection-graph .
docker run --rm --publish 8000:8000 detection-graph
```

Open <http://localhost:8000/coverage_offline.html>.

## Supported scope

The CLI supports local normalized JSON files and direct read-only tenant
retrieval of Sentinel analytics rules and Defender XDR custom detection rules.
It does not read Defender alerts as detection-rule definitions.

## Upgrade

Upgrade the published package in the same Python environment as the
`detection-graph` command, then check the installed version:

```bash
python -m pip install --upgrade detection-graph
detection-graph --version
```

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

This is beta software. Tenant access requires a customer-managed Entra app
registration, delegated consent, and appropriate read roles. ATT&CK data is
retrieved from the official [MITRE ATT&CK STIX data repository](https://github.com/mitre-attack/attack-stix-data)
and cached locally. MITRE ATT&CK is a trademark of The MITRE Corporation; ATT&CK
data is provided under [MITRE's ATT&CK license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt).
This project does not upload tenant data.

The project is released under the MIT License.
