import sys
import subprocess
from argparse import Namespace

from detection_graph import cli
from detection_graph.providers.defender_graph import DefenderGraphProvider

def test_analyze_command():
    res = subprocess.run([sys.executable, "-m", "detection_graph.cli", "analyze", "--provider", "sentinel", "--input-path", "tests/fixtures/sentinel_rules.json", "--attack-path", "tests/fixtures/attack.json"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "T1078" in res.stdout or "technique" in res.stdout or "Valid Accounts" in res.stdout


def test_build_requires_input_path():
    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "detection_graph.cli",
            "build",
            "--provider",
            "sentinel",
            "--attack-data",
            "tests/fixtures/attack.json",
            "--output",
            "output.html",
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 2
    assert "--input/--input-path" in res.stderr


def test_build_creates_sigma_html_by_default(tmp_path):
    output = tmp_path / "nested" / "coverage.html"
    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "detection_graph.cli",
            "build",
            "--provider",
            "sentinel",
            "--input",
            "tests/fixtures/sentinel_rules.json",
            "--attack-data",
            "tests/fixtures/attack.json",
            "--output",
            str(output),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    html = output.read_text(encoding="utf-8")
    assert html.lstrip().startswith("<!doctype html>")
    assert "sigma.min.js" in html


def test_cli_reports_missing_file_without_traceback():
    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "detection_graph.cli",
            "analyze",
            "--provider",
            "sentinel",
            "--input",
            "missing-rules.json",
            "--attack-data",
            "tests/fixtures/attack.json",
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1
    assert "detection-graph: error:" in res.stderr
    assert "Traceback" not in res.stderr


def test_tenant_defender_provider_uses_delegated_custom_detection_permission(monkeypatch):
    observed = {}

    def fake_acquire_token(tenant_id, client_id, scopes):
        observed.update(tenant_id=tenant_id, client_id=client_id, scopes=scopes)
        return "graph-token"

    monkeypatch.setattr(cli, "acquire_interactive_token", fake_acquire_token)
    provider = cli._get_provider(
        Namespace(
            source="tenant",
            provider="defender",
            input_path=None,
            tenant_id="tenant-id",
            client_id="client-id",
        )
    )

    assert isinstance(provider, DefenderGraphProvider)
    assert observed == {
        "tenant_id": "tenant-id",
        "client_id": "client-id",
        "scopes": ["https://graph.microsoft.com/CustomDetection.Read.All"],
    }


def test_tenant_sentinel_provider_uses_workspace_resource_and_arm_scope(monkeypatch):
    observed = {}

    def fake_acquire_token(tenant_id, client_id, scopes):
        observed.update(tenant_id=tenant_id, client_id=client_id, scopes=scopes)
        return "arm-token"

    monkeypatch.setattr(cli, "acquire_interactive_token", fake_acquire_token)
    provider = cli._get_provider(
        Namespace(
            source="tenant",
            provider="sentinel",
            input_path=None,
            tenant_id="tenant-id",
            client_id="client-id",
            workspace_resource_id=(
                "/subscriptions/sub/resourceGroups/rg/providers/"
                "Microsoft.OperationalInsights/workspaces/ws"
            ),
        )
    )

    assert provider._workspace == (
        "https://management.azure.com/subscriptions/sub/resourceGroups/rg/providers/"
        "Microsoft.OperationalInsights/workspaces/ws"
    )
    assert observed["scopes"] == ["https://management.azure.com/user_impersonation"]
