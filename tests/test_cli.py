import sys
import subprocess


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
