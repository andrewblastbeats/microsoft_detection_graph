import sys
import subprocess


def test_analyze_command():
    res = subprocess.run([sys.executable, "-m", "detection_graph.cli", "analyze", "--provider", "sentinel", "--input-path", "tests/fixtures/sentinel_rules.json", "--attack-path", "tests/fixtures/attack.json"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "T1078" in res.stdout or "technique" in res.stdout or "Valid Accounts" in res.stdout
