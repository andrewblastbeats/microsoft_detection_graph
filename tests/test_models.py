import pytest

from detection_graph.models.attack import AttackReference
from detection_graph.models.detection import DetectionRule


def test_detection_rule_minimal():
    r = DetectionRule(
        id="rule-1",
        name="Test Rule",
        source_product="Microsoft Sentinel",
        source_provider="sentinel",
    )

    assert r.id == "rule-1"
    assert r.tactics == []
    assert r.techniques == []


def test_detection_rule_full_fields():
    r = DetectionRule(
        id="rule-2",
        name="Rule Two",
        source_product="Defender XDR",
        source_provider="defender",
        tactics=["initial-access"],
        techniques=["T1078"],
        severity="High",
        enabled=True,
        description="Example",
        query="search",
        tags={"team": "secops"},
    )

    assert r.severity == "High"
    assert "T1078" in r.techniques


def test_attack_reference_requires_named_tactics_and_techniques(tmp_path):
    source = tmp_path / "attack.json"
    source.write_text(
        '{"tactics": [{"id": "initial-access"}], "techniques": []}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="tactics\\[0\\].*name"):
        AttackReference.from_json(str(source))


def test_attack_reference_parses_mitre_stix_tactics_and_techniques():
    reference = AttackReference.from_mitre_stix(
        {
            "objects": [
                {
                    "type": "x-mitre-tactic",
                    "x_mitre_shortname": "initial-access",
                    "name": "Initial Access",
                },
                {
                    "type": "attack-pattern",
                    "name": "Valid Accounts",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1078"}
                    ],
                    "kill_chain_phases": [
                        {
                            "kill_chain_name": "mitre-attack",
                            "phase_name": "initial-access",
                        }
                    ],
                },
            ]
        }
    )

    assert reference.tactics["initial-access"].name == "Initial Access"
    assert reference.techniques["T1078"].name == "Valid Accounts"
    assert reference.techniques["T1078"].tactics == ["initial-access"]


def test_attack_reference_downloads_and_caches_mitre_data(monkeypatch, tmp_path):
    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self):
            return (
                b'{"objects":[{"type":"x-mitre-tactic",'
                b'"x_mitre_shortname":"execution","name":"Execution"},'
                b'{"type":"attack-pattern","name":"Command and Scripting Interpreter",'
                b'"external_references":[{"source_name":"mitre-attack",'
                b'"external_id":"T1059"}],"kill_chain_phases":[{"kill_chain_name":'
                b'"mitre-attack","phase_name":"execution"}]}]}'
            )

    calls = []

    def fake_urlopen(request, timeout):
        calls.append((request.full_url, timeout))
        return _Response()

    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    first = AttackReference.from_mitre_stix_cache()
    second = AttackReference.from_mitre_stix_cache()

    assert first.techniques["T1059"].name == "Command and Scripting Interpreter"
    assert second.tactics["execution"].name == "Execution"
    assert len(calls) == 1
    assert calls[0][1] == 60
