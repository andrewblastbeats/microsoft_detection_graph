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
