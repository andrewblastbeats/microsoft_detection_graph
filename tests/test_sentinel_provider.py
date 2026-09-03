from detection_graph.providers.sentinel import SentinelProvider


def test_sentinel_fixture_loads(tmp_path):
    p = "tests/fixtures/sentinel_rules.json"
    provider = SentinelProvider.from_json(p)
    rules = provider.get_rules()
    assert len(rules) == 2
    r1 = rules[0]
    assert r1.name == "Suspicious Sign-In"
    assert r1.source_product == "Microsoft Sentinel"
    assert r1.tactics == ["initial-access"]
    assert r1.techniques == ["T1078"]
