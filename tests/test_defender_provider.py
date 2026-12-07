from detection_graph.providers.defender import DefenderProvider


def test_defender_fixture_loads():
    p = "tests/fixtures/defender_rules.json"
    provider = DefenderProvider.from_json(p)
    rules = provider.get_rules()
    assert len(rules) == 2
    r = rules[0]
    assert r.source_provider == "defender"
    assert any(t == "T1003" for t in r.techniques)
