import pytest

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


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("[]", "expected a JSON object"),
        ("{}", "expected a top-level 'rules' array"),
        ('{"rules": [null]}', "rules"),
        ('{"rules": [{"displayName": "Missing id"}]}', "missing a non-empty id"),
        ('{"rules": [{"id": "sample", "tactics": "initial-access"}]}', "tactics"),
    ],
)
def test_sentinel_provider_rejects_malformed_input(tmp_path, payload, message):
    source = tmp_path / "rules.json"
    source.write_text(payload, encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        SentinelProvider.from_json(str(source))
