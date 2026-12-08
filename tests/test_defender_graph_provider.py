import json

import pytest

from detection_graph.providers.defender_graph import DefenderGraphProvider


class _Response:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self):
        return self._payload


def test_defender_graph_provider_reads_paginated_custom_detection_rules(monkeypatch):
    seen_urls = []

    def fake_urlopen(request, timeout):
        seen_urls.append(request.full_url)
        assert request.get_header("Authorization") == "Bearer graph-token"
        assert timeout == 30
        if len(seen_urls) == 1:
            return _Response(
                {
                    "value": [
                        {
                            "id": "custom-rule-1",
                            "displayName": "Suspicious PowerShell",
                            "description": "Detects suspicious execution",
                            "status": "enabled",
                            "queryCondition": {"queryText": "DeviceProcessEvents"},
                            "detectionAction": {
                                "alertTemplate": {
                                    "severity": "high",
                                    "tactics": [
                                        {
                                            "tactic": "Initial Access",
                                            "techniques": [{"technique": "t1059.001"}],
                                        }
                                    ],
                                }
                            },
                        }
                    ],
                    "@odata.nextLink": (
                        "https://graph.microsoft.com/v1.0/security/rules/"
                        "detectionRules?$skip=1"
                    ),
                }
            )
        return _Response({"value": []})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    rules = DefenderGraphProvider("graph-token").get_rules()

    assert len(seen_urls) == 2
    assert rules[0].id == "defender:custom-rule-1"
    assert rules[0].name == "Suspicious PowerShell"
    assert rules[0].source_product == "Microsoft Defender XDR"
    assert rules[0].tactics == ["initial-access"]
    assert rules[0].techniques == ["T1059.001"]
    assert rules[0].enabled is True
    assert rules[0].query == "DeviceProcessEvents"
    assert rules[0].severity == "high"


def test_defender_graph_provider_rejects_non_graph_next_link(monkeypatch):
    def fake_urlopen(_request, timeout):
        assert timeout == 30
        return _Response(
            {
                "value": [],
                "@odata.nextLink": "https://attacker.example/steal-token",
            }
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with pytest.raises(ValueError, match="outside graph.microsoft.com"):
        DefenderGraphProvider("graph-token").get_rules()
