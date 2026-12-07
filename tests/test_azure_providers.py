import json

from detection_graph.providers.defender_azure import DefenderAzureProvider
from detection_graph.providers.sentinel_azure import SentinelAzureProvider


class _Response:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self):
        return self._payload


def _assert_bearer_request(request, timeout, expected_suffix):
    authorization = request.get_header("Authorization")
    assert authorization.startswith("Bearer ")
    assert authorization.endswith(expected_suffix)
    assert timeout == 30


def test_sentinel_provider_sends_bearer_token(monkeypatch):
    def fake_urlopen(request, timeout):
        _assert_bearer_request(request, timeout, "sentinel-token")
        return _Response({"value": []})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    provider = SentinelAzureProvider("sentinel-token", "https://management.azure.com/workspace")

    assert provider.get_rules() == []


def test_defender_provider_sends_bearer_token(monkeypatch):
    def fake_urlopen(request, timeout):
        _assert_bearer_request(request, timeout, "defender-token")
        return _Response({"value": []})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    provider = DefenderAzureProvider("defender-token", "https://defender.example")

    assert provider.get_rules() == []
