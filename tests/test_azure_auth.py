import sys
from types import SimpleNamespace

import pytest

from detection_graph.auth.azure import acquire_interactive_token


def test_acquire_interactive_token_uses_public_client_browser_flow(monkeypatch):
    observed = {}

    class PublicClientApplication:
        def __init__(self, client_id, authority):
            observed["client_id"] = client_id
            observed["authority"] = authority

        def acquire_token_interactive(self, scopes, prompt):
            observed["scopes"] = scopes
            observed["prompt"] = prompt
            return {"access_token": "access-token"}

    monkeypatch.setitem(
        sys.modules,
        "msal",
        SimpleNamespace(PublicClientApplication=PublicClientApplication),
    )

    token = acquire_interactive_token(
        "tenant-id",
        "client-id",
        ["https://graph.microsoft.com/CustomDetection.Read.All"],
    )

    assert token == "access-token"
    assert observed == {
        "client_id": "client-id",
        "authority": "https://login.microsoftonline.com/tenant-id",
        "scopes": ["https://graph.microsoft.com/CustomDetection.Read.All"],
        "prompt": "select_account",
    }


def test_acquire_interactive_token_reports_sign_in_failure(monkeypatch):
    class PublicClientApplication:
        def __init__(self, *_args, **_kwargs):
            pass

        def acquire_token_interactive(self, **_kwargs):
            return {"error_description": "consent required"}

    monkeypatch.setitem(
        sys.modules,
        "msal",
        SimpleNamespace(PublicClientApplication=PublicClientApplication),
    )

    with pytest.raises(RuntimeError, match="consent required"):
        acquire_interactive_token("tenant-id", "client-id", ["scope"])
