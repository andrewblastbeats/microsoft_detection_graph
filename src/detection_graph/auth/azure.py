from __future__ import annotations

import os
import urllib.parse
import urllib.request
import json
from typing import Dict, Optional


def acquire_interactive_token(
    tenant_id: str,
    client_id: str,
    scopes: list[str],
) -> str:
    """Sign in through the system browser and return an access token."""
    import msal

    app = msal.PublicClientApplication(
        client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
    )
    result = app.acquire_token_interactive(scopes=scopes, prompt="select_account")
    token = result.get("access_token")
    if isinstance(token, str) and token:
        return token
    detail = result.get("error_description") or result.get("error") or "unknown error"
    raise RuntimeError(f"Microsoft sign-in failed: {detail}")


def get_client_credentials_from_env() -> Dict[str, str]:
    """Read Azure client credentials from environment variables.

    Returns a dict with keys: tenant_id, client_id, client_secret.
    """
    tenant = os.environ.get("AZURE_TENANT_ID")
    client = os.environ.get("AZURE_CLIENT_ID")
    secret = os.environ.get("AZURE_CLIENT_SECRET")
    if not (tenant and client and secret):
        raise EnvironmentError("Azure client credentials not found in environment variables (AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET)")
    return {"tenant_id": tenant, "client_id": client, "client_secret": secret}


def acquire_token(tenant_id: str, client_id: str, client_secret: str, scope: str = "https://management.azure.com/.default") -> Dict[str, object]:
    """Acquire an OAuth2 token from Azure AD using client credentials.

    Uses a plain HTTP form POST to the v2 token endpoint and returns the parsed
    JSON response (which contains access_token, expires_in, token_type, etc.).
    This keeps the implementation dependency-free and testable; callers may
    choose a different mechanism in production (azure-identity, MSAL).
    """
    token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": scope,
    }
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(token_url, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw)


def get_management_token_from_env(scope: Optional[str] = None) -> str:
    creds = get_client_credentials_from_env()
    token_resp = acquire_token(creds["tenant_id"], creds["client_id"], creds["client_secret"], scope or "https://management.azure.com/.default")
    token = token_resp.get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Azure token response did not contain an access token")
    return token
