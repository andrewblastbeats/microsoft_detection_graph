from __future__ import annotations

import json
import urllib.request
from typing import List, Optional

from detection_graph.auth.azure import acquire_token
from detection_graph.models.detection import DetectionRule


class SentinelAzureProvider:
    """Fetch Sentinel analytic rules using an Azure client-credential token."""

    def __init__(self, access_token: str, workspace_resource_id: str):
        self._token = access_token
        self._workspace = workspace_resource_id.rstrip("/")

    @classmethod
    def from_client_credentials(
        cls,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        workspace_resource_id: str,
        scope: Optional[str] = None,
    ) -> "SentinelAzureProvider":
        response = acquire_token(
            tenant_id,
            client_id,
            client_secret,
            scope or "https://management.azure.com/.default",
        )
        token = response.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Failed to acquire token from Azure AD")
        return cls(token, workspace_resource_id)

    def _get(self, url: str) -> dict:
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", "Bearer " + self._token)
        request.add_header("Accept", "application/json")
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def get_rules(self) -> List[DetectionRule]:
        api = (
            f"{self._workspace}/providers/Microsoft.SecurityInsights/"
            "alertRules?api-version=2023-02-01"
        )
        data = self._get(api)
        rules: List[DetectionRule] = []
        for item in data.get("value") or []:
            rule_id = item.get("name") or item.get("id")
            properties = item.get("properties") or {}
            tactics = properties.get("tactics") or []
            techniques = properties.get("techniques") or []
            rules.append(
                DetectionRule(
                    id=f"rule:sentinel:{rule_id}",
                    name=properties.get("displayName") or rule_id,
                    source_product="Microsoft Sentinel",
                    source_provider="sentinel",
                    tactics=[tactic.lower() for tactic in tactics],
                    techniques=[technique.upper() for technique in techniques],
                    severity=properties.get("severity"),
                    enabled=properties.get("enabled"),
                    description=properties.get("description") or properties.get("query"),
                    query=properties.get("query"),
                    tags=properties.get("tags") or {},
                )
            )
        return rules
