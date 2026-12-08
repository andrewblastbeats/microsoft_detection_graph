from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any, Iterator, List, Optional

from detection_graph.auth.azure import acquire_token
from detection_graph.models.detection import DetectionRule


class SentinelAzureProvider:
    """Fetch Sentinel analytic rules using an Azure Resource Manager token."""

    def __init__(self, access_token: str, workspace_resource_id: str):
        self._token = access_token
        self._workspace = workspace_resource_id.rstrip("/")

    @staticmethod
    def _normalize_tactic(tactic: str) -> str:
        words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", tactic.strip())
        words = re.sub(r"[\s_]+", "-", words)
        return re.sub(r"-+", "-", words).lower()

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

    def _get(self, url: str) -> dict[str, Any]:
        parsed_url = urllib.parse.urlparse(url)
        if parsed_url.scheme != "https" or parsed_url.hostname != "management.azure.com":
            raise ValueError("Sentinel API returned a nextLink outside management.azure.com")
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", "Bearer " + self._token)
        request.add_header("Accept", "application/json")
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Sentinel API response must be a JSON object")
        return data

    def _iter_alert_rules(self, first_url: str) -> Iterator[dict[str, Any]]:
        url: Optional[str] = first_url
        while url:
            data = self._get(url)
            items = data.get("value")
            if not isinstance(items, list):
                raise ValueError("Sentinel API response is missing a 'value' array")
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("Sentinel API returned a non-object alert rule")
                yield item
            next_url = data.get("nextLink")
            if next_url is not None and not isinstance(next_url, str):
                raise ValueError("Sentinel API returned an invalid nextLink")
            url = next_url

    def get_rules(self) -> List[DetectionRule]:
        api = (
            f"{self._workspace}/providers/Microsoft.SecurityInsights/"
            "alertRules?api-version=2024-03-01"
        )
        rules: List[DetectionRule] = []
        for item in self._iter_alert_rules(api):
            rule_id = item.get("name") or item.get("id")
            properties = item.get("properties") or {}
            if not isinstance(properties, dict):
                raise ValueError("Sentinel alert rule properties must be an object")
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ValueError("Sentinel alert rule is missing a non-empty id")
            tactics = properties.get("tactics") or []
            techniques = properties.get("techniques") or []
            if not isinstance(tactics, list) or not all(
                isinstance(tactic, str) for tactic in tactics
            ):
                raise ValueError("Sentinel alert rule tactics must be an array of strings")
            if not isinstance(techniques, list) or not all(
                isinstance(technique, str) for technique in techniques
            ):
                raise ValueError(
                    "Sentinel alert rule techniques must be an array of strings"
                )
            rules.append(
                DetectionRule(
                    id=f"sentinel:{rule_id}",
                    name=properties.get("displayName") or rule_id,
                    source_product="Microsoft Sentinel",
                    source_provider="sentinel",
                    tactics=[self._normalize_tactic(tactic) for tactic in tactics],
                    techniques=[technique.upper() for technique in techniques],
                    severity=properties.get("severity"),
                    enabled=properties.get("enabled"),
                    description=properties.get("description") or properties.get("query"),
                    query=properties.get("query"),
                    tags=properties.get("tags") or {},
                )
            )
        return rules
