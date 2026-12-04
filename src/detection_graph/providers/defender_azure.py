from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Dict, Iterator, List, Optional

from detection_graph.auth.azure import acquire_token
from detection_graph.models.detection import DetectionRule


class DefenderAzureProvider:
    """Fetch Defender alerts and normalize them as detection rules."""

    def __init__(self, access_token: str, api_root: str):
        self._token = access_token
        self._api_root = api_root.rstrip("/")

    @classmethod
    def from_client_credentials(
        cls,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        scope: Optional[str] = None,
    ) -> "DefenderAzureProvider":
        response = acquire_token(
            tenant_id,
            client_id,
            client_secret,
            scope or "https://api.securitycenter.microsoft.com/.default",
        )
        token = response.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Failed to acquire token for Defender APIs")
        return cls(token, "https://api.securitycenter.microsoft.com")

    def _get(self, url: str) -> Dict:
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", "Bearer " + self._token)
        request.add_header("Accept", "application/json")
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))

    def _paged(self, first_url: str) -> Iterator[Dict]:
        url = first_url
        while url:
            data = self._get(url)
            if not isinstance(data, dict) or "value" not in data:
                return
            yield from data.get("value", [])
            url = data.get("nextLink") or data.get("@odata.nextLink")

    @staticmethod
    def _rule(alert: Dict, source: str) -> DetectionRule:
        rule_id = alert.get("id") or alert.get("alertId")
        techniques = alert.get("attackTechniques") or alert.get("mdeAttackTechniques") or []
        normalized_techniques = [
            (technique.get("id") if isinstance(technique, dict) else str(technique)).upper()
            for technique in techniques
        ]
        return DetectionRule(
            id=f"rule:defender:{rule_id}",
            name=alert.get("title") or alert.get("name") or rule_id,
            source_product="Microsoft Defender",
            source_provider="defender",
            techniques=normalized_techniques,
            severity=alert.get("severity"),
            description=alert.get("description") or alert.get("descriptionText"),
            tags={"source": source},
        )

    def get_rules(self) -> List[DetectionRule]:
        try:
            return [self._rule(alert, "securitycenter") for alert in self._paged(f"{self._api_root}/api/alerts")]
        except (urllib.error.HTTPError, urllib.error.URLError):
            return [
                self._rule(alert, "graph")
                for alert in self._paged("https://graph.microsoft.com/v1.0/security/alerts")
            ]
