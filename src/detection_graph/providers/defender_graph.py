from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any, Iterator

from detection_graph.models.detection import DetectionRule


class DefenderGraphProvider:
    """Read Microsoft Defender XDR custom detection rules from Microsoft Graph."""

    _RULES_URL = "https://graph.microsoft.com/v1.0/security/rules/detectionRules"

    def __init__(self, access_token: str):
        self._token = access_token

    def _get(self, url: str) -> dict[str, Any]:
        parsed_url = urllib.parse.urlparse(url)
        if parsed_url.scheme != "https" or parsed_url.hostname != "graph.microsoft.com":
            raise ValueError("Microsoft Graph returned a nextLink outside graph.microsoft.com")
        request = urllib.request.Request(url, method="GET")
        request.add_header("Authorization", "Bearer " + self._token)
        request.add_header("Accept", "application/json")
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Microsoft Graph response must be a JSON object")
        return data

    def _iter_detection_rules(self) -> Iterator[dict[str, Any]]:
        url: str | None = self._RULES_URL
        while url:
            data = self._get(url)
            items = data.get("value")
            if not isinstance(items, list):
                raise ValueError("Microsoft Graph response is missing a 'value' array")
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("Microsoft Graph returned a non-object detection rule")
                yield item
            next_url = data.get("@odata.nextLink")
            if next_url is not None and not isinstance(next_url, str):
                raise ValueError("Microsoft Graph returned an invalid @odata.nextLink")
            url = next_url

    @staticmethod
    def _normalize_tactic(tactic: str) -> str:
        words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", tactic.strip())
        words = re.sub(r"[\s_]+", "-", words)
        return re.sub(r"-+", "-", words).lower()

    @classmethod
    def _to_rule(cls, item: dict[str, Any]) -> DetectionRule:
        rule_id = item.get("id")
        name = item.get("displayName")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("Microsoft Graph detection rule is missing a non-empty id")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Microsoft Graph detection rule {rule_id!r} is missing displayName")

        query_condition = item.get("queryCondition") or {}
        detection_action = item.get("detectionAction") or {}
        if not isinstance(query_condition, dict) or not isinstance(detection_action, dict):
            raise ValueError(f"Microsoft Graph detection rule {rule_id!r} has invalid nested data")
        alert_template = detection_action.get("alertTemplate") or {}
        if not isinstance(alert_template, dict):
            raise ValueError(f"Microsoft Graph detection rule {rule_id!r} has invalid alertTemplate")

        tactic_items = alert_template.get("tactics") or []
        if not isinstance(tactic_items, list):
            raise ValueError(f"Microsoft Graph detection rule {rule_id!r} tactics must be an array")

        tactics: list[str] = []
        techniques: list[str] = []
        for tactic_item in tactic_items:
            if not isinstance(tactic_item, dict) or not isinstance(tactic_item.get("tactic"), str):
                raise ValueError(f"Microsoft Graph detection rule {rule_id!r} has an invalid tactic")
            tactics.append(cls._normalize_tactic(tactic_item["tactic"]))
            technique_items = tactic_item.get("techniques") or []
            if not isinstance(technique_items, list):
                raise ValueError(
                    f"Microsoft Graph detection rule {rule_id!r} techniques must be an array"
                )
            for technique_item in technique_items:
                if not isinstance(technique_item, dict) or not isinstance(
                    technique_item.get("technique"), str
                ):
                    raise ValueError(
                        f"Microsoft Graph detection rule {rule_id!r} has an invalid technique"
                    )
                techniques.append(technique_item["technique"].upper())

        query = query_condition.get("queryText")
        if query is not None and not isinstance(query, str):
            raise ValueError(f"Microsoft Graph detection rule {rule_id!r} queryText must be a string")
        severity = alert_template.get("severity")
        if severity is not None and not isinstance(severity, str):
            raise ValueError(f"Microsoft Graph detection rule {rule_id!r} severity must be a string")
        description = item.get("description") or alert_template.get("description")

        return DetectionRule(
            id=f"defender:{rule_id}",
            name=name,
            source_product="Microsoft Defender XDR",
            source_provider="defender",
            tactics=list(dict.fromkeys(tactics)),
            techniques=list(dict.fromkeys(techniques)),
            severity=severity,
            enabled=item.get("status") == "enabled",
            description=description,
            query=query,
            tags={"status": str(item.get("status") or "unknown")},
        )

    def get_rules(self) -> list[DetectionRule]:
        return [self._to_rule(item) for item in self._iter_detection_rules()]
