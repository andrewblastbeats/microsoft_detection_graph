from __future__ import annotations

import json
from pathlib import Path
from typing import List

from detection_graph.models.detection import DetectionRule
from detection_graph.providers.base import DetectionProvider


class SentinelProvider:
    """Simple file-based Sentinel provider for fixtures.

    This initial implementation expects a JSON file with a top-level `rules`
    array containing objects with keys similar to Azure Sentinel exports.
    """

    def __init__(self, rules: List[DetectionRule]):
        self._rules = rules

    @classmethod
    def from_json(cls, path: str) -> "SentinelProvider":
        p = Path(path)
        data = json.loads(p.read_text())
        items = data.get("rules", [])
        rules: List[DetectionRule] = []
        for it in items:
            rid = it.get("id") or it.get("ruleId") or it.get("name")
            name = it.get("displayName") or it.get("name") or rid
            tactics = it.get("tactics") or []
            techniques = it.get("techniques") or []
            rules.append(
                DetectionRule(
                    id=f"rule:sentinel:{rid}",
                    name=name,
                    source_product="Microsoft Sentinel",
                    source_provider="sentinel",
                    tactics=[t.lower() for t in tactics],
                    techniques=[t.upper() for t in techniques],
                    severity=it.get("severity"),
                    enabled=it.get("enabled"),
                    description=it.get("description"),
                    query=it.get("query"),
                    tags=it.get("tags") or {},
                )
            )

        return cls(rules)

    def get_rules(self) -> List[DetectionRule]:
        return list(self._rules)
