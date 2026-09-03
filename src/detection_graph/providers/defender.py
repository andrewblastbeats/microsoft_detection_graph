from __future__ import annotations

import json
from pathlib import Path
from typing import List

from detection_graph.models.detection import DetectionRule


class DefenderProvider:
    """Fixture-based Defender provider.

    Expects JSON with a top-level `rules` array using a simple exported shape.
    """

    def __init__(self, rules: List[DetectionRule]):
        self._rules = rules

    @classmethod
    def from_json(cls, path: str) -> "DefenderProvider":
        p = Path(path)
        data = json.loads(p.read_text())
        items = data.get("rules", [])
        rules: List[DetectionRule] = []
        for it in items:
            rid = it.get("id")
            name = it.get("displayName") or it.get("name") or rid
            tactics = it.get("tactics") or []
            techniques = it.get("techniques") or []
            rules.append(
                DetectionRule(
                    id=f"rule:defender:{rid}",
                    name=name,
                    source_product="Defender",
                    source_provider="defender",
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
