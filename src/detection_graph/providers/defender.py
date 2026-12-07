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
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{p}: expected a JSON object at the top level")
        items = data.get("rules")
        if not isinstance(items, list):
            raise ValueError(f"{p}: expected a top-level 'rules' array")
        rules: List[DetectionRule] = []
        for index, it in enumerate(items):
            if not isinstance(it, dict):
                raise ValueError(f"{p}: rules[{index}] must be a JSON object")
            rid = it.get("id")
            name = it.get("displayName") or it.get("name") or rid
            if not isinstance(rid, str) or not rid.strip():
                raise ValueError(f"{p}: rules[{index}] is missing a non-empty id")
            tactics = it.get("tactics") or []
            techniques = it.get("techniques") or []
            if not isinstance(tactics, list) or not all(
                isinstance(tactic, str) for tactic in tactics
            ):
                raise ValueError(f"{p}: rules[{index}].tactics must be an array of strings")
            if not isinstance(techniques, list) or not all(
                isinstance(technique, str) for technique in techniques
            ):
                raise ValueError(
                    f"{p}: rules[{index}].techniques must be an array of strings"
                )
            rules.append(
                DetectionRule(
                    id=f"defender:{rid}",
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
