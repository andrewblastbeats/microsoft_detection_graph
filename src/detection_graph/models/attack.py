from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List


@dataclass(frozen=True)
class AttackTactic:
    id: str
    name: str


@dataclass(frozen=True)
class AttackTechnique:
    id: str
    name: str
    tactics: List[str]


class AttackReference:
    """Simple in-memory ATT&CK reference loader for tests and fixtures.

    Expects a JSON with `tactics` and `techniques` arrays. Techniques include a
    `tactics` list of tactic ids that are valid for that technique.
    """

    def __init__(self, tactics: Dict[str, AttackTactic], techniques: Dict[str, AttackTechnique]):
        self.tactics = tactics
        self.techniques = techniques

    @classmethod
    def from_json(cls, path: str) -> "AttackReference":
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{p}: expected a JSON object at the top level")
        tactic_items = data.get("tactics")
        technique_items = data.get("techniques")
        if not isinstance(tactic_items, list):
            raise ValueError(f"{p}: expected a top-level 'tactics' array")
        if not isinstance(technique_items, list):
            raise ValueError(f"{p}: expected a top-level 'techniques' array")

        tactics = {}
        for index, tactic in enumerate(tactic_items):
            if (
                not isinstance(tactic, dict)
                or not isinstance(tactic.get("id"), str)
                or not tactic["id"].strip()
            ):
                raise ValueError(f"{p}: tactics[{index}] must have a non-empty string 'id'")
            tactic_name = tactic.get("name")
            if not isinstance(tactic_name, str) or not tactic_name.strip():
                raise ValueError(
                    f"{p}: tactics[{index}] must have a non-empty string 'name'"
                )
            tactics[tactic["id"]] = AttackTactic(
                id=tactic["id"],
                name=tactic_name,
            )

        techniques = {}
        for index, technique in enumerate(technique_items):
            if (
                not isinstance(technique, dict)
                or not isinstance(technique.get("id"), str)
                or not technique["id"].strip()
            ):
                raise ValueError(
                    f"{p}: techniques[{index}] must have a non-empty string 'id'"
                )
            technique_name = technique.get("name")
            if not isinstance(technique_name, str) or not technique_name.strip():
                raise ValueError(
                    f"{p}: techniques[{index}] must have a non-empty string 'name'"
                )
            technique_tactics = technique.get("tactics")
            if not isinstance(technique_tactics, list) or not all(
                isinstance(tactic_id, str) for tactic_id in technique_tactics
            ):
                raise ValueError(
                    f"{p}: techniques[{index}].tactics must be an array of strings"
                )
            tid = technique["id"]
            techniques[tid] = AttackTechnique(
                id=tid,
                name=technique_name,
                tactics=technique_tactics,
            )

        return cls(tactics=tactics, techniques=techniques)

    def technique_belongs_to_tactic(self, technique_id: str, tactic_id: str) -> bool:
        tech = self.techniques.get(technique_id)
        if not tech:
            return False
        return tactic_id in tech.tactics
