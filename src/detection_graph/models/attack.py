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
        data = json.loads(p.read_text())
        tactics = {t["id"]: AttackTactic(id=t["id"], name=t.get("name", "")) for t in data.get("tactics", [])}
        techniques = {}
        for t in data.get("techniques", []):
            tid = t.get("id")
            techniques[tid] = AttackTechnique(id=tid, name=t.get("name", ""), tactics=t.get("tactics", []))

        return cls(tactics=tactics, techniques=techniques)

    def technique_belongs_to_tactic(self, technique_id: str, tactic_id: str) -> bool:
        tech = self.techniques.get(technique_id)
        if not tech:
            return False
        return tactic_id in tech.tactics
