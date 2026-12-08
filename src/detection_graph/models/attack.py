from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List


MITRE_ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)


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
        return cls.from_dict(data, source=str(p))

    @classmethod
    def from_mitre_stix_cache(cls) -> "AttackReference":
        cache_path = Path.home() / ".cache" / "detection-graph" / "enterprise-attack.json"
        if not cache_path.is_file():
            request = urllib.request.Request(
                MITRE_ATTACK_STIX_URL,
                headers={"Accept": "application/vnd.github+json"},
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                stix_data = response.read()
            import tempfile

            cache_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=cache_path.parent) as temp_dir:
                temp_path = Path(temp_dir) / cache_path.name
                temp_path.write_bytes(stix_data)
                temp_path.replace(cache_path)
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{cache_path}: expected a JSON object at the top level")
        return cls.from_mitre_stix(data)

    @classmethod
    def from_dict(cls, data: object, source: str = "ATT&CK reference") -> "AttackReference":
        if not isinstance(data, dict):
            raise ValueError(f"{source}: expected a JSON object at the top level")
        tactic_items = data.get("tactics")
        technique_items = data.get("techniques")
        if not isinstance(tactic_items, list):
            raise ValueError(f"{source}: expected a top-level 'tactics' array")
        if not isinstance(technique_items, list):
            raise ValueError(f"{source}: expected a top-level 'techniques' array")

        tactics = {}
        for index, tactic in enumerate(tactic_items):
            if (
                not isinstance(tactic, dict)
                or not isinstance(tactic.get("id"), str)
                or not tactic["id"].strip()
            ):
                raise ValueError(
                    f"{source}: tactics[{index}] must have a non-empty string 'id'"
                )
            tactic_name = tactic.get("name")
            if not isinstance(tactic_name, str) or not tactic_name.strip():
                raise ValueError(
                    f"{source}: tactics[{index}] must have a non-empty string 'name'"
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
                    f"{source}: techniques[{index}] must have a non-empty string 'id'"
                )
            technique_name = technique.get("name")
            if not isinstance(technique_name, str) or not technique_name.strip():
                raise ValueError(
                    f"{source}: techniques[{index}] must have a non-empty string 'name'"
                )
            technique_tactics = technique.get("tactics")
            if not isinstance(technique_tactics, list) or not all(
                isinstance(tactic_id, str) for tactic_id in technique_tactics
            ):
                raise ValueError(
                    f"{source}: techniques[{index}].tactics must be an array of strings"
                )
            tid = technique["id"]
            techniques[tid] = AttackTechnique(
                id=tid,
                name=technique_name,
                tactics=technique_tactics,
            )

        return cls(tactics=tactics, techniques=techniques)

    @classmethod
    def from_mitre_stix(cls, data: dict) -> "AttackReference":
        objects = data.get("objects")
        if not isinstance(objects, list):
            raise ValueError("MITRE ATT&CK STIX bundle is missing an 'objects' array")

        tactics: dict[str, dict[str, str]] = {}
        for item in objects:
            if (
                isinstance(item, dict)
                and item.get("type") == "x-mitre-tactic"
                and not item.get("revoked")
                and not item.get("x_mitre_deprecated")
            ):
                shortname = item.get("x_mitre_shortname")
                name = item.get("name")
                if isinstance(shortname, str) and isinstance(name, str):
                    tactics[shortname] = {"id": shortname, "name": name}

        techniques: list[dict[str, object]] = []
        for item in objects:
            if (
                not isinstance(item, dict)
                or item.get("type") != "attack-pattern"
                or item.get("revoked")
                or item.get("x_mitre_deprecated")
            ):
                continue
            references = item.get("external_references") or []
            if not isinstance(references, list):
                continue
            external_id = next(
                (
                    reference.get("external_id")
                    for reference in references
                    if isinstance(reference, dict)
                    and reference.get("source_name") == "mitre-attack"
                    and isinstance(reference.get("external_id"), str)
                ),
                None,
            )
            name = item.get("name")
            if (
                not isinstance(external_id, str)
                or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", external_id)
                or not isinstance(name, str)
            ):
                continue
            phases = item.get("kill_chain_phases") or []
            technique_tactics = [
                phase["phase_name"]
                for phase in phases
                if isinstance(phase, dict)
                and phase.get("kill_chain_name") == "mitre-attack"
                and isinstance(phase.get("phase_name"), str)
                and phase["phase_name"] in tactics
            ] if isinstance(phases, list) else []
            techniques.append(
                {
                    "id": external_id,
                    "name": name,
                    "tactics": technique_tactics,
                }
            )

        if not tactics or not techniques:
            raise ValueError("MITRE ATT&CK STIX bundle contains no usable tactics or techniques")
        return cls.from_dict(
            {"tactics": list(tactics.values()), "techniques": techniques},
            source="MITRE ATT&CK STIX bundle",
        )

    def technique_belongs_to_tactic(self, technique_id: str, tactic_id: str) -> bool:
        tech = self.techniques.get(technique_id)
        if not tech:
            return False
        return tactic_id in tech.tactics
