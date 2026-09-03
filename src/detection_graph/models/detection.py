from __future__ import annotations

from pydantic import BaseModel, Field, ConfigDict
from typing import Optional


class DetectionRule(BaseModel):
    """Canonical detection rule model shared across providers.

    Important: do not infer or nest technique-to-tactic pairings here. Preserve
    `tactics` and `techniques` as independent lists so the graph builder can
    resolve authoritative relationships from ATT&CK reference data.
    """

    id: str
    name: str
    source_product: str
    source_provider: str
    tactics: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    severity: Optional[str] = None
    enabled: Optional[bool] = None
    description: Optional[str] = None
    query: Optional[str] = None
    tags: dict[str, str] = Field(default_factory=dict)

    model_config = ConfigDict(frozen=True)
