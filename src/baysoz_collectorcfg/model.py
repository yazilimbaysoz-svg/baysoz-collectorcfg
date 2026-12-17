"""Data models for baysoz-collectorcfg.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    location: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "location": self.location,
            "evidence": self.evidence,
        }


@dataclass
class ComponentRef:
    kind: str  # receivers/processors/exporters/extensions
    name: str
    config: Any
    location: str


@dataclass
class Pipeline:
    name: str
    signal: str
    receivers: list[str]
    processors: list[str]
    exporters: list[str]
    location: str


@dataclass
class CollectorConfig:
    source: str
    receivers: dict[str, Any]
    processors: dict[str, Any]
    exporters: dict[str, Any]
    extensions: dict[str, Any]
    connectors: dict[str, Any]
    service_extensions: list[str]
    pipelines: list[Pipeline]
    telemetry: dict[str, Any]
    raw: dict[str, Any]
