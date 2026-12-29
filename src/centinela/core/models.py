"""Modelos de dominio: fases, severidades, sondas, observaciones y hallazgos."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

Platform = Literal["linux", "windows", "macos"]


def utcnow_iso() -> str:
    """Timestamp UTC ISO-8601 (segundos) para todos los registros."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_scan_id() -> str:
    return uuid.uuid4().hex[:12]


class Phase(str, Enum):
    DISCOVERY = "discovery"
    PORTS = "ports"
    SERVICES = "services"
    ENUM = "enum"


PHASE_ORDER = [Phase.DISCOVERY, Phase.PORTS, Phase.SERVICES, Phase.ENUM]


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

SEVERITY_ES = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Media",
    "low": "Baja",
    "info": "Informativa",
}


class FindingStatus(str, Enum):
    OBSERVED = "observed"
    HYPOTHESIS = "hypothesis"
    CONFIRMED = "confirmed"


STATUS_ES = {
    "observed": "Observado",
    "hypothesis": "Hipótesis",
    "confirmed": "Confirmado",
}


class Intrusiveness(str, Enum):
    PASSIVE = "passive"
    LIGHT = "light"
    ACTIVE = "active"


@dataclass
class ProbeMeta:
    """Metadatos declarativos de una sonda."""

    id: str
    name: str
    phase: Phase
    description: str
    intrusiveness: Intrusiveness = Intrusiveness.LIGHT
    privileges: str = "none"  # "none" | "root_or_admin"
    optional_deps: tuple[str, ...] = ()


@dataclass
class Observation:
    """Dato medido por una sonda; siempre acompañado (idealmente) de evidencia."""

    probe: str
    host: str
    kind: str
    data: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    ts: str = field(default_factory=utcnow_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe": self.probe,
            "host": self.host,
            "kind": self.kind,
            "data": self.data,
            "evidence": list(self.evidence),
            "ts": self.ts,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Observation":
        return cls(
            probe=d.get("probe", ""),
            host=d.get("host", ""),
            kind=d.get("kind", ""),
            data=d.get("data", {}) or {},
            evidence=list(d.get("evidence", []) or []),
            ts=d.get("ts", utcnow_iso()),
        )


@dataclass
class ServiceEndpoint:
    """Servicio abierto en un host, según las sondas que lo observaron."""

    host: str
    port: int
    service: str = "unknown"
    tls: bool = False
    version: str | None = None
    banner: str | None = None
    source: str = ""
    state: str = "open"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "service": self.service,
            "tls": self.tls,
            "version": self.version,
            "banner": (self.banner[:120] if self.banner else None),
            "source": self.source,
            "state": self.state,
        }


@dataclass
class Finding:
    """Hallazgo con estado epistémico: observado, hipótesis o confirmado."""

    id: str
    rule_id: str
    title: str
    severity: Severity
    status: FindingStatus
    probe: str
    host: str
    port: int | None
    evidence: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    interpretation: str = ""
    remediation: str | None = None
    note: str | None = None
    refs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "probe": self.probe,
            "host": self.host,
            "port": self.port,
            "evidence": list(self.evidence),
            "data": self.data,
            "interpretation": self.interpretation,
            "remediation": self.remediation,
            "note": self.note,
            "refs": self.refs,
        }
