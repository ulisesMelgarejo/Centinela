"""Configuración y contexto de un escaneo (compartido por CLI y wizard)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from centinela.core.models import Observation
from centinela.core.targets import Target

if TYPE_CHECKING:  # pragma: no cover
    from centinela.core.inventory import Inventory
    from centinela.safety.ratelimit import RateLimiter
    from centinela.safety.roe import ROE
    from centinela.storage.workspace import Workspace


@dataclass
class ScanConfig:
    targets: list[Target] = field(default_factory=list)
    profile: str = "lab"
    ports: list[int] = field(default_factory=list)  # resuelta al inicio del pipeline
    rate: float = 50.0
    max_hosts: int = 256
    timeout_conn: float = 3.0
    concurrency: int = 256
    report_formats: tuple[str, ...] = ("md", "html")
    roe_path: str = ""


@dataclass
class ScanContext:
    """Todo lo que una sonda necesita; el núcleo no depende de quién lo invoque."""

    cfg: ScanConfig
    ws: "Workspace"
    roe: "ROE"
    limiter: "RateLimiter"
    inventory: "Inventory"
    observations: list[Observation] = field(default_factory=list)
    done: set = field(default_factory=set)  # pares (probe_id, host) ya completados
    tools: dict = field(default_factory=dict)  # {"nmap": ruta|None, "is_admin": bool, ...}

    def is_done(self, probe: str, host: str) -> bool:
        return (probe, host) in self.done

    def add_observation(self, obs: Observation) -> Observation:
        self.observations.append(obs)
        self.ws.journal.record("observation", obs=obs.to_dict())
        self.inventory.replay(obs.to_dict())  # el inventario es una vista de las observaciones
        return obs

    def skip(self, activity: str, reason: str) -> None:
        self.ws.journal.record("skipped", activity=activity, reason=reason)
