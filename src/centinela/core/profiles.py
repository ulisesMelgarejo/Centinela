"""Perfiles de escaneo: fases, conjunto de puertos y sondas excluidas."""
from __future__ import annotations

from dataclasses import dataclass

from centinela.core.portlists import TOP20, TOP100


@dataclass(frozen=True)
class ProfileDef:
    name: str
    description_es: str
    ports: tuple[int, ...] | str  # "all" → 1-65535
    skip_probes: tuple[str, ...] = ()


PROFILES: dict[str, ProfileDef] = {
    "fast": ProfileDef(
        "fast",
        "Rápido: 20 puertos comunes, sin rutas web. Para una primera pasada.",
        TOP20,
        ("common_paths",),
    ),
    "lab": ProfileDef(
        "lab",
        "Laboratorio (recomendado): 100 puertos comunes + enumeración ligera y rutas web comunes.",
        TOP100,
    ),
    "full": ProfileDef(
        "full",
        "Completo: los 65535 puertos TCP + toda la enumeración. Lento; usarlo con pocos hosts.",
        "all",
    ),
}


def profile_ports(name: str) -> list[int]:
    p = PROFILES[name]
    return list(range(1, 65536)) if p.ports == "all" else list(p.ports)
