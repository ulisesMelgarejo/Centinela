"""Reglas de Enfrentamiento (ROE): autorización, alcance, ritmo y vigencia.

Sin un ROE válido no hay escaneo: esta es la primera línea de defensa ética.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union

import yaml

from centinela.core.errors import ROEError

ROE_FILENAME = "roe.yaml"


@dataclass
class ROE:
    project: str
    operator: str
    authorized_by: str
    valid_from: str
    valid_until: str
    allowed_cidrs: list[str]
    allowed_ports: list[str] = field(default_factory=list)  # vacío = todos los puertos
    max_rate_pps: float = 50.0
    notes: str = ""
    path: str = ""
    sha256: str = ""

    def summary(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "operator": self.operator,
            "authorized_by": self.authorized_by,
            "validity": f"{self.valid_from} → {self.valid_until}",
            "allowed_cidrs": ", ".join(self.allowed_cidrs),
            "allowed_ports": ", ".join(self.allowed_ports) if self.allowed_ports else "todos",
            "max_rate_pps": self.max_rate_pps,
            "notes": self.notes,
            "sha256": self.sha256[:16],
        }


def parse_port_spec(spec: Union[str, list[str], None]) -> set[int]:
    """Convierte '21-23,80,443' (o una lista de esos tokens) en un conjunto de puertos."""
    ports: set[int] = set()
    if spec is None:
        return ports
    tokens = spec if isinstance(spec, list) else [spec]
    for token in tokens:
        if token is None:
            continue
        for part in str(token).replace(" ", "").split(","):
            if not part:
                continue
            if "-" in part:
                a, _, b = part.partition("-")
                try:
                    lo, hi = int(a), int(b)
                except ValueError:
                    raise ROEError(f"Especificación de puertos inválida: '{part}'") from None
            else:
                try:
                    lo = hi = int(part)
                except ValueError:
                    raise ROEError(f"Puerto inválido: '{part}'") from None
            if not (1 <= lo <= hi <= 65535):
                raise ROEError(f"Rango de puertos fuera de límites: '{part}'")
            ports.update(range(lo, hi + 1))
    return ports


def _check_date(name: str, value: str) -> str:
    try:
        _dt.date.fromisoformat(value)
    except ValueError:
        raise ROEError(f"Fecha '{name}' inválida: '{value}' (usa YYYY-MM-DD)") from None
    return value


def load_roe(path: Union[Path, str]) -> ROE:
    """Carga y valida un ROE; rechaza YAML inválido, campos faltantes y vigencia expirada."""
    p = Path(path)
    if not p.is_file():
        raise ROEError(f"No existe el archivo ROE: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ROEError(f"ROE con YAML inválido ({p}): {exc}") from None
    if not isinstance(data, dict):
        raise ROEError(f"El ROE debe ser un mapa YAML ({p}).")
    required = ("project", "operator", "authorized_by", "valid_from", "valid_until", "allowed_cidrs")
    missing = [k for k in required if not data.get(k)]
    if missing:
        raise ROEError(f"Al ROE le faltan campos obligatorios: {', '.join(missing)} ({p})")
    raw_cidrs = data["allowed_cidrs"]
    if not isinstance(raw_cidrs, list):
        raw_cidrs = [raw_cidrs]
    cidrs: list[str] = []
    for c in raw_cidrs:
        try:
            cidrs.append(str(ipaddress.ip_network(str(c), strict=False)))
        except ValueError:
            raise ROEError(f"CIDR inválido en el ROE: '{c}'") from None
    raw_ports = data.get("allowed_ports")
    if isinstance(raw_ports, str):
        allowed_ports_list = [raw_ports] if raw_ports.strip() else []
    elif raw_ports:
        allowed_ports_list = [str(x) for x in raw_ports if str(x).strip()]
    else:
        allowed_ports_list = []
    roe = ROE(
        project=str(data["project"]),
        operator=str(data["operator"]),
        authorized_by=str(data["authorized_by"]),
        valid_from=_check_date("valid_from", str(data["valid_from"])),
        valid_until=_check_date("valid_until", str(data["valid_until"])),
        allowed_cidrs=cidrs,
        allowed_ports=allowed_ports_list,
        max_rate_pps=float(data.get("max_rate_pps", 50.0)),
        notes=str(data.get("notes", "")),
        path=str(p),
        sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
    )
    today = _dt.date.today().isoformat()
    if not (roe.valid_from <= today <= roe.valid_until):
        raise ROEError(
            f"El ROE no está vigente ({roe.valid_from} → {roe.valid_until}; hoy {today}). "
            "Renuévalo o crea uno nuevo con 'centinela setup'."
        )
    return roe


def create_roe(
    path: Union[Path, str],
    *,
    project: str,
    operator: str,
    authorized_by: str,
    valid_from: str,
    valid_until: str,
    allowed_cidrs: list[str],
    allowed_ports: str = "",
    max_rate_pps: float = 50.0,
    notes: str = "",
) -> ROE:
    """Escribe un ROE nuevo y lo devuelve validado."""
    doc: dict[str, Any] = {
        "project": project,
        "operator": operator,
        "authorized_by": authorized_by,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "allowed_cidrs": allowed_cidrs,
        "allowed_ports": allowed_ports,
        "max_rate_pps": max_rate_pps,
        "notes": notes,
    }
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        "# Reglas de Enfrentamiento (ROE) — Centinela\n"
        "# Escanear sin un ROE vigente y firmado es una violación de la herramienta.\n"
        + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return load_roe(target)
