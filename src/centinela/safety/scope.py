"""Guardián de alcance: nada sale del ROE; rangos peligrosos se rechazan siempre."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable

from centinela.core.errors import ScopeViolation
from centinela.core.targets import Target
from centinela.safety.roe import ROE, parse_port_spec

# Rangos que no se escanean ni de broma, aunque el ROE los incluyera.
_ALWAYS_BLOCKED = [
    "0.0.0.0/8",
    "224.0.0.0/4",       # multicast
    "240.0.0.0/4",       # reservado
    "255.255.255.255/32",
    "169.254.0.0/16",    # link-local (APIPA)
]


@dataclass
class ScopeDecision:
    ok: bool
    reason: str = ""
    ip: str | None = None


def check_ip(ip: str, roe: ROE) -> ScopeDecision:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return ScopeDecision(False, f"'{ip}' no es una IPv4 válida")
    for net_s in _ALWAYS_BLOCKED:
        if addr in ipaddress.ip_network(net_s):
            return ScopeDecision(False, f"rango siempre bloqueado ({net_s})", str(addr))
    for cidr in roe.allowed_cidrs:
        if addr in ipaddress.ip_network(cidr):
            return ScopeDecision(True, f"dentro de {cidr}", str(addr))
    return ScopeDecision(
        False, f"fuera del alcance autorizado ({', '.join(roe.allowed_cidrs)})", str(addr)
    )


def check_target(t: Target, roe: ROE) -> ScopeDecision:
    if not t.ip:
        return ScopeDecision(False, f"sin IP resuelta ({t.host})")
    return check_ip(t.ip, roe)


def enforce_targets(targets: Iterable[Target], roe: ROE) -> None:
    """Valida todos los objetivos; lanza ScopeViolation listando los infractores."""
    bad = []
    for t in targets:
        d = check_target(t, roe)
        if not d.ok:
            bad.append(f"  - {t.raw} → {t.ip}: {d.reason}")
    if bad:
        raise ScopeViolation("Objetivos fuera del alcance del ROE:\n" + "\n".join(bad))


def filter_ports(ports: Iterable[int], roe: ROE) -> list[int]:
    """Interseca los puertos a escanear con los autorizados en el ROE."""
    plist = list(ports)
    if not roe.allowed_ports:
        return sorted(set(plist))
    allowed = parse_port_spec(roe.allowed_ports)
    return sorted(set(plist) & allowed)
