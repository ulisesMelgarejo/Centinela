"""Parseo y expansión de objetivos: URL, IP, CIDR, rango o hostname."""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Iterable, Literal

from centinela.core.errors import TargetError

URL_RE = re.compile(
    r"^(?P<scheme>https?)://"
    r"(?P<host>[A-Za-z0-9._~-]+|\[[0-9A-Fa-f:.]+\])"
    r"(?::(?P<port>\d{1,5}))?"
    r"(?:/[^\s?#]*)?(?:\?\S*)?(?:#\S*)?$",
    re.IGNORECASE,
)
_RANGE_LAST = re.compile(r"^(?P<base>\d{1,3}(?:\.\d{1,3}){2})\.(?P<a>\d{1,3})-(?P<b>\d{1,3})$")
_RANGE_IPS = re.compile(r"^(?P<a>\d{1,3}(?:\.\d{1,3}){3})-(?P<b>\d{1,3}(?:\.\d{1,3}){3})$")


@dataclass(frozen=True)
class Target:
    """Objetivo normalizado. Los CIDR/rangos se expanden a targets de tipo 'host'."""

    raw: str
    kind: Literal["host", "url"]
    host: str
    ip: str | None
    port: int | None = None
    scheme: str | None = None
    url: str | None = None

    @property
    def key(self) -> tuple:
        return (self.ip or self.host, self.port, self.scheme)


def resolve_host(host: str) -> str:
    """Resuelve un nombre a su primera IPv4; lanza TargetError si falla."""
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        raise TargetError(f"No se pudo resolver '{host}' (DNS).") from None
    if not infos:
        raise TargetError(f"'{host}' no devolvió direcciones IPv4.")
    return str(infos[0][4][0])


def _mk_host(raw: str, ip: str) -> Target:
    return Target(raw=raw, kind="host", host=ip, ip=ip)


def _mk_url(raw: str, scheme: str, host: str, port: int, ip: str | None) -> Target:
    default = 443 if scheme == "https" else 80
    shown = "" if port == default else f":{port}"
    return Target(
        raw=raw, kind="url", host=host, ip=ip, port=port,
        scheme=scheme, url=f"{scheme}://{host}{shown}/",
    )


def _expand_cidr(net: ipaddress.IPv4Network) -> list[str]:
    if net.num_addresses > 65536:
        raise TargetError(
            f"La red {net} tiene {net.num_addresses} direcciones; el máximo por objetivo es 65536."
        )
    addrs = [str(h) for h in net.hosts()]
    if not addrs:  # /31 y /32 no generan 'hosts' útiles
        addrs = [str(net.network_address)]
    return addrs


def _expand_range_ips(a: str, b: str) -> list[str]:
    ia, ib = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
    if ib < ia:
        raise TargetError(f"Rango invertido: {a} > {b}")
    if ib - ia + 1 > 65536:
        raise TargetError(f"El rango {a}-{b} excede el máximo de 65536 direcciones.")
    return [str(ipaddress.IPv4Address(n)) for n in range(ia, ib + 1)]


def _parse_single(raw: str, resolve: bool) -> list[Target]:
    text = raw.strip()
    if not text:
        raise TargetError("Hay un objetivo vacío en la lista.")
    m = URL_RE.match(text)
    if m:
        scheme = m["scheme"].lower()
        host = m["host"].strip("[]")
        port = int(m["port"]) if m["port"] else (443 if scheme == "https" else 80)
        ip = resolve_host(host) if resolve else None
        return [_mk_url(text, scheme, host, port, ip)]
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise TargetError(f"CIDR inválido: '{text}' ({exc})") from None
        if net.version != 4:
            raise TargetError("Solo se admite IPv4 en esta versión (MVP).")
        return [_mk_host(text, ip) for ip in _expand_cidr(net)]
    m = _RANGE_LAST.match(text)
    if m:
        ips = _expand_range_ips(f"{m['base']}.{m['a']}", f"{m['base']}.{m['b']}")
        return [_mk_host(text, ip) for ip in ips]
    m = _RANGE_IPS.match(text)
    if m:
        ips = _expand_range_ips(m["a"], m["b"])
        return [_mk_host(text, ip) for ip in ips]
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        ip = resolve_host(text) if resolve else None
        return [Target(raw=text, kind="host", host=text, ip=ip)]
    return [_mk_host(text, text)]


def expand_targets(
    raws: Iterable[str], *, max_hosts: int = 256, resolve: bool = True
) -> list[Target]:
    """Expande y normaliza una lista de objetivos, eliminando duplicados."""
    out: list[Target] = []
    seen: set[tuple] = set()
    for raw in raws:
        for t in _parse_single(raw, resolve):
            if t.key in seen:
                continue
            seen.add(t.key)
            out.append(t)
    if len(out) > max_hosts:
        raise TargetError(
            f"{len(out)} objetivos exceden el límite de {max_hosts}. "
            "Usa --max-hosts para ampliarlo conscientemente o reduce el alcance."
        )
    return out
