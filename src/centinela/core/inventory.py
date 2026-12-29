"""Inventario de hosts y servicios construido únicamente desde observaciones."""
from __future__ import annotations

from dataclasses import dataclass, field

from centinela.core.models import ServiceEndpoint


@dataclass
class HostInfo:
    host: str
    state: str = "unknown"  # alive | unknown
    state_reason: str = ""
    services: dict[int, ServiceEndpoint] = field(default_factory=dict)


class Inventory:
    """Estado acumulado del escaneo. Se reconstruye desde el diario al reanudar."""

    def __init__(self) -> None:
        self.hosts: dict[str, HostInfo] = {}

    def host(self, name: str) -> HostInfo:
        return self.hosts.setdefault(name, HostInfo(host=name))

    def mark_state(self, host: str, state: str, reason: str = "") -> None:
        h = self.host(host)
        h.state = state
        h.state_reason = reason

    def add_open(self, host: str, port: int, service: str = "unknown",
                 tls: bool = False, source: str = "") -> ServiceEndpoint:
        h = self.host(host)
        ep = h.services.get(port)
        if ep is None:
            ep = ServiceEndpoint(host=host, port=port, service=service, tls=tls, source=source)
            h.services[port] = ep
        else:
            if ep.service in ("unknown", "") and service != "unknown":
                ep.service = service
            if tls and not ep.tls:
                ep.tls = True
            if source and source not in ep.source:
                ep.source = f"{ep.source},{source}" if ep.source else source
        return ep

    def update(self, host: str, port: int, **fields) -> ServiceEndpoint | None:
        ep = self.host(host).services.get(port)
        if ep is None:
            return None
        for key, value in fields.items():
            if value in (None, ""):
                continue
            if key == "source":
                ep.source = value if not ep.source else (
                    ep.source if value in ep.source else f"{ep.source},{value}"
                )
            elif getattr(ep, key) in (None, ""):
                setattr(ep, key, value)
        return ep

    def scan_hosts(self) -> list[HostInfo]:
        """Hosts que conviene escanear de puertos: vivos y aún no determinados."""
        return [h for h in self.hosts.values() if h.state in ("alive", "unknown")]

    def services(self) -> list[ServiceEndpoint]:
        return [ep for h in self.hosts.values() for ep in h.services.values() if ep.state == "open"]

    def banner_for(self, host: str, port: int) -> str | None:
        h = self.hosts.get(host)
        if not h:
            return None
        ep = h.services.get(port)
        return ep.banner if ep else None

    def http_candidates(self, url_targets) -> list[tuple[str, int, str]]:
        """Candidatos HTTP(S): objetivos URL explícitos + servicios descubiertos."""
        out: list[tuple[str, int, str]] = []
        seen: set[tuple] = set()
        for t in url_targets:
            key = (t.ip or t.host, t.port or 80, t.scheme or "http")
            if key not in seen:
                seen.add(key)
                out.append(key)
        for ep in self.services():
            scheme = "https" if ep.tls else "http"
            key = (ep.host, ep.port, scheme)
            if key not in seen:
                seen.add(key)
                out.append(key)
        return out

    def replay(self, obs: dict) -> None:
        """Reconstruye estado a partir de una observación serializada (resume)."""
        kind = obs.get("kind")
        host = obs.get("host", "")
        data = obs.get("data") or {}
        if kind == "host_state":
            self.mark_state(host, data.get("state", "unknown"), data.get("reason", ""))
        elif kind == "port_open":
            self.add_open(
                host, int(data.get("port", 0)), data.get("service", "unknown"),
                bool(data.get("tls")), data.get("source", "tcp_connect_scan"),
            )
            if data.get("version"):
                self.update(host, int(data.get("port", 0)), version=data.get("version"))
        elif kind == "banner":
            self.update(host, int(data.get("port", 0)), banner=data.get("banner"))
        elif kind == "ssh_version":
            self.update(host, 22, version=data.get("version"))

    def to_dict(self) -> dict:
        return {
            "hosts": [
                {
                    "host": h.host,
                    "state": h.state,
                    "state_reason": h.state_reason,
                    "services": [ep.to_dict() for ep in sorted(h.services.values(), key=lambda e: e.port)],
                }
                for h in sorted(self.hosts.values(), key=lambda x: x.host)
            ]
        }
