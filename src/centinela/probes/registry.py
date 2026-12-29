"""Registro explícito de sondas: sin magia, cada sonda se declara aquí."""
from __future__ import annotations

from centinela.core.context import ScanContext
from centinela.core.models import PHASE_ORDER, Phase
from centinela.core.profiles import PROFILES
from centinela.probes.discovery.icmp_ping import IcmpPing
from centinela.probes.discovery.tcp_ping_sweep import TcpPingSweep
from centinela.probes.network.nmap_bin import NmapBin
from centinela.probes.network.tcp_connect_scan import TcpConnectScan
from centinela.probes.services.banner_grab import BannerGrab
from centinela.probes.services.ftp_anon import FtpAnon
from centinela.probes.services.ssh_version import SshVersion
from centinela.probes.services.tls_probe import TlsProbe
from centinela.probes.web.common_paths import CommonPaths
from centinela.probes.web.http_headers import HttpHeaders

_ALL = [
    TcpPingSweep(),
    IcmpPing(),
    NmapBin(),
    TcpConnectScan(),
    BannerGrab(),
    TlsProbe(),
    FtpAnon(),
    SshVersion(),
    HttpHeaders(),
    CommonPaths(),
]


def select_probes(profile: str, ctx: ScanContext) -> list:
    """Devuelve las instancias de sondas para el perfil, ordenadas por fase.

    Regla de selección: si nmap está disponible se usa como sonda de puertos;
    si no, se usa el escaneo connect nativo. Las sondas excluidas por perfil
    (p. ej. rutas web en 'fast') se omiten.
    """
    prof = PROFILES[profile]
    skip = set(prof.skip_probes)
    nmap = ctx.tools.get("nmap")
    out: list = []
    for phase in PHASE_ORDER:
        for probe in _ALL:
            if probe.meta.phase != phase or probe.meta.id in skip:
                continue
            if probe.meta.id == "nmap_bin" and not nmap:
                continue
            if probe.meta.id == "tcp_connect_scan" and nmap:
                continue
            out.append(probe)
    return out
