"""Captura de banners en puertos de texto y detección de Redis sin autenticación."""
from __future__ import annotations

import asyncio

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta
from centinela.probes.netutil import grab_banner

TEXT_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap",
    587: "smtp", 1524: "ingreslock", 2121: "ftp", 5900: "vnc", 6667: "irc",
}
REDIS_PORTS = {6379}


class BannerGrab:
    meta = ProbeMeta(
        id="banner_grab",
        name="Banner grab",
        phase=Phase.SERVICES,
        description=(
            "Conecta a servicios de texto y captura su saludo (versión expuesta). "
            "En Redis envía PING para probar si acepta comandos sin autenticación."
        ),
        intrusiveness=Intrusiveness.LIGHT,
    )

    def run(self, ctx: ScanContext) -> None:
        interesting = TEXT_PORTS.keys() | REDIS_PORTS
        for ep in ctx.inventory.services():
            if ctx.is_done(self.meta.id, f"{ep.host}:{ep.port}"):
                continue
            if ep.port not in interesting:
                continue
            payload = b"PING\r\n" if ep.port in REDIS_PORTS else None
            banner = asyncio.run(
                grab_banner(ep.host, ep.port, timeout=ctx.cfg.timeout_conn + 2, payload=payload)
            )
            if not banner:
                ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{ep.host}:{ep.port}")
                continue
            ref = ctx.ws.evidence.save(
                f"banner {ep.host}:{ep.port}",
                command=(
                    f"captura de banner TCP en {ep.host}:{ep.port} "
                    f"{'(envía PING) ' if payload else ''}(timeout {ctx.cfg.timeout_conn + 2}s)"
                ),
                payload=banner,
            )
            if ep.port in REDIS_PORTS:
                ctx.add_observation(
                    Observation(
                        probe=self.meta.id,
                        host=ep.host,
                        kind="redis_noauth",
                        data={"port": ep.port, "reply": banner},
                        evidence=[ref.id],
                    )
                )
            else:
                ctx.add_observation(
                    Observation(
                        probe=self.meta.id,
                        host=ep.host,
                        kind="banner",
                        data={"port": ep.port, "service": ep.service, "banner": banner},
                        evidence=[ref.id],
                    )
                )
            ctx.inventory.update(ep.host, ep.port, banner=banner, source=self.meta.id)
            ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{ep.host}:{ep.port}")
