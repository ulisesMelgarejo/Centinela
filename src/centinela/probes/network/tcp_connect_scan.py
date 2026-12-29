"""Escaneo de puertos TCP (connect) en asyncio, sin dependencias externas."""
from __future__ import annotations

import asyncio

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta
from centinela.core.portlists import PING_PORTS
from centinela.core.servicemap import guess_service
from centinela.probes.netutil import try_connect


def _chunks(seq: list, size: int):
    for i in range(0, len(seq), max(1, size)):
        yield seq[i : i + max(1, size)]


class TcpConnectScan:
    meta = ProbeMeta(
        id="tcp_connect_scan",
        name="TCP connect scan",
        phase=Phase.PORTS,
        description=(
            "Escaneo TCP connect (asyncio) sobre los puertos del perfil. "
            "Registra abiertos, cerrados y filtrados; no requiere privilegios."
        ),
        intrusiveness=Intrusiveness.LIGHT,
    )

    def run(self, ctx: ScanContext) -> None:
        asyncio.run(self._run(ctx))

    async def _run(self, ctx: ScanContext) -> None:
        for host in ctx.inventory.scan_hosts():
            if ctx.is_done(self.meta.id, host.host):
                continue
            if host.state == "alive":
                ports = sorted(ctx.cfg.ports)
            else:
                # Hosts sin respuesta: conjunto reducido para no penalizar el barrido.
                ports = sorted(p for p in PING_PORTS if p in set(ctx.cfg.ports))
            states = await self._scan_ports(host.host, ports, ctx)
            counts = {"open": 0, "closed": 0, "filtered": 0}
            for s in states.values():
                counts[s] += 1
            ref = ctx.ws.evidence.save(
                f"tcp_connect_scan {host.host}",
                command=(
                    f"TCP connect scan {host.host} "
                    f"({len(ports)} puertos, timeout {ctx.cfg.timeout_conn}s)"
                ),
                payload="\n".join(f"{port}\t{state}" for port, state in sorted(states.items())),
            )
            for port in sorted(p for p, s in states.items() if s == "open"):
                service, tls = guess_service(port)
                ctx.add_observation(
                    Observation(
                        probe=self.meta.id,
                        host=host.host,
                        kind="port_open",
                        data={
                            "port": port,
                            "service": service,
                            "tls": tls,
                            "source": self.meta.id,
                            "scanned": len(ports),
                            "filtered": counts["filtered"],
                            "closed": counts["closed"],
                        },
                        evidence=[ref.id],
                    )
                )
                ctx.inventory.add_open(host.host, port, service, tls, self.meta.id)
            ctx.ws.journal.record(
                "probe_done",
                probe=self.meta.id,
                host=host.host,
                open=counts["open"],
                closed=counts["closed"],
                filtered=counts["filtered"],
            )

    async def _scan_ports(self, host: str, ports: list[int], ctx: ScanContext) -> dict[int, str]:
        states: dict[int, str] = {}
        semaphore = asyncio.Semaphore(max(1, ctx.cfg.concurrency))
        rate = max(1, int(ctx.cfg.rate))

        async def attempt(port: int) -> None:
            async with semaphore:
                state, _, _ = await try_connect(host, port, timeout=ctx.cfg.timeout_conn)
                states[port] = state

        loop = asyncio.get_running_loop()
        for chunk in _chunks(ports, rate):
            started = loop.time()
            await asyncio.gather(*[attempt(p) for p in chunk])
            elapsed = loop.time() - started
            if elapsed < 1.0:
                await asyncio.sleep(1.0 - elapsed)
        return states
