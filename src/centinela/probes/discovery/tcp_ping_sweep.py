"""Descubrimiento de hosts mediante TCP ping (conexiones a puertos comunes)."""
from __future__ import annotations

import asyncio

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta
from centinela.core.portlists import PING_PORTS
from centinela.probes.netutil import try_connect


def _chunks(seq: list, size: int):
    for i in range(0, len(seq), max(1, size)):
        yield seq[i : i + max(1, size)]


class TcpPingSweep:
    meta = ProbeMeta(
        id="tcp_ping_sweep",
        name="TCP ping sweep",
        phase=Phase.DISCOVERY,
        description=(
            "Determina qué hosts responden conectando a puertos comunes. "
            "Un rechazo activo (RST) también demuestra que el host está vivo."
        ),
        intrusiveness=Intrusiveness.LIGHT,
    )

    def run(self, ctx: ScanContext) -> None:
        asyncio.run(self._run(ctx))

    async def _run(self, ctx: ScanContext) -> None:
        targets = sorted({t.ip or t.host for t in ctx.cfg.targets})
        allowed = set(ctx.cfg.ports) if ctx.cfg.ports else None
        ports = [p for p in PING_PORTS if allowed is None or p in allowed]
        # Los puertos explícitos de los objetivos (p. ej. URL con :8443) siempre se prueban.
        for t in ctx.cfg.targets:
            if t.port and t.port not in ports and (allowed is None or t.port in allowed):
                ports.append(t.port)
        rate = max(1, int(ctx.cfg.rate))
        semaphore = asyncio.Semaphore(max(1, ctx.cfg.concurrency))
        results: dict[str, dict[str, list[int]]] = {
            h: {"open": [], "refused": [], "filtered": []} for h in targets
        }

        async def attempt(host: str, port: int) -> None:
            async with semaphore:
                state, _, _ = await try_connect(host, port, timeout=1.5)
                if state == "open":
                    results[host]["open"].append(port)
                elif state == "closed":
                    results[host]["refused"].append(port)
                else:
                    results[host]["filtered"].append(port)

        attempts = [(h, p) for h in targets for p in ports]
        loop = asyncio.get_running_loop()
        for chunk in _chunks(attempts, rate):
            started = loop.time()
            await asyncio.gather(*[attempt(h, p) for h, p in chunk])
            elapsed = loop.time() - started
            if elapsed < 1.0:
                await asyncio.sleep(1.0 - elapsed)

        ref = ctx.ws.evidence.save(
            "tcp_ping_sweep resultados",
            command=f"TCP ping sweep ({len(ports)} puertos/host, timeout 1.5s): {', '.join(targets)}",
            payload="\n".join(
                f"{h}\n  open: {r['open'] or '-'}\n  refused: {r['refused'] or '-'}\n"
                f"  filtered: {r['filtered'] or '-'}"
                for h, r in sorted(results.items())
            ),
        )
        for host, r in sorted(results.items()):
            if r["open"] or r["refused"]:
                state, reason = "alive", (
                    f"respuesta TCP (abiertos {r['open'] or '-'}, rechazados {r['refused']})"
                )
            else:
                state, reason = "unknown", f"sin respuesta en puertos {ports}"
            ctx.add_observation(
                Observation(
                    probe=self.meta.id,
                    host=host,
                    kind="host_state",
                    data={"state": state, "reason": reason},
                    evidence=[ref.id],
                )
            )
