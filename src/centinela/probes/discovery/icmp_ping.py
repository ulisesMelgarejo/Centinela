"""Descubrimiento de hosts mediante ICMP echo usando el binario 'ping' del sistema."""
from __future__ import annotations

import shutil
import subprocess

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta

CREATE_NO_WINDOW = 0x08000000 if hasattr(subprocess, "CREATE_NO_WINDOW") else 0


class IcmpPing:
    meta = ProbeMeta(
        id="icmp_ping",
        name="ICMP ping",
        phase=Phase.DISCOVERY,
        description=(
            "Envía un echo ICMP por host usando el 'ping' del sistema. "
            "Si no está disponible o no hay privilegios, se omite y TCP ping cubre."
        ),
        intrusiveness=Intrusiveness.PASSIVE,
    )

    def run(self, ctx: ScanContext) -> None:
        if shutil.which("ping") is None:
            ctx.skip("icmp_ping", "no hay binario 'ping' en el sistema")
            return
        hosts = sorted({t.ip or t.host for t in ctx.cfg.targets})
        outputs: list[str] = []
        alive: list[str] = []
        for host in hosts:
            ok, output = self._ping(host)
            outputs.append(f"--- {host}: {'RESPONDE' if ok else 'sin respuesta'}\n{output}")
            if ok:
                alive.append(host)
        ref = ctx.ws.evidence.save(
            "icmp_ping resultados",
            command="ping (1 echo ICMP por host; flags del sistema)",
            payload="\n\n".join(outputs),
        )
        for host in hosts:
            if host in alive:
                ctx.add_observation(
                    Observation(
                        probe=self.meta.id,
                        host=host,
                        kind="host_state",
                        data={"state": "alive", "reason": "respuesta ICMP echo"},
                        evidence=[ref.id],
                    )
                )

    def _ping(self, host: str) -> tuple[bool, str]:
        if self._is_windows():
            args = ["ping", "-n", "1", "-w", "1500", host]
        else:
            args = ["ping", "-c", "1", "-W", "2", host]
        try:
            proc = subprocess.run(  # noqa: S603 (argumentos fijos, sin shell)
                args, capture_output=True, text=True, timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"error ejecutando ping: {exc}"
        out = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        lowered = out.lower()
        ok = "ttl=" in lowered or "1 received" in lowered or "1 packets received" in lowered
        return ok, out[:4000]

    @staticmethod
    def _is_windows() -> bool:
        import os

        return os.name == "nt"
