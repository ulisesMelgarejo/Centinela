"""Extracción de versión de OpenSSH desde el banner capturado."""
from __future__ import annotations

import re

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta

SSH_RE = re.compile(r"^SSH-(?P<proto>\d(?:\.\d+)*)-(?P<rest>.+)$", re.MULTILINE)


class SshVersion:
    meta = ProbeMeta(
        id="ssh_version",
        name="Versión SSH",
        phase=Phase.ENUM,
        description=(
            "Analiza el banner SSH ya capturado para extraer producto y versión. "
            "Una versión no es una vulnerabilidad: queda como hipótesis a verificar."
        ),
        intrusiveness=Intrusiveness.PASSIVE,
    )

    def run(self, ctx: ScanContext) -> None:
        for ep in ctx.inventory.services():
            if ep.port != 22 or not ep.banner:
                continue
            if ctx.is_done(self.meta.id, f"{ep.host}:{ep.port}"):
                continue
            m = SSH_RE.match(ep.banner)
            if not m:
                continue
            rest = m.group("rest").strip()
            product = "OpenSSH" if "openssh" in rest.lower() else rest.split("_", 1)[0]
            ref = ctx.ws.evidence.save(
                f"ssh_version {ep.host}",
                command=f"parseo del banner SSH de {ep.host}:22 (capturado por banner_grab)",
                payload=f"banner crudo:\n{ep.banner}\n\nparseado: product={product} version={rest}",
                kind="text",
            )
            ctx.add_observation(
                Observation(
                    probe=self.meta.id,
                    host=ep.host,
                    kind="ssh_version",
                    data={"port": 22, "product": product, "version": rest},
                    evidence=[ref.id],
                )
            )
            ctx.inventory.update(ep.host, 22, version=rest, source=self.meta.id)
            ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{ep.host}:{ep.port}")
