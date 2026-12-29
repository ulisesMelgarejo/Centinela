"""Pipeline de fases: descubre, escanea puertos, identifica servicios y enumera."""
from __future__ import annotations

import json
import traceback
from dataclasses import dataclass, field
from typing import Callable

from centinela.core.context import ScanConfig, ScanContext
from centinela.core.inventory import Inventory
from centinela.core.models import Observation, Phase
from centinela.core.profiles import PROFILES, profile_ports
from centinela.findings.engine import evaluate
from centinela.logging import get_logger, set_scan_id
from centinela.safety.ratelimit import RateLimiter
from centinela.safety.scope import filter_ports
from centinela.storage.workspace import Workspace

log = get_logger("pipeline")

ProgressCb = Callable[[str, dict], None]


@dataclass
class ScanResult:
    workspace: Workspace
    inventory: Inventory
    findings: list = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    counts: dict = field(default_factory=dict)


def run_scan(cfg: ScanConfig, ws: Workspace, roe, resume: bool = False, progress: ProgressCb | None = None) -> ScanResult:
    """Ejecuta el pipeline completo sobre un workspace ya creado.

    Requiere: cfg.targets ya expandidos y validados contra el ROE por el llamador.
    """
    set_scan_id(ws.meta.get("scan_id"))
    ws.audit.log("scan_start", profile=cfg.profile, targets=[t.raw for t in cfg.targets], resume=resume)

    ctx = ScanContext(
        cfg=cfg,
        ws=ws,
        roe=roe,
        limiter=RateLimiter(cfg.rate),
        inventory=Inventory(),
        done=ws.journal.completed() if resume else set(),
        tools=_detect_tools(),
    )

    if resume:
        for obs in ws.journal.observations():
            ctx.observations.append(Observation.from_dict(obs))
            ctx.inventory.replay(obs)
        log.info("Reanudando: %d observaciones previas, %d sondas/host ya completadas",
                 len(ctx.observations), len(ctx.done))

    # Puertos efectivos: los explícitos si los hay; si no, perfil ∩ ROE.
    base = cfg.ports if cfg.ports else profile_ports(cfg.profile)
    cfg.ports = filter_ports(base, roe)
    ws.write_meta(profile=cfg.profile, ports=len(cfg.ports), roe_sha256=roe.sha256)

    probes = _select(cfg, ctx)
    profile_def = PROFILES[cfg.profile]

    def emit(event: str, data: dict) -> None:
        if progress:
            progress(event, data)

    emit("plan", {
        "profile": cfg.profile,
        "description": profile_def.description_es,
        "ports": len(cfg.ports),
        "probes": [p.meta.id for p in probes],
        "targets": sorted({t.ip or t.host for t in cfg.targets}),
    })

    for phase in dict.fromkeys(p.meta.phase for p in probes):
        emit("phase_start", {"phase": phase.value})
        ws.journal.record("phase_start", phase=phase.value)
        for probe in [p for p in probes if p.meta.phase == phase]:
            emit("probe_start", {"probe": probe.meta.id, "name": probe.meta.name})
            ws.journal.record("probe_start", probe=probe.meta.id)
            try:
                probe.run(ctx)
                emit("probe_done", {"probe": probe.meta.id})
                ws.journal.record("probe_done_phase", probe=probe.meta.id)
            except KeyboardInterrupt:
                ws.write_meta(status="interrupted")
                ws.audit.log("scan_interrupted", probe=probe.meta.id)
                raise
            except Exception as exc:  # una sonda que falla no mata el escaneo
                log.error("Sonda %s falló: %s", probe.meta.id, exc)
                log.debug(traceback.format_exc())
                ctx.skip(probe.meta.id, f"error interno: {exc}")
                emit("probe_error", {"probe": probe.meta.id, "error": str(exc)})
        ws.journal.record("phase_done", phase=phase.value)
        emit("phase_done", {"phase": phase.value})

    findings = evaluate(ctx.observations)
    skipped = [e for e in ws.journal.filter("skipped")]
    ws.findings_path.write_text(
        json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    ws.inventory_path.write_text(
        json.dumps(ctx.inventory.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    ws.write_meta(status="completed", finished=True, findings=counts, skipped=len(skipped))
    ws.audit.log("scan_done", findings=counts, observations=len(ctx.observations))
    emit("done", {"findings": counts})
    return ScanResult(workspace=ws, inventory=ctx.inventory, findings=findings, skipped=skipped, counts=counts)


def _detect_tools() -> dict:
    import shutil
    import sys

    from centinela.safety.privs import is_admin
    return {
        "nmap": shutil.which("nmap"),
        "is_admin": is_admin(),
        "os": sys.platform,
    }


def _select(cfg: ScanConfig, ctx: ScanContext):
    from centinela.probes.registry import select_probes

    return select_probes(cfg.profile, ctx)
