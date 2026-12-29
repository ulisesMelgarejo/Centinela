"""Constructores de informes: leen los artefactos del workspace y renderizan."""
from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from centinela import __version__
from centinela.storage.workspace import Workspace

TEMPLATES_DIR = Path(__file__).parent / "templates"

_STATUS_NOTES = {
    "observed": "hecho medido directamente; no implica vulnerabilidad por sí mismo",
    "hypothesis": "requiere verificación manual antes de afirmar nada",
    "confirmed": "verificado activamente por la sonda con evidencia registrada",
}


def collect_view(ws: Workspace, roe) -> dict:
    """Reúne todos los datos del informe desde los artefactos del workspace."""
    meta = ws.meta
    inventory = json.loads(ws.inventory_path.read_text(encoding="utf-8")) if ws.inventory_path.exists() else {"hosts": []}
    findings_data = json.loads(ws.findings_path.read_text(encoding="utf-8")) if ws.findings_path.exists() else []

    services = []
    for h in inventory.get("hosts", []):
        for s in h.get("services", []):
            services.append(s)

    findings = []
    for f in findings_data:
        findings.append({
            "title": f.get("title"),
            "severity": f.get("severity"),
            "severity_es": _sev_es(f.get("severity")),
            "status_es": _status_es(f.get("status")),
            "status_note": _STATUS_NOTES.get(f.get("status", ""), ""),
            "rule_id": f.get("rule_id"),
            "probe": f.get("probe"),
            "evidence_ids": ", ".join(f.get("evidence", [])) or "—",
            "interpretation": (f.get("interpretation") or "").strip(),
            "remediation": (f.get("remediation") or "").strip(),
        })

    phases, started_at = [], None
    for entry in ws.journal._entries:
        ev = entry.get("event")
        if ev == "phase_start":
            started_at = entry.get("ts")
        elif ev == "phase_done" and started_at:
            phases.append({"name": entry.get("phase"), "start": started_at, "end": entry.get("ts")})
            started_at = None

    summary = roe.summary() if roe is not None else {}
    return {
        "meta": {
            "project": summary.get("project", "Proyecto sin nombre"),
            "version": __version__,
            "scan_id": meta.get("scan_id", "?"),
            "created": meta.get("created", "?"),
            "operator": summary.get("operator", "?"),
            "profile": meta.get("profile", "?"),
            "ports": meta.get("ports", "?"),
        },
        "roe": {
            "path": roe.path if roe else "?",
            "sha256": summary.get("sha256", "?"),
            "authorized_by": summary.get("authorized_by", "?"),
            "validity": summary.get("validity", "?"),
            "allowed_cidrs": summary.get("allowed_cidrs", "?"),
            "allowed_ports": summary.get("allowed_ports", "?"),
        },
        "targets": meta.get("targets", []),
        "profile_description": meta.get("profile_description", ""),
        "phases": phases,
        "services": services,
        "findings": findings,
        "skipped": [{"activity": s.get("activity"), "reason": s.get("reason")} for s in ws.journal.filter("skipped")],
        "evidence": [r.to_dict() for r in ws.evidence.index()],
    }


def build_reports(ws: Workspace, roe, formats: tuple[str, ...] = ("md", "html")) -> list[Path]:
    """Genera los informes solicitados y devuelve las rutas creadas."""
    view = collect_view(ws, roe)
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(default_for_string=False),
        keep_trailing_newline=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    written: list[Path] = []
    for fmt in formats:
        fmt = fmt.lower()
        if fmt == "pdf":
            written.append(_build_pdf(ws, env, view))
            continue
        if fmt not in ("md", "html"):
            continue
        template = env.get_template(f"lab_report.{fmt}.j2")
        text = template.render(**view)
        out = ws.report_path(fmt)
        out.write_text(text, encoding="utf-8", newline="\n")
        written.append(out)
    return written


def _build_pdf(ws: Workspace, env: Environment, view: dict) -> Path:
    try:
        from weasyprint import HTML  # opcional: extra [pdf]
    except ImportError as exc:
        raise RuntimeError(
            "El formato PDF requiere el extra opcional: pip install 'centinela[pdf]'"
        ) from exc
    html = env.get_template("lab_report.html.j2").render(**view)
    out = ws.report_path("pdf")
    HTML(string=html, base_url=str(ws.path)).write_pdf(str(out))
    return out


def _sev_es(sev: str) -> str:
    return {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Informativa"}.get(sev or "", sev or "?")


def _status_es(status: str) -> str:
    return {"observed": "Observado", "hypothesis": "Hipótesis", "confirmed": "Confirmado"}.get(status or "", status or "?")
