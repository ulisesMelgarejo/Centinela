"""Prueba de integración: pipeline completo contra el servidor demo, en localhost."""
from conftest import make_roe


def test_full_pipeline_and_reports(tmp_path, demo_http_server):
    from centinela.core.context import ScanConfig
    from centinela.core.targets import expand_targets
    from centinela.pipeline import run_scan
    from centinela.report.builders import build_reports
    from centinela.storage.workspace import Workspace

    host, port = demo_http_server
    roe = make_roe(tmp_path)
    targets = expand_targets([f"http://{host}:{port}"], resolve=False)
    ws = Workspace.create("t-full", root=tmp_path)
    ws.write_meta(
        targets=[f"http://{host}:{port}"],
        profile_description=PROFILES_LAB,
        operator="tester",
    )
    cfg = ScanConfig(targets=targets, profile="lab", ports=[port], rate=2000, timeout_conn=2.0)
    result = run_scan(cfg, ws, roe)

    # Inventario: el puerto del demo quedó abierto.
    assert any(ep.port == port for ep in result.inventory.services())

    # Hallazgos esperados contra el servidor descuidado.
    rules_hit = {f.rule_id for f in result.findings}
    assert "WEB-PATH-GIT" in rules_hit
    assert "WEB-PATH-ENV" in rules_hit
    assert "WEB-HEADER-CSP" in rules_hit
    assert "WEB-SERVER-VER" in rules_hit
    assert any(f.rule_id == "WEB-PATH-ADMIN" for f in result.findings)

    # Artefactos escritos.
    import json

    findings = json.loads(ws.findings_path.read_text(encoding="utf-8"))
    assert findings and all("evidence" in f for f in findings)
    assert ws.inventory_path.exists()
    assert len(ws.evidence.index()) >= 5
    manifest = (ws.path / "evidence_manifest.jsonl").read_text(encoding="utf-8")
    assert "sha256" in manifest

    # Informes MD y HTML con secciones clave.
    paths = build_reports(ws, roe, ("md", "html"))
    md = next(p for p in paths if p.suffix == ".md").read_text(encoding="utf-8")
    assert "Declaración de uso autorizado" in md
    assert "Qué no se puede concluir" in md
    assert "Hallazgos" in md
    html = next(p for p in paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert "Repositorio .git expuesto" in html or "repositorio" in html.lower()
    assert ws.meta["status"] == "completed"


PROFILES_LAB = "Laboratorio (recomendado): 100 puertos comunes + enumeración ligera y rutas web comunes."
