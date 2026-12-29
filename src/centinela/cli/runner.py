"""Lógica compartida entre el CLI directo y el asistente interactivo."""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.prompt import Confirm
from rich.table import Table

from centinela import __version__
from centinela.core.errors import CentinelaError, TargetError
from centinela.core.models import SEVERITY_RANK
from centinela.core.profiles import PROFILES
from centinela.core.targets import expand_targets
from centinela.pipeline import run_scan
from centinela.report.builders import build_reports
from centinela.safety.roe import ROE_FILENAME, ROE, load_roe
from centinela.safety.scope import enforce_targets
from centinela.storage.workspace import DEFAULT_ROOT, Workspace
from centinela.logging import get_logger, setup_logging

console = Console()
log = get_logger("cli")


def default_roe_path(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    for candidate in (Path.cwd() / ROE_FILENAME, Path.home() / ".centinela" / ROE_FILENAME):
        if candidate.is_file():
            return candidate
    return Path.cwd() / ROE_FILENAME


def load_and_check_roe(path: Path) -> ROE:
    try:
        return load_roe(path)
    except CentinelaError as exc:
        console.print(f"[bold red]ROE:[/bold red] {exc}")
        console.print("Crea uno con [bold]centinela setup[/bold] o el asistente.")
        raise typer.Exit(code=2)


def expand_and_check_targets(raws: list[str], roe: ROE, max_hosts: int) -> list:
    try:
        targets = expand_targets(raws, max_hosts=max_hosts)
    except TargetError as exc:
        console.print(f"[bold red]Objetivos:[/bold red] {exc}")
        raise typer.Exit(code=2)
    try:
        enforce_targets(targets, roe)
    except CentinelaError as exc:
        console.print(f"[bold red]Alcance:[/bold red] {exc}")
        raise typer.Exit(code=2)
    return targets


def confirm_plan(targets, roe: ROE, profile: str, rate: float) -> None:
    table = Table(title="Plan de escaneo — requiere autorización vigente")
    table.add_column("Campo", style="bold cyan")
    table.add_column("Valor")
    table.add_row("ROE", f"{roe.path} (sha256 {roe.sha256[:12]}…)")
    table.add_row("Autorizó", roe.authorized_by)
    table.add_row("Vigencia", roe.summary()["validity"])
    table.add_row("Alcance", roe.summary()["allowed_cidrs"])
    table.add_row("Objetivos", ", ".join(sorted({t.ip or t.host for t in targets})))
    table.add_row("Perfil", f"{profile} — {PROFILES[profile].description_es}")
    table.add_row("Ritmo máximo", f"{rate} conexiones/s")
    table.add_row("Se hará", "descubrimiento, puertos, banners, enumeración ligera (solo lectura)")
    table.add_row("NO se hará", "explotación, fuerza bruta de credenciales, escritura o DoS")
    console.print(table)
    if not Confirm.ask(
        "[bold yellow]¿Confirmas que tienes autorización para escanear estos objetivos?[/bold yellow]",
        default=False,
    ):
        console.print("[red]Cancelado por el operador. No se envió ningún paquete.[/red]")
        raise typer.Exit(code=1)


def execute_scan(
    raw_targets: list[str],
    profile: str,
    roe_path: str | None,
    *,
    workspace_name: str | None = None,
    max_hosts: int = 256,
    rate: float | None = None,
    ports_spec: str | None = None,
    resume: bool = False,
    assume_yes: bool = False,
    report_formats: tuple[str, ...] = ("md", "html"),
    verbose: bool = False,
) -> Workspace:
    """Flujo completo: ROE → alcance → confirmación → pipeline → informes."""
    setup_logging(verbose=verbose)
    roe = load_and_check_roe(default_roe_path(roe_path))
    if resume:
        ws = Workspace.open(workspace_name or "", DEFAULT_ROOT)
        meta = ws.meta
        raw_targets = list(meta.get("targets", []))
        profile = meta.get("profile", profile)
    else:
        targets = expand_and_check_targets(raw_targets, roe, max_hosts)
        effective_rate = rate if rate is not None else roe.max_rate_pps
        if not assume_yes:
            confirm_plan(targets, roe, profile, effective_rate)
        name = workspace_name or (targets[0].ip or targets[0].host)
        ws = Workspace.create(name, DEFAULT_ROOT)
        raw_targets = sorted({t.raw for t in targets})
        ws.write_meta(
            targets=raw_targets,
            profile_description=PROFILES[profile].description_es,
            operator=roe.operator,
        )
    targets = expand_and_check_targets(raw_targets, roe, max_hosts)
    effective_rate = rate if rate is not None else roe.max_rate_pps
    cfg = _build_cfg(targets, profile, effective_rate, max_hosts, roe, report_formats, ports_spec)

    def progress(event: str, data: dict) -> None:
        if event == "plan":
            console.print(
                f"[bold cyan]Centinela[/bold cyan] v{__version__} · perfil [bold]{data['profile']}[/bold] · "
                f"{data['ports']} puertos · sondas: {', '.join(data['probes'])}"
            )
        elif event == "probe_start":
            console.print(f"  > [bold]{data['probe']}[/bold]")
        elif event == "probe_error":
            console.print(f"    [red]error en {data['probe']}:[/red] {data['error']}")
        elif event == "phase_done":
            console.print(f"  [green]OK: fase {data['phase']} completada[/green]")

    try:
        result = run_scan(cfg, ws, roe, resume=resume, progress=progress)
    except KeyboardInterrupt:
        console.print("\n[yellow]Escaneo interrumpido; el workspace queda reanudable:[/yellow]")
        console.print(f"  centinela resume -w {ws.path.name}")
        raise typer.Exit(code=130)

    _print_summary(result)
    if report_formats:
        paths = build_reports(ws, roe, report_formats)
        console.print("[bold]Informes generados:[/bold]")
        for p in paths:
            console.print(f"  • {p}")
    return ws


def _build_cfg(targets, profile: str, rate: float, max_hosts: int, roe: ROE, report_formats, ports_spec: str | None = None):
    from centinela.core.context import ScanConfig
    from centinela.safety.roe import parse_port_spec

    return ScanConfig(
        targets=targets,
        profile=profile,
        ports=sorted(parse_port_spec(ports_spec)) if ports_spec else [],
        rate=rate,
        max_hosts=max_hosts,
        report_formats=report_formats,
        roe_path=str(roe.path),
    )


def _print_summary(result) -> None:
    ws = result.workspace
    console.print(f"\n[bold green]Escaneo completado:[/bold green] {ws.path}")
    table = Table(title="Hallazgos por severidad")
    table.add_column("Severidad", style="bold")
    table.add_column("Cantidad", justify="right")
    total = 0
    for sev in ("critical", "high", "medium", "low", "info"):
        n = result.counts.get(sev, 0)
        total += n
        if n:
            table.add_row(sev.upper(), str(n))
    table.add_row("[bold]Total[/bold]", f"[bold]{total}[/bold]")
    console.print(table)
    if result.skipped:
        console.print("[yellow]Actividades no completadas:[/yellow]")
        for s in result.skipped:
            console.print(f"  • {s.get('activity')}: {s.get('reason')}")


def print_findings_table(ws: Workspace) -> None:
    """Resumen tabular de hallazgos (usado por `report`)."""
    if not ws.findings_path.exists():
        console.print("[yellow]Este workspace aún no tiene findings.json.[/yellow]")
        return
    import json

    data = json.loads(ws.findings_path.read_text(encoding="utf-8"))
    table = Table(title=f"Hallazgos — {ws.path.name}")
    table.add_column("Severidad", style="bold")
    table.add_column("Estado")
    table.add_column("Título")
    for f in sorted(data, key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["rule_id"])):
        table.add_row(f["severity"].upper(), f["status"], f["title"])
    console.print(table)
