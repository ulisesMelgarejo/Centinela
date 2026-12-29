"""Asistente interactivo: ROE → objetivos → perfil → confirmación → escaneo."""
from __future__ import annotations

import datetime as _dt
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import IntPrompt, Prompt
from rich.table import Table

from centinela import __version__
from centinela.cli import runner
from centinela.cli.doctor import run_doctor
from centinela.core.errors import CentinelaError, TargetError
from centinela.core.profiles import PROFILES
from centinela.core.targets import expand_targets
from centinela.safety.roe import ROE_FILENAME, ROE, create_roe
from centinela.safety.scope import check_target

console = Console()


def run_wizard() -> None:
    console.print(Panel.fit(
        f"[bold cyan]Centinela[/bold cyan] v{__version__} — escáner de reconocimiento para hacking ético\n"
        "[dim]Regla de oro: sin un ROE vigente y firmado, esta herramienta no escanea nada.[/dim]",
        border_style="cyan",
    ))
    run_doctor(console)
    roe = _wizard_find_or_create_roe()
    targets = _wizard_targets(roe)
    profile = _wizard_profile()
    runner.confirm_plan(targets, roe, profile, roe.max_rate_pps)
    from centinela.core.context import ScanConfig
    from centinela.pipeline import run_scan
    from centinela.report.builders import build_reports
    from centinela.storage.workspace import Workspace, DEFAULT_ROOT

    ws = Workspace.create(targets[0].ip or targets[0].host, DEFAULT_ROOT)
    ws.write_meta(
        targets=sorted({t.raw for t in targets}),
        profile_description=PROFILES[profile].description_es,
        operator=roe.operator,
    )

    def progress(event: str, data: dict) -> None:
        if event == "probe_start":
            console.print(f"  > [bold]{data['probe']}[/bold]")
        elif event == "probe_error":
            console.print(f"    [red]error en {data['probe']}:[/red] {data['error']}")
        elif event == "phase_done":
            console.print(f"  [green]OK: fase {data['phase']} completada[/green]")

    console.print(f"\n[bold]Workspace:[/bold] {ws.path}\n")
    try:
        cfg = ScanConfig(targets=targets, profile=profile, rate=roe.max_rate_pps, max_hosts=256)
        result = run_scan(cfg, ws, roe, progress=progress)
    except KeyboardInterrupt:
        console.print(f"\n[yellow]Interrumpido. Reanuda con:[/yellow] centinela resume -w {ws.path.name}")
        raise SystemExit(130)
    runner._print_summary(result)
    paths = build_reports(ws, roe, ("md", "html"))
    console.print("[bold]Informes:[/bold]")
    for p in paths:
        console.print(f"  • {p}")


def _wizard_find_or_create_roe() -> ROE:
    for candidate in (Path.cwd() / ROE_FILENAME, Path.home() / ".centinela" / ROE_FILENAME):
        if candidate.is_file():
            try:
                roe = runner.load_and_check_roe(candidate)
                console.print(f"[green]ROE vigente encontrado:[/green] {candidate}")
                return roe
            except SystemExit:
                raise
            except CentinelaError as exc:
                console.print(f"[red]El ROE en {candidate} no es válido:[/red] {exc}")
    console.print("[yellow]No encontré un ROE válido. Vamos a crearlo (paso obligatorio).[/yellow]")
    path = Path.cwd() / ROE_FILENAME
    return wizard_roe(path)


def wizard_roe(path: Path) -> ROE:
    """Creación guiada de un ROE (usada por el wizard y por `centinela setup`)."""
    console.print(Panel.fit("Reglas de Enfrentamiento (ROE) — paso obligatorio", border_style="yellow"))
    project = Prompt.ask("Nombre del proyecto/encargo", default="Lab interno")
    operator = Prompt.ask("Tu nombre (operador)", default="operador")
    authorized_by = Prompt.ask("¿Quién autoriza? (titular del sistema)", default="Propietario del lab")
    today = _dt.date.today()
    valid_from = Prompt.ask("Vigencia desde (YYYY-MM-DD)", default=today.isoformat())
    default_until = (today + _dt.timedelta(days=30)).isoformat()
    valid_until = Prompt.ask("Vigencia hasta (YYYY-MM-DD)", default=default_until)
    console.print("[dim]Ejemplos: 192.168.56.0/24 — usa SOLO redes que te pertenecen o te fueron asignadas.[/dim]")
    cidrs_raw = Prompt.ask("Rangos autorizados (CIDR separados por coma)", default="192.168.56.0/24,127.0.0.0/8")
    ports = Prompt.ask("Puertos autorizados (ej. 21-25,80,443; vacío = todos)", default="")
    rate = IntPrompt.ask("Ritmo máximo (conexiones/segundo)", default=50)
    notes = Prompt.ask("Notas (opcional)", default="")
    try:
        roe = create_roe(
            path,
            project=project, operator=operator, authorized_by=authorized_by,
            valid_from=valid_from, valid_until=valid_until,
            allowed_cidrs=[c.strip() for c in cidrs_raw.split(",") if c.strip()],
            allowed_ports=ports, max_rate_pps=float(rate), notes=notes,
        )
    except CentinelaError as exc:
        console.print(f"[bold red]ROE inválido:[/bold red] {exc}")
        raise SystemExit(2)
    console.print(f"[green]OK: ROE creado y validado[/green]: {path} (sha256 {roe.sha256[:12]}...)")
    return roe


def _wizard_targets(roe: ROE):
    targets = []
    console.print(Panel.fit(
        "Objetivos — formatos aceptados:\n"
        "  URL   https://app.lab:8443\n"
        "  IP    192.168.56.101\n"
        "  CIDR  192.168.56.0/24\n"
        "  Rango 192.168.56.10-50\n"
        "  Host  metasploitable.lab",
        border_style="cyan",
    ))
    while True:
        raw = Prompt.ask("Target (Enter vacío para terminar)")
        if not raw.strip():
            if targets:
                break
            console.print("[red]Necesito al menos un objetivo.[/red]")
            continue
        try:
            new = expand_targets([raw], max_hosts=256)
        except TargetError as exc:
            console.print(f"[red]Objetivo inválido:[/red] {exc}")
            continue
        rejected = [(t, d) for t in new if not (d := check_target(t, roe)).ok]
        if rejected:
            for t, d in rejected:
                console.print(f"[red]Fuera del alcance del ROE:[/red] {t.raw} → {t.ip}: {d.reason}")
            continue
        targets.extend(new)
        console.print(f"[green]OK: {len(new)} objetivo(s) en alcance. Total: {len(targets)}[/green]")
    return targets


def _wizard_profile() -> str:
    table = Table(title="Perfil de escaneo")
    table.add_column("Perfil", style="bold cyan")
    table.add_column("Qué hace")
    for name, prof in PROFILES.items():
        table.add_row(name, prof.description_es)
    console.print(table)
    return Prompt.ask("Elige el perfil", choices=list(PROFILES.keys()), default="lab", show_choices=True)
