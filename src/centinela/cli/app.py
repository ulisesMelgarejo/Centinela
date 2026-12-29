"""CLI de Centinela: `centinela` a secas abre el asistente interactivo."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from centinela import __version__
from centinela.cli import runner
from centinela.storage.workspace import DEFAULT_ROOT, Workspace, list_workspaces

app = typer.Typer(
    name="centinela",
    help="Escáner de reconocimiento para hacking ético autorizado. Sin ROE no hay escaneo.",
    no_args_is_help=False,
    add_completion=False,
)
console = Console()


@app.callback(invoke_without_command=True)
def root(
    ctx: typer.Context,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Log detallado en consola."),
    version: bool = typer.Option(False, "--version", help="Muestra la versión y sale."),
):
    if version:
        console.print(f"Centinela v{__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        from centinela.cli.wizard import run_wizard

        run_wizard()
        raise typer.Exit()


@app.command()
def setup(
    roe: Path = typer.Option(None, "--roe", help="Ruta del roe.yaml a crear/actualizar."),
):
    """Crea o actualiza el ROE guiado (proyecto, alcance, puertos, vigencia)."""
    from centinela.cli.wizard import wizard_roe

    path = roe or runner.default_roe_path(None)
    wizard_roe(path)
    console.print(f"[green]ROE escrito en[/green] {path}")


@app.command()
def scan(
    targets: list[str] = typer.Option(None, "--target", "-t", help="URL, IP, CIDR, rango o hostname (repetible)."),
    profile: str = typer.Option("lab", "--profile", "-p", help="fast | lab | full."),
    roe: str = typer.Option(None, "--roe", help="Ruta del roe.yaml (por defecto ./roe.yaml o ~/.centinela/roe.yaml)."),
    workspace: str = typer.Option(None, "-w", "--workspace", help="Nombre del workspace."),
    max_hosts: int = typer.Option(256, "--max-hosts", help="Límite consciente de hosts tras expandir."),
    rate: float = typer.Option(None, "--rate", help="Conexiones/s; por defecto el del ROE."),
    ports: str = typer.Option(None, "--ports", help="Conjunto explícito de puertos, ej. '80,443,8080'."),
    yes: bool = typer.Option(False, "--yes", "-y", help="No pedir confirmación interactiva."),
    no_report: bool = typer.Option(False, "--no-report", help="No generar informes al terminar."),
    formats: str = typer.Option("md,html", "--formats", help="Formatos: md,html[,pdf]."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """Escaneo directo (no interactivo). Requiere --target y un ROE vigente."""
    if not targets:
        console.print("[red]Falta --target.[/red] Ejemplo: centinela scan -t 192.168.56.101 -p lab")
        raise typer.Exit(code=2)
    fmts = tuple(f.strip().lower() for f in formats.split(",") if f.strip())
    if no_report:
        fmts = ()
    runner.execute_scan(
        targets, profile, roe,
        workspace_name=workspace, max_hosts=max_hosts, rate=rate,
        ports_spec=ports, assume_yes=yes, report_formats=fmts, verbose=verbose,
    )


@app.command("scans")
def scans_cmd():
    """Lista los workspaces de escaneo conocidos."""
    rows = list_workspaces(DEFAULT_ROOT)
    if not rows:
        console.print("[yellow]Aún no hay workspaces.[/yellow] Ejecuta un escaneo primero.")
        raise typer.Exit()
    table = Table(title=f"Workspaces en {DEFAULT_ROOT}")
    for col in ("Workspace", "Creado (UTC)", "Perfil", "Estado", "Hallazgos"):
        table.add_column(col)
    for r in rows:
        counts = r.get("findings") or {}
        summary = ", ".join(f"{k}:{v}" for k, v in counts.items()) or "—"
        table.add_row(r["name"], str(r.get("created", "?")), r.get("profile", "?"), r.get("status", "?"), summary)
    console.print(table)


@app.command()
def resume(
    workspace: str = typer.Option(None, "-w", "--workspace", help="Nombre del workspace a reanudar."),
    rate: float = typer.Option(None, "--rate"),
    no_report: bool = typer.Option(False, "--no-report"),
    formats: str = typer.Option("md,html", "--formats"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """Reanuda un escaneo: salta sondas ya completadas y recicla observaciones."""
    if not workspace:
        console.print("[red]Falta -w <workspace>.[/red]")
        raise typer.Exit(code=2)
    fmts = () if no_report else tuple(f.strip().lower() for f in formats.split(",") if f.strip())
    runner.execute_scan(
        [], "lab", None,
        workspace_name=workspace, rate=rate,
        resume=True, assume_yes=True, report_formats=fmts, verbose=verbose,
    )


@app.command()
def report(
    workspace: str = typer.Option(None, "-w", "--workspace"),
    formats: str = typer.Option("md,html", "--formats", help="md,html[,pdf]"),
):
    """(Re)genera los informes de un workspace terminado."""
    from centinela.report.builders import build_reports

    if not workspace:
        console.print("[red]Falta -w <workspace>.[/red]")
        raise typer.Exit(code=2)
    ws = Workspace.open(workspace, DEFAULT_ROOT)
    roe = runner.load_and_check_roe(runner.default_roe_path(None))
    fmts = tuple(f.strip().lower() for f in formats.split(",") if f.strip())
    paths = build_reports(ws, roe, fmts)
    console.print("[bold]Informes generados:[/bold]")
    for p in paths:
        console.print(f"  • {p}")
    runner.print_findings_table(ws)


@app.command()
def doctor():
    """Diagnostica capacidades del entorno (privilegios, nmap, extras)."""
    from centinela.cli.doctor import run_doctor

    raise typer.Exit(code=run_doctor(console))


@app.command("validate-scope")
def validate_scope(
    targets: list[str] = typer.Option(None, "--target", "-t"),
    roe: str = typer.Option(None, "--roe"),
    max_hosts: int = typer.Option(256, "--max-hosts"),
):
    """Valida objetivos contra el ROE sin enviar un solo paquete."""
    from centinela.core.errors import CentinelaError
    from centinela.core.targets import expand_targets
    from centinela.safety.scope import check_target

    if not targets:
        console.print("[red]Falta --target.[/red]")
        raise typer.Exit(code=2)
    r = runner.load_and_check_roe(runner.default_roe_path(roe))
    try:
        expanded = expand_targets(targets, max_hosts=max_hosts)
    except CentinelaError as exc:
        console.print(f"[bold red]Objetivos:[/bold red] {exc}")
        raise typer.Exit(code=2)
    table = Table(title="Verificación de alcance (sin escaneo)")
    table.add_column("Objetivo")
    table.add_column("IP")
    table.add_column("Estado")
    for t in expanded:
        d = check_target(t, r)
        mark = "[green]OK: en alcance[/green]" if d.ok else f"[red]FUERA: {d.reason}[/red]"
        table.add_row(t.raw, t.ip or "—", mark)
    console.print(table)
    if not all(check_target(t, r).ok for t in expanded):
        raise typer.Exit(code=2)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
