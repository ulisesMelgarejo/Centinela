"""Diagnóstico de capacidades del entorno para degradación elegante."""
from __future__ import annotations

import shutil
import sys

from rich.table import Table

from centinela import __version__
from centinela.safety.privs import is_admin, platform_name


def run_doctor(console) -> int:
    rows: list[tuple[str, str, str]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        rows.append((name, "OK" if ok else "--", detail))

    add("Python", True, f"{sys.version.split()[0]} ({platform_name()})")
    add("Privilegios elevados", is_admin(), "root/Administrador" if is_admin() else "usuario normal (ICMP/SYN pueden degradar)")
    nmap = shutil.which("nmap")
    add("nmap", bool(nmap), nmap or "no instalado; se usará el escaneo TCP connect nativo")
    ping = shutil.which("ping")
    add("ping (sistema)", bool(ping), ping or "ICMP no disponible; solo TCP ping")
    for mod, purpose in (("httpx", "sondas HTTP"), ("jinja2", "informes"), ("yaml", "ROE y reglas"), ("rich", "interfaz")):
        try:
            __import__(mod)
            add(f"módulo {mod}", True, purpose)
        except ImportError:
            add(f"módulo {mod}", False, f"FALTA: {purpose} degradado")
    for extra, purpose in (("scapy", "ARP/SYN sin nmap"), ("impacket", "enumeración SMB"), ("weasyprint", "informes PDF")):
        try:
            __import__(extra)
            add(f"extra {extra}", True, purpose)
        except Exception as exc:  # ImportError o libs nativas ausentes (p. ej. GTK)
            pip_extra = "smb" if extra == "impacket" else extra
            detail = f"opcional ({purpose}); instala centinela[{pip_extra}]"
            if not isinstance(exc, ImportError):
                detail += f" — presente pero roto: {type(exc).__name__}"
            add(f"extra {extra}", False, detail)
    try:
        import socket

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.close()
        add("sockets TCP", True, "se pueden abrir conexiones")
    except OSError as exc:
        add("sockets TCP", False, f"error: {exc}")

    table = Table(title=f"Centinela v{__version__} — doctor")
    table.add_column("Capacidad", style="bold")
    table.add_column("Estado", justify="center")
    table.add_column("Detalle")
    for name, mark, detail in rows:
        table.add_row(name, mark, detail)
    console.print(table)
    console.print(
        "[dim]Sin privilegios ni nmap, Centinela sigue funcionando con TCP connect; "
        "el informe registra qué se degradó y por qué.[/dim]"
    )
    return 0
