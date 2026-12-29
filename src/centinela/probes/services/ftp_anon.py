"""Prueba de acceso anónimo a FTP con transcripción completa como evidencia."""
from __future__ import annotations

import ftplib
import socket

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta


class FtpAnon:
    meta = ProbeMeta(
        id="ftp_anon",
        name="FTP anonymous login",
        phase=Phase.ENUM,
        description=(
            "Intenta iniciar sesión como 'anonymous' en cada FTP descubierto y, "
            "si entra, lista el directorio raíz (máx. 20 entradas). No modifica nada."
        ),
        intrusiveness=Intrusiveness.LIGHT,
    )

    def run(self, ctx: ScanContext) -> None:
        for ep in ctx.inventory.services():
            if ep.service != "ftp" and ep.port not in (21, 2121):
                continue
            if ctx.is_done(self.meta.id, f"{ep.host}:{ep.port}"):
                continue
            data, transcript = self._probe(ep.host, ep.port, ctx.cfg.timeout_conn)
            ref = ctx.ws.evidence.save(
                f"ftp_anon {ep.host}:{ep.port}",
                command=(
                    f"conexión FTP a {ep.host}:{ep.port}; USER anonymous; "
                    "PASS <marca de evidencia>; LIST (solo lectura)"
                ),
                payload=transcript,
            )
            ctx.add_observation(
                Observation(
                    probe=self.meta.id,
                    host=ep.host,
                    kind="ftp_login",
                    data={
                        "port": ep.port,
                        "login": "anonymous",
                        "result": data.get("result"),
                        "welcome": data.get("welcome"),
                        "listing": data.get("listing", []),
                        "n_entries": len(data.get("listing", []) or []),
                        "error": data.get("error"),
                    },
                    evidence=[ref.id],
                )
            )
            ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{ep.host}:{ep.port}")

    def _probe(self, host: str, port: int, timeout: float) -> tuple[dict, str]:
        lines: list[str] = []
        try:
            ftp = ftplib.FTP()
            ftp.connect(host, port, timeout=timeout)
            welcome = ftp.getwelcome() or ""
            lines.append(f"banner: {welcome}")
            result, listing = "denied", []
            try:
                ftp.login("anonymous", "centinela-evidencia@example.com")
                result = "ok"
                lines.append("login anonymous: ACEPTADO (código 2xx)")
                try:
                    def collect(line: str) -> None:
                        if len(listing) < 25:
                            listing.append(line)

                    ftp.retrlines("LIST", collect)
                    shown = "\n".join(listing[:20]) if listing else "(directorio vacío)"
                    lines.append(f"LIST (primeras entradas):\n{shown}")
                except ftplib.all_errors as exc:
                    lines.append(f"LIST no disponible: {exc}")
                try:
                    ftp.quit()
                except Exception:
                    ftp.close()
            except ftplib.error_perm as exc:
                lines.append(f"login anonymous: RECHAZADO ({exc})")
                try:
                    ftp.close()
                except Exception:
                    pass
            return {"result": result, "welcome": welcome, "listing": listing}, "\n".join(lines)
        except (OSError, socket.timeout, ftplib.all_errors) as exc:
            return {"result": "error", "error": str(exc)}, f"error de conexión: {exc}"
