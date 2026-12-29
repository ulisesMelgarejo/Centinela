"""Inspección TLS: versión, cifra y si el certificado es de confianza para el sistema."""
from __future__ import annotations

import socket
import ssl

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta


class TlsProbe:
    meta = ProbeMeta(
        id="tls_probe",
        name="TLS / certificado",
        phase=Phase.SERVICES,
        description=(
            "Negocia TLS con validación desactivada (necesario en labs con "
            "certificados autofirmados) y comprueba aparte si el sistema "
            "confiaría en el certificado."
        ),
        intrusiveness=Intrusiveness.LIGHT,
    )

    def run(self, ctx: ScanContext) -> None:
        for ep in ctx.inventory.services():
            if not ep.tls:
                continue
            if ctx.is_done(self.meta.id, f"{ep.host}:{ep.port}"):
                continue
            info = self._inspect(ep.host, ep.port, ctx.cfg.timeout_conn)
            if info is None:
                ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{ep.host}:{ep.port}")
                continue
            pem = info.pop("pem", "")
            ref = ctx.ws.evidence.save(
                f"tls {ep.host}:{ep.port}",
                command=f"handshake TLS con {ep.host}:{ep.port} (validación de sistema aparte)",
                payload=(pem + "\n\n# detalles\n" if pem else "")
                + "\n".join(f"{k}: {v}" for k, v in info.items()),
            )
            ctx.add_observation(
                Observation(
                    probe=self.meta.id,
                    host=ep.host,
                    kind="tls_info",
                    data={
                        "port": ep.port,
                        "tls_version": info.get("tls_version"),
                        "cipher": info.get("cipher"),
                        "trusted": info.get("trusted"),
                        "error": info.get("error"),
                    },
                    evidence=[ref.id],
                )
            )
            ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{ep.host}:{ep.port}")

    def _inspect(self, host: str, port: int, timeout: float) -> dict | None:
        ctx_u = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_u.check_hostname = False
        ctx_u.verify_mode = ssl.CERT_NONE
        version, cipher, pem = None, None, ""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx_u.wrap_socket(sock, server_hostname=host) as ssock:
                    version = ssock.version()
                    cipher = ssock.cipher()[0] if ssock.cipher() else None
                    der = ssock.getpeercert(binary_form=True)
                    pem = ssl.DER_cert_to_PEM_cert(der) if der else ""
        except (OSError, ssl.SSLError):
            return None
        trusted, error = True, ""
        try:
            ctx_v = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock2:
                with ctx_v.wrap_socket(sock2, server_hostname=host):
                    pass
        except ssl.SSLError as exc:
            trusted, error = False, f"SSL: {exc}"
        except OSError as exc:
            trusted, error = False, f"OS: {exc}"
        return {"tls_version": version, "cipher": cipher, "trusted": trusted, "error": error, "pem": pem}
