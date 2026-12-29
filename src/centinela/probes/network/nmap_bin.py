"""Sonda opcional que usa el binario nmap si está disponible (SYN y -sV)."""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta
from centinela.core.portlists import PING_PORTS
from centinela.logging import get_logger

log = get_logger("probes.nmap")


class NmapBin:
    meta = ProbeMeta(
        id="nmap_bin",
        name="nmap (binario local)",
        phase=Phase.PORTS,
        description=(
            "Usa nmap instalado en el sistema (-sT -sV --version-light) para puertos "
            "y versiones. Si no existe, el escaneo connect nativo hace el trabajo."
        ),
        intrusiveness=Intrusiveness.LIGHT,
        optional_deps=("nmap",),
    )

    @staticmethod
    def available() -> str | None:
        return shutil.which("nmap")

    def run(self, ctx: ScanContext) -> None:
        binary = self.available()
        if not binary:
            ctx.skip("nmap_bin", "nmap no está instalado en el sistema")
            return
        rate = max(10, int(ctx.roe.max_rate_pps))
        for host in ctx.inventory.scan_hosts():
            if ctx.is_done(self.meta.id, host.host):
                continue
            if host.state == "alive":
                ports = sorted(set(ctx.cfg.ports))
            else:
                ports = sorted(p for p in PING_PORTS if p in set(ctx.cfg.ports))
            spec = "1-65535" if len(ports) >= 60000 else ",".join(str(p) for p in ports)
            cmd = [
                binary, "-Pn", "-sT", "-sV", "--version-light", "--open",
                "--max-rate", str(rate), "-oX", "-", "-p", spec, host.host,
            ]
            try:
                proc = subprocess.run(  # noqa: S603
                    cmd, capture_output=True, text=True, timeout=max(600, len(ports) // 2)
                )
            except (OSError, subprocess.SubprocessError) as exc:
                ctx.skip("nmap_bin", f"fallo ejecutando nmap en {host.host}: {exc}")
                continue
            ref = ctx.ws.evidence.save(
                f"nmap xml {host.host}",
                command=" ".join(cmd),
                payload=proc.stdout or "",
            )
            self._parse_and_record(ctx, host.host, proc.stdout or "", ref.id)
            ctx.ws.journal.record("probe_done", probe=self.meta.id, host=host.host)

    def _parse_and_record(self, ctx: ScanContext, host: str, xml_text: str, evidence_id: str) -> None:
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            log.warning("XML de nmap no parseable para %s: %s", host, exc)
            return
        for h in root.iter("host"):
            for ports in h.iter("ports"):
                for port in ports.iter("port"):
                    state_el = port.find("state")
                    if state_el is None or state_el.get("state") != "open":
                        continue
                    port_num = int(port.get("portid", "0"))
                    svc = port.find("service")
                    name = (svc.get("name") if svc is not None else "") or ""
                    product = (svc.get("product") if svc is not None else "") or ""
                    version = (svc.get("version") if svc is not None else "") or ""
                    version_str = f"{product} {version}".strip() or None
                    ctx.add_observation(
                        Observation(
                            probe=self.meta.id,
                            host=host,
                            kind="port_open",
                            data={
                                "port": port_num,
                                "service": name or "unknown",
                                "tls": name in ("https", "ftps", "imaps", "pop3s", "ldaps", "smtps"),
                                "version": version_str,
                                "source": self.meta.id,
                            },
                            evidence=[evidence_id],
                        )
                    )
                    ctx.inventory.add_open(
                        host, port_num, name or "unknown",
                        bool(name and "https" in name or name in ("ftps", "imaps", "pop3s", "ldaps")),
                        self.meta.id,
                    )
                    if version_str:
                        ctx.inventory.update(host, port_num, version=version_str)
