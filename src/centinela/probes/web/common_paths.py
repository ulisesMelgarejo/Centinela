"""Sonda de rutas comunes: wordlist ligera de solo lectura con límite de ritmo."""
from __future__ import annotations

import httpx

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta
from centinela.probes.web.http_headers import UA, base_url

PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.git/HEAD",
    "/.env",
    "/admin",
    "/login",
    "/wp-admin/",
    "/phpmyadmin/",
    "/manager/html",
    "/server-status",
    "/server-info",
    "/actuator/health",
    "/swagger.json",
    "/api-docs",
    "/console",
    "/cgi-bin/",
    "/backup.zip",
    "/backup.tar.gz",
    "/.htaccess",
    "/web.config",
]


class CommonPaths:
    meta = ProbeMeta(
        id="common_paths",
        name="Rutas comunes",
        phase=Phase.ENUM,
        description=(
            "Comprueba ~20 rutas habituales (solo GET). Guarda evidencia de cada "
            "respuesta 200/401/403 y un resumen del resto. Nunca escribe nada."
        ),
        intrusiveness=Intrusiveness.LIGHT,
    )

    def run(self, ctx: ScanContext) -> None:
        url_targets = [t for t in ctx.cfg.targets if t.kind == "url"]
        for host, port, scheme in ctx.inventory.http_candidates(url_targets):
            if ctx.is_done(self.meta.id, f"{host}:{port}:{scheme}"):
                continue
            self._probe_one(ctx, host, port, scheme)

    def _probe_one(self, ctx: ScanContext, host: str, port: int, scheme: str) -> None:
        root = base_url(host, port, scheme)
        results: list[dict] = []
        with httpx.Client(
            verify=False, timeout=6.0, follow_redirects=False, headers={"User-Agent": UA}
        ) as client:
            for path in PATHS:
                ctx.limiter.wait()
                try:
                    resp = client.get(f"{root}{path}")
                except Exception:
                    results.append({"path": path, "status": "error"})
                    continue
                entry = {
                    "path": path,
                    "status": resp.status_code,
                    "length": len(resp.content),
                    "type": resp.headers.get("content-type", ""),
                }
                if resp.status_code in (200, 401, 403):
                    entry["body_head"] = resp.text[:400]
                    ref = ctx.ws.evidence.save(
                        f"ruta {path} {host}:{port}",
                        command=f"GET {root}{path}",
                        payload=(
                            f"GET {root}{path}\nestado: {resp.status_code}\n"
                            f"content-type: {entry['type']}\nlongitud: {entry['length']}\n\n"
                            + resp.text[:1500]
                        ),
                    )
                    ctx.add_observation(
                        Observation(
                            probe=self.meta.id,
                            host=host,
                            kind="http_path_hit",
                            data={
                                "port": port,
                                "scheme": scheme,
                                "base_url": root,
                                "path": path,
                                "status": resp.status_code,
                                "length": entry["length"],
                                "body_head": entry["body_head"],
                            },
                            evidence=[ref.id],
                        )
                    )
                results.append(entry)
        summary = "\n".join(
            f"{r['path']}\t{r.get('status')}\t{r.get('length', '-')}" for r in results
        )
        ref = ctx.ws.evidence.save(
            f"rutas comunes {host}:{port}",
            command=f"barrido de rutas comunes sobre {root} (solo GET)",
            payload=summary,
        )
        ctx.add_observation(
            Observation(
                probe=self.meta.id,
                host=host,
                kind="http_path_summary",
                data={"port": port, "scheme": scheme, "base_url": root, "results": results},
                evidence=[ref.id],
            )
        )
        ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{host}:{port}:{scheme}")
