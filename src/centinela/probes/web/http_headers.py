"""Sonda HTTP: estado, cabeceras de seguridad, cookies y título de la página."""
from __future__ import annotations

import re

import httpx

from centinela.core.context import ScanContext
from centinela.core.models import Intrusiveness, Observation, Phase, ProbeMeta

REQUIRED_SECURITY = [
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]
HSTS = "strict-transport-security"
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
UA = "Mozilla/5.0 (compatible; Centinela/0.1; escaneo autorizado)"


def base_url(host: str, port: int, scheme: str) -> str:
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{host}" + ("" if default else f":{port}")


class HttpHeaders:
    meta = ProbeMeta(
        id="http_headers",
        name="Cabeceras HTTP",
        phase=Phase.ENUM,
        description=(
            "Solicita la raíz de cada sitio HTTP(S) y registra estado, cabeceras, "
            "cookies y título. La validación TLS está desactivada a propósito en labs."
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
        url = f"{root}/"
        try:
            with httpx.Client(
                verify=False,
                timeout=8.0,
                follow_redirects=True,
                headers={"User-Agent": UA},
            ) as client:
                resp = client.get(url)
        except Exception as exc:  # httpx lanza jerarquía propia + OSError
            ctx.add_observation(
                Observation(
                    probe=self.meta.id,
                    host=host,
                    kind="http_unreachable",
                    data={"port": port, "scheme": scheme, "url": url, "error": str(exc)},
                )
            )
            ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{host}:{port}:{scheme}")
            return
        headers = {k.lower(): v for k, v in resp.headers.items()}
        set_cookies = resp.headers.get_list("set-cookie")
        cookies = []
        for raw in set_cookies:
            name = raw.split("=", 1)[0].strip()
            low = raw.lower()
            cookies.append({"name": name, "secure": "secure" in low, "httponly": "httponly" in low})
        body = resp.text[:4000]
        tm = TITLE_RE.search(body)
        title = tm.group(1).strip()[:200] if tm else None
        missing = [h for h in REQUIRED_SECURITY if h not in headers]
        if scheme == "https" and HSTS not in headers:
            missing.append(HSTS)
        redirects = [f"{r.status_code} → {r.headers.get('location', '')}".strip() for r in resp.history]
        data = {
            "port": port,
            "scheme": scheme,
            "url": url,
            "final_url": str(resp.url),
            "status": resp.status_code,
            "server": headers.get("server"),
            "title": title,
            "missing_headers": missing,
            "redirects": redirects,
            "cookies": cookies,
        }
        evidence_text = (
            f"GET {url}\n"
            f"User-Agent: {UA}\n"
            f"estado final: {resp.status_code}\n"
            + (f"redirecciones: {redirects}\n" if redirects else "")
            + "\n-- cabeceras de respuesta --\n"
            + "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
            + "\n\n-- cuerpo (extracto) --\n"
            + body[:1500]
        )
        ref = ctx.ws.evidence.save(f"http {host}:{port}", command=f"GET {url} (redirecciones seguidas)", payload=evidence_text)
        ctx.add_observation(
            Observation(probe=self.meta.id, host=host, kind="http_response", data=data, evidence=[ref.id])
        )
        ctx.inventory.add_open(host, port, "https" if scheme == "https" else "http", scheme == "https", self.meta.id)
        ctx.ws.journal.record("probe_done", probe=self.meta.id, host=f"{host}:{port}:{scheme}")
