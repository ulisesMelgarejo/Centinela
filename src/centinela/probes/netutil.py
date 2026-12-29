"""Utilidades de red (asyncio) compartidas por las sondas."""
from __future__ import annotations

import asyncio
import re

_CTRL = re.compile(r"[^\x20-\x7e\r\n\t]")
_VER_RE = re.compile(r"(\d+(?:\.\d+)+)")


def clean_text(raw: bytes, limit: int = 2048) -> str:
    """Decodifica y sanea bytes de red para su almacenamiento como evidencia."""
    text = raw.decode("latin-1", errors="replace")
    text = _CTRL.sub("", text)
    return text[:limit].strip()


async def try_connect(host: str, port: int, timeout: float):
    """Conexión TCP tolerante. Devuelve (estado, reader, writer): open|closed|filtered."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        return "open", reader, writer
    except asyncio.TimeoutError:
        return "filtered", None, None
    except (ConnectionRefusedError, ConnectionResetError):
        # Windows (proactor) puede reportar el rechazo como reset.
        return "closed", None, None
    except OSError:
        return "filtered", None, None


async def read_available(reader: asyncio.StreamReader, wait: float = 1.5, max_bytes: int = 2048) -> bytes:
    """Lee lo disponible hasta el fin de saludo, un silencio de `wait` seg o el límite."""
    buf = b""
    try:
        while len(buf) < max_bytes:
            chunk = await asyncio.wait_for(reader.read(1024), timeout=wait)
            if not chunk:
                break
            buf += chunk
            if b"\r\n\r\n" in buf or b"\n\n" in buf:
                break
    except (asyncio.TimeoutError, TimeoutError, OSError, asyncio.IncompleteReadError):
        pass
    return buf[:max_bytes]


async def grab_banner(
    host: str,
    port: int,
    timeout: float = 4.0,
    payload: bytes | None = None,
    wait: float = 1.5,
) -> str | None:
    """Conecta, (opcionalmente) envía un payload y captura el saludo del servicio."""
    state, reader, writer = await try_connect(host, port, timeout)
    if state != "open" or writer is None:
        return None
    try:
        if payload:
            writer.write(payload)
            await writer.drain()
        data = await read_available(reader, wait=wait)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    text = clean_text(data)
    return text or None


def parse_semver(text: str) -> tuple[int, ...] | None:
    """Extrae el primer número de versión tipo x.y(.z...) de un texto."""
    m = _VER_RE.search(text or "")
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def semver_lt(a: str, b: str) -> bool:
    """Compara la primera versión detectada en `a` con la referencia `b`."""
    va, vb = parse_semver(a or ""), parse_semver(b or "")
    if va is None or vb is None:
        return False
    width = max(len(va), len(vb))
    va += (0,) * (width - len(va))
    vb += (0,) * (width - len(vb))
    return va < vb
