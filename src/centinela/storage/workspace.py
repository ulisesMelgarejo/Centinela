"""Workspaces: un directorio por escaneo con todo lo necesario para auditar y reanudar."""
from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path

from centinela.core.errors import WorkspaceError
from centinela.core.models import new_scan_id, utcnow_iso
from centinela.evidence.store import EvidenceStore
from centinela.safety.audit import AuditLog
from centinela.storage.journal import Journal

DEFAULT_ROOT = Path.home() / ".centinela" / "workspaces"


def _slug(text: str, maxlen: int = 32) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(text)).strip("-").lower()
    return (s or "scan")[:maxlen]


class Workspace:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.meta_path = self.path / "meta.json"
        self.journal = Journal(self.path / "journal.jsonl")
        self.audit = AuditLog(self.path / "audit.jsonl")
        self.evidence = EvidenceStore(self.path)

    # --- rutas ---------------------------------------------------------
    @property
    def logs_dir(self) -> Path:
        return self.path / "logs"

    @property
    def findings_path(self) -> Path:
        return self.path / "findings.json"

    @property
    def inventory_path(self) -> Path:
        return self.path / "inventory.json"

    def report_path(self, fmt: str) -> Path:
        return self.path / f"report.{fmt}"

    # --- metadatos ------------------------------------------------------
    @property
    def meta(self) -> dict:
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def write_meta(self, **fields) -> None:
        data: dict = {}
        if self.meta_path.exists():
            try:
                data = json.loads(self.meta_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data = {}
        data.update(fields)
        tmp = self.meta_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        tmp.replace(self.meta_path)

    # --- factorías -------------------------------------------------------
    @classmethod
    def create(cls, name: str | None, root: Path = DEFAULT_ROOT) -> "Workspace":
        root.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        base = f"{stamp}-{_slug(name or 'scan')}"
        path = root / base
        i = 1
        while path.exists():
            i += 1
            path = root / f"{base}-{i}"
        (path / "evidence").mkdir(parents=True)
        (path / "logs").mkdir(parents=True)
        ws = cls(path)
        ws.write_meta(scan_id=new_scan_id(), created=utcnow_iso(), status="running")
        return ws

    @classmethod
    def open(cls, name_or_path: str, root: Path = DEFAULT_ROOT) -> "Workspace":
        p = Path(name_or_path)
        if not p.exists():
            p = root / name_or_path
        if not (p / "meta.json").is_file():
            raise WorkspaceError(f"'{p}' no es un workspace de Centinela (falta meta.json).")
        return cls(p)


def list_workspaces(root: Path = DEFAULT_ROOT) -> list[dict]:
    """Lista los workspaces conocidos con sus metadatos básicos."""
    out: list[dict] = []
    if not root.exists():
        return out
    for d in sorted(root.iterdir()):
        mfile = d / "meta.json"
        if d.is_dir() and mfile.is_file():
            try:
                meta = json.loads(mfile.read_text(encoding="utf-8"))
                out.append({"name": d.name, **meta})
            except (json.JSONDecodeError, OSError):
                continue
    return out
