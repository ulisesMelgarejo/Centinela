"""Registro de auditoría append-only: cada acción queda asentada."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from centinela.core.models import utcnow_iso


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **fields) -> None:
        line = json.dumps(
            {"ts": utcnow_iso(), "event": event, **fields},
            ensure_ascii=False,
            default=str,
        )
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
