"""Diario append-only del escaneo: checkpoints y observaciones para reanudar."""
from __future__ import annotations

import json
import threading
from pathlib import Path

from centinela.core.models import utcnow_iso


class Journal:
    """Cada evento es una línea JSONL; al reanudar se recarga en memoria."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self._entries: list[dict] = []
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                try:
                    self._entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    def record(self, event: str, **fields) -> None:
        entry = {"ts": utcnow_iso(), "event": event, **fields}
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        self._entries.append(entry)

    def filter(self, event: str) -> list[dict]:
        return [e for e in self._entries if e.get("event") == event]

    def completed(self) -> set[tuple[str, str]]:
        """Pares (probe, host) con probe_done registrado (para reanudar)."""
        return {(e["probe"], e["host"]) for e in self.filter("probe_done")}

    def observations(self) -> list[dict]:
        return [e.get("obs", {}) for e in self.filter("observation")]
