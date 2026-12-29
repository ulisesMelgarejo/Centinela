"""Almacén de evidencia: primero el dato crudo con hash, después la interpretación."""
from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path

from centinela.core.models import utcnow_iso


def slugify(text: str, maxlen: int = 40) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(text)).strip("-").lower()
    return (slug or "evidencia")[:maxlen]


@dataclass
class EvidenceRef:
    id: str
    file: str
    sha256: str
    size: int
    label: str
    command: str
    kind: str
    ts: str

    def to_dict(self) -> dict:
        return {
            "id": self.id, "file": self.file, "sha256": self.sha256,
            "size": self.size, "label": self.label, "command": self.command,
            "kind": self.kind, "ts": self.ts,
        }


class EvidenceStore:
    """Evidencias atómicas numeradas con manifiesto JSONL (id, sha256, comando)."""

    def __init__(self, ws_dir: Path):
        self.dir = Path(ws_dir) / "evidence"
        self.manifest = Path(ws_dir) / "evidence_manifest.jsonl"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._counter = self._existing_count()

    def _existing_count(self) -> int:
        if not self.manifest.exists():
            return 0
        return sum(1 for line in self.manifest.read_text(encoding="utf-8").splitlines() if line.strip())

    def save(
        self,
        label: str,
        command: str,
        payload,
        kind: str = "text",
        meta: dict | None = None,
    ) -> EvidenceRef:
        """Guarda evidencia de forma atómica y devuelve su referencia firmada con SHA-256."""
        if kind == "json" and not isinstance(payload, str):
            text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
        else:
            text = payload if isinstance(payload, str) else str(payload)
        with self._lock:
            self._counter += 1
            eid = f"ev-{self._counter:06d}"
            fname = f"{eid}-{slugify(label)}.{'json' if kind == 'json' else 'txt'}"
        target = self.dir / fname
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8", newline="\n")
        tmp.replace(target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        ref = EvidenceRef(
            id=eid,
            file=f"evidence/{fname}",
            sha256=digest,
            size=target.stat().st_size,
            label=label,
            command=command,
            kind=kind,
            ts=utcnow_iso(),
        )
        line = json.dumps({**ref.to_dict(), "meta": meta or {}}, ensure_ascii=False)
        with self._lock, self.manifest.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return ref

    def index(self) -> list[EvidenceRef]:
        """Lee el manifiesto completo (para el anexo de los informes)."""
        out: list[EvidenceRef] = []
        if not self.manifest.exists():
            return out
        for line in self.manifest.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                d = json.loads(line)
                d.pop("meta", None)
                out.append(EvidenceRef(**d))
            except (json.JSONDecodeError, TypeError):
                continue
        return out
