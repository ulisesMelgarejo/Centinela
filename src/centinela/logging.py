"""Logging estructurado: consola legible (rich) + JSONL por escaneo con scan_id."""
from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

_STATE: dict = {"scan_id": None}

_EXCLUDED_RECORD_KEYS = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "taskName", "message", "asctime",
}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "scan_id": _STATE["scan_id"],
        }
        for key, value in record.__dict__.items():
            if key not in _EXCLUDED_RECORD_KEYS:
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logging(verbose: bool = False, logfile: Path | None = None) -> None:
    root = logging.getLogger("centinela")
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.handlers.clear()
    try:
        from rich.logging import RichHandler

        console: logging.Handler = RichHandler(rich_tracebacks=True, show_path=False, markup=False)
        console.setFormatter(logging.Formatter("%(message)s"))
    except Exception:
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    root.addHandler(console)
    if logfile is not None:
        logfile.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setFormatter(JsonFormatter())
        fh.setLevel(logging.DEBUG)
        root.addHandler(fh)


def set_scan_id(scan_id: str | None) -> None:
    _STATE["scan_id"] = scan_id


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"centinela.{name}")
