"""Limitador de ritmo simple: espaciado mínimo entre operaciones secuenciales."""
from __future__ import annotations

import time


class RateLimiter:
    """Garantiza al menos `1/max_per_sec` segundos entre llamadas a wait()."""

    def __init__(self, max_per_sec: float = 50.0):
        self.interval = 1.0 / max(0.1, float(max_per_sec))
        self._last = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        delta = now - self._last
        if delta < self.interval:
            time.sleep(self.interval - delta)
        self._last = time.monotonic()
