"""Detección de privilegios y plataforma (para degradación elegante)."""
from __future__ import annotations

import os
import sys


def platform_name() -> str:
    return sys.platform


def is_admin() -> bool:
    """True si el proceso corre con privilegios elevados (root / Administrador)."""
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False
