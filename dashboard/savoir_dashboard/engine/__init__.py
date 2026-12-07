"""Audit, re-check and fix engines. They reuse the upstream scripts in scripts/."""

from __future__ import annotations

import sys

from ..config import settings


def ensure_scripts_on_path() -> None:
    scripts = str(settings().scripts_dir)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
