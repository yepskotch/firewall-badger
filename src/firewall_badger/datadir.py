"""Platform-appropriate user data directory for downloaded rule packs.

Downloaded CVE packs live outside the installed package so that
``firewall-badger cve install`` can refresh them without reinstalling the
tool. Set ``FIREWALL_BADGER_DATA_DIR`` to override the location (useful for
tests, containers and shared installations).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def app_data_dir() -> Path:
    override = os.environ.get("FIREWALL_BADGER_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "firewall-badger"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "firewall-badger"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "firewall-badger"


def packs_dir() -> Path:
    """Where downloaded (channel) packs are installed."""
    return app_data_dir() / "packs"
