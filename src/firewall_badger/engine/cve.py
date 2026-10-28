"""Version/CVE comparison helpers.

Implementation lives in :mod:`firewall_badger._version` (kept dependency-free
so the rules loader can import it without an import cycle).
"""

from __future__ import annotations

from .._version import _pad, cmp_versions, line_matches, try_parse_version

__all__ = ["try_parse_version", "cmp_versions", "line_matches", "_pad"]
