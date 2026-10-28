"""Version parsing and comparison utilities (no internal dependencies).

Kept as a standalone module so both the rules loader (validation time) and
the engine (evaluation time) can use it without import cycles.
"""

from __future__ import annotations

import re
from typing import Optional

_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(?:[-._]?(?:h|b|build|hotfix)[._-]?(\d+))?", re.IGNORECASE)

# Strict form accepted by the rule-pack schema (used when *writing* packs, so
# generated data can never fail validation): digits, dots, optional -hN / bN.
_STRICT_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:-h(\d+)|b(\d+))?$")


def try_parse_version(version: str) -> Optional[tuple[int, ...]]:
    """Parse a version string into a comparable tuple, or None if unparsable."""
    if version is None:
        return None
    m = _RE.match(str(version).strip())
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    if m.group(2):
        # hotfix/build suffix sorts after the plain release (10.2.9-h1 > 10.2.9)
        parts.append(int(m.group(2)))
    return tuple(parts)


def parse_strict_version(version: str) -> Optional[tuple[int, ...]]:
    """Parse a version only if it matches the schema's strict format.

    Used by the CVE generator: rejects e.g. Cisco ``9.12(4)14`` so generated
    packs stay schema-valid instead of failing validation later.
    """
    if version is None:
        return None
    m = _STRICT_RE.match(str(version).strip())
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    if m.group(2) or m.group(3):
        parts.append(int(m.group(2) or m.group(3)))
    return tuple(parts)


def pad(a: tuple[int, ...], b: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


# Backwards-compatible private alias used inside the engine.
_pad = pad


def cmp_versions(a: str, b: str) -> int:
    """Return -1/0/1 comparing two version strings. Raises ValueError if unparsable."""
    pa, pb = try_parse_version(a), try_parse_version(b)
    if pa is None or pb is None:
        raise ValueError(f"cannot compare versions: {a!r} vs {b!r}")
    pa, pb = pad(pa, pb)
    return (pa > pb) - (pa < pb)


def line_matches(version: str, line: str) -> bool:
    """True when ``version`` belongs to the given release line, e.g. '10.2'."""
    pv, pl = try_parse_version(version), try_parse_version(line)
    if pv is None or pl is None:
        return False
    return pv[: len(pl)] == pl
