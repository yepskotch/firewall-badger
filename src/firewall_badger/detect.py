"""Input format / vendor detection from raw file bytes."""

from __future__ import annotations

import re
from typing import Optional

# Known format identifiers (also keys into parsers.PARSERS)
FORMATS = ("ftd_cli", "fmc_bundle", "panos_xml", "panos_set")


def detect_format(data: bytes) -> Optional[str]:
    """Guess which parser should consume ``data``.

    Returns a format name or ``None`` when nothing matches. Detection is
    deliberately heuristic; callers can always override with an explicit
    ``--format``.
    """
    if not data:
        return None

    # Archive containers -> FMC configuration export bundles.
    if data[:2] == b"PK":  # zip
        return "fmc_bundle"
    if data[:2] == b"\x1f\x8b":  # gzip (likely .tar.gz / .tgz)
        return "fmc_bundle"
    if len(data) >= 262 and data[257:262] == b"ustar":  # plain tar
        return "fmc_bundle"

    head = data[:8192].decode("utf-8", "replace").lstrip()
    if head.startswith("<"):
        m = re.match(r"<\?xml[^>]*\?>\s*<([\w:-]+)", head) or re.match(r"<([\w:-]+)", head)
        if m and m.group(1) == "config":
            return "panos_xml"
        if m:
            # Some other XML; the PAN-OS export is the XML format we support.
            return "panos_xml"

    text = data.decode("utf-8", "replace")

    if "CSM_FW_ACL_" in text:
        return "ftd_cli"
    if re.search(r"(?i)firepower\s+threat\s+defense", text):
        return "ftd_cli"

    set_lines = [line for line in text.splitlines() if line.strip().startswith("set ")]
    if set_lines:
        joined = " ".join(set_lines[:80])
        if "deviceconfig" in joined or "vsys" in joined:
            return "panos_set"

    if re.search(r"(?m)^access-list\s+\S+", text):
        return "ftd_cli"
    if re.search(r"(?m)^(object-group\s+(network|service)|object\s+network|nameif\s+)\b", text):
        return "ftd_cli"

    return None
