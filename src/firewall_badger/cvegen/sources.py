"""Upstream CVE sources and pure conversion helpers.

The network functions are thin wrappers around urllib; all conversion logic is
pure so it can be unit-tested against recorded payloads without network access.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .._version import try_parse_version

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Default product CPEs queried by the scheduled refresh.
DEFAULT_CPES = {
    "cisco_ftd": "cpe:2.3:a:cisco:firepower_threat_defense:*:*:*:*:*:*:*:*",
    "paloalto": "cpe:2.3:a:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*",
}

# Rule-id prefixes per vendor (kept stable so curated entries and generated
# entries with the same CVE replace each other rather than duplicating).
VENDOR_PREFIX = {"cisco_ftd": "FTD", "paloalto": "PA"}

USER_AGENT = "firewall-badger-cvegen"


class SourceError(Exception):
    """Raised when an upstream source cannot be fetched or parsed."""


# --------------------------------------------------------------------------- #
# network fetchers
# --------------------------------------------------------------------------- #

def fetch_json(url: str, headers: Optional[dict[str, str]] = None, timeout: int = 60) -> Any:
    request = urllib.request.Request(url, headers=headers or {"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        raise SourceError(f"fetch failed for {url}: {exc}") from exc


def fetch_kev(timeout: int = 60) -> dict[str, dict]:
    return parse_kev(fetch_json(KEV_URL, timeout=timeout))


def fetch_nvd(
    cpe: str,
    api_key: Optional[str] = None,
    timeout: int = 90,
    page_size: int = 2000,
) -> list[dict]:
    """Fetch all CVEs matching a CPE, following NVD API pagination."""
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    vulns: list[dict] = []
    start = 0
    while True:
        query = urllib.parse.urlencode(
            {"cpeName": cpe, "startIndex": start, "resultsPerPage": page_size}
        )
        payload = fetch_json(f"{NVD_URL}?{query}", headers, timeout)
        page = payload.get("vulnerabilities") or []
        for item in page:
            if isinstance(item, dict) and isinstance(item.get("cve"), dict):
                vulns.append(item["cve"])
        total = int(payload.get("totalResults") or 0)
        start += page_size
        if not page or start >= total:
            return vulns


# --------------------------------------------------------------------------- #
# pure conversion helpers
# --------------------------------------------------------------------------- #

def parse_kev(payload: Any) -> dict[str, dict]:
    """CISA KEV payload -> {cve id: record}."""
    out: dict[str, dict] = {}
    if not isinstance(payload, dict):
        return out
    for record in payload.get("vulnerabilities") or []:
        if isinstance(record, dict) and record.get("cveID"):
            out[str(record["cveID"])] = record
    return out


def product_from_cpe(cpe: str) -> str:
    parts = cpe.split(":")
    if len(parts) < 5:
        raise ValueError(f"not a CPE 2.3 string: {cpe!r}")
    return parts[4]


def line_of(version: tuple[int, ...]) -> str:
    if len(version) >= 2:
        return f"{version[0]}.{version[1]}"
    return str(version[0]) if version else ""


def cvss_score(cve: dict) -> Optional[float]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") if isinstance(entry, dict) else None
            score = data.get("baseScore") if isinstance(data, dict) else None
            if isinstance(score, (int, float)):
                return float(score)
    return None


def severity_for(score: Optional[float]) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _english_description(cve: dict) -> str:
    for entry in cve.get("descriptions") or []:
        if str(entry.get("lang", "")).lower().startswith("en") and entry.get("value"):
            return " ".join(str(entry["value"]).split())
    return ""


def _short_summary(text: str, limit: int = 140) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rsplit(" ", 1)[0] + "\u2026"


def affected_ranges(cve: dict, product: str) -> tuple[list[dict], list[str]]:
    """Map NVD CPE matches onto our ``lines``/``fixed_in`` model.

    Only ranges that (a) have an upper bound and (b) start on the same release
    line where they end are representable precisely; anything else is skipped
    with a warning rather than guessed at. When a line appears with several
    disjoint ranges, the *lowest* fixed version is kept so the flagged range is
    the widest (fail-safe: better to over-flag than miss affected versions).
    """
    per_line: dict[str, tuple[str, tuple[int, ...]]] = {}
    warnings: list[str] = []
    cve_id = str(cve.get("id", "?"))
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = str(match.get("criteria", ""))
                if f":{product}:" not in criteria:
                    continue
                if not match.get("vulnerable", True):
                    continue
                end = match.get("versionEndExcluding") or match.get("versionEndIncluding")
                start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                if not end:
                    warnings.append(f"{cve_id}: CPE match without an upper bound skipped")
                    continue
                end_key = try_parse_version(str(end))
                if end_key is None:
                    warnings.append(f"{cve_id}: unparsable upper bound {end!r}")
                    continue
                line = line_of(end_key)
                if start:
                    start_key = try_parse_version(str(start))
                    if start_key is None:
                        warnings.append(f"{cve_id}: unparsable lower bound {start!r}")
                        continue
                    if line_of(start_key) != line:
                        warnings.append(
                            f"{cve_id}: range {start}-{end} spans release lines, skipped"
                        )
                        continue
                text = str(end).strip()
                current = per_line.get(line)
                if current is None or end_key < current[1]:
                    per_line[line] = (text, end_key)
    affected = [
        {"lines": [line], "fixed_in": fixed}
        for line, (fixed, _key) in sorted(per_line.items(), key=lambda kv: try_parse_version(kv[0]) or ())
    ]
    return affected, warnings


def build_rule(
    cve: dict, product: str, prefix: str, retrieved: str
) -> tuple[Optional[dict], list[str]]:
    """Convert one NVD CVE object into a version rule dict (or None)."""
    cve_id = str(cve.get("id", ""))
    if not cve_id.startswith("CVE-"):
        return None, [f"skipping non-CVE id {cve_id!r}"]
    affected, warnings = affected_ranges(cve, product)
    if not affected:
        warnings.append(f"{cve_id}: no usable version ranges for product {product}")
        return None, warnings
    score = cvss_score(cve)
    description = _english_description(cve) or f"See {cve_id} for details."
    summary = _short_summary(description)
    nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    cve_ref: dict[str, Any] = {"id": cve_id, "summary": summary, "source": nvd_url, "retrieved": retrieved}
    if score is not None:
        cve_ref["cvss"] = score
    rule = {
        "id": f"{prefix}-{cve_id}",
        "type": "version",
        "title": f"Software version affected by {cve_id}",
        "severity": severity_for(score),
        "description": f"{cve_id}: {description}",
        "recommendation": (
            "Upgrade to the first fixed release on the affected line (or later) and "
            "verify remediation details in the vendor advisory."
        ),
        "references": [nvd_url],
        "note": (
            "Generated from NVD data - verify affected ranges and fixed releases "
            "against the vendor advisory."
        ),
        "match": {},
        "cves": [cve_ref],
        "affected": affected,
    }
    return rule, warnings
