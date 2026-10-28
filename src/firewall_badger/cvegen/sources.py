"""Upstream CVE sources and pure conversion helpers.

The network functions are thin wrappers around urllib; all conversion logic is
pure so it can be unit-tested against recorded payloads without network access.

NVD notes that shaped this module (verified against the live API):
  * Cisco and PAN-OS advisories are frequently encoded as *enumerated specific
    versions* in the CPE criteria rather than version-range attributes. Such
    matches cannot yield a "fixed in" version, so they become ``affected_upto``
    entries (highest known-affected version on a release line).
  * Cisco has used several CPE product names for FTD over time; multiple
    versionless CPE prefixes are queried per vendor and merged by CVE id.
  * Version strings that do not match the rule-pack schema format (e.g. Cisco
    ``9.12(4)14``) are skipped rather than written into packs.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterator, Optional

from .._version import parse_strict_version, try_parse_version

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Versionless CPE prefixes queried per vendor (virtualMatchString).
DEFAULT_CPE_PREFIXES = {
    "cisco_ftd": [
        "cpe:2.3:*:cisco:secure_firewall_threat_defense",
        "cpe:2.3:*:cisco:firepower_threat_defense",
        "cpe:2.3:*:cisco:firepower_threat_defense_virtual",
    ],
    "paloalto": ["cpe:2.3:o:paloaltonetworks:pan-os"],
}

# Rule-id prefixes per vendor (kept stable so curated entries and generated
# entries with the same CVE replace each other rather than duplicating).
VENDOR_PREFIX = {"cisco_ftd": "FTD", "paloalto": "PA"}

USER_AGENT = "firewall-badger-cvegen"

# Without an API key NVD allows 5 requests / 30s; space requests accordingly.
NVD_MIN_INTERVAL = 7.5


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
    cpe_prefix: str,
    api_key: Optional[str] = None,
    timeout: int = 90,
    page_size: int = 2000,
) -> list[dict]:
    """Fetch all CVEs matching a versionless CPE prefix (paginated)."""
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    vulns: list[dict] = []
    start = 0
    last_request = 0.0
    while True:
        if api_key is None and last_request:
            wait = NVD_MIN_INTERVAL - (time.monotonic() - last_request)
            if wait > 0:
                time.sleep(wait)
        query = urllib.parse.urlencode(
            {"virtualMatchString": cpe_prefix, "startIndex": start, "resultsPerPage": page_size}
        )
        payload = fetch_json(f"{NVD_URL}?{query}", headers, timeout)
        last_request = time.monotonic()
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


def products_from_prefixes(prefixes: list[str]) -> list[str]:
    return [product_from_cpe(prefix) for prefix in prefixes]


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


def _iter_cpe_matches(node: dict) -> Iterator[dict]:
    """Yield cpeMatch entries, descending into nested configuration children."""
    for match in node.get("cpeMatch") or []:
        if isinstance(match, dict):
            yield match
    for child in node.get("children") or []:
        if isinstance(child, dict):
            yield from _iter_cpe_matches(child)


def _all_cpe_matches(cve: dict) -> Iterator[dict]:
    for config in cve.get("configurations") or []:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes") or []:
            if isinstance(node, dict):
                yield from _iter_cpe_matches(node)


def affected_ranges(cve: dict, products: list[str]) -> tuple[list[dict], list[str]]:
    """Map NVD CPE matches onto our ``lines`` / ``fixed_in`` / ``affected_upto`` model.

    - Explicit version ranges (``versionEndExcluding`` etc.) become
      ``fixed_in``; ranges that span release lines are skipped rather than
      guessed, and when a line has several ranges the *lowest* fixed version
      is kept (widest flagged range = fail-safe).
    - Enumerated concrete versions in the CPE criteria become
      ``affected_upto`` equal to the highest known-affected version on that
      line. If the same line also has an explicit range, ``fixed_in`` wins.
    - Anything without usable version information is skipped with a warning.
    """
    per_line: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    cve_id = str(cve.get("id", "?"))
    seen_warnings: set[str] = set()

    def warn(message: str) -> None:
        if message not in seen_warnings and len(seen_warnings) < 5:
            seen_warnings.add(message)
            warnings.append(message)

    for match in _all_cpe_matches(cve):
        criteria = str(match.get("criteria", ""))
        if not any(f":{product}:" in criteria for product in products):
            continue
        if not match.get("vulnerable", True):
            continue

        end = match.get("versionEndExcluding") or match.get("versionEndIncluding")
        start = match.get("versionStartIncluding") or match.get("versionStartExcluding")

        if end:
            end_key = parse_strict_version(str(end))
            if end_key is None:
                warn(f"{cve_id}: unsupported upper-bound version {end!r} skipped")
                continue
            line = line_of(end_key)
            if start:
                start_key = parse_strict_version(str(start))
                if start_key is None:
                    warn(f"{cve_id}: unsupported lower-bound version {start!r} skipped")
                    continue
                if line_of(start_key) != line:
                    warn(f"{cve_id}: range {start}-{end} spans release lines, skipped")
                    continue
            slot = per_line.setdefault(line, {"fixed": None, "upto": None})
            current = slot["fixed"]
            if current is None or end_key < current[1]:
                slot["fixed"] = (str(end).strip(), end_key)
            continue

        # Enumerated concrete version in the CPE criteria?
        parts = criteria.split(":")
        version_field = parts[5] if len(parts) > 5 else ""
        if version_field and version_field not in ("-", "*", ""):
            version_key = parse_strict_version(version_field)
            if version_key is None:
                warn(f"{cve_id}: unsupported enumerated version {version_field!r} skipped")
                continue
            line = line_of(version_key)
            slot = per_line.setdefault(line, {"fixed": None, "upto": None})
            current = slot["upto"]
            if current is None or version_key > current[1]:
                slot["upto"] = (version_field, version_key)
            continue

        warn(f"{cve_id}: CPE match without version information skipped")

    affected: list[dict] = []
    for line, slot in sorted(per_line.items(), key=lambda kv: try_parse_version(kv[0]) or ()):
        if slot["fixed"]:
            affected.append({"lines": [line], "fixed_in": slot["fixed"][0]})
        elif slot["upto"]:
            affected.append({"lines": [line], "affected_upto": slot["upto"][0]})
    return affected, warnings


def build_rule(
    cve: dict, products: list[str], prefix: str, retrieved: str
) -> tuple[Optional[dict], list[str]]:
    """Convert one NVD CVE object into a version rule dict (or None)."""
    cve_id = str(cve.get("id", ""))
    if not cve_id.startswith("CVE-"):
        return None, [f"skipping non-CVE id {cve_id!r}"]
    affected, warnings = affected_ranges(cve, products)
    if not affected:
        warnings.append(f"{cve_id}: no usable version ranges for products {products}")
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
