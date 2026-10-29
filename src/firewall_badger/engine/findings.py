"""Finding and evidence dataclasses plus report-side helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from ..model import SEVERITIES, SEVERITY_ORDER


@dataclass
class CveRef:
    id: str
    cvss: Optional[float] = None
    summary: str = ""
    kev: bool = False  # member of CISA's Known Exploited Vulnerabilities catalog
    source: str = ""


@dataclass
class Evidence:
    summary: str
    lines: list[str] = field(default_factory=list)
    rule_uid: Optional[str] = None  # security-rule uid this evidence came from


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    description: str = ""
    recommendation: str = ""
    note: str = ""
    references: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    cves: list[CveRef] = field(default_factory=list)
    pack_name: str = ""
    category: str = ""  # version | filter | config (from the rule type)

    def evidence_capped(self, limit: int = 25) -> tuple[list[Evidence], Optional[str]]:
        if len(self.evidence) <= limit:
            return self.evidence, None
        extra = len(self.evidence) - limit
        return (
            self.evidence[:limit],
            f"+ {extra} more matching item(s) not shown",
        )


# Report categories (ordered as they appear in the report). Derived from the
# rule type that produced the finding.
CATEGORY_ORDER = ("version", "filter", "config")
CATEGORY_LABELS = {
    "version": "Software vulnerabilities",
    "filter": "Rule-based findings",
    "config": "Appliance misconfiguration",
}
CATEGORY_BLURBS = {
    "version": "CVE / patch-level assessment of the installed software against the loaded CVE data.",
    "filter": "Exposure created by permit/trust rules: any-any rules and reachable insecure services.",
    "config": "Device hardening: management-plane access, logging, SNMP, banners and similar settings.",
}


WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


def risk_score(findings: list["Finding"]) -> int:
    return sum(WEIGHTS.get(f.severity, 0) for f in findings)


def risk_band(score: int) -> str:
    if score <= 4:
        return "Low"
    if score <= 14:
        return "Moderate"
    if score <= 29:
        return "Significant"
    if score <= 59:
        return "High"
    return "Critical"


def category_of(finding: Finding) -> str:
    return finding.category or "config"


def counts_by_category(findings: list[Finding]) -> dict[str, int]:
    counts = {key: 0 for key in CATEGORY_ORDER}
    for finding in findings:
        key = category_of(finding)
        counts[key] = counts.get(key, 0) + 1
    return counts


def counts_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id))


def group_findings(findings: list[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {s: [] for s in SEVERITIES}
    for f in findings:
        out.setdefault(f.severity, []).append(f)
    return out


def cves_from_raw(raw: list[dict[str, Any]]) -> list[CveRef]:
    out = []
    for c in raw:
        cvss = c.get("cvss")
        out.append(
            CveRef(
                id=str(c.get("id", "")),
                cvss=float(cvss) if cvss is not None else None,
                summary=str(c.get("summary", "")),
                kev=bool(c.get("kev", False)),
                source=str(c.get("source", "")),
            )
        )
    return out
