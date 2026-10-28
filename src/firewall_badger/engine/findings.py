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

    def evidence_capped(self, limit: int = 25) -> tuple[list[Evidence], Optional[str]]:
        if len(self.evidence) <= limit:
            return self.evidence, None
        extra = len(self.evidence) - limit
        return (
            self.evidence[:limit],
            f"+ {extra} more matching item(s) not shown",
        )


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
