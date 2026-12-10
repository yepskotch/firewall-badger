"""Self-contained HTML report rendering."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Optional

from jinja2 import ChoiceLoader, Environment, FileSystemLoader, PackageLoader, select_autoescape

from .. import __version__
from ..model import SEVERITIES, Device
from ..engine.findings import (
    CATEGORY_BLURBS,
    CATEGORY_LABELS,
    CATEGORY_ORDER,
    Finding,
    counts_by_severity,
    risk_band,
    risk_score,
)
from ..rules.loader import RulePack


def _logo_data_uri() -> str:
    """The badger logo, embedded as a data URI so reports stay self-contained."""
    blob = (resources.files("firewall_badger.report.templates") / "logo.png").read_bytes()
    return "data:image/png;base64," + base64.b64encode(blob).decode("ascii")


def _service_text(spec) -> str:
    return spec.describe()


def _finding_flag_map(findings: list[Finding]) -> dict[str, list[str]]:
    """Map security-rule uid -> list of finding ids that flagged it."""
    flags: dict[str, list[str]] = {}
    for f in findings:
        for ev in f.evidence:
            if ev.rule_uid:
                flags.setdefault(ev.rule_uid, []).append(f.rule_id)
    return flags


def build_context(
    device: Device,
    findings: list[Finding],
    packs: list[RulePack],
    warnings: list[str],
    title: Optional[str] = None,
) -> dict:
    counts = counts_by_severity(findings)
    score = risk_score(findings)
    flags = _finding_flag_map(findings)

    # Findings split into report categories, each grouped by severity.
    categories: list[dict] = []
    severity_links: dict[str, str] = {}
    for key in CATEGORY_ORDER:
        groups: dict[str, list[Finding]] = {sev: [] for sev in SEVERITIES}
        for finding in findings:
            if (finding.category or "config") == key:
                groups.setdefault(finding.severity, []).append(finding)
        total = sum(len(group) for group in groups.values())
        if not total:
            continue
        sev_counts = {sev: len(groups.get(sev, [])) for sev in SEVERITIES}
        for sev in SEVERITIES:
            if sev_counts[sev] and sev not in severity_links:
                severity_links[sev] = f"cat-{key}-{sev}"
        categories.append(
            {
                "key": key,
                "label": CATEGORY_LABELS.get(key, key),
                "blurb": CATEGORY_BLURBS.get(key, ""),
                "total": total,
                "groups": groups,
                "sev_counts": sev_counts,
            }
        )

    rule_rows = []
    for r in device.security_rules:
        rule_rows.append(
            {
                "position": r.position + 1,
                "name": r.label,
                "action": r.action_raw or r.action,
                "enabled": r.enabled,
                "src_zone": ", ".join(r.src_zone) or "-",
                "dst_zone": ", ".join(r.dst_zone) or "-",
                "src": r.source.describe(),
                "dst": r.destination.describe(),
                "service": _service_text(r.services),
                "log": {True: "yes", False: "no", None: "-"}.get(r.log),
                "flags": sorted(set(flags.get(r.uid, []))),
            }
        )

    nat_rows = []
    for n in device.nat_rules:
        meta = n.meta or {}
        nat_rows.append(
            {
                "name": n.name or n.uid,
                "detail": (
                    f"{', '.join(meta.get('from', [])) or '-'} → {', '.join(meta.get('to', [])) or '-'}"
                    f" | src: {', '.join(meta.get('source', [])) or '-'}"
                    f" | dst: {', '.join(meta.get('destination', [])) or '-'}"
                    f" | svc: {', '.join(meta.get('service', [])) or '-'}"
                ),
            }
        )

    iface_rows = [
        {
            "name": i.name,
            "zone": i.zone or "-",
            "addresses": ", ".join(i.addresses) or "-",
            "security_level": i.security_level if i.security_level is not None else "-",
        }
        for i in device.interfaces
    ]

    mgmt_rows = [
        {
            "name": m.name,
            "enabled": {True: "yes", False: "no", None: "-"}.get(m.enabled),
            "sources": ", ".join(m.allowed_sources) or "-",
            "version": m.version or "-",
        }
        for m in device.management
    ]

    pack_list = [
        {"name": p.name, "vendor": p.vendor, "version": p.version, "rules": len(p.rules), "source": p.source}
        for p in packs
    ]

    top = [f for f in findings if f.severity in ("critical", "high")][:10]

    return {
        "title": title or "Firewall configuration security report",
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "version": __version__,
        "logo_uri": _logo_data_uri(),
        "device": device,
        "categories": categories,
        "severity_links": severity_links,
        "severities": list(SEVERITIES),
        "counts": counts,
        "total": len(findings),
        "risk": {"score": score, "band": risk_band(score)},
        "top": top,
        "rule_rows": rule_rows,
        "nat_rows": nat_rows,
        "iface_rows": iface_rows,
        "mgmt_rows": mgmt_rows,
        "pack_list": pack_list,
        "has_cve_data": any(
            rule.type == "version" and rule.cves
            for pack in packs if pack.vendor in ("common", device.vendor)
            for rule in pack.rules
        ),
        "warnings": warnings,
    }


def _build_env(template_dirs: Optional[list[str]] = None) -> Environment:
    loaders = [FileSystemLoader(str(d)) for d in (template_dirs or [])]
    loaders.append(PackageLoader("firewall_badger.report", "templates"))
    return Environment(
        loader=ChoiceLoader(loaders),  # custom templates override built-ins by name
        autoescape=select_autoescape(("html", "j2", "xml")),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_report(
    device: Device,
    findings: list[Finding],
    packs: list[RulePack],
    warnings: list[str],
    title: Optional[str] = None,
    template_dirs: Optional[list[str]] = None,
) -> str:
    env = _build_env(template_dirs)
    template = env.get_template("report.html.j2")
    css = (resources.files("firewall_badger.report.templates") / "style.css").read_text(encoding="utf-8")
    ctx = build_context(device, findings, packs, warnings, title)
    ctx["css"] = css
    return template.render(**ctx)


def write_report(
    device: Device,
    findings: list[Finding],
    packs: list[RulePack],
    warnings: list[str],
    out_path: Path,
    title: Optional[str] = None,
    template_dirs: Optional[list[str]] = None,
) -> Path:
    html = render_report(device, findings, packs, warnings, title, template_dirs)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    return out_path
