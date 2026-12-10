"""The rule engine: evaluates rule packs against a normalized Device."""

from __future__ import annotations

from typing import Any, Optional

from ..model import Device, SecurityRule
from ..rules.loader import Condition, Rule, RulePack
from . import cve
from .findings import CveRef, Evidence, Finding, cves_from_raw, sort_findings
from .selectors import eval_condition, norm_scalar


class Evaluator:
    def __init__(self, packs: list[RulePack]):
        self.packs = packs

    # ------------------------------------------------------------------ #

    def packs_for(self, device: Device) -> list[RulePack]:
        return [p for p in self.packs if p.vendor in ("common", device.vendor)]

    def evaluate(self, device: Device) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []
        warnings: list[str] = list(device.warnings)
        applicable = self.packs_for(device)

        for pack in applicable:
            for rule in pack.rules:
                try:
                    if rule.type == "config":
                        evidence = self._eval_config(rule, device)
                    elif rule.type == "filter":
                        evidence = self._eval_filter(rule, device)
                    elif rule.type == "version":
                        evidence = self._eval_version(rule, device)
                    else:
                        warnings.append(f"{rule.id}: unknown rule type {rule.type!r} - skipped")
                        continue
                except Exception as exc:  # a broken rule must not kill the report
                    warnings.append(f"{rule.id}: evaluation failed: {exc}")
                    continue
                if evidence:
                    findings.append(self._finding(rule, evidence))

        if device.version is None and any(
            r.type == "version" for p in applicable for r in p.rules
        ):
            findings.append(
                Finding(
                    rule_id="GEN-VERSION-UNKNOWN",
                    title="Firewall software version could not be determined",
                    severity="info",
                    description=(
                        "The configuration export does not reveal the running software "
                        "version, so CVE/patch-level checks were skipped. Version-based "
                        "findings in this report are therefore incomplete."
                    ),
                    recommendation=(
                        "Re-export including version information (e.g. include `show version` "
                        "output for FTD, or use the XML configuration export for PAN-OS)."
                    ),
                    evidence=[Evidence(summary=f"{device.source_file or 'input'}: version unknown")],
                    category="version",
                )
            )

        return sort_findings(findings), warnings

    # ------------------------------------------------------------------ #

    def _finding(self, rule: Rule, evidence: list[Evidence]) -> Finding:
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            description=rule.description,
            recommendation=rule.recommendation,
            note=rule.note,
            references=list(rule.references),
            evidence=evidence,
            cves=cves_from_raw(rule.cves),
            pack_name=rule.pack,
            category=rule.type,
        )

    def _eval_config(self, rule: Rule, device: Device) -> list[Evidence]:
        cond = rule.match
        if not isinstance(cond, Condition):
            raise ValueError("config rule match must be a condition")
        if eval_condition(cond, device):
            return [Evidence(summary=f"Configuration matched: {cond.describe()}")]
        return []

    def _eval_filter(self, rule: Rule, device: Device) -> list[Evidence]:
        match = rule.match
        if not isinstance(match, dict):
            raise ValueError("filter rule match must be a mapping of filter fields")
        out: list[Evidence] = []
        for sr in device.security_rules:
            try:
                if self._filter_match(match, sr):
                    out.append(
                        Evidence(
                            summary=(
                                f'{sr.label} (position {sr.position or "?"}): '
                                f"{sr.action or 'unknown'} src={sr.source.describe()} "
                                f"dst={sr.destination.describe()} service={sr.services.describe()}"
                            ),
                            lines=list(sr.evidence),
                            rule_uid=sr.uid,
                        )
                    )
            except Exception as exc:
                device.warnings.append(f"{rule.id}: could not match rule {sr.uid}: {exc}")
        return out

    def _eval_version(self, rule: Rule, device: Device) -> list[Evidence]:
        version = device.version
        if not version:
            return []
        out: list[Evidence] = []
        for spec in rule.affected:
            for line in spec.get("lines", []):
                if not cve.line_matches(version, str(line)):
                    continue
                eol = spec.get("eol")
                fixed = spec.get("fixed_in")
                upto = spec.get("affected_upto")
                if eol:
                    summary = (
                        f"Version {version} runs on an end-of-life release line ({line}); "
                        "no further security fixes are published for it."
                    )
                    lines = [
                        f"Installed version: {version}",
                        f"Release line: {line} (end of life)",
                    ]
                elif fixed:
                    if cve.cmp_versions(version, str(fixed)) >= 0:
                        continue
                    summary = (
                        f"Version {version} is affected on the {line} release line; "
                        f"fixed in {fixed}."
                    )
                    lines = [
                        f"Installed version: {version}",
                        f"Affected release line: {line}",
                        f"Fixed in: {fixed}",
                    ]
                elif upto:
                    # Upstream enumerated the affected versions but no fixed
                    # release: flag everything up to the highest known-affected.
                    if cve.cmp_versions(version, str(upto)) > 0:
                        continue
                    summary = (
                        f"Version {version} is affected: releases up to {upto} on the "
                        f"{line} release line are known vulnerable. No fixed release is "
                        "recorded in the CVE data - confirm the patch level in the vendor advisory."
                    )
                    lines = [
                        f"Installed version: {version}",
                        f"Affected release line: {line}",
                        f"Known vulnerable up to: {upto}",
                        "Fixed release: not published in the CVE data",
                    ]
                else:
                    continue
                out.append(Evidence(summary=summary, lines=lines))
                break  # one hit per affected entry is enough
        return out

    # ------------------------------------------------------------------ #
    # filter matching
    # ------------------------------------------------------------------ #

    def _filter_match(self, m: dict[str, Any], sr: SecurityRule) -> bool:
        # Rules that are disabled are skipped unless the check explicitly
        # targets disabled rules (enabled: false).
        want_enabled = bool(m.get("enabled", True))
        if sr.enabled != want_enabled:
            return False

        if "action" in m:
            wanted = [str(a).lower() for a in (m["action"] if isinstance(m["action"], list) else [m["action"]])]
            if sr.action not in wanted:
                return False

        for key, actual in (
            ("source_any", sr.source.any),
            ("destination_any", sr.destination.any),
            ("service_any", sr.services.any),
        ):
            if key in m and m[key] is not None and bool(actual) != bool(m[key]):
                return False

        svc = m.get("service")
        if svc and not self._service_match(sr.services, svc):
            return False

        for key, rule_zones in (("src_zone", sr.src_zone), ("dst_zone", sr.dst_zone)):
            wanted_zones = m.get(key)
            if not wanted_zones:
                continue
            wanted = {str(z).lower() for z in wanted_zones}
            actual = {str(z).lower() for z in rule_zones}
            if actual:
                if not (actual & wanted):
                    return False
            elif m.get("require_zones"):
                return False

        if m.get("logged") is not None:
            want = bool(m["logged"])
            if sr.log is None or sr.log != want:
                return False

        for cond in m.get("all", []) or []:
            if not eval_condition(cond, sr):
                return False
        any_conds = m.get("any") or []
        if any_conds and not any(eval_condition(c, sr) for c in any_conds):
            return False
        return True

    @staticmethod
    def _service_match(spec: Any, svc: dict[str, Any]) -> bool:
        from ..model import ServiceSpec

        if not isinstance(spec, ServiceSpec) or spec.any:
            return False
        proto_want = norm_scalar(svc.get("protocol", "any")).lower()
        ports_want = parse_port_list(svc.get("ports", []))
        for proto, ports in spec.protocols.items():
            if proto_want not in ("any", "ip", proto):
                continue
            # Only match explicitly listed ports/ranges. A protocol-wide
            # permission (empty port list) or wildcard service is not evidence
            # of exposure for this specific port.
            parsed_ports = parse_port_list(ports)
            if not ports or parsed_ports == "any":
                continue
            if ports_want == "any" or not ports_want:
                return True
            for pw_lo, pw_hi in ports_want:
                for lo, hi in parsed_ports:
                    if lo <= pw_hi and pw_lo <= hi:
                        return True
        return False


def parse_port_list(tokens: Any) -> list[tuple[int, int]] | str:
    """Parse port tokens into inclusive intervals.

    Returns the string ``"any"`` when the list contains 'any'/'*' (match-all).
    """
    if isinstance(tokens, (str, int)):
        tokens = [tokens]
    intervals: list[tuple[int, int]] = []
    for tok in tokens or []:
        s = str(tok).strip().lower()
        if s in ("any", "*"):
            return "any"
        if "-" in s:
            lo, _, hi = s.partition("-")
            try:
                intervals.append((int(lo), int(hi)))
            except ValueError:
                continue
        else:
            try:
                intervals.append((int(s), int(s)))
            except ValueError:
                continue
    return intervals


def _interval_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]
