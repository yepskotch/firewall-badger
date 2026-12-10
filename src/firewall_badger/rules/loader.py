"""Rule pack loading, schema validation and semantic linting.

Rule packs are YAML documents describing *checks*, not code. They are
validated against ``schema.json`` plus a set of semantic rules (duplicate
ids, unknown operators, unusable port tokens, version syntax ...), so a
bad pack fails loudly at load time instead of producing a silently
incomplete report.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Optional, Union

import yaml
from jsonschema import Draft7Validator

from .._version import try_parse_version

with resources.files("firewall_badger.rules").joinpath("schema.json").open("r", encoding="utf-8") as fh:
    SCHEMA: dict[str, Any] = json.load(fh)

SEVERITIES = ("critical", "high", "medium", "low", "info")

OPERATORS = {
    "exists", "not_exists", "equals", "not_equals", "in", "not_in",
    "contains", "regex", "version_lt", "version_lte", "version_gt", "version_gte",
}
OPERATORS_NEEDING_VALUE = {
    "equals", "not_equals", "in", "not_in", "contains", "regex",
    "version_lt", "version_lte", "version_gt", "version_gte",
}

FILTER_FIELDS = {
    "action", "enabled", "source_any", "destination_any", "service_any",
    "service", "src_zone", "dst_zone", "require_zones", "logged", "all", "any",
}


class RulePackError(Exception):
    def __init__(self, issues: list[str]):
        self.issues = issues
        super().__init__("rule pack validation failed:\n" + "\n".join(f"  - {i}" for i in issues))


@dataclass
class Condition:
    path: Optional[str] = None
    operator: Optional[str] = None
    value: Any = None
    quantifier: str = "any"
    all: list["Condition"] = field(default_factory=list)
    any_of: list["Condition"] = field(default_factory=list)

    @property
    def is_group(self) -> bool:
        return self.path is None

    def describe(self) -> str:
        if not self.is_group:
            return f"{self.path} {self.operator} {self.value!r}"
        parts = [f"({c.describe()})" for c in self.all]
        if self.any_of:
            parts.append("(" + " OR ".join(c.describe() for c in self.any_of) + ")")
        return " AND ".join(parts) if parts else "true"


@dataclass
class Rule:
    id: str
    type: str
    title: str
    severity: str
    match: Any  # Condition (config) | dict (filter) | None (version)
    description: str = ""
    recommendation: str = ""
    note: str = ""
    references: list[str] = field(default_factory=list)
    cves: list[dict[str, Any]] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)
    pack: str = ""


@dataclass
class RulePack:
    name: str
    vendor: str
    version: str
    description: str
    rules: list[Rule]
    source: str
    data_as_of: str = ""  # CVE packs only: YYYY-MM-DD of the underlying data


# --------------------------------------------------------------------------- #

def _validate_schema(data: Any) -> list[str]:
    issues: list[str] = []
    validator = Draft7Validator(SCHEMA)
    for err in validator.iter_errors(data):
        where = "$" + "".join(f"[{repr(p)}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path)
        issues.append(f"{where}: {err.message}")
    return issues


def _lint_semantics(data: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    rules = data.get("rules") or []
    seen_ids: set[str] = set()

    def check_condition(cond: Any, rule_id: str, where: str) -> None:
        if not isinstance(cond, dict):
            issues.append(f"{rule_id}{where}: condition must be a mapping")
            return
        if "path" in cond:
            op = cond.get("operator")
            if op not in OPERATORS:
                issues.append(f"{rule_id}{where}: unknown operator '{op}'")
            if op in OPERATORS_NEEDING_VALUE and "value" not in cond:
                issues.append(f"{rule_id}{where}: operator '{op}' requires a 'value'")
            if op in ("version_lt", "version_lte", "version_gt", "version_gte"):
                if try_parse_version(str(cond.get("value", ""))) is None:
                    issues.append(f"{rule_id}{where}: value is not a parsable version: {cond.get('value')!r}")
            if op == "regex":
                import re as _re
                try:
                    _re.compile(str(cond.get("value", "")))
                except _re.error as exc:
                    issues.append(f"{rule_id}{where}: invalid regex: {exc}")
            if "all" in cond or "any" in cond:
                issues.append(f"{rule_id}{where}: a leaf condition (with 'path') cannot contain all/any")
            for key in ("all", "any"):
                for sub in cond.get(key, []) or []:
                    check_condition(sub, rule_id, f"{where}.{key}[]")
        else:
            subs_all = cond.get("all") or []
            subs_any = cond.get("any") or []
            if not subs_all and not subs_any:
                issues.append(f"{rule_id}{where}: empty condition group")
            for sub in subs_all:
                check_condition(sub, rule_id, f"{where}.all[]")
            for sub in subs_any:
                check_condition(sub, rule_id, f"{where}.any[]")

    for idx, rule in enumerate(rules):
        rule_id = str(rule.get("id", f"<rule #{idx + 1}>"))
        if rule_id in seen_ids:
            issues.append(f"{rule_id}: duplicate rule id")
        seen_ids.add(rule_id)
        rtype = rule.get("type")
        match = rule.get("match") or {}

        if rtype == "config":
            if "path" not in match and not (match.get("all") or match.get("any")):
                issues.append(f"{rule_id}: config rule needs path/operator or all/any conditions")
            else:
                check_condition(match, rule_id, ".match")
        elif rtype == "filter":
            known = {k for k in match.keys() if k in FILTER_FIELDS}
            if not known:
                issues.append(f"{rule_id}: filter rule needs at least one filter matcher")
            unknown = [k for k in match.keys() if k not in FILTER_FIELDS]
            for k in unknown:
                issues.append(f"{rule_id}: unknown filter matcher '{k}'")
            svc = match.get("service") or {}
            for port in svc.get("ports", []):
                ok = False
                if isinstance(port, int):
                    ok = 1 <= port <= 65535
                elif isinstance(port, str):
                    if port in ("any", "*"):
                        ok = True
                    elif re.fullmatch(r"\d+-\d+", port):
                        lo, hi = port.split("-")
                        ok = 1 <= int(lo) <= 65535 and 1 <= int(hi) <= 65535
                if not ok:
                    issues.append(f"{rule_id}: bad service port token {port!r}")
            for key in ("all", "any"):
                for sub in match.get(key, []) or []:
                    check_condition(sub, rule_id, f".match.{key}[]")
        elif rtype == "version":
            affected = rule.get("affected") or []
            if not affected:
                issues.append(f"{rule_id}: version rule needs 'affected' entries")
            has_eol = any((s or {}).get("eol") for s in affected)
            if not (rule.get("cves") or []) and not has_eol:
                issues.append(
                    f"{rule_id}: version rule needs at least one CVE, or mark affected lines as eol: true"
                )
            for spec in affected:
                fixed_in = spec.get("fixed_in")
                upto = spec.get("affected_upto")
                if spec.get("eol"):
                    continue
                if not fixed_in and not upto:
                    issues.append(
                        f"{rule_id}: affected entry needs 'fixed_in' or 'affected_upto' "
                        "unless marked eol: true"
                    )
                if fixed_in and upto:
                    issues.append(
                        f"{rule_id}: affected entry cannot have both 'fixed_in' and 'affected_upto'"
                    )
                for key, value in (("fixed_in", fixed_in), ("affected_upto", upto)):
                    if value is not None and try_parse_version(str(value)) is None:
                        issues.append(f"{rule_id}: {key} is not a parsable version: {value!r}")
    return issues


def validate_pack_data(data: Any) -> list[str]:
    """Full validation (schema + semantics). Returns a list of issues."""
    if not isinstance(data, dict):
        return ["rule pack must be a mapping (a YAML document with top-level keys)"]
    return _validate_schema(data) + _lint_semantics(data)


def _build_condition(raw: Any) -> Condition:
    if not isinstance(raw, dict):
        raise RulePackError([f"condition must be a mapping, got {type(raw).__name__}"])
    if "path" in raw:
        return Condition(
            path=str(raw["path"]),
            operator=str(raw.get("operator")),
            value=raw.get("value"),
            quantifier=str(raw.get("quantifier", "any")),
        )
    return Condition(
        all=[_build_condition(c) for c in raw.get("all", [])],
        any_of=[_build_condition(c) for c in raw.get("any", [])],
    )


def _build_rule(raw: dict, pack_name: str) -> Rule:
    rtype = raw["type"]
    match_raw = raw.get("match") or {}
    if rtype == "config":
        match: Any = _build_condition(match_raw)
    elif rtype == "filter":
        match = dict(match_raw)
        for key in ("all", "any"):
            if key in match:
                match[key] = [_build_condition(c) for c in match[key]]
    else:
        match = None
    return Rule(
        id=raw["id"],
        type=rtype,
        title=raw["title"],
        severity=raw["severity"],
        match=match,
        description=raw.get("description", ""),
        recommendation=raw.get("recommendation", ""),
        note=raw.get("note", ""),
        references=list(raw.get("references", [])),
        cves=list(raw.get("cves", [])),
        affected=list(raw.get("affected", [])),
        pack=pack_name,
    )


def builtin_pack_paths() -> list[Any]:
    """Bundled configuration and policy packs (CVE packs are separate)."""
    root = resources.files("firewall_badger.vendors")
    return sorted(
        (p for p in root.iterdir() if p.is_file() and p.name.endswith((".yaml", ".yml"))),
        key=lambda p: p.name,
    )


def downloaded_pack_paths() -> list[Path]:
    """Packs installed by ``firewall-badger cve install`` in the user data dir."""
    from ..datadir import packs_dir

    directory = packs_dir()
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and p.suffix in (".yaml", ".yml"))


def load_builtin_packs() -> list[RulePack]:
    packs: list[RulePack] = []
    for entry in builtin_pack_paths():
        packs.append(_load_pack_bytes(entry.read_bytes(), source=str(entry)))
    return packs


def _load_pack_bytes(blob: bytes, source: str) -> RulePack:
    try:
        data = yaml.safe_load(blob.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise RulePackError([f"{source}: YAML parse error: {exc}"]) from exc
    issues = validate_pack_data(data)
    if issues:
        raise RulePackError([f"{source}: {i}" for i in issues])
    pack_meta = data["pack"]
    return RulePack(
        name=pack_meta["name"],
        vendor=pack_meta["vendor"],
        version=str(pack_meta.get("version", "1.0")),
        description=pack_meta.get("description", ""),
        rules=[_build_rule(r, pack_meta["name"]) for r in data["rules"]],
        source=source,
        data_as_of=str(pack_meta.get("data_as_of", "")),
    )


def load_pack(path: Union[str, Path]) -> RulePack:
    path = Path(path)
    return _load_pack_bytes(path.read_bytes(), source=str(path))


def load_packs(
    extra_paths: Optional[list[Union[str, Path]]] = None,
    include_builtin: bool = True,
    include_downloaded: bool = True,
) -> list[RulePack]:
    """Load bundled checks, downloaded CVE packs, and explicit extras."""
    packs = load_builtin_packs() if include_builtin else []
    if include_downloaded:
        for path in downloaded_pack_paths():
            pack = load_pack(path)
            if any(rule.type != "version" for rule in pack.rules):
                raise RulePackError([f"{path}: downloaded CVE packs must contain only version rules"])
            packs.append(pack)
    for p in extra_paths or []:
        path = Path(p)
        if path.is_dir():
            for f in sorted(list(path.glob("*.yaml")) + list(path.glob("*.yml")) + list(path.glob("*.json"))):
                packs.append(load_pack(f))
        else:
            packs.append(load_pack(path))
    return packs
