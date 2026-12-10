"""Normalized configuration model shared by all vendor parsers.

Every parser converts its vendor-specific syntax into the objects defined
here. The rule engine only ever sees this model, which keeps rule packs
decoupled from vendor config syntax.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}

ACTION_NORMALIZE: dict[str, str] = {
    "allow": "permit",
    "permit": "permit",
    "deny": "deny",
    "block": "deny",
    "drop": "deny",
    "reset": "reset",
    "reset-client": "reset",
    "reset-server": "reset",
    "reset-both": "reset",
    "trust": "trust",
    "monitor": "monitor",
    "auth": "auth",
    "inspect": "inspect",
}


def normalize_action(raw: Optional[str]) -> str:
    """Map a vendor action string onto the normalized action vocabulary."""
    if not raw:
        return "unknown"
    return ACTION_NORMALIZE.get(str(raw).strip().lower(), "unknown")


@dataclass
class Interface:
    name: str
    zone: Optional[str] = None
    addresses: list[str] = field(default_factory=list)
    security_level: Optional[int] = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class AddressSpec:
    """Source or destination side of a filter rule, normalized.

    ``any`` is True only when the rule genuinely matches every address
    (``any``, ``0.0.0.0/0``), not merely when a named object is used.
    """

    any: bool = False
    values: list[str] = field(default_factory=list)

    def describe(self, limit: int = 4) -> str:
        if self.any:
            return "any"
        if not self.values:
            return "-"
        shown = ", ".join(self.values[:limit])
        if len(self.values) > limit:
            shown += f" (+{len(self.values) - limit} more)"
        return shown


@dataclass
class ServiceSpec:
    """Service(s) referenced by a filter rule, normalized.

    ``any`` is True when the rule does not restrict the service at all
    (``ip`` protocol on Cisco ASA-style syntax, ``any`` on PAN-OS, absent
    ports on FMC port objects).
    """

    any: bool = False
    protocols: dict[str, list[str]] = field(default_factory=dict)  # proto -> port tokens
    application_default: bool = False  # PAN-OS "application-default"
    unresolved: list[str] = field(default_factory=list)  # service names we could not resolve

    def describe(self) -> str:
        if self.any:
            return "any"
        parts: list[str] = []
        if self.application_default:
            parts.append("application-default")
        for proto in sorted(self.protocols):
            ports = self.protocols[proto]
            parts.append(f"{proto}/{'ALL' if not ports else ','.join(map(str, ports))}")
        if self.unresolved:
            parts.append("unresolved: " + ", ".join(self.unresolved))
        return " ".join(parts) or "unknown"


@dataclass
class SecurityRule:
    """One traffic filter / security policy rule."""

    uid: str
    name: Optional[str] = None
    action: str = "unknown"  # normalized: permit/deny/reset/trust/monitor/auth/unknown
    action_raw: Optional[str] = None
    enabled: bool = True
    source: AddressSpec = field(default_factory=AddressSpec)
    destination: AddressSpec = field(default_factory=AddressSpec)
    services: ServiceSpec = field(default_factory=ServiceSpec)
    src_zone: list[str] = field(default_factory=list)
    dst_zone: list[str] = field(default_factory=list)
    log: Optional[bool] = None  # three-state: True/False known, None unknown
    position: int = 0
    evidence: list[str] = field(default_factory=list)  # raw config lines or summaries
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return self.name or self.uid


@dataclass
class NatRule:
    uid: str
    name: Optional[str] = None
    raw: Optional[str] = None
    evidence: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ManagementService:
    name: str
    enabled: Optional[bool] = None
    allowed_sources: list[str] = field(default_factory=list)
    version: Optional[str] = None
    evidence: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class Device:
    """A parsed firewall configuration in normalized form."""

    vendor: str
    source_format: str
    source_file: Optional[str] = None
    hostname: Optional[str] = None
    model: Optional[str] = None
    serial: Optional[str] = None
    version: Optional[str] = None
    interfaces: list[Interface] = field(default_factory=list)
    security_rules: list[SecurityRule] = field(default_factory=list)
    nat_rules: list[NatRule] = field(default_factory=list)
    management: list[ManagementService] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def management_map(self) -> dict[str, ManagementService]:
        return {m.name: m for m in self.management}

    def __getattr__(self, name: str) -> Any:
        # Fall back to parser-specific extras so rule-pack paths can write
        # e.g. `logging.enabled` (FTD CLI) or `config.deviceconfig...` (PAN-OS)
        # instead of `extra.logging.enabled`.
        extra = self.__dict__.get("extra") or {}
        if name in extra:
            return extra[name]
        raise AttributeError(f"{type(self).__name__!s} has no attribute or extra named {name!r}")
