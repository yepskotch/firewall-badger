"""Cisco FTD / ASA-family ``show running-config`` text parser.

FTD is FMC-managed, so this parser sees the *pushed* configuration: inline
object-groups, the ``CSM_FW_ACL_`` access lists, and the device-side
management settings that survive in the running config. It is intentionally
lenient — unknown lines are skipped with warnings rather than aborting.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional, Union

from ..model import (
    AddressSpec,
    Device,
    Interface,
    ManagementService,
    SecurityRule,
    ServiceSpec,
    normalize_action,
)
from .base import ParseError, Parser, decode_text

PROTO_TOKENS = {"ip", "tcp", "udp", "icmp", "icmp6", "ah", "esp", "gre", "sctp"}
ANY_TOKENS = {"any", "any4", "any6"}

# first tokens that mean "this line is a continuation of the current block"
NET_OBJ_TOKENS = {"host", "subnet", "range", "description", "nat", "no"}
NET_GROUP_TOKENS = {"network-object", "group-object", "description"}
SVC_GROUP_TOKENS = {"port-object", "protocol-object", "service-object", "group-object", "description"}
IFACE_TOKENS = {"nameif", "ip", "security-level", "description", "no", "channel-group", "delay", "vlan-id", "bridge-group"}

RE_VERSION = [
    re.compile(r"(?i)firepower\s+threat\s+defense.{0,80}?version\s*[:=]?\s*v?(\d+\.\d+(?:\.\d+){0,2})"),
    re.compile(r"(?i)\bversion\s*[:=]\s*v?(\d+\.\d+(?:\.\d+){0,2})"),
    re.compile(r"(?im)^version\s+v?(\d+\.\d+(?:\.\d+){0,2})"),
]
RE_MODEL = re.compile(r"(?i)\bmodel\s*[:=]\s*([\w.-]+)")
RE_PLATFORM = re.compile(r"(?i)\bplatform\s*[:=]\s*([\w.-]+)")
RE_FPR = re.compile(r"\b(FPR-\d+[A-Z0-9]*)\b")
RE_SERIAL = re.compile(r"(?i)serial[-_ ]?number\s*[:=]\s*([\w.-]+)")


def _norm_net(a: str, mask: Optional[str] = None, keep_host: bool = False) -> str:
    """Normalize 'A M' / 'A' into CIDR-ish text, keeping raw text on failure."""
    try:
        if mask is None:
            ip = ipaddress.ip_address(a)
            return f"{ip}/{ip.max_prefixlen}"
        net = ipaddress.ip_network(f"{a}/{mask}", strict=False)
        if keep_host:
            return f"{ipaddress.ip_address(a)}/{net.prefixlen}"
        return str(net)
    except ValueError:
        return f"{a} {mask}".strip()


class _Group:
    def __init__(self, name: str) -> None:
        self.name = name
        self.network_entries: list[tuple[str, str]] = []  # (kind, value)
        self.protocols: dict[str, list[str]] = {}
        self.default_proto: Optional[str] = None
        self.subgroups: list[str] = []


class FtdCliParser(Parser):
    vendor = "cisco_ftd"
    format_name = "ftd_cli"

    def parse(self, data: Union[bytes, str], source_file: Optional[str] = None) -> Device:
        text = decode_text(data)
        lines = text.splitlines()
        if not any(l.strip() for l in lines):
            raise ParseError("input is empty")

        self._net_objects: dict[str, list[str]] = {}
        self._groups: dict[str, _Group] = {}
        self._remarks: list[tuple[str, str, str]] = []  # (acl, line-no, text)
        self._acl_lines: list[str] = []
        self._interfaces: dict[str, Interface] = {}
        self._cur: Optional[tuple[str, Any]] = None

        extra: dict[str, Any] = {
            "ssh": {"access": [], "any_source": False, "version": None},
            "telnet": {"access": [], "any_source": False},
            "http": {"access": [], "any_source": False},
            "snmp": {"enabled": False, "version": None, "hosts": []},
            "logging": {"enabled": None, "timestamp": None, "buffered": None, "trap": None, "hosts": []},
            "same_security": {"inter": False, "intra": False},
            "banner": {"motd": []},
            "aaa": {"authentication": False},
        }

        device = Device(vendor=self.vendor, source_format=self.format_name, source_file=source_file)
        device.extra = extra

        # Whole-text identity heuristics (works with pasted `show version` too).
        for rx in RE_VERSION:
            m = rx.search(text)
            if m:
                device.version = m.group(1)
                break
        for rx in (RE_MODEL, RE_PLATFORM, RE_FPR):
            m = rx.search(text)
            if m:
                device.model = m.group(1).rstrip(",;")
                break
        m = RE_SERIAL.search(text)
        if m:
            device.serial = m.group(1).rstrip(",;")

        for raw in lines:
            line = raw.rstrip()
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("!"):
                continue
            toks = stripped.split()
            first = toks[0]

            # Block continuations -------------------------------------------------
            if self._cur is not None and first in self._CONTINUATIONS.get(self._cur[0], set()):
                self._continuation(first, toks)
                continue
            if first in ("host", "subnet", "range", "network-object", "port-object",
                         "protocol-object", "service-object", "group-object", "nameif",
                         "security-level") and self._cur is None:
                # orphan continuation line; ignore
                continue

            # New blocks -----------------------------------------------------------
            if first == "object" and len(toks) >= 3:
                if toks[1] == "network":
                    self._cur = ("net-obj", toks[2])
                    self._net_objects.setdefault(toks[2], [])
                    continue
                if toks[1] == "service":
                    self._cur = ("net-obj", toks[2])  # service objects rarely carry ports in FTD CLI
                    self._net_objects.setdefault(toks[2], [toks[2]])
                    continue
            if first == "object-group" and len(toks) >= 3:
                if toks[1] == "network":
                    g = _Group(toks[2])
                    self._groups[toks[2]] = g
                    self._cur = ("net-group", g)
                    continue
                if toks[1] == "service":
                    g = _Group(toks[2])
                    if len(toks) >= 4:
                        g.default_proto = toks[3]
                    self._groups[toks[2]] = g
                    self._cur = ("svc-group", g)
                    continue
            if first == "interface" and len(toks) >= 2:
                ifname = toks[1]
                self._interfaces.setdefault(ifname, Interface(name=ifname))
                self._cur = ("iface", ifname)
                continue

            self._cur = None

            # Single-line commands ---------------------------------------------------
            if first == "hostname" and len(toks) >= 2:
                device.hostname = toks[1]
            elif first == "domain-name" and len(toks) >= 2:
                device.extra["domain_name"] = toks[1]
            elif first == "access-list":
                # Record remarks immediately (pass 1); defer rules to pass 2.
                toks_ = stripped.split()
                j, lineno = 2, None
                if len(toks_) > j and toks_[j] == "line" and j + 1 < len(toks_):
                    try:
                        lineno = int(toks_[j + 1])
                    except ValueError:
                        pass
                    j += 2
                if len(toks_) > j and toks_[j] == "remark":
                    self._remarks.append((toks_[1], str(lineno or ""), " ".join(toks_[j + 1 :])))
                else:
                    self._acl_lines.append(stripped)
            elif first == "ssh":
                self._mgmt_access(extra["ssh"], toks)
            elif first == "telnet":
                self._mgmt_access(extra["telnet"], toks)
            elif first == "http" and len(toks) >= 3 and self._looks_like_mgmt(toks):
                self._mgmt_access(extra["http"], toks)
            elif first == "snmp-server":
                self._snmp(extra["snmp"], toks)
            elif first == "logging":
                self._logging(extra["logging"], toks)
            elif first == "same-security-traffic" and len(toks) >= 3:
                if toks[2] == "inter-interface":
                    extra["same_security"]["inter"] = True
                elif toks[2] == "intra-interface":
                    extra["same_security"]["intra"] = True
            elif first == "banner" and len(toks) >= 3:
                extra["banner"]["motd"].append(" ".join(toks[2:]))
            elif first == "aaa" and len(toks) >= 2 and toks[1] == "authentication":
                extra["aaa"]["authentication"] = True

        # Pass 2: ACLs, now that all objects/groups are known.
        remarks_by_rid: dict[str, str] = {}
        for acl, _lineno, rtext in self._remarks:
            m = re.match(r"^\s*(\d+)\s*-\s*(.+)$", rtext)
            if m:
                remarks_by_rid.setdefault(m.group(1), m.group(2).strip())
            else:
                remarks_by_rid.setdefault(f"__{acl}", rtext)

        position = 0
        for line in self._acl_lines:
            rule = self._parse_acl(line, remarks_by_rid, position)
            if rule is not None:
                device.security_rules.append(rule)
                position += 1

        device.interfaces = list(self._interfaces.values())

        # Management services model
        mgmt_sources = [f"{a['source']} {a['mask']} {a['interface']}" for a in extra["ssh"]["access"]]
        device.management.append(
            ManagementService(
                name="ssh",
                enabled=bool(extra["ssh"]["access"]),
                allowed_sources=mgmt_sources,
                version=extra["ssh"]["version"],
                evidence=[f"ssh {a['source']} {a['mask']} {a['interface']}" for a in extra["ssh"]["access"]],
            )
        )
        device.management.append(
            ManagementService(
                name="telnet",
                enabled=bool(extra["telnet"]["access"]),
                allowed_sources=[f"{a['source']} {a['mask']} {a['interface']}" for a in extra["telnet"]["access"]],
                evidence=[f"telnet {a['source']} {a['mask']} {a['interface']}" for a in extra["telnet"]["access"]],
            )
        )
        snmp = extra["snmp"]
        device.management.append(
            ManagementService(
                name="snmp",
                enabled=bool(snmp["hosts"]) or snmp["enabled"],
                version=snmp["version"],
                evidence=[f"snmp-server host {h}" for h in snmp["hosts"]],
            )
        )
        device.management.append(
            ManagementService(
                name="http",
                enabled=bool(extra["http"]["access"]),
                allowed_sources=[f"{a['source']} {a['mask']} {a['interface']}" for a in extra["http"]["access"]],
            )
        )
        return device

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #

    _CONTINUATIONS = {
        "net-obj": NET_OBJ_TOKENS,
        "net-group": NET_GROUP_TOKENS,
        "svc-group": SVC_GROUP_TOKENS,
        "iface": IFACE_TOKENS,
    }

    @staticmethod
    def _looks_like_mgmt(toks: list[str]) -> bool:
        # `http <src> <mask> <ifname>` - avoid matching unrelated lines
        return len(toks) >= 4 and toks[-1].replace("-", "").isalnum()

    def _continuation(self, first: str, toks: list[str]) -> None:
        kind, obj = self._cur  # type: ignore[misc]
        if kind == "net-obj" and obj in self._net_objects:
            if first == "host" and len(toks) >= 2:
                self._net_objects[obj].append(_norm_net(toks[1]))
            elif first == "subnet" and len(toks) >= 3:
                self._net_objects[obj].append(_norm_net(toks[1], toks[2]))
            elif first == "range" and len(toks) >= 3:
                self._net_objects[obj].append(f"{toks[1]}-{toks[2]}")
        elif kind == "net-group":
            if first == "network-object" and len(toks) >= 3:
                if toks[1] == "object":
                    obj.network_entries.append(("obj", toks[2]))
                elif toks[1] == "host":
                    obj.network_entries.append(("net", _norm_net(toks[2])))
                else:
                    obj.network_entries.append(("net", _norm_net(toks[1], toks[2])))
            elif first == "group-object" and len(toks) >= 2:
                obj.subgroups.append(toks[1])
        elif kind == "svc-group":
            proto = obj.default_proto or "ip"
            if first == "protocol-object" and len(toks) >= 2:
                proto = toks[1].lower()
                obj.protocols.setdefault(proto, [])
            elif first == "port-object" and len(toks) >= 3:
                if toks[1] == "eq":
                    obj.protocols.setdefault(proto, []).append(toks[2])
                elif toks[1] == "range" and len(toks) >= 4:
                    obj.protocols.setdefault(proto, []).append(f"{toks[2]}-{toks[3]}")
            elif first == "service-object" and len(toks) >= 2:
                # e.g. `service-object tcp destination eq 445`
                sub = toks[1].lower()
                if sub in ("tcp", "udp", "tcp-udp"):
                    target = obj.protocols.setdefault(sub, [])
                    rest = toks[2:]
                    if "eq" in rest:
                        target.append(rest[rest.index("eq") + 1])
                    elif "range" in rest and rest.index("range") + 2 < len(rest):
                        i = rest.index("range")
                        target.append(f"{rest[i + 1]}-{rest[i + 2]}")
            elif first == "group-object" and len(toks) >= 2:
                obj.subgroups.append(toks[1])
        elif kind == "iface":
            iface = self._interfaces.get(obj)
            if iface is None:
                return
            if first == "nameif" and len(toks) >= 2:
                iface.extra["nameif"] = toks[1]
                iface.zone = toks[1]
            elif first == "ip" and len(toks) >= 4 and toks[1] == "address":
                iface.addresses.append(_norm_net(toks[2], toks[3], keep_host=True))
            elif first == "security-level" and len(toks) >= 2:
                try:
                    iface.security_level = int(toks[1])
                except ValueError:
                    pass

    @staticmethod
    def _mgmt_access(bucket: dict, toks: list[str]) -> None:
        # `ssh <src> <mask> <ifname>` or `ssh version 2` / `ssh timeout N`
        if len(toks) >= 2 and toks[1] in ("version", "timeout", "cipher", "key-exchange", "encryption"):
            if toks[1] == "version" and len(toks) >= 3:
                bucket["version"] = f"v{toks[2].lstrip('v')}" if toks[2].isdigit() else toks[2]
            return
        if len(toks) >= 4:
            src, mask, ifc = toks[1], toks[2], toks[3]
            bucket["access"].append({"source": src, "mask": mask, "interface": ifc})
            if src in ("0.0.0.0", "::") and mask in ("0.0.0.0", "::"):
                bucket["any_source"] = True

    @staticmethod
    def _snmp(bucket: dict, toks: list[str]) -> None:
        rest = toks[1:]
        if not rest:
            return
        if rest[0] == "host" and len(rest) >= 3:
            ifc, ip = rest[1], rest[2]
            tail = rest[3:]
            version = None
            if "version" in tail:
                i = tail.index("version")
                if i + 1 < len(tail):
                    version = tail[i + 1]
            if version is None and "community" in tail:
                version = "v2c"
            bucket["enabled"] = True
            bucket["hosts"].append(f"{ifc} {ip} {' '.join(tail)}".strip())
            if version and bucket["version"] in (None, "v2c"):
                bucket["version"] = version if str(version).startswith("v") else f"v{version}"
        elif rest[0] == "enable":
            bucket["enabled"] = True

    @staticmethod
    def _logging(bucket: dict, toks: list[str]) -> None:
        rest = toks[1:]
        if not rest:
            return
        if rest[0] == "enable":
            bucket["enabled"] = True
        elif rest[0] == "timestamp":
            bucket["timestamp"] = True
        elif rest[0] == "buffered" and len(rest) >= 2:
            bucket["buffered"] = rest[1]
        elif rest[0] == "trap" and len(rest) >= 2:
            bucket["trap"] = rest[1]
        elif rest[0] == "host" and len(rest) >= 3:
            bucket["hosts"].append(f"{rest[1]} {rest[2]}")

    # ------------------------------------------------------------------ #
    # ACL parsing
    # ------------------------------------------------------------------ #

    def _parse_acl(self, line: str, remarks: dict[str, str], position: int) -> Optional[SecurityRule]:
        toks = line.split()
        # access-list NAME [line N] [advanced|extended] ...
        i = 2
        acl = toks[1]
        lineno: Optional[int] = None
        if i < len(toks) and toks[i] == "line" and i + 1 < len(toks):
            try:
                lineno = int(toks[i + 1])
            except ValueError:
                pass
            i += 2
        if i >= len(toks):
            return None
        if toks[i] == "remark":
            text = " ".join(toks[i + 1 :])
            self._remarks.append((acl, str(lineno or ""), text))
            return None
        if toks[i] in ("advanced", "extended"):
            i += 1
        if i >= len(toks):
            return None
        if toks[i] in ("permit", "deny"):
            action_raw = toks[i]
            i += 1
        else:
            return None  # object-group ACL declarations etc. - not supported

        services = ServiceSpec()
        proto: Optional[str] = None
        if i < len(toks):
            t = toks[i]
            if t in PROTO_TOKENS:
                proto = t
                i += 1
            elif t == "object" and i + 1 < len(toks):
                services.unresolved.append(toks[i + 1])
                i += 2
            elif t == "object-group" and i + 1 < len(toks):
                gname = toks[i + 1]
                g = self._groups.get(gname)
                if g is not None and (g.protocols or g.subgroups) and not g.network_entries:
                    resolved = self._resolve_service_group(gname, set())
                    for p, ports in resolved.items():
                        services.protocols.setdefault(p, []).extend(
                            x for x in ports if x not in services.protocols.get(p, [])
                        )
                else:
                    services.unresolved.append(gname)
                i += 2

        src, i = self._addr_spec(toks, i)
        dst, i = self._addr_spec(toks, i)

        if proto in ("tcp", "udp", "tcp-udp"):
            while i < len(toks) and toks[i] in ("eq", "lt", "gt", "neq", "range", "object-group", "object"):
                new_i = self._inline_ports(toks, i, proto if proto != "tcp-udp" else "tcp", services)
                if new_i == i:
                    break
                i = new_i

        if proto == "ip" and not services.protocols:
            services.any = True
        if proto in ("tcp", "udp") and not any(services.protocols.values()):
            services.protocols.setdefault(proto, [])

        # trailing keywords
        enabled = True
        log: Optional[bool] = None
        rid: Optional[str] = None
        rest = toks[i:]
        for j, t in enumerate(rest):
            if t == "rule-id" and j + 1 < len(rest):
                rid = rest[j + 1]
            elif t in ("no-log", "nolog"):
                log = False
            elif t == "log":
                log = True
            elif t == "inactive":
                enabled = False
        if rid is None and "rule-id" not in rest and lineno is not None:
            rid = str(lineno)

        name = remarks.get(rid, None) if rid else None
        uid = f"{acl}:rule-{rid}" if rid else f"{acl}:{position + 1}"
        evidence = [line]
        return SecurityRule(
            uid=uid,
            name=name,
            action=normalize_action(action_raw),
            action_raw=action_raw,
            enabled=enabled,
            source=src,
            destination=dst,
            services=services,
            src_zone=[],
            dst_zone=[],
            log=log,
            position=position,
            evidence=evidence,
            meta={"acl": acl, "protocol_raw": proto, "line": lineno},
        )

    def _addr_spec(self, toks: list[str], i: int) -> tuple[AddressSpec, int]:
        if i >= len(toks):
            return AddressSpec(), i
        t = toks[i]
        if t in ANY_TOKENS:
            return AddressSpec(any=True, values=["0.0.0.0/0"]), i + 1
        if t == "host" and i + 1 < len(toks):
            return AddressSpec(values=[_norm_net(toks[i + 1])]), i + 2
        if t == "object" and i + 1 < len(toks):
            vals = self._net_objects.get(toks[i + 1], [toks[i + 1]])
            return self._spec_from_values(vals), i + 2
        if t == "object-group" and i + 1 < len(toks):
            vals = self._resolve_network_group(toks[i + 1], set())
            return self._spec_from_values(vals), i + 2
        # "A M" pair
        if self._is_ip(t) and i + 1 < len(toks) and self._is_mask(toks[i + 1]):
            return self._spec_from_values([_norm_net(t, toks[i + 1])]), i + 2
        # bare value
        return self._spec_from_values([t]), i + 1

    @staticmethod
    def _spec_from_values(vals: list[str]) -> AddressSpec:
        any_vals = {"0.0.0.0/0", "::/0"}
        is_any = bool(vals) and all(v in any_vals for v in vals)
        return AddressSpec(any=is_any, values=vals)

    @staticmethod
    def _is_ip(tok: str) -> bool:
        try:
            ipaddress.ip_address(tok)
            return True
        except ValueError:
            return False

    @staticmethod
    def _is_mask(tok: str) -> bool:
        try:
            ipaddress.ip_address(tok)
            return True
        except ValueError:
            return tok.isdigit() and 0 <= int(tok) <= 128

    def _inline_ports(self, toks: list[str], i: int, proto: str, services: ServiceSpec) -> int:
        t = toks[i]
        bucket = services.protocols.setdefault(proto, [])
        if t == "eq" and i + 1 < len(toks):
            bucket.append(toks[i + 1])
            return i + 2
        if t in ("lt", "gt", "neq") and i + 1 < len(toks):
            bucket.append(f"{t}:{toks[i + 1]}")
            return i + 2
        if t == "range" and i + 2 < len(toks):
            bucket.append(f"{toks[i + 1]}-{toks[i + 2]}")
            return i + 3
        if t == "object-group" and i + 1 < len(toks):
            resolved = self._resolve_service_group(toks[i + 1], set())
            for p, ports in resolved.items():
                services.protocols.setdefault(p, []).extend(
                    x for x in ports if x not in services.protocols.get(p, [])
                )
            return i + 2
        if t == "object" and i + 1 < len(toks):
            services.unresolved.append(toks[i + 1])
            return i + 2
        return i

    def _resolve_network_group(self, name: str, seen: set[str]) -> list[str]:
        if name in seen:
            return []
        seen.add(name)
        g = self._groups.get(name)
        if g is None:
            return [name]
        vals: list[str] = []
        for kind, value in g.network_entries:
            if kind == "obj":
                vals.extend(self._net_objects.get(value, [value]))
            else:
                vals.append(value)
        for sub in g.subgroups:
            vals.extend(self._resolve_network_group(sub, seen))
        return vals

    def _resolve_service_group(self, name: str, seen: set[str]) -> dict[str, list[str]]:
        if name in seen:
            return {}
        seen.add(name)
        g = self._groups.get(name)
        out: dict[str, list[str]] = {}
        if g is None:
            return out
        for proto, ports in g.protocols.items():
            out.setdefault(proto, []).extend(ports)
        for sub in g.subgroups:
            for proto, ports in self._resolve_service_group(sub, seen).items():
                out.setdefault(proto, []).extend(ports)
        return out
