"""Shared machinery for the two PAN-OS parsers.

Both the XML export and the ``set``-format export are converted into the
same nested dict *tree* (lists of ``<member>`` values become lists under
``_members``), and ``device_from_tree`` turns that tree into the normalized
model. Rule packs can therefore use identical ``config``-check paths for
both input formats.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional
import xml.etree.ElementTree as ET

from ..model import (
    AddressSpec,
    Device,
    Interface,
    ManagementService,
    NatRule,
    SecurityRule,
    ServiceSpec,
    normalize_action,
)

# PAN-OS predefined service objects (curated subset; name -> {proto: [ports]})
PREDEFINED_SERVICES: dict[str, dict[str, list[str]]] = {
    "service-http": {"tcp": ["80"]},
    "service-http-8080": {"tcp": ["8080"]},
    "service-https": {"tcp": ["443"]},
    "service-ssh": {"tcp": ["22"]},
    "service-telnet": {"tcp": ["23"]},
    "service-ftp": {"tcp": ["21"]},
    "service-netbios-ssn": {"tcp": ["139"]},
    "service-msrpc": {"tcp": ["135"]},
    "service-snmp": {"udp": ["161"]},
    "service-dns-tcp": {"tcp": ["53"]},
    "service-dns-udp": {"udp": ["53"]},
    "service-ntp": {"udp": ["123"]},
    "service-syslog": {"udp": ["514"]},
    "service-smtp": {"tcp": ["25"]},
    "service-pop3": {"tcp": ["110"]},
    "service-imap": {"tcp": ["143"]},
    "service-ldap": {"tcp": ["389"]},
    "service-ldaps": {"tcp": ["636"]},
    "service-rdp": {"tcp": ["3389"]},
    "service-smb": {"tcp": ["445"]},
    "service-tftp": {"udp": ["69"]},
}

ANY_VALUES = {"any", "any-ipv4", "any-ipv6", "0.0.0.0/0", "::/0", "0.0.0.0-255.255.255.255"}


# --------------------------------------------------------------------------- #
# tree helpers
# --------------------------------------------------------------------------- #

def tokenize_set_line(line: str) -> list[str]:
    """Split a ``set`` command line, honouring double quotes."""
    raw = re.findall(r'"[^"]*"|\S+', line)
    return [t[1:-1] if t.startswith('"') and t.endswith('"') else t for t in raw]


def insert_path(tree: dict, path: list[str], value: Any) -> None:
    """Insert ``value`` at ``path`` inside ``tree``.

    Repeated scalar assignments under the same path are accumulated into a
    list, mirroring how PAN-OS allows repeated ``set`` lines.
    """
    node: Any = tree
    for key in path[:-1]:
        if not isinstance(node, dict):
            return
        nxt = node.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            node[key] = nxt
        node = nxt
    if not isinstance(node, dict) or not path:
        return
    key = path[-1]
    existing = node.get(key)
    if existing is None:
        node[key] = value
    elif isinstance(existing, list) and not isinstance(value, list):
        existing.append(value)
    elif isinstance(existing, list) and isinstance(value, list):
        existing.extend(value)
    elif isinstance(value, list):
        node[key] = [existing] + value
    else:
        node[key] = [existing, value]


def dig(tree: Any, *keys: str) -> Any:
    """Walk nested dicts; return None as soon as a key is missing."""
    cur = tree
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def scalar(v: Any) -> Optional[str]:
    """Return a plain scalar string from a tree value, else None."""
    if isinstance(v, (str, int, float)):
        return str(v)
    return None


def to_bool(v: Any) -> Optional[bool]:
    s = scalar(v)
    if s is None:
        return None
    s = s.strip().lower()
    if s in ("yes", "true", "1", "on"):
        return True
    if s in ("no", "false", "0", "off"):
        return False
    return None


def members(v: Any) -> list[str]:
    """Normalize a tree value that may be a member list into a list of strings."""
    if v is None:
        return []
    if isinstance(v, list):
        out: list[str] = []
        for item in v:
            if isinstance(item, dict):
                out.extend(members(item.get("_members")))
            elif item is not None:
                out.append(str(item))
        return out
    if isinstance(v, dict):
        if "_members" in v:
            return members(v["_members"])
        # XML containers like <network><interface><member>..</member>
        for key in ("interface", "member"):
            if key in v:
                return members(v[key])
        return []
    return [str(v)]


def xml_to_tree(el: ET.Element) -> Any:
    """Convert an XML element into nested dicts.

    - ``<entry name="x">`` children are keyed by their ``name`` attribute
    - ``<member>`` children become a list under ``_members``
    - element attributes are kept under ``@attr`` keys
    - text-only elements collapse to their text ("" when empty)
    """
    kids: dict[str, Any] = {}
    for child in el:
        tag = child.tag
        if tag == "member":
            txt = (child.text or "").strip()
            kids.setdefault("_members", []).append(txt)
            continue
        val = xml_to_tree(child)
        if tag == "entry" and child.get("name") is not None:
            kids[child.get("name")] = val
        elif tag in kids:
            if isinstance(kids[tag], list):
                kids[tag].append(val)
            else:
                kids[tag] = [kids[tag], val]
        else:
            kids[tag] = val
    for k, v in el.attrib.items():
        kids[f"@{k}"] = v
    txt = (el.text or "").strip()
    if not kids:
        return txt
    if txt and kids:
        kids["@text"] = txt
    return kids


# --------------------------------------------------------------------------- #
# spec builders
# --------------------------------------------------------------------------- #

def address_spec_from_members(members_list: Iterable[str], address_objects: dict[str, str]) -> AddressSpec:
    vals: list[str] = []
    any_hit = False
    for raw in members_list:
        m = str(raw).strip()
        if not m:
            continue
        if m.lower() in ANY_VALUES:
            any_hit = True
            vals.append(m if "/" in m or "-" in m else "any")
            continue
        resolved = address_objects.get(m)
        if resolved is not None:
            if resolved.lower() in ANY_VALUES:
                any_hit = True
            vals.append(resolved)
        else:
            vals.append(m)
    # Deduplicate, preserve order.
    seen: set[str] = set()
    vals = [v for v in vals if not (v in seen or seen.add(v))]
    return AddressSpec(any=any_hit, values=vals)


def resolve_service_members(members_list: Iterable[str], service_objects: dict[str, dict[str, list[str]]]) -> ServiceSpec:
    spec = ServiceSpec()
    for raw in members_list:
        m = str(raw).strip()
        if not m:
            continue
        low = m.lower()
        if low == "any":
            spec.any = True
            continue
        if low == "application-default":
            spec.application_default = True
            continue
        proto_ports = service_objects.get(m) or PREDEFINED_SERVICES.get(m)
        if proto_ports is None and not m.startswith("service-"):
            proto_ports = PREDEFINED_SERVICES.get(f"service-{low}")
        if proto_ports is None:
            if m not in spec.unresolved:
                spec.unresolved.append(m)
            continue
        for proto, ports in proto_ports.items():
            bucket = spec.protocols.setdefault(proto, [])
            for p in ports:
                if p not in bucket:
                    bucket.append(p)
    return spec


def parse_service_entry(sub: Any) -> dict[str, list[str]]:
    """Build ``{proto: [ports]}`` from a service object subtree."""
    out: dict[str, list[str]] = {}
    proto_tree = dig(sub, "protocol") if isinstance(sub, dict) else None
    if not isinstance(proto_tree, dict):
        return out
    for proto in ("tcp", "udp", "sctp"):
        ptree = proto_tree.get(proto)
        if ptree is None:
            continue
        ports: list[str] = []
        ptree = ptree if isinstance(ptree, dict) else {}
        for key in ("port", "port-range"):
            for tok in members(ptree.get(key)):
                if tok and tok not in ports:
                    ports.append(tok)
        if ports:
            out[proto] = ports
    return out


def parse_address_entry(sub: Any) -> Optional[str]:
    """Extract a value string from an address object subtree."""
    if not isinstance(sub, dict):
        return scalar(sub)
    for key in ("ip-netmask", "ip-range", "fqdn", "ip-wildcard"):
        val = scalar(sub.get(key))
        if val:
            return val
    return None


# --------------------------------------------------------------------------- #
# tree -> Device
# --------------------------------------------------------------------------- #

def device_from_tree(
    tree: dict,
    *,
    source_format: str,
    source_file: Optional[str] = None,
    version: Optional[str] = None,
) -> Device:
    """Build the normalized Device from a PAN-OS config tree.

    ``tree`` keys are the top-level PAN-OS hierarchy: ``deviceconfig``,
    ``network``, ``vsys``, ``shared``, ``service``, ``address`` ...
    """
    device = Device(
        vendor="paloalto",
        source_format=source_format,
        source_file=source_file,
        version=version,
    )
    sys_tree = dig(tree, "deviceconfig", "system") or {}
    if not isinstance(sys_tree, dict):
        sys_tree = {}

    device.hostname = scalar(sys_tree.get("hostname"))
    device.version = version or scalar(sys_tree.get("sw-version")) or scalar(sys_tree.get("version"))
    serial = scalar(sys_tree.get("serial-number"))
    if serial:
        device.serial = serial

    extra_config = tree.get("config")
    if isinstance(extra_config, dict):
        device.extra["config"] = extra_config
    else:
        device.extra["config"] = tree
    device.extra["permitted_ip"] = members(sys_tree.get("permitted-ip"))
    device.extra["ntp_configured"] = bool(sys_tree.get("ntp-servers"))
    device.extra["login_banner"] = scalar(sys_tree.get("login-banner"))

    # Management services
    svc_cfg = sys_tree.get("service") or {}
    if not isinstance(svc_cfg, dict):
        svc_cfg = {}
    for name in ("telnet", "ssh", "http", "https", "snmp"):
        raw = scalar(svc_cfg.get(name))
        mgmt = ManagementService(
            name=name,
            enabled=to_bool(raw) if raw is not None else None,
            allowed_sources=list(device.extra["permitted_ip"]),
            evidence=[f"deviceconfig system service {name} = {raw}"] if raw else [],
        )
        if name == "snmp":
            mgmt.version = scalar(svc_cfg.get("snmp-version"))
        device.management.append(mgmt)
    if not svc_cfg and device.extra["permitted_ip"]:
        # No explicit service config but a permitted-ip list exists; still useful.
        device.management.append(
            ManagementService(name="mgmt", allowed_sources=list(device.extra["permitted_ip"]))
        )

    # Zones / interfaces
    zone_of: dict[str, str] = {}
    zones: dict[str, list[str]] = {}
    vsys_tree = tree.get("vsys") or {}
    if not isinstance(vsys_tree, dict):
        vsys_tree = {}
    for vsys_name, vsys in vsys_tree.items():
        if not isinstance(vsys, dict):
            continue
        zone_tree = vsys.get("zone") or {}
        if not isinstance(zone_tree, dict):
            continue
        for zname, zsub in zone_tree.items():
            if not isinstance(zsub, dict):
                continue
            nets = zsub.get("network")
            ifnames: list[str] = []
            if isinstance(nets, list):
                ifnames = members(nets)
            elif isinstance(nets, dict):
                ifnames = members(nets.get("interface"))
            zones[zname] = ifnames
            for ifname in ifnames:
                zone_of[ifname] = zname

    eth_tree = dig(tree, "network", "interface", "ethernet") or {}
    if isinstance(eth_tree, dict):
        for iname, isub in eth_tree.items():
            if not isinstance(isub, dict):
                continue
            ips: list[str] = []
            ip_val = dig(isub, "layer3", "ip")
            if isinstance(ip_val, dict):
                ips = [k for k in ip_val.keys() if not k.startswith("@") and k != "_members"]
                extra_members = members(ip_val.get("_members"))
                ips.extend(extra_members)
            elif ip_val is not None:
                ips = [str(ip_val)]
            iface = Interface(name=iname, zone=zone_of.get(iname), addresses=ips)
            device.interfaces.append(iface)

    # Shared + vsys service/address objects
    service_objects: dict[str, dict[str, list[str]]] = {}
    address_objects: dict[str, str] = {}

    def _collect_services(subtree: dict) -> None:
        svc = subtree.get("service") or {}
        if isinstance(svc, dict):
            for name, sub in svc.items():
                if name.startswith("@") or not isinstance(sub, dict):
                    continue
                parsed = parse_service_entry(sub)
                if parsed:
                    service_objects.setdefault(name, parsed)

    def _collect_addresses(subtree: dict) -> None:
        addr = subtree.get("address") or {}
        if isinstance(addr, dict):
            for name, sub in addr.items():
                if name.startswith("@") or not isinstance(sub, dict):
                    continue
                value = parse_address_entry(sub)
                if value:
                    address_objects.setdefault(name, value)

    _collect_services(tree)  # top-level (set-format shared)
    shared_tree = tree.get("shared") or {}
    if isinstance(shared_tree, dict):
        _collect_services(shared_tree)
        _collect_addresses(shared_tree)

    # Security + NAT rules per vsys
    position = 0
    for vsys_name, vsys in vsys_tree.items():
        if not isinstance(vsys, dict):
            continue
        _collect_services(vsys)
        _collect_addresses(vsys)
        rb = vsys.get("rulebase") or {}
        if not isinstance(rb, dict):
            continue

        sec_rules = rb.get("security", {}).get("rules") if isinstance(rb.get("security"), dict) else None
        if isinstance(sec_rules, dict):
            for rname, rsub in sec_rules.items():
                if rname.startswith("@") or not isinstance(rsub, dict):
                    continue
                device.security_rules.append(
                    security_rule_from_tree(
                        rname, rsub, service_objects, address_objects,
                        vsys_name=vsys_name, position=position,
                    )
                )
                position += 1

        nat_rules = rb.get("nat", {}).get("rules") if isinstance(rb.get("nat"), dict) else None
        if isinstance(nat_rules, dict):
            for rname, rsub in nat_rules.items():
                if rname.startswith("@") or not isinstance(rsub, dict):
                    continue
                meta = {
                    "vsys": vsys_name,
                    "from": members(rsub.get("from")),
                    "to": members(rsub.get("to")),
                    "source": members(rsub.get("source")),
                    "destination": members(rsub.get("destination")),
                    "service": members(rsub.get("service")),
                }
                device.nat_rules.append(
                    NatRule(
                        uid=f"{vsys_name}:nat:{rname}",
                        name=rname,
                        evidence=[f'NAT rule "{rname}" ({vsys_name})'],
                        meta=meta,
                    )
                )

    device.extra["service_objects"] = service_objects
    device.extra["address_objects"] = address_objects
    device.extra["zones"] = zones
    return device


def security_rule_from_tree(
    rname: str,
    rsub: dict,
    service_objects: dict[str, dict[str, list[str]]],
    address_objects: dict[str, str],
    *,
    vsys_name: str,
    position: int,
) -> SecurityRule:
    src = address_spec_from_members(members(rsub.get("source")), address_objects)
    dst = address_spec_from_members(members(rsub.get("destination")), address_objects)
    svc = resolve_service_members(members(rsub.get("service")), service_objects)
    action_raw = scalar(rsub.get("action")) or "unknown"
    disabled = to_bool(rsub.get("disabled"))
    opt = rsub.get("option") or {}
    if not isinstance(opt, dict):
        opt = {}
    log_end = to_bool(scalar(opt.get("log-end")))
    log_start = to_bool(scalar(opt.get("log-start")))
    log: Optional[bool] = log_end if log_end is not None else (True if log_start is True else None)
    from_zones = members(rsub.get("from"))
    to_zones = members(rsub.get("to"))
    evidence = [
        f'rule "{rname}" [{vsys_name}]: {action_raw} from={",".join(from_zones) or "any"} '
        f'to={",".join(to_zones) or "any"} src={src.describe()} dst={dst.describe()} '
        f"service={svc.describe()}"
    ]
    desc = scalar(rsub.get("description"))
    return SecurityRule(
        uid=f"{vsys_name}:{rname}",
        name=rname,
        action=normalize_action(action_raw),
        action_raw=action_raw,
        enabled=disabled is not True,
        source=src,
        destination=dst,
        services=svc,
        src_zone=from_zones,
        dst_zone=to_zones,
        log=log,
        position=position,
        evidence=evidence,
        meta={"vsys": vsys_name, "description": desc, "log-setting": scalar(rsub.get("log-setting"))},
    )
