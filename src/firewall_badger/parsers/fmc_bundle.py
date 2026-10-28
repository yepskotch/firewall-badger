"""Cisco FMC Configuration Export bundle parser.

FMC's *Configuration Export* feature produces a tar archive containing XML
documents (objects, policies, device records). The exact internal layout has
varied between FMC releases, so this parser is deliberately **lenient**: it
scans every XML member and maps rules/objects by element-tag heuristics.
When a field cannot be mapped it is recorded as unresolved and a warning is
emitted, never a hard failure.

NOTE: this parser was developed against the documented/synthetic export
layout in ``examples/``. Once you have a real FMC export, run it and check
the parser warnings — mapping tweaks are centralized in this module.
"""

from __future__ import annotations

import io
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Optional, Union

from ..model import (
    AddressSpec,
    Device,
    SecurityRule,
    ServiceSpec,
    normalize_action,
)
from .base import ParseError, Parser

ANY_NAME_VALUES = {"any", "any-ipv4", "any-ipv6", "0.0.0.0/0", "::/0"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _first_desc_text(el: ET.Element, needle: str) -> Optional[str]:
    for d in el.iter():
        if needle in _local(d.tag) and d.text and d.text.strip():
            return d.text.strip()
    return None


def _child_text(el: ET.Element, tag: str) -> Optional[str]:
    for d in el:
        if _local(d.tag) == tag and d.text and d.text.strip():
            return d.text.strip()
    return None


class FmcBundleParser(Parser):
    vendor = "cisco_ftd"
    format_name = "fmc_bundle"

    def parse(self, data: Union[bytes, str], source_file: Optional[str] = None) -> Device:
        if isinstance(data, str):
            raise ParseError("fmc_bundle parser requires raw archive bytes")
        members = self._extract(data)

        device = Device(vendor=self.vendor, source_format=self.format_name, source_file=source_file)
        objects: dict[str, dict[str, Any]] = {}
        devices: list[dict[str, str]] = []
        rules: list[tuple[Optional[str], ET.Element]] = []  # (policy, rule element)
        policies: dict[str, str] = {}  # element id -> policy name (approximation)
        current_policy: Optional[str] = None

        for name, blob in members:
            if not name.lower().endswith(".xml"):
                continue
            try:
                root = ET.fromstring(blob.decode("utf-8", "replace"))
            except (ET.ParseError, UnicodeDecodeError) as exc:
                device.warnings.append(f"{name}: unparseable XML skipped ({exc})")
                continue
            self._scan(root, objects, devices, rules, device)

        # Device identity
        if devices:
            d = devices[0]
            device.hostname = d.get("name")
            device.model = d.get("model")
            device.serial = d.get("serial")
            device.version = d.get("version")
            if len(devices) > 1:
                device.warnings.append(f"bundle contains {len(devices)} device records; analyzed the first")

        position = 0
        for policy, el in rules:
            rule = self._parse_rule(el, objects, policy, position, device)
            if rule is not None:
                device.security_rules.append(rule)
                position += 1

        unresolved = sum(1 for r in device.security_rules for spec in (r.source, r.destination) if not spec.values and not spec.any)
        if unresolved:
            device.warnings.append(
                f"{unresolved} rule endpoint(s) could not be resolved to network values; "
                "object mapping may need tuning for your FMC release (see firewall_badger/parsers/fmc_bundle.py)"
            )
        if not device.security_rules and not devices:
            raise ParseError("no recognizable FMC export content found (unsupported or encrypted export?)")
        return device

    # ------------------------------------------------------------------ #

    @staticmethod
    def _extract(data: bytes) -> list[tuple[str, bytes]]:
        out: list[tuple[str, bytes]] = []
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    fh = tf.extractfile(m)
                    if fh is not None:
                        out.append((m.name, fh.read()))
                if out:
                    return out
        except tarfile.TarError:
            pass
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if not info.is_dir():
                        out.append((info.filename, zf.read(info)))
                if out:
                    return out
        except zipfile.BadZipFile:
            pass
        raise ParseError(
            "input is not a readable tar/zip archive; encrypted FMC exports are not supported "
            "(re-export without a password)"
        )

    def _scan(
        self,
        root: ET.Element,
        objects: dict[str, dict[str, Any]],
        devices: list[dict[str, str]],
        rules: list[tuple[Optional[str], ET.Element]],
        device: Device,
    ) -> None:
        policy_name: Optional[str] = None
        for el in root.iter():
            tag = _local(el.tag)
            if not tag:
                continue

            # Register any object-ish element with an id. FMC export layouts
            # vary: some use dedicated tags (<hostObject>), some generic
            # <entry type="HostObject"> - accept both.
            oid = el.attrib.get("id")
            type_attr = (el.attrib.get("type") or "").lower()
            objectish = any(s in tag for s in ("object", "zone", "group", "port")) or any(
                s in type_attr for s in ("object", "zone", "group", "port")
            )
            if oid and oid not in objects and objectish:
                objects[oid] = self._obj_record(el, tag)

            if "accesspolic" in tag and "rule" not in tag:
                nm = _child_text(el, "name")
                if nm:
                    policy_name = nm

            if tag.endswith("accessrule") or tag == "accessrule":
                rules.append((policy_name, el))

            if "device" in tag and "group" not in tag:
                rec = {
                    "name": _first_desc_text(el, "name") or _child_text(el, "name") or "",
                    "model": _first_desc_text(el, "model") or "",
                    "serial": _first_desc_text(el, "serialnumber") or _first_desc_text(el, "serial") or "",
                    "version": _first_desc_text(el, "swversion") or _first_desc_text(el, "version") or "",
                }
                if (rec["name"] or rec["version"]) and (not devices or rec != devices[-1]):
                    devices.append(rec)

            if "serverversion" in tag or (tag == "version" and el.text):
                v = (el.text or "").strip()
                if v and "fmc_version" not in device.extra:
                    device.extra["fmc_version"] = v

    @staticmethod
    def _obj_record(el: ET.Element, tag: str) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "type": tag,
            "name": _child_text(el, "name") or el.attrib.get("name") or "",
            "value": _child_text(el, "value") or "",
            "protocol": (_child_text(el, "protocol") or "").lower(),
            "port": _child_text(el, "port") or "",
            "refs": [],
        }
        for d in el.iter():
            t = _local(d.tag)
            if t in ("objectid", "id", "uuid") and d.text and d.text.strip():
                txt = d.text.strip()
                if txt != el.attrib.get("id", "") and txt not in rec["refs"]:
                    rec["refs"].append(txt)
            if t in ("port", "protocol") and d.text and d.text.strip():
                if t == "port" and not rec["port"]:
                    rec["port"] = d.text.strip()
                if t == "protocol" and not rec["protocol"]:
                    rec["protocol"] = d.text.strip().lower()
        return rec

    def _resolve_ref(self, ref: str, objects: dict[str, dict[str, Any]]) -> Optional[dict[str, Any]]:
        if ref in objects:
            return objects[ref]
        for rec in objects.values():
            if rec.get("name", "").lower() == ref.lower():
                return rec
        return None

    def _ref_values(self, el: ET.Element, needle: str, objects: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        seen: set[str] = set()
        for d in el.iter():
            if needle not in _local(d.tag):
                continue
            for sub in d.iter():
                if sub is d:
                    continue
                t = _local(sub.tag)
                candidates: list[str] = []
                if t in ("objectid", "id", "uuid") and sub.text and sub.text.strip():
                    candidates.append(sub.text.strip())
                if sub.get("name"):
                    candidates.append(sub.attrib["name"])
                for ref in candidates:
                    if ref in seen:
                        continue
                    seen.add(ref)
                    rec = self._resolve_ref(ref, objects)
                    if rec is not None:
                        found.append(rec)
                    else:
                        found.append({"type": "unresolved", "name": ref, "value": ref})
        return found

    @staticmethod
    def _net_spec(records: list[dict[str, Any]]) -> AddressSpec:
        values: list[str] = []
        any_hit = False
        for rec in records:
            name = str(rec.get("name") or "")
            value = str(rec.get("value") or "")
            token = value or name
            if name.lower() in ANY_NAME_VALUES or value.lower() in ANY_NAME_VALUES:
                any_hit = True
            values.append(token)
        return AddressSpec(any=any_hit, values=values)

    @staticmethod
    def _port_spec(records: list[dict[str, Any]], objects: dict[str, dict[str, Any]]) -> ServiceSpec:
        spec = ServiceSpec()
        seen_ids: set[str] = set()

        def expand(rec: dict[str, Any]) -> None:
            rid = rec.get("type", "")
            for ref in rec.get("refs", []):
                if ref in seen_ids:
                    continue
                seen_ids.add(ref)
                sub = objects.get(ref)
                if sub:
                    expand(sub)
            proto = str(rec.get("protocol") or "").lower()
            port = str(rec.get("port") or "")
            if not proto and not port:
                return
            if port.lower() in ("any", ""):
                spec.any = True
                return
            if proto in ("tcp", "udp"):
                bucket = spec.protocols.setdefault(proto, [])
                if port not in bucket:
                    bucket.append(port)
            # ICMP and others are ignored for port matching

        for rec in records:
            expand(rec)
        return spec

    def _parse_rule(
        self,
        el: ET.Element,
        objects: dict[str, dict[str, Any]],
        policy: Optional[str],
        position: int,
        device: Device,
    ) -> Optional[SecurityRule]:
        name = _first_desc_text(el, "name") or f"rule-{position + 1}"
        enabled_raw = (_first_desc_text(el, "enabled") or "true").strip().lower()
        enabled = enabled_raw not in ("false", "no", "0")
        action_raw = (_first_desc_text(el, "action") or "unknown").strip().upper()

        src_zone = [r.get("name") or r.get("value") or "" for r in self._ref_values(el, "sourcezone", objects)]
        dst_zone = [r.get("name") or r.get("value") or "" for r in self._ref_values(el, "destinationzone", objects)]
        src_zone = [z for z in src_zone if z]
        dst_zone = [z for z in dst_zone if z]

        # In FMC semantics, an absent field means "Any".
        src_records = self._ref_values(el, "sourcenetwork", objects)
        dst_records = self._ref_values(el, "destinationnetwork", objects)
        port_records = self._ref_values(el, "destinationport", objects)
        src = self._net_spec(src_records) if src_records else AddressSpec(any=True, values=["any"])
        dst = self._net_spec(dst_records) if dst_records else AddressSpec(any=True, values=["any"])
        services = self._port_spec(port_records, objects) if port_records else ServiceSpec(any=True)

        evidence = [
            f"[{policy or 'policy'}] {name}: {action_raw} "
            f"src-zone={','.join(src_zone) or '-'} dst-zone={','.join(dst_zone) or '-'} "
            f"src={src.describe()} dst={dst.describe()} svc={services.describe()}"
        ]
        return SecurityRule(
            uid=f"fmc:{policy or 'policy'}:{position + 1}",
            name=name,
            action=normalize_action(action_raw),
            action_raw=action_raw,
            enabled=enabled,
            source=src,
            destination=dst,
            services=services,
            src_zone=src_zone,
            dst_zone=dst_zone,
            log=None,
            position=position,
            evidence=evidence,
            meta={"policy": policy},
        )
