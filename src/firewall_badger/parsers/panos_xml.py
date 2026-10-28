"""PAN-OS XML configuration export parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Optional, Union

from ..model import Device
from .base import ParseError, Parser, decode_text
from .paos_common import device_from_tree, xml_to_tree


class PanosXmlParser(Parser):
    vendor = "paloalto"
    format_name = "panos_xml"

    def parse(self, data: Union[bytes, str], source_file: Optional[str] = None) -> Device:
        text = decode_text(data)
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ParseError(f"not valid XML: {exc}") from exc
        if root.tag != "config":
            raise ParseError(f"unexpected XML root element <{root.tag}>; expected PAN-OS <config>")

        version = root.get("version")
        tree = xml_to_tree(root)
        if not isinstance(tree, dict):
            raise ParseError("unexpected XML structure")

        devices_tree = tree.get("devices")
        if not isinstance(devices_tree, dict) or not devices_tree:
            device = device_from_tree({"config": tree}, source_format=self.format_name, source_file=source_file, version=version)
            device.warnings.append("no <devices> section found; parsed a mostly-empty configuration")
            return device

        # Analyze the first device entry; warn about the rest.
        serial, dev_tree = next(iter(devices_tree.items()))
        if not isinstance(dev_tree, dict):
            dev_tree = {}
        extra_devices = [k for k in devices_tree.keys() if k != serial]
        if extra_devices:
            pass  # warning added below once we have the device object

        sub_tree = {
            "deviceconfig": dev_tree.get("deviceconfig") or {},
            "network": dev_tree.get("network") or {},
            "vsys": dev_tree.get("vsys") or {},
            "shared": tree.get("shared") or {},
            "service": tree.get("service") or {},
            "address": tree.get("address") or {},
        }
        device = device_from_tree(
            sub_tree, source_format=self.format_name, source_file=source_file, version=version
        )
        if serial and serial.lower() not in ("localhost",) and not serial.startswith("@"):
            device.serial = serial
        if extra_devices:
            device.warnings.append(
                f"configuration contains {len(extra_devices) + 1} device entries; "
                f"only '{serial}' was analyzed"
            )
        device.extra["config"] = sub_tree
        return device
