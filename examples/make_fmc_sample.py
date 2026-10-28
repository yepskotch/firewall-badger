#!/usr/bin/env python3
"""Generate a synthetic (unencrypted) FMC Configuration Export bundle.

The layout mimics the tar-of-XML structure produced by FMC's
Configuration Export feature (System > Tools > Import/Export). Element
names are deliberately generic, exercising the lenient mapping in
firewall_badger.parsers.fmc_bundle.

Usage:  python3 examples/make_fmc_sample.py [output.tar]
"""

from __future__ import annotations

import io
import sys
import tarfile
from pathlib import Path

DEVICE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<deviceRecords>
  <device>
    <name>ftd-dc01</name>
    <model>FPR-4115</model>
    <serialNumber>FCH2046ZZ99</serialNumber>
    <swVersion>7.4.2</swVersion>
  </device>
</deviceRecords>
"""

NETWORK_OBJECTS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<objects>
  <entry id="obj-any" type="NetworkObject">
    <name>Any</name>
    <value>0.0.0.0/0</value>
  </entry>
  <entry id="obj-web1" type="HostObject">
    <name>web-01</name>
    <value>10.30.0.11</value>
  </entry>
  <entry id="obj-dc1" type="HostObject">
    <name>dc-01</name>
    <value>10.30.0.5</value>
  </entry>
</objects>
"""

ZONES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<objects>
  <entry id="zone-outside" type="SecurityZone"><name>outside</name></entry>
  <entry id="zone-dmz" type="SecurityZone"><name>dmz</name></entry>
  <entry id="zone-inside" type="SecurityZone"><name>inside</name></entry>
</objects>
"""

PORTS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<objects>
  <entry id="port-http" type="ProtocolPortObject">
    <name>TCP-80</name>
    <protocol>tcp</protocol>
    <port>80</port>
  </entry>
  <entry id="port-smb" type="ProtocolPortObject">
    <name>TCP-445</name>
    <protocol>tcp</protocol>
    <port>445</port>
  </entry>
</objects>
"""

ACP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<policies>
  <accessPolicy name="Global ACP">
    <rules>
      <accessRule>
        <name>Internet to web tier</name>
        <enabled>true</enabled>
        <action>ALLOW</action>
        <sourceZones><securityZones><objectId>zone-outside</objectId></securityZones></sourceZones>
        <destinationZones><securityZones><objectId>zone-dmz</objectId></securityZones></destinationZones>
        <sourceNetworks><networks><objectId>obj-any</objectId></networks></sourceNetworks>
        <destinationNetworks><networks><objectId>obj-web1</objectId></networks></destinationNetworks>
        <destinationPorts><ports><objectId>port-http</objectId></ports></destinationPorts>
      </accessRule>
      <accessRule>
        <name>Troubleshooting any-any</name>
        <enabled>true</enabled>
        <action>ALLOW</action>
      </accessRule>
      <accessRule>
        <name>SMB to DC</name>
        <enabled>true</enabled>
        <action>ALLOW</action>
        <sourceNetworks><networks><objectId>obj-any</objectId></networks></sourceNetworks>
        <destinationNetworks><networks><objectId>obj-dc1</objectId></networks></destinationNetworks>
        <destinationPorts><ports><objectId>port-smb</objectId></ports></destinationPorts>
      </accessRule>
      <accessRule>
        <name>Deny all (implicit catch)</name>
        <enabled>true</enabled>
        <action>DENY</action>
        <sourceZones><securityZones><objectId>zone-outside</objectId></securityZones></sourceZones>
      </accessRule>
    </rules>
  </accessPolicy>
</policies>
"""

MANIFEST_XML = """<?xml version="1.0" encoding="UTF-8"?>
<exportManifest>
  <serverVersion>7.4.1</serverVersion>
  <exportTime>2026-01-15T09:30:00Z</exportTime>
</exportManifest>
"""


def build_members() -> list[tuple[str, bytes]]:
    return [
        ("export/manifest.xml", MANIFEST_XML.encode()),
        ("export/devices/deviceRecords.xml", DEVICE_XML.encode()),
        ("export/objects/networkObjects.xml", NETWORK_OBJECTS_XML.encode()),
        ("export/objects/securityZones.xml", ZONES_XML.encode()),
        ("export/objects/portObjects.xml", PORTS_XML.encode()),
        ("export/policies/accessPolicy.xml", ACP_XML.encode()),
    ]


def main(out_path: str = "fmc_export_sample.tar") -> Path:
    out = Path(out_path)
    with tarfile.open(out, mode="w") as tf:
        for name, blob in build_members():
            info = tarfile.TarInfo(name=name)
            info.size = len(blob)
            tf.addfile(info, io.BytesIO(blob))
    print(f"wrote {out}")
    return out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).parent / "fmc_export_sample.tar")
    main(target)
