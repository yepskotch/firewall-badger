from firewall_badger.parsers import parse_file


def test_parse_panos_xml_basics(examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    assert device.vendor == "paloalto"
    assert device.source_format == "panos_xml"
    assert device.version == "10.2.6"
    assert device.hostname == "pa-hq-01"
    assert device.serial == "007200000123456"
    assert len(device.security_rules) == 6
    assert len(device.nat_rules) == 1


def test_panos_xml_zones_and_interfaces(examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    zones = device.extra["zones"]
    assert zones["trust"] == ["ethernet1/1"]
    assert zones["untrust"] == ["ethernet1/2"]
    by_name = {i.name: i for i in device.interfaces}
    assert by_name["ethernet1/1"].zone == "trust"
    assert by_name["ethernet1/2"].addresses == ["203.0.113.2/29"]


def test_panos_xml_rule_normalization(examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    rules = {r.name: r for r in device.security_rules}

    allow_any = rules["Allow any"]
    assert allow_any.action == "permit"
    assert allow_any.enabled is True
    assert allow_any.source.any and allow_any.destination.any
    assert allow_any.services.any
    assert allow_any.src_zone == ["any"]

    smb = rules["SMB to DC from anywhere"]
    assert smb.services.protocols.get("tcp") == ["445"]  # custom service object resolved
    assert smb.destination.values == ["10.20.30.40/32"]  # address object resolved
    assert smb.destination.any is False
    assert smb.log is False

    rdp = rules["Legacy RDP"]
    assert rdp.services.protocols.get("tcp") == ["3389"]  # predefined service-rdp

    users = rules["Users to internet"]
    assert users.services.any is False
    assert users.services.application_default is True
    assert users.services.protocols == {}

    telnet = rules["Disabled legacy telnet"]
    assert telnet.enabled is False


def test_panos_xml_management(examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    mgmt = device.management_map
    assert mgmt["telnet"].enabled is True
    assert mgmt["snmp"].version == "v2c"
    assert mgmt["https"].enabled is None  # not configured either way
    # permitted-ip is ABSENT in this example
    assert device.extra["permitted_ip"] == []


def test_panos_xml_config_tree(examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    tree = device.extra["config"]
    assert tree["deviceconfig"]["system"]["hostname"] == "pa-hq-01"
    assert tree["deviceconfig"]["system"]["service"]["telnet"] == "yes"
    assert tree["shared"]["log-settings"]["syslog"]["siem-primary"]["server"]["srv1"]["server"] == "10.9.9.9"
