from firewall_badger.parsers import parse_file


def test_parse_panos_set_basics(examples_dir):
    device = parse_file(examples_dir / "panos_config.set")
    assert device.vendor == "paloalto"
    assert device.source_format == "panos_set"
    assert device.version == "10.2.6"
    assert device.hostname == "pa-hq-02"


def test_panos_set_rules(examples_dir):
    device = parse_file(examples_dir / "panos_config.set")
    rules = {r.name: r for r in device.security_rules}
    assert len(rules) == 3

    allow_any = rules["Allow any"]
    assert allow_any.source.any and allow_any.destination.any and allow_any.services.any
    assert allow_any.action == "permit"

    smb = rules["SMB to DC from anywhere"]
    assert smb.services.protocols.get("tcp") == ["445"]
    assert smb.destination.values == ["10.20.30.40/32"]
    assert smb.log is False

    users = rules["Users to internet"]
    assert users.services.application_default is True


def test_panos_set_management(examples_dir):
    device = parse_file(examples_dir / "panos_config.set")
    mgmt = device.management_map
    assert mgmt["telnet"].enabled is True
    assert mgmt["snmp"].version == "v2c"
    # permitted-ip IS present here (negative case for the any-access check)
    assert device.extra["permitted_ip"] == ["10.10.0.0/16"]


def test_panos_set_service_objects(examples_dir):
    device = parse_file(examples_dir / "panos_config.set")
    svc = device.extra["service_objects"]
    assert svc["svc-smb-445"] == {"tcp": ["445"]}
    assert svc["svc-telnet-23"] == {"tcp": ["23"]}
