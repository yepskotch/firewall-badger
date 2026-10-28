from firewall_badger.parsers import parse_file


def test_ftd_identity(examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    assert device.vendor == "cisco_ftd"
    assert device.version == "7.2.3"
    assert device.model == "FPR-4115"
    assert device.serial == "FCH2046A1B2"
    assert device.hostname == "ftd-hq-01"


def test_ftd_acl_rules(examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    rules = device.security_rules
    assert len(rules) == 4

    any_any = rules[0]
    assert any_any.name == "Trust all traffic (demo)"  # from remark line
    assert any_any.source.any and any_any.destination.any and any_any.services.any
    assert any_any.action == "permit"

    smb = rules[1]
    assert smb.source.any
    assert not smb.destination.any
    assert smb.destination.values == ["10.20.30.40/32"]
    assert smb.services.protocols.get("tcp") == ["445", "137-139"]  # service group resolved

    rdp = rules[2]
    assert rdp.source.any and rdp.destination.any
    assert rdp.services.protocols.get("tcp") == ["3389"]
    assert rdp.log is False  # `event no-log`

    web = rules[3]
    assert web.source.any is False
    assert "10.20.0.0/16" in web.source.values
    assert web.destination.any
    assert web.services.protocols.get("tcp") == ["80"]


def test_ftd_management(examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    extra = device.extra
    assert extra["ssh"]["any_source"] is True
    assert extra["ssh"]["version"] == "v2"
    assert extra["snmp"]["version"] == "v2c"
    assert extra["snmp"]["enabled"] is True
    assert extra["logging"]["enabled"] is True
    assert extra["same_security"]["intra"] is True
    assert extra["same_security"]["inter"] is False
    assert extra["banner"]["motd"] == ["Authorized access only!", "All activity is monitored."]
    assert extra["aaa"]["authentication"] is True

    mgmt = device.management_map
    assert mgmt["ssh"].enabled is True
    assert mgmt["telnet"].enabled is False
    assert mgmt["snmp"].version == "v2c"


def test_ftd_interfaces(examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    ifaces = {i.name: i for i in device.interfaces}
    assert set(ifaces) == {"Ethernet1/1", "Ethernet1/2"}
    assert ifaces["Ethernet1/1"].zone == "inside"
    assert ifaces["Ethernet1/1"].addresses == ["10.20.0.2/24"]
    assert ifaces["Ethernet1/2"].security_level == 0
