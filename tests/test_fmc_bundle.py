from firewall_badger.parsers import parse_bytes

from conftest import load_fmc_module


def build_bundle(tmp_path):
    module = load_fmc_module()
    out = tmp_path / "sample.tar"
    module.main(str(out))
    return out.read_bytes()


def test_fmc_device_identity(tmp_path):
    data = build_bundle(tmp_path)
    device = parse_bytes(data, fmt="fmc_bundle", source_file="sample.tar")
    assert device.vendor == "cisco_ftd"
    assert device.version == "7.4.2"
    assert device.model == "FPR-4115"
    assert device.serial == "FCH2046ZZ99"
    assert device.hostname == "ftd-dc01"


def test_fmc_rules(tmp_path):
    data = build_bundle(tmp_path)
    device = parse_bytes(data, fmt="fmc_bundle")
    rules = device.security_rules
    assert len(rules) == 4

    web = rules[0]
    assert web.name == "Internet to web tier"
    assert web.action == "permit"
    assert web.src_zone == ["outside"]  # zone object resolved by id
    assert web.dst_zone == ["dmz"]
    assert web.source.any is True  # 'Any' object
    assert web.destination.values == ["10.30.0.11"]
    assert web.services.protocols.get("tcp") == ["80"]

    any_any = rules[1]
    # Absent fields mean Any in FMC semantics
    assert any_any.source.any and any_any.destination.any and any_any.services.any

    smb = rules[2]
    assert smb.source.any
    assert smb.services.protocols.get("tcp") == ["445"]

    deny = rules[3]
    assert deny.action == "deny"


def test_fmc_rejects_non_archive():
    import pytest
    from firewall_badger.parsers import ParseError

    with pytest.raises(ParseError):
        parse_bytes(b"this is definitely not an archive", fmt="fmc_bundle")
