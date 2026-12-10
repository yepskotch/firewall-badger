import pytest

from firewall_badger.engine.evaluator import Evaluator
from firewall_badger.model import AddressSpec, Device, SecurityRule, ServiceSpec
from firewall_badger.parsers import parse_file


@pytest.fixture(scope="module")
def packs(cve_packs):
    return cve_packs


def finding_ids(findings):
    return {f.rule_id for f in findings}


def test_panos_xml_findings(packs, examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    findings, warnings = Evaluator(packs).evaluate(device)
    ids = finding_ids(findings)

    assert "COMMON-ACL-ANY-ANY" in ids
    assert "COMMON-ACL-SMB-ANY" in ids
    assert "COMMON-ACL-RDP-ANY" in ids
    assert "COMMON-ACL-FTP-ANY" in ids
    # Broad any/any rules must not generate port-specific findings.
    assert "COMMON-ACL-HTTP-ANY" not in ids
    assert "COMMON-ACL-TELNET-ANY" not in ids
    assert "PA-MGMT-PERMITTED-IP-ANY" in ids
    assert "PA-MGMT-TELNET" in ids
    assert "PA-MGMT-SNMP-V2C" in ids
    assert "PA-RULE-NO-LOG" in ids
    # 10.2.6 < fixed 10.2.9-h1 for CVE-2024-3400
    assert "PA-CVE-2024-3400" in ids
    assert "PA-CVE-2024-0012" in ids
    # NTP/banner/syslog are configured -> no findings
    assert "PA-NTP-MISSING" not in ids
    assert "PA-LOGIN-BANNER-MISSING" not in ids
    assert "PA-SYSLOG-MISSING" not in ids

    # Severity ordering: first finding must be a critical
    assert findings[0].severity == "critical"


def test_panos_set_findings(packs, examples_dir):
    device = parse_file(examples_dir / "panos_config.set")
    findings, _ = Evaluator(packs).evaluate(device)
    ids = finding_ids(findings)

    assert "COMMON-ACL-ANY-ANY" in ids
    assert "COMMON-ACL-SMB-ANY" in ids
    assert "PA-MGMT-TELNET" in ids
    assert "PA-MGMT-SNMP-V2C" in ids
    # permitted-ip IS configured -> management-any check must not fire
    assert "PA-MGMT-PERMITTED-IP-ANY" not in ids


def test_ftd_findings(packs, examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    findings, _ = Evaluator(packs).evaluate(device)
    ids = finding_ids(findings)

    assert "COMMON-ACL-ANY-ANY" in ids
    assert "COMMON-ACL-SMB-ANY" in ids
    assert "COMMON-ACL-RDP-ANY" in ids
    assert "FTD-SSH-ANY" in ids
    assert "FTD-SNMP-V2C" in ids
    assert "FTD-RULE-NO-LOG" in ids
    assert "FTD-SAME-SECURITY-INTRA" in ids
    assert "FTD-CVE-2024-20353" in ids  # 7.2.3 < 7.2.5
    assert "FTD-CVE-2023-20269" in ids  # 7.2.3 < 7.2.4
    # logging IS enabled -> no logging finding
    assert "FTD-LOGGING-DISABLED" not in ids
    assert "FTD-TELNET-ENABLED" not in ids


def test_fmc_version_not_affected(packs, tmp_path):
    from conftest import load_fmc_module
    from firewall_badger.parsers import parse_bytes

    module = load_fmc_module()
    data = (tmp_path / "s.tar")
    module.main(str(data))
    device = parse_bytes(data.read_bytes(), fmt="fmc_bundle")
    findings, _ = Evaluator(packs).evaluate(device)
    ids = finding_ids(findings)
    # The curated CVE-2024-20353 entry (first fixed in 7.4.1) must not fire for
    # 7.4.2. NVD-derived rules may legitimately flag *other* CVEs against 7.4.2,
    # so only assert on this specific curated rule rather than the whole prefix.
    assert "FTD-CVE-2024-20353" not in ids
    assert "COMMON-ACL-ANY-ANY" in ids
    assert "COMMON-ACL-HTTP-ANY" in ids


def test_version_unknown_auto_finding(packs):
    device = Device(vendor="paloalto", source_format="panos_set")
    findings, _ = Evaluator(packs).evaluate(device)
    assert "GEN-VERSION-UNKNOWN" in finding_ids(findings)


def test_findings_carry_report_categories(packs, examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    findings, _ = Evaluator(packs).evaluate(device)
    by_id = {f.rule_id: f for f in findings}
    assert by_id["COMMON-ACL-ANY-ANY"].category == "filter"
    assert by_id["PA-MGMT-TELNET"].category == "config"
    assert by_id["PA-CVE-2024-3400"].category == "version"

    unknown = Device(vendor="paloalto", source_format="panos_set")
    findings, _ = Evaluator(packs).evaluate(unknown)
    assert next(f for f in findings if f.rule_id == "GEN-VERSION-UNKNOWN").category == "version"


def test_filter_check_targets_disabled_rules(packs):
    device = Device(vendor="paloalto", source_format="panos_set")
    device.security_rules.append(
        SecurityRule(
            uid="r1",
            name="disabled any any",
            action="permit",
            enabled=False,
            source=AddressSpec(any=True),
            destination=AddressSpec(any=True),
            services=ServiceSpec(any=True),
        )
    )
    findings, _ = Evaluator(packs).evaluate(device)
    assert "COMMON-ACL-ANY-ANY" not in finding_ids(findings)


def test_vendor_pack_isolation(packs):
    # PA packs must not run against FTD devices and vice versa
    device = Device(vendor="cisco_ftd", source_format="ftd_cli")
    findings, _ = Evaluator(packs).evaluate(device)
    assert not [f for f in findings if f.rule_id.startswith("PA-")]


def test_affected_upto_flags_known_affected_versions(tmp_path):
    import yaml

    from firewall_badger.rules import load_pack

    doc = {
        "schema_version": 1,
        "pack": {"name": "Test", "vendor": "paloalto"},
        "rules": [
            {
                "id": "TEST-UPTO",
                "type": "version",
                "title": "enumerated affected versions",
                "severity": "high",
                "match": {},
                "cves": [{"id": "CVE-2099-1234"}],
                "affected": [{"lines": ["7.2"], "affected_upto": "7.2.4"}],
            }
        ],
    }
    path = tmp_path / "test.yaml"
    path.write_text(yaml.safe_dump(doc))
    pack = load_pack(path)

    affected = Device(vendor="paloalto", source_format="panos_set", version="7.2.3")
    findings, _ = Evaluator([pack]).evaluate(affected)
    assert "TEST-UPTO" in finding_ids(findings)

    finding = next(f for f in findings if f.rule_id == "TEST-UPTO")
    assert "releases up to 7.2.4" in finding.evidence[0].summary
    assert "Known vulnerable up to: 7.2.4" in finding.evidence[0].lines
    assert "Installed version: 7.2.3" in finding.evidence[0].lines

    fixed = Device(vendor="paloalto", source_format="panos_set", version="7.2.5")
    findings, _ = Evaluator([pack]).evaluate(fixed)
    assert "TEST-UPTO" not in finding_ids(findings)

    other_line = Device(vendor="paloalto", source_format="panos_set", version="7.3.0")
    findings, _ = Evaluator([pack]).evaluate(other_line)
    assert "TEST-UPTO" not in finding_ids(findings)


@pytest.mark.parametrize(
    "spec, expected",
    [
        (ServiceSpec(any=True), False),
        (ServiceSpec(protocols={"tcp": []}), False),
        (ServiceSpec(application_default=True), False),
        (ServiceSpec(unresolved=["docker-api"]), False),
        (ServiceSpec(protocols={"tcp": ["2370-2380"]}), True),
        (ServiceSpec(protocols={"tcp": ["2375"]}), True),
        (ServiceSpec(protocols={"udp": ["2375"]}), False),
        (ServiceSpec(protocols={"tcp": ["80"]}), False),
    ],
)
def test_service_match_requires_explicit_ports(spec, expected):
    assert Evaluator([])._service_match(spec, {"protocol": "tcp", "ports": [2375]}) is expected
