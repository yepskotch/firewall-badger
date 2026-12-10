import pytest

from firewall_badger.engine.evaluator import Evaluator
from firewall_badger.model import AddressSpec, Device, SecurityRule, ServiceSpec
from firewall_badger.rules import load_builtin_packs


@pytest.fixture(scope="module")
def packs():
    return load_builtin_packs()


def evaluate_rule(rule):
    device = Device(vendor="paloalto", source_format="panos_xml", version="12.0.0")
    device.security_rules = [rule]
    findings, _ = Evaluator(load_builtin_packs()).evaluate(device)
    return {f.rule_id for f in findings}


def make_rule(src_zone=None, dst_zone=None, protocol="tcp", ports=None, source_any=True):
    return SecurityRule(
        uid="test-rule",
        name="test rule",
        action="permit",
        source=AddressSpec(any=source_any, values=["10.0.0.1"]),
        destination=AddressSpec(values=["10.0.0.2"]),
        src_zone=src_zone or [],
        dst_zone=dst_zone or [],
        services=ServiceSpec(protocols={protocol: ports or []}),
    )


@pytest.mark.parametrize(
    "rule_id, protocol, ports",
    [
        ("COMMON-ACL-RSH-ANY", "tcp", ["512-514"]),
        ("COMMON-ACL-RPC-ANY", "udp", [111]),
        ("COMMON-ACL-RSYNC-ANY", "tcp", [873]),
        ("COMMON-ACL-X11-ANY", "tcp", ["6000-6005"]),
        ("COMMON-ACL-IPMI-ANY", "udp", [623]),
        ("COMMON-ACL-MEMCACHED-ANY", "udp", [11211]),
        ("COMMON-ACL-ELASTICSEARCH-ANY", "tcp", [9200]),
        ("COMMON-ACL-COUCHDB-ANY", "tcp", [5984]),
        ("COMMON-ACL-ETCD-ANY", "tcp", [2379]),
        ("COMMON-ACL-KUBELET-ANY", "tcp", [10250]),
        ("COMMON-ACL-JMX-ANY", "tcp", [1099]),
        ("COMMON-ACL-PROXY-ANY", "tcp", [3128]),
        ("COMMON-ACL-NETBIOS-UDP-ANY", "udp", [137, 138]),
    ],
)
def test_new_service_checks_match_explicit_ports(rule_id, protocol, ports):
    assert rule_id in evaluate_rule(make_rule(protocol=protocol, ports=ports))


def test_service_checks_do_not_fire_for_wildcard_service():
    rule = make_rule()
    rule.destination.any = True
    rule.services.any = True
    ids = evaluate_rule(rule)
    assert "COMMON-ACL-ANY-ANY" in ids
    assert not any(id_.startswith(("COMMON-ACL-RSYNC", "COMMON-ACL-X11", "COMMON-ACL-ETCD")) for id_ in ids)


def test_untrusted_management_inbound_requires_internal_destination():
    ids = evaluate_rule(make_rule(src_zone=["untrust"], dst_zone=["dmz"], ports=[22]))
    assert "COMMON-ACL-UNTRUSTED-MGMT-INBOUND" in ids
    ids = evaluate_rule(make_rule(src_zone=["untrust"], dst_zone=["untrust"], ports=[22]))
    assert "COMMON-ACL-UNTRUSTED-MGMT-INBOUND" not in ids
    ids = evaluate_rule(make_rule(ports=[22]))
    assert "COMMON-ACL-UNTRUSTED-MGMT-INBOUND" not in ids


def test_untrusted_smb_direction():
    ids = evaluate_rule(make_rule(src_zone=["untrust"], dst_zone=["dmz"], ports=[445]))
    assert "PA-RULE-UNTRUST-SMB" in ids
    ids = evaluate_rule(make_rule(src_zone=["untrust"], dst_zone=["untrust"], ports=[445]))
    assert "PA-RULE-UNTRUST-SMB" not in ids


def test_egress_file_transfer_and_proxy():
    ids = evaluate_rule(make_rule(src_zone=["trust"], dst_zone=["internet"], ports=[873]))
    assert "COMMON-ACL-EGRESS-FILE-TRANSFER" in ids
    ids = evaluate_rule(make_rule(src_zone=["trust"], dst_zone=["internet"], ports=[3128]))
    assert "COMMON-ACL-EGRESS-PROXY" in ids
    ids = evaluate_rule(make_rule(src_zone=["trust"], dst_zone=["internet"], ports=[443]))
    assert "COMMON-ACL-EGRESS-FILE-TRANSFER" not in ids
    assert "COMMON-ACL-EGRESS-PROXY" not in ids
