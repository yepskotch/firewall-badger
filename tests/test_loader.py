from pathlib import Path

import pytest

from firewall_badger.rules import RulePackError, builtin_pack_paths, load_builtin_packs, load_pack, validate_pack_data


def test_builtin_packs_load_and_validate():
    names = {Path(str(p)).name for p in builtin_pack_paths()}
    assert {"common.yaml", "cisco_ftd.yaml", "paloalto.yaml"} <= names
    # generated CVE data lives in its own per-vendor packs
    assert {"cisco_ftd-cve.yaml", "paloalto-cve.yaml"} <= names

    packs = load_builtin_packs()
    by_name = {p.name: p for p in packs}
    assert set(by_name) >= {
        "Common",
        "Cisco FTD",
        "Palo Alto PAN-OS",
        "Cisco FTD CVE data",
        "Palo Alto PAN-OS CVE data",
    }
    for pack in packs:
        assert pack.rules, f"pack {pack.name} has no rules"
        ids = [r.id for r in pack.rules]
        assert len(ids) == len(set(ids)), f"duplicate ids in {pack.name}"
        if pack.source.endswith("-cve.yaml"):
            assert pack.data_as_of, f"CVE pack {pack.name} must declare data_as_of"


def test_common_pack_applies_to_all_vendors():
    packs = load_builtin_packs()
    common = [p for p in packs if p.vendor == "common"]
    assert common, "expected a common pack"


def test_validate_bad_operator():
    bad = {
        "schema_version": 1,
        "pack": {"name": "X", "vendor": "paloalto"},
        "rules": [
            {
                "id": "TEST-BAD-OP",
                "type": "config",
                "title": "bad",
                "severity": "low",
                "match": {"path": "a.b", "operator": "frobnicate"},
            }
        ],
    }
    issues = validate_pack_data(bad)
    assert any("frobnicate" in i for i in issues)


def test_validate_duplicate_ids():
    rule = {
        "id": "DUP-ID",
        "type": "config",
        "title": "x",
        "severity": "low",
        "match": {"path": "a.b", "operator": "exists"},
    }
    bad = {"schema_version": 1, "pack": {"name": "X", "vendor": "paloalto"}, "rules": [rule, dict(rule)]}
    issues = validate_pack_data(bad)
    assert any("duplicate rule id" in i for i in issues)


def test_validate_version_rule_accepts_affected_upto():
    good = {
        "schema_version": 1,
        "pack": {"name": "X", "vendor": "paloalto"},
        "rules": [
            {
                "id": "TEST-UPTO-OK",
                "type": "version",
                "title": "x",
                "severity": "high",
                "cves": [{"id": "CVE-2020-1234"}],
                "affected": [{"lines": ["7.2"], "affected_upto": "7.2.4"}],
            }
        ],
    }
    assert validate_pack_data(good) == []


def test_validate_version_rule_rejects_both_bounds():
    bad = {
        "schema_version": 1,
        "pack": {"name": "X", "vendor": "paloalto"},
        "rules": [
            {
                "id": "TEST-BOTH",
                "type": "version",
                "title": "x",
                "severity": "high",
                "cves": [{"id": "CVE-2020-1234"}],
                "affected": [{"lines": ["7.2"], "fixed_in": "7.2.5", "affected_upto": "7.2.4"}],
            }
        ],
    }
    issues = validate_pack_data(bad)
    assert any("cannot have both" in issue for issue in issues)


def test_validate_version_rule_needs_fixed_or_eol():
    bad = {
        "schema_version": 1,
        "pack": {"name": "X", "vendor": "cisco_ftd"},
        "rules": [
            {
                "id": "TEST-VER",
                "type": "version",
                "title": "x",
                "severity": "high",
                "cves": [{"id": "CVE-2020-1234"}],
                "affected": [{"lines": ["7.2"]}],  # no fixed_in, not eol
            }
        ],
    }
    issues = validate_pack_data(bad)
    assert any("fixed_in" in i for i in issues)


def test_load_pack_raises_rulepack_error(tmp_path):
    import yaml

    p = tmp_path / "broken.yaml"
    p.write_text(yaml.safe_dump({"schema_version": 1, "pack": {"name": "X"}, "rules": []}))
    with pytest.raises(RulePackError):
        load_pack(p)


def test_yaml_type_coercion_caught(tmp_path):
    # The classic YAML foot-gun: YAML parses 7.10 as float 7.1, silently
    # corrupting version comparisons. The schema requires strings for
    # version fields, so this must be rejected at load time.
    bad = {
        "schema_version": 1,
        "pack": {"name": "X", "vendor": "cisco_ftd"},
        "rules": [
            {
                "id": "TEST-VER-TYPE",
                "type": "version",
                "title": "x",
                "severity": "high",
                "cves": [{"id": "CVE-2020-1234"}],
                "affected": [{"lines": ["7.2"], "fixed_in": 7.20}],  # float, not string
            }
        ],
    }
    issues = validate_pack_data(bad)
    assert issues, "float fixed_in must be rejected"
    assert any("fixed_in" in i for i in issues)
