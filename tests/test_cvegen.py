import yaml

from firewall_badger.cvegen import generate, sources

PAN_PREFIX = "cpe:2.3:o:paloaltonetworks:pan-os"


def cve_with_range(
    cve_id="CVE-2024-9999",
    end="10.2.9-h1",
    start="10.2.0",
    product="pan-os",
    criteria_extra=None,
):
    matches = [
        {
            "criteria": f"cpe:2.3:a:palo_alto_networks:{product}:*:*:*:*:*:*:*:*",
            "versionStartIncluding": start,
            "versionEndExcluding": end,
            "vulnerable": True,
        }
    ]
    if criteria_extra:
        matches.extend(criteria_extra)
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "A test vulnerability in PAN-OS."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
        "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }


def cve_with_enumerated_versions(cve_id="CVE-2024-7777", versions=("7.2.1", "7.2.3", "7.3.0")):
    matches = [
        {
            "criteria": f"cpe:2.3:a:palo_alto_networks:pan-os:{version}:*:*:*:*:*:*:*",
            "vulnerable": True,
        }
        for version in versions
    ]
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": "Enumerated-version test CVE."}],
        "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }


def test_parse_kev():
    payload = {"vulnerabilities": [{"cveID": "CVE-2024-3400"}, {"cveID": "CVE-2024-0012"}]}
    assert set(sources.parse_kev(payload)) == {"CVE-2024-3400", "CVE-2024-0012"}


def test_affected_ranges_single_line():
    affected, warnings = sources.affected_ranges(cve_with_range(), ["pan-os"])
    assert affected == [{"lines": ["10.2"], "fixed_in": "10.2.9-h1"}]
    assert warnings == []


def test_affected_ranges_other_products_ignored():
    extra = [
        {
            "criteria": "cpe:2.3:o:palo_alto_networks:pan-os_firmware:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "1.0",
            "vulnerable": True,
        }
    ]
    affected, _ = sources.affected_ranges(cve_with_range(criteria_extra=extra), ["pan-os"])
    assert affected == [{"lines": ["10.2"], "fixed_in": "10.2.9-h1"}]


def test_affected_ranges_spanning_lines_skipped():
    affected, warnings = sources.affected_ranges(
        cve_with_range(start="9.1.0", end="10.2.9-h1"), ["pan-os"]
    )
    assert affected == []
    assert any("spans release lines" in w for w in warnings)


def test_affected_ranges_no_upper_bound_skipped():
    cve = {
        "id": "CVE-2024-9998",
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "criteria": "cpe:2.3:a:palo_alto_networks:pan-os:-:*:*:*:*:*:*:*",
                                "vulnerable": True,
                            }
                        ]
                    }
                ]
            }
        ],
    }
    affected, warnings = sources.affected_ranges(cve, ["pan-os"])
    assert affected == []
    assert any("without version information" in w for w in warnings)


def test_lowest_fixed_version_wins_per_line():
    extra = [
        {
            "criteria": "cpe:2.3:a:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "10.2.0",
            "versionEndExcluding": "10.2.4",
            "vulnerable": True,
        }
    ]
    affected, _ = sources.affected_ranges(cve_with_range(criteria_extra=extra), ["pan-os"])
    # lowest fixed (widest flagged range) is kept for safety
    assert affected == [{"lines": ["10.2"], "fixed_in": "10.2.4"}]


def test_enumerated_versions_become_affected_upto():
    affected, _ = sources.affected_ranges(cve_with_enumerated_versions(), ["pan-os"])
    assert affected == [
        {"lines": ["7.2"], "affected_upto": "7.2.3"},  # highest enumerated on the line
        {"lines": ["7.3"], "affected_upto": "7.3.0"},
    ]


def test_range_beats_enumerated_on_same_line():
    cve = cve_with_enumerated_versions(versions=("7.2.1", "7.2.3"))
    cve["configurations"][0]["nodes"][0]["cpeMatch"].append(
        {
            "criteria": "cpe:2.3:a:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "7.2.0",
            "versionEndExcluding": "7.2.5",
            "vulnerable": True,
        }
    )
    affected, _ = sources.affected_ranges(cve, ["pan-os"])
    assert affected == [{"lines": ["7.2"], "fixed_in": "7.2.5"}]


def test_nested_configuration_children_are_walked():
    cve = {
        "id": "CVE-2024-6666",
        "configurations": [
            {
                "nodes": [
                    {
                        "operator": "AND",
                        "children": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "10.2.0",
                                        "versionEndExcluding": "10.2.9",
                                        "vulnerable": True,
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ],
    }
    affected, _ = sources.affected_ranges(cve, ["pan-os"])
    assert affected == [{"lines": ["10.2"], "fixed_in": "10.2.9"}]


def test_unparsable_versions_skipped():
    affected, warnings = sources.affected_ranges(
        cve_with_enumerated_versions(versions=("9.12(4)14",)), ["pan-os"]
    )
    assert affected == []
    assert any("unsupported enumerated version" in w for w in warnings)


def test_build_rule_shape():
    rule, warnings = sources.build_rule(cve_with_range(), ["pan-os"], "PA", "2026-10-28")
    assert warnings == []
    assert rule["id"] == "PA-CVE-2024-9999"
    assert rule["type"] == "version"
    assert rule["severity"] == "critical"  # CVSS 9.8
    assert rule["cves"][0]["cvss"] == 9.8
    assert rule["cves"][0]["retrieved"] == "2026-10-28"
    assert rule["cves"][0]["source"].endswith("CVE-2024-9999")
    assert rule["affected"] == [{"lines": ["10.2"], "fixed_in": "10.2.9-h1"}]


def test_build_rule_without_ranges_returns_none():
    rule, warnings = sources.build_rule({"id": "CVE-2024-0001"}, ["pan-os"], "PA", "2026-10-28")
    assert rule is None
    assert warnings


def test_merge_preserves_curated_and_replaces_same_id():
    existing = [
        {"id": "PA-CVE-CURATED", "title": "curated entry"},
        {"id": "PA-CVE-2024-3400", "title": "old version"},
    ]
    generated = [{"id": "PA-CVE-2024-3400", "title": "new from NVD"}]
    merged = generate.merge_rules(existing, generated)
    ids = [rule["id"] for rule in merged]
    assert ids == ["PA-CVE-2024-3400", "PA-CVE-CURATED"]
    assert merged[0]["title"] == "new from NVD"


def test_merge_keeps_curated_entry_when_it_is_more_precise():
    curated = {
        "id": "PA-CVE-2024-3400",
        "title": "curated",
        "affected": [{"lines": ["10.2"], "fixed_in": "10.2.9-h1"}],
    }
    nvd_upto = {
        "id": "PA-CVE-2024-3400",
        "title": "from nvd",
        "affected": [{"lines": ["10.2"], "affected_upto": "10.2.8"}],
    }
    merged = generate.merge_rules([curated], [nvd_upto])
    assert merged[0]["title"] == "curated"


def test_merge_prefers_generated_when_equally_or_more_precise():
    curated = {
        "id": "PA-CVE-2024-0012",
        "title": "curated",
        "affected": [{"lines": ["10.2"], "fixed_in": "10.2.12-h2"}],
    }
    nvd_fixed = {
        "id": "PA-CVE-2024-0012",
        "title": "from nvd",
        "affected": [
            {"lines": ["10.2"], "fixed_in": "10.2.12-h2"},
            {"lines": ["11.0"], "fixed_in": "11.0.5-h1"},
        ],
    }
    merged = generate.merge_rules([curated], [nvd_fixed])
    assert merged[0]["title"] == "from nvd"


def test_write_pack_validates_and_sets_metadata(tmp_path):
    rule, _ = sources.build_rule(cve_with_range(), ["pan-os"], "PA", "2026-10-28")
    path = tmp_path / "paloalto-cve.yaml"
    generate.write_pack(path, "paloalto", [rule], "2026-10-28")

    from firewall_badger.rules import load_pack

    pack = load_pack(path)  # full schema + semantic validation
    assert pack.vendor == "paloalto"
    assert pack.data_as_of == "2026-10-28"
    assert pack.version == "2026.10.28"
    assert len(pack.rules) == 1
    assert pack.rules[0].id == "PA-CVE-2024-9999"


def test_write_pack_accepts_affected_upto(tmp_path):
    rule, _ = sources.build_rule(
        cve_with_enumerated_versions(), ["pan-os"], "PA", "2026-10-28"
    )
    path = tmp_path / "paloalto-cve.yaml"
    generate.write_pack(path, "paloalto", [rule], "2026-10-28")
    from firewall_badger.rules import load_pack

    pack = load_pack(path)
    assert pack.rules[0].affected[0]["affected_upto"] == "7.2.3"


def test_refresh_merges_and_flags_kev(tmp_path, monkeypatch):
    out = tmp_path / "out"
    # seed an existing curated pack that must survive the refresh
    curated, _ = sources.build_rule(
        cve_with_range(cve_id="CVE-2020-0001", start="9.1.0", end="9.1.9"),
        ["pan-os"], "PA", "2026-01-01",
    )
    generate.write_pack(out / "paloalto-cve.yaml", "paloalto", [curated], "2026-01-01")

    monkeypatch.setattr(generate, "fetch_kev", lambda: {"CVE-2024-9999": {"cveID": "CVE-2024-9999"}})
    monkeypatch.setattr(generate, "fetch_nvd", lambda *a, **k: [cve_with_range()])

    results = generate.refresh(
        out,
        cpe_prefixes={"paloalto": [PAN_PREFIX]},
        today="2026-10-28",
        log=lambda _msg: None,
    )
    assert results["paloalto"]["generated"] == 1
    assert results["paloalto"]["kept"] == 1

    doc = yaml.safe_load((out / "paloalto-cve.yaml").read_text())
    ids = [rule["id"] for rule in doc["rules"]]
    assert "PA-CVE-2020-0001" in ids  # curated entry preserved
    assert "PA-CVE-2024-9999" in ids  # new NVD entry added
    new_rule = next(r for r in doc["rules"] if r["id"] == "PA-CVE-2024-9999")
    assert new_rule["cves"][0]["kev"] is True
    assert doc["pack"]["data_as_of"] == "2026-10-28"


def test_refresh_merges_multiple_cpe_prefixes(tmp_path, monkeypatch):
    out = tmp_path / "out"
    calls = []

    def fake_fetch(prefix, api_key=None):
        calls.append(prefix)
        if prefix.endswith("b"):
            return [cve_with_range(cve_id="CVE-2024-1111")]
        return [cve_with_range(cve_id="CVE-2024-2222")]

    monkeypatch.setattr(generate, "fetch_kev", lambda: {})
    monkeypatch.setattr(generate, "fetch_nvd", fake_fetch)

    results = generate.refresh(
        out,
        cpe_prefixes={"paloalto": ["cpe:2.3:o:paloaltonetworks:pan-os", "cpe:2.3:a:x:pan-os:b"]},
        nvd_key="test-key",  # avoids the unauthenticated request throttle
        today="2026-10-28",
        log=lambda _m: None,
    )
    assert results["paloalto"]["generated"] == 2
    assert len(calls) == 2
    doc = yaml.safe_load((out / "paloalto-cve.yaml").read_text())
    ids = {rule["id"] for rule in doc["rules"]}
    assert {"PA-CVE-2024-1111", "PA-CVE-2024-2222"} <= ids


def test_refresh_keeps_pack_when_nvd_fails(tmp_path, monkeypatch):
    out = tmp_path / "out"
    curated, _ = sources.build_rule(
        cve_with_range(cve_id="CVE-2020-0002", start="9.1.0", end="9.1.9"),
        ["pan-os"], "PA", "2026-01-01",
    )
    generate.write_pack(out / "paloalto-cve.yaml", "paloalto", [curated], "2026-01-01")
    original = (out / "paloalto-cve.yaml").read_bytes()

    monkeypatch.setattr(generate, "fetch_kev", lambda: {})

    def boom(*args, **kwargs):
        raise sources.SourceError("nvd down")

    monkeypatch.setattr(generate, "fetch_nvd", boom)

    results = generate.refresh(
        out, cpe_prefixes={"paloalto": [PAN_PREFIX]}, today="2026-10-28", log=lambda _m: None
    )
    assert results["paloalto"]["generated"] == 0
    assert (out / "paloalto-cve.yaml").read_bytes() == original  # untouched
