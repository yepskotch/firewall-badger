import yaml

from firewall_badger.cvegen import generate, sources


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


def test_parse_kev():
    payload = {"vulnerabilities": [{"cveID": "CVE-2024-3400"}, {"cveID": "CVE-2024-0012"}]}
    assert set(sources.parse_kev(payload)) == {"CVE-2024-3400", "CVE-2024-0012"}


def test_affected_ranges_single_line():
    affected, warnings = sources.affected_ranges(cve_with_range(), "pan-os")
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
    affected, _ = sources.affected_ranges(cve_with_range(criteria_extra=extra), "pan-os")
    assert affected == [{"lines": ["10.2"], "fixed_in": "10.2.9-h1"}]


def test_affected_ranges_spanning_lines_skipped():
    affected, warnings = sources.affected_ranges(
        cve_with_range(start="9.1.0", end="10.2.9-h1"), "pan-os"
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
                                "criteria": "cpe:2.3:a:palo_alto_networks:pan-os:10.2.6:*:*:*:*:*:*:*",
                                "vulnerable": True,
                            }
                        ]
                    }
                ]
            }
        ],
    }
    affected, warnings = sources.affected_ranges(cve, "pan-os")
    assert affected == []
    assert any("upper bound" in w for w in warnings)


def test_lowest_fixed_version_wins_per_line():
    extra = [
        {
            "criteria": "cpe:2.3:a:palo_alto_networks:pan-os:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "10.2.0",
            "versionEndExcluding": "10.2.4",
            "vulnerable": True,
        }
    ]
    affected, _ = sources.affected_ranges(cve_with_range(criteria_extra=extra), "pan-os")
    # lowest fixed (widest flagged range) is kept for safety
    assert affected == [{"lines": ["10.2"], "fixed_in": "10.2.4"}]


def test_build_rule_shape():
    rule, warnings = sources.build_rule(cve_with_range(), "pan-os", "PA", "2026-10-28")
    assert warnings == []
    assert rule["id"] == "PA-CVE-2024-9999"
    assert rule["type"] == "version"
    assert rule["severity"] == "critical"  # CVSS 9.8
    assert rule["cves"][0]["cvss"] == 9.8
    assert rule["cves"][0]["retrieved"] == "2026-10-28"
    assert rule["cves"][0]["source"].endswith("CVE-2024-9999")
    assert rule["affected"] == [{"lines": ["10.2"], "fixed_in": "10.2.9-h1"}]


def test_build_rule_without_ranges_returns_none():
    rule, warnings = sources.build_rule({"id": "CVE-2024-0001"}, "pan-os", "PA", "2026-10-28")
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


def test_write_pack_validates_and_sets_metadata(tmp_path):
    rule, _ = sources.build_rule(cve_with_range(), "pan-os", "PA", "2026-10-28")
    path = tmp_path / "paloalto-cve.yaml"
    generate.write_pack(path, "paloalto", [rule], "2026-10-28")

    from firewall_badger.rules import load_pack

    pack = load_pack(path)  # full schema + semantic validation
    assert pack.vendor == "paloalto"
    assert pack.data_as_of == "2026-10-28"
    assert pack.version == "2026.10.28"
    assert len(pack.rules) == 1
    assert pack.rules[0].id == "PA-CVE-2024-9999"


def test_refresh_merges_and_flags_kev(tmp_path, monkeypatch):
    out = tmp_path / "out"
    # seed an existing curated pack that must survive the refresh
    curated, _ = sources.build_rule(
        cve_with_range(cve_id="CVE-2020-0001", start="9.1.0", end="9.1.9"),
        "pan-os", "PA", "2026-01-01",
    )
    generate.write_pack(out / "paloalto-cve.yaml", "paloalto", [curated], "2026-01-01")

    monkeypatch.setattr(generate, "fetch_kev", lambda: {"CVE-2024-9999": {"cveID": "CVE-2024-9999"}})
    monkeypatch.setattr(generate, "fetch_nvd", lambda *a, **k: [cve_with_range()])

    results = generate.refresh(
        out,
        cpes={"paloalto": sources.DEFAULT_CPES["paloalto"]},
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


def test_refresh_keeps_pack_when_nvd_fails(tmp_path, monkeypatch):
    out = tmp_path / "out"
    curated, _ = sources.build_rule(
        cve_with_range(cve_id="CVE-2020-0002", start="9.1.0", end="9.1.9"),
        "pan-os", "PA", "2026-01-01",
    )
    generate.write_pack(out / "paloalto-cve.yaml", "paloalto", [curated], "2026-01-01")
    original = (out / "paloalto-cve.yaml").read_bytes()

    monkeypatch.setattr(generate, "fetch_kev", lambda: {})

    def boom(*args, **kwargs):
        raise sources.SourceError("nvd down")

    monkeypatch.setattr(generate, "fetch_nvd", boom)

    results = generate.refresh(
        out, cpes={"paloalto": sources.DEFAULT_CPES["paloalto"]}, today="2026-10-28", log=lambda _m: None
    )
    assert results["paloalto"]["generated"] == 0
    assert (out / "paloalto-cve.yaml").read_bytes() == original  # untouched
