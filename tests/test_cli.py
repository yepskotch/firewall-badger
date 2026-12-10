import pytest

from firewall_badger import cli


def test_analyze_single_file(tmp_path, examples_dir):
    out = tmp_path / "report.html"
    rc = cli.main(["analyze", "-i", str(examples_dir / "panos_config.xml"), "-o", str(out)])
    assert rc == 0
    assert out.exists()
    assert out.stat().st_size > 2000


def test_analyze_directory(tmp_path, examples_dir):
    out_dir = tmp_path / "reports"
    rc = cli.main(["analyze", "-i", str(examples_dir), "-o", str(out_dir)])
    assert rc == 0
    reports = list(out_dir.glob("*.html"))
    # xml, set, ftd txt, fmc tar = 4 parseable inputs (make_fmc_sample.py is skipped)
    assert len(reports) == 4


def test_analyze_fail_at_threshold(tmp_path, examples_dir):
    out = tmp_path / "report.html"
    rc = cli.main(
        ["analyze", "-i", str(examples_dir / "panos_config.xml"), "-o", str(out), "--fail-at", "critical"]
    )
    assert rc == cli.EXIT_THRESHOLD


def test_rules_validate_builtin():
    rc = cli.main(["rules", "validate"])
    assert rc == cli.EXIT_OK


def test_rules_validate_bad_pack(tmp_path):
    import yaml

    p = tmp_path / "bad.yaml"
    p.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "pack": {"name": "Bad", "vendor": "paloalto"},
                "rules": [
                    {
                        "id": "BAD-1",
                        "type": "config",
                        "title": "x",
                        "severity": "dreadful",  # invalid severity
                        "match": {"path": "a", "operator": "exists"},
                    }
                ],
            }
        )
    )
    rc = cli.main(["rules", "validate", str(p)])
    assert rc == cli.EXIT_ERROR


def test_rules_list_pack_summary(monkeypatch, capsys, installed_cve_fixture):
    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["rules", "list"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Rule packs" in out
    assert "Cisco FTD" in out
    assert "CVE fixture" not in out
    assert "bundled" in out
    # summary mode must not dump individual rules
    assert "FTD-SSH-ANY" not in out


def test_rules_list_filters(monkeypatch, capsys, installed_cve_fixture):
    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["rules", "list", "--type", "config", "--vendor", "paloalto"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "PA-MGMT-TELNET" in out
    assert "PA-CVE-" not in out
    assert "FTD-SSH-ANY" not in out


def test_rules_list_json(monkeypatch, capsys):
    import json

    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["rules", "list", "--json"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["packs"]
    for pack in payload["packs"]:
        assert {"name", "vendor", "version", "source", "rules", "types"} <= set(pack)


def test_rules_list_json_filtered(capsys):
    import json

    assert cli.main(["rules", "list", "--json", "--severity", "critical", "--type", "filter"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["rules"]
    assert all(rule["type"] == "filter" and rule["severity"] == "critical" for rule in payload["rules"])


def test_rules_show_version_rule(monkeypatch, capsys, installed_cve_fixture):
    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["rules", "show", "PA-CVE-2024-3400"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "CVE-2024-3400" in out
    assert "Recommendation" in out
    assert "Affected releases" in out
    assert "fixed in" in out or "known vulnerable" in out


def test_rules_show_unknown_suggests(monkeypatch, capsys, installed_cve_fixture):
    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["rules", "show", "PA-CVE-2024-340"]) == cli.EXIT_ERROR
    out = capsys.readouterr().out
    assert "not found" in out.lower()
    assert "Did you mean" in out


def test_rules_show_json(capsys):
    import json

    assert cli.main(["rules", "show", "FTD-SSH-ANY", "--json"]) == cli.EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["id"] == "FTD-SSH-ANY"
    assert payload["type"] == "config"
    assert payload["match"]["condition"]


def test_detect_command(examples_dir):
    rc = cli.main(["detect", str(examples_dir / "panos_config.xml"), str(examples_dir / "fmc_export_sample.tar")])
    assert rc == cli.EXIT_OK


def test_analyze_unknown_format(tmp_path):
    garbage = tmp_path / "garbage.conf"
    garbage.write_text("this is not a firewall configuration at all\n")
    rc = cli.main(["analyze", "-i", str(garbage), "-o", str(tmp_path / "r.html")])
    assert rc == cli.EXIT_ERROR


def test_cve_status(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["cve", "status"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in out

    assert "No CVE packs installed" in out
    assert "bundled" not in out


def test_cve_status_installed(monkeypatch, capsys, installed_cve_fixture):
    monkeypatch.setenv("COLUMNS", "200")
    assert cli.main(["cve", "status"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Installed CVE packs" in out
    assert "2026-10-28" in out
    assert "Cisco FTD" not in out


def test_nvd_notice_in_analyze_output(monkeypatch, capsys, tmp_path, examples_dir):
    monkeypatch.setenv("COLUMNS", "200")
    rc = cli.main(["analyze", "-i", str(examples_dir / "panos_config.xml"), "-o", str(tmp_path / "r.html")])
    assert rc == 0
    output = capsys.readouterr().out
    assert "not endorsed or certified by the NVD" in output
    assert "CVE checks skipped" in output
    html = (tmp_path / "r.html").read_text()
    assert "CVE checks skipped" in html
    assert "COMMON-ACL-ANY-ANY" in html
    assert "PA-CVE-2024-3400" not in html


def test_cve_update_uses_public_channel_without_token(monkeypatch):
    from firewall_badger import channel

    def load_manifest(source, token):
        assert source == "https://raw.githubusercontent.com/yepskotch/firewall-badger-cve-data/cve-data/"
        assert token is None
        return {"packs": []}

    monkeypatch.setenv("FIREWALL_BADGER_CHANNEL_TOKEN", "old-private-channel-token")
    monkeypatch.setattr(channel, "load_manifest", load_manifest)
    assert cli.main(["cve", "update"]) == cli.EXIT_OK


def test_cve_update_install_and_remove(tmp_path, examples_dir):
    from conftest import CVE_FIXTURES

    import yaml

    from firewall_badger import channel
    from firewall_badger.rules import load_packs

    fixture = CVE_FIXTURES / "paloalto-cve.yaml"
    src = tmp_path / "packs-src"
    src.mkdir()
    # Modify via YAML (not string replacement): generated packs are re-dumped
    # by yaml.safe_dump, so quoting/spacing of the version line varies.
    doc = yaml.safe_load(fixture.read_text())
    doc["pack"]["version"] = "2099.12.31"
    (src / "paloalto-cve.yaml").write_text(yaml.safe_dump(doc))
    out = tmp_path / "channel"
    channel.build_channel(src, out)

    assert cli.main(["cve", "update", "--channel", out.as_uri()]) == cli.EXIT_OK

    loaded = [p for p in load_packs() if p.source.endswith("paloalto-cve.yaml")]
    assert len(loaded) == 1
    assert loaded[0].version == "2099.12.31"

    config = str(examples_dir / "panos_config.xml")
    covered = tmp_path / "covered.html"
    assert cli.main(["analyze", "-i", config, "-o", str(covered)]) == cli.EXIT_OK
    assert "PA-CVE-2024-3400" in covered.read_text()
    assert "CVE checks skipped" not in covered.read_text()

    # Analysis can opt out of installed CVE data.
    rc = cli.main(
        [
            "analyze", "-i", str(examples_dir / "panos_config.xml"),
            "-o", str(tmp_path / "pinned.html"), "--no-downloaded-packs",
        ]
    )
    assert rc == 0
    assert "CVE checks skipped" in (tmp_path / "pinned.html").read_text()

    assert cli.main(["cve", "update", "--remove-downloaded"]) == cli.EXIT_OK
    if channel.packs_dir().exists():
        assert not any(channel.packs_dir().iterdir())


def test_cve_update_from_zip(tmp_path):
    import zipfile
    from conftest import CVE_FIXTURES
    from firewall_badger import channel

    src = tmp_path / "packs-src"
    src.mkdir()
    (src / "paloalto-cve.yaml").write_bytes((CVE_FIXTURES / "paloalto-cve.yaml").read_bytes())
    out = tmp_path / "channel"
    channel.build_channel(src, out)
    archive = tmp_path / "cve-channel.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for rel in ("manifest.json", "packs/paloalto-cve.yaml"):
            zf.write(out / rel, rel)

    assert cli.main(["cve", "update", "--from-file", str(archive)]) == cli.EXIT_OK
