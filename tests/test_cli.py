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


def test_rules_list():
    rc = cli.main(["rules", "list"])
    assert rc == cli.EXIT_OK


def test_detect_command(examples_dir):
    rc = cli.main(["detect", str(examples_dir / "panos_config.xml"), str(examples_dir / "fmc_export_sample.tar")])
    assert rc == cli.EXIT_OK


def test_analyze_unknown_format(tmp_path):
    garbage = tmp_path / "garbage.conf"
    garbage.write_text("this is not a firewall configuration at all\n")
    rc = cli.main(["analyze", "-i", str(garbage), "-o", str(tmp_path / "r.html")])
    assert rc == cli.EXIT_ERROR


def test_cve_status():
    assert cli.main(["cve", "status"]) == cli.EXIT_OK


def test_cve_update_requires_channel(monkeypatch):
    monkeypatch.delenv("FIREWALL_BADGER_CHANNEL", raising=False)
    assert cli.main(["cve", "update"]) == cli.EXIT_ERROR


def test_cve_update_install_shadow_and_remove(tmp_path, examples_dir):
    from pathlib import Path

    import yaml

    from firewall_badger import channel
    from firewall_badger.rules import load_packs

    builtin = Path(__file__).parent.parent / "src/firewall_badger/vendors/cve/paloalto-cve.yaml"
    src = tmp_path / "packs-src"
    src.mkdir()
    # Modify via YAML (not string replacement): generated packs are re-dumped
    # by yaml.safe_dump, so quoting/spacing of the version line varies.
    doc = yaml.safe_load(builtin.read_text())
    doc["pack"]["version"] = "2099.12.31"
    (src / "paloalto-cve.yaml").write_text(yaml.safe_dump(doc))
    out = tmp_path / "channel"
    channel.build_channel(src, out)

    assert cli.main(["cve", "update", "--channel", out.as_uri()]) == cli.EXIT_OK

    shadowed = [p for p in load_packs() if p.source.endswith("paloalto-cve.yaml")]
    assert len(shadowed) == 1
    assert shadowed[0].version == "2099.12.31"

    # analysis can pin itself to the bundled data
    rc = cli.main(
        [
            "analyze", "-i", str(examples_dir / "panos_config.xml"),
            "-o", str(tmp_path / "pinned.html"), "--no-downloaded-packs",
        ]
    )
    assert rc == 0

    assert cli.main(["cve", "update", "--remove-downloaded"]) == cli.EXIT_OK
    if channel.packs_dir().exists():
        assert not any(channel.packs_dir().iterdir())


def test_cve_update_from_zip(tmp_path):
    import zipfile
    from pathlib import Path

    from firewall_badger import channel

    src = tmp_path / "packs-src"
    src.mkdir()
    (src / "paloalto-cve.yaml").write_bytes(
        (Path(__file__).parent.parent
         / "src/firewall_badger/vendors/cve/paloalto-cve.yaml").read_bytes()
    )
    out = tmp_path / "channel"
    channel.build_channel(src, out)
    archive = tmp_path / "cve-channel.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for rel in ("manifest.json", "packs/paloalto-cve.yaml"):
            zf.write(out / rel, rel)

    assert cli.main(["cve", "update", "--from-file", str(archive)]) == cli.EXIT_OK
