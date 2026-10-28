import hashlib
import json

import pytest
import yaml

from firewall_badger import channel
from firewall_badger.rules import load_packs


def pack_bytes(vendor="paloalto", version="2026.10.28", rule_id="PA-CVE-2099-0001") -> bytes:
    doc = {
        "schema_version": 1,
        "pack": {
            "name": f"{vendor} CVE data",
            "vendor": vendor,
            "version": version,
            "data_as_of": "2026-10-28",
            "description": "test pack",
        },
        "rules": [
            {
                "id": rule_id,
                "type": "version",
                "title": "test rule",
                "severity": "medium",
                "match": {},
                "cves": [{"id": "CVE-2099-0001"}],
                "affected": [{"lines": ["10.2"], "fixed_in": "10.2.9"}],
            }
        ],
    }
    return yaml.safe_dump(doc).encode()


def build_sample_channel(tmp_path, **kwargs):
    source = tmp_path / "packs-src"
    source.mkdir()
    (source / "paloalto-cve.yaml").write_bytes(pack_bytes(**kwargs))
    out = tmp_path / "channel"
    channel.build_channel(source, out)
    return out


def test_manifest_roundtrip():
    files = {"paloalto-cve.yaml": pack_bytes()}
    manifest = json.loads(channel.manifest_bytes(files))
    assert channel.validate_manifest(manifest) == []
    entry = manifest["packs"][0]
    assert entry["vendor"] == "paloalto"
    assert entry["sha256"] == hashlib.sha256(files["paloalto-cve.yaml"]).hexdigest()
    assert entry["size"] == len(files["paloalto-cve.yaml"])
    assert entry["data_as_of"] == "2026-10-28"


def test_validate_manifest_rejects_bad_input():
    assert channel.validate_manifest({})
    assert channel.validate_manifest({"format": 1, "packs": []})
    bad = {
        "format": 1,
        "packs": [{"file": "../../evil.yaml", "sha256": "0" * 64, "size": 5}],
    }
    assert any("filename" in issue for issue in channel.validate_manifest(bad))
    bad_sha = {"format": 1, "packs": [{"file": "x.yaml", "sha256": "nope", "size": 5}]}
    assert any("sha256" in issue for issue in channel.validate_manifest(bad_sha))


def test_install_and_shadow(tmp_path):
    out = build_sample_channel(tmp_path, version="2099.01.01")
    manifest = json.loads((out / "manifest.json").read_bytes())
    files = channel.fetch_packs(manifest, out.as_uri())  # file:// source
    written = channel.install_packs(files, manifest)

    assert written and written[0].parent == channel.packs_dir()
    assert (channel.packs_dir() / "manifest.json").is_file()

    # downloaded pack shadows the bundled pack with the same filename
    shadowed = [p for p in load_packs() if p.source.endswith("paloalto-cve.yaml")]
    assert len(shadowed) == 1
    assert shadowed[0].version == "2099.01.01"
    assert shadowed[0].data_as_of == "2026-10-28"

    # pinning to bundled data ignores it
    bundled = [
        p for p in load_packs(include_downloaded=False) if p.source.endswith("paloalto-cve.yaml")
    ]
    assert len(bundled) == 1
    assert bundled[0].version != "2099.01.01"


def test_hash_mismatch_rejected(tmp_path):
    out = build_sample_channel(tmp_path)
    manifest = json.loads((out / "manifest.json").read_bytes())
    manifest["packs"][0]["sha256"] = "0" * 64
    with pytest.raises(channel.ChannelError):
        channel.fetch_packs(manifest, out.as_uri())


def test_invalid_pack_rejected_before_install(tmp_path):
    files = {"paloalto-cve.yaml": b"schema_version: 1\npack: {name: x}\nrules: []\n"}
    manifest = json.loads(channel.manifest_bytes(files))
    with pytest.raises(channel.ChannelError):
        channel.install_packs(files, manifest)
    assert not channel.packs_dir().exists()


def test_install_from_zip(tmp_path):
    out = build_sample_channel(tmp_path)
    archive = tmp_path / "cve-channel.zip"
    import zipfile

    with zipfile.ZipFile(archive, "w") as zf:
        for rel in ("manifest.json", "packs/paloalto-cve.yaml"):
            zf.write(out / rel, rel)

    manifest = channel.load_manifest(str(archive))
    files = channel.fetch_packs(manifest, str(archive))
    written = channel.install_packs(files, manifest)
    assert len(written) == 1


def test_remove_downloaded(tmp_path):
    out = build_sample_channel(tmp_path)
    manifest = json.loads((out / "manifest.json").read_bytes())
    channel.install_packs(channel.fetch_packs(manifest, out.as_uri()), manifest)
    assert channel.remove_downloaded() >= 2  # pack + manifest
    assert not any(channel.packs_dir().iterdir())
