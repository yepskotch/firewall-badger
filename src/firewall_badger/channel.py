"""CVE data channel: manifest format, builder, and client-side install.

A *channel* is a small directory (served over HTTPS, published to a git
branch, or zipped for air-gapped transfer) containing::

    manifest.json
    packs/
      cisco_ftd-cve.yaml
      paloalto-cve.yaml

The manifest lists every pack with its SHA-256 and size. Clients download the
manifest, verify hashes, validate the packs against the rule-pack schema, and
install them atomically into the user data dir. Downloads are explicit
(``firewall-badger cve install``); ``analyze`` itself never touches the network.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import yaml

from . import __version__
from .datadir import packs_dir
from .rules.loader import validate_pack_data

MANIFEST_NAME = "manifest.json"
CHANNEL_FORMAT = 1


class ChannelError(Exception):
    """Raised for any channel download/verification/install problem."""


def _pack_meta(blob: bytes) -> dict:
    try:
        data = yaml.safe_load(blob)
    except yaml.YAMLError:
        return {}
    meta = (data or {}).get("pack") if isinstance(data, dict) else None
    return meta if isinstance(meta, dict) else {}


def manifest_bytes(files: dict[str, bytes]) -> bytes:
    """Build a channel manifest for the given pack files."""
    packs = []
    for name, blob in sorted(files.items()):
        meta = _pack_meta(blob)
        packs.append(
            {
                "file": name,
                "vendor": str(meta.get("vendor", "")),
                "pack_version": str(meta.get("version", "")),
                "data_as_of": str(meta.get("data_as_of", "")),
                "sha256": hashlib.sha256(blob).hexdigest(),
                "size": len(blob),
            }
        )
    doc = {
        "format": CHANNEL_FORMAT,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "packs": packs,
    }
    return (json.dumps(doc, indent=2) + "\n").encode()


def validate_manifest(doc: object) -> list[str]:
    """Structural validation of a channel manifest. Returns a list of issues."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ["manifest must be a JSON object"]
    if doc.get("format") != CHANNEL_FORMAT:
        errors.append(f"unsupported channel format {doc.get('format')!r} (expected {CHANNEL_FORMAT})")
    packs = doc.get("packs")
    if not isinstance(packs, list) or not packs:
        errors.append("manifest contains no packs")
        return errors
    for i, pack in enumerate(packs):
        where = f"packs[{i}]"
        if not isinstance(pack, dict):
            errors.append(f"{where}: must be an object")
            continue
        for key in ("file", "sha256", "size"):
            if key not in pack:
                errors.append(f"{where}: missing '{key}'")
        name = str(pack.get("file", ""))
        if (
            not name.endswith((".yaml", ".yml"))
            or "/" in name
            or "\\" in name
            or name.startswith(".")
        ):
            errors.append(f"{where}: invalid pack filename {name!r}")
        digest = str(pack.get("sha256", "")).lower()
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            errors.append(f"{where}: invalid sha256 digest")
        size = pack.get("size")
        if not isinstance(size, int) or size <= 0:
            errors.append(f"{where}: invalid size")
    return errors


def fetch_bytes(url: str, token: Optional[str] = None, timeout: int = 60) -> bytes:
    request = urllib.request.Request(url)
    request.add_header("User-Agent", f"firewall-badger/{__version__}")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def load_manifest(source: str, token: Optional[str] = None) -> dict:
    """Load and validate a manifest from an http(s)/file URL or a channel zip."""
    blob = _read_channel_file(source, MANIFEST_NAME, token)
    try:
        doc = json.loads(blob)
    except json.JSONDecodeError as exc:
        raise ChannelError(f"manifest is not valid JSON: {exc}") from exc
    issues = validate_manifest(doc)
    if issues:
        raise ChannelError("invalid channel manifest:\n" + "\n".join(f"  - {i}" for i in issues))
    return doc


def fetch_packs(manifest: dict, source: str, token: Optional[str] = None) -> dict[str, bytes]:
    """Download every pack listed in ``manifest`` and verify size + SHA-256."""
    files: dict[str, bytes] = {}
    for entry in manifest["packs"]:
        name = entry["file"]
        blob = _read_channel_file(source, f"packs/{name}", token)
        if len(blob) != entry["size"]:
            raise ChannelError(
                f"size mismatch for {name}: expected {entry['size']} bytes, got {len(blob)}"
            )
        digest = hashlib.sha256(blob).hexdigest()
        if digest != str(entry["sha256"]).lower():
            raise ChannelError(
                f"SHA-256 mismatch for {name}: expected {entry['sha256']}, got {digest}"
            )
        files[name] = blob
    return files


def install_packs(files: dict[str, bytes], manifest: dict) -> list[Path]:
    """Validate all packs, then write them atomically into the data dir."""
    issues: list[str] = []
    for name, blob in files.items():
        try:
            data = yaml.safe_load(blob)
        except yaml.YAMLError as exc:
            issues.append(f"{name}: YAML parse error: {exc}")
            continue
        pack_issues = validate_pack_data(data)
        issues.extend(f"{name}: {issue}" for issue in pack_issues)
        if not pack_issues and any(rule["type"] != "version" for rule in data["rules"]):
            issues.append(f"{name}: downloaded CVE packs must contain only version rules")
    if issues:
        raise ChannelError(
            "downloaded packs failed validation (nothing installed):\n"
            + "\n".join(f"  - {i}" for i in issues)
        )

    target = packs_dir()
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, blob in files.items():
        tmp = target / f".{name}.tmp"
        tmp.write_bytes(blob)
        final = target / name
        os.replace(tmp, final)
        written.append(final)
    (target / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return written


def remove_downloaded() -> int:
    """Delete all downloaded packs; returns the number of removed files."""
    target = packs_dir()
    removed = 0
    if target.is_dir():
        for entry in sorted(target.iterdir()):
            if entry.is_file():
                entry.unlink()
                removed += 1
    return removed


def build_channel(packs_source: Path, out: Path) -> Path:
    """Build a channel directory (packs/ + manifest.json) from pack files."""
    out_packs = out / "packs"
    out_packs.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {}
    for path in sorted(packs_source.glob("*.yaml")):
        blob = path.read_bytes()
        (out_packs / path.name).write_bytes(blob)
        files[path.name] = blob
    if not files:
        raise ChannelError(f"no .yaml packs found in {packs_source}")
    (out / MANIFEST_NAME).write_bytes(manifest_bytes(files))
    return out


def _read_channel_file(source: str, relative: str, token: Optional[str]) -> bytes:
    if source.startswith(("http://", "https://", "file://")):
        return fetch_bytes(f"{source.rstrip('/')}/{relative}", token)
    path = Path(source)
    if not path.is_file():
        raise ChannelError(f"channel source not found: {source}")
    if not zipfile.is_zipfile(path):
        raise ChannelError(f"not a channel zip archive: {source}")
    with zipfile.ZipFile(path) as archive:
        # accept both bare (packs/…, manifest.json) and one-dir-wrapped layouts
        candidates = [n for n in archive.namelist() if n == relative or n.endswith("/" + relative)]
        if not candidates:
            raise ChannelError(f"{relative} not found inside {source}")
        return archive.read(sorted(candidates, key=len)[0])
