"""Vendor parsers registry."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Union

from ..detect import detect_format
from ..model import Device
from .base import ParseError, Parser, decode_text
from .fmc_bundle import FmcBundleParser
from .ftd_cli import FtdCliParser
from .panos_set import PanosSetParser
from .panos_xml import PanosXmlParser

PARSERS: dict[str, type[Parser]] = {
    "ftd_cli": FtdCliParser,
    "fmc_bundle": FmcBundleParser,
    "panos_xml": PanosXmlParser,
    "panos_set": PanosSetParser,
}

FORMAT_BY_VENDOR = {
    "cisco_ftd": ("ftd_cli", "fmc_bundle"),
    "paloalto": ("panos_xml", "panos_set"),
}


def parse_bytes(
    data: bytes,
    fmt: str = "auto",
    vendor: str = "auto",
    source_file: Optional[str] = None,
) -> Device:
    """Detect (or honor an explicit) format and parse ``data`` into a Device."""
    if fmt == "auto":
        fmt = detect_format(data)
        if fmt is None:
            raise ParseError(
                "could not detect configuration format; pass --format explicitly "
                f"(known formats: {', '.join(PARSERS)})"
            )
    parser_cls = PARSERS.get(fmt)
    if parser_cls is None:
        raise ParseError(f"unknown format '{fmt}' (known: {', '.join(PARSERS)})")
    parser = parser_cls()
    if vendor != "auto" and parser.vendor != vendor:
        raise ParseError(f"format '{fmt}' belongs to vendor '{parser.vendor}', not '{vendor}'")
    return parser.parse(data, source_file=source_file)


def parse_file(path: Union[str, Path], fmt: str = "auto", vendor: str = "auto") -> Device:
    path = Path(path)
    data = path.read_bytes()
    return parse_bytes(data, fmt=fmt, vendor=vendor, source_file=str(path))


__all__ = [
    "PARSERS",
    "ParseError",
    "Parser",
    "decode_text",
    "parse_bytes",
    "parse_file",
    "FtdCliParser",
    "FmcBundleParser",
    "PanosSetParser",
    "PanosXmlParser",
]
