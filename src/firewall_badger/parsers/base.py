"""Parser interface and shared helpers."""

from __future__ import annotations

from typing import Optional, Union

from ..model import Device


class ParseError(Exception):
    """Raised when an input file cannot be parsed."""


def decode_text(data: Union[bytes, str]) -> str:
    if isinstance(data, str):
        return data
    for encoding in ("utf-8-sig", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


class Parser:
    """Base class for all vendor parsers."""

    vendor: str = "unknown"
    format_name: str = "unknown"

    def parse(self, data: Union[bytes, str], source_file: Optional[str] = None) -> Device:
        raise NotImplementedError
