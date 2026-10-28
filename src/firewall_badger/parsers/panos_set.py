"""PAN-OS ``set``-format configuration parser.

Accepts output of ``show config set`` / ``export configuration set``. Every
``set <path> [members...]`` line is folded into the same tree structure the
XML parser produces, so downstream handling is identical.
"""

from __future__ import annotations

from typing import Optional, Union

from ..model import Device
from .base import ParseError, Parser, decode_text
from .paos_common import device_from_tree, insert_path, scalar, tokenize_set_line


class PanosSetParser(Parser):
    vendor = "paloalto"
    format_name = "panos_set"

    def parse(self, data: Union[bytes, str], source_file: Optional[str] = None) -> Device:
        text = decode_text(data)
        tree: dict = {}
        version: Optional[str] = None
        set_lines = 0
        delete_lines = 0

        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            toks = tokenize_set_line(line)
            if not toks:
                continue
            if toks[0] == "delete":
                delete_lines += 1
                continue
            if toks[0] != "set":
                continue
            set_lines += 1
            rest = toks[1:]
            if "[" in rest:
                idx = rest.index("[")
                end = rest.index("]", idx) if "]" in rest[idx:] else len(rest)
                value: list[str] | str = rest[idx + 1 : end]
                path = rest[:idx]
            else:
                path = rest[:-1]
                value = rest[-1] if rest else ""
            if not path:
                continue
            insert_path(tree, path, value)
            if len(path) >= 3 and path[:3] == ["deviceconfig", "system"] and path[2] in ("sw-version", "version"):
                v = scalar(value)
                if v:
                    version = v

        if not set_lines:
            raise ParseError("no 'set' commands found; not a PAN-OS set-format export")

        device = device_from_tree(tree, source_format=self.format_name, source_file=source_file, version=version)
        if delete_lines:
            device.warnings.append(
                f"{delete_lines} 'delete' lines were ignored; deletions are not modelled"
            )
        return device
