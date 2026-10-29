"""CLI entry point for CVE pack generation and channel building.

    python -m firewall_badger.cvegen refresh [--out DIR] [--cpe vendor=CPE ...]
    python -m firewall_badger.cvegen channel --packs DIR --out DIR
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from ..channel import ChannelError, build_channel
from .generate import refresh
from .sources import DEFAULT_CPE_PREFIXES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m firewall_badger.cvegen",
        description="Generate CVE data packs and publishable channel directories.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_refresh = sub.add_parser("refresh", help="refresh generated CVE packs from NVD + CISA KEV")
    p_refresh.add_argument(
        "--out",
        default="src/firewall_badger/vendors/cve",
        help="directory holding the generated <vendor>-cve.yaml packs",
    )
    p_refresh.add_argument(
        "--cpe",
        action="append",
        default=[],
        metavar="VENDOR=CPE",
        help="vendor=CPE2.3-prefix to refresh (repeatable; adds to the built-in "
        "per-vendor prefixes)",
    )
    p_refresh.add_argument("--no-kev", action="store_true", help="skip CISA KEV enrichment")
    p_refresh.add_argument(
        "--nvd-key", default=os.environ.get("NVD_API_KEY"), help="NVD API key (or $NVD_API_KEY)"
    )

    p_channel = sub.add_parser("channel", help="build a channel directory (packs/ + manifest.json)")
    p_channel.add_argument("--packs", required=True, help="directory with the CVE pack YAML files")
    p_channel.add_argument("--out", required=True, help="output channel directory")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "refresh":
        cpes = {vendor: list(prefixes) for vendor, prefixes in DEFAULT_CPE_PREFIXES.items()}
        for raw in args.cpe:
            vendor, _, cpe = raw.partition("=")
            if not vendor or not cpe:
                raise SystemExit(f"invalid --cpe {raw!r}; expected VENDOR=CPE2.3")
            cpes.setdefault(vendor, []).append(cpe)
        results = refresh(
            Path(args.out),
            cpe_prefixes=cpes,
            nvd_key=args.nvd_key,
            use_kev=not args.no_kev,
        )
        print("This product uses the NVD API but is not endorsed or certified by the NVD.")
        if not any(stats.get("generated") for stats in results.values()):
            print("warning: no rules were generated from any source", file=sys.stderr)
            return 1
        return 0

    try:
        build_channel(Path(args.packs), Path(args.out))
    except ChannelError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"channel written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
