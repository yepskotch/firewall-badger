"""firewall-badger command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .engine.evaluator import Evaluator
from .engine.findings import CATEGORY_LABELS, SEVERITIES, counts_by_category, counts_by_severity
from .model import SEVERITY_ORDER
from .parsers import ParseError, parse_file
from .report import write_report
from .rules import RulePackError, load_packs

VENDORS = ("auto", "cisco_ftd", "paloalto")
FORMATS = ("auto", "ftd_cli", "fmc_bundle", "panos_xml", "panos_set")

# Default CVE channel (base URL containing manifest.json + packs/).
# Intentionally empty until the repository/channel has a stable public URL:
# users configure it via --channel or $FIREWALL_BADGER_CHANNEL in the meantime.
DEFAULT_CHANNEL = ""

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_THRESHOLD = 2  # findings at/above --fail-at threshold


def _console():
    from rich.console import Console

    return Console()


# Directory mode only picks up files that look like configuration exports;
# explicit single-file input accepts anything.
CONFIG_EXTENSIONS = {
    ".conf", ".cfg", ".txt", ".xml", ".set", ".tar", ".gz", ".tgz",
    ".zip", ".log", ".export", ".out", ".dat", ".config", ".running",
}


def _collect_input_files(input_path: Path) -> list[Path]:
    if input_path.is_file():
        return [input_path]
    if input_path.is_dir():
        files = sorted(
            p for p in input_path.iterdir()
            if p.is_file() and not p.name.startswith(".")
            and (p.suffix.lower() in CONFIG_EXTENSIONS or p.name.endswith((".tar.gz", ".tgz")))
        )
        if not files:
            raise FileNotFoundError(
                f"no configuration-looking files found in directory: {input_path} "
                f"(known extensions: {', '.join(sorted(CONFIG_EXTENSIONS))})"
            )
        return files
    raise FileNotFoundError(f"input path does not exist: {input_path}")


def _severity_at_or_above(findings, threshold: str) -> bool:
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[f.severity] <= limit for f in findings)


def cmd_analyze(args) -> int:
    console = _console()
    try:
        input_files = _collect_input_files(Path(args.input))
    except FileNotFoundError as exc:
        console.print(f"[red]error:[/red] {exc}")
        return EXIT_ERROR

    try:
        packs = load_packs(
            extra_paths=args.rules,
            include_builtin=not args.no_default_rules,
            include_downloaded=not args.no_downloaded_packs,
        )
    except RulePackError as exc:
        console.print(f"[red]rule pack error:[/red] {exc}")
        return EXIT_ERROR

    if not packs:
        console.print("[red]error:[/red] no rule packs loaded (check --rules / --no-default-rules)")
        return EXIT_ERROR

    multi = len(input_files) > 1 or args.output_is_dir
    if multi:
        out_dir = Path(args.output or "reports")
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = None
        out_file = Path(args.output or "report.html")
        if out_file.suffix.lower() not in (".html", ".htm"):
            out_file = out_file.with_suffix(".html")

    total_findings = 0
    parse_failures = 0
    successes = 0
    threshold_hit = False

    for path in input_files:
        console.print(f"[bold]Analyzing[/bold] {path}")
        try:
            device = parse_file(path, fmt=args.format, vendor=args.vendor)
        except (ParseError, OSError) as exc:
            console.print(f"  [red]failed:[/red] {exc}")
            parse_failures += 1
            continue
        successes += 1

        findings, warnings = Evaluator(packs).evaluate(device)
        counts = counts_by_severity(findings)
        total_findings += len(findings)

        if multi:
            out_path = out_dir / f"{path.name}.html"
        else:
            out_path = out_file

        title = args.title or f"Firewall configuration security report: {path.name}"
        write_report(
            device,
            findings,
            packs,
            warnings,
            out_path,
            title=title,
            template_dirs=[args.template_dir] if args.template_dir else None,
        )

        sev_str = " ".join(
            f"{sev}={counts[sev]}" for sev in SEVERITIES if counts.get(sev)
        ) or "no findings"
        console.print(f"  [green]{len(findings)} finding(s)[/green] ({sev_str}) -> {out_path}")
        cat_counts = counts_by_category(findings)
        cat_str = ", ".join(
            f"{CATEGORY_LABELS.get(key, key)}={value}" for key, value in cat_counts.items() if value
        )
        if cat_str:
            console.print(f"  [dim]by category:[/dim] {cat_str}")
        for f in findings:
            if f.severity in ("critical", "high"):
                console.print(f"    [bold red]{f.severity.upper():8}[/bold red] {f.title}")
        if args.fail_at != "none" and _severity_at_or_above(findings, args.fail_at):
            threshold_hit = True
        if device.warnings:
            console.print(f"  [yellow]{len(device.warnings)} parser warning(s)[/yellow]")

    if parse_failures:
        console.print(f"[red]{parse_failures} file(s) could not be parsed[/red]")
    console.print(f"[bold]Done:[/bold] {total_findings} finding(s) across {successes} device(s)")

    if threshold_hit:
        console.print(f"[red]--fail-at {args.fail_at}: threshold met[/red]")
        return EXIT_THRESHOLD
    if parse_failures and not successes:
        return EXIT_ERROR
    return EXIT_OK


def cmd_detect(args) -> int:
    from .detect import detect_format

    console = _console()
    for raw in args.files:
        path = Path(raw)
        try:
            data = path.read_bytes()
        except OSError as exc:
            console.print(f"[red]error:[/red] {path}: {exc}")
            return EXIT_ERROR
        fmt = args.format if args.format != "auto" else detect_format(data)
        fmt = fmt or "(unknown)"
        console.print(f"{path}: [bold]{fmt}[/bold]")
    return EXIT_OK


def cmd_rules_validate(args) -> int:
    console = _console()
    from .rules import builtin_pack_paths, load_builtin_packs, load_pack

    failed = False
    if args.packs:
        for raw in args.packs:
            try:
                pack = load_pack(raw)
                console.print(f"[green]OK[/green] {raw} ({len(pack.rules)} rules, vendor={pack.vendor})")
            except RulePackError as exc:
                failed = True
                console.print(f"[red]INVALID[/red] {raw}")
                for issue in exc.issues:
                    console.print(f"   [red]- {issue}[/red]")
    else:
        for pack in load_builtin_packs():
            console.print(f"[green]OK[/green] {pack.source} ({len(pack.rules)} rules, vendor={pack.vendor})")
    return EXIT_ERROR if failed else EXIT_OK


def cmd_rules_list(_args) -> int:
    console = _console()
    from rich.table import Table

    from .rules import load_builtin_packs

    table = Table(title="Built-in rule packs")
    table.add_column("Pack")
    table.add_column("Vendor")
    table.add_column("Rule id")
    table.add_column("Type")
    table.add_column("Sev")
    table.add_column("Title", overflow="fold")
    for pack in load_builtin_packs():
        for rule in pack.rules:
            table.add_row(pack.name, pack.vendor, rule.id, rule.type, rule.severity, rule.title)
    console.print(table)
    return EXIT_OK


def cmd_cve_status(_args) -> int:
    console = _console()
    from rich.table import Table

    from .datadir import packs_dir
    from .rules import downloaded_pack_paths, load_builtin_packs, load_pack

    table = Table(title="Rule pack inventory")
    table.add_column("Source")
    table.add_column("Pack")
    table.add_column("Vendor")
    table.add_column("Version")
    table.add_column("Data as of")
    table.add_column("Path", overflow="fold")

    rows = 0
    for pack in load_builtin_packs():
        table.add_row("bundled", pack.name, pack.vendor, pack.version, pack.data_as_of or "-", pack.source)
        rows += 1
    for path in downloaded_pack_paths():
        try:
            pack = load_pack(path)
        except RulePackError as exc:
            console.print(f"[red]invalid downloaded pack {path}:[/red] {exc}")
            return EXIT_ERROR
        table.add_row("downloaded", pack.name, pack.vendor, pack.version, pack.data_as_of or "-", pack.source)
        rows += 1

    console.print(table)
    if downloaded_pack_paths():
        console.print(
            f"Downloaded packs in [bold]{packs_dir()}[/bold] shadow bundled packs with the same file name."
        )
    else:
        console.print(
            f"No downloaded packs. `firewall-badger cve update` installs refreshed CVE data into {packs_dir()}."
        )
    return EXIT_OK if rows else EXIT_ERROR


def cmd_cve_update(args) -> int:
    console = _console()
    from .channel import ChannelError, fetch_packs, install_packs, load_manifest, remove_downloaded

    if args.remove_downloaded:
        removed = remove_downloaded()
        console.print(f"Removed {removed} downloaded pack file(s); bundled data is in use again.")
        return EXIT_OK

    source = args.from_file or args.channel or os.environ.get("FIREWALL_BADGER_CHANNEL") or DEFAULT_CHANNEL
    if not source:
        console.print("[red]error:[/red] no CVE channel configured.")
        console.print(
            "Provide one with [bold]--channel URL[/bold] or set [bold]$FIREWALL_BADGER_CHANNEL[/bold] "
            "(the base URL of the channel, e.g. the cve-data branch of the project repository)."
        )
        return EXIT_ERROR
    token = args.token or os.environ.get("FIREWALL_BADGER_CHANNEL_TOKEN")

    try:
        manifest = load_manifest(source, token)
        files = fetch_packs(manifest, source, token)
        written = install_packs(files, manifest)
    except (ChannelError, OSError) as exc:
        console.print(f"[red]CVE update failed:[/red] {exc}")
        return EXIT_ERROR

    from rich.table import Table

    table = Table(title="CVE packs installed")
    table.add_column("Pack")
    table.add_column("Vendor")
    table.add_column("Version")
    table.add_column("Data as of")
    for entry in manifest["packs"]:
        table.add_row(
            str(entry.get("file", "")),
            str(entry.get("vendor", "")),
            str(entry.get("pack_version", "")),
            str(entry.get("data_as_of", "")),
        )
    console.print(table)
    console.print(f"Installed {len(written)} pack file(s) from channel [bold]{source}[/bold].")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="firewall-badger",
        description="Offline security analyzer for exported firewall configurations.",
    )
    parser.add_argument("--version", action="version", version=f"firewall-badger {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="analyze configuration(s) and generate HTML report(s)")
    p_analyze.add_argument("-i", "--input", required=True, help="config file or directory of configs")
    p_analyze.add_argument("-o", "--output", help="report file (single input) or directory (multiple inputs)")
    p_analyze.add_argument("--vendor", choices=VENDORS, default="auto", help="override vendor detection")
    p_analyze.add_argument("--format", choices=FORMATS, default="auto", help="override format detection")
    p_analyze.add_argument(
        "--rules", action="append", default=[],
        help="additional rule pack file or directory (repeatable)",
    )
    p_analyze.add_argument("--no-default-rules", action="store_true", help="do not load built-in rule packs")
    p_analyze.add_argument(
        "--no-downloaded-packs",
        action="store_true",
        help="ignore packs installed by `cve update` (pin to bundled data)",
    )
    p_analyze.add_argument("--template-dir", help="directory of custom Jinja2 templates")
    p_analyze.add_argument("--title", help="report title")
    p_analyze.add_argument(
        "--fail-at", choices=("none", *SEVERITIES), default="none",
        help="exit with code 2 when findings at/above this severity exist",
    )
    p_analyze.set_defaults(func=cmd_analyze, output_is_dir=False)

    p_rules = sub.add_parser("rules", help="manage rule packs")
    rules_sub = p_rules.add_subparsers(dest="rules_command", required=True)
    p_validate = rules_sub.add_parser("validate", help="validate rule pack YAML files")
    p_validate.add_argument("packs", nargs="*", help="pack files (default: built-in packs)")
    p_validate.set_defaults(func=cmd_rules_validate)
    rules_sub.add_parser("list", help="list built-in rules").set_defaults(func=cmd_rules_list)

    p_cve = sub.add_parser("cve", help="manage the CVE data packs")
    cve_sub = p_cve.add_subparsers(dest="cve_command", required=True)
    p_cve_status = cve_sub.add_parser("status", help="show bundled vs downloaded pack versions")
    p_cve_status.set_defaults(func=cmd_cve_status)
    p_cve_update = cve_sub.add_parser(
        "update", help="download the latest CVE packs from the configured channel"
    )
    p_cve_update.add_argument(
        "--channel", help="channel base URL (or $FIREWALL_BADGER_CHANNEL)"
    )
    p_cve_update.add_argument(
        "--token", help="bearer token for private channels (or $FIREWALL_BADGER_CHANNEL_TOKEN)"
    )
    p_cve_update.add_argument(
        "--from-file", metavar="ZIP", help="install from a channel zip (air-gapped transfer)"
    )
    p_cve_update.add_argument(
        "--remove-downloaded",
        action="store_true",
        help="delete downloaded packs and revert to bundled data",
    )
    p_cve_update.set_defaults(func=cmd_cve_update)

    p_detect = sub.add_parser("detect", help="detect the format of configuration file(s)")
    p_detect.add_argument("files", nargs="+")
    p_detect.add_argument("--format", choices=FORMATS, default="auto", help="pretend this format")
    p_detect.set_defaults(func=cmd_detect)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:  # pragma: no cover
        return 130


if __name__ == "__main__":
    sys.exit(main())
