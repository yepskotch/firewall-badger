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

DEFAULT_CHANNEL = "https://raw.githubusercontent.com/yepskotch/firewall-badger-cve-data/cve-data/"

# Required by the NVD API terms of service: must be displayed prominently.
NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."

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

    evaluator = Evaluator(packs)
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

        applicable_packs = evaluator.packs_for(device)
        if not any(rule.type == "version" and rule.cves for pack in applicable_packs for rule in pack.rules):
            hint = (
                "Remove --no-downloaded-packs to use installed CVE packs."
                if args.no_downloaded_packs else "Run `firewall-badger cve update` to install CVE data."
            )
            console.print(f"  [yellow]CVE checks skipped:[/yellow] no CVE data for {device.vendor}. {hint}")
        findings, warnings = evaluator.evaluate(device)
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
            applicable_packs,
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
    console.print(f"[dim]{NVD_NOTICE}[/dim]")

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


def _downloaded_names() -> set[str]:
    from .rules import downloaded_pack_paths

    return {p.name for p in downloaded_pack_paths()}


def _pack_source_label(pack, downloaded: set[str]) -> str:
    return "downloaded" if Path(pack.source).name in downloaded else "bundled"


def cmd_rules_list(args) -> int:
    console = _console()
    import json as _json

    from rich.table import Table

    from .rules import RulePackError, load_packs

    try:
        packs = load_packs(extra_paths=args.rules, include_downloaded=True)
    except RulePackError as exc:
        console.print(f"[red]rule pack error:[/red] {exc}")
        return EXIT_ERROR
    downloaded = _downloaded_names()

    filters_active = any((args.vendor, args.type, args.severity, args.pack, args.search))
    selected: list[tuple] = []
    for pack in packs:
        for rule in pack.rules:
            if args.vendor and pack.vendor != args.vendor:
                continue
            if args.type and rule.type != args.type:
                continue
            if args.severity and rule.severity != args.severity:
                continue
            if args.pack and args.pack.lower() not in pack.name.lower():
                continue
            if args.search:
                haystack = f"{rule.id} {rule.title} {rule.description}".lower()
                if args.search.lower() not in haystack:
                    continue
            selected.append((pack, rule))

    if args.json:
        if args.all or filters_active:
            payload = {
                "rules": [
                    {
                        "id": rule.id,
                        "type": rule.type,
                        "severity": rule.severity,
                        "title": rule.title,
                        "pack": pack.name,
                        "vendor": pack.vendor,
                        "source": _pack_source_label(pack, downloaded),
                    }
                    for pack, rule in selected
                ]
            }
        else:
            payload = {
                "packs": [
                    {
                        "name": pack.name,
                        "vendor": pack.vendor,
                        "version": pack.version,
                        "data_as_of": pack.data_as_of,
                        "source": _pack_source_label(pack, downloaded),
                        "rules": len(pack.rules),
                        "types": {
                            kind: sum(1 for r in pack.rules if r.type == kind)
                            for kind in ("config", "filter", "version")
                        },
                    }
                    for pack in packs
                ]
            }
        print(_json.dumps(payload, indent=2))
        return EXIT_OK

    if not args.all and not filters_active:
        table = Table(title="Rule packs")
        table.add_column("Pack")
        table.add_column("Vendor")
        table.add_column("Version")
        table.add_column("Data as of")
        for column in ("Rules", "config", "filter", "version"):
            table.add_column(column, justify="right")
        table.add_column("Source")
        total = 0
        for pack in packs:
            counts = {
                kind: sum(1 for r in pack.rules if r.type == kind)
                for kind in ("config", "filter", "version")
            }
            total += len(pack.rules)
            table.add_row(
                pack.name,
                pack.vendor,
                pack.version,
                pack.data_as_of or "-",
                str(len(pack.rules)),
                str(counts["config"]),
                str(counts["filter"]),
                str(counts["version"]),
                _pack_source_label(pack, downloaded),
            )
        console.print(table)
        console.print(
            f"[dim]{len(packs)} pack(s), {total} rules. "
            "Use [bold]--all[/bold] or filters (--vendor/--type/--severity/--pack/--search) "
            "to list individual rules, or [bold]rules show <id>[/bold] for details.[/dim]"
        )
        return EXIT_OK

    table = Table(title=f"Rules ({len(selected)} match{'es' if len(selected) != 1 else ''})")
    table.add_column("Rule id")
    table.add_column("Type")
    table.add_column("Severity")
    table.add_column("Pack")
    table.add_column("Title", overflow="fold")
    for pack, rule in selected:
        table.add_row(rule.id, rule.type, rule.severity, pack.name, rule.title)
    console.print(table)
    if not selected:
        console.print("[yellow]No rules matched the filters.[/yellow]")
    return EXIT_OK


def _describe_rule_match(rule) -> list[str]:
    from .rules import Condition

    match = rule.match
    if isinstance(match, Condition):
        return [match.describe()]
    if not isinstance(match, dict):
        return []
    lines: list[str] = []
    for key in (
        "action", "enabled", "source_any", "destination_any", "service_any",
        "src_zone", "dst_zone", "require_zones", "logged",
    ):
        if key in match and match[key] is not None:
            lines.append(f"{key}: {match[key]}")
    service = match.get("service")
    if service:
        ports = ", ".join(str(p) for p in service.get("ports", []))
        lines.append(f"service: protocol={service.get('protocol', 'any')} ports={ports}")
    for cond in match.get("all", []) or []:
        lines.append(f"all: {cond.describe()}")
    for cond in match.get("any", []) or []:
        lines.append(f"any: {cond.describe()}")
    return lines


def _rule_payload(pack, rule) -> dict:
    from .rules import Condition

    if isinstance(rule.match, Condition):
        match: object = {"condition": rule.match.describe()}
    elif isinstance(rule.match, dict):
        match = {
            key: ([c.describe() for c in value] if key in ("all", "any") else value)
            for key, value in rule.match.items()
        }
    else:
        match = None
    return {
        "id": rule.id,
        "type": rule.type,
        "severity": rule.severity,
        "title": rule.title,
        "description": rule.description,
        "recommendation": rule.recommendation,
        "note": rule.note,
        "references": list(rule.references),
        "match": match,
        "cves": list(rule.cves),
        "affected": list(rule.affected),
        "pack": {
            "name": pack.name,
            "vendor": pack.vendor,
            "version": pack.version,
            "source": pack.source,
        },
    }


def cmd_rules_show(args) -> int:
    console = _console()
    import difflib
    import json as _json

    from rich.panel import Panel
    from rich.table import Table

    from .rules import RulePackError, load_packs

    try:
        packs = load_packs(extra_paths=args.rules, include_downloaded=True)
    except RulePackError as exc:
        console.print(f"[red]rule pack error:[/red] {exc}")
        return EXIT_ERROR

    found = None
    all_ids: list[str] = []
    for pack in packs:
        for rule in pack.rules:
            all_ids.append(rule.id)
            if rule.id.lower() == args.rule_id.lower():
                found = (pack, rule)
                break
        if found:
            break

    if found is None:
        console.print(f"[red]rule not found:[/red] {args.rule_id}")
        suggestions = difflib.get_close_matches(args.rule_id, all_ids, n=5, cutoff=0.5)
        if suggestions:
            console.print("Did you mean: " + ", ".join(f"[bold]{s}[/bold]" for s in suggestions))
        else:
            console.print("Use [bold]firewall-badger rules list --all[/bold] to browse rule ids.")
        return EXIT_ERROR

    pack, rule = found
    if args.json:
        print(_json.dumps(_rule_payload(pack, rule), indent=2))
        return EXIT_OK

    console.print(
        Panel(
            f"[bold]{rule.title}[/bold]\n"
            f"{rule.id}  ·  {rule.severity.upper()}  ·  {rule.type}  ·  "
            f"pack {pack.name} v{pack.version}",
            title="Rule",
            expand=False,
        )
    )
    if rule.description:
        console.print(Panel(rule.description, title="Description", border_style="dim"))
    if rule.recommendation:
        console.print(Panel(rule.recommendation, title="Recommendation", border_style="dim"))
    if rule.note:
        console.print(f"[dim]Note:[/dim] {rule.note}")

    match_lines = _describe_rule_match(rule)
    if match_lines:
        table = Table(title="Matching", show_header=False)
        table.add_column("Condition", overflow="fold")
        for line in match_lines:
            table.add_row(line)
        console.print(table)

    if rule.type == "version":
        affected = Table(title="Affected releases")
        affected.add_column("Release line(s)")
        affected.add_column("Boundary")
        for spec in rule.affected:
            lines = ", ".join(spec.get("lines", [])) or "-"
            if spec.get("eol"):
                boundary = "end of life (no fixes)"
            elif spec.get("fixed_in"):
                boundary = f"fixed in {spec['fixed_in']}"
            elif spec.get("affected_upto"):
                boundary = f"known vulnerable up to {spec['affected_upto']}"
            else:
                boundary = "-"
            affected.add_row(lines, boundary)
        console.print(affected)

        if rule.cves:
            cves = Table(title="CVEs")
            cves.add_column("CVE")
            cves.add_column("CVSS", justify="right")
            cves.add_column("KEV")
            cves.add_column("Summary", overflow="fold")
            for cve in rule.cves:
                score = cve.get("cvss")
                cves.add_row(
                    str(cve.get("id", "")),
                    f"{score:.1f}" if isinstance(score, (int, float)) else "-",
                    "yes" if cve.get("kev") else "-",
                    str(cve.get("summary", "")),
                )
            console.print(cves)

    if rule.references:
        console.print("[bold]References[/bold]")
        for ref in rule.references:
            console.print(f"  [link={ref}]{ref}[/link]")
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
            f"Downloaded CVE packs are stored in [bold]{packs_dir()}[/bold]."
        )
    else:
        console.print(
            f"No downloaded packs. `firewall-badger cve update` installs refreshed CVE data into {packs_dir()}."
        )
    console.print(f"[dim]{NVD_NOTICE}[/dim]")
    return EXIT_OK if rows else EXIT_ERROR


def cmd_cve_update(args) -> int:
    console = _console()
    from .channel import ChannelError, fetch_packs, install_packs, load_manifest, remove_downloaded

    if args.remove_downloaded:
        removed = remove_downloaded()
        console.print(f"Removed {removed} downloaded pack file(s). Run `firewall-badger cve update` to restore CVE coverage.")
        console.print(f"[dim]{NVD_NOTICE}[/dim]")
        return EXIT_OK

    custom_channel = args.channel or os.environ.get("FIREWALL_BADGER_CHANNEL")
    source = args.from_file or custom_channel or DEFAULT_CHANNEL
    if not source:
        console.print("[red]error:[/red] no CVE channel configured.")
        console.print(
            "Provide one with [bold]--channel URL[/bold] or set [bold]$FIREWALL_BADGER_CHANNEL[/bold] "
            "(the base URL of the channel, e.g. the cve-data branch of the project repository)."
        )
        return EXIT_ERROR
    # Never send credentials for an old private channel to the public default.
    token = (args.token or os.environ.get("FIREWALL_BADGER_CHANNEL_TOKEN")) if custom_channel and not args.from_file else None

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
    console.print(f"[dim]{NVD_NOTICE}[/dim]")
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
        help="ignore CVE packs installed by `cve update`",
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

    p_list = rules_sub.add_parser(
        "list", help="summarise rule packs, or list individual rules with --all/filters"
    )
    p_list.add_argument("--vendor", help="filter by vendor (e.g. cisco_ftd, paloalto, common)")
    p_list.add_argument("--type", choices=("config", "filter", "version"), help="filter by rule type")
    p_list.add_argument("--severity", choices=SEVERITIES, help="filter by severity")
    p_list.add_argument("--pack", help="substring match on pack name")
    p_list.add_argument("--search", help="substring match on rule id, title or description")
    p_list.add_argument("--all", action="store_true", help="list every rule (no summary)")
    p_list.add_argument("--json", action="store_true", help="machine-readable output")
    p_list.add_argument("--rules", action="append", default=[], help="additional rule pack file or directory")
    p_list.set_defaults(func=cmd_rules_list)

    p_show = rules_sub.add_parser("show", help="show full detail for one rule")
    p_show.add_argument("rule_id", help="exact rule id (e.g. PA-CVE-2024-3400)")
    p_show.add_argument("--json", action="store_true", help="machine-readable output")
    p_show.add_argument("--rules", action="append", default=[], help="additional rule pack file or directory")
    p_show.set_defaults(func=cmd_rules_show)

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
        help="delete downloaded CVE packs",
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
