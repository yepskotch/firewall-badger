<p align="center"><img src="logo.jpg" width="150" alt="Firewall Badger logo"></p>

# Firewall Badger

**Open-source firewall security auditing** · *Dig deeper. Find the risks.*

An offline security analyzer for **exported firewall configurations**. Point it at
configuration exports from your firewalls and it produces a self-contained HTML report
of security findings — no network access, no device connections, no data leaves your
machine. CVE data can be refreshed on demand from the project's data channel.

> **BADGER** — Baseline Assessment, Detection, Guidance, Evaluation & Remediation

> **Attribution:** This product uses the NVD API but is not endorsed or certified by the NVD.
> CVE data is refreshed from the NVD API 2.0 and the CISA Known Exploited Vulnerabilities
> catalog.

```
config file → format detection → parser → normalized model
           → rule engine (YAML rule packs) → findings → HTML report
```

## Features

- **Configuration security analysis** — any/any permit rules, external reachability of
  insecure services (SMB, Telnet, FTP, RDP, HTTP, SNMP, WinRM, VNC, databases, container
  APIs …) and appliance misconfigurations (management plane, logging, SNMP, banners)
- **CVE and software-version assessment** — compares the running software version
  against per-vendor CVE data (affected release lines, first fixed builds, CVSS scores,
  CISA KEV flags) refreshed on a schedule from NVD + CISA KEV and downloadable via
  `cve update`
- **Multi-vendor firewall auditing** — Cisco FTD (FMC exports and CLI configs) and
  Palo Alto PAN-OS (XML and `set` exports) today; a new vendor is one parser plus one
  rule pack, not new engine code
- **Actionable findings and remediation advice** — every finding carries configuration
  evidence, a recommendation, references (CVE/CIS/vendor guidance) and a severity
- **Rule packs as data** — all checks live in per-vendor YAML files, validated against a
  JSON schema. Tune severities, add checks, share packs — never touch the code
- **Self-contained HTML reports** — executive summary with risk score, findings grouped by
  severity with config-line evidence and remediation guidance, full appendix tables
- **Dark mode** — reports follow the reader's system preference (`prefers-color-scheme`)
  with a manual light/dark toggle in the header; everything (logo included) is embedded,
  so a report is a single file you can mail around

### Supported vendors / formats

| Vendor | Input format | Notes |
|---|---|---|
| Palo Alto PAN-OS | XML configuration export (candidate/running) | Primary, most structured |
| Palo Alto PAN-OS | `set`-format export (`show config set`) | Line-based parsing |
| Cisco FTD | FMC *Configuration Export* bundle (tar/zip of XML) | Full FTD intent; lenient XML mapping |
| Cisco FTD | `show running-config` text (incl. `show version`) | Device-side fallback; parses `CSM_FW_ACL_`, object-groups, mgmt settings |

Format and vendor are auto-detected; override with `--format` / `--vendor` if needed.

## Install

```bash
pipx install firewall-badger      # or: pip install firewall-badger
```

From source:

```bash
git clone <this repo> && cd firewall-badger
pip install -e .
firewall-badger --version
```

## Quickstart

```bash
# Single config
firewall-badger analyze -i panos-config.xml -o report.html

# A directory of exports (one report per file)
firewall-badger analyze -i exports/ -o reports/

# Fail the shell (exit code 2) if any critical finding exists — CI friendly
firewall-badger analyze -i ftd-config.txt --fail-at critical

# Use your own rule packs (built-ins stay loaded unless told otherwise)
firewall-badger analyze -i config.set --rules my-pack.yaml --rules packs/

# Debug format detection
firewall-badger detect mystery-export.bin

# Refresh CVE data from a channel (explicit, opt-in network action)
firewall-badger cve update --channel https://raw.githubusercontent.com/<owner>/<org>/cve-data/
firewall-badger cve status
```

### CLI reference

```
firewall-badger analyze -i FILE|DIR [-o OUT] [--vendor auto|cisco_ftd|paloalto]
                        [--format auto|ftd_cli|fmc_bundle|panos_xml|panos_set]
                        [--rules DIR|FILE ...] [--no-default-rules]
                        [--no-downloaded-packs]
                        [--template-dir DIR] [--title TEXT]
                        [--fail-at none|info|low|medium|high|critical]
firewall-badger cve status                 # bundled vs downloaded pack versions
firewall-badger cve update [--channel URL] [--token TOKEN] [--from-file ZIP]
                           [--remove-downloaded]
firewall-badger rules validate [PACK...]   # default: built-in packs
firewall-badger rules list                 # pack summary (versions, counts, source)
firewall-badger rules list --all           # list every loaded rule
firewall-badger rules list --type version --vendor paloalto --severity high
firewall-badger rules list --search smb    # search id/title/description
firewall-badger rules list --json          # machine-readable (packs or rules)
firewall-badger rules show PA-CVE-2024-3400 [--json]   # full detail for one rule
firewall-badger detect FILE...             # show detected format
```

Exit codes: `0` OK · `1` error · `2` `--fail-at` threshold met.

## Authoring rule packs

Rule packs are YAML files validated against `rules/schema.json` — a pack with a typo is
rejected loudly at load time (try `firewall-badger rules validate my-pack.yaml`). YAML is
loaded as JSON-compatible data, so JSON packs also work.

A pack has three rule types:

### 1. `config` rules — check configuration state

Conditions select values from the normalized model by dotted path and apply an operator.

```yaml
- id: PA-MGMT-TELNET
  type: config
  title: "Telnet management service is enabled"
  severity: high
  description: >-
    The management plane permits Telnet ...
  recommendation: >-
    Disable the Telnet management service ...
  references:
    - "https://docs.paloaltonetworks.com/pan-os"
  match:
    path: config.deviceconfig.system.service.telnet
    operator: equals
    value: "yes"          # quote! unquoted yes/no become booleans in YAML
```

Compound logic with nested `all:` / `any:` groups:

```yaml
match:
  any:
    - path: snmp.version
      operator: in
      value: ["v1", "v2c"]
    - all:
        - path: snmp.enabled
          operator: equals
          value: true
        - path: snmp.version
          operator: not_exists
```

**Path syntax** (resolved against the parsed `Device` and its `extra` tree):

| Path | Meaning |
|---|---|
| `config.deviceconfig.system.service.telnet` | nested dict keys (PAN-OS config tree) |
| `ssh.any_source` | parser-computed flag (FTD CLI extras) |
| `security_rules.*.source.any` | `*` iterates lists/dicts |
| `management[name=snmp].version` | segment predicate `field=value` (comma = AND) |

**Operators:** `exists`, `not_exists`, `equals`, `not_equals`, `in`, `not_in`,
`contains`, `regex`, `version_lt`, `version_lte`, `version_gt`, `version_gte`.
By default a check passes when *any* resolved value matches; add `quantifier: all` to
require every value to match.

YAML gotcha: unquoted `yes`/`no`/`on`/`off`/version-like numbers (`7.10` → float `7.1`)
are silently coerced. Quote them — validation rejects the common cases, but don't rely
on it.

### 2. `filter` rules — check traffic rules (ACLs / security policies)

Matchers are evaluated against each enabled security rule:

```yaml
- id: COMMON-ACL-SMB-ANY
  type: filter
  title: "SMB (NetBIOS) reachable from any source"
  severity: critical
  description: ...
  recommendation: ...
  match:
    action: permit          # or [permit, trust]; compared after normalization
    source_any: true        # rule genuinely matches any source
    service:
      protocol: any         # any | tcp | udp
      ports: [445, 139]     # ints, "445", or ranges "5900-5906"
```

| Matcher | Meaning |
|---|---|
| `action` | normalized action(s): `permit`, `deny`, `reset`, `trust`, `monitor` |
| `enabled` | defaults to `true`; set `false` to target disabled rules |
| `source_any` / `destination_any` | rule matches *every* address on that side |
| `service_any` | rule does not restrict the service at all (`ip`/`any`) |
| `service` | `{protocol, ports}` port intersection match |
| `src_zone` / `dst_zone` | matches rules whose zones intersect the list |
| `require_zones` | if `true`, rules *without* zone info never match |
| `logged` | `false` flags rules that explicitly disable logging |
| `all` / `any` | extra conditions resolved against the **SecurityRule** (e.g. `path: services.application_default`) |

Rules without port information (e.g. PAN-OS `application-default`) are deliberately
*not* matched by port-specific checks — surfaced instead by informational checks like
`PA-RULE-APPDEFAULT-ANY`.

### 3. `version` rules — CVE / patch-level assessment

```yaml
- id: PA-CVE-2024-3400
  type: version
  title: "Software version affected by CVE-2024-3400 (GlobalProtect RCE)"
  severity: critical
  cves:
    - id: CVE-2024-3400
      cvss: 10.0
      summary: "Unauthenticated command injection in GlobalProtect."
  affected:
    - lines: ["10.2"]          # major.minor release lines
      fixed_in: "10.2.9-h1"    # first fixed build (quote! keep as string)
    - lines: ["11.0"]
      fixed_in: "11.0.4-h1"
```

Version comparison understands `7.2.5.4` (Cisco builds) and `10.2.9-h1` (PAN-OS
hotfixes, which sort *after* the base release). For unsupported software lines use
`eol: true` instead of `fixed_in`. When upstream data only enumerates the affected
versions without naming a fixed build (common in NVD for Cisco/PAN-OS), an entry uses
`affected_upto` (highest known-afflicted version on the line) instead of `fixed_in`,
and the report says the fix level was not published.

> **Important:** the bundled CVE data is a *curated static snapshot* (see each pack's
> description). Always verify affected versions and fixes against current vendor
> advisories before acting on findings.

### Pack anatomy

```yaml
schema_version: 1
pack:
  name: My Custom Checks
  vendor: paloalto        # common | cisco_ftd | paloalto | <future vendor>
  version: "1.0.0"
  description: ...
rules: [...]
```

Packs with `vendor: common` apply to every analyzed device; others only to matching
devices. Load extras with `--rules` (file or directory, repeatable) or disable built-ins
with `--no-default-rules`.

To inspect what is loaded: `rules list` summarises packs (version, `data_as_of`, rule
counts by type, bundled/downloaded), `rules list --all` or the `--vendor` / `--type` /
`--severity` / `--pack` / `--search` filters list individual rules, and
`rules show <rule-id>` prints a rule's description, remediation, matching conditions and
affected releases/CVEs. Both support `--json` for scripting.

## CVE data maintenance

CVE/version checks live in dedicated, machine-refreshed packs under
`src/firewall_badger/vendors/cve/` (`cisco_ftd-cve.yaml`, `paloalto-cve.yaml`),
separate from the hand-written behavioural packs. Each pack declares a `data_as_of`
date and each CVE entry records its `source` URL, `retrieved` date and CISA **KEV**
(known-exploited) membership, which is shown as a badge in reports. Generated rules
keep stable ids (`PA-CVE-…`, `FTD-CVE-…`); a refresh replaces a curated entry only
when NVD is at least as precise — entries with exact fixed builds are preferred over
`affected_upto` bounds.

### How updates flow

```
daily  ┌ GitHub Action: cve-refresh ───────────────────────────────┐
       │ cvegen refresh → NVD + CISA KEV → merge into packs       │
       │ validate → open PR (review + merge)                      │
       └──────────────────────┬───────────────────────────────────┘
                              ▼ merge to main
       ┌ GitHub Action: cve-channel ──────────────────────────────┐
       │ build packs/ + manifest.json (SHA-256) → publish to the  │
       │ cve-data branch + dated GitHub release with a zip        │
       └──────────────────────┬───────────────────────────────────┘
                              ▼
                    firewall-badger cve update
              (verify hashes → schema-validate → install)
```

- **Refresh** (`.github/workflows/cve-refresh.yml`, daily cron + manual dispatch) runs
  `python -m firewall_badger.cvegen refresh`, which queries several versionless CPE
  prefixes per vendor (Cisco has used multiple FTD product names; PAN-OS lives under
  `paloaltonetworks:pan-os`), pulls CVSS scores and the CISA KEV catalog, and
  **merges** the converted data into the existing packs. NVD encodes much of the
  Cisco/PAN-OS data as enumerated affected versions rather than ranges, so entries
  become `fixed_in` when a range is available and `affected_upto` otherwise; ranges
  spanning release lines and unparseable version strings are skipped (never guessed).
  Entries are append/update-only: a failed or partial fetch can never delete data, and
  curated vendor-advisory entries are preserved unless NVD returns the same CVE. The
  workflow validates every pack and opens a PR for review.
- **Publish** (`.github/workflows/cve-channel.yml`) builds the channel directory
  (`packs/` + `manifest.json` with sizes and SHA-256s), pushes it to the `cve-data`
  branch and attaches a `cve-channel.zip` to a dated release.
- **Consume**: `firewall-badger cve update --channel <url>` downloads the manifest,
  verifies hashes, schema-validates the packs and installs them into the user data
  directory. Downloaded packs **shadow bundled packs with the same file name**;
  `analyze --no-downloaded-packs` pins a run to the bundled snapshot.

Packages published to PyPI always bundle whatever CVE data was merged at release time —
the channel lets installed copies stay current between releases.

### Commands

| Command | Purpose |
|---|---|
| `firewall-badger cve status` | bundled vs downloaded pack versions and data dates |
| `firewall-badger cve update --channel URL` | fetch + install the latest packs |
| `firewall-badger cve update --from-file cve-channel.zip` | air-gapped install from a release artifact |
| `firewall-badger cve update --remove-downloaded` | revert to the bundled data |

Configure a default channel with `--channel` or `FIREWALL_BADGER_CHANNEL`. Private
channels/repositories need `--token` or `FIREWALL_BADGER_CHANNEL_TOKEN` (sent as a
bearer token). The channel is any base URL containing `manifest.json` and `packs/` —
e.g. `https://raw.githubusercontent.com/<owner>/<repo>/cve-data/`.

### Running the generator locally

```bash
# refresh generated CVE packs (NVD_API_KEY is optional but raises rate limits)
python -m firewall_badger.cvegen refresh --out src/firewall_badger/vendors/cve

# build a channel directory / zip for manual distribution
python -m firewall_badger.cvegen channel --packs src/firewall_badger/vendors/cve --out channel
```

## Reports

Each analyzed device produces one self-contained HTML file (inline CSS, no external
resources, prints cleanly):

- **Executive summary** — device identity chips, weighted risk score and band, severity
  counts, a findings-by-category table and top risks
- **Findings** — split into three categories so software issues don't drown out policy
  and configuration problems:
  - *Software vulnerabilities* — CVE / patch-level findings for the installed version
  - *Rule-based findings* — exposure created by permit/trust rules (any-any, insecure
    services reachable)
  - *Appliance misconfiguration* — management-plane hardening, logging, SNMP, banners…

  Each category is grouped by severity, and every finding has a description, CVE chips
  (linked to NVD, with KEV badges), collapsible evidence (raw config lines), remediation
  and references
- **Full-width layout with navigation** — a sticky sidebar table of contents (with finding
  counts and scroll-spy highlighting) sits beside the report; on narrow screens it
  collapses into a "Contents" panel at the top, and it is omitted when printing
- **Appendices** — full security-rule table (each rule annotated with the checks that
  flagged it), NAT rules, interfaces, management services, parser warnings, rule-pack
  inventory and a disclaimer

Custom branding/layout: copy `src/firewall_badger/report/templates/`, edit, and pass
`--template-dir` (your templates override the built-ins by filename). The badger logo
(`templates/logo.png` — converted from `logo.jpg` with the outer background made
transparent, keeping the badger's white face stripes intact) is embedded as a data URI;
replace that PNG to rebrand.

## Architecture

```
src/firewall_badger/
├── model.py            # normalized model (Device, SecurityRule, ...)
├── detect.py           # format/vendor sniffing
├── parsers/
│   ├── panos_xml.py    # PAN-OS XML export
│   ├── panos_set.py    # PAN-OS set format
│   ├── ftd_cli.py      # FTD/ASA running-config text
│   └── fmc_bundle.py   # FMC Configuration Export archive
├── rules/              # rule pack schema + loader/validator
├── engine/             # selector/condition evaluator, filter matcher, CVE logic
├── channel.py          # CVE channel manifest: build, verify, install
├── datadir.py          # user data dir for downloaded packs
├── cvegen/             # CVE pack generator (NVD + CISA KEV → YAML)
├── report/             # Jinja2 HTML report
└── vendors/            # rule packs (YAML)
    ├── common.yaml     # vendor-neutral behavioural checks
    ├── cisco_ftd.yaml  # FTD behavioural checks
    ├── paloalto.yaml   # PAN-OS behavioural checks
    └── cve/            # generated CVE data packs (refreshed by CI)
```

The engine only knows the normalized model — adding a vendor means writing one parser
and one rule pack.

## Limitations & honest caveats

- **Synthetic test data.** Parsers were developed against vendor documentation and the
  synthetic examples in `examples/` — not against real production exports. They are
  written to fail soft (unknown lines become warnings, not crashes), but expect a tuning
  pass on real files. The FMC bundle mapping in particular may need adjustments per FMC
  release; it reports unmapped fields as warnings and unresolved endpoints in the report.
- **FTD via CLI sees the pushed config.** FTD is FMC-managed; `show running-config`
  contains the rendered ACLs/objects rather than the full FMC intent. Prefer FMC exports
  when available.
- **`application-default` blindness.** Port-based exposure checks cannot see inside
  App-ID-based rules; those rules are flagged by an informational check instead.
- **No NAT-based exposure analysis yet** — reachability is assessed from security rules.
- **CVE data ages between refreshes.** Bundled packs are a point-in-time snapshot —
  run `firewall-badger cve update` for fresher data. Reports show each pack's
  `data_as_of` date. Generated ranges come from NVD and are deliberately conservative;
  verify affected ranges and fixed builds against vendor advisories before acting.

## Change control

`main` is the protected branch: changes land through pull requests, squash merges
only, and the source branch is deleted automatically after merge. Work on a topic
branch, open a PR, let CI pass, then merge:

```bash
git checkout -b fix/some-issue
# ... changes ...
git push -u origin fix/some-issue
gh pr create --fill
gh pr merge --squash   # head branch is deleted automatically
```

> **Maintainer note:** GitHub only offers branch protection/rulesets on *private*
> repositories with GitHub Pro. On the free plan, make the repository public to
> enable enforcement, or treat the policy as convention until you upgrade. The
> repository merge settings (squash-only, auto-delete head branches, no merge
> commits) apply either way.

## Development

```bash
pip install -e ".[dev]"
python -m pytest          # parsers, engine, rule packs, channel, cvegen, report, CLI
```

`examples/` contains representative synthetic exports for each supported format
(`make_fmc_sample.py` regenerates the FMC bundle fixture). CVE generation and channel
tooling are documented under [CVE data maintenance](#cve-data-maintenance); the GitHub
workflows live in `.github/workflows/`.

### Roadmap ideas

- Real-sample calibration for FMC exports (structured mapping tables)
- Rule shadowing / redundant-rule analysis
- NAT-based external exposure modelling
- SARIF/JSON machine-readable output alongside HTML
- More vendors (FortiGate, Check Point, Sophos, pfSense)
- Signature-verified channel manifests (minisign) and vendor-specific source adapters
  (Cisco openVuln API, PAN-OS advisory portal) to complement NVD
