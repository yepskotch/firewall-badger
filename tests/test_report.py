from firewall_badger.engine.evaluator import Evaluator
from firewall_badger.parsers import parse_file
from firewall_badger.report import render_report
from firewall_badger.rules import load_builtin_packs


def test_report_renders_panos(examples_dir):
    device = parse_file(examples_dir / "panos_config.xml")
    packs = load_builtin_packs()
    findings, warnings = Evaluator(packs).evaluate(device)
    html = render_report(device, findings, packs, warnings)

    assert "Firewall Badger" in html or "firewall-badger" in html
    assert "Executive summary" in html
    assert "Permit rule allows any source to any destination" in html
    assert "PA-CVE-2024-3400" in html
    assert "CVE-2024-3400" in html
    assert "appendix" in html.lower()
    # evidence from the config itself appears (rule names are HTML-escaped)
    assert "Allow any" in html
    # CISA KEV membership is surfaced (CVE-2024-3400 is known-exploited)
    assert "KEV: known exploited" in html

    # Multi-line evidence renders one fact per line (no concatenation)
    assert "Installed version: 10.2.6\nAffected release line: 10.2" in html

    # Findings are separated into report categories, each with an index table
    for label in ("Software vulnerabilities", "Rule-based findings", "Appliance misconfiguration"):
        assert label in html
    assert "Findings by category" in html
    assert 'id="cat-version"' in html
    assert 'id="cat-filter"' in html
    assert 'id="cat-config"' in html
    # Severity anchors point into the category sections
    assert 'href="#cat-version-critical"' in html or 'href="#cat-filter-critical"' in html

    # Branding
    assert "Open-source firewall security auditing" in html
    assert "Dig deeper. Find the risks." in html
    assert "Baseline Assessment, Detection, Guidance, Evaluation &amp; Remediation" in html
    assert "<title>Firewall Badger" in html

    # NVD attribution required by the NVD API terms of service
    assert "This product uses the NVD API but is not endorsed or certified by the NVD." in html

    # Navigation: sticky sidebar TOC (desktop), collapsible TOC (mobile)
    assert 'class="sidebar"' in html
    assert '<nav class="toc">' in html
    assert 'href="#summary"' in html
    assert 'href="#cat-version"' in html
    assert 'href="#appendix-rules"' in html
    assert 'class="toc-mobile"' in html
    assert "scroll spy" in html.lower()
    # disclaimer present
    assert "Disclaimer" in html
    # counts render
    assert "critical" in html


def test_report_is_self_contained(examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    packs = load_builtin_packs()
    findings, warnings = Evaluator(packs).evaluate(device)
    html = render_report(device, findings, packs, warnings)
    # Inline CSS, no external resources
    assert "<style>" in html
    assert "http://" not in html.replace("http://schemas.xmlsoap.org", "")
    assert "https://cdn" not in html
    assert "<script src=" not in html


def test_report_embeds_logo_and_dark_mode(examples_dir):
    device = parse_file(examples_dir / "ftd_show_running_config.txt")
    packs = load_builtin_packs()
    findings, warnings = Evaluator(packs).evaluate(device)
    html = render_report(device, findings, packs, warnings)

    # Logo embedded as data URI (used for both the header image and favicon)
    assert html.count("data:image/png;base64,") == 2
    assert '<img class="logo" src="data:image/png;base64,' in html
    assert '<link rel="icon" href="data:image/png;base64,' in html

    # Dark mode: system preference + manual toggle infrastructure
    assert "prefers-color-scheme: dark" in html
    assert '[data-theme="dark"]' in html
    assert 'id="theme-toggle"' in html
    assert "localStorage" in html

    # The embedded logo adds ~8 KB; overall size scales with the number of
    # findings/CVEs in the loaded packs, so keep this a generous sanity cap.
    assert len(html) < 400_000
