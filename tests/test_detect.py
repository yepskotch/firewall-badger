from firewall_badger.detect import detect_format

from conftest import EXAMPLES


def test_detect_panos_xml():
    data = (EXAMPLES / "panos_config.xml").read_bytes()
    assert detect_format(data) == "panos_xml"


def test_detect_panos_set():
    data = (EXAMPLES / "panos_config.set").read_bytes()
    assert detect_format(data) == "panos_set"


def test_detect_ftd_cli():
    data = (EXAMPLES / "ftd_show_running_config.txt").read_bytes()
    assert detect_format(data) == "ftd_cli"


def test_detect_fmc_bundle_tar():
    data = (EXAMPLES / "fmc_export_sample.tar").read_bytes()
    assert detect_format(data) == "fmc_bundle"


def test_detect_unknown():
    assert detect_format(b"") is None
    assert detect_format(b"random text that matches nothing at all") is None
