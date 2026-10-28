import pytest

from firewall_badger.engine.cve import cmp_versions, line_matches, try_parse_version


def test_version_ordering():
    assert cmp_versions("10.2.6", "10.2.9-h1") < 0
    assert cmp_versions("10.2.9-h1", "10.2.9") > 0
    assert cmp_versions("10.2.9-h2", "10.2.9-h1") > 0
    assert cmp_versions("7.2.5", "7.2.5.4") < 0
    assert cmp_versions("7.2.3", "7.2.3") == 0
    assert cmp_versions("7.4.2", "7.4.1") > 0


def test_try_parse_version():
    assert try_parse_version("7.2.5") == (7, 2, 5)
    assert try_parse_version("10.2.9-h1") == (10, 2, 9, 1)
    assert try_parse_version("v7.2") == (7, 2)
    assert try_parse_version("garbage") is None
    assert try_parse_version("") is None


def test_line_matches():
    assert line_matches("10.2.6", "10.2") is True
    assert line_matches("10.2.9-h1", "10.2") is True
    assert line_matches("7.4.1", "10.2") is False
    assert line_matches("7.2.3", "7.2") is True
    assert line_matches("7.4.2", "7.4") is True


def test_cmp_invalid():
    with pytest.raises(ValueError):
        cmp_versions("nonsense", "1.0")
