import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parent.parent / "examples"
CVE_FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def cve_packs():
    from firewall_badger.rules import load_builtin_packs, load_pack

    return load_builtin_packs() + [load_pack(p) for p in sorted(CVE_FIXTURES.glob("*-cve.yaml"))]


@pytest.fixture(scope="session")
def examples_dir() -> Path:
    return EXAMPLES


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """Keep downloaded CVE packs (user data dir) out of the test environment."""
    monkeypatch.setenv("FIREWALL_BADGER_DATA_DIR", str(tmp_path / "fb-data"))
    monkeypatch.delenv("FIREWALL_BADGER_CHANNEL", raising=False)
    monkeypatch.delenv("FIREWALL_BADGER_CHANNEL_TOKEN", raising=False)
    return tmp_path / "fb-data"


@pytest.fixture
def installed_cve_fixture(isolated_data_dir):
    from firewall_badger.datadir import packs_dir

    target = packs_dir()
    target.mkdir(parents=True)
    (target / "paloalto-cve.yaml").write_bytes((CVE_FIXTURES / "paloalto-cve.yaml").read_bytes())


def load_fmc_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("make_fmc_sample", EXAMPLES / "make_fmc_sample.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["make_fmc_sample"] = module
    spec.loader.exec_module(module)
    return module
