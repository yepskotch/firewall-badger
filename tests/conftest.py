import sys
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).parent.parent / "examples"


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


def load_fmc_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("make_fmc_sample", EXAMPLES / "make_fmc_sample.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["make_fmc_sample"] = module
    spec.loader.exec_module(module)
    return module
