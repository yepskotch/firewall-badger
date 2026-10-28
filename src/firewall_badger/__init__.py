"""firewall-badger - offline security analyzer for exported firewall configurations."""

from importlib import metadata as _metadata

try:
    __version__ = _metadata.version("firewall-badger")
except Exception:  # pragma: no cover - running from source without install
    __version__ = "0.1.0"

__all__ = ["__version__"]
