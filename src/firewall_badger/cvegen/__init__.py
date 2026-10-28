"""CVE pack generation.

Consumes CISA KEV and the NVD API 2.0, converts CVE version ranges into the
rule-pack ``lines``/``fixed_in`` model, merges the result with existing packs
(append/update-only, never deleting curated data) and writes the generated
YAML packs consumed by the engine and published to the CVE channel.

Run as::

    python -m firewall_badger.cvegen refresh --out src/firewall_badger/vendors/cve
    python -m firewall_badger.cvegen channel --packs src/firewall_badger/vendors/cve --out channel
"""

from .generate import merge_rules, refresh, write_pack
from .sources import DEFAULT_CPE_PREFIXES, VENDOR_PREFIX, SourceError

__all__ = ["DEFAULT_CPE_PREFIXES", "VENDOR_PREFIX", "SourceError", "merge_rules", "refresh", "write_pack"]
