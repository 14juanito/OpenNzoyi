"""External resource enrichment — CVE / CISA KEV lookup.

Lets the agents consult an **external knowledge base** to turn a discovered
service (product + version) into known, exploitable CVEs — so VulnFinderAgent
prioritises what actually matters (KEV-listed, exploited in the wild).

Privacy & safety (project rules):
* Only **product / version strings** ever leave the process — never the user's
  identity, the task name, or the target's address.
* A **generic** User-Agent is used (no project/user name).
* **Offline-first**: a built-in KB answers without any network. The live NVD
  lookup is opt-in (`NZOYI_ENRICH_NVD=1`) and **degrades silently** to the KB
  on any error (deterministic fallback — no hard network dependency).
"""

from __future__ import annotations

import os
import re
from typing import Any

# Built-in KB: product keyword -> known high-impact CVEs. `kev` = listed in the
# CISA Known Exploited Vulnerabilities catalog. Curated, verifiable; extend via
# PRs or the live NVD lookup.
_KB: dict[str, list[dict[str, Any]]] = {
    "apache httpd": [
        {"id": "CVE-2021-41773", "cvss": 7.5, "kev": True, "desc": "Path traversal / RCE (2.4.49)"},
        {"id": "CVE-2021-42013", "cvss": 9.8, "kev": True, "desc": "Path traversal / RCE (2.4.50)"},
    ],
    "log4j": [{"id": "CVE-2021-44228", "cvss": 10.0, "kev": True, "desc": "Log4Shell RCE"}],
    "openssh": [{"id": "CVE-2024-6387", "cvss": 8.1, "kev": False, "desc": "regreSSHion RCE"}],
    "confluence": [{"id": "CVE-2023-22527", "cvss": 9.8, "kev": True, "desc": "SSTI RCE"}],
    "activemq": [{"id": "CVE-2023-46604", "cvss": 10.0, "kev": True, "desc": "OpenWire deserialization RCE"}],
    "jenkins": [{"id": "CVE-2024-23897", "cvss": 9.8, "kev": True, "desc": "Arbitrary file read → RCE"}],
    "teamcity": [{"id": "CVE-2023-42793", "cvss": 9.8, "kev": True, "desc": "Auth bypass → RCE"}],
    "exchange": [{"id": "CVE-2021-34473", "cvss": 9.8, "kev": True, "desc": "ProxyShell RCE"}],
    "fortinet": [{"id": "CVE-2024-21762", "cvss": 9.8, "kev": True, "desc": "FortiOS SSL VPN RCE"}],
    "glibc": [{"id": "CVE-2023-4911", "cvss": 7.8, "kev": True, "desc": "Looney Tunables local priv-esc"}],
    "windows netlogon": [{"id": "CVE-2020-1472", "cvss": 10.0, "kev": True, "desc": "Zerologon"}],
}

_UA = "OpenNzoyi-enricher/1.0"  # generic; never leaks project/user identity


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


class CVEEnricher:
    def __init__(self, use_nvd: bool | None = None) -> None:
        self.use_nvd = (os.environ.get("NZOYI_ENRICH_NVD") == "1"
                        if use_nvd is None else use_nvd)

    def enrich(self, product: str, version: str | None = None) -> list[dict[str, Any]]:
        """Return known CVEs for a product (+ optional version). KB first, then
        optional live NVD (deduplicated), KEV entries first."""
        key = _norm(product)
        out: list[dict[str, Any]] = []
        for kw, cves in _KB.items():
            if kw in key or key in kw:
                out.extend(cves)
        if self.use_nvd:
            try:
                out.extend(self._nvd(product, version))
            except Exception:  # noqa: BLE001 — never block on the network
                pass
        # dedup by id, KEV first
        seen: dict[str, dict[str, Any]] = {}
        for c in out:
            seen.setdefault(c["id"], c)
        return sorted(seen.values(), key=lambda c: (not c.get("kev"), -(c.get("cvss") or 0)))

    def _nvd(self, product: str, version: str | None) -> list[dict[str, Any]]:
        import json
        from urllib.parse import urlencode

        from enrichment.resources import GLOBAL_RESOURCES

        # Only the product/version keyword is sent — no user/target identity.
        # All external egress goes through the audited, allowlisted gateway.
        kw = product if not version else f"{product} {version}"
        qs = urlencode({"keywordSearch": kw, "resultsPerPage": 5})
        res = GLOBAL_RESOURCES.fetch(
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?{qs}")
        if not res.get("allowed") or not res.get("content"):
            return []
        data = json.loads(res["content"])
        out: list[dict[str, Any]] = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = cve.get("id")
            if not cid:
                continue
            metrics = cve.get("metrics", {})
            score = None
            for k in ("cvssMetricV31", "cvssMetricV30"):
                if metrics.get(k):
                    score = metrics[k][0]["cvssData"].get("baseScore")
                    break
            out.append({"id": cid, "cvss": score, "kev": False, "desc": "NVD"})
        return out


GLOBAL_ENRICHER = CVEEnricher()
