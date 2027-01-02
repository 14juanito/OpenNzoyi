"""Priorisation « edge-first » au-delà de CISA KEV (#4/6).

Contexte actu : les équipements de périphérie (VPN/firewall/proxy/file-transfer)
sont la cible n°1 et CISA KEV ne couvre qu'une fraction des vulns exploitées.
Ce module enrichit les CVE avec :

* un **score EPSS** (probabilité d'exploitation) — table hors-ligne ; un EPSS
  live (api.first.org) pourra l'alimenter quand le réseau l'autorise ;
* une **classification edge** + repérage **EOL** (fin de support) ;
* un **score de priorité mélangé** (KEV + EPSS + CVSS) et un label d'action.

Objectif : « quoi corriger d'abord », sans dépendre du seul KEV. Aucune
dépendance au cœur RL.
"""

from __future__ import annotations

from typing import Any

# Familles d'équipements de périphérie massivement exploitées (mots-clés produit).
# Ordre = priorité de classification (un produit peut matcher plusieurs classes ;
# les mots-clés fabricant du firewall priment sur le « vpn » générique).
EDGE_CLASSES: dict[str, tuple[str, ...]] = {
    "firewall": ("fortinet", "fortios", "fortigate", "palo alto", "pan-os",
                 "sonicwall", "cisco asa", "checkpoint", "check point"),
    "vpn": ("vpn", "globalprotect", "anyconnect", "pulse", "ivanti", "connect secure"),
    "adc_proxy": ("netscaler", "citrix", "f5", "big-ip", "haproxy", "squid", "proxy"),
    "file_transfer": ("moveit", "goanywhere", "accellion", "filezilla server", "crushftp"),
    "router_nas": ("router", "mikrotik", "draytek", "qnap", "synology", "dd-wrt"),
    "mail_edge": ("exchange", "zimbra", "barracuda", "proofpoint"),
}

# Produits/versions en fin de support (repérage grossier, extensible).
EOL_HINTS: dict[str, tuple[str, ...]] = {
    "exchange": ("2010", "2013"),
    "windows": ("xp", "2003", "2008", "7 "),
    "apache": ("2.2",),
    "php": ("5.", "7.0", "7.1", "7.2"),
    "openssl": ("1.0", "1.1.0"),
}

# EPSS hors-ligne (instantané indicatif ; 0..1). À rafraîchir via un flux EPSS live.
EPSS_KB: dict[str, float] = {
    "CVE-2021-44228": 0.97, "CVE-2021-41773": 0.96, "CVE-2021-42013": 0.95,
    "CVE-2023-22527": 0.94, "CVE-2023-46604": 0.94, "CVE-2024-23897": 0.93,
    "CVE-2023-42793": 0.94, "CVE-2021-34473": 0.97, "CVE-2024-21762": 0.93,
    "CVE-2020-1472": 0.96, "CVE-2024-6387": 0.55, "CVE-2023-4911": 0.72,
}


def classify_edge(product: str) -> dict[str, Any]:
    p = (product or "").lower()
    for klass, kws in EDGE_CLASSES.items():
        if any(k in p for k in kws):
            return {"is_edge": True, "edge_class": klass}
    return {"is_edge": False, "edge_class": None}


def is_eol(product: str, version: str | None) -> bool:
    p = (product or "").lower()
    v = (version or "").lower()
    hay = f"{p} {v}"
    for key, markers in EOL_HINTS.items():
        if key in p and any(m in hay for m in markers):
            return True
    return False


def epss_of(cve: dict[str, Any]) -> float:
    """EPSS connu, sinon proxy dérivé (KEV/CVSS) — borné [0,1]."""
    cid = cve.get("id", "")
    if cid in EPSS_KB:
        return EPSS_KB[cid]
    if cve.get("kev"):
        return 0.75
    return round(min(max((cve.get("cvss") or 0) / 10.0 * 0.5, 0.0), 1.0), 3)


def priority_score(cve: dict[str, Any], *, is_edge: bool = False,
                   eol: bool = False) -> float:
    """Score mélangé 0..1 : CVSS (base) + KEV + EPSS, bonus edge/EOL."""
    score = (cve.get("cvss") or 0) / 10.0 * 0.4
    score += epss_of(cve) * 0.4
    if cve.get("kev"):
        score += 0.2
    if is_edge:
        score += 0.1
    if eol:
        score += 0.1
    return round(min(score, 1.0), 3)


def _label(score: float, cve: dict[str, Any]) -> str:
    if cve.get("kev") or epss_of(cve) >= 0.5 or score >= 0.8:
        return "critical_now"
    if score >= 0.6:
        return "high"
    return "watch"


def prioritize(cves: list[dict[str, Any]], product: str = "",
               version: str | None = None) -> list[dict[str, Any]]:
    """Annote (epss, priorité, edge, eol) et trie par priorité décroissante."""
    edge = classify_edge(product)
    eol = is_eol(product, version)
    out: list[dict[str, Any]] = []
    for cve in cves:
        c = dict(cve)
        c["epss"] = epss_of(cve)
        c["priority_score"] = priority_score(cve, is_edge=edge["is_edge"], eol=eol)
        c["priority"] = _label(c["priority_score"], cve)
        c["is_edge"] = edge["is_edge"]
        c["edge_class"] = edge["edge_class"]
        c["eol"] = eol
        out.append(c)
    out.sort(key=lambda c: (c["priority"] != "critical_now", -c["priority_score"]))
    return out
