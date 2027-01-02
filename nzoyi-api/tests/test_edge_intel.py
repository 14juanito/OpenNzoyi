"""Tests de la priorisation edge-first + EPSS (enrichment/edge_intel.py) — #4."""

from __future__ import annotations

from enrichment.edge_intel import (classify_edge, epss_of, is_eol,
                                    prioritize, priority_score)


def test_classify_edge():
    assert classify_edge("FortiOS SSL VPN")["is_edge"] is True
    assert classify_edge("FortiOS SSL VPN")["edge_class"] == "firewall"
    assert classify_edge("MOVEit Transfer")["edge_class"] == "file_transfer"
    assert classify_edge("nginx")["is_edge"] is False


def test_is_eol():
    assert is_eol("Microsoft Exchange", "2013") is True
    assert is_eol("Apache httpd", "2.2.34") is True
    assert is_eol("Apache httpd", "2.4.58") is False


def test_epss_known_and_proxy():
    assert epss_of({"id": "CVE-2021-44228", "cvss": 10.0, "kev": True}) == 0.97
    # Inconnu mais KEV → proxy élevé ; inconnu non-KEV → dérivé du CVSS.
    assert epss_of({"id": "CVE-9999-1", "kev": True}) == 0.75
    assert epss_of({"id": "CVE-9999-2", "cvss": 8.0}) < 0.75


def test_priority_score_and_kev_beats_cvss():
    kev_low = {"id": "CVE-2020-1472", "cvss": 5.0, "kev": True}     # KEV + EPSS élevé
    high_no_kev = {"id": "CVE-9999-3", "cvss": 9.9, "kev": False}   # CVSS haut, pas KEV
    assert priority_score(kev_low) > priority_score(high_no_kev)


def test_prioritize_orders_and_annotates():
    cves = [
        {"id": "CVE-9999-3", "cvss": 9.9, "kev": False, "desc": "x"},
        {"id": "CVE-2024-21762", "cvss": 9.8, "kev": True, "desc": "FortiOS RCE"},
    ]
    out = prioritize(cves, "FortiOS SSL VPN", "7.0")
    assert out[0]["id"] == "CVE-2024-21762"           # KEV + edge en tête
    assert out[0]["priority"] == "critical_now"
    assert out[0]["is_edge"] is True and out[0]["edge_class"] == "firewall"
    assert all("epss" in c and "priority_score" in c for c in out)
