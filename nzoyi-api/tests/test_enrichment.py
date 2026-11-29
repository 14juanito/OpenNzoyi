"""External CVE/KEV enrichment (offline KB path — no network in tests)."""

from fastapi.testclient import TestClient

import server
from enrichment.cve import CVEEnricher

client = TestClient(server.app)


def test_enrich_known_product_kev_first():
    e = CVEEnricher(use_nvd=False)
    cves = e.enrich("Apache httpd", "2.4.49")
    ids = [c["id"] for c in cves]
    assert "CVE-2021-41773" in ids
    assert cves[0]["kev"] is True  # KEV entries ranked first


def test_enrich_unknown_product_empty():
    assert CVEEnricher(use_nvd=False).enrich("TotallyUnknownService 1.0") == []


def test_enrich_endpoint():
    r = client.get("/api/enrich", params={"product": "ActiveMQ"}).json()
    assert any(c["id"] == "CVE-2023-46604" for c in r["cves"])
