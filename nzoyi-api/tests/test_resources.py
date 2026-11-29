"""External resource gateway — deny-by-default, no internal pivot, audit log."""

from fastapi.testclient import TestClient

import server
from enrichment.resources import ResourceGateway

client = TestClient(server.app)


def test_deny_by_default():
    gw = ResourceGateway()
    r = gw.fetch("https://evil.example.com/x")
    assert r["allowed"] is False and "non autorisé" in r["reason"]


def test_refuses_internal_pivot():
    gw = ResourceGateway()
    for url in ("http://127.0.0.1/x", "http://192.168.100.11/x", "http://10.0.0.5/x"):
        r = gw.fetch(url)
        assert r["allowed"] is False, url  # never a pivot into the lab


def test_allow_then_logged():
    gw = ResourceGateway()
    gw.allow("api.example.com")
    assert "api.example.com" in gw.allowlist
    gw.fetch("https://notallowed.test/x")  # denied → logged
    log = gw.log()
    assert log and log[0]["allowed"] is False


def test_endpoints():
    assert "services.nvd.nist.gov" in client.get("/api/resources").json()["allowlist"]
    denied = client.post("/api/resources/fetch", json={"url": "https://nope.test/x"}).json()
    assert denied["allowed"] is False
    allowed = client.post("/api/resources/allow", json={"host": "example.org"}).json()
    assert "example.org" in allowed["allowlist"]
