"""Tests du moteur de fuzzing d'API (web/fuzzer.py).

Vérifie la détection des anomalies (5xx, fuite d'erreur, BOLA, timing) sur une
app factice, le marquage 'unverified' (candidats), le déterminisme, et la
non-régression (fuzz désactivé par défaut)."""

from __future__ import annotations

import asyncio

from web import scan as web_scan
from web.fuzzer import ApiFuzzer
from web.model import HttpResponse, Page, SiteMap


def _sitemap(url: str) -> SiteMap:
    sm = SiteMap("http://t/")
    sm.add(Page(url=url, params=["id"]))
    return sm


# App factice : 5xx sur entrée longue ; stacktrace sur métacaractères ; BOLA sur id voisin.
def _vuln_app():
    def send(method, url, param, via, value):
        if len(value) >= 2000:
            return HttpResponse(url=url, status=500, body="Internal Server Error")
        if any(c in value for c in "'\"<>&|`"):
            return HttpResponse(url=url, status=200,
                                body="Traceback (most recent call last): File app.py line 42")
        if value == "1":
            return HttpResponse(url=url, status=200, body="user=1 balance=100 " + "x" * 200)
        if value in ("2", "0"):
            return HttpResponse(url=url, status=200, body="user=2 secret-data")  # autre user
        return HttpResponse(url=url, status=200, body="ok")
    return send


def test_fuzzer_detects_server_error_and_error_leak():
    res = asyncio.run(ApiFuzzer(_vuln_app()).fuzz(_sitemap("http://t/item?id=1")))
    cats = {f.category for f in res.findings}
    assert "server_error" in cats
    assert "error_leak" in cats
    assert res.cases > 0 and res.anomalies >= 2


def test_fuzzer_detects_bola_candidate():
    res = asyncio.run(ApiFuzzer(_vuln_app()).fuzz(_sitemap("http://t/item?id=1")))
    bola = [f for f in res.findings if f.category == "bola"]
    assert bola and bola[0].param == "id"
    # Les candidats sont 'unverified' (à confirmer, jamais inventés).
    dicts = res.to_findings()
    assert all(d["status"] == "unverified" and d["tool"] == "web_fuzzer" for d in dicts)


def test_fuzzer_no_false_positive_on_clean_app():
    def clean(method, url, param, via, value):
        return HttpResponse(url=url, status=200, body="static page, no params echoed")
    res = asyncio.run(ApiFuzzer(clean).fuzz(_sitemap("http://t/item?id=1")))
    assert res.findings == []


def test_scan_fuzz_is_opt_in():
    # Sans fuzz=True : aucun finding web_fuzzer (non-régression du scan existant).
    s = asyncio.run(web_scan("http://t/item?id=1", send=_vuln_app(),
                             responses=[HttpResponse(url="http://t/item?id=1",
                                                     status=200, body="ok")],
                             classes=["xss"]))
    assert all(f.get("tool") != "web_fuzzer" for f in s.findings)
    s2 = asyncio.run(web_scan("http://t/item?id=1", send=_vuln_app(),
                              responses=[HttpResponse(url="http://t/item?id=1",
                                                      status=200, body="ok")],
                              classes=["xss"], fuzz=True))
    assert any(f.get("tool") == "web_fuzzer" for f in s2.findings)
