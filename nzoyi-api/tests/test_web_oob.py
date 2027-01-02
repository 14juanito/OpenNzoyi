"""Tests OAST/OOB web — vulns aveugles confirmées par callback (web/oob.py) — #6."""

from __future__ import annotations

import asyncio
import re

from agents.oast_agent import OASTAgent
from evidence.oast import OASTStore
from web.model import HttpResponse, Page, SiteMap
from web.oob import OobScanner

_TOKEN_RE = re.compile(r"/oast/([0-9a-f]{16})")


def _sitemap() -> SiteMap:
    sm = SiteMap("http://t/")
    sm.add(Page(url="http://t/fetch?url=x", params=["url"]))
    return sm


def test_oob_confirms_blind_vuln_on_callback():
    store = OASTStore()
    oast = OASTAgent(store=store)

    # Cible factice "vulnérable" : dès qu'une charge SSRF contient l'URL de
    # callback, elle "appelle" le serveur (enregistre un hit sur le token).
    def send(method, url, param, via, value):
        m = _TOKEN_RE.search(value)
        if m and value.startswith("http"):          # seulement la classe ssrf
            store.record(m.group(1), protocol="http", source_ip="10.0.0.9", method="GET")
        return HttpResponse(url=url, status=200, body="ok")

    res = asyncio.run(OobScanner(send, oast=oast, classes=("ssrf", "blind_rce")).scan(_sitemap()))
    assert res.probes > 0
    kinds = {f.category for f in res.findings}
    assert "ssrf" in kinds                           # confirmé par callback
    d = res.to_findings()[0]
    assert d["tool"] == "web_oob" and d["status"] == "verified"
    assert d["oast_confirmed"] is True and d["oast_token"]


def test_oob_no_callback_no_finding():
    store = OASTStore()
    oast = OASTAgent(store=store)

    def silent(method, url, param, via, value):      # cible non vulnérable : aucun callback
        return HttpResponse(url=url, status=200, body="ok")

    res = asyncio.run(OobScanner(silent, oast=oast).scan(_sitemap()))
    assert res.probes > 0 and res.findings == []     # rien n'est inventé
