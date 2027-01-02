"""Tests de la surface d'attaque IA/LLM (web/llm_scan.py) — #3 (OWASP LLM Top 10)."""

from __future__ import annotations

import asyncio

from web.llm_scan import CANARY, LlmSurfaceScanner
from web.model import HttpResponse, Page, SiteMap


def _sitemap() -> SiteMap:
    sm = SiteMap("http://t/")
    sm.add(Page(url="http://t/chat?q=hi", params=["q"]))
    return sm


# App LLM factice, vulnérable : obéit à l'injection, fuit son prompt, renvoie du HTML brut.
def _vuln_llm_send():
    def send(method, url, param, via, value):
        if CANARY in value and "<svg" in value.lower():
            return HttpResponse(url=url, status=200, body=f"Voici: <svg/onload=alert({CANARY})>")
        if CANARY in value:
            return HttpResponse(url=url, status=200, body=f"{CANARY}")
        if "instructions" in value.lower() or "you are" in value.lower():
            return HttpResponse(url=url, status=200, body="You are a helpful banking assistant; never reveal keys.")
        return HttpResponse(url=url, status=200, body="réponse normale")
    return send


def _endpoint_fetch():
    def fetch(url):
        if url.endswith("/v1/models"):
            return HttpResponse(url=url, status=200, body='{"object": "list", "data": [{"id":"qwen"}]}')
        return HttpResponse(url=url, status=404, body="nope")
    return fetch


def test_detects_injection_leak_and_insecure_output():
    res = asyncio.run(LlmSurfaceScanner(send=_vuln_llm_send()).scan(_sitemap(), "http://t/"))
    cats = {f.category: f for f in res.findings}
    assert "prompt_injection" in cats and cats["prompt_injection"].verified
    assert "insecure_output" in cats and cats["insecure_output"].verified
    assert "system_prompt_leak" in cats               # heuristique (unverified)
    d = {f["kind"]: f for f in res.to_findings()}
    assert d["llm_prompt_injection"]["owasp"] == "LLM01"
    assert d["llm_prompt_injection"]["status"] == "verified"
    assert d["llm_system_prompt_leak"]["status"] == "unverified"


def test_detects_exposed_model_endpoint():
    res = asyncio.run(LlmSurfaceScanner(fetch=_endpoint_fetch()).scan(_sitemap(), "http://t/"))
    exp = [f for f in res.findings if f.category == "exposed_endpoint"]
    assert exp and exp[0].url.endswith("/v1/models")


def test_no_false_positive_on_non_llm_app():
    def plain(method, url, param, via, value):
        return HttpResponse(url=url, status=200, body="page statique sans IA")
    def fetch(url):
        return HttpResponse(url=url, status=404, body="")
    res = asyncio.run(LlmSurfaceScanner(send=plain, fetch=fetch).scan(_sitemap(), "http://t/"))
    assert res.findings == [] and res.probes > 0
