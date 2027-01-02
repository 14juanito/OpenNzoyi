"""Tests de l'exposition : fichiers sensibles, secrets, SCA, SSRF→IMDS (web/exposure.py) — #5."""

from __future__ import annotations

import asyncio

from web.exposure import ExposureScanner
from web.model import HttpResponse, Page, SiteMap


def _sitemap() -> SiteMap:
    sm = SiteMap("http://t/")
    sm.add(Page(url="http://t/fetch?url=http://x&id=1", params=["url", "id"]))
    return sm


# App factice exposant .git/config, une clé AWS, et un package-lock vulnérable.
def _leaky_fetch():
    def fetch(url):
        if url.endswith("/.git/config"):
            return HttpResponse(url=url, status=200,
                                body="[core]\n\trepositoryformatversion = 0\n")
        if url.endswith("/.env"):
            return HttpResponse(url=url, status=200,
                                body="DB_PASSWORD=hunter2\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n")
        if url.endswith("/package-lock.json"):
            return HttpResponse(url=url, status=200,
                                body='{"dependencies": {"log4j": {"version": "2.14.1"}}}')
        return HttpResponse(url=url, status=404, body="not found")
    return fetch


def test_detects_exposed_files_and_secret():
    res = asyncio.run(ExposureScanner(fetch=_leaky_fetch()).scan("http://t/"))
    cats = {f.category for f in res.findings}
    assert "exposed_file" in cats               # .git/config servi
    assert "secret_leak" in cats                # clé AWS dans .env
    d = {f["kind"] for f in res.to_findings()}
    assert "exp_exposed_file" in d and "exp_secret_leak" in d
    # fichier servi = verified ; secret = candidat unverified
    efile = next(f for f in res.to_findings() if f["kind"] == "exp_exposed_file")
    sleak = next(f for f in res.to_findings() if f["kind"] == "exp_secret_leak")
    assert efile["status"] == "verified" and sleak["status"] == "unverified"


def test_sca_maps_dependency_to_cve():
    res = asyncio.run(ExposureScanner(fetch=_leaky_fetch()).scan("http://t/"))
    sca = [f for f in res.findings if f.category == "sca_vuln"]
    assert sca and any(f.extra.get("cve") == "CVE-2021-44228" for f in sca)  # Log4Shell


def test_ssrf_param_surface():
    res = asyncio.run(ExposureScanner(fetch=None).scan("http://t/", sitemap=_sitemap()))
    ssrf = [f for f in res.findings if f.category == "ssrf_param"]
    assert ssrf and ssrf[0].extra.get("param") == "url"
    assert all(f.category == "ssrf_param" for f in res.findings)   # sans fetch, rien d'autre


def test_no_finding_on_clean_app():
    def clean(url):
        return HttpResponse(url=url, status=404, body="")
    res = asyncio.run(ExposureScanner(fetch=clean).scan("http://t/"))
    assert res.findings == [] and res.probes > 0
