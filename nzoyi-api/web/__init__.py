"""Surface web de NZOYI : crawl → analyse passive → WAF → DAST → findings.

Parité fonctionnelle avec la couche web d'ARTEX (crawler authentifié, analyse,
tests actifs), réimplémentée en Python propre. Chaque composant réseau est
injectable (fetch/send), donc tout est testable hors-ligne ; le cœur RL
réseau n'est jamais couplé.
"""

from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from web.model import HttpResponse, SiteMap
from web.crawler import Crawler, parse_page
from web.passive import analyze_many
from web.waf import fingerprint, WafVerdict
from web.dast import DastScanner, DastResult

__all__ = ["scan", "WebScan", "WEB_STORE", "HttpResponse", "httpx_fetcher", "httpx_sender"]


async def _maybe_await(v):
    if asyncio.iscoroutine(v) or isinstance(v, Awaitable):
        return await v
    return v


@dataclass
class WebScan:
    seed: str
    sitemap: SiteMap
    waf: WafVerdict | None
    passive_findings: list[dict[str, Any]]
    dast: DastResult
    findings: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        for f in self.findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        return {
            "seed": self.seed,
            "sitemap": self.sitemap.to_dict(),
            "waf": {"detected": self.waf.detected, "vendor": self.waf.vendor} if self.waf else None,
            "passive": len(self.passive_findings),
            "dast": self.dast.summary(),
            "findings_by_severity": by_sev,
            "findings_total": len(self.findings),
        }

    def to_dict(self) -> dict[str, Any]:
        return {"summary": self.summary(), "findings": self.findings}


async def scan(
    seed: str,
    *,
    responses: list[HttpResponse] | None = None,
    fetch: Callable | None = None,
    send: Callable | None = None,
    classes: list[str] | None = None,
    scope_hosts: list[str] | None = None,
    max_pages: int = 40,
) -> WebScan:
    """Lance un scan web.

    - ``fetch`` fourni → crawl actif (sinon ``responses`` construit la carte) ;
    - ``responses`` (réponses capturées) → analyse passive + empreinte WAF ;
    - ``send`` fourni → tests DAST actifs (+ mesure d'évasion WAF).
    Tous facultatifs : ce qui est absent est simplement sauté."""
    sm = SiteMap(seed)
    collected: list[HttpResponse] = list(responses or [])

    if fetch is not None:
        store: list[HttpResponse] = []

        async def _capture(u: str) -> HttpResponse:
            r = await _maybe_await(fetch(u))
            store.append(r)
            return r

        sm = await Crawler(_capture, scope_hosts, max_pages).crawl(seed)
        collected += store
    else:
        for r in collected:
            sm.add(parse_page(r))

    passive = analyze_many(collected)
    waf = fingerprint(collected[0]) if collected else None

    dast = DastResult()
    if send is not None:
        dast = await DastScanner(send, classes).scan(sm)

    findings = passive + dast.to_findings()
    return WebScan(seed=seed, sitemap=sm, waf=waf, passive_findings=passive,
                   dast=dast, findings=findings)


# ── senders réels httpx (optionnels) ─────────────────────────────────────────
def httpx_fetcher(client: Any):
    """Fabrique un fetcher basé sur un client httpx (à travers la couche réseau
    autorisée). Import paresseux côté appelant ; jamais requis par les tests."""
    async def _fetch(url: str) -> HttpResponse:
        r = await client.get(url, follow_redirects=True)
        cookies = [{"name": k, "value": v} for k, v in r.cookies.items()]
        return HttpResponse(url=str(r.url), status=r.status_code,
                            headers=dict(r.headers), body=r.text, cookies=cookies)
    return _fetch


def httpx_sender(client: Any):
    """Fabrique un sender DAST basé sur un client httpx."""
    from urllib.parse import urlencode

    async def _send(method: str, url: str, param: str, via: str, value: str) -> HttpResponse:
        if via == "form" and method.lower() == "post":
            r = await client.post(url, data={param: value}, follow_redirects=False)
        else:
            sep = "&" if "?" in url else "?"
            r = await client.get(f"{url}{sep}{urlencode({param: value})}", follow_redirects=False)
        return HttpResponse(url=str(r.url), status=r.status_code,
                            headers=dict(r.headers), body=r.text)
    return _send


class _WebStore:
    def __init__(self) -> None:
        self._by_task: dict[str, WebScan] = {}
        self._lock = threading.RLock()

    def put(self, task_id: str, scan_: WebScan) -> None:
        with self._lock:
            self._by_task[task_id] = scan_

    def get(self, task_id: str) -> WebScan | None:
        with self._lock:
            return self._by_task.get(task_id)


WEB_STORE = _WebStore()
