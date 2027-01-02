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
from urllib.parse import urlparse

from web.model import HttpResponse, SiteMap
from web.crawler import Crawler, parse_page, PlaywrightFetcher
from web.passive import analyze_many
from web.waf import fingerprint, WafVerdict
from web.dast import DastScanner, DastResult

__all__ = ["scan", "WebScan", "WEB_STORE", "HttpResponse", "httpx_fetcher",
           "httpx_sender", "LiveSession"]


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
    rl: Any = None,
    fuzz: bool = False,
    llm_surface: bool = False,
    exposure: bool = False,
    oob: bool = False,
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
        vendor = waf.vendor if waf else None
        dast = await DastScanner(send, classes, rl=rl, waf_vendor=vendor).scan(sm)

    fuzz_findings: list[dict[str, Any]] = []
    if send is not None and fuzz:
        from web.fuzzer import ApiFuzzer
        fuzz_res = await ApiFuzzer(send).fuzz(sm)
        fuzz_findings = fuzz_res.to_findings()

    llm_findings: list[dict[str, Any]] = []
    if llm_surface and (send is not None or fetch is not None):
        from web.llm_scan import LlmSurfaceScanner
        llm_res = await LlmSurfaceScanner(send=send, fetch=fetch).scan(sm, seed)
        llm_findings = llm_res.to_findings()

    exp_findings: list[dict[str, Any]] = []
    if exposure and (fetch is not None or sm is not None):
        from web.exposure import ExposureScanner
        exp_res = await ExposureScanner(fetch=fetch).scan(seed, sitemap=sm)
        exp_findings = exp_res.to_findings()

    oob_findings: list[dict[str, Any]] = []
    if oob and send is not None:
        from web.oob import OobScanner
        oob_res = await OobScanner(send).scan(sm)
        oob_findings = oob_res.to_findings()

    findings = (passive + dast.to_findings() + fuzz_findings + llm_findings
                + exp_findings + oob_findings)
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
    """Fabrique un sender DAST basé sur un client httpx.

    L'injection en query *remplace* le paramètre cible (au lieu de l'ajouter),
    pour que l'app ne lise pas la valeur d'origine quand l'URL en contient déjà
    une (ex. ``/item?id=1``). La valeur (variante déjà encodée) est insérée
    telle quelle, sans ré-encodage, afin de préserver la tactique d'évasion."""
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

    async def _send(method: str, url: str, param: str, via: str, value: str) -> HttpResponse:
        if via == "form" and method.lower() == "post":
            r = await client.post(url, data={param: value}, follow_redirects=False)
        else:
            parts = urlsplit(url)
            others = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                      if k != param]
            base = urlencode(others)
            inj = f"{param}={value}"
            query = f"{base}&{inj}" if base else inj
            new_url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
            r = await client.get(new_url, follow_redirects=False)
        return HttpResponse(url=str(r.url), status=r.status_code,
                            headers=dict(r.headers), body=r.text)
    return _send


# ── garde de périmètre par requête (défense en profondeur, en plus du crawler) ─
def _guard_fetch(fetch: Callable, hosts: set[str]) -> Callable:
    async def _f(url: str) -> HttpResponse:
        if (urlparse(url).hostname or "").lower() not in hosts:
            raise ValueError(f"hors périmètre (scope guard): {url}")
        return await _maybe_await(fetch(url))
    return _f


def _guard_send(send: Callable, hosts: set[str]) -> Callable:
    async def _s(method: str, url: str, param: str, via: str, value: str) -> HttpResponse:
        if (urlparse(url).hostname or "").lower() not in hosts:
            return HttpResponse(url=url, status=0, body="blocked: out-of-scope (NZOYI scope guard)")
        return await _maybe_await(send(method, url, param, via, value))
    return _s


class LiveSession:
    """Fournit (fetch, send) réels pour un scan LIVE, sous garde de périmètre.

    - crawl : httpx (par défaut) ou navigateur headless Playwright (``render``,
      avec authentification par formulaire via ``auth``) ;
    - DAST  : httpx (redirections désactivées pour capter les open-redirect).

    En labo isolé, ``verify=False`` tolère les certificats auto-signés. Chaque
    requête hors du périmètre ``scope_hosts`` est refusée avant d'atteindre le
    réseau."""

    def __init__(self, scope_hosts: list[str], *, timeout: float = 10.0,
                 render: bool = False, auth: dict | None = None,
                 verify: bool = False, user_agent: str = "NZOYI-scanner/1.0") -> None:
        self.hosts = {h.lower() for h in scope_hosts}
        self.timeout = timeout
        self.render = render
        self.auth = auth
        self.verify = verify
        self.user_agent = user_agent
        self._client = None
        self._pf = None

    async def __aenter__(self) -> tuple[Callable, Callable]:
        import httpx
        self._client = httpx.AsyncClient(
            timeout=self.timeout, verify=self.verify, follow_redirects=False,
            headers={"User-Agent": self.user_agent})
        send = _guard_send(httpx_sender(self._client), self.hosts)
        if self.render:
            self._pf = PlaywrightFetcher(login=self.auth)
            pf = await self._pf.__aenter__()
            fetch = _guard_fetch(pf, self.hosts)
        else:
            fetch = _guard_fetch(httpx_fetcher(self._client), self.hosts)
        return fetch, send

    async def __aexit__(self, *exc) -> None:
        if self._pf is not None:
            await self._pf.__aexit__(*exc)
        if self._client is not None:
            await self._client.aclose()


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
