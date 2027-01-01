"""Crawler web : découverte de pages, formulaires et points d'injection.

Le composant réseau est **injecté** (``fetch``), ce qui rend le crawler
testable hors-ligne et neutre vis-à-vis du backend. En production, un
:class:`PlaywrightFetcher` (navigateur headless, authentification) fournit des
pages rendues ; en test, un fetcher factice renvoie des :class:`HttpResponse`.

Respecte le périmètre (même hôte/hôtes autorisés) et une limite de pages.
Parsing HTML léger par expressions régulières (pas de dépendance lourde).
"""

from __future__ import annotations

import asyncio
import re
from collections import deque
from typing import Awaitable, Callable
from urllib.parse import urljoin, urlparse

from web.model import HttpResponse, Page, Form, SiteMap, query_params, same_site

Fetch = Callable[[str], HttpResponse | Awaitable[HttpResponse]]

_HREF = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR = lambda name, s: (re.search(rf"""{name}\s*=\s*["']([^"']*)["']""", s, re.I) or [None, ""])[1]
_FIELD = re.compile(r"""<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def parse_page(resp: HttpResponse) -> Page:
    html = resp.body or ""
    base = resp.url
    links = []
    for m in _HREF.findall(html):
        try:
            links.append(urljoin(base, m))
        except ValueError:
            continue
    forms = []
    for attrs, inner in _FORM.findall(html):
        action = _ATTR("action", attrs) or base
        method = (_ATTR("method", attrs) or "get").lower()
        fields = sorted(set(_FIELD.findall(inner)))
        forms.append(Form(action=urljoin(base, action), method=method, fields=fields))
    return Page(url=resp.url, status=resp.status, headers=dict(resp.headers),
                forms=forms, links=sorted(set(links)), params=query_params(resp.url))


class Crawler:
    def __init__(self, fetch: Fetch, scope_hosts: list[str] | None = None,
                 max_pages: int = 40) -> None:
        self.fetch = fetch
        self.scope_hosts = set(h.lower() for h in (scope_hosts or []))
        self.max_pages = max_pages

    def _in_scope(self, url: str, seed: str) -> bool:
        if self.scope_hosts:
            # Périmètre explicite : comparaison par hostname (port ignoré), aligné
            # sur le garde de LiveSession — les cibles de labo ont souvent un port.
            return (urlparse(url).hostname or "").lower() in self.scope_hosts
        if not urlparse(url).netloc:
            return False
        return same_site(url, seed)

    async def _do_fetch(self, url: str) -> HttpResponse:
        res = self.fetch(url)
        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
            res = await res  # type: ignore[assignment]
        return res  # type: ignore[return-value]

    async def crawl(self, seed: str) -> SiteMap:
        sm = SiteMap(seed)
        q: deque[str] = deque([seed])
        seen: set[str] = {seed}
        while q and len(sm.pages) < self.max_pages:
            url = q.popleft()
            try:
                resp = await self._do_fetch(url)
            except Exception:  # noqa: BLE001 — une page cassée n'arrête pas le crawl
                continue
            page = parse_page(resp)
            sm.add(page)
            for link in page.links:
                clean = link.split("#")[0]
                if clean not in seen and self._in_scope(clean, seed):
                    seen.add(clean)
                    q.append(clean)
        return sm


class PlaywrightFetcher:
    """Fetcher navigateur headless (optionnel). Authentification par formulaire.

    Import paresseux : si Playwright/Chromium n'est pas disponible, lève à
    l'usage — le crawler peut alors recevoir un fetcher httpx à la place. Jamais
    requis par les tests (qui injectent un fetcher factice)."""

    def __init__(self, login: dict | None = None, timeout_ms: int = 15000) -> None:
        self.login = login  # {url, user_field, pass_field, username, password, submit?}
        self.timeout_ms = timeout_ms
        self._browser = None
        self._ctx = None

    async def __aenter__(self):
        from playwright.async_api import async_playwright  # import paresseux
        self._pw = await async_playwright().start()
        self._browser = await self._pw.chromium.launch(args=["--no-sandbox"])
        self._ctx = await self._browser.new_context()
        if self.login:
            await self._authenticate()
        return self

    async def __aexit__(self, *exc):
        if self._browser:
            await self._browser.close()
        if getattr(self, "_pw", None):
            await self._pw.stop()

    async def _authenticate(self) -> None:
        lg = self.login or {}
        page = await self._ctx.new_page()
        await page.goto(lg["url"], timeout=self.timeout_ms)
        await page.fill(lg["user_field"], lg.get("username", ""))
        await page.fill(lg["pass_field"], lg.get("password", ""))
        if lg.get("submit"):
            await page.click(lg["submit"])
        else:
            await page.keyboard.press("Enter")
        await page.wait_for_load_state("networkidle")
        await page.close()

    async def __call__(self, url: str) -> HttpResponse:
        page = await self._ctx.new_page()
        resp = await page.goto(url, timeout=self.timeout_ms)
        body = await page.content()
        headers = dict(resp.headers) if resp else {}
        status = resp.status if resp else 0
        cookies = [
            {"name": c["name"], "value": c["value"], "httponly": c.get("httpOnly", False),
             "secure": c.get("secure", False), "samesite": c.get("sameSite")}
            for c in await self._ctx.cookies()
        ]
        await page.close()
        return HttpResponse(url=url, status=status, headers=headers, body=body, cookies=cookies)
