"""Moteur de fuzzing d'API (stateful léger) — découverte de vulns INÉDITES.

Contrairement au DAST (sondes par signature de vulns *connues*), le fuzzer
cherche des comportements **anormaux** déclenchés par des entrées mal gérées —
la manière dont on trouve des bugs non catalogués (candidats 0-day) :

* **server_error** : une entrée fait basculer la réponse en 5xx → entrée non gérée ;
* **error_leak**  : la réponse fuit une stacktrace / message d'erreur technique ;
* **bola**        : en changeant un identifiant (BOLA/IDOR, OWASP API #1), on
  obtient un 200 au contenu sensiblement différent sans refus d'accès ;
* **timing**      : une entrée provoque un pic de latence net (traitement anormal).

Non destructif : on **observe** les réponses (GET/echo), jamais d'exploitation.
Déterministe pour un sender donné (corpus et ordre fixes). Les findings sont
marqués ``unverified`` : ce sont des **candidats** à confirmer par l'opérateur,
on n'invente jamais une vuln.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qs, urlparse

from web.model import HttpResponse, SiteMap

# sender(method, url, param, via, value) -> HttpResponse   (même contrat que le DAST)
Sender = Callable[[str, str, str, str, str], "HttpResponse | Awaitable[HttpResponse]"]

# Corpus de fuzzing : entrées « limites » génériques (déterministe, borné).
FUZZ_INPUTS: list[str] = [
    "",                                  # vide
    "A" * 4096,                          # longueur / dépassement
    "%s%s%s%s%n",                        # format string
    "9" * 40,                            # entier géant
    "-1",                                # négatif
    "0",                                 # zéro / limite
    "a\x00b",                            # octet nul
    "';\"<>&|`$()",                      # métacaractères
    "\u00ff\u0100\U0001f4a5",            # unicode / overlong / emoji
    "[]",                                # confusion de type (tableau)
    "{}",                                # confusion de type (objet)
]

# Marqueurs de fuite d'erreur technique (multi-langages / frameworks).
ERROR_MARKERS: tuple[str, ...] = (
    "traceback (most recent call last)", "nullpointerexception", "java.lang.",
    "at org.", "system.web", "fatal error:", "warning:", "notice:",
    "undefined index", "undefined variable", "activerecord::", "sqlstate",
    "ora-", "microsoft ole db", "panic:", "goroutine ", "stack trace",
    "exception in thread", "on line", "in <module>", ".rb:", ".py\", line",
)

_DENY_MARKERS = ("denied", "forbidden", "unauthorized", "not authorized",
                 "access is denied", "permission", "not found", "404")

_SEV = {"server_error": "medium", "error_leak": "medium", "bola": "high",
        "timing": "low"}
_TITLE = {
    "server_error": "Erreur serveur sur entrée inattendue (5xx)",
    "error_leak": "Fuite de message d'erreur / stacktrace",
    "bola": "Accès à une ressource d'autrui (BOLA/IDOR candidat)",
    "timing": "Anomalie de latence sur entrée",
}


@dataclass
class FuzzFinding:
    category: str
    url: str
    param: str
    via: str
    fuzz_input: str
    evidence: str


@dataclass
class FuzzResult:
    cases: int = 0
    anomalies: int = 0
    findings: list[FuzzFinding] = field(default_factory=list)

    def to_findings(self) -> list[dict[str, Any]]:
        out = []
        for f in self.findings:
            fid = "web-fuzz-" + hashlib.sha1(
                f"{f.category}{f.url}{f.param}".encode()).hexdigest()[:12]
            shown = (f.fuzz_input[:40] + "…") if len(f.fuzz_input) > 40 else f.fuzz_input
            out.append({
                "id": fid,
                "title": f"{_TITLE.get(f.category, f.category)} sur « {f.param} »",
                "severity": _SEV.get(f.category, "low"),
                "tool": "web_fuzzer", "matched_at": f.url,
                "status": "unverified",          # candidat : à confirmer
                "kind": f"fuzz_{f.category}", "source": "web",
                "detail": f"Paramètre {f.param} ({f.via}). Entrée: {shown!r}. {f.evidence}",
            })
        return out

    def summary(self) -> dict[str, Any]:
        by_cat: dict[str, int] = {}
        for f in self.findings:
            by_cat[f.category] = by_cat.get(f.category, 0) + 1
        return {"cases": self.cases, "anomalies": self.anomalies,
                "candidates": len(self.findings), "by_category": by_cat}


def _orig_value(pt: dict) -> str:
    """Valeur actuelle du paramètre (pour la base et les voisins BOLA)."""
    if pt.get("via") == "query":
        vals = parse_qs(urlparse(pt["url"]).query).get(pt["param"])
        if vals:
            return vals[0]
    return "1"


def _neighbors(value: str) -> list[str]:
    """Identifiants voisins pour tester BOLA (seulement si numérique)."""
    if not value.lstrip("-").isdigit():
        return []
    n = int(value)
    cand = {str(n - 1), str(n + 1), "0", "1", str(n + 2)}
    cand.discard(value)
    return sorted(cand, key=lambda s: (len(s), s))[:3]


def _body_diff(a: str, b: str) -> float:
    """Écart relatif de taille de corps (proxy simple de différence de contenu)."""
    la, lb = len(a or ""), len(b or "")
    hi = max(la, lb) or 1
    return abs(la - lb) / hi


class ApiFuzzer:
    def __init__(self, send: Sender, *, timing_ms: int = 4000,
                 max_points: int = 50) -> None:
        self.send = send
        self.timing_ms = timing_ms
        self.max_points = max_points

    async def _send(self, method, url, param, via, value) -> HttpResponse:
        res = self.send(method, url, param, via, value)
        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
            res = await res
        return res  # type: ignore[return-value]

    async def fuzz(self, sitemap: SiteMap) -> FuzzResult:
        result = FuzzResult()
        for pt in sitemap.injectable_points()[:self.max_points]:
            await self._fuzz_point(result, pt)
            await self._bola_point(result, pt)
        return result

    async def _fuzz_point(self, result: FuzzResult, pt: dict) -> None:
        base_val = _orig_value(pt)
        base = await self._send(pt["method"], pt["url"], pt["param"], pt["via"], base_val)
        base_ms = getattr(base, "elapsed_ms", 0) or 0
        seen: set[str] = set()
        for payload in FUZZ_INPUTS:
            resp = await self._send(pt["method"], pt["url"], pt["param"], pt["via"], payload)
            result.cases += 1
            cat, ev = self._classify(base, base_ms, resp)
            if cat and cat not in seen:
                seen.add(cat)                     # une anomalie par catégorie/point
                result.anomalies += 1
                result.findings.append(FuzzFinding(
                    category=cat, url=pt["url"], param=pt["param"],
                    via=pt["via"], fuzz_input=payload, evidence=ev))

    def _classify(self, base: HttpResponse, base_ms: int,
                  resp: HttpResponse) -> tuple[str | None, str]:
        low = (resp.body or "").lower()
        if resp.status >= 500 and base.status < 500:
            return "server_error", f"Statut {base.status} → {resp.status} sur cette entrée."
        for m in ERROR_MARKERS:
            if m in low:
                return "error_leak", f"Marqueur d'erreur technique dans la réponse : {m!r}."
        dt = (getattr(resp, "elapsed_ms", 0) or 0) - base_ms
        if dt >= self.timing_ms:
            return "timing", f"Latence +{dt} ms vs base."
        return None, ""

    async def _bola_point(self, result: FuzzResult, pt: dict) -> None:
        if pt.get("via") != "query":
            return
        base_val = _orig_value(pt)
        neigh = _neighbors(base_val)
        if not neigh:
            return
        base = await self._send(pt["method"], pt["url"], pt["param"], pt["via"], base_val)
        if base.status != 200:
            return
        for nv in neigh:
            resp = await self._send(pt["method"], pt["url"], pt["param"], pt["via"], nv)
            result.cases += 1
            low = (resp.body or "").lower()
            if resp.status != 200 or any(d in low for d in _DENY_MARKERS):
                continue
            if _body_diff(base.body, resp.body) >= 0.3:
                result.anomalies += 1
                result.findings.append(FuzzFinding(
                    category="bola", url=pt["url"], param=pt["param"], via=pt["via"],
                    fuzz_input=nv,
                    evidence=(f"id={base_val}→{nv} renvoie 200 au contenu différent "
                              "sans refus d'accès (autorisation à vérifier).")))
                return
