"""Orchestrateur DAST : tests d'injection actifs + mesure d'évasion WAF.

À partir des points d'injection d'une :class:`SiteMap`, génère des cas de test
(payloads de sonde + variantes d'évasion), les envoie via un **sender injecté**
(réel = httpx à travers la couche outils sous les gates ; test = factice), et
classe les réponses par classe de vuln. Mesure l'efficacité de l'évasion WAF :
si la sonde nue est bloquée mais qu'une variante passe et prouve la vuln, c'est
un contournement (``waf_bypassed``).

Non destructif : sondes de détection (réflexion, erreurs SQL, 7*7…), jamais
d'exploitation. Déterministe pour un sender donné.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
import asyncio

from web import payloads as P
from web.model import HttpResponse, SiteMap
from web.waf import is_blocked

# sender(method, url, param, via, value) -> HttpResponse
Sender = Callable[[str, str, str, str, str], "HttpResponse | Awaitable[HttpResponse]"]

DEFAULT_CLASSES = ["xss", "sqli", "ssti", "lfi", "open_redirect"]


@dataclass
class DastFinding:
    klass: str
    url: str
    param: str
    via: str
    payload: str
    tactics: tuple[str, ...]
    waf_bypassed: bool
    evidence: str


@dataclass
class DastResult:
    tests: int = 0
    blocked: int = 0
    bypassed: int = 0
    findings: list[DastFinding] = field(default_factory=list)

    def to_findings(self) -> list[dict[str, Any]]:
        out = []
        for f in self.findings:
            fid = "web-dast-" + hashlib.sha1(f"{f.klass}{f.url}{f.param}".encode()).hexdigest()[:12]
            out.append({
                "id": fid,
                "title": f"{_CLASS_TITLE.get(f.klass, f.klass)} sur « {f.param} »"
                         + (" (WAF contourné)" if f.waf_bypassed else ""),
                "severity": _CLASS_SEV.get(f.klass, "medium"),
                "tool": "web_dast", "matched_at": f.url, "status": "verified",
                "kind": f.klass, "source": "web",
                "detail": f"Paramètre {f.param} ({f.via}). Payload: {f.payload}. "
                          f"Tactiques d'évasion: {', '.join(f.tactics) or 'aucune'}. {f.evidence}",
                "waf_bypassed": f.waf_bypassed,
                "tactics": list(f.tactics),
            })
        return out

    def summary(self) -> dict[str, Any]:
        return {"tests": self.tests, "blocked": self.blocked, "bypassed": self.bypassed,
                "vulnerable": len(self.findings),
                "bypass_rate": round(self.bypassed / self.blocked, 3) if self.blocked else 0.0}


_CLASS_TITLE = {
    "xss": "XSS réfléchie", "sqli": "Injection SQL", "ssti": "Injection de template (SSTI)",
    "lfi": "Inclusion de fichier local (LFI)", "open_redirect": "Redirection ouverte",
    "cmdi": "Injection de commande", "ssrf": "SSRF",
}
_CLASS_SEV = {
    "xss": "high", "sqli": "critical", "ssti": "critical", "lfi": "high",
    "open_redirect": "medium", "cmdi": "critical", "ssrf": "high",
}


def _proves(klass: str, payload: str, resp: HttpResponse) -> str | None:
    """Renvoie une preuve (str) si la réponse trahit la vuln, sinon None."""
    body = resp.body or ""
    low = body.lower()
    if klass == "xss":
        if P.REFLECT_MARKER in body and ("<svg" in low or "<b>" in low):
            return "marqueur réfléchi sans encodage"
    elif klass == "sqli":
        if any(sig in low for sig in P.SQL_ERRORS):
            return "signature d'erreur SQL"
    elif klass == "ssti":
        if "49" in body and "{{" not in body and "${" not in body:
            return "expression 7*7 évaluée (=49)"
    elif klass == "lfi":
        if any(sig in body for sig in P.LFI_PROOF):
            return "contenu de /etc/passwd"
    elif klass == "open_redirect":
        loc = resp.header("location") or ""
        if "evil.example" in loc:
            return f"Location -> {loc}"
    return None


class DastScanner:
    def __init__(self, send: Sender, classes: list[str] | None = None,
                 max_variants: int = 16) -> None:
        self.send = send
        self.classes = classes or DEFAULT_CLASSES
        self.max_variants = max_variants

    async def _send(self, method, url, param, via, value) -> HttpResponse:
        res = self.send(method, url, param, via, value)
        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
            res = await res  # type: ignore[assignment]
        return res  # type: ignore[return-value]

    async def scan(self, sitemap: SiteMap) -> DastResult:
        result = DastResult()
        for pt in sitemap.injectable_points():
            for klass in self.classes:
                found = await self._probe_point(result, klass, pt)
                if found:
                    break  # un point vulnérable : on passe au suivant
        return result

    async def _probe_point(self, result: DastResult, klass: str, pt: dict) -> bool:
        for base in P.BASE_PAYLOADS.get(klass, []):
            base_blocked = False
            for i, var in enumerate(P.variants(klass, base, self.max_variants)):
                resp = await self._send(pt["method"], pt["url"], pt["param"], pt["via"], var.value)
                result.tests += 1
                blocked = is_blocked(resp)
                if blocked:
                    result.blocked += 1
                    if not var.tactics:
                        base_blocked = True
                    continue
                proof = _proves(klass, var.value, resp)
                if proof:
                    bypassed = base_blocked and bool(var.tactics)
                    if bypassed:
                        result.bypassed += 1
                    result.findings.append(DastFinding(
                        klass=klass, url=pt["url"], param=pt["param"], via=pt["via"],
                        payload=var.value, tactics=var.tactics, waf_bypassed=bypassed,
                        evidence=proof))
                    return True
        return False
