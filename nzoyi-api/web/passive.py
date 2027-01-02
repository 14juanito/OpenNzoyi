"""Analyse passive d'une réponse web → findings (sans rien attaquer).

Déterministe et non intrusif : lit en-têtes, cookies et corps d'une
:class:`HttpResponse` et signale les défauts de configuration (en-têtes de
sécurité manquants, cookies non sécurisés, CORS permissif, divulgation
d'information, listing de répertoire). Mapping OWASP Top 10 / CWE.
"""

from __future__ import annotations

import hashlib
from typing import Any
from urllib.parse import urlparse

from web.model import HttpResponse

_SEC_HEADERS = {
    "content-security-policy": ("CSP absente", "low", "A05:2021", "CWE-1021"),
    "strict-transport-security": ("HSTS absente (HTTPS)", "medium", "A05:2021", "CWE-319"),
    "x-frame-options": ("X-Frame-Options absente (clickjacking)", "low", "A05:2021", "CWE-1021"),
    "x-content-type-options": ("X-Content-Type-Options absente", "low", "A05:2021", "CWE-16"),
    "referrer-policy": ("Referrer-Policy absente", "low", "A05:2021", "CWE-200"),
}


def _fid(*p: str) -> str:
    return "web-" + hashlib.sha1("|".join(p).encode()).hexdigest()[:12]


def _finding(kind: str, title: str, severity: str, url: str, detail: str,
             owasp: str, cwe: str) -> dict[str, Any]:
    return {
        "id": _fid(kind, url), "title": title, "severity": severity,
        "tool": "web_passive", "matched_at": url, "status": "verified",
        "kind": kind, "detail": detail, "owasp": owasp, "cwe": cwe, "source": "web",
    }


def analyze_response(resp: HttpResponse) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # Anti-fiction : une réponse sans contact réel (status 0 = connexion échouée
    # ou réponse synthétisée) ne doit JAMAIS produire de findings « en-tête
    # manquant ». La cible n'a pas répondu — ne rien affirmer à son sujet.
    if getattr(resp, "status", 0) == 0:
        return out
    https = urlparse(resp.url).scheme == "https"
    hdr = {k.lower(): v for k, v in resp.headers.items()}

    # En-têtes de sécurité manquants.
    for h, (title, sev, owasp, cwe) in _SEC_HEADERS.items():
        if h == "strict-transport-security" and not https:
            continue
        if h not in hdr:
            out.append(_finding(f"missing_header:{h}", title, sev, resp.url,
                                f"L'en-tête {h} est absent de la réponse.", owasp, cwe))

    # Cookies non sécurisés.
    for c in resp.cookies:
        name = c.get("name", "cookie")
        if not c.get("httponly"):
            out.append(_finding(f"cookie_httponly:{name}", f"Cookie sans HttpOnly : {name}",
                                "medium", resp.url, "Cookie accessible au JavaScript (vol via XSS).",
                                "A05:2021", "CWE-1004"))
        if https and not c.get("secure"):
            out.append(_finding(f"cookie_secure:{name}", f"Cookie sans Secure : {name}",
                                "medium", resp.url, "Cookie transmissible en clair (HTTP).",
                                "A05:2021", "CWE-614"))
        if not c.get("samesite"):
            out.append(_finding(f"cookie_samesite:{name}", f"Cookie sans SameSite : {name}",
                                "low", resp.url, "Exposition CSRF accrue (pas d'attribut SameSite).",
                                "A01:2021", "CWE-1275"))

    # CORS permissif.
    acao = hdr.get("access-control-allow-origin")
    acac = (hdr.get("access-control-allow-credentials") or "").lower() == "true"
    if acao == "*" and acac:
        out.append(_finding("cors_wildcard_creds", "CORS permissif avec credentials",
                            "high", resp.url,
                            "ACAO '*' combiné à Allow-Credentials : lecture cross-origin de données authentifiées.",
                            "A05:2021", "CWE-942"))
    elif acao == "*":
        out.append(_finding("cors_wildcard", "CORS ouvert (ACAO '*')", "low", resp.url,
                            "En-tête Access-Control-Allow-Origin à '*'.", "A05:2021", "CWE-942"))

    # Divulgation de version (bannières).
    for h in ("server", "x-powered-by", "x-aspnet-version"):
        v = hdr.get(h)
        if v and any(ch.isdigit() for ch in v):
            out.append(_finding(f"disclosure:{h}", f"Divulgation de version ({h}: {v})",
                                "low", resp.url, "La bannière révèle une version logicielle précise.",
                                "A05:2021", "CWE-200"))

    # Listing de répertoire.
    body = (resp.body or "").lower()
    if "index of /" in body and "<title>index of" in body:
        out.append(_finding("dir_listing", "Listing de répertoire activé", "medium",
                            resp.url, "Le serveur expose le contenu du répertoire.",
                            "A05:2021", "CWE-548"))

    # Erreur verbeuse (stack trace).
    if any(s in body for s in ("traceback (most recent call last)", "exception in thread",
                               "java.lang.", "stack trace:", "fatal error:")):
        out.append(_finding("verbose_error", "Erreur applicative verbeuse (stack trace)",
                            "low", resp.url, "La réponse expose une trace d'exécution.",
                            "A05:2021", "CWE-209"))
    return out


# Défauts de configuration globaux au site : signalés une seule fois, pas par URL
# (en-têtes de sécurité, divulgation de bannière, attributs de cookie).
_SITE_WIDE = ("missing_header:", "disclosure:", "cookie_")


def analyze_many(responses: list[HttpResponse]) -> list[dict[str, Any]]:
    seen_ids: set[str] = set()
    seen_site: set[str] = set()
    out: list[dict[str, Any]] = []
    for r in responses:
        for f in analyze_response(r):
            if f["kind"].startswith(_SITE_WIDE):
                if f["kind"] in seen_site:
                    continue
                seen_site.add(f["kind"])
            else:
                if f["id"] in seen_ids:
                    continue
                seen_ids.add(f["id"])
            out.append(f)
    return out
