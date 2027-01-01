"""Modèle de données de la surface web (carte du site, réponses, findings).

Structures simples et sérialisables partagées par le crawler, l'analyse
passive, la détection WAF et l'orchestrateur DAST. Aucune dépendance réseau
ici : les composants qui parlent au réseau reçoivent une réponse sous la forme
de :class:`HttpResponse` (injectable), ce qui rend tout testable hors-ligne.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, parse_qs


@dataclass
class HttpResponse:
    """Réponse HTTP normalisée (ce que rend un fetcher, réel ou factice)."""

    url: str
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    cookies: list[dict[str, Any]] = field(default_factory=list)  # {name, value, httponly, secure, samesite}
    elapsed_ms: int = 0

    def header(self, name: str) -> str | None:
        low = name.lower()
        for k, v in self.headers.items():
            if k.lower() == low:
                return v
        return None


@dataclass
class Form:
    action: str
    method: str = "get"
    fields: list[str] = field(default_factory=list)


@dataclass
class Page:
    url: str
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    forms: list[Form] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)

    @property
    def host(self) -> str:
        return urlparse(self.url).netloc


class SiteMap:
    """Carte du site : pages découvertes, formulaires et paramètres."""

    def __init__(self, seed: str) -> None:
        self.seed = seed
        self.pages: dict[str, Page] = {}

    def add(self, page: Page) -> None:
        self.pages.setdefault(page.url, page)

    def forms(self) -> list[tuple[str, Form]]:
        return [(p.url, f) for p in self.pages.values() for f in p.forms]

    def injectable_points(self) -> list[dict[str, str]]:
        """Points d'injection : paramètres de requête + champs de formulaire."""
        pts: list[dict[str, str]] = []
        for p in self.pages.values():
            for param in p.params:
                pts.append({"url": p.url, "param": param, "via": "query", "method": "get"})
            for f in p.forms:
                for field_name in f.fields:
                    pts.append({"url": f.action or p.url, "param": field_name,
                                "via": "form", "method": f.method})
        return pts

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "pages": len(self.pages),
            "forms": len(self.forms()),
            "injectable_points": len(self.injectable_points()),
            "urls": sorted(self.pages),
        }


def query_params(url: str) -> list[str]:
    return sorted(parse_qs(urlparse(url).query).keys())


def same_site(a: str, b: str) -> bool:
    return urlparse(a).netloc == urlparse(b).netloc
