"""WebAppAgent — orchestration de la surface web dans le pipeline NZOYI.

Branche le package ``web`` (crawler, passif, WAF, DAST) sur le graphe
d'exploration de la tâche : applique le **scope gate**, lance le scan, puis
écrit chaque finding web comme nœud ``finding`` du graphe — d'où sa remontée
automatique dans ``/api/findings``, le rapport et l'UI.

Composants réseau injectables (fetch/send) : testable hors-ligne, exécutable
en live sous les gates. Aucun contact avec le cœur RL réseau.
"""

from __future__ import annotations

from typing import Any, Callable

from gates.scope_gate import ScopeGate
from graph.assets import AssetGraph
from graph.exploration import ExplorationGraph
from web import scan as web_scan, LiveSession, WEB_STORE
from web.model import HttpResponse

WEB_PHASE = "web"


def _host_of(seed: str) -> str:
    from urllib.parse import urlparse
    p = urlparse(seed)
    return (p.hostname or seed).lower()


class WebAppAgent:
    def __init__(self, graph: ExplorationGraph, assets: AssetGraph,
                 scope: dict[str, Any] | None = None, root_target: str | None = None,
                 fetch: Callable | None = None, send: Callable | None = None) -> None:
        self.graph = graph
        self.assets = assets
        self.scope = scope or {"cidrs": [], "domains": []}
        self.root_target = root_target
        self.fetch = fetch
        self.send = send
        self.scope_gate = ScopeGate(self.scope, known_assets=assets.values,
                                    root_target=root_target)

    async def run(self, seed: str, *, task_id: str | None = None,
                  responses: list[HttpResponse] | None = None,
                  classes: list[str] | None = None, max_pages: int = 40,
                  live: bool = False, render: bool = False,
                  auth: dict | None = None, timeout: float = 10.0,
                  learn: bool = True, fuzz: bool = False,
                  triage: bool = False, llm_surface: bool = False,
                  exposure: bool = False, oob: bool = False) -> dict[str, Any]:
        host = _host_of(seed)
        decision = self.scope_gate.check(host)
        if not decision.allowed:
            return {"ran": False, "reason": decision.reason, "seed": seed, "findings": 0}

        # Agent RL d'évasion WAF (politique partagée) — actif pour les scans actifs.
        rl = None
        if learn:
            from web.waf_rl import WAF_RL
            rl = WAF_RL.get()

        if live and self.fetch is None and self.send is None:
            # Scan actif réel : crawl + DAST httpx/Playwright, gardé par périmètre.
            async with LiveSession([host], render=render, auth=auth, timeout=timeout) as (fetch, send):
                result = await web_scan(seed, fetch=fetch, send=send, classes=classes,
                                        scope_hosts=[host], max_pages=max_pages, rl=rl,
                                        fuzz=fuzz, llm_surface=llm_surface,
                                        exposure=exposure, oob=oob)
        else:
            result = await web_scan(seed, responses=responses, fetch=self.fetch,
                                    send=self.send, classes=classes,
                                    scope_hosts=[host], max_pages=max_pages, rl=rl,
                                    fuzz=fuzz, llm_surface=llm_surface,
                                    exposure=exposure, oob=oob)

        # Triage LLM optionnel (panel local) : annote + classe les candidats.
        if triage:
            from agents.llm_discovery import LlmTriage
            result.findings = LlmTriage().triage_findings(result.findings)

        # Nœud fact « web » résumant la surface découverte.
        fact = self.graph.add_node(
            "fact",
            {"kind": "web", "target": host,
             "sitemap": result.sitemap.to_dict(),
             "waf": {"detected": result.waf.detected, "vendor": result.waf.vendor}
                    if result.waf else None,
             "dast": result.dast.summary()},
            agent="web_agent",
        )

        for wf in result.findings:
            node = self.graph.add_node(
                "finding",
                {"title": wf["title"], "severity": wf.get("severity", "info"),
                 "matched_at": wf.get("matched_at"), "tool": wf.get("tool", "web"),
                 "attack": [], "status": wf.get("status", "verified"),
                 "kind": wf.get("kind"), "detail": wf.get("detail"),
                 "owasp": wf.get("owasp"), "cwe": wf.get("cwe"),
                 "waf_bypassed": wf.get("waf_bypassed", False),
                 "tactics": wf.get("tactics", []), "source": "web",
                 "llm_verdict": wf.get("llm_verdict"),
                 "llm_confidence": wf.get("llm_confidence"),
                 "llm_rationale": wf.get("llm_rationale")},
                agent="web_agent",
            )
            self.graph.add_edge(fact.id, node.id, "proves")

        if task_id is not None:
            WEB_STORE.put(task_id, result)   # rend le détail relisible via GET .../web

        summary = result.summary()
        summary.update({"ran": True, "fact_id": fact.id, "findings": len(result.findings)})
        return summary
