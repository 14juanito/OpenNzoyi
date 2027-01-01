"""ADPathAgent — intègre l'analyse Active Directory au pipeline NZOYI.

Branche le module ``agents.ad`` (graphe AD, élévations, chemins) sur le graphe
d'exploration de la tâche : lance l'analyse des exports BloodHound/Certipy puis
écrit un nœud ``fact`` « ad » + chaque finding AD comme nœud ``finding`` relié
par ``proves`` — d'où sa remontée dans ``/api/findings``, le rapport et l'UI.

Modèle de sécurité : l'ingestion AD est une **analyse hors-ligne de données
fournies par l'opérateur** (SharpHound/Certipy exécutés au préalable sur la
cible autorisée). Aucun paquet n'est émis ici → pas de scope gate réseau à
franchir, contrairement au scan web LIVE. Le résultat est aussi stocké dans
``AD_STORE`` pour les endpoints /ad dédiés. Aucun contact avec le cœur RL.
"""

from __future__ import annotations

from typing import Any

from graph.assets import AssetGraph
from graph.exploration import ExplorationGraph
from agents.ad import analyze, AD_STORE, ADAnalysis


class ADPathAgent:
    def __init__(self, graph: ExplorationGraph, assets: AssetGraph) -> None:
        self.graph = graph
        self.assets = assets

    def run(self, task_id: str, *, bloodhound: Any = None, certipy: Any = None,
            owned: list[str] | None = None) -> dict[str, Any]:
        analysis: ADAnalysis = analyze(bloodhound=bloodhound, certipy=certipy, owned=owned)
        AD_STORE.put(task_id, analysis)

        domains = analysis.graph.by_kind("domain")
        fact = self.graph.add_node(
            "fact",
            {"kind": "ad",
             "domain": domains[0].name if domains else None,
             "stats": analysis.graph.stats(),
             "escalations": len(analysis.escalations),
             "shortest_path": analysis.paths[0].length if analysis.paths else None},
            agent="ad_agent",
        )

        for af in analysis.findings:
            node = self.graph.add_node(
                "finding",
                {"title": af["title"], "severity": af.get("severity", "info"),
                 "matched_at": af.get("matched_at"), "tool": af.get("tool", "ad_graph"),
                 "attack": af.get("attack", []), "status": af.get("status", "verified"),
                 "kind": af.get("kind"), "detail": af.get("detail"),
                 "path": af.get("path"), "source": "ad"},
                agent="ad_agent",
            )
            self.graph.add_edge(fact.id, node.id, "proves")

        summary = analysis.summary()
        summary.update({"ran": True, "fact_id": fact.id, "findings": len(analysis.findings)})
        return summary
