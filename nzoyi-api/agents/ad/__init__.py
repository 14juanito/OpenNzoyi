"""Module AD attack-path de NZOYI.

Pipeline hors-ligne, déterministe, sans LLM ni réseau :

    exports (BloodHound/Certipy) → ADGraph → élévations + chemins → findings

Concept adapté d'ARTEX (``adgraph/``) et de BloodHound, réimplémenté en Python
propre (AGPL-safe). Le cœur RL n'est jamais concerné (aucun import ici dans
``nzoyi-core/evasion``).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from agents.ad.model import ADGraph
from agents.ad.ingest_bloodhound import ingest_bloodhound
from agents.ad.ingest_certipy import ingest_certipy
from agents.ad.escalations import Escalation, detect_all
from agents.ad.solver import AttackPath, find_paths
from agents.ad.report import build_findings

__all__ = ["ADGraph", "ADAnalysis", "analyze", "AD_STORE"]


@dataclass
class ADAnalysis:
    graph: ADGraph
    escalations: list[Escalation]
    paths: list[AttackPath]
    findings: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        for f in self.findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        return {
            "stats": self.graph.stats(),
            "escalations": len(self.escalations),
            "paths": len(self.paths),
            "shortest_path": self.paths[0].length if self.paths else None,
            "tier0_targets": sorted({p.target_name for p in self.paths}),
            "findings_by_severity": by_sev,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "escalations": [
                {"kind": e.kind, "title": e.title, "severity": e.severity,
                 "target": e.target_name, "detail": e.detail, "attack": e.attack}
                for e in self.escalations
            ],
            "paths": [
                {"start": p.start_name, "target": p.target_name, "length": p.length,
                 "text": p.as_text(),
                 "steps": [{"from": s.frm_name, "relation": s.relation, "to": s.to_name}
                           for s in p.steps]}
                for p in self.paths
            ],
            "findings": self.findings,
        }


def analyze(bloodhound: Any = None, certipy: Any = None,
            owned: list[str] | None = None) -> ADAnalysis:
    """Construit le graphe depuis les exports, détecte les abus et résout les chemins."""
    graph = ADGraph()
    if bloodhound is not None:
        ingest_bloodhound(graph, bloodhound)
    if certipy is not None:
        ingest_certipy(graph, certipy)
    escalations = detect_all(graph)
    paths = find_paths(graph, owned=owned)
    findings = build_findings(escalations, paths)
    return ADAnalysis(graph=graph, escalations=escalations, paths=paths, findings=findings)


class _ADStore:
    """Stockage process-wide des analyses AD par tâche (pour l'API/l'UI)."""

    def __init__(self) -> None:
        self._by_task: dict[str, ADAnalysis] = {}
        self._lock = threading.RLock()

    def put(self, task_id: str, analysis: ADAnalysis) -> None:
        with self._lock:
            self._by_task[task_id] = analysis

    def get(self, task_id: str) -> ADAnalysis | None:
        with self._lock:
            return self._by_task.get(task_id)


AD_STORE = _ADStore()
