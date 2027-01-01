"""RetesterLoop — re-test des findings dans le temps (axe reproductibilité).

Concept adapté d'ARTEX (retester loop), réimplémenté en Python propre
(ARTEX = AGPL-3.0, aucune ligne copiée).

Le :class:`~agents.verifier_agent.VerifierAgent` répond à la question « est-ce un
vrai positif ? » (verified / false_positive / unverified). Le retester répond à
une question *distincte et temporelle* — « la vulnérabilité tient-elle toujours,
ou a-t-elle été corrigée ? » — sur un axe à trois états :

* ``still_reproducible`` — le finding se reproduit encore (verified) ;
* ``fixed``              — le finding ne se reproduit plus (false_positive →
  présumé corrigé/remédié) ;
* ``cannot_confirm``     — re-test non concluant (outil indisponible, unverified).

Chaque re-test empile une entrée horodatée dans ``content["retest_history"]``,
ce qui permet de **prouver la persistance** d'une vulnérabilité à travers
plusieurs passes (ou sa remédiation) — exactement ce qu'un article scientifique
doit documenter. Purement orchestration : aucun LLM, aucun RL, aucun accès
réseau direct (délégué à l'outil via le Verifier). Cœur d'évasion jamais
concerné.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from agents.verifier_agent import VerifierAgent

# États de reproductibilité (axe temporel, distinct du verdict de vérification).
REPRODUCIBILITY_STATES = ("still_reproducible", "fixed", "cannot_confirm")

# Mapping verdict VerifierAgent -> état de reproductibilité.
_VERDICT_TO_REPRO = {
    "verified": "still_reproducible",
    "false_positive": "fixed",
    "unverified": "cannot_confirm",
}


@dataclass
class RetestEntry:
    """Une passe de re-test horodatée (entrée d'historique, donnée pure)."""

    ts: str
    reproducibility: str
    verdict: str
    reason: str
    tool: str | None


def _default_clock() -> str:
    return datetime.now(timezone.utc).isoformat()


class RetesterLoop:
    """Re-teste des findings et tient leur historique de reproductibilité."""

    def __init__(
        self,
        verifier: VerifierAgent | None = None,
        clock: Callable[[], str] | None = None,
    ) -> None:
        self.verifier = verifier or VerifierAgent()
        self._clock = clock or _default_clock

    async def retest_node(self, node: Any, default_target: str) -> RetestEntry:
        """Re-teste un nœud ``finding`` ; empile une entrée d'historique.

        Mute ``node.content`` : ``status``/``retest_status`` (compat avec le
        re-test unitaire existant) + ``reproducibility``, ``retest_history``,
        ``retest_count`` et ``persistence_streak`` (nombre de re-tests
        consécutifs encore reproductibles, en partant du dernier)."""
        content = node.content
        tool = content.get("tool")
        target = content.get("matched_at") or default_target
        title = content.get("title")
        verdict = await self.verifier.verify(tool, target, title)
        repro = _VERDICT_TO_REPRO.get(verdict.get("status", ""), "cannot_confirm")
        entry = RetestEntry(
            ts=self._clock(),
            reproducibility=repro,
            verdict=verdict.get("status", "unverified"),
            reason=verdict.get("reason", ""),
            tool=verdict.get("retested_tool") or tool,
        )
        history: list[dict[str, Any]] = content.setdefault("retest_history", [])
        history.append(asdict(entry))
        content["status"] = entry.verdict
        content["retest_status"] = entry.reason
        content["reproducibility"] = repro
        content["retest_count"] = len(history)
        content["persistence_streak"] = _trailing_streak(history)
        return entry

    async def retest_graph(self, graph: Any, default_target: str) -> dict[str, Any]:
        """Re-teste tous les findings d'un graphe ; renvoie un résumé agrégé."""
        findings = graph.findings()
        results: list[dict[str, Any]] = []
        counts = {state: 0 for state in REPRODUCIBILITY_STATES}
        for node in findings:
            entry = await self.retest_node(node, default_target)
            counts[entry.reproducibility] += 1
            results.append({"id": node.id, **asdict(entry)})
        return {
            "total": len(findings),
            "counts": counts,
            "results": results,
        }


def _trailing_streak(history: list[dict[str, Any]]) -> int:
    """Nombre de re-tests consécutifs ``still_reproducible`` en fin d'historique.

    C'est la métrique de persistance : un finding confirmé N passes de suite
    est d'autant plus crédible (non-régression de la vulnérabilité)."""
    streak = 0
    for item in reversed(history):
        if item.get("reproducibility") == "still_reproducible":
            streak += 1
        else:
            break
    return streak
