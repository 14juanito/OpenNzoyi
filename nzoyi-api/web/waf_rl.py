"""Agent RL d'évasion WAF — bandit contextuel tabulaire, additif et autonome.

⚠️ DISTINCT du cœur RL réseau (``nzoyi-core/evasion``, 1512 états, figé). C'est
un PROBLÈME D'APPRENTISSAGE DIFFÉRENT : « contre ce WAF, pour cette classe de
vuln, quelle tactique d'évasion passe ? ». Implémenté ici, dans ``web/``, sans
aucun import du cœur — les invariants du cœur (72 tests, espace à 1512 états,
absence de LLM/web) sont donc préservés par construction.

Modèle : bandit contextuel (Q-learning à un pas, γ=0).
  - état   : ``"<classe>|<waf_vendor|none>"``
  - action : indice dans ``web.payloads.evasion_action_space()``
  - récompense : bloqué par WAF = −1 ; passé sans preuve (évasion) = +0.3 ;
    passé avec preuve de vuln = +1.0
Déterministe par défaut (epsilon=0) : sans données apprises, l'ordre retombe sur
l'énumération naturelle → comportement inchangé et reproductible.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class WafEvasionLearner:
    alpha: float = 0.3          # taux d'apprentissage
    epsilon: float = 0.0        # exploration (0 = déterministe/repro par défaut)
    q: dict[str, dict[int, float]] = field(default_factory=dict)
    visits: dict[str, dict[int, int]] = field(default_factory=dict)
    _rng_state: int = 0x9E3779B9

    def _row(self, state: str) -> dict[int, float]:
        return self.q.setdefault(state, {})

    def value(self, state: str, action: int) -> float:
        return self._row(state).get(action, 0.0)

    def _rand(self) -> float:
        # PRNG déterministe (xorshift) — pas de dépendance au module random global.
        x = self._rng_state & 0xFFFFFFFF
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        self._rng_state = x & 0xFFFFFFFF
        return self._rng_state / 0xFFFFFFFF

    def rank_rest(self, state: str, n_actions: int) -> list[int]:
        """Ordonne les actions 1..n-1 (l'action 0 = payload nu est jouée à part).

        Par Q décroissant, départage par indice croissant (stable). Sans données
        apprises tout vaut 0 → ordre naturel 1,2,3,… (comportement d'origine)."""
        rest = list(range(1, n_actions))
        if self.epsilon > 0 and self._rand() < self.epsilon:
            # Exploration : rotation déterministe.
            k = int(self._rand() * len(rest)) if rest else 0
            return rest[k:] + rest[:k]
        row = self._row(state)
        return sorted(rest, key=lambda a: (-row.get(a, 0.0), a))

    def update(self, state: str, action: int, reward: float) -> None:
        row = self._row(state)
        row[action] = row.get(action, 0.0) + self.alpha * (reward - row.get(action, 0.0))
        v = self.visits.setdefault(state, {})
        v[action] = v.get(action, 0) + 1

    def best(self, state: str) -> int | None:
        row = self._row(state)
        if not row:
            return None
        return max(row, key=lambda a: (row[a], -a))

    def snapshot(self) -> dict[str, Any]:
        return {
            "states": len(self.q),
            "policy": {
                state: {
                    "best_action": self.best(state),
                    "q": {str(a): round(val, 3) for a, val in sorted(row.items())},
                    "visits": self.visits.get(state, {}),
                }
                for state, row in self.q.items()
            },
        }


def state_key(klass: str, waf_vendor: str | None) -> str:
    return f"{klass}|{(waf_vendor or 'none').lower()}"


class _WafRLRegistry:
    """Politique d'évasion WAF partagée (apprend à travers les scans)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.learner = WafEvasionLearner()

    def get(self) -> WafEvasionLearner:
        with self._lock:
            return self.learner

    def reset(self) -> None:
        with self._lock:
            self.learner = WafEvasionLearner()


WAF_RL = _WafRLRegistry()
