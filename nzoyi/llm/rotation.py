"""Rotation multi-fournisseurs LLM avec bascule (failover) — infrastructure de
benchmark reproductible.

Concept adapté d'ARTEX (rotation de workers A,B,A,B + failover), réimplémenté
intégralement en Python propre (ARTEX est AGPL-3.0 : aucune ligne copiée).

But : pour comparer plusieurs modèles (Claude, DeepSeek, GPT, Grok…) sur les
mêmes cibles de façon *reproductible*, il faut pouvoir les faire tourner en
round-robin déterministe et basculer automatiquement sur le suivant quand l'un
échoue (clé absente, quota, réseau). :class:`RotatingBackend` implémente le
contrat :class:`~nzoyi.llm.backend.LLMBackend`, donc c'est un *drop-in* partout
où le panel consomme un backend (Planner stratégique, Orchestrator, triage,
priorité, rationale) — sans toucher le cœur RL, qui ne voit jamais de LLM.

Invariants :

* **Jamais dans la boucle RL.** Ce module vit dans le panel ``nzoyi.llm`` ; le
  cœur d'évasion (``nzoyi-core/evasion``) ne l'importe pas (gate grep = 0).
* **Repli déterministe garanti.** Si aucun membre n'a de clé, la construction
  renvoie ``None`` et l'appelant retombe sur son repli habituel — jamais
  d'exception au démarrage. Si *tous* les membres échouent à l'exécution,
  :meth:`RotatingBackend.decide` lève :class:`LLMBackendError`, que l'appelant
  attrape déjà pour son repli déterministe (comme un backend simple).
* **Zéro secret propagé.** Les membres réutilisent ``AnthropicBackend`` /
  ``OpenAICompatibleBackend`` tels quels, dont la discipline anti-fuite de clé
  est inchangée. Le registre de télémétrie n'expose QUE nom/provider/modèle/
  compteurs — jamais une clé ni un contenu de prompt.

Configuration via ``NZOYI_LLM_ROTATION`` (JSON, liste de membres) ::

    NZOYI_LLM_ROTATION='[
      {"name":"claude","provider":"anthropic","model":"claude-sonnet-5",
       "api_key_env":"ANTHROPIC_API_KEY"},
      {"name":"deepseek","provider":"openai_compatible",
       "model":"deepseek/deepseek-r1",
       "base_url":"https://openrouter.ai/api/v1",
       "api_key_env":"OPENROUTER_API_KEY"},
      {"name":"grok","provider":"openai_compatible","model":"x-ai/grok-2",
       "base_url":"https://openrouter.ai/api/v1",
       "api_key_env":"OPENROUTER_API_KEY"}
    ]'

Non défini (cas par défaut) → pas de rotation, comportement historique intact.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import dataclass
from typing import Any

from nzoyi.llm.backend import LLMBackend, LLMBackendError
from nzoyi.llm.backends.anthropic_backend import AnthropicBackend
from nzoyi.llm.backends.openai_compat_backend import OpenAICompatibleBackend

logger = logging.getLogger("nzoyi.llm.rotation")

ROTATION_ENV = "NZOYI_LLM_ROTATION"

DEFAULT_ANTHROPIC_KEY_ENV = "ANTHROPIC_API_KEY"
DEFAULT_OPENAI_COMPAT_KEY_ENV = "NZOYI_OPENAI_COMPAT_API_KEY"
DEFAULT_OPENAI_COMPAT_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENAI_COMPAT_MAX_TOKENS = 4096
# Au-delà de ce nombre d'échecs consécutifs, un membre est court-circuité
# (circuit breaker) et sauté par la rotation, jusqu'à ce que tous le soient —
# auquel cas les disjoncteurs se réarment pour laisser une nouvelle chance.
DEFAULT_MAX_CONSECUTIVE_FAILURES = 3


@dataclass
class Member:
    """Un fournisseur membre de la rotation et sa santé courante."""

    name: str
    provider: str
    model: str
    backend: LLMBackend | None
    calls: int = 0
    failures: int = 0
    consecutive_failures: int = 0

    @property
    def available(self) -> bool:
        """Vrai si le backend a pu être construit (clé présente, SDK dispo)."""
        return self.backend is not None


@dataclass
class CallRecord:
    """Une entrée du journal de rotation (ledger) — donnée de télémétrie pure."""

    seq: int
    member: str
    model: str
    ok: bool
    failed_over: bool
    error: str | None = None


class RotatingBackend(LLMBackend):
    """Backend round-robin multi-fournisseurs avec bascule automatique.

    Chaque appel à :meth:`decide` avance le curseur d'un cran (A, B, A, B…).
    Si le membre choisi échoue (:class:`LLMBackendError`), on bascule sur le
    suivant disponible et non court-circuité, et ainsi de suite ; l'appel ne
    lève une exception que si *tous* les membres vivants ont échoué sur cet
    appel. Thread-safe (le serveur FastAPI peut servir plusieurs tâches).
    """

    def __init__(
        self,
        members: list[Member],
        *,
        name: str = "panel",
        max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    ) -> None:
        live = [m for m in members if m.available]
        if not live:
            raise LLMBackendError("rotation : aucun membre disponible (aucune clé).")
        self._members = members  # tous, pour le rapport (y compris indisponibles)
        self._live = live
        self._cursor = 0
        self._seq = 0
        self._lock = threading.RLock()
        self._max_cf = max(1, int(max_consecutive_failures))
        self.name = name
        self.ledger: list[CallRecord] = []

    # ── Introspection ────────────────────────────────────────────────────
    @property
    def model(self) -> str:
        """Résumé lisible des modèles vivants, pour le logging de l'appelant."""
        return "rotation[" + ",".join(m.name for m in self._live) + "]"

    @property
    def members(self) -> list[Member]:
        return list(self._members)

    def snapshot(self) -> dict[str, Any]:
        """État courant pour la télémétrie (aucune clé, aucun contenu de prompt)."""
        with self._lock:
            return {
                "name": self.name,
                "strategy": "round_robin",
                "members": [
                    {
                        "name": m.name,
                        "provider": m.provider,
                        "model": m.model,
                        "available": m.available,
                        "calls": m.calls,
                        "failures": m.failures,
                        "consecutive_failures": m.consecutive_failures,
                        "circuit_open": m.consecutive_failures >= self._max_cf,
                    }
                    for m in self._members
                ],
                "total_calls": len(self.ledger),
                "successes": sum(1 for r in self.ledger if r.ok),
                "failovers": sum(1 for r in self.ledger if not r.ok),
                "recent": [
                    {
                        "seq": r.seq,
                        "member": r.member,
                        "model": r.model,
                        "ok": r.ok,
                        "failed_over": r.failed_over,
                        "error": r.error,
                    }
                    for r in self.ledger[-20:]
                ],
            }

    # ── Rotation ─────────────────────────────────────────────────────────
    def _next_index(self, start: int) -> int:
        """Prochain membre vivant non court-circuité à partir de ``start``.

        Si tous sont court-circuités, réarme les disjoncteurs (nouvelle chance)
        et renvoie ``start`` — jamais de boucle infinie, jamais d'index hors
        borne."""
        n = len(self._live)
        for off in range(n):
            idx = (start + off) % n
            if self._live[idx].consecutive_failures < self._max_cf:
                return idx
        for m in self._live:
            m.consecutive_failures = 0
        return start % n

    def decide(self, system_prompt: str, user_message: str) -> str:
        """Interroge le membre courant ; bascule sur le suivant en cas d'échec.

        Returns:
            Le texte brut du premier membre qui répond (aucun parsing ici —
            même contrat que tout backend simple).

        Raises:
            LLMBackendError: Si *tous* les membres vivants ont échoué sur cet
                appel. L'appelant retombe alors sur son repli déterministe.
        """
        with self._lock:
            start = self._cursor
            self._cursor = (self._cursor + 1) % len(self._live)
        n = len(self._live)
        idx = self._next_index(start)
        failed_over = False
        for _ in range(n):
            member = self._live[idx]
            member.calls += 1
            try:
                out = member.backend.decide(system_prompt, user_message)  # type: ignore[union-attr]
                member.consecutive_failures = 0
                self._record(member, ok=True, failed_over=failed_over)
                return out
            except LLMBackendError:
                member.failures += 1
                member.consecutive_failures += 1
                self._record(member, ok=False, failed_over=failed_over, error="backend-error")
                failed_over = True
                idx = self._next_index(idx + 1)
        raise LLMBackendError("rotation : tous les membres ont échoué sur cet appel.")

    def _record(self, member: Member, *, ok: bool, failed_over: bool, error: str | None = None) -> None:
        with self._lock:
            self._seq += 1
            self.ledger.append(
                CallRecord(self._seq, member.name, member.model, ok, failed_over, error)
            )


# ── Construction depuis l'environnement ──────────────────────────────────
def _build_member(spec: dict[str, Any]) -> Member:
    """Construit un :class:`Member` depuis une entrée de spec (repli silencieux
    sur ``backend=None`` si la clé est absente ou la construction échoue)."""
    provider = str(spec.get("provider", "openai_compatible")).strip()
    try:
        temperature = spec.get("temperature", 0.0)
        temperature = None if temperature is None else float(temperature)
    except (TypeError, ValueError):
        temperature = 0.0

    if provider == "anthropic":
        model = str(spec.get("model", "claude-sonnet-5"))
        name = str(spec.get("name") or model)
        key_env = str(spec.get("api_key_env", DEFAULT_ANTHROPIC_KEY_ENV))
        api_key = os.environ.get(key_env)
        backend: LLMBackend | None = None
        if api_key:
            try:
                backend = AnthropicBackend(
                    model=model,
                    temperature=temperature if temperature is not None else 0.0,
                    api_key=api_key,
                )
            except LLMBackendError as exc:
                logger.warning("rotation : membre %r (anthropic) indisponible : %s", name, exc)
        return Member(name=name, provider=provider, model=model, backend=backend)

    # openai_compatible (OpenRouter, Ollama local, Astra, …)
    model = str(spec.get("model", "deepseek/deepseek-r1"))
    name = str(spec.get("name") or model)
    base_url = str(spec.get("base_url", DEFAULT_OPENAI_COMPAT_BASE_URL))
    key_env = str(spec.get("api_key_env", DEFAULT_OPENAI_COMPAT_KEY_ENV))
    api_key = os.environ.get(key_env)
    reasoning_effort = spec.get("reasoning_effort")
    try:
        max_tokens = int(spec.get("max_tokens", DEFAULT_OPENAI_COMPAT_MAX_TOKENS))
    except (TypeError, ValueError):
        max_tokens = DEFAULT_OPENAI_COMPAT_MAX_TOKENS
    backend = None
    if api_key:
        try:
            backend = OpenAICompatibleBackend(
                base_url=base_url,
                model=model,
                api_key=api_key,
                temperature=temperature,
                reasoning_effort=str(reasoning_effort) if reasoning_effort is not None else None,
                max_tokens=max_tokens,
            )
        except LLMBackendError as exc:
            logger.warning("rotation : membre %r (openai_compatible) indisponible : %s", name, exc)
    return Member(name=name, provider="openai_compatible", model=model, backend=backend)


def build_rotation_from_env(name: str = "panel") -> RotatingBackend | None:
    """Construit une :class:`RotatingBackend` depuis ``NZOYI_LLM_ROTATION``.

    Renvoie ``None`` (pas d'exception) si la variable est absente, invalide, ou
    si aucun membre n'a de backend disponible — l'appelant retombe alors sur
    ``resolve_backend`` simple puis sur son repli déterministe."""
    raw = os.environ.get(ROTATION_ENV)
    if not raw:
        return None
    try:
        specs = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("%s : JSON invalide — rotation ignorée.", ROTATION_ENV)
        return None
    if not isinstance(specs, list) or not specs:
        logger.warning("%s : attendu une liste non vide — rotation ignorée.", ROTATION_ENV)
        return None
    members = [_build_member(s) for s in specs if isinstance(s, dict)]
    if not any(m.available for m in members):
        logger.warning("%s : aucun membre avec clé disponible — repli sur backend simple.", ROTATION_ENV)
        return None
    try:
        return RotatingBackend(members, name=name)
    except LLMBackendError:
        return None


# ── Singleton panel + registre de télémétrie ─────────────────────────────
# Une seule rotation partagée par tout le panel : le curseur avance sur TOUS
# les appels LLM (planner + orchestrator + triage…), donnant un véritable
# A,B,A,B panel-wide et un journal unique — idéal pour un benchmark. Le cache
# est clé par la valeur brute de l'env : si la spec change (tests), il est
# reconstruit sans reset explicite.
_PANEL_LOCK = threading.RLock()
_PANEL_CACHE: dict[str, RotatingBackend | None] = {}


def get_panel_rotation() -> RotatingBackend | None:
    """Rotation partagée du panel (ou ``None`` si non configurée/indisponible)."""
    raw = os.environ.get(ROTATION_ENV, "")
    with _PANEL_LOCK:
        if raw not in _PANEL_CACHE:
            _PANEL_CACHE[raw] = build_rotation_from_env(name="panel") if raw else None
        return _PANEL_CACHE[raw]


def reset_panel_rotation() -> None:
    """Vide le cache de rotation (isolation des tests / rechargement de config)."""
    with _PANEL_LOCK:
        _PANEL_CACHE.clear()


def panel_snapshot() -> dict[str, Any] | None:
    """Télémétrie de la rotation panel, ou ``None`` si aucune rotation active."""
    rot = get_panel_rotation()
    return rot.snapshot() if rot is not None else None
