"""Named phase-agents (worker sub-agents).

Each agent owns one or more phases and encodes a **pentest playbook** — the
ordered tool preference a human operator would follow in that phase. The
Dispatcher routes an intent to the right agent, which shapes the candidate-tool
order; the RL still picks the concrete tool + evasion within those candidates,
and the gates still apply. This gives the system a real, nameable agent
structure (who found what) without changing the execution/guardrail logic.
"""

from __future__ import annotations

from typing import Any


class PhaseAgent:
    #: Human-readable agent name (shown in the UI / events).
    name: str = "agent"
    #: Phases this agent handles.
    phases: tuple[str, ...] = ()
    #: Ordered tool preference (methodology). Tools absent from the registry are
    #: skipped; the RL may still pick any phase tool, but this is the default
    #: progression the worker follows.
    playbook: tuple[str, ...] = ()
    #: Stop the worker after the first productive step (discovery phases) vs
    #: chain several tools (offensive phases).
    stop_after_result: bool = False
    #: Short description of the agent's mission.
    mission: str = ""

    def candidate_tools(self, registry: Any) -> list[str]:
        """Ordered list of tool names this agent will try, intersected with the
        registry and its phases (preserves playbook order; appends any remaining
        phase tools the playbook didn't list)."""
        available = {t.name for p in self.phases for t in registry.for_phase(p)}
        ordered = [t for t in self.playbook if t in available]
        rest = sorted(available - set(ordered))
        return ordered + rest

    # ── Competence packs (red-team methodology; data only, never executed) ──
    def skills(self) -> list[str]:
        """Concrete skill slugs this agent draws methodology from (resolved
        against the vendored library; empty if the library is absent)."""
        try:
            from knowledge import agent_skill_slugs
        except Exception:  # noqa: BLE001 — methodology is optional, never fatal
            return []
        return agent_skill_slugs(self.name)

    def methodology_brief(self, max_chars: int = 900) -> str:
        """Budgeted one-line-per-skill catalogue to prime the strategic LLM.
        Does not change tool selection or the gates — it only informs planning.
        """
        try:
            from knowledge import get_library
        except Exception:  # noqa: BLE001
            return ""
        return get_library().brief(self.skills(), max_chars=max_chars)

    def methodology(self, slug: str, max_chars: int = 4000) -> str:
        """Full methodology body for one of this agent's skills (on demand)."""
        if slug not in self.skills():
            return ""
        try:
            from knowledge import get_library
        except Exception:  # noqa: BLE001
            return ""
        sk = get_library().get(slug)
        return sk.methodology(max_chars=max_chars) if sk else ""
