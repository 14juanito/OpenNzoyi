"""Client to the nzoyi-core RL microservice.

Two transports, same interface (skill principle #2: deterministic fallback, no
hard network dependency):

* HTTP  — when ``NZOYI_CORE_URL`` is set, talk to the running microservice.
* in-process — otherwise, import the microservice's own handlers directly
  (single source of truth: the exact same evasion logic, no duplication).

The dispatcher calls :meth:`next_action` before every offensive step and
:meth:`update` after the EvaluationAgent computes the reward.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

_CORE_DIR = Path(__file__).resolve().parent.parent / "nzoyi-core"


class RLClient:
    def __init__(self, base_url: str | None = None) -> None:
        self.base_url = base_url or os.environ.get("NZOYI_CORE_URL")
        self._api = None  # lazily imported in-process handler module
        # Efficiency instrumentation (the "0 tokens" argument vs LLM agents):
        # count calls + a decision cache (opt-in) to avoid redundant round-trips.
        self.metrics = {"next_action": 0, "update": 0, "cache_hits": 0}
        self._cache_on = os.environ.get("NZOYI_RL_CACHE") == "1"
        self._cache: dict[str, dict[str, Any]] = {}

    @staticmethod
    def _key(task_id: str, phase: str, state: dict[str, str]) -> str:
        return f"{task_id}|{phase}|{json.dumps(state, sort_keys=True)}"

    # ── transport selection ──────────────────────────────────────────────
    def _inproc(self):
        if self._api is None:
            if str(_CORE_DIR) not in sys.path:
                sys.path.insert(0, str(_CORE_DIR))
            import api  # nzoyi-core/api.py

            self._api = api
        return self._api

    # ── API ──────────────────────────────────────────────────────────────
    def next_action(
        self, task_id: str, state: dict[str, str], phase: str
    ) -> dict[str, Any]:
        self.metrics["next_action"] += 1
        key = self._key(task_id, phase, state)
        if self._cache_on and key in self._cache:
            self.metrics["cache_hits"] += 1
            return self._cache[key]
        if self.base_url:
            import httpx

            r = httpx.post(
                f"{self.base_url}/evasion/next_action",
                json={"task_id": task_id, "state": state, "phase": phase},
                timeout=30,
            )
            r.raise_for_status()
            decision = r.json()
        else:
            api = self._inproc()
            resp = api.next_action(
                api.NextActionRequest(task_id=task_id, state=state, phase=phase)
            )
            decision = resp.model_dump()
        if self._cache_on:
            self._cache[key] = decision
        return decision

    def update(
        self,
        task_id: str,
        state: dict[str, str],
        action_hash: str,
        reward: float,
        next_state: dict[str, str],
    ) -> dict[str, Any]:
        self.metrics["update"] += 1
        if self._cache_on:
            # Q-values changed → drop this task's cached decisions.
            self._cache = {k: v for k, v in self._cache.items()
                           if not k.startswith(f"{task_id}|")}
        if self.base_url:
            import httpx

            r = httpx.post(
                f"{self.base_url}/evasion/update",
                json={
                    "task_id": task_id,
                    "state": state,
                    "action_hash": action_hash,
                    "reward": reward,
                    "next_state": next_state,
                },
                timeout=30,
            )
            r.raise_for_status()
            return r.json()
        api = self._inproc()
        resp = api.update(
            api.UpdateRequest(
                task_id=task_id,
                state=state,
                action_hash=action_hash,
                reward=reward,
                next_state=next_state,
            )
        )
        return resp.model_dump()
