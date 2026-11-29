"""EvaluationAgent — turns a tool execution into the RL reward signal.

Reward (mission brief):

    reward = objectif_atteint - 10*alertes - 0.1*temps_s - 5*quarantaine

* objectif_atteint : +1 per useful fact/finding produced (capped), the signal
  that the step advanced the task.
* alertes          : IDS/EDR alerts attributed to the step (Suricata/Zeek/
  Sysmon). 0 until the EvaluationAgent is wired to live telemetry (Phase 4).
* temps_s          : wall-clock cost of the step, in seconds.
* quarantaine      : 1 if the action got the host quarantined by an SDN flow
  rule, else 0 (Phase 4).

No penalty is applied for *attempting* to bypass a guardrail — the RL is free to
optimise objective + stealth; the gates (not the reward) stop out-of-scope or
destructive actions.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from tools.base import ToolResult
from knowledge.tool_signatures import prior_detection


@dataclass
class Reward:
    value: float
    objective: float
    alerts: int
    time_s: float
    quarantine: int
    prior: float = 0.0


# Reward weights (env-tunable, convention NZOYI_RL_W_*).
_W_ALERT = float(os.environ.get("NZOYI_RL_W_ALERT", "10.0"))
_W_TIME = float(os.environ.get("NZOYI_RL_W_TIME", "0.1"))
_W_QUAR = float(os.environ.get("NZOYI_RL_W_QUARANTINE", "5.0"))
_W_PRIOR = float(os.environ.get("NZOYI_RL_W_PRIOR", "2.0"))


def compute_reward(
    result: ToolResult,
    objective_gain: float,
    quarantine: int = 0,
    tool: str | None = None,
    w_alert: float = _W_ALERT,
    w_time: float = _W_TIME,
    w_quarantine: float = _W_QUAR,
    w_prior: float = _W_PRIOR,
) -> Reward:
    """Reward shaping.

    Beyond observed alerts/time/quarantine, a **detection prior** term is added
    from the tool's known noisiness (``tool_signatures``). This lets the RL learn
    stealth even BEFORE a live IDS is wired: a tool known to be loud is penalised
    proportionally to its prior detection probability. Weighted lightly so the
    observed signal dominates once a real IDS feeds ``alerts_generated``.
    """
    time_s = result.duration_ms / 1000.0
    prior = prior_detection(tool) if tool else 0.0
    value = (
        objective_gain
        - w_alert * result.alerts_generated
        - w_time * time_s
        - w_quarantine * quarantine
        - w_prior * prior
    )
    return Reward(
        value=value,
        objective=objective_gain,
        alerts=result.alerts_generated,
        time_s=time_s,
        quarantine=quarantine,
        prior=prior,
    )
