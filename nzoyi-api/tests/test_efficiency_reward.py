"""Reward shaping (detection prior) + RL decision cache / efficiency metrics."""

from agents.evaluation import compute_reward
from rl_client import RLClient
from tools.base import ToolResult


def test_reward_penalises_noisy_tools_via_prior():
    r = ToolResult(success=True, duration_ms=0, alerts_generated=0)
    loud = compute_reward(r, objective_gain=1.0, tool="nmap")     # prior 0.85
    quiet = compute_reward(r, objective_gain=1.0, tool="linpeas")  # prior 0.10
    assert quiet.value > loud.value         # stealthier tool is rewarded more
    assert loud.prior > quiet.prior


def test_reward_without_tool_has_no_prior():
    r = ToolResult(success=True, duration_ms=0, alerts_generated=0)
    assert compute_reward(r, objective_gain=1.0).prior == 0.0


def test_rl_client_counts_calls():
    c = RLClient()
    st = {"target_os": "linux", "open_ports_bucket": "0-3", "privilege_level": "user",
          "alert_count_5min": "0", "sdn_flow_blocks": "0", "phase": "recon"}
    c.next_action("t-eff", st, "recon")
    assert c.metrics["next_action"] == 1


def test_rl_client_cache_hits(monkeypatch):
    monkeypatch.setenv("NZOYI_RL_CACHE", "1")
    c = RLClient()
    st = {"target_os": "linux", "open_ports_bucket": "0-3", "privilege_level": "user",
          "alert_count_5min": "0", "sdn_flow_blocks": "0", "phase": "recon"}
    d1 = c.next_action("t-cache", st, "recon")
    d2 = c.next_action("t-cache", st, "recon")  # same state → cache hit
    assert d1 == d2 and c.metrics["cache_hits"] == 1
    c.update("t-cache", st, d1["action_hash"], 1.0, st)  # invalidates
    c.next_action("t-cache", st, "recon")
    assert c.metrics["cache_hits"] == 1  # no new hit after invalidation
