"""Named phase-agents : routing, playbook order, event tagging."""

import asyncio

from agents.workers.agents import agent_for, all_agents
from engine import Engine
from rl_client import RLClient
from tools.base import Tool, ToolResult
from tools.registry import ToolRegistry


def test_agents_cover_all_phases():
    for phase in ("recon", "vuln", "ad_enum", "linux", "lateral", "post", "evasion"):
        a = agent_for(phase)
        assert a is not None and phase in a.phases
    names = {a.name for a in all_agents()}
    assert {"ReconAgent", "VulnFinderAgent", "SMBWinAgent", "LinuxPrivAgent",
            "LateralAgent", "PersistenceAgent", "NetworkEvasionAgent"} <= names


def test_candidate_tools_follow_playbook_order():
    reg = ToolRegistry()

    class _T(Tool):
        async def run(self, target, **p): return ToolResult(success=True)
        def parse(self, s): return {}

    for name, phase in [("sqlmap", "vuln"), ("nuclei", "vuln"), ("ffuf", "vuln")]:
        t = _T(); t.name = name; t.phases = (phase,); reg.register(t)
    # VulnFinderAgent playbook = nuclei, nikto, ffuf, sqlmap → nuclei before sqlmap
    cands = agent_for("vuln").candidate_tools(reg)
    assert cands.index("nuclei") < cands.index("ffuf") < cands.index("sqlmap")


class _FakeRecon(Tool):
    name = "nmap"; phases = ("recon",)
    async def run(self, target, **p):
        return ToolResult(success=True, duration_ms=10,
                          parsed={"hosts": [{"address": target, "ports": [
                              {"port": 80, "service": "http"}]}], "open_ports": [80]})
    def parse(self, s): return {}


class _FakeVuln(Tool):
    name = "nuclei"; phases = ("vuln",)
    async def run(self, target, **p):
        return ToolResult(success=True, duration_ms=10,
                          parsed={"findings": [{"name": "X", "severity": "high",
                                                "matched_at": target}], "count": 1})
    def parse(self, s): return {}


def test_steps_are_tagged_with_agent_name():
    reg = ToolRegistry()
    reg.register(_FakeRecon()); reg.register(_FakeVuln())
    result = asyncio.run(Engine(registry=reg, rl_client=RLClient()).run(
        target="192.168.100.11",
        scope={"cidrs": ["192.168.100.0/24"], "domains": []}))
    recon = [o for o in result.outcomes if o.intent.phase == "recon"][0]
    assert recon.steps[0]["agent"] == "ReconAgent"
    vuln = [o for o in result.outcomes if o.intent.phase == "vuln"]
    assert vuln and vuln[0].steps[0]["agent"] == "VulnFinderAgent"
