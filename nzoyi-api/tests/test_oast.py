"""OAST — store, agent, callback endpoint, and blind-vuln confirmation E2E."""

import asyncio

from fastapi.testclient import TestClient

import server
from agents.oast_agent import OASTAgent
from evidence.oast import GLOBAL_OAST
from engine import Engine
from rl_client import RLClient
from tools.base import Tool, ToolResult
from tools.registry import ToolRegistry

client = TestClient(server.app)


def test_oast_agent_probe_and_confirm():
    agent = OASTAgent()
    token, url = agent.probe({"tool": "nuclei"})
    assert token in url
    assert agent.confirm(token) is False
    GLOBAL_OAST.record(token, source_ip="192.168.100.11", method="GET", raw=url)
    assert agent.confirm(token) is True
    ev = agent.evidence(token)
    assert ev and ev["type"] == "oast" and ev["interactions"]


def test_oast_callback_endpoint_records():
    token, _ = OASTAgent().probe()
    r = client.get(f"/oast/{token}")
    assert r.status_code == 200 and r.json()["ok"] is True
    data = client.get("/api/oast", params={"token": token}).json()
    assert len(data["interactions"]) == 1


class _FakeReconO(Tool):
    name = "nmap"; phases = ("recon",)
    async def run(self, target, **p):
        return ToolResult(success=True, duration_ms=10,
                          parsed={"hosts": [{"address": target, "ports": [
                              {"port": 80, "service": "http"}]}], "open_ports": [80]})
    def parse(self, s): return {}


class _FakeNucleiOAST(Tool):
    name = "nuclei"; phases = ("vuln",); uses_oast = True
    async def run(self, target, oast_url=None, **p):
        # Simulate a BLIND vuln: the target calls back during the scan.
        if oast_url:
            token = oast_url.rstrip("/").split("/")[-1]
            GLOBAL_OAST.record(token, source_ip=target, method="GET", raw=oast_url)
        return ToolResult(success=True, duration_ms=10,
                          parsed={"findings": [{"name": "Blind SSRF", "severity": "high",
                                                "matched_at": target}], "count": 1})
    def parse(self, s): return {}


def test_blind_vuln_confirmed_via_oast():
    reg = ToolRegistry()
    reg.register(_FakeReconO()); reg.register(_FakeNucleiOAST())
    result = asyncio.run(Engine(registry=reg, rl_client=RLClient()).run(
        target="192.168.100.11",
        scope={"cidrs": ["192.168.100.0/24"], "domains": []}))
    findings = result.report()["findings"]
    assert findings, "no finding produced"
    # the blind finding is marked verified by the out-of-band callback
    blind = [f for f in findings if f["title"] == "Blind SSRF"][0]
    node = result.graph.get(blind["id"])
    assert node.content.get("oast_confirmed") is True
    assert node.content.get("status") == "verified"
