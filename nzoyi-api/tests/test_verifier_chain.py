"""VerifierAgent (re-test) + ChainReasoner (chaining deduction)."""

import asyncio

from agents.chain_reasoner import suggest
from agents.verifier_agent import VerifierAgent
from tools.base import Tool, ToolResult
from tools.registry import ToolRegistry


# ── ChainReasoner ────────────────────────────────────────────────────────
def test_chain_file_read_suggests_secrets_and_post():
    s = suggest({"title": "Arbitrary file read on the API"})
    assert s["next_phase"] == "post"
    assert any("/etc/passwd" in a for a in s["actions"])


def test_chain_sqli_suggests_lateral():
    assert suggest({"title": "Error-based SQL injection"})["next_phase"] == "lateral"


def test_chain_unknown_is_empty():
    assert suggest({"title": "Some banner"})["actions"] == []


# ── VerifierAgent ────────────────────────────────────────────────────────
class _Reproduces(Tool):
    name = "nuclei"; phases = ("vuln",)
    async def run(self, target, **p):
        return ToolResult(success=True, parsed={"findings": [{"name": "RCE", "severity": "high"}]})
    def parse(self, s): return {}


class _NoRepro(Tool):
    name = "nuclei"; phases = ("vuln",)
    async def run(self, target, **p):
        return ToolResult(success=True, parsed={"findings": []})
    def parse(self, s): return {}


class _Skipped(Tool):
    name = "nuclei"; phases = ("vuln",)
    async def run(self, target, **p):
        return ToolResult(success=False, skipped=True)
    def parse(self, s): return {}


def _verify(tool, title="RCE"):
    reg = ToolRegistry(); reg.register(tool)
    return asyncio.run(VerifierAgent(registry=reg).verify("nuclei", "192.168.100.11", title))


def test_verifier_verified_on_reproduce():
    assert _verify(_Reproduces())["status"] == "verified"


def test_verifier_false_positive_when_not_reproduced():
    assert _verify(_NoRepro())["status"] == "false_positive"


def test_verifier_unverified_when_tool_absent():
    assert _verify(_Skipped())["status"] == "unverified"
