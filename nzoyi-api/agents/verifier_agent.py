"""VerifierAgent — re-tests a finding to eliminate false positives.

Benchmark credibility hinges on precision: a finding that can't be reproduced is
a false positive. This agent re-runs the tool that produced a finding against the
same asset and classifies it:

* **verified**        — the finding reproduces (and, for OAST, a callback came back);
* **false_positive**  — the tool ran but the finding did not reproduce;
* **unverified**      — the tool could not run (binary absent) — inconclusive.
"""

from __future__ import annotations

from typing import Any

from tools.registry import ToolRegistry, default_registry


class VerifierAgent:
    name = "VerifierAgent"
    mission = "Re-teste chaque finding pour confirmer (verified) ou écarter (false_positive)."

    def __init__(self, registry: ToolRegistry | None = None) -> None:
        self.registry = registry or default_registry()

    async def verify(self, tool_name: str, target: str, title: str) -> dict[str, Any]:
        tool = self.registry.get(tool_name)
        if tool is None:
            return {"status": "unverified", "reason": f"outil inconnu: {tool_name}"}
        result = await tool.run(target)
        if getattr(result, "skipped", False):
            return {"status": "unverified", "reason": "binaire absent — non concluant"}
        # Reproduces if a finding with the same title comes back.
        reproduced = any(
            (f.get("name") or f.get("template_id")) == title
            for f in (result.parsed or {}).get("findings", [])
        )
        return {
            "status": "verified" if reproduced else "false_positive",
            "reason": "reproduit" if reproduced else "non reproduit au re-test",
            "retested_tool": tool_name,
        }
