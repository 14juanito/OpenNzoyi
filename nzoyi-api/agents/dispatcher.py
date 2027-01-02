"""Dispatcher — resolves an intent into a concrete, guarded tool execution.

Pipeline per intent (mission brief, section 9):

    scope gate → interception gate → budget → rl.next_action(state, phase)
    → noise governor (clamp) → tool.run → evidence.capture/link
    → EvaluationAgent.reward → rl.update → graph.write_back

Gates and the governor are optional constructor arguments: when omitted the
dispatcher builds safe defaults (autonomous interception, balanced governor, no
budget ceiling), so the Phase 2/3 call sites keep working unchanged.
"""

from __future__ import annotations

import ipaddress
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agents.evaluation import compute_reward
from agents.loop_guard import LoopGuard
from agents.noise_governor import NoiseGovernor
from agents.oast_agent import OASTAgent
from agents.planner import Intent
from agents.worker_traces import GLOBAL_TRACES
from gates.approvals import GLOBAL_APPROVALS
from gates.budget import Budget
from gates.interception_gate import ApprovalRule, InterceptionGate
from gates.rules_store import GLOBAL_RULES
from gates.scope_gate import ScopeGate
from graph.assets import AssetGraph
from graph.exploration import ExplorationGraph
from knowledge.tool_signatures import attack_techniques
from agents.chain_reasoner import suggest as chain_suggest
from agents.workers.agents import agent_for
from enrichment.cve import GLOBAL_ENRICHER
from ids import IDS
from tools.registry import ToolRegistry

_CORE_DIR = Path(__file__).resolve().parent.parent.parent / "nzoyi-core"
if str(_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(_CORE_DIR))
from evasion.action import action_hash, enumerate_action_hashes  # noqa: E402
from evasion.state import bucket_alerts  # noqa: E402


@dataclass
class DispatchOutcome:
    intent: Intent
    tool: str
    ran: bool
    reason: str = ""
    reward: float = 0.0
    facts: int = 0
    findings: int = 0
    effective_delay_ms: float = 0.0
    steps: list = field(default_factory=list)  # per-tool sub-results (worker)


def host_of(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target.split(":")[0]


class Dispatcher:
    def __init__(
        self,
        task_id: str,
        scope: dict[str, Any],
        graph: ExplorationGraph,
        assets: AssetGraph,
        registry: ToolRegistry,
        rl_client: Any,
        *,
        profile: str = "balanced",
        interception_mode: str = "autonomous",
        turbo: bool = False,
        approval_rules: list[ApprovalRule] | None = None,
        budget: Budget | None = None,
        governor: NoiseGovernor | None = None,
        evidence_store: Any = None,
        root_target: str | None = None,
        task_name: str = "",
        max_steps: int = 3,
    ) -> None:
        self.task_id = task_id
        self.task_name = task_name or task_id
        self.max_steps = max_steps
        self._worker_seq = 0
        self.scope = scope
        self.graph = graph
        self.assets = assets
        self.registry = registry
        self.rl = rl_client
        self.budget = budget
        self.evidence = evidence_store
        self.governor = governor or NoiseGovernor(profile)
        self.oast = OASTAgent()
        rules = approval_rules if approval_rules is not None else GLOBAL_RULES.as_approval_rules()
        self.interception = InterceptionGate(rules, mode=interception_mode, turbo=turbo)
        self.scope_gate = ScopeGate(
            scope, known_assets=self.assets.values, root_target=root_target
        )
        # Anti-polling / failure-loop detector (per task).
        self.loop_guard = LoopGuard()

    def _dst_ip(self, target: str) -> str | None:
        """IP cible pour corréler les alertes IDS (override env, sinon l'hôte s'il
        est déjà une IP littérale ; un hostname → None = pas de filtre dst)."""
        override = IDS.target_ip_override()
        if override:
            return override
        host = host_of(target)
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            return None

    def _ids_count(self, target: str, start_ts: float, end_ts: float) -> int:
        """Nombre d'alertes IDS réelles sur [start, end] pour le flux attaquant→cible.
        Sans capteur configuré (NullSensor) : 0 — aucune alerte inventée."""
        try:
            return len(IDS.get().alerts_in_window(
                start_ts, end_ts, src=IDS.attacker_ip(), dst=self._dst_ip(target)))
        except Exception:
            return 0

    def _state(self, target: str, phase: str) -> dict[str, str]:
        host = host_of(target)
        os_guess = "linux"
        n_ports = 0
        for fact in self.graph.nodes_of("fact"):
            if fact.content.get("kind") != "recon":
                continue
            services = fact.content.get("services", [])
            n_ports = max(n_ports, len(services))
            for svc in services:
                if svc.get("port") in (445, 139, 3389) or "windows" in str(
                    svc.get("product", "")
                ).lower():
                    os_guess = "windows"
        ports_bucket = "0-3" if n_ports <= 3 else ("4-10" if n_ports <= 10 else "11+")
        # État perçu : fenêtre glissante de 5 min d'alertes IDS réelles (sinon "0").
        now = time.time()
        alert_bucket = bucket_alerts(self._ids_count(target, now - 300.0, now))
        return {
            "target_os": os_guess,
            "open_ports_bucket": ports_bucket,
            "privilege_level": "user",
            "alert_count_5min": alert_bucket,
            "sdn_flow_blocks": "0",
            "phase": phase,
        }

    async def dispatch(self, intent: Intent) -> DispatchOutcome:
        """Worker sous-agent : enchaîne plusieurs outils de la phase par intent.

        Chaque étape passe par le RL (choix outil + évasion) puis les gates
        (interception, governor). Les outils déjà tentés sont exclus pour que le
        worker *progresse* dans la phase au lieu de répéter le même outil.
        """
        host = host_of(intent.target)

        if not self.scope_gate.check(host).allowed:
            self.graph.set_status(intent.intent_node_id, "denied")
            return DispatchOutcome(intent, tool="", ran=False,
                                   reason=f"hors scope: {host}")
        if self.budget is not None and self.budget.should_wrap_up():
            self.graph.set_status(intent.intent_node_id, "blocked")
            return DispatchOutcome(intent, tool="", ran=False,
                                   reason="budget épuisé — wrap-up forcé")

        self.graph.set_status(intent.intent_node_id, "running")
        # Named phase-agent drives tool ordering (methodology playbook).
        agent = agent_for(intent.phase)
        agent_name = agent.name if agent else "worker"
        candidates = (agent.candidate_tools(self.registry) if agent
                      else [t.name for t in self.registry.for_phase(intent.phase)])
        stop_after = (agent.stop_after_result if agent
                      else intent.phase in ("recon", "ad_enum"))

        steps: list[dict[str, Any]] = []
        tried: set[str] = set()
        tot_facts = tot_find = 0
        tot_reward = 0.0
        last_delay = 0.0
        max_steps = min(self.max_steps, max(1, len(candidates)))

        for _ in range(max_steps):
            state = self._state(intent.target, intent.phase)
            decision = self.rl.next_action(self.task_id, state, intent.phase)
            tool, ah = self._resolve_tool(intent.phase, decision, candidates, tried)
            if tool is None:
                break
            tried.add(tool.name)
            self._worker_seq += 1

            command = [tool.binary or tool.name, intent.target]
            dg = self.interception.check(tool.name, command, tool.requires_interception)
            det = dg.detail or {}
            # Record the decision when a human would normally be involved, or
            # when turbo auto-accepted it (audit trail of every turbo decision).
            if tool.requires_interception or not dg.allowed or det.get("decided_by") == "turbo":
                if dg.allowed:
                    st, by = "allowed", det.get("decided_by", "system")
                elif det.get("action") == "deny":
                    st, by = "denied", "rule"
                else:
                    st, by = "pending", None
                GLOBAL_APPROVALS.record(
                    task_id=self.task_id, task_name=self.task_name, tool=tool.name,
                    source=f"worker#{self._worker_seq}", matched_rule=dg.reason,
                    decision_source="rule" if by == "rule" else "default",
                    arguments={"command": " ".join(command), **intent.params},
                    status=st, decided_by=by,
                )
            if not dg.allowed:
                steps.append({"tool": tool.name, "agent": agent_name, "ran": False,
                              "reward": 0.0, "facts": 0, "findings": 0,
                              "reason": "approbation humaine requise"})
                continue  # try another tool of the phase

            last_delay = self.governor.clamp_delay(decision["delay"])
            if self.budget is not None:
                self.budget.charge(turns=1)
            # OAST: give blind-vuln tools a callback URL to confirm out-of-band.
            oast_token = None
            run_kwargs = dict(intent.params)
            if getattr(tool, "uses_oast", False):
                oast_token, oast_url = self.oast.probe(
                    {"phase": intent.phase, "target": intent.target, "tool": tool.name})
                run_kwargs["oast_url"] = oast_url
            t0 = time.time()
            result = await tool.run(
                intent.target, timing=decision["timing"], frag=decision["frag"],
                delay=last_delay, **run_kwargs,
            )
            t1 = time.time()
            # Signal IDS RÉEL : alertes déclenchées par CETTE action → récompense.
            # N'écrase pas une valeur déjà fournie par l'outil ; 0 si pas de capteur.
            if not result.skipped and not result.alerts_generated:
                n_alerts = self._ids_count(intent.target, t0, t1)
                if n_alerts:
                    result.alerts_generated = n_alerts
            oast_confirmed = bool(oast_token and self.oast.confirm(oast_token))
            f, fi, gain = self._write_back(
                intent, tool.name, result,
                oast_token=oast_token, oast_confirmed=oast_confirmed)
            reward = compute_reward(result, objective_gain=gain, tool=tool.name)
            self.rl.update(self.task_id, state, ah, reward.value, dict(state))
            tot_facts += f
            tot_find += fi
            tot_reward += reward.value
            steps.append({
                "tool": tool.name, "agent": agent_name, "ran": not result.skipped,
                "reward": round(reward.value, 3), "facts": f, "findings": fi,
                "reason": "skipped (binaire absent)" if result.skipped else "",
            })
            # Shared worker memory: record this step for later workers / operator.
            ok = bool(getattr(result, "success", True)) and not result.skipped
            fp = f"{f}:{fi}:{int(result.skipped)}:{int(ok)}"
            GLOBAL_TRACES.add(
                self.task_id, agent_name, intent.phase, tool.name, intent.target,
                ok, summary=(f"facts={f} findings={fi}"
                             + (" skipped" if result.skipped else "")
                             + ("" if ok else " failed")),
            )
            # Anti-polling / failure-loop: stop a stuck worker instead of burning budget.
            verdict = self.loop_guard.record(
                tool.name, {"target": intent.target, "phase": intent.phase},
                ok=ok, result_fingerprint=fp,
                error="" if ok else (getattr(result, "error", "") or "échec"),
            )
            if verdict.stuck:
                steps.append({"tool": tool.name, "agent": agent_name, "ran": False,
                              "reward": 0.0, "facts": 0, "findings": 0,
                              "reason": f"loop-guard: {verdict.reason}"})
                break
            # Phases de découverte : un résultat suffit, on ne spamme pas.
            if (f or fi) and stop_after:
                break

        ran_any = any(s["ran"] for s in steps)
        self.graph.set_status(intent.intent_node_id, "done" if ran_any else "failed")
        primary = next((s for s in steps if s["ran"]), steps[0] if steps else None)
        return DispatchOutcome(
            intent=intent, tool=(primary or {}).get("tool", ""),
            ran=ran_any,
            reason="" if ran_any else (steps[-1]["reason"] if steps else "aucun outil"),
            reward=tot_reward, facts=tot_facts, findings=tot_find,
            effective_delay_ms=last_delay, steps=steps,
        )

    def _resolve_tool(self, phase: str, decision: dict[str, Any],
                      candidates: list[str], exclude: set[str]):
        """Pick the tool for this step: the RL's choice if it's an allowed,
        not-yet-tried candidate; otherwise the next tool in the agent's playbook
        order. Returns (tool, action_hash) or (None, _)."""
        rl_tool = decision["tool"]
        if rl_tool in candidates and rl_tool not in exclude:
            tool = self.registry.get(rl_tool)
            if tool is not None and phase in tool.phases:
                return tool, decision["action_hash"]
        for name in candidates:
            if name in exclude:
                continue
            tool = self.registry.get(name)
            if tool is None or phase not in tool.phases:
                continue
            ah = action_hash(tool.name, decision["timing"], decision["delay"],
                             decision["frag"])
            if ah not in enumerate_action_hashes(phase):
                ah = decision["action_hash"]
            return tool, ah
        return None, decision["action_hash"]

    def _link_evidence(self, finding_node_id: str) -> str | None:
        if self.evidence is None:
            return None
        items = self.evidence.all()
        if not items:
            return None
        ev = items[-1]
        self.evidence.link_finding(ev.id, finding_node_id)
        return ev.id

    def _write_back(self, intent: Intent, tool_name: str, result,
                    oast_token: str | None = None,
                    oast_confirmed: bool = False) -> tuple[int, int, float]:
        facts = findings = 0
        gain = 0.0
        parsed = result.parsed or {}

        if intent.phase == "recon":
            services = parsed.get("hosts", [{}])
            svc_list = services[0].get("ports", []) if services else []
            for p in svc_list:
                # External enrichment: map product → known CVEs (KEV-first) so
                # the VulnFinderAgent prioritises what's actually exploitable.
                product = p.get("product") or p.get("service")
                if product:
                    cves = GLOBAL_ENRICHER.enrich(product, p.get("version"))
                    if cves:
                        from enrichment.edge_intel import prioritize
                        p["cves"] = prioritize(cves, product, p.get("version"))
                self.assets.add("service", f"{host_of(intent.target)}:{p['port']}",
                                metadata=p)
            fact = self.graph.add_node(
                "fact",
                {"kind": "recon", "target": host_of(intent.target),
                 "services": svc_list},
                agent="dispatcher",
            )
            self.graph.add_edge(intent.intent_node_id, fact.id, "yields")
            facts = 1
            gain = min(len(svc_list), 5) * 1.0

        elif intent.phase == "vuln":
            fact = self.graph.add_node(
                "fact", {"kind": "vuln", "target": intent.target}, agent="dispatcher"
            )
            self.graph.add_edge(intent.intent_node_id, fact.id, "yields")
            facts = 1
            for f in parsed.get("findings", []):
                node = self.graph.add_node(
                    "finding",
                    {"title": f.get("name") or f.get("template_id"),
                     "severity": f.get("severity", "info"),
                     "matched_at": f.get("matched_at"), "tool": tool_name,
                     "attack": attack_techniques(tool_name),
                     # OAST callback = out-of-band proof → finding verified.
                     "status": "verified" if oast_confirmed else "unverified",
                     "oast_token": oast_token if oast_confirmed else None,
                     "oast_confirmed": oast_confirmed},
                    agent="dispatcher",
                )
                self.graph.add_edge(fact.id, node.id, "proves")
                ev_id = self._link_evidence(node.id)
                if ev_id:
                    node.content["evidence_id"] = ev_id
                # Chain reasoning: deduce follow-up actions from the primitive.
                chain = chain_suggest(node.content)
                if chain["actions"]:
                    node.content["chain"] = chain
                findings += 1
            # Confirmed blind vulns are worth more to the RL objective.
            gain = min(findings, 5) * 1.0 + 0.5 + (2.0 if oast_confirmed else 0.0)

        elif intent.phase == "ad_enum":
            fact = self.graph.add_node(
                "fact",
                {"kind": "ad_enum", "target": host_of(intent.target),
                 "hosts": parsed.get("hosts", []), "shares": parsed.get("shares", [])},
                agent="dispatcher",
            )
            self.graph.add_edge(intent.intent_node_id, fact.id, "yields")
            facts = 1
            gain = (min(len(parsed.get("shares", [])), 5) + 0.5)

        return facts, findings, gain
