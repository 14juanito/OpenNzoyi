"""The named phase-agents and the phase → agent registry.

Each agent's competence packs (red-team methodology) come from
``knowledge.AGENT_SKILLS`` keyed by ``name`` — see ``agents.workers.base`` and
``knowledge.loader``. Methodology primes the strategic LLM only; it never runs a
tool and never bypasses a gate.
"""

from __future__ import annotations

from agents.workers.base import PhaseAgent


class ReconAgent(PhaseAgent):
    name = "ReconAgent"
    phases = ("recon",)
    playbook = ("nmap", "rustscan", "httpx", "subfinder")
    stop_after_result = True
    mission = "Cartographie : hôtes, ports, services, surface web et sous-domaines."


class VulnFinderAgent(PhaseAgent):
    name = "VulnFinderAgent"
    phases = ("vuln",)
    # Méthodologie web : signatures → misconfig → découverte de contenu → injection.
    playbook = ("nuclei", "nikto", "ffuf", "sqlmap")
    stop_after_result = False
    mission = "Détection de vulnérabilités web/applicatives et de points d'injection."


class SMBWinAgent(PhaseAgent):
    name = "SMBWinAgent"
    phases = ("ad_enum",)
    # Énum SMB/null → graphe AD → Kerberoast/AS-REP via impacket.
    playbook = ("netexec", "bloodhound", "impacket", "sharphound")
    stop_after_result = True
    mission = "Énumération SMB/Active Directory et cartographie des chemins d'attaque."


class LinuxPrivAgent(PhaseAgent):
    name = "LinuxPrivAgent"
    phases = ("linux",)
    playbook = ("linpeas", "linux-exploit-suggester")
    stop_after_result = False
    mission = "Élévation de privilèges locale sur cible Linux."


class LateralAgent(PhaseAgent):
    name = "LateralAgent"
    phases = ("lateral",)
    playbook = ("netexec", "evil-winrm", "impacket", "chisel")
    stop_after_result = False
    mission = "Mouvement latéral et pivot avec les identifiants récoltés."


class PersistenceAgent(PhaseAgent):
    name = "PersistenceAgent"
    phases = ("post",)
    # Post-exploitation : identifiants → tickets → ADCS. Actions destructrices
    # gatées par l'interception gate.
    playbook = ("mimikatz", "rubeus", "certipy", "winpeas")
    stop_after_result = False
    mission = "Post-exploitation : extraction d'identifiants, tickets, persistance."


class NetworkEvasionAgent(PhaseAgent):
    name = "NetworkEvasionAgent"
    phases = ("evasion",)
    playbook = ("sdn-toolkit", "scapy_evasion", "iodine")
    stop_after_result = True
    mission = "Contournement réseau/SDN et canaux cachés (tunneling)."


_AGENTS = [
    ReconAgent(), VulnFinderAgent(), SMBWinAgent(), LinuxPrivAgent(),
    LateralAgent(), PersistenceAgent(), NetworkEvasionAgent(),
]

# phase → agent
AGENTS: dict[str, PhaseAgent] = {}
for _a in _AGENTS:
    for _p in _a.phases:
        AGENTS[_p] = _a


def agent_for(phase: str) -> PhaseAgent | None:
    return AGENTS.get(phase)


def all_agents() -> list[PhaseAgent]:
    return list(_AGENTS)
