"""Transformation des élévations et chemins AD en findings NZOYI."""

from __future__ import annotations

import hashlib
from typing import Any

from agents.ad.escalations import Escalation
from agents.ad.solver import AttackPath

# Noms courts des techniques ATT&CK utilisées (pour l'UI findings).
_ATTACK_NAMES = {
    "T1558.003": "Kerberoasting",
    "T1558.004": "AS-REP Roasting",
    "T1558": "Steal or Forge Kerberos Tickets",
    "T1550": "Use Alternate Authentication Material",
    "T1003.006": "DCSync",
    "T1098": "Account Manipulation",
    "T1484.001": "Group Policy Modification",
    "T1649": "Steal or Forge Authentication Certificates",
}


def _fid(*parts: str) -> str:
    return "ad-" + hashlib.sha1("|".join(parts).encode()).hexdigest()[:12]


def _attack(ids: list[str]) -> list[dict[str, str]]:
    return [{"id": i, "name": _ATTACK_NAMES.get(i, i)} for i in ids]


def escalation_finding(e: Escalation) -> dict[str, Any]:
    return {
        "id": _fid("esc", e.kind, e.target),
        "title": e.title,
        "severity": e.severity,
        "tool": "ad_graph",
        "matched_at": e.target_name,
        "attack": _attack(e.attack),
        "status": "verified",          # issu d'un export réel, pas d'une heuristique réseau
        "kind": e.kind,
        "detail": e.detail,
        "source": "ad",
    }


def path_finding(p: AttackPath) -> dict[str, Any]:
    sev = "critical" if p.length <= 3 else "high"
    return {
        "id": _fid("path", p.start, p.target),
        "title": f"Chemin vers Tier-0 — {p.length} étape(s) vers {p.target_name}",
        "severity": sev,
        "tool": "ad_graph",
        "matched_at": p.start_name,
        "attack": _attack(["T1550"]),
        "status": "verified",
        "kind": "attack_path",
        "detail": p.as_text(),
        "source": "ad",
        "path": [
            {"from": s.frm_name, "relation": s.relation, "to": s.to_name}
            for s in p.steps
        ],
    }


def build_findings(escalations: list[Escalation], paths: list[AttackPath]) -> list[dict[str, Any]]:
    return [path_finding(p) for p in paths] + [escalation_finding(e) for e in escalations]
