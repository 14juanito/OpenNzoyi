"""Détection des primitives d'élévation dans l'``ADGraph``.

Repère les mauvaises configurations exploitables (les « marches » vers l'admin) :
Kerberoasting, AS-REP roasting, délégations (unconstrained / constrained /
RBCD), DCSync, ACL dangereuses sur objets sensibles, et ADCS ESC1–ESC8.

Purement déductif et déterministe à partir du graphe déjà rempli. Aucun LLM,
aucun réseau. Chaque détection porte un mapping MITRE ATT&CK.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from agents.ad.model import ADGraph, TAKEOVER_EDGES


@dataclass
class Escalation:
    kind: str                     # identifiant court (ex. "ESC1", "kerberoast")
    title: str
    severity: str                 # critical | high | medium | low
    target: str                   # id du nœud concerné
    target_name: str
    detail: str
    attack: list[str] = field(default_factory=list)  # techniques ATT&CK


def detect_all(graph: ADGraph) -> list[Escalation]:
    out: list[Escalation] = []
    out += _kerberoast(graph)
    out += _asrep(graph)
    out += _delegation(graph)
    out += _dcsync(graph)
    out += _dangerous_acls(graph)
    out += _adcs(graph)
    # Tri : sévérité décroissante puis nom.
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out.sort(key=lambda e: (order.get(e.severity, 9), e.target_name))
    return out


def _kerberoast(graph: ADGraph) -> list[Escalation]:
    res = []
    for n in graph.by_kind("user"):
        if n.props.get("hasspn") and "KRBTGT" not in n.name.upper():
            res.append(Escalation(
                "kerberoast", "Compte Kerberoastable (SPN exposé)", "high",
                n.id, n.name,
                "Ce compte de service a un SPN : un utilisateur authentifié peut "
                "demander un TGS et tenter de casser son mot de passe hors-ligne.",
                ["T1558.003"]))
    return res


def _asrep(graph: ADGraph) -> list[Escalation]:
    res = []
    for n in graph.by_kind("user"):
        if n.props.get("dontreqpreauth"):
            res.append(Escalation(
                "asrep", "Compte AS-REP roastable (pré-auth désactivée)", "high",
                n.id, n.name,
                "La pré-authentification Kerberos est désactivée : un attaquant "
                "non authentifié peut récupérer un AS-REP et le casser hors-ligne.",
                ["T1558.004"]))
    return res


def _delegation(graph: ADGraph) -> list[Escalation]:
    res = []
    for n in list(graph.by_kind("computer")) + list(graph.by_kind("user")):
        if n.props.get("unconstraineddelegation"):
            res.append(Escalation(
                "unconstrained_delegation", "Délégation non contrainte", "high",
                n.id, n.name,
                "Cet hôte peut mettre en cache les TGT des comptes qui s'y "
                "authentifient (y compris admins) — abus classique vers Tier-0.",
                ["T1558", "T1550"]))
    seen_c, seen_r = set(), set()
    for e in graph.edges:
        if e.relation == "AllowedToDelegate" and e.source not in seen_c:
            seen_c.add(e.source)
            res.append(Escalation(
                "constrained_delegation", "Délégation contrainte (S4U2Proxy)", "medium",
                e.source, graph.label(e.source),
                f"Peut déléguer vers {graph.label(e.target)} : usurpation possible "
                "d'un utilisateur arbitraire sur le service cible.",
                ["T1558"]))
        if e.relation == "AllowedToAct" and e.target not in seen_r:
            seen_r.add(e.target)
            res.append(Escalation(
                "rbcd", "Délégation contrainte basée ressource (RBCD)", "high",
                e.target, graph.label(e.target),
                f"{graph.label(e.source)} est autorisé à agir sur cet hôte : prise "
                "de contrôle possible via S4U.",
                ["T1558"]))
    return res


def _dcsync(graph: ADGraph) -> list[Escalation]:
    res = []
    for e in graph.edges:
        if e.relation == "DCSync":
            res.append(Escalation(
                "dcsync", "Droits DCSync (réplication du domaine)", "critical",
                e.source, graph.label(e.source),
                f"{graph.label(e.source)} possède GetChanges + GetChangesAll sur "
                f"{graph.label(e.target)} : extraction de tous les hash (krbtgt inclus).",
                ["T1003.006"]))
    return res


def _dangerous_acls(graph: ADGraph) -> list[Escalation]:
    res = []
    for e in graph.edges:
        if e.relation not in TAKEOVER_EDGES:
            continue
        tgt = graph.get(e.target)
        src = graph.get(e.source)
        if tgt is None or not tgt.high_value:
            continue
        if src is not None and src.high_value:
            continue  # déjà admin : pas une élévation
        res.append(Escalation(
            f"acl_{e.relation.lower()}", f"ACL dangereuse ({e.relation}) sur objet sensible",
            "high", e.target, tgt.name,
            f"{graph.label(e.source)} détient « {e.relation} » sur {tgt.name} "
            "(objet à haute valeur) : prise de contrôle directe.",
            ["T1098", "T1484.001"]))
    return res


_ESC_MITRE = ["T1649"]


def _adcs(graph: ADGraph) -> list[Escalation]:
    res = []
    # CA-level (ESC6 SAN, ESC8 web enrollment).
    for ca in graph.by_kind("ca"):
        if ca.props.get("user_specified_san"):
            res.append(Escalation("ESC6", "ADCS ESC6 — SAN arbitraire activé sur la CA",
                "critical", ca.id, ca.name,
                "EDITF_ATTRIBUTESUBJECTALTNAME2 : un demandeur peut injecter un SAN "
                "arbitraire et usurper n'importe quel compte.", _ESC_MITRE))
        if ca.props.get("web_enrollment"):
            res.append(Escalation("ESC8", "ADCS ESC8 — enrôlement web (relais NTLM)",
                "high", ca.id, ca.name,
                "L'endpoint HTTP d'enrôlement permet un relais NTLM (ex. coerce "
                "d'un compte machine) vers l'émission d'un certificat.", _ESC_MITRE))

    for t in graph.by_kind("certtemplate"):
        p = t.props
        if not p.get("enabled", True):
            continue
        vulns = p.get("certipy_vulns") or {}
        # 1) Si certipy a déjà tranché, on fait confiance à ses clés ESCx.
        for key, desc in vulns.items():
            k = str(key).upper()
            if k.startswith("ESC"):
                res.append(Escalation(k, f"ADCS {k} — {str(desc)[:80]}", "critical",
                    t.id, t.name, str(desc), _ESC_MITRE))
        # 2) Heuristiques (complémentaires) si certipy ne liste rien.
        if not vulns:
            low = p.get("low_priv_enroll")
            no_guard = not p.get("requires_manager_approval") and \
                int(p.get("authorized_signatures_required", 0) or 0) == 0
            if low and no_guard and p.get("client_auth") and p.get("enrollee_supplies_subject"):
                res.append(Escalation("ESC1", "ADCS ESC1 — SAN fourni par le demandeur",
                    "critical", t.id, t.name,
                    "Template d'authentification, SAN libre, enrôlement bas-privilège, "
                    "sans approbation : usurpation de tout compte.", _ESC_MITRE))
            if low and no_guard and p.get("any_purpose"):
                res.append(Escalation("ESC2", "ADCS ESC2 — EKU « Any Purpose »",
                    "high", t.id, t.name,
                    "Template Any-Purpose enrôlable par des comptes bas-privilège.",
                    _ESC_MITRE))
            if low and p.get("enrollment_agent"):
                res.append(Escalation("ESC3", "ADCS ESC3 — agent de demande de certificat",
                    "high", t.id, t.name,
                    "EKU Certificate Request Agent : enrôlement pour le compte d'autrui.",
                    _ESC_MITRE))
        # ESC4 : ACL d'écriture sur le template par un principal bas-privilège.
        for e in graph.edges:
            if e.target == t.id and e.relation in TAKEOVER_EDGES:
                src = graph.get(e.source)
                if src is None or not src.high_value:
                    res.append(Escalation("ESC4", "ADCS ESC4 — template contrôlable",
                        "high", t.id, t.name,
                        f"{graph.label(e.source)} peut reconfigurer ce template "
                        f"(« {e.relation} ») pour le rendre vulnérable.", _ESC_MITRE))
                    break
    return res
