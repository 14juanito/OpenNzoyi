"""Modèle de graphe Active Directory (attack-path) — fondation du module AD.

Concept adapté d'ARTEX (package ``adgraph/``) et de BloodHound, réimplémenté en
Python propre (AGPL-safe : aucune ligne copiée). Purement structurel et
déterministe : aucun LLM, aucun réseau, aucun accès au cœur RL. Le graphe se
remplit uniquement à partir d'exports fournis hors-ligne (BloodHound, Certipy).

Nœuds = principals et objets AD (utilisateurs, groupes, machines, domaines,
OU, GPO, templates de certificat, autorités de certif). Liens = relations
d'abus orientées « qui peut prendre le contrôle de qui » (à la BloodHound).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

# Types de nœuds reconnus.
NODE_KINDS = {
    "user", "group", "computer", "domain", "ou", "gpo", "certtemplate", "ca",
}

# Relations d'abus (arêtes dirigées source -> cible : « source peut agir sur cible »).
EDGE_RELATIONS = {
    "MemberOf",            # principal -> groupe
    "AdminTo",             # principal -> machine (admin local)
    "HasSession",          # machine -> principal (session ouverte)
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns",
    "AddMember", "ForceChangePassword", "ReadLAPSPassword",
    "AllowedToDelegate",   # délégation contrainte (principal -> service)
    "AllowedToAct",        # RBCD (principal autorisé à agir sur machine)
    "DCSync",              # droits de réplication sur le domaine
    "Enroll",              # droit d'enrôlement sur un template/CA
    "WriteGPLink",         # lien GPO
    "TrustedBy",           # trust de domaine
    "Contains",            # OU/domaine contient
}

# Relations qui, seules, permettent déjà une prise de contrôle directe de la cible.
TAKEOVER_EDGES = {
    "GenericAll", "WriteDacl", "WriteOwner", "Owns", "AddMember",
    "ForceChangePassword", "GenericWrite", "AllowedToAct",
}

# Noms de groupes Tier-0 (prise de contrôle du domaine).
TIER0_GROUP_HINTS = (
    "DOMAIN ADMINS", "ENTERPRISE ADMINS", "ADMINISTRATORS", "SCHEMA ADMINS",
    "DOMAIN CONTROLLERS", "ENTERPRISE DOMAIN CONTROLLERS", "KEY ADMINS",
    "ENTERPRISE KEY ADMINS", "BACKUP OPERATORS", "ACCOUNT OPERATORS",
)


@dataclass
class ADNode:
    id: str                       # ObjectIdentifier (SID ou GUID), en MAJUSCULES
    kind: str
    name: str                     # nom lisible (ex. "SVC-SQL@CORP.LOCAL")
    props: dict[str, Any] = field(default_factory=dict)

    @property
    def high_value(self) -> bool:
        if self.props.get("highvalue"):
            return True
        up = self.name.upper()
        return self.kind == "group" and any(h in up for h in TIER0_GROUP_HINTS)


@dataclass
class ADEdge:
    source: str                   # id du nœud source
    target: str                   # id du nœud cible
    relation: str
    props: dict[str, Any] = field(default_factory=dict)


class ADGraph:
    """Graphe AD : nœuds indexés par id, arêtes + adjacence pour le parcours."""

    def __init__(self) -> None:
        self.nodes: dict[str, ADNode] = {}
        self.edges: list[ADEdge] = []
        self._adj: dict[str, list[ADEdge]] = defaultdict(list)

    # ── construction ──────────────────────────────────────────────────────
    def add_node(self, id: str, kind: str, name: str, props: dict[str, Any] | None = None) -> ADNode:
        nid = (id or "").upper().strip()
        if not nid:
            nid = f"UNKNOWN:{name}".upper()
        if kind not in NODE_KINDS:
            kind = "user"
        existing = self.nodes.get(nid)
        if existing is not None:
            # Enrichit un nœud déjà vu (les exports se recoupent).
            if props:
                existing.props.update(props)
            if name and not existing.name:
                existing.name = name
            return existing
        node = ADNode(id=nid, kind=kind, name=name or nid, props=dict(props or {}))
        self.nodes[nid] = node
        return node

    def add_edge(self, source: str, target: str, relation: str,
                 props: dict[str, Any] | None = None) -> ADEdge | None:
        s = (source or "").upper().strip()
        t = (target or "").upper().strip()
        if not s or not t or relation not in EDGE_RELATIONS:
            return None
        edge = ADEdge(source=s, target=t, relation=relation, props=dict(props or {}))
        self.edges.append(edge)
        self._adj[s].append(edge)
        return edge

    # ── requêtes ──────────────────────────────────────────────────────────
    def out_edges(self, node_id: str) -> list[ADEdge]:
        return self._adj.get((node_id or "").upper(), [])

    def get(self, node_id: str) -> ADNode | None:
        return self.nodes.get((node_id or "").upper())

    def by_kind(self, kind: str) -> list[ADNode]:
        return [n for n in self.nodes.values() if n.kind == kind]

    def find_by_name(self, name: str) -> ADNode | None:
        up = (name or "").upper()
        for n in self.nodes.values():
            if n.name.upper() == up:
                return n
        return None

    def tier0_nodes(self) -> list[ADNode]:
        """Cibles de prise de contrôle du domaine (groupes sensibles + highvalue)."""
        return [n for n in self.nodes.values() if n.high_value]

    def label(self, node_id: str) -> str:
        n = self.get(node_id)
        return n.name if n else node_id

    def stats(self) -> dict[str, int]:
        out = {k: 0 for k in NODE_KINDS}
        for n in self.nodes.values():
            out[n.kind] = out.get(n.kind, 0) + 1
        out["edges"] = len(self.edges)
        return out

    def add_members(self, group_id: str, members: Iterable[str]) -> None:
        """Ajoute des arêtes MemberOf (member -> group) en lot."""
        for m in members:
            self.add_edge(m, group_id, "MemberOf")
