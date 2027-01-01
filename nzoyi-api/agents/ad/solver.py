"""Solveur de chemin d'attaque AD : d'un principal peu privilégié vers Tier-0.

Parcours en largeur (BFS) multi-source sur les arêtes de *contrôle* du graphe
(appartenance, admin local, ACL de prise de contrôle, délégations, DCSync).
Le plus court chemin trouvé répond à : « depuis ce compte, comment devient-on
admin du domaine, et en combien d'étapes ? ». Déterministe, sans LLM.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from agents.ad.model import ADGraph

# Arêtes qui font progresser le contrôle (suivies par le solveur).
CONTROL_EDGES = {
    "MemberOf", "AdminTo", "GenericAll", "GenericWrite", "WriteDacl",
    "WriteOwner", "Owns", "AddMember", "ForceChangePassword",
    "AllowedToDelegate", "AllowedToAct", "DCSync",
}


@dataclass
class PathStep:
    frm: str
    frm_name: str
    relation: str
    to: str
    to_name: str


@dataclass
class AttackPath:
    start: str
    start_name: str
    target: str
    target_name: str
    length: int
    steps: list[PathStep] = field(default_factory=list)

    def as_text(self) -> str:
        if not self.steps:
            return self.start_name
        parts = [self.steps[0].frm_name]
        for s in self.steps:
            parts.append(f"--{s.relation}-->")
            parts.append(s.to_name)
        return " ".join(parts)


def _default_owned(graph: ADGraph) -> list[str]:
    """Sans liste fournie : tous les utilisateurs actifs non-sensibles (bas-priv)."""
    return [n.id for n in graph.by_kind("user")
            if not n.high_value and n.props.get("enabled", True)]


def _resolve(graph: ADGraph, names_or_ids: list[str]) -> list[str]:
    out = []
    for x in names_or_ids:
        n = graph.get(x) or graph.find_by_name(x)
        if n:
            out.append(n.id)
    return out


def find_paths(graph: ADGraph, owned: list[str] | None = None,
               max_paths: int = 25, max_depth: int = 12) -> list[AttackPath]:
    """Plus courts chemins des comptes ``owned`` vers un nœud Tier-0.

    BFS multi-source : pour chaque cible Tier-0 atteinte, on reconstruit le
    chemin globalement le plus court depuis n'importe quel compte de départ."""
    starts = _resolve(graph, owned) if owned else _default_owned(graph)
    starts = [s for s in dict.fromkeys(starts)]  # uniques, ordre stable
    if not starts:
        return []
    targets = {n.id for n in graph.tier0_nodes()}
    if not targets:
        return []

    pred: dict[str, tuple[str, str]] = {}  # node -> (prev_node, relation)
    depth: dict[str, int] = {}
    q: deque[str] = deque()
    for s in starts:
        if s in graph.nodes:
            depth[s] = 0
            q.append(s)

    reached: list[str] = []
    while q:
        cur = q.popleft()
        d = depth[cur]
        if cur in targets and cur not in starts:
            reached.append(cur)
            continue  # ne traverse pas au-delà d'une cible atteinte
        if d >= max_depth:
            continue
        for e in graph.out_edges(cur):
            if e.relation not in CONTROL_EDGES:
                continue
            if e.target not in depth:
                depth[e.target] = d + 1
                pred[e.target] = (cur, e.relation)
                q.append(e.target)

    paths: list[AttackPath] = []
    for tgt in reached:
        steps = _reconstruct(graph, pred, tgt)
        if not steps:
            continue
        start_id = steps[0].frm
        paths.append(AttackPath(
            start=start_id, start_name=graph.label(start_id),
            target=tgt, target_name=graph.label(tgt),
            length=len(steps), steps=steps))
    paths.sort(key=lambda p: p.length)
    return paths[:max_paths]


def _reconstruct(graph: ADGraph, pred: dict[str, tuple[str, str]], target: str) -> list[PathStep]:
    chain: list[PathStep] = []
    cur = target
    guard = 0
    while cur in pred and guard < 1000:
        prev, rel = pred[cur]
        chain.append(PathStep(prev, graph.label(prev), rel, cur, graph.label(cur)))
        cur = prev
        guard += 1
    chain.reverse()
    return chain
