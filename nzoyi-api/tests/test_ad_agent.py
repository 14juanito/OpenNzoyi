"""Tests ADPathAgent — fusion des findings AD dans le graphe de la tâche."""

from __future__ import annotations

from agents.ad_agent import ADPathAgent
from agents.ad import AD_STORE
from graph.exploration import ExplorationGraph
from graph.assets import AssetGraph

DOM = "S-1-5-21-9-9-9"


def _bh():
    return {
        "users": {"meta": {"type": "users"}, "data": [
            {"ObjectIdentifier": f"{DOM}-1105",
             "Properties": {"name": "LOW@C.LOCAL", "enabled": True}},
            {"ObjectIdentifier": f"{DOM}-1106",
             "Properties": {"name": "SVC@C.LOCAL", "enabled": True, "hasspn": True}},
        ]},
        "groups": {"meta": {"type": "groups"}, "data": [
            {"ObjectIdentifier": f"{DOM}-1200", "Properties": {"name": "HELP@C.LOCAL"},
             "Members": [{"ObjectIdentifier": f"{DOM}-1105", "ObjectType": "User"}], "Aces": []},
            {"ObjectIdentifier": f"{DOM}-512",
             "Properties": {"name": "DOMAIN ADMINS@C.LOCAL", "highvalue": True},
             "Members": [],
             "Aces": [{"PrincipalSID": f"{DOM}-1200", "PrincipalType": "Group",
                       "RightName": "GenericAll"}]},
        ]},
        "domains": {"meta": {"type": "domains"}, "data": [
            {"ObjectIdentifier": DOM, "Properties": {"name": "C.LOCAL"}, "Aces": [], "Trusts": []}]},
    }


def test_ad_agent_merges_into_graph():
    g, a = ExplorationGraph("adt"), AssetGraph()
    res = ADPathAgent(g, a).run("adt", bloodhound=_bh())
    assert res["ran"] and res["findings"] >= 1
    assert len(g.findings()) == res["findings"]
    # Nœud fact « ad » avec le domaine.
    facts = [n for n in g.nodes_of("fact") if n.content.get("kind") == "ad"]
    assert facts and facts[0].content["domain"].upper().startswith("C.LOCAL")
    # Kerberoast détecté (SVC hasspn) + chemin vers Tier-0.
    kinds = {n.content.get("kind") for n in g.findings()}
    assert "kerberoast" in kinds and "attack_path" in kinds
    # Relié par 'proves' + stocké dans AD_STORE.
    fact_ids = {n.id for n in g.nodes_of("fact")}
    assert all(any(e.source_id in fact_ids and e.target_id == fn.id and e.relation == "proves"
                   for e in g.edges()) for fn in g.findings())
    assert AD_STORE.get("adt") is not None


def test_ad_ingest_endpoint_merges_into_task_graph():
    from fastapi.testclient import TestClient
    import server
    from engine import EngineResult
    from graph.exploration import ExplorationGraph as EG
    from graph.assets import AssetGraph as AG

    tid = "ad-real-task"
    server.MANAGER.results[tid] = EngineResult(
        task={"id": tid, "target": "dc.c.local", "scope": {"cidrs": [], "domains": ["c.local"]}},
        graph=EG(tid), assets=AG())
    c = TestClient(server.app)
    r = c.post(f"/api/tasks/{tid}/ad/ingest", json={"bloodhound": _bh()})
    assert r.status_code == 200, r.text
    # Findings AD remontés dans le graphe de la tâche (→ /api/findings).
    assert server.MANAGER.results[tid].graph.findings()
    # Et l'analyse complète reste accessible via /ad.
    assert c.get(f"/api/tasks/{tid}/ad").json()["findings"]
