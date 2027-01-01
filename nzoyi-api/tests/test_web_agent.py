"""Tests du WebAppAgent — scope gate + fusion des findings dans le graphe."""

from __future__ import annotations

import asyncio
from urllib.parse import unquote

from agents.web_agent import WebAppAgent
from graph.exploration import ExplorationGraph
from graph.assets import AssetGraph
from web.model import HttpResponse

_SITE = {
    "http://app.test/": '<html><form action="/search" method="get">'
                        '<input name="q"></form><a href="/item?id=1">i</a></html>',
    "http://app.test/item?id=1": "<html>item</html>",
}


def _fetch(url: str) -> HttpResponse:
    return HttpResponse(url=url, status=200, headers={"Server": "nginx"},
                        body=_SITE.get(url, "<html></html>"))


def _vuln_send(method, url, param, via, value):
    low = value.lower()
    if any(s in low for s in ("<svg", "' or", "union select", "../")):
        return HttpResponse(url=url, status=403, body="Access Denied by WAF")
    dec = unquote(unquote(value))
    if param == "q":
        return HttpResponse(url=url, status=200, body=f"<html>R: {dec}</html>")
    if param == "id" and "'" in dec:
        return HttpResponse(url=url, status=500, body="You have an error in your SQL syntax")
    return HttpResponse(url=url, status=200, body="ok")


def test_scope_gate_refuses_out_of_scope():
    g, a = ExplorationGraph("t"), AssetGraph()
    agent = WebAppAgent(g, a, scope={"domains": ["allowed.test"]}, root_target="allowed.test")
    res = asyncio.run(agent.run("http://evil.test/"))
    assert res["ran"] is False and "hors périmètre" in res["reason"]
    assert g.findings() == []


def test_agent_merges_findings_into_graph():
    g, a = ExplorationGraph("t"), AssetGraph()
    agent = WebAppAgent(g, a, scope={"domains": ["app.test"]}, root_target="app.test",
                        fetch=_fetch, send=_vuln_send)
    res = asyncio.run(agent.run("http://app.test/"))
    assert res["ran"] and res["findings"] >= 1
    # Findings écrits dans le graphe d'exploration (→ /api/findings, rapport).
    assert len(g.findings()) == res["findings"]
    assert any(n.content.get("kind") == "web" for n in g.nodes_of("fact"))
    # Au moins une vuln active prouvée après contournement WAF.
    assert any(n.content.get("waf_bypassed") for n in g.findings())
    # Chaque finding est relié à un fact par 'proves'.
    fact_ids = {n.id for n in g.nodes_of("fact")}
    assert all(any(e.source_id in fact_ids and e.target_id == fn.id and e.relation == "proves"
                   for e in g.edges()) for fn in g.findings())


def test_web_agent_endpoint_merges_standalone():
    from fastapi.testclient import TestClient
    import server
    c = TestClient(server.app)
    body = {
        "seed": "https://shop.test/",
        "responses": [{
            "url": "https://shop.test/", "status": 200,
            "headers": {"Server": "Apache/2.4.1"},
            "cookies": [{"name": "sid", "value": "x"}],
            "body": "<html></html>",
        }],
    }
    r = c.post("/api/tasks/standalone-web/web/agent", json=body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["ran"] and out["findings"] >= 3  # en-têtes manquants + cookies

    # Le scan autonome remonte dans l'agrégat global et la liste des tâches.
    agg = c.get("/api/findings").json()
    assert any(f.get("tool") == "web_passive" for f in agg["findings"])
    assert any(t["id"] == "standalone-web" for t in c.get("/api/tasks").json())


def test_web_agent_endpoint_scope_refusal_when_task_exists():
    # Une tâche réelle restreint le périmètre : un seed hors périmètre est refusé.
    from fastapi.testclient import TestClient
    import server
    from engine import EngineResult
    from graph.exploration import ExplorationGraph as EG
    from graph.assets import AssetGraph as AG

    tid = "scoped-task"
    server.MANAGER.results[tid] = EngineResult(
        task={"id": tid, "target": "in.test", "scope": {"cidrs": [], "domains": ["in.test"]}},
        graph=EG(tid), assets=AG())
    c = TestClient(server.app)
    r = c.post(f"/api/tasks/{tid}/web/agent", json={"seed": "http://out.test/"})
    assert r.status_code == 200
    assert r.json()["ran"] is False
