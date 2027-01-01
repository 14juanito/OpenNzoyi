"""Tests du RetesterLoop (axe reproductibilité) et de ses endpoints — aucun réseau.

Couvre : mapping verdict -> still_reproducible / fixed / cannot_confirm,
historique horodaté, streak de persistance, re-test en lot, et les 3 routes
HTTP (retest unitaire, historique, retest de tâche)."""

from __future__ import annotations

import asyncio

import pytest

from agents.retester import RetesterLoop, REPRODUCIBILITY_STATES, _trailing_streak
from graph.exploration import ExplorationGraph
from graph.assets import AssetGraph
from engine import EngineResult


class _FakeVerifier:
    """VerifierAgent scriptable : renvoie des verdicts dans l'ordre fourni."""

    def __init__(self, verdicts: list[dict]) -> None:
        self._verdicts = list(verdicts)
        self.calls = 0

    async def verify(self, tool_name, target, title):
        self.calls += 1
        return self._verdicts.pop(0) if self._verdicts else {
            "status": "unverified", "reason": "épuisé"}


def _finding_graph(task_id: str = "t1", n: int = 1) -> ExplorationGraph:
    g = ExplorationGraph(task_id)
    for i in range(n):
        g.add_node("finding", {"tool": "nuclei", "title": f"cve-{i}",
                               "matched_at": f"http://10.0.0.5/{i}"}, status="open")
    return g


def _clock_seq():
    ticks = iter([f"2027-01-01T00:0{i}:00+00:00" for i in range(10)])
    return lambda: next(ticks)


# ── Mapping des verdicts ─────────────────────────────────────────────────────
def test_verified_maps_to_still_reproducible():
    g = _finding_graph()
    node = g.findings()[0]
    loop = RetesterLoop(verifier=_FakeVerifier([
        {"status": "verified", "reason": "reproduit", "retested_tool": "nuclei"}]),
        clock=_clock_seq())
    entry = asyncio.run(loop.retest_node(node, "root"))
    assert entry.reproducibility == "still_reproducible"
    assert node.content["reproducibility"] == "still_reproducible"
    assert node.content["persistence_streak"] == 1
    assert node.content["retest_count"] == 1
    # Champs de compat avec le re-test unitaire historique.
    assert node.content["status"] == "verified"
    assert node.content["retest_status"] == "reproduit"


def test_false_positive_maps_to_fixed():
    g = _finding_graph()
    node = g.findings()[0]
    loop = RetesterLoop(verifier=_FakeVerifier([
        {"status": "false_positive", "reason": "non reproduit"}]), clock=_clock_seq())
    entry = asyncio.run(loop.retest_node(node, "root"))
    assert entry.reproducibility == "fixed"
    assert node.content["persistence_streak"] == 0


def test_unverified_maps_to_cannot_confirm():
    g = _finding_graph()
    node = g.findings()[0]
    loop = RetesterLoop(verifier=_FakeVerifier([
        {"status": "unverified", "reason": "binaire absent"}]), clock=_clock_seq())
    entry = asyncio.run(loop.retest_node(node, "root"))
    assert entry.reproducibility == "cannot_confirm"
    assert node.content["persistence_streak"] == 0


# ── Historique & persistance ─────────────────────────────────────────────────
def test_history_accumulates_and_streak_counts_trailing():
    g = _finding_graph()
    node = g.findings()[0]
    verdicts = [
        {"status": "verified", "reason": "r"},
        {"status": "verified", "reason": "r"},
        {"status": "false_positive", "reason": "n"},  # casse le streak
        {"status": "verified", "reason": "r"},
        {"status": "verified", "reason": "r"},
    ]
    loop = RetesterLoop(verifier=_FakeVerifier(verdicts), clock=_clock_seq())
    for _ in range(5):
        asyncio.run(loop.retest_node(node, "root"))
    assert node.content["retest_count"] == 5
    assert len(node.content["retest_history"]) == 5
    # Les 2 derniers sont still_reproducible -> streak = 2.
    assert node.content["persistence_streak"] == 2
    # Horodatage croissant conservé.
    ts = [h["ts"] for h in node.content["retest_history"]]
    assert ts == sorted(ts)


def test_trailing_streak_helper():
    h = [{"reproducibility": "still_reproducible"},
         {"reproducibility": "fixed"},
         {"reproducibility": "still_reproducible"},
         {"reproducibility": "still_reproducible"}]
    assert _trailing_streak(h) == 2
    assert _trailing_streak([]) == 0


# ── Re-test en lot ───────────────────────────────────────────────────────────
def test_retest_graph_aggregates_counts():
    g = _finding_graph(n=3)
    verdicts = [
        {"status": "verified", "reason": "r"},
        {"status": "false_positive", "reason": "n"},
        {"status": "unverified", "reason": "u"},
    ]
    loop = RetesterLoop(verifier=_FakeVerifier(verdicts), clock=_clock_seq())
    summary = asyncio.run(loop.retest_graph(g, "root"))
    assert summary["total"] == 3
    assert summary["counts"] == {
        "still_reproducible": 1, "fixed": 1, "cannot_confirm": 1}
    assert set(summary["counts"]) == set(REPRODUCIBILITY_STATES)
    assert len(summary["results"]) == 3


# ── Endpoints ────────────────────────────────────────────────────────────────
@pytest.fixture()
def _client_with_finding(monkeypatch):
    # Verifier factice pour un résultat déterministe via l'endpoint.
    seq = [{"status": "verified", "reason": "reproduit", "retested_tool": "nuclei"}]

    class _V:
        async def verify(self, t, target, title):
            return seq[0]

    monkeypatch.setattr("agents.retester.VerifierAgent", _V)
    from fastapi.testclient import TestClient
    import server

    tid = "task-retest"
    g = _finding_graph(tid)
    fid = g.findings()[0].id
    server.MANAGER.results[tid] = EngineResult(
        task={"id": tid, "name": "x", "target": "10.0.0.5"},
        graph=g, assets=AssetGraph())
    yield TestClient(server.app), tid, fid
    server.MANAGER.results.pop(tid, None)


def test_endpoint_retest_and_history(_client_with_finding):
    client, tid, fid = _client_with_finding
    r = client.post(f"/api/findings/{fid}/retest").json()
    assert r["reproducibility"] == "still_reproducible"
    assert r["persistence_streak"] == 1
    client.post(f"/api/findings/{fid}/retest")  # seconde passe
    h = client.get(f"/api/findings/{fid}/retest-history").json()
    assert h["retest_count"] == 2
    assert h["persistence_streak"] == 2
    assert len(h["history"]) == 2


def test_endpoint_retest_task_bulk(_client_with_finding):
    client, tid, fid = _client_with_finding
    r = client.post(f"/api/tasks/{tid}/retest").json()
    assert r["task_id"] == tid
    assert r["total"] == 1
    assert r["counts"]["still_reproducible"] == 1


def test_endpoint_retest_unknown_finding_404(_client_with_finding):
    client, tid, fid = _client_with_finding
    assert client.post("/api/findings/nope/retest").status_code == 404
    assert client.get("/api/findings/nope/retest-history").status_code == 404
    assert client.post("/api/tasks/nope/retest").status_code == 404
