"""Tests de l'agent RL d'évasion WAF (web.waf_rl) — additif, distinct du cœur.

Couvre : apprentissage (bandit contextuel), repli déterministe sans données,
intégration DAST (apprend la tactique qui passe + la rejoue), et l'invariant
« pas de couplage avec le cœur RL réseau figé »."""

from __future__ import annotations

import asyncio
from pathlib import Path
from urllib.parse import unquote

from web.waf_rl import WafEvasionLearner, state_key
from web.dast import DastScanner
from web.model import HttpResponse, SiteMap, Page
from web import payloads as P


# ── apprenant (bandit contextuel) ────────────────────────────────────────────
def test_learner_prefers_rewarded_action():
    L = WafEvasionLearner(alpha=0.5)
    s = state_key("sqli", "Cloudflare")
    L.update(s, 0, -1.0)   # payload nu bloqué
    L.update(s, 1, 1.0)    # tactique url : preuve
    L.update(s, 1, 1.0)
    assert L.best(s) == 1
    assert L.rank_rest(s, 5)[0] == 1        # meilleure action en tête
    assert L.value(s, 0) < 0


def test_rank_rest_deterministic_fallback():
    L = WafEvasionLearner()                 # aucune donnée, epsilon=0
    assert L.rank_rest("xss|none", 4) == [1, 2, 3]   # ordre naturel → repli


# ── intégration DAST : apprend et rejoue la tactique gagnante ────────────────
def _waf_only_encoded():
    """WAF qui bloque tout sauf les payloads URL-encodés ; param id SQL-fragile."""
    def send(method, url, param, via, value):
        if "%" not in value:                # seules les variantes encodées passent
            return HttpResponse(url=url, status=403, body="Access Denied")
        dec = unquote(unquote(value))
        if param == "id" and "'" in dec:
            return HttpResponse(url=url, status=500, body="You have an error in your SQL syntax")
        return HttpResponse(url=url, status=200, body="ok")
    return send


def _sitemap():
    sm = SiteMap("http://t/")
    sm.add(Page(url="http://t/item?id=1", params=["id"]))
    return sm


def test_dast_learns_waf_bypass_tactic():
    L = WafEvasionLearner(alpha=0.5)
    vendor = "TestWAF"
    # Deux épisodes pour laisser la valeur s'affermir.
    for _ in range(2):
        res = asyncio.run(DastScanner(_waf_only_encoded(), classes=["sqli"],
                                      rl=L, waf_vendor=vendor).scan(_sitemap()))
    assert any(f.klass == "sqli" and f.waf_bypassed for f in res.findings)
    s = state_key("sqli", vendor)
    snap = L.snapshot()
    assert s in snap["policy"]
    # La tactique « url » (action 1) est apprise comme gagnante ; le nu (0) pénalisé.
    assert snap["policy"][s]["best_action"] == 1
    assert L.value(s, 0) < 0 < L.value(s, 1)


def test_rl_absent_keeps_default_order():
    # Sans agent RL, l'ordre d'essai est l'énumération naturelle (inchangé).
    sc = DastScanner(_waf_only_encoded(), classes=["sqli"])
    assert sc._order("sqli", 5) == [0, 1, 2, 3, 4]


# ── invariant : aucun couplage avec le cœur RL réseau ────────────────────────
def test_waf_rl_does_not_import_core():
    # On vérifie les IMPORTS réels (pas la prose des commentaires/docstring).
    src = (Path(__file__).resolve().parents[1] / "web" / "waf_rl.py").read_text()
    import_lines = [ln.strip() for ln in src.splitlines()
                    if ln.strip().startswith(("import ", "from "))]
    joined = "\n".join(import_lines)
    for forbidden in ("evasion", "q_learner", "nzoyi.", "nzoyi_core", "rl_client", "knowledge"):
        assert forbidden not in joined, f"import interdit ({forbidden}) :\n{joined}"
