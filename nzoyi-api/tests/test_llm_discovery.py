"""Tests de la découverte LLM-augmentée (agents/llm_discovery.py) — #2.

Backend LLM injecté (factice) : triage annote + classe, repli heuristique sans
backend, hypothèses, et défense anti-injection (données cible encadrées)."""

from __future__ import annotations

from agents.llm_discovery import LlmTriage


class _FakeBackend:
    """Backend LLM factice : capture le dernier prompt et répond en JSON."""
    def __init__(self):
        self.last_user = ""

    def decide(self, system: str, user: str) -> str:
        self.last_user = user
        if "bola" in user.lower() or "server_error" in user.lower():
            return '{"verdict":"true_positive","confidence":0.92,"rationale":"plausible","next_payload":"id=2"}'
        return 'bruit {"verdict":"false_positive","confidence":0.15,"rationale":"bénin"} fin'


_FINDINGS = [
    {"title": "X", "kind": "fuzz_bola", "severity": "high", "matched_at": "http://t/i?id=1",
     "detail": "id=1→2 contenu différent", "status": "unverified"},
    {"title": "Y", "kind": "missing_header", "severity": "low", "matched_at": "http://t/",
     "detail": "CSP absente", "status": "unverified"},
]


def test_triage_annotates_and_ranks():
    fb = _FakeBackend()
    out = LlmTriage(backend=fb).triage_findings(_FINDINGS)
    assert all("llm_confidence" in f and "llm_verdict" in f for f in out)
    # Classé par confiance décroissante → le vrai positif (bola) en tête.
    assert out[0]["kind"] == "fuzz_bola" and out[0]["llm_verdict"] == "true_positive"
    assert out[0]["llm_confidence"] > out[-1]["llm_confidence"]
    assert len(out) == len(_FINDINGS)          # ne supprime jamais un finding


def test_triage_wraps_untrusted_evidence():
    fb = _FakeBackend()
    LlmTriage(backend=fb).triage_findings(_FINDINGS[:1])
    # La donnée issue de la cible est encadrée (défense injection de prompt).
    assert "<untrusted-" in fb.last_user and "</untrusted-" in fb.last_user


def test_triage_heuristic_fallback_without_backend():
    t = LlmTriage(backend=None)
    assert t.available is False
    out = t.triage_findings(_FINDINGS)
    assert all(f["llm_verdict"] == "uncertain" for f in out)
    # La sévérité 'high' a une confiance heuristique > 'low'.
    conf = {f["kind"]: f["llm_confidence"] for f in out}
    assert conf["fuzz_bola"] > conf["missing_header"]


def test_hypotheses_backend_and_fallback():
    class _HypBackend:
        def decide(self, system, user):
            return '{"hypotheses":["Tester IDOR","Tester XSS"]}'
    assert LlmTriage(backend=_HypBackend()).hypotheses({"sitemap": {}}) == ["Tester IDOR", "Tester XSS"]
    hyp = LlmTriage(backend=None).hypotheses(
        {"sitemap": {"injectable_points": 3, "forms": 1}, "waf": {"detected": True}})
    assert hyp and any("WAF" in h for h in hyp)
