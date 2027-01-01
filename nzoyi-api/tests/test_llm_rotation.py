"""Tests de la rotation multi-fournisseurs LLM (benchmark) — aucun réseau.

Couvre : round-robin A,B,A,B, bascule (failover) sur membre en échec,
disjoncteur (circuit breaker), repli déterministe (aucune clé / JSON invalide),
câblage dans ``resolve_backend`` (singleton panel partagé), endpoint de
télémétrie, et l'invariant « rotation jamais dans le cœur RL ».
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from nzoyi.llm.backend import LLMBackend, LLMBackendError
from nzoyi.llm import rotation as rot
from nzoyi.llm.rotation import (
    Member,
    RotatingBackend,
    build_rotation_from_env,
    get_panel_rotation,
    reset_panel_rotation,
)


class _FakeBackend(LLMBackend):
    """Backend scriptable : répond son étiquette, ou lève selon ``fail``."""

    def __init__(self, label: str, fail: bool = False) -> None:
        self.label = label
        self.fail = fail
        self.calls = 0

    def decide(self, system_prompt: str, user_message: str) -> str:
        self.calls += 1
        if self.fail:
            raise LLMBackendError(f"{self.label} indisponible")
        return self.label


def _members(*specs: tuple[str, bool]) -> list[Member]:
    out = []
    for name, fail in specs:
        out.append(Member(name=name, provider="openai_compatible", model=name,
                           backend=_FakeBackend(name, fail)))
    return out


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(rot.ROTATION_ENV, raising=False)
    reset_panel_rotation()
    yield
    reset_panel_rotation()


# ── Round-robin ───────────────────────────────────────────────────────────
def test_round_robin_cycles_across_members():
    rb = RotatingBackend(_members(("A", False), ("B", False), ("C", False)))
    seq = [rb.decide("s", "u") for _ in range(6)]
    assert seq == ["A", "B", "C", "A", "B", "C"]
    snap = rb.snapshot()
    assert snap["total_calls"] == 6 and snap["failovers"] == 0
    assert [m["calls"] for m in snap["members"]] == [2, 2, 2]


# ── Failover ───────────────────────────────────────────────────────────────
def test_failover_skips_failing_member():
    # B échoue toujours ; A et C répondent.
    rb = RotatingBackend(_members(("A", False), ("B", True), ("C", False)))
    # call1 -> curseur A : OK. call2 -> curseur B : échec -> bascule C : OK.
    assert rb.decide("s", "u") == "A"
    assert rb.decide("s", "u") == "C"
    snap = rb.snapshot()
    # Une entrée d'échec (B) + deux succès.
    assert snap["successes"] == 2
    assert snap["failovers"] == 1
    last = snap["recent"][-1]
    assert last["member"] == "C" and last["failed_over"] is True


def test_all_members_failing_raises():
    rb = RotatingBackend(_members(("A", True), ("B", True)))
    with pytest.raises(LLMBackendError):
        rb.decide("s", "u")


def test_no_available_member_raises_on_construction():
    dead = [Member("A", "anthropic", "A", backend=None)]
    with pytest.raises(LLMBackendError):
        RotatingBackend(dead)


# ── Circuit breaker ─────────────────────────────────────────────────────────
def test_circuit_breaker_opens_then_rearms():
    # Un seul membre qui échoue : après max_cf échecs consécutifs, circuit ouvert.
    rb = RotatingBackend(_members(("A", True)), max_consecutive_failures=2)
    for _ in range(3):
        with pytest.raises(LLMBackendError):
            rb.decide("s", "u")
    # Le membre a bien été ré-essayé (réarmement quand tous sont ouverts).
    assert rb.snapshot()["members"][0]["failures"] >= 3


def test_circuit_breaker_isolates_flaky_member():
    rb = RotatingBackend(_members(("A", False), ("B", True), ("C", False)),
                         max_consecutive_failures=2)
    # Plusieurs tours : B accumule des échecs et finit court-circuité.
    for _ in range(8):
        rb.decide("s", "u")
    bsnap = next(m for m in rb.snapshot()["members"] if m["name"] == "B")
    assert bsnap["failures"] >= 2


# ── Construction depuis l'environnement ──────────────────────────────────────
def test_build_rotation_absent_returns_none():
    assert build_rotation_from_env() is None


def test_build_rotation_invalid_json_returns_none(monkeypatch):
    monkeypatch.setenv(rot.ROTATION_ENV, "{not json")
    assert build_rotation_from_env() is None


def test_build_rotation_no_keys_returns_none(monkeypatch):
    monkeypatch.setenv(rot.ROTATION_ENV,
                       '[{"name":"claude","provider":"anthropic","model":"m"}]')
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert build_rotation_from_env() is None


def test_build_rotation_with_fake_keys(monkeypatch):
    # Remplace les classes backend par un faux acceptant toute signature.
    class _Any(LLMBackend):
        def __init__(self, **kw):
            self.kw = kw
        def decide(self, s, u):  # pragma: no cover - non appelé ici
            return "ok"
    monkeypatch.setattr(rot, "AnthropicBackend", _Any)
    monkeypatch.setattr(rot, "OpenAICompatibleBackend", _Any)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setenv("OPENROUTER_API_KEY", "y")
    monkeypatch.setenv(rot.ROTATION_ENV,
        '[{"name":"claude","provider":"anthropic","model":"claude-sonnet-5"},'
        '{"name":"deepseek","provider":"openai_compatible",'
        '"model":"deepseek/deepseek-r1","base_url":"https://openrouter.ai/api/v1",'
        '"api_key_env":"OPENROUTER_API_KEY"},'
        '{"name":"grok","provider":"openai_compatible","model":"x-ai/grok-2",'
        '"api_key_env":"OPENROUTER_API_KEY"}]')
    rb = build_rotation_from_env()
    assert rb is not None
    assert rb.model == "rotation[claude,deepseek,grok]"
    assert [m.name for m in rb.members] == ["claude", "deepseek", "grok"]


# ── Câblage resolve_backend (singleton panel partagé) ────────────────────────
def _fake_keys(monkeypatch):
    class _Any(LLMBackend):
        def __init__(self, **kw):
            self.kw = kw
        def decide(self, s, u):
            return "ok"
    monkeypatch.setattr(rot, "AnthropicBackend", _Any)
    monkeypatch.setattr(rot, "OpenAICompatibleBackend", _Any)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setenv("OPENROUTER_API_KEY", "y")


def test_resolve_backend_returns_rotation_when_configured(monkeypatch):
    from nzoyi.llm.backend_resolver import resolve_backend
    _fake_keys(monkeypatch)
    monkeypatch.setenv(rot.ROTATION_ENV,
        '[{"name":"claude","provider":"anthropic","model":"m"},'
        '{"name":"ds","provider":"openai_compatible","model":"d",'
        '"api_key_env":"OPENROUTER_API_KEY"}]')
    reset_panel_rotation()
    backend, provider, model = resolve_backend(
        explicit_backend=None, model_override=None, temperature=0.0,
        default_model="claude-sonnet-5", env_prefix="ANTHROPIC")
    assert provider == "rotation"
    assert isinstance(backend, RotatingBackend)
    assert model.startswith("rotation[")


def test_resolve_backend_panel_is_shared_singleton(monkeypatch):
    from nzoyi.llm.backend_resolver import resolve_backend
    _fake_keys(monkeypatch)
    monkeypatch.setenv(rot.ROTATION_ENV,
        '[{"name":"a","provider":"openai_compatible","model":"a",'
        '"api_key_env":"OPENROUTER_API_KEY"},'
        '{"name":"b","provider":"openai_compatible","model":"b",'
        '"api_key_env":"OPENROUTER_API_KEY"}]')
    reset_panel_rotation()
    b1, _, _ = resolve_backend(None, None, 0.0, "m", "ANTHROPIC")
    b2, _, _ = resolve_backend(None, None, 0.0, "m", "VULN_TRIAGE")
    # Même instance : curseur et journal partagés par tout le panel.
    assert b1 is b2
    b1.decide("s", "u")
    b2.decide("s", "u")
    assert b1.snapshot()["total_calls"] == 2


def test_resolve_backend_no_rotation_by_default(monkeypatch):
    from nzoyi.llm.backend_resolver import resolve_backend
    monkeypatch.delenv(rot.ROTATION_ENV, raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("NZOYI_LLM_PROVIDER", raising=False)
    reset_panel_rotation()
    backend, provider, model = resolve_backend(
        explicit_backend=None, model_override=None, temperature=0.0,
        default_model="claude-sonnet-5", env_prefix="ANTHROPIC")
    assert provider == "anthropic"  # résolution historique, jamais "rotation"


def test_resolve_backend_explicit_bypasses_rotation(monkeypatch):
    from nzoyi.llm.backend_resolver import resolve_backend
    _fake_keys(monkeypatch)
    monkeypatch.setenv(rot.ROTATION_ENV,
        '[{"name":"a","provider":"openai_compatible","model":"a",'
        '"api_key_env":"OPENROUTER_API_KEY"}]')
    reset_panel_rotation()
    sentinel = _FakeBackend("explicit")
    backend, provider, _ = resolve_backend(
        explicit_backend=sentinel, model_override=None, temperature=0.0,
        default_model="m", env_prefix="ANTHROPIC")
    assert backend is sentinel and provider is None


# ── Endpoint de télémétrie ───────────────────────────────────────────────────
def test_rotation_endpoint_disabled_by_default(monkeypatch):
    monkeypatch.delenv(rot.ROTATION_ENV, raising=False)
    reset_panel_rotation()
    from fastapi.testclient import TestClient
    import server
    c = TestClient(server.app)
    assert c.get("/api/llm/rotation").json() == {"enabled": False}


def test_rotation_endpoint_enabled_when_configured(monkeypatch):
    _fake_keys(monkeypatch)
    monkeypatch.setenv(rot.ROTATION_ENV,
        '[{"name":"a","provider":"openai_compatible","model":"a",'
        '"api_key_env":"OPENROUTER_API_KEY"},'
        '{"name":"b","provider":"openai_compatible","model":"b",'
        '"api_key_env":"OPENROUTER_API_KEY"}]')
    reset_panel_rotation()
    from fastapi.testclient import TestClient
    import server
    c = TestClient(server.app)
    body = c.get("/api/llm/rotation").json()
    assert body["enabled"] is True
    assert body["strategy"] == "round_robin"
    assert [m["name"] for m in body["members"]] == ["a", "b"]


# ── Invariant : rotation jamais dans le cœur RL ──────────────────────────────
def test_rotation_absent_from_rl_core():
    core = Path(__file__).resolve().parents[2] / "nzoyi-core" / "evasion"
    hits = subprocess.run(
        ["grep", "-rniE", "rotation|from nzoyi.llm|import nzoyi.llm", str(core),
         "--include=*.py"],
        capture_output=True, text=True).stdout.strip()
    assert hits == "", f"référence interdite dans le cœur RL :\n{hits}"
