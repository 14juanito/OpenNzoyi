"""ARTEX-parity batch: turbo mode, loop guard, shared worker traces."""

from agents.loop_guard import LoopGuard
from agents.worker_traces import TraceStore
from gates.interception_gate import ApprovalRule, InterceptionGate


# ── Turbo mode ───────────────────────────────────────────────────────────────
def test_turbo_auto_accepts_semi_mode_hold():
    gate = InterceptionGate(mode="semi", turbo=True)
    d = gate.check("mimikatz", ["mimikatz", "10.0.0.5"])
    assert d.allowed and d.detail["decided_by"] == "turbo"


def test_semi_without_turbo_holds_for_human():
    gate = InterceptionGate(mode="semi", turbo=False)
    d = gate.check("mimikatz", ["mimikatz", "10.0.0.5"])
    assert not d.allowed and d.detail["decided_by"] == "system"


def test_turbo_never_overrides_a_deny_rule():
    rule = ApprovalRule("argv_prefix", ["mimikatz"], "deny")
    gate = InterceptionGate([rule], mode="semi", turbo=True)
    d = gate.check("mimikatz", ["mimikatz", "10.0.0.5"])
    assert not d.allowed and d.detail["decided_by"] == "rule"


def test_autonomous_mode_unaffected():
    gate = InterceptionGate(mode="autonomous", turbo=False)
    assert gate.check("nmap", ["nmap", "10.0.0.5"]).allowed


# ── Loop guard ───────────────────────────────────────────────────────────────
def test_loop_guard_detects_identical_repeats():
    g = LoopGuard(threshold=3)
    a = {"target": "t", "phase": "recon"}
    assert not g.record("httpx", a, ok=True, result_fingerprint="0:0:0:1").stuck
    assert not g.record("httpx", a, ok=True, result_fingerprint="0:0:0:1").stuck
    assert g.record("httpx", a, ok=True, result_fingerprint="0:0:0:1").stuck


def test_loop_guard_resets_on_change():
    g = LoopGuard(threshold=3)
    a = {"target": "t", "phase": "recon"}
    g.record("httpx", a, ok=True, result_fingerprint="x")
    g.record("httpx", a, ok=True, result_fingerprint="x")
    assert not g.record("httpx", a, ok=True, result_fingerprint="y").stuck  # changed → reset


def test_loop_guard_failure_streak():
    g = LoopGuard(threshold=3)
    a = {"target": "t", "phase": "vuln"}
    for _ in range(2):
        assert not g.record("sqlmap", a, ok=False, error="timeout").stuck
    assert g.record("sqlmap", a, ok=False, error="timeout").stuck


# ── Shared worker traces ─────────────────────────────────────────────────────
def test_trace_store_add_list_get_search():
    s = TraceStore()
    s.add("t1", "ReconAgent", "recon", "nmap", "10.0.0.5", True, "facts=1 findings=0")
    s.add("t1", "VulnFinderAgent", "vuln", "nuclei", "10.0.0.5", True, "facts=1 findings=2")
    assert len(s.list("t1")) == 2
    assert s.list("t2") == []
    hits = s.search("t1", "nuclei")
    assert len(hits) == 1 and hits[0].tool == "nuclei"
    assert s.get("t1", hits[0].seq).tool == "nuclei"
    assert s.search("t1", "findings=2")[0].tool == "nuclei"
