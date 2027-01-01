"""Tests du module AD attack-path — fixtures offline, aucun réseau.

Couvre : ingestion BloodHound + Certipy, détections (Kerberoast, AS-REP,
DCSync, ACL dangereuse, ADCS ESC1/ESC6/ESC8), solveur de chemin vers Tier-0,
findings, endpoints HTTP, et l'invariant « AD absent du cœur RL »."""

from __future__ import annotations

import subprocess
from pathlib import Path

from agents.ad import analyze

DOM = "S-1-5-21-1-2-3"
LOW = f"{DOM}-1105"
SVC = f"{DOM}-1106"
BACKUP = f"{DOM}-1107"
ALICE = f"{DOM}-1108"
HELPDESK = f"{DOM}-1200"
DA = f"{DOM}-512"
DU = f"{DOM}-513"


def _bloodhound():
    return {
        "users": {"meta": {"type": "users"}, "data": [
            {"ObjectIdentifier": LOW,
             "Properties": {"name": "LOWUSER@CORP.LOCAL", "enabled": True, "domain": "CORP.LOCAL"}},
            {"ObjectIdentifier": SVC,
             "Properties": {"name": "SVC-SQL@CORP.LOCAL", "enabled": True, "hasspn": True,
                            "serviceprincipalnames": ["MSSQL/sql01.corp.local"]}},
            {"ObjectIdentifier": BACKUP,
             "Properties": {"name": "BACKUP@CORP.LOCAL", "enabled": True}},
            {"ObjectIdentifier": ALICE,
             "Properties": {"name": "ALICE@CORP.LOCAL", "enabled": True, "dontreqpreauth": True}},
        ]},
        "groups": {"meta": {"type": "groups"}, "data": [
            {"ObjectIdentifier": HELPDESK,
             "Properties": {"name": "HELPDESK@CORP.LOCAL"},
             "Members": [{"ObjectIdentifier": LOW, "ObjectType": "User"}],
             "Aces": []},
            {"ObjectIdentifier": DA,
             "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True},
             "Members": [],
             "Aces": [{"PrincipalSID": HELPDESK, "PrincipalType": "Group", "RightName": "GenericAll"}]},
            {"ObjectIdentifier": DU,
             "Properties": {"name": "DOMAIN USERS@CORP.LOCAL"}, "Members": []},
        ]},
        "domains": {"meta": {"type": "domains"}, "data": [
            {"ObjectIdentifier": DOM,
             "Properties": {"name": "CORP.LOCAL"},
             "Aces": [
                 {"PrincipalSID": BACKUP, "RightName": "GetChanges"},
                 {"PrincipalSID": BACKUP, "RightName": "GetChangesAll"},
             ],
             "Trusts": []},
        ]},
    }


def _certipy():
    return {
        "Certificate Authorities": {
            "0": {"CA Name": "CORP-CA", "DNS Name": "ca.corp.local",
                  "Web Enrollment": "Enabled", "User Specified SAN": "Enabled"},
        },
        "Certificate Templates": {
            "0": {"Template Name": "VulnUser", "Enabled": True,
                  "Client Authentication": True, "Enrollee Supplies Subject": True,
                  "Requires Manager Approval": False, "Authorized Signatures Required": 0,
                  "Extended Key Usage": ["Client Authentication"],
                  "Permissions": {"Enrollment Permissions": {
                      "Enrollment Rights": [f"CORP.LOCAL\\Domain Users {DU}"]}}},
        },
    }


# ── ingestion + graphe ──────────────────────────────────────────────────────
def test_graph_builds_from_bloodhound():
    a = analyze(bloodhound=_bloodhound())
    st = a.graph.stats()
    assert st["user"] == 4 and st["group"] == 3 and st["domain"] == 1
    # Arête d'appartenance LOWUSER -> HELPDESK et ACL HELPDESK -> DA.
    rels = {(e.source, e.relation, e.target) for e in a.graph.edges}
    assert (LOW, "MemberOf", HELPDESK) in rels
    assert (HELPDESK, "GenericAll", DA) in rels


# ── détections ──────────────────────────────────────────────────────────────
def test_detects_kerberoast_asrep_dcsync_acl():
    a = analyze(bloodhound=_bloodhound())
    kinds = {e.kind for e in a.escalations}
    assert "kerberoast" in kinds
    assert "asrep" in kinds
    assert "dcsync" in kinds
    assert any(k.startswith("acl_") for k in kinds)
    # DCSync = critique.
    dc = next(e for e in a.escalations if e.kind == "dcsync")
    assert dc.severity == "critical" and "T1003.006" in dc.attack


def test_detects_adcs_esc():
    a = analyze(certipy=_certipy())
    kinds = {e.kind for e in a.escalations}
    assert "ESC6" in kinds   # SAN arbitraire sur la CA
    assert "ESC8" in kinds   # enrôlement web
    assert "ESC1" in kinds   # template SAN libre, bas-privilège


# ── solveur de chemin ───────────────────────────────────────────────────────
def test_solver_finds_path_to_tier0():
    a = analyze(bloodhound=_bloodhound())
    assert a.paths, "au moins un chemin attendu"
    p = a.paths[0]
    assert p.target_name.upper().startswith("DOMAIN ADMINS")
    assert p.length == 2           # LOWUSER -MemberOf-> HELPDESK -GenericAll-> DA
    assert p.start_name.upper().startswith("LOWUSER")
    rels = [s.relation for s in p.steps]
    assert rels == ["MemberOf", "GenericAll"]


def test_owned_override_restricts_sources():
    # Si on ne "possède" que SVC-SQL (qui n'a aucun chemin), aucun chemin.
    a = analyze(bloodhound=_bloodhound(), owned=["SVC-SQL@CORP.LOCAL"])
    assert a.paths == []


# ── findings ────────────────────────────────────────────────────────────────
def test_findings_shape():
    a = analyze(bloodhound=_bloodhound(), certipy=_certipy())
    assert a.findings
    path_f = [f for f in a.findings if f["kind"] == "attack_path"]
    assert path_f and path_f[0]["severity"] in ("critical", "high")
    assert all("attack" in f and "severity" in f and f["tool"] == "ad_graph" for f in a.findings)
    summ = a.summary()
    assert summ["paths"] >= 1 and summ["shortest_path"] == 2


# ── endpoints ───────────────────────────────────────────────────────────────
def test_ad_endpoints():
    from fastapi.testclient import TestClient
    import server
    c = TestClient(server.app)
    tid = "ad-task-1"
    r = c.post(f"/api/tasks/{tid}/ad/ingest",
               json={"bloodhound": _bloodhound(), "certipy": _certipy()})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["paths"] >= 1 and body["escalations"] >= 4
    full = c.get(f"/api/tasks/{tid}/ad").json()
    assert full["paths"][0]["length"] == 2
    paths = c.get(f"/api/tasks/{tid}/ad/paths").json()
    assert paths["paths"][0]["target"].upper().startswith("DOMAIN ADMINS")
    # 404 si rien d'ingéré.
    assert c.get("/api/tasks/nope/ad").status_code == 404


def test_ad_ingest_requires_input():
    from fastapi.testclient import TestClient
    import server
    c = TestClient(server.app)
    assert c.post("/api/tasks/x/ad/ingest", json={}).status_code == 400


# ── invariant : AD absent du cœur RL ────────────────────────────────────────
def test_ad_absent_from_rl_core():
    # Invariant : le cœur RL n'IMPORTE pas le module AD. Les chaînes "bloodhound"
    # / "certipy" présentes dans action.py sont des NOMS D'ACTIONS de l'espace RL
    # (légitimes), pas un couplage de code — on ne cible donc que le module.
    core = Path(__file__).resolve().parents[2] / "nzoyi-core" / "evasion"
    hits = subprocess.run(
        ["grep", "-rniE", r"agents\.ad|adgraph|from nzoyi\.llm|import nzoyi\.llm", str(core),
         "--include=*.py"],
        capture_output=True, text=True).stdout.strip()
    assert hits == "", f"couplage AD/LLM interdit dans le cœur RL :\n{hits}"
