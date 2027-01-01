"""Ingestion d'exports BloodHound / SharpHound (JSON) dans l'``ADGraph``.

Hors-ligne : on lit des fichiers déjà collectés et fournis par l'opérateur, on
ne collecte rien nous-mêmes (discipline audit-first). Parsing défensif : toute
clé manquante est tolérée, un objet mal formé est ignoré sans lever.

Formats acceptés (auto-détectés) :
* un fichier SharpHound : ``{"data": [...], "meta": {"type": "users", ...}}`` ;
* un dict de fichiers : ``{"users": {...}, "groups": {...}, ...}`` ;
* une liste de fichiers SharpHound.
"""

from __future__ import annotations

from typing import Any

from agents.ad.model import ADGraph

# RightName BloodHound -> relation du graphe. GetChanges/GetChangesAll sont
# agrégés séparément pour synthétiser DCSync.
_ACE_MAP = {
    "GenericAll": "GenericAll",
    "GenericWrite": "GenericWrite",
    "WriteDacl": "WriteDacl",
    "WriteOwner": "WriteOwner",
    "Owns": "Owns",
    "Owner": "Owns",
    "AddMember": "AddMember",
    "AddMembers": "AddMember",
    "ForceChangePassword": "ForceChangePassword",
    "ReadLAPSPassword": "ReadLAPSPassword",
    "WriteGPLink": "WriteGPLink",
    "Enroll": "Enroll",
    "AllExtendedRights": "ForceChangePassword",  # sur user : équivalent pratique
}

_KIND_BY_TYPE = {
    "users": "user", "user": "user",
    "groups": "group", "group": "group",
    "computers": "computer", "computer": "computer",
    "domains": "domain", "domain": "domain",
    "gpos": "gpo", "gpo": "gpo",
    "ous": "ou", "ou": "ou",
}


def ingest_bloodhound(graph: ADGraph, data: Any) -> ADGraph:
    """Remplit ``graph`` depuis un ou plusieurs exports SharpHound."""
    for obj_type, objects in _iter_files(data):
        for obj in objects:
            if not isinstance(obj, dict):
                continue
            try:
                _ingest_object(graph, obj_type, obj)
            except Exception:  # noqa: BLE001 — un objet cassé n'interrompt jamais
                continue
    return graph


def _iter_files(data: Any):
    """Donne des couples (type, liste d'objets) quel que soit l'emballage."""
    if isinstance(data, list):
        for f in data:
            yield from _iter_files(f)
        return
    if not isinstance(data, dict):
        return
    # Fichier SharpHound unique.
    if "data" in data and isinstance(data["data"], list):
        t = str((data.get("meta") or {}).get("type", "")).lower()
        if not t:
            t = _infer_type(data["data"])
        yield t, data["data"]
        return
    # Dict de fichiers {"users": {...|[...]}, ...}.
    for key, val in data.items():
        k = str(key).lower()
        if isinstance(val, dict) and "data" in val:
            yield (k or _infer_type(val.get("data", []))), val.get("data", [])
        elif isinstance(val, list):
            yield k, val


def _infer_type(objects: list) -> str:
    for o in objects:
        if not isinstance(o, dict):
            continue
        if "Members" in o:
            return "groups"
        if "PrimaryGroupSID" in o or "HasSIDHistory" in o:
            return "users"
        if "AllowedToAct" in o or "Sessions" in o:
            return "computers"
        if "Trusts" in o or "ChildObjects" in o:
            return "domains"
    return "users"


def _props(obj: dict) -> dict:
    return obj.get("Properties") or {}


def _oid(obj: dict) -> str:
    return str(obj.get("ObjectIdentifier") or obj.get("ObjectID") or "").upper()


def _name(obj: dict, oid: str) -> str:
    p = _props(obj)
    return str(p.get("name") or p.get("distinguishedname") or oid)


def _ingest_object(graph: ADGraph, obj_type: str, obj: dict) -> None:
    kind = _KIND_BY_TYPE.get(obj_type, "user")
    oid = _oid(obj)
    if not oid:
        return
    p = _props(obj)
    node = graph.add_node(oid, kind, _name(obj, oid), {
        "highvalue": bool(p.get("highvalue")),
        "enabled": p.get("enabled", True),
        "admincount": bool(p.get("admincount")),
        "hasspn": bool(p.get("hasspn")) or bool(p.get("serviceprincipalnames")),
        "spns": p.get("serviceprincipalnames") or [],
        "dontreqpreauth": bool(p.get("dontreqpreauth")),
        "unconstraineddelegation": bool(p.get("unconstraineddelegation")),
        "operatingsystem": p.get("operatingsystem"),
        "domain": p.get("domain"),
    })

    # ACE : PrincipalSID détient RightName SUR cet objet -> arête source=principal.
    get_changes = get_changes_all = None
    for ace in obj.get("Aces") or []:
        if not isinstance(ace, dict):
            continue
        psid = str(ace.get("PrincipalSID") or "").upper()
        right = str(ace.get("RightName") or "")
        if not psid:
            continue
        if right in ("GetChanges",):
            get_changes = psid
        elif right in ("GetChangesAll", "GetChangesInFilteredSet"):
            get_changes_all = psid
        rel = _ACE_MAP.get(right)
        if rel:
            graph.add_edge(psid, oid, rel, {"inherited": bool(ace.get("IsInherited"))})
    # DCSync = GetChanges + GetChangesAll par le même principal sur le domaine.
    if kind == "domain" and get_changes and get_changes == get_changes_all:
        graph.add_edge(get_changes, oid, "DCSync")

    # Appartenances de groupe.
    if kind == "group":
        for m in obj.get("Members") or []:
            if isinstance(m, dict):
                graph.add_edge(str(m.get("ObjectIdentifier") or "").upper(), oid, "MemberOf")
    pg = obj.get("PrimaryGroupSID")
    if pg:
        graph.add_edge(oid, str(pg).upper(), "MemberOf")

    # Délégations.
    for d in obj.get("AllowedToDelegate") or []:
        tid = d.get("ObjectIdentifier") if isinstance(d, dict) else d
        if tid:
            graph.add_edge(oid, str(tid).upper(), "AllowedToDelegate")
    for a in obj.get("AllowedToAct") or []:  # RBCD : 'a' peut agir sur cet objet
        aid = a.get("ObjectIdentifier") if isinstance(a, dict) else a
        if aid:
            graph.add_edge(str(aid).upper(), oid, "AllowedToAct")

    # Admin local sur une machine (formats variables selon la version).
    for key in ("LocalAdmins", "AdminRights", "Admins"):
        block = obj.get(key)
        results = block.get("Results") if isinstance(block, dict) else block
        for r in results or []:
            rid = r.get("ObjectIdentifier") if isinstance(r, dict) else r
            if rid:
                graph.add_edge(str(rid).upper(), oid, "AdminTo")

    # Trusts de domaine.
    for tr in obj.get("Trusts") or []:
        if isinstance(tr, dict):
            tgt = str(tr.get("TargetDomainSid") or tr.get("TargetDomainName") or "").upper()
            if tgt:
                graph.add_node(tgt, "domain", str(tr.get("TargetDomainName") or tgt))
                graph.add_edge(oid, tgt, "TrustedBy", {"type": tr.get("TrustType")})
