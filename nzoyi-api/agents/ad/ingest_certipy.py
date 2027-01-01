"""Ingestion d'exports Certipy (ADCS) dans l'``ADGraph``.

Crée les nœuds ``ca`` (autorités de certification) et ``certtemplate``
(modèles de certificat), avec les droits d'enrôlement (arêtes ``Enroll``) et
les attributs nécessaires à la détection des classes ESC1–ESC8
(``agents.ad.escalations``). Parsing défensif, hors-ligne.

Accepte la sortie ``certipy find -json`` (clés « Certificate Authorities » /
« Certificate Templates ») ainsi que des variantes minuscules/plates.
"""

from __future__ import annotations

from typing import Any

from agents.ad.model import ADGraph


def _truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v.strip().lower() in ("enabled", "true", "yes", "1")
    return False


def _get(d: dict, *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in d:
            return d[k]
        for dk in d:
            if str(dk).lower() == k.lower():
                return d[dk]
    return default


def _section(data: dict, *names: str) -> dict:
    for n in names:
        v = _get(data, n)
        if isinstance(v, dict):
            return v
    return {}


def _rows(section: dict):
    """Certipy indexe par « 0 », « 1 »… ; on rend les valeurs, dict uniquement."""
    for v in section.values():
        if isinstance(v, dict):
            yield v


def ingest_certipy(graph: ADGraph, data: Any) -> ADGraph:
    if not isinstance(data, dict):
        return graph
    cas = _section(data, "Certificate Authorities", "certificate_authorities", "CAs", "cas")
    templates = _section(data, "Certificate Templates", "certificate_templates", "templates")

    ca_by_name: dict[str, str] = {}
    for ca in _rows(cas):
        name = str(_get(ca, "CA Name", "ca_name", "name", default="CA"))
        cid = f"CA:{name}".upper()
        web = _truthy(_get(ca, "Web Enrollment", "web_enrollment"))
        san = _truthy(_get(ca, "User Specified SAN", "user_specified_san"))
        graph.add_node(cid, "ca", name, {
            "dns": _get(ca, "DNS Name", "dns_name"),
            "web_enrollment": web,
            "user_specified_san": san,  # flag EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6)
        })
        ca_by_name[name.upper()] = cid
        for p in _enroll_principals(ca):
            graph.add_edge(p, cid, "Enroll")

    for tpl in _rows(templates):
        name = str(_get(tpl, "Template Name", "template_name", "name", default="Template"))
        tid = f"TEMPLATE:{name}".upper()
        ekus = _get(tpl, "Extended Key Usage", "extended_key_usage", default=[]) or []
        if isinstance(ekus, str):
            ekus = [ekus]
        node = graph.add_node(tid, "certtemplate", name, {
            "enabled": _truthy(_get(tpl, "Enabled", "enabled", default=True)),
            "client_auth": _truthy(_get(tpl, "Client Authentication", "client_authentication"))
                or _eku_has(ekus, "Client Authentication", "Smart Card Logon", "PKINIT", "Any Purpose"),
            "enrollee_supplies_subject": _truthy(
                _get(tpl, "Enrollee Supplies Subject", "enrollee_supplies_subject")),
            "requires_manager_approval": _truthy(
                _get(tpl, "Requires Manager Approval", "requires_manager_approval")),
            "authorized_signatures_required": int(
                _get(tpl, "Authorized Signatures Required", "authorized_signatures_required", default=0) or 0),
            "ekus": ekus,
            "any_purpose": _eku_has(ekus, "Any Purpose") or len(ekus) == 0,
            "enrollment_agent": _eku_has(ekus, "Certificate Request Agent"),
            "ca": _get(tpl, "Certificate Authorities", "certificate_authorities"),
            # Vulnérabilités déjà calculées par certipy, si présentes.
            "certipy_vulns": _get(tpl, "[!] Vulnerabilities", "Vulnerabilities", "vulnerabilities",
                                  default={}) or {},
            "low_priv_enroll": False,
        })
        for p in _enroll_principals(tpl):
            graph.add_edge(p, tid, "Enroll")
            node.props["low_priv_enroll"] = node.props["low_priv_enroll"] or _is_low_priv(p)
    return graph


def _eku_has(ekus, *needles: str) -> bool:
    joined = " ".join(str(e) for e in ekus).lower()
    return any(n.lower() in joined for n in needles)


def _enroll_principals(entry: dict) -> list[str]:
    """Extrait les principals avec droit d'enrôlement (SID ou nom), défensif."""
    out: list[str] = []
    perms = _get(entry, "Permissions", "permissions", default={}) or {}
    enroll = _get(perms, "Enrollment Permissions", "enrollment_permissions", default={}) or {}
    rights = _get(enroll, "Enrollment Rights", "enrollment_rights",
                  default=_get(entry, "Enrollment Rights", "enrollment_rights", default=[]))
    if isinstance(rights, str):
        rights = [rights]
    for r in rights or []:
        val = r.get("sid") if isinstance(r, dict) else r
        if val:
            out.append(str(val).upper())
    return out


_LOW_PRIV_HINTS = ("DOMAIN USERS", "AUTHENTICATED USERS", "EVERYONE", "DOMAIN COMPUTERS",
                   "S-1-5-11", "S-1-1-0", "S-1-5-21") # S-1-5-21-…-513 ~ Domain Users


def _is_low_priv(principal: str) -> bool:
    up = principal.upper()
    if up.endswith("-513") or up.endswith("-515"):  # Domain Users / Domain Computers RID
        return True
    return any(h in up for h in ("DOMAIN USERS", "AUTHENTICATED USERS", "EVERYONE",
                                 "DOMAIN COMPUTERS", "S-1-5-11", "S-1-1-0"))
