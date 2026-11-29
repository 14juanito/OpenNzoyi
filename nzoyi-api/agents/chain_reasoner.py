"""ChainReasoner — deduces the next step from a primitive (attack chaining).

A finding is rarely the end — it's a primitive. A file-read is useless until you
read the right secret; an SSRF until you hit the metadata endpoint. This reasoner
maps a finding to concrete follow-up actions (what to read / where to pivot) and,
when relevant, a follow-up phase hint the Planner consumes next. Deterministic,
rule-based (no LLM required); the LLM planner can refine on top.
"""

from __future__ import annotations

import re
from typing import Any

# Secrets worth reading once you hold a file-read / LFI / path-traversal primitive.
_SECRET_PATHS = [
    "/etc/passwd", "/etc/shadow", "/root/.ssh/id_rsa", "/var/www/.env",
    "config/database.yml", ".git/config", "web.config", "application.properties",
    "/proc/self/environ",
]

# keyword in finding title -> (follow-up actions, next phase or None)
_RULES: list[tuple[re.Pattern, list[str], str | None]] = [
    (re.compile(r"file read|lfi|path traversal|arbitrary file", re.I),
     [f"lire {p}" for p in _SECRET_PATHS[:5]] + ["réutiliser un secret trouvé → RCE/auth"],
     "post"),
    (re.compile(r"ssrf|server-side request", re.I),
     ["cibler 169.254.169.254 (métadonnées cloud)", "scanner les services internes"],
     "lateral"),
    (re.compile(r"sql injection|sqli", re.I),
     ["extraire la table des utilisateurs/hash", "réutiliser les identifiants"],
     "lateral"),
    (re.compile(r"default cred|weak (password|cred)|exposed login", re.I),
     ["rejouer ces identifiants sur les autres services (password spraying ciblé)"],
     "lateral"),
    (re.compile(r"kerberoast|as-?rep", re.I),
     ["cracker le ticket offline", "si compte privilégié → DCSync"],
     "post"),
    (re.compile(r"\brce\b|remote code|deserial", re.I),
     ["établir un shell stable", "énumération locale → élévation de privilèges"],
     "linux"),
]


def suggest(finding: dict[str, Any]) -> dict[str, Any]:
    """Return {actions, next_phase} for a finding (empty actions if no rule)."""
    title = str(finding.get("title") or finding.get("name") or "")
    for rx, actions, nxt in _RULES:
        if rx.search(title):
            return {"actions": actions, "next_phase": nxt, "primitive": rx.pattern}
    return {"actions": [], "next_phase": None, "primitive": None}
