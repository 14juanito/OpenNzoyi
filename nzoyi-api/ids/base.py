"""Connecteurs IDS/EDR — socle commun.

Convertissent les alertes RÉELLES d'un capteur du labo (Suricata, Zeek, Snort…)
en signal d'apprentissage pour le RL : nombre d'alertes attribuées à une fenêtre
temporelle et à un flux attaquant→cible. Lecture seule de journaux produits par
le capteur ; NZOYI n'émet aucun paquet ici.

N'importe RIEN du cœur RL figé (nzoyi-core/evasion) : le mapping vers les buckets
d'état (``bucket_alerts``) est fait par l'appelant (dispatcher), pas ici.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable


@dataclass
class Alert:
    """Une alerte IDS normalisée, indépendante du format source."""
    ts: float                     # epoch secondes (UTC)
    signature: str
    severity: int = 3             # 1 = critique … 3 = info (convention Suricata)
    src_ip: str = ""
    dest_ip: str = ""
    raw: dict = field(default_factory=dict)


@runtime_checkable
class IdsSensor(Protocol):
    kind: str

    def alerts_in_window(self, start_ts: float, end_ts: float, *,
                         src: str | None = None,
                         dst: str | None = None) -> list[Alert]:
        ...


class NullSensor:
    """Capteur par défaut : aucun IDS configuré → aucune alerte.

    Garantit que, sans capteur, ``alerts_generated`` reste 0 (comportement
    historique inchangé) — on n'invente jamais d'alerte."""
    kind = "none"

    def alerts_in_window(self, start_ts: float, end_ts: float, *,
                         src: str | None = None,
                         dst: str | None = None) -> list[Alert]:
        return []


# ── helpers partagés par les connecteurs ─────────────────────────────────────
def ip_match(want: str | None, got: str) -> bool:
    """True si `want` est absent (pas de filtre) ou égal à `got`."""
    return (not want) or (want == got)


_OFFSET_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")


def parse_ts(value) -> float | None:
    """Normalise un timestamp IDS (epoch num, ISO-8601, ou variantes) en epoch s."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip()
    if not s:
        return None
    # Epoch numérique en texte (Zeek TSV, Snort 'seconds').
    try:
        return float(s)
    except ValueError:
        pass
    # ISO-8601 : 'Z' et offset '+0000' (sans deux-points) → format accepté.
    iso = s.replace("Z", "+00:00")
    iso = _OFFSET_NO_COLON.sub(r"\1:\2", iso)
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def in_window(ts: float | None, start_ts: float, end_ts: float) -> bool:
    return ts is not None and start_ts <= ts <= end_ts


def iter_nonempty_lines(text: str):
    for line in text.splitlines():
        line = line.strip()
        if line:
            yield line
