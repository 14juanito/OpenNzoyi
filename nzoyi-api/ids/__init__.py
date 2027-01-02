"""Connecteurs IDS/EDR de NZOYI — signal de détection RÉEL pour le RL.

Le dispatcher interroge le capteur actif après chaque exécution d'outil pour
renseigner ``ToolResult.alerts_generated`` (terme de récompense) et le bucket
d'état ``alert_count_5min`` : le cœur RL apprend alors sur l'IDS réel du labo,
plus seulement sur le *prior* heuristique.

Configuration par environnement :
    NZOYI_IDS_KIND   = suricata | zeek | snort | none   (défaut none)
    NZOYI_IDS_LOG    = chemin du journal (eve.json / notice.log / alert_json)
    NZOYI_IDS_ATTACKER_IP = IP de l'attaquant (filtre src, optionnel)
    NZOYI_IDS_TARGET_IP   = IP de la cible    (filtre dst, optionnel)

Sans configuration → NullSensor : 0 alerte, comportement historique préservé,
jamais d'alerte inventée.
"""

from __future__ import annotations

import os

from .base import Alert, IdsSensor, NullSensor
from .snort import SnortSensor
from .suricata import SuricataSensor
from .zeek import ZeekSensor

_KINDS = {
    "suricata": SuricataSensor,
    "zeek": ZeekSensor,
    "snort": SnortSensor,
}


def build_sensor(kind: str | None = None, path: str | None = None) -> IdsSensor:
    kind = (kind or os.environ.get("NZOYI_IDS_KIND", "none")).lower()
    path = path if path is not None else os.environ.get("NZOYI_IDS_LOG", "")
    cls = _KINDS.get(kind)
    if cls is not None and path:
        return cls(path)
    return NullSensor()


class _IdsRegistry:
    """Capteur partagé, résolu une fois depuis l'environnement (réinitialisable)."""

    def __init__(self) -> None:
        self._sensor: IdsSensor | None = None

    def get(self) -> IdsSensor:
        if self._sensor is None:
            self._sensor = build_sensor()
        return self._sensor

    def set(self, sensor: IdsSensor) -> None:
        self._sensor = sensor

    def reset(self) -> None:
        self._sensor = None

    @staticmethod
    def attacker_ip() -> str | None:
        return os.environ.get("NZOYI_IDS_ATTACKER_IP") or None

    @staticmethod
    def target_ip_override() -> str | None:
        return os.environ.get("NZOYI_IDS_TARGET_IP") or None


IDS = _IdsRegistry()

__all__ = ["Alert", "IdsSensor", "NullSensor", "SuricataSensor", "ZeekSensor",
           "SnortSensor", "build_sensor", "IDS"]
