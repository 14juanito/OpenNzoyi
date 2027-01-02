"""Connecteur Suricata — lit le journal EVE JSON (``eve.json``).

Chaque ligne est un objet JSON ; on ne retient que ``event_type == "alert"``.
Champs utilisés : ``timestamp``, ``src_ip``, ``dest_ip``, ``alert.signature``,
``alert.severity``.
"""

from __future__ import annotations

import json
from pathlib import Path

from .base import Alert, in_window, ip_match, iter_nonempty_lines, parse_ts


class SuricataSensor:
    kind = "suricata"

    def __init__(self, path: str) -> None:
        self.path = Path(path)

    def alerts_in_window(self, start_ts: float, end_ts: float, *,
                         src: str | None = None,
                         dst: str | None = None) -> list[Alert]:
        out: list[Alert] = []
        if not self.path.exists():
            return out
        text = self.path.read_text(errors="ignore")
        for line in iter_nonempty_lines(text):
            if '"event_type"' not in line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("event_type") != "alert":
                continue
            ts = parse_ts(ev.get("timestamp"))
            if not in_window(ts, start_ts, end_ts):
                continue
            if not ip_match(src, ev.get("src_ip", "")) or not ip_match(dst, ev.get("dest_ip", "")):
                continue
            a = ev.get("alert") or {}
            out.append(Alert(
                ts=ts, signature=a.get("signature", "suricata alert"),
                severity=int(a.get("severity", 3)),
                src_ip=ev.get("src_ip", ""), dest_ip=ev.get("dest_ip", ""),
                raw=ev,
            ))
        return out
