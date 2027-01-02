"""Connecteur Snort — gère Snort 3 ``alert_json`` et le format texte ``fast``.

* alert_json : une ligne JSON par alerte (clés ``seconds``/``timestamp``,
  ``msg``, ``src_addr``/``dst_addr``, ``priority``).
* fast : ``MM/DD-HH:MM:SS.ffffff [**] [gid:sid:rev] msg [**] … {PROTO} src:port -> dst:port``
  (l'année n'est pas dans la ligne → année courante UTC).
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from .base import Alert, in_window, ip_match, iter_nonempty_lines, parse_ts

_FAST = re.compile(
    r"^(?P<ts>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"\[\*\*\]\s*(?:\[(?P<sid>\d+:\d+:\d+)\]\s*)?(?P<msg>.*?)\s*\[\*\*\]"
    r".*?(?:\{(?P<proto>\w+)\}\s*(?P<src>[\d.]+)(?::\d+)?\s*->\s*(?P<dst>[\d.]+)(?::\d+)?)?\s*$"
)


class SnortSensor:
    kind = "snort"

    def __init__(self, path: str) -> None:
        self.path = Path(path)

    def alerts_in_window(self, start_ts: float, end_ts: float, *,
                         src: str | None = None,
                         dst: str | None = None) -> list[Alert]:
        if not self.path.exists():
            return []
        out: list[Alert] = []
        for line in iter_nonempty_lines(self.path.read_text(errors="ignore")):
            a = self._json(line) if line.startswith("{") else self._fast(line)
            if a is None:
                continue
            if not in_window(a.ts, start_ts, end_ts):
                continue
            if not ip_match(src, a.src_ip) or not ip_match(dst, a.dest_ip):
                continue
            out.append(a)
        return out

    @staticmethod
    def _json(line: str) -> Alert | None:
        try:
            ev = json.loads(line)
        except ValueError:
            return None
        ts = parse_ts(ev.get("seconds") if ev.get("seconds") is not None
                      else ev.get("timestamp"))
        if ts is None:
            return None
        return Alert(
            ts=ts, signature=ev.get("msg", "snort alert"),
            severity=int(ev.get("priority", 3)),
            src_ip=ev.get("src_addr", ""), dest_ip=ev.get("dst_addr", ""),
            raw=ev,
        )

    @staticmethod
    def _fast(line: str) -> Alert | None:
        m = _FAST.match(line)
        if not m:
            return None
        year = datetime.now(timezone.utc).year
        try:
            dt = datetime.strptime(f"{year}/{m.group('ts')}", "%Y/%m/%d-%H:%M:%S.%f")
            ts = dt.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            return None
        return Alert(
            ts=ts, signature=(m.group("msg") or "snort alert").strip(),
            severity=3, src_ip=m.group("src") or "", dest_ip=m.group("dst") or "",
            raw={"sid": m.group("sid"), "proto": m.group("proto")},
        )
