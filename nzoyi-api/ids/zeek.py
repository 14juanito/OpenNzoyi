"""Connecteur Zeek — lit ``notice.log`` (équivalent alerte chez Zeek).

Deux formats gérés :
* JSON par ligne (Zeek avec ``LogAscii::use_json=T``) ;
* TSV classique avec en-tête ``#fields`` (format par défaut).
Champs d'intérêt : ``ts``, ``note``, ``msg``, ``id.orig_h`` (src), ``id.resp_h`` (dst).
"""

from __future__ import annotations

import json
from pathlib import Path

from .base import Alert, in_window, ip_match, iter_nonempty_lines, parse_ts


class ZeekSensor:
    kind = "zeek"

    def __init__(self, path: str) -> None:
        self.path = Path(path)

    def alerts_in_window(self, start_ts: float, end_ts: float, *,
                         src: str | None = None,
                         dst: str | None = None) -> list[Alert]:
        if not self.path.exists():
            return []
        text = self.path.read_text(errors="ignore")
        rows = (self._parse_json(text) if text.lstrip().startswith("{")
                else self._parse_tsv(text))
        out: list[Alert] = []
        for r in rows:
            ts = parse_ts(r.get("ts"))
            if not in_window(ts, start_ts, end_ts):
                continue
            s, d = r.get("id.orig_h", ""), r.get("id.resp_h", "")
            if not ip_match(src, s) or not ip_match(dst, d):
                continue
            out.append(Alert(
                ts=ts, signature=r.get("note") or r.get("msg") or "zeek notice",
                severity=2, src_ip=s, dest_ip=d, raw=r,
            ))
        return out

    @staticmethod
    def _parse_json(text: str) -> list[dict]:
        rows = []
        for line in iter_nonempty_lines(text):
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows

    @staticmethod
    def _parse_tsv(text: str) -> list[dict]:
        fields: list[str] = []
        sep = "\t"
        rows = []
        for line in text.splitlines():
            if line.startswith("#separator"):
                val = line.split(" ", 1)[1].strip() if " " in line else "\\x09"
                sep = val.encode().decode("unicode_escape")
                continue
            if line.startswith("#fields"):
                fields = line.split(sep)[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if not fields:
                continue
            parts = line.split(sep)
            rows.append({fields[i]: parts[i] for i in range(min(len(fields), len(parts)))})
        return rows
