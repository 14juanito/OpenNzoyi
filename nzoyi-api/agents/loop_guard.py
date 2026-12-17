"""Loop guard — anti-polling and failure-loop detection (ARTEX-style).

A worker that repeats the same tool call and gets the same result, or that keeps
hitting the same error, is stuck: continuing only burns budget. The guard tracks
per-task call signatures and failure streaks and tells the dispatcher to stop the
worker when a streak crosses the threshold (``NZOYI_LOOP_REPEAT``, default 3).

Pure, deterministic, numeric — no LLM, no network. The RL core is untouched.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass


def _threshold() -> int:
    try:
        n = int(os.environ.get("NZOYI_LOOP_REPEAT", "3"))
    except ValueError:
        return 3
    return min(max(n, 2), 100)


@dataclass(frozen=True)
class LoopVerdict:
    stuck: bool
    reason: str = ""


class LoopGuard:
    """Per-task detector. ``record`` after each tool step; stop the worker when
    the returned verdict is ``stuck``."""

    def __init__(self, threshold: int | None = None) -> None:
        self.threshold = threshold or _threshold()
        self._repeat: dict[str, int] = {}       # signature → identical-result streak
        self._last_fp: dict[str, str] = {}       # signature → last result fingerprint
        self._fail: dict[tuple[str, str], int] = {}  # (tool, error) → failure streak

    @staticmethod
    def _sig(tool: str, args: dict | None) -> str:
        return tool + "|" + json.dumps(args or {}, sort_keys=True, default=str)

    def record(
        self,
        tool: str,
        args: dict | None,
        ok: bool,
        result_fingerprint: str = "",
        error: str = "",
    ) -> LoopVerdict:
        # Failure loop: same tool failing with the same error, N times.
        if not ok:
            key = (tool, error or "")
            self._fail[key] = self._fail.get(key, 0) + 1
            if self._fail[key] >= self.threshold:
                return LoopVerdict(True,
                                   f"échec répété {self._fail[key]}× : {tool} ({error or 'erreur'})")
            return LoopVerdict(False)

        # Polling loop: same call signature returning the same fingerprint, N times.
        sig = self._sig(tool, args)
        if self._last_fp.get(sig) == result_fingerprint:
            self._repeat[sig] = self._repeat.get(sig, 1) + 1
        else:
            self._repeat[sig] = 1
            self._last_fp[sig] = result_fingerprint
        if self._repeat[sig] >= self.threshold:
            return LoopVerdict(True,
                               f"boucle détectée {self._repeat[sig]}× (résultat identique) : {tool}")
        return LoopVerdict(False)
