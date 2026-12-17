"""Worker traces — shared execution memory across a task's workers (ARTEX-style).

Observations that never became formal facts (an error message, a response
snippet, a skipped tool) are still useful to the next worker. Each worker step
is recorded here as a lightweight trace; later workers / the operator can
``list``, ``get`` and ``search`` them. Each worker still only *acts* on the
intent it claimed — this is read-only shared memory, not a shared action channel.

Process-wide, in-memory, numeric/text only. No LLM, no network; RL untouched.
"""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

_now = lambda: datetime.now(timezone.utc).isoformat()


@dataclass
class WorkerTrace:
    seq: int
    task_id: str
    agent: str
    phase: str
    tool: str
    target: str
    ok: bool
    summary: str
    ts: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq, "task_id": self.task_id, "agent": self.agent,
            "phase": self.phase, "tool": self.tool, "target": self.target,
            "ok": self.ok, "summary": self.summary, "ts": self.ts,
        }


class TraceStore:
    def __init__(self) -> None:
        self._by_task: dict[str, list[WorkerTrace]] = {}
        self._seq = itertools.count(1)
        self._lock = threading.RLock()

    def add(self, task_id: str, agent: str, phase: str, tool: str,
            target: str, ok: bool, summary: str) -> WorkerTrace:
        with self._lock:
            tr = WorkerTrace(seq=next(self._seq), task_id=task_id, agent=agent,
                             phase=phase, tool=tool, target=target, ok=ok,
                             summary=summary)
            self._by_task.setdefault(task_id, []).append(tr)
            return tr

    def list(self, task_id: str) -> list[WorkerTrace]:
        with self._lock:
            return list(self._by_task.get(task_id, []))

    def get(self, task_id: str, seq: int) -> WorkerTrace | None:
        with self._lock:
            for tr in self._by_task.get(task_id, []):
                if tr.seq == seq:
                    return tr
            return None

    def search(self, task_id: str, query: str) -> list[WorkerTrace]:
        q = (query or "").lower().strip()
        with self._lock:
            traces = self._by_task.get(task_id, [])
            if not q:
                return list(traces)
            return [t for t in traces
                    if q in t.tool.lower() or q in t.summary.lower()
                    or q in t.target.lower() or q in t.phase.lower()]


# Process-wide store shared by the dispatcher and the HTTP API.
GLOBAL_TRACES = TraceStore()
