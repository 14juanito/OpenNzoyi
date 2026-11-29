"""OAST — Out-of-band Application Security Testing (blind-vuln detection).

Many high-value vulnerabilities are **blind**: SSRF, blind RCE, deserialization,
Log4Shell-style callbacks — they return nothing visible. The only way to detect
them is to make the target **call back a server we control**. This module is that
server + a correlation store.

Design:
* `OASTStore` mints a unique token per probe, builds a callback URL
  (`http://<NZOYI_OAST_HOST>/oast/<token>`), and records any interaction that
  hits that token (source IP, method, raw request, timestamp).
* The callback catcher is an endpoint on the orchestrator (`server.py`). The
  server is hosted **inside the isolated lab** (the targets reach the attacker,
  not the public Internet) — set `NZOYI_OAST_HOST` to the attacker's lab IP.
* A probe whose token was hit is **confirmed** — the interaction is the proof.
"""

from __future__ import annotations

import os
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

_now = lambda: datetime.now(timezone.utc).isoformat()


@dataclass
class Interaction:
    token: str
    protocol: str            # "http" | "dns"
    source_ip: str | None
    method: str | None
    raw: str
    at: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return {"token": self.token, "protocol": self.protocol,
                "source_ip": self.source_ip, "method": self.method,
                "raw": self.raw[:1000], "at": self.at}


class OASTStore:
    def __init__(self) -> None:
        self._tokens: dict[str, dict[str, Any]] = {}   # token -> context
        self._hits: dict[str, list[Interaction]] = {}  # token -> interactions
        self._lock = threading.RLock()

    @property
    def host(self) -> str:
        return os.environ.get("NZOYI_OAST_HOST", "127.0.0.1:8000")

    def new_token(self, context: dict[str, Any] | None = None) -> str:
        token = secrets.token_hex(8)
        with self._lock:
            self._tokens[token] = context or {}
            self._hits[token] = []
        return token

    def url(self, token: str) -> str:
        return f"http://{self.host}/oast/{token}"

    def record(self, token: str, protocol: str = "http", source_ip: str | None = None,
               method: str | None = None, raw: str = "") -> bool:
        with self._lock:
            if token not in self._tokens:
                return False
            self._hits[token].append(Interaction(token, protocol, source_ip, method, raw))
            return True

    def was_hit(self, token: str) -> bool:
        with self._lock:
            return bool(self._hits.get(token))

    def interactions(self, token: str | None = None) -> list[Interaction]:
        with self._lock:
            if token is not None:
                return list(self._hits.get(token, []))
            out: list[Interaction] = []
            for v in self._hits.values():
                out.extend(v)
            return sorted(out, key=lambda i: i.at, reverse=True)


GLOBAL_OAST = OASTStore()
