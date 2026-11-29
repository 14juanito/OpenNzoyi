"""External resource gateway — the single, controlled egress for the agents.

Lets agents reach **external** resources when needed (CVE feeds, PoC metadata,
wordlists, public APIs) — but through one audited choke point, not arbitrary
fetches. This is a dual-use capability, so it is deliberately locked down:

* **Deny by default.** Only hosts on the allowlist
  (`NZOYI_EXTERNAL_ALLOWLIST`, comma-separated) are reachable.
* **External only.** Private / loopback / link-local IP literals are refused, so
  the gateway can never be turned into an SSRF pivot into the lab — internal
  targets are the job of the offensive tools, not this gateway.
* **No identity leak.** A generic User-Agent is sent; the user's name, task or
  target address is never included (project privacy rule).
* **Audited.** Every call (allowed or denied) is logged.
* **Capped & safe.** Timeout + response-size limit; never blocks the pipeline.

URLs coming from untrusted tool output MUST still pass the allowlist — the
boundary is enforced here, in code, not by trust.
"""

from __future__ import annotations

import ipaddress
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

_UA = "OpenNzoyi/1.0 (+external-resource-gateway)"
_MAX_BYTES = 512_000
_now = lambda: datetime.now(timezone.utc).isoformat()

# Safe defaults the operator can rely on; extend via env or /api/resources/allow.
_DEFAULT_ALLOW = {"services.nvd.nist.gov", "cve.circl.lu"}


@dataclass
class CallLog:
    url: str
    host: str
    method: str
    allowed: bool
    status: int | None
    reason: str
    at: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "host": self.host, "method": self.method,
                "allowed": self.allowed, "status": self.status,
                "reason": self.reason, "at": self.at}


def _is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return False  # a hostname (not an IP literal) — allowlist decides


class ResourceGateway:
    def __init__(self) -> None:
        self._log: list[CallLog] = []
        self._lock = threading.RLock()
        env = os.environ.get("NZOYI_EXTERNAL_ALLOWLIST", "")
        self.allowlist = set(_DEFAULT_ALLOW) | {
            h.strip().lower() for h in env.split(",") if h.strip()
        }

    def allow(self, host: str) -> None:
        with self._lock:
            self.allowlist.add(host.strip().lower())

    def _record(self, c: CallLog) -> None:
        with self._lock:
            self._log.append(c)

    def log(self) -> list[dict[str, Any]]:
        with self._lock:
            return [c.to_dict() for c in reversed(self._log)]

    def fetch(self, url: str, method: str = "GET",
              timeout: int = 10) -> dict[str, Any]:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            self._record(CallLog(url, host, method, False, None, "URL invalide"))
            return {"allowed": False, "reason": "URL invalide"}
        if _is_private_host(host):
            self._record(CallLog(url, host, method, False, None,
                                 "hôte interne/privé refusé (pas de pivot)"))
            return {"allowed": False, "reason": "hôte interne refusé"}
        if host not in self.allowlist:
            self._record(CallLog(url, host, method, False, None,
                                 "hors allowlist (deny par défaut)"))
            return {"allowed": False, "reason": f"hôte non autorisé: {host}"}
        try:
            import httpx

            r = httpx.request(method, url, headers={"User-Agent": _UA},
                              timeout=timeout, follow_redirects=False)
            body = r.content[:_MAX_BYTES]
            self._record(CallLog(url, host, method, True, r.status_code, "ok"))
            return {"allowed": True, "status": r.status_code,
                    "bytes": len(body),
                    "content": body.decode("utf-8", "replace")}
        except Exception as exc:  # noqa: BLE001 — never block the pipeline
            self._record(CallLog(url, host, method, True, None, f"erreur: {exc}"))
            return {"allowed": True, "status": None, "error": str(exc)}


GLOBAL_RESOURCES = ResourceGateway()
