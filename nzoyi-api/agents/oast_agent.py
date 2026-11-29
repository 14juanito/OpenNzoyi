"""OASTAgent — drives blind-vulnerability confirmation via out-of-band callbacks.

Allocates a unique probe (token + callback URL), hands the URL to tools that
support OAST (e.g. nuclei's interactsh), and confirms a finding when the target
calls back. A confirmed finding carries the interaction as proof.
"""

from __future__ import annotations

from typing import Any

from evidence.oast import GLOBAL_OAST, OASTStore


class OASTAgent:
    name = "OASTAgent"
    mission = "Détecte et confirme les vulnérabilités aveugles (SSRF/RCE/désérialisation) via callbacks hors-bande."

    def __init__(self, store: OASTStore | None = None) -> None:
        self.store = store or GLOBAL_OAST

    def probe(self, context: dict[str, Any] | None = None) -> tuple[str, str]:
        """Mint a new probe: returns (token, callback_url) to inject in a payload."""
        token = self.store.new_token(context)
        return token, self.store.url(token)

    def confirm(self, token: str) -> bool:
        """True if the target called back on this token (blind vuln confirmed)."""
        return self.store.was_hit(token)

    def evidence(self, token: str) -> dict[str, Any] | None:
        hits = self.store.interactions(token)
        if not hits:
            return None
        first = hits[0]
        return {
            "type": "oast",
            "token": token,
            "protocol": first.protocol,
            "source_ip": first.source_ip,
            "interactions": [h.to_dict() for h in hits],
        }
