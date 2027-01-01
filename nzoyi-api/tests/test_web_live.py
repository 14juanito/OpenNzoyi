"""Test d'intégration du scan web LIVE — serveur HTTP local réel (httpx).

Prouve le chemin actif de bout en bout (crawl + passif + DAST via le réseau,
pas des fakes), en restant hors-ligne (localhost). Utilise un serveur factice
vulnérable : XSS réfléchie, erreur SQL, en-têtes/cookies non sécurisés."""

from __future__ import annotations

import asyncio
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")
os.environ.setdefault("no_proxy", "127.0.0.1,localhost")

from agents.web_agent import WebAppAgent          # noqa: E402
from graph.exploration import ExplorationGraph    # noqa: E402
from graph.assets import AssetGraph               # noqa: E402


class _Vuln(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silencieux
        pass

    def _send(self, body: str, code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Apache/2.4.1")       # divulgation de version
        self.send_header("Set-Cookie", "sid=abc123")      # cookie non sécurisé
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            self._send('<html><body><form action="/search" method="get">'
                       '<input name="q"></form><a href="/item?id=1">item</a></body></html>')
        elif u.path == "/search":
            self._send(f"<html><body>R: {(q.get('q') or [''])[0]}</body></html>")  # XSS
        elif u.path == "/item":
            idv = (q.get("id") or [""])[0]
            if "'" in idv:
                self._send(f"You have an error in your SQL syntax near '{idv}'", 500)  # SQLi
            else:
                self._send("<html><body>item 1</body></html>")
        else:
            self._send("<html>404</html>", 404)


@pytest.fixture()
def server():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = HTTPServer(("127.0.0.1", port), _Vuln)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield port
    srv.shutdown()


def test_live_scan_finds_real_vulns(server):
    port = server
    g, a = ExplorationGraph("live"), AssetGraph()
    agent = WebAppAgent(g, a, scope={"cidrs": ["127.0.0.1/32"], "domains": ["127.0.0.1"]},
                        root_target="127.0.0.1")
    res = asyncio.run(agent.run(f"http://127.0.0.1:{port}/", live=True, classes=["xss", "sqli"]))

    assert res["ran"] is True
    assert res["sitemap"]["pages"] == 2                 # / et /item crawlés
    assert res["dast"]["vulnerable"] >= 2               # q et id
    # Défauts de config signalés une seule fois (dédup site-level).
    kinds = [n.content.get("kind") for n in g.findings()]
    assert kinds.count("missing_header:content-security-policy") == 1
    # Vulnérabilités actives écrites dans le graphe.
    assert any(n.content.get("tool") == "web_dast" for n in g.findings())
    # Tout est resté dans le périmètre (localhost).
    assert all(p.startswith("http://127.0.0.1") for p in res["sitemap"]["urls"])
