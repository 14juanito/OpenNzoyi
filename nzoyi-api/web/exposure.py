"""Exposition : fichiers sensibles, secrets, SCA (n-day) et surface SSRF→IMDS (#5/6).

Non destructif. Sondes de chemins connus (observation du contenu servi),
détection de secrets dans les corps, composition logicielle (SCA) à partir des
fichiers de verrouillage exposés (→ CVE n-day via la KB), et repérage des
paramètres propices à SSRF / accès aux métadonnées cloud (IMDS 169.254.169.254).

* fichier sensible réellement servi (signature confirmée) → ``verified`` ;
* secret, SCA, SSRF → ``unverified`` (candidats à confirmer, jamais exploités).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

from web.model import HttpResponse, SiteMap

Fetcher = Callable[[str], "HttpResponse | Awaitable[HttpResponse]"]

# Chemins sensibles → signatures de contenu qui confirment qu'ils sont servis.
SENSITIVE_PATHS: list[tuple[str, tuple[str, ...]]] = [
    (".git/config", ("[core]", "repositoryformatversion")),
    (".git/HEAD", ("ref:",)),
    (".svn/entries", ("dir", "svn")),
    (".env", ("DB_", "SECRET", "API", "PASSWORD", "TOKEN", "AWS")),
    (".env.local", ("DB_", "SECRET", "API", "PASSWORD", "TOKEN")),
    ("wp-config.php.bak", ("DB_PASSWORD", "define(")),
    ("config.php.bak", ("<?php", "password")),
    ("docker-compose.yml", ("services:", "image:")),
    (".aws/credentials", ("aws_access_key_id",)),
    ("id_rsa", ("PRIVATE KEY",)),
    ("phpinfo.php", ("PHP Version", "phpinfo()")),
    ("server-status", ("Apache Server Status",)),
]

# Secrets (motifs robustes).
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("generic_secret",
     re.compile(r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{12,}['\"]")),
]

LOCKFILES = ["package-lock.json", "package.json", "composer.lock",
             "requirements.txt", "Gemfile.lock"]

# Noms de paramètres propices à SSRF / accès IMDS.
SSRF_HINTS = ("url", "uri", "link", "dest", "destination", "redirect", "redirect_uri",
              "next", "callback", "webhook", "image", "img", "file", "path", "load",
              "fetch", "proxy", "feed", "host", "domain", "site", "open", "target")

_SEV = {"exposed_file": "high", "secret_leak": "critical", "sca_vuln": "high",
        "ssrf_param": "medium"}


@dataclass
class ExposureFinding:
    category: str
    url: str
    evidence: str
    verified: bool
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExposureResult:
    probes: int = 0
    findings: list[ExposureFinding] = field(default_factory=list)

    def to_findings(self) -> list[dict[str, Any]]:
        out = []
        for f in self.findings:
            fid = "web-exp-" + hashlib.sha1(
                f"{f.category}{f.url}{f.evidence[:40]}".encode()).hexdigest()[:12]
            out.append({
                "id": fid,
                "title": {"exposed_file": "Fichier sensible exposé",
                          "secret_leak": "Secret exposé dans la réponse",
                          "sca_vuln": "Dépendance vulnérable (n-day)",
                          "ssrf_param": "Paramètre propice à SSRF→IMDS"}.get(f.category, f.category),
                "severity": _SEV.get(f.category, "medium"),
                "tool": "web_exposure", "matched_at": f.url,
                "status": "verified" if f.verified else "unverified",
                "kind": f"exp_{f.category}", "source": "web",
                "detail": f.evidence, **f.extra,
            })
        return out


class ExposureScanner:
    def __init__(self, fetch: Fetcher | None = None, max_deps: int = 40) -> None:
        self.fetch = fetch
        self.max_deps = max_deps

    async def _get(self, url: str) -> HttpResponse:
        res = self.fetch(url)  # type: ignore[misc]
        if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
            res = await res
        return res  # type: ignore[return-value]

    async def scan(self, base_url: str, sitemap: SiteMap | None = None) -> ExposureResult:
        result = ExposureResult()
        p = urlparse(base_url)
        origin = f"{p.scheme or 'http'}://{p.netloc or p.path}".rstrip("/")

        if self.fetch is not None:
            await self._probe_paths(result, origin)
            await self._sca(result, origin)
        if sitemap is not None:
            self._ssrf_surface(result, sitemap)
        return result

    async def _probe_paths(self, result: ExposureResult, origin: str) -> None:
        for path, sigs in SENSITIVE_PATHS:
            resp = await self._get(f"{origin}/{path}")
            result.probes += 1
            body = resp.body or ""
            if resp.status != 200 or "<html" in body[:200].lower():
                # mais on scanne quand même les secrets d'une page HTML servie
                self._scan_secrets(result, resp.url, body)
                continue
            if any(s in body for s in sigs):
                result.findings.append(ExposureFinding(
                    category="exposed_file", url=resp.url,
                    evidence=f"/{path} est servi (200) avec un contenu caractéristique.",
                    verified=True))
            self._scan_secrets(result, resp.url, body)

    def _scan_secrets(self, result: ExposureResult, url: str, body: str) -> None:
        if not body:
            return
        for name, pat in SECRET_PATTERNS:
            m = pat.search(body)
            if m:
                snippet = m.group(0)
                red = snippet[:6] + "…" if len(snippet) > 6 else snippet
                result.findings.append(ExposureFinding(
                    category="secret_leak", url=url,
                    evidence=f"Motif de secret « {name} » détecté (ex. {red}).",
                    verified=False, extra={"secret_type": name}))

    async def _sca(self, result: ExposureResult, origin: str) -> None:
        for lf in LOCKFILES:
            resp = await self._get(f"{origin}/{lf}")
            result.probes += 1
            if resp.status != 200 or not resp.body:
                continue
            for name, version in list(self._parse_deps(lf, resp.body))[:self.max_deps]:
                from enrichment.cve import GLOBAL_ENRICHER
                cves = GLOBAL_ENRICHER.enrich(name, version)
                for cve in cves:
                    result.findings.append(ExposureFinding(
                        category="sca_vuln", url=f"{origin}/{lf}",
                        evidence=f"{name} {version} exposé via {lf} → {cve.get('id')} "
                                 f"({cve.get('desc','')}). Candidat n-day à confirmer.",
                        verified=False,
                        extra={"component": name, "version": version,
                               "cve": cve.get("id"), "kev": cve.get("kev", False)}))

    @staticmethod
    def _parse_deps(lockfile: str, body: str):
        try:
            if lockfile in ("package.json", "package-lock.json"):
                data = json.loads(body)
                deps = {}
                deps.update(data.get("dependencies", {}) or {})
                deps.update(data.get("devDependencies", {}) or {})
                for n, v in deps.items():
                    ver = v.get("version") if isinstance(v, dict) else v
                    yield n, re.sub(r"^[\^~>=<\s]+", "", str(ver or ""))
            elif lockfile == "composer.lock":
                for pkg in json.loads(body).get("packages", []):
                    yield pkg.get("name", ""), str(pkg.get("version", "")).lstrip("v")
            elif lockfile == "requirements.txt":
                for line in body.splitlines():
                    m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][\w.\-]*)", line)
                    if m:
                        yield m.group(1), m.group(2)
            elif lockfile == "Gemfile.lock":
                for m in re.finditer(r"^\s{4}([a-z0-9_\-]+)\s+\(([0-9][\w.\-]*)\)", body, re.M):
                    yield m.group(1), m.group(2)
        except (ValueError, AttributeError):
            return

    def _ssrf_surface(self, result: ExposureResult, sitemap: SiteMap) -> None:
        seen: set[str] = set()
        for pt in sitemap.injectable_points():
            param = pt.get("param", "").lower()
            if param in seen:
                continue
            if any(h == param or h in param for h in SSRF_HINTS):
                seen.add(param)
                result.findings.append(ExposureFinding(
                    category="ssrf_param", url=pt.get("url", ""),
                    evidence=f"Le paramètre « {pt.get('param')} » accepte peut-être une URL "
                             "(test SSRF→IMDS 169.254.169.254 recommandé).",
                    verified=False, extra={"param": pt.get("param")}))
