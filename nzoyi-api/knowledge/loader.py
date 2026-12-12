"""Red-team methodology library — competence packs for the named agents.

The vendored ``knowledge/redteam/skills/**/SKILL.md`` files (claude-red, MIT —
see ``redteam/LICENSE`` / ``redteam/README.md``) are **data, not code**: expert
pentest methodology (tooling, command sequences, MITRE mapping, detection
evasion). They prime the *strategic* LLM layer and are browsable from the API.

Hard boundaries (same invariants as the rest of NZOYI):

* **No execution.** A skill never runs a tool. The dispatcher still only runs
  tools present in the registry, and every offensive step still passes the
  scope / interception / budget gates. Methodology only *informs* planning.
* **RL untouched.** This module lives in ``nzoyi-api`` and is never imported by
  ``nzoyi-core/evasion`` — the Q-Learning loop stays LLM-free and skill-free.
* **Bounded injection.** Briefs are budgeted (``max_chars``) so priming the LLM
  with methodology never blows up the token bill.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_REDTEAM_DIR = Path(__file__).resolve().parent / "redteam"
_SKILLS_DIR = _REDTEAM_DIR / "skills"
_MANIFEST = _REDTEAM_DIR / "claude-skills.json"

_NAME_RE = re.compile(r"^name:\s*(.+?)\s*$", re.MULTILINE)
_DESC_RE = re.compile(r'^description:\s*"?(.*?)"?\s*$', re.MULTILINE)


@dataclass(frozen=True)
class Skill:
    slug: str
    category: str
    description: str
    path: Path

    def methodology(self, max_chars: int | None = None) -> str:
        """Full methodology body (markdown after the frontmatter)."""
        text = self.path.read_text(encoding="utf-8", errors="replace")
        body = text
        if text.startswith("---"):
            end = text.find("\n---", 3)
            if end != -1:
                body = text[end + 4:]
        body = body.strip()
        if max_chars is not None and len(body) > max_chars:
            body = body[:max_chars].rstrip() + "\n…(tronqué)"
        return body


def _parse_frontmatter(path: Path) -> tuple[str, str]:
    head = path.read_text(encoding="utf-8", errors="replace")[:4000]
    name_m = _NAME_RE.search(head)
    desc_m = _DESC_RE.search(head)
    slug = name_m.group(1).strip() if name_m else path.parent.name
    desc = desc_m.group(1).strip() if desc_m else ""
    return slug, desc


class SkillLibrary:
    """Indexes the vendored SKILL.md files; resolves slugs and categories."""

    def __init__(self) -> None:
        self._by_slug: dict[str, Skill] = {}
        self._by_category: dict[str, list[str]] = {}
        self._load()

    def _load(self) -> None:
        if not _SKILLS_DIR.is_dir():
            return
        for skill_md in sorted(_SKILLS_DIR.glob("*/*/SKILL.md")):
            category = skill_md.parent.parent.name
            slug, desc = _parse_frontmatter(skill_md)
            self._by_slug[slug] = Skill(slug=slug, category=category,
                                        description=desc, path=skill_md)
            self._by_category.setdefault(category, []).append(slug)
        for cat in self._by_category:
            self._by_category[cat].sort()

    # ── lookups ──────────────────────────────────────────────────────────
    def __len__(self) -> int:
        return len(self._by_slug)

    def slugs(self) -> list[str]:
        return sorted(self._by_slug)

    def categories(self) -> dict[str, list[str]]:
        return {k: list(v) for k, v in sorted(self._by_category.items())}

    def get(self, slug: str) -> Skill | None:
        return self._by_slug.get(slug)

    def resolve(self, refs: tuple[str, ...] | list[str]) -> list[str]:
        """Expand a mapping value: ``@category`` → every slug in that category,
        a bare slug stays as-is. Unknown refs are dropped. Order preserved,
        de-duplicated."""
        out: list[str] = []
        for ref in refs:
            if ref.startswith("@"):
                out.extend(self._by_category.get(ref[1:], []))
            elif ref in self._by_slug:
                out.append(ref)
        seen: set[str] = set()
        return [s for s in out if not (s in seen or seen.add(s))]

    def brief(self, slugs: list[str], max_chars: int = 1200) -> str:
        """Compact one-line-per-skill catalogue (slug + short description),
        budgeted to ``max_chars`` — this is what primes the LLM, cheaply."""
        lines: list[str] = []
        used = 0
        for slug in slugs:
            sk = self._by_slug.get(slug)
            if sk is None:
                continue
            short = sk.description.split(". ")[0].strip()
            if len(short) > 160:
                short = short[:157].rstrip() + "…"
            line = f"- {slug}: {short}"
            if used + len(line) + 1 > max_chars:
                lines.append(f"- …(+{len(slugs) - len(lines)} autres)")
                break
            lines.append(line)
            used += len(line) + 1
        return "\n".join(lines)


# ── Agent → competence mapping ───────────────────────────────────────────────
# A value may list bare slugs and/or ``@category`` expansions (see resolve()).
# This is the only place that ties the vendored library to NZOYI's agents.
AGENT_SKILLS: dict[str, tuple[str, ...]] = {
    "ReconAgent": (
        "offensive-osint", "offensive-osint-methodology", "offensive-fast-checking",
    ),
    "VulnFinderAgent": ("@web", "@auth", "@api", "@crypto"),
    "SMBWinAgent": (
        "offensive-active-directory", "offensive-netexec", "offensive-network-attacks",
    ),
    "LinuxPrivAgent": (
        "offensive-linux-privesc", "offensive-container-escape", "offensive-k8s-attacks",
    ),
    "LateralAgent": (
        "offensive-lateral-movement", "offensive-active-directory", "offensive-netexec",
    ),
    "PersistenceAgent": (
        "offensive-persistence", "offensive-data-exfiltration",
        "offensive-windows-privesc", "offensive-anti-forensics",
    ),
    "NetworkEvasionAgent": (
        "offensive-edr-evasion", "offensive-c2-frameworks", "offensive-network-attacks",
    ),
}

# Cross-cutting: every agent may lean on these (reporting / quick triage).
SHARED_SKILLS: tuple[str, ...] = ("offensive-reporting", "offensive-fast-checking")


@lru_cache(maxsize=1)
def get_library() -> SkillLibrary:
    return SkillLibrary()


def agent_skill_slugs(agent_name: str) -> list[str]:
    """Concrete skill slugs for a named agent (mapping resolved against the
    vendored library; missing slugs dropped)."""
    lib = get_library()
    return lib.resolve(AGENT_SKILLS.get(agent_name, ()))


def manifest() -> dict:
    if _MANIFEST.is_file():
        try:
            return json.loads(_MANIFEST.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
    return {}
