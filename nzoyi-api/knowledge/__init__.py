"""Red-team methodology library (competence packs for the named agents).

Public surface kept small on purpose. See ``loader`` for the boundaries.
"""

from knowledge.loader import (
    AGENT_SKILLS,
    SHARED_SKILLS,
    Skill,
    SkillLibrary,
    agent_skill_slugs,
    get_library,
    manifest,
)

__all__ = [
    "AGENT_SKILLS",
    "SHARED_SKILLS",
    "Skill",
    "SkillLibrary",
    "agent_skill_slugs",
    "get_library",
    "manifest",
]
