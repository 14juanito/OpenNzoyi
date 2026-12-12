"""Red-team competence packs: library loads, agents map to real methodology,
injection is bounded, and the RL core stays skill-free."""

from pathlib import Path

from knowledge import AGENT_SKILLS, agent_skill_slugs, get_library
from agents.workers.agents import all_agents


def test_library_loads_skills():
    lib = get_library()
    assert len(lib) >= 70, f"expected the vendored library, got {len(lib)}"
    assert "offensive-active-directory" in lib.slugs()
    assert "web" in lib.categories()


def test_every_agent_resolves_to_real_methodology():
    lib = get_library()
    for agent in all_agents():
        slugs = agent.skills()
        assert slugs, f"{agent.name} has no competence pack"
        for slug in slugs:
            sk = lib.get(slug)
            assert sk is not None, f"{agent.name} → unknown skill {slug}"
            assert sk.methodology(max_chars=500), f"{slug} has empty body"


def test_category_expansion():
    # VulnFinderAgent maps @web/@auth/@api/@crypto → should pull in the web set.
    slugs = agent_skill_slugs("VulnFinderAgent")
    assert "offensive-sqli" in slugs and "offensive-jwt" in slugs
    assert len(slugs) >= 15


def test_brief_is_bounded():
    lib = get_library()
    brief = lib.brief(lib.slugs(), max_chars=800)
    assert len(brief) <= 900  # budget + the one truncation marker line
    assert brief.count("\n") >= 1


def test_mapping_keys_are_known_agents():
    names = {a.name for a in all_agents()}
    assert set(AGENT_SKILLS) <= names


def test_rl_core_has_no_skill_or_llm_reference():
    # Invariant: the evasion core never imports the knowledge library nor an LLM.
    core = Path(__file__).resolve().parents[2] / "nzoyi-core" / "evasion"
    for py in core.glob("*.py"):
        text = py.read_text(encoding="utf-8").lower()
        assert "knowledge" not in text
        assert "llm" not in text
