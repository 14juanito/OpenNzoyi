# Red-team methodology library (vendored)

These `skills/**/SKILL.md` files are **methodology data** consumed by NZOYI's
named agents as competence packs. They are offensive-security playbooks
(tooling, command sequences, MITRE ATT&CK mapping, detection evasion) used only
to **prime the strategic LLM layer** — they never execute anything, and every
offensive action in NZOYI still passes the scope / interception / budget gates.

## Source & license

- **Upstream:** [SnailSploit/claude-red](https://github.com/SnailSploit/claude-red)
- **Author:** Kai Aizen (SnailSploit) — <https://snailsploit.com>
- **License:** MIT (see `LICENSE`). Vendored verbatim; attribution preserved.

Only the `Skills/` tree and `claude-skills.json` manifest are vendored. Update
by re-copying from the upstream repository and keeping this notice.

## How NZOYI uses it

- `knowledge/loader.py` indexes each `SKILL.md` (frontmatter `name` +
  `description`) and resolves the **agent → skills** mapping (`AGENT_SKILLS`).
- The agents expose their competence packs (`PhaseAgent.skills`), and the
  `LLMPlanner` injects a **budgeted** catalogue of available methodologies into
  the strategic prompt (deterministic fallback unchanged).
- Browsable via the API: `GET /api/knowledge`, `GET /api/knowledge/{slug}`.

The Q-Learning evasion core (`nzoyi-core/evasion`) never imports this package —
the RL loop stays LLM-free and skill-free.
