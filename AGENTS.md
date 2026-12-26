# Contributor notes

- Open work is in `TODO.md`.
- Skills live only in `plugin/skills/<name>/`. Read a skill's `SKILL.md` and the references it names before you change it.
- Fix a defect where it is caused, and add a test for it there.
- Before committing, run the commands under "Test" in `README.md`. For manifest changes also run `claude plugin validate .` and `claude plugin validate ./plugin`.
- When you adopt a newer spec or image, update its entry in `scripts/upstream_sources.json` too.
- Report a skipped sandbox backend as a limitation, never as a passing check. In CI, `REQUIRE_SANDBOX_BACKENDS=1` makes a missing backend fail.
- Raise `version` in `plugin/.claude-plugin/plugin.json` for each release; Claude Code updates only when it changes.
- Use pull requests against `main`.
