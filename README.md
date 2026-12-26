# Sandbox Skills

An Agent Skill that previews an operation in a sandbox before it touches your files.

| Skill | Use it to |
| --- | --- |
| [`sandbox-run`](plugin/skills/sandbox-run/) | Run a command, script, code generator, or migration under `.sandbox/<name>/`, see what it would change, then keep, discard, or promote the result. |

## Install

In Claude Code:

```text
/plugin marketplace add bassemZohdy/sandbox-skills
/plugin install sandbox-skills@sandbox-skills
```

Other agents that read the open `SKILL.md` format can use the folders in `plugin/skills/` directly. From a clone, with GitHub CLI:

```bash
for skill in sandbox-run; do
  gh skill install . "$skill" --from-local --dir "$HOME/.agents/skills"
done
```

## How strong is the isolation?

It depends on what the machine offers: a container, `bwrap` on Linux, or `sandbox-exec` on macOS. Without one of them the skill can only detect some changes, not prevent them, and its report says so. See [docs/sandbox-run.md](docs/sandbox-run.md).

## Test

```bash
python scripts/check_skill_structure.py
python scripts/check_upstream.py --check-pins
python -m unittest discover -s scripts/tests
python -m unittest discover -s plugin/skills/sandbox-run/tests
```

## Where this comes from

These skills were moved here on December 26, 2026 from commit `c1dc45b` of a private repository, `ai-skills`. Change them here from now on.

Licensed under [Apache-2.0](LICENSE).
