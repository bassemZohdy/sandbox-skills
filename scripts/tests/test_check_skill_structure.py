"""Tests for scripts/check_skill_structure.py on temporary skill trees."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import check_skill_structure as css  # noqa: E402

NL = chr(10)


def skill_text(name: str, extra: str = "license: Apache-2.0") -> str:
    return NL.join(["---", f"name: {name}", "description: A probe skill used by tests.", extra, "---", "", f"# {name}", ""])


def agent_text(name: str, prompt: str | None = None, short: str = "Probe the structure check") -> str:
    prompt = f"Use ${name} to probe the structure check." if prompt is None else prompt
    return NL.join(["interface:", '  display_name: "Probe"', f'  short_description: "{short}"', f'  default_prompt: "{prompt}"', ""])


class StructureCheckTests(unittest.TestCase):
    def build(self, directory: str, *, skill: str | None = None, agent: str | None = "default", docs: dict[str, str] | None = None) -> Path:
        root = Path(directory)
        folder = root / "probe-skill"
        (folder / "agents").mkdir(parents=True)
        (folder / "SKILL.md").write_text(skill if skill is not None else skill_text("probe-skill"), encoding="utf-8")
        if agent == "default":
            agent = agent_text("probe-skill")
        if agent is not None:
            (folder / "agents" / "openai.yaml").write_text(agent, encoding="utf-8")
        for relative, text in (docs or {}).items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        return root

    def failures(self, root: Path) -> list[str]:
        return css.check_root(root)[0]

    def test_a_complete_skill_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.failures(self.build(directory)), [])

    def test_license_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self.build(directory, skill=skill_text("probe-skill", extra="metadata: none"))
            self.assertTrue(any("license is required" in failure for failure in self.failures(root)))

    def test_agent_metadata_is_required_and_validated(self) -> None:
        cases = {
            "missing file": (None, "missing agents/openai.yaml"),
            "no prompt": (agent_text("probe-skill", prompt=""), "non-empty default_prompt"),
            "wrong skill": (agent_text("probe-skill", prompt="Use $other-skill to do it."), "must invoke $probe-skill"),
            "long description": (agent_text("probe-skill", short="x" * 120), "short_description is longer"),
            "no interface": ("display_name: nope" + NL, "interface: mapping"),
        }
        for label, (agent, expected) in cases.items():
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                root = self.build(directory, agent=agent)
                self.assertTrue(any(expected in failure for failure in self.failures(root)), self.failures(root))

    def test_repository_documents_are_link_checked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self.build(directory, docs={"README.md": "See [guide](docs/missing.md) and [skill](probe-skill/SKILL.md)." + NL, "docs/page.md": "[up](../README.md)" + NL})
            failures = self.failures(root)
            self.assertEqual([failure for failure in failures if "broken local reference" in failure], ["README.md: broken local reference docs/missing.md"])

    def test_links_in_code_are_ignored_and_escaping_links_fail(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = self.build(directory, docs={"docs/page.md": "`[x](nowhere.md)` and [escape](../../outside.md)" + NL})
            failures = self.failures(root)
            self.assertFalse(any("nowhere.md" in failure for failure in failures))
            self.assertTrue(any("outside.md" in failure for failure in failures))

    def test_the_repository_itself_passes(self) -> None:
        failures, _notices = css.check_root(css.ROOT)
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
