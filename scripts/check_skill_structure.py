#!/usr/bin/env python3
"""Check the repository's installable skills without relying on Codex paths."""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
CODE_RE = re.compile(r"```.*?```|`[^`\n]+`", re.DOTALL)
NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
FIELD_RE = re.compile(r"^([a-z-]+):[ \t]*([^\n]*)$", re.MULTILINE)
MAX_SKILL_LINES = 500
AGENT_KEYS = ("display_name", "short_description", "default_prompt")
AGENT_FIELD_RE = re.compile(r'^  ([a-z_]+):[ \t]*"([^"\n]*)"[ \t]*$', re.MULTILINE)
MAX_AGENT_SHORT_DESCRIPTION = 100
OPTIONAL_PEERS = {
    "open-workflow-agentic-steps": ("open-workflow-dsl",),
}


def discover_skill_dirs(root: Path) -> list[Path]:
    """Skills of this repository, or of a folder that holds installed copies."""
    skills = root / "plugin" / "skills"
    root = skills if skills.is_dir() else root
    return sorted((path.parent for path in root.glob("*/SKILL.md") if path.parent.is_dir()), key=lambda path: path.name)


def check_markdown_links(root: Path, label: str, path: Path, text: str) -> list[str]:
    """Report local links that are broken or leave the installable skill set."""
    failures = []
    prose = CODE_RE.sub("code", text)
    for raw_target in LINK_RE.findall(prose):
        target = raw_target.split("#", 1)[0].strip().strip("<>")
        if not target or "://" in target or target.startswith("mailto:"):
            continue
        resolved = (path.parent / target).resolve()
        if not resolved.exists():
            failures.append(f"{label}: broken local reference {raw_target}")
        try:
            resolved.relative_to(root)
        except ValueError:
            failures.append(f"{label}: local reference escapes repository {raw_target}")
    return failures


def check_agentskills_limits(name: str, frontmatter: str, text: str) -> list[str]:
    """Apply the agentskills.io specification limits (checked 2026-11-06)."""
    failures = []
    if not NAME_RE.fullmatch(name) or "--" in name:
        failures.append(f"{name}: name must be 1-64 lowercase letters, digits, and single hyphens, not starting or ending with a hyphen")
    fields = {match.group(1): match.group(2).strip().strip("\"'") for match in FIELD_RE.finditer(frontmatter)}
    for field, limit in (("description", 1024), ("compatibility", 500)):
        if field in fields and len(fields[field]) > limit:
            failures.append(f"{name}: frontmatter {field} is {len(fields[field])} characters (max {limit})")
    if "compatibility" in fields and not fields["compatibility"]:
        failures.append(f"{name}: frontmatter compatibility must not be empty when present")
    if not fields.get("license"):
        failures.append(f"{name}: frontmatter license is required (the repository is Apache-2.0)")
    lines = text.count("\n") + 1
    if lines > MAX_SKILL_LINES:
        failures.append(f"{name}: SKILL.md is {lines} lines (keep it under {MAX_SKILL_LINES}; move detail to references/)")
    return failures


def check_agent_metadata(name: str, path: Path) -> list[str]:
    """Every skill ships agents/openai.yaml with the three interface fields."""
    if not path.is_file():
        return [f"{name}: missing agents/openai.yaml"]
    text = path.read_text(encoding="utf-8")
    failures = []
    if not text.startswith("interface:"):
        failures.append(f"{name}: agents/openai.yaml must start with an interface: mapping")
    fields = dict(AGENT_FIELD_RE.findall(text))
    for key in AGENT_KEYS:
        if not fields.get(key, "").strip():
            failures.append(f"{name}: agents/openai.yaml needs a quoted, non-empty {key}")
    if len(fields.get("short_description", "")) > MAX_AGENT_SHORT_DESCRIPTION:
        failures.append(f"{name}: agents/openai.yaml short_description is longer than {MAX_AGENT_SHORT_DESCRIPTION} characters")
    if f"${name}" not in fields.get("default_prompt", ""):
        failures.append(f"{name}: agents/openai.yaml default_prompt must invoke ${name}")
    return failures


def repository_documents(root: Path) -> list[Path]:
    """Top-level and docs/ Markdown that exists only in a repository checkout."""
    candidates = [root / "README.md", root / "AGENTS.md", root / "TODO.md", *sorted((root / "docs").rglob("*.md"))]
    return [path for path in candidates if path.is_file()]


def check_root(root: Path) -> tuple[list[str], list[str]]:
    failures = []
    notices = []
    skill_dirs = discover_skill_dirs(root)
    if not skill_dirs:
        return [f"{root}: no installable skill roots found"], notices
    available = {path.name for path in skill_dirs}
    for skill_dir in skill_dirs:
        name = skill_dir.name
        path = skill_dir / "SKILL.md"
        if not path.is_file():
            failures.append(f"{name}: missing SKILL.md")
            continue
        text = path.read_text(encoding="utf-8")
        if not text.startswith("---\n") or "\n---\n" not in text[4:]:
            failures.append(f"{name}: missing YAML frontmatter")
            continue
        frontmatter = text[4:text.index("\n---\n", 4)]
        declared = re.search(r"^name:\s*([^\n]+)$", frontmatter, re.MULTILINE)
        description = re.search(r"^description:\s*([^\n]+)$", frontmatter, re.MULTILINE)
        if not declared or declared.group(1).strip() != name:
            failures.append(f"{name}: frontmatter name mismatch")
        if not description or not description.group(1).strip():
            failures.append(f"{name}: missing frontmatter description")
        failures.extend(check_agentskills_limits(name, frontmatter, text))
        failures.extend(check_agent_metadata(name, skill_dir / "agents" / "openai.yaml"))
        if "TODO" in text or "<skill-name>" in text:
            failures.append(f"{name}: unfinished scaffold placeholder")
        failures.extend(check_markdown_links(root, name, path, text))
        for doc in sorted(skill_dir.glob("references/**/*.md")):
            relative = doc.relative_to(skill_dir).as_posix()
            failures.extend(check_markdown_links(root, f"{name}/{relative}", doc, doc.read_text(encoding="utf-8")))
        for directory in (path.parent / "scripts", path.parent / "references", path.parent / "assets"):
            if directory.is_symlink():
                failures.append(f"{name}: skill resource directory is a symlink: {directory.name}")
        for peer in OPTIONAL_PEERS.get(name, ()):
            if peer not in available:
                notices.append(f"{name}: optional peer {peer} is not installed; paired workflows may be unavailable")
    for document in repository_documents(root):
        label = document.relative_to(root).as_posix()
        failures.extend(check_markdown_links(root, label, document, document.read_text(encoding="utf-8")))
    return failures, notices


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="directory containing installable skill folders")
    parser.add_argument("--no-smoke-copy", action="store_true", help="skip the copied-install smoke check")
    args = parser.parse_args()
    failures, notices = check_root(args.root.resolve())
    if not args.no_smoke_copy and not failures:
        with tempfile.TemporaryDirectory(prefix="skill-structure-") as directory:
            copied_root = Path(directory)
            for skill_dir in discover_skill_dirs(args.root.resolve()):
                shutil.copytree(skill_dir, copied_root / skill_dir.name)
            copied_failures, copied_notices = check_root(copied_root)
            failures.extend(f"copied-install: {failure}" for failure in copied_failures)
            notices.extend(f"copied-install: {notice}" for notice in copied_notices)
    if notices:
        print("\n".join(notices))
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"skill structure check passed: {len(discover_skill_dirs(args.root.resolve()))} skills; copied-install smoke passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
