#!/usr/bin/env python3
"""Run an arbitrary operation in a reviewed sandbox and assert no escape."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


SKILL_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SANDBOX_ROOT = ".sandbox"
SLUG_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
PINNED_IMAGES = {
    "python": "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7",
    "node": "node:24-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9",
    "rust": "rust:slim@sha256:7eab7ce19273ce785e0ca7578bdf7bc1fcbae621775a8197379a04c9f6e03cd5",
    "golang": "golang:1.26@sha256:cfa27959837144bf4649802ba38e59daffd0dd2a7994aa83daaf113285b0f551",
}
DEFAULT_IMAGE = PINNED_IMAGES["python"]
DEFAULT_SNAPSHOT_MAX_FILES = 5000
DEFAULT_SNAPSHOT_MAX_BYTES = 100_000_000
BWRAP_ETC_PATHS = ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/localtime")
BWRAP_ETC_NETWORK_PATHS = ("/etc/resolv.conf", "/etc/hosts", "/etc/ssl/certs", "/etc/ca-certificates")
SNAPSHOT_SKIP_DIRS = {
    ".git", ".sandbox", ".venv", "__pycache__", ".mypy_cache", ".pytest_cache",
    "build", "dist", "node_modules", "target", "venv",
}
TARGET_BASENAMES = {
    ".env", ".gitattributes", ".gitignore", "Containerfile", "Dockerfile",
    "Justfile", "Makefile", "Procfile", "Taskfile", "Vagrantfile",
}
TRANSIENT_SENSITIVE_PREFIX = "sensitive/temp/"
TRANSIENT_HOME_STATE_FILES = frozenset({".claude.json"})


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    path: str
    detail: str


@dataclass(frozen=True)
class Mount:
    source: Path
    destination: str
    read_only: bool


@dataclass(frozen=True)
class IsolationConfig:
    backend: str
    image: str
    workspace: Path
    sandbox: Path
    read_only_root: bool = True
    pids_limit: int = 256
    memory: str = "1g"
    cpus: str = "2"
    approve_network: bool = False
    rw_paths: tuple[Path, ...] = ()


def git_root(root: Path) -> Path | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return Path(result.stdout.strip()).resolve()


PACKAGE_MARKERS = ("package.json", "pyproject.toml", "Cargo.toml", "go.mod")
TARGET_EXTENSIONS = {
    ".bash", ".bat", ".cmd", ".go", ".js", ".json", ".mjs", ".ps1", ".py",
    ".rs", ".sh", ".ts", ".tsx", ".yaml", ".yml", ".md",
}


def package_root(root: Path) -> Path:
    for candidate in (root, *root.parents):
        if any((candidate / marker).is_file() for marker in PACKAGE_MARKERS):
            return candidate
    return root


def resolve_workspace(root: Path) -> tuple[Path, Path | None, str | None]:
    root = root.resolve()
    repository = git_root(root)
    if repository:
        return repository, repository, None
    workspace = package_root(root)
    warning = (
        f"{workspace} is not a Git worktree; `.sandbox/` will not be ignored automatically. "
        "Review the workspace assertion and remove the sandbox explicitly after use."
    )
    return workspace, None, warning


def target_files(target: Path | None) -> Iterable[Path]:
    if target is None:
        return ()
    if target.is_file():
        return (target,)
    if not target.is_dir():
        return ()
    skipped = SNAPSHOT_SKIP_DIRS
    return sorted(
        path
        for path in target.rglob("*")
        if path.is_file()
        and path.name not in {".exclude-managed", "DECISION"}
        and (path.suffix.lower() in TARGET_EXTENSIONS or path.name in TARGET_BASENAMES or path.name.startswith(".env"))
        and not any(part in skipped for part in path.relative_to(target).parts)
    )


def scan_text(text: str, display_path: str) -> list[Finding]:
    rules = (
        ("refuse", "git-mutation", r"\bgit(?:\s+(?:-[^\s]+(?:\s+\S+)?|--[^\s]+))*\s+(?:add|rm|mv|push|commit|merge|rebase|tag|restore|switch|reset|clean|checkout|config)\b", "Git mutation can change, discard, or publish repository state"),
        ("refuse", "gh-mutation", r"\bgh\s+(?:pr\s+(?:merge|close|delete)|release\s+(?:create|delete|edit)|repo\s+(?:delete|rename|archive)|issue\s+(?:close|delete|edit)|workflow\s+(?:disable|cancel|run)|secret\s+(?:set|delete))\b", "GitHub mutation can change or publish remote state"),
        ("refuse", "destructive-delete", r"(?:rm\s+-rf|Remove-Item[^\r\n]*(?:-Recurse|-Force)|shutil\.rmtree|git\s+rm)", "destructive deletion is not allowed by the preview runner"),
        ("refuse", "privilege-escalation", r"(?:\bsudo\b|\brunas\b|Start-Process[^\r\n]*-Verb\s+RunAs)", "privilege escalation is not allowed by the preview runner"),
        ("confirm", "network", r"(?:https?://|urllib|requests\.|fetch\s*\(|curl\s|Invoke-WebRequest|socket\.)", "network access may leave the local preview boundary"),
        ("confirm", "package-install", r"(?:pip\s+install|python\s+-m\s+pip\s+install|npm\s+(?:install|ci)|pnpm\s+install|yarn\s+install)", "package installation changes the host environment"),
        ("confirm", "environment-system", r"(?:os\.environ|setx\s|Set-ItemProperty|reg\s+(?:add|import)|subprocess\.(?:Popen|run).*shell\s*=\s*True)", "environment or shell execution needs explicit review"),
        ("confirm", "external-write", r"(?:open\s*\([^\r\n]*(?:['\"]w|['\"]a)|write_text\s*\(|writeFile(?:Sync)?\s*\(|Set-Content|Out-File|\s>>?\s)", "the command may write outside the sandbox unless its output is redirected"),
        ("confirm", "move-or-copy", r"(?:shutil\.(?:move|copy|copytree)|\b(?:mv|cp)\s|Move-Item|Copy-Item)", "moving or copying files needs an escape check"),
    )
    findings: list[Finding] = []
    for severity, category, pattern, detail in rules:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(Finding(severity, category, display_path, detail))
    return findings


def preflight(target: Path | None, command: str) -> list[Finding]:
    findings = scan_text(command, "<command>")
    for script in target_files(target):
        try:
            text = script.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = script.read_text(encoding="utf-8", errors="replace")
        display_path = str(script.relative_to(target)) if target and target.is_dir() else str(script)
        findings.extend(scan_text(text, display_path))
    unique: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        unique[(finding.severity, finding.category, finding.path, finding.detail)] = finding
    return sorted(unique.values(), key=lambda item: (item.severity, item.category, item.path))


def classify(findings: list[Finding]) -> str:
    if any(finding.severity == "refuse" for finding in findings):
        return "refuse"
    if findings:
        return "confirm"
    return "safe"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_status(repository: Path | None) -> str:
    if repository is None:
        return ""
    result = subprocess.run(
        ["git", "-C", str(repository), "status", "--porcelain=v1", "--untracked-files=all"],
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogateescape")).hexdigest()


def path_record(path: Path, *, hash_contents: bool = True) -> dict[str, int | str]:
    if path.is_symlink():
        target = os.readlink(path)
        return {"size": len(target.encode("utf-8", errors="surrogateescape")), "sha256": hash_text(f"symlink:{target}"), "type": "symlink"}
    stat = path.stat()
    if path.is_file():
        digest = sha256(path) if hash_contents else hash_text(f"file:{stat.st_size}:{stat.st_mtime_ns}")
        return {"size": stat.st_size, "sha256": digest, "type": "file"}
    return {"size": stat.st_size, "sha256": hash_text(f"directory:{stat.st_size}:{stat.st_mtime_ns}"), "type": "directory"}


def filesystem_snapshot(
    workspace: Path,
    excluded_root: Path,
    *,
    max_files: int,
    max_bytes: int,
) -> tuple[dict[str, dict[str, int | str]], list[str], bool]:
    snapshot: dict[str, dict[str, int | str]] = {}
    warnings = [f"Skipped heavy directories by name: {', '.join(sorted(SNAPSHOT_SKIP_DIRS))}."]
    total_bytes = 0
    walk_complete = True

    def walk_error(error: OSError) -> None:
        nonlocal walk_complete
        walk_complete = False
        warnings.append(f"Could not enumerate {getattr(error, 'filename', workspace)}: {error}")

    for current, directories, files in os.walk(workspace, onerror=walk_error):
        current_path = Path(current)
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in SNAPSHOT_SKIP_DIRS
            and (current_path / directory).resolve() != excluded_root
            and excluded_root not in (current_path / directory).resolve().parents
        )
        for filename in sorted(files):
            path = current_path / filename
            resolved = path.resolve() if not path.is_symlink() else path
            if resolved == excluded_root or excluded_root in resolved.parents:
                continue
            if len(snapshot) >= max_files:
                warnings.append(f"Snapshot file cap reached at {max_files}; remaining files were not hashed.")
                return snapshot, warnings, False
            try:
                size = path.stat().st_size
            except OSError as error:
                warnings.append(f"Could not snapshot {path}: {error}")
                return snapshot, warnings, False
            if total_bytes + size > max_bytes:
                warnings.append(f"Snapshot byte cap reached at {max_bytes}; remaining files were not hashed.")
                return snapshot, warnings, False
            try:
                record = path_record(path)
            except OSError as error:
                warnings.append(f"Could not hash {path}: {error}")
                return snapshot, warnings, False
            relative = str(path.relative_to(workspace))
            snapshot[relative] = record
            total_bytes += size
    return snapshot, warnings, walk_complete


def _tracked_workspace_files(repository: Path | None, workspace: Path, excluded_root: Path) -> tuple[list[Path], str | None]:
    """Return tracked paths even when their directory name is policy-excluded."""
    if repository is None:
        return [], None
    # macOS commonly exposes temporary directories through both /var and
    # /private/var.  Normalize every comparison and relative-path operation
    # to the same resolved namespace; otherwise tracked files under policy
    # excluded directories (for example build/generated.txt) disappear from
    # the containment snapshot on that platform.
    repository = repository.resolve()
    workspace = workspace.resolve()
    excluded_root = excluded_root.resolve()
    if git_root(repository) != repository:
        return [], None
    try:
        result = subprocess.run(
            ["git", "-C", str(repository), "ls-files", "--cached", "-z"],
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        return [], f"Could not enumerate tracked files: {error}"
    paths: list[Path] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        try:
            candidate = (repository / os.fsdecode(raw)).resolve()
        except OSError:
            continue
        if candidate == excluded_root or excluded_root in candidate.parents:
            continue
        try:
            candidate.relative_to(workspace)
        except ValueError:
            continue
        if candidate.is_file():
            paths.append(candidate)
    return paths, None


def outside_snapshot(
    repository: Path | None,
    workspace: Path,
    excluded_root: Path,
    *,
    max_files: int,
    max_bytes: int,
) -> tuple[dict[str, dict[str, int | str]], list[str], bool]:
    """Hash every ordinary workspace file outside the sandbox.

    Git porcelain is intentionally not used as the content snapshot: a dirty
    file can change while its status remains unchanged.  The filesystem walk
    also covers ignored and untracked files, subject to the same explicit
    caps as non-Git workspaces.
    """
    workspace = workspace.resolve()
    excluded_root = excluded_root.resolve()
    snapshot, warnings, complete = filesystem_snapshot(workspace, excluded_root, max_files=max_files, max_bytes=max_bytes)
    tracked, tracking_error = _tracked_workspace_files(repository, workspace, excluded_root)
    if tracking_error:
        warnings.append(tracking_error)
        complete = False
    total_bytes = sum(int(record.get("size", 0)) for record in snapshot.values())
    for path in tracked:
        relative = str(path.relative_to(workspace))
        if relative in snapshot:
            continue
        if len(snapshot) >= max_files:
            warnings.append(f"Snapshot file cap reached at {max_files}; remaining tracked files were not hashed.")
            complete = False
            break
        try:
            size = path.stat().st_size
            if total_bytes + size > max_bytes:
                warnings.append(f"Snapshot byte cap reached at {max_bytes}; remaining tracked files were not hashed.")
                complete = False
                break
            snapshot[relative] = path_record(path)
            total_bytes += size
        except OSError as error:
            warnings.append(f"Could not hash tracked file {path}: {error}")
            complete = False
            break
    return snapshot, warnings, complete


def sensitive_snapshot(
    workspace: Path,
    sandbox_root: Path,
    sandbox: Path,
    *,
    max_files: int,
    max_bytes: int,
) -> tuple[dict[str, dict[str, int | str]], list[str], bool]:
    """Capture shallow high-value roots that a host command could alter."""
    snapshot: dict[str, dict[str, int | str]] = {}
    warnings = [
        "Sensitive-root monitoring is shallow: home dotfiles, sandbox siblings, workspace-parent entries, and temp entries only.",
        "Temporary-directory manifests and dotfile history entries are informational churn, not escape findings.",
    ]
    total_bytes = 0
    coverage_complete = True
    roots = (
        ("home-dotfiles", Path.home(), lambda path: path.name.startswith(".")),
        ("sandbox-siblings", sandbox_root, lambda path: path.name != sandbox.name),
        ("workspace-parent", workspace.parent, lambda path: path.resolve() != workspace),
    )
    for label, root, include in roots:
        if not root.is_dir():
            continue
        try:
            entries = sorted(path for path in root.iterdir() if include(path))
        except OSError as error:
            warnings.append(f"Could not snapshot {label}: {error}")
            coverage_complete = False
            continue
        for path in entries:
            if len(snapshot) >= max_files:
                warnings.append(f"Sensitive snapshot file cap reached at {max_files}; remaining entries were not captured.")
                return snapshot, warnings, False
            try:
                size = path.stat().st_size
                if total_bytes + size > max_bytes:
                    warnings.append(f"Sensitive snapshot byte cap reached at {max_bytes}; remaining entries were not captured.")
                    return snapshot, warnings, False
                record = path_record(path, hash_contents=label in {"home-dotfiles", "sandbox-siblings"})
            except OSError as error:
                warnings.append(f"Could not snapshot {path}: {error}")
                coverage_complete = False
                continue
            snapshot[f"{label}/{path.name}"] = record
            total_bytes += size
    temp_root = Path(tempfile.gettempdir())
    if temp_root.is_dir():
        entries: list[str] = []
        skipped = 0
        try:
            temp_entries = sorted(temp_root.iterdir())
        except OSError as error:
            warnings.append(f"Could not snapshot temp directory {temp_root}: {error}")
            coverage_complete = False
            temp_entries = []
        for index, path in enumerate(temp_entries):
            if index >= max_files:
                warnings.append(f"Sensitive temp manifest cap reached at {max_files}; remaining entries were not captured.")
                coverage_complete = False
                break
            try:
                stat = path.stat()
            except OSError:
                skipped += 1
                coverage_complete = False
                continue
            kind = "symlink" if path.is_symlink() else "file" if path.is_file() else "directory"
            entries.append(f"{path.name}|{kind}|{stat.st_size}|{stat.st_mtime_ns}")
        manifest = "\n".join(entries)
        snapshot["temp/entries-manifest"] = {
            "size": len(manifest.encode("utf-8")),
            "sha256": hash_text(manifest),
            "type": "shallow-manifest",
        }
        if skipped:
            warnings.append(f"Skipped {skipped} unreadable temp entries in the shallow manifest.")
    return snapshot, warnings, coverage_complete


def _snapshot_section(snapshot: dict[str, object], name: str) -> dict[str, dict[str, int | str]]:
    section = snapshot.get(name)
    if isinstance(section, dict):
        return section
    combined = snapshot.get("outside_files")
    if not isinstance(combined, dict):
        return {}
    prefix = "workspace/" if name == "workspace_files" else "sensitive/"
    return {key.removeprefix(prefix): value for key, value in combined.items() if key.startswith(prefix)}


def _is_transient_sensitive_key(key: str) -> bool:
    # ponytail: sibling sandboxes and workspace-parent entries are shared ambient
    # surfaces (concurrent runs, other projects) — informational, not escape signal.
    if key.startswith(("temp/", "sandbox-siblings/", "workspace-parent/")) or key.startswith(TRANSIENT_SENSITIVE_PREFIX):
        return True
    if key.startswith("home-dotfiles/"):
        name = key.rsplit("/", 1)[-1]
        if name.startswith(".") and name.endswith("_history"):
            return True
        # App state that churns whenever a live assistant/tool session runs;
        # extend this set when a new churning dotfile produces false positives.
        return name in TRANSIENT_HOME_STATE_FILES
    return False


def snapshot_differences(
    before: dict[str, object],
    after: dict[str, object],
    allowed_workspace_paths: Iterable[str] = (),
) -> dict[str, object]:
    before_workspace = _snapshot_section(before, "workspace_files")
    after_workspace = _snapshot_section(after, "workspace_files")
    allowed = tuple(str(Path(path).as_posix()).rstrip("/") for path in allowed_workspace_paths)

    def authorized(path: str) -> bool:
        return any(path == item or path.startswith(item + "/") for item in allowed)

    workspace_keys = sorted(set(before_workspace) | set(after_workspace))
    authorized_workspace = [path for path in workspace_keys if authorized(path)]
    unauthorized_before = {path: before_workspace[path] for path in before_workspace if not authorized(path)}
    unauthorized_after = {path: after_workspace[path] for path in after_workspace if not authorized(path)}
    before_sensitive = _snapshot_section(before, "sensitive_files")
    after_sensitive = _snapshot_section(after, "sensitive_files")
    sensitive_keys = sorted(set(before_sensitive) | set(after_sensitive))
    changed_sensitive = [key for key in sensitive_keys if before_sensitive.get(key) != after_sensitive.get(key)]
    transient_sensitive = [key for key in changed_sensitive if _is_transient_sensitive_key(key)]
    return {
        "workspace_changed": unauthorized_before != unauthorized_after,
        "authorized_workspace_changed": before_workspace != after_workspace and bool(authorized_workspace),
        "authorized_workspace_paths": authorized_workspace,
        "sensitive_changed": [key for key in changed_sensitive if key not in transient_sensitive],
        "transient_sensitive_changed": transient_sensitive,
    }


def snapshot(
    repository: Path | None,
    workspace: Path,
    excluded_root: Path,
    sandbox: Path,
    *,
    max_files: int = DEFAULT_SNAPSHOT_MAX_FILES,
    max_bytes: int = DEFAULT_SNAPSHOT_MAX_BYTES,
) -> dict[str, object]:
    outside, outside_warnings, outside_complete = outside_snapshot(
        repository,
        workspace,
        excluded_root,
        max_files=max_files,
        max_bytes=max_bytes,
    )
    sensitive, sensitive_warnings, sensitive_complete = sensitive_snapshot(
        workspace,
        excluded_root,
        sandbox,
        max_files=max_files,
        max_bytes=max_bytes,
    )
    combined = {f"workspace/{path}": record for path, record in outside.items()}
    combined.update({f"sensitive/{path}": record for path, record in sensitive.items()})
    return {
        "git_status": git_status(repository),
        "workspace_files": outside,
        "sensitive_files": sensitive,
        "outside_files": combined,
        "snapshot_warnings": outside_warnings + sensitive_warnings,
        "snapshot_complete": outside_complete and sensitive_complete,
        "snapshot_coverage": "complete" if outside_complete and sensitive_complete and not any("Skipped heavy directories" in warning for warning in outside_warnings) else "partial-by-policy" if outside_complete and sensitive_complete else "incomplete",
    }


def git_exclude_path(repository: Path) -> Path:
    result = subprocess.run(
        ["git", "-C", str(repository), "rev-parse", "--git-path", "info/exclude"],
        capture_output=True,
        text=True,
        check=True,
    )
    path = Path(result.stdout.strip())
    return (repository / path).resolve() if not path.is_absolute() else path.resolve()


def exclude_pattern(repository: Path, sandbox_root: Path) -> str:
    try:
        relative = sandbox_root.relative_to(repository)
    except ValueError as error:
        raise ValueError("sandbox root must be inside the repository for ignore management") from error
    return relative.as_posix().rstrip("/") + "/"


def add_exclude(repository: Path, sandbox_root: Path) -> tuple[bool, str]:
    exclude_path = git_exclude_path(repository)
    exclude_path.parent.mkdir(parents=True, exist_ok=True)
    current = exclude_path.read_text(encoding="utf-8") if exclude_path.exists() else ""
    lines = current.splitlines()
    marker = exclude_pattern(repository, sandbox_root)
    if marker in lines:
        return False, marker
    prefix = "" if not current or current.endswith(("\n", "\r")) else "\n"
    exclude_path.write_text(current + prefix + marker + "\n", encoding="utf-8")
    return True, marker


def remove_exclude_if_empty(repository: Path, sandbox_root: Path, marker: str | None = None) -> bool:
    if not sandbox_root.exists() or any(sandbox_root.iterdir()):
        return False
    exclude_path = git_exclude_path(repository)
    if not exclude_path.exists():
        return False
    lines = exclude_path.read_text(encoding="utf-8").splitlines()
    marker = marker or exclude_pattern(repository, sandbox_root)
    filtered = [line for line in lines if line.strip() != marker]
    if filtered == lines:
        return False
    exclude_path.write_text("\n".join(filtered) + ("\n" if filtered else ""), encoding="utf-8")
    return True


def exclusion_was_created(sandbox: Path) -> bool:
    marker = sandbox / ".exclude-managed"
    return marker.is_file() and marker.read_text(encoding="utf-8").strip() == "created"


def output_tree(root: Path) -> list[dict[str, object]]:
    result = []
    for path in sorted(root.rglob("*")):
        if (not path.is_file() and not path.is_symlink()) or path.name in {".exclude-managed", "DECISION"}:
            continue
        relative = path.relative_to(root)
        try:
            record = path_record(path)
        except OSError:
            continue
        result.append({"path": str(relative), "size": record["size"], "sha256": record["sha256"]})
    return result


def write_report(
    sandbox: Path,
    *,
    target: str,
    original_command: str,
    command: str,
    backend: str,
    backend_notes: list[str],
    network_mode: str,
    image: str | None,
    classification: str,
    findings: list[Finding],
    exit_code: int | None,
    before: dict[str, object],
    after: dict[str, object] | None,
    workspace: Path,
    assertion_scope: str,
    rw_paths: tuple[Path, ...] = (),
    metadata_change: str | None = None,
    warning: str | None = None,
    decision: str | None = None,
) -> None:
    report = [
        "# Sandbox Run Report",
        "",
        f"- Target: `{target}`",
        f"- Original command: `{original_command}`",
        f"- Expanded command: `{command}`",
        f"- Isolation backend: `{backend}`",
        f"- Backend probe: `{'; '.join(backend_notes)}`",
        f"- Network mode: `{network_mode}`",
        f"- Image: `{image or 'host process'}`",
        f"- Writable workspace paths: `{', '.join(str(path) for path in rw_paths) or 'none'}`",
        f"- Risk classification: **{classification}**",
        f"- Exit code: `{exit_code if exit_code is not None else 'not run'}`",
        f"- Decision: `{decision or 'pending'}`",
        "",
    ]
    if warning:
        report.extend([f"> Warning: {warning}", ""])
    if metadata_change:
        report.extend([f"- Local metadata change: {metadata_change}", ""])
    report.extend(["## Pre-flight findings", ""])
    if findings:
        report.extend(f"- **{item.severity}** `{item.category}` in `{item.path}` — {item.detail}" for item in findings)
    else:
        report.append("- None detected by the static scan.")
    report.extend(["", "## Workspace assertion", ""])
    if after is None:
        report.append("The command did not run, so no after-snapshot exists.")
    else:
        escaped_status = before["git_status"] != after["git_status"]
        allowed_workspace_paths = [str(path.relative_to(workspace).as_posix()) for path in rw_paths]
        differences = snapshot_differences(before, after, allowed_workspace_paths)
        escaped_workspace = bool(differences["workspace_changed"])
        sensitive_changed = bool(differences["sensitive_changed"])
        sensitive_enforced = backend == "none"
        escaped_sensitive = sensitive_enforced and sensitive_changed
        escaped_outside = escaped_workspace or escaped_sensitive
        transient_sensitive = differences["transient_sensitive_changed"]
        before_untracked = json.dumps(before["outside_files"], indent=2, sort_keys=True)
        after_untracked = json.dumps(after["outside_files"], indent=2, sort_keys=True)
        report.append(f"- Tracked status changed: `{escaped_status}`")
        report.append(f"- Workspace files changed: `{escaped_workspace}`")
        report.append(f"- Authorized writable paths changed: `{differences['authorized_workspace_changed']}`")
        if differences["authorized_workspace_paths"]:
            report.append(f"- Authorized workspace paths sampled: `{', '.join(differences['authorized_workspace_paths'])}`")
        sensitive_suffix = "" if sensitive_enforced else " (advisory under isolation; the boundary held, so this is not an escape finding)"
        report.append(f"- Sensitive sampled files changed: `{sensitive_changed}`{sensitive_suffix}")
        report.append(f"- Transient temp/history changes (informational): `{bool(transient_sensitive)}`")
        report.append(f"- Files outside the sandbox changed: `{escaped_outside}`")
        snapshot_complete = bool(before["snapshot_complete"] and after["snapshot_complete"])
        coverage_complete = snapshot_complete and before.get("snapshot_coverage", "complete") == "complete" and after.get("snapshot_coverage", "complete") == "complete"
        coverage_required = backend == "none"
        nothing_escaped = not escaped_status and not escaped_outside and (coverage_complete or not coverage_required)
        report.append(f"- Snapshot complete: `{snapshot_complete}`")
        report.append(f"- Snapshot coverage: `{before.get('snapshot_coverage', 'legacy/unspecified')} → {after.get('snapshot_coverage', 'legacy/unspecified')}`")
        report.append(f"- Snapshot coverage complete for assertion: `{coverage_complete}`")
        report.append(f"- Snapshot completeness required for assertion: `{coverage_required}`")
        report.append(f"- Nothing escaped: `{nothing_escaped}`")
        report.append(f"- Assertion scope: {assertion_scope}")
        for snapshot_warning in sorted(set(before["snapshot_warnings"] + after["snapshot_warnings"])):
            report.append(f"- Snapshot warning: {snapshot_warning}")
        if transient_sensitive:
            report.append(f"- Informational transient changes: `{', '.join(transient_sensitive)}`")
        if sensitive_changed and not sensitive_enforced:
            report.append(f"- Advisory sampled changes (informational): `{', '.join(differences['sensitive_changed'])}`")
        report.extend(["", "### Git status before", "", "```text", str(before["git_status"]), "```"])
        report.extend(["", "### Git status after", "", "```text", str(after["git_status"]), "```"])
        report.extend(["", "### Outside-workspace snapshot before", "", "```json", before_untracked, "```"])
        report.extend(["", "### Outside-workspace snapshot after", "", "```json", after_untracked, "```"])
    report.extend(["", "## Produced files", ""])
    tree = output_tree(sandbox)
    total_bytes = sum(int(item["size"]) for item in tree)
    report.append(f"Total produced bytes before this report: `{total_bytes}`")
    report.append("")
    if tree:
        report.extend(f"- `{item['path']}` — {item['size']} bytes — `{item['sha256']}`" for item in tree)
    else:
        report.append("- None")
    for stream_name in ("stdout.log", "stderr.log"):
        stream = sandbox / stream_name
        if stream.exists():
            lines = stream.read_text(encoding="utf-8", errors="replace").splitlines()
            report.extend(["", f"## {stream_name} tail", "", "```text", *lines[-80:], "```"])
    script = (SKILL_ROOT / "scripts" / "sandbox_run.py").resolve()
    sandbox_relative = sandbox.parent.relative_to(workspace)
    report.extend(
        [
            "",
            "## Cleanup",
            "",
            "The runner never deletes output automatically. Use one of these exact commands after review:",
            "",
            f"`python \"{script}\" decide keep --root \"{workspace}\" --sandbox-root \"{sandbox_relative}\" --slug \"{sandbox.name}\"`",
            f"`python \"{script}\" decide discard --root \"{workspace}\" --sandbox-root \"{sandbox_relative}\" --slug \"{sandbox.name}\"`",
            f"`python \"{script}\" decide promote --root \"{workspace}\" --sandbox-root \"{sandbox_relative}\" --slug \"{sandbox.name}\" --path <relative-path> --destination <new-path> [--path <relative-path> --destination <new-path>]`",
            "",
        ]
    )
    (sandbox / "REPORT.md").write_text("\n".join(report), encoding="utf-8")


def validate_slug(slug: str) -> None:
    if not SLUG_PATTERN.fullmatch(slug) or slug in {".", ".."}:
        raise ValueError("slug must contain only letters, digits, '.', '_' or '-' and cannot be a path")


def resolve_sandbox_root(workspace: Path, requested: str) -> Path:
    candidate = Path(requested)
    if candidate.is_absolute():
        raise ValueError("sandbox root must be relative to the resolved workspace")
    sandbox_root = (workspace / candidate).resolve()
    if sandbox_root == workspace or workspace not in sandbox_root.parents:
        raise ValueError("sandbox root must remain inside the resolved workspace")
    return sandbox_root


def probe_backend(backend: str) -> tuple[bool, str]:
    executable = shutil.which(backend)
    if not executable:
        return False, f"{backend} is not on PATH"
    if backend in {"docker", "podman"}:
        try:
            result = subprocess.run([executable, "info"], capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired) as error:
            return False, f"{backend} daemon probe failed: {error}"
        if result.returncode:
            detail = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "non-zero exit"
            return False, f"{backend} daemon unavailable: {detail}"
        return True, f"{backend} daemon is available"
    probe = [executable, "--version"]
    if backend == "bwrap":
        # `bwrap --version` succeeds on hosts where unprivileged user namespaces
        # are blocked (for example Ubuntu 24.04 AppArmor policy), so prove the
        # namespace setup the real runs depend on.
        probe = [executable, "--unshare-all", "--ro-bind", "/", "/", "true"]
    if backend == "sandbox-exec":
        probe = [executable, "-p", "(version 1) (allow default)", "/usr/bin/true"]
    try:
        result = subprocess.run(probe, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"{backend} probe failed: {error}"
    if result.returncode == 0:
        return True, f"{backend} is available"
    last_line = (result.stderr or "").strip().splitlines()[-1:]
    return False, f"{backend} probe failed" + (f": {last_line[0]}" if last_line else "")


def select_backend(requested: str) -> tuple[str, list[str]]:
    if requested == "none":
        return "none", ["none selected explicitly; execution is detection-only and not an OS isolation boundary"]
    candidates = (requested,) if requested != "auto" else ("docker", "podman", "bwrap", "sandbox-exec")
    diagnostics: list[str] = []
    for candidate in candidates:
        available, detail = probe_backend(candidate)
        diagnostics.append(detail)
        if available:
            return candidate, diagnostics
        if requested != "auto":
            raise RuntimeError(detail)
    return "none", diagnostics + ["no isolation backend is available"]


def command_runtime(command: str) -> str | None:
    patterns = (
        ("python", r"(?<![\w.-])python(?:3(?:\.\d+)?)?(?=\s|$)"),
        ("node", r"(?<![\w.-])(?:node|npm|npx|pnpm|yarn)(?=\s|$)"),
        ("rust", r"(?<![\w.-])(?:cargo|rustc)(?=\s|$)"),
        ("golang", r"(?<![\w.-])go(?=\s|$)"),
    )
    for runtime, pattern in patterns:
        if re.search(pattern, command, re.IGNORECASE):
            return runtime
    return None


def resolve_image(workspace: Path, override: str | None, command: str | None = None) -> str:
    if override:
        return override
    runtime = command_runtime(command or "")
    if runtime:
        return PINNED_IMAGES[runtime]
    runtimes = []
    if (workspace / "pyproject.toml").is_file() or list(workspace.glob("requirements*.txt")):
        runtimes.append("python")
    if (workspace / "package.json").is_file():
        runtimes.append("node")
    if (workspace / "Cargo.toml").is_file():
        runtimes.append("rust")
    if (workspace / "go.mod").is_file():
        runtimes.append("golang")
    if len(runtimes) > 1:
        raise ValueError(f"workspace has multiple language markers ({', '.join(runtimes)}); pass --image or use a command with an explicit interpreter")
    if runtimes:
        return PINNED_IMAGES[runtimes[0]]
    return DEFAULT_IMAGE


def image_available(backend: str, image: str) -> bool:
    try:
        result = subprocess.run([backend, "image", "inspect", image], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def resolve_rw_paths(workspace: Path, requested: Iterable[str], sandbox: Path | None = None) -> tuple[Path, ...]:
    resolved: list[Path] = []
    for raw_path in requested:
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = workspace / candidate
        candidate = candidate.resolve()
        if candidate == workspace or workspace not in candidate.parents:
            raise ValueError(f"--rw-path must stay inside the workspace: {raw_path}")
        if sandbox and (candidate == sandbox or sandbox in candidate.parents):
            raise ValueError(f"--rw-path cannot include the sandbox itself: {raw_path}")
        if not candidate.exists():
            raise ValueError(f"--rw-path must name an existing file or directory: {raw_path}")
        if candidate not in resolved:
            resolved.append(candidate)
    return tuple(resolved)


def container_mount(source: Path, destination: str, read_only: bool) -> str:
    value = f"type=bind,source={source.as_posix()},target={destination}"
    return f"{value},readonly" if read_only else value


def container_command(command: str, mounts: list[Mount], config: IsolationConfig, network: bool) -> list[str]:
    arguments = [config.backend, "run", "--rm", "--init", "--network", "bridge" if network else "none"]
    arguments += ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    arguments += ["--pids-limit", str(config.pids_limit), "--memory", config.memory, "--cpus", config.cpus]
    if config.read_only_root:
        arguments += ["--read-only", "--tmpfs", "/tmp"]
    for mount in mounts:
        arguments += ["--mount", container_mount(mount.source, mount.destination, mount.read_only)]
    if os.name != "nt" and hasattr(os, "getuid") and hasattr(os, "getgid"):
        arguments += ["--user", f"{os.getuid()}:{os.getgid()}"]
    arguments += [
        "--workdir", "/sandbox",
        "--env", "SANDBOX_PREVIEW_DIR=/sandbox",
        "--env", "SANDBOX_PREVIEW_WORKSPACE=/workspace",
        "--env", "HOME=/tmp",
        config.image,
        "/bin/sh",
        "-lc",
        command,
    ]
    return arguments


def bwrap_command(command: str, mounts: list[Mount], config: IsolationConfig, network: bool) -> list[str]:
    arguments = [config.backend, "--die-with-parent", "--unshare-all", "--new-session", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    if network:
        arguments.append("--share-net")
    for system_root in ("/bin", "/sbin", "/lib", "/lib64", "/usr"):
        if Path(system_root).exists():
            arguments += ["--ro-bind", system_root, system_root]
    # Interpreters need the dynamic-linker cache and user/group lookups; bind
    # only those files (read-only), never all of /etc. Name resolution and CA
    # certificates are added only when the run is allowed network access.
    etc_paths = BWRAP_ETC_PATHS + (BWRAP_ETC_NETWORK_PATHS if network else ())
    for etc_path in etc_paths:
        if Path(etc_path).exists():
            arguments += ["--ro-bind", etc_path, etc_path]
    for mount in mounts:
        arguments += ["--bind" if not mount.read_only else "--ro-bind", str(mount.source), mount.destination]
    arguments += ["--chdir", "/sandbox", "--setenv", "SANDBOX_PREVIEW_DIR", "/sandbox", "--setenv", "SANDBOX_PREVIEW_WORKSPACE", "/workspace", "--setenv", "HOME", "/tmp", "/bin/sh", "-lc", command]
    return arguments


def sandbox_exec_profile(mounts: list[Mount], network: bool) -> str:
    rules = [
        "(version 1)",
        "(deny default)",
        "(allow process*)",
        "(allow process-exec (subpath '/bin'))",
        "(allow process-exec (subpath '/usr/bin'))",
        "(allow process-exec (subpath '/usr/local/bin'))",
        "(allow file-read* (subpath '/bin'))",
        "(allow file-read* (subpath '/lib'))",
        "(allow file-read* (subpath '/lib64'))",
        "(allow file-read* (subpath '/usr'))",
        "(allow file-read* (subpath '/usr/local'))",
        "(allow file-read* (subpath '/System/Library'))",
        "(allow file-read* (subpath '/etc'))",
    ]
    for mount in mounts:
        escaped = str(mount.source).replace("\\", "\\\\").replace("'", "\\'")
        rules.append(f"(allow file-read* (subpath '{escaped}'))")
        if not mount.read_only:
            rules.append(f"(allow file-write* (subpath '{escaped}'))")
    if network:
        rules.append("(allow network*)")
    return " ".join(rules)


def _terminate_process(process: subprocess.Popen[object], grace_seconds: float = 2.0) -> None:
    """Stop the command and its descendants before a final snapshot."""
    try:
        if os.name == "nt" and process.pid:
            # ``shell=True`` starts cmd.exe, which can outlive a plain
            # ``process.terminate()`` call. Kill the whole tree so timeout
            # and Ctrl-C cannot leave the reviewed command running.
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        elif os.name != "nt" and process.pid:
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
        process.wait(timeout=grace_seconds)
        return
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        if os.name == "nt" and process.pid:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        elif os.name != "nt" and process.pid:
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
        process.wait(timeout=grace_seconds)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _run_process(
    invocation: str | list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    stdout: object,
    stderr: object,
    timeout: int,
    shell: bool = False,
) -> subprocess.CompletedProcess:
    popen_options = {
        "cwd": cwd,
        "env": env,
        "shell": shell,
        "stdout": stdout,
        "stderr": stderr,
        "start_new_session": os.name != "nt",
    }
    if os.name == "nt":
        popen_options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    process = subprocess.Popen(invocation, **popen_options)
    try:
        process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_process(process)
        process.communicate()
        raise
    except KeyboardInterrupt:
        _terminate_process(process)
        process.communicate()
        raise
    return subprocess.CompletedProcess(invocation, process.returncode)


def run_isolated(
    command: str,
    mounts: list[Mount],
    network: bool,
    config: IsolationConfig,
    *,
    stdout: object,
    stderr: object,
    timeout: int,
) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    if config.backend == "none":
        environment["SANDBOX_PREVIEW_DIR"] = str(config.sandbox)
        environment["SANDBOX_PREVIEW_WORKSPACE"] = str(config.workspace)
        return _run_process(command, cwd=config.sandbox, env=environment, shell=True, stdout=stdout, stderr=stderr, timeout=timeout)
    if config.backend in {"docker", "podman"}:
        arguments = container_command(command, mounts, config, network)
    elif config.backend == "bwrap":
        arguments = bwrap_command(command, mounts, config, network)
    elif config.backend == "sandbox-exec":
        arguments = [config.backend, "-p", sandbox_exec_profile(mounts, network), "/bin/sh", "-lc", command]
    else:
        raise ValueError(f"unsupported isolation backend: {config.backend}")
    if config.backend == "sandbox-exec":
        environment["SANDBOX_PREVIEW_DIR"] = str(config.sandbox)
        environment["SANDBOX_PREVIEW_WORKSPACE"] = str(config.workspace)
        return _run_process(arguments, cwd=config.sandbox, env=environment, stdout=stdout, stderr=stderr, timeout=timeout)
    return _run_process(arguments, cwd=config.workspace, env=environment, stdout=stdout, stderr=stderr, timeout=timeout)


def run_sandbox(args: argparse.Namespace) -> int:
    original_root = Path(args.root).resolve()
    workspace, repository, warning = resolve_workspace(original_root)
    target = None
    target_label = args.target or "<command>"
    if args.target:
        candidate = Path(args.target)
        if not candidate.is_absolute():
            candidate = (original_root / candidate).resolve()
        if candidate.exists():
            target = candidate
            target_label = str(candidate)
    validate_slug(args.slug)
    try:
        sandbox_root = resolve_sandbox_root(workspace, args.sandbox_root)
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 2
    requested_sandbox = sandbox_root / args.slug
    if requested_sandbox.is_symlink():
        print(f"sandbox slug cannot be a symlink: {requested_sandbox}", file=sys.stderr)
        return 2
    if requested_sandbox.exists() and not requested_sandbox.is_dir():
        print(f"sandbox slug path is not a directory: {requested_sandbox}", file=sys.stderr)
        return 2
    sandbox = requested_sandbox.resolve()
    if sandbox_root not in sandbox.parents:
        print(f"sandbox slug escaped sandbox root: {requested_sandbox}", file=sys.stderr)
        return 2
    if sandbox.exists() and any(sandbox.iterdir()):
        print(f"refusing to reuse non-empty sandbox: {sandbox}", file=sys.stderr)
        return 2

    findings = preflight(target, args.command)
    risk = classify(findings)
    backend, backend_notes = select_backend(args.isolation)
    image = resolve_image(workspace, args.image, args.command) if backend in {"docker", "podman"} else None
    print(f"pre-flight classification: {risk}")
    print(f"isolation backend: {backend}")
    for note in backend_notes:
        print(f"- {note}")
    if warning:
        print(f"warning: {warning}")
    if findings:
        for finding in findings:
            print(f"- {finding.severity} {finding.category}: {finding.path} — {finding.detail}")
    else:
        print("- no findings")
    if backend in {"docker", "podman"} and image and not image_available(backend, image):
        backend_notes.append(f"image {image} is not available locally; pull it explicitly before retrying")
        print(f"container image is not available locally: {image}; no image was pulled", file=sys.stderr)
        return 2
    if risk == "refuse":
        print("sandbox run refused; remove the destructive operation and rerun", file=sys.stderr)
        return 2
    if backend == "none" and not args.allow_unsandboxed:
        print("no isolation backend is available; rerun with --isolation none --allow-unsandboxed after reviewing the detection-only warning", file=sys.stderr)
        return 3
    if not args.approve:
        print("nothing was run; pass --approve after reviewing the findings", file=sys.stderr)
        return 3

    if args.timeout <= 0 or args.pids_limit <= 0 or args.snapshot_max_files <= 0 or args.snapshot_max_bytes <= 0:
        print("timeout, pids limit, and snapshot caps must be positive", file=sys.stderr)
        return 2
    rw_paths = resolve_rw_paths(workspace, args.rw_path, sandbox)
    network_finding = any(finding.category == "network" for finding in findings)
    network_enabled = bool(args.approve_network and network_finding)
    if args.approve_network and not network_finding:
        backend_notes.append("note: --approve-network was supplied, but the scan found no network operation; network remains disabled")
    sandbox_root.mkdir(parents=True, exist_ok=True)
    sandbox.mkdir(parents=True, exist_ok=True)
    managed_exclude = False
    exclude_marker = None
    if repository:
        managed_exclude, exclude_marker = add_exclude(repository, sandbox_root)
        (sandbox / ".exclude-managed").write_text("created\n" if managed_exclude else "existing\n", encoding="utf-8")
    before = snapshot(
        repository,
        workspace,
        sandbox_root,
        sandbox,
        max_files=args.snapshot_max_files,
        max_bytes=args.snapshot_max_bytes,
    )
    container_paths = backend in {"docker", "podman", "bwrap"}
    sandbox_token = "/sandbox" if container_paths else str(sandbox)
    workspace_token = "/workspace" if container_paths else str(workspace)
    expanded_command = args.command.replace("{sandbox}", sandbox_token).replace("{workspace}", workspace_token)
    mounts = [Mount(workspace, "/workspace", True)]
    mounts.extend(
        Mount(path, f"/workspace/{path.relative_to(workspace).as_posix()}", False)
        for path in rw_paths
    )
    mounts.append(Mount(sandbox, "/sandbox", False))
    config = IsolationConfig(
        backend=backend,
        image=image or "",
        workspace=workspace,
        sandbox=sandbox,
        read_only_root=not args.writable_root,
        pids_limit=args.pids_limit,
        memory=args.memory,
        cpus=args.cpus,
        approve_network=args.approve_network,
        rw_paths=rw_paths,
    )
    network_mode = (
        "host (unrestricted; detection-only)" if backend == "none"
        else "bridge" if network_enabled and backend in {"docker", "podman"}
        else "approved (policy-enabled)" if network_enabled
        else "none"
    )
    assertion_scope = f"{backend} isolation plus host-side workspace and sensitive-root defense-in-depth snapshots."
    if backend == "none":
        assertion_scope = "Detection-only host execution with unrestricted host networking; workspace and sampled sensitive-root snapshots provide defense-in-depth only."
    metadata_change = None
    if repository:
        metadata_change = (
            f"added `{exclude_marker}` to Git's info/exclude, managed by this run"
            if managed_exclude
            else f"reused the existing `{exclude_marker}` entry in Git's info/exclude"
        )
    interrupted = False
    stdout_path = sandbox / "stdout.log"
    stderr_path = sandbox / "stderr.log"
    exit_code: int | None = None
    try:
        with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open("w", encoding="utf-8") as stderr:
            result = run_isolated(
                expanded_command,
                mounts,
                network_enabled,
                config,
                stdout=stdout,
                stderr=stderr,
                timeout=args.timeout,
            )
        exit_code = result.returncode
    except subprocess.TimeoutExpired:
        exit_code = 124
        with stderr_path.open("a", encoding="utf-8") as stream:
            stream.write("sandbox run timed out; command process group was terminated\n")
    except KeyboardInterrupt:
        interrupted = True
        exit_code = 130
        try:
            with stderr_path.open("a", encoding="utf-8") as stream:
                stream.write("sandbox run interrupted; command process group was terminated\n")
        except OSError:
            pass
    except OSError as error:
        exit_code = 127
        try:
            stderr_path.write_text(f"sandbox run could not start command: {error}\n", encoding="utf-8")
        except OSError:
            pass
    if interrupted:
        warning = "interrupted by the user; the command process group was terminated before completion"
    after = snapshot(
        repository,
        workspace,
        sandbox_root,
        sandbox,
        max_files=args.snapshot_max_files,
        max_bytes=args.snapshot_max_bytes,
    )
    allowed_workspace_paths = [str(path.relative_to(workspace).as_posix()) for path in rw_paths]
    differences = snapshot_differences(before, after, allowed_workspace_paths)
    escaped_status = before["git_status"] != after["git_status"]
    escaped_workspace = bool(differences["workspace_changed"])
    # Under an isolation backend the boundary is primary containment (no home
    # mounts, policy-denied writes), so sampled sensitive-root changes are
    # ambient churn and advisory; `none` mode still asserts them.
    escaped_sensitive = backend == "none" and bool(differences["sensitive_changed"])
    coverage_complete = (
        before.get("snapshot_coverage", "complete") == "complete"
        and after.get("snapshot_coverage", "complete") == "complete"
    )
    incomplete = not before["snapshot_complete"] or not after["snapshot_complete"] or not coverage_complete
    escaped = escaped_status or escaped_workspace or escaped_sensitive or (backend == "none" and incomplete)
    if backend == "none":
        if incomplete:
            scope_status = "Snapshot coverage was incomplete"
        elif escaped_status or escaped_workspace:
            scope_status = "Changes detected within the workspace outside the sandbox"
        elif escaped_sensitive:
            scope_status = "Changes detected in sampled sensitive roots outside the workspace"
        elif differences["transient_sensitive_changed"]:
            scope_status = "No assertable changes detected; transient temp/history churn is informational"
        else:
            scope_status = "No changes detected within the workspace outside the sandbox"
        assertion_scope = f"{scope_status}; paths outside the workspace tree are not monitored in none mode."
    try:
        write_report(
            sandbox,
            target=target_label,
            original_command=args.command,
            command=expanded_command,
            backend=backend,
            backend_notes=backend_notes,
            network_mode=network_mode,
            image=image,
            classification=risk,
            findings=findings,
            exit_code=exit_code,
            before=before,
            after=after,
            workspace=workspace,
            assertion_scope=assertion_scope,
            rw_paths=rw_paths,
            metadata_change=metadata_change,
            warning=warning,
        )
    except OSError as error:
        print(f"sandbox report could not be written: {error}", file=sys.stderr)
        print(f"sandbox={sandbox}")
        print(f"exit_code={exit_code}")
        return 5
    print(f"sandbox={sandbox}")
    print(f"backend={backend}")
    print(f"network_mode={network_mode}")
    print(f"exit_code={exit_code}")
    print(f"nothing_escaped={not escaped}")
    print(f"assertion_scope={assertion_scope}")
    print(f"report={sandbox / 'REPORT.md'}")
    if interrupted:
        return 130
    if escaped:
        return 4
    return 1 if exit_code else 0


def find_sandbox(args: argparse.Namespace) -> tuple[Path, Path | None, Path]:
    root = Path(args.root).resolve()
    workspace, repository, _warning = resolve_workspace(root)
    sandbox_root = resolve_sandbox_root(workspace, args.sandbox_root)
    validate_slug(args.slug)
    requested_sandbox = sandbox_root / args.slug
    if requested_sandbox.is_symlink():
        raise ValueError(f"sandbox slug cannot be a symlink: {requested_sandbox}")
    sandbox = requested_sandbox.resolve()
    if not sandbox.is_dir():
        raise ValueError(f"sandbox does not exist: {sandbox}")
    if sandbox_root not in sandbox.parents:
        raise ValueError("sandbox path escaped sandbox root")
    return workspace, repository, sandbox


def decide_sandbox(args: argparse.Namespace) -> int:
    try:
        workspace, repository, sandbox = find_sandbox(args)
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 2
    if args.decision == "keep":
        report = sandbox / "REPORT.md"
        if report.exists():
            content = report.read_text(encoding="utf-8")
            content = re.sub(r"^- Decision: `[^`]*`$", "- Decision: `keep`", content, count=1, flags=re.MULTILINE)
            report.write_text(content, encoding="utf-8")
        (sandbox / "DECISION").write_text("keep\n", encoding="utf-8")
        print(f"kept {sandbox}")
        return 0
    if args.decision == "discard":
        managed_exclude = exclusion_was_created(sandbox)
        shutil.rmtree(sandbox)
        if repository and managed_exclude:
            remove_exclude_if_empty(repository, sandbox.parent)
        print(f"discarded {sandbox}")
        return 0
    paths = args.path or []
    destinations = args.destination or []
    if not paths or not destinations or len(paths) != len(destinations):
        print("promote requires matching repeated --path and --destination pairs", file=sys.stderr)
        return 2
    promotions: list[tuple[Path, Path]] = []
    for raw_path, raw_destination in zip(paths, destinations):
        source = (sandbox / raw_path).resolve()
        if sandbox not in source.parents or source == sandbox:
            print(f"promotion source must remain inside the sandbox: {raw_path}", file=sys.stderr)
            return 2
        if not source.exists():
            print(f"promotion source does not exist: {source}", file=sys.stderr)
            return 2
        destination = Path(raw_destination)
        if not destination.is_absolute():
            destination = workspace / destination
        destination = destination.resolve()
        if destination == workspace or workspace not in destination.parents:
            print(f"promotion destination must remain inside the workspace: {raw_destination}", file=sys.stderr)
            return 2
        if destination == sandbox or sandbox in destination.parents:
            print(f"promotion destination cannot be inside the sandbox being discarded: {raw_destination}", file=sys.stderr)
            return 2
        if destination.exists():
            print(f"refusing to overwrite existing destination: {destination}", file=sys.stderr)
            return 2
        if any(
            destination == existing_destination
            or destination in existing_destination.parents
            or existing_destination in destination.parents
            for _, existing_destination in promotions
        ):
            print(f"refusing overlapping promotion destination: {destination}", file=sys.stderr)
            return 2
        if any(source == existing_source or source in existing_source.parents or existing_source in source.parents for existing_source, _ in promotions):
            print("promotion paths may not overlap", file=sys.stderr)
            return 2
        promotions.append((source, destination))
    managed_exclude = exclusion_was_created(sandbox)
    created_parents: list[Path] = []
    moved: list[tuple[Path, Path]] = []

    def recover_promotion(error: Exception, phase: str) -> int:
        rollback_failed = False
        for source, destination in reversed(moved):
            try:
                if destination.exists() and not source.exists():
                    source.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(destination), str(source))
            except OSError:
                rollback_failed = True
        for directory in reversed(created_parents):
            try:
                directory.rmdir()
            except OSError:
                pass
        try:
            sandbox.mkdir(parents=True, exist_ok=True)
            (sandbox / "PROMOTION-RECOVERY.md").write_text(
                "# Promotion recovery\n\n"
                f"- Failed phase: `{phase}`\n"
                f"- Error: `{error}`\n"
                f"- Rollback complete: `{not rollback_failed}`\n"
                f"- Moved paths considered: `{', '.join(str(destination) for _, destination in moved) or 'none'}`\n"
                "- Recovery: inspect this report, restore any path listed above that remains, "
                "and remove the managed Git exclude only after the sandbox is empty.\n",
                encoding="utf-8",
            )
        except OSError:
            pass
        detail = "rollback was incomplete" if rollback_failed else "moved sources were restored"
        print(f"promotion {phase} failed; {detail}: {error}", file=sys.stderr)
        return 2

    try:
        for _source, destination in promotions:
            missing: list[Path] = []
            parent = destination.parent
            while not parent.exists():
                missing.append(parent)
                parent = parent.parent
            if not parent.is_dir():
                raise OSError(f"promotion parent is not a directory: {parent}")
            for directory in reversed(missing):
                directory.mkdir()
                created_parents.append(directory)
        for source, destination in promotions:
            shutil.move(str(source), str(destination))
            moved.append((source, destination))
    except (OSError, shutil.Error) as error:
        return recover_promotion(error, "move")
    try:
        shutil.rmtree(sandbox)
    except (OSError, shutil.Error) as error:
        return recover_promotion(error, "sandbox cleanup")
    if repository and managed_exclude:
        try:
            remove_exclude_if_empty(repository, sandbox.parent)
        except (OSError, shutil.Error) as error:
            return recover_promotion(error, "Git exclude cleanup")
    print(f"promoted {len(promotions)} path(s)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    run = subparsers.add_parser("run", help="scan and run an arbitrary operation in a new sandbox")
    run.add_argument("--target", help="optional file or directory to scan; may also be a descriptive label")
    run.add_argument("--slug", required=True, help="single-directory output name")
    run.add_argument("--command", required=True, help="shell command; use {sandbox} for output and {workspace} for project reads")
    run.add_argument("--root", default=".", help="workspace root (defaults to the current directory)")
    run.add_argument("--sandbox-root", default=DEFAULT_SANDBOX_ROOT, help="sandbox directory relative to the workspace")
    run.add_argument("--timeout", type=int, default=900, help="maximum command duration in seconds")
    run.add_argument("--isolation", choices=("auto", "docker", "podman", "bwrap", "sandbox-exec", "none"), default="auto", help="isolation backend (default: auto; none requires --allow-unsandboxed)")
    run.add_argument("--allow-unsandboxed", action="store_true", help="authorize the detection-only host-process fallback")
    run.add_argument("--image", help="container image override; the runner never pulls images automatically")
    run.add_argument("--approve-network", action="store_true", help="allow network only when the scan found a network operation")
    run.add_argument("--rw-path", action="append", default=[], help="named existing workspace path to mount read-write in an isolated backend")
    run.add_argument("--pids-limit", type=int, default=256, help="container process limit")
    run.add_argument("--memory", default="1g", help="container memory limit")
    run.add_argument("--cpus", default="2", help="container CPU limit")
    run.add_argument("--writable-root", action="store_true", help="disable the container read-only root filesystem")
    run.add_argument("--snapshot-max-files", type=int, default=DEFAULT_SNAPSHOT_MAX_FILES, help="maximum files hashed per snapshot")
    run.add_argument("--snapshot-max-bytes", type=int, default=DEFAULT_SNAPSHOT_MAX_BYTES, help="maximum bytes hashed per snapshot")
    run.add_argument("--approve", action="store_true", help="confirm the reviewed scan and allow execution")
    run.set_defaults(function=run_sandbox)

    decide = subparsers.add_parser("decide", help="explicitly keep, discard, or promote a completed sandbox run")
    decide.add_argument("decision", choices=("keep", "discard", "promote"))
    decide.add_argument("--slug", required=True)
    decide.add_argument("--root", default=".")
    decide.add_argument("--sandbox-root", default=DEFAULT_SANDBOX_ROOT)
    decide.add_argument("--path", action="append", help="file or directory inside the sandbox to promote; repeat with --destination")
    decide.add_argument("--destination", action="append", help="new destination path for the corresponding promoted output")
    decide.set_defaults(function=decide_sandbox)
    return parser


def main() -> int:
    try:
        args = build_parser().parse_args()
        return args.function(args)
    except KeyboardInterrupt:
        return 130
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
