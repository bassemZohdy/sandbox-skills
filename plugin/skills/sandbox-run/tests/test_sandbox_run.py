#!/usr/bin/env python3
"""Regression checks for sandbox-run risk, snapshots, and backends."""

from __future__ import annotations

import importlib.util
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "sandbox-run" / "scripts" / "sandbox_run.py"
SPEC = importlib.util.spec_from_file_location("sandbox_run", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


class SandboxRunTests(unittest.TestCase):
    def skip_or_fail(self, reason: str) -> None:
        """Backend contract tests skip locally but must run where CI requires them."""
        if os.environ.get("REQUIRE_SANDBOX_BACKENDS") == "1":
            self.fail(f"REQUIRE_SANDBOX_BACKENDS=1 but the backend is unavailable: {reason}")
        self.skipTest(reason)

    def test_clean_command_is_safe(self) -> None:
        self.assertEqual(MODULE.classify(MODULE.preflight(None, "python app.py")), "safe")

    def test_arbitrary_target_does_not_require_skill_metadata(self) -> None:
        self.assertEqual(MODULE.classify(MODULE.preflight(ROOT.parents[1] / ".claude-plugin" / "marketplace.json", "node tool.mjs")), "safe")

    def test_write_and_network_require_confirmation(self) -> None:
        findings = MODULE.scan_text("fetch('https://example.test'); write_text('out')", "command")
        self.assertEqual(MODULE.classify(findings), "confirm")
        self.assertEqual({finding.category for finding in findings}, {"network", "external-write"})

    def test_git_publish_and_recursive_delete_are_refused(self) -> None:
        findings = MODULE.scan_text("git push origin main; rm -rf output", "command")
        self.assertEqual(MODULE.classify(findings), "refuse")
        self.assertEqual({finding.category for finding in findings}, {"git-mutation", "destructive-delete"})

    def test_sudo_is_refused(self) -> None:
        self.assertEqual(MODULE.classify(MODULE.scan_text("sudo python migrate.py", "command")), "refuse")

    def test_git_options_and_gh_mutations_are_refused(self) -> None:
        for command in (
            "git -C /other/repo push --force",
            "git --git-dir=/other/.git config user.email x",
            "git --work-tree=/other -C /other/repo commit -am x",
        ):
            with self.subTest(command=command):
                self.assertEqual(MODULE.classify(MODULE.scan_text(command, "command")), "refuse")
        for command in ("gh pr merge 123", "gh release create v1", "gh repo delete owner/repo", "gh issue close 123"):
            with self.subTest(command=command):
                self.assertEqual(MODULE.classify(MODULE.scan_text(command, "command")), "refuse")

    def test_extensionless_targets_are_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "Makefile"
            target.write_text("git -C /other/repo push origin main\n", encoding="utf-8")
            self.assertEqual(MODULE.classify(MODULE.preflight(target, "make")), "refuse")

    def test_container_defaults_are_hardened_and_network_is_off(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "run"
            sandbox.mkdir(parents=True)
            config = MODULE.IsolationConfig("docker", MODULE.PINNED_IMAGES["python"], workspace, sandbox)
            arguments = MODULE.container_command(
                "python -c 'print(1)'",
                [MODULE.Mount(workspace, "/workspace", True), MODULE.Mount(sandbox, "/sandbox", False)],
                config,
                False,
            )
            joined = " ".join(arguments)
            for expected in ("--network none", "--init", "--cap-drop ALL", "no-new-privileges", "--read-only", "--tmpfs /tmp", "--pids-limit 256", "--memory 1g", "--cpus 2", "--workdir /sandbox"):
                self.assertIn(expected, joined)
            self.assertIn("@sha256:", config.image)

    def test_non_git_snapshot_captures_only_files_outside_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            outside = workspace / "input.txt"
            outside.write_text("before", encoding="utf-8")
            sandbox_root = workspace / ".sandbox"
            sandbox_root.mkdir()
            (sandbox_root / "run").mkdir()
            (sandbox_root / "run" / "output.txt").write_text("inside", encoding="utf-8")

            snapshot = MODULE.snapshot(None, workspace, sandbox_root, sandbox_root / "run")

            workspace_files = {
                key.removeprefix("workspace/")
                for key in snapshot["outside_files"]
                if key.startswith("workspace/")
            }
            self.assertEqual(workspace_files, {"input.txt"})

    def test_git_snapshot_hashes_content_even_when_a_path_stays_the_same(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox_root = workspace / ".sandbox"
            sandbox = sandbox_root / "run"
            sandbox.mkdir(parents=True)
            tracked_like = workspace / "tracked.txt"
            tracked_like.write_text("before", encoding="utf-8")
            before, _warnings, complete = MODULE.outside_snapshot(
                workspace, workspace, sandbox_root, max_files=100, max_bytes=1_000
            )
            self.assertTrue(complete)
            tracked_like.write_text("after", encoding="utf-8")
            after, _warnings, complete = MODULE.outside_snapshot(
                workspace, workspace, sandbox_root, max_files=100, max_bytes=1_000
            )
            self.assertTrue(complete)
            self.assertNotEqual(before["tracked.txt"]["sha256"], after["tracked.txt"]["sha256"])

    def test_non_git_snapshot_skips_heavy_dirs_and_reports_caps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "node_modules").mkdir()
            (workspace / "node_modules" / "ignored.bin").write_bytes(b"x" * 100)
            (workspace / "tracked.txt").write_text("tracked", encoding="utf-8")
            snapshot, warnings, complete = MODULE.filesystem_snapshot(
                workspace,
                workspace / ".sandbox",
                max_files=1,
                max_bytes=1_000,
            )
            self.assertEqual(set(snapshot), {"tracked.txt"})
            self.assertTrue(complete)
            self.assertTrue(any("heavy directories" in warning for warning in warnings))

            (workspace / "second.txt").write_text("second", encoding="utf-8")
            _, warnings, complete = MODULE.filesystem_snapshot(
                workspace,
                workspace / ".sandbox",
                max_files=1,
                max_bytes=1_000,
            )
            self.assertFalse(complete)
            self.assertTrue(any("file cap" in warning for warning in warnings))

    def test_tracked_file_inside_policy_excluded_directory_is_still_captured(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            subprocess.run(["git", "init", "-q", str(repository)], check=True)
            tracked = repository / "build" / "generated.txt"
            tracked.parent.mkdir()
            tracked.write_text("tracked", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "build/generated.txt"], check=True)
            snapshot, warnings, complete = MODULE.outside_snapshot(repository, repository, repository / ".sandbox", max_files=100, max_bytes=10000)
            self.assertTrue(complete)
            self.assertEqual(snapshot[str(Path("build") / "generated.txt")]["type"], "file")
            self.assertTrue(any("heavy directories" in warning for warning in warnings))

    def test_containerfile_python_digest_matches_pinned_image(self) -> None:
        first_line = (ROOT / "sandbox-run" / "Containerfile").read_text(encoding="utf-8").splitlines()[0]
        self.assertIn(MODULE.PINNED_IMAGES["python"], first_line)

    def test_sensitive_enumeration_error_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "run"
            sandbox.mkdir(parents=True)
            with patch.object(Path, "iterdir", side_effect=PermissionError("denied")):
                _snapshot, warnings, complete = MODULE.sensitive_snapshot(
                    workspace, sandbox.parent, sandbox, max_files=100, max_bytes=10000
                )
            self.assertFalse(complete)
            self.assertTrue(any("Could not snapshot" in warning or "Skipped unreadable" in warning for warning in warnings))

    def test_custom_sandbox_root_uses_git_exclude_path_and_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            subprocess.run(["git", "init", "-q", str(repository)], check=True)
            sandbox_root = repository / "review" / "sandboxes"
            created, marker = MODULE.add_exclude(repository, sandbox_root)
            self.assertTrue(created)
            self.assertEqual(marker, "review/sandboxes/")
            exclude = MODULE.git_exclude_path(repository)
            self.assertIn(marker, exclude.read_text(encoding="utf-8"))
            sandbox_root.mkdir(parents=True)
            self.assertTrue(MODULE.remove_exclude_if_empty(repository, sandbox_root, marker))
            self.assertNotIn(marker, exclude.read_text(encoding="utf-8"))

    def test_transient_temp_and_history_churn_is_not_an_escape(self) -> None:
        before = {
            "workspace_files": {},
            "sensitive_files": {
                "temp/entries-manifest": {"sha256": "before"},
                "home-dotfiles/.bash_history": {"sha256": "before"},
                "home-dotfiles/.gitconfig": {"sha256": "same"},
            },
        }
        after = {
            "workspace_files": {},
            "sensitive_files": {
                "temp/entries-manifest": {"sha256": "after"},
                "home-dotfiles/.bash_history": {"sha256": "after"},
                "home-dotfiles/.gitconfig": {"sha256": "same"},
            },
        }
        differences = MODULE.snapshot_differences(before, after)
        self.assertFalse(differences["workspace_changed"])
        self.assertEqual(differences["sensitive_changed"], [])
        self.assertEqual(set(differences["transient_sensitive_changed"]), {"temp/entries-manifest", "home-dotfiles/.bash_history"})

    def test_approved_writes_are_separate_from_adjacent_unauthorized_writes(self) -> None:
        before = {"workspace_files": {"approved/result.json": {"sha256": "a"}, "neighbor.txt": {"sha256": "a"}}, "sensitive_files": {}}
        after = {"workspace_files": {"approved/result.json": {"sha256": "b"}, "neighbor.txt": {"sha256": "b"}}, "sensitive_files": {}}
        differences = MODULE.snapshot_differences(before, after, ["approved"])
        self.assertTrue(differences["authorized_workspace_changed"])
        self.assertEqual(differences["authorized_workspace_paths"], ["approved/result.json"])
        self.assertTrue(differences["workspace_changed"])
        clean_after = {"workspace_files": {"approved/result.json": {"sha256": "b"}, "neighbor.txt": {"sha256": "a"}}, "sensitive_files": {}}
        clean_differences = MODULE.snapshot_differences(before, clean_after, ["approved"])
        self.assertTrue(clean_differences["authorized_workspace_changed"])
        self.assertFalse(clean_differences["workspace_changed"])

    def test_sensitive_root_change_has_separate_report_scope(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary) / "sandbox"
            sandbox.mkdir()
            unchanged = {"git_status": "", "workspace_files": {}, "sensitive_files": {"home-dotfiles/.gitconfig": {"sha256": "same"}}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True}
            changed = {"git_status": "", "workspace_files": {}, "sensitive_files": {"home-dotfiles/.gitconfig": {"sha256": "changed"}}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True}
            MODULE.write_report(
                sandbox,
                target="command",
                original_command="echo hi",
                command="echo hi",
                backend="none",
                backend_notes=["none selected explicitly"],
                network_mode="none",
                image=None,
                classification="safe",
                findings=[],
                exit_code=0,
                before=unchanged,
                after=changed,
                workspace=Path(temporary),
                assertion_scope="Changes detected in sampled sensitive roots outside the workspace",
            )
            report = (sandbox / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("Sensitive sampled files changed: `True`", report)
            self.assertIn("sampled sensitive roots outside the workspace", report)

    def test_snapshot_failure_marks_coverage_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "input.txt").write_text("input", encoding="utf-8")
            with patch.object(MODULE, "path_record", side_effect=OSError("vanished")):
                _snapshot, warnings, complete = MODULE.filesystem_snapshot(
                    workspace, workspace / ".sandbox", max_files=100, max_bytes=1_000
                )
            self.assertFalse(complete)
            self.assertTrue(any("Could not hash" in warning for warning in warnings))

    def test_incomplete_isolated_snapshot_is_advisory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary) / "sandbox"
            sandbox.mkdir()
            incomplete = {"git_status": "", "workspace_files": {}, "sensitive_files": {}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": False}
            MODULE.write_report(
                sandbox,
                target="command",
                original_command="echo hi",
                command="echo hi",
                backend="docker",
                backend_notes=["docker daemon is available"],
                network_mode="none",
                image=MODULE.PINNED_IMAGES["python"],
                classification="safe",
                findings=[],
                exit_code=0,
                before=incomplete,
                after=incomplete,
                workspace=Path(temporary),
                assertion_scope="docker isolation",
            )
            report = (sandbox / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("Snapshot completeness required for assertion: `False`", report)
            self.assertIn("Nothing escaped: `True`", report)

    def test_image_selection_prefers_command_interpreter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "package.json").write_text("{}", encoding="utf-8")
            self.assertEqual(MODULE.resolve_image(workspace, None, "python -B tools/check.py"), MODULE.PINNED_IMAGES["python"])
            (workspace / "pyproject.toml").write_text("[project]\nname='fixture'\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                MODULE.resolve_image(workspace, None, "sh -lc 'echo ambiguous'")

    def test_unavailable_explicit_backend_returns_clean_exit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            argv = ["sandbox_run.py", "run", "--root", temporary, "--slug", "backend-missing", "--command", "echo hi", "--isolation", "docker"]
            stderr = io.StringIO()
            with patch.object(sys, "argv", argv), patch.object(MODULE, "select_backend", side_effect=RuntimeError("docker daemon unavailable")), redirect_stderr(stderr):
                result = MODULE.main()
            self.assertEqual(result, 2)
            self.assertIn("docker daemon unavailable", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_symlinked_slug_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox_root = workspace / ".sandbox"
            sandbox_root.mkdir()
            outside = workspace.parent / "outside-sandbox"
            outside.mkdir()
            try:
                try:
                    (sandbox_root / "escape").symlink_to(outside, target_is_directory=True)
                except OSError as error:
                    if os.name == "nt" and getattr(error, "winerror", None) == 1314:
                        self.skipTest("creating directory symlinks requires SeCreateSymbolicLinkPrivilege")
                    raise
                argv = ["sandbox_run.py", "run", "--root", temporary, "--slug", "escape", "--command", "true", "--isolation", "none", "--allow-unsandboxed", "--approve"]
                with patch.object(sys, "argv", argv), redirect_stderr(io.StringIO()):
                    self.assertEqual(MODULE.main(), 2)
            finally:
                outside.rmdir()

    def test_promotion_rejects_sandbox_destination_and_overlapping_destinations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "multi"
            sandbox.mkdir(parents=True)
            (sandbox / "one.txt").write_text("one", encoding="utf-8")
            (sandbox / "two.txt").write_text("two", encoding="utf-8")
            args = SimpleNamespace(
                decision="promote", root=str(workspace), sandbox_root=".sandbox", slug="multi",
                path=["one.txt"], destination=[".sandbox/multi/promoted.txt"],
            )
            with redirect_stderr(io.StringIO()):
                self.assertEqual(MODULE.decide_sandbox(args), 2)
            self.assertTrue((sandbox / "one.txt").exists())

            args.path = ["one.txt", "two.txt"]
            args.destination = ["out", "out/two.txt"]
            with redirect_stderr(io.StringIO()):
                self.assertEqual(MODULE.decide_sandbox(args), 2)
            self.assertTrue((sandbox / "two.txt").exists())

    def test_timeout_terminates_descendants_before_returning(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "run"
            sandbox.mkdir(parents=True)
            config = MODULE.IsolationConfig("none", "", workspace, sandbox)
            output = sandbox / "late.txt"
            code = f"import time; time.sleep(2); open({str(output)!r}, 'w').write('late')"
            arguments = [sys.executable, "-c", code]
            command = subprocess.list2cmdline(arguments) if os.name == "nt" else shlex.join(arguments)
            with tempfile.TemporaryFile(mode="w+") as stdout, tempfile.TemporaryFile(mode="w+") as stderr:
                with self.assertRaises(subprocess.TimeoutExpired):
                    MODULE.run_isolated(command, [], False, config, stdout=stdout, stderr=stderr, timeout=1)
            time.sleep(2.2)
            self.assertFalse(output.exists())

    def test_report_names_backend(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary) / "sandbox"
            sandbox.mkdir()
            MODULE.write_report(
                sandbox,
                target="command",
                original_command="echo hi",
                command="echo hi",
                backend="none",
                backend_notes=["none selected explicitly"],
                network_mode="host (unrestricted; detection-only)",
                image=None,
                classification="safe",
                findings=[],
                exit_code=0,
                before={"git_status": "", "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True},
                after={"git_status": "", "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True},
                workspace=Path(temporary),
                assertion_scope="test scope",
            )
            report = (sandbox / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("Isolation backend: `none`", report)
            self.assertIn("host (unrestricted; detection-only)", report)

    def test_self_deleting_sandbox_reports_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            argv = [
                "sandbox_run.py", "run", "--root", temporary, "--slug", "self-delete",
                "--command", "echo hi", "--isolation", "none", "--allow-unsandboxed", "--approve",
                "--snapshot-max-files", "100000", "--snapshot-max-bytes", "1000000000",
            ]
            stdout = io.StringIO()
            stderr = io.StringIO()
            original_snapshot = MODULE.snapshot
            calls = {"count": 0}

            def snapshot_then_remove(*args, **kwargs):
                value = original_snapshot(*args, **kwargs)
                calls["count"] += 1
                if calls["count"] == 2:
                    shutil.rmtree(args[3])
                return value

            with patch.object(sys, "argv", argv), patch.object(MODULE, "snapshot", side_effect=snapshot_then_remove), redirect_stdout(stdout), redirect_stderr(stderr):
                result = MODULE.main()
            self.assertEqual(result, 5)
            self.assertIn("sandbox report could not be written", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_promote_supports_multiple_selected_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "multi"
            sandbox.mkdir(parents=True)
            (sandbox / "one.txt").write_text("one", encoding="utf-8")
            (sandbox / "two.txt").write_text("two", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                result = MODULE.decide_sandbox(SimpleNamespace(
                    decision="promote",
                    root=str(workspace),
                    sandbox_root=".sandbox",
                    slug="multi",
                    path=["one.txt", "two.txt"],
                    destination=["out/one.txt", "out/two.txt"],
                ))
            self.assertEqual(result, 0)
            self.assertEqual((workspace / "out/one.txt").read_text(encoding="utf-8"), "one")
            self.assertEqual((workspace / "out/two.txt").read_text(encoding="utf-8"), "two")

    def test_promotion_exclusion_cleanup_failure_restores_sources_and_leaves_recovery_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            subprocess.run(["git", "init", "-q", str(workspace)], check=True)
            sandbox = workspace / ".sandbox" / "recover"
            sandbox.mkdir(parents=True)
            source = sandbox / "result.txt"
            source.write_text("result", encoding="utf-8")
            (sandbox / ".exclude-managed").write_text("created\n", encoding="utf-8")
            args = SimpleNamespace(
                decision="promote", root=str(workspace), sandbox_root=".sandbox", slug="recover",
                path=["result.txt"], destination=["out/result.txt"],
            )
            with patch.object(MODULE, "remove_exclude_if_empty", side_effect=OSError("exclude locked")), redirect_stderr(io.StringIO()):
                result = MODULE.decide_sandbox(args)
            self.assertEqual(result, 2)
            self.assertTrue(source.exists())
            self.assertFalse((workspace / "out/result.txt").exists())
            recovery = sandbox / "PROMOTION-RECOVERY.md"
            self.assertTrue(recovery.exists())
            self.assertIn("Git exclude cleanup", recovery.read_text(encoding="utf-8"))

    def test_sandbox_exec_profile_escapes_paths_and_toggles_network_explicitly(self) -> None:
        source = Path("C:/workspace/it's-a\\path")
        mounts = [MODULE.Mount(source, "/workspace", True), MODULE.Mount(Path("C:/sandbox"), "/sandbox", False)]
        denied = MODULE.sandbox_exec_profile(mounts, False)
        allowed = MODULE.sandbox_exec_profile(mounts, True)
        escaped_source = str(source).replace("\\", "\\\\").replace("'", "\\'")
        self.assertIn(f"(allow file-read* (subpath '{escaped_source}'))", denied)
        self.assertNotIn("(allow network*)", denied)
        self.assertIn("(allow network*)", allowed)

    def test_docker_or_podman_smoke_when_available(self) -> None:
        backend = next((candidate for candidate in ("docker", "podman") if MODULE.probe_backend(candidate)[0]), None)
        if backend is None:
            self.skip_or_fail("Docker and Podman daemons are unavailable")
        image = MODULE.PINNED_IMAGES["python"]
        if not MODULE.image_available(backend, image):
            self.skip_or_fail(f"{image} is not available locally; tests never pull images")
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "backend-test"
            sandbox.mkdir(parents=True)
            config = MODULE.IsolationConfig(backend, image, workspace, sandbox)
            mounts = [MODULE.Mount(workspace, "/workspace", True), MODULE.Mount(sandbox, "/sandbox", False)]
            blocked_network = (
                "python -c \"import socket,sys; s=socket.socket(); s.settimeout(1); "
                "\ntry: s.connect(('1.1.1.1',80)); sys.exit(1)\nexcept OSError: sys.exit(0)\""
            )
            with tempfile.TemporaryFile(mode="w+") as stdout, tempfile.TemporaryFile(mode="w+") as stderr:
                network_result = MODULE.run_isolated(blocked_network, mounts, False, config, stdout=stdout, stderr=stderr, timeout=15)
            self.assertEqual(network_result.returncode, 0)
            parent_write = "python -c \"from pathlib import Path; Path('/workspace/../escaped.txt').write_text('bad')\""
            with tempfile.TemporaryFile(mode="w+") as stdout, tempfile.TemporaryFile(mode="w+") as stderr:
                MODULE.run_isolated(parent_write, mounts, False, config, stdout=stdout, stderr=stderr, timeout=15)
            self.assertFalse((workspace.parent / "escaped.txt").exists())


    def test_sibling_parent_and_app_state_churn_is_informational(self) -> None:
        before = {
            "workspace_files": {},
            "sensitive_files": {
                "sandbox-siblings/other-run": {"sha256": "before"},
                "workspace-parent/other-project": {"sha256": "before"},
                "home-dotfiles/.claude.json": {"sha256": "before"},
            },
        }
        after = {
            "workspace_files": {},
            "sensitive_files": {
                "sandbox-siblings/other-run": {"sha256": "after"},
                "workspace-parent/other-project": {"sha256": "after"},
                "home-dotfiles/.claude.json": {"sha256": "after"},
            },
        }
        differences = MODULE.snapshot_differences(before, after)
        self.assertEqual(differences["sensitive_changed"], [])
        self.assertEqual(len(differences["transient_sensitive_changed"]), 3)

    def test_isolated_sensitive_change_is_advisory_not_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary) / "sandbox"
            sandbox.mkdir()
            unchanged = {"git_status": "", "workspace_files": {}, "sensitive_files": {"home-dotfiles/.gitconfig": {"sha256": "same"}}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True}
            changed = {"git_status": "", "workspace_files": {}, "sensitive_files": {"home-dotfiles/.gitconfig": {"sha256": "changed"}}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True}
            MODULE.write_report(
                sandbox,
                target="command",
                original_command="echo hi",
                command="echo hi",
                backend="docker",
                backend_notes=["docker daemon is available"],
                network_mode="none",
                image=None,
                classification="safe",
                findings=[],
                exit_code=0,
                before=unchanged,
                after=changed,
                workspace=Path(temporary),
                assertion_scope="docker isolation",
            )
            report = (sandbox / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("Sensitive sampled files changed: `True` (advisory under isolation", report)
            self.assertIn("Advisory sampled changes (informational)", report)
            self.assertIn("Nothing escaped: `True`", report)

    def test_none_mode_sensitive_change_still_fails_assertion(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sandbox = Path(temporary) / "sandbox"
            sandbox.mkdir()
            unchanged = {"git_status": "", "workspace_files": {}, "sensitive_files": {"home-dotfiles/.gitconfig": {"sha256": "same"}}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True}
            changed = {"git_status": "", "workspace_files": {}, "sensitive_files": {"home-dotfiles/.gitconfig": {"sha256": "changed"}}, "outside_files": {}, "snapshot_warnings": [], "snapshot_complete": True}
            MODULE.write_report(
                sandbox,
                target="command",
                original_command="echo hi",
                command="echo hi",
                backend="none",
                backend_notes=["none selected explicitly"],
                network_mode="host (unrestricted; detection-only)",
                image=None,
                classification="safe",
                findings=[],
                exit_code=0,
                before=unchanged,
                after=changed,
                workspace=Path(temporary),
                assertion_scope="detection only",
            )
            report = (sandbox / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("Sensitive sampled files changed: `True`", report)
            self.assertNotIn("advisory under isolation", report)
            self.assertIn("Nothing escaped: `False`", report)

    def test_slug_path_occupied_by_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sandbox_root = Path(temporary) / ".sandbox"
            sandbox_root.mkdir()
            (sandbox_root / "occupied").write_text("file", encoding="utf-8")
            argv = ["sandbox_run.py", "run", "--root", temporary, "--slug", "occupied", "--command", "true", "--isolation", "none", "--allow-unsandboxed", "--approve"]
            stderr = io.StringIO()
            with patch.object(sys, "argv", argv), redirect_stderr(stderr):
                result = MODULE.main()
            self.assertEqual(result, 2)
            self.assertIn("not a directory", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_interrupted_run_reports_and_returns_130(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            argv = [
                "sandbox_run.py", "run", "--root", temporary, "--slug", "interrupted",
                "--command", "echo hi", "--isolation", "none", "--allow-unsandboxed", "--approve",
                "--snapshot-max-files", "100000", "--snapshot-max-bytes", "1000000000",
            ]
            with patch.object(sys, "argv", argv), \
                 patch.object(MODULE, "run_isolated", side_effect=KeyboardInterrupt), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                result = MODULE.main()
            self.assertEqual(result, 130)
            sandbox = Path(temporary) / ".sandbox" / "interrupted"
            report = (sandbox / "REPORT.md").read_text(encoding="utf-8")
            self.assertIn("interrupted by the user", report)
            self.assertIn("Exit code: `130`", report)

    def test_interrupt_terminates_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "late.txt"
            code = f"import time; time.sleep(5); open({str(marker)!r}, 'w').write('late')"
            arguments = [sys.executable, "-c", code]
            command = subprocess.list2cmdline(arguments) if os.name == "nt" else shlex.join(arguments)
            calls = {"count": 0}
            original_communicate = subprocess.Popen.communicate

            def interrupted_first(self, *args, **kwargs):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise KeyboardInterrupt
                return original_communicate(self, *args, **kwargs)

            with patch.object(subprocess.Popen, "communicate", autospec=True, side_effect=interrupted_first):
                with self.assertRaises(KeyboardInterrupt):
                    MODULE._run_process(
                        command,
                        cwd=Path(temporary),
                        env=dict(os.environ),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=30,
                        shell=True,
                    )
            time.sleep(0.3)
            self.assertFalse(marker.exists())

    def test_sandbox_exec_network_mode_is_reported_when_approved(self) -> None:
        if shutil.which("sandbox-exec") is None:
            self.skipTest("sandbox-exec is unavailable")
        available, detail = MODULE.probe_backend("sandbox-exec")
        if not available:
            self.skipTest(detail)
        with tempfile.TemporaryDirectory() as temporary:
            argv = [
                "sandbox_run.py", "run", "--root", temporary, "--slug", "netmode",
                "--command", "curl -sI https://example.invalid", "--isolation", "sandbox-exec",
                "--approve-network", "--approve",
            ]
            stdout = io.StringIO()
            with patch.object(sys, "argv", argv), redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                MODULE.main()
            self.assertIn("network_mode=approved (policy-enabled)", stdout.getvalue())


    def test_bwrap_command_binds_minimal_system_paths_and_network_only_when_approved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            sandbox = workspace / ".sandbox" / "shape"
            sandbox.mkdir(parents=True)
            config = MODULE.IsolationConfig("bwrap", "", workspace, sandbox)
            mounts = [MODULE.Mount(workspace, "/workspace", True), MODULE.Mount(sandbox, "/sandbox", False)]
            offline = MODULE.bwrap_command("true", mounts, config, False)
            online = MODULE.bwrap_command("true", mounts, config, True)
        self.assertIn("--unshare-all", offline)
        self.assertNotIn("--share-net", offline)
        self.assertIn("--share-net", online)
        bound = [offline[index + 1] for index, argument in enumerate(offline) if argument == "--ro-bind"]
        self.assertNotIn("/etc", bound, "the whole of /etc must never be bound")
        for path in MODULE.BWRAP_ETC_NETWORK_PATHS:
            self.assertNotIn(path, offline, "name-resolution paths are only for network-approved runs")
        for path in MODULE.BWRAP_ETC_PATHS:
            if Path(path).exists():
                self.assertIn(path, offline)

    def test_bwrap_probe_requires_working_namespaces(self) -> None:
        completed = subprocess.CompletedProcess(["bwrap"], 1, stdout="", stderr="bwrap: No permissions to create new namespace")
        with patch.object(shutil, "which", return_value="/usr/bin/bwrap"), patch.object(subprocess, "run", return_value=completed) as run:
            available, detail = MODULE.probe_backend("bwrap")
        self.assertFalse(available)
        self.assertIn("No permissions to create new namespace", detail)
        self.assertIn("--unshare-all", run.call_args.args[0])

    def test_bwrap_contract_when_available(self) -> None:
        available, detail = MODULE.probe_backend("bwrap")
        if not available:
            self.skip_or_fail(detail)
        script = chr(10).join([
            "import pathlib, socket, sys",
            "assert pathlib.Path('/workspace/input.txt').read_text() == 'data'",
            "pathlib.Path('/sandbox/out.txt').write_text('ok')",
            "try:",
            "    pathlib.Path('/workspace/escaped.txt').write_text('bad'); sys.exit(2)",
            "except OSError:",
            "    pass",
            "probe = socket.socket(); probe.settimeout(1)",
            "try:",
            "    probe.connect(('1.1.1.1', 80)); sys.exit(3)",
            "except OSError:",
            "    pass",
        ])
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "input.txt").write_text("data", encoding="utf-8")
            sandbox = workspace / ".sandbox" / "bwrap-test"
            sandbox.mkdir(parents=True)
            config = MODULE.IsolationConfig("bwrap", "", workspace, sandbox)
            mounts = [MODULE.Mount(workspace, "/workspace", True), MODULE.Mount(sandbox, "/sandbox", False)]
            with tempfile.TemporaryFile(mode="w+") as stdout, tempfile.TemporaryFile(mode="w+") as stderr:
                result = MODULE.run_isolated(shlex.join(["python3", "-c", script]), mounts, False, config, stdout=stdout, stderr=stderr, timeout=60)
                stderr.seek(0)
                diagnostics = stderr.read()
            self.assertEqual(result.returncode, 0, diagnostics)
            self.assertEqual((sandbox / "out.txt").read_text(encoding="utf-8"), "ok")
            self.assertFalse((workspace / "escaped.txt").exists())

    def test_every_run_and_decide_option_is_documented(self) -> None:
        parser = MODULE.build_parser()
        subparsers = next(action for action in parser._actions if getattr(action, "choices", None) and "run" in action.choices)
        reference = (Path(__file__).resolve().parents[1] / "references" / "workflow.md").read_text(encoding="utf-8")
        start = reference.index("## Options")
        table = reference[start:reference.index("## ", start + 3)]
        for name in ("run", "decide"):
            for action in subparsers.choices[name]._actions:
                for option in action.option_strings:
                    if option in ("-h", "--help"):
                        continue
                    with self.subTest(command=name, option=option):
                        self.assertIn("`" + option + "`", table)


if __name__ == "__main__":
    unittest.main()
