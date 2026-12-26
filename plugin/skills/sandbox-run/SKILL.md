---
name: sandbox-run
description: Run an arbitrary operation inside an inspectable sandbox with a pre-flight risk scan, workspace escape assertion, report, and explicit keep/discard/promote decision. Use when the user asks to sandbox, preview, or dry-run a command, script, skill, codegen step, or migration without touching the real workspace.
license: Apache-2.0
---

# Sandbox Run

Run an arbitrary operation in `.sandbox/<slug>/`, show the risk scan before
execution, and record what changed and what was produced.

## Isolation ladder

The helper selects the first available backend in this order:

1. Docker — writable sandbox bind, read-only workspace bind, network disabled,
   dropped capabilities, no-new-privileges, read-only root filesystem, `/tmp`
   tmpfs, PID/memory/CPU limits, and host UID/GID on Unix.
2. Podman — the same container contract.
3. `bwrap` on Linux or `sandbox-exec` on macOS — read-only workspace and
   writable sandbox with the platform's userspace policy boundary.
4. `none` — the host-process detection path, only after the explicit
   `--allow-unsandboxed` flag. It runs from the sandbox and monitors the
   workspace plus sampled sensitive roots, but cannot prove what happens
   outside those paths.

`auto` never silently pulls an image. Container runs show the resolved,
digest-pinned image and stop if it is not already local. Use `--isolation` to
select a backend explicitly, `--image` to override the image, `--rw-path` for
named existing workspace paths that need write access, and
`--approve-network` only after the scan has found a network operation.
The command interpreter is preferred when selecting a container image; if a
workspace has multiple language markers and the command is ambiguous, pass an
explicit `--image`.

## Workflow

1. Resolve the workspace at the nearest enclosing Git repository or package
   root. In a non-Git workspace, keep the selected `--sandbox-root` in that
   workspace and warn that no ignore rule is added automatically. If a
   monorepo has multiple plausible package roots, require the user to choose
   `--root`. Git worktrees use Git's resolved `info/exclude` path; only the
   selected sandbox root is managed.
2. Run the pre-flight scan over the exact command and, when supplied, the
   target file or directory. Classify findings as `safe`, `confirm`, or
   `refuse`; explain each finding before any command runs. Refuse Git history
   mutation, destructive deletion, privilege escalation, and equivalent
   irreversible mutations. Network, package installation, environment/system
   changes, writes, and moves require explicit approval.
3. Get explicit approval immediately before setup and execution. Use the
   bundled helper rather than recreating the snapshots by hand:

   ```bash
   python sandbox-run/scripts/sandbox_run.py run \
     --target tools/render.py \
     --slug checkout-preview \
     --command 'python -B /workspace/tools/render.py --output "{sandbox}/checkout.html"' \
     --approve
   ```

   `--target` is optional; it is only a scan hint and may be a descriptive
   label when no local file exists. `{sandbox}` is replaced with the exact
   output directory and `SANDBOX_PREVIEW_DIR` is also exported. Direct every
   expected output and destination there.
4. The helper snapshots Git status plus path/size/SHA-256 data for files outside
   the sandbox, or a capped, skip-list-aware outside-file snapshot in a non-Git
   workspace. It also samples home dotfiles, sandbox siblings, workspace-parent
   entries, and temporary-directory entries. Workspace files are always
   asserted. Temporary-directory manifests, dotfile history churn, sandbox
   siblings, workspace-parent entries, and known churning app-state dotfiles
   (for example `.claude.json`) are recorded as informational and do not by
   themselves mark an escape; other sampled sensitive-root changes are asserted
   in `none` mode and reported as advisory under an isolation backend, where
   the boundary itself is the containment. It runs with CWD `/sandbox` in an
   isolated backend (or the host sandbox in `none` mode), writes stdout/stderr
   and `REPORT.md` inside the sandbox, then asserts that no tracked or
   outside-file change escaped.
5. Review the report and choose one explicit disposition. The helper never
   deletes output automatically:

   ```bash
   python sandbox-run/scripts/sandbox_run.py decide keep --slug checkout-preview
   python sandbox-run/scripts/sandbox_run.py decide discard --slug checkout-preview
   python sandbox-run/scripts/sandbox_run.py decide promote --slug checkout-preview \
     --path checkout.html --destination examples/checkout.html \
     --path self-check.json --destination reports/self-check.json
   ```

   `promote` refuses to overwrite an existing destination, moves only the
   selected path, rejects destinations inside the sandbox being discarded and
   overlapping move trees, and discards the remaining sandbox after the
   explicit choice. A failed multi-path promotion rolls selected moves back
   before returning an error.

An incomplete host snapshot is a failed assertion in `none` mode. With Docker,
Podman, bwrap, or sandbox-exec, snapshot completeness and sampled sensitive-root
changes are advisory because the isolation boundary is the primary containment
mechanism; the report still records every coverage warning and advisory change.
`--rw-path` names an existing workspace path
intentionally writable by an isolated backend; those changes are expected
inputs to review, while all other workspace files remain asserted. On macOS,
the deny-default `sandbox-exec` profile
is often too strict for arbitrary real commands, so inspect failures and use a
container or a more suitable backend when available.

Read `references/workflow.md` for the command contract, the full option table,
root resolution, risk categories, and worked examples. Read `references/report.md` when reviewing
the generated evidence or explaining an escape finding.
