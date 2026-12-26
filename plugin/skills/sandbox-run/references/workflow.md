# Sandbox-run workflow

## Command contract

The helper is `scripts/sandbox_run.py`.

```text
run [--target <file-or-directory-or-label>] --slug <name> --command <shell-command>
    [--root <workspace>] [--sandbox-root <relative-dir>]
    [--timeout <seconds>] [--isolation auto|docker|podman|bwrap|sandbox-exec|none]
    [--image <image>] [--rw-path <workspace-path>] [--approve-network]
    [--approve] [--allow-unsandboxed]

decide keep|discard|promote --slug <name>
    [--root <workspace>] [--sandbox-root <relative-dir>]
    [--path <sandbox-relative-path> --destination <new-path>] ...
```

`run` is target-agnostic and refuses a non-empty existing slug. It resolves the
nearest enclosing Git repository or package root, creates
`<sandbox-root>/<slug>/` there, and adds only that selected root to Git's
resolved `info/exclude` path in a Git worktree. The exclude entry is removed
only after an explicit discard or promote leaves the selected root empty.
Outside Git, it uses the resolved workspace, reports that
the sandbox is not ignored automatically, and does not edit Git metadata. Use
`--root` when a monorepo has an ambiguous package root.

Use `{sandbox}` in the command when a tool accepts an output path. The helper
also sets `SANDBOX_PREVIEW_DIR` to the same path. In Docker, Podman, and bwrap
runs it expands to `/sandbox`; `{workspace}` expands to `/workspace`. In
`none` and macOS `sandbox-exec` runs both expand to host paths. The process CWD
is always the sandbox. A command that cannot direct its outputs into the
sandbox should be treated as a `confirm` finding and reviewed carefully before
approval.

`--target` is optional. When it names an existing file or directory, supported
source and documentation files are scanned for the same risk patterns as the
command. Otherwise it is recorded as a label only; the command remains the
operation being reviewed.

## Options

Every option accepted by `run` and `decide`; `tests/test_sandbox_run.py`
fails when this table and the parser drift apart.

| Option | Command | Default | Meaning |
| --- | --- | --- | --- |
| `--slug` | run, decide | required | Single-directory output name under the sandbox root. |
| `--command` | run | required | Shell command; `{sandbox}` is the output directory, `{workspace}` the project. |
| `--target` | run | none | File or directory to scan for risk patterns; may be a descriptive label. |
| `--root` | run, decide | `.` | Workspace root; use it when a monorepo has several package roots. |
| `--sandbox-root` | run, decide | `.sandbox` | Sandbox directory relative to the workspace. |
| `--timeout` | run | 900 | Maximum command duration in seconds; the process group is then terminated. |
| `--isolation` | run | `auto` | `auto`, `docker`, `podman`, `bwrap`, `sandbox-exec`, or `none`. |
| `--allow-unsandboxed` | run | off | Authorizes the detection-only `none` fallback. |
| `--image` | run | pinned per interpreter | Container image override; never pulled automatically. |
| `--approve-network` | run | off | Enables network only when the scan found a network operation. |
| `--rw-path` | run | none | Existing workspace sub-path mounted read-write in an isolated backend; repeatable. |
| `--pids-limit` | run | 256 | Container process limit. |
| `--memory` | run | `1g` | Container memory limit. |
| `--cpus` | run | `2` | Container CPU limit. |
| `--writable-root` | run | off | Disables the container's read-only root filesystem. |
| `--snapshot-max-files` | run | 5000 | Maximum files hashed per before/after snapshot. |
| `--snapshot-max-bytes` | run | 100000000 | Maximum bytes hashed per snapshot. |
| `--approve` | run | off | Confirms the reviewed scan and allows execution. |
| `decision` (`keep`, `discard`, `promote`) | decide | required | The explicit disposition; nothing is deleted automatically. |
| `--path` | decide | none | File or directory inside the sandbox to promote; repeat with `--destination`. |
| `--destination` | decide | none | New destination for the corresponding promoted output. |

## Risk classification

| Class | Meaning | Runner behavior |
| --- | --- | --- |
| `safe` | No known network, package, environment, Git-mutation, deletion, move, or write pattern was found. | Still requires `--approve` because execution mutates the sandbox and excludes it from Git. |
| `confirm` | Network access, package installation, environment/system changes, shell execution, writes, or moves may occur. | Print the findings and wait for explicit `--approve`. |
| `refuse` | Git mutation, destructive deletion, privilege escalation, or equivalent irreversible mutation is present. | Do not execute; remove the operation from the command or target workflow. |

The scan is intentionally conservative and heuristic. It is a review aid, not
a replacement for OS isolation, a container, or a permissions boundary.

## Backend ladder and image policy

`--isolation auto` probes Docker with `docker info`, then Podman, bwrap, and
macOS `sandbox-exec`. Docker and Podman use a read-only workspace mount and a
writable sandbox mount; bwrap and sandbox-exec apply the corresponding
userspace path policy; the bwrap probe runs a real namespace setup, so a host
that blocks unprivileged user namespaces (for example Ubuntu 24.04 AppArmor
without `kernel.apparmor_restrict_unprivileged_userns=0`) is reported as
unavailable instead of failing mid-run, and bwrap binds only the dynamic-linker
and user-lookup files of `/etc` (plus name-resolution files when network is
approved). Container defaults also drop all capabilities, enable
no-new-privileges, make the root filesystem read-only, mount a `/tmp` tmpfs,
and apply PID, memory, and CPU limits. `--rw-path` adds only named existing
workspace sub-paths as read-write mounts and requires the normal explicit
approval.

If no backend is available, `none` is refused unless the caller supplies
`--allow-unsandboxed`. That path is detection-only: it runs from the sandbox,
checks the workspace and sampled sensitive roots, and explicitly reports that
paths outside the workspace tree are not monitored. Network is `none` by
default in isolated backends; `--approve-network` can enable it only when the
pre-flight scan found a network operation. The reported network mode is
`none`, `bridge` (Docker/Podman), `approved (policy-enabled)`
(bwrap/sandbox-exec with approved network), or `host (unrestricted;
detection-only)` for `none`. Containers run with `HOME=/tmp` and a `/tmp`
tmpfs so package-style commands fail on their real constraint instead of a
missing home directory. Images are resolved from the
workspace command interpreter first, then from a single unambiguous runtime
marker, pinned in [`images.md`](images.md), and never pulled silently. An
ambiguous polyglot workspace requires `--image`. If `--approve-network` is
passed without a network finding, the runner records that networking remained
disabled. On macOS, the deny-default `sandbox-exec` profile is often too strict
for arbitrary commands; prefer a container or another suitable backend when
available.

## Exit codes and interruption

`run` exits `0` when the command succeeded and nothing escaped, `1` when the
command failed but nothing escaped, `2` for refusals and usage errors, `3`
when approval is missing, `4` when an escape was detected, `5` when the
evidence report could not be written, and `130` when the run was interrupted
(Ctrl-C): the command process group is terminated first, then the
after-snapshot and report are still produced. `decide` exits `0` on success
and `2` on refusal or mismatched promotion arguments.

## Examples

Code generation can redirect its generated file into the sandbox:

```bash
python sandbox-run/scripts/sandbox_run.py run \
  --target tools/generate.py --slug generated-client \
  --command 'python -B /workspace/tools/generate.py --output "{sandbox}/client.py"'
```

A data-migration dry run can keep its SQL plan and logs together:

```bash
python sandbox-run/scripts/sandbox_run.py run \
  --target migrations/2026_09_add_status.sql --slug status-migration \
  --command 'python -B /workspace/tools/plan_migration.py --input /workspace/migrations/2026_09_add_status.sql --plan "{sandbox}/plan.sql" --log "{sandbox}/migration.log"'
```
