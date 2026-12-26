# sandbox-run

Run an arbitrary operation in an inspectable `.sandbox/<slug>/` directory
before its outputs are promoted into the repository or another destination.
The helper adds a pre-flight risk scan, a before/after workspace assertion, a
file tree with hashes, and an explicit output decision.

- **Skill directory:** [`sandbox-run/`](../plugin/skills/sandbox-run/)
- **Entry file:** [`SKILL.md`](../plugin/skills/sandbox-run/SKILL.md)
- **Helper:** [`scripts/sandbox_run.py`](../plugin/skills/sandbox-run/scripts/sandbox_run.py)
- **Image policy:** [`references/images.md`](../plugin/skills/sandbox-run/references/images.md)

## 1. When this skill applies

Use it for requests such as “sandbox this,” “try this without touching my
repo,” “preview this generation,” or “dry-run this workflow.” It accepts any
command, with an optional file/directory target used only as a scan hint; it
does not require a skill layout.

## 2. Isolation and run modes

`--isolation auto` probes Docker, Podman, bwrap, and macOS `sandbox-exec` in
that order. Docker/Podman provide the strongest default boundary: the sandbox
is writable, the workspace is read-only, network is disabled, and the root
filesystem is read-only with resource limits. bwrap and sandbox-exec provide
their platform path policy. If no backend is available, the `none` host
process path requires `--allow-unsandboxed` and reports that it is detection
only; paths outside the workspace tree are not monitored in that mode.

Container images are selected from workspace markers and pinned in
[`references/images.md`](../plugin/skills/sandbox-run/references/images.md). They must
already be local; the runner never pulls silently. Use `--rw-path` only for a
named existing workspace sub-path that needs writes, and use
`--approve-network` only when the scan has found a network operation.
The command interpreter is preferred for image selection; ambiguous polyglot
workspaces require an explicit `--image`.

## 3. Run a preview

```bash
python sandbox-run/scripts/sandbox_run.py run \
  --target tools/render.py \
  --slug checkout-preview \
  --command 'python -B /workspace/tools/render.py --output "{sandbox}/checkout.html"'
```

The command prints the risk classification and findings without running until
`--approve` is supplied. After approval, use the exact same command with
`--approve`; `{sandbox}` expands to `.sandbox/checkout-preview/` and the
`SANDBOX_PREVIEW_DIR` environment variable is exported. In isolated backends,
`{sandbox}` is `/sandbox` and `{workspace}` is `/workspace`; the workspace is
the nearest enclosing Git repository or package root. Pass `--root` when a
monorepo is ambiguous. A non-Git workspace is used in place and explicitly
warned because no ignore rule is added automatically.

Every `run` and `decide` option, with its default, is listed in the option table
of [`references/workflow.md`](../plugin/skills/sandbox-run/references/workflow.md#options); a
test fails when that table and the command-line parser drift apart. That
includes the resource limits (`--pids-limit`, `--memory`, `--cpus`,
`--writable-root`) and the snapshot caps (`--snapshot-max-files`,
`--snapshot-max-bytes`).

The runner refuses Git mutations, destructive deletion, and privilege
escalation. Network, package-install, environment, move, and write patterns
require explicit approval. The `none` path is detection only, not an OS-level
security boundary.

## 4. Inspect and decide

`REPORT.md` records the target, command, backend, scan, exit code,
stdout/stderr tails, produced files, hashes, snapshot scope, and whether
tracked or outside-file changes escaped.
Workspace changes and sampled sensitive-root changes are reported separately;
temp/history churn is informational. An incomplete snapshot fails `none` mode
but is advisory for a real isolation backend. If `--approve-network` was
supplied without a detected network operation, the report notes that networking
remained disabled.

```bash
python sandbox-run/scripts/sandbox_run.py decide keep --slug checkout-preview
python sandbox-run/scripts/sandbox_run.py decide discard --slug checkout-preview
python sandbox-run/scripts/sandbox_run.py decide promote --slug checkout-preview \
  --path checkout.html --destination examples/checkout.html \
  --path self-check.json --destination reports/self-check.json
```

The runner never deletes output automatically. `promote` refuses to overwrite an
existing destination and removes the remaining sandbox only after the explicit
choice.

On macOS, the deny-default `sandbox-exec` profile is often too strict for
arbitrary real commands; inspect failures and prefer a container or another
suitable backend when available.

## 5. Generated code and migrations

For code generation or a migration dry run, redirect generated files, plans,
and logs into `{sandbox}` and include the target's own validator output before
choosing `promote`. See [`references/workflow.md`](../plugin/skills/sandbox-run/references/workflow.md)
for concrete command examples.
