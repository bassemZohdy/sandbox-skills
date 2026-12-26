# Sandbox-run report

Every completed `run` writes `REPORT.md` in its sandbox. Review these fields
before choosing a disposition:

- target label or scanned path and exact expanded command;
- selected backend, backend probe notes, image, network mode, and writable
  workspace paths;
- static risk classification and every finding;
- command exit code plus stdout/stderr tails;
- tracked Git status before and after execution;
- path, size, and SHA-256 for workspace files and sampled sensitive-root files
  outside the sandbox before and after execution;
- transient temporary-directory and dotfile-history changes, clearly marked as
  informational rather than escape findings;
- the `Nothing escaped` assertion; and
- the assertion scope, snapshot completeness, warnings, and any managed
  `.git/info/exclude` change;
- the complete produced-file tree with sizes and hashes.

An escape is any tracked status change or changed workspace file outside the
sandbox, plus — in `none` mode — a changed assertable sampled sensitive file.
Temporary-directory manifests, dotfile history entries, sandbox siblings,
workspace-parent entries, and known churning app-state dotfiles (for example
`.claude.json`) are informational churn. Under Docker, Podman, bwrap, and
sandbox-exec, other sampled sensitive-root changes are advisory: the report
lists them as informational (`advisory under isolation`) because the
OS/container boundary is primary and cannot be blamed for ambient host churn.
An incomplete snapshot fails the assertion for `none`; for Docker, Podman,
bwrap, and sandbox-exec it is advisory for the same reason. For the `none`
backend, read the result as “no changes detected within the
workspace outside the sandbox”; paths outside the workspace tree are not
monitored. A clean assertion does not prove that an artifact is correct; run
the operation's own validator, self-check, or review and include those results
in the output directory before promotion.

`keep` leaves the report and exclude entry in place. `discard` removes the
selected sandbox only after the user explicitly chooses it. `promote` accepts
matching repeated `--path`/`--destination` pairs, moves only those selected
paths to new, non-existing destinations, and then removes the remaining
sandbox contents. Neither disposition is automatic.
