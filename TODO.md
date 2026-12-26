# TODO

`sandbox-run` was moved here on December 26, 2026, and its tests pass, including the container and `bwrap` tests. Nothing is urgent. Tick a task only after its check passes.

## Next

- [ ] **SB-01** Run the macOS test in CI. The `sandbox-exec` test is skipped on Linux, so that kind of sandbox has not been tested in this repository. Add a macOS job to `.github/workflows/test.yml`.
  - **Done when** `test_sandbox_exec_network_mode_is_reported_when_approved` runs and passes on macOS.
- [ ] **SB-02** Review the pinned images and the skill format. The last full review was on November 6, 2026. Run `python scripts/check_upstream.py` on a computer with open internet access; in the Claude cloud session of December 26 some of these sites were blocked. Known so far: `rust:slim` has been rebuilt since its pin was set.
  - **Done when** each finding is adopted or noted, and `reviewed` in `scripts/upstream_sources.json` has the new date.

An image update needs the same digest in four places: `Containerfile` (Python only), `scripts/sandbox_run.py` and `references/images.md` in the skill, and `scripts/upstream_sources.json`. A Dependabot pull request changes only the `Containerfile`, so its checks fail until the others follow.

## Later

- [ ] **SB-03** Test the skill on a model. So far only the script has tests. It is not measured whether an agent loads the skill when it should. Such runs can cost money, so the maintainer approves each one.
- [ ] **SB-04** Decide whether to publish a GitHub release for 0.1.0 and submit the plugin to stores. Only the install from GitHub in Claude Code is tested; the plugin has no Codex manifest yet.
