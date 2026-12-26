# Container image pins

`--image` overrides automatic resolution. Without it, `sandbox_run.py` chooses
the first matching workspace marker and uses the pinned multi-platform manifest
digest below; with no marker it uses the Python default.

| Workspace marker | Image pin | Official source |
| --- | --- | --- |
| `pyproject.toml` or `requirements*.txt` | `python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7` | [Python Official Image](https://hub.docker.com/_/python) |
| `package.json` | `node:24-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9` | [Node Official Image](https://hub.docker.com/_/node) |
| `Cargo.toml` | `rust:slim@sha256:7eab7ce19273ce785e0ca7578bdf7bc1fcbae621775a8197379a04c9f6e03cd5` | [Rust Official Image](https://hub.docker.com/_/rust) |
| `go.mod` | `golang:1.26@sha256:cfa27959837144bf4649802ba38e59daffd0dd2a7994aa83daaf113285b0f551` | [Go Official Image](https://hub.docker.com/_/golang) |
| no marker | Python pin above | Python Official Image |

These pins were recorded on 2026-11-06 (Node 24 LTS replaces end-of-life
Node 20; Go 1.26 replaces unsupported Go 1.24); the Python pin was refreshed on
2026-12-25. Refresh them deliberately when the
workspace runtime policy changes: inspect the new official manifest digest,
update this table and `PINNED_IMAGES`, then pull the exact image explicitly.
The runner calls `docker image inspect` or `podman image inspect` and refuses
to pull an absent image, so a run never changes the host image cache silently.

For a reproducible local Python image with the repository's development
validators installed, build the committed recipe from the repository root:

```bash
docker build -f sandbox-run/Containerfile -t skills-sandbox-python:3.13 .
```

Review the resulting image digest and pass that digest explicitly with
`--image` when using it; the runner never builds or pulls images implicitly.

Image selection is deterministic: an explicit interpreter in the command wins;
otherwise exactly one workspace language marker must be present. The runner
does not infer an image from the first matching file or silently choose among
multiple language markers. For reproducible execution, prefer a full digest in `--image` even when using
a custom internal image. Review the image provenance and contents separately;
the runner's container flags do not turn an untrusted image into a trusted one.
