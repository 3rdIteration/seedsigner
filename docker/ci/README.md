# Running the CI tests in Docker

`docker/ci/run.sh` runs the pytest suite in a Linux container that mirrors the
Linux jobs in `.github/workflows/tests.yml`: same apt packages, the same pip
installs, `compile_catalog`, then pytest. Use it to reproduce a CI failure on the
exact OS release and Python version, or to check a change against several of them
before pushing.

Requires Docker (Docker Desktop on Windows and macOS). Run it from bash: Linux,
macOS, or Git Bash on Windows.

```bash
docker/ci/run.sh                                       # ubuntu:26.04, Python 3.12, whole suite
docker/ci/run.sh --python 3.10 tests/test_psbt_parser.py
docker/ci/run.sh --base ubuntu:24.04 -k gpg            # the runner image before Nov 2026
docker/ci/run.sh --base debian:trixie tests/test_bip85_pgp_cli.py
docker/ci/run.sh --matrix tests/test_bip85_pgp_cli.py  # every preset; failures listed at the end
docker/ci/run.sh --rebuild ...                         # after changing a requirements file
```

Anything that isn't an option is passed to pytest.

## What it does

* Builds one image per OS and Python pair (`seedsigner-ci:<os>-py<version>`) with the
  OS packages and every Python dependency installed. Later runs reuse it; pass
  `--rebuild` after editing `requirements*.txt`.
* Copies the working tree, uncommitted changes included, into the container, then
  installs it and compiles the translations there. Nothing is written to your
  checkout. `.git` and `seedsigner-os/` are left out.
* Python comes from [uv](https://github.com/astral-sh/uv) (python-build-standalone),
  like `actions/setup-python`, so any version runs on any base image.

## Presets (`--matrix`)

| Base image | Why |
|---|---|
| `ubuntu:24.04` | what `ubuntu-latest` was until November 2026 (GnuPG 2.4.4, libgcrypt 1.10) |
| `ubuntu:26.04` | what `ubuntu-latest` is now |
| `debian:trixie` | GnuPG 2.4.7 with libgcrypt 1.11.0, the pairing SeedSigner OS builds (Buildroot 2024.11) |

## Not covered

* The jcardsim smartcard tests need a JDK and the applet checkouts the workflow
  clones; without them they skip with a reason, as they do on a fresh desktop.
* The Windows and macOS legs of the `desktop` job.
* The screenshot generator and coverage steps (run them by passing the matching
  pytest arguments if you need them).
