#!/usr/bin/env bash
# Run the test suite in a Linux container that mirrors a CI job.
#
#   docker/ci/run.sh [--base IMAGE] [--python VERSION] [--rebuild] [pytest args...]
#   docker/ci/run.sh --matrix [pytest args...]
#
# Examples:
#   docker/ci/run.sh                                        # ubuntu:26.04, Python 3.12, whole suite
#   docker/ci/run.sh --python 3.10 tests/test_psbt_parser.py
#   docker/ci/run.sh --base debian:trixie -k gpg_roundtrip  # SeedSigner OS's GnuPG/libgcrypt
#   docker/ci/run.sh --matrix tests/test_bip85_pgp_cli.py   # every preset below
#
# The working tree (including uncommitted changes) is copied into the container, so
# nothing the run writes (egg-info, compiled catalogs, caches) lands in your checkout.
# Works from Linux, macOS and Git Bash on Windows.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE_IMAGE="ubuntu:26.04"
PYTHON_VERSION="3.12"
REBUILD=0
MATRIX=0

# OS / Python pairs worth checking: the Linux legs of tests.yml on the old and the
# current ubuntu-latest, and the GnuPG/libgcrypt pairing SeedSigner OS builds.
MATRIX_PRESETS=(
  "ubuntu:24.04 3.10"
  "ubuntu:24.04 3.12"
  "ubuntu:26.04 3.10"
  "ubuntu:26.04 3.12"
  "ubuntu:26.04 3.13"
  "ubuntu:26.04 3.14"
  "debian:trixie 3.12"
)

PYTEST_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --base) BASE_IMAGE="$2"; shift 2 ;;
    --python) PYTHON_VERSION="$2"; shift 2 ;;
    --rebuild) REBUILD=1; shift ;;
    --matrix) MATRIX=1; shift ;;
    -h|--help) sed -n '2,15p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) PYTEST_ARGS+=("$1"); shift ;;
  esac
done

# Git Bash would rewrite the container paths below into Windows paths, so conversion is
# off and host paths are converted explicitly (a no-op off Windows).
export MSYS_NO_PATHCONV=1
host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else echo "$1"; fi
}

image_tag() {
  echo "seedsigner-ci:$(echo "$1" | tr ':/' '--')-py$2"
}

build_image() {
  local base="$1" py="$2" tag
  tag="$(image_tag "$base" "$py")"
  if [[ $REBUILD -eq 0 ]] && docker image inspect "$tag" >/dev/null 2>&1; then
    echo "$tag"; return
  fi
  local ctx
  ctx="$(mktemp -d)"
  mkdir -p "$ctx/requirements/tests" "$ctx/requirements/l10n"
  cp "$REPO_ROOT/requirements.txt" "$REPO_ROOT/requirements-desktop.txt" \
     "$REPO_ROOT/requirements-keycard.txt" "$ctx/requirements/"
  cp "$REPO_ROOT/tests/requirements.txt" "$ctx/requirements/tests/"
  cp "$REPO_ROOT/l10n/requirements-l10n.txt" "$ctx/requirements/l10n/"
  cp "$REPO_ROOT/docker/ci/Dockerfile" "$ctx/"
  if ! docker build --build-arg "BASE_IMAGE=$base" --build-arg "PYTHON_VERSION=$py" \
      -t "$tag" "$(host_path "$ctx")" >&2; then
    rm -rf "$ctx"; return 1
  fi
  rm -rf "$ctx"
  echo "$tag"
}

run_one() {
  local base="$1" py="$2" tag
  shift 2
  tag="$(build_image "$base" "$py")" || { echo "image build failed: $base / Python $py" >&2; return 1; }
  echo "=== $base / Python $py ($tag)" >&2
  docker run --rm -v "$(host_path "$REPO_ROOT"):/src:ro" "$tag" bash -c '
    set -e
    # Same source the job checks out, minus history and the OS build tree.
    tar -C /src --exclude=./.git --exclude=./seedsigner-os --exclude=./.claude \
        --exclude="*/__pycache__" -cf - . | tar -C /work -xf -
    pip install -q --no-deps -e . >/dev/null
    python setup.py -q compile_catalog >/dev/null
    gpg --version | head -2
    python --version
    python -m pytest --color=yes "$@"
  ' bash "$@"
}

if [[ $MATRIX -eq 1 ]]; then
  failed=()
  for preset in "${MATRIX_PRESETS[@]}"; do
    read -r base py <<<"$preset"
    run_one "$base" "$py" "${PYTEST_ARGS[@]}" || failed+=("$base/py$py")
  done
  if [[ ${#failed[@]} -gt 0 ]]; then
    echo "FAILED: ${failed[*]}" >&2; exit 1
  fi
  echo "All presets passed." >&2
else
  run_one "$BASE_IMAGE" "$PYTHON_VERSION" "${PYTEST_ARGS[@]}"
fi
