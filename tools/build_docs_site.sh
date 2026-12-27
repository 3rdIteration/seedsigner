#!/usr/bin/env bash
# Build the documentation site in every language: English at the root, the others in a
# folder each (/es/, /ja/, ...). Used by .github/workflows/docs-pages.yml; also runs
# locally from the repository root:
#
#   pip install pyyaml babel && (cd tools/docs_site && bundle install)
#   git submodule update --init src/seedsigner/resources/seedsigner-translations
#   tools/build_docs_site.sh                         # writes build/docs-site/
#   python3 -m http.server -d build/docs-site        # needs BASE_URL= to browse locally
#
# BASE_URL is the path the site is served from; SITE_URL is its origin.
set -euo pipefail

out="${1:-build/docs-site}"
src=build/docs-src
base_url="${BASE_URL-/seedsigner}"
export SITE_URL="${SITE_URL-https://3rditeration.github.io}"
# Keeps the GitHub metadata plugin from guessing the repository from git remotes
export PAGES_REPO_NWO="${GITHUB_REPOSITORY:-3rdIteration/seedsigner}"
export BUNDLE_GEMFILE="$PWD/tools/docs_site/Gemfile"

python3 tools/docs_i18n.py stage docs "$src" --base-url "$base_url" --site-url "$SITE_URL"
rm -rf "$out"

build() {
  tag="$1"; src="$2"; out="$3"
  python3 tools/docs_front_matter.py "$src/$tag" > "$src/$tag.log"
  destination="$out/$tag"
  [ "$tag" = en ] && destination="$out"
  if ! bundle exec jekyll build -s "$src/$tag" -d "$destination" >> "$src/$tag.log" 2>&1; then
    cat "$src/$tag.log" >&2
    exit 1
  fi
  echo "built $tag"
}
export -f build

# English first: it owns the root folder, and Jekyll empties its destination
build en "$src" "$out"
find "$src" -mindepth 1 -maxdepth 1 -type d ! -name en -printf '%f\n' | sort |
  xargs -P "$(nproc)" -I{} bash -c 'build "$@"' _ {} "$src" "$out"
