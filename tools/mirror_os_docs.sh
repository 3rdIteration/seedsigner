#!/usr/bin/env bash
# Copy the SeedSigner OS documentation (seedsigner-os submodule, at its pinned commit)
# into docs/os/, which is git-ignored. Run from the repository root before
# tools/build_docs_site.sh; needs Babel. The submodule itself stays unchecked out.
set -euo pipefail

clone="$(mktemp -d)/seedsigner-os-docs"
# The pinned submodule commit (the gitlink), without checking the submodule out.
OS_SHA="$(git ls-tree HEAD seedsigner-os | awk '{print $3}')"
test -n "$OS_SHA"
OS_BLOB="https://github.com/3rdIteration/seedsigner-os/blob/$OS_SHA"

# Sparse-clone just the docs/ folder at that commit.
git init -q "$clone"
git -C "$clone" remote add origin https://github.com/3rdIteration/seedsigner-os.git
git -C "$clone" sparse-checkout init --cone
git -C "$clone" sparse-checkout set docs
git -C "$clone" fetch -q --depth 1 --filter=blob:none origin "$OS_SHA"
git -C "$clone" checkout -q FETCH_HEAD

rm -rf docs/os
mv "$clone/docs" docs/os

# The mirrored docs link to files outside their folder with ../ relative paths;
# rewrite the ones that resolve above the mirror to absolute GitHub links at
# the same commit. ../ links that stay inside the mirror (e.g. luckfox/*.md ->
# ../hwrng.md) keep working as site-relative links.
OS_BLOB="$OS_BLOB" python3 - <<'PY'
import os, pathlib, re
base = os.environ["OS_BLOB"]
pat = re.compile(r"\]\((\.\.?/[^)#]*)(#[^)]*)?\)")
root = pathlib.Path("docs/os")        # mirror of seedsigner-os/docs/
outer = root.parent                   # resolve ../ paths as if inside the OS repo
def rewrite(text, folder):
    def repl(m):
        # resolved relative to the OS repo root: "opt/x" = OS file,
        # "os/x" = a file inside the mirrored section.
        resolved = os.path.normpath(os.path.join(folder, m.group(1)))
        if resolved == root.name or str(resolved).startswith(root.name + os.sep):
            return m.group(0)  # stays inside the mirrored section
        return "](%s/%s%s)" % (base, resolved, m.group(2) or "")
    return pat.sub(repl, text)
for md in root.rglob("*.md"):
    md.write_text(rewrite(md.read_text(encoding="utf-8"), md.parent.relative_to(outer)), encoding="utf-8")

# The translations have to match the rewritten pages, so their links change the same way
catalogs = sorted(root.glob("l10n/*.po"))
if catalogs:
    from babel.messages.catalog import Catalog
    from babel.messages.pofile import read_po, write_po
for path in catalogs:
    with open(path, "rb") as f:
        catalog = read_po(f, locale=path.stem)
    mirrored = Catalog(locale=path.stem, charset="utf-8")
    for message in catalog:
        if message.id and message.string:
            # "docs/luckfox/x.md" in the OS repo is "os/luckfox/x.md" here
            for folder in {pathlib.Path(root.name, *pathlib.PurePath(page).parts[1:-1]) for page, _ in message.locations}:
                mirrored.add(rewrite(message.id, folder), rewrite(message.string, folder))
    with open(path, "wb") as f:
        write_po(f, mirrored, width=0)
PY

echo "Mirrored seedsigner-os docs at $OS_SHA:"
find docs/os -name '*.md' | sort
