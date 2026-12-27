#!/usr/bin/env python3
"""Generate the documentation screenshots in every translated language.

Writes `docs/img/guide-i18n/<locale>/`, mirroring the English `docs/img/guide/`, but only
the images some page uses. tools/docs_i18n.py picks them up when it builds the site.

    python setup.py compile_catalog
    python tools/localize_docs_screenshots.py                # every locale
    python tools/localize_docs_screenshots.py es ja          # just these

The card screens need the same JDK and applet checkouts as tests/docs_screenshots (see its
README). Without them the existing card images are left as they are, with a warning.
"""

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

from docs_i18n import DOCS, LANGUAGES, LOCALIZED_IMAGES, REPO_ROOT

GUIDE = DOCS / "img" / "guide"
CARD_TOPICS = ("satochip", "satodime", "seedkeeper")    # from tests/docs_screenshots
# docs/img/guide topic -> screenshot generator section, where the names differ
GENERATOR_SECTIONS = {
    "smartcard": "smartcard_views",
    "password_generator": "password_generator_views",
    "microsd": "microsd_views",
    "tools": "tools_views",
}


def used_images() -> list:
    """Paths under docs/img/guide/ that a page embeds."""
    found = set()
    for page in DOCS.rglob("*.md"):
        found.update(re.findall(r"img/guide/([\w./-]+\.png)", page.read_text(encoding="utf-8")))
    return sorted(name for name in found if (GUIDE / name).is_file())


def compress(path: Path) -> bytes:
    """256 colors look the same for these screens and halve what the repository has to carry."""
    data = io.BytesIO()
    Image.open(path).convert("RGB").quantize(256, dither=Image.Dither.NONE).save(data, "PNG", optimize=True)
    return data.getvalue()


def run_pytest(args: list, **env):
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args],
        cwd=REPO_ROOT, env={**os.environ, **env}, capture_output=True, text=True,
    )
    if result.returncode:
        raise SystemExit(f"{' '.join(args)} failed:\n{result.stdout[-3000:]}{result.stderr[-1000:]}")


def localize(locale: str, images: list) -> str:
    destination = DOCS / LOCALIZED_IMAGES / locale
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_pytest(["tests/screenshot_generator/generator.py", "--locale", locale, f"--basetemp={tmp}/a"],
                   SEEDSIGNER_SCREENSHOT_ROOT=str(tmp / "screens"))
        run_pytest(["tests/docs_screenshots", f"--basetemp={tmp}/b"],
                   SEEDSIGNER_DOCS_OUT=str(tmp / "cards"), SEEDSIGNER_DOCS_LOCALE=locale)

        # Card images are named NN_<screen title>, and the title is translated too, so
        # match them to the English ones by number.
        cards = {}
        for topic in CARD_TOPICS:
            captured = {p.name[:2]: p for p in (tmp / "cards" / topic).glob("*.png")}
            english = {p.name[:2]: p.name for p in (GUIDE / topic).glob("*.png")}
            if captured and captured.keys() != english.keys():
                raise SystemExit(f"{locale}: {topic} has {len(captured)} screens but English has {len(english)}")
            cards.update({f"{topic}/{english[number]}": path for number, path in captured.items()})

        new = {}
        for name in images:
            topic, file_name = name.split("/", 1)
            source = cards.get(name) if topic in CARD_TOPICS else \
                tmp / "screens" / locale / GENERATOR_SECTIONS.get(topic, topic) / file_name
            if source and source.is_file():
                new[name] = compress(source)
            elif (destination / name).is_file():
                new[name] = (destination / name).read_bytes()

        if destination.is_dir():
            shutil.rmtree(destination)
        for name, data in new.items():
            (destination / name).parent.mkdir(parents=True, exist_ok=True)
            (destination / name).write_bytes(data)
    missing = f", kept or skipped {len(images) - len(new)}" if len(new) < len(images) else ""
    return f"{locale}: {len(new)} of {len(images)} images{missing}{'' if cards else '; WARNING: no card captures'}"


def main() -> int:
    locales = sys.argv[1:] or [locale for locale in LANGUAGES if locale != "en"]
    images = used_images()
    # Each locale runs two processes and, for the card screens, a JVM (~400 MB)
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        for line in pool.map(lambda locale: localize(locale, images), locales):
            print(line, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
