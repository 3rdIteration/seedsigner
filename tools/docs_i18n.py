#!/usr/bin/env python3
"""Translate the docs/ markdown for the GitHub Pages site.

The English markdown stays the only copy that is edited. Each paragraph, heading, list
item and table cell is one gettext message; translations live in `l10n/docs/<locale>.po`.
A paragraph with no (or an outdated) translation is published in English, so a page can
never show a stale translation.

    python tools/docs_i18n.py extract           # l10n/docs/docs.pot + merge every .po
    python tools/docs_i18n.py status            # coverage per locale
    python tools/docs_i18n.py check             # validate every .po
    python tools/docs_i18n.py stage docs OUT    # one markdown tree per language in OUT/

The SeedSigner OS pages and their translations live in the seedsigner-os repository, in
`docs/` and `docs/l10n/`. Maintain those with `--docs`:

    python tools/docs_i18n.py extract --docs ../seedsigner-os/docs

tools/mirror_os_docs.sh copies both here, to docs/os/, before the site is built.

`stage` output is what tools/build_docs_site.sh feeds to Jekyll. See l10n/README.md.

On-screen labels: write them in translations exactly as in the English docs, in bold, e.g.
`**Tools → Smartcard Tools**`. `stage` swaps in the device's own translation of each part,
so the text always matches the screenshots.

Never translated: code, link targets and mnemonic words (`check` enforces all three).
"""

import argparse
import os
import re
import shutil
import sys
from pathlib import Path

import yaml
from babel.messages.catalog import Catalog
from babel.messages.pofile import read_po, write_po

from docs_front_matter import page_title, slugify

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS = REPO_ROOT / "docs"
PO_DIR = REPO_ROOT / "l10n" / "docs"
POT = PO_DIR / "docs.pot"
OS_PO_DIR = DOCS / "os" / "l10n"
UPSTREAM_L10N = REPO_ROOT / "src/seedsigner/resources/seedsigner-translations/l10n"
FORK_L10N = REPO_ROOT / "l10n" / "fork"
LOCALIZED_IMAGES = "img/guide-i18n"
GITHUB_BLOB = "https://github.com/3rdIteration/seedsigner/blob/dev"

# device locale -> (language tag, used in the url; name in the menu)
LANGUAGES = {
    "en": ("en", "English"),
    "ca": ("ca", "Català"),
    "cs": ("cs", "Čeština"),
    "de": ("de", "Deutsch"),
    "el": ("el", "Ελληνικά"),
    "es": ("es", "Español"),
    "fa": ("fa", "فارسی"),
    "fr": ("fr", "Français"),
    "hi": ("hi", "हिन्दी"),
    "hu": ("hu", "Magyar"),
    "id": ("id", "Indonesia"),
    "it": ("it", "Italiano"),
    "ja": ("ja", "日本語"),
    "ko": ("ko", "한국어"),
    "nl": ("nl", "Nederlands"),
    "no": ("no", "Norsk"),
    "pl": ("pl", "Polski"),
    "pt_BR": ("pt-BR", "Português (Brasil)"),
    "ru": ("ru", "Русский"),
    "sl": ("sl", "Slovenščina"),
    "sw": ("sw", "Kiswahili"),
    "th": ("th", "ไทย"),
    "tr": ("tr", "Türkçe"),
    "uk": ("uk", "Українська"),
    "vi": ("vi", "Tiếng Việt"),
    "zh_Hans_CN": ("zh-Hans", "简体中文"),
}
RTL_LOCALES = {"fa"}

# Text of the site itself, outside any markdown page
SITE_STRINGS = {
    "language": "Language",
    "search": "Search the documentation",
    "toc": "Table of contents",
    "repository": "Repository on GitHub",
    # The build points ENGLISH_PAGE at the same page on the English site
    "ai_notice": "**AI generated:** this translation was made by AI and may contain mistakes. "
                 "If in doubt, follow the [English version](ENGLISH_PAGE).",
    "notice": "This page is not fully translated yet. Untranslated parts are shown in English.",
}

# A block made only of these needs no translation
NAMES = {
    "SeedKeeper", "Satochip", "Keycard", "Satodime", "Specter-DIY", "SmartPGP", "SeedSigner",
    "SeedSigner OS", "GPG", "Luckfox Pico",
}

# Device labels that mean something else as a word on a page: the device's "Home" is a
# menu, "Hardware" a settings section, and "Tools" is abbreviated in some languages.
NOT_LABELS = {"Home", "Tools", "Hardware", "Medium", "Result", "Testing", "Version"}

FENCE_RE = re.compile(r"(`{3,}|~{3,})")
PREFIX_RE = re.compile(r"\s*(?:>\s?\s*)*")
MARKER_RE = re.compile(r"(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?")
HEADING_RE = re.compile(r"(#{1,6}\s+)(.*?)\s*#*\s*$")
RULE_RE = re.compile(r"([-*_])(\s*\1){2,}\s*$")
LINK_DEF_RE = re.compile(r"\[[^\]]+\]:\s")
IMAGE_ONLY_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)$")
CODE_RE = re.compile(r"(`+)(?!`)(.*?)(?<!`)\1(?!`)")
TARGET_RE = re.compile(r"(\]\()([^)\s]+)((?:\s+\"[^\"]*\")?\))")
HTML_SRC_RE = re.compile(r"(\b(?:src|href)=\")([^\"]+)(\")")
BOLD_RE = re.compile(r"\*\*(?!\s)([^*]+?)(?<!\s)\*\*")
ARROW = " → "


"""****************************************************************************
    Markdown <-> messages
****************************************************************************"""
def is_translatable(text: str) -> bool:
    text = CODE_RE.sub(" ", text)
    text = TARGET_RE.sub("]", text)
    text = re.sub(r"<?https?://\S+", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    bare = re.sub(r"[\[\]*_!]", "", text).strip()
    return bool(re.search(r"[^\W\d_]{2}", bare)) and bare not in NAMES


def split_cells(row: str) -> list:
    """Split a table row on the pipes that aren't escaped or inside code."""
    cells, cur, in_code = [], "", False
    for i, char in enumerate(row):
        if char == "`":
            in_code = not in_code
        if char == "|" and not in_code and row[i - 1:i] != "\\":
            cells.append(cur)
            cur = ""
        else:
            cur += char
    return cells + [cur]


def transform(markdown: str, translate) -> str:
    """
    Rebuild `markdown` with every translatable block passed through
    `translate(text, kind)`; everything else is copied verbatim.
    """
    out = []
    block = None        # [prefix + marker, text, continuation quote depth]
    fence = None
    in_html = in_list = False

    def flush():
        nonlocal block
        if block:
            lead, text, _depth = block
            image = IMAGE_ONLY_RE.match(text)
            if image:
                alt = image[1]
                if is_translatable(alt):
                    alt = translate(alt, "alt")
                text = f"![{alt}]({image[2]})"
            elif is_translatable(text):
                text = translate(text, "text")
            out.append((lead + text).rstrip())
        block = None

    for line in markdown.splitlines():
        prefix = PREFIX_RE.match(line)[0]
        body = line[len(prefix):]

        if fence:
            out.append(line)
            if body.startswith(fence) and not body.strip(fence[0]).strip():
                fence = None
            continue
        opened = FENCE_RE.match(body)
        if opened:
            flush()
            fence = opened[1]
            out.append(line)
            continue
        if not body.strip():
            flush()
            in_html = False
            out.append(line)
            continue
        # Any HTML starts a block; a table or div does so even right below a line of text
        if in_html or re.match(r"<(table|div)\b" if block else r"<(?!https?:)[!/a-zA-Z]", body):
            flush()
            in_html = True
            out.append(line)
            continue
        if not block and not in_list and ">" not in prefix and len(prefix.expandtabs(4)) >= 4:
            out.append(line)    # indented code
            continue
        if RULE_RE.match(body) or LINK_DEF_RE.match(body):
            flush()
            out.append(line)
            continue

        heading = HEADING_RE.match(body)
        if heading:
            flush()
            in_list = False
            text = heading[2]
            out.append(prefix + heading[1] + (translate(text, "heading") if is_translatable(text) else text))
            continue

        if body.startswith("|"):
            flush()
            if re.fullmatch(r"[|\s:-]+", body):
                out.append(line)
                continue
            cells = split_cells(body.strip())
            out.append(prefix + "|".join(
                f" {translate(cell.strip(), 'cell')} " if is_translatable(cell) else cell for cell in cells
            ))
            continue

        marker = MARKER_RE.match(body)
        if marker:
            flush()
            in_list = True
            block = [prefix + marker[0], body[marker.end():], prefix.count(">")]
        elif block and block[2] == prefix.count(">"):
            hard_break = block[1].endswith("  ") or block[1].endswith("\\")
            block[1] = block[1].rstrip("\\").rstrip() + ("<br>" if hard_break else " ") + body
        else:
            flush()
            if not prefix:
                in_list = False
            block = [prefix, body, prefix.count(">")]
        # Trailing spaces only matter when another line follows
    flush()
    return "\n".join(out) + "\n"


def heading_id(text: str) -> str:
    """The id kramdown (GFM) gives an English heading."""
    text = TARGET_RE.sub("]", text)
    text = re.sub(r"[\[\]*`]", "", text)
    # \ufe0f, the emoji style mark, is kept by kramdown too
    text = re.sub(r"[^\w\- \ufe0f]", "", text.strip().lower())
    return text.replace(" ", "-")


"""****************************************************************************
    Catalogs
****************************************************************************"""
def load(path: Path, locale: str = None) -> Catalog:
    with open(path, "rb") as f:
        return read_po(f, locale=locale)


def nav_entries(nav: dict):
    """Every dict in nav.yml that can carry a title or desc."""
    def walk(entries):
        for entry in entries:
            if isinstance(entry, dict):
                yield entry
                yield from walk(entry.get("pages", []))
    yield from walk(nav["sections"])


def source_pages(docs: Path) -> list:
    return [p for p in sorted(docs.rglob("*.md"))
            if p.relative_to(docs).parts[0] not in ("os", "nav", "l10n") and p.name != "index.md"]


def po_dir(docs: Path) -> Path:
    return PO_DIR if docs == DOCS else docs / "l10n"


def extract(docs: Path = DOCS) -> Catalog:
    pot = Catalog(project="seedsigner docs", charset="utf-8")

    ui = ui_msgids()

    def add(text, where, comment=None):
        if only_labels(text, ui):
            return
        pot.add(text, locations=[(where, None)], auto_comments=[comment] if comment else [])

    if docs == DOCS:
        for text in SITE_STRINGS.values():
            add(text, "tools/docs_i18n.py")
        config = yaml.safe_load((DOCS / "_config.yml").read_text(encoding="utf-8"))
        for key in ("title", "description", "footer_content"):
            add(config[key].strip(), "docs/_config.yml")
        nav = yaml.safe_load((DOCS / "nav.yml").read_text(encoding="utf-8"))
        for entry in nav_entries(nav):
            for key in ("title", "desc"):
                if entry.get(key) and is_translatable(entry[key]):
                    add(entry[key].strip(), "docs/nav.yml")

    for page in source_pages(docs):
        where = page.relative_to(docs.parent).as_posix()

        def collect(text, kind):
            add(text, where, None if kind == "text" else kind)
            return text

        transform(page.read_text(encoding="utf-8"), collect)
    return pot


def po_locales(docs: Path = DOCS) -> list:
    return sorted(p.stem for p in po_dir(docs).glob("*.po"))


def write_catalog(path: Path, catalog: Catalog):
    with open(path, "wb") as f:
        write_po(f, catalog, width=0, omit_header=False, sort_by_file=False, ignore_obsolete=True)


def translations(locale: str, *dirs: Path) -> dict:
    """The translated messages of l10n/docs, or of `dirs`: the first one with a message wins."""
    done = {}
    for path in [d / f"{locale}.po" for d in dirs or (PO_DIR,)]:
        if path.is_file():
            for m in load(path, locale):
                if m.id and m.string and not m.fuzzy:
                    done.setdefault(m.id, m.string)
    return done


def ui_labels(locale: str) -> dict:
    """The device's own translations. Upstream wins, as in setup.py's compile_catalog."""
    labels = {}
    for path in (FORK_L10N / locale / "messages.po", UPSTREAM_L10N / locale / "LC_MESSAGES" / "messages.po"):
        if not path.is_file():
            raise SystemExit(f"{path} is missing. Run: git submodule update --init {UPSTREAM_L10N.parent.relative_to(REPO_ROOT)}")
        for message in load(path, locale):
            if isinstance(message.id, str) and message.id and message.string:
                # Some labels are padded to make room for an icon
                labels[message.id.strip()] = message.string.replace("%%", "%").strip()
    return labels


def ui_msgids() -> set:
    return {m.id.strip() for m in load(REPO_ROOT / "l10n" / "messages.pot") if isinstance(m.id, str) and m.id}


def localize_labels(text: str, labels: dict, rtl: bool = False) -> str:
    """Replace bold on-screen labels, and paths made of them, with the device's translation."""
    def replace(match):
        parts = [labels.get(part, part) for part in match[1].split(ARROW)]
        return "**" + (" ← " if rtl else ARROW).join(parts) + "**"
    return BOLD_RE.sub(replace, text)


def only_labels(text: str, ui: set) -> bool:
    """True if every word of `text` is an on-screen label, so the device already translates it."""
    if text in ui and text not in NOT_LABELS:
        return True
    rest = BOLD_RE.sub(lambda m: "" if all(p in ui or p in NAMES for p in m[1].split(ARROW)) else m[0], text)
    return rest != text and not is_translatable(rest)


"""****************************************************************************
    Commands
****************************************************************************"""
def docs_folder(args) -> Path:
    return Path(args.docs).resolve() if getattr(args, "docs", None) else DOCS


def cmd_extract(args) -> int:
    docs = docs_folder(args)
    folder = po_dir(docs)
    folder.mkdir(parents=True, exist_ok=True)
    pot = extract(docs)
    write_catalog(folder / "docs.pot", pot)
    for locale in LANGUAGES:
        if locale == "en":
            continue
        path = folder / f"{locale}.po"
        catalog = load(path, locale) if path.is_file() else Catalog(locale=locale)
        known = {m.id: m.string for m in catalog if m.id and m.string}
        merged = Catalog(locale=locale, project="seedsigner docs", charset="utf-8")
        for message in pot:
            # Untranslated messages are left out to keep the files small; see docs.pot
            if message.id in known:
                merged.add(message.id, known[message.id], locations=message.locations)
        write_catalog(path, merged)
    print(f"{folder / 'docs.pot'}: {len(pot)} messages")
    return 0


def collect_message(text: str, messages: list, ui: set) -> str:
    if not only_labels(text, ui):
        messages.append(text)
    return text


def page_messages(docs: Path) -> dict:
    pages, ui = {}, ui_msgids()
    for page in source_pages(docs):
        messages = pages[page.relative_to(docs).as_posix()] = []
        transform(page.read_text(encoding="utf-8"), lambda text, kind: collect_message(text, messages, ui))
    return pages


def cmd_status(args) -> int:
    docs = docs_folder(args)
    pages = page_messages(docs)
    print(f"{'locale':<12}{'messages':>10}{'pages':>14}")
    for locale in po_locales(docs):
        done = translations(locale, po_dir(docs))
        complete = sum(all(m in done for m in messages) for messages in pages.values())
        print(f"{locale:<12}{len(done):>10}{complete:>8} of {len(pages)}")
    return 0


MNEMONIC_LENGTHS = (12, 15, 18, 20, 21, 24, 33)     # BIP39 and SLIP39


def mnemonic_words() -> set:
    from embit import bip39
    from shamir_mnemonic.wordlist import WORDLIST
    return set(bip39.WORDLIST) | set(WORDLIST)


def mnemonic_runs(text: str, words: set, min_length: int = min(MNEMONIC_LENGTHS)) -> list:
    """
    Runs of consecutive wordlist words long enough to be a mnemonic. Ordinary English
    contains plenty of wordlist words ("card", "you"), even several in a row, so shorter
    runs don't count.
    """
    runs, run = [], []
    for token in re.findall(r"\S+", text) + [""]:
        if token.strip("`*\",.") in words:
            run.append(token.strip("`*\",."))
        else:
            if len(run) >= min_length:
                runs.append(" ".join(run))
            run = []
    return runs


def message_errors(source: str, translated: str, words: set) -> list:
    errors = []
    code = [m[2] for m in CODE_RE.finditer(source)]
    if sorted(code) != sorted(m[2] for m in CODE_RE.finditer(translated)):
        errors.append("code spans differ")
    if sorted(m[2] for m in TARGET_RE.finditer(source)) != sorted(m[2] for m in TARGET_RE.finditer(translated)):
        errors.append("link targets differ")
    if translated.count("**") % 2 or "\n" in translated or translated != translated.strip():
        errors.append("unbalanced bold, line break or outer whitespace")
    if "{{" in translated or "{%" in translated:
        errors.append("contains Liquid markup")
    kept = " ".join(token.strip("`*\",.") for token in translated.split())
    for run in mnemonic_runs(source, words):
        # A run can include a neighbouring English word ("example" is a BIP39 word), so
        # only a phrase of a valid length within it has to be there
        run_words = run.split()
        size = max((n for n in MNEMONIC_LENGTHS if n <= len(run_words)), default=len(run_words))
        phrases = [" ".join(run_words[i:i + size]) for i in range(len(run_words) - size + 1)]
        if not any(phrase in kept for phrase in phrases):
            errors.append(f"mnemonic words changed: {run}")
    return errors


def cmd_check(args) -> int:
    docs = docs_folder(args)
    pot_ids = {m.id for m in extract(docs) if m.id}
    words = mnemonic_words()
    ui = ui_msgids()
    failures = 0
    if {m.id for m in load(po_dir(docs) / "docs.pot") if m.id} != pot_ids:
        print("ERROR docs.pot is out of date: run tools/docs_i18n.py extract")
        failures += 1
    for locale in po_locales(docs):
        if locale not in LANGUAGES:
            print(f"ERROR {locale}.po is not in LANGUAGES")
            failures += 1
            continue
        for source, translated in translations(locale, po_dir(docs)).items():
            errors = message_errors(source, translated, words)
            # A label has to be one the device knows, or it stays English on the page
            english = {part for match in BOLD_RE.finditer(source) for part in match[1].split(ARROW)}
            for match in BOLD_RE.finditer(translated):
                unknown = [p for p in match[1].split(ARROW) if p in english and p not in ui and is_translatable(p)]
                # A path without any label, like "initramfs → rootfs", isn't a menu
                if ARROW in match[1] and unknown and any(p in ui for p in match[1].split(ARROW)):
                    errors.append(f"left in English but not an on-screen label: {unknown}")
            for error in errors:
                print(f"ERROR {locale}: {error}\n    {source[:100]}")
            failures += len(errors)
    print(f"Checked {len(po_locales())} catalogs; {failures} error(s)")
    return 1 if failures else 0


def fix_target(target: str, page: Path, docs: Path, locale: str, localize_images: bool) -> str:
    """Point a link in a translated page at a file only the English site carries."""
    if re.match(r"[a-z][a-z0-9+.-]*:|#|/|\{", target):
        return target
    # GitHub's ?raw=true would be part of the file name on the site
    target = target.removesuffix("?raw=true")
    path, _sep, _fragment = target.partition("#")
    resolved = Path(os.path.normpath(page.parent / path))
    if locale == "en" and not resolved.is_dir():
        return target
    if not resolved.is_relative_to(docs):
        # Outside docs/, so not on the site at all
        return f"{GITHUB_BLOB}/{os.path.relpath(resolved, docs.parent)}".replace(os.sep, "/")
    relative = resolved.relative_to(docs).as_posix()
    if resolved.is_dir():
        # Folder links work on GitHub but the site has no page for them
        return f"{GITHUB_BLOB}/docs/{relative}".replace("/blob/", "/tree/")
    if relative.endswith(".md"):
        return target
    if localize_images and relative.startswith("img/guide/"):
        localized = f"{LOCALIZED_IMAGES}/{locale}/{relative[len('img/guide/'):]}"
        if (docs / localized).is_file():
            relative = localized
    return "{{ site.i18n_root }}/" + relative


def fix_targets(text: str, page: Path, docs: Path, locale: str, localize_images: bool) -> str:
    def fix(match):
        return match[1] + fix_target(match[2], page, docs, locale, localize_images) + match[3]

    # Not inside fenced code
    pieces = re.split(r"(^\s*(?:```|~~~).*?^\s*(?:```|~~~)[^\n]*$)", text, flags=re.S | re.M)
    for i in range(0, len(pieces), 2):
        pieces[i] = HTML_SRC_RE.sub(fix, TARGET_RE.sub(fix, pieces[i]))
    return "".join(pieces)


def title_pages(entries: list, docs: Path):
    """Give every page its English title, so that it can be translated in the sidebar."""
    for i, entry in enumerate(entries):
        if isinstance(entry, str):
            entry = entries[i] = {"path": entry}
        # A missing file is reported by docs_front_matter.py
        if "title" not in entry and (docs / entry.get("path", "")).is_file():
            entry["title"] = page_title(docs / entry["path"])
        title_pages(entry.get("pages", []), docs)


def escape_pipes(text: str) -> str:
    """Escape the pipes that aren't in code."""
    out, end = "", 0
    for code in CODE_RE.finditer(text):
        out += re.sub(r"(?<!\\)\|", r"\\|", text[end:code.start()]) + code[0]
        end = code.end()
    return out + re.sub(r"(?<!\\)\|", r"\\|", text[end:])


def add_notices(text: str, notices: list) -> str:
    """Put the notices right below the page's title."""
    title = re.match(r"\s*#{1,2}\s[^\n]*\n(\{:[^\n]*\n)?", text)
    end = title.end() if title else 0
    return text[:end] + "".join(f"\n> {notice}\n" for notice in notices) + "\n" + text[end:]


def stage_locale(docs: Path, out: Path, locale: str) -> int:
    """Write the translated markdown tree; returns the number of fully translated pages."""
    done = translations(locale, PO_DIR, OS_PO_DIR)
    labels = ui_labels(locale)
    ui = ui_msgids()
    rtl = locale in RTL_LOCALES
    complete = 0

    def tr(text):
        if text in ui and text not in NOT_LABELS:
            return labels.get(text, text)
        if text in done or only_labels(text, ui):
            return localize_labels(done.get(text, text), labels, rtl)
        return text

    for page in sorted(docs.rglob("*.md")):
        source = page.read_text(encoding="utf-8")
        relative = page.relative_to(docs)
        messages = []
        transform(source, lambda text, kind: collect_message(text, messages, ui))
        # Mixing languages is only worth it when most of the page is translated
        translated = len([m for m in messages if m in done]) > len(messages) / 2
        ids = {}

        def translate(text, kind):
            result = tr(text)
            if kind == "heading":
                # Keep the English id so that #links work in every language
                anchor = heading_id(text)
                ids[anchor] = ids.get(anchor, -1) + 1
                number = f"-{ids[anchor]}" if ids[anchor] else ""
                result += f'\n{{: id="{anchor}{number}"}}'
            elif kind == "text":
                # A bare | on the one line a paragraph becomes here would make it a table
                if "|" in CODE_RE.sub("", result):
                    result = escape_pipes(result)
            return result

        if translated:
            text = transform(source, translate)
        else:
            text = source

        text = fix_targets(text, page, docs, locale, translated)

        notices = []
        if translated:
            english = "{{ site.i18n_root }}/" + relative.with_suffix(".html").as_posix()
            english = english.replace("}}/README.html", "}}/")     # the home page
            notices.append(tr(SITE_STRINGS["ai_notice"]).replace("ENGLISH_PAGE", english))
        if all(m in done for m in messages):
            complete += 1
        else:
            notices.append(tr(SITE_STRINGS["notice"]))
        text = add_notices(text, notices)
        target = out / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    nav = yaml.safe_load((docs / "nav.yml").read_text(encoding="utf-8"))
    title_pages(nav["sections"], docs)
    for entry in nav_entries(nav):
        if entry.get("title"):
            if "pages" in entry:
                entry["slug"] = slugify(entry["title"])     # same urls in every language
            entry["title"] = tr(entry["title"])
        if entry.get("desc"):
            entry["desc"] = tr(entry["desc"].strip())
    (out / "nav.yml").write_text(yaml.safe_dump(nav, allow_unicode=True, sort_keys=False), encoding="utf-8")
    shutil.copytree(docs / "_includes", out / "_includes")
    return complete


def site_config(docs: Path, locale: str, base_url: str, site_url: str) -> dict:
    config = yaml.safe_load((docs / "_config.yml").read_text(encoding="utf-8"))
    done = translations(locale) if locale != "en" else {}
    tag = LANGUAGES[locale][0]
    for key in ("title", "description", "footer_content"):
        config[key] = done.get(config[key].strip(), config[key].strip())
    config["aux_links"] = {done.get(name, name): link for name, link in config.get("aux_links", {}).items()}
    config.update({
        "baseurl": base_url if locale == "en" else f"{base_url}/{tag}",
        "url": site_url,
        "i18n_root": base_url,
        "lang": tag,
        # Also split words at the punctuation other scripts use
        "search": {"tokenizer_separator": "/[\\s\\-/、。，：；（）「」“”،؛]+/"},
        "text_direction": "rtl" if locale in RTL_LOCALES else "ltr",
        "i18n": {key: done.get(text, text) for key, text in SITE_STRINGS.items()},
        "languages": [
            {"tag": t, "name": name, "base": base_url if t == "en" else f"{base_url}/{t}"}
            for loc, (t, name) in LANGUAGES.items() if loc == "en" or loc in po_locales()
        ],
    })
    return config


def cmd_stage(args) -> int:
    docs = Path(args.docs).resolve()
    out = Path(args.out).resolve()
    if out.exists():
        shutil.rmtree(out)
    for locale in ["en"] + po_locales():
        tag = LANGUAGES[locale][0]
        tree = out / tag
        if locale == "en":
            shutil.copytree(docs, tree, ignore=shutil.ignore_patterns("*.po", "*.pot"))
            for page in docs.rglob("*.md"):
                text = page.read_text(encoding="utf-8")
                fixed = fix_targets(text, page, docs, locale, False)
                if fixed != text:
                    (tree / page.relative_to(docs)).write_text(fixed, encoding="utf-8")
            complete = "all"
        else:
            tree.mkdir(parents=True)
            complete = stage_locale(docs, tree, locale)
        (tree / "_config.yml").write_text(
            yaml.safe_dump(site_config(docs, locale, args.base_url.rstrip("/"), args.site_url.rstrip("/")), allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )
        print(f"{tag}: {complete} pages translated")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name, func in (("extract", cmd_extract), ("status", cmd_status), ("check", cmd_check)):
        command = commands.add_parser(name)
        command.add_argument("--docs", help="another repository's docs folder, with its translations in l10n/")
        command.set_defaults(func=func)
    stage = commands.add_parser("stage")
    stage.add_argument("docs")
    stage.add_argument("out")
    stage.add_argument("--base-url", default="/seedsigner")
    stage.add_argument("--site-url", default="https://3rditeration.github.io")
    stage.set_defaults(func=cmd_stage)
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
