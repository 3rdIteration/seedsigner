"""The tool that builds the documentation site in other languages: tools/docs_i18n.py."""
import re
import sys
from pathlib import Path

import pytest

pytest.importorskip("babel")
pytest.importorskip("yaml")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import docs_i18n  # noqa: E402

MNEMONIC = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"

needs_translations = pytest.mark.skipif(
    not (docs_i18n.UPSTREAM_L10N / "es").is_dir(), reason="seedsigner-translations submodule is not checked out"
)


def compact(markdown: str) -> str:
    return re.sub(r"[\s>\\]+", "", markdown.replace("<br>", ""))


@pytest.mark.parametrize("page", docs_i18n.source_pages(docs_i18n.DOCS), ids=lambda p: p.stem)
def test_untranslated_round_trip_loses_nothing(page):
    source = page.read_text(encoding="utf-8")
    assert compact(docs_i18n.transform(source, lambda text, kind: text)) == compact(source)


def test_code_blocks_are_never_offered_for_translation():
    seen = []
    markdown = f"Write this down:\n\n```\n{MNEMONIC}\n```\n\n1. Then\n   continue.\n"
    result = docs_i18n.transform(markdown, lambda text, kind: seen.append(text) or "X")
    assert seen == ["Write this down:", "Then continue."]
    assert MNEMONIC in result


def test_changed_mnemonic_words_are_rejected():
    words = docs_i18n.mnemonic_words()
    source = f"For example {MNEMONIC}."
    assert not docs_i18n.message_errors(source, f"Por ejemplo {MNEMONIC}.", words)
    assert docs_i18n.message_errors(source, "Por ejemplo " + MNEMONIC.replace("wrong", "mal") + ".", words)


def test_changed_code_and_links_are_rejected():
    source = "Pick `a.cap`, see [here](./x.md)."
    assert not docs_i18n.message_errors(source, "Elige `a.cap`, mira [aquí](./x.md).", set())
    assert docs_i18n.message_errors(source, "Elige `b.cap`, mira [aquí](./x.md).", set())
    assert docs_i18n.message_errors(source, "Elige `a.cap`, mira [aquí](./y.md).", set())


def test_labels_use_the_device_translation():
    labels = {"Tools": "Herramientas", "Scan": "Escanear"}
    assert docs_i18n.localize_labels("Ve a **Tools → Scan**, **no** a Tools.", labels) == \
        "Ve a **Herramientas → Escanear**, **no** a Tools."
    assert "←" in docs_i18n.localize_labels("**Tools → Scan**", labels, rtl=True)


def test_catalogs_are_valid_and_up_to_date():
    """If this fails after editing docs/, run: python tools/docs_i18n.py extract"""
    assert docs_i18n.cmd_check(None) == 0


def test_every_device_language_is_offered():
    fork_locales = {p.name for p in docs_i18n.FORK_L10N.iterdir() if p.is_dir()}
    assert set(docs_i18n.LANGUAGES) == fork_locales | {"en"}
    assert set(docs_i18n.po_locales()) == fork_locales


@needs_translations
def test_staged_page(tmp_path):
    docs_i18n.stage_locale(docs_i18n.DOCS, tmp_path, "es")
    page = (tmp_path / "quickstarts" / "01-install-applets-diy-javacard.md").read_text(encoding="utf-8")
    assert "img/guide-i18n/es/smartcard/ToolsSatochipDIYView.png" in page
    assert "../img/guide/" not in page
    assert '{: id="verify-the-applet"}' in page     # links to #verify-the-applet still work
    assert "**Herramientas →" in page and "**Tools" not in page
