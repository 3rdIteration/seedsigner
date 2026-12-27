"""
Mnemonic words are data, not UI copy: a BIP-39 or SLIP-39 word that got translated would
make a backup unusable. Every translation goes through the `_` that each module imports,
so render the screens that show words with every `_` replaced by a marker and check that
no word was ever passed to it.
"""
import sys

import pytest
import shamir_mnemonic
from embit import bip39
from shamir_mnemonic.wordlist import WORDLIST as SLIP39_WORDLIST

from base import FlowTest  # noqa: F401  (mocks the hardware modules on import)
from ui_driver import UISession

from seedsigner.gui.screens import seed_screens, tools_screens
from seedsigner.gui.screens.screen import ButtonOption, ButtonOptionWithoutTranslation

BIP39_WORDS = "zoo action network change fee abandon ability able about above absent absorb".split()
SLIP39_WORDS = shamir_mnemonic.generate_mnemonics(1, [(2, 3)], b"\x11" * 16)[0][0].split()


@pytest.fixture
def translated(monkeypatch):
    """Record everything passed to `_` in any seedsigner module, and mangle the result."""
    seen = []

    def spy(message):
        seen.append(message)
        return f"<{message}>"

    for name, module in list(sys.modules.items()):
        if name.startswith("seedsigner.") and callable(getattr(module, "_", None)):
            monkeypatch.setattr(module, "_", spy)
    return seen


@pytest.fixture
def drawn(monkeypatch):
    """Record every string that is actually rendered."""
    from PIL import ImageDraw
    seen = []
    draw_text = ImageDraw.ImageDraw.text

    def spy(self, xy, text, *args, **kwargs):
        seen.append(text)
        return draw_text(self, xy, text, *args, **kwargs)

    monkeypatch.setattr(ImageDraw.ImageDraw, "text", spy)
    return seen


def assert_words_untouched(words, translated, drawn):
    """`words` were rendered as is, and none of them reached gettext."""
    assert translated, "the spy recorded nothing, so this proves nothing"
    assert not set(words) & {message for message in translated if isinstance(message, str)}
    for word in words:
        assert any(word in text for text in drawn), word
        assert not any(f"<{word}>" in text for text in drawn), word


@pytest.mark.parametrize("words", [BIP39_WORDS[:4], SLIP39_WORDS[:4]], ids=["bip39", "slip39"])
def test_word_list_page_is_not_translated(words, translated, drawn):
    with UISession(script=[]):
        screen = seed_screens.SeedWordsScreen(
            title="Seed", words=words, page_index=0, num_pages=3, button_data=[ButtonOption("Next")],
        )
        screen._render()
    assert_words_untouched(words, translated, drawn)


def test_final_word_is_not_translated(translated, drawn):
    with UISession(script=[]):
        tools_screens.ToolsCalcFinalWordDoneScreen(
            final_word="action", mnemonic_word_length=12, fingerprint="deadbeef",
            button_data=[ButtonOption("Load seed")],
        )._render()
    assert_words_untouched(["action"], translated, drawn)


def test_backup_quiz_choices_are_not_translated(monkeypatch):
    """The quiz lists words as buttons, and a plain `ButtonOption` label is translated."""
    from seedsigner.views import seed_views

    class Shown(Exception):
        pass

    def run_screen(_screen_cls, **kwargs):
        raise Shown(kwargs["button_data"])

    view = object.__new__(seed_views.SeedWordsBackupTestView)
    view.mnemonic_list = list(BIP39_WORDS)
    view.confirmed_list = []
    view.cur_index = None
    view.rand_seed = None
    view.run_screen = run_screen
    with pytest.raises(Shown) as shown:
        view.run()

    button_data = shown.value.args[0]
    assert len(button_data) == 4
    assert all(isinstance(option, ButtonOptionWithoutTranslation) for option in button_data)


def test_no_fork_translation_is_keyed_by_a_mnemonic_word():
    """
    A catalog entry is the other half of the risk: without one, even a word that reached
    `_()` by mistake would come back unchanged.
    """
    import glob
    import os
    read_po = pytest.importorskip("babel.messages.pofile").read_po

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    catalogs = glob.glob(os.path.join(root, "l10n", "fork", "*", "messages.po"))
    assert catalogs
    words = set(bip39.WORDLIST) | set(SLIP39_WORDLIST)
    for path in catalogs:
        with open(path, "rb") as po_file:
            for message in read_po(po_file):
                if isinstance(message.id, str) and message.id in words:
                    assert not message.string, f"{path}: {message.id}"
