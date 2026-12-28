"""
Translations often run longer than the English text a screen was laid out for, and body
text can't scroll. These cover the pieces that keep long text on the screen.
"""
from types import SimpleNamespace

import pytest

from base import FlowTest  # noqa: F401  (mocks the hardware modules on import)
from ui_driver import UISession

from seedsigner.gui.components import GUIConstants, IconTextLine, TextArea, get_single_line_font_size
from seedsigner.gui.screens.screen import ButtonOption, RET_CODE__BACK_BUTTON
from seedsigner.gui.screens.settings_screens import SettingsEntryUpdateSelectionScreen
from seedsigner.models.psbt_parser import RiskWarning
from seedsigner.views import psbt_views


@pytest.fixture(autouse=True)
def english(monkeypatch):
    """These compare with the English text, whatever language an earlier test left active."""
    monkeypatch.setenv("LANGUAGE", "en")


LONG_TEXT = "Dieser Text ist deutlich länger als das englische Original und braucht mehr Platz."


class TestTextFitting:
    def test_max_height_only_shrinks_text_that_does_not_fit(self):
        with UISession(script=[]):
            normal = TextArea(text=LONG_TEXT)
            assert TextArea(text=LONG_TEXT, max_height=normal.height).font_size == normal.font_size

            squeezed = TextArea(text=LONG_TEXT, max_height=normal.height - 10)
            assert squeezed.height <= normal.height - 10
            assert squeezed.font_size >= GUIConstants.BODY_FONT_MIN_SIZE


    def test_single_line_font_size(self):
        assert get_single_line_font_size("OK", width=200) == GUIConstants.get_body_font_size()
        assert get_single_line_font_size(LONG_TEXT, width=200) is None


    def test_icon_text_line_stays_on_screen(self):
        with UISession(script=[]):
            line = IconTextLine(
                icon_name="\ue900", label_text="Aktion ändert den Fingerabdruck",
                value_text="8c65eb9f >> 44c23e92", is_text_centered=True,
            )
            for area in (line.label_textarea, line.value_textarea):
                assert area.screen_x >= 0
                assert area.screen_x + area.text_width <= line.canvas_width


    @pytest.mark.parametrize("num_options", range(1, 8))
    def test_settings_text_never_overlaps_the_options(self, num_options):
        with UISession(script=[]):
            screen = SettingsEntryUpdateSelectionScreen(
                display_name="Verschlüsselungsmodus der Smartcard",
                help_text=LONG_TEXT,
                button_data=[ButtonOption(str(i)) for i in range(num_options)],
            )
            for component in screen.components:
                if isinstance(component, TextArea):
                    assert component.screen_y + component.height <= screen.buttons[0].screen_y



class TestRiskWarningPages:
    """
    Every risk warning must be seen before approving. Joined on one screen, all but the
    first ran off the bottom, in English too.
    """
    WARNINGS = [RiskWarning.HIGH_FEE_RATE, RiskWarning.DUST_OUTPUT, RiskWarning.FUTURE_LOCKTIME]

    def run_view(self, monkeypatch, presses, warnings=None):
        """Run the View with one scripted return value per screen shown."""
        monkeypatch.setattr(psbt_views, "pending_risk_warnings", lambda _parser: set(warnings or self.WARNINGS))
        shown = []

        def run_screen(_screen_cls, **kwargs):
            shown.append((kwargs["status_headline"], kwargs["text"]))
            return presses[len(shown) - 1]

        view = object.__new__(psbt_views.PSBTRiskWarningView)
        view.controller = SimpleNamespace(psbt_parser=SimpleNamespace(policy="a policy", change_amount=1))
        view.run_screen = run_screen
        destination = view.run()
        assert len(shown) == len(presses)
        return shown, destination


    def test_one_warning_per_screen(self, monkeypatch):
        shown, destination = self.run_view(monkeypatch, presses=[0, 0, 0])
        assert [text for _headline, text in shown] == [psbt_views.PSBTRiskWarningView.RISK_TEXT[code] for code in self.WARNINGS]
        assert [headline[-3:] for headline, _text in shown] == ["1/3", "2/3", "3/3"]
        assert destination.View_cls == psbt_views.PSBTMathView


    def test_single_warning_is_not_numbered(self, monkeypatch):
        shown, _destination = self.run_view(monkeypatch, presses=[0], warnings=[RiskWarning.DUST_OUTPUT])
        assert shown[0][0] == "Review Carefully!"


    def test_back_returns_to_the_previous_warning(self, monkeypatch):
        shown, destination = self.run_view(monkeypatch, presses=[0, RET_CODE__BACK_BUTTON, RET_CODE__BACK_BUTTON])
        assert shown[0] == shown[2]
        assert destination.View_cls == psbt_views.BackStackView
