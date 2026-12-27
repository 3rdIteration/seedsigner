#!/usr/bin/env python3
"""Find dialogs whose translated text does not fit the 240x240 screen.

The screenshot generator only covers a curated set of Views. This finds every
status/warning dialog in the source (``run_screen(WarningScreen, text=_(...))``
and direct ``WarningScreen(text=_(...))`` calls), builds the real Screen with
each locale's text and reports:

    BODY      body text taller than the space above the buttons
    WIDE      a run of body text with no space to wrap at is wider than the
              screen (Thai: add spaces between phrases)
    HEADLINE  status headline wider than the screen, so its ends are cut off

LargeIconStatusScreen already shrinks text that is too long, so anything listed
here does not fit even at the smallest font size and has to be shortened.

Values injected with .format() are replaced by short samples. Dialogs that
already overflow in English are only listed with ``--locale en``.

Compile the catalogs first, then run from the repo root:
    python setup.py compile_catalog
    python l10n/check_fit.py --locale de
    python l10n/check_fit.py            # every locale
Exits non-zero if anything does not fit.
"""
import argparse
import ast
import contextlib
import glob
import io
import logging
import os
import re
import sys
from unittest.mock import MagicMock, patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
sys.path.insert(0, os.path.join(REPO_ROOT, "tests"))

STATUS_SCREENS = {"LargeIconStatusScreen", "WarningScreen", "DireWarningScreen", "ErrorScreen"}
MARKERS = {"_", "_mft", "mark_for_translation"}
SAMPLE = "12"


class Unresolvable(Exception):
    pass


def resolve(node, constants) -> list:
    """Flatten a text expression to [(is_translated, str), ...] pieces."""
    if isinstance(node, ast.Constant):
        if node.value is None:
            return []
        if isinstance(node.value, str):
            return [(False, node.value)]
    if isinstance(node, ast.Call):
        name = getattr(node.func, "id", getattr(node.func, "attr", ""))
        if name in MARKERS and node.args:
            return [(True, text) for _translated, text in resolve(node.args[0], constants)]
        if name == "format" and isinstance(node.func, ast.Attribute):
            return resolve(node.func.value, constants)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return resolve(node.left, constants) + resolve(node.right, constants)
    if isinstance(node, ast.Name) and node.id in constants:
        return resolve(constants[node.id], constants)
    raise Unresolvable


def find_dialogs() -> list:
    dialogs = []
    for path in sorted(glob.glob(os.path.join(REPO_ROOT, "src", "seedsigner", "**", "*.py"), recursive=True)):
        if "seedsigner-translations" in path:
            continue
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        constants = {
            target.id: stmt.value
            for stmt in tree.body if isinstance(stmt, ast.Assign)
            for target in stmt.targets if isinstance(target, ast.Name)
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            names = [getattr(node.func, "id", getattr(node.func, "attr", ""))]
            if names[0] == "run_screen" and node.args:
                names = [getattr(node.args[0], "id", getattr(node.args[0], "attr", ""))]
            if names[0] not in STATUS_SCREENS:
                continue
            kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            if "text" not in kwargs and "status_headline" not in kwargs:
                continue
            dialog = dict(cls=names[0], where=f"{os.path.relpath(path, REPO_ROOT)}:{node.lineno}")
            if "status_headline" not in kwargs:
                dialog["default_headline"] = True
            for key in ("text", "status_headline"):
                try:
                    dialog[key] = resolve(kwargs[key], constants) if key in kwargs else []
                except Unresolvable:
                    dialog[key] = []
            buttons = kwargs.get("button_data")
            dialog["num_buttons"] = len(buttons.elts) if isinstance(buttons, ast.List) else 1
            icon_size = kwargs.get("status_icon_size")
            dialog["no_icon"] = isinstance(icon_size, ast.Constant) and icon_size.value == 0
            if dialog["text"] or dialog["status_headline"]:
                dialogs.append(dialog)
    return dialogs


def render_text(pieces, gettext) -> str:
    text = "".join(gettext(s) if translated and s else s for translated, s in pieces)
    return re.sub(r"\{[a-zA-Z0-9_]*\}", SAMPLE, text)


def measure(dialog, gettext) -> list:
    """Return [(kind, px over, text), ...] for one dialog in the current locale."""
    from seedsigner.gui import components
    from seedsigner.gui.screens import screen as screens

    text = render_text(dialog["text"], gettext)
    kwargs = dict(
        title="Title",
        button_data=[screens.ButtonOptionWithoutTranslation("OK")] * max(1, dialog["num_buttons"]),
    )
    headline = render_text(dialog["status_headline"], gettext)
    if not dialog.get("default_headline"):
        kwargs["status_headline"] = headline or None
    if dialog["no_icon"]:
        kwargs["status_icon_size"] = 0
    with contextlib.redirect_stdout(io.StringIO()):
        screen = getattr(screens, dialog["cls"])(text=text, **kwargs)
        problems = []
        if headline:
            area = screen.warning_headline_textarea
            over = area.text_width - (area.width - area.edge_padding)
            if over > 0:
                problems.append(("HEADLINE", over, headline))
        if text:
            body = screen.components[-1]
            # Without a height the TextArea sizes itself to the text
            natural = components.TextArea(
                text=text,
                width=screen.canvas_width,
                edge_padding=screen.text_edge_padding,
                font_size=body.font_size,
                line_spacing=body.line_spacing,
            )
            over = natural.height - body.height
            if over > 0:
                problems.append(("BODY", over, text))
            over = max(line["text_width"] for line in body.text_lines) - (screen.canvas_width - 2 * screen.text_edge_padding)
            if over > 0:
                problems.append(("WIDE", over, text))
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--locale", action="append", help="Locale to check (repeatable); default: all")
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)

    from base import BaseTest  # noqa: F401  (stubs out the hardware modules)
    from gettext import gettext
    from PIL import Image, ImageDraw
    from seedsigner.gui.renderer import Renderer
    from seedsigner.models.settings import Settings
    from seedsigner.models.settings_definition import SettingsConstants

    renderer = MagicMock(canvas_width=240, canvas_height=240)
    renderer.canvas = Image.new("RGB", (240, 240))
    renderer.draw = ImageDraw.Draw(renderer.canvas)

    dialogs = find_dialogs()
    english = SettingsConstants.LOCALE__ENGLISH
    locales = args.locale or [code for code, _name in SettingsConstants.get_detected_languages() if code != english]
    total = 0
    with patch.object(Renderer, "get_instance", return_value=renderer):
        settings = Settings.get_instance()

        def check(locale):
            settings.set_value(SettingsConstants.SETTING__LOCALE, locale)
            return {(i, p[0]): p for i, d in enumerate(dialogs) for p in measure(d, gettext)}

        baseline = check(english)
        for locale in locales:
            found = check(locale)
            seen = set()
            for (i, kind), (_kind, over, text) in found.items():
                if locale != english and (i, kind) in baseline:
                    continue
                if (kind, text) in seen:
                    continue
                seen.add((kind, text))
                print(f"{locale:10} {kind:8} +{over:<3}px {dialogs[i]['where']}: {text!r}")
            total += len(seen)
    print(f"\nChecked {len(dialogs)} dialogs in {len(locales)} locale(s); {total} problem(s).")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
