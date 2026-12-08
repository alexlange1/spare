"""Layout and rendering primitives for the simulated phone screen.

A screen is described by an immutable :class:`Layout`: a list of :class:`Widget` boxes in screen pixels, each
with the facts a ``uiautomator`` dump would report (text, content description, class, resource id, clickable,
focused) and the :class:`Tap` it performs. The same layout is drawn (:func:`render`), hit-tested and exported as
:class:`~spare.protocol.leases.UiElement` values, so what an agent sees in ``list_elements`` is exactly what is
on the screenshot.

Sizes are designed in density-independent pixels (dp) and scaled with the phone's ``density_dpi`` like
Android does (``px = dp * dpi / 160``). The look is calm and monochrome, set in Inter Tight.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from ...protocol.leases import UiElement

FONT_PATH = Path(__file__).resolve().parent / "assets" / "InterTight-Variable.ttf"

Box = tuple[int, int, int, int]
"""``(left, top, right, bottom)`` in screen pixels, right and bottom exclusive."""

RGB = tuple[int, int, int]


class Color:
    """The monochrome palette."""

    BG: RGB = (246, 246, 243)
    SURFACE: RGB = (255, 255, 255)
    SURFACE_ALT: RGB = (234, 234, 229)
    LINE: RGB = (219, 219, 213)
    TEXT: RGB = (24, 24, 22)
    TEXT_2: RGB = (112, 112, 106)
    TEXT_3: RGB = (160, 160, 154)


class Weight(int, Enum):
    """Inter Tight weight axis values."""

    LIGHT = 300
    REGULAR = 400
    MEDIUM = 500
    SEMIBOLD = 600


class Align(StrEnum):
    LEFT = "left"
    CENTER = "center"


@dataclass(frozen=True)
class TextStyle:
    """Font size in dp, weight, colour and alignment of a text run."""

    size_dp: float
    weight: Weight = Weight.REGULAR
    color: RGB = Color.TEXT
    align: Align = Align.LEFT
    line_height: float = 1.35


BODY = TextStyle(16)
BODY_2 = TextStyle(16, color=Color.TEXT_2)
SMALL = TextStyle(13, color=Color.TEXT_2)
LABEL = TextStyle(13, Weight.MEDIUM, align=Align.CENTER)
TITLE = TextStyle(22, Weight.SEMIBOLD)
HEADLINE = TextStyle(28, Weight.SEMIBOLD, line_height=1.2)
CLOCK = TextStyle(64, Weight.LIGHT, align=Align.CENTER, line_height=1.1)
CENTERED = TextStyle(16, color=Color.TEXT_2, align=Align.CENTER)


class Kind(StrEnum):
    """How a widget is drawn."""

    TEXT = "text"
    BUTTON = "button"  # filled pill
    CHIP = "chip"  # outlined pill
    FIELD = "field"  # text input
    ICON = "icon"  # launcher icon with label
    ROW = "row"  # list row: title and secondary line
    CARD = "card"  # recents card
    KEY = "key"  # keyboard key
    NAV = "nav"  # navigation bar button
    PANEL = "panel"  # plain background rectangle (never exported)
    DIVIDER = "divider"
    STATUS = "status"  # status bar Wi-Fi and battery glyphs; ``text`` is the battery percentage
    LABEL = "label"  # exported text whose pixels its container draws (e.g. a list row's title)


class TapKind(StrEnum):
    """What tapping a widget does (interpreted by the screen)."""

    LAUNCH = "launch"  # arg: package
    NAV = "nav"  # arg: back | home | recents
    FOCUS = "focus"  # arg: field id
    SEARCH = "search"  # open the browser with the address bar focused
    KEY = "key"  # arg: character, "\b" (delete) or "\n" (return)
    OPEN_RECENT = "open_recent"  # arg: package
    CLEAR_RECENTS = "clear_recents"
    COUNT = "count"  # arg: package (simulated app's tap counter)
    CLEAR_NOTES = "clear_notes"
    GO = "go"  # browser: load the address bar text


@dataclass(frozen=True)
class Tap:
    kind: TapKind
    arg: str = ""


@dataclass(frozen=True)
class Widget:
    """One drawn box. ``export`` widgets appear in ``list_elements`` (clickable iff ``tap`` is set)."""

    kind: Kind
    box: Box
    text: str = ""
    desc: str = ""
    class_name: str = "android.view.View"
    resource_id: str = ""
    tap: Tap | None = None
    focused: bool = False
    export: bool = True
    lines: tuple[str, ...] = ()
    style: TextStyle = BODY
    secondary: str = ""
    glyph: str = ""
    fill: RGB = Color.SURFACE


@dataclass(frozen=True)
class Placed:
    """A widget and the part of it that is visible (the part that is exported and can be tapped)."""

    widget: Widget
    visible: Box


@dataclass(frozen=True)
class Layout:
    """A laid-out screen. ``draw_order`` is bottom to top; ``export_order`` is hierarchy order."""

    draw_order: tuple[Placed, ...]
    export_order: tuple[Placed, ...]
    scroll_key: str | None = None
    max_scroll: int = 0

    def hit(self, x: int, y: int) -> Placed | None:
        """Topmost tappable widget whose visible box contains ``(x, y)``."""
        for placed in reversed(self.draw_order):
            if placed.widget.tap is not None and contains(placed.visible, x, y):
                return placed
        return None

    def elements(self) -> tuple[UiElement, ...]:
        """The exported widgets as ``UiElement`` values with refs ``@e1``, ``@e2``, ... in hierarchy order."""
        out: list[UiElement] = []
        for placed in self.export_order:
            w = placed.widget
            out.append(UiElement(ref=f"@e{len(out) + 1}", text=w.text, content_desc=w.desc, class_name=w.class_name,
                                 resource_id=w.resource_id, bounds=placed.visible, clickable=w.tap is not None,
                                 focused=w.focused))
        return tuple(out)


def contains(box: Box, x: int, y: int) -> bool:
    left, top, right, bottom = box
    return left <= x < right and top <= y < bottom


def intersect(a: Box, b: Box) -> Box | None:
    left, top = max(a[0], b[0]), max(a[1], b[1])
    right, bottom = min(a[2], b[2]), min(a[3], b[3])
    return (left, top, right, bottom) if left < right and top < bottom else None


def center(box: Box) -> tuple[int, int]:
    return (box[0] + box[2]) // 2, (box[1] + box[3]) // 2


# ---------------------------------------------------------------------------------------------- fonts


@lru_cache(maxsize=64)
def font(size_px: int, weight: Weight) -> ImageFont.FreeTypeFont:
    """Inter Tight at ``size_px`` and ``weight`` (cached; use only under :data:`FONT_LOCK`)."""
    face = ImageFont.truetype(str(FONT_PATH), max(1, size_px))
    face.set_variation_by_axes([int(weight)])
    return face


FONT_LOCK = threading.RLock()
"""FreeType faces are not safe for concurrent use; every measure and draw call holds this lock."""


@dataclass(frozen=True)
class Metrics:
    """dp to px conversion for one screen density."""

    density_dpi: int

    def px(self, dp: float) -> int:
        return round(dp * self.density_dpi / 160)

    def font(self, style: TextStyle) -> ImageFont.FreeTypeFont:
        return font(self.px(style.size_dp), style.weight)

    def line_px(self, style: TextStyle) -> int:
        return self.px(style.size_dp * style.line_height)

    def text_width(self, text: str, style: TextStyle) -> int:
        with FONT_LOCK:
            return int(self.font(style).getlength(text))

    def wrap(self, text: str, style: TextStyle, width_px: int) -> tuple[str, ...]:
        """Greedy word wrap of ``text`` (newlines respected, over-long words broken) to ``width_px``."""
        out: list[str] = []
        with FONT_LOCK:
            face = self.font(style)
            for paragraph in text.split("\n"):
                out.extend(_wrap_paragraph(paragraph, face, width_px))
        return tuple(out)


def _wrap_paragraph(paragraph: str, face: ImageFont.FreeTypeFont, width_px: int) -> list[str]:
    lines: list[str] = []
    current = ""
    for word in paragraph.split(" "):
        candidate = word if not current else f"{current} {word}"
        if face.getlength(candidate) <= width_px:
            current = candidate
            continue
        if current:
            lines.append(current)
        current = ""
        while face.getlength(word) > width_px and len(word) > 1:
            cut = _fit_prefix(word, face, width_px)
            lines.append(word[:cut])
            word = word[cut:]
        current = word
    lines.append(current)
    return lines


def _fit_prefix(word: str, face: ImageFont.FreeTypeFont, width_px: int) -> int:
    low, high = 1, len(word)
    while low < high:
        mid = (low + high + 1) // 2
        if face.getlength(word[:mid]) <= width_px:
            low = mid
        else:
            high = mid - 1
    return low


# ---------------------------------------------------------------------------------------------- builder


@dataclass
class Section:
    """Widgets of one layer. Content sections scroll by ``offset`` and are clipped to ``clip``."""

    clip: Box
    offset: int = 0
    widgets: list[Widget] = field(default_factory=list)

    def add(self, widget: Widget) -> Widget:
        self.widgets.append(widget)
        return widget

    def place(self) -> list[Placed]:
        placed: list[Placed] = []
        for widget in self.widgets:
            box = widget.box
            if self.offset:
                box = (box[0], box[1] - self.offset, box[2], box[3] - self.offset)
                widget = replace(widget, box=box)
            visible = intersect(box, self.clip)
            if visible is not None:
                placed.append(Placed(widget, visible))
        return placed


def compose(*, content: Section, chrome: Section, overlay: Section, system: Section, scroll_key: str | None,
            content_height: int) -> Layout:
    """Stack the four layers into a :class:`Layout`."""
    placed_content = content.place()
    placed_chrome, placed_overlay, placed_system = chrome.place(), overlay.place(), system.place()
    draw = tuple(placed_content + placed_chrome + placed_overlay + placed_system)
    export = tuple(p for p in placed_chrome + placed_content + placed_overlay + placed_system if p.widget.export)
    viewport = content.clip[3] - content.clip[1]
    return Layout(draw_order=draw, export_order=export, scroll_key=scroll_key,
                  max_scroll=max(0, content_height - viewport))


# ---------------------------------------------------------------------------------------------- rendering


def render(layout: Layout, size: tuple[int, int], metrics: Metrics) -> Image.Image:
    """Draw ``layout`` onto a fresh RGB image of ``size``."""
    image = Image.new("RGB", size, Color.BG)
    draw = ImageDraw.Draw(image)
    with FONT_LOCK:
        for placed in layout.draw_order:
            _DRAWERS[placed.widget.kind](draw, placed.widget, metrics)
    return image


def _text_lines(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics, lines: tuple[str, ...], top: int,
                style: TextStyle) -> None:
    face = m.font(style)
    step = m.line_px(style)
    for i, line in enumerate(lines):
        y = top + i * step
        if style.align is Align.CENTER:
            draw.text(((w.box[0] + w.box[2]) // 2, y), line, font=face, fill=style.color, anchor="ma")
        else:
            draw.text((w.box[0], y), line, font=face, fill=style.color, anchor="la")


def _draw_text(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    _text_lines(draw, w, m, w.lines or (w.text,), w.box[1], w.style)


def _draw_button(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    radius = (w.box[3] - w.box[1]) // 2
    draw.rounded_rectangle(w.box, radius=radius, fill=Color.TEXT)
    draw.text(center(w.box), w.text, font=m.font(TextStyle(15, Weight.MEDIUM)), fill=Color.BG, anchor="mm")


def _draw_chip(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    radius = (w.box[3] - w.box[1]) // 2
    draw.rounded_rectangle(w.box, radius=radius, fill=Color.SURFACE, outline=Color.LINE, width=max(1, m.px(1)))
    draw.text(center(w.box), w.text, font=m.font(TextStyle(15, Weight.MEDIUM)), fill=Color.TEXT, anchor="mm")


def _draw_field(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    outline = Color.TEXT if w.focused else Color.LINE
    draw.rounded_rectangle(w.box, radius=m.px(14), fill=Color.SURFACE, outline=outline,
                           width=max(1, m.px(1.5 if w.focused else 1)))
    pad = m.px(16)
    style = w.style if w.text else TextStyle(w.style.size_dp, color=Color.TEXT_3)
    lines = w.lines if w.text else (w.secondary,)
    face = m.font(style)
    step = m.line_px(style)
    single = len(lines) == 1 and (w.box[3] - w.box[1]) < 2 * step + 2 * pad
    top = (w.box[1] + w.box[3] - step) // 2 if single else w.box[1] + pad
    for i, line in enumerate(lines):
        draw.text((w.box[0] + pad, top + i * step), line, font=face, fill=style.color, anchor="la")
    if w.focused:
        last = lines[-1] if w.text else ""
        x = w.box[0] + pad + (int(face.getlength(last)) if w.text else 0) + m.px(1)
        y = top + (len(lines) - 1) * step if w.text else top
        draw.rectangle((x, y + m.px(2), x + max(1, m.px(1.5)), y + step - m.px(2)), fill=Color.TEXT)


def _draw_icon(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    size = m.px(56)
    cx = (w.box[0] + w.box[2]) // 2
    top = w.box[1] + m.px(8)
    disc = (cx - size // 2, top, cx + size // 2, top + size)
    draw.ellipse(disc, fill=Color.SURFACE, outline=Color.LINE, width=max(1, m.px(1)))
    _draw_glyph(draw, w.glyph, disc, m)
    draw.text((cx, top + size + m.px(8)), w.text, font=m.font(LABEL), fill=Color.TEXT, anchor="ma")


def _draw_glyph(draw: ImageDraw.ImageDraw, glyph: str, disc: Box, m: Metrics) -> None:
    cx, cy = center(disc)
    r = (disc[2] - disc[0]) // 2
    stroke = max(1, m.px(2))
    if glyph == "browser":
        g = r * 11 // 20
        draw.ellipse((cx - g, cy - g, cx + g, cy + g), outline=Color.TEXT, width=stroke)
        draw.ellipse((cx - g // 2, cy - g, cx + g // 2, cy + g), outline=Color.TEXT, width=stroke)
        draw.line((cx - g, cy, cx + g, cy), fill=Color.TEXT, width=stroke)
    elif glyph == "notes":
        g = r * 9 // 20
        for i, frac in enumerate((1.0, 1.0, 0.6)):
            y = cy - g * 2 // 3 + i * g * 2 // 3
            draw.line((cx - g, y, cx - g + int(2 * g * frac), y), fill=Color.TEXT, width=stroke)
    elif glyph == "files":
        g = r * 11 // 20
        draw.rounded_rectangle((cx - g, cy - g * 2 // 3, cx + g, cy + g * 2 // 3), radius=stroke * 2,
                               outline=Color.TEXT, width=stroke)
        draw.line((cx - g, cy - g // 4, cx + g, cy - g // 4), fill=Color.TEXT, width=stroke)
    elif glyph == "settings":
        g = r * 9 // 20
        draw.ellipse((cx - g, cy - g, cx + g, cy + g), outline=Color.TEXT, width=stroke)
        dot = max(2, m.px(2.5))
        for dx, dy in ((0, -1), (0, 1), (-1, 0), (1, 0)):
            px, py = cx + dx * (g + dot * 2), cy + dy * (g + dot * 2)
            draw.ellipse((px - dot, py - dot, px + dot, py + dot), fill=Color.TEXT)
        draw.ellipse((cx - dot, cy - dot, cx + dot, cy + dot), fill=Color.TEXT)
    else:
        draw.text((cx, cy), glyph[:1].upper(), font=m.font(TextStyle(22, Weight.SEMIBOLD)), fill=Color.TEXT,
                  anchor="mm")


def _draw_row(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    pad = m.px(20)
    mid = (w.box[1] + w.box[3]) // 2
    if w.secondary:
        draw.text((w.box[0] + pad, mid - m.px(2)), w.text, font=m.font(BODY), fill=Color.TEXT, anchor="ld")
        draw.text((w.box[0] + pad, mid + m.px(3)), w.secondary, font=m.font(SMALL), fill=Color.TEXT_2, anchor="la")
    else:
        draw.text((w.box[0] + pad, mid), w.text, font=m.font(BODY), fill=Color.TEXT, anchor="lm")
    draw.line((w.box[0] + pad, w.box[3] - 1, w.box[2] - pad, w.box[3] - 1), fill=Color.LINE, width=1)


def _draw_card(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    draw.rounded_rectangle(w.box, radius=m.px(20), fill=Color.SURFACE, outline=Color.LINE, width=max(1, m.px(1)))
    size = m.px(40)
    disc = (w.box[0] + m.px(20), w.box[1] + m.px(20), w.box[0] + m.px(20) + size, w.box[1] + m.px(20) + size)
    draw.ellipse(disc, fill=Color.SURFACE_ALT)
    _draw_glyph(draw, w.glyph, disc, m)
    draw.text((disc[2] + m.px(14), (disc[1] + disc[3]) // 2), w.text, font=m.font(TextStyle(17, Weight.MEDIUM)),
              fill=Color.TEXT, anchor="lm")
    draw.text((w.box[0] + m.px(20), w.box[3] - m.px(20)), w.secondary, font=m.font(SMALL), fill=Color.TEXT_2,
              anchor="ld")


def _draw_key(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    inset = m.px(3)
    box = (w.box[0] + inset, w.box[1] + inset, w.box[2] - inset, w.box[3] - inset)
    draw.rounded_rectangle(box, radius=m.px(8), fill=w.fill)
    draw.text(center(box), w.text, font=m.font(TextStyle(20 if len(w.text) == 1 else 15, Weight.REGULAR)),
              fill=Color.TEXT, anchor="mm")


def _draw_nav(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    cx, cy = center(w.box)
    g = m.px(8)
    stroke = max(1, m.px(2))
    if w.glyph == "back":
        draw.polygon([(cx - g, cy), (cx + g * 3 // 4, cy - g), (cx + g * 3 // 4, cy + g)], outline=Color.TEXT,
                     width=stroke)
    elif w.glyph == "home":
        draw.ellipse((cx - g, cy - g, cx + g, cy + g), outline=Color.TEXT, width=stroke)
    else:
        draw.rounded_rectangle((cx - g * 4 // 5, cy - g * 4 // 5, cx + g * 4 // 5, cy + g * 4 // 5), radius=stroke,
                               outline=Color.TEXT, width=stroke)


def _draw_panel(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    draw.rectangle(w.box, fill=w.fill)


def _draw_divider(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    draw.line((w.box[0], w.box[1], w.box[2], w.box[1]), fill=Color.LINE, width=max(1, m.px(1)))


def _draw_status(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    right, cy = w.box[2], (w.box[1] + w.box[3]) // 2
    face = m.font(TextStyle(13, Weight.MEDIUM))
    draw.text((right, cy), f"{w.text}%", font=face, fill=Color.TEXT, anchor="rm")
    text_w = int(face.getlength(f"{w.text}%"))
    body_w, body_h, stroke = m.px(20), m.px(10), max(1, m.px(1.2))
    body = (right - text_w - m.px(6) - body_w, cy - body_h // 2, right - text_w - m.px(6), cy + body_h // 2)
    draw.rounded_rectangle(body, radius=m.px(2.5), outline=Color.TEXT, width=stroke)
    level = int(w.text) if w.text.isdigit() else 0
    inner_w = (body[2] - body[0] - 4 * stroke) * min(100, level) // 100
    draw.rectangle((body[0] + 2 * stroke, body[1] + 2 * stroke, body[0] + 2 * stroke + inner_w, body[3] - 2 * stroke),
                   fill=Color.TEXT)
    wifi_cx, wifi_bottom = body[0] - m.px(16), cy + m.px(6)
    for radius in (m.px(4), m.px(8), m.px(12)):
        draw.arc((wifi_cx - radius, wifi_bottom - radius, wifi_cx + radius, wifi_bottom + radius), 225, 315,
                 fill=Color.TEXT, width=stroke)


def _draw_nothing(draw: ImageDraw.ImageDraw, w: Widget, m: Metrics) -> None:
    """Labels are drawn by their container."""


_DRAWERS = {
    Kind.TEXT: _draw_text,
    Kind.BUTTON: _draw_button,
    Kind.CHIP: _draw_chip,
    Kind.FIELD: _draw_field,
    Kind.ICON: _draw_icon,
    Kind.ROW: _draw_row,
    Kind.CARD: _draw_card,
    Kind.KEY: _draw_key,
    Kind.NAV: _draw_nav,
    Kind.PANEL: _draw_panel,
    Kind.DIVIDER: _draw_divider,
    Kind.STATUS: _draw_status,
    Kind.LABEL: _draw_nothing,
}
