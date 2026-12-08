"""Parse ``uiautomator dump`` XML into :class:`~spare.protocol.leases.UiElement` lists with ``@eN`` refs.

``adb exec-out uiautomator dump /dev/tty`` prints the window hierarchy as XML followed by a status line
(``UI hierchary dumped to: /dev/tty``, typo included). Every node carries ``bounds="[l,t][r,b]"`` plus
string and boolean attributes. Only nodes an agent can see or act on are kept: nodes with text or a content
description, and nodes that are clickable, long-clickable, checkable, scrollable or editable. Refs are
assigned in document order (``@e1``, ``@e2``, ...) and stay valid until the next dump.
"""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET  # noqa: S405 - DTDs are refused before parsing, see _extract_xml
from dataclasses import dataclass

from ..protocol.leases import UiElement

log = logging.getLogger(__name__)

MAX_ELEMENTS = 1000
MAX_TEXT_CHARS = 1000
_BOUNDS = re.compile(r"^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$")
_EDITABLE_CLASSES = ("android.widget.EditText", "android.widget.AutoCompleteTextView")


class UiTreeError(ValueError):
    """The dump is not a usable uiautomator hierarchy."""


def parse_bounds(value: str) -> tuple[int, int, int, int]:
    """Parse ``[left,top][right,bottom]``. Negative coordinates (off-screen parts) are clamped to 0."""
    match = _BOUNDS.match(value.strip())
    if match is None:
        raise UiTreeError(f"bad bounds {value!r}")
    left, top, right, bottom = (max(0, int(group)) for group in match.groups())
    return left, top, right, bottom


def center(bounds: tuple[int, int, int, int]) -> tuple[int, int]:
    """Integer centre point of ``(left, top, right, bottom)``."""
    left, top, right, bottom = bounds
    return (left + right) // 2, (top + bottom) // 2


@dataclass(frozen=True)
class UiTree:
    """The elements of one dump, addressable by ref. ``clickable`` includes long-clickable nodes."""

    elements: tuple[UiElement, ...]
    truncated: bool = False

    def find(self, ref: str) -> UiElement | None:
        """The element with ``ref``, or None."""
        for element in self.elements:
            if element.ref == ref:
                return element
        return None

    def resolve(self, ref: str) -> tuple[int, int] | None:
        """Screen point to tap for ``ref`` (the centre of its bounds), or None if the ref is unknown."""
        element = self.find(ref)
        return None if element is None else center(element.bounds)


def parse_dump(output: str | bytes, *, max_elements: int = MAX_ELEMENTS) -> UiTree:
    """Parse ``uiautomator dump`` output (XML plus optional trailing status text) into a :class:`UiTree`."""
    root = _parse_xml(_extract_xml(output))
    elements: list[UiElement] = []
    truncated = False
    for node in root.iter("node"):
        element = _to_element(node, len(elements) + 1)
        if element is None:
            continue
        if len(elements) >= max_elements:
            truncated = True
            break
        elements.append(element)
    if truncated:
        log.info("ui tree truncated to %d elements", max_elements)
    return UiTree(elements=tuple(elements), truncated=truncated)


def _extract_xml(output: str | bytes) -> str:
    text = output.decode("utf-8", errors="replace") if isinstance(output, bytes) else output
    start = text.find("<hierarchy")
    end = text.rfind("</hierarchy>")
    if start < 0:
        message = text.strip().splitlines()[0] if text.strip() else "empty output"
        raise UiTreeError(f"no UI hierarchy in dump: {message[:200]}")
    if end >= 0:
        xml = text[start : end + len("</hierarchy>")]
    else:  # an empty window list is dumped as a self-closing <hierarchy .../>
        tail = text.find("/>", start)
        if tail < 0:
            raise UiTreeError("UI hierarchy is incomplete")
        xml = text[start : tail + 2]
    if "<!" in xml:
        raise UiTreeError("DTDs, entities and CDATA are not allowed in a UI dump")
    return xml


def _parse_xml(xml: str) -> ET.Element:
    try:
        root = ET.fromstring(xml)  # noqa: S314 - no DTD or entity declarations can be present here
    except ET.ParseError as exc:
        raise UiTreeError(f"malformed UI dump: {exc}") from exc
    if root.tag != "hierarchy":
        raise UiTreeError(f"unexpected root element {root.tag!r}")
    return root


def _flag(node: ET.Element, name: str) -> bool:
    return node.get(name, "false") == "true"


def _clip(text: str) -> str:
    return text if len(text) <= MAX_TEXT_CHARS else text[: MAX_TEXT_CHARS - 1] + "…"


def _to_element(node: ET.Element, index: int) -> UiElement | None:
    bounds_attr = node.get("bounds")
    if bounds_attr is None:
        return None
    try:
        bounds = parse_bounds(bounds_attr)
    except UiTreeError:
        log.debug("skipping node with bad bounds %r", bounds_attr)
        return None
    left, top, right, bottom = bounds
    if right <= left or bottom <= top:
        return None
    text = node.get("text", "")
    desc = node.get("content-desc", "")
    class_name = node.get("class", "")
    clickable = _flag(node, "clickable")
    interactive = (
        clickable
        or _flag(node, "long-clickable")
        or _flag(node, "checkable")
        or _flag(node, "scrollable")
        or class_name in _EDITABLE_CLASSES
    )
    if not (text.strip() or desc.strip() or interactive):
        return None
    return UiElement(
        ref=f"@e{index}",
        text=_clip(text),
        content_desc=_clip(desc),
        class_name=class_name[:200],
        resource_id=node.get("resource-id", "")[:200],
        bounds=bounds,
        clickable=clickable or _flag(node, "long-clickable"),
        focused=_flag(node, "focused"),
    )
