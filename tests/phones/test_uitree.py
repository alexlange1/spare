"""uiautomator dump parsing: element selection, refs, bounds and ref resolution."""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import quoteattr

import pytest
from hypothesis import given
from hypothesis import strategies as st

from spare.phones.uitree import MAX_TEXT_CHARS, UiTree, UiTreeError, center, parse_bounds, parse_dump

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "phones" / "uiautomator_login.txt"


def node(text: str = "", desc: str = "", cls: str = "android.widget.TextView", bounds: str = "[0,0][100,100]",
         clickable: bool = False, children: str = "", **flags: bool) -> str:
    attrs = {"text": text, "resource-id": "", "class": cls, "content-desc": desc, "bounds": bounds,
             "clickable": str(clickable).lower()}
    attrs.update({k.replace("_", "-"): str(v).lower() for k, v in flags.items()})
    rendered = " ".join(f"{k}={quoteattr(v)}" for k, v in attrs.items())
    return f"<node {rendered}>{children}</node>"


def dump(*nodes: str) -> str:
    return "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation=\"0\">" + "".join(
        nodes) + "</hierarchy>UI hierchary dumped to: /dev/tty\n"


def test_fixture_elements_and_refs() -> None:
    tree = parse_dump(FIXTURE.read_bytes())
    assert [e.ref for e in tree.elements] == ["@e1", "@e2", "@e3", "@e4", "@e5", "@e6"]
    title, email, remember, cont, listing, size = tree.elements
    assert title.text == "Sign in & save 10% <today>"
    assert title.bounds == (48, 200, 1032, 290) and not title.clickable
    assert title.resource_id == "com.example.shop:id/title"
    assert email.class_name == "android.widget.EditText" and email.clickable and email.focused
    assert remember.content_desc == "Remember me" and remember.clickable
    assert cont.text == "Continue"
    assert listing.class_name.endswith("RecyclerView") and not listing.clickable
    assert size.text == "Größe: 42 ✓"
    assert not tree.truncated


def test_resolve_ref_to_centre() -> None:
    tree = parse_dump(FIXTURE.read_text())
    assert tree.resolve("@e4") == (540, 2170)
    assert tree.find("@e2") is not None
    assert tree.resolve("@e99") is None
    assert UiTree(elements=()).resolve("@e1") is None


def test_skips_decorative_and_zero_area_nodes() -> None:
    tree = parse_dump(dump(
        node(cls="android.view.View"),
        node(text="flat", bounds="[10,10][10,50]"),
        node(text="no bounds").replace(' bounds="[0,0][100,100]"', ""),
        node(text="bad bounds", bounds="[a,b][c,d]"),
        node(text="kept"),
    ))
    assert [e.text for e in tree.elements] == ["kept"]
    assert tree.elements[0].ref == "@e1"


def test_interactive_nodes_without_text_are_kept() -> None:
    tree = parse_dump(dump(
        node(cls="android.widget.ImageButton", clickable=True),
        node(cls="android.view.View", long_clickable=True),
        node(cls="android.widget.Switch", checkable=True),
        node(cls="android.widget.ScrollView", scrollable=True),
        node(cls="android.widget.EditText"),
    ))
    assert len(tree.elements) == 5
    assert [e.clickable for e in tree.elements] == [True, True, False, False, False]


def test_long_text_is_clipped() -> None:
    tree = parse_dump(dump(node(text="x" * (MAX_TEXT_CHARS + 50))))
    assert len(tree.elements[0].text) == MAX_TEXT_CHARS
    assert tree.elements[0].text.endswith("…")


def test_truncation() -> None:
    tree = parse_dump(dump(*(node(text=f"t{i}") for i in range(12))), max_elements=10)
    assert len(tree.elements) == 10 and tree.truncated
    assert tree.elements[-1].ref == "@e10"


def test_empty_hierarchy() -> None:
    assert parse_dump('<?xml version="1.0"?><hierarchy rotation="0"/>\nUI hierchary dumped to: /dev/tty').elements == ()
    assert parse_dump("<hierarchy rotation=\"1\"></hierarchy>").elements == ()


@pytest.mark.parametrize(
    "output",
    [
        "",
        "ERROR: could not get idle state.\n",
        "<hierarchy><node text='x' bounds='[0,0][1,1]'>",
        "<!DOCTYPE x [<!ENTITY a 'b'>]><hierarchy>&a;</hierarchy>",
        "<hierarchy><!-- c --></hierarchy>",
        "<hierarchy rotation='0'><node></hierarchy>",
    ],
)
def test_bad_dumps_raise(output: str) -> None:
    with pytest.raises(UiTreeError):
        parse_dump(output)


def test_parse_bounds_clamps_negative() -> None:
    assert parse_bounds("[-5,10][20,30]") == (0, 10, 20, 30)
    with pytest.raises(UiTreeError):
        parse_bounds("[1,2,3,4]")


coords = st.integers(min_value=0, max_value=10_000)


@given(left=coords, top=coords, width=st.integers(1, 5000), height=st.integers(1, 5000))
def test_bounds_round_trip_and_centre_inside(left: int, top: int, width: int, height: int) -> None:
    bounds = (left, top, left + width, top + height)
    assert parse_bounds("[{},{}][{},{}]".format(*bounds)) == bounds
    x, y = center(bounds)
    assert left <= x < left + width and top <= y < top + height


texts = st.text(alphabet=st.characters(blacklist_categories=("Cs", "Cc")), max_size=60)


@given(labels=st.lists(st.tuples(texts, texts), min_size=1, max_size=15))
def test_text_survives_xml_escaping(labels: list[tuple[str, str]]) -> None:
    nodes = [node(text=t, desc=d, clickable=True, bounds=f"[0,{i * 10}][50,{i * 10 + 5}]")
             for i, (t, d) in enumerate(labels)]
    tree = parse_dump(dump(*nodes))
    assert [(e.text, e.content_desc) for e in tree.elements] == labels
    assert [e.ref for e in tree.elements] == [f"@e{i + 1}" for i in range(len(labels))]
    for i, element in enumerate(tree.elements):
        assert tree.resolve(element.ref) == (25, i * 10 + 2)
