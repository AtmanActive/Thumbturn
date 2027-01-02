#!/usr/bin/env python3
"""Build gfx/thumbturn_pictograph.svg, the README's animated pictograph.

It fills gfx/thumbturn_pictograph.template.svg with the traced thumbturn
photo from gfx/thumbturn-locked.svg and gfx/thumbturn-unlocked.svg. Those two
drawings are the same 31 paths, turned about the centre, plus an indicator
arc each: the pictograph embeds the paths once and animates the turn, and
shows each arc in its own state. Run it after changing the template or either
drawing:

    python3 gfx/build_pictograph.py

Standard library only; it reads and writes files in this folder and nothing
else.
"""
import math
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE / "thumbturn_pictograph.template.svg"
OUTPUT = HERE / "thumbturn_pictograph.svg"
SVG = "{http://www.w3.org/2000/svg}"

# The template turns the knob by this angle about the drawing's centre
# (#knob in its style); checked against the two drawings below.
TURN_DEGREES = -93.724
CENTRE = 135.46667 / 2


def find(root: ET.Element, id_: str) -> ET.Element:
    for element in root.iter():
        if element.get("id") == id_:
            return element
    raise SystemExit(f"error: no element with id {id_!r} in the drawing")


def matrix(element: ET.Element) -> list[float]:
    text = element.get("transform", "")
    if not text.startswith("matrix(") or not text.endswith(")"):
        raise SystemExit(f"error: {element.get('id')} has no matrix() transform: {text!r}")
    return [float(v) for v in text[7:-1].replace(",", " ").split()]


def check_turn(locked_g62: ET.Element, unlocked_g62: ET.Element, offset: tuple[float, float]) -> None:
    """The unlocked knob must be the locked one turned by TURN_DEGREES about
    the centre, or the animation would not end on the unlocked drawing."""
    a, b, c, d, e, f = matrix(locked_g62)
    t = math.radians(TURN_DEGREES)
    cos, sin = math.cos(t), math.sin(t)
    # The centre in g62's parent space (the template's rotation is applied
    # outside the layer and group translations, which offset holds).
    px, py = CENTRE - offset[0], CENTRE - offset[1]
    # rotate about (px, py), then apply the locked matrix
    expected = [cos * a - sin * b, sin * a + cos * b,
                cos * c - sin * d, sin * c + cos * d,
                cos * (e - px) - sin * (f - py) + px, sin * (e - px) + cos * (f - py) + py]
    actual = matrix(unlocked_g62)
    if any(abs(x - y) > 0.01 for x, y in zip(expected, actual)):
        raise SystemExit("error: thumbturn-unlocked.svg is no longer thumbturn-locked.svg turned by "
                         f"{TURN_DEGREES} degrees about the centre; update TURN_DEGREES here and the "
                         "angle in the template's #knob rules")


def translate(element: ET.Element) -> tuple[float, float]:
    text = element.get("transform", "")
    if not text.startswith("translate(") or not text.endswith(")"):
        raise SystemExit(f"error: {element.get('id')} has no translate() transform: {text!r}")
    x, y = (float(v) for v in text[10:-1].replace(",", " ").split())
    return x, y


def main() -> None:
    locked = ET.parse(HERE / "thumbturn-locked.svg").getroot()
    unlocked = ET.parse(HERE / "thumbturn-unlocked.svg").getroot()

    layer1, g32, g62 = (find(locked, i) for i in ("layer1", "g32", "g62"))
    paths = [p for p in g62 if p.tag == SVG + "path"]
    unlocked_paths = [p for p in find(unlocked, "g62") if p.tag == SVG + "path"]
    if len(paths) != len(unlocked_paths) or any(
            (a.get("d"), a.get("style")) != (b.get("d"), b.get("style"))
            for a, b in zip(paths, unlocked_paths)):
        raise SystemExit("error: the knob's paths differ between the locked and unlocked drawings")
    (x1, y1), (x2, y2) = translate(layer1), translate(g32)
    check_turn(g62, find(unlocked, "g62"), (x1 + x2, y1 + y2))

    arc_locked, arc_unlocked = find(locked, "path2"), find(unlocked, "path2")
    knob = "\n".join(f'          <path style="{p.get("style")}" d="{p.get("d")}"/>' for p in paths)
    out = TEMPLATE.read_text(encoding="utf-8")
    for key, value in {
        "@@LAYER1@@": layer1.get("transform"),
        "@@G32@@": g32.get("transform"),
        "@@G62@@": g62.get("transform"),
        "@@KNOB@@": knob,
        "@@ARC_LOCKED@@": arc_locked.get("d"),
        "@@ARC_UNLOCKED@@": arc_unlocked.get("d"),
        "@@ARC_LOCKED_STYLE@@": arc_locked.get("style"),
        "@@ARC_UNLOCKED_STYLE@@": arc_unlocked.get("style"),
    }.items():
        if key not in out:
            raise SystemExit(f"error: {key} is missing from {TEMPLATE.name}")
        out = out.replace(key, value)
    if "@@" in out:
        raise SystemExit(f"error: {TEMPLATE.name} has a placeholder this script does not fill")
    ET.fromstring(out)  # well-formed, or this raises before anything is written
    OUTPUT.write_text(out, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(HERE.parent)} ({len(out.encode())} bytes, {len(paths)} knob paths)")


if __name__ == "__main__":
    sys.exit(main())
