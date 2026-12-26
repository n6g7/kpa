#!/usr/bin/env python3
"""Draws kpa's icon in every variant and size, and renders the PNGs the tray
and the browser extension ship.

    nix develop -c python3 assets/icon/generate.py [ROOT]

writes every file it makes into the repository, or under ROOT at the same
paths. `checks.x86_64-linux.icons` in flake.nix runs it into a scratch ROOT
and fails if anything differs from the committed files. README.md beside
this script describes the design; the numbers are here.
"""

import math
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

# The chevrons' colours in each state: their left half, then their right
# half a step darker, which gives the body its depth.
BODY = {
    "locked": ("#2F6FDE", "#2861C8"),
    "unlocked": ("#22A05A", "#1C8C4E"),
    "error": ("#D93B3B", "#C23232"),
}
SHACKLE = "#B6BDC5"
BADGE = "#D6336C"
BADGE_TEXT = "#FFFFFF"
# The monochrome set is one colour and transparency, for a menu bar that
# colours its icons itself.
MONO = "#000000"

STATES = ("locked", "unlocked", "error")


@dataclass(frozen=True)
class Grid:
    """Where each part of the icon sits in a square `size` pixels wide."""

    size: int
    # The body: three V-shaped strokes with round caps and joins, each `pitch`
    # below the one above. `cap` is how far each end's centre sits from the
    # middle, `drop` how far the point sits below the ends, and `top` the y of
    # the top chevron's ends.
    cap: float
    drop: float
    stroke: float
    pitch: float
    top: float
    # The shackle: an arch of `radius` (to the middle of its stroke) and
    # `width`. Its top is at `shackle_top` when unlocked and
    # `lift` lower when locked. Its right leg ends just inside the body when
    # locked, so unlocked it ends `lift + cheat` above that: the leg is a little
    # shorter than a rigid one, to leave a clear gap under it. The
    # icon is kept vertically centred in the canvas, so the body moves too
    # (see `centred`).
    radius: float
    width: float
    shackle_top: float
    lift: float
    # The badge: a disc of `badge_radius` centred `badge_centre` from the top
    # and from the left, with the body cut away `ring` around it. Below
    # `DIGITS_FROM`, a badge with no characters is a smaller dot of
    # `dot_radius` centred `dot_centre`.
    badge_radius: float
    badge_centre: float
    ring: float
    dot_radius: float | None = None
    dot_centre: float | None = None
    # How much shorter than rigid the unlocked right leg is: its end rises
    # `cheat` further than `lift` (see above).
    cheat: float = 0


# The master, for 48 px and up. Its arms slope at 20 degrees.
MASTER = Grid(
    size=256, cap=76, drop=76 * math.tan(math.radians(20)), stroke=28, pitch=40, top=132,
    radius=46, width=24, shackle_top=-2, lift=36,
    badge_radius=52, badge_centre=204, ring=9,
)

# Each small size has a grid of its own, with the caps, the points, the legs
# and the split between the halves on whole pixels, so the chevrons and the
# gaps between them stay sharp instead of blurring together. A `drop` of whole
# pixels gives arms a little steeper than the master's.
SMALL = {
    16: Grid(
        size=16, cap=5, drop=2, stroke=2, pitch=3, top=6,
        radius=3, width=2, shackle_top=-1, lift=2, cheat=0.5,
        badge_radius=3.5, badge_centre=12.5, ring=1, dot_radius=2.5, dot_centre=13.5,
    ),
    22: Grid(
        size=22, cap=7, drop=3, stroke=2, pitch=3, top=11,
        radius=4, width=2, shackle_top=0, lift=4, cheat=0.25,
        badge_radius=4.5, badge_centre=17.5, ring=1, dot_radius=3.5, dot_centre=18.5,
    ),
    32: Grid(
        size=32, cap=9, drop=3, stroke=4, pitch=6, top=14,
        radius=5.5, width=3, shackle_top=0, lift=4, cheat=1,
        badge_radius=7, badge_centre=25, ring=1,
    ),
    44: Grid(
        size=44, cap=12.5, drop=5, stroke=5, pitch=7, top=21.5,
        radius=8, width=4, shackle_top=-1, lift=7, cheat=1,
        badge_radius=9, badge_centre=35, ring=2,
    ),
}

# The extension's toolbar icon is the locked variant alone, so its grids leave
# no room above the shackle for the raised one, and widen the body to the
# square's edges: it is taller than it is wide, and the transparent border the
# tray's grids keep around it would only make it smaller in the toolbar. Each
# has its caps, points, legs and split on whole pixels, like the small grids.
EXTENSION = {
    16: Grid(
        size=16, cap=6, drop=2, stroke=2, pitch=3, top=7,
        radius=3, width=2, shackle_top=0, lift=0,
        badge_radius=3.5, badge_centre=12.5, ring=1, dot_radius=2.5, dot_centre=13.5,
    ),
    32: Grid(
        size=32, cap=12, drop=4, stroke=4, pitch=6, top=14,
        radius=7, width=3, shackle_top=0, lift=0,
        badge_radius=7, badge_centre=25, ring=1,
    ),
}

# The master cropped to the locked icon's box, for the extension's 48 px and
# 128 px: the x and y of its corner, and its side.
EXTENSION_CROP = (16, 32, 224)

# The macOS tray's monochrome 32 px icons and the animation's frames are drawn
# on this grid: the 32 px one with the raised shackle's right leg `cheat` 2
# short of rigid, one pixel more clear gap under it than the colour icon's.
TRAY_GRID = replace(SMALL[32], cheat=2)

# The macOS tray's monochrome 32 px icons, and the animation's frames, have
# this many pixels of empty canvas above and below the grid: the shackle's
# overshoot at the spring's peak is taller than the grid, and would be cut off
# at its edge.
TRAY_HEADROOM = 2

# Below this size the badge is a plain dot: a digit can't be read in it.
DIGITS_FROM = 32

# The badge's characters, drawn with a round-capped stroke of `GLYPH_STROKE`
# along these centrelines, in a box 9 tall and as wide as the number after
# each. The plus is smaller than a digit, so "9+" reads as a 9 first.
GLYPHS = {
    "1": ("M0.9 1.8 L3 0 V9", 5),
    "2": ("M0.3 2.3 A2.2 2.2 0 0 1 4.7 2.3 C4.7 4.6 1.4 6 0.2 9 H4.8", 5),
    "3": ("M0.5 0 H4.5 L2.1 3.5 A2.75 2.75 0 1 1 0.2 8.1", 5),
    "4": ("M3.6 9 V0 L0 6.2 H5", 5),
    "5": ("M4.5 0 H0.9 L0.5 4 C1.1 3.6 1.8 3.4 2.5 3.4 A2.8 2.8 0 1 1 0.2 8.2", 5),
    "6": ("M4.2 0.2 C1.9 0.6 0.2 2.8 0.2 6.6 A2.3 2.3 0 1 0 4.8 6.6 A2.3 2.3 0 1 0 0.2 6.6", 5),
    "7": ("M0.2 0 H4.8 L1.7 9", 5),
    "8": ("M2.5 4.1 A2 2 0 1 1 2.5 0.1 A2 2 0 1 1 2.5 4.1 A2.35 2.35 0 1 1 2.5 8.8 A2.35 2.35 0 1 1 2.5 4.1", 5),
    "9": ("M0.8 8.8 C3.1 8.4 4.8 6.2 4.8 2.4 A2.3 2.3 0 1 0 0.2 2.4 A2.3 2.3 0 1 0 4.8 2.4", 5),
    "+": ("M1.6 2.9 V6.1 M0 4.5 H3.2", 3.2),
    "!": ("M2.5 0 V5.6 M2.5 8.8 V8.81", 5),
}
GLYPH_STROKE = 1.8
# The space between two characters' strokes.
GLYPH_GAP = 0.9


# The unlock animation, for the macOS tray: a damped spring maps time t in 0..1
# to how far up the shackle is, 0 closed and 1 raised; past 1 is an overshoot.
# A lock plays the mirror, 1 - spring(t), so it overshoots below closed. There
# are `FRAMES` frames, `FRAME_MS` milliseconds apart; frame i is sampled at
# t = i / FRAMES, and the last is the static icon, so it has no file of its own.
SPRING_DAMPING = 0.35
# The spring's damped oscillation turns this many radians over the animation.
SPRING_PHASE = 8.6
FRAMES = 10
FRAME_MS = 30
# The grid the frames are drawn on.
FRAME_SIZE = 32


def spring(t):
    """A damped spring released at 0 and settling on 1: it overshoots by about
    31 % of the travel, rings back 9 % under it, and is within 4 % of 1 at
    t = 1, where the last frame is set to 1."""
    z = SPRING_DAMPING
    root = math.sqrt(1 - z * z)
    return 1 - math.exp(-z * SPRING_PHASE / root * t) * (
        math.cos(SPRING_PHASE * t) + z / root * math.sin(SPRING_PHASE * t)
    )


def animation(unlocking):
    """How far up the shackle is in each frame of an unlock or a lock, the
    static icon's last."""
    steps = [spring(i / FRAMES) for i in range(1, FRAMES)] + [1]
    return steps if unlocking else [1 - q for q in steps]


def num(v):
    """A coordinate, without trailing zeros."""
    return f"{v:.2f}".rstrip("0").rstrip(".")


def label(count):
    """What a badge for `count` logins says: 1 to 9, then 9+."""
    return str(count) if count <= 9 else "9+"


def text(g, chars, colour):
    """`chars` in the badge's disc, centred, as round-capped strokes."""
    scale = g.badge_radius * (0.105 if len(chars) == 1 else 0.09)
    step = GLYPH_STROKE + GLYPH_GAP
    width = sum(GLYPHS[c][1] for c in chars) + step * (len(chars) - 1)
    x = g.badge_centre - width * scale / 2
    y = g.badge_centre - 4.5 * scale
    paths, offset = [], 0
    for c in chars:
        d, w = GLYPHS[c]
        paths.append(f'<path d="{d}" transform="translate({num(offset)} 0)"/>')
        offset += w + step
    return (
        f'<g transform="translate({num(x)} {num(y)}) scale({num(scale)})" fill="none" stroke="{colour}" '
        f'stroke-width="{GLYPH_STROKE}" stroke-linecap="round" stroke-linejoin="round">{"".join(paths)}</g>'
    )


def centred(g, p):
    """Where the body and the shackle sit, measured from their places in the
    static locked icon, while the shackle is `p` of the way up (0 closed, 1
    raised; past either end is an overshoot).

    The box around body and shackle is `lift * p` taller than the locked one,
    and is kept vertically centred in the canvas: the body moves down by half
    of that growth and the shackle's top up by half of it, so the shackle rises
    `lift * p` relative to the body. Returns the offsets of the body and of the
    shackle, in grid units, down positive. The body's offset is snapped to
    whole pixels at both ends, so the chevrons stay sharp at rest, and the
    snap fades in linearly between.
    """
    bottom = g.top + 2 * g.pitch + g.drop + g.stroke / 2
    height = bottom - (g.shackle_top + g.lift)
    mid = g.size / 2

    def exact(q):
        return mid + (height + g.lift * q) / 2 - bottom

    def snap(v):
        # Halves round toward zero: the unlocked icon, which sits half a pixel
        # off, stays where it is.
        return math.copysign(math.ceil(abs(v) - 0.5), v)

    b0, b1 = exact(0), exact(1)
    w = min(max(p, 0), 1)
    body = exact(p) + (snap(b0) - b0) * (1 - w) + (snap(b1) - b1) * w
    return body, body - g.lift * p


def draw(g, state, mono=False, count=None, ink=MONO, ids="", progress=None, placed=True):
    """One variant on grid `g`, as the (defs, shapes) of an SVG document.

    `count` adds the badge for that many logins; a monochrome error has a
    badge with a cut-out "!", as it has no red to tell it from locked. `ids`
    prefixes every id, for documents that hold more than one variant.
    `progress` draws a frame of the unlock animation instead: the shackle that
    far up, and body and shackle placed by `centred`, in `state`'s colours.
    `placed` False draws the locked icon as the extension's grids have it,
    without that placement.
    """
    centre = g.size / 2
    slope = g.drop / g.cap
    # How much taller than `stroke` an arm is, measured straight down.
    upright = math.hypot(g.cap, g.drop) / g.cap
    defs, shapes = [], []

    # The shackle, behind the body, its legs ending inside the top chevron. It
    # rises by `lift * p`, and its right leg's end by `cheat * p` more, so the
    # leg comes out of the body and is a little shorter when raised. The left
    # leg stays in the body.
    if placed:
        p = (1 if state == "unlocked" else 0) if progress is None else progress
        body_dy, shackle_dy = centred(g, p)
    else:
        p, body_dy, shackle_dy = 0, 0, 0
    top = g.top + body_dy
    arch = g.shackle_top + g.width / 2 + g.radius + g.lift + shackle_dy
    left, right = centre - g.radius, centre + g.radius
    sunk = g.top + (g.cap - g.radius) * slope
    # Locked, the right leg ends a quarter of a stroke below the top chevron's
    # upper edge at the leg's inner side, hidden by the chevron.
    inner = g.top + (g.cap - g.radius + g.width / 2) * slope - g.stroke / 2 * upright
    buried = inner + g.stroke / 4 if placed else sunk
    leg = buried - (g.lift + g.cheat) * p + body_dy
    end = f" V{num(leg)}" if leg > arch else ""
    shackle = ink if mono else SHACKLE
    shapes.append(
        f'<path d="M{num(left)} {num(sunk + body_dy)} V{num(arch)} A{num(g.radius)} {num(g.radius)} 0 0 1 '
        f'{num(right)} {num(arch)}{end}" fill="none" stroke="{shackle}" stroke-width="{num(g.width)}"/>'
    )

    # The body, its right half drawn again a step darker.
    chevrons = " ".join(
        f"M{num(centre - g.cap)} {num(y)} L{num(centre)} {num(y + g.drop)} L{num(centre + g.cap)} {num(y)}"
        for y in (top + i * g.pitch for i in range(3))
    )
    lit, shaded = (ink, ink) if mono else BODY[state]
    style = f'fill="none" stroke-width="{num(g.stroke)}" stroke-linecap="round" stroke-linejoin="round"'
    shapes.append(f'<path d="{chevrons}" stroke="{lit}" {style}/>')
    if shaded != lit:
        defs.append(
            f'<clipPath id="{ids}right"><rect x="{num(centre)}" width="{num(g.size - centre)}" '
            f'height="{g.size}"/></clipPath>'
        )
        shapes.append(f'<path d="{chevrons}" stroke="{shaded}" {style} clip-path="url(#{ids}right)"/>')

    # The badge, with the body cut away around it.
    if mono and state == "error":
        chars, disc, glyph = "!", ink, None
    elif count is not None:
        chars = label(count) if g.size >= DIGITS_FROM else None
        disc, glyph = (ink, None) if mono else (BADGE, BADGE_TEXT)
    else:
        return defs, shapes
    c, r = (g.badge_centre, g.badge_radius) if chars else (g.dot_centre, g.dot_radius)
    c = num(c)
    defs.append(
        f'<mask id="{ids}ring"><rect width="{g.size}" height="{g.size}" fill="#fff"/>'
        f'<circle cx="{c}" cy="{c}" r="{num(r + g.ring)}" fill="#000"/></mask>'
    )
    shapes = [f'<g mask="url(#{ids}ring)">', *shapes, "</g>"]
    if chars and glyph is None:
        # One colour: the characters are cut out of the disc.
        defs.append(
            f'<mask id="{ids}chars"><rect width="{g.size}" height="{g.size}" fill="#fff"/>'
            f'{text(g, chars, "#000")}</mask>'
        )
        shapes.append(f'<circle cx="{c}" cy="{c}" r="{num(r)}" fill="{disc}" mask="url(#{ids}chars)"/>')
    else:
        shapes.append(f'<circle cx="{c}" cy="{c}" r="{num(r)}" fill="{disc}"/>')
        if chars:
            shapes.append(text(g, chars, glyph))
    return defs, shapes


def document(g, defs, shapes, crop=None, headroom=0):
    """The SVG of one variant; `crop`, the x, y and side of a square of the
    grid, shows only that. `headroom` adds that many pixels of empty canvas
    above and below the grid, so the icon keeps its place at the canvas's
    centre."""
    x, y, side = crop or (0, 0, g.size)
    height = side + 2 * headroom
    head = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{side}" height="{height}" '
        f'viewBox="{x} {y - headroom} {side} {height}">'
    )
    body = ([f"<defs>{''.join(defs)}</defs>"] if defs else []) + shapes
    return "\n".join([head, *body, "</svg>", ""])


def overview():
    """Every variant on one sheet, on a dark and a light panel: the master at
    half its size, each small size at twice its own."""
    rows = [
        ("Locked", "locked", False, None),
        ("Unlocked", "unlocked", False, None),
        ("Error", "error", False, None),
        ("3 logins", "unlocked", False, 3),
        ("10 or more", "unlocked", False, 10),
        ("Mono locked", "locked", True, None),
        ("Mono unlocked", "unlocked", True, None),
        ("Mono error", "error", True, None),
    ]
    grids = [MASTER, SMALL[44], SMALL[32], SMALL[22], SMALL[16]]
    shown = [128, 88, 64, 44, 32]
    panels = [("#2B2F36", "#E6E8EB", "#FFFFFF"), ("#F4F5F7", "#30343B", MONO)]
    pad, label_w, row_h = 16, 140, 128 + 2 * 16
    panel_w = sum(shown) + pad * (len(shown) + 1)
    width = label_w + len(panels) * panel_w + pad
    height = 40 + len(rows) * row_h
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'font-family="sans-serif" font-size="14">',
        f'<rect width="{width}" height="{height}" fill="#FFFFFF"/>',
    ]
    for p, (bg, fg, _) in enumerate(panels):
        px = label_w + p * panel_w
        out.append(f'<rect x="{px}" width="{panel_w}" height="{height}" fill="{bg}"/>')
        x = px + pad
        for g, s in zip(grids, shown):
            out.append(f'<text x="{x + s / 2:g}" y="26" text-anchor="middle" fill="{fg}">{g.size} px</text>')
            x += s + pad
    for r, (name, state, mono, count) in enumerate(rows):
        y = 40 + r * row_h
        out.append(f'<text x="{pad}" y="{y + row_h / 2 + 5:g}" fill="#30343B">{name}</text>')
        for p, (_, _, ink) in enumerate(panels):
            x = label_w + p * panel_w + pad
            for i, (g, s) in enumerate(zip(grids, shown)):
                if mono and g.size == TRAY_GRID.size:
                    g = TRAY_GRID
                defs, shapes = draw(g, state, mono, count, ink, ids=f"r{r}p{p}g{i}")
                top = y + (row_h - s) / 2
                out.append(
                    f'<svg x="{x}" y="{top:g}" width="{s}" height="{s}" viewBox="0 0 {g.size} {g.size}">'
                    f"<defs>{''.join(defs)}</defs>{''.join(shapes)}</svg>"
                )
                x += s + pad
    out += ["</svg>", ""]
    return "\n".join(out)


# The macOS app icon: the locked padlock on an opaque squircle, on Apple's
# 1024 px grid (the squircle is 824 px, centred). macOS 26 puts an icon that
# doesn't fill its own squircle, one with transparent corners or soft edges,
# on a grey plate; an opaque one is shown as drawn.
APP_SIZE = 1024
APP_BODY = 824
# The squircle's outline is a superellipse of this exponent.
APP_CURVE = 5
APP_BACKGROUND = ("#30364C", "#151927")
# The padlock is brighter than the tray's and its shackle lighter, so that both
# stand out from the dark background.
APP_COLOURS = {SHACKLE: "#DCE3EC", BODY["locked"][0]: "#3D7DF0", BODY["locked"][1]: "#2F6FDE"}
# How many times the master's padlock is magnified on the squircle.
APP_PADLOCK_SCALE = 2.5


def squircle():
    """The outline of the app icon's squircle."""
    r = APP_BODY / 2
    c = APP_SIZE / 2
    points = []
    steps = 360
    for i in range(steps):
        t = 2 * math.pi * i / steps
        cos, sin = math.cos(t), math.sin(t)
        x = c + r * math.copysign(abs(cos) ** (2 / APP_CURVE), cos)
        y = c + r * math.copysign(abs(sin) ** (2 / APP_CURVE), sin)
        points.append(f"{num(x)},{num(y)}")
    return "M" + " L".join(points) + " Z"


def app_icon():
    """The app icon's SVG: the master's locked padlock, recoloured, centred on
    the squircle."""
    defs, shapes = draw(MASTER, "locked")
    body = "\n".join(shapes)
    for old, new in APP_COLOURS.items():
        body = body.replace(old, new)
    scale = APP_PADLOCK_SCALE
    # The padlock's box on the master is centred on (128, 133.5).
    move = f"translate({num(APP_SIZE / 2 - 128 * scale)} {num(APP_SIZE / 2 - 133.5 * scale)}) scale({scale})"
    top, bottom = APP_BACKGROUND
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{APP_SIZE}" height="{APP_SIZE}" viewBox="0 0 {APP_SIZE} {APP_SIZE}">',
            f"<defs>{''.join(defs)}"
            f'<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">'
            f'<stop offset="0" stop-color="{top}"/><stop offset="1" stop-color="{bottom}"/></linearGradient></defs>',
            f'<path d="{squircle()}" fill="url(#bg)"/>',
            f'<g transform="{move}">',
            body,
            "</g>",
            "</svg>",
            "",
        ]
    )


# The app icon's entries, by their `.icns` type code and the pixel size each
# holds. Each entry is a PNG, rendered from the one SVG.
ICNS = (
    ("icp4", 16),
    ("ic11", 32),
    ("ic12", 64),
    ("ic07", 128),
    ("ic13", 256),
    ("ic08", 256),
    ("ic14", 512),
    ("ic09", 512),
    ("ic10", 1024),
)


def icns(render, svg):
    """The app icon as an `.icns` file: `svg` at each size of `ICNS`, rendered
    by `render(svg, png, size)`."""
    with tempfile.TemporaryDirectory() as scratch:
        entries = b""
        for code, size in ICNS:
            png = Path(scratch) / f"{code}.png"
            render(svg, png, size)
            data = png.read_bytes()
            entries += code.encode() + struct.pack(">I", 8 + len(data)) + data
    return b"icns" + struct.pack(">I", 8 + len(entries)) + entries


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    icon = root / "assets" / "icon"

    def write(path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def render(svg, png, size):
        png.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["resvg", "--width", str(size), svg, png], check=True)

    for kind, mono in (("colour", False), ("mono", True)):
        for state in STATES:
            write(icon / kind / f"{state}.svg", document(MASTER, *draw(MASTER, state, mono)))
            for size, g in SMALL.items():
                tray = mono and size == 32
                g = TRAY_GRID if tray else g
                headroom = TRAY_HEADROOM if tray else 0
                write(icon / kind / f"{state}-{size}.svg", document(g, *draw(g, state, mono), headroom=headroom))
    write(icon / "overview.svg", overview())

    # The tray: one PNG per state at each size it offers its host.
    for state in STATES:
        for size in (22, 32, 44):
            render(icon / "colour" / f"{state}-{size}.svg", root / "assets" / "tray" / f"{state}-{size}.png", size)
            render(icon / "mono" / f"{state}-{size}.svg", icon / "mono" / f"{state}-{size}.png", size)

    # The macOS tray's animation: the monochrome frames between locked and
    # unlocked, on the 32 px grid with the tray's headroom.
    g = TRAY_GRID
    for name, unlocking in (("unlock", True), ("lock", False)):
        for i, p in enumerate(animation(unlocking)[:-1], 1):
            path = icon / "mono" / "frames" / f"{name}-{i:02d}-{FRAME_SIZE}"
            write(path.with_suffix(".svg"), document(g, *draw(g, "locked", True, progress=p), headroom=TRAY_HEADROOM))
            render(path.with_suffix(".svg"), path.with_suffix(".png"), FRAME_SIZE)

    # The macOS app bundle's icon.
    write(icon / "colour" / "app.svg", app_icon())
    (icon / "kpa.icns").write_bytes(icns(render, icon / "colour" / "app.svg"))

    # The extension: the locked icon on grids of its own, and the master cropped.
    for size, g in EXTENSION.items():
        write(icon / "colour" / f"extension-{size}.svg", document(g, *draw(g, "locked", placed=False)))
    write(icon / "colour" / "extension.svg", document(MASTER, *draw(MASTER, "locked", placed=False), crop=EXTENSION_CROP))
    for size in (16, 32):
        render(icon / "colour" / f"extension-{size}.svg", root / "extension" / "icons" / f"kpa-{size}.png", size)
    for size in (48, 128):
        render(icon / "colour" / "extension.svg", root / "extension" / "icons" / f"kpa-{size}.png", size)


if __name__ == "__main__":
    main()
