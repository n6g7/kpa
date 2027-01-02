# kpa's icon

![Every variant of the icon, at every size, on a dark and a light panel](overview.svg)

A padlock: its body is three chevrons stacked point down, its shackle a gray
arch over them. Every file here, and the PNGs the tray and the browser
extension ship, comes from [`generate.py`](generate.py), which holds the
numbers this page describes.

## Variants

| Variant | Body | Shackle | Shown by |
|---|---|---|---|
| Locked | blue | closed | the tray while every database is locked; the extension's button and the README, which don't follow lock state |
| Unlocked | green | raised, its right leg out of the body | the tray once any database is unlocked |
| Error | red | closed | the tray after an unlock started from its menu fails |
| Badge | the unlocked icon with a magenta disc in its bottom-right corner | raised | nothing yet: it is drawn in the overview only |
| Monochrome | black, one colour | as above | the macOS tray, in the lock state's variant, as a template image the menu bar colours itself; between locked and unlocked it plays the animation below |

The badge would show how many logins kpa has for the page in the browser's
current tab. It is on the unlocked icon only, since kpa can't count the logins
of a locked database.

## Colours

| Part | Left half | Right half |
|---|---|---|
| Body, locked | `#2F6FDE` | `#2861C8` |
| Body, unlocked | `#22A05A` | `#1C8C4E` |
| Body, error | `#D93B3B` | `#C23232` |
| Shackle | `#B6BDC5` | |
| Badge | `#D6336C`, characters `#FFFFFF` | |
| Monochrome | `#000000` | |

The background is transparent.

## Shape

- **Body.** Three V-shaped strokes with round caps and joins. The master's
  arms slope at 20 degrees. The right half of each stroke is a step darker
  than the left, which gives the body its depth.
- **Shackle.** An arch whose legs end inside the top chevron. Unlocked, it
  rises by `lift` and its right leg comes out of the body, its end `lift +
  cheat` above where it is hidden when locked: `cheat` is how much shorter
  than rigid the leg is, so a clear gap stays under it (0.5, 0.25, 1 and 1
  px at 16, 22, 32 and 44 px; none on the master; 2 on the macOS tray's
  monochrome 32 px grid, one pixel more clear gap than the colour icon's).
  `lift` is 2, 4, 4 and 7 px on those grids and 36 on the master.
- **Placement.** The box around body and shackle is kept vertically centred
  in the canvas, and the shackle's rise makes it `lift` taller, so rising
  moves the body down by half of that and the shackle's top up by half of
  it. The body's offset is whole pixels when locked and unlocked, so the
  chevrons stay sharp (a half pixel rounds toward zero), which leaves the
  box at most half a pixel off centre. Locked and error are the shackle
  closed, unlocked is it raised, each at that placement. The extension's
  icons are the locked icon without it: they are cropped to the shackle and
  have no room to rise.
- **Badge.** A disc in the bottom-right corner, with the body cut away in a
  ring around it. It holds the count, 1 to 9, then "9+", in white
  characters drawn as round-capped strokes, so they need no font; the plus
  is smaller than a digit. Below 32 px a digit can't be read, so the badge is
  a smaller, plain dot there. There is no badge at 0.
- **Monochrome.** One colour, no shading. Without red, the error variant
  carries a badge with a "!" cut out of it.

## Sizes

- `colour/<state>.svg` and `mono/<state>.svg` are the 256 px masters, for
  48 px and up.
- `<state>-16.svg`, `-22`, `-32` and `-44` are each drawn on their own pixel
  grid. Caps, points, legs and the split between the halves fall on whole
  pixels, so the chevrons and the gaps between them stay sharp where the
  master scaled down would blur them together.
- The tray embeds `assets/tray/<state>-22.png`, `-32` and `-44`, from the
  colour grids at those sizes.
- The extension ships `extension/icons/kpa-16.png` and `kpa-32.png` (its
  button) and `kpa-48.png` and `kpa-128.png` (the browser's extensions page).
  They are the locked icon cropped tighter than the tray's: `colour/extension-16.svg`
  and `-32` are grids of their own with the body as wide as the square and
  no room above the shackle for the raised one, and `colour/extension.svg` is
  the master cropped to the icon's box. The icon is taller than it is wide, so
  the 16 px one fills the square's height and 14 px of its width.
- `colour/app.svg` and `kpa.icns` are the macOS app bundle's icon (`kpa.app`,
  which Finder and the system's panels show): the locked padlock on a
  dark slate-navy rounded square, with a lighter shackle, drawn on Apple's
  1024 px grid (the square 824 px, centred, its corners circular, 185 px in
  radius). The square is opaque, with no soft edges and no shadow of its own:
  macOS 26 draws it as it is, with a rim and shadow of its own. A superellipse
  outline (exponent 4 or 5, at 824 px), a full-bleed square and corners
  smoothed over 283 px are put on a grey plate instead.
  `kpa.icns` holds PNGs of it at 16, 32, 64, 128, 256, 512 and
  1024 px, written by `generate.py` without a tool of its own.
- `mono/<state>-22.png`, `-32` and `-44` are the monochrome set at the
  tray's sizes. The macOS tray embeds the 32 px ones, which are 32 by 36 px:
  the grid with 2 px of empty canvas above and below, so the shackle's
  overshoot in the animation has room, and the icon stays at the canvas's
  centre. It shows them 16 by 18 points.

## Animation

The macOS tray moves the shackle between locked and unlocked: up when kpa
unlocks, down when it locks. `mono/frames/unlock-01-32.png` to `-09` and
`lock-01-32.png` to `-09` are the frames between the two static icons, on the
same 32 by 36 canvas, so nothing shifts between a frame and a static icon.
The last of ten steps is the static icon, which has no file of its own.

The shackle's height follows a damped spring (damping 0.35), sampled at ten
times 0.1 to 1 of the 300 ms the animation lasts, one frame every 30 ms. It
overshoots the raised position by about 31 % and rings back about 9 % under
it; the last frame is the static icon exactly. A lock plays the mirror, so it
dips below closed first. `frontends/tray/animation.rs` holds how far up the
shackle is in each frame, which lets a lock that arrives mid-unlock, or the
reverse, carry on from the frame on screen.

## Changing it

Edit `generate.py`, then draw everything again and commit the result:

```sh
nix develop -c python3 assets/icon/generate.py
```

`checks.x86_64-linux.icons`, which CI runs, draws the icon again and fails if
a committed file differs from what the script writes.
