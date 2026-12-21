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
| Monochrome | black, one colour | as above | the macOS tray, in the lock state's variant, as a template image the menu bar colours itself |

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
  rises and its right leg stops short of the body. The body sits at the same
  place in every variant, so the locked icon leaves room above its shackle
  for that rise.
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
- `mono/<state>-22.png`, `-32` and `-44` are the monochrome set at the
  tray's sizes. The macOS tray embeds the 32 px ones and shows them 16
  points wide.

## Changing it

Edit `generate.py`, then draw everything again and commit the result:

```sh
nix develop -c python3 assets/icon/generate.py
```

`checks.x86_64-linux.icons`, which CI runs, draws the icon again and fails if
a committed file differs from what the script writes.
