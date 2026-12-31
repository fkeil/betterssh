#!/usr/bin/env python3
"""All themes in one picture: client/cockpit/overview.py PICTURES OUT.png

PICTURES is the directory that `PICTURES=DIR client/cockpit.py pictures_of_the_themes` and the same case of client/focus.py wrote
to: for every theme, and for each of its sides, the list in a small window and a session with the panel in another. Needs Pillow."""
import pathlib, sys

from PIL import Image, ImageDraw, ImageFont

# In rows of three: the two sides of a theme stand beside each other, those with one side and the two of high contrast in the last column.
LOOKS = [
    ("default", False, "Default", "dark terminal"), ("default", True, "Default", "light terminal"), ("none", False, "No colour", "bold, faint and inverted only"),
    ("catppuccin", False, "Catppuccin", "Mocha"), ("catppuccin", True, "Catppuccin", "Latte"), ("dracula", False, "Dracula", ""),
    ("gruvbox", False, "Gruvbox", "dark"), ("gruvbox", True, "Gruvbox", "light"), ("nord", False, "Nord", ""),
    ("solarized", False, "Solarized", "dark"), ("solarized", True, "Solarized", "light"), ("high-contrast", False, "High contrast", "dark"),
    ("tokyo-night", False, "Tokyo Night", "Night"), ("tokyo-night", True, "Tokyo Night", "Light"), ("high-contrast", True, "High contrast", "light"),
]
WIDE, COLUMNS, GAP, EDGE = 1600, 3, 20, 24
GROUND, INK, FAINT = "#1b1d22", "#e8eaee", "#9aa1ad"


def font(size, bold=False):
    for name in (("DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf") if bold else ("DejaVuSans.ttf", "LiberationSans-Regular.ttf")):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            pass
    return ImageFont.load_default()


def main(pictures, out):
    tile = (WIDE - 2 * EDGE - (COLUMNS - 1) * GAP) // COLUMNS

    def screen(part, size, name, light):
        image = Image.open(pictures / f"small-{part}-{name}-{size}{'-light' if light else ''}.png").convert("RGB")
        return image.resize((tile, round(image.height * tile / image.width)), Image.LANCZOS)

    cells = [(screen("list", "80x17", name, light), screen("panel", "90x17", name, light), title, side, name) for name, light, title, side in LOOKS]
    label, between, head = 34, 6, 86
    high = label + max(a.height + between + b.height for a, b, *_ in cells)
    rows = (len(cells) + COLUMNS - 1) // COLUMNS
    image = Image.new("RGB", (WIDE, head + rows * (high + GAP) + EDGE), GROUND)
    draw = ImageDraw.Draw(image)
    draw.text((EDGE, 20), "bssh themes", font=font(26, True), fill=INK)
    draw.text((EDGE, 54), "The list of hosts, and a session with the panel beside the shell. Ctrl+Y in the list, Ctrl+] t in a session, or: bssh theme NAME", font=font(15), fill=FAINT)
    for i, (first, second, title, side, name) in enumerate(cells):
        x, y = EDGE + (i % COLUMNS) * (tile + GAP), head + (i // COLUMNS) * (high + GAP)
        draw.text((x, y + 4), title, font=font(18, True), fill=INK)
        wide = draw.textlength(title, font=font(18, True))
        draw.text((x + wide + 10, y + 7), side, font=font(15), fill=FAINT)
        word = f"bssh theme {name}"
        draw.text((x + tile - draw.textlength(word, font=font(14)), y + 8), word, font=font(14), fill=FAINT)
        image.paste(first, (x, y + label))
        image.paste(second, (x, y + label + first.height + between))
    out.parent.mkdir(parents=True, exist_ok=True)
    image.save(out, optimize=True)
    print(f"{out}: {image.width}x{image.height}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
