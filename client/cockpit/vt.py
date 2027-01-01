"""A small terminal for the tests of the host list: it reads what a program writes, as xterm would, and keeps the screen, what scrolled
out of it, and what the program switched on. It answers the questions a program asks a terminal. Screens can be saved as HTML.

Not a whole xterm: what the list, a shell and the usual full-screen programs send."""
import html, re, unicodedata

DEFAULT = None
PALETTE = ["#000000", "#cd3131", "#0dbc79", "#e5e510", "#2472c8", "#bc3fbc", "#11a8cd", "#e5e5e5", "#666666", "#f14c4c", "#23d18b", "#f5f543", "#3b8eea", "#d670d6", "#29b8db", "#ffffff"]
LIGHT_PALETTE = ["#000000", "#cd3131", "#107c41", "#949800", "#0451a5", "#bc05bc", "#0598bc", "#555555", "#666666", "#cd3131", "#14ce14", "#b5ba00", "#0451a5", "#bc05bc", "#0598bc", "#a5a5a5"]


def colour_of(n, palette):
    if n < 16:
        return palette[n]
    if n < 232:
        n -= 16
        return "#%02x%02x%02x" % tuple(0 if v == 0 else 55 + 40 * v for v in (n // 36, n // 6 % 6, n % 6))
    return "#%02x%02x%02x" % ((8 + 10 * (n - 232),) * 3)


def width_of(ch):
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


class Cell:
    __slots__ = ("ch", "fg", "bg", "attrs")

    def __init__(self, ch=" ", fg=DEFAULT, bg=DEFAULT, attrs=frozenset()):
        self.ch, self.fg, self.bg, self.attrs = ch, fg, bg, attrs


class Screen:
    def __init__(self, rows, cols, light=False):
        self.rows, self.cols, self.light = rows, cols, light
        # The ground and the text of the terminal itself: those of the drawing (docs/design/tui-options.html), or black on white.
        self.ground, self.ink = ("#ffffff", "#1e1e1e") if light else ("#0f1117", "#d5d9e0")
        self.main = [self.blank() for _ in range(rows)]
        self.grid = self.main
        self.other = None  # The usual screen while the other one is shown.
        self.scrollback = []
        self.r = self.c = 0
        self.saved = (0, 0)
        self.top, self.bottom = 0, rows - 1
        self.fg = self.bg = DEFAULT
        self.attrs = frozenset()
        self.modes = set()  # Private modes that are on.
        self.keyboard = 0  # How often the keyboard was changed with `CSI > u`.
        self.title = ""
        self.titles = []  # Those that were put aside with `CSI 22 t`.
        self.pending = b""
        self.answers = b""  # What the terminal says back; the test passes it on.
        self.bells = 0
        self.silent = False  # A terminal that does not say which colours it has.
        self.wrap = False

    def blank(self):
        return [Cell() for _ in range(self.cols)]

    def erased(self):
        """A row that an order made empty: as in xterm it has the ground that is set."""
        return [Cell(bg=self.bg) for _ in range(self.cols)]

    # --- what the screen shows ---

    def line(self, row, grid=None):
        return "".join(c.ch for c in (grid or self.grid)[row]).rstrip()

    def signs(self, row):
        """The cells of a row as a terminal shows them: of a sign of two cells that lost one of them, nothing is left. Which colours
        that place has then is not the same in all terminals, so it is marked as `half`."""
        cells = self.grid[row]
        out = []
        for c, cell in enumerate(cells):
            first = cell.ch and width_of(cell.ch[0]) == 2 and not (c + 1 < len(cells) and cells[c + 1].ch == "")
            second = cell.ch == "" and not (c > 0 and cells[c - 1].ch and width_of(cells[c - 1].ch[0]) == 2)
            out.append(Cell(" ", cell.fg, cell.bg, frozenset({"half"})) if first or second else cell)
        return out

    def text(self):
        return "\n".join(self.line(r) for r in range(self.rows))

    def history(self):
        """What scrolled out at the top, and the screen."""
        return "\n".join(["".join(c.ch for c in row).rstrip() for row in self.scrollback] + [self.line(r) for r in range(self.rows)])

    def find(self, text):
        """The row and column where the text starts, or None."""
        for r in range(self.rows):
            line = "".join(c.ch for c in self.grid[r])
            if (i := line.find(text)) >= 0:
                return r, sum(1 for c in line[:i] if c != "")
        return None

    def resize(self, rows, cols):
        # The shown screen and, while the other one is shown, the usual one behind it.
        for grid in {id(g): g for g in (self.grid, self.main, self.other) if g is not None}.values():
            for row in grid:
                del row[cols:]
                row.extend(Cell() for _ in range(cols - len(row)))
            while len(grid) > rows:
                (self.scrollback if grid is self.main and self.other is None else []).append(grid.pop(0))
            while len(grid) < rows:
                grid.append([Cell() for _ in range(cols)])
        self.rows, self.cols = rows, cols
        self.top, self.bottom = 0, rows - 1
        self.r, self.c = min(self.r, rows - 1), min(self.c, cols - 1)

    # --- reading ---

    def feed(self, data):
        data = self.pending + data
        self.pending = b""
        i = 0
        while i < len(data):
            b = data[i]
            if b == 0x1B:
                n = self.escape(data, i)
                if n == 0:
                    self.pending = data[i:]
                    return
                i += n
            elif b < 0x20 or b == 0x7F:
                self.control(b)
                i += 1
            else:
                n = 1 if b < 0x80 else 2 if b < 0xE0 else 3 if b < 0xF0 else 4
                if i + n > len(data):
                    self.pending = data[i:]
                    return
                self.put(data[i : i + n].decode(errors="replace"))
                i += n

    def control(self, b):
        if b == 0x0D:
            self.c, self.wrap = 0, False
        elif b in (0x0A, 0x0B, 0x0C):
            self.down()
        elif b == 0x08:
            self.c, self.wrap = max(0, self.c - 1), False
        elif b == 0x09:
            self.c = min(self.cols - 1, (self.c // 8 + 1) * 8)
        elif b == 0x07:
            self.bells += 1

    def down(self):
        self.wrap = False
        if self.r == self.bottom:
            self.scroll_up(1)
        elif self.r < self.rows - 1:
            self.r += 1

    def scroll_up(self, n):
        for _ in range(n):
            gone = self.grid.pop(self.top)
            # As in xterm: a line leaves for the history only from the top of the usual screen.
            if self.top == 0 and self.other is None:
                self.scrollback.append(gone)
            self.grid.insert(self.bottom, self.erased())

    def scroll_down(self, n):
        for _ in range(n):
            self.grid.pop(self.bottom)
            self.grid.insert(self.top, self.erased())

    def put(self, ch):
        w = width_of(ch)
        if w == 0:
            if self.c > 0:
                self.grid[self.r][self.c - 1 if not self.wrap else self.c].ch += ch
            return
        if self.wrap or self.c + w > self.cols:
            self.c = 0
            self.down()
        self.grid[self.r][self.c] = Cell(ch, self.fg, self.bg, self.attrs)
        if w == 2 and self.c + 1 < self.cols:
            self.grid[self.r][self.c + 1] = Cell("", self.fg, self.bg, self.attrs)
        self.c += w
        if self.c >= self.cols:
            self.c, self.wrap = self.cols - 1, True

    def escape(self, data, i):
        """The length of the sequence at `i`, or 0 if its end is still to come."""
        if i + 1 >= len(data):
            return 0
        kind = data[i + 1 : i + 2]
        if kind == b"[":
            m = re.compile(rb"\x1b\[([\x30-\x3f]*)([\x20-\x2f]*)([\x40-\x7e])").match(data, i)
            if not m:
                # CAN and SUB break off whatever was begun, as in every terminal.
                if broken := re.compile(rb"\x1b\[[\x20-\x3f]*[\x18\x1a]").match(data, i):
                    return broken.end() - i
                return 0 if re.compile(rb"\x1b\[[\x20-\x3f]*$").match(data, i) else 2
            self.csi(m.group(1).decode(), m.group(2).decode(), m.group(3).decode())
            return m.end() - i
        if kind in (b"]", b"P", b"_", b"^", b"X"):
            m = re.compile(rb"\x1b[\]P_^X](.*?)(\x07|\x1b\\|\x18|\x1a)", re.S).match(data, i)
            if not m:
                return 0
            if kind == b"]" and m.group(2) not in (b"\x18", b"\x1a"):
                self.osc(m.group(1).decode(errors="replace"))
            return m.end() - i
        if kind in (b"(", b")", b"#", b" "):
            return 0 if i + 2 >= len(data) else 3
        if kind == b"7":
            self.saved = (self.r, self.c)
        elif kind == b"8":
            self.r, self.c = self.saved
        elif kind == b"M":
            self.wrap = False
            if self.r == self.top:
                self.scroll_down(1)
            else:
                self.r = max(0, self.r - 1)
        elif kind == b"D":
            self.down()
        elif kind == b"E":
            self.c = 0
            self.down()
        elif kind == b"c":
            self.__init__(self.rows, self.cols, self.light)
        return 2

    def osc(self, text):
        n, _, rest = text.partition(";")
        if n in ("0", "2"):
            self.title = rest
        elif n in ("10", "11") and rest == "?" and not self.silent:
            dark = (n == "11") != self.light
            self.answers += f"\x1b]{n};rgb:{'0f0f/1111/1717' if dark else 'ffff/ffff/ffff'}\x1b\\".encode()

    def csi(self, args, between, end):
        private = args[:1] if args[:1] in ("?", ">", "<", "=") else ""
        numbers = [int(x) if x.isdigit() else 0 for x in re.split("[;:]", args[len(private) :])] if args[len(private) :] else []
        n = numbers[0] if numbers and numbers[0] else 1
        self.wrap = False if end not in "mhl" else self.wrap
        if private == "?" and end in "hl":
            for m in numbers:
                self.mode(m, end == "h")
        elif private == "?" and end == "p" and between == "$":
            self.answers += f"\x1b[?{numbers[0]};{1 if numbers[0] in self.modes else 2}$y".encode()
        elif private == "?" and end == "u":
            self.answers += b"\x1b[?0u" if self.kitty else b""
        elif private == ">" and end == "u":
            self.keyboard += 1
        elif private == "<" and end == "u":
            self.keyboard = max(0, self.keyboard - n)
        elif private:
            if end == "c" and private == ">":
                self.answers += b"\x1b[>0;0;0c"
        elif end == "m":
            self.sgr(numbers or [0])
        elif end in "Hf":
            self.r = min(self.rows, max(1, numbers[0] if numbers else 1)) - 1
            self.c = min(self.cols, max(1, numbers[1] if len(numbers) > 1 else 1)) - 1
        elif end == "A":
            # As in xterm: from inside the rows that scroll, the cursor does not leave them this way.
            self.r = max(self.top if self.r >= self.top else 0, self.r - n)
        elif end == "B":
            self.r = min(self.bottom if self.r <= self.bottom else self.rows - 1, self.r + n)
        elif end == "C":
            self.c = min(self.cols - 1, self.c + n)
        elif end == "D":
            self.c = max(0, self.c - n)
        elif end == "G":
            self.c = min(self.cols, n) - 1
        elif end == "d":
            self.r = min(self.rows, n) - 1
        elif end == "E":
            self.r, self.c = min(self.rows - 1, self.r + n), 0
        elif end == "J":
            self.erase_screen(numbers[0] if numbers else 0)
        elif end == "K":
            how = numbers[0] if numbers else 0
            for c in range(0 if how else self.c, self.c + 1 if how == 1 else self.cols):
                self.grid[self.r][c] = Cell(bg=self.bg)
        elif end == "X":
            for c in range(self.c, min(self.cols, self.c + n)):
                self.grid[self.r][c] = Cell(bg=self.bg)
        elif end == "L" and self.top <= self.r <= self.bottom:
            for _ in range(n):
                self.grid.pop(self.bottom)
                self.grid.insert(self.r, self.erased())
            # As in xterm and the VT102: the cursor is in the first column afterwards.
            self.c = 0
        elif end == "M" and self.top <= self.r <= self.bottom:
            for _ in range(n):
                self.grid.pop(self.r)
                self.grid.insert(self.bottom, self.erased())
            self.c = 0
        elif end == "P":
            row = self.grid[self.r]
            del row[self.c : self.c + n]
            row.extend(Cell(bg=self.bg) for _ in range(self.cols - len(row)))
        elif end == "@":
            row = self.grid[self.r]
            for _ in range(n):
                row.insert(self.c, Cell(bg=self.bg))
            del row[self.cols :]
        elif end == "b" and self.c > 0:
            for _ in range(n):
                self.put(self.grid[self.r][self.c - 1].ch or " ")
        elif end == "S":
            self.scroll_up(n)
        elif end == "T":
            self.scroll_down(n)
        elif end == "r":
            top = (numbers[0] if numbers and numbers[0] else 1) - 1
            bottom = (numbers[1] if len(numbers) > 1 and numbers[1] else self.rows) - 1
            if top < bottom < self.rows:
                self.top, self.bottom = top, bottom
            self.r = self.c = 0
        elif end == "c":
            self.answers += b"\x1b[?62;22c"
        elif end == "n" and numbers == [6]:
            self.answers += f"\x1b[{self.r + 1};{self.c + 1}R".encode()
        elif end == "n" and numbers == [5] and self.status:
            # "I work", which every terminal says when it is asked.
            self.answers += b"\x1b[0n"
        elif end == "t" and numbers[:1] in ([22], [23]) and self.keeps_titles:
            # The title that was there is kept, and comes back.
            if numbers[0] == 22:
                self.titles.append(self.title)
            elif self.titles:
                self.title = self.titles.pop()
        elif end == "s":
            self.saved = (self.r, self.c)
        elif end == "u":
            self.r, self.c = self.saved

    kitty = False
    status = True
    keeps_titles = True  # Not every terminal has a place for a title that was put aside.

    def erase_screen(self, how):
        if how == 3:
            self.scrollback.clear()
            return
        for r in range(self.rows):
            if how == 2 or (how == 0 and r > self.r) or (how == 1 and r < self.r):
                self.grid[r] = [Cell(bg=self.bg) for _ in range(self.cols)]
            elif r == self.r:
                for c in range(self.c if how == 0 else 0, self.cols if how == 0 else self.c + 1):
                    self.grid[r][c] = Cell(bg=self.bg)

    def mode(self, m, on):
        (self.modes.add if on else self.modes.discard)(m)
        if m in (47, 1047, 1049):
            if on and self.other is None:
                if m == 1049:
                    # As in xterm: the place of the cursor and the pen are put aside, and come back.
                    self.saved_main = (self.r, self.c, self.fg, self.bg, self.attrs)
                self.other, self.grid = self.main, [self.blank() for _ in range(self.rows)]
            elif not on and self.other is not None:
                self.grid, self.other = self.main, None
                if m == 1049:
                    self.r, self.c, self.fg, self.bg, self.attrs = self.saved_main
            self.top, self.bottom = 0, self.rows - 1

    def sgr(self, numbers):
        i = 0
        while i < len(numbers):
            n = numbers[i]
            names = {1: "bold", 2: "dim", 3: "italic", 4: "underline", 7: "reverse", 9: "strike"}
            if n == 0:
                self.fg = self.bg = DEFAULT
                self.attrs = frozenset()
            elif n in names:
                self.attrs = self.attrs | {names[n]}
            elif n in (21, 22):
                self.attrs = self.attrs - {"bold", "dim"}
            elif n in (23, 24, 27, 29):
                self.attrs = self.attrs - {names[n - 20]}
            elif 30 <= n <= 37 or 90 <= n <= 97:
                self.fg = n - 30 if n < 90 else n - 82
            elif 40 <= n <= 47 or 100 <= n <= 107:
                self.bg = n - 40 if n < 100 else n - 92
            elif n == 39:
                self.fg = DEFAULT
            elif n == 49:
                self.bg = DEFAULT
            elif n in (38, 48) and i + 1 < len(numbers):
                if numbers[i + 1] == 5 and i + 2 < len(numbers):
                    value, i = numbers[i + 2], i + 2
                elif numbers[i + 1] == 2 and i + 4 < len(numbers):
                    value, i = "#%02x%02x%02x" % tuple(numbers[i + 2 : i + 5]), i + 4
                else:
                    value = DEFAULT
                if n == 38:
                    self.fg = value
                else:
                    self.bg = value
            i += 1

    # --- pictures ---

    def colours(self, cell):
        palette = LIGHT_PALETTE if self.light else PALETTE
        ground, ink = self.ground, self.ink
        fg = ink if cell.fg is DEFAULT else cell.fg if isinstance(cell.fg, str) else colour_of(cell.fg, palette)
        bg = ground if cell.bg is DEFAULT else cell.bg if isinstance(cell.bg, str) else colour_of(cell.bg, palette)
        return (bg, fg) if "reverse" in cell.attrs else (fg, bg)

    def html(self, title=""):
        """The screen as a page: one box per cell, so that wide characters and frames stay in their columns."""
        ground = self.ground
        out = [
            f"<!doctype html><meta charset=utf-8><title>{html.escape(title)}</title><style>body{{margin:0;background:{ground}}}"
            "pre{margin:12px;font:16px/20px 'DejaVu Sans Mono','Cascadia Mono',Menlo,Consolas,monospace}"
            "pre i{font-style:normal;display:inline-block;width:1ch;height:20px;vertical-align:top;overflow:visible;white-space:pre}pre i.w{width:2ch}</style><pre>"
        ]
        for r in range(self.rows):
            for c, cell in enumerate(self.grid[r]):
                if cell.ch == "":
                    continue
                fg, bg = self.colours(cell)
                style = f"color:{fg};background:{bg}"
                if "bold" in cell.attrs:
                    style += ";font-weight:bold"
                if "dim" in cell.attrs:
                    style += ";opacity:.6"
                if "underline" in cell.attrs:
                    style += ";text-decoration:underline"
                if "italic" in cell.attrs:
                    style += ";font-style:italic"
                wide = c + 1 < self.cols and self.grid[r][c + 1].ch == ""
                out.append(f'<i{" class=w" if wide else ""} style="{style}">{html.escape(cell.ch)}</i>')
            out.append("\n")
        out.append("</pre>")
        return "".join(out)

    def png(self, path, cursor=False):
        """The screen as a picture. Needs Pillow and a font with one width; frames are drawn as lines, so that they meet. `cursor`: with a
        block where the cursor is."""
        from PIL import Image, ImageDraw, ImageFont

        def font(names, size=15):
            for n in names:
                try:
                    return ImageFont.truetype(n, size)
                except OSError:
                    pass
            return ImageFont.load_default()

        plain, bold = font(["DejaVuSansMono.ttf", "LiberationMono-Regular.ttf"]), font(["DejaVuSansMono-Bold.ttf", "LiberationMono-Bold.ttf"])
        wide = font(["/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", "/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc", "/usr/share/fonts/opentype/noto/NotoSerifCJK-Bold.ttc"], 16)
        w, h, edge = 9, 19, 10
        ground = self.ground
        image = Image.new("RGB", (self.cols * w + 2 * edge, self.rows * h + 2 * edge), ground)
        draw = ImageDraw.Draw(image)
        # Which ways a line leaves the middle of its cell: left, right, up, down.
        lines = {"─": "lr", "│": "ud", "╭": "rd", "╮": "ld", "╰": "ru", "╯": "lu", "┌": "rd", "┐": "ld", "└": "ru", "┘": "lu", "├": "udr", "┤": "udl", "┬": "lrd", "┴": "lru", "┼": "lrud",
                 "═": "LR", "║": "UD", "╔": "RD", "╗": "LD", "╚": "RU", "╝": "LU"}
        for r in range(self.rows):
            for c, cell in enumerate(self.grid[r]):
                if cell.ch == "":
                    continue
                fg, bg = self.colours(cell)
                if "dim" in cell.attrs:
                    fg = "#%02x%02x%02x" % tuple((int(fg[i:i + 2], 16) * 6 + int(bg[i:i + 2], 16) * 4) // 10 for i in (1, 3, 5))
                x, y = edge + c * w, edge + r * h
                cells = 2 if c + 1 < self.cols and self.grid[r][c + 1].ch == "" else 1
                if bg != ground:
                    draw.rectangle([x, y, x + cells * w - 1, y + h - 1], fill=bg)
                if cell.ch in "╭╮╰╯" and cell.ch:
                    # A quarter of a circle from the middle of one side to the middle of the next.
                    mx, my, q = x + w // 2, y + h // 2, w // 2
                    right, down = cell.ch in "╭╰", cell.ch in "╭╮"
                    cx, cy = (mx + q if right else mx - q), (my + q if down else my - q)
                    start = {(True, True): 180, (False, True): 270, (False, False): 0, (True, False): 90}[(right, down)]
                    draw.arc([cx - q, cy - q, cx + q, cy + q], start, start + 90, fill=fg)
                    draw.line([(mx, cy), (mx, y + h if down else y)], fill=fg)
                    draw.line([(cx, my), (x + w if right else x, my)], fill=fg)
                elif cell.ch in lines:
                    mx, my, ways = x + w // 2, y + h // 2, lines[cell.ch]
                    for gap in ((-1, 1) if ways.isupper() else (0,)):
                        for way in ways.lower():
                            if way in "lr":
                                draw.line([(x if way == "l" else mx, my + gap), (mx if way == "l" else x + w, my + gap)], fill=fg)
                            else:
                                draw.line([(mx + gap, y if way == "u" else my), (mx + gap, my if way == "u" else y + h)], fill=fg)
                elif cell.ch != " ":
                    f = wide if cells == 2 else bold if "bold" in cell.attrs else plain
                    draw.text((x, y + (0 if cells == 2 else 1)), cell.ch, font=f, fill=fg)
                if "underline" in cell.attrs:
                    draw.line([(x, y + h - 2), (x + cells * w - 1, y + h - 2)], fill=fg)
        if cursor and self.r < self.rows and self.c < self.cols:
            x, y, ch = edge + self.c * w, edge + self.r * h, self.grid[self.r][self.c].ch
            draw.rectangle([x, y, x + w - 1, y + h - 1], fill=self.ink)
            if ch.strip():
                draw.text((x, y + 1), ch, font=plain, fill=ground)
        image.save(path)
