"""A terminal whose screen is read as a person would read it (vt.py), for the scripts that show something there: client/cockpit.py and
client/focus.py. PICTURES=DIR saves the screens there as HTML, and as PNG if python has Pillow."""
from rig import *

import collections

import vt

# As rig.py does for ^C: a script's background job ignores this signal too, and so would every list that a test wants to end with it.
signal.signal(signal.SIGQUIT, signal.SIG_DFL)

UP, DOWN, PAGE_DOWN, PAGE_UP, HOME, END, ESC, TAB = "\x1b[A", "\x1b[B", "\x1b[6~", "\x1b[5~", "\x1b[H", "\x1b[F", "\x1b", "\t"
# What the list switches on, and so has to switch off: the mouse, the other screen, pasting in brackets and what the library asks for.
ITS_MODES = {1000, 1002, 1003, 1004, 1006, 1049, 2004, 2027, 2031, 2048}
pictures = os.environ.get("PICTURES")
# The same list as bssh.exe in a console of Windows: client/windows/run.py cockpit.py.
WINDOWS = "FAR_PORT" in os.environ
# Windows Terminal says who it is, and so do these tests; OTHER is a terminal there that does not.
WT, OTHER = ({"WT_SESSION": "of-the-tests"}, {"WT_SESSION": ""}) if WINDOWS else ({}, {})
if WINDOWS:
    # The console wants to hear about the focus itself, and keeps that on for as long as it lives.
    ITS_MODES -= {1004}

# The ground and the text of the themes that paint their own, on a dark terminal and, where they have a side for it, on a light one
# (client/plan/theme.blood).
GROUNDS = {
    "catppuccin": (("#1e1e2e", "#cdd6f4"), ("#eff1f5", "#4c4f69")),
    "dracula": (("#282a36", "#f8f8f2"), None),
    "nord": (("#2e3440", "#d8dee9"), None),
    "gruvbox": (("#282828", "#ebdbb2"), ("#fbf1c7", "#3c3836")),
    "solarized": (("#002b36", "#93a1a1"), ("#fdf6e3", "#576c73")),
    "tokyo-night": (("#1a1b26", "#a9b1d6"), ("#e6e7ed", "#343b58")),
    "high-contrast": (("#000000", "#ffffff"), ("#ffffff", "#000000")),
}
THEMES = ("default", *GROUNDS, "none")


def its_own(screen, left=0, right=None, top=0, bottom=None):
    """The cells of this part that are the terminal's own: on its ground, or a sign in its ink. A theme with a ground leaves none in
    what it paints, and paints nothing else."""
    cells = ((r, c, screen.grid[r][c]) for r in range(top, screen.rows if bottom is None else bottom) for c in range(left, screen.cols if right is None else right))
    return [(r, c) for r, c, x in cells if x.bg is None or ((x.ch.strip() or "reverse" in x.attrs) and x.fg is None)]


def grounds(screen, left=0, right=None, top=0, bottom=None):
    """The grounds of this part, the one of most cells first."""
    return [g for g, _ in collections.Counter(x.bg for row in screen.grid[top:bottom] for x in row[left:right]).most_common()]


def as_before(w, what=""):
    """Nothing of a theme is left in the terminal: no cell of the usual screen has a ground, what is written next has the terminal's
    own colours, and no order ever changed the colours of the terminal itself (OSC 4, 10, 11 and their kind)."""
    s = w.screen
    equal((s.other is None, [(r, c) for r in range(s.rows) for c in range(s.cols) if s.grid[r][c].bg is not None][:4], (s.fg, s.bg, set(s.attrs))), (True, [], (None, None, set())), f"{what}: what a theme left in the terminal")
    equal(re.findall(rb"\x1b\](?:4|1[0-9]|10[4-9]|11[0-9]);[^?]", w.out), [], f"{what}: the colours of the terminal itself were changed")
    return w



vm_lock = threading.Lock()


def case_if(here):
    """A case for one kind of computer."""
    return case if here else (lambda f: f)


def vm(command):
    """PowerShell in the VM, started by far.py like bssh.exe: over the connection that this run has already. The ssh server of the VM
    takes only so many who log in, and at times none for a minute."""
    home = dir / "for-the-vm"
    home.mkdir(exist_ok=True)
    text = f"$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {command}"
    with vm_lock:
        out, err, code = run(home, env={"FAR_LINE": f"pwsh -NoProfile -NonInteractive -EncodedCommand {base64.b64encode(text.encode('utf-16-le')).decode()}"}, timeout=90)
    return out.replace("\r\n", "\n") + err.replace("\r\n", "\n")


def there(path):
    """Where far.py puts a file of a home in the VM."""
    rel = str(path.relative_to(dir)).replace(".config/bssh/", "AppData/Roaming/bssh/").replace(".cache/bssh/", "AppData/Local/bssh/")
    return f"{os.environ['FAR_THERE']}/{dir.name}/{rel}"


def text_of(path):
    """What is in a file now. From the VM the files come back only when the program has ended."""
    if not WINDOWS:
        return path.read_text()
    said = vm(f"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{there(path)}'))").strip()
    if not re.fullmatch("[A-Za-z0-9+/=]*", said):
        raise Wrong(f"{path.name} in the VM: {said}")
    return base64.b64decode(said).decode()


def write(path, text):
    """While the program runs."""
    path.write_text(text)
    if WINDOWS:
        vm(f"[IO.File]::WriteAllBytes('{there(path)}', [Convert]::FromBase64String('{base64.b64encode(text.encode()).decode()}'))")


def unlink(path):
    path.unlink(missing_ok=True)
    if WINDOWS:
        vm(f"Remove-Item '{there(path)}'")


def for_the_user_alone(path):
    """Nobody else can read or write the file. On Windows: the user, the system and the administrators, as for the other files of bssh."""
    if not WINDOWS:
        return stat.S_IMODE(path.stat().st_mode) == 0o600
    rule = vm(f"$a = Get-Acl '{there(path)}'; $a.Sddl; '='; $a.GetOwner([Security.Principal.SecurityIdentifier]).Value; '='; [Security.Principal.WindowsIdentity]::GetCurrent().User.Value")
    sddl, owner, user = (x.strip() for x in rule.split("=\n"))
    who = re.findall(r"\((A[^)]*);([^;)]+)\)", sddl.split("D:", 1)[1])
    # What an administrator makes belongs to the administrators.
    return owner in (user, "S-1-5-32-544") and bool(who) and all(kind.startswith("A;") and sid in ("SY", "BA", user) for kind, sid in who)


class Window(Terminal):
    """The program at a terminal that keeps a screen."""

    def __init__(self, home, *args, size=(36, 120), env={}, light=False, silent=False, shell=None, program=None):
        super().__init__(home, *args, env={"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8", **WT, **env}, size=size, shell=shell, program=program)
        self.screen = vt.Screen(*size, light=light)
        self.screen.silent = silent

    def more(self, seconds):
        before = len(self.out)
        got = super().more(seconds)
        if got:
            self.screen.feed(self.out[before:])
            if self.screen.answers:
                os.write(self.fd, self.screen.answers)
                self.screen.answers = b""
        return got

    def until(self, f, what, seconds=PATIENCE):
        """Reads until `f` holds for the screen."""
        end = time.time() + seconds
        while not f():
            if time.time() > end or (not self.more(0.1) and self.p.poll() is not None and not self.more(0)):
                raise Wrong(f"{what} did not come ({'ended' if self.p.poll() is not None else 'running'}, modes {sorted(self.screen.modes)}):\n{self.screen.text()}")
        return self

    def see(self, *texts, seconds=PATIENCE):
        return self.until(lambda: all(t in self.screen.text() for t in texts), f"{texts!r}", seconds)

    def prompt(self, seconds=PATIENCE):
        """The shell of the far side waits."""
        return self.until(lambda: self.screen.line(self.screen.r).endswith("$") and self.screen.c > 1, "the prompt of the shell", seconds)

    def asked(self, text):
        """The line with the cursor ends like this: a question that waits now, not one from before that is still on the screen."""
        return self.until(lambda: self.screen.line(self.screen.r).rstrip().endswith(text), f"the question {text!r}")

    def gone(self, text):
        return self.until(lambda: text not in self.screen.text(), f"the end of {text!r}")

    def key(self, text):
        os.write(self.fd, text.encode())
        return self

    def chosen(self):
        """The name in the row with the mark."""
        for line in self.screen.text().split("\n"):
            if m := re.match(r"(?:│ )?[▸►>] (\S+)", line):
                return m[1]

    def choose(self, key, name):
        return self.key(key).until(lambda: self.chosen() == name, f"the choice of {name!r} (now {self.chosen()!r})")

    def pick(self, text, name=None):
        """Types into the search until the host is the chosen one."""
        name = name or text
        return self.key(text).until(lambda: self.chosen() == name, f"the choice of {name!r} (now {self.chosen()!r})")

    def where(self, text):
        """Where the text is, as the mouse counts: from 1. A picture may come in pieces."""
        self.until(lambda: self.screen.find(text), f"{text!r} to click on", 3)
        found = self.screen.find(text)
        return found[0] + 1, found[1] + 1

    def click(self, text, times=1):
        row, col = self.where(text)
        for _ in range(times):
            self.key(f"\x1b[<0;{col};{row}M\x1b[<0;{col};{row}m")
        return self

    def wheel(self, text, down=True):
        row, col = self.where(text)
        return self.key(f"\x1b[<{65 if down else 64};{col};{row}M")

    def resize(self, rows, cols):
        self.screen.resize(rows, cols)
        super().resize(rows, cols)
        return self

    def in_list(self):
        """The list is there: on the other screen, with the mouse."""
        return self.until(lambda: {1049, 1006} <= self.screen.modes and "Enter Connect" in self.screen.text(), "the list")

    def in_session(self):
        """The terminal is the user's again: the usual screen, and nothing of the list switched on."""
        return self.until(lambda: not (self.screen.modes & ITS_MODES) and self.screen.other is None, "the terminal as it was")

    def flaw(self):
        """What is broken in the picture, if something is: every row of it is there, and no frame is cut, whatever is open."""
        rows, cols = self.screen.rows, self.screen.cols
        text = self.screen.text().split("\n")
        if rows >= 8 and "bssh" not in text[0]:
            return "no first line"
        if rows < 10 or cols < 30:
            return None
        ends = [r for r in range(rows) if text[r][:1] in ("╰", "└")]
        # Below the list the chosen host has a frame of its own where there is no room beside it, and so has the chosen vault.
        want = 2 if cols < 64 and rows >= 16 and ("Enter Connect" in text[rows - 1] or "Esc Hosts" in text[rows - 1]) else 1
        if text[1][:1] not in ("╭", "┌") or len(ends) != want:
            return f"{len(ends)} frames end at the left edge, not {want}"
        # The right edge of the first frame stands in one column, whatever the names are made of.
        edge = [i for i, c in enumerate(self.screen.grid[1]) if c.ch in ("╮", "┐")]
        if not edge or self.screen.grid[ends[0]][edge[0]].ch not in ("╯", "┘") or any(self.screen.grid[r][edge[0]].ch != "│" for r in range(2, ends[0])):
            return "the right edge of the first frame is not in one column"
        # Between the first and the last line every row begins and ends with a piece of a frame.
        for r in range(1, ends[-1] + 1):
            if self.screen.grid[r][0].ch not in tuple("╭┌│╰└") or self.screen.grid[r][cols - 1].ch not in tuple("╮┐│╯┘"):
                return f"row {r} does not begin and end with a frame"
        # Nothing but the line of a message between the frames and the keys.
        if rows - 1 - ends[-1] not in (1, 2):
            return "rows are free below the frames"
        return None

    def whole(self):
        """Nothing is broken, once the picture is all there."""
        try:
            return self.until(lambda: self.flaw() is None, "a whole picture", 3)
        except Wrong:
            raise Wrong(f"{self.flaw()} in\n{self.screen.text()}") from None

    def in_keys(self, *keys):
        """The last line has these keys, and not those of the list."""
        return self.until(lambda: all(k in self.screen.line(self.screen.rows - 1) for k in keys) and ("Enter Connect" in keys or "Enter Connect" not in self.screen.line(self.screen.rows - 1)), f"the keys {keys!r}")

    def shot(self, name):
        if pictures:
            rows, cols = self.screen.rows, self.screen.cols
            file = pathlib.Path(pictures) / f"{name}-{cols}x{rows}{'-light' if self.screen.light else ''}.html"
            file.write_text(self.screen.html(f"bssh: {name} at {cols}x{rows}"))
            with contextlib.suppress(ImportError):
                self.screen.png(file.with_suffix(".png"))
        return self

    def quit(self, code=0, key="\x11"):
        """Leaves, and the terminal is as before the list."""
        self.key(key)
        text = self.end(code)
        equal((self.screen.modes & ITS_MODES, self.screen.other is None, self.screen.keyboard), (set(), True, 0), "what the list left switched on")
        return text
