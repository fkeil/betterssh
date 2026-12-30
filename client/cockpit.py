#!/usr/bin/env python3
"""The host list of `bssh`, at a terminal whose screen is read as a person would read it (cockpit/vt.py): client/cockpit.py [PATTERN]

PICTURES=DIR saves the screens there as HTML, and as PNG if python has Pillow. See rig.py. With bssh.exe, in a pseudo console of the
Windows VM: client/windows/run.py cockpit.py [PATTERN]. A few cases at a time are kinder to the VM than all at once."""
from rig import *

sys.path.insert(0, str(root / "client" / "cockpit"))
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

    def __init__(self, home, *args, size=(36, 120), env={}, light=False, silent=False, shell=None):
        super().__init__(home, *args, env={"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8", **WT, **env}, size=size, shell=shell)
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

    def until(self, f, what, seconds=10):
        """Reads until `f` holds for the screen."""
        end = time.time() + seconds
        while not f():
            if time.time() > end or (not self.more(0.1) and self.p.poll() is not None and not self.more(0)):
                raise Wrong(f"{what} did not come ({'ended' if self.p.poll() is not None else 'running'}, modes {sorted(self.screen.modes)}):\n{self.screen.text()}")
        return self

    def see(self, *texts, seconds=10):
        return self.until(lambda: all(t in self.screen.text() for t in texts), f"{texts!r}", seconds)

    def prompt(self):
        """The shell of the far side waits."""
        return self.until(lambda: self.screen.line(self.screen.r).endswith("$") and self.screen.c > 1, "the prompt of the shell")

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
        # Below the list the chosen host has a frame of its own where there is no room beside it.
        want = 2 if cols < 64 and rows >= 16 and "Enter Connect" in text[rows - 1] else 1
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


def home_with(config="", known=None, book=None, **more):
    if WINDOWS:
        # The user of the VM has another name, and far.py opens the ports that it finds in ssh_config. No host of the list is called so.
        config += f"Host *\n  User {me}\n" + "".join(f"Match host far-{n}\n  Port {n}\n" for n in re.findall(r"(?m)^port = (\d+)", book or "") if int(n) != closed)
    home = new_home(known, config=config, **more)
    if book is not None:
        d = home / ".config" / "bssh"
        d.mkdir(parents=True, mode=0o700)
        (home / ".config").chmod(0o700)
        (d / "hosts.toml").write_text(book)
        (d / "hosts.toml").chmod(0o600)
    return home


def sample():
    """Hosts as somebody may have them. Only `sshd` and `native` lead anywhere."""
    config = f"""Host sshd
  HostName 127.0.0.1
  Port {plain}
Host prod-api-01
  HostName 203.0.113.9
  User ubuntu
Host k8s-primary edge-*
  Port 2222
Host backup-nas
  ProxyJump office-gw
Host office-gw
  HostName gw.example.net
"""
    book = f"""version = 1

[host.native]
address = "127.0.0.1"
port = {good}
group = "test"
tags = ["eu", "bssh"]

[host.web1]
address = "web1.example.lan"
port = 2222
user = "deploy"
group = "prod"

[host.closed]
address = "127.0.0.1"
port = {closed}
"""
    home = home_with(config, [plain, good], book)
    key = (dir / "host-ed25519.pub").read_text()
    with open(home / ".ssh" / "known_hosts", "a") as f:
        f.write(f"gw.example.net {key}local-pi,192.168.1.7 {key}[git.example.org]:2200 {key}")
    return home


def untouched(home):
    """The files of `ssh`, which the list only reads."""
    return {n: ((home / ".ssh" / n).read_bytes(), (home / ".ssh" / n).stat().st_mtime_ns) for n in ("config", "known_hosts")}


# --- when it opens ---


@case
def only_in_a_terminal_and_only_without_arguments():
    home = sample()
    out, err, code = run(home)
    equal((out, code), ("", 255), err)
    has(err, "usage: bssh")
    # A console of Windows has no TERM, and can show the list.
    for env in ({"TERM": "dumb"}, *([] if WINDOWS else [{"TERM": ""}])):
        t = Terminal(home, env=env)
        has(t.end(255), "usage: bssh")
    if not WINDOWS:
        # As `ssh` it is `ssh`.
        (home / "ssh").symlink_to(bssh)
        t = Terminal(home, shell='exec "$0/ssh"'.replace("$0", str(home)))
        text = t.end(255)
        has(text, "usage: ")
        equal("\x1b[?1049h" in text, False, "the list as `ssh`")
    # With a host the list has nothing to say.
    out, err, code = run(home, "-G", "sshd")
    equal(code, 0, err)


# --- the list ---


@case
def no_host_one_host_and_five_hundred():
    w = Window(home_with()).in_list().see("No hosts yet.", "none").whole().shot("empty")
    w.key("\r").see("No host is chosen.")
    # Esc leaves too, when there is no search to empty first.
    w.key(ESC)
    w.end(0)
    w = Window(home_with("Host only\n")).in_list().whole()
    equal(w.chosen(), "only")
    w.see("╭─ Hosts ─", "From ~/.ssh/config: 1", "+ Add host", "╭─ only ─").choose(DOWN, "only").choose(UP, "only").quit()
    home = home_with("".join(f"Host box-{i:03}\n  HostName 10.0.{i // 250}.{i % 250}\n" for i in range(500)))
    begun = time.time()
    w = Window(home).in_list().see("1 of 500", "From ~/.ssh/config: 500").whole().shot("many")
    print(f"     500 hosts are shown after {(time.time() - begun) * 1000:.0f} ms")
    equal(w.chosen(), "box-000")
    # The list has 32 lines here, so a page is 31 hosts.
    w.choose(DOWN, "box-001").choose(PAGE_DOWN, "box-032").see("33 of 500").choose(END, "box-499").see("500 of 500").whole()
    w.choose(PAGE_UP, "box-468").choose(HOME, "box-000").see("1 of 500", "+ Add host")
    # The wheel moves the window, and the choice only as far as it has to.
    w.wheel("box-005").gone("box-000").until(lambda: w.chosen() == "box-001", "the choice in the window")
    w.wheel("box-005", down=False).see("+ Add host", "box-000")
    equal(w.chosen(), "box-001")
    # Typing filters: by name and by address, every word has to fit. Nothing is added while something is searched for.
    w.pick("box-49", "box-490").see("Search: box-49", "─ 10 ─╮", "From ~/.ssh/config: 10").gone("+ Add host")
    w.shot("filter")
    w.pick(" 1.245", "box-495").see("─ 1 ─╮")
    w.key("\x17").see("Search: box-49 ").key("\x15").see("496 of 500")
    equal(w.chosen(), "box-495", "the choice when the search is emptied")
    w.key("nothing-like-it").see("No host fits.", "Enter connects to nothing-like-it").key(ESC).see("1 of 500")
    w.quit()


@case
def names_that_are_wide_long_or_not_text():
    key = (dir / "host-ed25519.pub").read_text()
    long = "l" + "o" * 240 + "ng"
    book = 'version = 1\n\n[host."東京-web-サーバー"]\naddress = "10.1.1.1"\ngroup = "日本"\n\n[host."ünïcödé-ホスト"]\ngroup = "\u202egro\u200bup"\n'
    home = home_with(f"Host {long} plain-one\n", book=book)
    # A name in known_hosts is whatever a server or another program wrote there: here it tries to rename the window, to clear the
    # screen and to ring.
    (home / ".ssh" / "known_hosts").write_bytes(f"evil\x1b]0;owned\x07\x1b[2J\x1b[31mhost {key}bell\x07name,10.9.8.7 {key}\x9b2Jc1 {key}tab\tbed {key}fine.example.org {key}".encode("latin1"))
    for size in ((36, 120), (20, 60), (12, 40)):
        w = Window(home, size=size).in_list().see("東京-web", *(["10.9.8.7", "From known_hosts: "] if size[0] > 20 else [])).whole().shot("odd-names")
        equal((w.screen.title, w.screen.bells), ("bssh", 0), "what a name did to the terminal")
        text = w.screen.text()
        equal(sum(line.count("東京-web") for line in text.split("\n")) >= 1, True)
        # What is no text never reaches the terminal as it is.
        for raw in (b"\x1b]0;owned", b"\x1b[2J\x1b[31mhost", b"\x07name", b"\x9b2J", "\u202e".encode()):
            equal(raw in w.out, False, f"{raw!r} went to the terminal")
        w.choose(END, "fine.example.org").choose(HOME, "東京-web-サーバー")
        w.key("looo").until(lambda: (w.chosen() or "").startswith("looo"), "the long name").whole()
        w.key(ESC).see("+ Add host").choose(DOWN, "plain-one").whole().quit()


@case
def every_size_gives_a_whole_picture():
    # The hosts of hosts.toml by their groups, then where one is added, then the two files of ssh.
    w = Window(sample()).in_list().see("╭─ Network ─", "Vaults: none", "Ctrl+T  test it", "╭─ closed ─")
    order = [w.where(t)[0] for t in ("closed", "test ", "native", "prod ", "web1", "+ Add host", "From ~/.ssh/config: 5", "sshd", "office-gw", "From known_hosts: 2", "local-pi", "git.example.org")]
    equal(order, sorted(order), f"the order of the list:\n{w.screen.text()}")
    w.pick("native").key("\x15").see("+ Add host", "╭─ native ─").whole().shot("list")
    equal(w.chosen(), "native")
    has(w.screen.text(), "Address   ", "Host key  known", "SHA256:", "Tags      eu bssh")
    for rows, cols, there, away in ((20, 60, ["Hosts", "native", "╭─ native ─"], ["Network", "Address "]), (24, 80, ["Address", "Protocol"], ["Network"]), (12, 40, ["native"], ["Address"]),
                                    (5, 20, ["native"], ["Hosts"]), (2, 10, [], []), (50, 200, ["Network", "Address"], []), (36, 120, ["Network", "Address"], [])):
        w.resize(rows, cols)
        w.until(lambda: all(t in w.screen.text() for t in there) and not any(t in w.screen.text() for t in away) and (rows < 6 or "Connect" in w.screen.line(rows - 1)), f"the picture at {cols}x{rows}")
        if rows >= 6:
            w.whole().shot("list")
    # The choice and the search outlive a new size.
    w.pick("web", "web1")
    w.resize(20, 60).until(lambda: w.chosen() == "web1" and "Search: web" in w.screen.text() and "deploy@web1.example.lan port 2222" in w.screen.text(), "the same at 60x20")
    w.whole().shot("filter").quit()


DARK = {"accent": "#ff7b86", "good": "#9ed47a", "amber": "#efbd63", "bad": "#ff5f5f", "dim": "#8b93a3", "edge": "#4a5160", "strong": "#ffffff", "chosen": "#3a1d24", "bar": "#1c202a", "button": "#16080a"}
LIGHT = {"accent": "#b8233a", "good": "#2a7218", "amber": "#8a5a00", "bad": "#b00020", "dim": "#5f6673", "edge": "#a3a9b5", "strong": "#000000", "chosen": "#f9d7dc", "bar": "#e6e8ee", "button": "#ffffff"}


def inks(w):
    """Every colour on the screen that can be seen: the ink of a blank is none."""
    return {x for row in w.screen.grid for c in row for x in ((c.fg, c.bg) if c.ch.strip() or "reverse" in c.attrs else (c.bg,))} - {None}


def cell(w, text, at=0):
    """The cell of the first character of the text, or of one `at` cells further."""
    row, col = w.where(text)
    return w.screen.grid[row - 1][col - 1 + at]


@case
def colours():
    home = sample()
    # The colours of the drawing (docs/design/tui-options.html), and no others. Text and ground stay the terminal's own.
    w = Window(home).in_list().pick("native").key("\x15").see("╭─ Network ─", "+ Add host")
    equal(inks(w) <= set(DARK.values()), True, f"other colours than the drawing's: {inks(w) - set(DARK.values())}")
    mark = cell(w, "▸ native")
    equal((mark.fg, mark.bg, cell(w, "▸ native", 2).fg, cell(w, "▸ native", 2).bg), (DARK["accent"], DARK["chosen"], DARK["strong"], DARK["chosen"]), "the chosen line")
    equal((cell(w, "● bssh").fg, cell(w, "● bssh").bg, cell(w, "╭─ Hosts").fg, cell(w, "╭─ native", 3).fg), (DARK["accent"], DARK["bar"], DARK["edge"], DARK["accent"]), "the mark of bssh, a frame, the name")
    equal((cell(w, "Host key  known", 10).fg, cell(w, " Connect ").bg, cell(w, " Connect ", 1).fg, cell(w, "Enter Connect").fg, cell(w, "Enter Connect", 6).fg),
          (DARK["good"], DARK["accent"], DARK["button"], DARK["strong"], DARK["dim"]), "what is good, the button, a key and its word")
    equal("bold" in cell(w, "Enter Connect").attrs, True, "the keys are bold")
    w.shot("list-colours").quit()
    # Bad news is red, something to look at amber, and both say so in words too.
    w = Window(home).in_list().pick("closed", "closed").see("new: bssh will ask").key("\x14").see("Reachable  no")
    equal((cell(w, "Reachable  no", 11).fg, cell(w, "new: bssh will ask").fg), (DARK["bad"], DARK["amber"]))
    w.shot("test-failed").quit()
    # A light ground, as the terminal says it has: the second palette. The pseudo console of the VM keeps the question to itself, so
    # there the user's setting says it.
    w = Window(home, light=True, env={"BSSH_THEME": "light"} if WINDOWS else {}).in_list()
    w.until(lambda: cell(w, "● bssh").fg == LIGHT["accent"], "the colours for a light ground").see("╭─ Network ─")
    try:
        w.until(lambda: inks(w) <= set(LIGHT.values()), "", 3)
    except Wrong:
        raise Wrong(f"other colours than those for a light ground: {inks(w) - set(LIGHT.values())}") from None
    w.shot("light").quit()
    # What the user sets wins over what the terminal says, both ways.
    w = Window(home, env={"BSSH_THEME": "light"}).in_list().see("╭─ Network ─")
    w.more(0.3)
    equal(cell(w, "● bssh").fg, LIGHT["accent"], "BSSH_THEME=light on a dark terminal")
    w.quit()
    w = Window(home, light=True, env={"BSSH_THEME": "dark"}).in_list().see("╭─ Network ─")
    w.more(0.3)
    equal(cell(w, "● bssh").fg, DARK["accent"], "BSSH_THEME=dark on a light terminal")
    w.quit()
    # A terminal that does not say: dark, or what COLORFGBG says. The list does not wait for the answer.
    w = Window(home, silent=True).in_list().see("╭─ Network ─")
    equal(cell(w, "● bssh").fg, DARK["accent"])
    w.quit()
    w = Window(home, silent=True, env={"COLORFGBG": "0;15"}).in_list().see("╭─ Network ─")
    equal(cell(w, "● bssh").fg, LIGHT["accent"], "COLORFGBG says light")
    w.quit()
    # 256 colours: the nearest of them, and none given as 24 bits.
    # (Windows Terminal is known to show all colours, so here it is another terminal: one with square corners.)
    w = Window(home, env={"COLORTERM": "", **OTHER}).in_list().see("─ Network ─")
    equal((re.findall(rb"\x1b\[[0-9;]*[34]8;2;", w.out), all(isinstance(x, int) and x >= 16 for x in inks(w)), len(inks(w)) >= 8), ([], True, True), f"256 colours: {inks(w)}")
    w.shot("list-256").quit()
    # 16 colours: the chosen line is inverted, and nothing depends on a grey that a scheme may not have.
    w = Window(home, env={"COLORTERM": "", "TERM": "xterm", **OTHER}).in_list().see("─ Network ─")
    equal((all(isinstance(x, int) and x < 16 for x in inks(w)), "reverse" in cell(w, "► closed" if WINDOWS else "▸ closed", 2).attrs, 8 in inks(w)), (True, True, False), f"16 colours: {inks(w)}")
    if WINDOWS:
        # Not Windows Terminal: its font may have no round corners, and no small triangle.
        w.see("┌─ Network ─", "► closed", "● bssh").whole()
    w.shot("list-16").quit()
    # None at all.
    w = Window(home, env={"NO_COLOR": "1"}).in_list().see("╭─ Network ─")
    w.pick("closed", "closed").key("\x14").see("Reachable  no", "refused").shot("no-colour")
    painted = [s for s in re.findall(rb"\x1b\[([0-9;]*)m", w.out) if any(p and (30 <= int(p) <= 49 or 90 <= int(p) <= 107) for p in s.split(b";"))]
    equal((painted, "reverse" in cell(w, "▸ closed", 2).attrs), ([], True), "colours with NO_COLOR")
    w.quit()
    if not WINDOWS:
        # A terminal that is not known to show more than ASCII gets frames of + - |.
        w = Window(home, env={"LANG": "C", "LC_ALL": "C"}).in_list().see("+- Hosts -", "> closed", "* bssh", "+- Network -")
        equal(re.findall("[^\x00-\x7f]", w.screen.text()), [], "signs that are not ASCII")
        w.shot("list-ascii").quit()


@case
def keys_help_and_the_mouse():
    w = Window(sample()).in_list().see("backup-nas")
    # What is open takes the place of the panes: its name is in the first line, its keys in the last, and no frame is cut.
    w.key("?").see("╭─ Keys ─", "bssh  Keys", "Esc Close", "Ctrl+O").whole().shot("help").key("x").gone("╭─ Keys ─")
    equal(("Search: x" in w.screen.text(), "Enter Connect" in w.screen.line(35)), (False, True), "the key that closed the help was typed")
    w.click("? Help").see("╭─ Keys ─").gone("Enter Connect").click("Esc Close").gone("╭─ Keys ─")
    # A click chooses.
    w.click("backup-nas").until(lambda: w.chosen() == "backup-nas", "the click").see("Through", "office-gw")
    w.click("Ctrl+O").see("╭─ Connect to ─", "The same as `bssh user@host`", "Esc Cancel").whole().shot("type").key(ESC).gone("╭─ Connect to")
    w.click("Ctrl+A").see("╭─ Add a host to hosts.toml ─", "bssh  Add a host", "Enter Save").whole()
    # The list stays beside it, but a click there does not change what the form is about.
    w.click("office-gw").more(0.2)
    equal(w.chosen(), "backup-nas")
    w.click("Cancel").gone("Add a host")
    # Pasted text is one line of text, whatever was copied.
    w.key("\x1b[200~ web1\x07\x1b[31m\nrm -rf /\n\x1b[201~").see("Search: web1[31m").until(lambda: w.screen.bells == 0 and "No host fits." in w.screen.text(), "the paste")
    w.key("\x15").see("backup-nas")
    w.resize(20, 60).see("native").key("?").see("╭─ Keys ─", "more below").whole().shot("help").key(" ").gone("╭─ Keys ─")
    # Where the help is longer than the terminal, it scrolls, by key and by wheel.
    w.resize(12, 40).see("native").key("?").see("╭─ Keys ─", "letters", "more below").whole().shot("help")
    w.key(DOWN).gone("letters").key(PAGE_DOWN * 9).see("all keys of this kind", "the end").wheel("the end", down=False).see("more below")
    w.key(PAGE_UP * 9).see("letters").key("x").gone("╭─ Keys ─").whole()
    w.quit()


# --- hosts.toml ---


@case
def hosts_are_added_changed_and_removed_in_hosts_toml_only():
    home = sample()
    file = home / ".config" / "bssh" / "hosts.toml"
    before, was = untouched(home), file.read_text()
    w = Window(home).in_list()
    w.key("\x01").see("╭─ Add a host to hosts.toml ─", "Name", "Jump host", "Enter Save", "Tab Next field", "Esc Cancel").whole().shot("add")
    w.key("\r").see("Name: one word")
    w.key("db one").key("\r").see("Name: one word").key("\x15db1" + TAB + "10.0.0.5" + TAB + "admin" + TAB + "99999").key("\r").see("Port: a number from 1 to 65535")
    w.key("\x152200" + TAB + "office-gw" + TAB + "prod" + TAB + "eu, db").see("eu, db").gone("Port: a number").shot("add-filled").key("\r").see("Added db1 to hosts.toml.")
    w.until(lambda: w.chosen() == "db1", "the new host").see("admin@10.0.0.5 port 2200", "Through   office-gw", "Tags      eu db")
    equal(text_of(file), was + '\n[host.db1]\naddress = "10.0.0.5"\nport = 2200\nuser = "admin"\njump = "office-gw"\ngroup = "prod"\ntags = ["eu", "db"]\n')
    equal(for_the_user_alone(file), True, "hosts.toml is the user's alone")
    # The same name twice is refused.
    w.key("\x01").see("Add a host").key("DB1").key("\r").see('hosts.toml has a host "DB1" already').key(ESC).gone("Add a host")
    w.key("\x05").see("Change a host in hosts.toml").key(TAB * 3 + "\x15" + "2201").key("\r").see("Changed db1 in hosts.toml.", "2201")
    has(text_of(file), "port = 2201\n")
    # What is not bssh's stays as it is.
    w.pick("\x15prod-api", "prod-api-01")
    w.key("\x05").see("prod-api-01 comes from ssh config, which bssh never changes.")
    w.key("\x12").see("prod-api-01 comes from ssh config, which bssh never changes.")
    w.key("\x15db1").until(lambda: w.chosen() == "db1", "db1").key("\x12").see("╭─ Remove from hosts.toml? ─", "Only bssh's own entry goes.", "Enter Remove", "Esc Keep").whole().shot("remove")
    w.key("n").gone("Remove from hosts.toml?")
    has(text_of(file), "[host.db1]")
    w.key("\x12").see("Remove from hosts.toml?").key("\r").see("Removed db1 from hosts.toml.")
    equal(text_of(file), was)
    equal(untouched(home), before, "the files of ssh")
    w.quit()
    # A file that bssh cannot read is said, and never written over.
    broken = was + "\n[host.half]\naddress = \n"
    file.write_text(broken)
    w = Window(home).in_list().see("hosts.toml is not used: line 20").see("prod-api-01")
    equal("web1" in w.screen.text(), False)
    w.key("\x01").see("hosts.toml cannot be changed here")
    equal(text_of(file), broken)
    # Somebody mends it meanwhile: Ctrl+L reads again.
    write(file, was)
    w.key("\x0c").see("Read the files again.", "web1").quit()
    # A file that somebody else can write to is not the user's word. (It is another file than before, so that far.py takes it to the VM.)
    file.write_text(was + "\n")
    file.chmod(0o666)
    w = Window(home).in_list().see("hosts.toml is not used: it must be a plain file of yours", "prod-api-01")
    equal("web1" in w.screen.text(), False)
    w.quit()


# --- into a session and back ---


@case
def a_session_and_back_to_the_list():
    home = sample()
    before = untouched(home)
    w = Window(home).in_list().pick("sshd").see(f"{me}@127.0.0.1 port {plain}", "Protocol  not known yet")
    w.key("\r").in_session().prompt()
    # The session is the one of `bssh sshd`: the whole terminal, its size, its keys.
    w.key("stty size; echo $((6 * 7))\r").see("36 120", "42")
    w.resize(30, 100).key("stty size\r").see("30 100")
    w.key("exit 3\r").in_list().see("sshd: the session ended with status 3.", "just now").whole().shot("after-session")
    equal(w.chosen(), "sshd")
    # The last used host is the first of its part of the list, and the chosen one when the list comes back.
    w.key("\x15").see("+ Add host")
    equal(w.where("▸ sshd")[0], w.where("From ~/.ssh/config")[0] + 1)
    recent = home / ".cache" / "bssh" / "recent_hosts"
    equal((re.sub(r"\d+", "N", text_of(recent)), for_the_user_alone(recent)), ("N sshd\n", True))
    # bssh's own protocol, from hosts.toml, with a double click.
    w.see("web1").click("native", 2).in_session().prompt().key("echo it is $((6 * 7))\r").see("it is 42").key("exit\r")
    w.in_list().see("native: the session ended.").until(lambda: w.chosen() == "native", "native again").see("Protocol  bssh")
    # A typed host, with all that the command line takes.
    w.key("\x0f").see("Connect to").key(f"ssh://{me}@127.0.0.1:{plain}").key("\r").in_session().prompt().key("exit 0\r")
    w.in_list().see(f"ssh://{me}@127.0.0.1:{plain}: the session ended.")
    # What ends a session by a key of the client comes back too.
    w.pick("\x15sshd", "sshd").key("\r").in_session().prompt().key("~.").in_session().see("press Enter for the host list.").key("\r")
    w.in_list().see("sshd: bssh ended with an error (255).")
    equal(untouched(home)["config"], before["config"], "ssh_config")
    w.quit()
    # After the list everything the sessions wrote is still in the terminal.
    has(w.screen.history(), "it is 42", "press Enter for the host list.")


@case
def an_error_stays_readable():
    home = sample()
    w = Window(home).in_list().pick("closed", "closed").key("\r").in_session()
    w.see("refused", "bssh: press Enter for the host list.")
    if not WINDOWS:
        equal(w.echoes(), True, "typing is shown while the message is read")
    w.shot("error").key("\r").in_list().see("closed: bssh ended with an error (255). Its message is above the list")
    w.quit()
    has(w.screen.history(), "refused")
    # A question of the client is asked as ever. Here: a host that is not known.
    home = home_with(f"Host new\n  HostName 127.0.0.1\n  Port {plain}\n", [])
    w = Window(home).in_list().see("not known yet").key("\r").in_session().see("(yes/no")
    w.key("no\r").see("press Enter for the host list.").key("\r").in_list().see("new: bssh ended with an error")
    # Ctrl-C at the question is for the client: the list is there afterwards.
    w.key("\r").in_session().asked("fingerprint])?").key("\x03").in_list().see("new: bssh was ended by ")
    w.key("\r").in_session().asked("fingerprint])?").key("yes\r").prompt().key("exit\r").in_list().see("new: the session ended.", "Host key  known")
    w.quit()
    # Nobody at the keyboard any more: no list either.
    w = Window(home_with(book=f'version = 1\n\n[host.closed]\naddress = "127.0.0.1"\nport = {closed}\n')).in_list().key("\r").in_session().see("press Enter for the host list.")
    w.key("\x1a\r" if WINDOWS else "\x04")
    w.end(255)


@case
def a_test_of_a_host_only_when_asked():
    home = sample()
    w = Window(home).in_list().pick("sshd").see("Ctrl+T  test it")
    equal("Reachable" in w.screen.text(), False, "a test that nobody asked for")
    w.key("\x14").see("Reachable  yes", "Latency    ", " ms", "Address    127.0.0.1", f"Port       {plain}").shot("test")
    has(w.screen.text(), f"sshd answers: 127.0.0.1 port {plain} in ")
    w.pick("\x15closed", "closed").see("Ctrl+T  test it").click("Ctrl+T  test it").see("Reachable  no", "refused")
    # Without the pane for it, the answer is with the host.
    w.resize(24, 80).see("Reachable no: ")
    w.quit()


@case
def a_key_instead_of_the_password_is_offered_from_the_list_too():
    """cli.md section 11: after a login with a password, before the shell. Whatever the answer is, the session begins and the list comes back."""
    port = with_port_file("enrol", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", "password=right answer", "flags=6"])
    home = home_with(f"Host pw\n  HostName 127.0.0.1\n  Port {port}\n", [port], key=None)
    asks = "from now on? (yes/no/never) [no]"
    w = Window(home).in_list().pick("pw").see("Key       no key file")

    def login(answer, *said):
        w.key("\r").in_session().asked("assword:").key("right answer\r").see(f"You logged in to {me}@[127.0.0.1]:{port} with a password.").asked(asks).key(answer)
        w.see(*said).prompt().key("echo it is $((6 * 7))\r").see("it is 42").key("exit\r")
        return w.in_list().see("pw: the session ended.").whole()

    login("no\r")
    login("never\r", "does not ask about")
    offer = home / ".config" / "bssh" / "no_key_offer"
    equal(text_of(offer), f"{me}@[127.0.0.1]:{port}\n")
    # Nothing is asked now: the password, and the shell.
    w.key("\r").in_session().asked("assword:").key("right answer\r").prompt().key("exit\r").in_list()
    unlink(offer)
    w.key("\r").in_session().asked("assword:").key("right answer\r").asked(asks).key("yes\r").asked("nothing for none:").key("\r")
    w.see("The key works.").prompt().key("exit\r").in_list().see("pw: the session ended.", "Key       ~/.ssh/id_ed25519_").whole()
    # From now on the key: no password, no question.
    w.key("\r").in_session().prompt().key("exit\r").in_list().see("pw: the session ended.")
    w.quit()
    said = w.screen.history()
    equal(("The key works." in said, "'s password:" in said.split("The key works.")[-1]), (True, False), "a password after the key")


@case
def a_host_whose_key_is_in_a_vault():
    """cli.md section 14: the list says where the key is, asks no vault, and keeps the reference."""
    line = 'credential = "infisical://lab/p-1/prod/ssh/KEY_2"\n'
    home = home_with(book=f'version = 1\n[host.web]\naddress = "127.0.0.1"\nport = {closed}\nuser = "anna"\nauth = "key"\n{line}')
    vaults = home / ".config" / "bssh" / "vaults.toml"
    # Nobody listens there, so asking it would be an error on the screen.
    vaults.write_text(f'version = 1\n[vault.lab]\ntype = "infisical"\nurl = "https://127.0.0.1:{closed}"\nclient_id = "c"\nlogin = "prompt"\nproject_id = "p-1"\nenv = "prod"\npath = "/ssh"\n')
    vaults.chmod(0o600)
    w = Window(home).in_list().see("Vaults: 1").pick("web").see("Key       in the vault lab")
    w.key("\x05").see("Change a host in hosts.toml").key(TAB * 5 + "prod\r").see("Changed web in hosts.toml.")
    has(text_of(home / ".config" / "bssh" / "hosts.toml"), line, 'group = "prod"')
    w.key("\x12").see("Its key stays in the vault lab").key("\r").see("Removed web from hosts.toml.")
    w.quit()


# --- sessions that go on without a client ---


@case
def a_session_is_left_running_and_found_again():
    port, _ = real_server()
    home = home_with(f"Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias [127.0.0.1]:{port}\nHost old\n  HostName 127.0.0.1\n  Port {plain}\n  HostKeyAlias [127.0.0.1]:{plain}\n", [port, plain])
    left = home / ".cache" / "bssh" / "left_sessions"
    # A plain `bssh host` is as it was: no line from the list.
    t = Terminal(home, "box", env={"TERM": "xterm-256color"}).expect("$ ")
    t.send("exit\r")
    equal("To leave this session running" in t.end(0), False, "the reminder without the list")
    # From the list: one line before the shell says how to leave it running.
    w = Window(home).in_list().pick("box").see("Protocol  bssh", "In a session there", "Enter  ~  d   leave it running", "Enter  ~  .   end a frozen connection",
                                                "Ctrl+D        log out, ends the session", "If ~ does not appear: Space after it.", "Here in the list", "Ctrl+G        your sessions there", "Ctrl+G Sessions").shot("reminder")
    # Two blocks, a line apart: what is pressed in a session, and the key of the list. Ctrl+S, which stops a terminal, is named nowhere.
    rows = [w.screen.find(x)[0] for x in ("In a session there", "Ctrl+D        log out", "If ~ does not appear", "Here in the list", "Ctrl+G        your sessions")]
    equal((rows, w.screen.line(rows[2] + 1).split("│")[2].strip()), ([rows[0], rows[0] + 3, rows[0] + 4, rows[0] + 6, rows[0] + 7], ""), "the two blocks")
    w.key("?").see("╭─ Keys ─", "Ctrl+G", "the sessions that the chosen server keeps for you").key(PAGE_DOWN * 9).see("In a session on a bssh server, not here:", "Back here in the list:", "come back to a session that was left")
    w.key(ESC).gone("╭─ Keys ─")
    # The same keys in every size that has room for the host.
    w.resize(24, 80).see("Enter  ~  d   leave it running", "Ctrl+D        log out, ends the session", "Ctrl+G        your sessions there").shot("reminder")
    w.resize(20, 60).see("Enter ~ d  leave a session running").shot("reminder").resize(36, 120).see("╭─ Network ─")
    w.key("\r").in_session().see("To leave this session running: Enter ~ d").prompt()
    # The key of the list, pressed in the shell by mistake, stops nothing there.
    w.key("\x07echo mar''ker\r").see("marker").prompt().key("\r~d").see("press ~d again").key("~d")
    w.in_list().see("goes on there without you, for up to 24 hours. Ctrl+G brings you back.", "session left", "Session left", ", just now", "kept for up to 24 hours", "Ctrl+G  go back in").whole().shot("left")
    equal("Ctrl+S" in w.screen.text(), False, "a key that stops the output of a shell")
    equal((cell(w, "session left").fg, cell(w, "Session left").fg), (DARK["amber"], DARK["amber"]), "a session that waits is amber")
    name = re.search(r"box: session ([0-9a-f]+) goes on", w.screen.text())[1]
    equal((re.sub(r"^\d+", "N", text_of(left)), for_the_user_alone(left)), (f"N 86400 {name} box\n", True))
    w.quit()
    # The next start of the list still says so, and Ctrl+G asks the server what is there.
    other = Terminal(home, "box", env={"TERM": "xterm-256color"}).expect("$ ")
    w = Window(home).in_list().see("session left", "Session left", f"{name}, ").key("\x07")
    w.see("╭─ Sessions on box ─", "bssh  Sessions", "in use now", "free, left", "Enter Go in", "Esc Close", "Its screen comes back").whole().shot("sessions")
    w.resize(20, 60).see("╭─ Sessions on box ─", "free, left", "Enter Go in").whole().shot("sessions").resize(36, 120).see("STARTED", "╭─ Hosts ─")
    row = w.screen.find(f"▸ {name}")
    equal(row is not None, True, "the free session is the chosen one")
    # One that another client is in: bssh asks before it takes it over, as `bssh attach` does.
    w.key(UP if w.screen.find("in use now")[0] < row[0] else DOWN).see("Another client is in this one.").key("\r").in_session().see("Take it over?").key("no\r")
    w.see("press Enter for the host list.").key("\r").in_list().see("box: bssh ended with an error (255).")
    other.send("exit\r").end(0)
    # Into the one that was left: its screen comes back, and after its end nothing is remembered.
    w.click("go back in").see("╭─ Sessions on box ─", "Enter Go in").click("Go in").in_session().see("marker").prompt().key("exit\r")
    w.in_list().see("box: the session ended.").gone("session left")
    equal(text_of(left), "")
    w.key("\x07").see("box keeps no session of yours now.")
    # A server of ordinary SSH keeps none, and says so itself.
    w.key("\x15").pick("old").key("\x07").in_session().see("press Enter for the host list.").key("\r").in_list().see("old: bssh could not ask for the sessions.")
    w.quit()
    # What the list remembers is no fact: when the server has no such session any more, the entry goes.
    # (The clock of the VM is its own.)
    now = int(vm("[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()").strip()) if WINDOWS else int(time.time())
    left.write_text(f"{now - 600} 86400 abcdef box\n{now - 90000} 86400 123456 box\nnonsense\n")
    w = Window(home).in_list().pick("box").see("Session left", "abcdef, 10 min ago")
    # Ctrl+S, the key of before, still does it for those who know it.
    w.key("\x13").see("box keeps no session of yours now.").gone("session left")
    equal(text_of(left), "")
    w.quit()


# --- when it dies ---


@case_if(not WINDOWS)
def a_kill_leaves_the_terminal_usable():
    home = sample()
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGSEGV, signal.SIGABRT):
        w = Window(home).in_list().key("?").see("╭─ Keys ─")
        os.kill(w.p.pid, sig)
        try:
            w.end(-sig)  # Also: the settings of the terminal are those from before.
        except Wrong as e:
            raise Wrong(f"after {sig.name}: {str(e)[:300]}") from None
        equal((sig.name, w.screen.modes & ITS_MODES, w.screen.other is None, w.screen.keyboard), (sig.name, set(), True, 0), "what is left switched on")
    # Ctrl-C at the keyboard is a key for the list, and quits it.
    w = Window(home).in_list().key("\x03")
    w.end(0)
    equal(w.screen.modes & ITS_MODES, set())
    # A hangup for both programs while a session runs, under a shell as a person has one: both end, and the shell has its terminal back
    # as it was. (Without the shell the list would lead the session of the terminal, and the terminal would go away with it.)
    w = Window(home, shell='"$1"; echo the shell goes on').in_list().pick("sshd").key("\r").in_session().prompt()
    its = int(sh("pgrep", "-P", w.p.pid).split()[0])
    client = int(sh("pgrep", "-P", its).split()[0])
    os.kill(its, signal.SIGHUP)
    os.kill(client, signal.SIGHUP)
    w.see("the shell goes on")
    w.end(0)
    equal(w.screen.modes & ITS_MODES, set())
    # The client of a session is killed: the list comes back and says so.
    w = Window(home).in_list().pick("sshd").key("\r").in_session().prompt()
    child = int(sh("pgrep", "-P", w.p.pid).split()[0])
    os.kill(child, signal.SIGKILL)
    w.in_list().see("sshd: bssh was ended by signal 9.")
    equal(w.echoes(), False)
    w.quit()


# --- Windows ---


def win32(vk, char=0, state=0):
    """A key pressed and let go, as Windows Terminal sends it to a console (its win32-input-mode): the key, its character, Ctrl and the like."""
    return f"\x1b[{vk};0;{char};1;{state};1_\x1b[{vk};0;{char};0;{state};1_"


def with_ctrl(letter):
    return "\x1b[17;0;0;1;8;1_" + win32(ord(letter.upper()), ord(letter.upper()) - 64, 8) + "\x1b[17;0;0;0;0;1_"


def console(w):
    """The settings of the console in the VM at this moment: of its keys and of its screen, as Windows counts them."""
    notes = pathlib.Path(w.notes)
    notes.unlink(missing_ok=True)
    w.p.send_signal(signal.SIGUSR1)
    return wait_for(lambda: notes.exists() and notes.read_text(), "the settings of the console")


@case_if(WINDOWS)
def the_keys_as_windows_terminal_sends_them():
    w = Window(sample()).in_list().see("backup-nas")
    equal(w.chosen(), "closed")
    # The arrows, letters, Ctrl with a letter, Backspace, Tab, Esc and Enter.
    w.choose(win32(40, 0, 256), "native").choose(win32(38, 0, 256), "closed")
    w.pick("".join(win32(ord(c.upper()), ord(c)) for c in "sshd"), "sshd").see("Search: sshd")
    w.key(with_ctrl("t")).see("Reachable  yes")
    w.key(win32(8, 8)).until(lambda: "Search: sshd" not in w.screen.text() and "Search: ssh" in w.screen.text(), "Backspace")
    w.key(win32(27, 27)).see("+ Add host")
    w.key(with_ctrl("a")).see("Add a host").key(win32(ord("X"), ord("x")) + win32(9, 9) + win32(ord("Y"), ord("y"))).see("Name       x", "Address    y")
    w.key(win32(27, 27)).gone("Add a host")
    equal(w.chosen(), "sshd")
    w.key(win32(13, 13)).in_session().prompt().key("".join(win32(ord(c.upper()), ord(c)) for c in "exit") + win32(13, 13)).in_list().see("sshd: the session ended.")
    w.quit(key=with_ctrl("q"))


@case_if(WINDOWS)
def the_console_of_windows_is_as_it_was():
    """After the list, after a client that was killed, and when both go with the window. The program is started as `.\\bssh`, from a
    directory of its own, so that only these programs are stopped here."""
    name = f"die{plain}"
    home = home_with(f"Host {name}\n  HostName 127.0.0.1\n  Port {plain}\n", [plain])
    place = f"C:/cockpit/try-{home.name}"
    mine = f"Get-CimInstance Win32_Process -Filter \"Name='bssh.exe'\" | Where-Object ExecutablePath -like '*try-{home.name}*'"
    count = lambda: vm(mine + " | Measure-Object | ForEach-Object Count").strip()
    vm(f"New-Item -ItemType Directory -Force {place} | Out-Null; Copy-Item {os.environ.get('FAR_EXE', 'C:/b/out/bssh-x64.exe')} {place}/bssh.exe")

    def start():
        line = f'cmd /v:on /c "echo first & ping -n 6 127.0.0.1 & cd /d {place} & .\\bssh & echo ended !errorlevel! & ping -n 40 127.0.0.1"'.replace("/", "\\").replace("\\v:on \\c", "/v:on /c").replace("\\d", "/d")
        w = Window(home, env={"FAR_LINE": line, "FAR_NOTES": str(dir / f"notes-{home.name}")})
        w.notes = dir / f"notes-{home.name}"
        return pings(w, "first")

    def pings(w, after):
        """ping runs, and has said so after this text. Between two programs cmd.exe has the console for itself for a moment: with other
        settings (no mouse), and a Ctrl-C in that moment ends nothing, because the next program is not there yet. That is cmd.exe with any
        program, so the settings are read and Ctrl-C is pressed only while ping is seen to run."""
        return w.until(lambda: "TTL=" in w.screen.text().rpartition(after)[2] and after in w.screen.text(), f"ping after {after!r}", 20)

    try:
        w = start()
        before = console(w)
        w.in_list().see(name)
        during = console(w)
        # In the list every key comes as it is typed: no lines, no echo, Ctrl-C is a key. The screen takes the sequences of a terminal.
        equal((int(during.split()[0], 16) & 0x207, int(during.split()[1], 16) & 0x5), (0x200, 0x5), f"the console while the list is shown: {during}")
        # A session and back: the list found its program again, though it was started as `.\bssh`.
        w.key("\r").in_session().prompt()
        equal(count(), "2", "the list and its client")
        w.key("exit\r").in_list().see(f"{name}: the session ended.")
        equal(console(w), during, "the console after a session")
        # A client that is killed cannot put anything back. The list does, and goes on.
        w.key("\r").in_session().prompt()
        vm(mine + f" | Where-Object CommandLine -like '*{name}*' | ForEach-Object {{ Stop-Process -Force -Id $_.ProcessId }}")
        w.in_list().see(f"{name}: bssh was ended from outside.")
        equal(console(w), during, "the console after a client that was killed")
        pings(w.key("\x11"), "ended 0")
        equal((console(w), w.screen.modes & ITS_MODES, w.screen.other is None), (before, set(), True), "the console after the list")
        # The next program in the window has Ctrl-C as ever.
        w.key("\x03").end()
        # The window is closed while a session runs: both programs end.
        w = start().in_list()
        w.key("\r").in_session().prompt()
        equal(count(), "2")
        w.p.send_signal(signal.SIGTERM)
        w.end()
        wait_for(lambda: count() == "0", "the end of the list and its client")
        # The list itself is killed: nothing can put the screen back then. cmd.exe has its keys again.
        w = start().in_list()
        vm(mine + " | ForEach-Object { Stop-Process -Force -Id $_.ProcessId }")
        pings(w, "ended -1")
        print(f"     after a kill of the list: the console has {console(w)}, before it had {before}; still switched on in the terminal: {sorted(w.screen.modes & ITS_MODES)}")
        w.key("\x03").end()
    finally:
        vm(mine + f" | ForEach-Object {{ Stop-Process -Force -Id $_.ProcessId }}; Remove-Item -Recurse -Force {place}")


def setup():
    global good, plain, closed
    good, plain = with_port_file("native", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized"]), sshd("plain")
    closed = free_port()  # Bound, but nobody listens.
    if pictures:
        os.makedirs(pictures, exist_ok=True)


main(setup)
