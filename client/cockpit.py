#!/usr/bin/env python3
"""The host list of `bssh`, at a terminal whose screen is read as a person would read it (cockpit/vt.py): client/cockpit.py [PATTERN]

PICTURES=DIR saves the screens there as HTML, and as PNG if python has Pillow. See rig.py. With bssh.exe, in a pseudo console of the
Windows VM: client/windows/run.py cockpit.py [PATTERN]. A few cases at a time are kinder to the VM than all at once."""
from rig import *

sys.path.insert(0, str(root / "client" / "cockpit"))
from window import *
import vault as vaults
import saved

cases.clear()  # Those of vault.py and saved.py have their own run.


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
        # The list names the window itself, where it does (not on Windows).
        equal((w.screen.title, w.screen.bells), ("" if WINDOWS else "bssh", 0), "what a name did to the terminal")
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
LIGHT = {"accent": "#b8233a", "good": "#2a7218", "amber": "#895900", "bad": "#b00020", "dim": "#5d6370", "edge": "#a3a9b5", "strong": "#000000", "chosen": "#f9d7dc", "bar": "#e6e8ee", "button": "#ffffff"}


def inks(w):
    """Every colour on the screen that can be seen: the ink of a blank is none."""
    return {x for row in w.screen.grid for c in row for x in ((c.fg, c.bg) if c.ch.strip() or "reverse" in c.attrs else (c.bg,))} - {None}


def cell(w, text, at=0):
    """The cell of the first character of the text, or of one `at` cells further."""
    row, col = w.where(text)
    return w.screen.grid[row - 1][col - 1 + at]


def turned(w, text):
    """The row that begins with the text is inverted from there to the frame, not only where letters are."""
    row, col = w.where(text)
    cells = w.screen.grid[row - 1]
    edge = next(i for i in range(col, w.screen.cols) if cells[i].ch in ("│", "|"))
    return all("reverse" in cells[i].attrs for i in range(col - 1, edge - 1)) and edge - col > 20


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
    equal((all(isinstance(x, int) and x < 16 for x in inks(w)), turned(w, "► closed" if WINDOWS else "▸ closed"), 8 in inks(w)), (True, True, False), f"16 colours: {inks(w)}")
    if WINDOWS:
        # Not Windows Terminal: its font may have no round corners, and no small triangle.
        w.see("┌─ Network ─", "► closed", "● bssh").whole()
    w.shot("list-16").quit()
    # None at all.
    w = Window(home, env={"NO_COLOR": "1"}).in_list().see("╭─ Network ─")
    w.pick("closed", "closed").key("\x14").see("Reachable  no", "refused").shot("no-colour")
    painted = [s for s in re.findall(rb"\x1b\[([0-9;]*)m", w.out) if any(p and (30 <= int(p) <= 49 or 90 <= int(p) <= 107) for p in s.split(b";"))]
    equal((painted, turned(w, "▸ closed")), ([], True), "colours with NO_COLOR")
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
    # The console of Windows passes a picture on in parts: the last line may come after the first.
    w.until(lambda: "Enter Connect" in w.screen.line(35), "the keys of the list in the last line")
    equal("Search: x" in w.screen.text(), False, "the key that closed the help was typed")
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
    w.key(DOWN).gone("letters").key(PAGE_DOWN * 10).see("Back here in the list:", "the end").wheel("the end", down=False).see("more below")
    w.key(PAGE_UP * 10).see("letters").key("x").gone("╭─ Keys ─").whole()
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


def wrote(w, text):
    """bssh wrote this line. A command that asks nothing is over at once, and the list is back over the line before a busy computer has
    read the screen: so the line is looked for in what was written, not on the screen."""
    return w.until(lambda: text.encode() in w.out, f"{text!r}")


def in_vaults(w):
    """The page of the vaults is there, on the other screen."""
    return w.until(lambda: 1049 in w.screen.modes and "Esc Hosts" in w.screen.line(w.screen.rows - 1), "the vaults")


def back_to_vaults(w, *said):
    """`bssh vault ...` has ended on the user's own screen, and what it said stays there until Enter."""
    for text in said:
        w.see(text)
    # The line of this program, not that of the one before, which is still on the screen.
    w.expect("bssh: press Enter for the vaults.").in_session()
    in_vaults(w.key("\r"))
    # A question of the next program is not one of this one.
    w.at = len(w.out)
    return w


@case
def the_vaults_and_what_bssh_vault_does_from_there():
    """cli.md section 13: Tab shows the vaults as vaults.toml and hosts.toml describe them, and asks no server for it. A test, a new
    vault, the favourite and a removal are `bssh vault ...` on the user's own screen, and the page says afterwards what the files say."""
    lab, more = vaults.infisical(), vaults.vaultwarden()
    home = home_with(book=f'version = 1\n[host.web]\naddress = "127.0.0.1"\nport = {closed}\nuser = "anna"\nauth = "key"\ncredential = "infisical://lab/{lab.project}/prod/ssh/KEY_2"\n')
    vaults.register(home, lab=lab)
    toml = home / ".config" / "bssh" / "vaults.toml"
    w = Window(home).in_list().see("Tab Vaults: 1")
    in_vaults(w.key(TAB)).see("bssh  Vaults", "Tab Hosts", "╭─ Vaults ─", "╭─ lab ─", "Kind       Infisical", lab.url, "Folder     prod /ssh", "Trusts     only the authority in", "Login      typed each time",
                               "Favourite  no", "Tested     not since the list was started", "Has the key of 1 host of the list", "+ Add vault").whole().shot("vaults")
    equal((w.chosen(), lab.asked), ("lab", []), "the page asked the vault")
    # A test: the command is named, the login is typed on the user's own screen, and the page keeps what it found.
    w.key("\r").in_session().see("bssh: bssh vault test lab")
    back_to_vaults(vaults.unlock(w, lab, "lab"), "lab: the certificate, the login and reading are fine")
    w.see("lab: the certificate, the login and reading are fine.", "Tested     fine, just now").whole().shot("vaults-tested")
    w.key("\x14").in_session()
    # Ctrl-C at its question ends that program, not the list, and says nothing about the vault.
    back_to_vaults(vaults.unlock(w, lab, "lab", secret="not the right one").expect("does not take the client").key("\x03"))
    w.see("bssh vault: bssh was ended by Ctrl-C." if WINDOWS else "bssh vault: bssh was ended by signal 2.", "Tested     fine, just now")
    w.key("\r").in_session()
    # An empty answer to the second question gives up. The answer waits for that question: what is typed before it is thrown away.
    vaults.unlock(w, lab, "lab", secret="not the right one").expect("does not take the client")
    back_to_vaults(w.expect('client secret of the vault "lab"').expect(": ").key("\r"))
    w.see("lab: the test did not pass. What bssh said is above the list: quit to read it again.", "Tested     failed, just now")
    # A second vault is registered from here, and is the chosen one afterwards.
    w.key("\x01").in_session().see("bssh: bssh vault add")
    back_to_vaults(vaults.unlock(vaults.add_in(w, more, "home"), more, "home"), 'The vault "home" is registered.')
    w.see("The vault home is registered.", "╭─ home ─", "Kind       Vaultwarden", more.url, "No host of the list has its key or its password here.")
    equal((w.chosen(), w.screen.text().count("Vaultwarden")), ("home", 2))
    # The favourite says nothing that the page does not say, so nobody has to press Enter for it. The same key takes it back.
    in_vaults(wrote(w.key("f"), "bssh: bssh vault favourite home")).see("The vault home is offered first for a new key from now on.", "Favourite  yes: offered first for a new key", "Vaultwarden  favourite")
    has(text_of(toml), 'favourite = "home"')
    # With 16 colours and with none the chosen vault is inverted, and its whole row is. In a home of their own: what a program changes
    # in the VM comes back when it has ended, and the list above goes on.
    other = home_with(book="version = 1\n")
    vaults.register(other, lab=lab, work=more, favourite="work")
    for env, name in (({"COLORTERM": "", "TERM": "xterm", **OTHER}, "vaults-16"), ({"NO_COLOR": "1"}, "vaults-no-colour")):
        v = in_vaults(Window(other, env=env).in_list().key(TAB)).see("Vaultwarden  favourite")
        equal(turned(v, f"{'►' if WINDOWS and 'TERM' in env else '▸'} work"), True, name)
        v.shot(name).quit()
    w.resize(20, 60).see("╭─ home ─", "Login typed each time, the favourite", "Tested not since the list was started").whole().shot("vaults")
    w.resize(36, 120).see("Favourite  yes").whole()
    in_vaults(wrote(w.key("f"), "bssh: bssh vault favourite --none")).see("No vault is the favourite any more.", "Favourite  no")
    equal("favourite" in text_of(toml), False)
    # The mouse chooses, and letters do nothing: what is pasted here by mistake starts no program.
    w.click("lab  ").until(lambda: w.chosen() == "lab", "the click").key("atxr\x1b[200~f\r\x1b[201~").more(0.3)
    equal((w.chosen(), "Esc Hosts" in w.screen.line(35), 1049 in w.screen.modes), ("lab", True, True), "a letter did something")
    # A removal asks on the user's own screen, as `bssh vault remove` does.
    w.key(DOWN).until(lambda: w.chosen() == "home", "the choice of home").click("Remove").in_session().see("bssh: bssh vault remove home").asked("(yes/no):").key("no\r")
    back_to_vaults(w, "Everything is as it was").see("The vault home is still registered.")
    w.key("\x12").in_session().asked("(yes/no):").key("yes\r")
    back_to_vaults(w, 'The vault "home" is not registered any more.').see("The vault home is not registered any more. What is in it stays there.", "╭─ lab ─")
    equal("[vault.home]" in text_of(toml), False)
    # The help is for both pages, and closes to the one it was opened from; Tab and Esc lead back to the hosts.
    in_vaults(w.key("?").see("╭─ Keys ─", "With the vaults, where the same keys are for a vault:").whole().key(" "))
    w.key(TAB).in_list().see("Tab Vaults: 1").click("Vaults: 1")
    in_vaults(w).click("Esc Hosts").in_list()
    # The form of a host names its key and the vault, and has no field for it.
    w.pick("web").key("\x05").see("Change a host in hosts.toml", "Key        in the vault lab", "Shown only.", "X11        as for all hosts").whole().shot("form-key").key(ESC).gone("Change a host")
    w.key("\x15").quit()

    # Without a vault: what they are good for, and how one is added.
    w = Window(home_with(book="version = 1\n")).in_list().see("Tab Vaults: none")
    in_vaults(w.key(TAB)).see("No vaults yet.", "A vault keeps keys and passwords", "Ctrl+A  register one", "No vault chosen").whole().shot("vaults-none")
    w.key("\r").see("No vault is registered yet. Ctrl+A adds one.")
    w.resize(20, 60).see("No vault chosen").whole().shot("vaults-none")
    for rows, cols in ((24, 80), (12, 40), (5, 20), (2, 10), (50, 200)):
        w.resize(rows, cols).until(lambda: rows < 6 or "Hosts" in w.screen.line(rows - 1), f"the vaults at {cols}x{rows}")
        if rows >= 6:
            w.whole().shot("vaults-none")
    w.quit()


# --- sessions that go on without a client ---


@case
def a_keepass_file_and_the_key_files_from_the_page():
    """cli.md section 13: a KeePass file is a file that bssh only reads, so it is no favourite, and Ctrl+E chooses its entries with
    `bssh vault link`. Ctrl+G looks through the key files of ~/.ssh with `bssh vault scan`, also before there is a vault."""
    lab, work = vaults.infisical(), vaults.vaultwarden()
    home = home_with(book="version = 1\n")
    vaults.register(home, lab=lab, work=work, favourite="work")
    key = saved.new_key("page")
    file = saved.keepass(home, name="personal", entries=lambda x: x.entry(1, "web", "deploy", "", "ssh://web1:2222", files=[("id_ed25519", key.read_bytes())]) + x.entry(2, "db", "admin", vaults.DB, "ssh://db1"))
    book = home / ".config" / "bssh" / "hosts.toml"
    w = in_vaults(Window(home).in_list().see("Tab Vaults: 3").key(TAB))
    w.key(END).until(lambda: w.chosen() == "personal", "the choice of the file")
    w.see("╭─ personal ─", "Kind       KeePass", f"File       {saved.there(file)}"[:60], "Login      typed each time", "Favourite  never: bssh only reads it", "read only",
          "No host of the list has its key or its password here.", "bssh vault link personal", "bssh vault scan", "Ctrl+E Entries", "Ctrl+G Import keys").whole().shot("vaults-keepass")
    equal(("f Favourite" in w.screen.text(), "Address" in w.screen.text()), (False, False), "what a file does not have")
    # It cannot be the favourite, and no program is started to say so.
    w.key("f").see("bssh only reads personal and saves nothing in it, so it cannot be the favourite for new keys.")
    equal(1049 in w.screen.modes, True)
    # Its entries: the file is opened on the user's own screen, and what was chosen is in hosts.toml afterwards.
    w.key("\x05").in_session().see("bssh: bssh vault link personal")
    saved.open_file(w, "personal").expect("1  web  (SSH key for deploy@web1:2222)").expect("2  db  (password for admin@db1:22)")
    w.expect("Which ones should bssh use?").expect(": ").send("all\r")
    back_to_vaults(w, "bssh uses it for deploy@web1:2222 from now on.")
    w.see("bssh vault link personal: 2 more hosts of the list have a key or a password in a vault.", "Has the key of 1 host of the list", "Has the password of 1 host of the list", "web1", "db1").whole()
    has(text_of(book), 'credential = "kdbx://personal/uuid/01010101010101010101010101010101"', 'auth = "password"\ncredential = "kdbx://personal/uuid/02020202020202020202020202020202"')
    w.resize(20, 60).see("KeePass  ", "Login typed each time, only read", "Has the key of 1 host and the password of 1 host").whole().shot("vaults-keepass")
    w.resize(36, 120).see("Favourite  never").whole()
    # In a vault that bssh writes to there are no entries to choose. The key files of ~/.ssh are listed, and nothing has to be taken.
    w.key(HOME).until(lambda: w.chosen() == "lab", "the choice of lab").see("f Favourite")
    w.key("\x05").see("Entries are chosen in a vault that bssh only reads.")
    equal(("Entries" in w.screen.line(35), 1049 in w.screen.modes), (False, True))
    w.key("\x07").in_session().see("bssh: bssh vault scan").expect("id_ed25519").expect("Which ones should go into a vault?").expect(": ").send("\r")
    back_to_vaults(w).see("bssh vault scan: hosts.toml has no more hosts with something in a vault than before.")
    # The host with a password in the file: its form says so.
    w.key(TAB).in_list().pick("db1").key("\x05").see("Change a host in hosts.toml", "Password   in the vault personal", "Shown only.").whole().key(ESC).gone("Change a host")
    w.key("\x15").quit()
    # Without a vault the keys are listed all the same, and bssh says what to do with them.
    w = in_vaults(Window(home_with(book="version = 1\n")).in_list().key(TAB)).see("bssh vault scan finds", "have no passphrase.", "Ctrl+G  look for such keys")
    w.shot("vaults-none").key("\x07").in_session().see("bssh: bssh vault scan").expect("id_ed25519").expect("register one: bssh vault add")
    back_to_vaults(w).see("No vaults yet.")
    w.quit()


@case
def the_keys_of_the_list_stop_no_shell():
    """A key of the list that is pressed a moment late, or by habit, lands in the shell of a session. After each of them the next command
    still runs and is seen: Ctrl+G, Q, R, T, W, U, E, A, O, L, Y and K, and Tab. (Ctrl+S, which the list had for the sessions, stopped the output.)"""
    port, _ = real_server()
    w = Window(home_with(f"Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias [127.0.0.1]:{port}\n", [port]), "box").prompt()
    for n, key in enumerate("\x07\x11\x12\x14\x17\x15\x05\x01\x0f\x0c\x19\x0b\t"):
        # Ctrl+R begins a search in what was typed before, and Ctrl+G leaves it.
        w.key(key + ("\x07" if key == "\x12" else "") + f"echo st''ill {n}\r").see(f"still {n}")
    w.key("exit\r").end(0)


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
    w = Window(home).in_list().pick("box").see("Protocol  bssh", "In a session there", "Ctrl+]  d     leave it running", "Ctrl+]  s     how to come back", "Enter  ~  .   end a frozen connection",
                                                "Ctrl+D        log out, ends the session", "If ~ does not appear: Space after it.", "Here in the list", "Ctrl+G        your sessions there", "Ctrl+G Sessions").shot("reminder")
    # Two blocks, a line apart: what is pressed in a session, and the key of the list. Ctrl+S, which stops a terminal, is named nowhere.
    rows = [w.screen.find(x)[0] for x in ("In a session there", "Ctrl+D        log out", "If ~ does not appear", "Here in the list", "Ctrl+G        your sessions")]
    equal((rows, w.screen.line(rows[2] + 1).split("│")[2].strip()), ([rows[0], rows[0] + 4, rows[0] + 5, rows[0] + 7, rows[0] + 8], ""), "the two blocks")
    w.key("?").see("╭─ Keys ─", "Ctrl+G", "the sessions that the chosen server keeps for you").key(PAGE_DOWN * 9).see("In a session on a bssh server, not here:", "Back here in the list:", "come back to a session that was left")
    w.key(ESC).gone("╭─ Keys ─")
    # The same keys in every size that has room for the host.
    w.resize(24, 80).see("Ctrl+]  d     leave it running", "Ctrl+D        log out, ends the session", "Ctrl+G        your sessions there").shot("reminder")
    w.resize(20, 60).see("Ctrl+] d   leaves a session running").shot("reminder").resize(36, 120).see("╭─ Network ─")
    w.key("\r").in_session().see("To leave this session running: Ctrl+] d. To see how to come back: Ctrl+] s").prompt()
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
    # With 16 colours the chosen one is inverted, and the whole row is.
    v = Window(home, env={"COLORTERM": "", "TERM": "xterm", **OTHER}).in_list().see("session left").key("\x13").see("─ Sessions on box ─", "free, left")
    equal(turned(v, f"{'►' if WINDOWS else '▸'} {name}"), True, "the chosen session with 16 colours")
    v.shot("sessions-16").key(ESC).gone("─ Sessions on box ─").quit()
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


# --- the title of the window ---


@case
def the_title_of_the_window_comes_back():
    """The window is called `bssh` while the list is shown, and afterwards what it was called before, on every way out of the list.
    On Windows the list gives it no title, and so leaves none behind."""
    home = sample()
    # A shell has named the window, as that of Debian and Ubuntu does at every prompt.
    named = None if WINDOWS else "printf '\\033]2;somebody@here: ~\\033\\\\'; exec \"$@\""
    before, own, aside = ("", "", []) if WINDOWS else ("somebody@here: ~", "bssh", ["somebody@here: ~"])

    def titled(w, title, kept):
        w.until(lambda: w.screen.title == title, f"the title {title!r} (it is {w.screen.title!r})")
        equal(w.screen.titles, kept, f"the titles that the terminal keeps, with {title!r}")
        return w

    def left(w):
        """After the end of the program, when everything that it wrote is read."""
        equal((w.screen.title, w.screen.titles), (before, []), "the title after the list, and what the terminal still keeps")

    w = titled(Window(home, shell=named).in_list(), own, aside)
    # Into a session: the list gives the title back, and the session puts that one aside.
    w.pick("sshd").key("\r").in_session().prompt()
    titled(w, "sshd - bssh (Ctrl+] ? for keys)", [before])
    titled(w.key("exit\r").in_list(), own, aside)
    # Asking a server for its sessions is a program of its own too.
    w.key("\x07").see("so there is none to come back to.", "press Enter for the host list.").key("\r")
    titled(w.in_list(), own, aside)
    w.quit()
    left(w)
    # The other keys that leave it.
    for key in ("\x1b", "\x03"):
        w = titled(Window(home, shell=named).in_list(), own, aside)
        w.quit(key=key)
        left(w)
    if WINDOWS:
        return
    # A terminal that keeps no title: the list's own does not stay.
    w = Window(home, shell=named)
    w.screen.keeps_titles = False
    titled(w.in_list(), "bssh", [])
    w.quit()
    equal(w.screen.title, "")
    # A kill from outside.
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
        w = titled(Window(home, shell=named).in_list(), "bssh", aside)
        os.kill(w.p.pid, sig)
        w.end(-sig)
        left(w)
        equal((sig.name, w.screen.modes & ITS_MODES, w.screen.other is None), (sig.name, set(), True), "what is left switched on")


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
    # The shell is back as soon as the list is gone. The client puts the terminal right when its own signal reaches it, which on a busy
    # computer is a moment later.
    wait_for(lambda: not os.path.exists(f"/proc/{client}"), "the end of the client")
    w.end(0)
    equal(w.screen.modes & ITS_MODES, set())
    # The client of a session is killed: the list comes back and says so.
    w = Window(home).in_list().pick("sshd").key("\r").in_session().prompt()
    child = int(sh("pgrep", "-P", w.p.pid).split()[0])
    os.kill(child, signal.SIGKILL)
    w.in_list().see("sshd: bssh was ended by signal 9.")
    equal(w.echoes(), False)
    w.quit()


# --- themes ---

TITLES = ("Default", "Catppuccin", "Dracula", "Nord", "Gruvbox", "Solarized", "Tokyo Night", "High contrast", "No colour")
THEME_KEY = "\x19"


def painted(w, name, light=False, what=""):
    """The whole list stands on the ground of the theme and every sign has a colour of the theme: nothing is the terminal's own."""
    ground, text = GROUNDS[name][1 if light else 0] if isinstance(name, str) else name
    try:
        w.until(lambda: grounds(w.screen)[0] == ground and not its_own(w.screen), "", 5)
    except Wrong:
        raise Wrong(f"{what or name}: most cells stand on {grounds(w.screen)[0]}, not {ground}; the terminal's own at {its_own(w.screen)[:6]}\n{w.screen.text()}") from None
    return w


def unpainted(w, what=""):
    """The look that bssh came with: ground and text are the terminal's own, and the colours are those of the drawing."""
    try:
        w.until(lambda: grounds(w.screen)[0] is None and inks(w) <= set(DARK.values()), "", 5)
    except Wrong:
        raise Wrong(f"{what}: most cells stand on {grounds(w.screen)[0]}, other colours {inks(w) - set(DARK.values())}\n{w.screen.text()}") from None
    return w


def keep_theme(home, name):
    """`bssh theme NAME`, which notes the same as Enter on the page of themes."""
    out, err, code = run(home, "theme", name)
    equal(code, 0, f"bssh theme {name}: {out}{err}")
    return out + err


@case
def themes_are_tried_on_the_list_and_kept():
    home = sample()
    kept = home / ".cache" / "bssh" / "theme"
    # The key stands in the first line, and in the help.
    w = unpainted(Window(home).in_list().see("^Y Theme"), "at first")
    w.key(THEME_KEY).see("─ Themes ─", *TITLES).in_keys("Enter Keep it", "Esc As before").whole()
    equal(("native" in w.screen.text(), "▸ Default" in w.screen.text()), (True, True), "the list stands beside the themes, and the choice is on the one that counts")
    # Each one at once, on the whole screen: the list, the page and both lines.
    for name, title in zip(THEMES[1:-1], TITLES[1:-1]):
        painted(w.key(DOWN).see(f"▸ {title}"), name).whole().shot(f"themes-{name}")
        equal(cell(w, f"▸ {title}", 2).fg != GROUNDS[name][0][0], True, "the chosen line reads")
    # Without colour: bold, faint and inverted, as with NO_COLOR.
    w.key(DOWN).see("▸ No colour").until(lambda: inks(w) == set(), "no colour at all").shot("themes-none")
    equal(turned(w, "▸ native") if False else "reverse" in cell(w, "▸ No colour").attrs, True, "the chosen line is inverted")
    # The wheel and a click choose as the keys do; Esc is the theme of before, and nothing is noted.
    painted(w.wheel("No colour", down=False).see("▸ High contrast"), "high-contrast")
    painted(w.click("Nord").see("▸ Nord"), "nord")
    unpainted(w.key(ESC).in_list(), "after Esc")
    if not WINDOWS:
        equal(kept.exists(), False, "Esc notes nothing")
    # Enter keeps it: for this list, the next one, and sessions.
    painted(w.key(THEME_KEY).see("─ Themes ─").key(DOWN + DOWN).see("▸ Dracula"), "dracula")
    painted(w.key("\r").in_list().see("The theme is Dracula from now on, here and in sessions."), "dracula").whole().shot("list-dracula")
    equal((cell(w, "● bssh").fg, cell(w, "╭─ Hosts").fg, cell(w, "╭─ Hosts").bg), ("#bd93f9", "#6272a4", "#282a36"), "the mark of bssh and a frame, in the colours of Dracula")
    # Every page of the list stands on the same ground.
    painted(w.key("?").see("╭─ Keys ─", "Ctrl+Y"), "dracula", what="the keys").key(ESC).gone("╭─ Keys ─")
    painted(w.key("\x01").see("╭─ Add a host").key("typed").see("typed"), "dracula", what="the form").key(ESC).gone("╭─ Add a host")
    painted(w.pick("closed", "closed").key("\x14").see("Reachable  no"), "dracula", what="a test that failed")
    painted(w.key("\x12").see("Remove a host"), "dracula", what="the question before a host is removed").key(ESC).in_keys("Enter Connect")
    w.key("\x15")
    painted(w.key(TAB).in_keys("Esc Hosts"), "dracula", what="the vaults").key(ESC).in_keys("Enter Connect")
    # In a window of another size, too: to its last cell.
    for rows, cols in ((20, 60), (12, 40), (8, 30), (50, 200), (36, 120)):
        painted(w.resize(rows, cols), "dracula", what=f"at {cols}x{rows}")
    as_before(w.quit() and w, "after quitting")
    equal((text_of(kept), for_the_user_alone(kept)), ("dracula\n", True), "what is kept, and for whom")
    # The next list has it from its first picture: nothing is painted in the look of before.
    w = painted(Window(home).in_list(), "dracula")
    equal(b"255;123;134" in w.out, False, "a picture in the colours of before")
    # A session from there: the shell is the terminal's own, cell for cell, and the list has its ground again afterwards.
    w.pick("sshd").key("\r").in_session().prompt()
    w.key("printf 'pla''in %s\\n' text\r").see("plain text").prompt()
    equal((its_own(w.screen) == [(r, c) for r in range(w.screen.rows) for c in range(w.screen.cols)], inks(w)), (True, set()), "the shell of a session has a colour of the theme")
    painted(w.key("exit\r").in_list(), "dracula", what="back from the session")
    as_before(w.quit() and w, "after a session")
    # A theme with one side keeps it on a light ground; one with two follows the terminal. (The pseudo console of the VM keeps the
    # terminal's answer to itself, so there the user's setting says it.)
    says_light = {"BSSH_THEME": "light"} if WINDOWS else {}
    w = painted(Window(home, light=True, env=says_light).in_list(), "dracula")
    w.quit()
    equal("solarized" in keep_theme(home, "solarized"), True)
    w = painted(Window(home, light=True, env=says_light).in_list(), "solarized", light=True).whole().shot("list-solarized")
    w.quit()
    w = painted(Window(home).in_list(), "solarized")
    as_before(w.quit() and w, "solarized")


@case
def who_names_the_theme():
    home = sample()
    book = home / ".config" / "bssh" / "hosts.toml"
    keep_theme(home, "dracula")
    # BSSH_THEME counts before what was kept, and the page says so; what is chosen there is noted all the same.
    w = painted(Window(home, env={"BSSH_THEME": "nord"}).in_list(), "nord")
    w.key(THEME_KEY).see("─ Themes ─", "▸ Nord", "BSSH_THEME names the theme now")
    painted(w.key(DOWN).see("▸ Gruvbox"), "gruvbox").key("\r").in_list().see('Gruvbox is noted, but BSSH_THEME names the theme "nord", which counts before it.')
    painted(w, "nord").quit()
    equal(text_of(home / ".cache" / "bssh" / "theme"), "gruvbox\n")
    # With its side, whatever the terminal says; and light or dark alone says the side of the theme that was kept.
    w = painted(Window(home, env={"BSSH_THEME": "solarized-light"}).in_list(), "solarized", light=True)
    w.quit()
    w = painted(Window(home, env={"BSSH_THEME": "light"}).in_list(), "gruvbox", light=True)
    w.quit()
    w = painted(Window(home, light=True, env={"BSSH_THEME": "dark"}).in_list(), "gruvbox")
    w.quit()
    # A name that this bssh does not have: said, and the one that was kept counts.
    w = painted(Window(home, env={"BSSH_THEME": "no-such"}).in_list().see("BSSH_THEME names no theme that this bssh has."), "gruvbox")
    w.quit()
    # hosts.toml: the line before the first host is for all of them, and counts before what was kept, too.
    text = book.read_text()
    write(book, text.replace("version = 1\n", 'version = 1\ntheme = "tokyo-night"\n'))
    w = painted(Window(home).in_list(), "tokyo-night")
    w.key(THEME_KEY).see("─ Themes ─", "▸ Tokyo Night", "hosts.toml names the theme for all hosts")
    w.key(ESC).gone("─ Themes ─")
    # The list writes hosts.toml when a host changes, and leaves the line where it is.
    w.key("\x01").see("╭─ Add a host").key("later\tlater.example.net\r").in_keys("Enter Connect").see("later")
    w.quit()
    after = text_of(book)
    equal(('theme = "tokyo-night"\n' in after.split("[host.")[0], "[host.later]" in after), (True, True), f"the line after the list wrote the file:\n{after}")
    write(book, text)


@case
def a_theme_where_the_terminal_has_fewer_colours():
    home = sample()
    keep_theme(home, "dracula")
    # 256 colours: the nearest of them for every colour and for the ground, and none given as 24 bits.
    w = Window(home, env={"COLORTERM": "", **OTHER}).in_list().see("─ Network ─")
    w.until(lambda: not its_own(w.screen), "the ground of the theme")
    equal((re.findall(rb"\x1b\[[0-9;]*[34]8;2;", w.out), all(isinstance(x, int) and x >= 16 for x in inks(w)), isinstance(grounds(w.screen)[0], int), len(inks(w)) >= 6), ([], True, True, True), f"256 colours: {inks(w)}")
    as_before(w.shot("list-dracula-256").quit() and w, "256 colours")
    # 16 colours are the terminal's own scheme already, and no colour is no colour: a theme changes nothing there. The page says so.
    for env, what in (({"COLORTERM": "", "TERM": "xterm", **OTHER}, "16 colours"), ({"NO_COLOR": "1"}, "no colour")):
        w = Window(home, env=env).in_list().see("─ Network ─")
        with_theme = [[(x.ch, x.fg, x.bg, x.attrs) for x in row] for row in w.screen.grid]
        equal((grounds(w.screen)[0], all(isinstance(x, int) and x < 16 for x in inks(w))), (None, True), f"{what}: {inks(w)}")
        w.key(THEME_KEY).see("─ Themes ─", "With 16 colours or none").key(ESC).gone("─ Themes ─")
        w.quit()
        w = Window(home, env={**env, "BSSH_THEME": "default"}).in_list().see("─ Network ─")
        w.more(0.3)
        equal([[(x.ch, x.fg, x.bg, x.attrs) for x in row] for row in w.screen.grid] == with_theme, True, f"{what}: the list with a theme is another one than without")
        w.quit()
    # The theme without colour, in a terminal that has all of them.
    w = Window(home, env={"BSSH_THEME": "none"}).in_list().see("╭─ Network ─")
    w.more(0.3)
    painted_at_all = [s for s in re.findall(rb"\x1b\[([0-9;]*)m", w.out) if any(p and (30 <= int(p) <= 49 or 90 <= int(p) <= 107) for p in s.split(b";"))]
    equal((painted_at_all, turned(w, "▸ native" if "▸ native" in w.screen.text() else "▸ " + w.chosen())), ([], True), "the theme without colour")
    w.quit()


@case
def the_users_own_theme():
    home = sample()
    file = home / ".config" / "bssh" / "theme.toml"

    def own(text):
        # (For the VM too: a file gets its rights there from the ones it has here when it is first copied.)
        write(file, text)
        file.chmod(0o600)

    # A few colours under their names; the others are those that bssh came with, for a ground like this one.
    own('# mine\nground = "#101820"\ntext = "#e0e6f0"\naccent = "#ffcc00"\n\n[light]\nground = "#fff8e8"\naccent = "#7a3b00"\n')
    equal("own" in keep_theme(home, "own"), True)
    w = painted(Window(home).in_list(), ("#101820", "#e0e6f0"), what="the user's own")
    equal((cell(w, "● bssh").fg, cell(w, "Enter Connect", 6).fg), ("#ffcc00", DARK["dim"]), "the user's colour, and one that is not in the file")
    w.key(THEME_KEY).see("─ Themes ─", "▸ Your own").shot("themes-own").key(ESC).in_list()
    as_before(w.quit() and w, "the user's own")
    w = painted(Window(home, env={"BSSH_THEME": "light"}).in_list(), ("#fff8e8", "#1a1a1a"), what="the user's own, light")
    equal(cell(w, "● bssh").fg, "#7a3b00")
    w.quit()
    # A mistake: its line, in bssh's words, and the look that bssh came with. Nothing of the file reaches the terminal, whatever it is.
    own('ground = "#101820"\n\ntext = "\x1b]0;stolen\x07\x1b[31mred"\naccent = "#ffcc00"\n')
    w = unpainted(Window(home).in_list().see('theme.toml is not used: line 3: a colour is written as "#rrggbb", in quotes.'), "a mistake in the file")
    w.key(THEME_KEY).see("─ Themes ─", "theme.toml is not used: line 3")
    equal((re.findall(r"Your own +theme", w.screen.text()), b"stolen" in w.out, "stolen" in w.screen.title), ([], False, False), "a broken file is offered, or its text is in the terminal")
    w.key(ESC).in_list().quit()
    out, err, code = run(home, "theme")
    equal(("line 3" in out + err, "stolen" in out + err, code), (True, False, 0), f"bssh theme: {out}{err}")
    own('ground = "#101820"\npaper = "#ffffff"\n')
    w = Window(home).in_list().see("theme.toml is not used: line 2: no colour of bssh has this name")
    w.quit()
    if not WINDOWS:
        # A file that somebody else can write is not read, as hosts.toml would not be.
        own('ground = "#101820"\n')
        file.chmod(0o666)
        w = unpainted(Window(home).in_list().see("theme.toml is not used: it must be a plain file of yours"), "a file that others can write")
        w.quit()
        file.chmod(0o600)
        w = painted(Window(home).in_list(), ("#101820", "#e6e6e6"), what="the same file, for the user alone")
        w.quit()


@case_if(bool(pictures) and not WINDOWS)
def pictures_of_the_themes():
    """The list in every theme, on a dark ground and where the theme has a side for it on a light one, for docs/design/themes. The
    account is an invented one. `overview.py` puts the small ones together with those of focus.py."""
    home = sample()
    with open(home / ".ssh" / "config", "a") as f:
        f.write("Host *\n  User anna\n")
    looks = [(name, False) for name in THEMES] + [(name, True) for name in THEMES if name == "default" or (name in GROUNDS and GROUNDS[name][1])]
    for name, light in looks:
        env = {"BSSH_THEME": "light" if light and name == "default" else f"{name}-light" if light else name}
        for size, part in (((30, 110), "theme"), ((17, 80), "small")):
            w = Window(home, size=size, env=env, light=light).in_list().pick("native").key("\x15").see("web1").key("\x14")
            w.until(lambda: re.search(r"Reachable +yes", w.screen.text()), "the answer of the host").whole().shot(f"{part}-list-{name}")
            if part == "theme":
                w.pick("closed", "closed").key("\x15").see("web1").key("\x14").see("Reachable  no").whole().shot(f"{part}-failed-{name}")
                w.key(THEME_KEY).see("─ Themes ─").whole().shot(f"{part}-chooser-{name}")
                w.key(ESC).gone("─ Themes ─")
            w.quit()


@case_if(not WINDOWS)
def a_kill_with_a_theme_leaves_the_terminal_its_colours():
    home = sample()
    keep_theme(home, "gruvbox")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGSEGV, signal.SIGABRT):
        w = painted(Window(home).in_list(), "gruvbox").key(THEME_KEY).see("─ Themes ─")
        os.kill(w.p.pid, sig)
        try:
            w.end(-sig)
        except Wrong as e:
            raise Wrong(f"after {sig.name}: {str(e)[:300]}") from None
        equal((sig.name, w.screen.modes & ITS_MODES, w.screen.keyboard), (sig.name, set(), 0), "what is left switched on")
        as_before(w, f"after {sig.name}")
        # Not only because the terminal keeps its colours with the usual screen: the colours are switched off in so many words.
        equal(re.search(rb"\x1b\[0?m[^m]*$", w.out) is not None, True, f"after {sig.name}: the last colour that was set is none")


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
    # Before any case: in the VM a file keeps the rights that it had when a program was first started there.
    vaults.vs.certificates(dir / "certs")
    if pictures:
        os.makedirs(pictures, exist_ok=True)


if __name__ == "__main__":
    main(setup)
