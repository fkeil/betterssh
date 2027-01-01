#!/usr/bin/env python3
"""What bssh shows of its own during a session at a terminal (docs/cli.md section 15): client/focus.py [PATTERN]

The window's title, Ctrl+] with the keys after it, the two pages, and that everything else is as without them. PICTURES=DIR saves the
screens. See rig.py and cockpit/window.py."""
from rig import *
import vault as vaults

cases.clear()  # Those of vault.py have their own run.

sys.path.insert(0, str(root / "client" / "cockpit"))
from window import *

MENU = "\x1d"
# The account of the VM is another one than the server's, so the commands that lead back name it.
BOX = f"-l {me} box" if WINDOWS else "box"
TITLE = "box - bssh (Ctrl+] ? for keys)"
# What a program on the server could not have written into the terminal: the other screen, a title, a title that is put aside.
OWN = ("\x1b[?1049h", "\x1b]2;", "\x1b]0;box", "\x1b[22;2t", "\x1b[23;2t")
# Every window has room for the picture; where there is room for both frames, the one about the link stands beside the other.
SIZES = ((36, 120), (20, 60), (24, 80), (12, 40), (8, 30), (50, 200), (14, 90))


def home_for(port, name="box", more="", **rest):
    if WINDOWS:
        more += f"  User {me}\n"
    return new_home([port], config=f"Host {name}\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias [127.0.0.1]:{port}\n{more}", **rest)


def titled(text, title):
    """How often this title was set. The console of Windows passes it on in the older form."""
    return len(re.findall(r"\x1b\][02];" + re.escape(title) + r"(?:\x07|\x1b\\)", text))


def as_it_was(w):
    """What a person sees of the shell, and where the cursor is."""
    return w.screen.other is None, w.screen.text(), (w.screen.r, w.screen.c), w.screen.history()


def page(w, title, *texts, seconds=6):
    """The page is there, whole: on the other screen, its frames closed, nothing over the edge."""

    def flaw():
        s = w.screen
        text = s.text().split("\n")
        tops = [r for r in range(s.rows) if text[r][:1] in ("╭", "┌", "+")]
        ends = [r for r in range(s.rows) if text[r][:1] in ("╰", "└") or (text[r][:1] == "+" and r > (tops or [0])[0])]
        if s.other is None or f"─ {title} ─" not in s.text() and f"- {title} -" not in s.text():
            return f"no page {title!r}"
        if missing := [t for t in texts if t not in s.text()]:
            return f"without {missing!r}"
        if text[0].strip() and "bssh: " not in text[0]:
            return "the first line is not free"
        if "bssh" not in text[1] or len(tops) < 1 or len(ends) != 1:
            return "no head, or a frame without an end"
        # Every row of a frame begins and ends with a piece of it, and the keys stand below.
        for r in range(tops[0], ends[0] + 1):
            if text[r][:1] not in tuple("╭┌│╰└+|") or text[r].rstrip()[-1:] not in tuple("╮┐│╯┘+|"):
                return f"row {r} does not begin and end with a frame"
        if "Esc" not in text[ends[0] + 1] or any(x.strip() for x in text[ends[0] + 2 :]):
            return "the keys are not the last line"
        # The keys are written last. Those of the other page mean that this one is on its way still.
        if ("? Keys" if title == "Keys" else "s Session") in text[ends[0] + 1]:
            return "the keys of the other page"
        return None

    try:
        return w.until(lambda: flaw() is None, f"the page {title!r}", seconds)
    except Wrong:
        raise Wrong(f"{flaw()} in\n{w.screen.text()}") from None


def got(w, keys, shown):
    """What the server gets of these keys: the shell there reads so many bytes, whatever they are, and shows them."""
    w.key(f"read -rsn{len(shown.replace('^', ''))} x; echo go''t $x. | cat -v\r" + keys)
    return w.see(f"got {shown}.").prompt()


def shell(w):
    return w.until(lambda: w.screen.other is None, "the shell again")


@case
def nothing_of_it_as_ssh_in_a_pipe_or_for_a_script():
    port, _ = real_server()
    home = home_for(port)

    def session(*args, shell=None, env={}):
        """A short session in which Ctrl+] is typed, and all that the terminal got."""
        w = Window(home, *args, "box", shell=shell, env=env).prompt()
        got(w, MENU + "s", "^]s").key("exit\r")
        return w, w.end(0)

    # As bssh, at a terminal: the window has a title, and the keys are bssh's.
    w = Window(home, "box").prompt()
    equal((w.screen.title, w.screen.titles), (TITLE, [""]))
    page(w.key(MENU + "s"), "Session").key(ESC)
    shell(w).key("exit\r")
    text = w.end(0)
    equal((w.screen.title, w.screen.titles, titled(text, TITLE) + titled(text, ""), text.count("\x1b[?1049h")), ("", [], 2, 1), "the title at the end, and what bssh wrote")
    # With `-e none` the session is the program's alone, but the title costs nothing.
    w, text = session("-e", "none")
    equal((titled(text, "box - bssh"), "\x1b[?1049h" in text), (1, False), "with -e none")
    # Whoever made Ctrl+] the escape key has it for that, after Enter.
    w = Window(home, "-e", "^]", "box").prompt()
    equal(w.screen.title, "box - bssh")
    got(w, MENU + "s", "^]s").key("\r" + MENU + ".")
    has(w.end(255), "Connection to 127.0.0.1 closed.")
    # Called as `ssh`, by its name or by the option: nothing that ssh does not write.
    ways = [(["--as-ssh"], None)]
    if not WINDOWS:
        (home / "ssh").symlink_to(bssh)
        ways.append(([], f'shift; exec "{home}/ssh" "$@"'))
    for args, how in ways:
        w, text = session(*args, shell=how)
        equal([x for x in OWN if x in text], [], f"as ssh ({how})")
    # A terminal that cannot show it.
    w, text = session(env={"TERM": "dumb"})
    equal([x for x in OWN if x in text], [], "TERM=dumb")
    if not WINDOWS:
        # Somebody else reads the output, or writes the input: a script. The remote terminal is there with -tt.
        t = Terminal(home, "-tt", "box", "echo it is $((6 * 7))", shell='exec "$@" | cat')
        text = t.end(0)
        has(text, "it is 42")
        equal([x for x in OWN if x in text], [], "into a pipe")
        out, err, code = run(home, "-tt", "box", "read -rsn2 x; echo \"$x.\" | cat -v", input=MENU.encode() + b"d")
        equal(([x for x in OWN if x in out + err], code), ([], 0), "from a pipe")
        has(out, "^]d.")
        out, err, code = run(home, "box", "echo plain")
        equal((out, err, code), ("plain\n", "", 0), "a command")


@case
def the_two_pages():
    port, _ = real_server()
    w = Window(home_for(port), "box").prompt()
    w.key("echo it is $((6 * 7))\r").see("it is 42").prompt()
    before = as_it_was(w)
    # What is known, and nothing else: the names, the protocol, what the server says about the account, how to leave and to come back.
    page(w.key(MENU + "s"), "Session", "● bssh  box", "Connected", "Leave it running  Ctrl+] d, or Enter ~ d", f"Come back         bssh attach {BOX} ", f"See what runs     bssh sessions {BOX}",
         "Kept for          24 hours without bssh", f"Host              {me}@127.0.0.1 port {port}", "Second factor     not used on this server", "Sessions there    this one",
         "╭─ Link ─", "Latency ", "Protocol   bssh", "Here for ", "Shown ", "Typed ", "If the link drops", "shell kept for 24 hours", "d Leave it running", "? Keys", "Esc Back").shot("session")
    name = re.search(rf"bssh attach {BOX} ([0-9a-f]{{6}})\b", w.screen.text())[1]
    equal("Key " in w.screen.text(), False, "a key that came from no vault")
    # The time goes on while it is open.
    w.until(lambda: re.search(r"Here for +[1-9]\d* s", w.screen.text()), "the seconds")
    page(w.key("?"), "Keys", "Ctrl+] then       also Ctrl+5, where ] is hard to reach", *(() if WINDOWS else ("Ctrl+Q            lets the output go on, if Ctrl+S has stopped it",)), "  d               leave the session running", "  s               the session", "  Ctrl+]          Ctrl+] itself", "Enter then        as in ssh",
         "  ~ .             end the connection", "  ~ d             leave the session running", "  ~ ~             ~ itself", f"bssh attach {BOX} {name}", "s Session").shot("keys")
    # What the mouse says, an arrow and letters are not for the shell, and close nothing.
    w.key("\x1b[<0;10;5M\x1b[<0;10;5m\x1b[<65;10;5M" + UP + "lx-l" + "\x1b[M !!")
    page(w.key("s"), "Session")
    # Esc: the shell is as it was, to the letter.
    equal(as_it_was(shell(w.key(ESC))), before, "the shell after the pages")
    # Every size has a whole picture.
    page(w.key(MENU + "s"), "Session")
    for rows, cols in SIZES[1:] + SIZES[:1]:
        w.resize(rows, cols)
        for key, title in (("?", "Keys"), ("s", "Session")):
            page(w.key(key), title, f"bssh attach {BOX} " if rows >= 12 else "bssh").until(lambda: all(len(x) <= cols for x in w.screen.text().split("\n")), "lines that fit")
            equal("╭─ Link ─" in w.screen.text(), cols >= 90 and rows >= 14, f"the frame about the link at {cols}x{rows}")
            w.shot(title.lower())
    shell(w.key(ESC)).key("\r").prompt()
    # Ctrl+] alone, and a moment: the keys.
    page(w.key(MENU), "Keys").key("q")
    shell(w)
    # What the server writes meanwhile waits, and is there afterwards.
    w.key("sleep 1; echo la''ter\r")
    page(w.key(MENU + "?"), "Keys")
    time.sleep(1.5)
    equal("later" in w.screen.text(), False, "output over the page")
    shell(w.key(" ")).see("later").prompt()
    # Output without end does not keep the page waiting, and goes on afterwards.
    w.key("yes yyyyyyy | tr '\\n' '\\r'\r").see("\nyyyyyyy")
    # (On a busy computer the screen of this test is a while behind what was written.)
    page(w.key(MENU + "s"), "Session", seconds=40).key(ESC)
    shell(w).see("\nyyyyyyy").key("\x03").prompt(40)
    # A program that stopped in the middle of a colour gets a moment to finish it, and no more.
    w.key("printf 'ha\\033[3'; sleep 2; printf '1mlf\\033[0m\\n'\r").see("ha")
    page(w.key(MENU + "s"), "Session").key(ESC)
    shell(w).see("lf").prompt()
    # Twice is once for the program there, and any other key after it goes there with it.
    got(w, MENU + MENU + "y", "^]y")
    got(w, MENU + "x", "^]x")
    # As terminals send the key to programs that asked for more than a byte, also with Num Lock; and nothing that is pasted is a key.
    page(w.key("\x1b[93;5us"), "Session").key(ESC)
    page(shell(w).key("\x1b[93;133u?"), "Keys").key(ESC)
    page(shell(w).key("\x1b[27;5;93~s"), "Session").key(ESC)
    got(shell(w), f"\x1b[200~{MENU}d{MENU}s\x1b[201~", "^[[200~^]d^]s^[[201~")
    equal(w.screen.other, None)
    w.key("exit\r").end(0)


@case
def a_program_on_the_other_screen():
    port, there = real_server()
    (there / "text").write_text("".join(f"line {i} of the text\n" for i in range(200)))
    w = Window(home_for(port), "box").prompt()
    w.key("less text\r").until(lambda: w.screen.other is not None and "line 30 of the text" in w.screen.text(), "less")
    # It has to give its place, and gets it back: it paints again.
    page(w.key(MENU + "s"), "Session")
    equal("of the text" in w.screen.text(), False, "the program under the page")
    w.key(ESC).until(lambda: "line 30 of the text" in w.screen.text() and "Session" not in w.screen.text(), "less again")
    # The keys of less are its own.
    w.key("G").see("line 199 of the text").key("q").until(lambda: w.screen.other is None, "the end of less").prompt()
    w.key("exit\r").end(0)


@case
def leaving_and_coming_back():
    port, _ = real_server("Mfa available\nMfaStore " + tempfile.mkdtemp(dir=dir, prefix="mfa-") + "\n")
    home = home_for(port, more=f"Host old\n  HostName 127.0.0.1\n  Port {plain}\n  HostKeyAlias [127.0.0.1]:{plain}\n")
    (home / ".ssh" / "known_hosts").write_text(line_for(port) + line_for(plain))
    w = Window(home, "box").prompt().key("echo mar''ker\r").see("marker").prompt()
    # One key, and what it did is said with the way back.
    w.key(MENU + "d")
    text = w.end(0)
    name = re.search(r"Detached\. The session on 127\.0\.0\.1 goes on without bssh, for up to 24 hours\. To come back to it:\s+bssh attach " + BOX + r" ([0-9a-f]+)\s", text)
    equal((bool(name), w.screen.title, w.screen.titles), (True, "", []), repr(text[-300:]))
    # Back in it: its screen, and the page knows that there is this one.
    w = Window(home, "attach", "box").see("marker").prompt()
    page(w.key(MENU + "s"), "Session", f"bssh attach {BOX} {name[1]}", "Second factor     not set up", "Sessions there    this one")
    # From the page, too.
    w.key("d")
    has(w.end(0), f"bssh attach {BOX} {name[1]}")
    other = Window(home, "box").prompt()
    w = Window(home, "attach", "box", name[1]).see("marker").prompt()
    page(w.key(MENU + "s"), "Session", "Sessions there    this one and 1 more").key(ESC)
    other.key("exit\r").end(0)
    # What is forwarded would end: that is worth a question, once.
    shell(w).key("exit\r").end(0)
    forwarded = free_port()
    w = Window(home, "-L", f"{forwarded}:127.0.0.1:{plain}", "box").prompt()
    # The one connection, as soon as the port is there: in the VM that is a moment after the prompt, and far.py has tried it before.
    with wait_for(lambda: connect(forwarded), "the forward") as c:
        equal(c.recv(4), b"SSH-")
        w.key(MENU + "d").see("[Ctrl+] d leaves the session on 127.0.0.1 running without bssh, for up to 24 hours. The " + ("" if WINDOWS else "forwarded connection ends."), "press Ctrl+] d again.]")
        w.key(MENU + "d")
    has(w.end(0), "Detached. The session on 127.0.0.1 goes on")
    Window(home, "attach", "box").prompt().key("exit\r").end(0)
    # A server of ordinary SSH keeps nothing, and bssh says so where it would be looked for.
    w = Window(home, "old").prompt()
    equal(w.screen.title, "old - bssh (Ctrl+] ? for keys)")
    w.key(MENU + "d").see("[This session cannot be left running: 127.0.0.1 speaks ordinary SSH, where a session ends with its connection.", "exit, or Enter ~ .]").key("\r").prompt()
    page(w.key(MENU + "s"), "Session", "Leave it running  not here: old speaks ordinary SSH", "Protocol   SSH", "the session ends", "? Keys")
    equal(("d Leave" in w.screen.text(), "Second factor" in w.screen.text(), "Sessions there" in w.screen.text()), (False, False, False), "what an ordinary server does not say")
    page(w.key("?"), "Keys", "  ~ .             end the connection").shot("keys-ssh")
    equal("leave the session running" in w.screen.text(), False)
    # `d` on the page says the same, in the shell.
    shell(w.key("d")).see("[This session cannot be left running").key("\rexit\r").end(0)


@case
def the_connection_is_lost_and_back():
    port, _ = real_server()
    net = Net(port)
    w = Window(home_for(net.port), "box").prompt()
    w.key("echo o''ne\r").see("one").prompt()
    net.stall("up", "down", new=True)
    w.key("echo tw''o\r").until(lambda: w.screen.line(0).startswith("bssh: no answer from 127.0.0.1 for "), "the line", 15)
    # The title follows the line, in a piece of its own.
    w.until(lambda: w.screen.title == "box: no answer - bssh", "the title of a silent server")
    equal(w.screen.titles, ["", TITLE])
    w.shot("lost")
    # The page says the same, with the seconds, and has room for the line.
    page(w.key(MENU + "s"), "Session", "● No answer for ", "bssh: no answer from 127.0.0.1").shot("session-lost")
    equal(cell(w, "No answer for")[0], "#efbd63", "what waits is amber")
    net.flow()
    w.until(lambda: "Connected" in w.screen.text() and w.screen.line(0).startswith("bssh: 127.0.0.1 answers again, after "), "the news on the page", 15)
    w.until(lambda: w.screen.title == TITLE, "the title of before")
    equal(w.screen.titles, [""])
    # In the shell the line stands for a moment, and what was typed has arrived.
    shell(w.key(ESC)).see("two").prompt()
    w.shot("back")
    w.until(lambda: not w.screen.line(0).startswith("bssh:"), "the end of the line", 8)
    w.key("exit\r").end(0)
    # A terminal that keeps no title has none of bssh's after the end.
    w = Window(home_for(port), "box")
    w.screen.keeps_titles = False
    w.prompt().key("exit\r").end(0)
    equal(w.screen.title, "")


@case
def a_shell_that_names_the_window():
    """The .bashrc of Debian and Ubuntu sets the title at every prompt, so bssh's words in it were gone with the first one. The title of
    the shell stays, and bssh sets it again with its words behind it. What the shell wrote reaches the terminal as it was written."""
    WORDS = " - bssh (Ctrl+] ? for keys)"

    def title(w, want, what):
        return w.until(lambda: w.screen.title == want, f"{what}: the title {want!r} (it is {w.screen.title!r})")

    port, _ = real_server()
    w = Window(home_for(port), "box").prompt()
    equal(w.screen.title, TITLE)
    # A title that ends in the other way, one that comes in two pieces, and none at all, which is the one of the start again.
    title(w.key("printf '\\033]2;one\\033\\\\'\r"), "one" + WORDS, "a title")
    title(w.prompt().key("printf '\\033]0;spl'; sleep 0.3; printf 'it\\007'\r"), "split" + WORDS, "in two pieces")
    title(w.prompt().key("printf '\\033]0;\\007'\r"), TITLE, "an empty one")
    # Nothing is added to one that has the words, as that of a bssh in this session has, or that is too long to be read to its end.
    title(w.prompt().key(f"printf '\\033]2;inner{WORDS}\\007'\r"), "inner" + WORDS, "one of a bssh there")
    title(w.prompt().key("printf '\\033]2;%0300d\\007' 7\r"), "0" * 299 + "7", "a long one")
    # As the prompt of Debian does it. Every prompt names the window, and every time bssh's words follow.
    title(w.prompt().key("PS1='\\[\\e]0;me@box: ~\\a\\]$ '\r"), "me@box: ~" + WORDS, "the prompt")
    before = len(w.out)
    w.key("echo o''ne\r").see("one").key("echo tw''o\r").see("two").prompt()
    title(w, "me@box: ~" + WORDS, "after two more prompts")
    wrote = w.out[before:].decode(errors="replace")
    if not WINDOWS:
        # The console of Windows passes on the title that is there when it paints, in its own words, and none that is the same as
        # before. Elsewhere the shell's bytes are there as they were, and bssh's title comes after all that the shell wrote at once:
        # here the rest of its prompt.
        equal((titled(wrote, "me@box: ~"), titled(wrote, "me@box: ~" + WORDS)), (2, 2), "one title of bssh's for each of the shell's")
        has(wrote, "\x1b]0;me@box: ~\x07$ \x1b]2;me@box: ~" + WORDS + "\x1b\\")
    # A page of bssh's changes nothing in it, and at the end the title of before the session is back.
    page(w.key(MENU + "s"), "Session")
    title(shell(w.key(ESC)), "me@box: ~" + WORDS, "after a page")
    w.key("exit\r").end(0)
    equal(w.screen.title, "", "the title after the session")
    # Without bssh's keys there are no words to add, to an ordinary SSH server as well.
    w = Window(home_for(plain), "-e", "none", "box").prompt()
    equal(w.screen.title, "box - bssh")
    title(w.key("printf '\\033]2;one\\007'\r"), "one", "with -e none").prompt()
    w.key("exit\r").end(0)
    w = Window(home_for(plain), "box").prompt()
    title(w.key("printf '\\033]2;one\\007'\r"), "one" + WORDS, "ordinary SSH").prompt()
    w.key("exit\r").end(0)


@case
def the_time_of_an_answer():
    """The page says how long the last answer of the server took, and by how much the answers differ once there are four. bssh's own
    protocol times the acknowledgements of what is typed and of its pings; ordinary SSH has the opening of the session, and the answers to
    ServerAliveInterval where that is set. Nothing is sent for it. Here the way takes 30 ms in each direction."""

    def took(w):
        m = re.search(r"Latency +(\d+) ms", w.screen.text())
        return int(m[1]) if m else 0

    def slow(w, what):
        # Never less than the way takes; how much more depends on how busy this computer is.
        equal(60 <= took(w) < 2000, True, f"{what}: the answer took {took(w)} ms on a way of 60 ms:\n{w.screen.text()}")

    port, _ = real_server()
    w = Window(home_for(Net(port, delay=0.03).port), "box").prompt()
    for n in range(4):
        w.key(f"echo n''o {n}\r").see(f"no {n}").prompt()
    page(w.key(MENU + "s"), "Session", "Protocol   bssh", "Latency ", "Jitter ", "Sessions there").shot("session-latency")
    slow(w, "bssh's protocol")
    # Not in a colour: the number says it.
    equal(cell(w, "Latency")[0] != cell(w, re.search(r"Latency +(\d+ ms)", w.screen.text())[1])[0], True, "the label is dim, the time is not")
    shell(w.key(ESC)).key("exit\r").end(0)
    # Ordinary SSH: one answer, which gets older, so nothing is said about how answers differ.
    net = Net(plain, delay=0.03)
    w = Window(home_for(net.port), "box").prompt()
    page(w.key(MENU + "s"), "Session", "Protocol   SSH", "Latency ")
    slow(w, "ordinary SSH")
    equal("Jitter" in w.screen.text(), False, "one answer is compared with nothing")
    shell(w.key(ESC)).key("exit\r").end(0)
    # With ServerAliveInterval the server answers a question every second, and each answer is timed.
    w = Window(home_for(net.port, more="  ServerAliveInterval 1\n"), "box").prompt()
    page(w.key(MENU + "s"), "Session", "Protocol   SSH", "Latency ").until(lambda: "Jitter " in w.screen.text(), "four answers", 20)
    slow(w, "ordinary SSH with ServerAliveInterval")
    shell(w.key(ESC)).key("exit\r").end(0)


def cell(w, text):
    """The colours of the text's first character: its own, and its ground."""
    r, c = w.screen.find(text)
    return w.screen.colours(w.screen.grid[r][c])


@case
def the_key_of_the_login_came_from_a_vault():
    """The page names the vault. Without one it has no line about a key: see the_two_pages."""
    if WINDOWS:
        return
    vaults.vs.certificates(dir / "certs")
    s, (port, _) = vaults.infisical(), real_server()
    home = vaults.register(home_for(port, key=None), lab=s)
    t = vaults.vault(home, "save", "key", dir / "user-ed25519", "--target", f"{me}@127.0.0.1:{port}", "--name", "mine").expect("The key: ssh-ed25519")
    vaults.stays(vaults.unlock(t, s, "lab").expect("came back from there as it was")).end(0)
    w = Window(home, "box").see('client secret of the vault "lab"').key(s.secret + "\r").prompt()
    page(w.key(MENU + "s"), "Session", "Key               from the vault lab", "Second factor     not used on this server").shot("session-vault")
    shell(w.key(ESC)).key("exit\r").end(0)


PANEL = 30
# What bssh switches on in the terminal for the picture beside the panel.
PICTURE = {1049, 1002, 1006}


def left(w):
    """What the shell shows beside the panel."""
    return "\n".join("".join(c.ch for c in row[: w.screen.cols - PANEL]).rstrip() for row in w.screen.grid)


def panel(w):
    return "\n".join("".join(c.ch for c in row[w.screen.cols - PANEL :]).rstrip() for row in w.screen.grid)


def panel_flaw(w, *texts):
    """What is wrong with the panel, if something is: it stands in the last columns, whole, and the shell has the others."""
    s = w.screen
    lines = panel(w).split("\n")
    if s.other is None or not PICTURE <= s.modes:
        return "no picture on the other screen with the mouse"
    if not lines[0].startswith(" ╭─ Link ─") or not lines[0].endswith("╮") or len(lines[0]) != PANEL:
        return "no frame about the link in the first row"
    ends = [r for r in range(s.rows) if lines[r].startswith(" ╰")]
    if len(ends) != 1 or not lines[ends[0]].endswith("╯") or any(x for x in lines[ends[0] + 1 :]):
        return "the frame does not end, or something stands below it"
    for r in range(1, ends[0]):
        if not lines[r].startswith(" │ ") or not lines[r].endswith(" │") or len(lines[r]) != PANEL:
            return f"row {r} of the panel does not begin and end with the frame"
    if missing := [t for t in texts if t not in panel(w)]:
        return f"without {missing!r}"
    return None


def stands(w, *texts, seconds=PATIENCE):
    """The panel is there, whole."""
    try:
        return w.until(lambda: panel_flaw(w, *texts) is None, "the panel", seconds)
    except Wrong:
        raise Wrong(f"{panel_flaw(w, *texts)} in\n{w.screen.text()}") from None


def beside(w, *texts, seconds=PATIENCE):
    """The shell waits beside the panel."""
    stands(w, *texts, seconds=seconds)
    return w.until(lambda: panel_flaw(w) is None and w.screen.c > 1 and w.screen.line(w.screen.r)[: w.screen.c].rstrip().endswith("$"), "the prompt beside the panel", seconds)


def alone(w, seconds=PATIENCE):
    """No panel: the terminal is the program's, on its usual screen, and the mouse is the terminal's own. `seconds`: more when it gets a long
    history back, which bssh writes in a tenth of a second and this rig may need ten to read."""
    return w.until(lambda: w.screen.other is None and not (w.screen.modes & {1049, 1000, 1002, 1003, 1006}) and "╭─ Link ─" not in w.screen.text(), "the shell without the panel", seconds).prompt(seconds)


@case
def the_panel_beside_the_shell():
    port, _ = real_server()
    home = home_for(port)
    w = beside(Window(home, "--panel", "box", size=(30, 123)), "● Connected", f"{me}@127.0.0.1", "Latency ", "Protocol   bssh", "Here for ", "Shown ", "Typed ", "If the link drops", "shell kept for 24 hours",
               "Ctrl+] then", "d     leave it running", "p     hide this panel", "Come back with", f"bssh attach {BOX} ")
    # The server has the width that is left, from the start: no program there begins with the whole window and is told otherwise later.
    beside(w.key("stty size; echo it is $((6 * 7))\r").until(lambda: "30 93\nit is 42" in left(w), "the size there"))
    w.shot("panel-size")
    equal(w.screen.title, TITLE)
    # It is live: the time goes on while nothing happens in the shell.
    w.until(lambda: re.search(r"Here for +[2-9] s", panel(w)), "the seconds in the panel")
    # A long line is broken where the shell ends, and nothing of the shell ever stands in the panel's columns.
    beside(w.key("printf '%0150d\\n' 7; seq 1 20\r").until(lambda: "\n20\n" in left(w), "the numbers"))
    has(left(w), "\n" + "0" * 93 + "\n" + "0" * 56 + "7\n1\n")
    # Away: the terminal is the shell's alone, the server hears the whole width, and everything is there once, the long line in one piece.
    alone(w.key(MENU + "p"))
    w.key("stty size\r").see("30 123").prompt()
    lines = w.screen.history().split("\n")
    at = lines.index("0" * 123)
    equal(lines[at : at + 5], ["0" * 123, "0" * 26 + "7", "1", "2", "3"], "the long line in the terminal's own history")
    equal([x for x in lines if re.fullmatch(r"\d+", x) and len(x) < 3], [str(i) for i in range(1, 21)], "every line once")
    equal(lines.count("it is 42"), 1)
    # And back, with what the window shows: nothing moves.
    before = w.screen.text()
    beside(w.key(MENU + "p"))
    # (The long line is broken at the shell's edge again.)
    equal([x for x in left(w).split("\n") if "00" not in x], [x for x in before.split("\n") if "00" not in x], "the shell when the panel comes")
    beside(w.key("stty size\r").until(lambda: left(w).count("30 93") == 2, "the size there"))
    # The pages have the whole window, and the picture is there again after them.
    before = w.screen.text()
    page(w.key(MENU + "s"), "Session", "Beside the shell  Ctrl+] p shows the link there, and hides it")
    page(w.key("?"), "Keys", "  p               the link in a panel beside the shell, or away", "  PgUp            scroll back: PgUp PgDn, arrows; Esc returns", "With the panel    the wheel scrolls back, a drag selects and copies")
    beside(w.key(ESC))
    w.until(lambda: left(w) == "\n".join(x[:93].rstrip() for x in before.split("\n")), "the shell after the pages")
    # The end: the terminal is as it was before bssh, and has the session's last lines.
    w.key("echo by''e\rexit\r")
    text = w.end(0)
    equal((w.screen.other is None, w.screen.modes & (ITS_MODES | {7, 25}), w.screen.title, w.screen.titles), (True, {7, 25} & w.screen.modes, "", []), "the terminal after the end")
    has(w.screen.history(), "\nbye\n")
    equal(w.screen.history().count("it is 42"), 1)


@case
def the_panel_only_for_who_wants_it_and_where_there_is_room():
    port, _ = real_server()
    home = home_for(port)
    kept = home / ".cache" / "bssh" / "panel"
    book = home / ".config" / "bssh" / "hosts.toml"

    def starts_with_panel(*args, size=(30, 123)):
        """Whether a new session has the panel when its shell waits, and the session's end."""
        w = Window(home, *args, "box", size=size)
        w.until(lambda: w.screen.line(w.screen.r)[: w.screen.c].rstrip().endswith("$") and w.screen.c > 1, "a prompt")
        w.more(0.3)
        there = panel_flaw(w) is None
        equal(there or (w.screen.other is None and not (w.screen.modes & PICTURE)), True, "a panel, or a terminal that is the shell's")
        w.key("exit\r").end(0)
        return there

    def settings(text):
        book.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        write(book, text)
        book.chmod(0o600)

    # Out of the box there is none, and nothing of what it needs is written: the session is the terminal's own business, as before.
    w = Window(home, "box", size=(30, 80)).prompt()
    w.key("exit\r")
    text = w.end(0)
    equal(("\x1b[?1049h" in text, "\x1b[?1002h" in text, kept.exists()), (False, False, False), "without the panel")
    # In a window with no room for a shell beside it the key says so, and names the page. The shell stays as it is.
    w = Window(home, "box", size=(30, 80)).prompt()
    w.key(MENU + "p").until(lambda: "[No panel in a window of 80 columns: it needs 90. It comes when the window is that large; Ctrl+] s shows the same on a page.]" in w.screen.text().replace("\n", ""), "why not")
    equal((w.screen.other is None, w.screen.modes & PICTURE), (True, set()), "the terminal in a narrow window")
    w.key("\r").prompt()
    # It was asked for, so it comes when there is room, goes when there is none, and the server hears each width.
    beside(w.resize(30, 123))
    beside(w.key("stty size\r").until(lambda: "\n30 93\n" in left(w), "the narrow size there"))
    alone(w.resize(30, 89))
    w.key("stty size\r").see("\n30 89\n").prompt()
    beside(w.resize(40, 160))
    beside(w.key("stty size\r").until(lambda: "\n40 130\n" in left(w), "the size there in the wide window"))
    beside(w.resize(8, 90))
    alone(w.resize(7, 90))
    beside(w.resize(30, 123))
    # Asked for once, it is there in the next session too: a word in bssh's own directory, which only this key writes.
    equal(text_of(kept), "open\n", "what bssh keeps about the panel")
    equal(for_the_user_alone(kept), True, "the file is the user's alone")
    w.key("exit\r").end(0)
    equal(starts_with_panel(), True, "the panel in the next session")
    equal(starts_with_panel(size=(30, 80)), False, "the panel in a narrow window")
    # The option wins over what is kept, for that session, and does not change it.
    equal(starts_with_panel("--no-panel"), False, "with --no-panel")
    equal(text_of(kept), "open\n", "what is kept after --no-panel")
    # hosts.toml wins over what is kept: for this host, and for all of them.
    host = f'[host.box]\naddress = "127.0.0.1"\nport = {port}\n'
    settings(host + "panel = false\n")
    equal(starts_with_panel(), False, "panel = false for the host")
    equal(starts_with_panel("--panel"), True, "--panel over hosts.toml")
    settings("panel = false\n\n" + host)
    equal(starts_with_panel(), False, "panel = false for all hosts")
    settings("panel = false\n\n" + host + "panel = true\n")
    equal(starts_with_panel(), True, "the host's own setting over the one for all")
    unlink(book)
    # Closed with the key: closed in the next session.
    w = beside(Window(home, "box", size=(30, 123)))
    alone(w.key(MENU + "p"))
    # It is written after the panel has gone from the screen.
    wait_for(lambda: text_of(kept) == "closed\n", "what is kept after closing")
    w.key("exit\r").end(0)
    equal(starts_with_panel(), False, "no panel after it was closed")
    settings("panel = true\n")
    equal(starts_with_panel(), True, "panel = true for all hosts")
    # Called as ssh, or for a script: no panel, whatever is kept or set.
    w = Window(home, "--as-ssh", "box", size=(30, 123)).prompt()
    text = w.key("exit\r").end(0)
    equal([x for x in OWN if x in text], [], "as ssh")


# Orders to a terminal in an order that only the number decides, for a shell on the server: what both terminals of the comparison get.
NOISE = r"""
import random, sys
r = random.Random(int(sys.argv[1]))
rows, cols = 30, 93
out = []
other = False
words = ["word", "x", "a longer piece of text", "0123456789" * 3, "\u4e2d\u6587", "e\u0301", "\U0001f600", "\u00e4\u00f6", "-" * 20]
def pen():
    return r.choice(["0", "1", "3", "4", "7", "22", "23", "24", "27", "39", "49", str(r.randint(30, 37)), str(r.randint(40, 47)), str(r.randint(90, 97)),
                     "38;5;%d" % r.randint(0, 255), "48;5;%d" % r.randint(0, 255), "38;2;%d;%d;%d" % (r.randint(0, 255), r.randint(0, 255), r.randint(0, 255)),
                     "48;2;%d;%d;%d" % (r.randint(0, 255), r.randint(0, 255), r.randint(0, 255))])
for _ in range(int(sys.argv[2])):
    k = r.randint(0, 99)
    n = r.randint(1, 12)
    if k < 30: out.append(r.choice(words))
    elif k < 40: out.append("\r\n")
    elif k < 44: out.append(r.choice(["\r", "\n", "\b", "\x1b[C\t"]))
    elif k < 56: out.append("\x1b[%sm" % ";".join(pen() for _ in range(r.randint(1, 3))))
    elif k < 66: out.append("\x1b[%d;%dH" % (r.randint(1, rows + 3), r.randint(1, cols + 5)))
    elif k < 72: out.append("\x1b[%d%s" % (n, r.choice("ABCD")))
    elif k < 75: out.append("\x1b[%d%s" % (r.randint(1, cols), "G") if r.random() < .5 else "\x1b[%dd" % r.randint(1, rows))
    elif k < 79: out.append("\x1b[%sJ" % r.choice(["", "0", "1", "2"]))
    elif k < 83: out.append("\x1b[%sK" % r.choice(["", "0", "1", "2"]))
    elif k < 85: out.append("\x1b[%dX" % n)
    elif k < 88: out.append("\x1b[%d%s" % (r.randint(1, 4), r.choice("LM")))
    elif k < 91: out.append("\x1b[%d%s" % (r.randint(1, 6), r.choice("P@")))
    # After a step to the right: whether a line that is full still breaks after these is another thing that terminals do not agree on.
    elif k < 93: out.append("\x1b[C\x1b[%d%s" % (r.randint(1, 3), r.choice("ST")))
    elif k < 95:
        top = r.randint(1, rows - 2)
        out.append("\x1b[%d;%dr" % (top, r.randint(top + 1, rows)))
    elif k < 96: out.append("\x1b[r")
    elif k < 98: out.append(r.choice(["\x1bM", "\x1bD", "\x1bE"]))
    else:
        # To the other screen and back, never to the one that is shown, and with all rows scrolling there: terminals do not agree on
        # what becomes of that otherwise.
        other = not other
        out.append(("\x1b[?1049h" if other else "\x1b[?1049l") + "\x1b[r")
sys.stdout.write("".join(out) + "\x1b]2;number %s is through\x07" % sys.argv[1])
"""


def seen(cell):
    """What the eye can tell of a cell: an empty one has no colour of its own, unless something is drawn over it."""
    if (cell.ch or " ").strip():
        return cell.ch, cell.fg, cell.bg, cell.attrs
    marks = cell.attrs & {"reverse", "underline", "strike"}
    return " ", cell.fg if marks else None, cell.bg, marks


def differs(p, q):
    """Where the shell beside the panel is not what the terminal of its width shows: the first cell, or the cursor. None: nowhere."""
    for r in range(q.screen.rows):
        here, alone = p.screen.signs(r), q.screen.signs(r)
        for c in range(q.screen.cols):
            a, b = here[c], alone[c]
            if "half" in b.attrs and not (a.ch or " ").strip():
                continue
            if seen(a) != seen(b):
                return f"row {r} column {c}: {a.ch!r} {a.fg} on {a.bg} {sorted(a.attrs)} beside the panel, {b.ch!r} {b.fg} on {b.bg} {sorted(b.attrs)} alone"
    if (p.screen.r, p.screen.c) != (q.screen.r, q.screen.c) and 25 in q.screen.modes:
        return f"the cursor at {p.screen.r}, {p.screen.c} beside the panel, at {q.screen.r}, {q.screen.c} alone"
    return None


def alike(p, q, what):
    """Both have come to rest with the same picture."""
    end = time.time() + 8
    while differs(p, q) is not None or panel_flaw(p) is not None:
        if time.time() > end:
            raise Wrong(f"{what}: {differs(p, q) or panel_flaw(p)}\n--- beside the panel\n{left(p)}\n--- alone\n{q.screen.text()}")
        p.more(0.05)
        q.more(0.05)
    return p


@case
def beside_the_panel_the_shell_is_what_a_terminal_of_its_width_shows():
    port, _ = real_server()
    home = home_for(port)
    (home / "noise.py").write_text(NOISE)
    p = beside(Window(home, "--panel", "box", size=(30, 123)))
    q = Window(home, "box", size=(30, 93)).prompt()

    def both(keys, *marks, what, shell=False):
        """The same keys for both, and then the same picture: with these texts in it, or another one than before; `shell`: with a prompt,
        so that the next keys are not typed ahead of it in one of the two."""
        before = left(p), q.screen.text()
        for w in (p, q):
            w.key(keys)
        for mark in marks:
            p.until(lambda: mark in left(p), f"{mark!r} beside the panel")
            q.see(mark)
        if not marks:
            p.until(lambda: left(p) != before[0], f"{what} beside the panel")
            q.until(lambda: q.screen.text() != before[1], f"{what} alone")
        if shell:
            beside(p)
            q.until(lambda: q.screen.other is None, "the usual screen").prompt()
        return alike(p, q, what)

    # Colours of all three kinds, the ways of writing, signs of two cells and of none, a line that is too long, tabs.
    both(r"""printf '\033[1;31mred\033[0m \033[48;5;22;4mgreen ground\033[0m \033[38;2;200;100;50;3mof all\033[0m \033[7mturned\033[0m \033[2mfaint\033[0m \033[9mstruck\033[0m\n'; echo fi''rst""" + "\r", "first", what="colours", shell=True)
    both("printf 'W\\u4e2d\\u6587|e\\u0301|\\U0001f600|\\tb\\tc\\n%0200d\\n' 5; echo sec''ond\r", "second", what="wide signs and a long line", shell=True)
    both("seq 1 100; echo thi''rd\r", "third", what="lines that scroll", shell=True)
    both("clear; echo fou''rth\r", "fourth", what="an empty screen", shell=True)
    # Programs that have the whole screen.
    both("vi -n -u NONE /etc/services\r", "tcpmux", what="vi")
    both("\x06", what="vi, a page on")
    both("G", what="vi, the end")
    both("ggOnew line here\x1b", "new line here", what="vi, a line typed")
    both(":q!\r", what="after vi", shell=True)
    both("less /etc/services\r", "tcpmux", what="less")
    both(" ", what="less, a page on")
    both("G", "(END)", what="less, the end")
    both("q", what="after less", shell=True)
    both("nano /etc/services\r", "tcpmux", what="nano")
    both("\x16", what="nano, a page on")
    both("\x18", what="after nano", shell=True)
    both("clear; echo fi''fth\r", "fifth", what="an empty screen", shell=True)
    # What no program would write, in an order that a number decides. Not in the VM: there the other window is the console of Windows,
    # which reads some of it in its own way (italics, to begin with), and the terminal inside bssh is the same code as here.
    for number in range(1, 1 if WINDOWS else 13):
        for w in (p, q):
            # (Named from the shell's own directory beside it: the way to the VM gives every whole path the name that it has there.)
            w.key(f"python3 ../{home.name}/noise.py {number} 400\r")
        for w in (p, q):
            w.until(lambda: f"number {number} is through" in w.screen.title, f"the end of number {number}")
        alike(p, q, f"number {number}")
        for w in (p, q):
            w.key("printf '\\033[?1049l\\033[r\\033[0m\\033[H\\033[2J'; echo cl''ean\r")
        both("", "clean", what=f"after number {number}", shell=True)
    for w in (p, q):
        w.key("exit\r").end(0)


def mouse(w, code, col, row, down=True):
    """What a terminal reports of the mouse, with rows and columns from 1."""
    return w.key(f"\x1b[<{code};{col};{row}{'M' if down else 'm'}")


def copied(w, at=0):
    """The texts that the terminal was asked to put into the clipboard since `at` of what it got."""
    return [base64.b64decode(x).decode() for x in re.findall(rb"\x1b\]52;c;([A-Za-z0-9+/=]*)\x07", w.out[at:])]


def turned(w, row):
    """The columns of a row that are shown as selected."""
    return [c for c, cell in enumerate(w.screen.grid[row]) if "reverse" in cell.attrs]


@case
def with_the_panel_the_wheel_scrolls_back_and_a_drag_copies():
    port, _ = real_server()
    w = beside(Window(home_for(port), "--panel", "box", size=(30, 123)))
    beside(w.key("seq 1 200\r").until(lambda: "\n200\n" in left(w), "the numbers"))
    top = lambda: left(w).split("\n")[0]
    equal(top(), "172")
    # The wheel over the shell: three rows each time, and the panel says where one is and how to get back. Over the panel it does nothing.
    mouse(w, 64, 10, 5).until(lambda: top() == "169", "three rows back")
    stands(w, "Scrolled back 3 rows", "PgUp PgDn, arrows, wheel", "Esc returns")
    equal(25 in w.screen.modes, False, "a cursor in what scrolled away")
    mouse(w, 64, 110, 5)
    mouse(w, 64, 10, 5).until(lambda: top() == "166", "three more")
    mouse(w, 65, 10, 5).until(lambda: top() == "169", "three rows forward")
    # The keys: a page, a row, the beginning and the end. The first lines of the session are there, the login's too.
    w.key(PAGE_UP).until(lambda: top() == "140", "a page back")
    w.key(UP).until(lambda: top() == "139", "a row back")
    w.key(DOWN + PAGE_DOWN).until(lambda: top() == "169", "a row and a page forward")
    w.key(HOME).until(lambda: "$ seq 1 200" in left(w), "the beginning")
    w.key(END).until(lambda: top() == "172", "the end")
    stands(w).until(lambda: "Scrolled back" not in panel(w) and 25 in w.screen.modes, "the panel of the living shell")
    # Without the mouse: Ctrl+] and Page Up, or the arrow up. Esc and q lead back and are not typed.
    w.key(MENU + PAGE_UP).until(lambda: top() == "143", "a page back with the key")
    w.key("q").until(lambda: top() == "172", "back with q")
    w.key(MENU + UP).until(lambda: top() == "143", "a page back with the arrow")
    stands(w, "Scrolled back 29 rows")
    w.key(ESC).until(lambda: top() == "172", "back with Esc")
    # Only as keys by themselves: text that begins with one, as from a paste into a terminal that does not mark it, is typed whole, and
    # what a terminal marks as pasted is passed on untouched, whatever is in it.
    w.key(MENU + PAGE_UP).until(lambda: top() == "143", "a page back with the key")
    w.key("quota -v").until(lambda: top() == "172" and left(w).rstrip().endswith("$ quota -v"), "text that begins with q")
    w.key("\x15" + MENU + PAGE_UP).until(lambda: top() == "143", "a page back with the key")
    at = len(w.out)
    w.key("\x1b[200~q\x1b[<0;5;5M#\x1b[201~").until(lambda: top() == "172" and left(w).rstrip().endswith("$ q^[[<0;5;5M#"), "what was pasted")
    equal(copied(w, at), [], "the mouse in what was pasted")
    beside(w.key("\x15"))
    # What the server writes meanwhile does not move what is read, and is all there afterwards. Any other key leads back and is typed.
    w.key("sleep 0.3; seq 201 230\r")
    mouse(w, 64, 10, 5).until(lambda: "Scrolled back" in panel(w) and top() in ("169", "170"), "back while it runs")
    read = top()
    w.until(lambda: (m := re.search(r"Scrolled back (\d+) rows", panel(w))) and int(m[1]) >= 33, "the rows that came meanwhile")
    equal(top(), read, "what is read while more comes")
    w.key("echo ty''ped\r").until(lambda: "typed\n$" in left(w), "the key that leads back")
    has(left(w), "\n230\n")
    # A drag selects in the shell, shows it, and copies when the button comes up: to the clipboard, through the terminal.
    beside(w.key("clear; echo 'one two  three'; echo fo''ur\r").until(lambda: "four\n$" in left(w), "the lines"))
    at = len(w.out)
    mouse(w, 0, 5, 1)
    mouse(w, 32, 9, 1).until(lambda: turned(w, 0) == [4, 5, 6, 7, 8], "the selected signs")
    mouse(w, 0, 9, 1, down=False)
    if WINDOWS:
        w.until(lambda: vm("Get-Clipboard").strip() == "two", "the clipboard of Windows")
    else:
        # (Without the spaces at its end, as terminals copy.)
        w.until(lambda: copied(w, at) == ["two"], f"what was copied, not {copied(w, at)!r}")
    # Over the edge of the shell: up to its last column, and nothing of the panel. Two rows are two lines.
    at = len(w.out)
    mouse(w, 0, 1, 1)
    mouse(w, 32, 120, 2).until(lambda: turned(w, 1)[-1:] == [92] and max(turned(w, 0)) <= 92, "the selection up to the shell's edge")
    mouse(w, 0, 120, 2, down=False)
    if WINDOWS:
        w.until(lambda: vm("Get-Clipboard").split() == ["one", "two", "three", "four"], "two lines in the clipboard of Windows")
    else:
        w.until(lambda: copied(w, at) == ["one two  three\nfour"], f"two lines without the panel, not {copied(w, at)!r}")
    # A click takes the selection away; two select a word, three the line.
    mouse(w, 0, 20, 10)
    mouse(w, 0, 20, 10, down=False).until(lambda: not any(turned(w, r) for r in range(30)), "no selection after a click")
    at = len(w.out)
    for _ in range(2):
        mouse(w, 0, 10, 1)
        mouse(w, 0, 10, 1, down=False)
    w.until(lambda: turned(w, 0) == list(range(9, 14)), "the word")
    if not WINDOWS:
        w.until(lambda: copied(w, at) == ["three"], f"a word, not {copied(w, at)!r}")
    mouse(w, 0, 10, 1)
    mouse(w, 0, 10, 1, down=False)
    if not WINDOWS:
        w.until(lambda: copied(w, at)[-1:] == ["one two  three"], f"a line, not {copied(w, at)!r}")
    # A key takes the selection away too, and is typed.
    beside(w.key("echo fi''ve\r").until(lambda: "five\n$" in left(w) and not any(turned(w, r) for r in range(30)), "the key after a selection"))
    # In the panel the mouse does nothing, and nothing of it reaches the shell.
    mouse(w, 0, 110, 5)
    mouse(w, 32, 115, 6)
    mouse(w, 0, 115, 6, down=False)
    beside(w.key("read -rsn1 x; echo go''t $x. | cat -v\rx").until(lambda: "got x." in left(w), "the key after the mouse in the panel"))
    # What is pasted goes on as the terminal marks it.
    beside(w.key("\x1b[200~echo pas''ted\x1b[201~\r").until(lambda: "\npasted\n" in left(w), "what was pasted"))
    if WINDOWS:
        # The right button types what the clipboard of Windows has, as the console does, and marks it as pasted for a shell that asked.
        vm("Set-Clipboard -Value 'echo right-button'")
        mouse(w, 2, 10, 5)
        mouse(w, 2, 10, 5, down=False).until(lambda: left(w).rstrip().endswith("$ echo right-button"), "what the right button pasted")
        beside(w.key("\r").until(lambda: "\nright-button\n" in left(w), "the pasted line, run"))
    # A program that asks for the mouse gets it, with the shell's own columns and rows, and only from the shell's part.
    w.key("printf '\\033[?1000h\\033[?1006h'; echo rea''dy; cat -v\r").until(lambda: "\nready" in left(w), "the program that wants the mouse")
    # `cat` repeats the line, so it is there: a Ctrl+C before that would only reach the shell, and `cat` would stay.
    w.key("go\r").until(lambda: "\ngo\ngo\n" in left(w), "the program itself")
    mouse(w, 0, 110, 5)
    mouse(w, 0, 7, 3)
    mouse(w, 0, 7, 3, down=False)
    mouse(w, 64, 93, 30).until(lambda: "^[[<0;7;3M^[[<0;7;3m^[[<64;93;30M" in left(w), "the reports for the program")
    equal("110;5" in left(w), False, "a report from the panel")
    # (The terminal there throws away what was typed behind Ctrl+C, so one after the other.)
    beside(w.key("\x03"))
    beside(w.key("printf '\\033[?1000l\\033[?1006l'; echo of''f\r").until(lambda: "\noff\n" in left(w), "the mouse given back"))
    # On its other screen a program has nothing to scroll back to: the wheel is its arrow keys, as in a terminal.
    w.key("seq 1 300 | less\r").until(lambda: left(w).split("\n")[0] == "1" and left(w).split("\n")[-1] == ":", "less")
    mouse(w, 65, 10, 5).until(lambda: left(w).split("\n")[0] == "4", "the wheel in less")
    mouse(w, 64, 10, 5).until(lambda: left(w).split("\n")[0] == "1", "the wheel back in less")
    beside(w.key("q"))
    if not WINDOWS:
        # A word that the end of a row has broken is one word to two clicks, in either of its rows.
        beside(w.key("clear; echo " + "w" * 100 + " x\r").until(lambda: left(w).rstrip().endswith("w x\n$"), "a long word"))
        for row in (1, 2):
            at = len(w.out)
            for _ in range(2):
                mouse(w, 0, 3, row)
                mouse(w, 0, 3, row, down=False)
            w.until(lambda: copied(w, at) == ["w" * 100], f"the whole word from row {row}, not {copied(w, at)!r}")
        # More than 1 MiB is not copied, and bssh says so: here 5000 rows from the first one to the last.
        w.key("clear; l=$(printf '─%.0s' $(seq 1 90)); yes \"$l\" | head -5000\r").until(lambda: left(w).rstrip().endswith("─\n$"), "many rows", 30)
        w.key(MENU + PAGE_UP).until(lambda: "Scrolled back" in panel(w), "a page back")
        w.key(HOME).until(lambda: (m := re.search(r"Scrolled back (\d+) rows", panel(w))) and int(m[1]) > 4900, "the beginning")
        at = len(w.out)
        mouse(w, 0, 1, 2)
        w.key(END).until(lambda: "Scrolled back" not in panel(w), "the end")
        mouse(w, 32, 90, 29)
        mouse(w, 0, 90, 29, down=False).until(lambda: "[Not copied: more than 1 MiB is selected.]" in left(w), "what bssh says about it")
        equal(copied(w, at), [], "a copy of more than 1 MiB")
        beside(w.key("\r"))
    w.key("exit\r").end(0, 30)  # All those rows come back at the end, and the rig needs its time to read them.
    equal(w.screen.modes & ITS_MODES, set(), "what is left switched on")


def in_order(w, what):
    """After bssh the terminal is the user's again: the usual screen, a cursor, and nothing of bssh switched on."""
    equal((w.screen.other is None, w.screen.modes & ITS_MODES, 25 in w.screen.modes, w.screen.title, w.screen.titles), (True, set(), True, "", []), f"the terminal {what}")


@case
def with_the_panel_the_connection_is_lost_and_back():
    port, _ = real_server()
    net = Net(port)
    w = beside(Window(home_for(net.port), "--panel", "box", size=(30, 123)))
    beside(w.key("echo o''ne\r").until(lambda: "\none\n" in left(w), "the first line"))
    first = left(w).split("\n")[0]
    net.stall("up", "down", new=True)
    # The line stands in the first row of the shell and ends where the shell ends; the panel says the same, in amber, and stays whole.
    w.key("echo tw''o\r").until(lambda: left(w).startswith("bssh: no answer from 127.0.0.1 for "), "the line in the shell's first row", 15)
    stands(w, "● No answer, ")
    equal(cell(w, "No answer, ")[0], "#efbd63", "what waits is amber")
    equal("Latency" in panel(w), False, "a time of before while the server is silent")
    w.until(lambda: w.screen.title == "box: no answer - bssh", "the title of a silent server")
    w.shot("panel-lost")
    # The seconds go on in both.
    said = re.search(r"No answer, (\d+) s", panel(w))[1]
    w.until(lambda: (m := re.search(r"No answer, (\d+) s", panel(w))) and m[1] != said, "the seconds in the panel")
    # The page has the whole window, and the picture comes back after it.
    page(w.key(MENU + "s"), "Session", "● No answer for ", "bssh: no answer from 127.0.0.1")
    stands(w.key(ESC), "● No answer, ")
    net.flow()
    # Back: the news in the first row, the panel as before, and what was typed has arrived.
    w.until(lambda: left(w).startswith("bssh: 127.0.0.1 answers again, after "), "the news in the shell's first row", 15)
    beside(w, "● Connected").until(lambda: "\ntwo\n" in left(w), "what was typed meanwhile")
    w.until(lambda: w.screen.title == TITLE, "the title of before")
    # The row is the shell's again when the news has been read.
    w.until(lambda: left(w).split("\n")[0] == first, "the first row of the shell", 8)
    stands(w)
    # Away with the panel: every line once, and nothing of bssh's row.
    alone(w.key(MENU + "p"))
    equal((w.screen.history().count("\none\n"), w.screen.history().count("\ntwo\n"), "bssh: " in w.screen.history()), (1, 1, False), "the history after it")
    w.key("exit\r").end(0)
    in_order(w, "after the end")
    # What bssh itself says meanwhile (here with -v, about a connection that broke) stands in the shell, on lines of its own, and not across
    # the picture.
    w = beside(Window(home_for(net.port), "--panel", "-v", "box", size=(30, 123)))
    w.key("echo half")
    w.until(lambda: left(w).rstrip().endswith("$ echo half"), "what was typed")
    net.cut()
    w.until(lambda: re.search(r"\$ echo half\nThe connection to \S+ is lost\. Reconnecting\.\ndebug: connecting to [^\n]* again\nThe connection to \S+ is back\.\n", left(w) + "\n"), "what bssh says, in the shell", 15)
    beside(w.key("\r"), "● Connected").until(lambda: left(w).rstrip().endswith("\nhalf\n$"), "the shell after it", 15)
    equal([x for x in w.screen.text().split("\n") if re.match(r"debug: |The connection ", x) and "│" not in x], [], "a line of bssh across the panel")
    w.key("exit\r").end(0)
    in_order(w, "after the end")
    # An ordinary server says nothing by itself, and nothing is typed. What is overdue then is the answer to bssh's own question, which
    # it puts while the panel shows the time of an answer: the panel says so, and not "Connected" in green with a time of before.
    net = Net(plain)
    w = beside(Window(home_for(net.port), "--panel", "box", size=(30, 123)), "● Connected", "Latency")
    net.stall("up", "down")
    stands(w, "● No answer, ", seconds=20)
    equal((cell(w, "No answer, ")[0], "Latency" in panel(w), "Connected" in panel(w)), ("#efbd63", False, False), "the panel of a silent ordinary server")
    page(w.key(MENU + "s"), "Session", "Protocol   SSH", "● No answer for ")
    equal("Latency" in w.screen.text(), False, "a time of before on the page of a silent server")
    stands(w.key(ESC), "● No answer, ")
    net.flow()
    beside(w, "● Connected", "Latency", seconds=15)
    w.key("exit\r").end(0)
    in_order(w, "after the end")


@case
def with_the_panel_the_session_is_left_ended_or_killed():
    port, _ = real_server()
    home = home_for(port)
    # Left running: the terminal is in order, has the lines of the session, and the news on a line of its own.
    w = beside(Window(home, "--panel", "box", size=(30, 123)))
    beside(w.key("seq 1 40; echo mar''ker\r").until(lambda: "marker\n$" in left(w), "the lines"))
    w.key("half a line").until(lambda: "$ half a line" in left(w), "what was typed").key(MENU + "d")
    w.end(0)
    in_order(w, "after leaving")
    name = re.search(r"\nDetached\. The session on 127\.0\.0\.1 goes on without bssh, for up to 24 hours\. To come back to it:\s+bssh attach " + BOX + r" ([0-9a-f]+)\s", w.screen.history() + "\n")
    equal(bool(name), True, w.screen.history()[-600:])
    lines = w.screen.history().split("\n")
    equal(([x for x in lines if re.fullmatch(r"\d+", x)], lines.count("marker"), lines.count("$ half a line")), ([str(i) for i in range(1, 41)], 1, 1), "the terminal's own history after leaving")
    # Back in it with the panel: the screen of the session, in the shell's width.
    w = stands(Window(home, "--panel", "attach", "box", name[1], size=(30, 123)), "Come back with")
    # (With the account's name, as in the VM, the command has two rows.)
    has(" ".join(x.strip(" │") for x in panel(w).split("\n")), f"Come back with bssh attach {BOX} {name[1]}")
    w.until(lambda: "marker\n$ half a line" in left(w), "the session's screen")
    # From a page, with the panel behind it.
    page(w.key(MENU + "s"), "Session").key("d")
    has(w.end(0), f"bssh attach {BOX} {name[1]}")
    in_order(w, "after leaving from the page")
    # The session ends by itself: its last lines are there, and the terminal is in order.
    w = stands(Window(home, "--panel", "attach", "box", name[1], size=(30, 123)))
    w.until(lambda: "$ half a line" in left(w), "the session's screen").key("\x15echo la''st; exit 3\r")
    w.end(3)
    in_order(w, "after the end")
    has(w.screen.history(), "\nlast\n")
    # In a program that has the whole screen: closing and opening repaints it, and after the end nothing of it is left behind.
    w = beside(Window(home, "--panel", "box", size=(30, 123)))
    # (It draws from the top down, and then puts the cursor into the first cell.)
    w.key("vi -n -u NONE /etc/services\r").until(lambda: "tcpmux" in left(w) and left(w).split("\n")[28].strip() and (w.screen.r, w.screen.c) == (0, 0), "vi")
    before = left(w)
    w.key(MENU + "p").until(lambda: w.screen.other is not None and "Link" not in w.screen.text() and "tcpmux" in w.screen.text() and not (w.screen.modes & {1002, 1006}), "vi with the whole window")
    w.until(lambda: len(w.screen.line(2)) > 93 or "service-names-port-numbers.xhtml ." in w.screen.line(2), "vi in the window's width")
    # (Its last row said what it had read, and says that once.)
    try:
        stands(w.key(MENU + "p")).until(lambda: left(w).split("\n")[:-1] == before.split("\n")[:-1], "vi beside the panel again")
    except Wrong:
        rows = [(r, a, b) for r, (a, b) in enumerate(zip(before.split("\n")[:-1], left(w).split("\n")[:-1])) if a != b]
        raise Wrong(f"vi beside the panel again: row {rows[0][0]} was {rows[0][1]!r} and is {rows[0][2]!r}; {len(rows)} rows differ") from None
    beside(w.key(":q!\r"))
    equal("tcpmux" in left(w), False, "the editor's screen after it")
    if not WINDOWS:
        # Killed: the terminal is out of the picture and has its cursor and its mouse again. (After kill -9 nobody can do that.)
        w.key("echo be''fore\r").until(lambda: "\nbefore\n" in left(w), "a line")
        w.p.send_signal(signal.SIGTERM)
        w.end(255)
        equal((w.screen.other is None, w.screen.modes & (PICTURE | {1003}), 25 in w.screen.modes), (True, set(), True), "the terminal after a kill")
        # The same after a crash, with the terminal's settings of before (which `end` looks at).
        w = beside(Window(home, "--panel", "box", size=(30, 123)))
        w.p.send_signal(signal.SIGSEGV)
        # (Blood says where it happened, and ends the program with 128 and the signal.)
        has(w.end(128 + signal.SIGSEGV), "backtrace:")
        equal((w.screen.other is None, w.screen.modes & (PICTURE | {1003}), 25 in w.screen.modes), (True, set(), True), "the terminal after a crash")
        # Stopped with ~ Ctrl+Z and continued by the shell: the terminal is the shell's meanwhile, and the picture is there again.
        w = beside(Window(home, "--panel", "box", size=(30, 123), shell='set -m; "$@"; echo stop''ped; fg; echo "=$?"'))
        w.key("echo st''ay\r").until(lambda: "\nstay\n" in left(w), "a line")
        text = len(w.out)
        w.key("\r~\x1a").until(lambda: b"stopped" in w.out[text:], "the shell that bssh was started from")
        at = w.out.index(b"stopped", text)
        equal((b"\x1b[?1049l" in w.out[text:at], b"\x1b[?1002l" in w.out[text:at]), (True, True), "the terminal of a stopped bssh")
        beside(w).until(lambda: "\nstay\n" in left(w), "the picture after it")
        w.key("exit\r")
        has(w.end(0), "=0")
        equal((w.screen.other is None, w.screen.modes & ITS_MODES, 25 in w.screen.modes), (True, set(), True), "the terminal after a stop")


def numbers_of(text):
    return [int(x) for x in re.findall(r"^\d+$", text, re.M)]


@case
def with_the_panel_nothing_is_lost_by_closing_it():
    """What is kept of a long output goes to the terminal when the panel goes or the session ends, and so does an order of the server
    that was not at its end then."""
    port, there = real_server()
    w = beside(Window(home_for(port), "--panel", "box", size=(30, 123)))
    # More than bssh keeps: the oldest lines are gone, and every other one is in the terminal once.
    w.key("seq 1 20000\r").until(lambda: "\n20000\n$" in left(w), "the numbers", 30)
    alone(w.key(MENU + "p"), 30)
    got = numbers_of(w.screen.history())
    equal((got == list(range(got[0], 20001)), len(got) > 4000), (True, True), f"the numbers after closing: {len(got)} from {got[0]} on, of 20000")
    # An order that the server has begun: the terminal gets its start when the panel goes, and reads its end itself.
    (there / "half.sh").write_text("stty -echo; printf 'A\\033]52;c;QUJD'; read x; stty echo; printf 'REVG\\007B\\n'; for i in 1 2 3 4 5 6 7 8; do echo tick $i; done; echo e''nd\n")
    ticks = "".join(f"tick {i}\n" for i in range(1, 9)) + "end\n$"
    gone = lambda: w.screen.other is None and "╭─ Link ─" not in w.screen.text()
    beside(w.key("clear\r" + MENU + "p"))
    at = len(w.out)
    w.key("sh half.sh\r").until(lambda: left(w).rstrip().endswith("\nA"), "the start of the order")
    w.key(MENU + "p").until(gone, "the terminal without the panel")
    w.key("\r").until(lambda: ("\nAB\n" + ticks) in w.screen.text(), "the rest, in the terminal")
    equal(copied(w, at), ["ABCDEF"], "the order whose start came with the panel and whose end came without it")
    # Closed in the middle of it and opened again before its end comes: the shell's terminal reads on where it was, and loses nothing.
    beside(w.key("clear\r" + MENU + "p"))
    w.key("sh half.sh\r").until(lambda: left(w).rstrip().endswith("\nA"), "the start of the order")
    w.key(MENU + "p").until(gone, "the terminal without the panel")
    stands(w.key(MENU + "p"))
    beside(w.key("\r")).until(lambda: ("\nAB\n" + ticks) in left(w), "the rest, beside the panel")
    alone(w.key(MENU + "p"))
    equal([w.screen.history().count(f"\ntick {i}\n") for i in range(1, 9)], [2] * 8, "each line once for each run")
    # At the end of the session too.
    beside(w.key("clear\r" + MENU + "p"))
    w.key("seq 1 20000; exit\r")
    got = numbers_of(w.end(0, 30) and w.screen.history())
    got = got[got.index(20000) + 1 :]
    equal((got == list(range(got[0], 20001)), len(got) > 4000), (True, True), f"the numbers after the end: {len(got)} from {got[0]} on, of 20000")
    in_order(w, "after the end")


@case
def with_the_panel_the_answers_to_a_program_are_few_and_in_order():
    port, there = real_server()
    if not WINDOWS:
        # A program that asks without end and reads nothing: no more answers wait for it than a few. Here five million questions to an
        # ordinary server, which stops taking the answers after its first megabytes of them; bssh is no larger afterwards, and the
        # keys get through.
        rss = lambda: int(re.search(r"VmRSS:\s+(\d+)", pathlib.Path(f"/proc/{w.p.pid}/status").read_text())[1])
        w = beside(Window(home_for(plain), "--panel", "box", size=(30, 123)))
        before = rss()
        w.key("stty -icanon -echo; yes \"$(printf '\\033[6n')\" | tr -d '\\n' | head -c 20000000; echo; echo as''ked; sleep 60\r")
        w.until(lambda: "\nasked\n" in left(w) + "\n", "the questions", 50)
        equal(rss() - before < 8192, True, f"bssh grew from {before} to {rss()} KiB with answers that nobody reads")
        page(w.key(MENU + "s"), "Session")
        stands(w.key(ESC))
        w.key("\r~.").end(255)
        in_order(w, "after the end")
    # The answers come in the order of the questions, whoever gives them: the colour of the ground is the terminal's to tell and the
    # place of the cursor bssh's, and a program that takes the second answer for the end of the answers must have got the first.
    (there / "two.sh").write_text("stty -icanon -echo min 0 time 20; printf '\\033]11;?\\033\\\\\\033[6n'; a=$(dd bs=1 count=31 2>/dev/null | tr '\\033' E); stty sane; echo \"got $a.\"\n")
    for status in (True, False):
        w = beside(Window(home_for(port), "--panel", "box", size=(30, 123)))
        # (A terminal that does not say that it works: bssh waits a second for it, and no longer.)
        w.screen.status = status
        w.key("clear; sh two.sh\r").until(lambda: re.search(r"got .*\.\n", left(w)), "the answers")
        # (The console of Windows keeps the question about the colour to itself, so there is one answer there.)
        has(left(w), "got E[1;1R.\n" if WINDOWS else "got E]11;rgb:0f0f/1111/1717E\\E[1;1R.\n")
        # Nothing of it was left for the shell to read as typed.
        beside(w).key("exit\r").end(0)
        in_order(w, "after the end")


@case
def with_the_panel_through_a_jump_host():
    """A bssh server on the way and an ordinary one at its end (docs/cli.md section 6, the second row): the panel names the way, has the
    time of both, and says what is true when the network drops, which is then tried."""
    jump, _ = real_server()
    net = Net(jump)
    home = home_for(plain, more=f"Host gate\n  HostName 127.0.0.1\n  Port {net.port}\n  HostKeyAlias [127.0.0.1]:{net.port}\n")
    (home / ".ssh" / "known_hosts").write_text(line_for(plain) + line_for(net.port))
    w = beside(Window(home, "--panel", "-J", "gate", "box", size=(30, 123)), "● Connected", "Protocol   SSH", "If the link drops", "comes back by itself", "p     hide this panel")
    words = " ".join(x.strip(" │") for x in panel(w).split("\n"))
    has(words, f"{me}@127.0.0.1 port {plain} via {me}@127.0.0.1:{net.port}", f"If the link drops the way through {me}@127.0.0.1:{net.port} comes back by itself, for up to 24 hours")
    equal(("leave it running" in words, "Come back with" in words), (False, False), "what an ordinary server cannot do")
    # Both times are of now: the first server's are its protocol's own, and the ordinary one is asked while somebody looks.
    stands(w, "Latency ", "First hop ", seconds=12)
    equal(" ago" in panel(w), False, "a time of long ago in a panel that is always there")
    if pictures:
        # (Without the greeting of this computer's own sshd.)
        beside(w.key("PS1='$ '; clear\r").until(lambda: left(w).strip() == "$", "an empty shell"))
        stands(w.key("echo through the gate\r").until(lambda: "\nthrough the gate\n" in left(w), "a line"), "Latency ", "First hop ")
        w.shot("panel-jump")
    page(w.key(MENU + "s"), "Session", "Leave it running  not here: box speaks ordinary SSH", "If the network drops,", "the way through ", "by itself, for up to 24 hours.", "│ via ")
    beside(w.key(ESC))
    # The network is silent, and then gone: the session goes on in the connection that comes back, and the ordinary server saw a pause.
    net.stall("up", "down", new=True)
    w.key("echo o''ne\r").until(lambda: left(w).startswith("bssh: no answer from 127.0.0.1 for "), "the line about the silent way", 15)
    stands(w, "● No answer, ")
    net.flow()
    beside(w, "● Connected").until(lambda: "\none\n" in left(w), "what was typed while the way was silent")
    net.cut()
    beside(w.key("echo tw''o\r").until(lambda: "\ntwo\n" in left(w), "the session after the way was cut", 20))
    equal(len(net.count) >= 2, True, "a new connection to the first server")
    w.key("exit\r").end(0)
    in_order(w, "after the end")
    if WINDOWS:
        return
    # An ordinary server on the way that asks for its password again in the middle: the question has the terminal, the picture comes back.
    a = Net(dialog_server("panel-jump", "password=open"))
    b = with_port_file("panel-native", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", "password=too"])
    home = new_home([a.port, b], key=None)
    w = Window(home, "--panel", "-J", f"127.0.0.1:{a.port}", "-p", b, "127.0.0.1", size=(30, 123)).asked("Password:").key("open\r").asked("password:").key("too\r")
    beside(w, "shell kept for ")
    beside(w.key("echo be''fore\r").until(lambda: "\nbefore\n" in left(w), "a line"))
    a.cut()
    w.until(lambda: "Password:" in w.screen.text() and not (w.screen.modes & {1002, 1003}), "the question, with a mouse that is the terminal's", 20)
    # (What the server says before it asks stands with the question, and not in the shell afterwards.)
    has(w.screen.text(), "Test server\n")
    w.shot("panel-question")
    w.key("open\r")
    beside(w, "● Connected", seconds=20).until(lambda: "\nbefore\n" in left(w), "the picture after the question")
    equal("Test server" in left(w), False, "a line of the question in the shell")
    beside(w.key("stty size\r").until(lambda: "\n30 93\n" in left(w), "the size after the question"))
    w.key("exit\r").end(0)
    in_order(w, "after the end")


def lines_of(text):
    """The lines without those that are empty."""
    return [x for x in text.split("\n") if x.strip()]


def broken(text, cols):
    """A sentence as a terminal of so many columns shows it: it knows nothing of words."""
    return [text[i : i + cols] for i in range(0, len(text), cols)]


NO_KEY = "/no/such/key"
NO_DISPLAY = "X11 is off: " + ("bssh needs an X server on this computer to show graphical programs of the server, and Windows has none of its own. Install one and start it, then set "
    "DISPLAY to where it takes connections, for example 127.0.0.1:0.0." if WINDOWS else "DISPLAY is not set here, so there is no display for programs of the server.")


@case
def what_bssh_says_at_the_start_stands_beside_the_panel():
    """What bssh says before the session, a person has to be able to read: the panel's picture hid it at once, and whoever had asked for
    X11 without a display learned nothing until `xclock` failed. (The rig gives the client no DISPLAY.)"""
    port, _ = real_server()
    home = home_for(port, more="  DynamicForward 1080\n")
    said = [f"Warning: Identity file {NO_KEY} not accessible.", f"bssh: {home}/.ssh/config line 6: bssh does not support dynamicforward; the connection is made without it", NO_DISPLAY]
    if WINDOWS:  # far.py puts our name of the directory in place of the one there, which has another length and moves the rest of the row.
        home = home_for(port)
        del said[1]
    start = ("-X", "-i", NO_KEY, "box")
    shown = lambda cols: [row for line in said for row in broken(line, cols)]
    # With the panel from the start: the first lines of the shell's part, in the order in which they were said, broken at its width.
    equal(max(map(len, said)) > 93, True, "one of them is longer than the shell is wide")
    w = beside(Window(home, "--panel", *start, size=(30, 123)), "X11        off")
    equal(left(w).split("\n")[: len(shown(93)) + 1], shown(93) + ["$"], "the shell's part at the start")
    # They are lines of the session like the others: they go up with them, and are what one scrolls back to.
    beside(w.key("seq 1 40\r").until(lambda: "\n40\n$" in left(w), "the numbers"))
    equal("X11 is off" in left(w), False, "they went up")
    stands(w.key(MENU + "\x1b[5~"), "Scrolled back")
    w.key("\x1b[5~").until(lambda: left(w).split("\n")[: len(shown(93)) + 2] == shown(93) + ["$ seq 1 40", "1"], "the first lines again")
    beside(w.key(ESC).until(lambda: "Scrolled back" not in panel(w), "the newest lines"))
    # Away with the panel: the terminal has them once, as bssh wrote them there before its picture came, and the session below them.
    alone(w.key(MENU + "p"))
    lines = w.screen.history().split("\n")
    equal([lines.count(x) for x in shown(123) + ["$ seq 1 40", "1", "40"]], [1] * (len(shown(123)) + 3), "each of them once in the terminal")
    at = lines.index(shown(123)[0])
    equal(lines[at : at + len(shown(123)) + 2], shown(123) + ["$ seq 1 40", "1"], "in their order, before the session")
    w.key("exit\r").end(0)

    # Without the panel nothing is different from before, and when the panel comes later, they are in it.
    w = Window(home, *start, size=(30, 123)).prompt()
    equal(lines_of(w.screen.text())[-len(shown(123)) - 1 :], shown(123) + ["$"], "without the panel")
    beside(w.key(MENU + "p"), "X11        off")
    equal(lines_of(left(w)), shown(93) + ["$"], "the same lines when the panel comes")
    alone(w.key(MENU + "p"))
    equal([w.screen.history().split("\n").count(x) for x in shown(123)], [1] * len(shown(123)), "each of them once after the panel")
    w.key("exit\r").end(0)

    # A theme paints the panel and not these lines: they are the shell's part.
    name = "nord"
    w = beside(Window(home, "--panel", *start, size=(30, 123), env={"BSSH_THEME": name}), "X11        off")
    panel_ground(w, GROUNDS[name][0][0], name)
    equal(left(w).split("\n")[: len(shown(93)) + 1], shown(93) + ["$"], f"the shell's part at the start with the theme {name}")
    equal(len(its_own(w.screen, right=w.screen.cols - PANEL, bottom=len(shown(93)))), 93 * len(shown(93)), "its cells are the terminal's own")
    w.key("exit\r").end(0)
    as_before(w, name)


@case
def what_bssh_says_later_stands_beside_the_panel_too():
    port, _ = real_server()
    home = home_for(port)
    here, nobody = free_port(), free_port()
    w = beside(Window(home, "--panel", "-L", f"{here}:127.0.0.1:{nobody}", "box", size=(30, 123)))
    beside(w.key("echo it is $((6 * 7))\r").until(lambda: "\nit is 42\n$" in left(w), "a line of the shell"))
    # Nobody listens where the forwarded connection goes, and bssh says so: in the shell's part, on a line of its own.
    socket.create_connection(("127.0.0.1", here)).close()
    w.until(lambda: "a forwarded connection was refused" in left(w), "what bssh says in the session")
    stands(w)
    said = next(x for x in left(w).split("\n") if "a forwarded connection" in x)
    equal(said.startswith("a forwarded connection was refused: "), True, f"on a line of its own: {said!r}")
    beside(w.key("\r"))
    alone(w.key(MENU + "p"))
    equal((w.screen.history().count("a forwarded connection was refused"), w.screen.history().count("it is 42")), (1, 1), "once in the terminal")
    w.key("exit\r").end(0)
    # Said while no panel stood: it is in the terminal, and where it was said when the panel comes.
    here = free_port()
    w = Window(home, "-L", f"{here}:127.0.0.1:{nobody}", "box", size=(30, 123)).prompt()
    w.key("echo it is $((6 * 7))\r").see("it is 42").prompt()
    socket.create_connection(("127.0.0.1", here)).close()
    w.see("a forwarded connection was refused").key("\r").prompt()
    before = lines_of(w.screen.text())
    equal(max(map(len, before)) <= 93, True, "the lines are short")
    beside(w.key(MENU + "p"))
    equal(lines_of(left(w)), before, "the shell's part when the panel comes")
    alone(w.key(MENU + "p"))
    equal((w.screen.history().count("a forwarded connection was refused"), w.screen.history().count("it is 42")), (1, 1), "once in the terminal after the panel")
    w.key("exit\r").end(0)


@case
def what_stood_before_a_question_is_not_said_again_beside_the_panel():
    port, _ = real_server()
    home = new_home([], config=f"Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias [127.0.0.1]:{port}\n")
    w = Window(home, "--panel", "-X", "-i", NO_KEY, "box", size=(30, 123))
    w.see("Identity file", "Are you sure you want to continue connecting").key("yes\r")
    beside(w, "X11        off")
    # The question was answered with what stood before it in sight. What came after it is the start of the shell's part.
    rows, last = lines_of(left(w)), [*broken(NO_DISPLAY, 93), "$"]
    equal((rows[0].startswith("Warning: Permanently added"), rows[-len(last) :], "Identity file" in left(w), "Are you sure" in left(w)), (True, last, False, False), f"the shell's part after a question:\n{left(w)}")
    # The terminal itself has all of it, once.
    alone(w.key(MENU + "p"))
    equal([w.screen.history().count(x) for x in ("Identity file", "Are you sure", "Permanently added", "X11 is off")], [1, 1, 1, 1], "in the terminal")
    w.key("exit\r").end(0)


@case
def what_bssh_says_at_the_start_without_a_terminal_is_as_before_the_panel():
    """For a script, in a pipe and as `ssh`, nothing is kept and nothing is written a second time."""
    port, _ = real_server()
    home = home_for(port)
    said = f"Warning: Identity file {NO_KEY} not accessible.\n{NO_DISPLAY}\n"
    out, err, code = run(home, "--panel", "-X", "-i", NO_KEY, "box", "echo plain")
    equal((out, err, code), ("plain\n", said, 0), "a command")
    if WINDOWS:
        return
    t = Terminal(home, "--panel", "-X", "-i", NO_KEY, "-tt", "box", "echo it is $((6 * 7))", shell='exec "$@" | cat')
    text = t.end(0)
    equal(([x for x in OWN if x in text], text.count("it is 42"), text.count("X11 is off"), text.count("Identity file")), ([], 1, 1, 1), "into a pipe")
    # At a terminal as ssh: the lines once, and no picture.
    w = Window(home, "--as-ssh", "-X", "-i", NO_KEY, "box", size=(30, 123)).prompt()
    text = w.key("exit\r").end(0)
    equal(([x for x in OWN if x in text], text.count("X11 is off"), text.count("Identity file")), ([], 1, 1), "as ssh")
    # What goes to a file with -E is not at the terminal, so it is not in the picture either.
    log = home / "log"
    w = beside(Window(home, "--panel", "-E", log, "-X", "-i", NO_KEY, "box", size=(30, 123)), "X11        off")
    equal(lines_of(left(w)), ["$"], "the shell's part with -E")
    w.key("exit\r").end(0)
    equal(text_of(log).replace("\r", "").startswith(said), True, f"the file of -E: {text_of(log)!r}")


def session_page(w):
    """The words of the page about the session, without its frames."""
    page(w.key(MENU + "s"), "Session")
    return " ".join(" ".join(x.split("│")[1] for x in w.screen.text().split("\n") if x.count("│") >= 2).split())


@case
def what_bssh_says_about_x11_in_the_panel_off_and_why():
    port, _ = real_server()
    why = NO_DISPLAY.removeprefix("X11 is off: ")
    # Asked for and not there: one word in the panel, in a window of every size that has one, and the sentence on the page.
    w = beside(Window(home_for(port), "--panel", "-X", "box", size=(30, 123)), "X11        off")
    equal(lines_of(left(w)), [*broken(NO_DISPLAY, 93), "$"])
    has(session_page(w), f"X11 off: {why} Beside the shell")
    beside(w.key(ESC), "X11        off")
    for rows, cols in ((8, 90), (12, 100), (50, 200)):
        beside(w.resize(rows, cols), "X11        off")
    # Where there is no room for the frame about the link beside the page, the page says it once.
    alone(w.resize(24, 80))
    text = session_page(w)
    equal((text.count("X11"), f"X11 off: {why}" in text), (1, True), f"the page at 24x80:\n{w.screen.text()}")
    shell(w.key(ESC)).key("exit\r").end(0)
    # A line in a file asks for it everywhere, so bssh says nothing where there is no display. The panel and the page say it all the same.
    w = beside(Window(home_for(port, more="  ForwardX11 yes\n"), "--panel", "box", size=(30, 123)), "X11        off")
    equal(lines_of(left(w)), ["$"], "nothing is said for a line in ssh_config")
    has(session_page(w), f"X11 off: {why} Beside the shell")
    beside(w.key(ESC)).key("exit\r").end(0)
    # Nobody asked: nothing about it anywhere.
    w = beside(Window(home_for(port), "--panel", "box", size=(30, 123)))
    equal(("X11" in panel(w), "X11" in session_page(w)), (False, False), "without -X")
    beside(w.key(ESC)).key("exit\r").end(0)


@case_if(not WINDOWS and bool(shutil.which("xauth")))
def what_bssh_says_about_x11_in_the_panel_on_and_how_many():
    """The display is one of the test's own, a program here that takes its own cookie only (x11parts.py). The user's is never asked."""
    import x11parts

    xauth = shutil.which("xauth")
    tmp = dir / "tmp-of-x11"
    tmp.mkdir(mode=0o700)
    (dir / "program.py").write_text(x11parts.PROGRAM.replace("XAUTH", xauth))
    d = x11parts.Display()
    env = d.env(TMPDIR=str(tmp))
    port, _ = real_server(f"X11Forwarding yes\nX11DisplayOffset {300 + os.getpid() % 300}\nXAuthLocation {xauth}\n")
    w = beside(Window(home_for(port), "--panel", "-Y", "box", size=(30, 123), env=env), "X11        trusted")
    equal(("Programs" in panel(w), "X11 is off" in left(w)), (False, False), "at the start")
    # A program that shows a window, as far as bssh can know: it has a connection to the display.
    w.key(f"python3 {dir}/program.py stay\r").until(lambda: "\nhere\n" in left(w), "the program at the display")
    stands(w, "X11        trusted", "Programs   1 connected")
    stands(w.resize(8, 90))
    stands(w.resize(30, 123), "Programs   1 connected")
    text = session_page(w)
    equal(("X11        trusted" in w.screen.text(), "Programs   1 connected" in w.screen.text(), "X11" in text), (True, True, False), f"the page:\n{w.screen.text()}")
    stands(w.key(ESC))
    beside(w.key("\x03").until(lambda: "Programs" not in panel(w), "the end of the program"), "X11        trusted")
    w.key("exit 0\r").end(0)
    equal(os.listdir(tmp), [], "left behind")
    # The server does not allow it: bssh says so when the session begins, and the panel has the word and the page the sentence.
    port, _ = real_server()
    w = beside(Window(home_for(port), "--panel", "-Y", "box", size=(30, 123), env=env), "X11        off")
    said = [x for x in lines_of(left(w)) if x.startswith("X11 is off: ")]
    equal(len(said), 1, f"what bssh said about it:\n{left(w)}")
    has(session_page(w), "X11 off: " + said[0].removeprefix("X11 is off: "))
    beside(w.key(ESC)).key("exit\r").end(0)


@case_if(bool(pictures) and not WINDOWS and "DISPLAY" not in os.environ)
def pictures_of_what_bssh_says_beside_the_panel():
    """What somebody sees who asks for X11 where there is no display, for docs/design/cockpit; with BSSH_PROGRAM, how it was before. The
    account is an invented one, as in the pictures of the themes, and no display is asked: this run has none itself."""
    port = with_port_file("native-for-notices", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized"])
    home = new_home([port], config=f"Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias [127.0.0.1]:{port}\n  User anna\n")
    for size in ((30, 110), (10, 90)):
        w = Window(home, "--panel", "-X", "box", size=size)
        w.until(lambda: "─ Link ─" in panel(w) and "Latency" in panel(w) and w.screen.line(w.screen.r)[: w.screen.c].rstrip().endswith("$"), "the panel")
        if shutil.which("xdpyinfo"):
            w.key("xdpyinfo\r").until(lambda: "unable to open display" in left(w) and w.screen.line(w.screen.r)[: w.screen.c].rstrip().endswith("$"), "a program without a display")
        w.until(lambda: re.search(r"Here for +[1-9]", panel(w)) or "Here for" not in panel(w), "a second").shot("focus-panel-x11-off")
        if size[0] > 20:
            page(w.key(MENU + "s"), "Session").shot("focus-session-x11-off")
            stands(w.key(ESC))
        w.key("exit 0\r").end(0)


WORK = "ls --color -d /usr/*; printf '\\033[32mok\\033[0m  %s\\n' build tests; echo '日本語 ✓'\r"


@case_if(bool(pictures))
def pictures_of_the_panel():
    """The panel in windows of several sizes and looks, for docs/design/cockpit."""
    port, _ = real_server()
    home = home_for(port)
    looks = [((30, 123), {}, False, "panel"), ((36, 120), {}, False, "panel"), ((40, 160), {}, False, "panel"), ((50, 200), {}, False, "panel"), ((24, 90), {}, False, "panel"), ((10, 90), {}, False, "panel"),
             ((36, 120), {} if not WINDOWS else {"BSSH_THEME": "light"}, True, "panel"), ((36, 120), {"COLORTERM": "", "TERM": "xterm", **OTHER}, False, "panel-16"), ((36, 120), {"NO_COLOR": "1"}, False, "panel-no-colour")]
    for size, env, light, name in looks:
        w = Window(home, "--panel", "box", size=size, env=env, light=light)
        # (Outside Windows Terminal the corners are square.)
        w.until(lambda: "─ Link ─" in panel(w) and "Latency" in panel(w) and w.screen.line(w.screen.r)[: w.screen.c].rstrip().endswith("$"), "the panel")
        w.key(WORK).until(lambda: "\n日本語 ✓\n$" in left(w), "the lines")
        w.until(lambda: re.search(r"Here for +[1-9]", panel(w)) or "Here for" not in panel(w), "a second").shot(name)
        w.key("exit\r").end(0)
    # In a window of the drawing's size (docs/design/tui-final.html), with lines like its own.
    w = beside(Window(home, "--panel", "box", size=(17, 92)))
    w.key("uname -s\recho active; echo active\rdf -h / | tail -1\recho $((6 * 7))\r").until(lambda: "\n42\n$" in left(w), "the lines")
    w.until(lambda: re.search(r"Here for +[1-9]", panel(w)), "a second").shot("panel-as-drawn")
    w.key("exit\r").end(0)
    # In an editor, and scrolled back.
    w = beside(Window(home, "--panel", "box", size=(30, 123)))
    w.key("vi -n -u NONE /etc/services\r").until(lambda: "tcpmux" in left(w), "vi").shot("panel-vi")
    beside(w.key(":q!\r"))
    w.key("seq 1 200\r").until(lambda: "\n200\n$" in left(w), "the numbers").key(MENU + "\x1b[5~")
    stands(w, "Scrolled back").shot("panel-scrolled")
    mouse(w, 0, 1, 5)
    mouse(w, 32, 3, 9)
    w.until(lambda: any(turned(w, r) for r in range(4, 9)), "what is selected").shot("panel-selected")
    mouse(w, 0, 3, 9, down=False)
    w.key("\x1b").until(lambda: "Scrolled back" not in panel(w), "the newest lines")
    w.key("exit\r").end(0)


# --- themes ---

TITLES = ("Default", "Catppuccin", "Dracula", "Nord", "Gruvbox", "Solarized", "Tokyo Night", "High contrast", "No colour")


def shell_cells(w):
    """Every cell that is the shell's beside the panel, and the free column before the panel, with its colours."""
    return [[(x.ch, x.fg, x.bg, x.attrs) for x in row[: w.screen.cols - PANEL + 1]] for row in w.screen.grid]


def panel_ground(w, ground, what=""):
    """The panel stands on this ground from the first row of the window to the last, every sign of it in a colour of the theme; or, with
    None, on the terminal's own."""
    at = w.screen.cols - PANEL + 1

    def flaw():
        found = grounds(w.screen, left=at)
        if ground is None:
            return None if found[0] is None else f"most of the panel stands on {found[0]}, not on the terminal's ground"
        if found[0] != ground:
            return f"most of the panel stands on {found[0]}, not on {ground}"
        if own := its_own(w.screen, left=at):
            return f"the terminal's own in the panel at {own[:6]}"
        return None

    try:
        return w.until(lambda: flaw() is None, "", 6)
    except Wrong:
        raise Wrong(f"{what}: {flaw()}\n{w.screen.text()}") from None


def chooser(w, title):
    """The panel offers the themes, and the choice is on this one."""
    return w.until(lambda: panel(w).startswith(" ╭─ Themes ─") and f"▸  {title}" in panel(w) and "Enter    keep it" in panel(w) and "Link" not in panel(w), f"the themes in the panel, at {title}")


def page_ground(w, ground, what=""):
    """A page stands on the ground of the theme, the whole window: no cell is left to the terminal."""
    try:
        return w.until(lambda: grounds(w.screen)[0] == ground and not its_own(w.screen), "", 6)
    except Wrong:
        raise Wrong(f"{what}: most cells stand on {grounds(w.screen)[0]}, not {ground}; the terminal's own at {its_own(w.screen)[:6]}\n{w.screen.text()}") from None


def keep_theme(home, name):
    out, err, code = run(home, "theme", name)
    equal(code, 0, f"bssh theme {name}: {out}{err}")


@case
def a_theme_is_chosen_in_the_panel_and_never_paints_the_shell():
    port, _ = real_server()
    home = home_for(port)
    kept = home / ".cache" / "bssh" / "theme"
    w = beside(Window(home, "--panel", "box", size=(30, 123)))
    # Colours of the shell's own, which stay what they are.
    w.key("printf '\\033[32mgr''een\\033[0m and \\033[44;97mbl''ue\\033[0m\\n'\r").until(lambda: "green and blue\n$" in left(w), "the colours of the shell")
    beside(w)
    before = shell_cells(w)
    panel_ground(w, None, "the look that bssh came with")
    # Ctrl+] t: the themes stand in the panel, and each one is painted there at once. Beside it not one cell changes.
    chooser(w.key(MENU + "t"), "Default").shot("panel-themes")
    equal(all(t in panel(w) for t in TITLES), True, panel(w))
    for name, title in zip(THEMES[1:-1], TITLES[1:-1]):
        panel_ground(chooser(w.key(DOWN), title), GROUNDS[name][0][0], name).shot(f"panel-themes-{name}")
        equal(shell_cells(w) == before, True, f"{name}: a cell of the shell changed")
    chooser(w.key(DOWN), "No colour").until(lambda: {x for row in w.screen.grid for c in row[w.screen.cols - PANEL :] for x in (c.fg, c.bg)} == {None}, "a panel without colour")
    equal(shell_cells(w) == before, True, "without colour: a cell of the shell changed")
    # Nothing of what is typed meanwhile is for the shell; Esc is the theme of before, and nothing is noted.
    w.key("xyz" + UP + UP)
    panel_ground(chooser(w, "Tokyo Night"), GROUNDS["tokyo-night"][0][0])
    panel_ground(stands(w.key(ESC)), None, "after Esc")
    equal((shell_cells(w) == before, kept.exists() if not WINDOWS else False), (True, False), "after Esc")
    # Enter keeps it: here, in the next session, and in the list.
    chooser(w.key(MENU + "t"), "Default").key(DOWN + DOWN + DOWN)
    panel_ground(chooser(w, "Nord"), GROUNDS["nord"][0][0])
    panel_ground(stands(w.key("\r")), GROUNDS["nord"][0][0], "after Enter").shot("panel-nord")
    equal(shell_cells(w) == before, True, "after Enter: a cell of the shell changed")
    equal((text_of(kept), for_the_user_alone(kept)), ("nord\n", True), "what is kept, and for whom")
    # The shell goes on in its own colours, in another size too, and scrolled back.
    beside(w.key("clear; echo pla''in\r").until(lambda: left(w).startswith("plain\n$"), "a line"))
    equal(its_own(w.screen, right=w.screen.cols - PANEL + 1) == [(r, c) for r in range(30) for c in range(123 - PANEL + 1)], True, "the shell has a colour of the theme")
    beside(w.resize(24, 100))
    panel_ground(w, GROUNDS["nord"][0][0], "at 100x24")
    equal(GROUNDS["nord"][0][0] in grounds(w.screen, right=w.screen.cols - PANEL + 1), False, "the ground of the theme beside the panel")
    beside(w.key("seq 1 80\r").until(lambda: "\n80\n$" in left(w), "lines to scroll back to"))
    panel_ground(stands(w.key(MENU + PAGE_UP), "Scrolled back"), GROUNDS["nord"][0][0], "scrolled back")
    equal(GROUNDS["nord"][0][0] in grounds(w.screen, right=w.screen.cols - PANEL + 1), False, "the ground of the theme in what is scrolled back")
    beside(w.key(ESC))
    # The pages over it have the same ground, the whole window; `t` there leads to the choice in the panel.
    page_ground(page(w.key(MENU + "s"), "Session", "t Themes"), GROUNDS["nord"][0][0], "the page over the panel").shot("session-nord")
    panel_ground(chooser(w.key("t"), "Nord"), GROUNDS["nord"][0][0])
    panel_ground(stands(w.key(ESC)), GROUNDS["nord"][0][0])
    # Without the panel the terminal is the shell's, and nothing of the theme is in it.
    as_before(alone(w.key(MENU + "p")), "the panel is closed")
    panel_ground(beside(w.key(MENU + "p")), GROUNDS["nord"][0][0], "the panel is open again")
    w.key("exit\r").end(0)
    as_before(w, "after the session")
    # The next session has it at once; a theme with its side said shows that side.
    w = panel_ground(beside(Window(home, "--panel", "box", size=(30, 123))), GROUNDS["nord"][0][0], "the next session")
    w.key("exit\r").end(0)
    w = panel_ground(beside(Window(home, "--panel", "box", size=(30, 123), env={"BSSH_THEME": "solarized-light"})), GROUNDS["solarized"][1][0], "BSSH_THEME with a side")
    w.shot("panel-solarized-light").key("exit\r").end(0)
    if not WINDOWS:
        # Killed, or crashed, with a painted panel: the terminal has its own colours.
        for sig, code in ((signal.SIGTERM, 255), (signal.SIGSEGV, 128 + signal.SIGSEGV)):
            w = panel_ground(beside(Window(home, "--panel", "box", size=(30, 123))), GROUNDS["nord"][0][0])
            w.p.send_signal(sig)
            w.end(code)
            equal((w.screen.modes & (PICTURE | {1003}), 25 in w.screen.modes), (set(), True), f"the terminal after {sig.name}")
            as_before(w, f"after {sig.name}")


@case
def a_theme_on_the_pages_of_a_session():
    port, _ = real_server()
    home = home_for(port)
    kept = home / ".cache" / "bssh" / "theme"
    book = home / ".config" / "bssh" / "hosts.toml"
    keep_theme(home, "gruvbox")
    ground = lambda name, light=False: GROUNDS[name][1 if light else 0][0]
    w = Window(home, "box").prompt()
    w.key("echo it is $((6 * 7))\r").see("it is 42").prompt()
    before = as_it_was(w)
    # Both pages stand on the ground of the theme that was kept, the whole window, and the keys name the themes.
    page_ground(page(w.key(MENU + "s"), "Session", "t Themes"), ground("gruvbox"), "the page of the session").shot("session-gruvbox")
    page_ground(page(w.key("?"), "Keys", "  t               the colour themes of bssh's own pages"), ground("gruvbox"), "the keys")
    # `t`: the themes on a page of their own, each painted at once.
    page_ground(page(w.key("t"), "Themes", "▸  Gruvbox", *TITLES, "Enter Keep it"), ground("gruvbox")).shot("themes-page")
    page_ground(page(w.key(DOWN), "Themes", "▸  Solarized"), ground("solarized"), "one further")
    page(w.key(UP + UP + UP + UP + UP + UP), "Themes", "▸  Default").until(lambda: grounds(w.screen)[0] is None, "the terminal's own ground for the look that bssh came with")
    # Esc: the shell to the letter, and the theme of before.
    equal(as_it_was(shell(w.key(ESC))), before, "the shell after the themes")
    as_before(w, "back in the shell")
    equal(text_of(kept), "gruvbox\n")
    # Ctrl+] t from the shell is the same page; Enter keeps the choice.
    page_ground(page(w.key(MENU + "t"), "Themes", "▸  Gruvbox"), ground("gruvbox"))
    page_ground(page(w.key(DOWN + DOWN), "Themes", "▸  Tokyo Night"), ground("tokyo-night"))
    equal(as_it_was(shell(w.key("\r"))), before, "the shell after Enter")
    equal(text_of(kept), "tokyo-night\n")
    # Every size is painted whole.
    page_ground(page(w.key(MENU + "s"), "Session"), ground("tokyo-night"))
    for rows, cols in SIZES[1:] + SIZES[:1]:
        w.resize(rows, cols)
        for key, title in (("?", "Keys"), ("s", "Session")):
            page_ground(page(w.key(key), title), ground("tokyo-night"), f"{title} at {cols}x{rows}")
    shell(w.key(ESC)).key("\r").prompt()
    w.key("exit\r").end(0)
    as_before(w, "after the session")
    # hosts.toml: a line for this host counts before the one for all hosts, and both before what was kept. What is chosen all the same
    # is noted, and bssh says why it does not show.
    book.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    write(book, f'version = 1\ntheme = "nord"\n\n[host.box]\naddress = "127.0.0.1"\nport = {port}\ntheme = "dracula"\n')
    book.chmod(0o600)
    w = Window(home, "box").prompt()
    page_ground(page(w.key(MENU + "s"), "Session"), ground("dracula"), "the theme of this host")
    page_ground(page(w.key("t"), "Themes", "▸  Dracula"), ground("dracula"))
    shell(w.key(UP + "\r")).until(lambda: '[hosts.toml names the theme "dracula" here, which counts before this one.]' in w.screen.text().replace("\n", ""), "why the choice does not show")
    w.key("\r").prompt().key("exit\r").end(0)
    equal(text_of(kept), "catppuccin\n")
    write(book, f'version = 1\ntheme = "nord"\n')
    w = Window(home, "box").prompt()
    page_ground(page(w.key(MENU + "s"), "Session"), ground("nord"), "the theme for all hosts")
    shell(w.key(ESC)).key("exit\r").end(0)
    unlink(book)
    # BSSH_THEME before all of them; with 256 colours the nearest ones, with 16 or none the terminal's own.
    w = Window(home, "box", env={"BSSH_THEME": "high-contrast"}).prompt()
    page_ground(page(w.key(MENU + "s"), "Session"), "#000000", "BSSH_THEME").shot("session-high-contrast")
    shell(w.key(ESC)).key("exit\r").end(0)
    w = Window(home, "box", env={"COLORTERM": "", **OTHER}).prompt()
    page(w.key(MENU + "s"), "Session").until(lambda: isinstance(grounds(w.screen)[0], int) and not its_own(w.screen), "a ground of the 256 colours")
    equal(re.findall(rb"\x1b\[[0-9;]*[34]8;2;", w.out), [], "24 bits for a terminal with 256 colours")
    shell(w.key(ESC)).key("exit\r").end(0)
    for env, what in (({"COLORTERM": "", "TERM": "xterm", **OTHER}, "16 colours"), ({"NO_COLOR": "1"}, "no colour")):
        w = Window(home, "box", env=env).prompt()
        page(w.key(MENU + "s"), "Session")
        equal(grounds(w.screen), [None], f"{what}: a ground was painted")
        page(w.key("t"), "Themes", "16 colours of its own, or none")
        shell(w.key(ESC)).key("exit\r").end(0)
    # The user's own theme, and a mistake in it: said before the session, in bssh's words, and nothing of the file is in the terminal.
    own = home / ".config" / "bssh" / "theme.toml"
    write(own, 'ground = "#101820"\naccent = "#ffcc00"\n')
    own.chmod(0o600)
    keep_theme(home, "own")
    w = Window(home, "box").prompt()
    page_ground(page(w.key(MENU + "s"), "Session"), "#101820", "the user's own")
    page(w.key("t"), "Themes", "▸  Your own")
    shell(w.key(ESC)).key("exit\r").end(0)
    write(own, 'ground = "#101820"\naccent = "\x1b]0;stolen\x07yellow"\n')
    w = Window(home, "box").see('theme.toml is not used: line 2: a colour is written as "#rrggbb", in quotes.').prompt()
    page(w.key(MENU + "s"), "Session")
    equal((grounds(w.screen)[0], b"stolen" in w.out), (None, False), "a broken file")
    shell(w.key(ESC)).key("exit\r").end(0)


@case_if(bool(pictures) and not WINDOWS)
def pictures_of_the_themes():
    """The panel beside a shell in every theme, for docs/design/themes. The account is an invented one, so the server is the one of the
    tests that asks no system who that is. `overview.py` puts the small ones together with those of cockpit.py."""
    port = with_port_file("native-for-pictures", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized"])
    home = new_home([port], config=f"Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias [127.0.0.1]:{port}\n  User anna\n")
    looks = [(name, False) for name in THEMES] + [(name, True) for name in THEMES if name == "default" or (name in GROUNDS and GROUNDS[name][1])]
    for name, light in looks:
        env = {"BSSH_THEME": "light" if light and name == "default" else f"{name}-light" if light else name}
        for size, part in (((30, 110), "theme"), ((17, 90), "small")):
            w = Window(home, "--panel", "box", size=size, env=env, light=light)
            w.until(lambda: "─ Link ─" in panel(w) and "Latency" in panel(w) and w.screen.line(w.screen.r)[: w.screen.c].rstrip().endswith("$"), "the panel")
            w.key(WORK).until(lambda: "\n日本語 ✓\n$" in left(w), "the lines")
            w.until(lambda: re.search(r"Here for +[1-9]", panel(w)) or "Here for" not in panel(w), "a second").shot(f"{part}-panel-{name}")
            if part == "theme":
                page(w.key(MENU + "s"), "Session").shot(f"{part}-session-{name}")
                stands(w.key(ESC))
            w.key("exit\r").end(0)


@case_if(bool(os.environ.get("SPEED")) and not WINDOWS)
def how_fast_a_large_output_passes():
    """SPEED=1: the seconds that 21 MB of lines take until the terminal has them, and the processor time of bssh for it; then what bssh
    costs while nothing happens. With BSSH_PROGRAM another build is measured, with PANEL=no the one of before the panel."""
    port, there = real_server()
    home = home_for(port)
    ticks = lambda t: sum(map(int, pathlib.Path(f"/proc/{t.p.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13])) / os.sysconf("SC_CLK_TCK")

    def session(*args, keys=""):
        t = Terminal(home, *args, "box", size=(30, 123)).expect("$ ")
        t.send("seq 1 3000000 > lines; echo rea''dy\r").expect("ready", 30)
        t.send(keys)
        time.sleep(0.5)
        begun, used = time.time(), ticks(t)
        t.send("cat lines; echo fin''ished\r")
        end = time.time() + 100
        # What is read is thrown away: only how fast it comes counts.
        while b"finished" not in t.out[-4000:]:
            if time.time() > end:
                raise Wrong("it did not end")
            t.more(1)
            got = len(t.out)
            t.out = t.out[-4000:]
        took, cost = time.time() - begun, ticks(t) - used
        # Idle: ten seconds in which nothing is typed and nothing comes.
        time.sleep(1.5)
        t.out, idle, used = b"", time.time(), ticks(t)
        while time.time() < idle + 10:
            t.more(0.5)
        written, cost_idle = len(t.out), ticks(t) - used
        if os.environ.get("TRACE"):
            print(repr(t.out[:600]), flush=True)
        t.out = b""
        t.send("\rexit\r")
        t.end()
        return f"{took:5.2f} s, {cost:5.2f} s of processor time; idle for 10 s: {written} bytes written, {cost_idle:.2f} s of processor time"

    print(f"without the panel:           {session()}", flush=True)
    if os.environ.get("PANEL") != "no":
        print(f"with the panel:              {session('--panel')}", flush=True)
        print(f"panel opened and closed:     {session('--panel', keys=MENU + 'p')}", flush=True)


def setup():
    global plain
    plain = sshd("plain")
    if pictures:
        os.makedirs(pictures, exist_ok=True)


if __name__ == "__main__":
    main(setup)
