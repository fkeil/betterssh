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


def page(w, title, *texts):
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
        return w.until(lambda: flaw() is None, f"the page {title!r}", 6)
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
    page(w.key(MENU + "s"), "Session").key(ESC)
    # (On a busy computer the screen of this test is a while behind what was written.)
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


def setup():
    global plain
    plain = sshd("plain")
    if pictures:
        os.makedirs(pictures, exist_ok=True)


main(setup)
