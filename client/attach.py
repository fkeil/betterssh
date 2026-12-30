#!/usr/bin/env python3
"""Leaving a session and coming back to it: `~d`, `bssh sessions` and `bssh attach` against the real server: client/attach.py [PATTERN]

See rig.py."""
from rig import *

AT = "127.0.0.1"
# With the name, or client/windows/far.py adds it.
WHO = f"{me}@{AT}"
WINDOWS = "FAR_PORT" in os.environ
TERM = {"TERM": "xterm-256color"}


def shell(home, port, *more, **env):
    return Terminal(home, *more, "-p", port, WHO, env=TERM, **env).expect("$ ")


def way_back(t):
    """Detaches, and returns the command that leads back."""
    t.send("\r~d").expect("bssh attach brings you back to it").expect("press ~d again").send("~d").expect("Detached. The session on").expect("To come back to it:")
    lines = [l.strip() for l in t.end(0).splitlines() if l.strip()]
    return lines[lines.index(next(l for l in lines if l.endswith("To come back to it:"))) + 1]


def leave(t):
    """The same as words, without the first two."""
    words = way_back(t).split()
    equal(words[:2], ["bssh", "attach"])
    return words[2:]


def sessions(home, port, code=0):
    """The table as {name: rest}."""
    out, err, got = run(home, "sessions", "-p", port, WHO)
    equal(got, code, err)
    lines = out.splitlines()
    if lines:
        equal(lines.pop(0).split(), ["SESSION", "STARTED", "LAST", "USED", "TERMINAL"])
    return dict(l.split(maxsplit=1) for l in lines)


def attach(home, port, *more, **env):
    return Terminal(home, "attach", "-p", port, WHO, *more, env=TERM, **env)


# --- leaving and coming back ---


@case
def there_and_back():
    port, there = real_server()
    home = new_home([port], config=f"Host box\n  HostName {AT}\n  Port {port}\n  HostKeyAlias [{AT}]:{port}\n")
    t = Terminal(home, "-o", 'SetEnv=LC_X="a b"', f"{me}@box", env=TERM).expect("$ ").send("x=4\"\"2; echo fir''st; stty size\r").expect("first").expect("30 100").expect("$ ")
    back = way_back(t)
    quoted = '"SetEnv=LC_X=""a b"""' if WINDOWS else """'SetEnv=LC_X="a b"'"""
    has(back, f"bssh attach -o {quoted} {me}@box ")
    # It is a command for a shell.
    if WINDOWS:
        t = Terminal(home, *back.split()[1:], size=(40, 120), env={**TERM, "FAR_LINE": back.replace("bssh", os.environ.get("FAR_EXE", "C:/b/out/bssh-x64.exe").replace("/", "\\"), 1)})
    else:
        t = Terminal(home, size=(40, 120), shell=back.replace("bssh", bssh, 1) + " # ", env=TERM)
    t.expect("first").expect("$ ").send("echo $x; stty size\r").expect("42").expect("40 120").expect("$ ")
    name = back.split()[-1]
    rows = sessions(home, port)
    equal(list(rows), [name])
    has(rows[name], "s ago", "in use now", "120x40")
    # More than once, and with no name.
    equal(way_back(t), back)
    has(sessions(home, port)[name], "120x40")
    equal("in use" in sessions(home, port)[name], False)
    attach(home, port).expect("42").expect("$ ").send("exit 7\r").end(7)
    equal(run(home, "sessions", "-p", port, WHO), ("", f"There is no session on {AT} to come back to.\n", 0))
    out = attach(home, port).end(255)
    has(out, f"There is no session on {AT} to come back to.")


@case
def which_session():
    port, _ = real_server()
    home = new_home([port])
    names = []
    for i in range(3):
        t = shell(home, port).send(f"echo I am n''r {i}\r").expect(f"I am nr {i}").expect("$ ")
        names.append(leave(t)[-1])
        time.sleep(1.1)
    equal(list(sessions(home, port)), names[::-1])
    # The last one is the newest one, too.
    t = attach(home, port).expect(f"Session {names[2]}, the one that was used last").expect("I am nr 2").expect("$ ")
    # Now it is in use, and of the others the same is true.
    u = attach(home, port).expect("I am nr 1").expect("$ ")
    leave(t)
    time.sleep(1.1)
    leave(u)
    # The one that was used last is an older one.
    out = attach(home, port).end(255)
    has(out, "SESSION  STARTED", *names, f"Which one? bssh attach -p {port} {WHO} SESSION")
    t = attach(home, port, names[0][:3] if len({n[:3] for n in names}) == 3 else names[0]).expect("I am nr 0").expect("$ ")
    leave(t)
    out = attach(home, port, "ffffffff").end(255)
    has(out, f'There is no session "ffffffff" on {AT}', *names)
    for wrong, why in ((["attach", "-p", port, WHO, "ls"], '"ls" is not the name of a session'), (["attach", "-p", port, WHO], "needs a terminal"), (["attach", "-N", WHO], "means nothing here"),
                       *([(["sessions"], "Without a HOST this works only on a Linux server, in a login to its bssh server. For another computer: bssh sessions HOST")] if WINDOWS else [])):
        out, err, code = run(home, *wrong)
        equal((out, code), ("", 255))
        has(err, why)


@case
def somebody_is_in_it():
    port, _ = real_server()
    home = new_home([port])
    a = shell(home, port).send("echo it''em\r").expect("item").expect("$ ")
    question = "Another client is in session"
    b = attach(home, port).expect(question).send("what\r").expect("yes or no: ").send("no\r")
    has(b.end(255), "is in use by another client. bssh leaves it there.")
    equal(a.p.poll(), None)
    out = attach(home, port, "-oBatchMode=yes").end(255)
    has(out, "is in use by another client")

    def insist(t):
        """The server lets a session change hands once a second. Whoever comes too early is asked again."""
        t.expect(question).send("yes\r")
        while not wait_for(lambda: t.more(0.1) and (b"item" in t.out and "in" or t.out.count(question.encode()) > t.asked and "again"), "an answer", 20) == "in":
            t.expect("a moment ago").expect(question).send("yes\r")
            t.asked += 1
        return t

    def another():
        t = attach(home, port)
        t.asked = 1
        return t

    b = insist(another()).expect("$ ")
    # The other one does not come back.
    has(a.end(255), "goes on in another client")
    # Two who insist.
    c, d = another(), another()
    insist(c)
    insist(d)
    has(c.end(255), "goes on in another client")
    has(b.end(255), "goes on in another client")
    equal(d.asked > 1, True, "it was not too early")
    d.send("exit 4\r").end(4)


@case
def an_ordinary_server():
    plain = sshd("plain")
    home = new_home([plain])
    sentence = f"{AT} speaks ordinary SSH only, where a session ends with its connection, so there is none to come back to."
    out, err, code = run(home, "sessions", "-p", plain, WHO)
    equal((out, err.strip(), code), ("", sentence, 255))
    equal(attach(home, plain).end(255).strip(), sentence)


@case
def behind_a_jump_host():
    port, _ = real_server()
    jump, _ = real_server()
    home = new_home([port, jump])
    way = ["-J", f"{WHO}:{jump}"]
    t = shell(home, port, *way).send("echo a''b\r").expect("ab").expect("$ ")
    words = leave(t)
    equal(words[:-1], [*way, "-p", str(port), WHO])
    has(run(home, "sessions", *words[:-1])[0], words[-1])
    Terminal(home, "attach", *words, env=TERM).expect("ab").expect("$ ").send("exit 3\r").end(3)


# --- what the server says about leaving ---


@case
def what_became_of_it():
    """Only the answer counts. While it does not come nobody claims anything."""
    port, _ = real_server()

    def lost():
        net = Net(port)
        home = new_home([net.port])
        t = shell(home, net.port).send("~d").expect("press ~d again")
        net.stall("down")
        t.send("~d")
        time.sleep(0.7)
        equal(b"Detached" in t.out or t.p.poll() is not None, False, "it says too much")
        net.cut()
        has(t.end(255), "should go on, but it is not certain", f"To see what goes on there: bssh sessions -p {net.port} {WHO}")
        equal(len(net.count), 1, "connections")

    def given_up():
        net = Net(port)
        t = shell(new_home([net.port]), net.port).send("~d").expect("press ~d again")
        net.stall("down")
        t.send("~d")
        time.sleep(0.3)
        has(t.send("\r~.").end(255), "should go on, but it is not certain")

    def ended():
        net = Net(port)
        t = shell(new_home([net.port]), net.port).send("read x; exit 5\r").expect("exit 5\r\n")
        t.send("~d").expect("press ~d again")
        net.stall("up")
        # The program ends, and what the server sends then is answered before it hears of the wish to leave.
        t.send("go\r~d")
        time.sleep(0.3)
        net.flow()
        out = t.end()
        equal(t.p.returncode in (0, 5, 255), True, out)
        equal("Detached" in out, t.p.returncode == 0, out)

    def nothing_left():
        port = with_port_file("ends", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", "bad=end"])
        t = Terminal(new_home([port]), "-tt", "-p", port, WHO, "echo go; sleep 100").expect("go").send("\r~d").expect("press ~d again").send("~d")
        has(t.end(255), f"The session on {AT} has ended: there was nothing left in it that could go on.")

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for job in [pool.submit(f) for f in (lost, given_up, ended, nothing_left)]:
            job.result()


@case
def a_program_that_reads_nothing():
    if WINDOWS:  # The console there passes on about 7 KB of a paste per second, whoever reads it. This needs 3 MB.
        print("     not on Windows: a program that reads nothing")
        return
    port, there = real_server()
    home = new_home([port])
    t = Terminal(home, "-tt", "-p", port, WHO, "stty raw -echo; echo go; exec sleep 100").expect("go")
    # More than the server takes for it.
    t.paste((b"y" * 99 + b"\r") * 30000)
    t.send("~d").expect("press ~d again").send("~d").expect("as soon as the program has read what you typed", 20).send("~d")
    t.expect("Detached", 20).end(0)
    # There is no room for a while, and that is no fault.
    t = attach(home, port).expect("go")
    t.paste((b"z" * 99 + b"\r") * 1000)
    t.send("~d").expect("press ~d again").send("~d").expect("as soon as the program has read").send("~d").expect("Detached").end(0)


@case
def not_for_this_client():
    port, _ = real_server()
    home = new_home([port])
    # Another client can have more than one terminal in a session.
    p = subprocess.Popen([native_drive, str(port), me, str(dir / "user-ed25519")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    started.append(p)

    def until(word):
        while word not in (l := p.stdout.readline()):
            assert l, word

    def tell(*lines):
        p.stdin.write("".join(l + "\n" for l in lines))
        p.stdin.flush()

    until("ready")
    tell("key")
    until("success")
    for n in (1, 2):
        tell(f"open {n} exec 1 {b'echo up; sleep 100'.hex()}")
        until(f"data {n}")
    wait_for(lambda: "and 1 more" in str(sessions(home, port)), "both terminals", 5)
    has(attach(home, port).end(255), "has more than one terminal, and this version of bssh can show only one")
    equal(p.poll(), None)
    # A server that keeps nothing.
    port, _ = real_server("ResumeTimeout 0\n")
    has(run(new_home([port]), "sessions", "-p", port, WHO)[1], "This server keeps none that nobody is in.")


# --- the past ---


@case
def the_past():
    """The newest output, from the start of a line, with one line about the rest. It asks the terminal nothing."""
    port, there = real_server("TerminalHistory 65536\n")
    home = new_home([port])
    ask = r"\033[6n\033[c\033]11;?\033\\\033]52;c;YQ==\007\033[3J\007\033]0;title\007"
    # Wide enough for the line that ~d writes: a Windows console breaks a longer one.
    t = shell(home, port, size=(30, 200)).send(f"seq 100000 130000; printf '{ask}'; echo e''nd; printf '\\033[?1000h\\033[?2004h'\r").expect("129999\r\n", 20).expect("end")
    time.sleep(0.3)
    words = leave(t)
    t = attach(home, port).expect("[bssh: ").expect("of earlier output are missing").expect("\r\n").expect("130000", 20).expect("end").expect("$ ")
    out = t.out.decode()
    lines = re.findall(r"^\d{6}\b", out[out.index("missing"):], re.M)
    equal(lines, [f"{n}" for n in range(130001 - len(lines), 130001)])
    equal(8000 < len(lines) < 8300, True, f"{len(lines)} lines")
    past = out.split("missing", 1)[1]
    for gone in ("\x1b[6n", "\x1b[c", "\x1b]11", "\x1b]52", "\x1b[3J", "\x07", "\x1b]0", "\x1b[?1049h"):
        equal(gone in past, False, repr(gone))
    # What was on the screen before is above it. A Windows console says this in its own way.
    WINDOWS or has(out, "\x1b[!p" + "\n" * 30 + "\x1b[H")
    # The program wants the mouse, and after bssh nobody does.
    has(past, "\x1b[?1000h")
    t.send("\r~d").expect("press ~d again").send("~d").expect("Detached")
    end = t.end(0)
    equal(max(end.rfind("\x1b[?1000l"), end.rfind("\x1b[?2004l")) > end.rfind("\x1b[?1000h"), True, "the mouse is on")
    has(end, "\x1b[?1000l")


@case
def an_editor():
    """A program with the whole screen paints it again, and its screen is gone afterwards."""
    port, there = real_server()
    home = new_home([port])
    (there / "note").write_text("".join(f"line {i}\n" for i in range(100)))
    for command, sign, end in (("vi -u NONE note", "line 20", ":q!\r"), ("less note", "line 20", "q"), ("nano -I note", "line 20", "\x18")):
        if not shutil.which(command.split()[0]):
            continue
        t = shell(home, port).send(command + "\r").expect(sign, 20)
        time.sleep(0.5)
        t.send("~d").expect("press ~d again").send("~d").expect("Detached")
        out = t.end(0)
        equal(out.rfind("\x1b[?1049l") > out.rfind("\x1b[?1049h") >= 0, True, f"{command}: the other screen is left")
        t = attach(home, port, size=(35, 90)).expect("\x1b[?1049h").expect("line 29", 20)
        time.sleep(0.5)
        t.send(end).expect("\x1b[?1049l")
        time.sleep(0.5)  # The editor throws away what is typed until it has ended.
        t.send("stty size; exit 6\r").expect("35 90").end(6)
        # The same size, and nothing of the past: only the repaint can show it.
    port, there = real_server("TerminalHistory 0\n")
    (there / "note").write_text("".join(f"line {i}\n" for i in range(100)))
    home = new_home([port])
    for command, end in (("vi -u NONE note", ":q!\r"), ("less note", "q")):
        t = shell(home, port).send(command + "\r").expect("line 20", 20)
        time.sleep(0.5)
        t.send("~d").expect("press ~d again").send("~d").expect("Detached").end(0)
        t = attach(home, port).expect("line 20", 20)
        time.sleep(0.5)  # It paints twice, once for each size.
        t.send(end).expect("$ ").send("exit 6\r").end(6)


@case
def ended_meanwhile():
    """The last output and the exit status wait for somebody."""
    port, there = real_server()
    home = new_home([port])
    t = Terminal(home, "-tt", "-p", port, WHO, f"echo go; until [ -e {there}/gate ]; do sleep 0.05; done; echo by''e; exit 9", env=TERM).expect("go")
    leave(t)
    (there / "gate").touch()
    time.sleep(0.5)
    has(attach(home, port).expect("go").end(9), "bye")
    equal(sessions(home, port), {})


# --- a bad network ---


@case
def after_an_attach():
    """A session that was attached to survives cuts as before, and is not taken back from somebody else."""
    port, there = real_server()
    net = Net(port)
    home = new_home([net.port, port])
    words = leave(shell(home, port))
    t = attach(home, net.port).expect("$ ")
    for i in range(3):
        net.cut()
        t.send(f"echo $(({i}+40))\r").expect(f"{i + 40}\r\n", 20).expect("$ ")
    # -L of the second client works, and its numbers for channels are new ones.
    leave(t)
    own = free_port()
    t = Terminal(home, "attach", "-L", f"{own}:127.0.0.1:{port}", "-p", net.port, WHO, env=TERM).expect("$ ")
    wait_for(lambda: listens(own), "the listener")
    with socket.create_connection((AT, own)) as s:
        has(s.recv(100).decode(errors="replace"), "SSH-2.0-")
    net.cut(closed=True)
    u = attach(home, port).expect("$ ")
    net.open()
    has(t.send("x").end(255, 20), "does not let this client back into the session: it has ended, another client has it, or it wants another login first", f"bssh sessions -p {net.port} {WHO}")
    u.send("exit 2\r").end(2)


@case
def a_cut_at_any_moment():
    """Whatever the moment: the client has the session in the end, or says that it does not, and the session is there."""
    port, there = real_server()

    def start(n):
        net = Net(port, delay=0.015)
        home = new_home([net.port, port])
        t = shell(home, port).send(f"echo se''ssion-{n}\r").expect(f"session-{n}").expect("$ ")
        name = leave(t)[-1]
        t = attach(home, net.port, name)
        wait_for(lambda: net.count, "a connection")
        return net, home, t, name

    def one(n):
        net, home, t, name = start(n)
        if n < 20:
            time.sleep(takes * n / 18)
        else:  # The attach has been answered.
            t.expect(f"session-{n}", 20)
            t.at = 0
            time.sleep(0.01 * (n - 20))
        net.cut()
        had = False
        try:
            t.expect(f"session-{n}", 20).expect("$ ").send("echo o''k\r").expect("ok\r\n", 20)
            had = True
            t.send("\r~d").expect("press ~d again").send("~d").expect("Detached").end(0)
        except Wrong:
            equal(had or t.p.poll() == 255, True, t.out.decode())
            has(t.out.decode(), "Connection")
        attach(home, port, name).expect(f"session-{n}").expect("$ ").send("exit 3\r").end(3)
        return had

    # How long the way into the session is here.
    t = start("x")[2]
    begun = time.time()
    t.expect("session-x", 20)
    takes = time.time() - begun
    t.expect("$ ").send("exit\r").end(0)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        got = list(pool.map(one, range(0, 24)))
    equal(got[-4:], [True] * 4, f"{got}")


def setup():
    pass


main(setup)
