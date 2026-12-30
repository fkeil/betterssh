#!/usr/bin/env python3
"""Terminals that nobody looks at, and who gets to them: the ring of their newest output, detaching, lists of sessions, attaching
(protocol.md 8.6, 8.8). `attach.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user; the arguments are those of native.py."""
import os, re, shlex, signal, socket, sys, time
from common import *
import drive
from drive import Drive, Way

EXE, CLIENT, drive.PROGRAM = map(os.path.abspath, sys.argv[1:4])
RING = 262144


def server(settings=""):
    return Server(EXE, "PerSourcePenalties no\nMaxStartups 100\nPerSourceMaxStartups none\n" + settings, client=CLIENT).start()


def numbers(n):
    return b"".join(b"%d\n" % i for i in range(1, n + 1))


def pieces(d, channel=1, since=0):
    """The channel's output from line `since` on, as a list of bytes and of the sizes of the gaps between them."""
    all = [b""]
    for w in (l.split() for l in list(d.said[since:])):
        if w[:2] == ["data", str(channel)]:
            all[-1] += bytes.fromhex(w[3])
        elif w[:2] == ["gap", str(channel)]:
            all += [int(w[2]), b""]
    return all


def ring():
    """A program with a terminal goes on while nobody is there, and says as much of it afterwards as there is."""
    normal, none = server(), server("TerminalHistory 0\n")
    wanted = numbers(1500000)

    def begin(s, name, then, count=1500000):
        d = Drive(s)
        d.login()
        d.run("stty -opost -echo; echo up; read x; seq 1 %d; touch %s/%s; %s" % (count, s.dir, name, then), pty=1)
        d.has(1, b"up")
        d.do("hold")
        d.type(1, "go\n")
        d.has(1, b"\n1\n2\n")
        d.do("offline", "cut")
        check("%s: the program ends its work with nobody there" % name, eventually(lambda: os.path.exists("%s/%s" % (s.dir, name)), 15), d.said[-3:])
        return d

    def whole(name, d, tail, size=RING):
        got = pieces(d)
        first, last = got[0].replace(b"up\r\n", b"").replace(b"up\n", b""), b"".join(p for p in got[2:] if type(p) is bytes)
        lost = sum(p for p in got if type(p) is int)
        all = wanted + tail
        check("%s: one gap" % name, len(got) == 3, [p if type(p) is int else len(p) for p in got])
        check("%s: what is there is the beginning and the end" % name, all.startswith(first) and all.endswith(last), (first[-20:], last[:20]))
        check("%s: and the gap is what is missing" % name, len(first) + lost + len(last) == len(all) and size <= len(last) <= size + len(tail), (len(first), lost, len(last), len(all)))

    def terminal():
        d = begin(normal, "terminal", "trap 'echo again' WINCH; while :; do sleep 0.1; done")
        d.do("online", "take")
        d.do("window 1 20000000")
        check("terminal: resumed", d.wait("resumed"), d.said[-3:])
        check("terminal: the program paints its screen again", d.has(1, b"again\n", 20), d.data(1)[-50:])
        whole("terminal", d, b"again\n")
        d.quit()

    def finished():
        d = begin(normal, "finished", "echo bye; exit 7")
        d.do("online", "take", "window 1 20000000")
        check("finished: the exit status comes last", d.wait("exit 1 7 ", 20) and d.wait("close 1"), d.said[-3:])
        whole("finished", d, b"bye\n")
        d.do("close 1")
        d.run("echo next", 2)
        check("finished: the session goes on", d.wait("exit 2 0 "), d.said[-3:])
        d.quit()

    def interrupted():
        """The connection breaks again and again while the missing part is on its way."""
        way = Way(normal.port)
        d = Drive(normal, way.port)
        d.login()
        d.run("stty -opost -echo; echo up; read x; seq 1 1500000; echo bye; exit 7", pty=1)
        d.has(1, b"up")
        d.type(1, "go\n")
        for budget in (300000, 200000, 90000, 60000, 40000, 20000):
            way.budgets = [budget]
            way.cut()
            time.sleep(0.4)
            d.do("wake")
        # The last cut can come after the last wake, and the client is right to wait long by then.
        check("interrupted: it ends as ever", any(d.wait("exit 1 7 ", 2) or d.do("wake") is None for _ in range(15)), d.said[-3:])
        got = pieces(d)
        check("interrupted: every byte once, or in a gap", sum(p if type(p) is int else len(p) for p in got) == len(b"up\n" + wanted + b"bye\n"), [p if type(p) is int else len(p) for p in got])
        check("interrupted: there were gaps", len(got) > 1, len(got))
        at, all = 0, b"up\n" + wanted + b"bye\n"
        good = True
        for p in got:
            good = good and (type(p) is int or all[at:at + len(p)] == p)
            at += p if type(p) is int else len(p)
        check("interrupted: and each at its place", good, [p if type(p) is int else len(p) for p in got])
        d.quit()

    def without():
        d = begin(none, "without", "echo; exec sleep 100")
        d.do("online", "take", "window 1 20000000")
        check("without a ring: only the gap", d.wait("gap 1 .*", 20), d.said[-3:])
        time.sleep(0.3)
        got = pieces(d)
        check("without a ring: all is counted", len(got[0]) - 3 + got[1] + len(got[2]) == len(wanted) + 1 or len(got[0]) - 4 + got[1] + len(got[2]) == len(wanted) + 1, (len(got[0]), got[1:], len(wanted)))
        d.quit()

    def many():
        """65 programs one after the other: what is over takes no place."""
        d = Drive(normal)
        d.login()
        for i in range(1, 71):
            d.run("true", i)
            d.wait("close %d|fail %d .*" % (i, i))
            d.do("close %d" % i)
        check("many: 70 channels in one session", "close 70" in d.said and not any(l.startswith("fail") for l in d.said), d.said[-3:])
        d.quit()

    try:
        all_at_once([terminal, finished, interrupted, without, many])
    finally:
        normal.clear()
        none.clear()



# Who gets to a session.

# Not a shell: bash now and then loses the start of a line or a change of the size while it waits in `read -t`, also without bssh.
TALK = "exec python3 -Ic " + shlex.quote("""
import os, signal
def size(*_):
    c, r = os.get_terminal_size(0)
    os.write(1, b"size %d %d\\n" % (r, c))
signal.signal(signal.SIGWINCH, size)
os.system("stty -echo -opost")
os.write(1, b"up\\n")
while True:
    line = os.read(0, 4096)
    os.write(1, b"got " + line)
    if line in (b"", b"end\\n"):
        os._exit(7)
""")


def start(s, command=TALK, key="key", port=None):
    d = Drive(s, port, key=key)
    check("login with %s" % key, d.login().startswith("success"), d.said)
    d.run(command, pty=1)
    check("the program runs", d.has(1, b"up\n") or d.has(1, b"up\r\n", 1), d.said)
    d.handle = d.said[[l.startswith("opened") for l in d.said].index(True)].split()[1]
    return d


def login(s, key="key", port=None):
    d = Drive(s, port, key=key)
    check("login with %s" % key, d.login().startswith("success"), d.said)
    return d


def listed(d):
    """What a list says: {handle: [state, age, detached, terminals, columns, rows]}."""
    since = len(d.said)
    d.do("list")
    said = d.wait("list .*", 5)
    all = [l.split() for l in d.said[since:] if l.startswith("entry")]
    check("a list has as many entries as it says", said == "list %d" % len(all), d.said[since:])
    return {w[1]: list(map(int, w[2:])) for w in all}


def attach(d, handle, force=0, size=(80, 24), window=1 << 20):
    d.since = len(d.said)
    d.do("attach %s %d %d %d %d" % (handle, force, *size, window))
    return d.wait("attached .*|attachfail .*|ended .*", 12)


def talks(name, d, word, channel=1):
    d.type(channel, word + "\n")
    check("%s: it has the session" % name, d.has(channel, b"got %s\n" % word.encode()), d.said[-8:])


def leave():
    """Detaching, and what is there for the next one."""
    s, off, short = server(), server("ResumeTimeout 0\n"), server("ResumeTimeout 8\n")
    echo = socket.create_server(("127.0.0.1", 0))

    def detached():
        d = start(s)
        d.do("open 2 exec 0 " + ("exec 2>/dev/null; trap 'touch %s/hup; exit' HUP; echo up; while :; do sleep 0.05; done" % s.dir).encode().hex())
        d.do("tcp 3 127.0.0.1 %d" % echo.getsockname()[1])
        d.wait("open 3")
        d.has(2, b"up\n")
        far, _ = echo.accept()
        far.settimeout(5)
        d.type(1, "last words\n")
        d.do("offline")
        ghost = d.fork()
        d.do("online", "detach")
        check("detach: the client hears so", d.wait("ended .*Detached.*"), d.said)
        check("detach: other programs are hung up", eventually(lambda: os.path.exists(s.dir + "/hup")), os.listdir(s.dir))
        check("detach: and connections closed", far.recv(10) == b"")
        check("detach: the session is there", len(s.role("=session")) == 1, s.processes())
        ghost.do("online")
        check("detach: nobody resumes it", ghost.wait("ready 1|ended .*", 15) and "resumed" not in ghost.said, ghost.said)
        ghost.quit()

        e = login(s)
        all = listed(e)
        check("list: the session and what it is", list(all) == [d.handle] and all[d.handle][0] == 0 and all[d.handle][3:] == [1, 80, 24], (all, d.handle))
        check("list: an attach to nothing", attach(e, "00" * 16) == "attachfail 1", e.said)
        check("attach: to a detached one", attach(e, d.handle, size=(100, 30)) == "attached 4", e.said)
        history = int(re.search(r"pty 1 \d+ xterm (\d+)", " ".join(e.said))[1])
        check("attach: the history has all there was", e.has(1, b"up\ngot last words\n") and history == len(b"up\ngot last words\n"), (history, e.said))
        check("attach: the terminal has the new size", e.has(1, b"size 30 100\n"), e.said)
        talks("attach", e, "hello")
        e.run("echo $((6 * 7))", 4)
        check("attach: a new channel", e.has(4, b"42\n") and e.wait("exit 4 0 "), e.said)
        time.sleep(1)
        check("list: the own session", listed(e)[d.handle][0] == 2, e.said[-3:])
        e.do("cut")
        check("attach: a resume afterwards", e.wait("resumed"), e.said)
        talks("attach, resumed", e, "again")
        e.do("detach")
        check("detach: once more", e.wait("ended .*Detached.*"), e.said)
        name = d.handle[:8]
        logged = lambda: [re.sub(r"port \d+", "port N", l) for l in s.log().splitlines() if "ession " + name in l]
        at = "of %s from 127.0.0.1 port N" % ME
        life = ["Session %s %s begins" % (name, at), "Detached from session %s %s" % (name, at), "Attached to session %s %s bssh" % (name, at), "Resumed session %s %s bssh" % (name, at), "Detached from session %s %s" % (name, at)]
        check("detach: the log has the whole life of the session", eventually(lambda: logged() == life), logged())
        check("detach: but not its whole name", d.handle not in s.log() and d.handle[:9] not in s.log())
        f = login(s)
        check("attach: once more, with the same size", attach(f, d.handle, size=(100, 30)) == "attached 5", f.said)
        check("attach: the program paints its screen again", eventually(lambda: f.data(1).count(b"size 30 100\n") == 2), f.data(1))
        f.type(1, "end\n")
        check("attach: its end", f.wait("exit 1 7 ") and f.wait("close 1"), f.said)
        f.do("close 1", "detach")
        check("detach: without a terminal the session ends", f.wait("ended .*Normal.*"), f.said)
        for x in (d, e, f):
            x.quit()

    def nowhere():
        d = start(off)
        d.do("detach")
        check("detach: not where sessions do not wait", d.wait("ended .*Normal.*") and eventually(lambda: not off.role("=session")), d.said)
        d.quit()

    def expires():
        d = start(short)
        d.do("detach")
        check("detach: with a time limit", d.wait("ended .*Detached.*"), d.said)
        time.sleep(1)
        check("detach: it waits", len(short.role("=session")) == 1)
        check("detach: and ends", eventually(lambda: not short.role("=session"), 12), short.processes())
        d.quit()

    try:
        all_at_once([detached, nowhere, expires])
        check("leave: nothing is left", eventually(s.is_at_rest), (s.processes(), s.at_rest))
    finally:
        echo.close()
        for x in (s, off, short):
            x.clear()


def take():
    """Attaching while somebody is in the session, and to one whose program is over."""
    s = server()

    def over():
        a = start(s)
        # Otherwise the copy comes back by itself after half a second.
        a.do("offline")
        ghost = a.fork()
        a.do("online")
        b, c = login(s), login(s)
        check("take: a session that is in use", attach(b, a.handle) == "attachfail 2", b.said)
        check("take: which the list says", listed(b)[a.handle][0] == 1, b.said)
        talks("take, before", a, "mine")
        check("take: with force", attach(b, a.handle, 1).startswith("attached"), b.said)
        check("take: not twice in a second", attach(c, a.handle, 1) == "attachfail 3", c.said)
        check("take: the first one hears why", a.wait("ended .*TakenOver.*"), a.said)
        name = a.handle[:8]
        for line in (r"Session %s of %s from 127.0.0.1 port \d+ begins", r"refused session %s to %s from 127.0.0.1 port \d+: somebody is in it", r"refused session %s to %s from 127.0.0.1 port \d+: it has just changed hands", r"Attached to session %s of %s from 127.0.0.1 port (?P<b>\d+) bssh. The client from 127.0.0.1 port (?!(?P=b))\d+ is out"):
            check("take: the log says so", re.search("(?m)^%s$" % (line % (name, ME)), s.log()), (line, s.log()))
        check("take: and does not come back", "reconnecting 0" not in a.said and "reconnecting 1" not in a.said, a.said)
        talks("take", b, "yours")
        check("take: nothing of it reaches the first one", b"yours" not in a.data(1), a.said)
        ghost.do("online")
        check("take: nor somebody with its secrets", ghost.wait("ready 1|ended .*", 15) and "resumed" not in ghost.said, ghost.said)
        time.sleep(1)
        check("take: after a second", attach(c, a.handle, 1).startswith("attached"), c.said)
        talks("take, again", c, "third")
        for x in (a, b, c, ghost):
            x.quit()

    def silent():
        """The one who is in it does not read, and its connection is as good as dead."""
        way = Way(s.port)
        a = start(s, port=way.port)
        way.freeze()
        a.type(1, "never\n")
        b = login(s)
        check("silent: taken over", attach(b, a.handle, 1).startswith("attached"), b.said)
        talks("silent", b, "here")
        way.frozen.clear()
        way.cut()
        check("silent: the first one learns it later", a.wait("ended .*|ready 1", 15), a.said)
        check("silent: what it typed too late is never typed", b"never" not in b.data(1), b.data(1))
        for x in (a, b):
            x.quit()

    def long():
        """More than the ring holds, through a small window."""
        a = start(s, "stty -echo -opost; echo up; seq 1 100000; echo done; exec cat")
        a.has(1, b"done\n")
        a.do("detach")
        a.wait("ended .*")
        all = b"up\n" + numbers(100000) + b"done\n"
        b = login(s)
        b.do("hold")
        check("long: attached", attach(b, a.handle, window=1000).startswith("attached"), b.said[-3:])
        check("long: no more than the window", eventually(lambda: len(b.data(1)) == 1000) and (time.sleep(0.3) or len(b.data(1)) == 1000), len(b.data(1)))
        got = pieces(b)
        check("long: the gap comes first and has the right size", got[0] == b"" and got[1] == len(all) - RING, got[:2])
        check("long: as many bytes as announced", any(re.fullmatch(r"pty 1 \d+ xterm %d" % RING, l) for l in b.said), b.said[:9])
        b.do("cut")
        b.wait("resumed")
        b.do("take", "window 1 1000000")
        check("long: the rest, also over a cut", eventually(lambda: b.data(1) == all[-RING:]), (len(b.data(1)), b.data(1)[-20:]))
        b.type(1, "live\n")
        check("long: then what is new", eventually(lambda: b.data(1) == all[-RING:] + b"live\n"), b.data(1)[-20:])
        for x in (a, b):
            x.quit()

    def finished():
        a = start(s, "stty -echo -opost; echo up; read x; seq 1 1000; exit 7")
        a.type(1, "go\n")
        a.do("detach")
        check("finished: detached", a.wait("ended .*Detached.*"), a.said)
        time.sleep(0.5)
        b = login(s)
        all = b"up\n" + numbers(1000)
        check("finished: there is still a terminal", attach(b, a.handle).startswith("attached"), b.said)
        check("finished: the output, then how it ended", b.wait("exit 1 7 ") and b.data(1) == all and b.wait("eof 1") and b.wait("close 1"), b.said[-3:])
        # Without an answer to its end it is there for the next one, who does not wait for the output.
        b.do("detach")
        check("finished: unanswered, it stays", b.wait("ended .*Detached.*"), b.said[-3:])
        c = login(s)
        c.do("hold")
        check("finished: attached again", attach(c, a.handle, window=10).startswith("attached"), c.said)
        c.do("close 1")
        c.run("echo next", 2)
        check("finished: closed before the history was through", c.wait("exit 2 0 ") and len(c.data(1)) <= 10, c.said)
        # For the client the channel is over with its own Close, so that nothing about it comes up.
        c.do("close 2", "detach")
        check("finished: nothing is left of it", c.wait("ended .*Normal.*"), c.said)
        for x in (a, b, c):
            x.quit()

    def unread():
        """The program does not read. What was typed before an attach is still there, and its window with it."""
        a = start(s, "stty raw -echo -opost; echo up; until [ -e %s/read ]; do sleep 0.1; done; exec cat" % s.dir)
        a.do("flood 1 1000000")
        # A channel behind it: once that is there, all of the flood is, too.
        a.run("exit 5", 2)
        check("unread: it is on the server", a.wait("exit 2 5 ", 20) and a.wait("close 2"), a.said)
        a.do("close 2")
        for i in range(2):
            b = login(s)
            check("unread: attached", attach(b, a.handle, 1).startswith("attached"), b.said)
            window = int(re.search(r"pty 1 (\d+) ", " ".join(b.said))[1])
            check("unread: the window has room for the rest only", window <= (1 << 20) - 900000, window)
            time.sleep(1.1)
        open(s.dir + "/read", "w").close()
        check("unread: all of it arrives", eventually(lambda: b.data(1).count(b"x") == 1000000), len(b.data(1)))
        b.do("data 1 " + b"more".hex())
        check("unread: and there is room again", b.has(1, b"xmore"), b.data(1)[-10:])
        for x in (a, b):
            x.quit()

    try:
        all_at_once([over, silent, long, finished, unread], 3)
    finally:
        s.clear()


def rights():
    """Which login may have which session (protocol.md 8.8.5)."""
    s = server()
    options = "command=\"stty -echo -opost; echo up; while read x; do echo got $x; done\""
    keys = {k: keygen("%s/%s" % (s.dir, k)) for k in ("full", "forced", "other", "narrow")}
    lines = {"full": keys["full"], "forced": options + " " + keys["forced"], "other": options + " " + keys["other"], "narrow": 'permitopen="127.0.0.1:1" ' + keys["narrow"]}

    def write():
        with open(s.authorized, "w") as f:
            f.write("\n".join([s.key] + [l for l in lines.values() if l]) + "\n")

    try:
        write()
        full, forced = start(s, key="full"), start(s, key="forced")
        check("rights: the forced command runs", forced.has(1, b"up\n"), forced.said)
        for d in (full, forced):
            d.do("detach")
            d.wait("ended .*Detached.*")
        for key, may in (("key", [full, forced]), ("full", [full, forced]), ("forced", [forced]), ("other", []), ("narrow", [])):
            d = login(s, key)
            check("rights: %s sees what it may have" % key, set(listed(d)) == {x.handle for x in may}, d.said)
            for x in (full, forced):
                if x not in may:
                    check("rights: %s does not get the others" % key, attach(d, x.handle, 1) == "attachfail 1", d.said)
            d.quit()
        d = login(s, "full")
        check("rights: a full key attaches to a restricted session", attach(d, forced.handle).startswith("attached"), d.said)
        d.run("echo free", 2)
        check("rights: which stays restricted", d.has(2, b"up\n") and b"free" not in d.data(2), d.said)
        # From now on the session lives and dies with the key that has it, not with the one that made it.
        lines["forced"] = ""
        write()
        d.do("cut")
        check("rights: the key that made it may go", d.wait("resumed"), d.said)
        talks("rights", d, "on")
        lines["forced"] = options.replace("up", "up;") + " " + keys["forced"]
        write()
        e = login(s, "forced")
        check("rights: with other options it is another key", listed(e) == {} and attach(e, forced.handle, 1) == "attachfail 1", e.said)
        lines["full"] = ""
        write()
        d.do("cut")
        check("rights: without the key that has it, it ends", d.wait("ended .*AccessRevoked.*|ended .*|ready 1", 10) and d.wait("resumed", 0.1) is None, d.said)
        check("rights: and is gone", eventually(lambda: forced.handle not in listed(login(s))), s.log()[-500:])
        for x in (full, forced, d, e):
            x.quit()
    finally:
        s.clear()


def meanwhile():
    """The key's line changes while a login waits. What counts is what the file says when it asks."""
    s = server()
    try:
        a = start(s)
        a.do("detach")
        a.wait("ended .*Detached.*")
        other = keygen(s.dir + "/other")

        def write(*lines):
            with open(s.authorized, "w") as f:
                f.write("\n".join([s.key, *lines]) + "\n")

        write(other)
        d = login(s, "other")
        for name, line in (("without its line", ""), ("with a restriction", "no-port-forwarding " + other), ("with another option", 'environment="A=b" ' + other)):
            write(line)
            check("meanwhile: a key %s does not attach any more" % name, attach(d, a.handle) == "attachfail 1", d.said)
        check("meanwhile: the log says why not", all("refused session %s to %s from 127.0.0.1 port " % (a.handle[:8], ME) in s.log() and ": %s\n" % why in s.log() for why in ("the key is not listed any more", "the key's options have changed")), s.log())
        write(other)
        check("meanwhile: with its line as it was it does", attach(d, a.handle).startswith("attached"), d.said)
        talks("meanwhile", d, "on")
        d.do("detach")
        d.wait("ended .*")
        # Each question starts a process of root.
        c, e = login(s), start(s)
        said = [attach(c, e.handle) for _ in range(12)]
        check("meanwhile: the log stops at ten lines", s.log().count("somebody is in it") == 10 and s.log().count("No more lines about this login") == 1 and "too many tries" not in s.log(), s.log())
        check("meanwhile: ten questions in ten seconds", said == ["attachfail 2"] * 10 + ["attachfail 3"] * 2, said)
        for x in (a, c, d, e):
            x.quit()
    finally:
        s.clear()


def races():
    s = server()

    def crowd(name, force):
        """Several at once: one of them gets it, and nobody else notices."""
        a = start(s)
        if not force:
            a.do("detach")
            a.wait("ended .*Detached.*")
        all = [login(s) for _ in range(6)]
        got = [None] * 6
        all_at_once([lambda i=i: got.__setitem__(i, attach(all[i], a.handle, force)) for i in range(6)], 6)
        having = [i for i in range(6) if (got[i] or "").startswith("attached")]
        check("%s: one gets it" % name, len(having) == 1, got)
        check("%s: the others hear why not" % name, sorted(got[i] for i in range(6) if i not in having) == ["attachfail %d" % (3 if force else 2)] * 5, got)
        for i in having:
            talks(name, all[i], "winner")
        for i in range(6):
            if i not in having:
                all[i].run("echo own", 1)
                check("%s: a session of its own for the others" % name, all[i].has(1, b"own\n"), all[i].said)
        for x in [a] + all:
            x.quit()

    def resuming():
        """The client is on its way back while somebody else attaches: one of them has the session then, whole."""
        for there in (0, 700, 1700, 2100, 2700, 3000):
            for force in (0, 1):
                way = Way(s.port)
                a = start(s, port=way.port)
                way.stalls = True
                way.budgets = [there]
                n = len(way.pairs)
                way.cut()
                a.do("wake")
                eventually(lambda: len(way.pairs) > n)
                time.sleep(0.15)
                b = login(s)
                said = attach(b, a.handle, force)
                if said == "attachfail 2":
                    # The first one was back before, and stays.
                    check("resuming: with force it would be different", force == 0 and there >= 2700, (there, force))
                    way.stalls = False
                    way.cut()
                    a.do("wake")
                    talks("resuming at %d, back already" % there, a, "old")
                    a.quit()
                    b.quit()
                    continue
                check("resuming: attached", said and said.startswith("attached"), (there, force, said, b.said))
                way.stalls = False
                way.cut()
                a.do("wake")
                talks("resuming at %d" % there, b, "new")
                check("resuming: the first one is told", a.wait("ended .*|ready 1", 15), (there, a.said))
                check("resuming: and has none of it", b"got new" not in a.data(1), a.said)
                a.quit()
                b.quit()

    def crossing():
        """A program ends while its client detaches."""
        for i in range(8):
            a = start(s)
            a.do("data 1 " + b"end\n".hex(), "detach")
            check("crossing: detached", a.wait("ended .*Detached.*"), a.said)
            b = login(s)
            check("crossing: attached at once", attach(b, a.handle).startswith("attached"), b.said)
            check("crossing: the end is not lost", b.wait("exit 1 7 ") and b"got end\n" in b.data(1) and b.said.count("exit 1 7 ") == 1, b.said)
            b.do("close 1")
            a.quit()
            b.quit()

    try:
        crowd("crowd, forced", 1)
        crowd("crowd, detached", 0)
        all_at_once([resuming, crossing])
        check("races: nothing is left", eventually(s.is_at_rest), (s.processes(), s.at_rest, s.log()[-800:]))
    finally:
        s.clear()


def broken():
    """Processes that stop or die in the middle."""
    s, t = server(), server()

    def stopped():
        a = start(s)
        pid = s.role("=session")[0]
        b = login(s)
        os.kill(pid, signal.SIGSTOP)
        begun = time.monotonic()
        said = attach(b, a.handle, 1)
        check("stopped: the asker does not wait for ever", said == "attachfail 1" and time.monotonic() - begun < 7, (said, time.monotonic() - begun))
        c = login(s)
        begun = time.monotonic()
        said = attach(c, a.handle, 0), attach(c, a.handle, 1)
        check("stopped: the next ones hear the same at once", said == ("attachfail 1",) * 2 and time.monotonic() - begun < 2, (said, time.monotonic() - begun))
        c.quit()
        os.kill(pid, signal.SIGCONT)
        talks("stopped", a, "still mine")
        time.sleep(1)
        check("stopped: later it works", attach(b, a.handle, 1).startswith("attached"), b.said)
        talks("stopped, then attached", b, "mine")
        c = login(s)
        pid = [p for p in s.role("=session") if p != pid][-1]
        for p in s.role("=session"):
            os.kill(p, signal.SIGSTOP)
        c.do("attach %s 1 80 24 1000" % a.handle)
        for p in s.role("=session"):
            os.kill(p, signal.SIGKILL)
        check("killed: the asker loses its connection", c.wait("ended .*|reconnecting .*"), c.said)
        check("killed: the server is as good as before", s.ssh("echo good")[1] == b"good\n")
        for x in (a, b, c):
            x.quit()

    def no_helper():
        a, b, c = start(t), login(t), start(t)
        for p in t.role("=help"):
            os.kill(p, signal.SIGKILL)
        time.sleep(0.2)
        check("without a helper: an empty list", listed(b) == {}, b.said)
        check("without a helper: nothing to attach to", attach(b, a.handle, 1) == "attachfail 1", b.said)
        a.do("detach")
        check("without a helper: a detach ends the session, which nobody could find", a.wait("ended .*Normal.*"), a.said)
        talks("without a helper", c, "on")
        for x in (a, b, c):
            x.quit()

    try:
        all_at_once([stopped, no_helper])
    finally:
        s.clear()
        t.clear()


PARTS = {f.__name__: f for f in (ring, leave, take, rights, meanwhile, races, broken)}
if __name__ == "__main__":
    all_at_once([PARTS[p] for p in sys.argv[4:] or PARTS], 4)
    finish("attach")
