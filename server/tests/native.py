#!/usr/bin/env python3
"""Sessions of bssh's own protocol that outlive their connection: cuts at every step, a connection that only seems alive, two clients
with one session, crowds, limits, and processes that get killed. `native.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user.
CLIENT is the real `bssh`; DRIVER is nativedrive, which does what a client never would."""
import hashlib, os, random, re, signal, socket, subprocess, sys, threading, time
from common import *
import drive
from drive import Drive, Way

EXE, CLIENT, drive.PROGRAM = map(os.path.abspath, sys.argv[1:4])
QUIET = "PerSourcePenalties no\n"


def server(settings=""):
    return Server(EXE, QUIET + settings, client=CLIENT).start()


def at_rest(s, name, seconds=10):
    check(name + ": nothing is left", eventually(s.is_at_rest, seconds), (s.processes(), s.at_rest, s.log()[-1500:]))


def tag(s, name):
    return "%s/%s" % (s.dir, name)


# Resume.

def cuts():
    """Every byte arrives once, wherever the connection breaks: also in the middle of a login, a resume, or the answer to one."""
    s = server("MaxStartups 100\nPerSourceMaxStartups none\n")
    sent = b"".join(b"%d\n" % i for i in range(60000))
    # The last byte of the first connection, and that of the first resume, which takes about 3000. A client waits longer after each
    # one that fails, so many clients do this, with few cuts each.
    plans = [[80000 + 900 * k, 90 * k] for k in range(40)]

    def one(plan):
        way = Way(s.port, plan)
        r = run([CLIENT, *s.options(), "-p", str(way.port), ME + "@127.0.0.1", "cat"], sent, 50)
        check("cuts at %s" % plan, r[0] == 0 and r[1] == sent, (r[0], len(r[1]), r[2], len(way.pairs)))
        check("cuts at %s: as many as planned" % plan, not way.budgets, way.budgets)

    try:
        # No more than eight sessions of one user may be without a connection.
        all_at_once([lambda p=p: one(p) for p in plans], 8)
        at_rest(s, "cuts")
    finally:
        s.clear()


def alive():
    """What a session keeps over a resume."""
    s = server()
    echo = socket.create_server(("127.0.0.1", 0))

    def answer():
        while True:
            c, _ = echo.accept()
            threading.Thread(target=repeat, args=(c,), daemon=True).start()

    def repeat(c):
        while b := c.recv(65536):
            c.sendall(b)
        c.close()

    threading.Thread(target=answer, daemon=True).start()

    def terminal():
        d = Drive(s)
        check("login", d.login().startswith("success"), d.said)
        d.run("tty; stty size; read x; stty size; echo got $x; exec sleep 100", pty=1)
        check("terminal: its size", d.has(1, b"24 80"), d.said)
        d.do("cut", "resize 1 132 43")
        check("terminal: resumed", d.wait("resumed"), d.said)
        d.type(1, "word\n")
        check("terminal: the new size and the word are there", d.has(1, b"43 132") and d.has(1, b"got word"), d.data(1))
        d.do("signal 1 TERM")
        check("terminal: a signal after the resume", d.wait("exit 1 0 TERM"), d.said)
        d.quit()

    def forwarding():
        d = Drive(s)
        d.login()
        d.do("tcp 1 127.0.0.1 %d" % echo.getsockname()[1])
        check("forwarding: open", d.wait("open 1"), d.said)
        for i in range(4):
            d.do("cut")
            d.type(1, "part %d;" % i)
        check("forwarding: goes on after each cut", d.has(1, b"part 0;part 1;part 2;part 3;"), d.said)
        d.do("eof 1")
        check("forwarding: its end", d.wait("close 1|eof 1"), d.said)
        d.quit()

    def frozen():
        way = Way(s.port)
        d = Drive(s, way.port)
        d.login()
        d.run("cat")
        d.wait("open 1")
        way.freeze()
        d.do("wake")
        d.type(1, "still here")
        check("frozen: the session comes over while the old connection is still open", d.has(1, b"still here"), d.said)
        check("frozen: a second connection did it", len(way.pairs) >= 2, len(way.pairs))
        check("frozen: nobody is accused", "reconnecting 1" not in d.said, d.said)
        d.quit()

    def ending():
        d = Drive(s)
        d.login()
        d.run("echo $$; sleep 1; echo done; exit 7")
        check("ending: starts", d.wait("data 1 .*"), d.said)
        d.do("offline", "cut")
        time.sleep(1.5)
        d.do("online")
        check("ending: a program that ended meanwhile has its output and status", d.wait("exit 1 7 ", 15) and d.data(1).endswith(b"done\n"), d.said)
        d.quit()

    def much():
        d = Drive(s)
        d.login()
        d.run("exec head -c 60000000 /dev/zero")
        d.wait("data 1 .*")
        d.do("offline", "cut")
        time.sleep(1)
        rss = [most_memory(p) for p in s.role("=session")]
        check("much output while nobody is there takes little memory", 0 < max(rss) < 60000, rss)
        d.do("online")
        check("much output: it comes to its end", d.wait("exit 1 0 ", 60), d.said[-3:])
        check("much output: nothing is missing before the end", len(d.data(1)) == 60000000, len(d.data(1)))
        d.quit()

    try:
        all_at_once([terminal, forwarding, frozen, ending, much])
        at_rest(s, "alive")
    finally:
        echo.close()
        s.clear()


def expiry():
    """How long a session waits, and who may come back."""
    short, never, keys = server("ResumeTimeout 8\n"), server("ResumeTimeout 0\n"), server()

    def left(s, name, offline):
        d = Drive(s)
        d.login()
        d.run("echo up; trap '' HUP; sleep 1; touch %s; exec sleep 100" % tag(s, name))
        d.wait("data 1 .*")
        d.do("offline", "cut")
        return d

    def runs_out():
        d = left(short, "a", True)
        time.sleep(1)
        check("ResumeTimeout: the session waits first", len(short.role("=session")) == 1 and eventually(lambda: os.path.exists(tag(short, "a")), 2), short.processes())
        check("ResumeTimeout: then it ends", eventually(lambda: not short.role("=session"), 12), short.processes())
        check("ResumeTimeout: the client knows", d.wait("ended .*Expired.*", 4), d.said)
        d.quit()

    def off():
        d = left(never, "b", True)
        check("ResumeTimeout 0: ends with its connection", eventually(lambda: not never.role("=session"), 2), never.processes())
        d.quit()

    def changed(key, line, good):
        d = Drive(keys, key=key)
        check("%s: login" % key, d.login().startswith("success"), d.said)
        d.run("cat")
        d.wait("open 1")
        d.do("offline", "cut")
        d.wait("reconnecting .*")
        keys.lines = [line(l) if l == lines[key] else l for l in keys.lines]
        with open(keys.authorized, "w") as f:
            f.write("\n".join(keys.lines) + "\n")
        d.do("online")
        d.type(1, "again")
        if good:
            check("%s: goes on" % key, d.has(1, b"again"), d.said)
        else:
            said = d.wait("ended .*|ready 1", 10)
            check("%s: may not go on" % key, said and b"again" not in d.data(1), d.said)
        d.quit()

    try:
        all_at_once([runs_out, off])
        lines = {"key": keys.key}
        for k in ("same", "gone", "other"):
            lines[k] = keygen(tag(keys, k))
            keys.lines.append(lines[k])
        with open(keys.authorized, "w") as f:
            f.write("\n".join(keys.lines) + "\n")
        changed("same", lambda l: l, True)
        changed("gone", lambda l: "", False)
        changed("other", lambda l: 'command="false" ' + l, False)
        check("a removed key ends the session itself", eventually(lambda: "ends:" in keys.log()), keys.log()[-1500:])
        check("changed options are logged", "the key's options have changed" in keys.log(), keys.log()[-1500:])
    finally:
        for s in (short, never, keys):
            s.clear()


def two():
    """Somebody with all of a client's secrets."""
    s = server()

    def stolen():
        a = Drive(s)
        a.login()
        a.run("cat")
        a.wait("open 1")
        b = a.fork()
        check("two: the copy takes the session over", b.wait("resumed"), b.said)
        b.type(1, "from b")
        check("two: and has it", b.has(1, b"from b"), b.said)
        check("two: the first one hears that it was robbed", a.wait("reconnecting 1"), a.said)
        check("two: what it knows is worth nothing any more", a.wait("ended .*|ready 1"), a.said)
        check("two: and nothing of the session reaches it", b"from b" not in a.data(1), a.said)
        b.type(1, "still b")
        check("two: the session does not mind", b.has(1, b"still b"), b.said)
        b.quit()
        a.quit()

    def old():
        """The copy sleeps while the first one resumes: its ticket is from yesterday."""
        a = Drive(s)
        a.login()
        a.run("cat")
        a.wait("open 1")
        a.do("offline", "cut")
        b = a.fork()
        a.do("online")
        check("old: the owner comes back", a.wait("resumed"), a.said)
        a.do("cut")
        check("old: twice", a.wait("resumed"), a.said)
        b.do("online")
        check("old: an old ticket opens nothing", b.wait("ended .*|ready 1", 15) and "resumed" not in b.said, b.said)
        a.type(1, "mine")
        check("old: the owner still has it", a.has(1, b"mine"), a.said)
        a.quit()
        b.quit()

    def crowd():
        """All at once: one gets it, and the session is whole."""
        a = Drive(s)
        a.login()
        a.run("cat")
        a.wait("open 1")
        a.do("offline", "cut")
        a.wait("reconnecting .*")
        all = [a] + [a.fork() for _ in range(5)]
        for d in all:
            d.do("online")
        time.sleep(1.5)
        for i, d in enumerate(all):
            d.type(1, "<%d>" % i)
        time.sleep(1.5)
        # The first of them may get it, and then the next with what it knew: but every one of them only once.
        having = [i for i, d in enumerate(all) if b"<%d>" % i in d.data(1)]
        check("crowd: at most one has the session", len(having) <= 1, [(d.said, i) for i, d in enumerate(all)])
        check("crowd: at least one had it", any("resumed" in d.said for d in all), [d.said for d in all])
        for d in all:
            d.quit()

    try:
        all_at_once([stolen, old, crowd])
        # Clients that quit without a word leave their sessions waiting.
        check("two: the server is as good as before", s.ssh("echo good")[1] == b"good\n")
    finally:
        s.clear()


# Limits.

def reserve():
    """Whoever has a session gets back to it while the server takes nobody else."""
    s = server("MaxStartups 3\nLoginGraceTime 30\n")
    try:
        way, far = Way(s.port, source="127.0.0.9"), Way(s.port, source="127.0.0.10")
        clients = [Drive(s, w.port) for w in (way, far)]
        for d in clients:
            check("reserve: login", d.login().startswith("success"), d.said)
            d.run("cat")
            d.wait("open 1")
        check("reserve: no login is under way", eventually(lambda: not s.role("=net")))
        crowd = []

        def stranger(source, first=b""):
            c = socket.create_connection(("127.0.0.1", s.port), 5, (source, 0))
            c.sendall(first)
            crowd.append((time.monotonic(), c))
            return c

        for i in range(3):
            # With a version, because who says nothing at all is closed after 10 s.
            stranger("127.0.0.%d" % (20 + i), b"SSH-2.0-x\r\n")
        check("reserve: the places for logins are taken", eventually(lambda: len(s.role("=net")) == 3), s.processes())
        for i, d in enumerate(clients):
            d.do("cut")
            check("reserve: %d comes back" % i, d.wait("resumed", 15), (d.said, s.log()[-1500:]))
            d.type(1, "back %d" % i)
            check("reserve: %d has its session" % i, d.has(1, b"back %d" % i), d.said)
        check("reserve: nobody else logs in", s.ssh("true", timeout=20)[0] == 255)

        def closed_after(c, most):
            c.settimeout(most)
            begun = time.monotonic()
            try:
                while c.recv(4096):
                    pass
            except socket.timeout:
                return None
            except OSError:
                pass
            return time.monotonic() - begun

        for name, first in (("a browser", b"GET / HTTP/1.1\r\n\r\n"), ("an SSH-2 client", b"SSH-2.0-x\r\n" + b"\0" * 40), ("garbage", os.urandom(5000))):
            check("reserve: %s goes at once" % name, (closed_after(stranger("127.0.0.40", first), 5) or 9) < 1)
        silent = stranger("127.0.0.41")
        waited = closed_after(silent, 12)
        check("reserve: silence goes after 3 s and not after the usual 10", waited and 2 < waited < 9, waited)
        # One address has four places, however many it asks for, and the newest stay.
        four = [stranger("127.0.0.42") for _ in range(9)]
        open_ones = []

        def settled():
            open_ones[:] = [i for i, c in enumerate(four) if is_open(c)]
            return len(open_ones) <= 4

        check("reserve: an address has four places", eventually(settled) and len(open_ones) == 4 and open_ones[-1] == 8, open_ones)
        # All places taken by a crowd that comes again and again: a client that says at once what it wants gets through.
        end = [False]

        def flood():
            n = 0
            while not end[0]:
                n += 1
                try:
                    stranger("127.0.1.%d" % (1 + n % 250))
                except OSError:
                    pass
                time.sleep(0.01)

        t = threading.Thread(target=flood, daemon=True)
        t.start()
        time.sleep(0.5)
        for i, d in enumerate(clients):
            d.do("cut")
            check("reserve: %d comes back through a flood" % i, d.wait("resumed", 20), (d.said, s.log()[-1500:]))
        files = [s.descriptors(p) for p in s.role("=reserve")]
        check("reserve: the flood is bounded", files and files[0] <= 5 + 6 + 16, files)
        end[0] = True
        t.join()
        for d in clients:
            d.quit()
        for _, c in crowd:
            c.close()
        check("reserve: the server is as good as before", eventually(lambda: s.ssh("echo good")[1] == b"good\n", 15))
    finally:
        s.clear()


def most_memory(pid):
    """In kB; 0 for a process that has just ended."""
    try:
        found = re.search(r"VmHWM:\s+(\d+)", open("/proc/%d/status" % pid).read())
        return int(found[1]) if found else 0
    except OSError:
        return 0


def is_open(c):
    c.setblocking(False)
    try:
        while True:
            if not c.recv(4096):
                return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def limits():
    s = server("MaxStartups 100\nPerSourceMaxStartups none\n")
    try:
        def begin(i):
            d = Drive(s)
            if d.login().startswith("success"):
                d.run("cat")
                d.wait("open 1|fail 1 .*")
            ds[i] = d

        ds = [None] * 32
        all_at_once([lambda i=i: begin(i) for i in range(32)], 6)
        check("limits: 32 sessions", all(d and "open 1" in d.said for d in ds), [d and d.said for d in ds])
        d = Drive(s)
        d.login()
        d.run("cat")
        check("limits: not one more", d.wait("fail 1 4"), d.said)
        d.run("cat", 2)
        check("limits: also not at a second try", d.wait("fail 2 4") and s.log().count("has too many sessions") == 2, d.said)
        check("limits: the log says why", "has too many sessions" in s.log())
        d.quit()
        for x in ds[:8]:
            x.do("offline", "cut")
            x.wait("reconnecting .*")
            time.sleep(0.03)
        time.sleep(0.3)
        check("limits: eight wait for their clients", len(s.role("=session")) == 32, s.processes())
        ds[8].do("offline", "cut")
        check("limits: the ninth takes the place of the first", eventually(lambda: len(s.role("=session")) == 31), len(s.role("=session")))
        ds[0].do("online")
        check("limits: whose client hears it", ds[0].wait("ready 1|ended .*"), ds[0].said)
        ds[1].do("online", "wake")
        check("limits: the second is still there", ds[1].wait("resumed"), ds[1].said)
        new = [Drive(s) for _ in range(2)]
        for d in new:
            d.login()
            d.run("cat")
            check("limits: a new session takes the place of one that waits", d.wait("open 1"), d.said)
        check("limits: still 32", eventually(lambda: len(s.role("=session")) == 32), len(s.role("=session")))
        for d in ds + new:
            d.quit()
        check("limits: those that waited still do", eventually(lambda: len(s.role("=session")) == 6), len(s.role("=session")))
    finally:
        s.clear()


def waiting():
    """Logins that open no channel: a restricted key cannot take the places of the others, and whoever goes hears why."""
    s = Server(EXE, QUIET + "PerSourceMaxStartups none\n", client=CLIENT)
    try:
        for k in "abc":
            s.lines.append('command="true" ' + keygen("%s/narrow-%s" % (s.dir, k)))
        s.start()

        def login(key):
            d = Drive(s, key=key)
            return d, d.login().split()[0]

        def busy(d):
            return d.wait("ended .*Busy.*", 5)

        held = [login("narrow-a") for _ in range(4)]
        check("waiting: four logins with a restricted key", [r for _, r in held] == ["success"] * 4, held)
        more, said = login("narrow-a")
        check("waiting: the fifth takes the place of the first, which hears it", said == "success" and busy(held[0][0]), (said, held[0][0].said))
        held = held[1:] + [(more, said)] + [login("narrow-b") for _ in range(4)]
        d, said = login("narrow-c")
        check("waiting: eight with restricted keys and not one more, which hears it, too", said == "ended" and any("Busy" in l for l in d.said), d.said)
        check("waiting: the log says why", eventually(lambda: "too many logins without a session" in s.log()), s.log()[-500:])
        own = [login("key") for _ in range(8)]
        check("waiting: the other keys have places", [r for _, r in own] == ["success"] * 8, own)
        d, said = login("first")
        check("waiting: the seventeenth takes that of the first", said == "success" and busy(held[0][0]), (said, held[0][0].said))
        own.append((d, said))
        d.run("echo there")
        check("waiting: and can do something with it", d.has(1, b"there"), d.said)
        # The oldest of its own key goes, unless it has begun something by now.
        own[0][0].run("cat")
        check("waiting: a channel makes a session", own[0][0].wait("open 1"), own[0][0].said)
        own += [login("key"), login("key"), login("key")]
        check("waiting: the oldest without a session goes", busy(own[1][0]) and own[-1][1] == "success", (own[1][0].said, own[-1][0].said))
        own[0][0].type(1, "on")
        check("waiting: the session stays", own[0][0].has(1, b"on"), own[0][0].said)
        for d, _ in held + own:
            d.quit()
        at_rest(s, "waiting")
    finally:
        s.clear()


# Processes that die.

def kills():
    def session(s, port=None):
        d = Drive(s, port)
        d.login()
        d.run("cat")
        d.wait("open 1")
        return d

    def kill(s, role):
        for p in s.role(role):
            os.kill(p, signal.SIGKILL)

    def helper():
        s = server()
        try:
            d = session(s)
            waiting = session(s)
            waiting.do("offline", "cut")
            waiting.wait("reconnecting .*")
            time.sleep(0.2)
            sessions = s.role("=session")
            alive = lambda: [p for p in sessions if os.path.exists("/proc/%d" % p)]
            kill(s, "=help")
            d.type(1, "on")
            check("helper killed: a session with a connection goes on", d.has(1, b"on"), d.said)
            check("helper killed: one without ends", eventually(lambda: len(alive()) == 1), alive())
            d.do("cut")
            check("helper killed: and so does the other with its connection", eventually(lambda: not alive()), alive())
            d.quit()
            waiting.quit()
        finally:
            s.clear()

    def listener():
        s = server()
        try:
            d = session(s)
            old = s.role("=session")
            waiting = session(s)
            late = [p for p in s.role("=session") if p not in old]
            waiting.do("offline", "cut")
            waiting.wait("reconnecting .*")
            time.sleep(0.2)
            s.process.kill()
            s.process.wait()
            check("listener killed: the log says who can never get back", eventually(lambda: "\n1 sessions without a connection end, because the server stops" in s.log()), s.log()[-500:])
            check("listener killed: and it ends", eventually(lambda: not any(os.path.exists("/proc/%d" % p) for p in late)), late)
            d.type(1, "on")
            check("listener killed: a session with a connection goes on", d.has(1, b"on"), d.said)
            d.do("leave")
            check("listener killed: and ends as ever", d.wait("ended .*") and eventually(lambda: not any(os.path.exists("/proc/%d" % p) for p in old)), d.said)
            d.quit()
            waiting.quit()
        finally:
            s.clear()

    def others():
        s = server()
        try:
            way = Way(s.port)
            d = session(s, way.port)
            # The reserve process comes back when it is needed.
            kill(s, "=reserve")
            d.do("cut")
            check("reserve killed: a resume does not need it", d.wait("resumed"), d.said)
            # A net process in the middle of a resume: the client tries again.
            way.stalls = True
            for i, there in enumerate((0, 700, 1700, 2100, 2700)):
                # Again when it had ended by itself before it could be killed.
                for _ in range(5):
                    way.budgets = [there]
                    n = len(way.pairs)
                    way.cut()
                    d.do("wake")
                    eventually(lambda: len(way.pairs) > n)
                    eventually(lambda: s.role("=net"))
                    # So far that the bytes are through.
                    time.sleep(0.3)
                    # One that has just ended by itself is not one that was killed.
                    hit = []
                    for p in s.role("=net"):
                        try:
                            os.kill(p, signal.SIGKILL)
                            hit.append(p)
                        except ProcessLookupError:
                            pass
                    if hit:
                        break
                way.cut()
                d.do("wake")
                d.type(1, "<%d>" % i)
                check("net killed after %d bytes of a resume: the session is whole" % there, hit and d.has(1, b"<%d>" % i, 15), (hit, d.said))
            check("net killed: everything came once", d.data(1) == b"".join(b"<%d>" % i for i in range(5)), d.data(1))
            other = session(s)
            d.at = len(d.said)
            pid = s.role("=session")
            for p in pid:
                os.kill(p, signal.SIGKILL)
            for x in (d, other):
                x.wait("reconnecting .*")
                x.do("wake")
            check("session killed: the client hears that it is gone", d.wait("ready 1|ended .*") and other.wait("ready 1|ended .*"), (d.said, other.said))
            check("session killed: the next one is fine", s.ssh("echo good")[1] == b"good\n")
            d.quit()
            other.quit()
        finally:
            s.clear()

    all_at_once([helper, listener, others])


def rules():
    """What the server says to requests that it does not serve yet, and to clients that break the rules."""
    s = server()

    def session():
        d = Drive(s)
        d.wait("ready 0")
        d.do("methods")
        # The client asks nothing else before it has the answer.
        d.wait("methods .*")
        d.do("key")
        d.wait("success .*")
        d.run("cat")
        d.wait("open 1")
        return d

    def requests():
        d = session()
        d.do("list", "mfa")
        check("rules: the lists are empty", eventually(lambda: {"mfa 0 0 0 0", "list 0"} <= set(d.said)), d.said)
        d.do("rekey")
        d.type(1, "new keys")
        check("rules: goes on with new keys", d.has(1, b"new keys"), d.said)
        d.run("no", 2)
        check("rules: a second program beside the first", d.wait("exit 2 127 "), d.said)
        d.do("detach")
        check("rules: a detach ends the session", d.wait("ended .*") and eventually(lambda: not s.role("=session")), d.said)
        d.quit()

    def full():
        """Programs that sleep on input that nobody reads, so something is left of a channel when both sides have closed it."""
        d = session()
        sleep = b"exec sleep 4".hex()
        d.do(*["open %d exec 0 %s" % (i, sleep) for i in range(2, 65)])
        check("rules: 64 channels", d.wait("open 64"), d.said[-5:])
        d.do("open 65 exec 0 " + sleep)
        check("rules: not one more", d.wait("fail 65 4"), d.said[-5:])
        for i in range(2, 65):
            d.do(*["data %d %s" % (i, "78" * 30000)] * 3, "close %d" % i)
        check("rules: all but one closed by both sides", d.wait("close 64"), d.said[-5:])
        d.do(*["open %d exec 0 %s" % (i, sleep) for i in range(66, 129)])
        check("rules: as many again", d.wait("open 128") and not any(l.startswith("fail") and l != "fail 65 4" for l in d.said), d.said[-70:])
        d.quit()

    def breaking(name, *lines):
        d = session()
        d.do(*lines)
        check("rules: %s ends the session" % name, d.wait("ended .*Protocol.*"), d.said)
        d.quit()

    def attach():
        d = Drive(s)
        d.login()
        d.do("attach %s 0 80 24 1000" % (b"0123456789abcdef".hex()))
        check("rules: there is nothing to attach to", d.wait("attachfail 1"), d.said)
        d.run("echo fine")
        check("rules: a session after that", d.wait("exit 1 0 "), d.said)
        d.quit()

    try:
        requests()
        attach()
        full()
        breaking("a channel twice", "open 1 exec 0 6c73")
        # The client's highest (what is above is in native/codec_tests), and then a lower one.
        breaking("a channel below the last one", "open 2147483646 exec 0 6c73", "open 5 exec 0 6c73")
        breaking("data on no channel", "data 9 00")
        breaking("a second end", "eof 1", "eof 1")
        breaking("data after the end", "eof 1", "data 1 00")
        breaking("more than the window", "hold", "open 2 exec 0 " + b"sleep 50".hex(), "flood 2 1048577")
        breaking("a window beyond all bounds", "window 1 4294967295")
        d = Drive(s, key="host")
        check("rules: a key that is not in the file", d.login().startswith("failure"), d.said)
        d.quit()
    finally:
        s.clear()


PARTS = {f.__name__: f for f in (cuts, alive, expiry, two, reserve, limits, waiting, kills, rules)}
all_at_once([PARTS[p] for p in sys.argv[4:] or PARTS], 4)
finish("native server")
