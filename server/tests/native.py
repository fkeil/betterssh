#!/usr/bin/env python3
"""Sessions of bssh's own protocol that outlive their connection: cuts at every step, a connection that only seems alive, two clients
with one session, crowds, limits, and processes that get killed. `native.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user.
CLIENT is the real `bssh`; DRIVER is nativedrive, which does what a client never would."""
import hashlib, os, random, re, signal, socket, subprocess, sys, threading, time
from common import *

EXE, CLIENT, DRIVER = map(os.path.abspath, sys.argv[1:4])
QUIET = "PerSourcePenalties no\n"


class Way:
    """A network: passes everything on, until it is cut or frozen. `budgets`: how many bytes in both directions together each
    connection passes before it is cut, for as long as there are any. With `stalls` nothing more gets through instead."""

    stalls = False

    def __init__(self, port, budgets=(), source="127.0.0.1"):
        self.server_port, self.source, self.pairs, self.frozen, self.budgets = port, source, [], set(), list(budgets)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                client, _ = self.listener.accept()
                server = socket.create_connection(("127.0.0.1", self.server_port), source_address=(self.source, 0))
            except OSError:
                return
            n = len(self.pairs)
            self.pairs.append((client, server))
            left = [self.budgets.pop(0) if self.budgets else 1 << 60]
            for a, b in ((client, server), (server, client)):
                threading.Thread(target=self.carry, args=(a, b, n, left), daemon=True).start()

    def carry(self, a, b, n, left):
        try:
            while left[0] > 0:
                x = a.recv(65536)
                if not x:
                    break
                while n in self.frozen:
                    time.sleep(0.02)
                x = x[:left[0]]
                left[0] -= len(x)
                b.sendall(x)
            while self.stalls and left[0] <= 0 and a.fileno() >= 0 and n >= self.passed_over:
                time.sleep(0.02)
        except OSError:
            pass
        self.end(a, b)

    passed_over = 0

    @staticmethod
    def end(*sockets):
        for s in sockets:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cut(self):
        self.passed_over = len(self.pairs)
        for p in list(self.pairs):
            self.end(*p)

    def freeze(self):
        self.frozen.add(len(self.pairs) - 1)


class Drive:
    def __init__(self, server, port=None, key="key", fifos=None):
        self.server, self.said, self.at, self.more = server, [], 0, threading.Condition()
        if fifos:
            self.process = None
            self.input, output = open(fifos[0], "w"), open(fifos[1])
        else:
            self.process = subprocess.Popen([DRIVER, str(port or server.port), ME, "%s/%s" % (server.dir, key)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            self.input, output = self.process.stdin, self.process.stdout
        threading.Thread(target=self.read, args=(output,), daemon=True).start()

    def read(self, output):
        for line in output:
            with self.more:
                self.said.append(line.rstrip("\n"))
                self.more.notify_all()
        with self.more:
            self.said.append("over")
            self.more.notify_all()

    def do(self, *lines):
        try:
            self.input.write("".join(l + "\n" for l in lines))
            self.input.flush()
        except OSError:
            pass
        return self

    def wait(self, what, seconds=10):
        """The next line that matches, from behind the last one that was waited for. None if it does not come."""
        end = time.monotonic() + seconds
        with self.more:
            i = self.at
            while True:
                while i < len(self.said):
                    i += 1
                    if re.fullmatch(what, self.said[i - 1]):
                        self.at = i
                        return self.said[i - 1]
                left = end - time.monotonic()
                if left <= 0 or not self.more.wait(left):
                    if time.monotonic() >= end:
                        return None

    def data(self, channel):
        return b"".join(bytes.fromhex(w[3]) for w in (l.split() for l in list(self.said)) if w[:2] == ["data", str(channel)] and w[3] != "-")

    def has(self, channel, text, seconds=10):
        return eventually(lambda: text in self.data(channel), seconds)

    def login(self):
        self.wait("ready 0")
        self.do("key")
        return self.wait("success .*|ended .*|over|refused .*") or "nothing"

    def run(self, command, channel=1, pty=0):
        self.do("open %d exec %d %s" % (channel, pty, command.encode().hex()))
        return self

    def type(self, channel, text):
        self.do("data %d %s" % (channel, text.encode().hex()))

    def fork(self):
        self.server.forks = getattr(self.server, "forks", 0) + 1
        fifos = ["%s/fifo%d.%d" % (self.server.dir, self.server.forks, i) for i in (0, 1)]
        for f in fifos:
            os.mkfifo(f)
        self.do("fork %s %s" % tuple(fifos))
        return Drive(self.server, fifos=fifos)

    def quit(self):
        if "over" not in self.said:
            self.do("leave")
            self.wait("ended .*|over|refused .*", 1)
        self.do("quit")
        try:
            self.input.close()
        except OSError:
            pass
        if self.process:
            self.process.wait(10)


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
    # Which byte of the first resume is the last one, and of the next. A client waits longer after each one that fails, so many
    # clients do this, with few cuts each. A resume takes about 3000 bytes.
    plans = [[80000 + 900 * k, 90 * k, 40000 + 1000 * k] for k in range(40)]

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
        rss = [int(re.search(r"VmHWM:\s+(\d+)", open("/proc/%d/status" % p).read())[1]) for p in s.role("=session")]
        check("much output while nobody is there takes little memory", max(rss) < 60000, rss)
        d.do("online")
        check("much output: all of it comes", d.wait("exit 1 0 ", 30) and len(d.data(1)) == 60000000, (len(d.data(1)), d.said[-3:]))
        d.quit()

    try:
        all_at_once([terminal, forwarding, frozen, ending, much])
        at_rest(s, "alive")
    finally:
        echo.close()
        s.clear()


def expiry():
    """How long a session waits, and who may come back."""
    short, never, keys = server("ResumeTimeout 4\n"), server("ResumeTimeout 0\n"), server()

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
        check("ResumeTimeout: then it ends", eventually(lambda: not short.role("=session"), 6), short.processes())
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
            stranger("127.0.0.%d" % (20 + i))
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
        waited = closed_after(silent, 6)
        check("reserve: silence goes after 3 s", waited and 2 < waited < 4.5, waited)
        # One address has four places, however many it asks for, and the newest stay.
        four = [stranger("127.0.0.42") for _ in range(9)]
        time.sleep(0.4)
        open_ones = [i for i, c in enumerate(four) if is_open(c)]
        check("reserve: an address has four places", len(open_ones) == 4 and open_ones[-1] == 8, open_ones)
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
            s.process.kill()
            s.process.wait()
            d.type(1, "on")
            check("listener killed: a session with a connection goes on", d.has(1, b"on"), d.said)
            d.do("leave")
            check("listener killed: and ends as ever", d.wait("ended .*") and eventually(lambda: not any(os.path.exists("/proc/%d" % p) for p in old)), d.said)
            d.quit()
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
                way.budgets = [there]
                n = len(way.pairs)
                way.cut()
                d.do("wake")
                eventually(lambda: len(way.pairs) > n)
                time.sleep(0.3)
                hit = s.role("=net")
                for p in hit:
                    os.kill(p, signal.SIGKILL)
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
        d.do("methods")
        d.login()
        d.run("cat")
        d.wait("open 1")
        return d

    def requests():
        d = session()
        d.do("list", "register", "mfa")
        check("rules: the lists are empty, and keys are not taken", d.wait("list") and d.wait("register 3") and d.wait("mfa 0"), d.said)
        d.do("rekey")
        d.type(1, "new keys")
        check("rules: goes on with new keys", d.has(1, b"new keys"), d.said)
        d.run("no", 2)
        check("rules: a second program beside the first", d.wait("exit 2 127 "), d.said)
        d.do("detach")
        check("rules: a detach ends the session", d.wait("ended .*") and eventually(lambda: not s.role("=session")), d.said)
        d.quit()

    def breaking(name, *lines):
        d = session()
        d.do(*lines)
        check("rules: %s ends the session" % name, d.wait("ended .*Protocol.*"), d.said)
        d.quit()

    def attach():
        d = Drive(s)
        d.login()
        d.do("attach")
        check("rules: there is nothing to attach to", d.wait("attachfail 1"), d.said)
        d.run("echo fine")
        check("rules: a session after that", d.wait("exit 1 0 "), d.said)
        d.quit()

    try:
        requests()
        attach()
        breaking("a channel twice", "open 1 exec 0 6c73")
        breaking("data on no channel", "data 9 00")
        breaking("a second end", "eof 1", "eof 1")
        breaking("data after the end", "eof 1", "data 1 00")
        breaking("more than the window", "hold", "open 2 exec 0 " + b"sleep 50".hex(), "flood 2 1048577")
        breaking("a window beyond all bounds", "window 1 4294967295")
        d = Drive(s, key="host")
        check("rules: a key that is not in the file", d.login() == "nothing" or d.wait("failure .*"), d.said)
        d.quit()
    finally:
        s.clear()


PARTS = {f.__name__: f for f in (cuts, alive, expiry, two, reserve, limits, kills, rules)}
all_at_once([PARTS[p] for p in sys.argv[4:] or PARTS], 4)
finish("native server")
