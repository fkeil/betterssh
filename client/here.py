#!/usr/bin/env python3
"""`bssh sessions` and `bssh attach` on the server itself, without a HOST (docs/cli.md section 10.1), against the real server: client/here.py [PATTERN]

See rig.py. Only for Linux."""
from rig import *

WHO = f"{me}@127.0.0.1"
TERM = {"TERM": "xterm-256color"}


class Here:
    """A server with that socket, and ways into it."""

    def __init__(self):
        # Nobody else may write into the directory of the socket.
        self.socket = pathlib.Path(tempfile.mkdtemp(dir=dir, prefix="hall-")) / "attach.sock"
        self.port, self.there = real_server(f"LocalAttach {self.socket}\n")
        self.home = new_home([self.port])

    def shell(self):
        """A session of bssh's own."""
        return Terminal(self.home, "-p", self.port, WHO, env=TERM).expect("$ ")

    def ssh(self):
        """A login with an ordinary program, that has no escape keys."""
        line = f"exec ssh -e none -tt -F none -i {dir}/user-ed25519 -o UserKnownHostsFile={self.home}/.ssh/known_hosts -p {self.port} {WHO}"
        return Terminal(self.home, shell=line, env=TERM).expect("$ ")

    def waiting(self, word):
        """A session that nobody is in, and its name."""
        t = self.shell().send(f"x={word}; echo it is '{word}'\r").expect(f"it is {word}").expect("$ ")
        t.send("\r~d").expect("press ~d again").send("~d").expect("Detached. The session on")
        return t.end(0).split()[-1]

    def sessions(self):
        out, err, code = run(self.home, "sessions", "-p", self.port, WHO)
        equal(code, 0, err)
        return {l.split()[0]: l for l in out.splitlines()[1:]}


def bssh_here(h, words):
    """The line for a shell on the server. It says the exit status at the end."""
    return f"BSSH_TEST_HOME={h.home} {bssh} {words}; echo status=$?\r"


@case
def from_an_ordinary_login():
    h = Here()
    a = h.waiting("first")
    t = h.ssh().send(bssh_here(h, "sessions")).expect("SESSION  STARTED").expect(a).expect("s ago").expect("100x30").expect("status=0")
    t.send(bssh_here(h, "attach")).expect("it is first").expect("$ ").send("echo $x-$x; stty size\r").expect("first-first").expect("30 100").expect("$ ")
    has(h.sessions()[a], "in use now")
    t.resize(33, 101)
    t.send("stty size\r").expect("33 101").expect("$ ")
    t.send("\r~d").expect("leaves the session on this server running").expect("press ~d again").send("~d")
    t.expect("Detached. The session on this server goes on without bssh").expect(f"bssh attach {a}").expect("status=0").expect("$ ")
    # By its name, and to its end.
    t.send(bssh_here(h, f"attach {a}")).expect("it is first").expect("$ ").send("exit 7\r").expect("Connection to this server closed.").expect("status=7")
    t.send(bssh_here(h, "attach")).expect("There is no session on this server to come back to.").expect("status=255").send("exit\r").end(0)


@case
def inside_a_session():
    h = Here()
    t = h.shell().send("y=outer\r").expect("$ ")
    t.send(bssh_here(h, "sessions")).expect("SESSION  STARTED").expect("you are here").expect("status=0").expect("$ ")
    own = next(iter(h.sessions()))
    t.send(bssh_here(h, "attach")).expect("There is no other session on this server to come back to.").expect("status=255").expect("$ ")
    a = h.waiting("inner")
    # Without a name it is the other one, and nobody has to choose.
    t.send(bssh_here(h, "attach"))
    t.expect("it is inner").expect("$ ").send("echo $x$y\r").expect("inner\r\n").expect("$ ")
    equal(b"others" in t.out, False)
    t.send(bssh_here(h, f"attach {own}")).expect("This command runs in session").expect("status=255").expect("$ ")
    # The outer bssh takes one of the two characters, but only at the beginning of a line.
    t.send("\r~~d").expect("press ~d again").send("~d").expect("Detached. The session on this server").expect("status=0").expect("$ ").send("echo $x$y\r").expect("outer\r\n").expect("$ ")
    t.send(bssh_here(h, f"attach {own}")).expect(f"This command runs in session {own}").expect("status=255").expect("$ ")
    t.send(bssh_here(h, "attach ffffffff")).expect('There is no session "ffffffff" on this server').expect(a).expect("status=255").expect("$ ").send("exit\r").end(0)


@case
def what_ends_it():
    h = Here()
    a = h.waiting("still")

    def on(t):
        return t.send(bssh_here(h, f"attach {a}")).expect("it is still").expect("$ ")

    def waits(what):
        wait_for(lambda: "in use" not in h.sessions().get(a, "in use"), f"the session waits after {what}", 15)
        time.sleep(1.1)

    def programs():
        out = subprocess.run(["pgrep", "-f", f"^{bssh} attach {a}$"], capture_output=True, text=True).stdout.split()
        equal(len(out), 1)
        return int(out[0])

    for number in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
        t = on(h.ssh())
        os.kill(programs(), number)
        t.expect("status=")
        waits(number)
        t.p.kill()
    # The terminal goes away, with the login.
    t = on(h.ssh())
    t.p.kill()
    waits("the end of the login")
    # Nobody reads what it shows.
    t = h.ssh().send(f"BSSH_TEST_HOME={h.home} {bssh} attach {a} | head -c 1; echo o''ver\r")
    # bssh finds that out when it has something to write, and all of the past may have gone out at once.
    wait_for(lambda: t.send("\r").more(0.5) and b"over" in t.out, "the end of bssh", 20)
    waits("the end of who reads it")
    t.p.kill()
    # Somebody else wants it.
    t = on(h.ssh())
    u = Terminal(h.home, "attach", "-p", h.port, WHO, a, env=TERM).expect("Another client is in session").send("yes\r").expect("it is still").expect("$ ")
    t.expect("The session on this server goes on in another client").expect("status=255")
    time.sleep(1.1)
    # And back again.
    t.send(bssh_here(h, f"attach {a}")).expect(f"Another client is in session {a} on this server. Take it over?").send("no\r").expect("bssh leaves it there").expect("status=255")
    t.send(bssh_here(h, f"attach {a}")).expect("Take it over?").send("yes\r").expect("it is still").expect("$ ")
    has(u.end(255), "goes on in another client")
    # Only this ends it.
    t.send("echo $x\r").expect("still\r\n").expect("$ ").send("\r~.").expect("Connection to this server closed.").expect("status=255")
    wait_for(lambda: a not in h.sessions(), "the end of the session", 15)


@case
def nobody_there():
    h = Here()
    h.waiting("x")
    home = new_home()

    def says(text, *words, socket=None):
        env = {"BSSH_ATTACH": str(socket)} if socket else {}
        out, err, code = run(home, *(words or ["sessions"]), env=env)
        equal((out, code), ("", 255))
        has(err, text)

    # This test does not run in a login to that server.
    says("only in a login to the bssh server of this machine, and not after su or sudo", socket=h.socket)
    for path in ("/nonexistent/x", "/" + "x" * 200, "x\ny", dir):
        says("No bssh server with this feature runs on this machine. For another computer: bssh sessions HOST", socket=path)
    says("bssh attach needs a terminal", "attach")
    has(Terminal(home, "attach", "0a1b2c", env={"BSSH_ATTACH": "/nonexistent/x"}).end(255), "No bssh server with this feature")

    def answers(greeting):
        path = pathlib.Path(tempfile.mkdtemp(dir=dir)) / "s"
        s = socket.socket(socket.AF_UNIX)
        s.bind(str(path))
        s.listen()

        def serve():
            c = s.accept()[0]
            c.sendall(greeting)
            c.shutdown(socket.SHUT_WR)
            equal(c.recv(1), b"", "it must not say anything")

        threading.Thread(target=serve, daemon=True).start()
        return path

    for greeting, text in (
        (b"BSSHLOC1\x01" + bytes(32), "and not after su or sudo"), (b"BSSHLOC1\x02" + bytes(32), "its second factor is too long ago. Log in again."),
        (b"BSSHLOC1\x03" + bytes(32), "Try again in a few seconds"), (b"BSSHLOC1\x04" + bytes(32), "is no bssh server, or one of another version"),
        (b"SSH-2.0-x\r\n" + bytes(30), "is no bssh server"), (b"BSSHLOC1\x00", "does not answer"), (b"", "does not answer"),
    ):
        says(text, socket=answers(greeting))


def setup():
    pass


main(setup)
