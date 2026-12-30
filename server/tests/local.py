#!/usr/bin/env python3
"""Lists and attaching on the server itself (protocol.md 8.8.8): programs that run in a login, and those that only look like it.
`local.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user; the arguments are those of native.py."""
import os, re, signal, socket, subprocess, sys, time
sys.argv, PARTS = sys.argv[:4], sys.argv[4:]
import attach as more
from common import *
from drive import Inside, by_native, by_ssh2

DRIVER, start, listed, attach, talks = more.drive.PROGRAM, more.start, more.listed, more.attach, more.talks


def server(settings=""):
    s = Server(more.EXE, "PerSourcePenalties no\nMaxStartups 100\nPerSourceMaxStartups none\n" + settings, client=more.CLIENT)
    s.socket = s.dir + "/hall/attach.sock"
    s.settings += "LocalAttach %s\n" % s.socket
    return s.start()


def detached(s, **more):
    d = start(s, **more)
    d.do("detach")
    d.wait("ended .*Detached.*")
    return d


def ways():
    """From a login with ssh, and from a session of bssh's own."""
    s = server()

    def ssh2():
        a = detached(s)
        begin = by_ssh2(s)
        e = Inside(s, begin)
        check("ssh2: in, for attaching only", e.first == "success 0 86400 0", e.said)
        all = listed(e)
        check("ssh2: the list has the session", a.handle in all and all[a.handle][0] == 0, (all, a.handle))
        check("ssh2: nothing by a wrong name", attach(e, "00" * 16) == "attachfail 1", e.said)
        check("ssh2: attached", attach(e, a.handle, size=(40, 20)) == "attached 2", e.said)
        check("ssh2: with its history and the new size", e.has(1, b"up\n") and e.has(1, b"size 20 40\n"), e.said)
        talks("ssh2", e, "hello")
        e.run("echo x", 5)
        e.do("tcp 7 127.0.0.1 22")
        check("ssh2: no new programs or connections", e.wait("fail 5 1") and e.wait("fail 7 1"), e.said)
        e.do("register %s/first comment" % s.dir, "enrol -")
        check("ssh2: nothing about keys", e.wait("register .*") == "register 3 " and e.wait("challenge .*").startswith("challenge 4 "), e.said)
        check("ssh2: the log says where it came from", re.search(r"(?m)^bssh on the server itself: process \d+ of %s, in the login from 127.0.0.1 port (\d+)$" % ME, s.log()) and
              re.search(r"(?m)^Attached to session %s of %s from 127.0.0.1 port (\d+), with bssh attach on the server bssh$" % (a.handle[:8], ME), s.log()), s.log())
        # The connection of the login ends, and with it everything in it.
        begin.process.kill()
        begin.process.wait()
        c = more.login(s)
        check("ssh2: with the login the attach is over, and the session waits", eventually(lambda: (time.sleep(1) or listed(c))[a.handle][0] == 0), c.said[-4:])
        check("ssh2: and somebody else can have it", attach(c, a.handle).startswith("attached"), c.said)
        talks("ssh2, afterwards", c, "again")
        for x in (a, e, c):
            x.quit()
        begin.process.wait()

    def native():
        a, d = detached(s), start(s)
        e = Inside(s, by_native(d))
        all = listed(e)
        check("native: the list has both, and the own one is marked", all[a.handle][0] == 0 and all[d.handle][0] == 2, (all, a.handle, d.handle))
        check("native: not into itself", attach(e, d.handle, 1) == "attachfail 5", e.said)
        check("native: attached", attach(e, a.handle).startswith("attached"), e.said)
        talks("native", e, "hello")
        # A program of the session that is shown there cannot have the outer one either.
        b = detached(s)
        f = Inside(s, by_native(d, 3))
        check("native: another one in between", attach(f, b.handle).startswith("attached"), f.said)
        e.do("detach")
        check("native: detached", e.wait("ended .*Detached.*"), e.said)
        time.sleep(0.1)
        check("native: the outer one goes on", d.do("data 1 " + b"outer\n".hex()).has(1, b"got outer\n"), d.said[-5:])
        g = Inside(s, by_native(d, 4))
        check("native: a second time", attach(g, a.handle).startswith("attached"), g.said)
        for x in (f, g):
            x.type(1, "end\n")
        check("native: its end", f.wait("exit 1 7 "), f.said)
        for x in (e, f, g, a, b, d):
            x.quit()

    def around():
        """A in B in A."""
        a, b = start(s), None
        first = Inside(s, by_native(a))
        b = start(s, "stty -echo -opost; echo up; exec sh")
        b.do("detach")
        b.wait("ended .*Detached.*")
        check("around: b is shown in a", attach(first, b.handle).startswith("attached"), first.said)
        second = Inside(s, lambda command: first.type(1, command + "\n"), "", " &")
        check("around: its programs have the rights of the login of a", second.first.startswith("success"), second.said)
        check("around: but not a itself, nor b", attach(second, a.handle, 1) == "attachfail 5" and attach(second, b.handle, 1) == "attachfail 5", second.said)
        for x in (second, first, a, b):
            x.quit()

    def lost():
        """The program dies, and it is taken over."""
        a, d = detached(s), start(s)
        e = Inside(s, by_native(d), "echo $$; exec ")
        attach(e, a.handle)
        talks("lost", e, "one")
        pid = int(d.data(2))
        os.kill(pid, signal.SIGKILL)
        c = more.login(s)
        check("lost: the session waits", eventually(lambda: (time.sleep(1) or listed(c))[a.handle][0] == 0), c.said[-4:])
        f = Inside(s, by_native(d, 3))
        check("lost: once more", attach(f, a.handle).startswith("attached"), f.said)
        check("lost: with force it goes to somebody else", attach(c, a.handle, 1).startswith("attached") and f.wait("ended .*TakenOver.*"), (c.said, f.said))
        c.do("cut")
        check("lost: who can come back as ever", c.wait("resumed"), c.said)
        talks("lost", c, "two")
        for x in (a, d, c, f):
            x.quit()

    try:
        all_at_once([ssh2, native, around, lost])
        check("ways: nothing is left", eventually(s.is_at_rest), (s.processes(), s.at_rest))
    finally:
        s.clear()


def strangers():
    """Whoever does not run in a login, and logins that may not do that."""
    s = server()
    options = "command=\"%s local %s\" " % (DRIVER, s.socket)
    keys = {k: keygen("%s/%s" % (s.dir, k)) for k in ("forced", "narrow", "goes")}

    def write(*names):
        with open(s.authorized, "w") as f:
            f.write("\n".join([s.key, "no-port-forwarding " + keys["narrow"], *[keys[n] for n in names]]) + "\n")

    try:
        write("goes")
        a = detached(s)
        mode = os.stat(s.socket).st_mode & 0o777, os.stat(s.dir + "/hall").st_mode & 0o777
        check("strangers: everybody may connect", mode == (0o666, 0o755), mode)

        def outside(name, *before):
            r = run([*before, DRIVER, "local", s.socket], b"list\n")
            check("strangers: %s gets nothing" % name, r[1] == b"no LocalNo.NoLogin\n", r)

        outside("this test")
        # It says nothing itself, and gets a no all the same.
        c = socket.socket(socket.AF_UNIX)
        c.connect(s.socket)
        said = c.recv(100)
        check("strangers: nothing is read first", said == b"BSSHLOC1\x01" + bytes(32) and c.recv(1) == b"", said)
        c.close()

        d = start(s)
        e = Inside(s, by_native(d), "setsid ", " &")
        check("strangers: a session of its own is still in the login", e.first.startswith("success") or e.first == "no LocalNo.NoLogin", e.said)
        e.quit()
        # As tmux does it: nobody knows any more where it came from.
        e = Inside(s, by_native(d, 3), "(sleep 0.3; exec setsid ", ") & exit")
        check("strangers: a daemon is not", e.first == "no LocalNo.NoLogin", e.said)
        e.quit()

        n = start(s, key="narrow")
        e = Inside(s, by_native(n))
        check("strangers: a restricted key may not", e.first == "no LocalNo.NotAllowed", e.said)
        # Also while a better one is in its session.
        g = more.login(s)
        check("strangers: a full key in its session", attach(g, n.handle, 1).startswith("attached"), g.said)
        e = Inside(s, by_native(g, 3))
        check("strangers: still not", e.first == "no LocalNo.NotAllowed", e.said)
        begin = by_ssh2(s, "narrow")
        e = Inside(s, begin)
        check("strangers: nor with ssh", e.first == "no LocalNo.NotAllowed", e.said)

        # The key goes after the login.
        begin = by_ssh2(s, "goes")
        e = Inside(s, begin)
        check("strangers: a key that is still good", e.first.startswith("success"), e.said)
        write()
        check("strangers: once it has gone the login may not attach", attach(e, a.handle) == "attachfail 1" and "refused session %s to %s" % (a.handle[:8], ME) in s.log(), e.said)
        write("goes")
        check("strangers: and with it it may again", attach(e, a.handle).startswith("attached"), e.said)
        e.quit()

        # A session without a client: whoever is in it looks for something else than its user.
        f = start(s)
        f.run("sleep 1; %s local %s >%s/alone </dev/null" % (DRIVER, s.socket, s.dir), 2)
        f.do("detach")
        f.wait("ended .*")
        for x in (g, n, d, a, f):
            x.quit()
    finally:
        s.clear()


def limits():
    """How often, how many, and the socket itself."""
    s = server()
    try:
        d = start(s)
        all = [Inside(s, by_native(d, 2 + i)) for i in range(5)]
        check("limits: four at a time", [x.first.split()[-1] for x in all] == ["0"] * 4 + ["LocalNo.Busy"], [x.said for x in all])
        a = detached(s)
        check("limits: one that is attached does not count", attach(all[0], a.handle).startswith("attached"), all[0].said)
        e = Inside(s, by_native(d, 9))
        check("limits: so there is room for another", e.first.startswith("success"), e.said)
        said = [run([DRIVER, "local", s.socket], b"")[1] for _ in range(8)]
        check("limits: ten in ten seconds, whoever it is", said == [b"no LocalNo.NoLogin\n"] * 4 + [b"no LocalNo.Busy\n"] * 4, said)
        check("limits: and only those are in the log", s.log().count("it runs in no login to this server") == 4, s.log())
        # Whatever a program says that has been let in, it is only one connection of its account.
        for x in all[1:4]:
            x.run("echo no", 1)
            check("limits: no session of its own", x.wait("ended .*ProtocolError.*"), x.said)
        for x in all + [e, d, a]:
            x.quit()

        # What another server left behind, and one that is there.
        other = Server(more.EXE, "LocalAttach %s\n" % s.socket, client=more.CLIENT).start()
        check("limits: another server leaves the socket alone", eventually(lambda: "%s: Address already in use" % s.socket in other.log()), other.log())
        os.kill(s.role("=help")[0], signal.SIGKILL)
        s.process.wait()
        check("limits: what is left of a server is replaced", os.path.exists(s.socket) and eventually(lambda: run([DRIVER, "local", s.socket], b"")[1] == b"no LocalNo.NoLogin\n"), other.log())
        other.stop()
        check("limits: and goes with the next one", eventually(lambda: not os.path.exists(s.socket)))
        other.clear()
    finally:
        s.clear()


def places():
    """A socket is only made where nobody else can put another one."""
    def refused(name, prepare, why):
        s = Server(more.EXE, client=more.CLIENT)
        os.mkdir(s.dir + "/hall", 0o755)
        path = s.dir + "/hall/attach.sock"
        prepare(s.dir + "/hall", path)
        s.settings = "LocalAttach %s\n" % path
        s.start()
        check("places: %s" % name, "%s: %s" % (path, why) in s.log(), s.log())
        r = s.ssh("echo in")
        check("places: %s, but logins go on" % name, r[1] == b"in\n", r)
        s.clear()

    def off():
        s = Server(more.EXE, "LocalAttach no\n", client=more.CLIENT).start()
        r = s.ssh("echo $BSSH_ATTACH.")
        check("places: without it nobody is told of one", r[1] == b".\n", r)
        s.clear()

    all_at_once([
        lambda: refused("a directory for everybody", lambda d, p: os.chmod(d, 0o777), "Operation not permitted"),
        lambda: refused("a file in its place", lambda d, p: open(p, "w").close(), "File exists"),
        off])


for part in PARTS or ["ways", "strangers", "limits", "places"]:
    globals()[part]()
finish("local")
