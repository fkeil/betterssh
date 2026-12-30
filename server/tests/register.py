#!/usr/bin/env python3
"""Registering a key over the connection of a login (auth.md A6): who may, what the key file looks like afterwards, and when the key
counts as proven. `register.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user; the arguments are those of native.py. What
passwords have to do with it is in whole.py."""
import fcntl, itertools, os, signal, sys, threading
from common import *
import drive
from drive import Drive

os.umask(0o022)
EXE, CLIENT, drive.PROGRAM = map(os.path.abspath, sys.argv[1:4])


def server():
    s = Server(EXE, "PerSourcePenalties no\nMaxStartups 100\nPerSourceMaxStartups none\nAuthorizedKeysFile .ssh/authorized_keys authorized\n", client=CLIENT).start()
    s.file = s.home + "/.ssh/authorized_keys"
    s.made = 0
    return s


def new_key(s):
    """The name of the file with a new key, and its line without a comment."""
    with lock:
        s.made += 1
        name = "new%d" % s.made
    return name, " ".join(keygen("%s/%s" % (s.dir, name)).split()[:2])


def content(s):
    return open(s.file, "rb").read().decode("latin1") if os.path.exists(s.file) else None


def login(s, key="key", flags=2):
    d = Drive(s, key=key)
    check("login with %s, and what it may do" % key, d.login().startswith("success %d " % flags), d.said)
    return d


def ask(d, what, name, *more):
    d.do(" ".join([what, "%s/%s" % (d.server.dir, name), *more]))
    return d.wait(what + " .*|ended .*|refused .*", 20)


def register(d, name, comment="me@here", *more):
    return ask(d, "register", name, comment, *more)


def life():
    """A key from the first request until it counts."""
    s = server()
    try:
        (a, line_a), (b, line_b), (c, line_c) = (new_key(s) for _ in range(3))
        d = login(s)
        check("life: a new key", register(d, a, "me@laptop") == "register 0 ", d.said)
        check("life: its line", content(s) == line_a + " bssh-new:me@laptop\n", content(s))
        modes = [oct(os.stat(p).st_mode & 0o7777) for p in (s.home + "/.ssh", s.file)]
        check("life: nobody else gets at the new file", modes == ["0o700", "0o600"], modes)
        before = os.stat(s.file).st_ino
        check("life: the same key again", register(d, a, "other") == "register 1 " and content(s) == line_a + " bssh-new:me@laptop\n", (d.said, content(s)))
        check("life: a second key without a comment", register(d, b, "") == "register 0 " and content(s) == line_a + " bssh-new:me@laptop\n" + line_b + " bssh-new:\n", (d.said, content(s)))
        check("life: the log says so", eventually(lambda: s.log().count(" registered for %s from 127.0.0.1 port " % ME) == 2), s.log())
        login(s, a).quit()
        check("life: a login proves the key", eventually(lambda: content(s) == line_a + " bssh-key:me@laptop\n" + line_b + " bssh-new:\n"), content(s))
        check("life: and is in the log once", eventually(lambda: "First login of %s with the new ssh-ed25519 SHA256:" % ME in s.log()), s.log())
        login(s, a).quit()
        check("life: a proven key cannot be taken back", ask(d, "remove", a) == "remove 1 ", d.said)
        check("life: four requests and no more", register(d, c) == "register 3 " and ask(d, "remove", b) == "remove 3 ", d.said)
        s.client = "ssh"
        r = s.ssh("echo in", key=b)
        check("life: a login with SSH-2 proves one, too", r[1] == b"in\n" and eventually(lambda: content(s) == line_a + " bssh-key:me@laptop\n" + line_b + " bssh-key:\n"), (r, content(s)))
        check("life: each is proven once", eventually(lambda: s.log().count("First login of ") >= 2) and s.log().count("First login of ") == 2 and os.stat(s.file).st_ino == before, s.log())
        d.quit()

        # Taken back: the last line goes, another becomes a comment.
        old = content(s)
        d = login(s)
        check("life: one more", register(d, c) == "register 0 " and ask(d, "remove", c) == "remove 0 " and content(s) == old, (d.said, content(s)))
        check("life: and not twice", ask(d, "remove", c) == "remove 1 ", d.said)
        check("life: the log has that, too", eventually(lambda: s.log().count(" taken back for ") == 1), s.log())
        check("life: it lets nobody in any more", Drive(s, key=c).login().startswith("failure"))
        d.quit()
        d = login(s)
        check("life: two more", register(d, c) == "register 0 ", d.said)
        with open(s.file, "a") as f:
            f.write("# written behind it\n")
        n = len(line_c + " bssh-new:me@here")
        check("life: a line in the middle becomes a comment", ask(d, "remove", c) == "remove 0 " and content(s) == old + "#" + " " * (n - 1) + "\n# written behind it\n", (d.said, content(s)))
        d.quit()
    finally:
        s.clear()


def refused():
    """Who may not, and with what."""
    s = server()
    try:
        d = login(s)
        a, line = new_key(s)
        for wrong in ("login", "session", "user", "alg"):
            check("refused: a proof with a wrong %s" % wrong, register(d, a, "x", wrong) == "register 7 ", d.said)
        d.quit()
        d = login(s)
        check("refused: a damaged proof", register(d, a, "x", "damaged") == "register 7 ", d.said)
        check("refused: no key at all", register(d, a, "x", "nonsense") == "register 8 " and ask(d, "remove", a) == "remove 1 ", d.said)
        d.run("cat")
        d.wait("open 1")
        d.do("cut")
        d.wait("resumed")
        d.wait("opened .*")
        check("refused: after a resume", register(d, a) == "register 3 " and ask(d, "remove", a) == "remove 3 ", d.said)
        d.quit()
        check("refused: nothing was made for that", not os.path.exists(s.home + "/.ssh"), os.listdir(s.home))

        other, other_line = new_key(s)
        for options in ("restrict", 'command="cat"', "no-pty"):
            with open(s.authorized, "a") as f:
                f.write("%s %s\n" % (options, other_line))
            e = login(s, other, 0)
            check("refused: a login with %s" % options, register(e, a) == "register 3 " and ask(e, "remove", a) == "remove 3 ", e.said)
            e.quit()
            # Lines that hold the key, but are not open to everything.
            d = login(s)
            check("refused: a key that is there with %s" % options, register(d, other) == "register 2 ", d.said)
            d.quit()
            open(s.authorized, "w").write("\n".join(s.lines) + "\n")
        for options in ('from="192.0.2.1"', 'expiry-time="20010101"', "cert-authority", "nonsense"):
            with open(s.authorized, "a") as f:
                f.write("%s %s\n" % (options, other_line))
            d = login(s)
            check("refused: a key that is there with %s" % options, register(d, other) == "register 2 ", d.said)
            d.quit()
            open(s.authorized, "w").write("\n".join(s.lines) + "\n")
        check("refused: nothing was made for that either", not os.path.exists(s.home + "/.ssh"), os.listdir(s.home))
        with open(s.authorized, "a") as f:
            f.write("#%s\n" % other_line)
        d = login(s)
        check("refused: but not one in a comment", register(d, other) == "register 0 " and ask(d, "remove", other) == "remove 0 ", d.said)
        with open(s.authorized, "a") as f:
            f.write(" \t # %s\n" % other_line)
        check("refused: nor in one behind blanks", register(d, other) == "register 0 ", d.said)
        d.quit()
    finally:
        s.clear()


def files():
    """What is there already, and stays."""
    s = server()
    ssh = s.home + "/.ssh"
    try:
        a, line = new_key(s)

        def reset():
            if os.path.islink(ssh):
                os.unlink(ssh)
            else:
                shutil.rmtree(ssh, ignore_errors=True)
            os.mkdir(ssh, 0o700)

        def attempt(name, wanted, holds):
            d = login(s)
            said = register(d, a)
            check("files: %s" % name, said == wanted and content(s) == holds, (said, content(s)))
            d.quit()

        for name, text, end in (("odd ones", "\x00\xff\r\nssh-rsa nonsense\r\n\n", ""), ("no line end", "# mine", "\n"), ("an empty file", "", "")):
            reset()
            open(s.file, "w", encoding="latin1", newline="").write(text)
            os.chmod(s.file, 0o644)
            attempt(name, "register 0 ", text + end + line + " bssh-new:me@here\n")
            check("files: %s: the mode stays" % name, os.stat(s.file).st_mode & 0o777 == 0o644)

        real = s.home + "/real"
        for name, make, wrong in (
            ("a link to a file", lambda: os.symlink(real, s.file), s.file),
            ("a link to nothing", lambda: os.symlink(s.home + "/nothing", s.file), s.file),
            ("a link to a directory", lambda: (os.rmdir(ssh), os.mkdir(s.home + "/dir", 0o700), os.symlink(s.home + "/dir", ssh)), ssh),
            ("others may write", lambda: (open(s.file, "w").write("mine\n"), os.chmod(s.file, 0o666)), s.file),
            ("others may write to the directory", lambda: os.chmod(ssh, 0o777), ssh),
            ("a pipe", lambda: os.mkfifo(s.file), s.file),
        ):
            reset()
            open(real, "w").write("real\n")
            make()
            look = lambda: run("ls -lAR --time-style=full-iso %s; cat %s; find %s -type f -exec cat {} +" % (s.home, real, ssh), shell=True)[1]
            before = look()
            d = login(s)
            said = register(d, a)
            check("files: %s: the path is named, and nothing changes" % name, said == "register 4 " + wrong and look() == before, (said, before, look()))
            d.quit()

        reset()
        open(s.file, "w").write("mine\n")
        os.chmod(s.file, 0o400)
        attempt("one that cannot be written", "register 5 " + s.file, "mine\n")
        reset()
        many = "#\n" * 1000
        open(s.file, "w").write(many)
        attempt("a thousand lines, behind which no login looks", "register 5 " + s.file, many)
        reset()
        long = "#" * 1048570 + "\n"
        open(s.file, "w").write(long)
        attempt("one that would get too long", "register 5 " + s.file, long)
        # Two that are not alone: another key in it, new or proven, is not touched.
        reset()
        b, other = new_key(s)
        old = other + " bssh-new:x\n" + other + " bssh-key:x\n"
        open(s.file, "w").write(old)
        attempt("another new key", "register 0 ", old + line + " bssh-new:me@here\n")
    finally:
        s.clear()


def at_once():
    """Many who want to change the file at the same time, and one who takes long."""
    s = server()
    try:
        all = [new_key(s) for _ in range(8)]
        ds = all_at_once([lambda: login(s)] * 12)
        said = all_at_once([lambda d=d, n=n: register(d, n) for d, (n, _) in zip(ds, all)] + [lambda d=d: register(d, all[0][0]) for d in ds[8:]])
        check("at once: every key has its line, and only one", sorted(content(s).splitlines()) == sorted(l + " bssh-new:me@here" for _, l in all), content(s))
        check("at once: one of those with the same key was first", said[1:8] == ["register 0 "] * 7 and sorted(said[:1] + said[8:]) == ["register 0 "] + ["register 1 "] * 4, said)
        for d in ds:
            d.quit()

        def hold():
            f = open(s.file, "r+")
            fcntl.flock(f, fcntl.LOCK_EX)
            return f

        def busy():
            """The process that does it. Only the children of `sessions` are looked at, because there are 3 s for what comes then."""
            def found():
                for parent in sessions:
                    try:
                        for p in open("/proc/%d/task/%d/children" % (parent, parent)).read().split():
                            if b"\0=keys" in open("/proc/%s/cmdline" % p, "rb").read():
                                pids.append(int(p))
                    except OSError:
                        pass
                return pids

            pids = []
            eventually(found)
            return pids

        def idle():
            return eventually(lambda: not s.role("=keys"), 20)

        # An editor puts a new file in its place meanwhile.
        idle()
        a, line = new_key(s)
        with open(s.file + ".new", "w") as new:
            new.write("# edited\n")
        os.chmod(s.file + ".new", 0o600)
        d = login(s)
        sessions, f = s.role("=session"), hold()
        d.do("register %s/%s x" % (s.dir, a))
        # From now on there are 3 s.
        busy()
        os.rename(s.file + ".new", s.file)
        f.close()
        check("at once: the line is in the new file", d.wait("register .*") == "register 0 " and content(s) == "# edited\n" + line + " bssh-new:x\n", (d.said, content(s)))

        # The process of the one before has answered, but may still be there.
        idle()
        f, old = hold(), content(s)
        b, _ = new_key(s)
        d.do("register %s/%s x" % (s.dir, b))
        os.kill(busy()[0], signal.SIGKILL)
        check("at once: the process that does it is killed", d.wait("register .*") == "register 5 " and content(s) == old, (d.said, content(s)))
        check("at once: somebody else has the file for too long", register(d, b) == "register 5 " + s.file and content(s) == old, (d.said, content(s)))

        # Nothing else that needs an answer before the first has one.
        for second in ("register %s/%s x" % (s.dir, b), "remove %s/%s" % (s.dir, b), "attach %s 0 80 24 1000" % ("00" * 16)):
            e = login(s)
            e.do("register %s/%s x" % (s.dir, b), second)
            check("at once: %s before the answer" % second.split()[0], e.wait("ended .*ProtocolError.*"), e.said)
            e.quit()
        for tries in range(5):  # A busy machine may need more than the 3 s that somebody else may have the file.
            e, began = login(s), time.monotonic()
            e.do("register %s/%s x" % (s.dir, b), "list")
            check("at once: a list goes", e.wait("list 0"), e.said)
            e.run("echo out")
            check("at once: and so does everything else", e.has(1, b"out\n"), e.said)
            e.do("cut")
            e.wait("resumed")
            f.close()
            if time.monotonic() - began < 2.5 or tries == 4:
                break
            e.quit()
            idle()
            open(s.file, "w").write(old)
            f = hold()
        check("at once: the connection breaks before the answer, and the key is there", idle() and content(s).count(" bssh-new:") == 2, content(s))
        e.type(1, "x")
        e.do("list")
        check("at once: the new connection hears nothing of it", e.wait("list .*") and not any(l.startswith("register") for l in e.said), e.said)
        for x in (d, e):
            x.quit()
    finally:
        s.clear()


def held():
    """Whoever may read the key file can hold its lock, for ever. That must not keep the account open to passwords."""
    s = server()
    try:
        a, line = new_key(s)
        d = login(s)
        check("held: a new key", register(d, a, "x") == "register 0 ", d.said)
        with open(s.file) as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            login(s, a).quit()
            check("held: a login proves the key all the same", eventually(lambda: content(s) == line + " bssh-key:x\n", 15), content(s))
            b, _ = new_key(s)
            check("held: but no line is added without the lock", register(d, b) == "register 5 " + s.file and content(s) == line + " bssh-key:x\n", (d.said, content(s)))
        d.quit()
    finally:
        s.clear()


def between():
    """Somebody else adds the same key and takes it away again, and the whole file as well, all the time. It is there or not, but never one with restrictions."""
    s = server()
    try:
        a, line = new_key(s)
        ds = all_at_once([lambda: login(s)] * 12)
        os.mkdir(s.home + "/.ssh", 0o700)
        over = threading.Event()

        def change():
            for text in itertools.cycle(("", line + " bssh-new:x\n", None)):
                if over.is_set():
                    return
                if text is None:
                    os.unlink(s.file)
                    continue
                with open(s.file + ".new", "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
                    f.write(text)
                os.rename(s.file + ".new", s.file)

        t = threading.Thread(target=change)
        t.start()
        try:
            said = [x for all in all_at_once([lambda d=d: [register(d, a) for _ in range(4)] for d in ds]) for x in all]
        finally:
            over.set()
            t.join()
        # 5: each time that it was about to write, the file was another one.
        check("between: a key that comes and goes", len(said) == 48 and all(x.split()[1] in ("0", "1", "5") for x in said), said)
        for d in ds:
            d.quit()
    finally:
        s.clear()


def attached():
    """The session that a login gets to is another process, which knows about the login's connection."""
    s = server()
    try:
        a = login(s)
        a.run("cat", pty=1)
        a.wait("open 1")
        handle = next(l.split()[1] for l in a.said if l.startswith("opened"))
        one, two = new_key(s), new_key(s)
        d = login(s)
        check("attached: before", register(d, one[0]) == "register 0 ", d.said)
        d.do("attach %s 1 80 24 100000" % handle)
        check("attached: and afterwards", d.wait("attached .*|attachfail .*") and register(d, two[0]) == "register 0 " and ask(d, "remove", one[0]) == "remove 0 ", d.said)
        d.do("cut")
        d.wait("resumed")
        d.wait("opened .*")
        check("attached: but not after a resume", register(d, one[0]) == "register 3 ", d.said)
        d.quit()
        a.quit()
        # A session that began without restrictions, and somebody in it whose login has some.
        check("attached: the file", content(s).endswith(two[1] + " bssh-new:me@here\n"), content(s))
    finally:
        s.clear()


def copied():
    """The way for everybody without our client: ssh-copy-id, which runs commands in a shell of the account."""
    s = server()
    try:
        a, line = new_key(s)
        home = s.dir + "/client"
        os.makedirs(home + "/.ssh", 0o700)
        # -f, because otherwise it finds that it can log in, which here is due to the first key.
        options = s.options("key")[2:]
        options[options.index("-i"):options.index("-i") + 2] = ["-F", "none", "-o", "IdentityFile=%s/key" % s.dir]
        r = run(["ssh-copy-id", "-f", "-i", "%s/%s.pub" % (s.dir, a), "-p", str(s.port), *options, ME + "@127.0.0.1"], env={**os.environ, "HOME": home})
        check("copied: ssh-copy-id adds a key", r[0] == 0 and content(s) == line + " test\n", (r, content(s)))
        modes = [oct(os.stat(p).st_mode & 0o7777) for p in (s.home + "/.ssh", s.file)]
        check("copied: into files that a login accepts", modes == ["0o700", "0o600"], modes)
        d = login(s, a)
        check("copied: and it is no new one", ask(d, "remove", a) == "remove 1 " and register(d, a) == "register 1 " and content(s) == line + " test\n", d.said)
        d.quit()
    finally:
        s.clear()


PARTS = {f.__name__: f for f in (life, refused, files, at_once, held, between, attached, copied)}
all_at_once([PARTS[p] for p in sys.argv[4:] or PARTS], 6)
finish("register")
