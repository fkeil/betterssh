#!/usr/bin/env python3
"""A key instead of the password (docs/cli.md section 11), against servers that this script starts: client/register.py [PATTERN]

See rig.py. The servers with a password are the test servers: sshd and bssh-server cannot check one without root. client/passwords.py does
that in a small machine of its own."""
from rig import *

WINDOWS = "FAR_PORT" in os.environ
PASSWORD = "right answer"
numbers = itertools.count()
ASKS = "from now on? (yes/no/never) [no] "


def native(*more):
    """bssh's own protocol. Settings are those of testserver/native.blood. Returns the port and the file with the requests about keys."""
    log = dir / f"asked{next(numbers)}"
    return with_port_file(f"enrol{next(numbers)}", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", f"password={PASSWORD}", f"log={log}", *more]), log


def account(mode=0o700):
    """A home directory on a server."""
    there = new_home(key=None)
    shutil.rmtree(there / ".ssh")
    there.chmod(mode)
    (there / "bin").mkdir()
    return there


def ordinary(there, *more, wrap=(), after=lambda n: None, path=None, authorized=None, connections=3):
    """An ordinary server with a password. One of these serves one connection, so there are some behind one port."""
    path = path or f"{there}/bin:{os.environ['PATH']}"
    ports = [with_port_file(f"plain{next(numbers)}", [*wrap, "/usr/bin/env", f"HOME={there}", f"PATH={path}", "PS1=$ ", drive, "server", f"hostkey={dir}/host-ed25519",
        f"authorized={authorized or there / '.ssh/authorized_keys'}", "port=PORT", "version=SSH-2.0-drive", f"password={PASSWORD}", *more]) for _ in range(connections)]

    def target(n):
        after(n)
        return ports[(n - 1) % connections]

    return relay(target)


def key_of(home, port, more=""):
    return home / f".ssh/id_ed25519_{me}@127.0.0.1_{port}{more}"


def lines(there):
    f = there / ".ssh/authorized_keys"
    return f.read_text() if f.exists() else None


def login(home, port, *more, **o):
    return Terminal(home, "-p", port, *more, "127.0.0.1", **o)


def with_password(t):
    t.expect("assword: ").send(f"{PASSWORD}\r")
    return t


def at_work(t):
    """The shell is there, and does what it is told."""
    t.expect("$ ").send("echo wo''rks\r")
    t.expect("works\r\n").expect("$ ").send("exit 3\r")
    return t.end(3)


def is_private(file):
    if not WINDOWS:
        equal(oct(stat.S_IMODE(file.stat().st_mode)), "0o600", file)


# --- a server with bssh's own protocol ---


@case
def a_new_key_and_no_password_any_more():
    port, log = native("flags=6")
    home = new_home([port], key=None)
    t = with_password(login(home, port))
    t.expect(f"You logged in to {me}@[127.0.0.1]:{port} with a password.").expect(f"takes no password for {me} any more").expect(ASKS).send("yes\r")
    t.expect("Passphrase for the new key, or nothing for none: ").send("\r")
    t.expect(f"The new key is in {home}/.ssh/id_ed25519_{me}@127.0.0.1_{port}.")
    t.expect("The key works. From now on 127.0.0.1 takes no password")
    at_work(t)
    key = key_of(home, port)
    is_private(key)
    public = sh("ssh-keygen", "-y", "-P", "", "-f", key).split()
    equal(public[2], f"{me}@127.0.0.1", "the comment")
    said = log.read_text().split()
    equal((said[0], said[1].split("@")[0], said[2]), ("register", "bssh" if "FAR_PORT" in os.environ else me, public[1]))
    # From now on without a question.
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))
    text = at_work(login(home, port))
    equal("password" in text, False, text)
    # Whoever wants to try one key gets only that one.
    equal(run(home, "-p", port, "-oBatchMode=yes", "-oIdentitiesOnly=yes", "127.0.0.1", "echo in")[2], 255)


@case
def no_and_never():
    port, log = native("flags=6")
    home = new_home([port], key=None)
    for answer in ("\r", "no\r", "N\r", "\x04"):
        t = with_password(login(home, port)).expect(ASKS).send(answer)
        text = at_work(t)
        equal(text.count("yes/no"), 1, text)
    t = with_password(login(home, port)).expect(ASKS).send("ls\r").expect("Please type yes, no or never: ").send("never\r")
    t.expect("does not ask about").expect("bssh key add")
    at_work(t)
    file = home / ".config/bssh/no_key_offer"
    equal(file.read_text(), f"{me}@[127.0.0.1]:{port}\n")
    equal("yes/no" in at_work(with_password(login(home, port))), False)
    equal((log.exists(), [f.name for f in (home / ".ssh").iterdir() if f.name.startswith("id_")]), (False, []))
    # What was meant for the shell is no answer.
    file.unlink()
    t = login(home, port).expect("password: ").send(f"{PASSWORD}\ryes\r")
    t.expect(ASKS).send("\r")
    at_work(t)
    equal(log.exists(), False)


@case
def nobody_is_asked_in_a_script():
    port, _ = native("flags=6")
    there = account()
    plain, _ = ordinary(there)
    home = new_home([port, plain], key=None)
    for p in (port, plain):
        for args, tail in (((), ["echo in"]), (("-tt",), ["echo in"]), (("-T",), []), (("-q",), []), (("-oPubkeyAuthentication=no",), []), (("-oPreferredAuthentications=password",), [])):
            t = with_password(Terminal(home, "-p", p, *args, "127.0.0.1", *tail))
            if not tail:
                time.sleep(0.3)
                t.send("echo in; exit\r")
            text = t.expect("in\r\n").end(0)
            equal("yes/no" in text, False, (args, text))
        # The output goes somewhere else, or the input comes from there.
        if not WINDOWS:
            for shell in ('"$@" | cat', 'echo "echo in" | "$@"', '"$@" </dev/null'):
                t = with_password(login(home, p, shell=shell))
                if shell.startswith('"$@" |'):
                    time.sleep(0.3)
                    t.send("echo in; exit\r")
                equal("yes/no" in t.end(), False, shell)
    # A login that needed a key already.
    equal([(there / n).exists() for n in (".ssh",)], [False])


@case
def a_program_that_types_the_password():
    """sshpass has a terminal of its own, which it shows to nobody. A question there would never be answered."""
    if WINDOWS:
        return
    port, _ = native("flags=6")
    home = new_home([port], key=None)
    outer, inner = os.openpty(), os.openpty()
    p = subprocess.Popen([sys.executable, "-I", "-c", f"import fcntl,os,sys,termios; os.setsid(); fcntl.ioctl(os.open({os.ttyname(inner[1])!r}, os.O_RDWR), termios.TIOCSCTTY, 0); os.execv(sys.argv[1], sys.argv[1:])",
        bssh, "-p", str(port), "127.0.0.1"], stdin=outer[1], stdout=outer[1], stderr=outer[1], env=home_env(home), cwd=home)
    started.append(p)

    def read(fd, text, got=b""):
        end = time.time() + 10
        while text not in got:
            if time.time() > end:
                raise Wrong(f"no {text} but {got}")
            if select.select([fd], [], [], 0.1)[0]:
                got += os.read(fd, 65536)
        return got

    read(inner[0], b"password: ")
    os.write(inner[0], f"{PASSWORD}\r".encode())
    read(outer[0], b"$ ")
    os.write(outer[0], b"exit 4\r")
    equal(p.wait(10), 4)
    for fd in (*outer, *inner):
        os.close(fd)


@case
def what_the_server_says_to_the_key():
    def ask(answer, *parts, shared=None, again=False):
        port, log = native("flags=6", f"register={answer}")
        home = new_home([port], key=None)
        t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        if shared:
            t.expect("all administrators of 127.0.0.1 share one key file").expect("(yes/no): ").send(shared)
        if again:
            with_password(t.expect("wants to see a code for that, and asks for one only after a password"))
        for p in parts:
            t.expect(p)
        t.expect("The new key was deleted.").expect("The login with your password goes on.")
        text = at_work(t)
        clean(text)
        equal(key_of(home, port).exists(), False)
        return log.read_text().split("\n")

    equal(len(ask("2", "with restrictions")), 2)
    ask("3", "does not let this login add a key")
    ask("4:/home/x\x1b[2J/.ssh", "does not write to /home/x\\033[2J/.ssh: it is a link, or others may write to it, too")
    equal(len(ask("5:/home/x/.ssh/authorized_keys", "could not write the key file (/home/x/.ssh/authorized_keys)")), 2)
    # The server does not know itself what became of it, so the key is taken back.
    equal(ask("5", "could not write the key file.")[1].split()[0], "remove")
    ask("6", shared="no\r")
    ask("7", "does not take the key (7)")
    ask("8", "does not take keys of this kind")
    ask("9", "adds a key only after a login with a second factor", again=True)
    ask("77", "does not take the key (7)")


@case
def a_key_that_does_not_work():
    for answer, end in (("lie|add", "still in the key file on 127.0.0.1, where it does no harm"), ("lie|0", "was taken off 127.0.0.1 again. The password works as before")):
        port, log = native("flags=6", f"register={answer}")
        home = new_home([port], key=None)
        t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        t.expect("127.0.0.1 does not take the key.").expect(end).expect("The login with your password goes on.")
        at_work(t)
        equal([l.split()[0] for l in log.read_text().splitlines()], ["register", "remove"])
        # It is deleted only if it is certain that it is good for nothing.
        equal(key_of(home, port).exists(), answer == "lie|add")


@case
def administrators_of_windows():
    port, log = native("flags=6", "register=6,add")
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    t.expect("as any of them. Add it? (yes/no): ").send("yes\r").expect("The key works.")
    at_work(t)
    equal([l.split()[2] == "shared" for l in log.read_text().splitlines()], [False, True])


@case
def the_connection_is_lost():
    """Before the server did it, after that, and without a word."""
    # The key is there, so the new connection is the one to go on with.
    port, _ = native("flags=6", "register=cutafter")
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    t.expect("The key works.", 30)
    at_work(t)
    # It is not there, and no password can be used without asking for it again.
    port, _ = native("flags=6", "register=cut")
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    text = t.expect("Nobody can tell whether", 30).end(255)
    has(text, "The password still works", f"Connection closed by [127.0.0.1]:{port}")
    equal(key_of(home, port).exists(), True)
    # While somebody thinks about the question.
    port, _ = native("flags=6")
    net = Net(port)
    home = new_home([net.port], key=None)
    t = with_password(login(home, net.port)).expect(ASKS)
    net.closed = True
    net.cut()
    t.expect(f"\r\nConnection closed by [127.0.0.1]:{net.port}").end(255)


@case
def the_server_says_nothing():
    port, _ = native("flags=6", "register=mute")
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    t.expect("Nobody can tell whether", 40)
    at_work(t)


# --- which key ---


@case
def a_key_that_is_there_already():
    port, log = native("flags=6")
    home = new_home([port], key=None)
    shutil.copy(dir / "user-stranger", home / ".ssh/id_ed25519")
    before = sorted(f.name for f in (home / ".ssh").iterdir())
    t = with_password(login(home, port)).expect(ASKS).send("yes\r")
    t.expect("You have a key that could be used:").expect("/.ssh/id_ed25519  ssh-ed25519 SHA256:").expect("[1]: ").send("7\r").expect("Please type a number from 1 to 1, or new: ").send("\r")
    t.expect("The key works.")
    text = at_work(t)
    equal("Passphrase" in text, False, text)
    equal(log.read_text().split()[2], (dir / "user-stranger.pub").read_text().split()[1])
    equal(sorted({f.name for f in (home / ".ssh").iterdir()} - {"known_hosts"}), sorted(set(before) - {"known_hosts"}), "no new file")
    equal(run(home, "-p", port, "127.0.0.1", "echo in")[0], "in\n")
    # A new one nevertheless, with a passphrase that has to be typed twice the same.
    port, _ = native("flags=6")
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(line_for(port))
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("[1]: ").send("new\r")
    t.expect("for none: ").send("secret words\r").expect("The same again: ").send("other words\r").expect("not the same").expect("for none: ").send("secret words\r").expect("again: ").send("secret words\r")
    t.expect("The key works.")
    text = at_work(t)
    equal("secret words" in text, False)
    sh("ssh-keygen", "-y", "-P", "secret words", "-f", key_of(home, port))
    equal(subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", key_of(home, port)], capture_output=True).returncode != 0, True)
    t = login(home, port).expect("Enter passphrase for key").send("secret words\r")
    at_work(t)
    # It never goes over a file that is there.
    port, _ = native("flags=6")
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(line_for(port))
    key_of(home, port).write_text("mine\n")
    key_of(home, port).chmod(0o600)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("]: ").send("new\r").expect("for none: ").send("\r").expect("The key works.")
    at_work(t)
    equal(key_of(home, port).read_text(), "mine\n")
    sh("ssh-keygen", "-y", "-P", "", "-f", key_of(home, port, ".2"))


@case
def a_key_in_the_agent():
    if WINDOWS:
        return
    port, log = native("flags=6")
    there = account()
    plain, _ = ordinary(there)
    home = new_home([port, plain], key=None)
    sock = home / "agent"
    started.append(subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL))
    wait_for(sock.exists, "the agent")
    env = {"SSH_AUTH_SOCK": str(sock)}
    sh("ssh-add", dir / "user-stranger", env={**os.environ, **env})
    for p in (port, plain):
        t = with_password(login(home, p, env=env)).expect(ASKS).send("yes\r").expect("(in the agent)  ssh-ed25519 SHA256:").expect("[1]: ").send("\r")
        t.expect("The key works")
        at_work(t)
        equal(run(home, "-p", p, "127.0.0.1", "echo in", env=env)[0], "in\n")
    equal(len(lines(there).splitlines()), 1)


@case
def the_disk_of_this_computer_is_full():
    if WINDOWS:
        return
    port, log = native("flags=6")
    home = new_home([port], key=None)
    (home / ".cache/bssh").mkdir(parents=True, mode=0o700)
    (home / ".cache/bssh/native_hosts").write_text(line_for(port))
    t = login(home, port, shell='trap "" XFSZ; ulimit -f 0; exec "$@"')
    with_password(t).expect(ASKS).send("yes\r").expect("for none: ").send("\r").expect("cannot be written").expect("goes on")
    at_work(t)
    equal((log.exists(), key_of(home, port).exists()), (False, False))
    # A directory that nobody may write to.
    (home / ".ssh").chmod(0o500)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r").expect("cannot be written").expect("goes on")
    at_work(t)
    (home / ".ssh").chmod(0o700)


# --- ordinary servers ---


@case
def an_ordinary_server():
    there = account()
    port, _ = ordinary(there)
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect("The password goes on working.").expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    t.expect("The key works, and the next login uses it. 127.0.0.1 still takes the password as well.")
    at_work(t)
    kind, blob, comment = lines(there).split()
    equal((kind, blob), tuple(sh("ssh-keygen", "-y", "-P", "", "-f", key_of(home, port)).split()[:2]))
    equal(bool(re.fullmatch(r"bssh:[^@:]+@[^:]+:[0-9a-f]{16}", comment)), True, comment)
    equal([oct(stat.S_IMODE((there / p).stat().st_mode)) for p in (".ssh", ".ssh/authorized_keys")], ["0o700", "0o600"])
    equal(sorted(f.name for f in (there / ".ssh").iterdir()), ["authorized_keys"], "nothing else is left")
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))
    # The password also as an answer to a question.
    there = account()
    port, _ = ordinary(there, "code=123456")
    home = new_home([port], key=None)
    t = login(home, port).expect("Password: ").send(f"{PASSWORD}\r").expect("code: ").send("123456\r").expect(ASKS).send("no\r")
    at_work(t)
    equal(lines(there), None)


@case
def the_key_file_there():
    """What is in it stays, whatever it is."""

    def ask(content, *parts, prepare=lambda f: None, works=True, exact=..., authorized=None):
        there = account()
        file = there / ".ssh/authorized_keys"
        file.parent.mkdir(mode=0o700)
        if content is not None:
            file.write_text(content)
        prepare(file)
        port, _ = ordinary(there, authorized=authorized)
        home = new_home([port], key=None)
        shutil.copy(dir / "user-stranger", home / ".ssh/id_ed25519")
        t = login(home, port)
        with_password(t).expect(ASKS).send("yes\r").expect("[1]: ").send("\r")
        for p in parts:
            t.expect(p)
        at_work(t.expect("The key works") if works else t.expect("goes on"))
        now = file.read_text() if file.is_file() else None
        if works:
            equal((now[:len(content or "")], now[-1]), (content or "", "\n"))
        else:
            equal(now, content if exact is ... else exact)
        equal([f.name for f in file.parent.iterdir() if "backup" in f.name], [])
        return now

    line = (dir / "user-stranger.pub").read_text().strip()
    blob = line.split()[1]
    others = "# mine\n\n" + (dir / "user-ecdsa.pub").read_text()
    equal(ask(None).count("\n"), 1)
    equal(len(ask(others).splitlines()), 4)
    # Without a line end the key would become a part of somebody's comment.
    last = ask(others.rstrip("\n")).splitlines()
    equal((len(last), last[2] + "\n", last[3].split()[1]), (4, (dir / "user-ecdsa.pub").read_text(), blob))
    ask(others + f"#{line}\n")
    restricted = f'{others}restrict,command="echo \x1b[2J" {line}\n'
    ask(restricted, "with restrictions that only you can take away there: restrict,command=\"echo \\033[2J\" ssh-ed25519", works=False, authorized="/nonexistent")
    # Links are followed.

    def link(f):
        f.rename(f.parent.parent / "elsewhere")
        f.symlink_to("../elsewhere")
    ask(others, prepare=link)
    ask("", "could not write", prepare=lambda f: (f.unlink(), f.mkdir()), works=False, exact=None)
    ask(others, "could not write", prepare=lambda f: f.chmod(0o400), works=False)


@case
def a_home_directory_that_is_odd():
    def ask(prepare, *parts, works=False, env=None):
        there = account()
        prepare(there)
        port, _ = ordinary(there if env is None else pathlib.Path(env), path=f"{there}/bin:{os.environ['PATH']}")
        home = new_home([port], key=None)
        t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        for p in parts:
            t.expect(p)
        if not works:
            t.expect("The new key was deleted.")
        t.expect("$ ").send("exit\r").end(0)
        equal(key_of(home, port).exists(), works)
        for f in there.rglob("*"):
            if f.exists() and not f.is_symlink():
                f.chmod(0o700)
        return there

    ask(lambda t: None, "There is no home directory /nonexistent/anna", env="/nonexistent/anna")
    ask(lambda t: (t / ".ssh").write_text("a file"), "could not write")
    ask(lambda t: (t / ".ssh").symlink_to("nowhere"), "could not write")
    ask(lambda t: t.chmod(0o500), "could not write").chmod(0o700)
    ask(lambda t: ((t / ".ssh").mkdir(), (t / ".ssh/authorized_keys").symlink_to("/dev/null")), "could not write")
    ask(lambda t: ((t / "real").mkdir(), (t / ".ssh").symlink_to("real")), "The key works", works=True)


@case
def the_disk_of_the_server_is_full():
    """A limit for the size of files does the same to a write: a part of it fits."""
    limited = lambda n: (sys.executable, "-I", "-c", f"import os,resource,signal,sys; signal.signal(signal.SIGXFSZ, signal.SIG_IGN); resource.setrlimit(resource.RLIMIT_FSIZE, ({n}, {n})); os.execvp(sys.argv[1], sys.argv[1:])")
    others = "# mine\n" * 600
    for room in (0, 1, 60, 100):
        there = account()
        (there / ".ssh").mkdir(mode=0o700)
        (there / ".ssh/authorized_keys").write_text(others)
        port, _ = ordinary(there, wrap=limited(len(others) + room))
        home = new_home([port], key=None)
        t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        t.expect(f"could not write {there}/.ssh/authorized_keys. Is the disk full").expect("The new key was deleted.")
        at_work(t)
        equal(lines(there), others)
        equal([f.name for f in (there / ".ssh").iterdir()], ["authorized_keys"])
    # Not even the backup fits.
    there = account()
    (there / ".ssh").mkdir(mode=0o700)
    (there / ".ssh/authorized_keys").write_text(others)
    port, _ = ordinary(there, wrap=limited(len(others) - 100))
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r").expect("could not write").expect("deleted")
    at_work(t)
    equal((lines(there), [f.name for f in (there / ".ssh").iterdir()]), (others, ["authorized_keys"]))


@case
def an_ordinary_connection_is_lost():
    """At each step: the question what the system is, the change, the moment after it, and the proof."""

    def ask(program, *parts, code=255, there=None, seen=None):
        there = there or account()
        net = []
        flag = there / "now"
        if program:
            real = shutil.which(program) or "true"
            (there / "bin" / program).write_text(f"#!/bin/sh\n[ -e {flag}.done ] && exec {real} \"$@\"\n{f'{real} \"$@\"' if seen else ''}\ntouch {flag}\nsleep 5\n")
            (there / "bin" / program).chmod(0o755)
        port, _ = ordinary(there)
        net = Net(port)
        home = new_home([net.port], key=None)
        t = with_password(login(home, net.port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        wait_for(flag.exists, program)
        (there / "now.done").touch()
        net.cut()
        for p in parts:
            t.expect(p, 30)
        if code is None:
            return there, home, net.port, at_work(t)
        return there, home, net.port, t.end(code)

    there, home, port, text = ask("uname", "The new key was deleted.")
    equal((lines(there), key_of(home, port).exists()), (None, False))
    there, home, port, text = ask("mkdir", "Nobody can tell whether 127.0.0.1 has the key", "The password still works.")
    equal((lines(there), key_of(home, port).exists()), (None, True))
    # The next try asks for the key that is there, and finds its way.
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("[1]: ").send("\r").expect("The key works")
    at_work(t)
    # The line is there, but the answer was lost. The new connection shows that it works, and is the one to go on with.
    there, home, port, text = ask("restorecon", "The key works", code=None)
    equal(len(lines(there).splitlines()), 1)



@case
def the_second_connection_does_not_come_about():
    def ask(silent):
        there = account()
        port, _ = ordinary(there)
        dead = raw_server(lambda c, n: time.sleep(40) if silent else c.close())[0]
        front, _ = relay(lambda n: port if n == 1 else dead)
        home = new_home([front], key=None)
        t = with_password(login(home, front)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        t.expect("Trying the key").expect("The key was taken off 127.0.0.1 again. The password works as before.", 30).expect("The new key was deleted.")
        at_work(t)
        equal((lines(there), key_of(home, front).exists()), ("", False))

    ask(False)
    ask(True)


@case
def another_server_answers_the_second_time():
    there, other = account(), dialog_server("othertime", f"password={PASSWORD}", f"hostkey={dir}/host-ecdsa")
    evil = with_port_file("evil", [drive, "server", f"hostkey={dir}/host-other", f"authorized={dir}/authorized", "port=PORT", "version=SSH-2.0-drive"])
    first, _ = ordinary(there)
    port, _ = relay(lambda n: first if n == 1 else evil)
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    t.expect("another host key than the one it had a moment ago").expect("taken off 127.0.0.1 again")
    at_work(t)
    equal(lines(there), "")


@case
def a_system_that_bssh_does_not_know():
    there = account()
    empty = there / "empty"
    empty.mkdir()
    port, _ = ordinary(there, path=empty)
    home = new_home([port], key=None)
    t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    t.expect("cannot tell what kind of system 127.0.0.1 is").expect("ssh-ed25519 ").expect("mkdir -p -m 700 ~/.ssh && echo 'ssh-ed25519 ").expect("goes on")
    t.expect("$ ").send("exit\r")
    text = t.end(0)
    equal((lines(there), key_of(home, port).exists()), (None, True))
    # The user does as they are told, and that is all.
    command = re.search(r"done by: (.*)", text)[1].strip()
    sh("sh", "-c", command, env={**os.environ, "HOME": str(there)})
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))
    # A server that starts nothing at all. The login is one with a key.
    port = sshd("nosession", "MaxSessions 0")
    home = new_home([port])
    t = Terminal(home, "key", "add", "-p", port, "127.0.0.1").expect("[new]: ").send("\r").expect("for none: ").send("\r")
    t.expect("cannot tell what kind of system").end(1)


@case
def through_a_jump_host():
    """It is not logged in to again, and what the first connection gets meanwhile is not lost."""
    there = account()
    port, _ = ordinary(there)
    far, log = native("flags=6")
    for jump, how in ((sshd("jump1"), ()), (native("flags=6")[0], ())):
        for p in (port, far):
            home = new_home([jump, port, far], config=f"Host far\n    HostName 127.0.0.1\n    Port {p}\n    IdentityFile {dir}/user-stranger.pub.none\n")
            t = with_password(Terminal(home, "-J", f"127.0.0.1:{jump}", "far")).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
            t.expect("The key works")
            text = at_work(t)
            equal(text.count("assword: "), 1)
    equal(len(lines(there).splitlines()), 2)


# --- bssh key add ---


@case
def at_any_time_with_sshd():
    there = account()
    port = sshd("enrol", f"AuthorizedKeysFile {there}/.ssh/authorized_keys\nSetEnv HOME={there} HISTFILE=/dev/null")
    (there / ".ssh").mkdir(mode=0o700)
    old = (dir / "user-ed25519.pub").read_text()
    (there / ".ssh/authorized_keys").write_text(old)
    # sshd takes the first value it gets.
    conf = (dir / "enrol.conf").read_text().replace(f"AuthorizedKeysFile {dir}/authorized\n", "")
    conf = re.sub(f"SetEnv HOME={dir}/remote .*\n", "", conf)
    (dir / "enrol2.conf").write_text(conf.replace(f":{port}\n", f":{(port := free_port())}\n"))
    start("enrol2", [shutil.which("sshd") or "/usr/sbin/sshd", "-e", "-D", "-f", dir / "enrol2.conf"])
    wait_for(lambda: listens(port), "sshd")
    home = new_home([port])
    # The key that is there already is not the usual answer, but a good one.
    t = Terminal(home, "key", "add", "-p", port, "127.0.0.1").expect("[new]: ").send("1\r").expect("The key works")
    t.end(0)
    equal(lines(there), old)
    t = Terminal(home, "key", "add", "-p", port, f"{me}@127.0.0.1").expect("[new]: ").send("\r").expect("for none: ").send("\r").expect("The key works, and the next login uses it.")
    t.end(0)
    equal((lines(there)[:len(old)], len(lines(there).splitlines())), (old, 2))
    (home / ".ssh/id_ed25519").unlink()
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))
    # An sshd that wants more than the key.
    port2 = sshd("nokeys", "PubkeyAcceptedAlgorithms ecdsa-sha2-nistp256")
    home = new_home([port2], key="ecdsa")
    t = Terminal(home, "key", "add", "-p", port2, "127.0.0.1").expect("[new]: ").send("\r").expect("for none: ").send("\r")
    text = t.expect("(yes/no): ").send("no\r").expect("The new key was deleted.").end(1)
    has(text, "taken off 127.0.0.1 again")
    equal((dir / "remote/.ssh/authorized_keys").read_text(), "")


@case
def others_may_write_there():
    """The key does not work here even after that, so this shows only the question; client/passwords.py has a real sshd with StrictModes."""
    there = account(0o777)
    (there / ".ssh").mkdir()
    (there / ".ssh").chmod(0o770)
    # sshd with StrictModes reads no key file then.
    port, _ = ordinary(there, authorized="/nonexistent", connections=5)
    home = new_home([port], key=None)
    for answer in ("no\r", "yes\r"):
        t = with_password(login(home, port)).expect(ASKS).send("yes\r").expect("for none: ").send("\r")
        t.expect("does not trust the key file as long as others may write to").expect(f"{there} and {there}/.ssh. Take that right away").expect("(yes/no): ").send(answer)
        t.expect("taken off 127.0.0.1 again")
        at_work(t)
        want = ["0o777", "0o770"] if answer == "no\r" else ["0o755", "0o750"]
        equal([oct(stat.S_IMODE(p.stat().st_mode)) for p in (there, there / ".ssh")], want)


@case
def at_any_time_with_bssh_server():
    port, there = real_server()
    home = new_home([port])
    t = Terminal(home, "key", "add", "-p", port, "127.0.0.1").expect("[new]: ").send("\r").expect("for none: ").send("\r").expect("The key works")
    t.end(0)
    last = (there / "authorized").read_text().splitlines()[-1].split()
    equal(last[1], sh("ssh-keygen", "-y", "-P", "", "-f", key_of(home, port)).split()[1])
    wait_for(lambda: " bssh-key:" in (there / "authorized").read_text().splitlines()[-1], "the server to see that the key works")
    (home / ".ssh/id_ed25519").unlink()
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))
    # A login that may not.
    port, _ = native("flags=0")
    home = new_home([port])
    has(Terminal(home, "key", "add", "-p", port, "127.0.0.1").end(1), "does not let this login add a key")
    equal(run(home, "key", "add", "-p", port, "127.0.0.1")[1:], ("bssh key add asks questions, so it needs a terminal and no BatchMode.\n", 255))
    has(Terminal(home, "key", "add", "-oPubkeyAuthentication=no", "-p", native("flags=2")[0], "-oStrictHostKeyChecking=no", "127.0.0.1").expect("password: ").send(f"{PASSWORD}\r").end(1), "keeps bssh from using a key")


@case
def a_line_in_the_configuration():
    port, log = native("flags=2")
    config = f"Host web1\n    HostName 127.0.0.1\n    Port {port}"
    home = new_home([port], key=None, config=config)
    (home / "keys").mkdir()
    shutil.copy(dir / "user-stranger", home / "keys/k")
    before = (home / ".ssh/config").read_text()

    def ask(answer, *more):
        t = with_password(Terminal(home, "key", "add", "-i", home / "keys/k", *more, "web1")).expect("[1]: ").send("\r").expect("The key works")
        if answer:
            t.expect("Add this to the end of ~/.ssh/config?").expect("Match originalhost web1 user").expect("(yes/no): ").send(answer)
        return t.end(0)

    has(ask("no\r"), "The next login needs -i ~/keys/k")
    equal((home / ".ssh/config").read_text(), before)
    # The server has forgotten nothing, so this is a login with the key.
    t = Terminal(home, "key", "add", "-i", home / "keys/k", "web1").expect("[new]: ").send("1\r").expect("The key works").expect("(yes/no): ").send("yes\r")
    t.end(0)
    equal((home / ".ssh/config").read_text(), before + f"\n\n# The key of {me}@web1, from bssh\nMatch originalhost web1 user {me}\n    IdentityFile ~/keys/k\n")
    equal(run(home, "web1", "echo in"), ("in\n", "", 0))
    # And not a second time.
    t = Terminal(home, "key", "add", "-i", home / "keys/k", "web1").expect("[new]: ").send("1\r").expect("The key works")
    equal("yes/no" in t.end(0), False)
    # With IdentitiesOnly not even a key of bssh's own is found by its name.
    (home / ".ssh/config").write_text(before + "\n    IdentitiesOnly yes\n")
    t = Terminal(home, "key", "add", "-i", home / "keys/k", "web1").expect("[new]: ").send("\r").expect("for none: ").send("\r").expect("The key works").expect("(yes/no): ").send("yes\r")
    t.end(0)
    equal(run(home, "web1", "echo in"), ("in\n", "", 0))


if __name__ == "__main__":  # client/vault.py uses the helpers above.
    main(lambda: None)
