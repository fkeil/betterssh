#!/usr/bin/env python3
"""The client with bssh's own protocol, against the native mode of client/testserver and a network that misbehaves: client/native.py [PATTERN]

See rig.py."""
import random
from rig import *


WINDOWS = "FAR_PORT" in os.environ
numbers = itertools.count()


def server(*more):
    """Settings are those of testserver/native.blood."""
    return with_port_file(f"native{next(numbers)}", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", *more])


def home_for(*ports, **more):
    return new_home(ports or None, **more)


def begin(home, *args, input=None, env={}):
    """A command that goes on while the test does something to the network."""
    file = None if input is None else open(input, "rb")
    p = subprocess.Popen([bssh, *map(str, args)], stdin=file or subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home, **env), cwd=home, start_new_session=True, bufsize=0)
    started.append(p)
    if file is None:
        p.stdin.close()
        p.stdin = None
    return p


def finish(p, seconds=40):
    try:
        out, err = p.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        p.kill()
        raise Wrong(f"it did not end:\n{shorter(p.communicate()[1].decode())}") from None
    return out, err.decode(errors="replace"), p.returncode


def digest(data):
    return hashlib.sha256(data).hexdigest()


# --- the choice of the protocol, the host key, the login ---


@case
def command():
    home = home_for(good)
    for _ in range(2):  # The second time the client knows what the server speaks.
        equal(run(home, "-p", good, "127.0.0.1", "cat; echo err >&2; exit 3", input=b"in\n"), ("in\n", "err\n", 3))
    equal(run(home, "-p", good, "127.0.0.1", "kill -9 $$")[2], 255)
    equal(run(home, "-p", good, "-oSetEnv=A=\"it's x\"", "127.0.0.1", "echo $A")[0], "it's x\n")
    equal(run(home, "-p", good, "-s", "127.0.0.1", "echo sub")[0], "sub\n")
    equal(run(home, "-n", "-p", good, "127.0.0.1", "cat", input=b"in")[0], "")


def natives(home):
    f = home / ".cache/bssh/native_hosts"
    return f.read_text() if f.exists() else ""


@case
def which_protocol_a_host_speaks():
    """protocol.md section 3.3."""
    where = [good]
    seen = []

    def go(c, n):
        with socket.create_connection(("127.0.0.1", where[0])) as d:
            seen.append(b"")
            for a, b in ((c, d), (d, c)):
                threading.Thread(target=pass_on, args=(a, b, a is c), daemon=True).start()
            while True:
                time.sleep(1)

    def pass_on(a, b, up):
        with contextlib.suppress(OSError):
            while data := a.recv(65536):
                if up:
                    seen[-1] += data
                b.sendall(data)
            b.shutdown(socket.SHUT_WR)

    port, count = raw_server(go)
    home = home_for(port)
    ask = lambda *o: run(home, *o, "-p", port, "127.0.0.1", "echo in")
    equal(ask(), ("in\n", "", 0))
    equal((len(count), natives(home)), (1, line_for(port)), "the first time")
    equal(ask(), ("in\n", "", 0))
    equal((len(count), natives(home)), (2, line_for(port)), "the second time")
    # The host is an ordinary one now. That costs one connection, is said once, and is forgotten.
    where[0] = plain
    out, err, code = ask()
    equal((out, code, len(count), natives(home)), ("in\n", 0, 4, ""), err)
    has(err, "now it speaks ordinary SSH only")
    equal(ask(), ("in\n", "", 0))
    equal(len(count), 5)
    # Whoever wants no list of hosts gets none of this kind either.
    where[0] = good
    equal(ask("-oUserKnownHostsFile=/dev/null", "-oStrictHostKeyChecking=no")[0], "in\n")
    equal(natives(home), "")
    equal(ask("-oHashKnownHosts=yes")[0], "in\n")
    equal((natives(home)[:3], stat.S_IMODE((home / ".cache/bssh").stat().st_mode)), ("|1|", 0o700))


@case
def the_list_of_native_hosts():
    """It is only for speed, so whatever is wrong with it, the login works, and nothing but bssh's own file is changed."""

    def there():
        home = home_for(good)
        (home / ".cache/bssh").mkdir(parents=True, mode=0o700)
        return home, home / ".cache/bssh/native_hosts"

    def ask(home, notes=""):
        out, err, code = run(home, "-v", "-p", good, "127.0.0.1", "echo in", timeout=20 if WINDOWS else 5)  # The VM is busy when all cases begin.
        equal((out, code), ("in\n", 0), err)
        equal("is not used" in err, bool(notes), err)

    mine = line_for(good)
    # Not a plain file: something others may write to, a pipe, a link, a link to nothing.
    home, file = there()
    file.write_text("")
    file.chmod(0o666)
    ask(home, "open file")
    equal(file.read_text(), "")
    if not WINDOWS:  # far.py carries plain files only.
        home, file = there()
        os.mkfifo(file, 0o600)
        ask(home, "pipe")
        home, file = there()
        (home / "target").write_text("mine\n")
        file.symlink_to(home / "target")
        ask(home, "link")
        equal((home / "target").read_text(), "mine\n")
        home, file = there()
        file.symlink_to(home / "target")
        ask(home, "link to nothing")
        equal((home / "target").exists(), False)
        home, file = there()
        file.parent.chmod(0o777)
        ask(home, "open directory")
        equal(file.exists(), False)
        # Somebody keeps the whole cache elsewhere.
        home = home_for(good)
        (home / "elsewhere").mkdir()
        (home / ".cache").symlink_to(home / "elsewhere")
        ask(home)
        ask(home)
        equal((home / "elsewhere/bssh/native_hosts").read_text(), mine)
    # Too long: the later half of what is read stays, and it grows again from there.
    home, file = there()
    other = "".join(f"host{i} {mine.split(' ', 1)[1]}" for i in range(15000))
    file.write_text(other)
    file.chmod(0o600)
    equal(len(other) > 1048576, True)
    ask(home)
    text = file.read_text()
    equal((text.endswith(mine), text[:-len(mine)] in other, 400_000 < len(text) < 600_000, stat.S_IMODE(file.stat().st_mode)), (True, True, True, 0o600))
    ask(home)
    equal(file.read_text() == text, True, "the second time")


@case
def no_way_back_to_ordinary_ssh():
    """Once a server has offered the native protocol, nothing but that will do in this run."""

    def once(what):
        def go(c, n):
            c.sendall(b"SSH-2.0-bssh_0.1 native=1\r\n")
            what(c)
            c.close()

        return raw_server(go)

    def swallow(c):
        c.recv(65536)

    for what in (swallow, lambda c: (swallow(c), c.sendall(b"\0" * 5000)), lambda c: (swallow(c), c.sendall(os.urandom(5000)))):
        port, count = once(what)
        out, err, code = run(home_for(port), "-p", port, "127.0.0.1", "echo in")
        equal((out, code, len(count)), ("", 255, 1), err)
        has(err, f"[127.0.0.1]:{port}")
    # An attacker takes the offer away. The server's signature covers what it really sent.
    both = with_port_file("both", [drive, "server", f"hostkey={dir}/host-ed25519", f"authorized={dir}/authorized", "port=PORT"])
    equal(run(home_for(both), "-p", middleman(lambda up, data: data, plain), "-oStrictHostKeyChecking=no", "127.0.0.1", "echo in")[0], "in\n")
    port = middleman(lambda up, data: data if up else data.replace(b" native=1", b""), both)
    out, err, code = run(home_for(port), "-p", port, "127.0.0.1", "echo in")
    equal((out, code), ("", 255), err)
    has(err, "did not prove that it has its host key")
    # Or adds it to an ordinary server.
    port = middleman(lambda up, data: data if up else re.sub(rb"^(SSH-2.0-[^\r]*)", rb"\1 native=1", data, count=1), plain)
    out, err, code = run(home_for(port), "-p", port, "127.0.0.1", "echo in")
    equal((out, code), ("", 255), err)


def middleman(change, target=None):
    """Sees and changes everything."""

    def go(c, n):
        d = socket.create_connection(("127.0.0.1", target or good))

        def pass_on(a, b, up):
            with contextlib.suppress(OSError):
                while data := a.recv(65536):
                    b.sendall(change(up, data))
                b.shutdown(socket.SHUT_WR)

        threading.Thread(target=pass_on, args=(c, d, True), daemon=True).start()
        pass_on(d, c, False)

    return raw_server(go)[0]


@case
def the_offer_is_gone_after_the_question():
    port, count = relay(lambda n: good if n == 1 else plain)
    t = Terminal(home_for(), "-p", port, "127.0.0.1", "echo in").expect("(yes/no/[fingerprint])? ").send("yes\r")
    t.expect(f"[127.0.0.1]:{port} offered bssh's own protocol a moment ago, and now it does not. Somebody may be in between").end(255)
    equal(len(count), 2)


@case
def nothing_to_offer():
    """Lists that leave nothing for bssh's own protocol: the user reads what is missing, and the server gets no broken hello."""
    for option, what in ("Ciphers=aes256-ctr", "cipher"), ("KexAlgorithms=ecdh-sha2-nistp256", "key exchange method"), ("HostKeyAlgorithms=rsa-sha2-256", "host key type"):
        net = Net(good)
        p = begin(home_for(net.port), "-o", option, "-p", net.port, "127.0.0.1", "echo hi")
        equal(finish(p), (b"", f"Unable to negotiate with [127.0.0.1]:{net.port}: no matching {what} found for bssh's own protocol\n", 255), option)


@case
def unknown_and_changed_hosts():
    port, count = relay(lambda n: good)
    home = home_for()
    t = Terminal(home, "-p", port, "127.0.0.1", "echo in")
    t.expect("can't be established").expect(prints["ed25519"]).expect("(yes/no/[fingerprint])? ").send("yes\r").expect("Permanently added").expect("in").end(0)
    equal((len(count), (home / ".ssh/known_hosts").read_text()), (2, line_for(port)))
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))
    home = home_for()
    has(Terminal(home, "-p", good, "127.0.0.1", "echo in").expect("])? ").send("no\r").end(255), "Host key verification failed.")
    equal((home / ".ssh/known_hosts").exists() or natives(home) != "", False)
    has(run(home, "-p", good, "127.0.0.1", "echo in")[1], "nobody to ask")
    equal(run(home, "-oStrictHostKeyChecking=accept-new", "-p", good, "127.0.0.1", "echo in")[0], "in\n")
    # Another key than the recorded one, of the same kind and of another kind.
    for kind in ("other", "ecdsa"):
        home = new_home()
        (home / ".ssh/known_hosts").write_text(line_for(good, kind))
        out, err, code = run(home, "-p", good, "127.0.0.1", "echo in")
        equal((out, code), ("", 255))
        has(err, "IDENTIFICATION HAS CHANGED" if kind == "other" else "no common algorithm")
    # Another key after the question than before it.
    port, _ = relay(lambda n: good if n == 1 else stranger)
    has(Terminal(home_for(), "-p", port, "127.0.0.1", "echo in").expect("])? ").send("yes\r").end(255), "another host key than the one you accepted")
    # A host that cannot prove its key is not worth a question.
    bad = server("bad=sign")
    out = Terminal(home_for(), "-p", bad, "127.0.0.1", "echo in").end(255)
    equal("(yes/no" in out, False, out)
    equal(run(home_for(bad), "-p", bad, "127.0.0.1", "echo in")[2], 255)


@case
def logins():
    for kind in ("ecdsa", "rsa"):
        equal(run(home_for(good, key=kind), "-p", good, "127.0.0.1", "echo in")[0], "in\n", kind)
    home = home_for(good, key="stranger")
    (home / ".ssh/id_stranger").rename(home / ".ssh/id_ed25519")
    out, err, code = run(home, "-p", good, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, "Permission denied (publickey).")
    # With an agent, behind a passphrase, and with a password and a code.
    agent = sh("ssh-agent", "-a", dir / "agent-n", env={**home_env(dir / "home")})
    started.append(Pid(int(re.search(r"PID=(\d+)", agent)[1])))
    sh("ssh-add", dir / "user-ed25519", env={**home_env(dir / "home"), "SSH_AUTH_SOCK": str(dir / "agent-n")})
    equal(run(home_for(good, key=None), "-p", good, "127.0.0.1", "echo in", env={"SSH_AUTH_SOCK": str(dir / "agent-n")})[0], "in\n")
    Terminal(home_for(good, key=None), "-i", dir / "user-ed25519-locked", "-p", good, "127.0.0.1", "echo in").expect("passphrase").send("secret words\r").expect("in").end(0)
    port = server("password=right answer", "code=123456789012", "failed=2")
    home = home_for(port, key=None)
    t = Terminal(home, "-p", port, "127.0.0.1", "echo in").expect("password: ").send("wrong\r").expect("try again").expect("password: ").send("right answer\r")
    has(t.expect("Verification code: ").send("123456789012\r").expect("in").end(0), "One more thing")
    clean(t.out.decode())
    t = Terminal(home, "-p", port, "127.0.0.1", "echo in")
    for _ in range(3):
        t.expect("password: ").send("wrong\r")
    has(t.end(255), "Permission denied (")
    out, err, code = run(home, "-oBatchMode=yes", "-p", port, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, "Permission denied (")


class Pid:
    """So that the run ends a process that is not its child's."""

    def __init__(self, pid):
        self.pid = pid

    def poll(self):
        return None

    def terminate(self):
        os.kill(self.pid, signal.SIGTERM)


# --- sessions ---


@case
def terminal():
    home = home_for(good)
    t = Terminal(home, "-p", good, "127.0.0.1").expect("$ ").send("stty size; echo $TERM\r").expect("30 100").expect("xterm-test").expect("$ ")
    t.resize(40, 120)
    time.sleep(0.2)
    t.send("stty size\r").expect("40 120").expect("$ ").send("sleep 9\r")
    time.sleep(0.2)
    t.send("\x03").expect("$ ").send("exit 4\r").expect("Connection to 127.0.0.1 closed.").end(4)
    t = Terminal(home, "-p", good, "127.0.0.1").expect("$ ").send("~?").expect("terminate connection").send("\r~.")
    begun = time.time()
    t.end(255)
    equal(time.time() - begun < 1.5, True, "a goodbye takes long")
    equal(run(home, "-tt", "-p", good, "127.0.0.1", "test -t 0 && echo yes", input=b"")[0], "yes\r\n")


@case
def forwards():
    home = home_for(good)
    data = os.urandom(3000000)
    port, _ = raw_server(lambda c, n: (c.sendall(data), c.shutdown(socket.SHUT_WR), [None for _ in iter(lambda: c.recv(65536), b"")], c.close()))
    own = free_port()
    nobody = free_port()
    p = begin(home, "-N", "-L", f"{own}:127.0.0.1:{port}", "-L", f"{nobody}:127.0.0.1:1", "-p", good, "127.0.0.1")
    wait_for(lambda: listens(own), "the listener")

    def fetch(_):
        with socket.create_connection(("127.0.0.1", own)) as s:
            s.shutdown(socket.SHUT_WR)
            return b"".join(iter(lambda: s.recv(65536), b""))

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        got = [digest(x) == digest(data) for x in pool.map(fetch, range(8))]
    if got != [True] * 8:
        p.terminate()
        raise Wrong(f"{got}\n{finish(p)[1]}")
    with socket.create_connection(("127.0.0.1", nobody)) as s, contextlib.suppress(OSError):
        equal(s.recv(10), b"")
    p.terminate()
    _, err, _ = finish(p)
    has(err, "a forwarded connection was refused: connect failed")
    clean(err)
    equal(run(home, "-W", f"127.0.0.1:{port}", "-p", good, "127.0.0.1", text=False)[0], data)


# --- lost connections ---


@case
def every_byte_once_through_many_cuts():
    """Few cuts for each, because the client waits longer from time to time, but many clients."""
    sent = dir / "sent"
    sent.write_bytes(os.urandom(12000000))
    slow = "import sys,time\nwhile d:=sys.stdin.buffer.read(60000): sys.stdout.buffer.write(d); sys.stdout.buffer.flush(); time.sleep(0.01)"

    def one(n):
        net = Net(server())
        p = begin(home_for(net.port), "-p", net.port, "127.0.0.1", f"echo up >&2; python3 -c '{slow}'; echo end >&2; exit 5", input=sent)
        equal(p.stderr.read(3), b"up\n")
        out = b""
        # Each time in the middle: something has come since the last cut, and there is more in both directions.
        for part in (1_100_000, 2_900_000, 1_300_000, 2_100_000):
            part += 137_000 * n
            while part > 0:
                assert (got := p.stdout.read(min(part, 65536))), f"it ended after {len(out)} bytes: {finish(p)[1:]}"
                out += got
                part -= len(got)
            net.cut()
        rest, err, code = finish(p)
        return digest(out + rest), err, code

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for got in pool.map(one, range(4)):
            equal(got, (digest(sent.read_bytes()), "end\n", 5))


@case
def compressed_output():
    """With -C the program gets less over the line, and shows the same."""
    home = home_for(good)
    loud = "for i in $(seq 1 3000); do printf '\\033[%d;%dH\\033[1;3%dm%5d\\033[0m     line %d of all of them \\342\\224\\200\\342\\224\\200\\r\\n' $((i % 40 + 1)) $((i % 9 + 1)) $((i % 8)) $i $i; done"
    plain, err, code = run(home, "-v", "-p", good, "127.0.0.1", loud)
    equal((code, len(plain) > 100000, "comes compressed" in err), (0, True, False), err)
    packed, err, code = run(home, "-v", "-C", "-p", good, "127.0.0.1", loud)
    equal((code, digest(packed.encode()) == digest(plain.encode())), (0, True), err)
    if "what programs write comes compressed" not in err:
        raise Wrong(f"not compressed:\n{shorter(err)}")


@case
def a_cut_at_any_moment():
    """The exit status, the end of the output and a short command are not lost when they fall into a cut."""

    def one(ms):
        net = Net(good)
        p = begin(home_for(net.port), "-p", net.port, "127.0.0.1", "echo first; sleep 0.3; echo last; exit 6")
        equal(p.stdout.read(6), b"first\n")
        time.sleep(ms / 1000)
        net.cut()
        out, err, code = finish(p)
        return ms, (b"first\n" + out, err, code)

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for ms, got in pool.map(one, range(0, 400, 20)):
            equal(got, (b"first\nlast\n", "", 6), f"cut after {ms} ms")


@case
def a_stalled_connection():
    """Nothing says that the connection is dead: a second one races it. One direction or both."""

    def script(ways):
        net = Net(good)
        p = begin(home_for(net.port), "-v", "-p", net.port, "127.0.0.1", "for i in $(seq 100); do echo $i; sleep 0.05; done; exit 7")
        equal(p.stdout.readline(), b"1\n")
        net.stall(*ways)
        begun = time.time()
        out, err, code = finish(p)
        equal((out.split(), code), ([b"%d" % i for i in range(2, 101)], 7), f"{ways}\n{err}")
        # Nothing is missing if only the way up is dead. Whoever only listens finds out with the next idle ping, which comes every 15 seconds.
        # The command takes 5 s, but on a busy machine it may still run by then.
        took = time.time() - begun
        equal((len(net.count) in ((1,) if ways == ("up",) and took < 9 else (1, 2) if ways == ("up",) else (2,)), took < 22), (True, True), f"{ways}: {took:.1f} s, {len(net.count)} connections\n{err}")

    def person(ways):
        for tries in range(6):  # It takes 1.6 s. On a busy machine some are later, and are told so then. A real mistake is there every time.
            net = Net(good)
            t = Terminal(home_for(net.port), "-p", net.port, "127.0.0.1").expect("$ ").send("echo o''ne\r").expect("one").expect("$ ")
            net.stall(*ways)
            begun = time.time()
            t.send("echo tw''o\r").expect("two").send("exit 3\r").end(3)
            equal(len(net.count), 2)
            if time.time() - begun < 3 and b"no answer" not in t.out:
                return
        raise Wrong(f"{ways}: {time.time() - begun:.1f} s\n{t.out}")

    ways = (("up", "down"), ("up",), ("down",))
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for f in [pool.submit(what, w) for what in (person, script) for w in ways]:
            f.result()


@case
def a_stall_after_a_slow_login():
    """What a login takes, on a slow way or a busy computer, says nothing about how long the answer to a key takes afterwards."""
    for tries in range(3):  # It takes 1.6 s, and took 9 s when the login still counted. On a busy machine some are later.
        net = Net(good, delay=0.5)
        t = Terminal(home_for(net.port), "-p", net.port, "127.0.0.1").expect("$ ", 20)
        net.delay = 0
        for _ in range(3):  # Some answers without the delay.
            t.send("echo o''ne\r").expect("one").expect("$ ")
        net.stall("up", "down")
        begun = time.time()
        t.send("echo tw''o\r").expect("two", 20)
        took = time.time() - begun
        t.send("exit 3\r").end(3)
        equal(len(net.count), 2)
        if took < 3:
            return
    raise Wrong(f"{took:.1f} s")


@case
def a_client_that_did_not_run():
    """The answer came while the client stood still. That is not the server's silence, and no reason for a second connection."""
    if WINDOWS:  # Nothing stops a program there from here.
        return
    net = Net(good, delay=0.15)
    t = Terminal(home_for(net.port), "-p", net.port, "127.0.0.1").expect("$ ")
    for _ in range(2):
        t.send("x")
        time.sleep(0.1)
        os.kill(t.p.pid, signal.SIGSTOP)
        time.sleep(3.5)
        os.kill(t.p.pid, signal.SIGCONT)
        t.expect("x")
    time.sleep(0.5)
    equal(len(net.count), 1)
    t.send("\x7f\x7fexit 3\r").end(3)


@case
def a_long_pause():
    """A terminal says what is going on, keeps what is typed, and takes its words back. A script is told nothing."""
    net = Net(good)
    home = home_for(net.port)
    p = begin(home, "-p", net.port, "127.0.0.1", "for i in $(seq 40); do echo $i; sleep 0.05; done; exit 3")
    t = Terminal(home, "-p", net.port, "127.0.0.1").expect("$ ")
    quick = Terminal(home, "-p", net.port, "127.0.0.1").expect("$ ")
    net.cut(closed=True)
    t.send("echo ty''ped\r")
    t.expect("no answer from 127.0.0.1 for 3 s").expect("for 4 s").expect("for 5 s")
    quick.expect("no answer").send("\r~.").expect("cannot be told").end(255)
    net.open()
    # The line says for a moment that the server is back, and then it is gone.
    # The console of Windows may paint what the shell wrote over the start of it at once.
    t.expect("answers again, after ", 20)
    if not WINDOWS:
        t.expect("echo ty''ped\r\n")
    t.expect("typed\r\n").expect("$ ").expect("\x1b[H\x1b[K" if WINDOWS else "\x1b[2K\x1b8")
    equal(t.out.count(b"for 4 s"), 1, "how often one second is told")
    t.send("stty size\r").expect("30 100").expect("$ ").send("exit 8\r").end(8)
    equal(finish(p), ("".join(f"{i}\n" for i in range(1, 41)).encode(), "", 3))
    # A pause that nobody notices is not worth a word.
    t = Terminal(home, "-p", net.port, "127.0.0.1").expect("$ ")
    net.cut()
    t.send("echo ty''ped\r").expect("typed").send("exit\r")
    equal("no answer" in t.end(0), False)


@case
def a_person_who_waits():
    """A key brings the next try forward. Keys that are held down do not make a storm of tries."""
    net = Net(good)
    t = Terminal(home_for(net.port), "-p", net.port, "127.0.0.1").expect("$ ")
    time.sleep(2.1)
    net.cut(closed=True)
    ticks = lambda: sum(map(int, pathlib.Path(f"/proc/{t.p.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13]))
    tries, begun, before = len(net.count), time.time(), ticks()
    while time.time() - begun < 9:
        t.send("x")
        time.sleep(0.02)
    equal(4 <= len(net.count) - tries <= 6, True, f"{len(net.count) - tries} tries in 9 s")
    equal(ticks() - before < 150, True, f"{ticks() - before} ticks of the processor")
    # By now a wait takes 8 s and more. Nobody types for a while, and then the network is back.
    time.sleep(2.5)
    tries = len(net.count)
    net.open()
    time.sleep(1)
    equal(len(net.count), tries, "tries without a key")
    begun = time.time()
    t.send("\x15echo ba''ck\r").expect("back\r\n")
    equal(time.time() - begun < 1.5, True, f"{time.time() - begun:.1f} s after the key")
    t.send("exit\r").end(0)


@case
def giving_up_and_idle_waiting():
    """Without a server the client waits without work, can be stopped, and ends when the server has given the session up."""
    port = server("resume=4")
    net = Net(port)
    home = home_for(net.port)
    waiting = begin(home, "-p", net.port, "127.0.0.1", "sleep 60")
    t = Terminal(home, "-p", net.port, "127.0.0.1").expect("$ ")
    stopped = begin(home, "-p", net.port, "127.0.0.1", "sleep 60")
    wait_for(lambda: len(net.links) == 3, "the connections")
    time.sleep(0.5)
    net.cut(closed=True)
    ticks = lambda p: sum(map(int, pathlib.Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13]))
    time.sleep(0.5)
    before = ticks(waiting)
    time.sleep(2.5)
    equal(ticks(waiting) - before <= 2, True, "processor time while nothing happens")
    begun = time.time()
    stopped.send_signal(signal.SIGTERM)
    finish(stopped)
    equal(time.time() - begun < 1, True, "a signal while there is no connection")
    out, err, code = finish(waiting)
    equal((out, code), (b"", 255), err)
    has(err, "was lost for so long that the server has ended the session")
    has(t.end(255), "ended the session")
    # The server is back, but it has forgotten everything.
    port = server("bad=forget")
    net = Net(port)
    home = home_for(net.port)
    p = begin(home, "-p", net.port, "127.0.0.1", "echo up; sleep 60")
    equal(p.stdout.readline(), b"up\n")
    net.cut()
    out, err, code = finish(p)
    equal((out, code), (b"", 255), err)
    has(err, "does not let this client back into the session: it has ended")
    # It did not even say that the command runs.
    net = Net(server("bad=silent"))
    p = begin(home_for(net.port), "-v", "-p", net.port, "127.0.0.1", "echo up")
    while b"Authenticated" not in (line := p.stderr.readline()):
        equal(line != b"", True, "the login")
    time.sleep(0.5)
    net.cut()
    out, err, code = finish(p)
    equal((out, code), (b"", 255), err)
    has(err, "nobody can tell whether the command was started")


@case
def lost_without_resume():
    """Only a command that the server has not confirmed is one that nobody knows about."""
    unsure = "nobody can tell whether the command was started"

    def go(which):
        net = Net(server("resume=0", *(["bad=silent"] if which == "silent" else [])))
        home = home_for(net.port)
        own = free_port()
        more = {"runs": ["echo go; sleep 60"], "silent": ["echo go"], "forward": []}[which]
        p = begin(home, *(["-N", "-L", f"{own}:127.0.0.1:{good}"] if which == "forward" else []), "-v", "-p", net.port, "127.0.0.1", *more)
        if which == "runs":
            equal(p.stdout.readline(), b"go\n")
        elif which == "silent":
            while (line := p.stderr.readline()) and b"Authenticated" not in line:
                pass
            time.sleep(1)
        else:
            wait_for(lambda: listens(own), "the listener")
            with socket.create_connection(("127.0.0.1", own)) as s:
                has(s.recv(100).decode(errors="replace"), "SSH-2.0-")
                net.cut()
        net.cut()
        out, err, code = finish(p)
        equal((out, code), (b"", 255), err)
        equal((unsure in err, "this server does not keep a session" in err), (which == "silent", which != "silent"), f"{which}: {err}")

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(go, ("runs", "silent", "forward")))


def lines(n):
    """n numbered lines of 100 bytes, as they are typed."""
    return b"".join(b"%099d\r" % i for i in range(n))


@case
def a_paste_during_a_pause():
    """What fits comes whole. Of what does not, the server gets whole lines from the start, and nothing after a hole."""
    # The console of Windows passes on about 7 KB of a paste per second, whoever reads it, so there only what fits.
    fits = 300 if WINDOWS else 30000

    def go(size, jump=False):
        net = Net(plain if jump else good)
        home = home_for(net.port, good)
        file = home / "got"
        way = ("-J", f"127.0.0.1:{net.port}", "-p", good) if jump else ("-p", net.port)
        t = Terminal(home, *way, "-tt", "127.0.0.1", f"stty raw -echo; echo go; exec cat >{file}").expect("go")
        net.cut(closed=True)
        paste = lines(size)
        t.paste(paste)
        if size > 41944:
            t.expect("From here on it is dropped", 20)
        if size > 100000:  # Nobody opens the network again.
            t.send("\r~.").expect("cannot be told").end(255, 3)
            return
        net.open()
        if size > 41944:
            t.expect("goes to 127.0.0.1 again", 40)
        t.send("last\r")
        wait_for(lambda: file.exists() and file.read_bytes().endswith(b"last\r"), "the last line", 30)
        got = file.read_bytes()[:-5]
        equal((paste.startswith(got), len(got) % 100, len(got) > min(len(paste) - 1, 4_000_000)), (True, 0, True), f"{len(got)} of {len(paste)}")
        t.send("\r~.").end(255)

    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        list(pool.map(go, *(((fits, fits), (False, True)) if WINDOWS else ((fits, 60000, 110000, 60000, 110000), (False, False, False, True, True)))))


@case
def a_paste_through_cuts():
    """Nothing of it is lost, doubled or out of its place, wherever in it the connection is cut."""

    def go(closed, jump):
        net = Net(plain if jump else good)
        home = home_for(net.port, good)
        file = home / "got"
        way = ("-J", f"127.0.0.1:{net.port}", "-p", good) if jump else ("-p", net.port)
        t = Terminal(home, *way, "-tt", "127.0.0.1", f"stty raw -echo; echo go; exec cat >{file}").expect("go")
        paste = lines(300 if WINDOWS else 20000)
        pieces = 4 if WINDOWS else 6  # bssh waits longer after each connection that was lost at once.
        for i in range(pieces):
            t.paste(paste[len(paste) * i // pieces:len(paste) * (i + 1) // pieces])
            time.sleep(random.random() / 2)
            net.cut(closed)
            if closed:
                time.sleep(0.5)
                net.open()
            # Until something of the piece is there: the console of Windows needs a while.
            wait_for(lambda: file.stat().st_size > len(paste) * i // pieces, f"piece {i}")
        t.send("last\r")
        wait_for(lambda: file.read_bytes().endswith(b"last\r"), "the last line")
        equal(file.read_bytes() == paste + b"last\r", True, f"{file.stat().st_size} of {len(paste) + 5} bytes")
        equal(len(net.count) > pieces // 2, True, "connections")
        t.send("\r~.").end(255)

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(go, (False, True, False, True), (False, False, True, True)))


@case
def a_paste_that_goes_on():
    """The connection is good, but the program does not read for a while, and is there again in the middle of the paste."""
    if WINDOWS:  # The console there would need half an hour for so much: 7 KB per second.
        return
    home = home_for(good)
    file = home / "got"
    t = Terminal(home, "-p", good, "-tt", "127.0.0.1", f"stty raw -echo; echo go; until [ -e {home}/gate ]; do sleep 0.05; done; exec cat >{file}").expect("go")
    paste = lines(115000)
    t.paste(paste[:8_500_000])
    t.expect("From here on it is dropped", 20)
    (home / "gate").touch()
    for at in range(8_500_000, len(paste), 100_000):
        t.paste(paste[at:at + 100_000])
        time.sleep(0.08)
    t.expect("goes to 127.0.0.1 again", 20).send("last\r")
    wait_for(lambda: file.read_bytes().endswith(b"last\r"), "the last line", 20)
    got = file.read_bytes()[:-5]
    equal((paste.startswith(got), len(got) % 100), (True, 0), f"{len(got)} of {len(paste)}")
    t.send("\r~.").end(255)


@case
def a_file_is_no_paste():
    """With -tt as well: a program that writes to a pipe waits, and nothing is lost."""
    net = Net(good)
    data = os.urandom(8_000_000).replace(b"~", b"-")
    home = home_for(net.port)
    argv = [bssh, "-tt", "-p", str(net.port), "127.0.0.1", f"stty raw -echo; echo go; head -c {len(data)} | sha256sum"]
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home), cwd=home, start_new_session=True, bufsize=0)
    started.append(p)
    # Before that the terminal there would change what it gets.
    equal(p.stdout.readline(), b"go\n")
    threading.Timer(0.1, lambda: net.cut(closed=True)).start()
    threading.Timer(2, net.open).start()
    out, err = p.communicate(data, timeout=40)
    equal(out.split()[0].decode(), digest(data), err.decode())


@case
def a_question_while_somebody_types():
    """A jump host wants an answer in the middle of a session. What is typed until the question is there is for the shell."""

    def go(jump, question, answer):
        a, b = Net(jump), Net(good)
        home = home_for(a.port, b.port)
        t = Terminal(home, "-J", f"127.0.0.1:{a.port}", "-p", b.port, "127.0.0.1").expect(question).send(answer + "\r").expect("$ ")
        first, *words = ("echo ", "typ", "ed$((1", "+1)", ")") * 2
        # Somebody is typing already when it is cut.
        t.send(first).expect(first)
        a.cut()
        # A question that is not typed at comes well within this time.
        for word in words:
            t.send(word)
            time.sleep(0.3)
        while t.more(0):
            pass
        equal(question in t.out[t.at:].decode(), False, f"a question in the middle of a word:\n{t.out[t.at:]}")
        t.expect(f"({me}@127.0.0.1) {question}")
        time.sleep(0.2)
        t.send(answer + "\r")
        # The answer was right the first time, and the shell has every key.
        t.send("\r").expect("typed2echo typed2").expect("\r\n$")
        # A Windows console paints the usual page again when it comes back from the other one.
        equal(t.out.decode().count(question) in ((2, 3) if WINDOWS else (2,)), True, t.out.decode())
        t.send("exit 3\r").end(3)

    # It knows no keys.
    asks = with_port_file("jump-types", [drive, "server", f"hostkey={dir}/host-ed25519", "authorized=/dev/null", "port=PORT", "version=SSH-2.0-drive", "password=open"])
    second = dialog_server("jump-code", "password=x", "code=123456789012", "second=yes")
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        list(pool.map(go, (asks, second), ("Password: ", "Verification code: "), ("open", "123456789012")))


@case
def the_end_does_not_take_long():
    """Also while the server is still sending, and with a connection inside another one."""
    inner = server()
    home = home_for(good, inner)

    def ended(_):
        notes = pathlib.Path(tempfile.mkdtemp(dir=dir)) / "notes"
        p = begin(home, "-p", good, "127.0.0.1", "yes", env={"FAR_NOTES": str(notes)})
        p.stdout.read(100000)
        rest = threading.Thread(target=lambda: [None for _ in iter(lambda: p.stdout.read(65536), b"")])
        rest.start()
        time.sleep(0.2)
        begun = time.time()
        p.send_signal(signal.SIGTERM)
        p.wait(10)
        took = time.time() - begun
        rest.join()
        # The way to the VM and back takes its time, too. This is how long bssh.exe itself went on.
        return int(notes.read_text()) / 1000 if WINDOWS else took

    def through_another(_):
        p = begin(home, "-J", f"127.0.0.1:{good}", "-p", inner, "127.0.0.1", "echo in")
        equal(p.stdout.readline(), b"in\n")
        # The two logins may take longer than that on a busy machine.
        begun = time.time()
        p.wait(10)
        return time.time() - begun

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for way in (ended, through_another):
            took = sorted(pool.map(way, range(16)))
            equal(took[-1] < 1.5, True, f"{way.__name__}: {took}")


@case
def output_that_is_lost():
    lost_output(home_for(good), good)


@case
def another_host_at_the_reconnect():
    """It gets nothing, and the session goes on once the right one is back."""
    net = Net(good)
    home = home_for(net.port)
    p = begin(home, "-v", "-p", net.port, "127.0.0.1", "for i in $(seq 60); do echo $i; sleep 0.05; done; exit 9")
    equal(p.stdout.readline(), b"1\n")
    # On a busy machine the client may already be on its second connection. All of them are cut.
    net.target = stranger
    net.cut()
    try:
        wait_for(lambda: len(net.count) >= 4, "some tries", 20)
    except Wrong as e:
        raise Wrong(f"{e}: {len(net.count)}\n{finish(p)}") from None
    net.target = good
    out, err, code = finish(p)
    equal((out.split(), code), ([b"%d" % i for i in range(2, 61)], 9), err)
    equal(err.count("another host key answers"), 1, err)


@case
def sleep_and_wake():
    """A stopped client is what a sleeping computer is for the server."""
    net = Net(good)
    home = home_for(net.port)
    p = begin(home, "-p", net.port, "127.0.0.1", "for i in $(seq 60); do echo $i; sleep 0.05; done; exit 9")
    equal(p.stdout.readline(), b"1\n")
    p.send_signal(signal.SIGSTOP)
    time.sleep(1)
    net.cut()
    time.sleep(1)
    p.send_signal(signal.SIGCONT)
    out, err, code = finish(p)
    equal((out.split(), err, code), ([b"%d" % i for i in range(2, 61)], "", 9))


@case
def names_at_the_reconnect():
    """Nobody waits for the name server. The server's last address goes on being tried, and a new one gets its chance."""
    if WINDOWS:  # The names come from a library that is loaded with LD_PRELOAD.
        return

    def go(jump, what):
        net = Net(plain if jump else good)
        port = net.port
        if what == "silent":
            # Takes one connection, and then its queue is full: it does not even refuse.
            deaf = socket.create_server(("127.0.0.1", 0), backlog=0)
            port = deaf.getsockname()[1]
            threading.Thread(target=lambda: net.carry(deaf.accept()[0], 1), daemon=True).start()
        home = home_for(good)
        with (home / ".ssh/known_hosts").open("a") as f:
            f.write(line_for(port, name=f"[server.test]:{port}"))
        file = home / "names"
        file.write_text("0 127.0.0.1")
        way = ("-J", f"server.test:{port}", "-p", good, "127.0.0.1") if jump else ("-p", port, "server.test")
        p = begin(home, "-v", *way, "echo go; sleep 1; echo end; exit 3", env={"LD_PRELOAD": names, "NAMES": str(file)})
        equal(p.stdout.readline(), b"go\n")
        file.write_text({"slow": "30 127.0.0.1", "none": "0 -", "moved": "0 127.0.0.2", "silent": "1 127.0.0.2"}[what])
        if what == "silent":
            full = [socket.socket() for _ in range(3)]
            for c in full:
                c.setblocking(False)
                c.connect_ex(("127.0.0.1", port))
        new = Net(net.target, at=("127.0.0.2", port)) if what in ("moved", "silent") else None
        begun = time.time()
        net.cut(closed=what in ("moved", "silent"))
        out, err, code = finish(p)
        equal((out, code), (b"end\n", 3), f"{what}: {err}")
        equal(time.time() - begun < 8, True, f"{what}: {time.time() - begun:.1f} s\n{err}")
        equal(new is None or len(new.count) > 0, True, what)

    # Refused or silent, the old address is no use any more in the last two.
    ways = [(jump, what) for jump in (False, True) for what in ("slow", "none", "moved", "silent")]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for f in [pool.submit(go, *w) for w in ways]:
            f.result()


@case
def few_channels():
    """What the server does not allow is not asked for: more connections wait, and without any hope they are told."""
    port, own = server("channels=4"), free_port()
    echo, _ = raw_server(lambda c, n: ([c.sendall(data) for data in iter(lambda: c.recv(1000), b"")], c.close()))
    home = home_for(port, one := server("channels=1"))
    p = begin(home, "-L", f"127.0.0.1:{own}:127.0.0.1:{echo}", "-p", port, "127.0.0.1", "echo go; sleep 30")
    equal(p.stdout.readline(), b"go\n")

    def talk(s, seconds):
        s.settimeout(seconds)
        s.sendall(b"x")
        try:
            return s.recv(1)
        except TimeoutError:
            return None

    many = [wait_for(lambda: connect(own), "the listener") for _ in range(6)]
    equal([talk(s, 5) for s in many[:3]] + [talk(s, 0.4) for s in many[3:]], [b"x"] * 3 + [None] * 3, "six at once")
    many[0].close()
    many[1].close()
    many[3].settimeout(5)
    many[4].settimeout(5)
    equal((many[3].recv(1), many[4].recv(1), talk(many[5], 0.4), talk(many[2], 5)), (b"x", b"x", None, b"x"), "after the end of two")
    p.terminate()
    equal(finish(p)[1:], ("", 255))
    # The session has the only one.
    own = free_port()
    p = begin(home, "-L", f"127.0.0.1:{own}:127.0.0.1:{echo}", "-p", one, "127.0.0.1", "echo go; sleep 30")
    equal(p.stdout.readline(), b"go\n")
    with contextlib.suppress(ConnectionResetError):
        with wait_for(lambda: connect(own), "the listener") as s:
            equal(talk(s, 5), b"")
    p.terminate()
    has(finish(p)[1], "the server allows only 1 at a time, and the session counts")


@case
def forwards_through_cuts():
    net = Net(good)
    home = home_for(net.port)
    data = os.urandom(10000000)

    def slowly(c, n):
        for i in range(0, len(data), 500000):
            c.sendall(data[i:i + 500000])
            time.sleep(0.05)
        c.shutdown(socket.SHUT_WR)
        while c.recv(65536):
            pass
        c.close()

    port, _ = raw_server(slowly)
    own = free_port()
    p = begin(home, "-L", f"{own}:127.0.0.1:{port}", "-p", net.port, "127.0.0.1", "sleep 30")
    wait_for(lambda: listens(own), "the listener")
    with socket.create_connection(("127.0.0.1", own)) as s:
        got, begun, cuts = b"", time.time(), 0
        while piece := s.recv(65536):
            got += piece
            if cuts < 3 and time.time() - begun > 0.5 * (cuts + 1) and net.links:
                net.cut()
                cuts += 1
    equal((digest(got), cuts), (digest(data), 3), f"{len(got)} bytes")
    p.terminate()
    finish(p)


@case
def detach():
    """The program goes on without the client. What was typed before goes first, also over a lost connection."""
    net, own = Net(good), free_port()
    home = home_for(net.port, plain)
    done = home / "done"
    # far.py takes a path in what is typed for one there, but this one is for the server's shell.
    typed = lambda path: str(path).replace("/", "/''", 1)
    t = Terminal(home, "-L", f"{own}:127.0.0.1:{good}", "-p", net.port, "127.0.0.1").expect("$ ")
    t.send("~?").expect("~d   - detach").send("\r")
    with wait_for(lambda: connect(own), "the listener") as s:
        s.settimeout(10)
        has(s.recv(100).decode(errors="replace"), "SSH-2.0-")
        t.send(f"sleep 1.5; stty size > {typed(done)}\r~d").expect("for up to 60 minutes").expect("The forwarded connection ends").expect("press ~d again")
        equal(t.p.poll(), None)
        t.send("~d").expect("Detached. The session on 127.0.0.1 goes on").expect(f"bssh attach -p {net.port} ").end(0)
        equal(s.recv(100), b"")
    equal(done.exists(), False)
    wait_for(lambda: done.exists() and done.read_text() == "30 100\n", "the program")
    equal(len(net.count), 1, "connections")
    # Without a connection it waits for the next one.
    t = Terminal(home, "-p", net.port, "127.0.0.1").expect("$ ")
    net.cut(closed=True)
    second = home / "second"
    t.send(f"echo $((6*7)) > {typed(second)}\r~d").expect("press ~d again").send(f"~decho no > {typed(second)}\r").expect("detaches as soon as 127.0.0.1 answers")
    time.sleep(0.5)
    net.open()
    t.expect("Detached.", 20).end(0)
    wait_for(second.exists, "what was typed before")
    time.sleep(0.3)
    equal(second.read_text(), "42\n")
    # It is an ordinary key where nothing would go on.
    for port in (plain, server("resume=0")):
        (home / ".ssh/known_hosts").open("a").write(line_for(port))
        t = Terminal(home, "-tt", "-p", port, "127.0.0.1", "stty -echo; echo go; exec cat").expect("go\r\n").send("~?").expect("Supported escape sequences")
        equal("detach" in t.out.decode(errors="replace"), False)
        t.send("\r~dx\r").expect("~dx").send("~.").end(255)


@case
def no_room_for_the_login():
    """The server says so after a good login. bssh does not log in again by itself, not even at a jump host (protocol.md 11.3)."""
    busy = server("bad=busy")
    net = Net(busy)
    out, err, code = run(home_for(net.port), "-p", net.port, "127.0.0.1", "echo in")
    equal((out, code, len(net.count)), ("", 255, 1), err)
    has(err, "too many connections of this account")
    net = Net(good)
    p = begin(home_for(net.port, good), "-J", f"127.0.0.1:{net.port}", "-p", good, "127.0.0.1", "echo go; sleep 60")
    equal(p.stdout.readline(), b"go\n")
    net.target = busy  # The jump host was started again, and is full now.
    net.cut()
    out, err, code = finish(p)
    equal((out, code), (b"", 255), err)
    has(err, "too many connections of this account")
    equal(len(net.count) <= 3, True, f"{len(net.count)} connections")


@case
def only_forwards_and_a_cut():
    """With -N there is a session only as long as something is open."""
    echo, _ = raw_server(lambda c, n: ([c.sendall(data) for data in iter(lambda: c.recv(1000), b"")], c.close()))

    def start(*args):
        net, own = Net(good), free_port()
        return begin(home_for(net.port), *args, "-N", "-L", f"127.0.0.1:{own}:127.0.0.1:{echo}", "-p", net.port, "127.0.0.1"), net, own

    p, net, own = start()
    wait_for(lambda: listens(own), "the listener")
    with socket.create_connection(("127.0.0.1", own)) as s:
        s.settimeout(10)
        s.sendall(b"one")
        equal(s.recv(100), b"one")
        net.cut()
        s.sendall(b"two")
        equal(s.recv(100), b"two")
    p.terminate()
    equal(finish(p), (b"", "", 255))

    # Here a connection to see whether it listens would be something open.
    p, net, own = start("-v")
    while b"listening on" not in (line := p.stderr.readline()):
        assert line, "no listener"
    time.sleep(0.5)
    net.cut()
    out, err, code = finish(p)
    equal((out, code), (b"", 255), err)
    has(err, "Connection closed by")


# --- jump hosts ---


COUNT = "for i in $(seq 40); do echo $i; sleep 0.05; done; exit 5"
COUNTED = ("".join(f"{i}\n" for i in range(1, 41)).encode(), "", 5)


def through(outer, inner, *args):
    """A command that has begun behind a jump host, and the networks to the two servers."""
    a, b = Net(outer), Net(inner)
    p = begin(home_for(a.port, b.port), "-J", f"127.0.0.1:{a.port}", "-p", b.port, *args, "127.0.0.1", "echo go; " + COUNT)
    equal(p.stdout.readline(), b"go\n")
    return p, a, b


@case
def jump_hosts_and_cuts():
    """The table in docs/cli.md section 6, with a cut on the way to the jump host and one behind it."""
    also = sshd("also")

    def row(what):
        (outer, inner), where = what
        p, a, b = through(outer, inner)
        time.sleep(0.3)
        if where == "outer dead":
            a.stall("up", "down")
        else:
            (a if where == "outer" else b).cut()
        out, err, code = finish(p)
        return outer == good, inner == good, where, (out, err, code) == COUNTED, code, len(a.count), len(b.count), err

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        got = {x[:3]: x[3:] for x in pool.map(row, [(p, w) for p in ((good, good), (good, also), (plain, good), (plain, also)) for w in ("outer", "inner")] + [((good, good), "outer dead"), ((good, also), "outer dead")])}
    # Jump host and target speak bssh's own protocol: all output, exit status, connections to the jump host and to the target.
    equal(got[True, True, "outer"][:4], (True, 5, 2, 1), got)
    equal(got[True, True, "inner"][:4], (True, 5, 1, 2), got)
    # The inner connection waits while the outer one races, and opens nothing itself.
    equal(got[True, True, "outer dead"][:4], (True, 5, 2, 1), got)
    equal(got[True, False, "outer dead"][:4], (True, 5, 2, 1), got)
    equal(got[True, False, "outer"][:4], (True, 5, 2, 1), got)
    equal(got[True, False, "inner"][:4], (False, 255, 1, 1), got)
    equal(got[False, True, "outer"][:4], (True, 5, 2, 2), got)
    equal(got[False, True, "inner"][:4], (True, 5, 1, 2), got)
    equal(got[False, False, "outer"][:4], (False, 255, 1, 1), got)
    equal(got[False, False, "inner"][:4], (False, 255, 1, 1), got)
    has(got[False, False, "outer"][4], "Connection closed by")


@case
def jump_hosts_for_long():
    """An outage that the target does not wait for, a jump host that has forgotten everything, and two of them in a row."""

    def long():
        # After 8 s with output the target gives up the connection, not the session.
        a, b = Net(good), Net(good)
        p = begin(home_for(a.port, b.port), "-J", f"127.0.0.1:{a.port}", "-p", b.port, "127.0.0.1", "for i in $(seq 120); do echo $i; sleep 0.1; done; exit 5")
        p.stdout.readline()
        a.cut(closed=True)
        time.sleep(10)
        a.open()
        out, err, code = finish(p)
        equal((out.split(), err, code), ([b"%d" % i for i in range(2, 121)], "", 5))
        equal(len(b.count) in (1, 2), True, len(b.count))

    def forgets():
        p, a, b = through(server("bad=forget"), good)
        time.sleep(0.3)
        a.cut()
        equal(finish(p), COUNTED)
        equal((len(a.count), len(b.count)), (3, 2), "a declined resume, then a login")

    def two(first, second):
        a, b, c = Net(first), Net(second), Net(good)
        p = begin(home_for(a.port, b.port, c.port), "-J", f"127.0.0.1:{a.port},127.0.0.1:{b.port}", "-p", c.port, "127.0.0.1", "echo go; " + COUNT)
        equal(p.stdout.readline(), b"go\n")
        for net in (a, b, c):
            time.sleep(0.2)
            net.cut()
        equal(finish(p), COUNTED, f"{first == good} {second == good}")

    also = sshd("also2")
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for r in [pool.submit(long), pool.submit(forgets), pool.submit(two, good, good), pool.submit(two, plain, good), pool.submit(two, good, also), pool.submit(two, plain, also)]:
            r.result()


@case
def jump_hosts_that_never_come_back():
    """The time for coming back is that of the server at the end, however long the jump host would wait. An ordinary one cannot wait at all."""

    def go(outer, inner):
        p, a, b = through(outer, inner)
        for net in (a, b):
            net.cut(closed=True)
        begun = time.time()
        out, err, code = finish(p, 12)
        return outer == plain, code, 2.5 < time.time() - begun < 9, err

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        got = list(pool.map(go, (server("resume=3600"), server("resume=3"), plain), [server("resume=3")] * 3))
    for ordinary, code, in_time, err in got:
        equal((code, in_time), (255, True), got)
        has(err, "its server has ended it" if "Connection closed by" in err else "was lost for so long that the server has ended the session")


@case
def a_jump_host_again():
    """The login to an ordinary jump host in the middle of a session: the person sees why, can type, give up, and is asked if it must be."""
    a, b = Net(plain), Net(good)
    home = home_for(a.port, b.port)
    args = ("-J", f"127.0.0.1:{a.port}", "-p", b.port, "127.0.0.1")
    t, quits, script = Terminal(home, *args).expect("$ "), Terminal(home, *args).expect("$ "), begin(home, *args, "sleep 60")
    wait_for(lambda: len(b.count) == 3, "the connections")
    time.sleep(0.5)
    a.cut(closed=True)
    t.send("echo ty''ped\r").expect("no answer from 127.0.0.1 for 3 s").expect("for 4 s").send("~?").expect("Supported escape")
    quits.expect("no answer").send("\r~.").expect("cannot be told")
    begun = time.time()
    quits.end(255)
    script.send_signal(signal.SIGTERM)
    equal(finish(script)[0:3:2], (b"", 255))
    equal(time.time() - begun < 1.5, True, "giving up")
    ticks = lambda: sum(map(int, pathlib.Path(f"/proc/{t.p.pid}/stat").read_text().rsplit(")", 1)[1].split()[11:13]))
    before = ticks()
    time.sleep(3)
    equal(ticks() - before <= 5, True, "processor time while nothing happens")
    a.open()
    begun = time.time()
    t.send("\r").expect("typed\r\n", 20).expect("$ ")
    equal(time.time() - begun < 4, True, f"{time.time() - begun:.1f} s after a key")
    t.send("exit 3\r").end(3)
    # A jump host that wants a password asks for it again, and the terminal is as before after that.
    a, b = Net(dialog_server("jump-asks", "password=open")), Net(server("password=too"))
    home = home_for(a.port, b.port, key=None)
    t = Terminal(home, "-J", f"127.0.0.1:{a.port}", "-p", b.port, "127.0.0.1").expect("Password: ").send("open\r").expect("password: ").send("too\r").expect("$ ")
    a.cut()
    t.expect("Password: ").send("open\r")
    time.sleep(0.5)
    t.send("stty size\r").expect("30 100\r\n$ ").send("sleep 9\r")
    time.sleep(0.3)
    t.send("\x03").expect("$ ").send("exit 4\r").end(4)
    # Somebody else in its place: that is the end.
    where = [plain]
    port, count = relay(lambda n: where[0])
    b = Net(good)
    p = begin(home_for(port, b.port), "-J", f"127.0.0.1:{port}", "-p", b.port, "127.0.0.1", "echo go; sleep 60")
    p.stdout.readline()
    where[0] = sshd("wrong", host_keys=["other"])
    for c in count:
        c.shutdown(socket.SHUT_RDWR)
    out, err, code = finish(p)
    equal((out, code), (b"", 255), err)
    has(err, "REMOTE HOST IDENTIFICATION HAS CHANGED", f"[127.0.0.1]:{port}")


# --- servers that break the rules ---


@case
def hostile_servers():
    def one(bad):
        port = server(f"bad={bad}")
        p = begin(home_for(port), "-p", port, "127.0.0.1", "echo in")
        try:
            out, err, code = finish(p, 15)
        except Wrong as e:
            raise Wrong(f"{bad}: {e}") from None
        out = out.decode()
        clean(err)
        return bad, out, err, code

    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        got = {r[0]: r[1:] for r in pool.map(one, ("refuse", "early", "other", "window", "after", "twice", "signal", "gap", "kill"))}
    for bad in ("early", "other", "window", "after", "twice"):
        equal(got[bad][2], 255, f"{bad}\n{got[bad]}")
        has(got[bad][1], "broke the rules of the protocol")
    has(got["refuse"][1], "refused a session: administratively prohibited: no")
    equal(got["signal"][2], 255)
    equal((got["gap"][0], got["gap"][2]), ("one\nthree\n", 4))
    has(got["gap"][1], "12345 bytes of output were lost")
    equal(got["kill"][2], 255)
    has(got["kill"][1], "the administrator ended the session")
    port = server("bad=mute")
    begun = time.time()
    p = begin(home_for(port), "-p", port, "127.0.0.1", "echo in")
    time.sleep(1)
    p.terminate()
    finish(p)
    equal(time.time() - begun < 3, True)


@case
def damaged_bytes():
    """A flipped bit ends the connection and not the session: the next connection brings what is missing."""
    n, hit = [0], []

    def change(up, data):
        n[0] += 1
        if n[0] < (25, 40, 1000000)[len(hit)] or len(data) <= 20:
            return data
        hit.append(n[0])
        return data[:-5] + bytes([data[-5] ^ 64]) + data[-4:]

    port = middleman(change)
    out, err, code = finish(begin(home_for(port), "-p", port, "127.0.0.1", "for i in $(seq 60); do echo $i; sleep 0.02; done; exit 9"))
    equal((out.split(), code), ([b"%d" % i for i in range(1, 61)], 9), err)
    equal(len(hit), 2, f"{n[0]} pieces")


# --- what stays in memory ---


def label(secret, name, n=32):
    """Protocol.md section 4.5, without a context."""
    info = struct.pack(">HB", n, 6 + len(name)) + b"bssh1 " + name + b"\0"
    return hmac.digest(secret, info + b"\x01", "sha256")[:n]


def session_secrets(file):
    """Of the last login. The places are those in native/handover.blood."""
    b = bytes.fromhex(file.read_text().split()[-1])
    psk, client, server = b[76:108], b[110:142], b[142:174]
    return {"resume": psk, "client": client, "server": server, "client-key": label(client, b"key"), "server-key": label(server, b"key")}


@case
def no_secret_stays_in_memory():
    code = LONG[::-1]
    key = key_secrets("user-long")
    ways = {
        "password": (["-oPreferredAuthentications=password,keyboard-interactive"], [("password: ", LONG), ("code:", code)], {"password": LONG.encode(), "code": code.encode()}),
        "key": (["-i", dir / "user-long"], [], key),
        "passphrase": (["-i", dir / "user-long-locked"], [("passphrase", LONG)], {**key, "passphrase": LONG.encode()}),
    }

    def go(name):
        options, typed, secrets = ways[name]
        file = dir / f"session-{name}"
        port = server(f"password={LONG}", f"code={code}", f"keys={file}")
        net = Net(port)
        home = home_for(net.port, key=None)
        t = Terminal(home, "-tt", *options, "-p", net.port, "127.0.0.1", f"stty raw -echo; echo in; exec cat # {CONTROL}", env=searching(home))
        for question, answer in typed:
            t.expect(question).send(answer + "\r")
        t.expect("in\n").send("one").expect("one")
        session = session_secrets(file)
        # What is in use is there: the search looks for the right things.
        equal(search(t, home, {**secrets, **session}), {"control", *session}, f"{name}, logged in")
        for n in ("two", "three"):
            net.cut()
            t.send(n).expect(n, 20)
            # The way back worked, and a frame of the new connection has said so.
            equal(search(t, home, {**secrets, **session}), {"control"}, f"{name}, reconnected")
        equal(len(file.read_text().split()), 1, "logins")
        t.send("\r~.").end(255)

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(go, ways))


# --- how fast ---


@case
def speed():
    """Against ordinary SSH with the same client. Not a measurement, but it would show a mistake."""

    size = 80000000
    (dir / "bulk").write_bytes(bytes(size))

    def down(port):
        begun = time.time()
        equal(len(run(home, "-p", port, "127.0.0.1", f"head -c {size} /dev/zero", text=False, timeout=60)[0]), size)
        return time.time() - begun

    def up(port):
        begun = time.time()
        equal(finish(begin(home, "-p", port, "127.0.0.1", "wc -c", input=dir / "bulk"))[0].strip(), b"%d" % size)
        return time.time() - begun

    def key(port):
        t = Terminal(home, "-tt", "-p", port, "127.0.0.1", "stty raw -echo; echo go; exec cat").expect("go")
        took = []
        for _ in range(100):
            begun = time.time()
            t.send("x").expect("x")
            took.append(time.time() - begun)
        t.send("\r~.").end(255)
        return sorted(took)[50]

    # Its own server, because the other cases keep the common one busy.
    alone = server()
    home = home_for(alone, plain)
    # Ordinary SSH and native in turns, and the best of each counts. On a busy computer the best comes late, so what is not good after
    # three times is measured again. A real mistake is there every time. At least 70 % of the speed is asked, and some room is left.
    ways = {"80 MB down": (down, 1 / 0.7, 0.15), "80 MB up": (up, 1 / 0.7, 0.15), "a key and back": (key, 3, 0.001)}
    begun, runs = time.time(), {name: [] for name in ways}
    best = lambda name: [min(t[i] for t in runs[name]) for i in (0, 1)]
    fine = lambda name: len(runs[name]) > 2 and best(name)[1] < best(name)[0] * ways[name][1] + ways[name][2]
    while (left := [name for name in ways if not fine(name)]) and (time.time() - begun < 40 or any(len(runs[name]) < 3 for name in left)):
        for name in left:
            runs[name].append((ways[name][0](plain), ways[name][0](alone)))
    for name in ways:
        print(f"     {name}: ordinary {best(name)[0] * 1000:.1f} ms, native {best(name)[1] * 1000:.1f} ms, measured {len(runs[name])} times")
    equal(left, [], f"native is too slow: {runs}")


def setup():
    global good, plain, stranger
    good, plain = server(), sshd("plain")
    stranger = with_port_file("stranger", [hostile, dir / "host-other", "PORT", "native", dir / "authorized"])


main(setup)
