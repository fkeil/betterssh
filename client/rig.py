"""What the end-to-end scripts of the client share: servers, a network that misbehaves, terminals, and the run itself.

Everything runs as this user on 127.0.0.1, with keys made for this run and a home directory of its own. Nothing outside a
temporary directory is read or changed. KEEP=DIR keeps the directory, BUILT=yes takes the programs in out/ as they are."""
import sys

sys.dont_write_bytecode = True
import base64, concurrent.futures, contextlib, fcntl, hashlib, hmac, itertools, os, pathlib, pwd, queue, re, resource, select, shutil, signal, socket, stat, struct, subprocess, sys, tempfile
import termios, threading, time

root = pathlib.Path(__file__).resolve().parent.parent
only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
blood = {**os.environ, "PATH": f"{os.environ['HOME']}/.blood/bin:{os.environ['PATH']}"}
me = subprocess.check_output(["id", "-un"], text=True).strip()
dir = pathlib.Path(tempfile.mkdtemp(prefix="bssh-e2e-"))
bssh, drive, hostile, real, native_drive = (str(root / "out" / n) for n in ("bssh", "ssh2drive", "testserver", "server-for-client", "drive-for-client"))
# In the Windows VM: see client/windows/run.py.
bssh = os.environ.get("BSSH_PROGRAM", bssh)
look, names = str(dir / "look.so"), str(dir / "names.so")
SFTP = next((p for p in ("/usr/lib/openssh/sftp-server", "/usr/lib/ssh/sftp-server", "/usr/libexec/openssh/sftp-server") if os.path.exists(p)), "")
SECRETS = ["right answer", "secret words", "another secret", "123456789012"]
LONG = "a password that is long enough to be found again in memory"  # Not a secret: it is the same as in the servers' arguments.
REAL_HOME = pwd.getpwuid(os.getuid()).pw_dir
started, cases, prints = [], [], {}
homes = {}  # What the client gets in its environment for one of these home directories.
signal.signal(signal.SIGINT, signal.default_int_handler)  # A script's background job ignores ^C, and so would all it starts.


def case(f):
    cases.append(f)
    return f


def sh(*args, **more):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, **more).stdout.decode(errors="replace")


class Wrong(Exception):
    pass


def shorter(text):
    return text if len(text) < 1500 or os.environ.get("TRACE") else f"{text[:700]}\n[...]\n{text[-700:]}"


def equal(got, want, what=""):
    if got != want:
        raise Wrong(f"{what}\n   got  {got!r}\n   want {want!r}")


def has(text, *parts):
    for p in parts:
        if p not in text:
            raise Wrong(f"no {p!r} in\n{text}")


def private():
    """Size and time of what no test may touch."""
    seen = {}
    for name in (".bash_history", ".Xauthority", ".ssh", ".cache/bssh", ".cache/bssh/native_hosts", ".config/bssh", ".local/bin/bssh", ".local/share/bssh", *(f".ssh/{n}" for n in ("known_hosts", "config", "authorized_keys"))):
        with contextlib.suppress(OSError):
            st = os.stat(os.path.join(REAL_HOME, name))
            seen[name] = (st.st_size, st.st_mtime_ns)
    return seen


# --- servers ---


held = []


def free_port():
    """A port for a program that has to be told one. It stays bound here, so that the system gives it to nobody else, neither in this
    run nor in one beside it; who sets SO_REUSEADDR, as sshd and bssh do, can listen there because this socket does not."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    held.append(s)
    return s.getsockname()[1]


# How long to wait for what must come. A login shell alone can take many seconds on a computer that has much else to do; nobody waits longer than it takes.
PATIENCE = 30


def wait_for(f, what, seconds=PATIENCE):
    end = time.time() + seconds
    while time.time() < end:
        if x := f():
            return x
        time.sleep(0.02)
    raise Wrong(f"waited too long for {what}")


def connect(port):
    """None if nobody listens yet."""
    with contextlib.suppress(ConnectionRefusedError):
        return socket.create_connection(("127.0.0.1", port))


def listens(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def start(name, argv):
    log = open(dir / f"{name}.log", "wb")
    p = subprocess.Popen([str(a) for a in argv], stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=home_env(dir / "home"), start_new_session=True)
    started.append(p)
    return p


def sshd(name, more="", host_keys=("ed25519", "ecdsa")):
    port = free_port()
    conf = dir / f"{name}.conf"
    conf.write_text(f"ListenAddress 127.0.0.1:{port}\n" + "".join(f"HostKey {dir}/host-{k}\n" for k in host_keys) + f"""\
AuthorizedKeysFile {dir}/authorized
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PerSourcePenalties no
MaxStartups 500:100:500
PidFile none
UseDNS no
LogLevel DEBUG1
AcceptEnv LANG XX_*
SetEnv HOME={dir}/remote HISTFILE=/dev/null XAUTHORITY={dir}/remote/.Xauthority
Subsystem sftp {SFTP}
{more}
""")
    start(name, [shutil.which("sshd") or "/usr/sbin/sshd", "-e", "-D", "-f", conf])
    wait_for(lambda: listens(port), f"sshd {name}")
    return port


real_servers = itertools.count()


def real_server(settings=""):
    """The bssh-server of this repository, with a home of its own. Returns its port and that home."""
    there, port, n = new_home(key=None), free_port(), next(real_servers)
    for name in (".bash_profile", ".bashrc", ".profile", ".zshenv"):
        (there / name).write_text("unset HISTFILE\nPS1='$ '\n")
    # Others may write into the directory for everybody that this is in.
    (there / "authorized").write_bytes((dir / "authorized").read_bytes())
    (there / "authorized").chmod(0o600)
    conf = dir / f"real{n}.conf"
    conf.write_text(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host-ed25519\nAuthorizedKeysFile {there}/authorized\nHomeDirectory {there}\nPerSourcePenalties no\n{settings}")
    start(f"real{n}", [real, "-f", conf])
    wait_for(lambda: listens(port), "bssh-server")
    return port, there


def with_port_file(name, argv):
    file = dir / f"{name}.port"
    start(name, [str(a).replace("PORT", str(file)) for a in argv])
    return int(wait_for(lambda: file.exists() and file.read_text().strip(), name))


def dialog_server(name, *more):
    return with_port_file(name, [drive, "server", f"hostkey={dir}/host-ed25519", f"authorized={dir}/authorized", "port=PORT", "version=SSH-2.0-drive", *more])


def raw_server(answer, at=("127.0.0.1", 0)):
    """Hands each connection to `answer` and counts them."""
    s = socket.create_server(at)
    count = []

    def quietly(*args):
        with contextlib.suppress(OSError):
            answer(*args)

    def run():
        while True:
            c, _ = s.accept()
            count.append(c)
            threading.Thread(target=quietly, args=(c, len(count)), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1], count


def relay(target, gone=None):
    """A way to another port, which `target(n)` chooses for connection number n. `gone` collects the ends."""

    def go(c, n):
        with socket.create_connection(("127.0.0.1", target(n))) as d:
            while True:
                r, _, _ = select.select([c, d], [], [])
                try:
                    data = r[0].recv(65536)
                except OSError:
                    break
                if not data:
                    break
                (d if r[0] is c else c).sendall(data)
        c.close()
        if gone is not None:
            gone.append(n)

    return raw_server(go)


class Net:
    """The network on the way to a port: it can be slow, silent in one direction or both, or gone."""

    def __init__(self, target, delay=0, at=("127.0.0.1", 0)):
        self.target, self.delay, self.links, self.closed, self.silent, self.cuts = target, delay, [], False, (), 0
        self.port, self.count = raw_server(self.carry, at)

    def carry(self, c, n):
        cuts = self.cuts
        if self.closed:
            c.close()
            return
        d = socket.create_connection(("127.0.0.1", self.target))
        link = {"up": threading.Event(), "down": threading.Event(), "ends": (c, d)}
        for way in ("up", "down"):
            if way not in self.silent:
                link[way].set()
        self.links.append(link)
        if self.cuts != cuts:  # It was on its way during the cut.
            self.end(link)
        for s in (c, d):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for way, a, b in (("up", c, d), ("down", d, c)):
            q = queue.Queue(64)
            threading.Thread(target=self.take, args=(a, q), daemon=True).start()
            threading.Thread(target=self.give, args=(link[way], q, a, b), daemon=True).start()

    def take(self, a, q):
        data = b"x"
        while data:
            try:
                data = a.recv(65536)
            except OSError:
                data = b""
            q.put((time.time() + self.delay, data))

    def give(self, flows, q, a, b):
        with contextlib.suppress(OSError):
            while True:
                at, data = q.get()
                time.sleep(max(0, at - time.time()))
                flows.wait()
                if not data:
                    break
                b.sendall(data)
        for s in (a, b):
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)

    def cut(self, closed=False):
        """Ends all connections. `closed`: new ones do not come through either, until open()."""
        self.closed = closed
        self.cuts += 1
        links, self.links = self.links, []  # The client may be back before the last one has ended.
        for link in links:
            self.end(link)

    def end(self, link):
        for s in link["ends"]:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)

    def open(self):
        self.closed = False

    def stall(self, *ways, new=False):
        """Nothing arrives any more in these directions, and nobody is told. `new`: also not on connections still to come."""
        if new:
            self.silent = ways
        for link in self.links:
            for way in ways:
                link[way].clear()

    def flow(self):
        self.silent = ()
        for link in self.links:
            link["up"].set()
            link["down"].set()


# --- clients ---


def home_env(home, **more):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "USER", "LOGNAME", "LANG", "TMPDIR")}
    if "FAR_PORT" in os.environ:
        env |= {k: v for k, v in os.environ.items() if k.startswith("FAR_")} | {"FAR_DIR": str(dir)}
    return {**env, "HOME": str(home), "BSSH_TEST_HOME": str(home), "HISTFILE": "/dev/null", "TERM": "xterm-test", **homes.get(home, {}), **more}


def new_home(known=None, key="ed25519", config=""):
    """A home directory whose user has a key, and knows the hosts at these ports."""
    home = pathlib.Path(tempfile.mkdtemp(dir=dir, prefix="home-"))
    ssh = home / ".ssh"
    ssh.mkdir(mode=0o700)
    if key:
        shutil.copy(dir / f"user-{key}", ssh / f"id_{key.split('-')[0]}")
    if known is not None:
        (ssh / "known_hosts").write_text("".join(line_for(p) for p in known))
    (ssh / "config").write_text(f"HashKnownHosts no\n{config}")
    (ssh / "config").chmod(0o600)
    return home


def line_for(port, key="ed25519", name=None):
    return f"{name or f'[127.0.0.1]:{port}'} {(dir / f'host-{key}.pub').read_text()}"


def run(home, *args, input=b"", env={}, timeout=20, program=None, text=True):
    p = subprocess.run([program or bssh, *map(str, args)], input=input, capture_output=True, timeout=timeout, env=home_env(home, **env), cwd=home, start_new_session=True)
    return (p.stdout.decode(errors="replace") if text else p.stdout), p.stderr.decode(errors="replace"), p.returncode


def lost_output(home, port):
    """Output that cannot be written never ends with 0. A server may say that the command was a good one before the last output comes; so do these."""
    # There the program that stands for bssh.exe would write to these files: see files_and_pipes in client/windows/own.py.
    if "FAR_PORT" in os.environ:
        return

    def gone():
        r, w = os.pipe()
        os.close(r)
        return w

    full = lambda: os.open("/dev/full", os.O_WRONLY)
    complaint = b"bssh: cannot write to stdout\n"
    for name, out, err, to, said in (("full", full, None, "", complaint), ("closed", gone, None, "", b""), ("stderr", None, full, ">&2", None)):
        for command in (f"echo in {to}", f"(sleep 0.3; echo in {to}) & exit 0"):
            files = [f and f() for f in (out, err)]
            p = subprocess.run([bssh, "-p", str(port), "127.0.0.1", command], stdin=subprocess.DEVNULL, stdout=files[0] or subprocess.PIPE, stderr=files[1] or subprocess.PIPE,
                               env=home_env(home), cwd=home, timeout=10, start_new_session=True)
            for f in files:
                if f:
                    os.close(f)
            equal((name, command, p.returncode, p.stderr), (name, command, 255, said))


class Terminal:
    """A program that sits at a terminal of its own."""

    def __init__(self, home, *args, env={}, size=(30, 100), shell=None, program=None):
        self.fd, slave = os.openpty()
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))
        self.before = termios.tcgetattr(self.fd)
        argv = [program or bssh, *map(str, args)]
        argv = ["sh", "-c", shell, "sh", *argv] if shell else argv
        self.p = subprocess.Popen(["setsid", "--ctty", *argv], stdin=slave, stdout=slave, stderr=slave, env=home_env(home, **env), cwd=home)
        os.close(slave)
        self.out, self.at = b"", 0

    def more(self, seconds):
        if not select.select([self.fd], [], [], seconds)[0]:
            return False
        try:
            got = os.read(self.fd, 65536)
        except OSError:
            got = b""
        self.out += got
        return bool(got)

    def expect(self, text, seconds=PATIENCE):
        """Waits for the text behind the last one that was found."""
        end = time.time() + seconds
        while (i := self.out.find(text.encode(), self.at)) < 0:
            if time.time() > end or (not self.more(0.1) and self.p.poll() is not None and not self.more(0)):
                raise Wrong(f"{text!r} did not come:\n{self.out.decode(errors='replace')}")
        self.at = i + len(text.encode())
        return self

    def send(self, text):
        os.write(self.fd, text.encode())
        return self

    def paste(self, data):
        """Much at once. What the program says meanwhile is read, or both would wait for each other."""
        while data:
            self.more(0)
            if select.select([], [self.fd], [], 10)[1]:
                data = data[os.write(self.fd, data[:4096]):]
            else:
                raise Wrong(f"nobody reads what is pasted, {len(data)} bytes are left")

    def echoes(self):
        return bool(termios.tcgetattr(self.fd)[3] & termios.ECHO)

    def resize(self, rows, cols):
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def end(self, code=None, seconds=10):
        """Waits for the end, and checks that the terminal is as it was."""
        end = time.time() + seconds
        while self.p.poll() is None:
            if time.time() > end:
                self.p.kill()
                raise Wrong(f"it did not end:\n{self.out.decode(errors='replace')}")
            self.more(0.05)
        while self.more(0):
            pass
        after = termios.tcgetattr(self.fd)
        os.close(self.fd)
        equal(after, self.before, "the terminal has other settings than before")
        if code is not None:
            equal(self.p.returncode, code, f"exit status after\n{self.out.decode(errors='replace')}")
        return self.out.decode(errors="replace").replace("\r\n", "\n")


# What bssh itself writes for the title of the window (docs/cli.md section 15): at the start of a session at a terminal, after a title of
# a program there, and at its end. The console of Windows passes a title on in its own way of writing it.
OWN_TITLE = re.compile(r"\x1b\[2[23];2t|\x1b\][02];([^\x1b\x07]* - bssh[^\x1b\x07]*)?(\x1b\\|\x07)")


# The console of Windows paints a line that comes right behind an empty one by going to its row, with the cursor hidden meanwhile.
ITS_PAINT = re.compile(r"\x1b\[\?25[lh]|\x1b\[\d+;1H") if "FAR_PORT" in os.environ else re.compile("(?!)")


def clean(text):
    """No character that a terminal acts on, except what bssh itself needs."""
    for c in ITS_PAINT.sub("", OWN_TITLE.sub("", text)):
        if ord(c) < 32 and c not in "\r\n\t" or 0x7F <= ord(c) < 0xA0 or 0x202A <= ord(c) <= 0x202E:
            raise Wrong(f"{c!r} reached the terminal: {text!r}")


def pieces(label, secret):
    """As in memtest/pieces.py: in both byte orders, inverted, and without the first bytes, where free() writes."""
    ends = [s[i:i + 16] for s in (secret, secret[::-1]) for i in {min(16, len(s) - 16), len(s) - 16}]
    return "".join(f"{label} {bytes(~b & 255 for b in p).hex()}\n" for p in ends)


def in_memory(home, *args, typed=(), secrets):
    """Logs in, and lets the client search its own memory while a command runs."""
    t = Terminal(home, *args, "127.0.0.1", f"echo in; cat # {CONTROL}", env=searching(home))
    for question, answer in typed:
        t.expect(question).send(answer + "\r")
    t.expect("in\r\n")
    found = search(t, home, secrets)
    t.send("\x03").end()
    return found


CONTROL = "nothing secret, so it is in memory"


def searching(home):
    """The environment of a client that search() works with."""
    return {"LD_PRELOAD": look, "LOOK": str(home / "look")}


def search(t, home, secrets):
    """What the client in this terminal has in its memory now. Its command must contain CONTROL."""
    found = home / "look.found"
    found.unlink(missing_ok=True)
    (home / "look").write_text("".join(pieces(l, s) for l, s in secrets.items()) + pieces("control", CONTROL.encode()))
    t.p.send_signal(signal.SIGUSR1)
    wait_for(lambda: found.exists() and "done" in found.read_text(), "the search")
    return set(found.read_text().split()) - {"done"}


def key_secrets(name):
    """What must not stay of a private Ed25519 key made by setup."""
    text = (dir / name).read_text()
    data, pub = base64.b64decode("".join(text.split("\n")[1:-2])), base64.b64decode((dir / f"{name}.pub").read_text().split()[1])[-32:]
    seed = data[data.rindex(pub) - 32:data.rindex(pub)]
    h = bytearray(hashlib.sha512(seed).digest())
    h[0], h[31] = h[0] & 248, h[31] & 127 | 64
    return {"seed": seed, "scalar": bytes(h[:32]), "prefix": bytes(h[32:]), "text": text.split("\n")[3].encode()}


def nothing_left():
    """Runs last: no password or passphrase in any file, and none of the client's own keys copied."""
    private = {k: "".join((dir / f"user-{k}").read_text().split("\n")[2:4]) for k in ("ed25519", "rsa", "ed25519-locked")}
    allowed = {f"user-{k}" for k in private}
    for f in dir.rglob("*"):
        if not f.is_file() or f.is_symlink() or f.name.endswith(".conf"):
            continue
        data = f.read_bytes()
        for s in SECRETS:
            equal(s.encode() in data, False, f"{s!r} is in {f}")
        if f.name not in allowed and f.name not in ("id_ed25519", "id_ecdsa", "bad"):
            for k, text in private.items():
                equal(text.encode() in data, False, f"the key {k} is in {f}")


# --- the run ---


def stop_all():
    for p in started:
        if p.poll() is not None:
            continue
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGTERM) if os.getpgid(p.pid) == p.pid else p.terminate()


def stopped(number, _):
    """Without this a script that `timeout` ends leaves clients behind, which look for their servers for an hour."""
    stop_all()
    end = time.time() + 2
    while time.time() < end and any(p.poll() is None for p in started):
        time.sleep(0.05)
    for p in started:
        if p.poll() is None:
            p.kill()
    shutil.rmtree(dir, ignore_errors=True)
    os._exit(128 + number)


def main(setup):
    """Runs all cases at the same time. `setup` starts the servers that they share."""
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, stopped)
    try:
        for target, mode in (("bssh.main", "--dev"), ("ssh2drive.main", "--release"), ("bssh.testserver.main", "--dev"), ("server.main", "--dev"), ("nativedrive.main", "--dev")):
            name = {"bssh.main": bssh, "ssh2drive.main": drive, "bssh.testserver.main": hostile, "server.main": real, "nativedrive.main": native_drive}[target]
            if os.environ.get("BUILT") != "yes":
                subprocess.run(["blood", "build", target, mode, "-o", name], check=True, cwd=root, env=blood, stdout=subprocess.DEVNULL)
        for out, source in ((look, "memtest/look.c"), (names, "client/names.c")):
            subprocess.run(["gcc", "-std=c11", "-O2", "-shared", "-fPIC", "-o", out, source], check=True, cwd=root)
        (dir / "home").mkdir(mode=0o700)
        (dir / "remote").mkdir()
        kinds = {"ed25519": "-ted25519", "ecdsa": "-tecdsa", "rsa": "-trsa", "other": "-ted25519", "third": "-ted25519", "stranger": "-ted25519", "long": "-ted25519", "ed25519-locked": "-ted25519"}
        made = [("user", k) for k in ("ed25519", "ecdsa", "rsa", "stranger", "long", "ed25519-locked")] + [("host", k) for k in ("ed25519", "ecdsa", "other", "third")]
        with concurrent.futures.ThreadPoolExecutor(10) as pool:
            list(pool.map(lambda x: sh("ssh-keygen", "-q", kinds[x[1]], "-N", "secret words" if x[1].endswith("locked") else "", "-C", "", "-f", dir / f"{x[0]}-{x[1]}"), made))
        sh("ssh-keygen", "-q", "-trsa", "-mPEM", "-N", "", "-C", "", "-f", dir / "user-rsa-pem")
        for f in dir.glob("*.pub"):
            f.write_text(f.read_text().strip() + "\n")
        (dir / "authorized").write_text("".join((dir / f"user-{k}.pub").read_text() for k in ("ed25519", "ecdsa", "rsa", "long", "ed25519-locked", "rsa-pem")))
        (dir / "user-rsa-pem.pub").unlink()
        shutil.copy(dir / "user-long", dir / "user-long-locked")
        sh("ssh-keygen", "-q", "-p", "-N", LONG, "-f", dir / "user-long-locked")
        # Nothing starts before the client is seen to stay away from the real home.
        shown = [run(dir / "home", *o, "-G", "x")[0] for o in ([], ["-F", "none"])]
        for text in shown:
            has(text, f"\nuserknownhostsfile {dir}/home/.ssh/known_hosts {dir}/home/.ssh/known_hosts2\n")
            equal(f"{REAL_HOME}/" in text.replace(str(dir), ""), False, "the real home")
        prints.update({k: sh("ssh-keygen", "-lf", dir / f"host-{k}.pub").split()[1] for k in ("ed25519", "ecdsa")})
        (dir / "banner").write_bytes(b"Hello \x1b]0;title\x07\r\n")
        setup()
        failed, before = 0, private()

        def attempt(f):
            begun = time.time()
            try:
                f()
                return f, None, time.time() - begun
            except Exception as e:
                return f, shorter(f"{type(e).__name__}: {e}" + (__import__("traceback").format_exc() if os.environ.get("TRACE") else "")), time.time() - begun

        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            for done in concurrent.futures.as_completed([pool.submit(attempt, f) for f in cases if only.search(f.__name__)]):
                f, wrong, took = done.result()
                print(f"{'FAIL' if wrong else 'ok  '} {f.__name__.replace('_', ' ')} ({took:.1f} s)" + (f"\n     {wrong}" if wrong else ""), flush=True)
                failed += bool(wrong)
        if only.pattern == ".":
            f, wrong, _ = attempt(nothing_left)
            print("FAIL a secret is left: " + wrong if wrong else "ok   no secret is left in a file")
            failed += bool(wrong)
        if private() != before:
            print(f"FAIL the real home was touched: {before} is now {private()}")
            failed += 1
        print(f"FAILED: {failed}" if failed else f"PASS with {subprocess.run(['ssh', '-V'], capture_output=True, text=True).stderr.strip()}")
        sys.exit(1 if failed else 0)
    finally:
        stop_all()
        if os.environ.get("KEEP"):
            shutil.copytree(dir, os.environ["KEEP"], ignore_dangling_symlinks=True, symlinks=True, ignore=lambda d, n: [x for x in n if stat.S_ISSOCK(os.lstat(os.path.join(d, x)).st_mode)])
        shutil.rmtree(dir, ignore_errors=True)
