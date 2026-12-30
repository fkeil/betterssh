#!/usr/bin/env python3
"""The client against the installed sshd, and against servers that misbehave: client/against_openssh.py [PATTERN]

Runs sshd as this user on 127.0.0.1, with keys made for this run and a home directory of its own. Nothing outside a
temporary directory is read or changed. Takes about 15 seconds; KEEP=DIR keeps the directory. Needs what test.sh needs, and
git, rsync, scp and setsid."""
import base64, concurrent.futures, contextlib, fcntl, hashlib, os, pathlib, pwd, queue, re, resource, select, shutil, signal, socket, stat, struct, subprocess, sys, tempfile
import termios, threading, time

root = pathlib.Path(__file__).resolve().parent.parent
only = re.compile(sys.argv[1] if len(sys.argv) > 1 else ".")
blood = {**os.environ, "PATH": f"{os.environ['HOME']}/.blood/bin:{os.environ['PATH']}"}
me = subprocess.check_output(["id", "-un"], text=True).strip()
dir = pathlib.Path(tempfile.mkdtemp(prefix="bssh-e2e-"))
bssh, drive, hostile, look = (str(root / "out" / n) for n in ("bssh", "ssh2drive", "testserver", "look.so"))
SFTP = next((p for p in ("/usr/lib/openssh/sftp-server", "/usr/lib/ssh/sftp-server", "/usr/libexec/openssh/sftp-server") if os.path.exists(p)), "")
SECRETS = ["right answer", "secret words", "another secret", "123456789012"]
LONG = "a password that is long enough to be found again in memory"  # Not a secret: it is the same as in the servers' arguments.
REAL_HOME = pwd.getpwuid(os.getuid()).pw_dir
started, cases = [], []
signal.signal(signal.SIGINT, signal.default_int_handler)  # A script's background job ignores ^C, and so would all it starts.


def case(f):
    cases.append(f)
    return f


def sh(*args, **more):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, **more).stdout.decode(errors="replace")


class Wrong(Exception):
    pass


def shorter(text):
    return text if len(text) < 1500 else f"{text[:700]}\n[...]\n{text[-700:]}"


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
    for name in (".bash_history", ".ssh", *(f".ssh/{n}" for n in ("known_hosts", "config", "authorized_keys"))):
        with contextlib.suppress(OSError):
            st = os.stat(os.path.join(REAL_HOME, name))
            seen[name] = (st.st_size, st.st_mtime_ns)
    return seen


# --- servers ---


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(f, what, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        if x := f():
            return x
        time.sleep(0.02)
    raise Wrong(f"waited too long for {what}")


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
SetEnv HOME={dir}/remote HISTFILE=/dev/null
Subsystem sftp {SFTP}
{more}
""")
    start(name, [shutil.which("sshd") or "/usr/sbin/sshd", "-e", "-D", "-f", conf])
    wait_for(lambda: listens(port), f"sshd {name}")
    return port


def with_port_file(name, argv):
    file = dir / f"{name}.port"
    start(name, [str(a).replace("PORT", str(file)) for a in argv])
    return int(wait_for(lambda: file.exists() and file.read_text().strip(), name))


def dialog_server(name, *more):
    return with_port_file(name, [drive, "server", f"hostkey={dir}/host-ed25519", f"authorized={dir}/authorized", "port=PORT", *more])


def raw_server(answer):
    """Hands each connection to `answer` and counts them."""
    s = socket.create_server(("127.0.0.1", 0))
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

    def __init__(self, target, delay=0):
        self.target, self.delay, self.links, self.closed, self.silent = target, delay, [], False, ()
        self.port, self.count = raw_server(self.carry)

    def carry(self, c, n):
        if self.closed:
            c.close()
            return
        d = socket.create_connection(("127.0.0.1", self.target))
        link = {"up": threading.Event(), "down": threading.Event(), "ends": (c, d)}
        for way in ("up", "down"):
            if way not in self.silent:
                link[way].set()
        self.links.append(link)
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
        for link in self.links:
            for s in link["ends"]:
                with contextlib.suppress(OSError):
                    s.shutdown(socket.SHUT_RDWR)
        self.links.clear()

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
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "USER", "LOGNAME", "LANG")}
    return {**env, "HOME": str(home), "BSSH_TEST_HOME": str(home), "HISTFILE": "/dev/null", "TERM": "xterm-test", **more}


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


class Terminal:
    """A program that sits at a terminal of its own."""

    def __init__(self, home, *args, env={}, size=(30, 100), shell=None):
        self.fd, slave = os.openpty()
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))
        self.before = termios.tcgetattr(self.fd)
        argv = ["sh", "-c", shell, "sh", bssh, *map(str, args)] if shell else [bssh, *map(str, args)]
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

    def expect(self, text, seconds=10):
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


# --- known hosts ---


@case
def unknown_host_yes():
    gone = []
    port, count = relay(lambda n: plain, gone)
    home = new_home()
    t = Terminal(home, "-p", port, "127.0.0.1", "echo in")
    t.expect("can't be established").expect(prints["ed25519"]).expect("(yes/no/[fingerprint])? ")
    # Nobody waits at the other end while a person thinks.
    wait_for(lambda: gone == [1], "the end of the first connection")
    equal((home / ".ssh/known_hosts").exists(), False, "written before the answer")
    t.send("perhaps\r").expect("Please type 'yes', 'no' or the fingerprint: ").send("yes\r").expect("Permanently added").expect("in")
    t.end(0)
    equal(len(count), 2, "connections")
    equal((home / ".ssh/known_hosts").read_text(), line_for(port), "known_hosts")
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))


@case
def unknown_host_other_answers():
    home = new_home()
    has(Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("])? ").send("no\r").end(255), "Host key verification failed.")
    Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("])? ").send("\x04").end(255)
    equal((home / ".ssh/known_hosts").exists(), False)
    Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("])? ").send("SHA256:abc\r").expect("fingerprint: ").send(prints["ed25519"] + "\r").expect("in").end(0)
    # Stdin and stdout belong to the command; the question goes to the terminal.
    shutil.rmtree(home / ".ssh")
    (home / "in").write_text("yes\n")
    t = Terminal(home, "-i", dir / "user-ed25519", "-o", "HashKnownHosts=no", "-p", plain, "127.0.0.1", "cat", shell='"$@" <in >out')
    t.expect("])? ").send("yes\r").end(0)
    equal((home / "out").read_text(), "yes\n")
    equal(stat.S_IMODE((home / ".ssh").stat().st_mode), 0o700)


@case
def unknown_host_settings():
    for options, code, message in [
        ([], 255, "nobody to ask"),
        (["-oBatchMode=yes"], 255, "nobody to ask"),
        (["-oStrictHostKeyChecking=yes"], 255, "requested strict checking"),
        (["-oStrictHostKeyChecking=accept-new"], 0, "Permanently added"),
        (["-oStrictHostKeyChecking=no"], 0, "Permanently added"),
        (["-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null"], 0, "Permanently added"),
    ]:
        home = new_home()
        out, err, got = run(home, *options, "-p", plain, "127.0.0.1", "true")
        equal(got, code, f"{options}\n{err}")
        has(err, message)
        equal((home / ".ssh/known_hosts").exists(), code == 0 and len(options) == 1, f"{options}: written")


@case
def hashed_name_is_good_for_ssh():
    home = new_home()
    equal(run(home, "-oHashKnownHosts=yes", "-oStrictHostKeyChecking=accept-new", "-p", plain, "127.0.0.1", "true")[2], 0)
    text = (home / ".ssh/known_hosts").read_text()
    equal((text.startswith("|1|"), "127.0.0.1" in text), (True, False), text)
    sh("ssh-keygen", "-F", f"[127.0.0.1]:{plain}", "-f", home / ".ssh/known_hosts")
    equal(run(home, "-oStrictHostKeyChecking=yes", "-oBatchMode=yes", f"-oUserKnownHostsFile={home}/.ssh/known_hosts", f"-i{dir}/user-ed25519", "-p", plain, "127.0.0.1", "echo in", program="ssh")[0], "in\n")


@case
def changed_and_revoked_keys():
    for strict in ("ask", "no", "accept-new"):
        home = new_home()
        (home / ".ssh/known_hosts").write_text("# one\n" + line_for(plain, "other"))
        out, err, code = run(home, f"-oStrictHostKeyChecking={strict}", "-p", plain, "127.0.0.1", "echo in")
        equal((out, code), ("", 255))
        has(err, "IDENTIFICATION HAS CHANGED", f"{home}/.ssh/known_hosts:2", prints["ed25519"])
    home = new_home([plain])
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(f"@revoked * {(dir / 'host-ed25519.pub').read_text()}")
    has(run(home, "-p", plain, "127.0.0.1", "echo in")[1], "REVOKED")
    home = new_home([plain])
    list = home / "revoked"
    list.write_text((dir / "host-ed25519.pub").read_text().strip() + " bob's old key\n")
    has(run(home, f"-oRevokedHostKeys={list}", "-p", plain, "127.0.0.1", "echo in")[1], "is revoked by")
    list.write_text((dir / "host-other.pub").read_text())
    equal(run(home, f"-oRevokedHostKeys={list}", "-p", plain, "127.0.0.1", "echo in")[0], "in\n")
    sh("ssh-keygen", "-k", "-f", list, dir / "host-other.pub")
    has(run(home, f"-oRevokedHostKeys={list}", "-p", plain, "127.0.0.1", "echo in")[1], "binary revocation list")
    has(run(home, f"-oRevokedHostKeys={home}/none", "-p", plain, "127.0.0.1", "echo in")[1], "Can't read")


@case
def no_room_for_a_known_host():
    # Half a line would be a line that nobody can read, or one that means something else.
    home = new_home()
    file = home / ".ssh/known_hosts"
    file.write_text(line_for(other, "other"))

    def little():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (file.stat().st_size + 30, resource.RLIM_INFINITY))

    p = subprocess.run([bssh, "-oStrictHostKeyChecking=accept-new", "-p", str(plain), "127.0.0.1", "echo in"], stdin=subprocess.DEVNULL, capture_output=True, env=home_env(home), preexec_fn=little, timeout=10)
    equal((p.stdout, p.returncode, file.read_text()), (b"in\n", 0, line_for(other, "other")))
    has(p.stderr.decode(), "Failed to add the host")


@case
def host_with_an_authority():
    line = f"@cert-authority [127.0.0.1]:* {(dir / 'host-other.pub').read_text()}"
    for strict in ("no", "accept-new", "ask"):
        home = new_home()
        (home / ".ssh/known_hosts").write_text(line)
        out, err, code = run(home, f"-oStrictHostKeyChecking={strict}", "-p", plain, "127.0.0.1", "echo in")
        equal((out, code), ("", 255))
        has(err, "certificate authority")
    Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("certificate authority").expect("])? ").send("yes\r").expect("in").end(0)


@case
def key_that_changes_after_the_question():
    port, _ = relay(lambda n: plain if n == 1 else other)
    home = new_home()
    out = Terminal(home, "-p", port, "127.0.0.1", "echo in").expect("])? ").send("yes\r").end(255)
    has(out, "another host key than the one you accepted")
    equal((home / ".ssh/known_hosts").exists(), False)


@case
def recorded_kinds_of_key():
    home = new_home()
    (home / ".ssh/known_hosts").write_text(line_for(plain, "ecdsa"))
    equal(run(home, "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    has(run(home, "-oHostKeyAlgorithms=ssh-ed25519", "-p", plain, "127.0.0.1", "echo in")[1], "HAS CHANGED")
    (home / ".ssh/known_hosts").write_text(line_for(0, name="box"))
    equal(run(home, "-oHostKeyAlias=box", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))


# --- login ---


@case
def whose_home_it_is():
    # As ssh does it: the home of the account, whatever $HOME says. Root with another user's $HOME would trust that user's files. `-G` reads and writes nothing else.
    elsewhere = new_home([], config="Port 77\n")
    env = {k: v for k, v in home_env(elsewhere).items() if k != "BSSH_TEST_HOME"}
    for program in (bssh, "ssh"):
        text = subprocess.run([program, "-F", "none", "-G", "x"], capture_output=True, text=True, env=env, cwd=elsewhere, stdin=subprocess.DEVNULL).stdout
        equal([l.split()[1:] for l in text.splitlines() if l.startswith("userknownhostsfile ")], [[f"{REAL_HOME}/.ssh/known_hosts", f"{REAL_HOME}/.ssh/known_hosts2"]], program)
    has(run(elsewhere, "-v", "-G", "x")[1], f"BSSH_TEST_HOME is set, so the home directory is {elsewhere}")
    has(run(elsewhere, "-G", "x")[0], "port 77")


@case
def login_with_files():
    for key in ("ed25519", "ecdsa", "rsa", "ed25519-locked", "rsa-pem"):
        home = new_home([plain], key=None)
        t = Terminal(home, "-i", dir / f"user-{key}", "-p", plain, "127.0.0.1", "echo in")
        if key == "ed25519-locked":
            t.expect("Enter passphrase for key '").send("wrong\r").expect("Bad passphrase, try again").send("secret words\r")
        t.expect("in").end(0)
    # Without somebody to ask, the locked key is of no use.
    out, err, code = run(home, "-i", dir / "user-ed25519-locked", "-p", plain, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, f"{me}@127.0.0.1: Permission denied (publickey).")
    # A key that others can read is not used.
    bad = home / "bad"
    shutil.copy(dir / "user-ed25519", bad)
    bad.chmod(0o644)
    out, err, code = run(home, "-i", bad, "-p", plain, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, "bad permissions")


@contextlib.contextmanager
def agent(home, *keys):
    sock = home / "agent"
    p = subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=home_env(home))
    started.append(p)
    wait_for(sock.exists, "the agent")
    for k in keys:
        sh("ssh-add", "-q", *k, env=home_env(home, SSH_AUTH_SOCK=str(sock)))
    try:
        yield str(sock)
    finally:
        p.terminate()
        p.wait()


@case
def login_with_the_agent():
    home = new_home([plain], key=None)
    with agent(home, [dir / "user-stranger"], [dir / "user-rsa"], [dir / "user-ed25519"]) as sock:
        env = {"SSH_AUTH_SOCK": sock}
        go = lambda *o: run(home, *o, "-p", plain, "127.0.0.1", "echo in", env=env)
        equal(go(), ("in\n", "", 0))
        equal(go("-oIdentityAgent=none")[2], 255)
        equal(run(home, f"-oIdentityAgent={sock}", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
        equal(go("-oIdentitiesOnly=yes")[2], 255)
        # The file has the public key only; the agent has the other half.
        equal(go("-oIdentitiesOnly=yes", "-i", f"{dir}/user-ed25519.pub"), ("in\n", "", 0))
        (home / "old.pub").write_bytes((dir / "user-ed25519.pub").read_bytes().strip() + b"\tJos\xe9's\n")
        equal(go("-oIdentitiesOnly=yes", "-i", f"{home}/old.pub"), ("in\n", "", 0))
        _, err, _ = go("-v", "-oIdentitiesOnly=yes", "-i", f"{dir}/user-rsa.pub")
        equal(err.count("offering"), 1, err)
    # A key that the agent may use for one server only: this needs the binding to the connection.
    home = new_home([plain, other], key=None)
    (home / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "other"))
    with agent(home, ["-H", home / ".ssh/known_hosts", "-h", f"[127.0.0.1]:{plain}", dir / "user-ed25519"]) as sock:
        go = lambda port: run(home, "-p", port, "127.0.0.1", "echo in", env={"SSH_AUTH_SOCK": sock})
        equal(go(plain), ("in\n", "", 0))
        equal(go(other)[2], 255)


@case
def login_with_a_password():
    home = new_home([password, code, second], key=None)
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1", "echo in")
    t.expect(f"{me}@127.0.0.1's password: ")
    equal(t.echoes(), False)
    t.send("wrong\r").expect("Permission denied, please try again.").expect("password: ").send("right answer\r").expect("in")
    equal("right answer" in t.end(0), False, "the password is on the screen")
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1", "echo in")
    for _ in range(3):
        t.expect("password: ").send("wrong\r")
    has(t.end(255), "Permission denied (publickey,password,keyboard-interactive).")
    Terminal(home, "-p", password, "127.0.0.1", "echo in").expect(f"({me}@127.0.0.1) Password: ").send("right answer\r").expect("in").end(0)
    t = Terminal(home, "-p", code, "127.0.0.1", "echo in").expect("Password: ").send("right answer\r").expect("code: ").send("123456789012\r").expect("in").end(0)
    home = new_home([second])
    t = Terminal(home, "-p", second, "127.0.0.1", "echo in").expect("code: ").send("123456789012\r").expect("in").end(0)


@case
def login_without_an_answer():
    home = new_home([password], key=None)
    for options in ([], ["-oBatchMode=yes"]):
        started_at = time.time()
        out, err, got = run(home, *options, "-p", password, "127.0.0.1", "echo in")
        equal((out, got, time.time() - started_at < 5), ("", 255, True), err)
        has(err, "Permission denied (")
    # Ctrl-D and Ctrl-C at the prompt.
    Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1").expect("password: ").send("\x04").end(255)
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1").expect("password: ").send("\x03")
    t.end(-signal.SIGINT)
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1").expect("password: ")
    t.p.terminate()
    t.end(-signal.SIGTERM)


# --- session ---


def known_home(**more):
    return new_home([plain], **more)


@case
def exit_status():
    home = known_home()
    go = lambda command, *o: run(home, *o, "-p", plain, "127.0.0.1", command)
    for n in (0, 1, 7, 128, 254, 255):
        equal(go(f"exit {n}"), ("", "", n))
    equal(go("kill -TERM $$"), ("", "", 255))
    equal(go("echo out; echo err >&2; exit 3"), ("out\n", "err\n", 3))
    equal(go("nothing-like-this 2>/dev/null")[2], 127)
    out, err, got = run(home, "-p", 1, "127.0.0.1", "true")
    equal((out, err, got), ("", "bssh: connect to host 127.0.0.1 port 1: Connection refused\n", 255))
    equal(run(home, "-q", "-p", 1, "127.0.0.1", "true"), ("", "", 255))
    equal(run(home, "-E", home / "log", "-p", 1, "127.0.0.1", "true"), ("", "", 255))
    has((home / "log").read_text(), "Connection refused")
    # The first address of a name may be the wrong one.
    equal(run(home, "-p", plain, f"-oHostKeyAlias=[127.0.0.1]:{plain}", "localhost", "echo in"), ("in\n", "", 0))
    equal(run(home, "-b", "127.0.0.1", "-4", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    equal(run(home, "-6", "-p", plain, "127.0.0.1", "true")[2], 255)
    out, err, got = run(home, "nothing.invalid", "true")
    equal((out, got), ("", 255))
    has(err, "Could not resolve hostname nothing.invalid")


@case
def streams():
    home = known_home()
    go = lambda command, *o, **m: run(home, *o, "-p", plain, "127.0.0.1", command, **m)
    big = os.urandom(20_000_000)
    out, err, got = go("cat", input=big, text=False, timeout=30)
    equal((hashlib.sha256(out).digest(), err, got), (hashlib.sha256(big).digest(), "", 0), "20 MB there and back")
    # A server that takes nothing for a while and sends all the time.
    net = Net(int(plain))
    held = new_home([net.port])
    p = subprocess.Popen([bssh, "-p", str(net.port), "127.0.0.1", "cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=home_env(held), start_new_session=True)
    threading.Timer(0.1, lambda: (net.stall("up"), time.sleep(0.7), net.flow())).start()
    equal((p.communicate(big, timeout=15)[0] == big, p.returncode), (True, 0), "20 MB with a pause")
    # The command sees the end of its input and still answers.
    equal(go("sha256sum | cut -c1-64", input=big), (hashlib.sha256(big).hexdigest() + "\n", "", 0))
    equal(go("head -c 3000000 /dev/zero | tr '\\0' x >&2; echo done")[0:1], ("done\n",))
    equal(go("cat; echo end", "-n", input=b"not this"), ("end\n", "", 0))
    equal(go("echo $XX_A $XX_B$YY", "-oSendEnv=XX_*", "-oSetEnv=XX_B=set", env={"XX_A": "sent", "YY": "no"})[0], "sent set\n")
    p = subprocess.Popen([bssh, "-p", str(plain), "-s", "127.0.0.1", "sftp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=home_env(home))
    p.stdin.write(b"\0\0\0\5\1\0\0\0\3")
    p.stdin.flush()
    equal(p.stdout.read(9)[4:], b"\2\0\0\0\3")
    p.stdin.close()
    equal(p.wait(5), 0)
    # A command that does not read its input.
    equal(go("exec <&-; sleep 0.3; echo in", input=big), ("in\n", "", 0))


@case
def upload_through_new_keys():
    # New keys while there is input: for a moment nothing can be sent, and that is not the input's end. The way is slow, so that the moment is long.
    net = Net(int(plain), delay=0.05)
    home = new_home([net.port])
    p = subprocess.Popen([bssh, "-oRekeyLimit=default 1s", "-p", str(net.port), "127.0.0.1", "wc -c"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    end, sent = time.time() + 4, 0
    with contextlib.suppress(BrokenPipeError):
        while time.time() < end:
            sent += os.write(p.stdin.fileno(), bytes(65536))
    out, err = p.communicate(timeout=20)
    equal((int(out), err, p.returncode), (sent, b"", 0))


@case
def slow_or_closed_output():
    home = known_home()
    argv = [bssh, "-p", str(plain), "127.0.0.1"]
    # Slow: everything comes, and bssh neither fills its memory nor spins.
    p = subprocess.Popen([*argv, "head -c 30000000 /dev/zero; exit 6"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=home_env(home))
    time.sleep(1.5)
    status = pathlib.Path(f"/proc/{p.pid}/status").read_text()
    equal(int(re.search(r"VmHWM:\s+(\d+)", status)[1]) < 60000, True, "memory")
    equal(cpu(p.pid) < 0.5, True, f"{cpu(p.pid)} s of work while it waits")
    equal((len(p.stdout.read()), p.wait()), (30000000, 6))
    # Closed: the command does not run on for ever.
    p = subprocess.Popen([*argv, "yes"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home))
    p.stdout.read(10)
    p.stdout.close()
    equal((p.wait(10), p.stderr.read()), (255, b""))
    # It cannot be written for another reason, and that is said.
    p = subprocess.run([*argv, "echo in"], stdin=subprocess.DEVNULL, stdout=open("/dev/full", "wb"), stderr=subprocess.PIPE, env=home_env(home), timeout=10)
    equal((p.stderr, p.returncode), (b"bssh: cannot write to stdout\n", 255))
    # A forwarded connection stays, whatever else comes from stdin.
    echo, _ = raw_server(lambda c, n: copy_back(c))
    port = free_port()
    p = subprocess.Popen([bssh, "-L", f"{port}:127.0.0.1:{echo}", *argv[1:], "echo in; sleep 0.5; echo more; exec sleep 1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home))
    p.stdout.read(3)
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(b"x")
        equal(s.recv(1), b"x")
        p.stdout.close()
        time.sleep(0.6)
        with contextlib.suppress(BrokenPipeError):
            p.stdin.write(b"typed")
            p.stdin.close()
        time.sleep(0.2)
        s.sendall(b"y")
        equal(s.recv(1), b"y")
    equal((p.wait(10), p.stderr.read()), (255, b""))
    p = subprocess.run(["sh", "-c", '"$@" 2>&-', "sh", *argv, "echo err >&2; echo in; exit 4"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=home_env(home), timeout=10)
    equal((p.stdout, p.returncode), (b"in\n", 4))


def cpu(pid):
    f = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


@case
def quiet_while_nothing_happens():
    home = known_home()
    for shell in ('"$@"', '"$@" </dev/null', '"$@" <&-'):
        t = Terminal(home, "-tt" if shell == '"$@"' else "-T", "-p", plain, "127.0.0.1", "echo go; sleep 2; echo done", shell="exec " + shell).expect("go")
        before = cpu(t.p.pid)
        time.sleep(1.5)
        equal(cpu(t.p.pid) - before < 0.05, True, f"{shell}: {cpu(t.p.pid) - before} s of work in 1.5 s")
        t.expect("done").end(0)


@case
def terminal():
    home = known_home()
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty size; echo $TERM; tty; read x; stty size; exit 9", size=(33, 101))
    t.expect("33 101").expect("xterm-test").expect("/dev/pts")
    t.resize(44, 88)
    time.sleep(0.3)
    has(t.send("\r").expect("44 88").end(9), "Connection to 127.0.0.1 closed.")
    # The settings of the terminal are the same there.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty -a; echo end", shell='old=$(stty -g); stty -ixon intr ^g; "$@"; stty $old')
    has(t.expect("end").end(0), " cs8 ", " -ixon ", "intr = ^G")
    # A shell, and Ctrl-C goes to it and not to bssh.
    t = Terminal(home, "-p", plain, "127.0.0.1", env={"PS1": "$ "})
    t.send("echo a$((1+1))b\r").expect("a2b").send("sleep 9\r")
    time.sleep(0.3)
    t.send("\x03").send("echo c$((1+2))d; exit 5\r").expect("c3d").end(5)
    # Whether there is a terminal.
    ask = lambda *o, shell=None: Terminal(home, *o, "-p", plain, "127.0.0.1", "test -t 0 && echo yes. || echo no.", shell=shell)
    ask().expect("no.").end(0)
    ask("-t").expect("yes.").end(0)
    has(ask("-t", shell='"$@" </dev/null').expect("no.").end(0), "Pseudo-terminal will not be allocated")
    ask("-tt", shell='"$@" </dev/null').expect("yes.").end(0)
    t = Terminal(home, "-T", "-p", plain, "127.0.0.1").send("test -t 0 || echo no$((1+1)); exit\r\x04").expect("no2").end(0)


@case
def escape_keys():
    home = known_home()
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; exec cat -v").expect("go")
    t.send("\r~?").expect("terminate connection").send("~#").expect("~# is not available in bssh").send("~~x\r").expect("~x").send("a~.\r").expect("a~.")
    has(t.send("~.").end(255), "Connection to 127.0.0.1 closed.")
    t = Terminal(home, "-e", "^]", "-p", plain, "127.0.0.1", "-t", "echo go; exec cat -v").expect("go").send("~.\r").expect("~.").send("\x1d.").end(255)
    t = Terminal(home, "-e", "none", "-p", plain, "127.0.0.1", "-t", "echo go; read x; exit 3").expect("go").send("~.\r").end(3)
    # Without a terminal there are no such keys.
    equal(run(home, "-p", plain, "127.0.0.1", "cat", input=b"~.\n~?\n")[0], "~.\n~?\n")
    # Output without end keeps neither these keys nor Ctrl-C waiting.
    Terminal(home, "-p", plain, "127.0.0.1", "-t", "yes").expect("y").send("\r~.").end(255, 3)
    Terminal(home, "-p", plain, "127.0.0.1", "-t", "trap : INT; yes; exit 6").expect("y").send("\x03").end(6, 3)
    # They work as soon as Ctrl-C does not, and what is typed waits.
    home = new_home([nasty["mute"]])
    is_raw = lambda t: not termios.tcgetattr(t.fd)[3] & termios.ISIG
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty["mute"], "127.0.0.1").expect("password: ").send("right answer\r")
    wait_for(lambda: is_raw(t), "a raw terminal")
    t.send("\x03x\r~?").expect("terminate connection").send("\r~.").end(255, 3)
    net = Net(int(plain), delay=0.15)
    home = new_home([net.port, plain])
    t = Terminal(home, "-p", net.port, "127.0.0.1", "-t", "echo go; read x; read y; echo $y$x; exit 3")
    wait_for(lambda: is_raw(t), "a raw terminal")
    equal(b"go" in t.out, False)
    t.send("early\rbird\r").expect("go").expect("birdearly").end(3)
    # A server that takes no more input does not keep them waiting either, and neither does a forwarded connection that is still open.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty raw -echo; echo go; exec sleep 30").expect("go")
    for _ in range(60):
        t.send("x" * 1000)
        time.sleep(0.002)
    t.send("\r~.").end(255, 3)
    echo, _ = raw_server(lambda c, n: copy_back(c))
    port = free_port()
    t = Terminal(home, "-p", plain, "-L", f"{port}:127.0.0.1:{echo}", "127.0.0.1", "-t", "echo go; read x").expect("go")
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(b"x")
        equal(s.recv(1), b"x")
        t.send("\r")
        wait_for(lambda: not is_raw(t), "the terminal as it was")
        # The session's window is nobody's any more.
        t.resize(40, 120)
        time.sleep(0.2)
        s.sendall(b"y")
        equal(s.recv(1), b"y")
        t.send("\x03").end(255, 3)
    # Suspended, the terminal is the shell's again.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; exec cat", shell='set -m; "$@"; echo stopped; fg; echo "=$?"').expect("go").send("\r~\x1a").expect("stopped")
    has(t.send("back\r").expect("back").send("\r~.").end(0), "=255")
    # The same when somebody else stops it, also after the key was used once.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; exec cat", shell='set -m; "$@"; echo stopped 1; fg; echo "stopped 2 $(stty -a | grep -ow -e "-*icanon")"; fg; echo "=$?"').expect("go")
    t.send("\r~\x1a").expect("stopped 1").send("back\r").expect("back")
    pid = int(sh("pgrep", "-s", os.getsid(t.p.pid), "-x", "bssh"))
    os.kill(pid, signal.SIGTSTP)
    t.expect("stopped 2 icanon")
    has(t.send("again\r").expect("again").send("\r~.").end(0), "=255")


@case
def signals_and_lost_connections():
    home = known_home()
    for how in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; sleep 20").expect("go")
        t.p.send_signal(how)
        t.end(255)
    cut = []
    port, connections = raw_server(lambda c, n: cut.append(c) or through(c, plain))
    home = new_home([port])
    t = Terminal(home, "-p", port, "127.0.0.1", "-t", "echo go; sleep 20").expect("go")
    cut[0].shutdown(socket.SHUT_RDWR)
    has(t.end(255), "Connection closed by [127.0.0.1]:")


def through(c, port):
    with socket.create_connection(("127.0.0.1", port)) as d:
        while True:
            r, _, _ = select.select([c, d], [], [])
            data = r[0].recv(65536)
            if not data:
                return
            (d if r[0] is c else c).sendall(data)


# --- forwards and jump hosts ---


@case
def server_alive():
    net = Net(int(plain))
    home = new_home([net.port])
    ask = ("-oServerAliveInterval=1", "-p", net.port, "127.0.0.1")
    # Somebody who answers but has nothing to say is not dead.
    equal(run(home, "-oServerAliveCountMax=1", *ask, "sleep 2.5; echo in; exit 3"), ("in\n", "", 3))
    p = subprocess.Popen([bssh, "-oServerAliveCountMax=2", *map(str, ask), "echo go; sleep 30"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home))
    p.stdout.read(3)
    net.stall("down")
    begun = time.time()
    has(p.stderr.read().decode(), f"Timeout, server [127.0.0.1]:{net.port} not responding.")
    equal((p.wait(), 2 < time.time() - begun < 4.5), (255, True), f"after {time.time() - begun} s")
    net.cut()


@case
def forwards():
    home = known_home()
    echo, _ = raw_server(lambda c, n: [c.sendall(b"hello "), copy_back(c)])
    port, dead = free_port(), free_port()
    p = subprocess.Popen([bssh, "-N", "-L", f"{port}:127.0.0.1:{echo}", "-L", f"127.0.0.1:{dead}:127.0.0.1:1", "-p", str(plain), "127.0.0.1"], stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    wait_for(lambda: listens(dead), "the forward")

    def once(size):
        data = os.urandom(size)
        with socket.create_connection(("127.0.0.1", port)) as s:
            threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR))).start()
            got = b""
            while part := s.recv(65536):
                got += part
        equal(got == b"hello " + data, True, f"{size} bytes through the forward: {len(got)}")

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for f in [pool.submit(once, size) for size in (0, 1, 100000, 3000000, 5, 6, 7, 1000000) * 2]:
            f.result(15)
    with socket.create_connection(("127.0.0.1", dead)) as s:
        equal(s.recv(10), b"")
    # More connections than there are channels: they wait.
    many = [socket.create_connection(("127.0.0.1", port)) for _ in range(80)]
    for s in many:
        s.shutdown(socket.SHUT_WR)
    for s in many:
        equal(s.recv(10), b"hello ")
        s.close()
    # The port is taken.
    out, err, got = run(home, "-L", f"{port}:127.0.0.1:1", "-p", plain, "127.0.0.1", "echo in")
    equal((out, got), ("in\n", 0))
    has(err, "Address already in use", "Could not request local forwarding.")
    equal(run(home, "-oExitOnForwardFailure=yes", "-L", f"{port}:127.0.0.1:1", "-p", plain, "127.0.0.1", "echo in")[::2], ("", 255))
    equal(run(home, "-oClearAllForwardings=yes", "-L", f"{port}:127.0.0.1:1", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    p.terminate()
    equal(p.wait(5), 255)
    has(p.stderr.read().decode(), "refused")


@case
def more_connections_than_channels():
    # They come at once and at several ports, so that every listener is ready in the same moment.
    home = known_home()
    echo, _ = raw_server(lambda c, n: copy_back(c))
    ports = [free_port() for _ in range(8)]
    p = subprocess.Popen([bssh, "-N", *[x for q in ports for x in ("-L", f"127.0.0.1:{q}:127.0.0.1:{echo}")], "-p", str(plain), "127.0.0.1"], stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    wait_for(lambda: listens(ports[-1]), "the forwards")

    def say(s):
        s.sendall(b"x")
        equal(s.recv(1), b"x")

    many = [socket.create_connection(("127.0.0.1", ports[n % 8])) for n in range(59)]
    for s in many:
        say(s)
    p.send_signal(signal.SIGSTOP)
    late = [socket.create_connection(("127.0.0.1", q)) for q in ports]
    p.send_signal(signal.SIGCONT)
    time.sleep(0.3)
    equal(p.poll(), None)
    for s in many:
        say(s)
        s.close()
    for s in late:
        say(s)
        s.close()
    p.terminate()
    equal((p.wait(5), p.stderr.read()), (255, b""))


@case
def many_forwards():
    home = known_home()
    echo, _ = raw_server(lambda c, n: copy_back(c))
    # Two listeners each, for both kinds of address. The first ports of a range that is free.
    first = next(p for p in range(20000, 30000, 200) if not any(listens(q) for q in range(p, p + 150)))
    p = subprocess.Popen([bssh, *[x for q in range(first, first + 150) for x in ("-L", f"{q}:127.0.0.1:{echo}")], "-p", str(plain), "127.0.0.1", "echo go; cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=home_env(home), start_new_session=True)
    equal(p.stdout.read(3), b"go\n")
    for q in (first, first + 149):
        with socket.create_connection(("127.0.0.1", q)) as s:
            s.sendall(b"x")
            equal(s.recv(1), b"x")
    equal((*p.communicate(b"in"), p.returncode), (b"in", b"", 0))


@case
def forward_to_a_slow_reader():
    # The service sends all it has and closes. Whoever reads slowly still gets everything, even after the session's end.
    home, size = known_home(), 12_000_000
    # It answers whoever asked and has nothing more to say.
    service, _ = raw_server(lambda c, n: [c.recv(1) and c.recv(1) == b"" and c.sendall(b"z" * size), c.close()])
    port = free_port()
    p = subprocess.Popen([bssh, "-L", f"{port}:127.0.0.1:{service}", "-p", str(plain), "127.0.0.1", "sleep 1"], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    wait_for(lambda: listens(port), "the forward")
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        s.connect(("127.0.0.1", port))
        s.sendall(b"x")
        s.shutdown(socket.SHUT_WR)
        got = 0
        while part := s.recv(65536):
            got += len(part)
            time.sleep(0.01)
    equal((got, p.wait(5), p.stderr.read()), (size, 0, b""))


def copy_back(c):
    while data := c.recv(65536):
        c.sendall(data)
    c.close()


@case
def stdin_and_stdout_through():
    home = known_home()
    echo, _ = raw_server(lambda c, n: [c.sendall(b"hello "), copy_back(c)])
    data = os.urandom(3_000_000)
    # A shell in it: the options win over `-tt` of the file, and a command has no meaning.
    for more in ([], ["-tt", "-L", f"{free_port()}:127.0.0.1:1"]):
        out, err, got = run(home, *more, "-W", f"127.0.0.1:{echo}", "-p", plain, "127.0.0.1", input=data, text=False)
        equal((out == b"hello " + data, err, got), (True, "", 0), f"{len(out)} bytes")
    out, err, got = run(home, "-W", "127.0.0.1:1", "-p", plain, "127.0.0.1")
    equal((out, got), ("", 255))
    has(err, "open failed: connect failed: Connection refused", "stdio forwarding failed")
    (home / ".ssh/known_hosts").write_text(line_for(closed) + line_for(plain) + line_for(other, "other", "inner"))
    out, err, got = run(home, "-W", f"127.0.0.1:{echo}", "-p", closed, "127.0.0.1")
    equal((out, got), ("", 255))
    has(err, "open failed: administratively prohibited", "stdio forwarding failed")
    # The other end closes first: whoever reads stdout sees it, though stdin is still open.
    once, _ = raw_server(lambda c, n: [c.sendall(b"bye"), c.close()])
    p = subprocess.Popen([bssh, "-W", f"127.0.0.1:{once}", "-p", str(plain), "127.0.0.1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=home_env(home), start_new_session=True)
    equal(p.stdout.read(), b"bye")
    p.stdin.close()
    equal(p.wait(5), 0)
    # What people have it for.
    r = subprocess.run(["ssh", "-F", "none", "-i", home / ".ssh/id_ed25519", "-o", f"UserKnownHostsFile={home}/.ssh/known_hosts", "-o", "HostKeyAlias=inner", "-o", f"ProxyCommand={bssh} -W %h:%p -p {plain} 127.0.0.1",
                        "-p", str(other), "127.0.0.1", "cat; exit 3"], input=data, capture_output=True, timeout=20, env=home_env(home))
    equal((r.stdout == data, r.stderr, r.returncode), (True, b"", 3))


@case
def jump_hosts():
    home = new_home([plain, other, third])
    (home / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "other") + line_for(third, "third"))
    big = os.urandom(5_000_000)
    for jumps in (f"127.0.0.1:{plain}", f"{me}@127.0.0.1:{plain},ssh://127.0.0.1:{third}"):
        out, err, got = run(home, "-J", jumps, "-p", other, "127.0.0.1", "cat; exit 7", input=big, text=False)
        equal((hashlib.sha256(out).digest(), err, got), (hashlib.sha256(big).digest(), "", 7), jumps)
    # From the configuration, with a name that only the jump host has to know, and settings of its own for the jump host.
    config = f"Host inner\n ProxyJump gate\n HostName 127.0.0.1\n Port {other}\nHost gate\n HostName 127.0.0.1\n Port {plain}\n IdentityFile {dir}/user-rsa\n"
    home2 = new_home([], config=config)
    (home2 / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "other"))
    equal(run(home2, "inner", "echo in"), ("in\n", "", 0))
    t = Terminal(home2, "inner", "-t", "echo go; read x; echo $x; exit 2").expect("go").send("typed\r").expect("typed").end(2)
    # Every server is asked about under its own name, and the first connection stays while a person thinks.
    (home2 / ".ssh/known_hosts").write_text(line_for(plain))
    t = Terminal(home2, "inner", "echo in").expect(f"'[127.0.0.1]:{other}'").expect("])? ")
    time.sleep(0.5)
    t.send("yes\r").expect("in").end(0)
    equal((home2 / ".ssh/known_hosts").read_text(), line_for(plain) + line_for(other, "other"))
    # The jump host leads somewhere else.
    (home / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "third"))
    has(run(home, "-J", f"127.0.0.1:{plain}", "-p", other, "127.0.0.1", "echo in")[1], "HAS CHANGED", f"[127.0.0.1]:{other}")
    # It refuses, or cannot get there.
    (home / ".ssh/known_hosts").write_text(line_for(closed) + line_for(plain))
    has(run(home, "-J", f"127.0.0.1:{closed}", "-p", other, "127.0.0.1", "echo in")[1], f"The jump host [127.0.0.1]:{closed} refused to connect to 127.0.0.1 port {other}: administratively prohibited")
    has(run(home, "-J", f"127.0.0.1:{plain}", "-p", 1, "127.0.0.1", "echo in")[1], "The jump host", "connect failed")
    has(run(home, "-J", f"127.0.0.1:{plain}", "-p", plain, "127.0.0.1", "echo in")[1], "twice on the way")
    # Each password is for the server that the prompt names.
    home = new_home([password, second], key=None)
    t = Terminal(home, "-J", f"127.0.0.1:{password}", "-p", code, "127.0.0.1", "-oStrictHostKeyChecking=accept-new", "echo in")
    t.expect("Password: ").send("right answer\r").expect("Password: ").send("right answer\r").expect("code: ").send("123456789012\r").expect("in").end(0)


# --- other programs ---


@case
def jump_hosts_that_go_away():
    # The way to the server ends together with a question from it, and nobody is left to take the answer.
    first, second = Net(int(plain)), Net(int(sshd("asks", "ClientAliveInterval 1", host_keys=["other"])))
    home = new_home([first.port])
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(line_for(second.port, "other"))
    p = subprocess.Popen([bssh, "-J", f"127.0.0.1:{first.port}", "-p", str(second.port), "127.0.0.1", "echo go; cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home), start_new_session=True, bufsize=0)
    p.stdout.read(3)
    first.stall("down")
    time.sleep(1.6)
    second.cut()
    for _ in range(3):
        time.sleep(0.1)
        p.stdin.write(b"x")
    time.sleep(0.2)
    first.flow()
    equal((p.wait(5), p.stderr.read().decode()), (255, f"Connection closed by [127.0.0.1]:{second.port}\n"))
    # The jump host's last bytes and its end arrive together: the output and the exit status in them count.
    net = Net(int(plain))
    home = new_home([net.port])
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(line_for(other, "other"))
    p = subprocess.Popen([bssh, "-J", f"127.0.0.1:{net.port}", "-p", str(other), "127.0.0.1", "echo go; sleep 0.5; echo out; echo err >&2; exit 7"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=home_env(home), start_new_session=True)
    p.stdout.read(3)
    net.stall("down")
    time.sleep(1)
    net.links[0]["ends"][1].shutdown(socket.SHUT_RD)
    net.flow()
    out, err = p.communicate(timeout=5)
    equal((out, err.decode().splitlines()[:1], p.returncode), (b"out\n", ["err"], 7))


@case
def git_rsync_scp():
    home = known_home()
    git = lambda *a: sh("git", "-c", "user.name=x", "-c", "user.email=x@x", "-c", "init.defaultBranch=main", *a, cwd=home, env=home_env(home, GIT_SSH_COMMAND=bssh, GIT_CONFIG_NOSYSTEM="1"))
    git("init", "-q", "--bare", home / "far.git")
    git("clone", "-q", f"ssh://{me}@127.0.0.1:{plain}{home}/far.git", "near")
    (home / "near/file").write_text("text\n")
    git("-C", "near", "add", "file")
    git("-C", "near", "commit", "-q", "-m", "one")
    git("-C", "near", "push", "-q", "origin", "HEAD:main")
    git("clone", "-q", "-b", "main", f"ssh://{me}@127.0.0.1:{plain}{home}/far.git", "again")
    equal((home / "again/file").read_text(), "text\n")
    (home / "tree/sub").mkdir(parents=True)
    (home / "tree/sub/big").write_bytes(os.urandom(3_000_000))
    env = home_env(home)
    sh("rsync", "-a", "-e", f"{bssh} -p {plain}", f"{home}/tree/", f"127.0.0.1:{home}/copy/", env=env)
    sh("rsync", "-a", "-e", f"{bssh} -p {plain}", f"{me}@127.0.0.1:{home}/copy/", f"{home}/back/", env=env)
    equal((home / "back/sub/big").read_bytes() == (home / "tree/sub/big").read_bytes(), True, "rsync")
    sh("scp", "-q", "-S", bssh, "-P", plain, home / "tree/sub/big", f"127.0.0.1:{home}/scp", env=env)
    sh("scp", "-q", "-S", bssh, "-P", plain, f"127.0.0.1:{home}/scp", home / "scp-back", env=env)
    equal((home / "scp-back").read_bytes() == (home / "tree/sub/big").read_bytes(), True, "scp")


# --- servers that misbehave ---


def clean(text):
    """No character that a terminal acts on, except what bssh itself needs."""
    for c in text:
        if ord(c) < 32 and c not in "\r\n\t" or 0x7F <= ord(c) < 0xA0 or 0x202A <= ord(c) <= 0x202E:
            raise Wrong(f"{c!r} reached the terminal: {text!r}")


@case
def texts_with_control_characters():
    home = new_home([nasty["escapes"]])
    t = Terminal(home, "-p", nasty["escapes"], "127.0.0.1", "x")
    t.expect("Welcome\\033[2J").expect("Name\\033").expect("Instruction\\033").expect("Code\\033").send("1\r").expect("first")
    out = t.end(255)
    clean(out)
    has(out, "Received disconnect from", "Go away\\033[2J")
    # Text of several lines cannot pass for another server's question.
    home, port = new_home([nasty["menu"]]), nasty["menu"]
    t = Terminal(home, "-oPreferredAuthentications=keyboard-interactive", "-p", port, "127.0.0.1", "x").expect("Two").expect("2. Call").expect("target's password: ")
    lines = t.out.decode().replace("\r\n", "\n").split("\n")
    equal(([x for x in lines if not x.startswith(f"({me}@127.0.0.1) ")], len(lines)), ([], 7), "lines without a name")
    t.send("\x03").end(-signal.SIGINT)
    home = new_home([banner])
    out, err, got = run(home, "-p", banner, "127.0.0.1", "echo in")
    equal((out, got), ("in\n", 0))
    clean(err)
    has(err, "Hello \\033]0;title\\007")
    equal(run(home, "-q", "-p", banner, "127.0.0.1", "echo in"), ("in\n", "", 0))


@case
def servers_that_refuse():
    home = new_home([nasty[m] for m in nasty])
    t = Terminal(home, "-p", nasty["never"], "127.0.0.1", "x")
    for _ in range(3):
        t.expect("password: ").send("another secret\r")
    has(t.end(255), "Permission denied (publickey,password,keyboard-interactive).")
    for mode, message in (("nosession", "refused a session"), ("noshell", "refused to start")):
        t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty[mode], "127.0.0.1", "x").expect("password: ").send("right answer\r")
        has(t.end(255), message)
    for mode in ("cut", "bye"):
        t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty[mode], "127.0.0.1", "-t", "x").expect("password: ").send("right answer\r").expect("first").end(255)
    # The command had ended, but nobody can say whether everything came.
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty["exitcut"], "127.0.0.1", "x").expect("password: ").send("right answer\r").expect("first")
    has(t.end(0), f"Connection closed by [127.0.0.1]:{nasty['exitcut']}")
    # What comes on a new channel with an old number does not end up in the old one's output.
    port = free_port()
    t = Terminal(home, "-oPreferredAuthentications=password", "-L", f"{port}:127.0.0.1:1", "-p", nasty["reuse"], "127.0.0.1", "x").expect("password: ").send("right answer\r").expect("last")
    equal("xxx" in t.end(5), False)
    t = Terminal(home, "-p", nasty["quiet"], "127.0.0.1", "x").expect("Welcome").send("\x03").end(-signal.SIGINT)
    # Questions without end, all of them empty: the user can still leave.
    t = Terminal(home, "-p", nasty["ask"], "127.0.0.1", "x").expect("Code").send("1\r")
    time.sleep(0.5)
    t.send("\x03").end(-signal.SIGINT)


@case
def servers_that_do_not_speak_ssh():
    def talk(*parts, wait=0):
        def go(c, n):
            with contextlib.suppress(OSError):
                for p in parts:
                    c.sendall(p)
                time.sleep(wait)
                c.close()

        return raw_server(go)[0]

    home = new_home()
    for port in (
        talk(b""), talk(b"\0" * 100000), talk(b"HTTP/1.1 400 Bad Request\r\n\r\n"), talk(b"SSH-1.5-old\r\n"), talk(b"x\n" * 100000), talk(b"SSH-2.0-" + b"y" * 1000000),
        talk(b"SSH-2.0-x\r\n" + os.urandom(100000)), talk(b"SSH-2.0-x\r\n\xff\xff\xff\xff"), talk(b"SSH-2.0-x\r\n"),
    ):
        out, err, got = run(home, "-p", port, "127.0.0.1", "x", timeout=10)
        equal((out, got, err != ""), ("", 255, True), err)
        clean(err)
    begun = time.time()
    out, err, got = run(home, "-oConnectTimeout=1", "-p", talk(wait=9), "127.0.0.1", "x", timeout=10)
    equal((got, 0.9 < time.time() - begun < 3), (255, True), err)
    has(err, "timed out")


def pieces(label, secret):
    """As in memtest/pieces.py: in both byte orders, inverted, and without the first bytes, where free() writes."""
    ends = [s[i:i + 16] for s in (secret, secret[::-1]) for i in {min(16, len(s) - 16), len(s) - 16}]
    return "".join(f"{label} {bytes(~b & 255 for b in p).hex()}\n" for p in ends)


def in_memory(home, *args, typed=(), secrets):
    """Logs in, and lets the client search its own memory while a command runs."""
    file = home / "look"
    file.write_text("".join(pieces(l, s) for l, s in secrets.items()) + pieces("control", b"nothing secret, so it is in memory"))
    t = Terminal(home, *args, "127.0.0.1", "echo in; cat # nothing secret, so it is in memory", env={"LD_PRELOAD": look, "LOOK": str(file)})
    for question, answer in typed:
        t.expect(question).send(answer + "\r")
    t.expect("in\r\n")
    t.p.send_signal(signal.SIGUSR1)
    found = home / "look.found"
    wait_for(lambda: found.exists() and "done" in found.read_text(), "the search")
    t.send("\x03").end()
    return set(found.read_text().split()) - {"done"}


@case
def no_secret_stays_in_memory():
    text = (dir / "user-long").read_text()
    data, pub = base64.b64decode("".join(text.split("\n")[1:-2])), base64.b64decode((dir / "user-long.pub").read_text().split()[1])[-32:]
    seed = data[data.rindex(pub) - 32:data.rindex(pub)]
    h = bytearray(hashlib.sha512(seed).digest())
    h[0], h[31] = h[0] & 248, h[31] & 127 | 64
    key = {"seed": seed, "scalar": bytes(h[:32]), "prefix": bytes(h[32:]), "text": text.split("\n")[3].encode()}
    locked = dir / "user-long-locked"
    home = known_home(key=None)
    # Only what is there can be missing.
    equal(in_memory(home, "-p", long_password, "-oPreferredAuthentications=password", "-oUserKnownHostsFile=/dev/null", "-oStrictHostKeyChecking=no", typed=[("password: ", LONG)], secrets={"password": LONG.encode()}), {"control"})
    equal(in_memory(home, "-p", plain, "-i", dir / "user-long", secrets=key), {"control"})
    equal(in_memory(home, "-p", plain, "-i", locked, typed=[("passphrase", LONG)], secrets={**key, "passphrase": LONG.encode()}), {"control"})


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

try:
    for target, mode in (("bssh.main", "--dev"), ("ssh2drive.main", "--release"), ("bssh.testserver.main", "--dev")):
        name = {"bssh.main": bssh, "ssh2drive.main": drive, "bssh.testserver.main": hostile}[target]
        if os.environ.get("BUILT") != "yes":
            subprocess.run(["blood", "build", target, mode, "-o", name], check=True, cwd=root, env=blood, stdout=subprocess.DEVNULL)
    subprocess.run(["gcc", "-std=c11", "-O2", "-shared", "-fPIC", "-o", look, "memtest/look.c"], check=True, cwd=root)
    (dir / "home").mkdir()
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
    prints = {k: sh("ssh-keygen", "-lf", dir / f"host-{k}.pub").split()[1] for k in ("ed25519", "ecdsa")}
    (dir / "banner").write_bytes(b"Hello \x1b]0;title\x07\r\n")
    plain, other, third = sshd("plain"), sshd("other", host_keys=["other"]), sshd("third", host_keys=["third"])
    closed, banner = sshd("closed", "AllowTcpForwarding no"), sshd("banner", f"Banner {dir}/banner")
    password, long_password = dialog_server("password", "password=right answer"), dialog_server("long", f"password={LONG}")
    code = dialog_server("code", "password=right answer", "code=123456789012")
    second = dialog_server("second", "password=x", "code=123456789012", "second=yes")
    nasty = {m: with_port_file(m, [hostile, dir / "host-ed25519", "PORT", m]) for m in ("escapes", "never", "ask", "menu", "noshell", "nosession", "mute", "exitcut", "cut", "bye", "reuse", "quiet")}

    failed, before = 0, private()

    def attempt(f):
        begun = time.time()
        try:
            f()
            return f, None, time.time() - begun
        except Exception as e:
            return f, shorter(f"{type(e).__name__}: {e}"), time.time() - begun

    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        for f, wrong, took in pool.map(attempt, [f for f in cases if only.search(f.__name__)]):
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
    for p in started:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(p.pid, signal.SIGTERM) if os.getpgid(p.pid) == p.pid else p.terminate()
    if os.environ.get("KEEP"):
        shutil.copytree(dir, os.environ["KEEP"], ignore_dangling_symlinks=True, symlinks=True, ignore=lambda d, n: [x for x in n if stat.S_ISSOCK(os.lstat(os.path.join(d, x)).st_mode)])
    shutil.rmtree(dir, ignore_errors=True)
