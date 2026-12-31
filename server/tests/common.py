"""A bssh-server of its own for tests: throwaway keys, 127.0.0.1, a high port, and a copy of the program under a path that
nothing else has, so that its processes can be found afterwards. Without root the account is that of whoever runs the test, so
the server gets an empty home for it (HomeDirectory), and nothing starts before that has been seen to work. Everything it
writes is in one directory, which goes at the end, also after a failure and at a SIGTERM; with KEEP=1 it stays."""
import atexit, concurrent.futures, os, pwd, shutil, signal, socket, subprocess, sys, tempfile, threading, time, traceback

OPTIONS = ["-F", "none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20"]
ME = pwd.getpwuid(os.getuid()).pw_name

# A thread that computes makes every system call of the others wait this long for its turn, and looking for the processes of a
# server takes thousands: 2 s with the usual 5 ms, which is too late for what lives for 3 s.
sys.setswitchinterval(0.0001)

REAL_HOME = os.path.expanduser("~")
# Whoever runs this may sit at a display. No test shows anything there, and none asks it for a cookie.
for name in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY"):
    os.environ.pop(name, None)
if os.getuid() != 0:
    # For bssh as the client, which would otherwise keep its list of native servers in the real home.
    os.environ["BSSH_TEST_HOME"] = tempfile.mkdtemp(prefix="bssh-test.")
    atexit.register(shutil.rmtree, os.environ["BSSH_TEST_HOME"], True)


def private():
    """Size and time of what no test may touch. In the virtual machine all accounts are the test's own."""
    seen = {}
    if os.getuid() == 0:
        return seen
    for name in (".bash_history", ".ssh", ".ssh/known_hosts", ".ssh/authorized_keys", ".profile", ".bashrc", ".cache/bssh", ".cache/bssh/native_hosts", ".Xauthority"):
        try:
            st = os.stat(os.path.join(REAL_HOME, name))
            seen[name] = (st.st_size, st.st_mtime_ns)
        except OSError:
            seen[name] = None
    return seen


before = private()
signal.signal(signal.SIGTERM, lambda *_: sys.exit("ended"))

checks, failures, lock = 0, [], threading.Lock()


def check(name, good, seen=None):
    global checks
    with lock:
        checks += 1
        if not good:
            failures.append(name)
            print("FAIL", name, "" if seen is None else repr(seen)[:1500], flush=True)
    return good


def run(command, input=None, timeout=40, **more):
    """Exit status, stdout, stderr."""
    try:
        r = subprocess.run(command, input=input, capture_output=True, timeout=timeout, stdin=None if input is not None else subprocess.DEVNULL, **more)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        return "timeout", e.stdout or b"", e.stderr or b""


def keygen(path, *more):
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-C", "test", "-f", path, *(more or ("-t", "ed25519"))], check=True)
    return open(path + ".pub").read().strip()


def reserved():
    """A port for somebody else to listen on, which nobody else gets for as long as the socket is there: it does not listen itself,
    and with SO_REUSEADDR on both sides Linux lets the other one in."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    return s, s.getsockname()[1]


def eventually(f, seconds=20):
    """For events that must come. How soon depends on how busy the machine is, so the time is only there to end a test that fails."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if f():
            return True
        time.sleep(0.02)
    return False


class Server:
    # A shell has been seen to get the test's home. What comes after that may change the settings, but not this one.
    seen = False

    def __init__(self, exe, settings="", base=None, client="ssh"):
        self.client = client
        self.dir = tempfile.mkdtemp(prefix="bssh-test.", dir=base)
        atexit.register(self.clear)
        # Below the home, because key files elsewhere in /tmp are refused: everybody may write there.
        self.authorized = self.dir + "/authorized"
        if os.getuid() == 0:
            os.chmod(self.dir, 0o755)
        else:
            self.home = self.dir + "/home"
            os.mkdir(self.home, 0o700)
            self.authorized = self.home + "/authorized"
            for name in (".bash_profile", ".bashrc", ".profile", ".zshenv"):
                open(self.home + "/" + name, "w").write("unset HISTFILE\nPS1='$ '\n")
        # Not by this process: what another thread starts meanwhile would hold the copy open for writing until its own exec, and so
        # long nobody can run it (ETXTBSY).
        self.exe = self.dir + "/bssh-server"
        subprocess.run(["cp", exe, self.exe], check=True)
        self.host = keygen(self.dir + "/host")
        self.key = keygen(self.dir + "/key")
        # Only for the look at the home, whatever the test makes of the others.
        self.lines = [self.key, keygen(self.dir + "/first")]
        self.place, self.port = reserved()
        self.settings = settings
        self.write_known(self.host)

    def write_known(self, host):
        open(self.dir + "/known", "w").write("[127.0.0.1]:%d %s\n" % (self.port, " ".join(host.split()[:2])))

    def write(self):
        text = "Port %d\nListenAddress 127.0.0.1\n" % self.port
        if "HostKey" not in self.settings:
            text += "HostKey %s/host\n" % self.dir
        if "AuthorizedKeysFile" not in self.settings:
            text += "AuthorizedKeysFile %s\n" % self.authorized
        if os.getuid() != 0:
            text += "HomeDirectory %s\n" % self.home
        open(self.dir + "/conf", "w").write(text + self.settings)
        with open(self.authorized, "w") as f:
            f.write("\n".join(self.lines) + "\n")
        os.chmod(self.authorized, 0o644)

    def start(self, before=None):
        """`before` runs in the listener's process before the program does."""
        self.write()
        self.log_file = open(self.dir + "/log", "ab")
        self.process = subprocess.Popen([self.exe, "-f", self.dir + "/conf"], stderr=self.log_file, stdin=subprocess.DEVNULL, preexec_fn=before)
        if not eventually(lambda: "listening" in self.log() or self.process.poll() is not None, 20) or self.process.poll() is not None:
            print(self.log())
            sys.exit("the server does not start")
        if os.getuid() != 0 and not self.seen:
            # Not a login shell yet, and its own start files are the test's.
            r = self.ssh("echo $HOME $HISTFILE", key="first")
            if r[1].decode() != self.home + "\n":
                self.stop()
                sys.exit("a shell of this test would see the real home: %r" % (r,))
            self.seen = True
            # Its processes end in their own time, too, and must not be taken for those of the test.
            eventually(lambda: set(self.processes().values()) <= {"listener", "=sign", "=help", "=reserve"}, 20)
        # Its processes start in their own time.
        self.at_rest = None
        while self.at_rest is None or not self.is_at_rest():
            self.at_rest = {p: self.descriptors(p) for p in self.processes()}
            time.sleep(0.1)
        return self

    def log(self):
        return open(self.dir + "/log", errors="replace").read()

    def processes(self):
        """The processes of this server that are alive: pid -> role."""
        found = {}
        for p in os.listdir("/proc"):
            if not p.isdigit():
                continue
            try:
                words = open("/proc/%s/cmdline" % p, "rb").read().split(b"\0")
                if self.owns(p):
                    found[int(p)] = words[1].decode() if words[1:] and words[1].startswith(b"=") else "listener"
            except OSError:
                pass
        return found

    def owns(self, pid):
        # An undumpable process does not show its executable to anybody but root; its parent is known, though.
        try:
            return os.readlink("/proc/%s/exe" % pid).startswith(self.exe)
        except OSError:
            words = open("/proc/%s/cmdline" % pid, "rb").read()
            return words.startswith(b"bssh-server\0=") and self.ancestor(int(pid))

    def ancestor(self, pid):
        while pid > 1:
            if pid == self.process.pid:
                return True
            pid = int(open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[1])
        return False

    def role(self, name):
        return [p for p, r in self.processes().items() if r == name]

    @staticmethod
    def descriptors(pid):
        try:
            return len(os.listdir("/proc/%d/fd" % pid))
        except PermissionError:
            # The list of such a process is for root, but Linux says how long it is.
            return os.stat("/proc/%d/fd" % pid).st_size
        except OSError:
            return None

    def is_at_rest(self):
        now = self.processes()
        return now.keys() == self.at_rest.keys() and all(self.descriptors(p) == n for p, n in self.at_rest.items())

    def options(self, key="key", *more):
        return OPTIONS + ["-i", "%s/%s" % (self.dir, key), "-o", "UserKnownHostsFile=%s/known" % self.dir, "-o", "HostKeyAlias=[127.0.0.1]:%d" % self.port, *more]

    def ssh(self, *words, key="key", user=ME, options=(), input=None, timeout=40, **more):
        return run([self.client, *self.options(key, *options), "-p", str(self.port), user + "@127.0.0.1", *words], input, timeout, **more)

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=30)
        return s

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        self.process.wait()

    def clear(self):
        """At the end of the test, whatever became of it."""
        if hasattr(self, "process") and self.process.poll() is None:
            self.stop()
        self.place.close()
        if os.environ.get("KEEP"):
            print("kept:", self.dir)
        else:
            shutil.rmtree(self.dir, ignore_errors=True)


def all_at_once(functions, workers=8):
    """What each of them returns, None after a failure."""
    said = []
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        for f, r in [(f, pool.submit(f)) for f in functions]:
            try:
                said.append(r.result())
            except Exception as e:
                said.append(None)
                where = [(os.path.basename(x.filename), x.lineno) for x in traceback.extract_tb(e.__traceback__)]
                check("%s raised %s: %s" % (getattr(f, "__name__", f), type(e).__name__, e), False, where)
    return said


def finish(name):
    check("the real home is untouched", private() == before, (before, private()))
    print("%s %s: %d checks, %d failed" % ("FAIL" if failures else "ok  ", name, checks, len(failures)))
    sys.exit(1 if failures else 0)
