"""A bssh-server of its own for tests: throwaway keys, 127.0.0.1, a high port, and a copy of the program under a path that
nothing else has, so that its processes can be found afterwards."""
import concurrent.futures, os, pwd, shutil, signal, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
OPTIONS = ["-F", "none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20"]
ME = pwd.getpwuid(os.getuid()).pw_name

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


def eventually(f, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if f():
            return True
        time.sleep(0.02)
    return False


class Server:
    def __init__(self, exe, settings="", home=None):
        # The checks of sshd's StrictModes refuse key files below /tmp, which everybody may write to.
        base = home or os.path.expanduser("~/.cache")
        os.makedirs(base, exist_ok=True)
        self.dir = tempfile.mkdtemp(prefix="bssh-test.", dir=base)
        if os.getuid() == 0:
            os.chmod(self.dir, 0o755)
        self.exe = shutil.copy(exe, self.dir + "/bssh-server")
        self.host = keygen(self.dir + "/host")
        self.key = keygen(self.dir + "/key")
        self.lines = [self.key]
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.settings = settings
        self.write_known(self.host)

    def write_known(self, host):
        open(self.dir + "/known", "w").write("[127.0.0.1]:%d %s\n" % (self.port, " ".join(host.split()[:2])))

    def write(self):
        text = "Port %d\nListenAddress 127.0.0.1\n" % self.port
        if "HostKey" not in self.settings:
            text += "HostKey %s/host\n" % self.dir
        if "AuthorizedKeysFile" not in self.settings:
            text += "AuthorizedKeysFile %s/authorized\n" % self.dir
        open(self.dir + "/conf", "w").write(text + self.settings)
        with open(self.dir + "/authorized", "w") as f:
            f.write("\n".join(self.lines) + "\n")
        os.chmod(self.dir + "/authorized", 0o644)

    def start(self):
        self.write()
        self.log_file = open(self.dir + "/log", "ab")
        self.process = subprocess.Popen([self.exe, "-f", self.dir + "/conf"], stderr=self.log_file, stdin=subprocess.DEVNULL)
        if not eventually(lambda: "listening" in self.log() or self.process.poll() is not None, 20) or self.process.poll() is not None:
            print(self.log())
            sys.exit("the server does not start")
        self.at_rest = {p: self.descriptors(p) for p in self.processes()}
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
                    found[int(p)] = words[1].decode() if words[1].startswith(b"=") else "listener"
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
        except OSError:
            return None

    def is_at_rest(self):
        now = self.processes()
        return now.keys() == self.at_rest.keys() and all(self.descriptors(p) == n for p, n in self.at_rest.items())

    def options(self, key="key", *more):
        return OPTIONS + ["-i", "%s/%s" % (self.dir, key), "-o", "UserKnownHostsFile=%s/known" % self.dir, "-o", "HostKeyAlias=[127.0.0.1]:%d" % self.port, *more]

    def ssh(self, *words, key="key", user=ME, options=(), input=None, timeout=40, **more):
        return run(["ssh", *self.options(key, *options), "-p", str(self.port), user + "@127.0.0.1", *words], input, timeout, **more)

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=30)
        return s

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        self.process.wait()

    def remove(self):
        shutil.rmtree(self.dir)


def all_at_once(functions, workers=8):
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        for f, r in [(f, pool.submit(f)) for f in functions]:
            try:
                r.result()
            except Exception as e:
                check("%s raised %s: %s" % (getattr(f, "__name__", f), type(e).__name__, e), False)


def finish(name):
    print("%s %s: %d checks, %d failed" % ("FAIL" if failures else "ok  ", name, checks, len(failures)))
    sys.exit(1 if failures else 0)
