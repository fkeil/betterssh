#!/usr/bin/env python3
"""What people do every day, with OpenSSH's own tools: commands, terminals, copies, git, rsync, forwarding, and the options of a
key's line. `daily.py PROGRAM [--client PROGRAM [--ssh2]] [PART...]`: as an ordinary user, for that user only. Our client speaks the native
protocol, unless the server has none (`--ssh2`). As root this is part of whole.py."""
import fcntl, hashlib, os, pty, re, select, signal, socket, struct, subprocess, sys, termios, threading, time
from common import *

# As root this runs in a slow machine.
BIG = os.urandom(1 << 20) * (24 if os.getuid() else 5)


class Terminal:
    """A client on a terminal, for what needs one."""

    def __init__(self, command, size=(24, 80)):
        self.seen = b""
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))
            os.environ["TERM"] = "xterm-256color"
            os.execvp(command[0], command)

    def until(self, text, seconds=15):
        end = time.monotonic() + seconds
        while text.encode() not in self.seen and time.monotonic() < end:
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    self.seen += os.read(self.fd, 65536)
                except OSError:
                    break
        return text.encode() in self.seen

    def type(self, text):
        os.write(self.fd, text.encode())

    def resize(self, rows, cols):
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def end(self, seconds=15):
        """The exit status."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.until("\0never", 0.05)
            pid, st = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                os.close(self.fd)
                return os.waitstatus_to_exitcode(st)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)
        os.close(self.fd)
        return "timeout"


class Daily:
    def __init__(self, server, user=ME, home=None):
        self.s, self.user = server, user
        # The native protocol has fewer ciphers, and refuses a channel whole.
        self.native = server.client != "ssh" and "NativeProtocol no" not in server.settings
        self.fast = [] if self.native else ["-o", "Ciphers=aes128-gcm@openssh.com"]
        self.no_terminal = b"refused a session" if self.native else b"PTY allocation request failed"
        self.home = home or server.home
        self.keys = {}
        self.work = server.dir + "/work"
        os.mkdir(self.work)
        if os.getuid() == 0:
            os.chmod(self.work, 0o777)

    def lines(self):
        """The lines of authorized_keys for the keys that may not do everything."""
        self.echo = socket.create_server(("127.0.0.1", 0))
        self.other = socket.create_server(("127.0.0.1", 0))
        for s in (self.echo, self.other):
            threading.Thread(target=self.echo_all, args=(s,), daemon=True).start()
        for name, options in {
            "forced": 'command="echo forced; echo $SSH_ORIGINAL_COMMAND"', "restrict": "restrict", "nopty": "no-pty",
            "restrictpty": "restrict,pty", "open": 'permitopen="127.0.0.1:%d"' % self.echo.getsockname()[1], "noforward": "no-port-forwarding",
            "fromhere": 'from="127.0.0.0/8"', "fromthere": 'from="192.0.2.1"', "expired": 'expiry-time="20200101"', "later": 'expiry-time="22000101"',
            "environment": 'environment="FROM_KEY=yes"', "unknown": "tunnel=\"0\"", "authority": "cert-authority",
        }.items():
            self.keys[name] = keygen("%s/%s" % (self.s.dir, name))
            self.s.lines.append(options + " " + self.keys[name])
        keygen(self.s.dir + "/stranger")
        for name, kind in {"rsa": ("-t", "rsa", "-b", "2048"), "p256": ("-t", "ecdsa", "-b", "256"), "p521": ("-t", "ecdsa", "-b", "521")}.items():
            self.s.lines.append(keygen("%s/%s" % (self.s.dir, name), *kind))

    @staticmethod
    def echo_all(listener):
        def one(c):
            while b := c.recv(65536):
                c.sendall(b)
            c.sendall(b" the end")
            c.close()
        while True:
            c, _ = listener.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()

    def ssh(self, *words, **more):
        return self.s.ssh(*words, user=self.user, **more)

    def commands(self):
        check("output and status", self.ssh("echo out; echo err >&2; exit 7") == (7, b"out\n", b"err\n"), self.ssh("echo out; echo err >&2; exit 7"))
        check("true", self.ssh("true") == (0, b"", b""))
        r = self.ssh("kill -TERM $$")
        check("ended by a signal", r[0] == 255 and b"signal 15" not in r[1], r)
        check("the end of the input", self.ssh("cat; echo done", input=b"in") == (0, b"indone\n", b""))
        check("no input at all", self.ssh("wc -c", input=b"") == (0, b"0\n", b""))
        env = dict(x.split("=", 1) for x in self.ssh("env")[1].decode().splitlines() if "=" in x)
        check("environment", env.get("USER") == self.user and env.get("LOGNAME") == self.user and env.get("HOME") == self.home and "SHELL" in env and
              re.fullmatch(r"127.0.0.1 \d+ 127.0.0.1 %d" % self.s.port, env.get("SSH_CONNECTION", "")) and "SSH_TTY" not in env, env)
        r = self.ssh("echo $LANG $LC_ALL-$OTHER", options=["-o", "SendEnv=LANG LC_* OTHER"], env={**os.environ, "LANG": "C.UTF-8", "LC_ALL": "C", "OTHER": "x"})
        check("variables of the client", r[1] == b"C.UTF-8 C-\n", r)
        # What the server changes for itself is not for others: limits are those it was started with, and signals do what they
        # always do, even if the server was started with some of them ignored.
        look = "ulimit -aS; ulimit -aH"
        r, here = self.ssh(look), run(["bash", "-c", look])
        check("limits", os.getuid() == 0 or r[1] == here[1], set(r[1].splitlines()) ^ set(here[1].splitlines()))
        r = self.ssh("grep Sig[BI] /proc/self/status")
        check("signals", [int(x, 16) for x in re.findall(rb":\s*(\w+)", r[1])] == [0, 0], r)
        check("nobody else may write to new files", self.ssh("umask")[1] == b"0022\n")
        check("the home directory", self.ssh("pwd")[1].decode().strip() == self.home)
        check("a file from the client does not block the server", self.ssh("exec 0<&-; echo x; sleep 0.2", input=BIG)[:2] == (0, b"x\n"))
        check("nothing of the server is open in a command", self.ssh("ls /proc/self/fd | tr '\\n' ' '")[1] in (b"0 1 2 3 ", b"0 1 2 3 4 "), self.ssh("ls -l /proc/self/fd"))
        r = self.ssh("sleep 30 >/dev/null 2>&1 </dev/null & echo $!")
        pid = int(r[1])
        check("a program in the background stays", r[0] == 0 and os.path.exists("/proc/%d" % pid), r)
        os.kill(pid, signal.SIGKILL)

    def much(self):
        want = hashlib.sha256(BIG).hexdigest()
        r = self.ssh("sha256sum", input=BIG, options=self.fast)
        check("much in", r[1].split()[0].decode() == want, r[2])
        path = self.s.dir + "/work/big"
        open(path, "wb").write(BIG)
        r = self.ssh("cat " + path, options=self.fast)
        check("much out", hashlib.sha256(r[1]).hexdigest() == want, r[2])
        r = self.ssh("cat", input=BIG, options=self.fast + ["-o", "RekeyLimit=2M"])
        check("much there and back, with new keys every 2 MiB", hashlib.sha256(r[1]).hexdigest() == want, r[2])

    def new_keys(self):
        """New keys every second, with data in both directions all the time."""
        p = subprocess.Popen(self.client("-v", "cat", options=["-o", "RekeyLimit=default 1s"]), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(self.work + "/rekey", "wb"))
        there, back = hashlib.sha256(), hashlib.sha256()
        def feed():
            end = time.monotonic() + 4.5
            while time.monotonic() < end:
                there.update(BIG)
                p.stdin.write(BIG)
            p.stdin.close()
        t = threading.Thread(target=feed)
        t.start()
        while x := p.stdout.read(1 << 20):
            back.update(x)
        t.join()
        status = p.wait()
        said = open(self.work + "/rekey", errors="replace").read()
        check("new keys every second lose nothing", status == 0 and there.digest() == back.digest(), (status, said[-1500:]))
        check("there were new keys", self.s.client != "ssh" or said.count("rekeying in progress") + said.count("set_newkeys: rekeying") + said.count("SSH2_MSG_NEWKEYS received") >= 3, said[-3000:])

    def ciphers(self):
        for c in ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"] + ["aes256-ctr", "aes128-ctr"] * (not self.native):
            for m in ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512"] if c.endswith("ctr") else ["-"]:
                more = [] if m == "-" else ["-o", "MACs=" + m]
                r = self.ssh("cat", input=BIG[:2000000], options=["-o", "Ciphers=" + c, "-o", "RekeyLimit=1M", *more])
                check("%s %s" % (c, m), r[1] == BIG[:2000000], r[2])

    def keys_of_every_kind(self):
        for k in ["rsa", "p256", "p521"]:
            check("a key of kind " + k, self.ssh("echo", k, key=k)[1].decode() == k + "\n")
        r = self.ssh("true", key="stranger")
        check("a key that is not listed", r[0] == 255 and b"Permission denied (publickey" in r[2], r)
        r = run([self.s.client, *self.s.options("stranger", "-i", self.s.dir + "/key"), "-p", str(self.s.port), self.user + "@127.0.0.1", "echo second"])
        check("the second key is the right one", r[1] == b"second\n", r)

    def client(self, *words, key="key", options=()):
        return [self.s.client, *self.s.options(key, *options), "-p", str(self.s.port), self.user + "@127.0.0.1", *words]

    def terminal(self):
        t = Terminal(self.client("-tt", "stty size; tty; echo \"$TERM $SSH_TTY\"; read x; stty size; echo got $x; exit 5"))
        check("size, name and type of a terminal", t.until("xterm-256color /dev/pts/") and b"24 80" in t.seen, t.seen)
        t.resize(50, 132)
        time.sleep(0.3)
        t.type("word\n")
        check("a new size arrives", t.until("50 132") and t.until("got word"), t.seen)
        check("the exit status from a terminal", t.end() == 5)

        t = Terminal(self.client())
        t.type("echo at$HOME.$HISTFILE.\n")
        check("the shell of a test is at the test's home and keeps no history", os.getuid() == 0 or t.until("at%s..\r" % self.home), t.seen)
        t.type("echo $0 one$((1+1)); shopt -q login_shell && echo it is a login shell\n")
        check("a login shell", t.until("-bash one2") and t.until("\nit is a login shell"), t.seen)
        t.type("sleep 100\n")
        time.sleep(0.4)
        t.type("\x03")
        t.type("echo after$((3+4))\n")
        check("Ctrl-C", t.until("after7", 5), t.seen)
        t.type("echo modes$(stty -a | tr -d ';' | tr ' ' '\\n' | grep -c -x -e echo -e isig -e icanon)\n")
        check("the modes of the terminal", t.until("modes3"), t.seen)
        t.type("sleep 77 & echo pid$!.\n")
        t.until("\npid")
        pid = re.search(rb"\npid(\d+)\.", t.seen) if t.until(".\r", 1) else None
        t.type("exit 9\n")
        check("a shell ends although something runs in the background", t.end() == 9, t.seen)
        os.kill(int(pid[1]), signal.SIGKILL)

    def copies(self):
        a, b, target = self.work + "/a file", self.work + "/b", self.user + "@127.0.0.1:"
        open(a, "wb").write(BIG[:5000000])
        os.mkdir(self.work + "/tree")
        for i in range(30):
            open("%s/tree/%d" % (self.work, i), "w").write("x" * i * 100)
        scp = ["scp", "-S", self.s.client, "-q", *self.s.options(), "-P", str(self.s.port)]
        for name, more in [("scp", []), ("scp, the old protocol", ["-O"])]:
            tag = "old" if more else "new"
            quoted = self.work + "/a\\ file" if more else a
            r = run([*scp, *more, a, target + b + tag])
            check(name + " there", r[0] == 0 and open(b + tag, "rb").read() == BIG[:5000000], r)
            r = run([*scp, *more, target + quoted, b + tag + "2"])
            check(name + " back", r[0] == 0 and open(b + tag + "2", "rb").read() == BIG[:5000000], r)
            r = run([*scp, *more, "-rp", self.work + "/tree", target + self.work + "/copy" + tag])
            check(name + " of a directory", r[0] == 0 and run(["diff", "-r", self.work + "/tree", self.work + "/copy" + tag])[0] == 0, r)
        batch = "put %s/b %s/viasftp\nls -l %s\nrename %s/viasftp %s/renamed\nget %s/renamed %s/back\n" % ((self.work,) * 7)
        open(b, "wb").write(BIG[:100000])
        r = run(["sftp", "-S", self.s.client, "-q", *self.s.options(), "-P", str(self.s.port), "-b", "-", self.user + "@127.0.0.1"], batch.encode())
        check("sftp", r[0] == 0 and open(self.work + "/back", "rb").read() == BIG[:100000], r)
        shell = " ".join([self.s.client, *self.s.options(), "-p", str(self.s.port)])
        for name, words in {"there": [self.work + "/tree/", target + self.work + "/rs1/"], "back": [target + self.work + "/tree/", self.work + "/rs2/"]}.items():
            r = run(["rsync", "-a", "-e", shell, *words])
            check("rsync " + name, r[0] == 0 and run(["diff", "-r", self.work + "/tree", self.work + "/rs" + ("1" if name == "there" else "2")])[0] == 0, r)

    def git(self):
        env = {**os.environ, "GIT_SSH_COMMAND": " ".join([self.s.client, *self.s.options(), "-p", str(self.s.port)]), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}
        bare, one, two = [self.work + "/" + x for x in ("bare.git", "one", "two")]
        url = "%s@127.0.0.1:%s" % (self.user, bare)
        def git(*words):
            return run(["git", *words], env=env)
        self.ssh("git init -q --bare -b main " + bare)
        git("init", "-q", "-b", "main", one)
        open(one + "/f", "wb").write(BIG[:2000000])
        for words in (["add", "f"], ["commit", "-qm", "x"]):
            git("-C", one, *words)
        r = git("-C", one, "push", "-q", url, "main")
        check("git push", r[0] == 0, r)
        r = git("clone", "-q", url, two)
        check("git clone", r[0] == 0 and open(two + "/f", "rb").read() == BIG[:2000000], r)

    def through(self, port, key="key", data=b"x" * 300000):
        return run(self.client(key=key, options=["-W", "127.0.0.1:%d" % port]), data)

    def one_forward(self, a, b):
        """With -W, which our own client does not have yet."""
        want = b"x" * 300000 + b" the end"
        check("a forwarded connection, with its end in both directions", self.through(a)[1] == want)
        check("permitopen lets one through", self.through(a, "open")[1] == want)
        for key, port in [("open", b), ("restrict", a), ("noforward", a)]:
            r = self.through(port, key)
            check("%s forwards nothing else" % key, r[0] == 255 and b"administratively prohibited" in r[2], r)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        r = self.through(s.getsockname()[1])
        check("nobody listens", r[0] == 255 and b"open failed" in r[2], r)
        s.close()

    def forwarding(self):
        a, b = self.echo.getsockname()[1], self.other.getsockname()[1]
        if self.s.client == "ssh":
            self.one_forward(a, b)
        # Many at once through one connection, and a name instead of an address.
        place, local = reserved()
        p = subprocess.Popen(self.client("-N", options=["-L", "127.0.0.1:%d:localhost:%d" % (local, a)]), stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def one(n, out):
            for _ in range(100):
                try:
                    c = socket.create_connection(("127.0.0.1", local), timeout=10)
                    break
                except OSError:
                    time.sleep(0.05)
            c.sendall(bytes([n]) * 50000)
            c.shutdown(socket.SHUT_WR)
            got = b""
            while x := c.recv(65536):
                got += x
            out.append(got == bytes([n]) * 50000 + b" the end")
        out = []
        threads = [threading.Thread(target=one, args=(n, out)) for n in range(20)]
        for t in threads: t.start()
        for t in threads: t.join()
        check("20 connections at once through -L", out == [True] * 20, out)
        p.terminate()
        p.wait()

    def options(self):
        check("command=", self.ssh("other words", key="forced")[1] == b"forced\nother words\n")
        r = run(["sftp", "-S", self.s.client, "-q", *self.s.options("forced"), "-P", str(self.s.port), "-b", "/dev/null", self.user + "@127.0.0.1"])
        check("command= also instead of sftp", r[0] != 0)
        for key in ["restrict", "nopty"]:
            r = self.ssh("tty", key=key, options=["-tt"])
            check(key + " gives no terminal", self.no_terminal in r[2], r)
        r = self.ssh("tty", key="restrictpty", options=["-tt"])
        check("restrict,pty gives one", b"/dev/pts/" in r[1], r)
        for key, good in {"fromhere": True, "fromthere": False, "expired": False, "later": True, "unknown": False, "authority": False}.items():
            r = self.ssh("echo in", key=key)
            check("a line with %s lets in: %s" % (key, good), (r[1] == b"in\n") == good, r)
        check("environment= is off", self.ssh("echo -$FROM_KEY-", key="environment")[1] == b"--\n")

    def sharing(self):
        path = self.s.dir + "/ctl"
        master = subprocess.Popen(self.client("-N", options=["-o", "ControlMaster=yes", "-o", "ControlPath=" + path]), stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        eventually(lambda: os.path.exists(path))
        more = ["-o", "ControlPath=" + path]
        out = []
        threads = [threading.Thread(target=lambda n=n: out.append(self.ssh("sleep 0.3; echo %d" % n, options=more)[1] == b"%d\n" % n)) for n in range(10)]
        for t in threads: t.start()
        for t in threads: t.join()
        check("ten commands on one connection", out == [True] * 10, out)
        # Its output is over before it is, and there is no input: ssh closes such a channel when it hears of that.
        late = self.ssh("exec >&- 2>&-; sleep 0.3; exit 7", input=b"", options=more)
        check("the status of a program that ends after its output", late == (7, b"", b""), late)
        waiting = [subprocess.Popen(self.client("-tt", "echo ready; read x", options=more), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(8)]
        for w in waiting:
            w.stdout.readline()
        r = self.ssh("tty", options=["-tt", *more])
        check("the ninth terminal is refused", b"PTY allocation request failed" in r[2], r)
        for w in waiting:
            w.communicate(b"\n", timeout=10)
        r = self.ssh("tty", options=["-tt", *more])
        check("there is room again", b"/dev/pts/" in r[1], r)
        master.terminate()
        master.wait()

    def signals(self):
        # No client of OpenSSH's sends a signal by itself, but a connection that ends does, or a session that nobody comes back to.
        mark = self.work + "/mark"
        for name, how in {"with a terminal": ["-tt"], "without one": []}.items():
            p = subprocess.Popen(self.client(*how, "exec 2>/dev/null; trap 'echo hup > %s; exit' HUP; echo ready; while true; do sleep 0.1; done" % mark), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            p.stdout.readline()
            p.kill()
            p.communicate()
            check("the end of the connection is a HUP " + name, eventually(lambda: os.path.exists(mark)))
            eventually(lambda: os.path.exists(mark) and os.unlink(mark) is None)

    def all(self):
        """Our own client does not share a connection yet."""
        return [self.commands, self.much, self.ciphers, self.keys_of_every_kind, self.terminal, self.copies, self.git, self.forwarding, self.options, self.signals, self.new_keys] + [self.sharing] * (self.s.client == "ssh")


def main():
    parts, client, more = sys.argv[2:], "ssh", ""
    if parts[:1] == ["--client"]:
        client, parts = os.path.abspath(parts[1]), parts[2:]
        os.access(client, os.X_OK) or sys.exit("there is no " + client)
        more = "ResumeTimeout 1\n"
        if parts[:1] == ["--ssh2"]:
            more, parts = "NativeProtocol no\n", parts[1:]
    s = Server(sys.argv[1], "PerSourceMaxStartups none\nMaxStartups 100\nPerSourcePenalties no\n" + more, client=client)
    d = Daily(s)
    d.lines()
    s.start()
    all_at_once([f for f in d.all() if not parts or f.__name__ in parts])
    r = s.ssh("true", user="root")
    check("other accounts are closed", r[0] == 255 and b"Permission denied" in r[2], r)
    check("everything is gone afterwards", eventually(s.is_at_rest, 10), (s.at_rest, s.processes(), [s.descriptors(p) for p in s.processes()]))
    s.stop()
    check("no process is left", eventually(lambda: not s.processes()), s.processes())
    if failures:
        print(s.log())
    finish("everyday use as %s with %s" % ("root" if os.getuid() == 0 else "a user", os.path.basename(client) + (", native" if d.native else ", SSH-2")))


if __name__ == "__main__":
    main()
