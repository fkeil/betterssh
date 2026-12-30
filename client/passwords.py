#!/usr/bin/env python3
"""From a password to a key, and a second factor after a password, with real accounts, their passwords, and the real servers: bssh-server and sshd, both as root, in a small virtual
machine of server/tests/machine.py. client/passwords.py [PATTERN ...]. It takes the programs that
test.sh leaves in out/, needs what machine.py needs, and runs for a minute."""
import base64, concurrent.futures, glob, hashlib, hmac, os, pty, re, select, shutil, socket, struct, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
SSHD = "/usr/sbin/sshd"
PASSWORD = "correct horse 7"  # Of accounts that live for a minute.
PEOPLE = ["me", "anna", "ben", "carl", "dora", "frank", "gina", "hugo"]
ASKS = "from now on? (yes/no/never) [no] "


def outside():
    sys.path.insert(0, HERE + "/../server/tests")
    sys.dont_write_bytecode = True
    import machine
    kernel = next((k for k in machine.KERNELS if k and os.access(k, os.R_OK)), None)
    if not kernel or not shutil.which("qemu-system-x86_64") or not os.path.exists("/usr/bin/busybox"):
        sys.exit("skip  passwords: no kernel that can be read (BSSH_TEST_KERNEL), qemu-system-x86_64 or busybox")
    with tempfile.TemporaryDirectory(prefix="bssh-passwords.") as t:
        for name, program in (("server", "server-for-client"), ("bssh-for-server", "bssh"), ("nativedrive", "drive-for-client")):
            os.symlink(f"{HERE}/../out/{program}", f"{t}/{name}")
        root = t + "/root"
        os.mkdir(root)
        machine.pack(root, t + "/server")
        machine.copy(SSHD, root)
        for d in ("/usr/lib/openssh", "/usr/libexec/openssh", "/usr/lib/ssh"):
            for f in ("sshd-session", "sshd-auth"):
                if os.path.exists(f"{d}/{f}"):
                    machine.copy(f"{d}/{f}", root)
        for shell in ("zsh", "fish"):
            if shutil.which(shell):
                machine.copy(shutil.which(shell), root)
        shutil.copy(__file__, root + "/test/passwords.py")
        init = machine.INIT.replace("sys.argv = ['whole.py', '/usr/sbin/bssh-server'] + '$parts'.split(); import whole; whole.main()", "sys.argv = ['passwords.py', '$parts']; import passwords; passwords.inside()")
        assert init != machine.INIT
        with open(root + "/init", "w") as f:
            f.write(init)
        with open(t + "/image", "wb") as out:
            names = subprocess.run(["find", ".", "-print0"], cwd=root, capture_output=True, check=True).stdout
            subprocess.run(["cpio", "-o", "-0", "-H", "newc", "-R", "0:0", "--quiet"], input=names, stdout=out, cwd=root, check=True)
        # A machine for each at the same time, because they are slow without /dev/kvm.
        with concurrent.futures.ThreadPoolExecutor() as pool:
            good = list(pool.map(lambda part: machine.boot(kernel, t + "/image", part), sys.argv[1:] or ["our_server", "sshd_and_bash", "sshd_and_other", "others_may", "disk", "only_after", "after_both", "for_a_change", "on_the_server"]))
        sys.exit(0 if all(good) else 1)


# --- in the machine ---


def write(path, text, mode=0o644):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def accounts():
    crypted = subprocess.run(["openssl", "passwd", "-6", PASSWORD], capture_output=True, text=True).stdout.strip()
    today = int(time.time()) // 86400
    shells = {"carl": "/usr/bin/zsh", "dora": "/usr/bin/fish"}
    shell = lambda name: shells[name] if os.path.exists(shells.get(name, "")) else "/bin/ash" if name in shells else "/bin/bash"
    write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbssh:x:900:900::/nonexistent:/bin/false\nsshd:x:901:901::/run/sshd:/bin/false\n" + "".join(f"{n}:x:{1000 + i}:{1000 + i}::/home/{n}:{shell(n)}\n" for i, n in enumerate(PEOPLE)))
    write("/etc/group", "root:x:0:\nbssh:x:900:\nsshd:x:901:\ntty:x:5:\nshadow:x:42:\n" + "".join(f"{n}:x:{1000 + i}:\n" for i, n in enumerate(PEOPLE)))
    write("/etc/shadow", f"root:!:{today}::::::\nbssh:!:{today}::::::\nsshd:!:{today}::::::\n" + "".join(f"{n}:{crypted}:{today}:0:99999:7:::\n" for n in PEOPLE), 0o600)
    write("/etc/hosts", "127.0.0.1 localhost web1 web2\n")
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
    write("/etc/shells", "/bin/bash\n/bin/ash\n" + "".join(s + "\n" for s in shells.values()))
    write("/etc/profile", "PS1='$ '\n")
    rules = "auth required pam_unix.so\naccount required pam_unix.so\npassword required pam_deny.so\nsession required pam_permit.so\n"
    write("/etc/pam.d/bssh", rules)
    write("/etc/pam.d/sshd", rules)
    for i, n in enumerate(PEOPLE):
        os.makedirs("/home/" + n, exist_ok=True)
        os.chown("/home/" + n, 1000 + i, 1000 + i)
        os.chmod("/home/" + n, 0o700)


def servers():
    os.makedirs("/run/sshd", exist_ok=True)
    os.makedirs("/etc/ssh", exist_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/etc/ssh/host"], check=True)
    write("/etc/ssh/ours", "Port 2201\nListenAddress 127.0.0.1\nHostKey /etc/ssh/host\nPerSourcePenalties no\n")
    for d in ("/", "/var"):  # The server wants that of every directory above its store.
        os.chmod(d, 0o755)
    # One server where a key alone is enough, and one that lets nobody in without a second factor.
    for port, mfa in ((2203, "Mfa available\nMfaAfter password"), (2204, "Mfa required"), (2205, "Mfa available\nMfaAfter password\nPasswordLogin always")):
        os.makedirs(f"/var/mfa{port}", mode=0o700)
        write(f"/etc/ssh/ours{port}", f"Port {port}\nListenAddress 127.0.0.1\nHostKey /etc/ssh/host\nPerSourcePenalties no\nLocalAttach no\n{mfa}\nMfaStore /var/mfa{port}\n")
    write("/etc/ssh/theirs", "Port 2202\nListenAddress 127.0.0.1\nHostKey /etc/ssh/host\nUsePAM yes\nPasswordAuthentication yes\nStrictModes yes\nPerSourcePenalties no\nPidFile none\n")
    env = {"PATH": os.environ["PATH"]}
    for argv in (*(["/usr/sbin/bssh-server", "-f", f] for f in ("/etc/ssh/ours", "/etc/ssh/ours2203", "/etc/ssh/ours2204", "/etc/ssh/ours2205")), [SSHD, "-D", "-e", "-f", "/etc/ssh/theirs"]):
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=open(f"/var/log/{os.path.basename(argv[0])}", "ab"), stderr=subprocess.STDOUT, env=env)
    os.makedirs("/home/me/.ssh", mode=0o700)
    public = open("/etc/ssh/host.pub").read()
    write("/home/me/.ssh/known_hosts", "".join(f"[{h}]:{p} {public}" for h in ("web1", "web2") for p in (2201, 2202, 2203, 2204, 2205)))
    write("/home/me/.ssh/config", "Host web1\n    Port 2201\nHost web2\n    Port 2202\n")
    subprocess.run(["chown", "-R", "me:me", "/home/me"], check=True)
    time.sleep(1)


class Bad(Exception):
    pass


def as_me():
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    os.environ.clear()
    os.environ.update(HOME="/home/me", PATH="/usr/bin:/bin", TERM="xterm", USER="me", HISTFILE="/dev/null")
    os.chdir("/home/me")


class Terminal:
    def __init__(self, *args, more={}):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            as_me()
            os.environ.update(more)
            os.execv("/test/bssh", ["bssh", *args])
        self.out, self.at = b"", 0

    def expect(self, text, seconds=15):
        end = time.time() + seconds
        while (i := self.out.find(text.encode(), self.at)) < 0:
            if time.time() > end:
                raise Bad(f"{text!r} did not come:\n{self.out.decode(errors='replace')}")
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    self.out += os.read(self.fd, 65536)
                except OSError:
                    end = 0
        self.at = i + len(text.encode())
        return self

    def send(self, text):
        os.write(self.fd, text.encode())
        return self

    def end(self):
        limit = time.time() + 15
        while time.time() < limit:
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    self.out += os.read(self.fd, 65536)
                except OSError:
                    break
        os.close(self.fd)
        return os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1]), self.out.decode(errors="replace")


def equal(got, want, what=""):
    if got != want:
        raise Bad(f"{what}: got {got!r}, want {want!r}")


def ask(name, host, *steps):
    t = Terminal(f"{name}@{host}").expect("assword: ").send(PASSWORD + "\r").expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    for s in steps:
        t = t.send(s[1:]) if s.startswith(">") else t.expect(s)
    t.send("exit 5\r")
    code, out = t.end()
    return out


def command(name, host, *options, password=None):
    t = Terminal(*options, f"{name}@{host}", "echo in")
    if password:
        t.expect("assword: ").send(password + "\r")
    return t.end()


def keys_of(name):
    f = f"/home/{name}/.ssh/authorized_keys"
    return open(f).read() if os.path.exists(f) else None


def our_server_closes_the_password():
    ask("anna", "web1", "takes no password for anna any more, only the key in /home/me/.ssh/id_ed25519_anna@web1_2201")
    time.sleep(0.5)
    equal(" bssh-key:me@" in keys_of("anna"), True, keys_of("anna"))
    code, out = command("anna", "web1")
    equal((code, out), (0, "in\r\n"), "with the key")
    # What bssh said is true.
    code, out = command("anna", "web1", "-oPubkeyAuthentication=no", "-oNumberOfPasswordPrompts=1", password=PASSWORD)
    equal((code, "Permission denied" in out), (255, True), out)
    # Another account has its password still.
    equal(command("ben", "web1", password=PASSWORD)[0], 0, "ben")


def sshd_and_bash():
    sshd_goes_on_with_the_password("ben")


def sshd_and_other_shells():
    sshd_goes_on_with_the_password("carl", "dora")


def sshd_goes_on_with_the_password(*names):
    for name in names:
        ask(name, "web2", "still takes the password as well.")
        equal(command(name, "web2"), (0, "in\r\n"), f"{name} with the key")
        equal(command(name, "web2", "-oPubkeyAuthentication=no", password=PASSWORD)[0], 0, f"{name} with the password")
        equal((len(keys_of(name).splitlines()), os.stat(f"/home/{name}/.ssh/authorized_keys").st_uid), (1, 1000 + PEOPLE.index(name)), name)


def others_may_write():
    os.chmod("/home/frank", 0o777)
    ask("frank", "web2", "Trying the key", "as long as others may write to /home/frank. Take that right away", ">yes\r", "The key works")
    equal(oct(os.stat("/home/frank").st_mode & 0o777), "0o755")
    equal(command("frank", "web2"), (0, "in\r\n"))
    # Our server says it by itself, and nothing changes.
    os.chmod("/home/gina", 0o777)
    ask("gina", "web1", "does not write to /home/gina: it is a link, or others may write to it, too", "The new key was deleted")
    equal((keys_of("gina"), os.path.exists("/home/me/.ssh/id_ed25519_gina@web1_2201")), (None, False))
    equal(command("gina", "web1", password=PASSWORD)[0], 0, "the password")


def a_full_disk():
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=16k,mode=700,uid=1007,gid=1007", "none", "/home/hugo"], check=True)
    os.mkdir("/home/hugo/.ssh", 0o700)
    others = "# mine\n" * 580
    write("/home/hugo/.ssh/authorized_keys", others, 0o600)
    subprocess.run(["chown", "-R", "hugo:hugo", "/home/hugo"], check=True)
    with open("/home/hugo/full", "wb", buffering=0) as f:
        try:
            while f.write(b"x" * 4096):
                pass
        except OSError:
            pass
    for host in ("web1", "web2"):
        ask("hugo", host, "could not write", "The new key was deleted")
        equal(keys_of("hugo"), others, host)
        equal(os.listdir("/home/hugo/.ssh"), ["authorized_keys"], host)


CODE, APP, KEPT = "erification code: ", "The first code that the app shows: ", "type the name of a new file for them: "


class Factor:
    """What the app knows, and the administrator."""

    def __init__(self, name, port):
        self.name, self.port, self.seed = name, port, None

    def ticket(self):
        out = subprocess.run(["/usr/sbin/bssh-server", "-f", f"/etc/ssh/ours{self.port}", "mfa", "ticket", self.name], capture_output=True, text=True, check=True).stdout
        return re.search(r"\n    ([A-Z2-7-]{19})\n", out)[1]

    def shown(self, t):
        """On the page with the new app. Goes on to the recovery codes."""
        groups = re.search(r"\r\n    ((?:[A-Z2-7]{4} ){7}[A-Z2-7]{4})\r\n", t.expect(APP).out.decode())[1]
        self.seed = base64.b32decode(groups.replace(" ", ""))
        return t.send(self.code() + "\r").expect(KEPT)

    def code(self):
        b = hmac.new(self.seed, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
        at = b[19] & 15
        return "%06d" % ((struct.unpack(">I", b[at:at + 4])[0] & 0x7FFFFFFF) % 1000000)

    def fresh_code(self):
        """The server takes no code twice, so it has to forget the last one."""
        for f in glob.glob(f"/var/mfa{self.port}/[0-9]*"):
            text = open(f).read()
            with open(f, "w") as out:
                out.write(re.sub(r"(?m)^used .*$", "used 0", text))
        return self.code()

    def client(self, *args):
        return Terminal(*args[:2] if args[:1] == ("mfa",) else (), "-p", str(self.port), *args[2 if args[:1] == ("mfa",) else 0:], f"{self.name}@web1")


def a_code_only_after_a_password():
    f = Factor("anna", 2203)
    ticket = f.ticket()
    t = f.shown(f.client("mfa", "setup").expect("assword: ").send(PASSWORD + "\r").expect("Enrolment code").expect("): ").send(ticket + "\r"))
    equal(t.send("\r").expect("The second factor is set up").end()[0], 0)
    # Nobody hears which of the two was wrong.
    t = f.client()
    for password, code in (("wrong", f.fresh_code()), (PASSWORD, "000000")):
        t.expect("assword: ").send(password + "\r").expect(CODE).send(code + "\r").expect("The password is wrong, or the code is, or the code was used before.")
    t.expect("assword: ").send(PASSWORD + "\r").expect(CODE).send(f.fresh_code() + "\r")
    # The login was a good one, so there is no need for another code, and with the key there is none either.
    t.expect(ASKS).send("yes\r").expect("for none: ").send("\r").expect("The key works").send("exit 5\r").end()
    equal(f.client("mfa", "status").end(), (0, "anna@[web1]:2203: set up, 10 recovery codes left\r\n"))
    # The password is closed now, and with it the way to a code. Then only an enrolment code helps.
    t = f.client("mfa", "codes").expect("asks for one only after a password").expect("assword: ").send("\x04").expect("wants to see a code first").expect("bssh mfa setup, with an enrolment code")
    equal(t.end()[0], 1)
    ticket, before = f.ticket(), f.seed
    f.shown(f.client("mfa", "setup").expect("assword: ").send("\x04").expect("): ").send(ticket + "\r")).send("\r").expect("The second factor is set up").end()
    equal(f.seed != before, True)


def a_code_for_a_change():
    """With a key that needs none, where the password is good for something still."""
    f = Factor("gina", 2205)
    f.shown(f.client("mfa", "setup").expect("assword: ").send(PASSWORD + "\r").expect("): ").send(f.ticket() + "\r")).send("\r").end()
    t = Terminal("key", "add", "-p", "2205", "gina@web1").expect("assword: ").send(PASSWORD + "\r").expect(CODE).send(f.fresh_code() + "\r").expect("for none: ").send("\r")
    equal(t.expect("The key works").end()[0], 0)
    t = f.client("mfa", "codes").expect("asks for one only after a password").expect("assword: ").send(PASSWORD + "\r").expect(CODE).send(f.fresh_code() + "\r").expect(KEPT)
    equal(t.send("\r").expect("good from now on").end()[0], 0)


def a_code_after_both():
    f = Factor("ben", 2204)
    ticket = f.ticket()
    # The server says nothing about it to somebody with a wrong password.
    t = f.client().expect("assword: ").send("wrong\r").expect(CODE).send(ticket + "\r").expect("does not take that").expect("assword: ").send(PASSWORD + "\r").expect(CODE).send(ticket + "\r")
    f.shown(t).send("\r").expect("The second factor is set up").expect(ASKS).send("yes\r").expect("for none: ").send("\r")
    out = t.expect("takes the key, and asks for something else after it").send("exit 5\r").end()[1]
    t = f.client("-oPasswordAuthentication=no").expect(CODE).send(f.fresh_code() + "\r").expect("$ ").send("exit 6\r")
    equal(t.end()[0], 6, out)


def on_the_server_itself():
    """`bssh sessions` without a HOST: the server is root there, and somebody else's program at such a place is told nothing."""
    t = Terminal("ben@web1").expect("assword: ").send(PASSWORD + "\r").expect(ASKS).send("no\r").expect("$ ").send("/test/bssh sessions; echo status=$?\r")
    t.expect("SESSION  STARTED").expect("you are here").expect("status=0").send("exit\r").end()
    code, out = Terminal("sessions").end()
    equal((code, "only in a login to the bssh server of this machine" in out), (255, True), out)
    ready, heard = os.pipe(), os.pipe()
    if os.fork() == 0:
        os.setgid(1002)
        os.setuid(1002)
        s = socket.socket(socket.AF_UNIX)
        s.bind("/tmp/theirs")
        os.chmod("/tmp/theirs", 0o666)
        s.listen()
        os.write(ready[1], b"x")
        c = s.accept()[0]
        try:
            c.sendall(b"BSSHLOC1\x00" + bytes(32))
            os.write(heard[1], b"%d" % len(c.recv(100)))
        except OSError:
            os.write(heard[1], b"0")
        os._exit(0)
    os.read(ready[0], 1)
    code, out = Terminal("sessions", more={"BSSH_ATTACH": "/tmp/theirs"}).end()
    equal((code, out.strip()), (255, "The program behind /tmp/theirs belongs to another user. It was told nothing."))
    equal(os.read(heard[0], 9), b"0")


def inside():
    accounts()
    servers()
    failed = 0
    for f in (our_server_closes_the_password, sshd_and_bash, sshd_and_other_shells, others_may_write, a_full_disk, a_code_only_after_a_password, a_code_after_both, a_code_for_a_change, on_the_server_itself):
        if not re.search(sys.argv[1], f.__name__):
            continue
        try:
            f()
            print("ok   " + f.__name__.replace("_", " "))
        except Exception as e:
            failed += 1
            print(f"FAIL {f.__name__}: {type(e).__name__} {e}")
            for log in ("bssh-server", "sshd"):
                print(open("/var/log/" + log).read()[-1500:])
    print(f"ok   passwords and keys as root: {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    outside()
