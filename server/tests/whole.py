"""The server as root, for all accounts. machine.py runs this in a virtual machine of its own; it writes accounts into /etc."""
import ctypes, fcntl, os, pwd, re, signal, socket, subprocess, sys, threading, time
import common
from common import *
import codes, daily, drive, inside, liar

# Throwaway passwords of a machine that lives for a minute.
OLD, NEW, LONG = "correct horse 7", "battery staple 8", "Zq7-lena-only-0123456789-abcdefghijklmnop"
PEOPLE = ["anna", "ben", "carl", "dora", "eve", "frank", "gina", "hugo", "ivan", "jack", "kate", "lena", "mona"]


def write(path, text, owner=0, mode=0o644):
    with open(path, "w") as f:
        f.write(text)
    os.chown(path, owner, owner)
    os.chmod(path, mode)


def accounts():
    crypted = run(["openssl", "passwd", "-6", OLD])[1].decode().strip()
    lena = run(["openssl", "passwd", "-6", LONG])[1].decode().strip()
    today = int(time.time()) // 86400
    users, shadow, groups = ["root:x:0:0:root:/root:/bin/bash", "bssh:x:900:900::/nonexistent:/bin/false"], ["root:%s:%d:0:99999:7:::" % (crypted, today), "bssh:!:%d::::::" % today], ["root:x:0:", "bssh:x:900:", "extra:x:2000:ben,anna", "module:x:2001:", "tty:x:5:", "shadow:x:42:"]
    for i, name in enumerate(PEOPLE):
        uid = 1001 + i
        users.append("%s:x:%d:%d::/home/%s:%s" % (name, uid, uid, name, "/bin/none" if name == "frank" else "/bin/bash"))
        groups.append("%s:x:%d:" % (name, uid))
        changed, ends = (0 if name in ("carl", "jack") else today), ({"dora": str(today - 5), "kate": str(today - 5), "mona": str(today)}.get(name, ""))
        shadow.append("%s:%s%s:%d:0:99999:7::%s:" % (name, "!" if name == "eve" else "", lena if name == "lena" else crypted, changed, ends))
        os.mkdir("/home/" + name, 0o700)
        os.chown("/home/" + name, uid, uid)
    write("/etc/passwd", "\n".join(users) + "\n")
    write("/etc/group", "\n".join(groups) + "\n")
    write("/etc/shadow", "\n".join(shadow) + "\n", mode=0o640)
    write("/etc/hosts", "127.0.0.1 localhost\n")
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
    write("/etc/shells", "/bin/bash\n")
    write("/etc/profile", "PS1='$ '\n")
    write("/etc/environment", "FROM_PAM=yes\nSSH_CONNECTION=lies\n")
    write("/etc/motd", "Welcome to the machine\n")
    os.makedirs("/etc/security", exist_ok=True)
    write("/etc/security/limits.conf", "ben - nofile 777\nben - core 1000\nben - memlock 640\n")
    write("/etc/record", "#!/bin/bash\necho $PAM_TYPE $PAM_USER $PAM_RHOST >> /var/log/pam\n", mode=0o755)
    write("/etc/security/group.conf", "*;*;ben;Al0000-2400;module\n")
    write("/etc/pam.d/bssh", """auth optional pam_group.so
auth required pam_unix.so
account required pam_nologin.so
account required pam_unix.so
password required pam_unix.so sha512
session required pam_limits.so
session required pam_env.so readenv=1
session optional pam_motd.so motd=/etc/motd
session required pam_unix.so
session required pam_exec.so quiet /etc/record
""")
    write("/etc/pam.d/other", "auth required pam_deny.so\naccount required pam_deny.so\nsession required pam_deny.so\npassword required pam_deny.so\n")
    write("/test/askpass", """#!/usr/bin/python3 -I
import os, sys, time
# The answers, one after the other, each after 6 s if it begins with `slowly:`; the questions go into a file.
d = os.environ["ANSWERS"]
open(d + ".asked", "a").write(sys.argv[1] + "\\n")
lines = open(d).read().split("\\n")
if lines[0].startswith("slowly:"):
    time.sleep(6)
if lines[0] == "@first":
    # The first code of the app that the question shows the seed for.
    sys.path.insert(0, "/test")
    import base64, codes, re
    lines[0] = codes.totp(base64.b32decode(re.search(r"secret=([A-Z2-7]{32})", open(d + ".asked").read()).group(1)))
print(lines[0].removeprefix("slowly:"))
open(d, "w").write("\\n".join(lines[1:]))
""", mode=0o755)
    write("/etc/security/pam_env.conf", "")
    os.chmod("/root", 0o700)
    os.chmod("/", 0o755)
    subprocess.run(["cp", "/usr/bin/id", "/usr/bin/suid-id"], check=True)
    os.chmod("/usr/bin/suid-id", 0o4755)


def give_key(user, line, name=".ssh/authorized_keys", mode=0o600, owner=None):
    uid = pwd.getpwnam(user).pw_uid
    home = pwd.getpwnam(user).pw_dir
    os.makedirs(home + "/.ssh", mode=0o700, exist_ok=True)
    os.chown(home + "/.ssh", uid, uid)
    write("%s/%s" % (home, name), line + "\n", uid if owner is None else owner, mode)


count = 0


def with_password(s, user, *answers, method="password", words=("id",), options=(), seconds=30, source=None):
    """Status, stdout, stderr, the questions, the time."""
    global count
    with lock:
        count += 1
        path = "/tmp/answers%d" % count
        # Each from an address of its own, because the server counts wrong ones for each.
        source = source or "127.0.3.%d" % count
    open(path, "w").write("\n".join(answers) + "\n")
    env = {**os.environ, "SSH_ASKPASS": "/test/askpass", "SSH_ASKPASS_REQUIRE": "force", "ANSWERS": path}
    more = ["-o", "PreferredAuthentications=" + method, "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=%d" % (1 if method == "password" else 3), "-o", "BindAddress=" + source, *options]
    base = [x for x in s.options("key", *more)]
    base[base.index("BatchMode=yes")] = "BatchMode=no"
    began = time.monotonic()
    r = run(["ssh", *base, "-p", str(s.port), user + "@127.0.0.1", *words], timeout=seconds, env=env)
    asked = open(path + ".asked").read() if os.path.exists(path + ".asked") else ""
    return (*r, asked, time.monotonic() - began)


def is_in(r, user):
    return r[0] == 0 and b"(%s)" % user.encode() in r[1]


def is_out(r):
    return r[0] == 255 and b"uid=" not in r[1]


QUIET = "PerSourcePenalties no\nPerSourceMaxStartups none\nMaxStartups 200\nAuthorizedKeysFile .ssh/authorized_keys\n"


def passwords(s):
    def ben():
        r = with_password(s, "ben", OLD, words=("id; ulimit -n; ulimit -c; ulimit -l; echo $FROM_PAM; echo $SSH_CONNECTION; grep -E 'NoNewPrivs|Seccomp:|CapEff|CapPrm' /proc/self/status; suid-id",))
        text = r[1].decode()
        check("a password", is_in(r, "ben") and "groups=1002(ben),2000(extra),2001(module)\n777\n1000\n640\n" in text, r)
        check("PAM's environment", "\nyes\n127.0.3." in text, r)
        check("a command may gain privileges as usual", "euid=0" in text and re.search(r"NoNewPrivs:\s0\n", text) and re.search(r"Seccomp:\s0\n", text) and re.search(r"CapEff:\s0+\n", text), text)
    def wrong():
        r = with_password(s, "ben", "wrong")
        check("a wrong password", is_out(r) and r[4] >= 2, r)
    def dialog():
        r = with_password(s, "ben", "wrong", OLD, method="keyboard-interactive")
        check("a dialog, right the second time", is_in(r, "ben") and r[3].count("Password: ") == 2, r)
    def nobody():
        a = with_password(s, "nobody-here", OLD)
        # At the same moment, so that a busy computer slows down both.
        two = {}
        all_at_once([lambda u=u: two.update({u: with_password(s, u, "wrong", "wrong", "wrong", method="keyboard-interactive")}) for u in ("nobody-here", "ben")])
        b, c = two["nobody-here"], two["ben"]
        check("an unknown account looks like a wrong password", is_out(a) and a[4] >= 2 and is_out(b) and b[3].replace("nobody-here", "ben") == c[3] and b[2].replace(b"nobody-here", b"ben") == c[2] and abs(b[4] - c[4]) < 2.5, (a, b, c))
    def keyed():
        r = with_password(s, "anna", OLD)
        check("no passwords once there is a key", is_out(r) and r[4] >= 2, r)
        r = with_password(s, "gina", OLD)
        check("a line that lets nobody in closes nothing", is_in(r, "gina"), r)
        r = with_password(s, "hugo", OLD)
        check("a file that cannot be examined closes", is_out(r), r)
    def root():
        r = with_password(s, "root", OLD)
        check("no passwords for root", is_out(r) and r[4] >= 2, r)
    def others():
        for user in ("eve", "frank"):
            r = with_password(s, user, OLD)
            check("no password for " + user, is_out(r) and b"xpired" not in r[2], r)
        r = with_password(s, "kate", OLD)
        check("an account that has expired says so to its owner", is_out(r) and b"account has expired" in r[2], r)
        r = with_password(s, "kate", "wrong")
        check("but not to others", is_out(r) and b"expired" not in r[2], r)
        r = with_password(s, "ben", "")
        check("an empty password", is_out(r), r)
    def carl():
        r = with_password(s, "carl", OLD)
        check("an expired password with the password method", is_out(r) and b"Your password has expired. Log in with keyboard-interactive" in r[2], r)
        r = s.ssh("id", user="jack")
        check("an expired password with a key", is_out(r) and b"expired" in r[2], r)
        r = with_password(s, "carl", OLD, OLD, NEW, "something else", method="keyboard-interactive", options=["-o", "NumberOfPasswordPrompts=1"])
        check("a new password that is not the same twice", is_out(r), r)
        r = with_password(s, "carl", OLD, OLD, NEW, NEW, method="keyboard-interactive")
        check("a new password for an expired one", is_in(r, "carl") and "New password" in r[3], r)
        r = with_password(s, "carl", NEW)
        check("and it is the password now", is_in(r, "carl"), r)
    all_at_once([ben, wrong, dialog, nobody, keyed, root, others, carl])


def keys_of_accounts(s):
    r = s.ssh("id; echo $HOME; umask", user="root")
    check("root with a key", b"uid=0(root)" in r[1] and b"\n/root\n" in r[1], r)
    r = s.ssh("cat /etc/shadow", user="anna")
    check("a session is only the account", b"Permission denied" in r[2] and not r[1], r)
    r = s.ssh("id -G", user="anna")
    check("only the groups of the account", r[1] == b"1001 2000\n", r)
    r = s.ssh("id", user="eve", key="key")
    check("a key for an account without a password", b"(eve)" in r[1], r)
    for user, why in {"frank": "/bin/none is not a program", "dora": "expired", "hugo": "hugo"}.items():
        r = s.ssh("id", user=user)
        check("no key login for " + user, is_out(r) and why in s.log(), (r, s.log()[-600:]))
    # ivan's file leads to a file that only root may read.
    r = s.ssh("id", user="ivan")
    check("the account's files are read as the account", is_out(r) and "ivan/.ssh/authorized_keys" in s.log(), r)


def owners(s):
    c = s.connect()
    p = subprocess.Popen(["ssh", *s.options("key"), "-tt", "-p", str(s.port), "anna@127.0.0.1", "echo ready; read x"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdout.readline()
    eventually(lambda: s.role("=net"))
    def of(role):
        text = open("/proc/%d/status" % s.role(role)[0]).read()
        return {l.split(":")[0]: l.split(":")[1].split() for l in text.splitlines()}
    for role, uid, groups in [("listener", 0, None), ("=help", 0, None), ("=sign", 900, []), ("=net", 900, []), ("=login", 0, None), ("=session", 1001, ["1001", "2000"])]:
        x = of(role)
        check("who %s is" % role, set(x["Uid"]) == {str(uid)} and (groups is None or x["Groups"] == groups), x)
        if role in ("=sign", "=net"):
            check(role + " is confined", x["NoNewPrivs"] == ["1"] and x["Seccomp"] == ["2"] and int(x["CapEff"][0], 16) == 0, x)
        if role in ("=sign", "=net", "=session"):
            check(role + " is locked in memory", int(x["VmLck"][0]) > 1000, x["VmLck"])
        if role == "=session":
            closed_to_the_account(s, role)
    tty = [x for x in os.listdir("/dev/pts") if x != "ptmx"]
    check("the terminal belongs to the account", tty and all(os.stat("/dev/pts/" + x).st_uid == 1001 for x in tty), tty)
    p.communicate(b"\n", timeout=10)
    c.close()


def displays(s):
    """xauth and the port of a display belong to the account, also where the server is root's."""
    write("/usr/bin/say-who", "#!/bin/sh\n{ id -u; id -G; echo $HOME; cat; } > $HOME/xauth-said\n", mode=0o755)
    x = Server("/usr/sbin/bssh-server", QUIET + "X11Forwarding yes\nXAuthLocation /usr/bin/say-who\n", "/srv")
    give_key("eve", x.key)
    x.start()
    for client in ("ssh", "/test/bssh"):
        x.client = client
        r = x.ssh("echo $DISPLAY; cat xauth-said; grep ' 0A ' /proc/net/tcp", user="eve", options=["-Y"], env={**os.environ, "DISPLAY": "127.0.0.1:9", "BSSH_TEST_HOME": "/srv"})
        lines = r[1].decode().split("\n")
        uid = str(os.stat("/home/eve").st_uid)
        check("displays: xauth runs as the account, for " + client, lines[0] == "localhost:10.0" and lines[1] == uid and "0" not in lines[2].split() and lines[3] == "/home/eve"
              and lines[4] == "remove unix:10.0" and re.fullmatch("add unix:10.0 MIT-MAGIC-COOKIE-1 [0-9a-f]{32}", lines[5]), r)
        # 6010, on 127.0.0.1.
        door = [l.split() for l in lines[6:] if ":177A" in l]
        check("displays: the port is the account's, for " + client, door and door[0][1] == "0100007F:177A" and door[0][7] == uid, r)
        os.unlink("/home/eve/xauth-said")
    # The client is root's here. A display whose socket is eve's could be anybody's who was quicker than the X server, and gets neither the cookie nor a window.
    for user, words in (("eve", b"belongs to another account"), ("root", b"")):
        at = "/tmp/display-of-%s:0" % user
        pid = os.fork()
        if pid == 0:
            os.setuid(pwd.getpwnam(user).pw_uid)
            door = socket.socket(socket.AF_UNIX)
            door.bind(at)
            door.listen(5)
            time.sleep(60)
            os._exit(0)
        eventually(lambda: os.path.exists(at))
        r = x.ssh("echo d=$DISPLAY", user="eve", options=["-Y"], env={**os.environ, "DISPLAY": at, "BSSH_TEST_HOME": "/srv"})
        check("displays: the socket of a display that is of " + user, (r[1] == b"d=\n", words in r[2]) == (user == "eve", True), r)
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    # Linux has a second name for it that is no file. xauth goes there first, with the cookie that opens everything.
    write("/usr/bin/xauth-of-eve", "#!/bin/sh\necho $@ >> /srv/xauth-asked\n", mode=0o755)
    for user in ("eve", "root"):
        at = "/tmp/second-of-%s:0" % user
        door = socket.socket(socket.AF_UNIX)
        door.bind(at)
        door.listen(5)
        pid = os.fork()
        if pid == 0:
            os.setuid(pwd.getpwnam(user).pw_uid)
            other = socket.socket(socket.AF_UNIX)
            other.bind("\0" + at)
            other.listen(5)
            time.sleep(60)
            os._exit(0)
        eventually(lambda: "@" + at in open("/proc/net/unix").read())
        r = x.ssh("echo d=$DISPLAY", user="eve", options=["-Y", "-oXAuthLocation=/usr/bin/xauth-of-eve"], env={**os.environ, "DISPLAY": at, "BSSH_TEST_HOME": "/srv"})
        foreign = b"abstract socket" in r[2] and b"belongs to another account" in r[2]
        check("displays: the abstract socket of a display that is of " + user, foreign == (user == "eve") and os.path.exists("/srv/xauth-asked") == (user == "root"), r)
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        door.close()
    x.stop()


def closed_to_the_account(s, role):
    pid = s.role(role)[0]
    check("nobody but root looks into " + role, os.stat("/proc/%d/fd" % pid).st_uid == 0)
    check("no way from %s into the log" % role, os.readlink("/proc/%d/fd/2" % pid) == "/dev/null", os.readlink("/proc/%d/fd/2" % pid))


def pam_sessions(s):
    # Who has a dialog only gets in; the text of the day is for shells.
    p = daily.Terminal(["ssh", *s.options("key"), "-p", str(s.port), "eve@127.0.0.1"])
    check("a greeting", p.until("Welcome to the machine"), p.seen)
    p.type("exit\n")
    p.end()
    check("a session is opened and closed", eventually(lambda: "close_session eve 127.0.0.1" in open("/var/log/pam").read()), open("/var/log/pam").read())
    write("/etc/nologin", "Closed for today\n")
    r = s.ssh("id", user="eve")
    check("/etc/nologin", is_out(r) and b"Closed for today" in r[2], r)
    os.unlink("/etc/nologin")
    log = open("/var/log/pam").read()
    check("every session is closed", eventually(lambda: open("/var/log/pam").read().count("open_session") == open("/var/log/pam").read().count("close_session"), 10), log)


def names(s):
    """A name server that never answers holds up nobody but whoever asked for the name."""
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n")
    write("/etc/resolv.conf", "nameserver 127.0.0.1\noptions timeout:30 attempts:3\n")
    deaf = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deaf.bind(("127.0.0.1", 53))
    p = subprocess.Popen(["ssh", *s.options("key"), "-p", str(s.port), "-L", "127.0.0.1:7001:nobody.test:80", "-L", "127.0.0.1:7002:localhost:%d" % s.port, "anna@127.0.0.1", "echo in; cat"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdout.readline()
    began = time.monotonic()
    c = socket.create_connection(("127.0.0.1", 7001))
    check("the name server is asked", deaf.recv(512) != b"")
    time.sleep(0.5)
    closed_to_the_account(s, "=find")
    p.stdin.write(b"x\n")
    p.stdin.flush()
    good = p.stdout.readline() == b"x\n"
    other = socket.create_connection(("127.0.0.1", 7002))
    good = good and other.recv(4) == b"SSH-"
    check("the session goes on without the name", good and time.monotonic() - began < 5, time.monotonic() - began)
    c.settimeout(30)
    check("and gives up on it after 20 s", c.recv(1) == b"" and 19 < time.monotonic() - began < 23, time.monotonic() - began)
    check("nobody looks for it any more", eventually(lambda: not s.role("=find")), s.processes())
    other.close()
    said = p.communicate(timeout=10)[1]
    check("the client hears that there is no connection", b"open failed: connect failed" in said, said)


def finds(pid, secret):
    """How often a process has it in its memory."""
    found = 0
    with open("/proc/%d/mem" % pid, "rb", 0) as mem:
        for line in open("/proc/%d/maps" % pid):
            a, b = [int(x, 16) for x in line.split()[0].split("-")]
            if "r" not in line.split()[1] or "[v" in line:
                continue
            try:
                mem.seek(a)
                found += mem.read(b - a).count(secret)
            except OSError:
                pass
    return found


def held_at_the_end(pid, secrets, end):
    """How often each is in the memory of a process when that ends by itself, after `end()`. The kernel stops it there, with all of
    its memory, for whoever traces it."""
    libc = ctypes.CDLL(None, use_errno=True)
    trace = lambda what, a=0, b=0: libc.ptrace(ctypes.c_long(what), ctypes.c_long(pid), ctypes.c_void_p(a), ctypes.c_void_p(b))
    SEIZE, CONT, DETACH, TRACE_EXIT, EXIT = 0x4206, 7, 17, 0x40, signal.SIGTRAP | 6 << 8
    if trace(SEIZE, 0, TRACE_EXIT) != 0:
        return "not traced"
    end()
    until = time.monotonic() + 10
    while time.monotonic() < until:
        found, status = os.waitpid(pid, 0x40000000 | os.WNOHANG)
        if found == 0:
            time.sleep(0.01)
        elif not os.WIFSTOPPED(status):
            return "ended unseen"
        elif status >> 8 == EXIT:
            got = [finds(pid, x) for x in secrets]
            trace(DETACH)
            return got
        else:
            trace(CONT, 0, os.WSTOPSIG(status) if status >> 16 == 0 else 0)
    return "did not end"


def secrets(s):
    """What was typed is in no process of the server once it has been checked, right or wrong."""
    for method in ("password", "keyboard-interactive"):
        done = []
        t = threading.Thread(target=lambda: done.append(with_password(s, "lena", LONG, method=method, words=("echo here; sleep 4",))))
        t.start()
        check("a session to look at", eventually(lambda: s.role("=session"), 10))
        time.sleep(1)
        seen = {r: finds(p, LONG[8:].encode()) for p, r in s.processes().items()}
        check("no password in memory after " + method, len(seen) == 6 and not any(seen.values()), seen)
        # The search itself must work: every process has the server's own version in it.
        check("the search finds what is there", finds(s.role("=session")[0], b"SSH-2.0-bssh_") > 0)
        t.join()
        check("that session was right", done and done[0][1] == b"here\n", done)
    done = []
    t = threading.Thread(target=lambda: done.append(with_password(s, "lena", "no" + LONG, "slowly:" + LONG, method="keyboard-interactive")))
    t.start()
    # The no comes up to 2.5 s after the try, and until then the engine keeps the packet.
    check("a wrong password", eventually(lambda: "Failed keyboard-interactive/pam for lena" in s.log(), 10))
    time.sleep(3)
    seen = {r: finds(p, LONG[8:].encode()) for p, r in s.processes().items()}
    check("no wrong password in memory", len(seen) == 5 and "=net" in seen and not any(seen.values()), seen)
    t.join()


def dialogs():
    r = liar.Roles("/usr/sbin/bssh-server", QUIET + "PasswordLogin always\n", base="/srv")
    give_key("anna", r.x.key)
    liar.dialogs(r)
    # A net process that says too much. What it says is not kept, whatever it is refused for.
    # Long, because the allocator itself overwrites the beginning of what is freed.
    secret = "nobody should keep any of this " + "x7Q" * 20
    l = r.link()
    l.ask(liar.message(liar.DIALOG, liar.s("anna")))
    check("two answers to one question", l.ask(liar.message(liar.ANSWERS, liar.lists([secret.encode()] * 2))) == b"")
    check("answers to nothing", r.link().ask(liar.message(liar.ANSWERS, liar.lists([secret.encode()]))) == b"")
    l = r.link()
    said = [l.ask(r.key(user="nobody-here"))[0] for _ in range(6)]
    check("a password after the last try", said == [liar.NO] * 6 and l.ask(liar.message(liar.PASSWORD, liar.s("anna"), liar.s(secret))) == b"")
    check("none of that is in the helper's memory", finds(r.helper_process.pid, b"SSH-2.0") > 0 and finds(r.helper_process.pid, b"x7Q" * 8) == 0, finds(r.helper_process.pid, b"x7Q" * 8))
    r.stop()


def lies():
    r = liar.Roles("/usr/sbin/bssh-server", QUIET, base="/srv")
    give_key("anna", r.x.key)
    liar.lying_session(r, "anna")
    r.stop()


def other_settings():
    dialogs()
    write("/tmp/conf", "HomeDirectory /tmp\n")
    r = run(["/usr/sbin/bssh-server", "-t", "-f", "/tmp/conf"])
    check("no other homes with root", r[0] == 1 and b"only for a server without root" in r[2], r)
    s = Server("/usr/sbin/bssh-server", QUIET + "PermitRootLogin forced-commands-only\nPasswordLogin always\nPasswordChange no\n", "/srv")
    prepare(s, "root", "anna")
    s.start()
    check("root only with a command of its own", is_out(s.ssh("id", user="root")))
    give_key("root", 'command="echo only this" ' + s.key)
    check("root with a command of its own", s.ssh("id", user="root")[1] == b"only this\n")
    check("passwords always", is_in(with_password(s, "anna", OLD), "anna"))
    os.chown("/home/anna/.ssh/authorized_keys", 1002, 1002)
    check("a file that somebody else owns", is_out(s.ssh("id", user="anna")))
    s.stop()

    s = Server("/usr/sbin/bssh-server", QUIET.replace("PerSourcePenalties no\n", "") + "PermitRootLogin no\nPasswordLoginPrivileged yes\n", "/srv")
    prepare(s, "root", "anna")
    s.start()
    check("PermitRootLogin no", is_out(s.ssh("id", user="root")) and is_out(with_password(s, "root", OLD)))
    s.stop()

    s = Server("/usr/sbin/bssh-server", QUIET + "PasswordLogin always\nPasswordLoginPrivileged yes\nUsePAM yes\n", "/srv").start()
    check("root with a password, if one says so twice", is_in(with_password(s, "root", OLD), "root"))
    # A5.1: a source has 20 wrong ones, and then only one now and then.
    all_at_once([lambda: with_password(s, "ben", "x", "x", "x", method="keyboard-interactive", source="127.0.4.1") for _ in range(8)])
    log = s.log()
    check("guessing ends", "not checked: too many tries" in log, log[-3000:])
    s.stop()

    s = Server("/usr/sbin/bssh-server", QUIET + "UsePAM no\n", "/srv")
    prepare(s, "root", "anna", "eve", "ben", "dora", "mona")
    s.start(root_with_groups)
    for user, groups in {"anna": b"1001 2000\n", "ben": b"1002 2000\n"}.items():
        r = s.ssh("id -G; cat /etc/shadow", user=user)
        check("without PAM only the groups of " + user, r[1] == groups and b"Permission denied" in r[2], r)
    c = s.connect()
    eventually(lambda: s.role("=net"))
    held = {r: open("/proc/%d/status" % p).read().split("Groups:")[1].split("\n")[0].split() for p, r in s.processes().items() if r in ("=net", "=sign")}
    check("and none for those who own nothing", held == {"=net": [], "=sign": []}, held)
    c.close()
    r = with_password(s, "ben", OLD)
    check("without PAM there are no passwords", is_out(r) and r[4] < 2 and b"publickey)" in r[2], r)
    check("without PAM keys work", b"uid=1001(anna)" in s.ssh("id", user="anna")[1])
    for user, why in {"eve": "the account is locked", "dora": "the account has expired"}.items():
        r = s.ssh("id", user=user)
        check("without PAM there is no way in: " + why, is_out(r) and why in s.log() and b"xpired" not in r[2], (r, s.log()[-600:]))
    check("the last day of an account counts", b"(mona)" in s.ssh("id", user="mona")[1])
    write("/etc/nologin", "Closed for today\n")
    r = s.ssh("id", user="anna")
    check("/etc/nologin without PAM", is_out(r) and b"Closed for today" in r[2] and "/etc/nologin exists" in s.log(), r)
    r = s.ssh("id", user="anna", key="first")
    check("its text is only for those who prove who they are", is_out(r) and b"Closed" not in r[2], r)
    check("/etc/nologin is not for root", b"uid=0(root)" in s.ssh("id", user="root")[1])
    os.unlink("/etc/nologin")
    s.stop()


def slow_pam():
    """PAM's session takes long to open, and is closed all the same."""
    def takes(seconds):
        write("/etc/slow", "#!/bin/bash\n[ $PAM_TYPE = open_session ] && sleep %s\necho $PAM_TYPE >> /var/log/slow\n" % seconds, mode=0o755)
    write("/etc/pam.d/slow", "auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_exec.so quiet /etc/slow\n")
    def one(seconds, stop):
        s = Server("/usr/sbin/bssh-server", QUIET + "PAMServiceName slow\nLoginGraceTime %d\n" % seconds, "/srv")
        prepare(s, "anna")
        s.start()
        write("/var/log/slow", "")
        said = []
        t = threading.Thread(target=lambda: said.append(s.ssh("echo in", user="anna")))
        t.start()
        check("a login process", eventually(lambda: s.role("=login")))
        if stop:
            os.kill(s.role("=help")[0], signal.SIGSTOP)
            time.sleep(seconds + 0.5)
            os.kill(s.role("=help")[0], signal.SIGCONT)
        t.join()
        check("nothing is left", eventually(s.is_at_rest), s.processes())
        s.stop()
        return said[0], open("/var/log/slow").read().split(), s.log()
    # The time for the login itself is generous: the machine is emulated, and the computer may have other work.
    takes(3)
    r, sessions, log = one(2, False)
    check("too late while PAM opens the session, which is closed again", is_out(r) and "Timeout before" in log and sessions == ["open_session", "close_session"], (r, sessions, log))
    takes(1.5)
    r, sessions, log = one(3, True)
    check("a login that is ready in time, but that the helper sees late, is closed, too", "Accepted" in log and sessions == ["open_session", "close_session"], (r, sessions, log))
    s = Server("/usr/sbin/bssh-server", QUIET + "PAMServiceName slow\n", "/srv")
    prepare(s, "anna")
    s.start()
    write("/var/log/slow", "")
    p = subprocess.Popen(["ssh", *s.options("key"), "-p", str(s.port), "anna@127.0.0.1", "echo in; sleep 20"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p.stdout.readline()
    os.kill(s.role("=login")[0], signal.SIGTERM)
    check("a login process that is told to end ends the session first", p.wait(5) == 255 and eventually(s.is_at_rest) and open("/var/log/slow").read().split()[-1] == "close_session")
    s.stop()


def root_with_groups():
    """Whoever starts the server may have groups that are nobody else's business."""
    os.setgroups([0, 42])


def rules_of_sshd():
    if not os.path.exists("/etc/pam.d/sshd"):
        return
    s = Server("/usr/sbin/bssh-server", QUIET + "PAMServiceName sshd\n", "/srv")
    prepare(s, "anna")
    s.start()
    r = s.ssh("id", user="anna")
    check("sshd's rules let a key in", b"(anna)" in r[1], (r, s.log()))
    r = with_password(s, "ben", OLD)
    check("sshd's rules let a password in", is_in(r, "ben"), (r, s.log()))
    check("sshd's rules keep a wrong one out", is_out(with_password(s, "ben", "wrong")))
    check("everything is gone afterwards, with sshd's rules", eventually(s.is_at_rest, 10), s.processes())
    s.stop()


def native_protocol():
    """Logins, resumes and who does what in bssh's own protocol."""
    drive.PROGRAM = "/test/nativedrive"
    s = Server("/usr/sbin/bssh-server", QUIET, "/srv", client="/test/bssh")
    prepare(s, "root", "anna", "eve")
    s.start(root_with_groups)
    r = s.ssh("id; cat /etc/shadow", user="anna")
    check("our own client", b"uid=1001(anna) gid=1001(anna) groups=1001(anna),2000(extra)" in r[1] and b"Permission denied" in r[2] and " bssh: " in s.log(), r)
    check("root with our own client", b"uid=0(root)" in s.ssh("id", user="root")[1])
    text = lambda x: x.encode().hex()

    def begin(user, port=None, password=None, command="cat"):
        d = drive.Drive(s, port, user=user)
        if password:
            d.wait("ready 0")
            d.do("password " + text(password))
            check("%s: a password" % user, d.wait("success .*"), d.said)
        else:
            check("%s: a key" % user, d.login().startswith("success"), d.said)
        d.run(command)
        d.wait("open 1")
        return d

    def goes_on(d, name):
        d.do("cut")
        check("%s: comes back" % name, d.wait("resumed"), (d.said, s.log()[-1500:]))
        d.type(1, "back")
        check("%s: and has the session" % name, d.has(1, b"back"), d.said)

    def lena():
        d = drive.Drive(s, user="lena")
        d.wait("ready 0")
        began = time.monotonic()
        d.do("password " + text("wrong"))
        check("native: a wrong password", d.wait("failure 5 3 .*") and time.monotonic() - began >= 2, d.said)
        d.do("password " + text(LONG))
        check("native: then the right one", d.wait("success .*"), d.said)
        d.run("cat")
        d.wait("open 1")
        goes_on(d, "native, with a password")
        seen = {(r, p): finds(p, LONG[8:].encode()) for p, r in s.processes().items()}
        check("native: no password in memory", len(seen) >= 6 and not any(seen.values()), seen)
        hashes = [l.split(":")[1].encode() for l in open("/etc/shadow") if l.split(":")[1].startswith("$")]
        seen = {(r, p): sum(finds(p, h) for h in hashes) for p, r in s.processes().items()}
        check("native: nor what the system keeps of anybody's", len(hashes) >= 3 and not any(seen.values()), seen)
        return d

    def unknown():
        d = drive.Drive(s, user="nobody-here")
        d.wait("ready 0")
        for left in (5, 4):
            d.do("password " + text(OLD))
            check("native: an unknown account is a wrong password", d.wait("failure %d 3 .*" % left), d.said)
        d.do("password " + text(OLD))
        check("native: three passwords and no more", d.wait("ended .*AuthLimit.*"), d.said)

    def carl():
        d = drive.Drive(s, user="carl")
        d.wait("ready 0")
        d.do("password " + text(OLD))
        asked = []
        for answer in (OLD, NEW, NEW):
            q = d.wait("prompt .*|failure .*|ended .*|success .*") or ""
            asked.append(" ".join(bytes.fromhex(x).decode() for x in q.split()[1:] if x != "-") if q.startswith("prompt") else q)
            d.do("answer " + text(answer))
        check("native: a new password for an expired one", d.wait("success .*") and "New password" in asked[1], (asked, d.said, s.log()[-1000:]))
        d.quit()

    # Alone, because it looks at all processes.
    lena().quit()
    all_at_once([unknown, carl])

    def account_closed():
        d = begin("ben", password=OLD)
        goes_on(d, "native, ben")
        d.at = len(d.said)
        d.do("offline", "cut")
        d.wait("reconnecting .*")
        shadow = open("/etc/shadow").read()
        today = int(time.time()) // 86400
        write("/etc/shadow", re.sub(r"(?m)^(ben:.*:)([^:]*):$", r"\g<1>%d:" % (today - 3), shadow), mode=0o640)
        d.do("online", "wake")
        check("native: an account that expired meanwhile: its session ends", d.wait("ended .*AccessRevoked.*") and "ends: User account has expired" in s.log(), (d.said, s.log()[-1500:]))
        write("/etc/shadow", shadow, mode=0o640)
        d.quit()

    def password_changed():
        d = begin("ben", password=OLD)
        d.do("offline", "cut")
        d.wait("reconnecting .*")
        shadow = open("/etc/shadow").read()
        other = run(["openssl", "passwd", "-6", NEW])[1].decode().strip()
        write("/etc/shadow", re.sub(r"(?m)^ben:[^:]*:", lambda _: "ben:%s:" % other, shadow), mode=0o640)
        d.do("online", "wake")
        check("native: a password that changed meanwhile: its session ends", d.wait("ended .*AccessRevoked.*") and "the password has changed" in s.log(), (d.said, s.log()[-1500:]))
        write("/etc/shadow", shadow, mode=0o640)
        d.quit()

    def password_changed_before():
        """A login that waited, and asks for a session only now."""
        a = begin("ben", password=OLD)
        a.run("exec cat", 2, pty=1)
        a.wait("open 2")
        handle = next(l.split()[1] for l in a.said if l.startswith("opened"))
        d = drive.Drive(s, user="ben")
        d.wait("ready 0")
        d.do("password " + text(OLD))
        d.wait("success .*")
        shadow = open("/etc/shadow").read()
        other = run(["openssl", "passwd", "-6", NEW])[1].decode().strip()
        for new, said in ((re.sub(r"(?m)^ben:[^:]*:", lambda _: "ben:%s:" % other, shadow), "attachfail 1"), (shadow, "attached .*")):
            write("/etc/shadow", new, mode=0o640)
            d.do("attach %s 1 80 24 100000" % handle)
            check("native: attaching after the password has changed, and has changed back", re.fullmatch(said, d.wait("attached .*|attachfail .*") or ""), (d.said, s.log()[-1000:]))
        a.quit()
        d.quit()

    def listed(d):
        since = len(d.said)
        d.do("list")
        d.wait("list .*", 5)
        return [l.split()[1] for l in d.said[since:] if l.startswith("entry")]

    def attaching():
        """Who sees whose sessions, whose processes they are, and what of a terminal stays in memory."""
        secret = "sesame-" * 4
        a = begin("anna", command="cat")
        a.run("read x; for i in 1 2 3 4; do printf sesame-; done; echo; exec cat", 2, pty=1)
        a.run("exec cat", 3, pty=1)
        a.wait("open 3")
        a.type(2, "\n")
        check("attach: the terminal says its secret", a.has(2, secret.encode()), a.said[-3:])
        handle = next(l.split()[1] for l in a.said if l.startswith("opened"))
        a.do("detach")
        check("attach: detached", a.wait("ended .*Detached.*"), a.said[-3:])
        def has_it(pid):
            # The net process of a connection that has just ended may go between the list and the look at it.
            try:
                return finds(pid, secret.encode())
            except (FileNotFoundError, ProcessLookupError):
                return 0

        where = lambda: {(r, p) for p, r in s.processes().items() if has_it(p)}
        check("attach: what it said is in its session and nowhere else", {r for r, _ in where()} == {"=session"} and len(where()) == 1, where())
        e, b, c = begin("eve"), begin("ben", password=OLD), drive.Drive(s, user="anna")
        c.login()
        check("attach: nobody sees sessions of others", handle not in listed(e) + listed(b) and listed(c) == [handle], (e.said, b.said, c.said))
        b.quit()
        b = drive.Drive(s, user="ben")
        b.wait("ready 0")
        b.do("password " + text(OLD))
        b.wait("success .*")
        b.do("attach %s 1 80 24 100000" % handle)
        check("attach: nor gets into them", b.wait("attached .*|attachfail .*") == "attachfail 1", b.said)
        c.do("attach %s 0 90 30 100000" % handle)
        check("attach: their owner does", c.wait("attached .*") and c.has(2, secret.encode()), (c.said, s.log()[-1500:]))
        check("attach: in the process of the account it was", [open("/proc/%d/status" % p).read().split("Uid:")[1].split()[0] for _, p in where()] == ["1001"], where())
        c.type(2, "\x04")
        check("attach: the terminal ends", c.wait("close 2"), c.said[-3:])
        c.do("close 2")
        # The buffers through which everything goes keep the newest 4 MB until something else takes their place. The ring does not.
        c.run("head -c 5000000 /dev/zero", 4)
        check("attach: other output goes through", c.wait("close 4", 20), c.said[-1][:200])
        check("attach: and nothing of what it said is left in its ring", not where(), where())
        c.type(3, "still\n")
        check("attach: while the session goes on", c.has(3, b"still"), c.said[-3:])
        c.do("detach")
        c.wait("ended .*")
        for d in (b, c, e):
            d.quit()
        d = drive.Drive(s, user="anna")
        d.login()
        d.do("attach %s 0 90 30 100000" % handle)
        d.wait("attached .*")
        d.quit()
        check("attach: nothing is left of the session", eventually(lambda: not s.role("=session"), 5), s.processes())

    def ending():
        """What a session's process knows of its terminals and of what was typed, when it ends in good order."""
        shown, typed = b"shown-" * 5, "typed-" * 5
        before = s.role("=session")
        a = begin("anna", command="exec sleep 20")
        pid = next(p for p in s.role("=session") if p not in before)
        a.run("stty -echo; for i in 1 2 3 4 5; do printf shown-; done; echo; exec sleep 20", 2, pty=1)
        a.has(2, shown)
        # More than a pipe takes, and nobody reads it.
        for i in range(20):
            a.type(1, typed * 200)
        a.type(2, typed)
        check("ending: it is in the session's memory before", eventually(lambda: finds(pid, shown) and finds(pid, typed.encode())), a.said[-3:])
        got = held_at_the_end(pid, [shown, typed.encode()], lambda: a.do("leave"))
        check("ending: and not at its end", got == [0, 0], got)
        a.quit()

    def refused():
        """A good login without a place: PAM's session, which was open already, is closed again."""
        lines = [keygen("%s/narrow%d" % (s.dir, i)) for i in range(3)]
        give_key("eve", "\n".join([s.key] + ['command="true" ' + l for l in lines]))
        ds = [drive.Drive(s, user="eve", key="narrow%d" % (i // 4)) for i in range(9)]
        said = [d.login().split()[0] for d in ds]
        check("native: a login without a place", said == ["success"] * 8 + ["ended"] and "Busy" in ds[8].said[-1], (said, ds[8].said))
        check("native: whose processes end", eventually(lambda: len(s.role("=login")) == len(s.role("=session")) == 8), s.processes())
        for d in ds:
            d.quit()

    account_closed()
    password_changed()
    password_changed_before()
    refused()
    # Alone again: they look at all processes too.
    ending()
    attaching()
    check("native: nothing is left", eventually(s.is_at_rest, 10), (s.at_rest, {(p, r): [os.readlink("/proc/%d/fd/%s" % (p, f)) for f in os.listdir("/proc/%d/fd" % p)] for p, r in s.processes().items()}))
    opened = lambda what: len(re.findall(what + "_session", open("/var/log/pam").read()))
    check("native: PAM's sessions are closed", eventually(lambda: opened("open") == opened("close"), 10), open("/var/log/pam").read())
    s.stop()

    # Who is who, when the ordinary places are taken.
    s = Server("/usr/sbin/bssh-server", QUIET.replace("MaxStartups 200", "MaxStartups 2"), "/srv", client="/test/bssh")
    prepare(s, "anna")
    s.start(root_with_groups)
    way = drive.Way(s.port, source="127.0.0.9")
    d = begin("anna", way.port)
    crowd = [s.connect() for _ in range(2)]
    check("native: all places are taken", eventually(lambda: len(s.role("=net")) == 2), s.processes())
    # The client stops in the middle of its resume, so that there is time for a look.
    way.stalls, way.budgets = True, [2100]
    way.cut()
    d.do("wake")
    check("native: a process for a client from the reserve", eventually(lambda: s.role("=late")), (s.processes(), d.said))
    for role in ("=reserve", "=late"):
        pid = s.role(role)[0]
        status = lambda: {l.split(":")[0]: l.split(":")[1].split() for l in open("/proc/%d/status" % pid).read().splitlines()}
        # It may be on its way there: the filter comes last, and only then it reads what the client has sent (`late_main`).
        eventually(lambda: status()["Seccomp"] == ["2"], 5)
        x = status()
        check("%s is nobody, confined, and locked in memory" % role, set(x["Uid"]) == {"900"} and x["Groups"] == [] and x["NoNewPrivs"] == ["1"] and x["Seccomp"] == ["2"] and int(x["CapEff"][0], 16) == 0 and int(x["VmLck"][0]) > 1000, x)
        check("no way from %s into the log" % role, os.readlink("/proc/%d/fd/2" % pid) == "/dev/null")
    way.cut()
    d.do("wake")
    d.type(1, "back")
    check("native: it gets in then", d.has(1, b"back"), (d.said, s.log()[-1500:]))
    d.quit()
    for c in crowd:
        c.close()
    check("native: nothing is left of the crowd", eventually(s.is_at_rest, 10), s.processes())
    s.stop()


def registering():
    """The first key of an account that has only a password (auth.md A6): whose files that makes, and when the password goes."""
    drive.PROGRAM = "/test/nativedrive"
    s = Server("/usr/sbin/bssh-server", QUIET, "/srv", client="/test/bssh")
    prepare(s, "root", "eve")
    s.start(root_with_groups)
    file = lambda user: ("/root" if user == "root" else "/home/" + user) + "/.ssh/authorized_keys"
    owners = lambda user: [(st.st_uid, st.st_gid, oct(st.st_mode & 0o7777)) for st in (os.stat(os.path.dirname(file(user))), os.stat(file(user)))]

    def new_key(name):
        return " ".join(keygen("%s/%s" % (s.dir, name)).split()[:2])

    def begin(user, password=OLD, flags=7):
        d = drive.Drive(s, user=user)
        d.wait("ready 0")
        d.do("password " + password.encode().hex() if password else "key")
        check("registering: %s, and what the login may do" % user, d.wait("success .*|failure .*") == "success %d 86400 64" % flags, (d.said, s.log()[-1000:]))
        return d

    def ask(d, what, name, comment=""):
        d.do("%s %s/%s %s" % (what, s.dir, name, comment) if comment else "%s %s/%s" % (what, s.dir, name))
        return d.wait(what + " .*|ended .*", 20)

    def shell(user, *more):
        return with_password(s, user, OLD, words=(), options=["-tt", *more])

    def ben():
        hint = b"ssh-copy-id -p %d ben@SERVER" % s.port
        r = shell("ben")
        check("registering: somebody with an ordinary ssh reads how to do it", hint in r[1] and b"Welcome to the machine" in r[1], r)
        check("registering: and to try the key before this window is closed", b"before you close this window, log in once with the key" in r[1].split(hint)[-1], r)
        r = with_password(s, "ben", OLD)
        check("registering: but no command has that in what it says", is_in(r, "ben") and hint not in r[1] + r[2], r)
        r = s.ssh("-tt", "id", user="eve")
        check("registering: nor a login with a key", is_in(r, "eve") and b"ssh-copy-id" not in r[1], r)
        line = new_key("ben1")
        d = begin("ben")
        d.run("cat")
        d.wait("open 1")
        check("registering: a password registers a key", ask(d, "register", "ben1", "ben@laptop") == "register 0 " and open(file("ben")).read() == line + " bssh-new:ben@laptop\n", d.said)
        check("registering: the file is the account's", owners("ben") == [(1002, 1002, "0o700"), (1002, 1002, "0o600")], owners("ben"))
        check("registering: the password is still good", is_in(with_password(s, "ben", OLD), "ben"), s.log()[-1000:])
        # A session with a terminal, and a login that waits.
        a, w = begin("ben"), begin("ben")
        a.run("exec cat", pty=1)
        a.wait("open 1")
        handle = next(l.split()[1] for l in a.said if l.startswith("opened"))
        e = drive.Drive(s, user="ben", key="ben1")
        check("registering: the key is", e.login() == "success 2 86400 64", e.said)
        check("registering: which proves it", eventually(lambda: open(file("ben")).read() == line + " bssh-key:ben@laptop\n"), open(file("ben")).read())
        check("registering: as the log says", eventually(lambda: "First login of ben with the new ssh-ed25519 SHA256:" in s.log()), s.log()[-1000:])
        r = with_password(s, "ben", OLD)
        check("registering: now the password is not", is_out(r) and "/home/ben/.ssh/authorized_keys has a key, so there are no passwords any more" in s.log(), (r, s.log()[-1000:]))
        w.do("attach %s 1 80 24 100000" % handle)
        check("registering: nor for one who has logged in with it before and only now asks for a session", w.wait("attached .*|attachfail .*") == "attachfail 1" and "refused session %s to ben" % handle[:8] in s.log(), (w.said, s.log()[-1000:]))
        e.do("attach %s 1 80 24 100000" % handle)
        check("registering: but the key is", e.wait("attached .*|attachfail .*").startswith("attached"), (e.said, s.log()[-1000:]))
        d.do("cut")
        check("registering: but the session that it began goes on", d.wait("resumed"), (d.said, s.log()[-1000:]))
        d.type(1, "back")
        check("registering: and works", d.has(1, b"back"), d.said)
        for x in (d, e, a, w):
            x.quit()

    def lena():
        new_key("lena1")
        d = begin("lena", LONG)
        check("registering: a key that is taken back", ask(d, "register", "lena1", "x") == "register 0 " and ask(d, "remove", "lena1") == "remove 0 " and open(file("lena")).read() == "", d.said)
        # Somebody else's directory, in which the account may write.
        os.chown("/home/lena/.ssh", 1002, 1012)
        os.chmod("/home/lena/.ssh", 0o770)
        check("registering: the directory is somebody else's", ask(d, "register", "lena1", "x") == "register 4 /home/lena/.ssh", d.said)
        d.quit()

    def root():
        line = new_key("root1")
        d = begin("root", None, 2)
        old = open(file("root")).read()
        check("registering: root, who has a key", ask(d, "register", "root1", "x") == "register 0 " and open(file("root")).read() == old + line + " bssh-new:x\n", d.said)
        d.quit()

    def gina():
        """A disk that is full, and one that nobody can write to."""
        line, name = new_key("gina1"), file("gina")
        ssh = os.path.dirname(name)
        os.makedirs(ssh, exist_ok=True)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=8k,mode=700,uid=1007,gid=1007", "tmpfs", ssh], check=True)
        old = "#" * 4085 + "\n"
        write(name, old, 1007, 0o600)
        write(ssh + "/other", "x" * 4096, 1007)
        d = begin("gina")
        check("registering: a full disk", ask(d, "register", "gina1", "x") == "register 5 " + name and open(name).read() == old, (d.said, len(open(name).read())))
        os.unlink(ssh + "/other")
        check("registering: and one with room again", ask(d, "register", "gina1", "x") == "register 0 " and open(name).read() == old + line + " bssh-new:x\n", d.said)
        subprocess.run(["mount", "-o", "remount,ro", ssh], check=True)
        check("registering: one that nobody can write to", ask(d, "remove", "gina1") == "remove 5 " + name, d.said)
        e = drive.Drive(s, user="gina", key="gina1")
        check("registering: a key there works", e.login().startswith("success"), e.said)
        check("registering: but cannot be marked, which is in the log", eventually(lambda: "of gina cannot be marked as used, so passwords stay possible: " + name in s.log()), s.log()[-1000:])
        check("registering: so the password is still good", is_in(with_password(s, "gina", OLD), "gina"), s.log()[-1000:])
        for x in (d, e):
            x.quit()

    all_at_once([ben, lena, root, gina])

    # Alone, because it looks for the process: whoever changes the file is the account and nobody else.
    give_key("lena", "")
    os.chmod("/home/lena/.ssh", 0o700)
    d = begin("lena", LONG)
    with open(file("lena")) as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        d.do("register %s/lena1 x" % s.dir)
        eventually(lambda: s.role("=keys"))
        pid = s.role("=keys")[0]
        # It becomes the account before it asks for the lock.
        x = lambda: {l.split(":")[0]: l.split(":")[1].split() for l in open("/proc/%d/status" % pid).read().splitlines()}
        check("registering: by a process of the account", eventually(lambda: set(x()["Uid"]) == {"1012"} and int(x()["CapEff"][0], 16) == 0, 2), x())
        closed_to_the_account(s, "=keys")
    check("registering: once it has the file", d.wait("register .*") == "register 0 ", d.said)
    d.quit()
    check("registering: nothing is left", eventually(s.is_at_rest, 10), s.processes())
    s.stop()


def prepare(s, *users):
    for user in users:
        give_key(user, s.key)


def main():
    parts = sys.argv[2:]
    accounts()
    s = Server("/usr/sbin/bssh-server", QUIET, "/srv")
    d = daily.Daily(s, "anna", "/home/anna")
    d.lines()
    give_key("anna", "\n".join(s.lines))
    prepare(s, "root", "eve", "frank", "dora", "jack")
    give_key("gina", "ssh-ed25519 broken\ncert-authority " + s.key)
    give_key("hugo", s.key)
    os.chmod("/home/hugo/.ssh/authorized_keys", 0o666)
    give_key("ivan", "")
    os.unlink("/home/ivan/.ssh/authorized_keys")
    os.symlink("/etc/shadow", "/home/ivan/.ssh/authorized_keys")
    s.start(root_with_groups)
    for f in (secrets, passwords, keys_of_accounts, owners, pam_sessions, names):
        if not parts or f.__name__ in parts:
            began = time.monotonic()
            f(s)
            print("ok?  %s: %.1f s" % (f.__name__, time.monotonic() - began))
    if not parts or "daily" in parts:
        began = time.monotonic()
        all_at_once(d.all(), 4)
        print("ok?  daily: %.1f s" % (time.monotonic() - began))
    check("everything is gone afterwards", eventually(s.is_at_rest, 10), (s.at_rest, s.processes()))
    s.stop()
    check("no process is left", eventually(lambda: not s.processes()), s.processes())
    if common.failures:
        print(s.log())
    if not parts or "sshd" in parts:
        rules_of_sshd()
    if not parts or "slow" in parts:
        slow_pam()
    if not parts or "displays" in parts:
        displays(s)
    if not parts or "native" in parts:
        native_protocol()
    if not parts or "registering" in parts:
        registering()
    if not parts or "codes" in parts:
        all_at_once([lambda f=f: f(sys.modules[__name__]) for f in (codes.an_account, codes.others, codes.strangers)])
    if not parts or "inside" in parts:
        inside.accounts(sys.modules[__name__])
        all_at_once([lambda f=f: f(sys.modules[__name__]) for f in (inside.factors, inside.ages, inside.doors)])
    if not parts or "clock" in parts:
        codes.clock(sys.modules[__name__])
    if not parts or "other" in parts:
        other_settings()
    if not parts or "lies" in parts:
        lies()
    finish("the server as root")
