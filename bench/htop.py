#!/usr/bin/env python3
"""`htop` for a minute over `ssh` and over `bssh`, each also with compression (`-C`), on the same network at the same time: bench/htop.py PACKAGE [RUNS]

What it counts is what the network cards see: every packet and byte in both directions. Everything runs in a small virtual machine
(server/tests/machine.py). For each case and each program it has two computers with a cable of their own between them, and the kernel's netem
makes that cable slow, uneven or deaf. `ssh` talks to OpenSSH's sshd and `bssh` to bssh-server, both with their defaults.
Since OpenSSH 10.6, and in older versions with the correction for CVE-2026-106582, `ssh -C` compresses much less than before (docs/protocol.md 6.6).

PACKAGE is out/bssh-linux-x86_64. BENCH_KERNEL: a kernel with network name spaces. BENCH_MODULES: a directory with veth.ko and sch_netem.ko for it.
BENCH_HTOP: the program, if it is not installed. Needs iproute2, and what machine.py needs. A run takes a minute and a half."""
import base64, json, os, re, shutil, statistics, subprocess, sys, tempfile, termios, threading, time

ROWS, COLS = 40, 120
WATCH, TYPE = 40, 24  # Seconds of looking on, and of pressing keys.
# Name: what netem does in each direction. The time there and back is twice the delay.
NETS = {
    "good": "delay 10ms rate 100mbit",
    "mobile": "delay 40ms 15ms rate 20mbit loss 1%",
    "bad": "delay 100ms 40ms rate 5mbit loss 5%",
}
CASES = [*NETS, "plain-keys", "outage", "moved"]
# What runs in a case. Compression changes nothing about the keys of plain-keys.
PROGRAMS = {case: ("ssh", "bssh") if case == "plain-keys" else ("ssh", "ssh-C", "bssh", "bssh-C") for case in CASES}
OUTAGE = 20


def outside(package, runs):
    here = os.path.dirname(os.path.abspath(__file__))
    sys.dont_write_bytecode = True
    sys.path.insert(0, here + "/../server/tests")
    import machine
    kernel, modules = os.environ["BENCH_KERNEL"], os.environ["BENCH_MODULES"]
    htop = os.environ.get("BENCH_HTOP") or shutil.which("htop")
    all_runs = []
    with tempfile.TemporaryDirectory(prefix="bssh-bench.") as t:
        for name, program in (("server", "bssh-server"), ("bssh-for-server", "bssh"), ("nativedrive", "bssh")):
            os.symlink(os.path.abspath(f"{package}/{program}"), f"{t}/{name}")
        root = t + "/root"
        os.mkdir(root)
        machine.pack(root, t + "/server")
        for p in ("/usr/sbin/sshd", "/usr/sbin/ip", "/usr/sbin/tc", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"):
            machine.copy(os.path.realpath(p), root)
            if not os.path.exists(root + p):
                os.makedirs(os.path.dirname(root + p), exist_ok=True)
                shutil.copy(os.path.realpath(p), root + p)
        shutil.copy(htop, root + "/usr/bin/htop")
        for lib in re.findall(r"(/\S+) \(0x", subprocess.run(["ldd", htop], capture_output=True, text=True).stdout):
            machine.copy(lib, root)
        info = next(f for d in ("/usr/share/terminfo", "/lib/terminfo", "/usr/lib/terminfo") if os.path.exists(f := d + "/x/xterm-256color"))
        os.makedirs(root + "/usr/share/terminfo/x")
        shutil.copy(info, root + "/usr/share/terminfo/x")
        for f in (__file__, here + "/../client/cockpit/vt.py", modules + "/veth.ko", modules + "/sch_netem.ko"):
            shutil.copy(f, root + "/test")
        with open(root + "/init", "w") as f:
            f.write(re.sub(r"(?m)^python3 .*$", lambda _: "python3 -I -c \"import sys; sys.path.insert(0, '/test'); import htop; htop.inside()\" 2>&1", machine.INIT))
        with open(t + "/image", "wb") as out:
            names = subprocess.run(["find", ".", "-print0"], cwd=root, capture_output=True, check=True).stdout
            subprocess.run(["cpio", "-o", "-0", "-H", "newc", "-R", "0:0", "--quiet"], input=names, stdout=out, cwd=root, check=True)
        for n in range(runs):
            out = subprocess.run(["qemu-system-x86_64", "-M", "q35", "-accel", "kvm", "-cpu", "max", "-smp", "4", "-m", "3072", "-nographic", "-vga", "none", "-no-reboot", "-nic", "none",
                                  "-kernel", kernel, "-initrd", t + "/image", "-append", "console=ttyS0 panic=-1 quiet"], stdin=subprocess.DEVNULL, capture_output=True, timeout=240).stdout.decode(errors="replace")
            # In short lines with a number, because the console of the machine is not made for long ones.
            lines = dict(re.findall(r"RESULT (\d+/\d+) (\S+) END", out))
            if not lines or len(lines) != int(next(iter(lines)).split("/")[1]):
                sys.exit(out[-5000:])
            all_runs.append(json.loads(base64.b64decode("".join(lines[k] for k in sorted(lines, key=lambda k: int(k.split("/")[0]))))))
            print(json.dumps(all_runs[-1]), flush=True)
    table(all_runs)


def table(runs):
    """The middle one of all runs."""
    print(f"\nThe middle of {len(runs)} runs\n")
    for case in CASES:
        for who in PROGRAMS[case]:
            rows = [r[case][who] for r in runs]
            keys = [k for k in rows[0] if k != "pictures_at"]
            print(f"{case:11} {who:6}", "  ".join(f"{k} {'never' if any(r[k] is None for r in rows) else round(statistics.median(r[k] for r in rows), 1)}" for k in keys))


# --- in the machine ---


def run(*argv):
    p = subprocess.run(argv, capture_output=True, text=True)
    if p.returncode:
        raise SystemExit(f"{argv}: {p.stdout}{p.stderr}")
    return p.stdout


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def packets_as_they_are(ns, card):
    """The kernel must not put several packets together: a real cable has them one by one."""
    code = f"""import ctypes, fcntl, socket, struct
s = socket.socket()
for what in (0x1f, 0x21, 0x23, 0x25, 0x2c):
    value = ctypes.create_string_buffer(struct.pack('II', what, 0))
    try: fcntl.ioctl(s, 0x8946, struct.pack('16sP16x', b'{card}', ctypes.addressof(value)))
    except OSError: pass
"""
    run("ip", "netns", "exec", ns, "python3", "-I", "-c", code)


def setting():
    for m in ("veth", "sch_netem"):
        run("insmod", f"/test/{m}.ko")
    write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbssh:x:900:900::/nonexistent:/bin/false\nsshd:x:901:901::/run/sshd:/bin/false\nanna:x:1000:1000::/home/anna:/bin/bash\n")
    write("/etc/group", "root:x:0:\nbssh:x:900:\nsshd:x:901:\ntty:x:5:\nanna:x:1000:\n")
    write("/etc/shadow", "root:!:20000::::::\nbssh:!:20000::::::\nsshd:!:20000::::::\nanna:*:20000::::::\n", 0o600)
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
    write("/etc/hosts", "127.0.0.1 localhost\n")
    write("/etc/shells", "/bin/bash\n")
    os.makedirs("/run/sshd", exist_ok=True)
    os.makedirs("/etc/ssh", exist_ok=True)
    os.chmod("/", 0o755)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/etc/ssh/host")
    os.makedirs("/home/anna/.ssh", mode=0o700)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/home/anna/.ssh/id_ed25519")
    shutil.copy("/home/anna/.ssh/id_ed25519.pub", "/home/anna/.ssh/authorized_keys")
    host = open("/etc/ssh/host.pub").read()
    write("/home/anna/.ssh/known_hosts", "".join(f"10.{n}.0.1 {host}" for n in range(1, sum(map(len, PROGRAMS.values())) + 1)))
    run("chown", "-R", "anna:anna", "/home/anna")
    os.chmod("/home/anna", 0o700)


def cable(n, net):
    c, s = f"c{n}", f"s{n}"
    for ns in (c, s):
        run("ip", "netns", "add", ns)
        run("ip", "-n", ns, "link", "set", "lo", "up")
    run("ip", "link", "add", c, "netns", c, "type", "veth", "peer", "name", s, "netns", s)
    for ns, last in ((c, 2), (s, 1)):
        packets_as_they_are(ns, ns)
        run("ip", "-n", ns, "addr", "add", f"10.{n}.0.{last}/24", "dev", ns)
        run("ip", "-n", ns, "link", "set", ns, "up")
        netem(ns, net, "add")


def netem(ns, net, how="change"):
    run("tc", "-n", ns, "qdisc", how, "dev", ns, "root", "netem", "limit", "10000", *net.split())


def server(n, who):
    who = who.removesuffix("-C")
    write(f"/etc/{who}{n}", f"Port 22\nListenAddress 10.{n}.0.1\nHostKey /etc/ssh/host\nUsePAM no\n" + ("LocalAttach no\n" if who == "bssh" else "PidFile none\n"))
    log = open(f"/var/log/{who}{n}", "wb")
    argv = ["/usr/sbin/bssh-server", "-f"] if who == "bssh" else ["/usr/sbin/sshd", "-D", "-e", "-f"]
    subprocess.Popen(["ip", "netns", "exec", f"s{n}", *argv, f"/etc/{who}{n}"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, env={"PATH": "/usr/bin:/bin"})


class Session:
    """htop, looked at over one of them."""

    def __init__(self, n, who, more=()):
        import fcntl, pty, struct
        import vt
        self.n, self.screen, self.at, self.updates, self.uptime = n, vt.Screen(ROWS, COLS), [], [], ""
        if who.endswith("-C"):
            who, more = who[:-2], ["-C", *more]
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            time.sleep(0.3)
            env = {"HOME": "/home/anna", "USER": "anna", "PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "LANG": "C.UTF-8"}
            program = "/test/bssh" if who == "bssh" else "/usr/bin/ssh"
            code = f"import os; os.setgroups([]); os.setgid(1000); os.setuid(1000); os.chdir('/home/anna'); os.execve({program!r}, {[who, *more, '-t', f'anna@10.{n}.0.1', 'htop -d 10']!r}, {env!r})"
            os.execv("/usr/sbin/ip", ["ip", "netns", "exec", f"c{n}", "python3", "-I", "-c", code])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("4H", ROWS, COLS, 0, 0))

    def look(self, until, stop=lambda: False):
        import select
        while (left := until - time.monotonic()) > 0 and not stop():
            if select.select([self.fd], [], [], min(left, 0.05))[0]:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    raise SystemExit(f"{self.n} ended:\n{self.screen.text()}")
                now = time.monotonic()
                self.at.append(now)
                self.screen.feed(data)
                if self.screen.answers:
                    os.write(self.fd, self.screen.answers)
                    self.screen.answers = b""
                # What bssh itself writes in the first row is no answer of the server; htop's clock is.
                if (m := re.search(r"Uptime: (\S+)", self.screen.text())) and m[1] != self.uptime:
                    self.uptime = m[1]
                    self.updates.append(now)

    def counted(self):
        """Packets and bytes, sent and received, as the card of the client has counted them."""
        out = run("ip", "-n", f"c{self.n}", "-s", "-j", "link", "show", f"c{self.n}")
        s = json.loads(out)[0]["stats64"]
        return [s["tx"]["packets"], s["rx"]["packets"], s["tx"]["bytes"], s["rx"]["bytes"]]


def bursts(at):
    """When each new picture began to arrive."""
    return [t for i, t in enumerate(at) if i == 0 or t - at[i - 1] > 0.3]


def one(n, case, who, results):
    net = NETS.get(case, NETS["mobile"])
    s = Session(n, who, ["-oObscureKeystrokeTiming=no"] if case == "plain-keys" and who == "ssh" else [])
    s.look(time.monotonic() + 20, lambda: len(s.updates) > 2)
    if len(s.updates) < 3:
        raise SystemExit(f"{case} {who} did not start:\n{s.screen.text()}")
    r = {}
    if case in ("outage", "moved"):
        s.look(time.monotonic() + 5)
        if case == "outage":
            for ns in (f"c{n}", f"s{n}"):
                netem(ns, "loss 100%")
            s.look(time.monotonic() + OUTAGE)
            for ns in (f"c{n}", f"s{n}"):
                netem(ns, net)
        else:
            run("ip", "-n", f"c{n}", "addr", "add", f"10.{n}.0.77/24", "dev", f"c{n}")
            run("ip", "-n", f"c{n}", "addr", "del", f"10.{n}.0.2/24", "dev", f"c{n}")
            run("ip", "-n", f"c{n}", "addr", "replace", f"10.{n}.0.77/24", "dev", f"c{n}")
        back, seen = time.monotonic(), len(s.updates)
        s.look(back + 45, lambda: len(s.updates) > seen + 1)
        r["seconds_until_it_moves"] = s.updates[seen] - back if len(s.updates) > seen + 1 else None
        s.look(back + 25)
        r["pictures_at"] = [round(u - back, 2) for u in s.updates]
        results[case][who] = r
        return
    before, begin = s.counted(), time.monotonic()
    first = len(s.at)
    s.look(begin + WATCH)
    d = [b - a for a, b in zip(before, s.counted())]
    r.update(packets_out=d[0] * 60 / WATCH, packets_in=d[1] * 60 / WATCH, kB_out=d[2] * 60 / WATCH / 1000, kB_in=d[3] * 60 / WATCH / 1000)
    starts = bursts(s.at[first:])
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    # By how much the time between two pictures usually differs from the usual one. Not the standard deviation: one picture that comes in two parts, as
    # both programs have them now and then, would decide it alone.
    r.update(pictures=len(starts) * 60 / WATCH, jitter_ms=statistics.median(abs(g - statistics.median(gaps)) for g in gaps) * 1000, longest_gap_ms=max(gaps) * 1000)
    # A key in the middle between two pictures; htop answers it with a new one.
    before, begin, waits, presses = s.counted(), time.monotonic(), [], 0
    while time.monotonic() < begin + TYPE:
        last = len(s.at)
        s.look(time.monotonic() + 3, lambda: len(s.at) > last)
        s.look(time.monotonic() + 0.45)
        last, pressed = len(s.at), time.monotonic()
        os.write(s.fd, b"\x1b[B" if presses % 2 == 0 else b"\x1b[A")
        presses += 1
        s.look(pressed + 3, lambda: len(s.at) > last)
        if len(s.at) > last:
            waits.append((s.at[last] - pressed) * 1000)
    d = [b - a for a, b in zip(before, s.counted())]
    r.update(key_ms=statistics.median(waits), key_worst_ms=max(waits), packets_per_key=(d[0] + d[1]) / presses, kB_per_key=(d[2] + d[3]) / presses / 1000)
    results[case][who] = r


def inside():
    setting()
    results, threads, n = {c: {} for c in CASES}, [], 0
    plan = [(case, who) for case in CASES for who in PROGRAMS[case]]
    for n, (case, who) in enumerate(plan, 1):
        cable(n, NETS.get(case, NETS["mobile"]))
        server(n, who)
    # Something to look at.
    subprocess.Popen(["python3", "-I", "-c", "import time, math\nwhile True:\n    t = time.time()\n    while time.time() < t + 0.05 + 0.04 * math.sin(t): pass\n    time.sleep(0.1)"])
    time.sleep(2)
    bad = []
    def guarded(*a):
        try:
            one(*a)
        except BaseException as e:
            bad.append(repr(e)[:3000])
    for n, (case, who) in enumerate(plan, 1):
        threads.append(threading.Thread(target=guarded, args=(n, case, who, results)))
        threads[-1].start()
    for t in threads:
        t.join()
    if bad:
        raise SystemExit("\n".join(bad))
    text = base64.b64encode(json.dumps(results).encode()).decode()
    parts = [text[i:i + 200] for i in range(0, len(text), 200)]
    for i, part in enumerate(parts, 1):
        print(f"\nRESULT {i}/{len(parts)} {part} END", flush=True)
    # Otherwise the machine is off before the console has sent everything.
    termios.tcdrain(1)
    time.sleep(1)


if __name__ == "__main__":
    outside(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1)
