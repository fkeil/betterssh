#!/usr/bin/env python3
"""Clients that cut the connection at every step, stall, flood or guess, and processes of the server that get killed. The clients are
OpenSSH's behind a proxy that does the damage. `attack.py PROGRAM [PART...]`, as an ordinary user."""
import os, random, resource, select, signal, socket, subprocess, sys, threading, time
from common import *


class Proxy:
    """Passes bytes on until `there` of them went to the server or `back` came from it; then `how` happens."""

    def __init__(self, port, there=1 << 60, back=1 << 60, how="cut"):
        self.server_port, self.left, self.how = port, [there, back], how
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.passed = [0, 0]
        self.closed_after = None
        self.gone = False
        threading.Thread(target=self.run, daemon=True).start()

    def settled(self):
        """The client has said all it can say without an answer."""
        n = self.passed[0]
        time.sleep(0.3)
        return n > 1000 and self.passed[0] == n

    def run(self):
        client, _ = self.listener.accept()
        self.listener.close()
        server = socket.create_connection(("127.0.0.1", self.server_port))
        two = [client, server]
        stalled = False
        while True:
            ready = select.select([server] if stalled else two, [], [], 0.2)[0]
            if self.gone and not ready:
                client.close()
                server.close()
                return
            for a in ready:
                way = two.index(a)
                try:
                    b = a.recv(65536)
                except OSError:
                    b = b""
                if not b:
                    self.closed_after = time.monotonic()
                    client.close()
                    server.close()
                    return
                if stalled:
                    continue
                room = self.left[way] - self.passed[way]
                if len(b) >= room:
                    if self.how == "flood" and room > 0:
                        b = b[:room] + os.urandom(60000)
                        stalled = True
                    elif self.how == "damage" and room > 0:
                        b = b[:room - 1] + bytes([b[room - 1] ^ 0x55]) + b[room:]
                    else:
                        b = b[:room]
                        stalled = True
                    self.left = [1 << 60, 1 << 60] if self.how == "damage" else self.left
                try:
                    two[1 - way].sendall(b)
                except OSError:
                    pass
                self.passed[way] += len(b)
                if stalled and self.how == "cut":
                    client.close()
                    server.close()
                    return


def through(s, proxy, *words, **more):
    return run(["ssh", *s.options("key", *more.pop("options", ())), "-p", str(proxy.port), ME + "@127.0.0.1", *words], **more)


def cuts():
    """The connection ends, stalls, or carries a wrong byte after every so many bytes in each direction."""
    s = Server(EXE, "MaxStartups 200\nPerSourceMaxStartups none\nPerSourcePenalties no\nLoginGraceTime 3\n").start()
    whole = Proxy(s.port)
    r = through(s, whole, "echo whole")
    check("through a proxy", r[1] == b"whole\n", r)
    there, back = whole.passed
    luck = random.Random(3)
    jobs = []
    for way, size in ((0, there), (1, back)):
        for n in sorted({1, 2, 22, 24, size - 1} | {luck.randrange(1, size) for _ in range(35)}):
            for how in ("cut", "damage"):
                jobs.append((way, n, how))
        jobs += [(way, size * k // 8, "stall") for k in range(8)]
    slow = []

    def one(way, n, how):
        p = Proxy(s.port, **{("there", "back")[way]: n}, how=how)
        began = time.monotonic()
        r = through(s, p, "cat", input=b"xyz", timeout=12)
        p.gone = True
        if how == "stall":
            slow.append((way, n, p.closed_after and p.closed_after - began))

    all_at_once([lambda j=j: one(*j) for j in jobs], 24)
    # Before the login the server gives up after 3 s, and not only after the 10 s for silence. How soon that is seen depends on the machine.
    check("%d connections with something wrong" % len(jobs), slow and all(t and 2.5 < t < 8 for _, _, t in slow), slow)
    r = s.ssh("echo after")
    check("the server works afterwards", r[1] == b"after\n", r)
    check("nothing is left of any of them", eventually(s.is_at_rest, 10), (s.at_rest, {p: (r, s.descriptors(p)) for p, r in s.processes().items()}))
    check("no process has crashed", "crashed" not in s.log(), s.log()[-2000:])
    end(s)


def end(s):
    s.stop()
    check("no process is left", eventually(lambda: not s.processes()), s.processes())


def is_closed(c, seconds):
    c.settimeout(seconds)
    try:
        while c.recv(65536):
            pass
        return True
    except socket.timeout:
        return False
    except OSError:
        return True


def strangers():
    """What needs no SSH at all."""
    s = Server(EXE, "PerSourcePenalties no\nPerSourceMaxStartups none\nMaxStartups 200\nLoginGraceTime 11\n").start()
    silent = [s.connect() for _ in range(5)]
    half = s.connect()
    half.sendall(b"SSH-2.0-x\r\n")
    began = time.monotonic()
    for name, b in {"HTTP": b"GET / HTTP/1.1\r\n\r\n", "TLS": b"\x16\x03\x01\0\xa5", "a zero": b"\0"}.items():
        c = s.connect()
        c.sendall(b)
        now = time.monotonic()
        check(name + " is no SSH client", is_closed(c, 5) and time.monotonic() - now < 1)
    for name, b in {
        "a version that never ends": b"SSH-2.0-" + b"x" * 10000, "version 1": b"SSH-1.5-old\r\n", "noise after the version": b"SSH-2.0-x\r\n" + os.urandom(1000),
        "a huge packet": b"SSH-2.0-x\r\n" + b"\x7f\xff\xff\xff" + bytes(100), "a login without a key exchange": b"SSH-2.0-x\r\n" + b"\0\0\0\x0c\x0a\x32" + bytes(10),
    }.items():
        c = s.connect()
        c.sendall(b)
        check(name, is_closed(c, 5))
    # Somebody who sends messages to be ignored, for a key exchange that never comes. That is allowed, as long as the time lasts.
    c = s.connect()
    c.sendall(b"SSH-2.0-x\r\n")
    sent = 0
    c.settimeout(2)
    try:
        while sent < 10 << 20:
            sent += c.send(b"\0\0\0\x0c\x06\x02\0\0\0\0" + b"\0" * 6)
    except OSError:
        pass
    sizes = [int(l.split()[1]) for p in s.role("=net") for l in open("/proc/%d/status" % p) if l.startswith("VmHWM")]
    check("little memory for a flood of ignored messages", sizes and max(sizes) < 30000, (sent, sizes))
    c.close()
    check("without a first byte it is over after 10 s", all(is_closed(c, 12) for c in silent) and 9 < time.monotonic() - began < 11, time.monotonic() - began)
    check("without a login after LoginGraceTime", is_closed(half, 5) and 10.5 < time.monotonic() - began < 13, time.monotonic() - began)
    check("nothing is left of the strangers", eventually(s.is_at_rest), s.processes())
    check("no process has crashed", "crashed" not in s.log())
    end(s)


def crowds():
    s = Server(EXE, "MaxStartups 6:100:6\nPerSourceMaxStartups 4\n").start()
    # Who says nothing at all is closed after 10 s, and on a busy machine the checks take longer.
    waiting = [s.connect() for _ in range(4)]
    for c in waiting:
        c.sendall(b"SSH-2.0-x\r\n")
    eventually(lambda: len(s.role("=net")) == 4)
    # The reserve process keeps those that are refused for 3 s.
    check("the fifth from one address", is_closed(s.connect(), 20))
    other = [socket.create_connection(("127.0.0.1", s.port), source_address=("127.0.2.%d" % n, 0)) for n in range(1, 4)]
    for c in other[:2]:
        c.sendall(b"SSH-2.0-x\r\n")
    check("the seventh of all", is_closed(other[2], 20), s.log())
    check("but not the sixth", not is_closed(other[1], 0.2), s.log())
    check("and six are there", eventually(lambda: len(s.role("=net")) == 6), (s.processes(), s.log()))
    for c in waiting + other:
        c.close()
    check("room again", eventually(lambda: s.ssh("echo in")[1] == b"in\n"), s.log())
    check("nothing is left of the crowd", eventually(s.is_at_rest), s.processes())
    keygen(s.dir + "/stranger")
    session = subprocess.Popen(["ssh", *s.options(), "-p", str(s.port), "127.0.0.1", "cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    session.stdin.write(b"1")
    session.stdin.flush()
    session.stdout.read(1)
    # As OpenSSH: 5 s for a failed login, and nothing happens below 15 s.
    tries = [s.ssh("true", key="stranger")[2] for _ in range(5)]
    check("guessing is not refused at once", b"Permission denied" in tries[0] and b"Permission denied" in tries[1], tries)
    check("but after a while", b"Permission denied" not in tries[4] and "too many failures from there" in s.log(), (tries, s.log()))
    check("somebody who is in stays in", session.communicate(b"2")[0] == b"2" and session.returncode == 0)
    end(s)


def cpu(pid):
    """Seconds of work a process has done."""
    f = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


def files():
    """The server has few open files, or no standard ones."""
    s = Server(EXE, "PerSourcePenalties no\nPerSourceMaxStartups none\nMaxStartups 100\n").start(lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128)))
    check("MaxStartups is lowered", "MaxStartups is lowered to 14:" in s.log(), s.log())
    crowd = [s.connect() for _ in range(60)]
    check("no more than that", eventually(lambda: s.log().count("too many connections without a login") == 46) and len(s.role("=net")) == 14, s.log())
    for c in crowd:
        c.close()
    check("nothing is left, and the server goes on", eventually(s.is_at_rest) and s.ssh("echo in")[1] == b"in\n", s.log())
    end(s)

    def closed():
        os.close(0)
        os.close(1)
    s = Server(EXE).start(closed)
    check("without standard files", s.ssh("cat", input=b"in")[1] == b"in", s.log())
    pid = s.process.pid
    limit = resource.prlimit(pid, resource.RLIMIT_NOFILE)
    mute = Server(EXE)
    mute.write()
    mute.process = subprocess.Popen([mute.exe, "-f", mute.dir + "/conf"], stdin=subprocess.DEVNULL, preexec_fn=lambda: os.close(2))
    check("without stderr", eventually(lambda: mute.ssh("echo in")[1] == b"in\n") and mute.process.poll() is None and mute.ssh("cat", input=b"x" * 1000000)[1] == b"x" * 1000000, mute.process.poll())
    check("no other file is its stderr then", os.readlink("/proc/%d/fd/2" % mute.process.pid) == "/dev/null")
    end(mute)
    # The next descriptor would be the first number that is free.
    used = {int(f) for f in os.listdir("/proc/%d/fd" % pid)}
    resource.prlimit(pid, resource.RLIMIT_NOFILE, (min(set(range(100)) - used), limit[1]))
    c = s.connect()
    before = cpu(pid)
    time.sleep(1)
    check("a listener without room for a connection does not spin", cpu(pid) - before < 0.2 and s.log().count("cannot take connections: Too many open files") == 1, (cpu(pid) - before, s.log()))
    resource.prlimit(pid, resource.RLIMIT_NOFILE, limit)
    check("and takes it when it has some", eventually(lambda: s.role("=net")))
    c.close()
    # The same for a session: a forwarded connection needs two descriptors.
    door = socket.create_server(("127.0.0.1", 0))
    place, near = reserved()
    p = subprocess.Popen(["ssh", *s.options("key", "-N", "-L", "127.0.0.1:%d:127.0.0.1:%d" % (near, door.getsockname()[1])), "-p", str(s.port), "127.0.0.1"], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
    eventually(lambda: s.role("=session"))
    time.sleep(0.5)
    session = s.role("=session")[0]
    limit = resource.prlimit(session, resource.RLIMIT_NOFILE)
    # It has 0 to 2, 4 and 6, so this leaves it one.
    resource.prlimit(session, resource.RLIMIT_NOFILE, (5, limit[1]))
    c = socket.create_connection(("127.0.0.1", near))
    check("a session without room for a connection closes it", is_closed(c, 5))
    resource.prlimit(session, resource.RLIMIT_NOFILE, limit)
    c.close()
    door.accept()[0].close()
    c = socket.create_connection(("127.0.0.1", near))
    far = door.accept()[0]
    far.sendall(b"x")
    check("and has room for the next", c.recv(1) == b"x")
    p.kill()
    said = p.communicate()[1]
    check("it says why", b"open failed: resource shortage" in said, said)
    end(s)


def waiting():
    """Somebody who goes on talking while the server thinks about the login request."""
    s = Server(EXE, "PerSourcePenalties no\n").start()
    helper = s.role("=help")[0]
    os.kill(helper, signal.SIGSTOP)

    def begin(p):
        return subprocess.Popen(["ssh", *s.options(), "-p", str(p.port), "127.0.0.1", "true"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    whole = Proxy(s.port)
    first = begin(whole)
    check("a login request without an answer", eventually(lambda: whole.settled()), whole.passed)
    old = s.role("=net")
    more = Proxy(s.port, there=whole.passed[0], how="flood")
    second = begin(more)
    check("more than the engine takes", eventually(lambda: more.settled()) and more.passed[0] == whole.passed[0] + 60000, (whole.passed, more.passed))
    pid = next(p for p in s.role("=net") if p not in old)
    before = cpu(pid)
    time.sleep(1)
    check("the net process waits without work", cpu(pid) - before < 0.2, cpu(pid) - before)
    os.kill(helper, signal.SIGCONT)
    check("the first gets in", first.wait(10) == 0)
    more.gone = True
    second.wait(10)
    check("nothing is left of them", eventually(s.is_at_rest), s.processes())
    end(s)


def stuck():
    """A net process that never hands over the connection of somebody who has logged in."""
    s = Server(EXE)
    # ssh signs at once with a key whose public half it cannot see.
    s.lines.append(keygen(s.dir + "/pem", "-t", "rsa", "-b", "2048", "-m", "PEM"))
    os.unlink(s.dir + "/pem.pub")
    s.start()
    helper = s.role("=help")[0]
    os.kill(helper, signal.SIGSTOP)
    way = Proxy(s.port)
    p = subprocess.Popen(["ssh", *s.options("pem"), "-p", str(way.port), "127.0.0.1", "true"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    check("a login request to be answered", eventually(lambda: way.settled()), way.passed)
    net = s.role("=net")[0]
    os.kill(net, signal.SIGSTOP)
    os.kill(helper, signal.SIGCONT)
    check("it lets the client in", eventually(lambda: s.log().count("Accepted publickey") == 2 and s.role("=session")), s.log())
    began = time.monotonic()
    check("others get in meanwhile", s.ssh("echo in")[1] == b"in\n")
    check("the net process gets 30 s", eventually(lambda: not alive(net), 35) and 29 < time.monotonic() - began < 32, time.monotonic() - began)
    check("nothing is left of it", eventually(s.is_at_rest) and "crashed" not in s.log(), (s.processes(), s.log()))
    p.kill()
    p.wait()
    end(s)


def shell(s, words="echo $PPID; cat", **more):
    p = subprocess.Popen(["ssh", *s.options("key", *more.get("options", ())), "-p", str(s.port), "127.0.0.1", words], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p, int(p.stdout.readline())


def says(p, text):
    p.stdin.write(text)
    p.stdin.flush()
    return p.stdout.read(len(text)) == text


def alive(pid):
    try:
        return open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def kills():
    """Any of the processes ends without a word."""
    s = Server(EXE, "PerSourcePenalties no\n").start()
    c = s.connect()
    # Who says nothing at all is closed after 10 s, which would come first on a busy machine.
    c.sendall(b"SSH-2.0-x\r\n")
    eventually(lambda: s.role("=net"))
    os.kill(s.role("=net")[0], signal.SIGKILL)
    check("without its net process a connection is over", is_closed(c, 3) and eventually(s.is_at_rest))
    p, session = shell(s)
    program = subprocess.run(["pgrep", "-P", str(session)], capture_output=True).stdout.split()
    os.kill(session, signal.SIGKILL)
    check("without its session a login is over", p.wait(5) == 255 and program and eventually(lambda: not any(alive(int(x)) for x in program)) and eventually(s.is_at_rest), s.processes())
    p, session = shell(s)
    os.kill(s.role("=login")[0], signal.SIGKILL)
    check("without the login process, too", p.wait(5) == 255 and eventually(s.is_at_rest), s.processes())
    end(s)

    for role in ("=help", "=sign", "listener"):
        s = Server(EXE, "PerSourcePenalties no\n").start()
        p, session = shell(s, options=["-o", "RekeyLimit=100K"])
        c = s.connect()
        c.sendall(b"SSH-2.0-x\r\n")
        eventually(lambda: s.role("=net"))
        everybody = s.processes()
        os.kill(s.role(role)[0], signal.SIGKILL)
        code = s.process.wait(5)
        check("the server ends without " + role, code == (1 if role != "listener" else -9), code)
        if role != "listener":
            check("the log says how it ended, without " + role, "the %s has ended by signal 9" % {"=help": "helper", "=sign": "signer"}[role] in s.log(), s.log()[-500:])
        check("whoever was not in is out, without " + role, is_closed(c, 5))
        check("whoever was in stays in, without " + role, says(p, b"still here"))
        if role != "=sign":
            check("new keys without " + role, says(p, b"x" * 1000000))
        p.stdin.close()
        check("it ends as always, without " + role, p.wait(5) == 0)
        check("no process is left, without " + role, eventually(lambda: not any(map(alive, everybody))), {p: r for p, r in everybody.items() if alive(p)})


def memory():
    """A client that asks for much and takes nothing, and one that sends what nobody reads."""
    s = Server(EXE).start()
    for name, words in {"a client that does not read": "echo $PPID; cat /dev/zero", "a program that does not read": "echo $PPID; sleep 30"}.items():
        p, session = shell(s, words, options=["-o", "Ciphers=aes128-gcm@openssh.com"])
        if "program" in name:
            os.set_blocking(p.stdin.fileno(), False)
            sent, still = 0, time.monotonic()
            while time.monotonic() - still < 0.5:
                try:
                    sent += os.write(p.stdin.fileno(), bytes(65536))
                    still = time.monotonic()
                except BlockingIOError:
                    time.sleep(0.01)
        else:
            sent = 0
            time.sleep(1)
        size = [int(l.split()[1]) for l in open("/proc/%d/status" % session) if l.startswith("VmHWM")][0]
        check("little memory for " + name, size < 40000, (size, sent))
        p.kill()
        p.communicate()
        check("and it ends with " + name, eventually(s.is_at_rest), s.processes())
    end(s)


if __name__ == "__main__":
    EXE = sys.argv[1]
    parts = [f for f in (cuts, strangers, crowds, files, waiting, stuck, memory, kills) if len(sys.argv) < 3 or f.__name__ in sys.argv[2:]]
    all_at_once(parts)
    finish("attacks")
