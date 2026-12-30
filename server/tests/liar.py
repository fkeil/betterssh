#!/usr/bin/env python3
"""A net process that lies. This script takes the place of the listener and of net processes, and tells the real helper, signer and
session whatever it likes. `liar.py PROGRAM`, as an ordinary user."""
import base64, fcntl, os, random, resource, signal, socket, struct, subprocess, sys, time
from common import *

(KEY, PASSWORD, DIALOG, ANSWERS, PARCEL, YES, NO, ASK, SIGN, SIGNATURE, HOSTKEYS, ASKER, CLIENT, ENDED, REQUEST, ALLOWED, DENIED, LOGIN,
 READY, REFUSED, START, SIGNED, BECOME) = range(1, 24)
LOGGED_IN, FAILED, NO_TRY, TOO_LATE = range(4)


def s(x):
    x = x.encode() if isinstance(x, str) else x
    return struct.pack(">I", len(x)) + x


def u(n):
    return struct.pack(">I", n)


def lists(all):
    return u(len(all)) + b"".join(s(x) for x in all)


def message(kind, *parts):
    return bytes([kind]) + b"".join(parts)


def tell(channel, m, fds=()):
    socket.send_fds(channel, [m], list(fds))


def hear(channel, seconds=10):
    """The next message; b"" at the end of the channel; None if nothing comes."""
    channel.settimeout(seconds)
    try:
        return channel.recv(1 << 17)
    except socket.timeout:
        return None
    except ConnectionResetError:
        return b""


def pair():
    """This script's end of a channel, and that of a process of the server, which never waits in a read."""
    mine, its = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    its.setblocking(False)
    return mine, its


class Roles:
    """The helper and the signer, each with this script as its parent and listener."""

    def __init__(self, exe, settings="", files=None, base=None):
        self.files = files
        self.x = Server(exe, settings, base)
        self.x.key = keygen(self.x.dir + "/rsa", "-t", "rsa", "-b", "2048", "-m", "PEM")
        self.x.lines = [self.x.key]
        self.x.write()
        self.blob = base64.b64decode(self.x.key.split()[1])
        self.log = open(self.x.dir + "/log", "ab")
        text = open(self.x.dir + "/conf", "rb").read()
        self.host = base64.b64decode(self.x.host.split()[1])
        self.shared = self.memory(s(text) + s(message(HOSTKEYS, lists([self.host]))))
        teller, told = pair()
        teller.setblocking(False)
        self.signer, self.signer_process = self.start("=sign", teller.fileno())
        first = hear(self.signer)
        check("the signer knows its key", first == message(HOSTKEYS, lists([self.host])), first)
        self.helper, self.helper_process = self.start("=help", told.fileno())
        teller.close()
        told.close()
        self.last = 0
        self.seen = {}
        time.sleep(0.2)
        self.rest = self.descriptors()

    @staticmethod
    def memory(b):
        fd = os.memfd_create("test", os.MFD_ALLOW_SEALING)
        os.write(fd, b)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, 15)
        return fd

    def start(self, role, *more):
        mine, its = pair()
        fds = [its.fileno(), *more, self.shared]

        def place():
            up = [fcntl.fcntl(f, fcntl.F_DUPFD, 50) for f in fds]
            for i, f in enumerate(up):
                os.dup2(f, 3 + i)
            os.closerange(3 + len(up), 100)
            if self.files:
                resource.setrlimit(resource.RLIMIT_NOFILE, (self.files, self.files))

        its.set_inheritable(True)
        p = subprocess.Popen(["bssh-server", role], executable=self.x.exe, preexec_fn=place, close_fds=False, stderr=self.log)
        its.close()
        return mine, p

    def stop(self):
        self.signer.close()
        self.helper.close()
        self.signer_process.kill()
        self.signer_process.wait()
        check("the helper ends with the listener", self.helper_process.wait(5) == 0)
        self.x.remove()

    def descriptors(self):
        return [Server.descriptors(p.pid) for p in (self.signer_process, self.helper_process)]

    def asker(self, id=0):
        mine, its = pair()
        tell(self.signer, message(ASKER, u(id)), [its.fileno()])
        its.close()
        return mine

    def link(self, session=bytes(range(32))):
        """A connection as the helper sees it: the client's end, and the net process's end of the channel. The signer has signed
        `session` for it."""
        self.last += 1
        listener = socket.create_server(("127.0.0.1", 0))
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        listener.close()
        net, its = pair()
        ask = self.asker(self.last)
        l = Link(self.last, client, net, ask.dup())
        tell(self.helper, message(CLIENT, u(self.last), s("127.0.0.1"), u(client.getsockname()[1])), [server.fileno(), its.fileno(), ask.fileno()])
        for x in (server, its, ask):
            x.close()
        if session:
            l.sign(session)
        return l

    def ended(self, link):
        """How the helper says that the connection ended."""
        end = time.monotonic() + 10
        while link.id not in self.seen and time.monotonic() < end:
            m = hear(self.helper, 10)
            if not m:
                return m
            self.seen[struct.unpack(">I", m[1:5])[0]] = m[5]
        return self.seen.get(link.id)

    def request(self, user=ME, alg="rsa-sha2-256", blob=None, session=bytes(range(32)), kind=50, method="publickey", service="ssh-connection", bound=None, flag=1):
        blob = blob or self.blob
        return s(session) + bytes([kind]) + s(user) + s(service) + s(method) + bytes([flag]) + s(alg) + s(blob) + (s(bound) if bound is not None else b"")

    def sign(self, m):
        return s("rsa-sha2-256") + s(run(["openssl", "dgst", "-sha256", "-sign", self.x.dir + "/rsa"], m)[1])

    def key(self, m=b"", signature=b"", user=ME, alg="rsa-sha2-256", blob=None):
        return message(KEY, s(user), s(alg), s(blob or self.blob), s(m), s(signature))



class Link:
    def __init__(self, id, client, net, signer):
        self.id, self.client, self.net, self.signer = id, client, net, signer

    def sign(self, session):
        tell(self.signer, message(SIGN, s("ssh-ed25519"), s(session)))
        return hear(self.signer)[0] == SIGNATURE

    def ask(self, m):
        tell(self.net, m)
        return hear(self.net)

    def is_closed(self):
        """The helper has shut the connection itself down, whatever the net process does with its copy."""
        self.client.settimeout(5)
        try:
            return self.client.recv(1) == b""
        except socket.timeout:
            return False


h32 = bytes(range(32))


def signer(r):
    other = r.asker()
    good = message(SIGN, s("ssh-ed25519"), s(bytes(range(32))))
    a = r.asker()
    tell(a, good)
    m = hear(a)
    check("a signature", m[0] == SIGNATURE and len(m) == 5 + 4 + 11 + 4 + 64, m)
    tell(a, message(SIGN, s("ssh-ed25519"), s(b"bssh-v1\0" + bytes(32))))
    check("a signature for the native protocol", hear(a)[0] == SIGNATURE)
    h = bytes(range(32))
    for name, m, fds in [
        ("an SSHSIG", message(SIGN, s("ssh-ed25519"), s(b"SSHSIG" + h[:26])), []), ("no hash", message(SIGN, s("ssh-ed25519"), s(b"")), []),
        ("a login request", message(SIGN, s("ssh-ed25519"), s(r.request())), []), ("31 bytes", message(SIGN, s("ssh-ed25519"), s(h[:31])), []),
        ("40 other bytes", message(SIGN, s("ssh-ed25519"), s(h + h[:8])), []), ("an unknown algorithm", message(SIGN, s("ssh-dss"), s(h)), []),
        ("a key that it has not", message(SIGN, s("ecdsa-sha2-nistp256"), s(h)), []), ("another kind of message", message(ASKER, u(7)), []),
        ("a new asker", message(ASKER, u(7)), [1]), ("descriptors", good, [1, 1, 1]), ("something behind it", good + b"x", []), ("too short", good[:-1], []),
        ("a length beyond the end", message(SIGN, s("ssh-ed25519"), u(0xffffffff), h), []), ("a very long message", good + bytes(120000), []),
    ]:
        a = r.asker()
        tell(a, m, fds)
        check("the signer signs nothing for " + name, hear(a) == b"")
        a.close()
    crowd = [r.asker() for _ in range(20)]
    time.sleep(0.2)
    os.kill(r.signer_process.pid, signal.SIGSTOP)
    for i, a in enumerate(crowd):
        if i % 5:
            a.close()
    os.kill(r.signer_process.pid, signal.SIGCONT)
    for a in crowd[::5]:
        tell(a, good)
    check("the signer goes on when many leave at once", all((hear(a) or b"\0")[0] == SIGNATURE for a in crowd[::5]))
    # One that asks and never reads holds nobody up.
    a = r.asker()
    a.settimeout(0)
    try:
        for _ in range(3000):
            tell(a, good)
    except (BlockingIOError, BrokenPipeError):
        pass
    tell(other, good)
    check("the signer still works for others", (hear(other) or b"\0")[0] == SIGNATURE)


def helper(r):
    l = r.link()
    check("the key would do", l.ask(r.key()) == message(YES, b"\0\0"))
    check("an unknown account", l.ask(r.key(user="nobody-here")) == message(NO, s("")))
    check("another account", l.ask(r.key(user="root")) == message(NO, s("")))
    m = r.request()
    for name, what in {
        "somebody else's signature": r.key(m, r.sign(m)[:-1] + b"x"), "a message without a signature": r.key(m),
    }.items():
        check(name, l.ask(what) == message(NO, s("")))
    l.net.close()
    check("a connection on which tries failed", r.ended(l) == FAILED and l.is_closed())
    for name, m in {
        "for another account": r.request("root"), "with another algorithm": r.request(alg="rsa-sha2-512"), "of another kind": r.request(kind=80),
        "for another service": r.request(service="ssh-userauth"), "for another method": r.request(method="hostbased"), "with a flag of 0": r.request(flag=0), "for another host": r.request(method="publickey-hostbound-v00@openssh.com", bound=b"x"),
        "with something behind it": r.request() + b"x",
    }.items():
        l = r.link()
        check("a good signature over a request " + name, l.ask(r.key(m, r.sign(m))) == message(NO, s("")))
        l.net.close()
        r.ended(l)
    other = bytes(range(1, 33))
    theirs = r.link(other)
    for name, session, said in [("another connection", h32, other), ("no connection", None, h32), ("an odd one", h32, b"x" * 33), ("its first half", h32, h32[:16])]:
        l = r.link(session)
        m = r.request(session=said)
        check("a login request for %s ends this one" % name, l.ask(r.key(m, r.sign(m))) == b"" and l.is_closed() and r.ended(l) is not None)
    for name, m in {"nothing": b"", "a git commit": b"SSHSIG" + s("git")}.items():
        l = r.link()
        check("a signature over %s ends the connection" % name, l.ask(r.key(m, r.sign(m))) == b"" and l.is_closed())
    l = r.link()
    check("a second signature for new keys", l.sign(other))
    m = r.request(session=other)
    check("only the first hash is the session id", l.ask(r.key(m, r.sign(m))) == b"")
    m = r.request(session=other)
    check("the other connection is still there, and its own request counts", theirs.ask(r.key(m, r.sign(m)))[0] == YES and r.ended(theirs) == LOGGED_IN)
    theirs.net.close()
    native = b"bssh-v1\0" + h32
    l = r.link(native)
    m = r.request(session=native)
    check("a native session needs the host key in the request", l.ask(r.key(m, r.sign(m))) == message(NO, s("")))
    m = r.request(session=native, method="publickey-hostbound-v00@openssh.com", bound=r.host)
    check("a native session", l.ask(r.key(m, r.sign(m)))[0] == YES)
    l.net.close()
    for name, m in hostile_messages(r).items():
        l = r.link()
        check("the helper ends a connection on " + name, l.ask(m) == b"" and l.is_closed() and r.ended(l) in (FAILED, NO_TRY))
    l = r.link()
    got = [l.ask(r.key()) for _ in range(64)]
    check("64 questions", all(g and g[0] == YES for g in got) and l.ask(r.key()) == b"" and r.ended(l) == FAILED)
    l = r.link()
    got = [l.ask(r.key(user="nobody-here", m=r.request())) for _ in range(6)]
    check("six wrong tries", all(g and g[0] == NO for g in got) and l.ask(r.key()) == b"" and r.ended(l) == FAILED)
    l = r.link()
    l.net.settimeout(0)
    try:
        for _ in range(3000):
            tell(l.net, r.key())
    except (BlockingIOError, BrokenPipeError):
        pass
    check("one that only talks", r.ended(l) is not None)


def dialogs(r):
    """Only for a server that takes passwords, so as root."""
    ask = message(ASK, s(""), s(""), u(1), s("Password: "), b"\0")
    l = r.link()
    check("a dialog", l.ask(message(DIALOG, s("anna"))) == ask)
    got = l.ask(r.key(user="anna"))
    check("dropped for a key", got == message(YES, b"\0\0"), got)
    check("and begun again", l.ask(message(DIALOG, s("anna"))) == ask)
    check("dropped for itself", l.ask(message(DIALOG, s("anna"))) == ask)
    check("but not without end", l.ask(message(DIALOG, s("anna"))) == b"" and l.is_closed() and r.ended(l) == FAILED)
    l = r.link()
    check("answers to a dialog that was dropped", l.ask(message(DIALOG, s("anna"))) == ask and l.ask(r.key(user="anna"))[0] == YES and l.ask(message(ANSWERS, lists([b"x"]))) == b"")
    l = r.link()
    l.net.close()
    check("one that asks for nothing", r.ended(l) == NO_TRY)


def hostile_messages(r):
    return {
        "yes": message(YES, b"\0\0"), "ready": message(READY), "allowed": message(ALLOWED, s(r.x.key), b"\0\0"), "ended": message(ENDED, u(1), b"\0"), "a client": message(CLIENT, u(99), s("127.0.0.1"), u(1)),
        "a login": message(LOGIN, s(ME), s("127.0.0.1"), s(""), s(""), s(""), b"\0", u(9999)), "start": message(START, s(ME), *[s("")] * 4), "answers to nothing": message(ANSWERS, lists([b"x"])),
        "a parcel": message(PARCEL, u(100)), "a password, although there are none": message(PASSWORD, s(ME), s("x")), "a dialog": message(DIALOG, s(ME)), "a kind that is none": b"\xff", "a name with a line end": r.key(user="a\nb"),
        "a very long name": r.key(user="a" * 300), "too much": bytes([KEY]) + bytes(120000), "a list without end": bytes([ANSWERS]) + u(0xffffffff),
    }


def noise(r):
    """Good messages with something wrong in them, and plain noise."""
    luck = random.Random(4)
    m = r.request()
    originals = [r.key(), r.key(m, r.sign(m)[:-9]), *hostile_messages(r).values()]
    for n in range(300):
        l = r.link()
        for _ in range(3):
            b = bytearray(luck.choice(originals)[:5000])
            for _ in range(luck.randrange(1, 4)):
                at = luck.randrange(len(b) + 1)
                b[at:at + luck.randrange(3)] = luck.randbytes(luck.randrange(4))
            try:
                tell(l.net, bytes(b) or b"\0")
            except OSError:
                break
        l.net.close()
        l.client.close()
        if n % 10 == 9 and r.ended(l) is None:
            return check("the helper after noise", False, n)
    check("the helper after noise", r.helper_process.poll() is None)


def sessions(r):
    """A true login, and then lies to the session."""
    m = r.request()
    good = r.key(m, r.sign(m))
    for name, lies in {
        "nothing": [], "no parcel": [message(YES, b"\0\0")], "an empty parcel": [message(PARCEL, u(0))], "a huge parcel": [message(PARCEL, u(0xffffffff))], "a parcel that ends early": [message(PARCEL, u(1000)), b"x" * 10],
        "noise": [message(PARCEL, u(30000)), os.urandom(30000)], "a long piece": [message(PARCEL, u(100)), b"x" * 5000], "zeros": [message(PARCEL, u(3000)), bytes(3000)],
    }.items():
        l = r.link()
        yes = l.ask(good)
        check("a good login, then " + name, yes and yes[0] == YES and r.ended(l) == LOGGED_IN, yes)
        for x in lies:
            try:
                tell(l.net, x)
            except OSError:
                pass
        l.net.close()
        check("the session ends after " + name, l.is_closed())
        l.client.close()
    check("no session is left", eventually(lambda: not children(r.helper_process.pid)), children(r.helper_process.pid))


def children(pid):
    return open("/proc/%d/task/%d/children" % (pid, pid)).read().split()


def late(exe):
    r = Roles(exe, "LoginGraceTime 1\n")
    l = r.link()
    began = time.monotonic()
    check("too late", l.is_closed() and 0.8 < time.monotonic() - began < 2.5 and r.ended(l) == TOO_LATE)
    # As if there had been no room for them.
    tell(r.helper, message(CLIENT, u(5), s("127.0.0.1"), u(5)))
    check("a client without its descriptors is over, without a penalty", hear(r.helper) == message(ENDED, u(5), b"\0"))
    tell(r.helper, message(CLIENT, u(6), s("nowhere"), u(5)))
    check("a client from nowhere ends the helper", r.helper_process.wait(5) == 0)
    r.signer.close()
    l.signer.close()
    check("the signer ends when nobody can ask any more", r.signer_process.wait(5) == 0)
    r.x.remove()


def no_room(exe):
    """More connections than descriptors: only those without a place are over."""
    r = Roles(exe, files=40)
    links = [r.link(None) for _ in range(40)]
    time.sleep(0.5)
    r.helper.setblocking(False)
    over = set()
    try:
        while True:
            m = r.helper.recv(100)
            if not m:
                break
            over.add(m)
    except BlockingIOError:
        pass
    # Three descriptors for each, and six of its own.
    check("the connections without a place are over", over == {message(ENDED, u(l.id), b"\0") for l in links[11:]}, sorted(over))
    check("helper and signer go on", r.helper_process.poll() is None and r.signer_process.poll() is None)
    for l in links:
        for x in (l.net, l.signer, l.client):
            x.close()
    check("they have room again", eventually(lambda: r.descriptors() == r.rest), (r.rest, r.descriptors()))
    l = r.link()
    check("and work", l.ask(r.key()) == message(YES, b"\0\0"))
    r.stop()


def deaf(exe):
    """The listener has no time to hear how all the connections ended."""
    r = Roles(exe)
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    links = [r.link(None) for _ in range(600)]
    for l in links:
        for x in (l.net, l.signer, l.client):
            x.close()
    check("all are over", eventually(lambda: r.descriptors() == r.rest), (r.rest, r.descriptors()))
    ids = set()
    while len(ids) < len(links):
        m = hear(r.helper, 1)
        if not m:
            break
        ids.add(struct.unpack(">I", m[1:5])[0])
    check("the listener hears of each", ids == {l.id for l in links}, len(ids))
    r.stop()


def main():
    r = Roles(sys.argv[1])
    for f in (signer, helper, noise, sessions):
        f(r)
    check("no descriptor and no process is left behind", eventually(lambda: r.descriptors() == r.rest and not children(r.helper_process.pid)), (r.rest, r.descriptors()))
    lines = open(r.x.dir + "/log", errors="replace").read()
    check("the log holds no name of an account that does not exist", "nobody-here" not in lines and "unknown user" in lines, lines[:3000])
    a = r.asker()
    r.signer.close()
    tell(a, message(SIGN, s("ssh-ed25519"), s(bytes(32))))
    check("the signer works on without the listener", (hear(a) or b"\0")[0] == SIGNATURE)
    a.close()
    r.helper.close()
    check("both end with the last who needs them", r.helper_process.wait(5) == 0 and r.signer_process.wait(5) == 0)
    all_at_once([lambda f=f: f(sys.argv[1]) for f in (late, no_room, deaf)])
    if not failures:
        r.x.remove()
    finish("a net process that lies")


if __name__ == "__main__":
    main()
