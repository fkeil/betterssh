#!/usr/bin/env python3
"""A net process that lies. This script takes the place of the listener and of net processes, and tells the real helper, signer and
session whatever it likes. `liar.py PROGRAM`, as an ordinary user."""
import base64, ctypes, fcntl, hashlib, os, random, re, resource, signal, socket, struct, subprocess, sys, time
from common import *

(KEY, PASSWORD, DIALOG, ANSWERS, PARCEL, YES, NO, ASK, SIGN, SIGNATURE, HOSTKEYS, ASKER, CLIENT, ENDED, REQUEST, ALLOWED, DENIED, LOGIN,
 READY, REFUSED, START, SIGNED, BECOME, FIND, FOUND, RANDOM, FIRST_SSH2, FIRST_NATIVE, STEP, LEFT, ALONE, NO_ROOM, GIVE_WAY, AGAIN, LIST, SESSIONS, ABOUT, ATTACH,
 VISIT, WELCOME, NO_VISIT, KEY_ORDER, KEY_RESULT, KEY_NEWS, POLICY, DIALOGUE, ASK_CODE, MORE, MORE_TIME, FACTOR, FACTOR_ORDER, FACTOR_RESULT, NEEDED, LOGIN_OVER) = range(1, 55)
LOGGED_IN, FAILED, NO_TRY, TOO_LATE = range(4)
# A process of the server finds its descriptors from 3 up. Taken here, so that nothing of Popen's own gets there, which has to tell
# if the program cannot be started.
TAKEN = [os.open("/dev/null", os.O_RDONLY) for _ in range(8)]


def s(x):
    x = x.encode() if isinstance(x, str) else x
    return struct.pack(">I", len(x)) + x


def u(n):
    return struct.pack(">I", n)


def lists(all):
    return u(len(all)) + b"".join(s(x) for x in all)


def message(kind, *parts):
    return bytes([kind]) + b"".join(parts)


# The helper's short answers: this key would do, and no without a word.
WOULD_DO, A_NO = message(YES, b"\0\0", s("")), message(NO, s(""), b"\0")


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
        # The 32 bytes behind the fixed start of a public key (RFC 8410).
        open(self.x.dir + "/host.pem", "w").write("-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % base64.b64encode(bytes.fromhex("302a300506032b6570032100") + self.host[-32:]).decode())
        self.shared = self.memory(s(text) + s(message(HOSTKEYS, lists([self.host]))))
        teller, told = pair()
        teller.setblocking(False)
        self.signer, self.signer_process = self.start("=sign", teller.fileno())
        first = hear(self.signer)
        check("the signer knows its key", first == message(HOSTKEYS, lists([self.host])), first)
        self.reserve, asks = pair()
        self.helper, self.helper_process = self.start("=help", told.fileno(), behind=[asks.fileno()])
        asks.close()
        teller.close()
        told.close()
        self.last = 0
        self.seen = {}
        time.sleep(0.2)
        self.rest = self.descriptors()

    @staticmethod
    def memory(b):
        fd = os.memfd_create("test", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.write(fd, b)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, 15)
        return fd

    def start(self, role, *more, behind=()):
        mine, its = pair()
        fds = [its.fileno(), *more, self.shared, *behind]

        def place():
            up = [fcntl.fcntl(f, fcntl.F_DUPFD_CLOEXEC, 50) for f in fds]
            for i, f in enumerate(up):
                os.dup2(f, 3 + i)
            if self.files:
                resource.setrlimit(resource.RLIMIT_NOFILE, (self.files, self.files))

        p = subprocess.Popen(["bssh-server", role], executable=self.x.exe, preexec_fn=place, close_fds=False, stderr=self.log)
        its.close()
        return mine, p

    def stop(self):
        self.signer.close()
        self.helper.close()
        self.signer_process.kill()
        self.signer_process.wait()
        check("the helper ends with the listener", self.helper_process.wait(5) == 0)

    def descriptors(self):
        return [Server.descriptors(p.pid) for p in (self.signer_process, self.helper_process)]

    def asker(self, id=0):
        """Somebody who may ask the signer. Without an id he has had his first signature already."""
        mine, its = pair()
        tell(self.signer, message(ASKER, u(id)), [its.fileno()])
        its.close()
        return mine

    def link(self, first="ssh2"):
        """A connection as the helper sees it: the client's end, and the net process's end of the channel. The signer has signed
        a session id of the kind `first` for it."""
        self.last += 1
        listener = socket.create_server(("127.0.0.1", 0))
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        listener.close()
        net, its = pair()
        ask = self.asker(self.last)
        l = Link(self, client, net, ask.dup())
        tell(self.helper, message(CLIENT, u(self.last), s("127.0.0.1"), u(client.getsockname()[1])), [server.fileno(), its.fileno(), ask.fileno()])
        for x in (server, its, ask):
            x.close()
        if first:
            check("the first signature", l.first(first))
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

    def request(self, session, user=ME, alg="rsa-sha2-256", blob=None, kind=50, method="publickey", service="ssh-connection", bound=None, flag=1):
        blob = blob or self.blob
        return s(session) + bytes([kind]) + s(user) + s(service) + s(method) + bytes([flag]) + s(alg) + s(blob) + (s(bound) if bound is not None else b"")

    def sign(self, m):
        return s("rsa-sha2-256") + s(run(["openssl", "dgst", "-sha256", "-sign", self.x.dir + "/rsa"], m)[1])

    def key(self, m=b"", signature=b"", user=ME, alg="rsa-sha2-256", blob=None):
        return message(KEY, s(user), s(alg), s(blob or self.blob), s(m), s(signature))

    def ssh2(self, cookie, host=None, hash="sha256", client=b"\x14" + bytes(60), k=b"\1\2\3", server=None):
        """The first question to the signer, and the session id that has to come of it."""
        server = server or b"\x14" + cookie + bytes(44)
        before, after = [b"SSH-2.0-client", b"SSH-2.0-server", client, server], [bytes(32), bytes(range(32)), k]
        inputs = bytes([hashlib.new(hash).digest_size]) + b"".join(s(x) for x in before + after)
        id = hashlib.new(hash, b"".join(s(x) for x in before + [host or self.host] + after)).digest()
        return message(FIRST_SSH2, s("ssh-ed25519"), s(inputs)), id

    def native(self, random, host=None, client=None, alg=1):
        banner = b"SSH-2.0-bssh_0.1 native=1\r\n"
        client = client or frame(b"\x01BSSH" + bytes(100))
        server = frame(b"\x02\0\x01" + random + struct.pack(">HBHH", 1, alg, 0x1D, 32) + bytes(32) + b"\xff\0\0")
        blob = host or self.host
        key = b"\x03" + struct.pack(">H", len(blob)) + blob
        all = b"bssh-v1 transcript\0" + bytes([len(banner)]) + banner + client + server + b"\1\1" + u(len(key) + 16) + key
        return message(FIRST_NATIVE, s("ssh-ed25519"), s(banner), s(client), s(server)), b"bssh-v1\0" + hashlib.sha256(all).digest()


def parcel(kind, content, version=1):
    """One step of native/handover.blood."""
    return bytes([version, kind]) + u(len(content)) + content


def step(kind, content, version=1):
    return message(STEP, s(parcel(kind, content, version)))


def question(ids=1, size=0, share=32, group=0x1D, id=None):
    """A net process's question whether a session goes on: a hello that offers sessions, which nobody has unless `id` says one."""
    banner = b"SSH-2.0-bssh_0.1 native=1\r\n"
    hello = frame(b"\x01BSSH" + bytes(100 + size) + b"".join((id or os.urandom(16)) + u(1) for _ in range(ids)) + os.urandom(32 * ids))
    return struct.pack(">HHBB", 1, group, ids, len(banner)) + banner + struct.pack(">H", len(hello)) + hello + bytes(share)


DECLINED = step(6, b"\0\0")


def frame(body):
    return b"\1\0" + u(len(body)) + body


class Link:
    def __init__(self, roles, client, net, signer):
        self.roles, self.id, self.client, self.net, self.signer = roles, roles.last, client, net, signer
        self.session = None

    def random(self):
        m = hear(self.signer)
        return m[5:] if m and m[0] == RANDOM and len(m) == 37 else b""

    def first(self, kind):
        random = self.random()
        m, self.session = self.roles.ssh2(random[:16]) if kind == "ssh2" else self.roles.native(random)
        tell(self.signer, m)
        return self.is_signature(hear(self.signer), self.session)

    def is_signature(self, m, over):
        """Python has no Ed25519, and `openssl` has."""
        if not m or m[0] != SIGNATURE or len(m) != 5 + 4 + 11 + 4 + 64:
            return False
        path = "%s/signed.%d" % (self.roles.x.dir, self.id)
        for end, b in ((".m", over), (".s", m[-64:])):
            open(path + end, "wb").write(b)
        return run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", self.roles.x.dir + "/host.pem", "-rawin", "-in", path + ".m", "-sigfile", path + ".s"])[0] == 0

    def sign(self, hash):
        tell(self.signer, message(SIGN, s("ssh-ed25519"), s(hash)))
        return (hear(self.signer) or b"\0")[0] == SIGNATURE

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


def first_signatures(r):
    """What the signer takes as the first exchange of a connection, and that the helper hears of nothing else."""
    evil = base64.b64decode(r.x.key.split()[1])
    for kind in ("ssh2", "native"):
        l = r.link(kind)
        m = r.request(l.session, method="publickey-hostbound-v00@openssh.com", bound=r.host)
        check("a login on the session id of " + kind, l.ask(r.key(m, r.sign(m)))[0] == YES and r.ended(l) == LOGGED_IN)
        l.net.close()
    for name in ("sha384", "sha512"):
        l = r.link(None)
        m, id = r.ssh2(l.random()[:16], hash=name)
        tell(l.signer, m)
        check("a session id of " + name, l.is_signature(hear(l.signer), id))
        l.net.close()
    old = r.link()
    fixed = r.link("native")
    huge = b"\x14" + bytes(35000 - 1)
    l = r.link(None)
    cookie = l.random()[:16]
    m, id = r.ssh2(cookie, client=huge, server=b"\x14" + cookie + bytes(35000 - 17))
    tell(l.signer, m)
    check("the largest messages that a client can send", l.is_signature(hear(l.signer), id))
    l.net.close()

    def refused(name, question):
        l = r.link(None)
        random = l.random()
        try:
            tell(l.signer, question(random))
        except OSError:
            pass
        check("no first signature for " + name, hear(l.signer) == b"")
        # The helper knows of no session id, so no signature lets anybody in.
        for session in (old.session, fixed.session, h32):
            m = r.request(session, method="publickey-hostbound-v00@openssh.com", bound=r.host)
            if session == old.session:
                got = l.ask(r.key(m, r.sign(m)))
                check("and no login after " + name, got == b"" and l.is_closed())
        l.net.close()

    refused("an old session id", lambda x: message(SIGN, s("ssh-ed25519"), s(old.session)))
    refused("an old native session id", lambda x: message(SIGN, s("ssh-ed25519"), s(fixed.session)))
    refused("the inputs of an old exchange", lambda x: r.ssh2(h32[:16])[0])
    refused("the inputs of an old native exchange", lambda x: r.native(h32)[0])
    refused("half of the random part", lambda x: r.ssh2(x[:8] + bytes(8))[0])
    refused("its second half", lambda x: r.ssh2(x[16:])[0])
    refused("the random part in the client's KEXINIT", lambda x: r.ssh2(x[:16], client=b"\x14" + x[:16] + bytes(44), server=b"\x14" + bytes(60))[0])
    refused("a server's KEXINIT that is none", lambda x: r.ssh2(x[:16], server=b"\x15" + x[:16] + bytes(44))[0])
    refused("a field too few", lambda x: message(FIRST_SSH2, s("ssh-ed25519"), s(b"\x20" + s("a") + s("b") + s("c") + s(b"\x14" + x[:16]) + s("") + s(""))))
    refused("an unknown hash", lambda x: r.ssh2(x[:16], hash="sha1")[0])
    refused("a key that it has not", lambda x: r.ssh2(x[:16])[0].replace(b"ssh-ed25519", b"ssh-ed25518"))
    refused("a hello that is longer than it says", lambda x: r.native(x, client=frame(b"\x01BSSH" + bytes(100)) + b"\1")[0])
    refused("a hello for another algorithm", lambda x: r.native(x, alg=2)[0])
    refused("a descriptor and nothing", lambda x: message(ASKER, u(1)))
    # Both hold a random part, but the wrong one's: the signer puts in its own key and signs something else.
    for kind, f in (("ssh2", lambda x: r.ssh2(x[:16], host=evil)), ("native", lambda x: r.native(x, host=evil))):
        l = r.link(None)
        m, id = f(l.random())
        tell(l.signer, m)
        got = hear(l.signer)
        check("another server's session id is not signed: " + kind, got[0] == SIGNATURE and not l.is_signature(got, id))
        m = r.request(id, method="publickey-hostbound-v00@openssh.com", bound=r.host)
        check("and lets nobody in: " + kind, l.ask(r.key(m, r.sign(m))) == b"" and l.is_closed())
    for kind in ("ssh2", "native"):
        l = r.link(kind)
        tell(l.signer, r.ssh2(bytes(16))[0])
        check("no second first signature after " + kind, hear(l.signer) == b"")
        l.net.close()
    a, b = r.link(None), r.link(None)
    check("every connection has its own random part", len({a.random(), b.random()}) == 2)
    for x in (a, b, old, fixed):
        x.net.close()
        x.signer.close()


def rsa_signer(r):
    """RSA has a number in bssh's own protocol only with SHA-512. Without one nothing is signed there, nor for the answer to a resume,
    which has no number and no signature."""
    r.x.host_rsa = keygen(r.x.dir + "/host-rsa", "-t", "rsa", "-b", "2048", "-m", "PEM")
    conf = re.sub(r"(?m)^HostKey .*$", "HostKey %s/host-rsa" % r.x.dir, open(r.x.dir + "/conf").read())
    blob, usual = base64.b64decode(r.x.host_rsa.split()[1]), r.shared
    r.shared = r.memory(s(conf) + s(message(HOSTKEYS, lists([blob]))))
    teller, told = pair()
    its, process = r.start("=sign", teller.fileno())
    r.shared = usual
    check("the signer knows its RSA key", hear(its) == message(HOSTKEYS, lists([blob])))
    for alg in ("rsa-sha2-512", "rsa-sha2-256"):
        for number in (0, 1, 3, 255):
            for index in (b"\xff", b"\0"):
                mine, other = pair()
                tell(its, message(ASKER, u(5)), [other.fileno()])
                other.close()
                m = r.native(hear(mine)[5:], host=blob, alg=number)[0]
                check("a message to change", m.endswith(b"\xff\0\0"))
                tell(mine, m[:-3].replace(s("ssh-ed25519"), s(alg)) + index + b"\0\0")
                good = alg == "rsa-sha2-512" and number == 3 and index == b"\xff"
                check("%s as number %d, offer %d" % (alg, number, index[0]), ((hear(mine) or b"\0")[0] == SIGNATURE) == good)
                mine.close()
    for x in (its, teller, told):
        x.close()
    process.wait(5)


def signer(r):
    other = r.asker()
    good = message(SIGN, s("ssh-ed25519"), s(bytes(range(32))))
    a = r.asker()
    tell(a, good)
    m = hear(a)
    check("a signature", m[0] == SIGNATURE and len(m) == 5 + 4 + 11 + 4 + 64, m)
    h = bytes(range(32))
    for name, m, fds in [
        ("an SSHSIG", message(SIGN, s("ssh-ed25519"), s(b"SSHSIG" + h[:26])), []), ("no hash", message(SIGN, s("ssh-ed25519"), s(b"")), []),
        ("a login request", message(SIGN, s("ssh-ed25519"), s(r.request(h))), []), ("31 bytes", message(SIGN, s("ssh-ed25519"), s(h[:31])), []),
        ("40 other bytes", message(SIGN, s("ssh-ed25519"), s(h + h[:8])), []), ("a native session id", message(SIGN, s("ssh-ed25519"), s(b"bssh-v1\0" + h)), []),
        ("a first exchange without a random part", r.ssh2(bytes(16))[0], []), ("a native one", r.native(bytes(32))[0], []), ("an unknown algorithm", message(SIGN, s("ssh-dss"), s(h)), []),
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
    check("the key would do", l.ask(r.key()) == WOULD_DO)
    check("an unknown account", l.ask(r.key(user="nobody-here")) == A_NO)
    check("another account", l.ask(r.key(user="root")) == A_NO)
    m = r.request(l.session)
    good = r.sign(m)
    for name, what in {
        # Always another last byte: one signature in 256 ends with any given one.
        "somebody else's signature": r.key(m, good[:-1] + bytes([good[-1] ^ 1])), "a message without a signature": r.key(m),
    }.items():
        check(name, l.ask(what) == A_NO)
    l.net.close()
    check("a connection on which tries failed", r.ended(l) == FAILED and l.is_closed())
    for name, change in {
        "for another account": dict(user="root"), "with another algorithm": dict(alg="rsa-sha2-512"), "of another kind": dict(kind=80),
        "for another service": dict(service="ssh-userauth"), "for another method": dict(method="hostbased"), "with a flag of 0": dict(flag=0),
        "for another host": dict(method="publickey-hostbound-v00@openssh.com", bound=b"x"), "with something behind it": None,
    }.items():
        l = r.link()
        m = r.request(l.session, **change) if change else r.request(l.session) + b"x"
        check("a good signature over a request " + name, l.ask(r.key(m, r.sign(m))) == A_NO)
        l.net.close()
        r.ended(l)
    theirs = r.link()
    for name, first, said in [("another connection", "ssh2", lambda l: theirs.session), ("no connection", None, lambda l: h32), ("an odd one", "ssh2", lambda l: b"x" * 33), ("its first half", "ssh2", lambda l: l.session[:16])]:
        l = r.link(first)
        m = r.request(said(l))
        check("a login request for %s ends this one" % name, l.ask(r.key(m, r.sign(m))) == b"" and l.is_closed() and r.ended(l) is not None)
    for name, m in {"nothing": b"", "a git commit": b"SSHSIG" + s("git")}.items():
        l = r.link()
        check("a signature over %s ends the connection" % name, l.ask(r.key(m, r.sign(m))) == b"" and l.is_closed())
    l = r.link()
    check("a second signature for new keys", l.sign(theirs.session))
    m = r.request(theirs.session)
    check("only the first hash is the session id", l.ask(r.key(m, r.sign(m))) == b"")
    check("the other connection is still there, and its own request counts", theirs.ask(r.key(m, r.sign(m)))[0] == YES and r.ended(theirs) == LOGGED_IN)
    theirs.net.close()
    l = r.link("native")
    m = r.request(l.session)
    check("a native session needs the host key in the request", l.ask(r.key(m, r.sign(m))) == A_NO)
    m = r.request(l.session, method="publickey-hostbound-v00@openssh.com", bound=r.host)
    check("a native session", l.ask(r.key(m, r.sign(m)))[0] == YES)
    l.net.close()
    for name, m in hostile_messages(r).items():
        l = r.link()
        check("the helper ends a connection on " + name, l.ask(m) == b"" and l.is_closed() and r.ended(l) in (FAILED, NO_TRY))
    l = r.link()
    got = [l.ask(r.key()) for _ in range(64)]
    check("64 questions", all(g and g[0] == YES for g in got) and l.ask(r.key()) == b"" and r.ended(l) == FAILED)
    l = r.link()
    got = [l.ask(r.key(user="nobody-here", m=r.request(l.session))) for _ in range(6)]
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
    check("dropped for a key", got == WOULD_DO, got)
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
        "yes": WOULD_DO, "ready": message(READY, s(""), b"\0", s("")), "allowed": message(ALLOWED, s(r.x.key), bytes(9)), "ended": message(ENDED, u(1), b"\0"), "a client": message(CLIENT, u(99), s("127.0.0.1"), u(1)),
        "a login": message(LOGIN, s(ME), s("127.0.0.1"), s(""), s(""), s(""), b"\0", u(9999), s(""), bytes(4), s("")), "start": message(START, *[s("")] * 5, u(0)), "answers to nothing": message(ANSWERS, lists([b"x"])),
        "a parcel": message(PARCEL, u(100)), "a password, although there are none": message(PASSWORD, s(ME), s("x")), "a dialog": message(DIALOG, s(ME)), "a kind that is none": b"\xff", "a name with a line end": r.key(user="a\nb"),
        "a very long name": r.key(user="a" * 300), "too much": bytes([KEY]) + bytes(120000), "a list without end": bytes([ANSWERS]) + u(0xffffffff),
    }


def noise(r):
    """Good messages with something wrong in them, and plain noise."""
    luck = random.Random(4)
    m = r.request(h32)
    originals = [r.key(), r.key(m, r.sign(m)[:-9]), *hostile_messages(r).values()]
    for n in range(300):
        l = r.link(None)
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


def again_and_again(r):
    """Every message twice, after every other, and then the end, before the helper has answered anything."""
    def signed(l):
        m = r.request(l.session)
        return r.key(m, r.sign(m))

    states = {"nothing": lambda l: [], "a key": lambda l: [r.key()], "a login": lambda l: [signed(l)], "a wrong login": lambda l: [r.key(r.request(l.session))], "a question": lambda l: [step(3, question())]}
    words = {"a key": r.key(), "a question": step(3, question()), "that it has left": message(LEFT), "a dialog": message(DIALOG, s(ME)), "a password": message(PASSWORD, s(ME), s("x")), "more time": message(MORE_TIME), "answers": message(ANSWERS, lists([b"x"]))}

    def one(before, word):
        l = r.link(None if before == "a question" else "ssh2")
        for m in [*states[before](l), words[word], words[word]]:
            try:
                tell(l.net, m)
            except OSError:
                break
        l.net.close()
        l.signer.close()
        r.ended(l)
        l.client.close()

    for before in states:
        for word in words:
            one(before, word)
    check("each message twice, after each other one, leaves nothing behind", eventually(lambda: r.descriptors() == r.rest and not children(r.helper_process.pid)), (r.rest, r.descriptors()))


def lying_session(r, user):
    """This script in the place of a session, whose channel to the helper it takes. Only root can do that to a process of the server."""
    libc = ctypes.CDLL(None, use_errno=True)

    def session():
        l = r.link("native")
        m = r.request(l.session, user=user, method="publickey-hostbound-v00@openssh.com", bound=r.host)
        yes = l.ask(r.key(m, r.sign(m), user=user))
        check("a login whose session lies", yes and yes[0] == YES, yes)

        def find():
            for p in [p for p in os.listdir("/proc") if p.isdigit()]:
                try:
                    if b"=session" in open("/proc/%s/cmdline" % p, "rb").read().split(b"\0") and p not in taken:
                        return int(p)
                except OSError:
                    pass
        check("its process", eventually(find))
        pid = find()
        taken.add(str(pid))
        # Its descriptors are the net process of its login, the connection, the login process, and the helper.
        fd = libc.syscall(438, os.pidfd_open(pid), 6, 0)
        check("its channel", fd >= 0, ctypes.get_errno())
        l.net.close()
        return socket.socket(fileno=fd), l

    def about(b, terminals):
        return message(ABOUT, s(bytes([b]) * 16), bytes([terminals]), u(80), u(24))

    def factor(what, text=""):
        return message(FACTOR, u(1), bytes([what]), s(text))

    words = {
        "an id": lambda b: step(10, bytes([b]) * 16), "a no": lambda b: step(4, b"\0\0"), "a yes": lambda b: step(4, b"\2\0"), "a list": lambda b: message(LIST, u(1)), "its name": lambda b: about(b, 1),
        "an attach": lambda b: message(ATTACH, s(b"\x63" * 16), b"\1"), "a welcome": lambda b: message(WELCOME, b"\0"), "another welcome": lambda b: message(WELCOME, b"\1"), "that nobody came": lambda b: message(NO_VISIT),
        "status": lambda b: factor(0), "start": lambda b: factor(1), "confirm": lambda b: factor(2, "123456"), "remove": lambda b: factor(3, "123456"), "that it is alone": lambda b: message(ALONE, b"\1"),
        "a key": lambda b: message(KEY_NEWS, s(b"key"), b"\1"),
    }
    taken = set()
    target, l = session()
    links = [l]
    for m in (about(99, 0), step(10, b"\x63" * 16)):
        tell(target, m)
    check("one that others may want", hear(target) == step(11, b"\0"))
    tell(target, about(99, 1))
    def listed(mine, b):
        for m in (about(b, 0), step(10, bytes([b]) * 16), about(b, 1)):
            tell(mine, m)
        check("a session", hear(mine) == step(11, b"\0"))

    def asked(mine, b):
        listed(mine, b)
        other = r.link(None)
        tell(other.net, step(3, question(id=bytes([b]) * 16)))
        check("is asked about a connection", (hear(mine) or b"")[:1] == bytes([STEP]))
        others.append(other)

    def moving(mine, b):
        asked(mine, b)
        tell(mine, step(4, b"\2\0"))
        check("and gets it", hear(mine) == step(5, b"\0"))

    def attaching(mine, b):
        for m in (about(b, 0), message(ATTACH, s(b"\x63" * 16), b"\1")):
            tell(mine, m)

    states, others = [listed, asked, moving, attaching], []
    b = 0
    for before in states:
        for word in words:
            b += 1
            mine, l = session()
            before(mine, b)
            # With another id than its own, as after a resume.
            m = words[word](b + 100 if word == "an id" else b)
            for m in (m, m):
                try:
                    tell(mine, m)
                except OSError:
                    break
            mine.close()
            for x in (l.signer, l.client, *[x for o in others for x in (o.net, o.signer, o.client)]):
                x.close()
            others.clear()
    check("the session that others wanted is still there", (tell(target, message(LIST, u(7))), eventually(lambda: (hear(target, 1) or b"\0")[:5] == message(SESSIONS, u(7))))[1])
    for x in (target, links[0].signer, links[0].client):
        x.close()
    check("a session that says everything twice, at any time, leaves nothing behind", eventually(lambda: r.descriptors() == r.rest and not children(r.helper_process.pid)), (r.rest, r.descriptors()))


def sessions(r):
    """A true login, and then lies to the session."""
    for name, lies in {
        "nothing": [], "no parcel": [WOULD_DO], "an empty parcel": [message(PARCEL, u(0))], "a huge parcel": [message(PARCEL, u(0xffffffff))], "a parcel that ends early": [message(PARCEL, u(1000)), b"x" * 10],
        "noise": [message(PARCEL, u(30000)), os.urandom(30000)], "a long piece": [message(PARCEL, u(100)), b"x" * 5000], "zeros": [message(PARCEL, u(3000)), bytes(3000)],
    }.items():
        l = r.link()
        m = r.request(l.session)
        yes = l.ask(r.key(m, r.sign(m)))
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


def resumes(r):
    """What a net process may say about a session that is to go on, and when."""
    l = r.link(None)
    check("a question about sessions that nobody has", l.ask(step(3, question())) == DECLINED and l.ask(step(3, question())) == b"" and l.is_closed())
    l = r.link(None)
    check("with two offers", l.ask(step(3, question(2))) == DECLINED)
    check("and then a full handshake", l.first("native"))
    m = r.request(l.session, method="publickey-hostbound-v00@openssh.com", bound=r.host)
    check("and a login", l.ask(r.key(m, r.sign(m)))[0] == YES)
    l.net.close()
    for name, m in {
        "that is empty": step(3, b""), "of another version": step(3, question(), 2), "that ends early": message(STEP, s(parcel(3, question())[:-1])), "with a byte too many": message(STEP, s(parcel(3, question()) + b"x")),
        "without an offer": step(3, question(0)), "with three offers": step(3, question(3)), "with a share of another size": step(3, question(share=33)), "in a group that is none": step(3, question(group=9)), "that is too long": step(3, question(size=4000)),
        **{"that is parcel %d" % k: step(k, question()[:n]) for k, n in ((1, 226), (2, 256), (4, 2), (5, 1), (6, 2), (7, 83), (8, 130), (9, 58), (10, 16), (11, 1), (12, 1), (13, 1))},
        "that is a session's": message(ALONE), "that is the helper's": message(NO_ROOM), "that says who gives way": message(GIVE_WAY), "that is a checker's": message(AGAIN, s(ME), s(""), s(""), s(""), b"\0\0"),
    }.items():
        l = r.link(None)
        check("the helper ends a connection with a question " + name, l.ask(m) == b"" and l.is_closed() and r.ended(l) == NO_TRY)
    l = r.link("native")
    check("a question after the handshake", l.ask(step(3, question())) == b"" and l.is_closed())


def reserve(r):
    """The reserve process lies. All it can do is ask for connections that it has."""
    def send(m, sockets=1):
        listener = socket.create_server(("127.0.0.1", 0))
        near = [socket.create_connection(listener.getsockname()) for _ in range(sockets)]
        far = [listener.accept()[0] for _ in near]
        listener.close()
        tell(r.reserve, m, [f.fileno() for f in far])
        for f in far:
            f.close()
        return near

    def closed(c):
        c.settimeout(5)
        try:
            return c.recv(1) == b""
        except socket.timeout:
            return False

    for name, m in {"a good question about nothing": step(3, question()), "another parcel": step(10, bytes(16)), "another message": message(LEFT), "a login": r.key(), "a client": message(CLIENT, u(1), s("127.0.0.1"), u(1))}.items():
        check("the reserve process sends %s: the connection is closed" % name, closed(send(m)[0]))
    send(step(3, question()), 0)
    many = [send(step(3, question()))[0] for _ in range(200)]
    check("two hundred of them", all(closed(c) for c in many))
    # A pipe instead of a connection.
    a, b = os.pipe()
    tell(r.reserve, step(3, question()), [a])
    os.close(a)
    os.close(b)
    # What is no message at all closes the channel: from then on only the reserve is missing.
    check("the reserve process sends noise: the connection is closed", closed(send(b"\xff" + os.urandom(500))[0]))
    r.rest[1] -= 1
    check("the helper after a reserve process that lies", eventually(lambda: r.descriptors()[1] == r.rest[1]) and r.link().ask(r.key()) == WOULD_DO, r.descriptors())


def handed_over(grant, id=b"bssh-v1\0" + bytes(32), resume=None, suite=1, unread=b"", unsent=b"", counts=(1, 1, 100), ages=(0, 0, 0, 0)):
    """The Login parcel with keys that this script has made up."""
    link = struct.pack(">H", suite) + os.urandom(64) + struct.pack(">QQQ", *counts) + struct.pack(">IBBQ", *ages) + s(unread) + s(unsent)
    return grant + u(20) + id + (resume or os.urandom(16)) + os.urandom(32) + link


def native_sessions(r):
    """A true login with the native protocol, and then lies to the session."""
    def begin():
        l = r.link("native")
        m = r.request(l.session, method="publickey-hostbound-v00@openssh.com", bound=r.host)
        yes = l.ask(r.key(m, r.sign(m)))
        check("a good native login", yes and yes[0] == YES and r.ended(l) == LOGGED_IN, yes)
        return l, yes[7:]

    l, grant = begin()
    more = grant[:-1] + bytes([grant[-1] ^ 1])
    l.net.close()
    check("nothing after the login", l.is_closed())
    for name, m in {
        "an empty parcel": step(1, b""), "a kind that is none": b"\xff", "a parcel as for SSH-2": message(PARCEL, u(100)), "another parcel": step(2, handed_over(grant)), "noise": step(1, os.urandom(300)),
        "other rights than the helper gave": step(1, handed_over(more)), "an id of another protocol": step(1, handed_over(grant, id=bytes(40))), "an unknown cipher": step(1, handed_over(grant, suite=9)),
        "counters beyond all limits": step(1, handed_over(grant, counts=(1 << 63, 1, 1))), "more keys than one": step(1, handed_over(grant, ages=(0, 3, 0, 0))), "a pong that nobody asked for": step(1, handed_over(grant, ages=(0, 0, 0, 5))),
        "a parcel with something behind it": step(1, handed_over(grant) + b"x"), "a parcel that ends early": step(1, handed_over(grant)[:-1]),
    }.items():
        l, _ = begin()
        tell(l.net, m)
        check("the session ends after " + name, l.is_closed())
        l.net.close()
    for name, unread in {"a frame that nobody has sealed": b"\x10\0" + u(50) + bytes(50), "bytes that are no frame": os.urandom(100)}.items():
        l, _ = begin()
        tell(l.net, step(1, handed_over(grant, unread=unread)))
        check("the session ends after " + name, closed_soon(l.client, 5))
        l.net.close()
    l, _ = begin()
    tell(l.net, step(1, handed_over(grant)))
    check("a session with keys that this script made up", not closed_soon(l.client))
    try:
        tell(l.net, step(1, handed_over(grant)))
    except OSError:
        pass
    check("takes one parcel and no other", not closed_soon(l.client))
    l.client.sendall(os.urandom(400))
    check("and ends on bytes that are not from its client", closed_soon(l.client, 5))
    l.net.close()
    check("no native session is left", eventually(lambda: not children(r.helper_process.pid)), children(r.helper_process.pid))


def closed_soon(c, seconds=0.3):
    """Whatever it says before."""
    c.settimeout(seconds)
    try:
        while c.recv(1000):
            pass
        return True
    except socket.timeout:
        return False


def children(pid):
    return open("/proc/%d/task/%d/children" % (pid, pid)).read().split()


def late(exe):
    r = Roles(exe, "LoginGraceTime 1\n")
    # Before the link: its first signature takes a part of that second on a busy computer.
    began = time.monotonic()
    l = r.link()
    # The usual time is 120 s, so whatever `is_closed` waits for is soon enough on a busy computer.
    check("too late", l.is_closed() and time.monotonic() - began > 0.8 and r.ended(l) == TOO_LATE)
    # As if there had been no room for them.
    tell(r.helper, message(CLIENT, u(5), s("127.0.0.1"), u(5)))
    check("a client without its descriptors is over, without a penalty", hear(r.helper) == message(ENDED, u(5), b"\0"))
    tell(r.helper, message(CLIENT, u(6), s("nowhere"), u(5)))
    check("a client from nowhere ends the helper", r.helper_process.wait(5) == 0)
    r.signer.close()
    l.signer.close()
    check("the signer ends when nobody can ask any more", r.signer_process.wait(5) == 0)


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
    check("and work", l.ask(r.key()) == WOULD_DO)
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


def dialog_of_a_name(exe):
    """What the checker says about the dialog of a name must not tell whether somebody has it, also while the store cannot be used."""
    for rule in ("available", "required"):
        r = Roles(exe, "Mfa %s\n" % rule)
        store = r.x.dir + "/mfa"
        os.mkdir(store, 0o700)
        r.shared = r.memory(s(open(r.x.dir + "/conf", "rb").read() + b"MfaStore %s\n" % store.encode()) + s(message(HOSTKEYS, lists([r.host]))))

        def said(user):
            mine, p = r.start("=check")
            tell(mine, message(REQUEST, s("127.0.0.1"), s(message(POLICY, s(user)))))
            m = hear(mine)
            p.wait(10)
            mine.close()
            # The last byte is for the log only.
            return m and m[:3]

        for name, change in (("that is good", lambda: None), ("that others may read", lambda: os.chmod(store, 0o755)), ("that is not there", lambda: os.rmdir(store))):
            change()
            a, b = said(ME), said("no-such-user")
            check("Mfa %s, a store %s: a known and an unknown name are the same" % (rule, name), a == b == message(DIALOGUE, bytes([rule == "required", 0])), (a, b))
        r.stop()


def starts(exe):
    """Why a process ends before it has said anything is in the log, or its parent says how it ended."""
    r = Roles(exe)
    good, r.shared = r.shared, r.memory(bytes(1048577))
    for role, who in (("=sign", "signer"), ("=help", "helper")):
        mine, p = r.start(role, r.signer.fileno())
        check("the %s ends without settings" % who, hear(mine) == b"" and p.wait(10) == 1)
        check("the %s says so" % who, "the %s cannot read the settings: File too large" % who in open(r.x.dir + "/log").read())
    r.shared = good

    # Stopped while it waits, and going on, as when the machine sleeps meanwhile.
    (helper, its_helper), (signer, its_signer) = pair(), pair()
    client, net = r.start("=net", its_helper.fileno(), its_signer.fileno())

    def state(*wanted):
        lines = dict(x.split(":\t", 1) for x in open("/proc/%d/status" % net.pid).read().splitlines() if ":\t" in x)
        return lines["Seccomp"] == "2" and lines["State"][0] in wanted

    check("a net process waits for the signer", eventually(lambda: state("S")))
    net.send_signal(signal.SIGSTOP)
    check("it is stopped", eventually(lambda: state("T")))
    net.send_signal(signal.SIGCONT)
    tell(signer, message(RANDOM, s(bytes(32))))
    check("and goes on afterwards", (hear(client) or b"").startswith(b"SSH-2.0-bssh"), net.poll())
    net.kill()
    net.wait()
    r.stop()

    # Too few descriptors to start another process.
    few = run([r.x.exe, "-f", r.x.dir + "/conf"], preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (20, 20)))
    check("a process that cannot be started", few[0] == 1 and b"bssh-server =sign cannot start: Invalid argument" in few[2] and b"the signer does not start: it ended with status 127" in few[2], few)


def main():
    r = Roles(sys.argv[1])
    for f in (first_signatures, rsa_signer, signer, helper, again_and_again, noise, sessions, resumes, reserve, native_sessions):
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
    all_at_once([lambda f=f: f(sys.argv[1]) for f in (late, no_room, deaf, dialog_of_a_name, starts)])
    finish("a net process that lies")


if __name__ == "__main__":
    main()
