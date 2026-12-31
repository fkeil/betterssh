#!/usr/bin/env python3
"""Output that is packed on its way (protocol.md 6.6): who switches it on, what goes over the network, cuts, attaching, and a program that
paints. `pack.py PROGRAM CLIENT DRIVER [PART...]`, as an ordinary user, with the programs of native.py."""
import hashlib, os, random, re, sys, time
from common import *
import drive
from drive import Drive, Way

EXE, CLIENT, drive.PROGRAM = map(os.path.abspath, sys.argv[1:4])
QUIET = "PerSourcePenalties no\nMaxStartups 100\nPerSourceMaxStartups none\n"
ON, OFF = "what programs write comes compressed", "the server does not compress"


class Meter(Way):
    """A network that counts what the server sends."""

    def __init__(self, port, budgets=()):
        super().__init__(port, budgets)
        self.down = 0

    def carry(self, a, b, n, left):
        if a is self.pairs[n][1]:
            meter, there = self, b

            class Counted:
                def sendall(self, x):
                    meter.down += len(x)
                    there.sendall(x)

                def __getattr__(self, name):
                    return getattr(there, name)

            b = Counted()
        super().carry(a, b, n, left)


def server(settings=""):
    return Server(EXE, QUIET + settings, client=CLIENT).start()


def picture(seed, rows=4000):
    """Lines as `ls --color` and top write them."""
    r = random.Random(seed)
    word = lambda: "".join(r.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=r.randint(3, 12)))
    return "".join("\x1b[%d;1H\x1b[1;3%dm%-14s\x1b[0m%s\x1b[32m%6d\x1b[0m\x1b[K\r\n" % (i % 40 + 1, r.randint(1, 7), word(), " " * r.randint(4, 30), r.randint(0, 99999)) for i in range(rows)).encode()


def switches():
    """The command line, then hosts.toml, then ssh_config; and the administrator can forbid it."""
    s, never = server(), server("Compression no\n")
    data = picture(1)
    for x in (s, never):
        open(x.home + "/picture", "wb").write(data)

    def one(name, want, options=(), toml=None, conf="", to=s, line=None):
        way = Meter(to.port)
        config = "%s/config-%s" % (to.dir, re.sub(r"\W+", "-", name))
        open(config, "w").write(conf + "\n")
        home = config + "-home"
        for d in (home, home + "/.config", home + "/.config/bssh"):
            os.mkdir(d, 0o700)
        if toml is not None:
            open(home + "/.config/bssh/hosts.toml", "w").write("version = 1\n" + toml.replace("PORT", str(way.port)))
            os.chmod(home + "/.config/bssh/hosts.toml", 0o600)
        env = {**os.environ, "BSSH_TEST_HOME": home}
        env.pop("XDG_CONFIG_HOME", None)
        r = run([CLIENT, *options, "-v", "-F", config, *to.options()[2:], "-p", str(way.port), ME + "@127.0.0.1", "cat picture"], env=env)
        said = r[2].decode()
        check(name + ": the output is right", r[0] == 0 and r[1] == data, (r[0], len(r[1]), said))
        check(name + ": packed or not", (way.down < len(data) * 0.8) == want and way.down > len(data) * 0.1, (way.down, len(data)))
        check(name + ": what -v says", (ON in said) == want and (line is None) == (OFF not in said), said)

    host = '[host.box]\naddress = "127.0.0.1"\nport = PORT\n'
    try:
        all_at_once([
            lambda: one("nothing says so", False),
            lambda: one("-C", True, ["-C"]),
            lambda: one("-o", True, ["-o", "Compression=yes"]),
            lambda: one("ssh_config", True, conf="Host 127.0.0.1\n Compression yes"),
            lambda: one("ssh_config for another host", False, conf="Host other\n Compression yes"),
            lambda: one("the command line before ssh_config", False, ["-o", "Compression=no"], conf="Compression yes"),
            lambda: one("hosts.toml for all", True, toml="compression = true\n" + host),
            lambda: one("hosts.toml for this host", True, toml=host + "compression = true\n"),
            lambda: one("this host before all", False, toml="compression = true\n" + host + "compression = false\n"),
            lambda: one("hosts.toml before ssh_config", False, toml=host + "compression = false\n", conf="Compression yes"),
            lambda: one("the command line before hosts.toml", True, ["-C"], toml=host + "compression = false\n"),
            lambda: one("forbidden", False, ["-C"], to=never, line=OFF),
        ])
    finally:
        s.clear()
        never.clear()


def cuts():
    """Every byte once, wherever the connection breaks: most cuts are in the middle of something packed."""
    s = server()
    data = picture(2, 12000)
    open(s.home + "/picture", "wb").write(data)
    r = random.Random(3)

    def one(k):
        way = Meter(s.port, [r.randint(6000, 200000) for _ in range(3)])
        got = run([CLIENT, "-C", *s.options(), "-p", str(way.port), ME + "@127.0.0.1", "cat picture; sleep 0.2; head -c 100000 picture"], timeout=50)
        check("cuts %d" % k, got[0] == 0 and got[1] == data + data[:100000], (got[0], len(got[1]), got[2], len(way.pairs)))
        check("cuts %d: it came packed" % k, way.down < len(data) * 1.2, (way.down, len(data)))

    try:
        # No more than eight sessions of one user may be without a connection.
        all_at_once([lambda k=k: one(k) for k in range(24)], 8)
        check("cuts: nothing is left", eventually(s.is_at_rest), s.processes())
    finally:
        s.clear()


def attaching():
    """A terminal goes from a client that has it packed to one that has not, and back. Each begins with its history."""
    s = server()
    data = picture(4, 1500)
    open(s.home + "/picture", "wb").write(data)
    try:
        clients = [Drive(s, more=["pack"])]
        clients[0].login()
        clients[0].run("stty raw -echo; cat picture; while read x; do cat picture; echo $x; done", pty=1)
        check("attaching: the first has it all", eventually(lambda: clients[0].data(1).endswith(data)), len(clients[0].data(1)))
        for n, more in enumerate(([], ["pack"], ["pack"], [])):
            clients[-1].do("detach")
            check("attaching %d: the one before has left" % n, clients[-1].wait("ended .*"), clients[-1].said)
            d = Drive(s, more=more)
            d.login()
            d.do("list")
            check("attaching %d: a list" % n, d.wait("sessions? .*|entry .*|list .*"), d.said)
            handle = re.search(r"\b[0-9a-f]{32}\b", " ".join(d.said)).group()
            d.do("attach %s 0 80 24 10000000" % handle)
            check("attaching %d: the history" % n, eventually(lambda: data[-20000:] in d.data(1)), (len(d.data(1)), d.said[:3]))
            before = len(d.data(1))
            d.type(1, "word%d\n" % n)
            check("attaching %d: and what comes then" % n, eventually(lambda: d.data(1).endswith(data + b"word%d\n" % n)), (before, len(d.data(1))))
            d.do("cut")
            d.type(1, "again%d\n" % n)
            check("attaching %d: also after a resume" % n, eventually(lambda: d.data(1).endswith(data + b"again%d\n" % n)), len(d.data(1)))
            clients.append(d)
        for d, more in zip(clients, (1, 0, 1, 1, 0)):
            d.quit()
            packed = [x.split() for x in d.said if x.startswith("packed ")]
            check("attaching: packed for those who asked", len(packed) == more and all(int(x[1]) < int(x[2]) * 0.8 for x in packed), d.said[-3:])
    finally:
        s.clear()


def painting():
    """A program that writes a picture in many small pieces: few packets, and the answer to a key does not wait."""
    s = server()
    paint = r"""import os, sys, time
for n in range(20):
    for row in range(30):
        os.write(1, b"\x1b[%d;1H\x1b[1;34m%5d\x1b[0m user      \x1b[32m%4d\x1b[0m   0.0  0.1   program\x1b[K" % (row + 1, row, n * row))
    time.sleep(0.05)
"""
    open(s.home + "/paint.py", "w").write(paint)
    try:
        got = {}
        for name, more in (("plain", []), ("packed", ["-C"])):
            way = Meter(s.port)
            r = run([CLIENT, *more, *s.options(), "-tt", "-p", str(way.port), ME + "@127.0.0.1", "python3 paint.py"])
            got[name] = (hashlib.sha256(r[1]).hexdigest(), way.down)
            check("painting, %s: it ends well" % name, r[0] == 0, r)
        check("painting: the same picture", got["plain"][0] == got["packed"][0], got)
        check("painting: less than half", got["packed"][1] * 2 < got["plain"][1], got)
    finally:
        s.clear()


PARTS = {f.__name__: f for f in (switches, cuts, attaching, painting)}
all_at_once([PARTS[name] for name in sys.argv[4:] or PARTS], 2)
finish("pack")
