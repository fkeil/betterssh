#!/usr/bin/env python3
"""How long a typed key takes to come back while a graphical program draws without end: bench/x11.py [MBIT [MS]]

A line of so many megabits per second (20) with so many ms one way (10) is between the client and the server, both on this machine. The window is
one that is drawn as fast as the display takes it, as a film in it would be. Three pairs: bssh with bssh-server, bssh with the installed sshd, and
the installed ssh with that sshd. Takes about 40 seconds. Uses the parts of client/x11.py: a display of the test's own, and no display of the user's.
BUILT=yes takes the programs of BSSH_PROGRAM and out/server-for-client as they are; else both are built for the test and not for speed."""
import pathlib, statistics, sys

here = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(here / "client"))
rate, delay = (float(sys.argv[i]) if len(sys.argv) > i else d for i, d in ((1, 20), (2, 10)))
sys.argv[1:] = []
sys.dont_write_bytecode = True
import x11parts as x
from rig import *

FLOOD = r'''
s = dial(); s.sendall(hello())
while True: s.sendall(bytes(65536))
'''


class Line:
    """Bytes go through at this rate and arrive after this time. What does not fit waits at its sender, as it does in front of a slow line."""

    def __init__(self, target):
        self.port, _ = raw_server(self.carry)
        self.target = target

    def carry(self, c, n):
        d = socket.create_connection((x.AT, self.target))
        for s in (c, d):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for a, b in ((c, d), (d, c)):
            a.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
            q = queue.Queue()
            threading.Thread(target=self.take, args=(a, q), daemon=True).start()
            threading.Thread(target=self.give, args=(q, b), daemon=True).start()

    def take(self, a, q):
        free = 0
        while True:
            try:
                data = a.recv(4096)
            except OSError:
                data = b""
            free = max(free, time.monotonic()) + len(data) * 8 / rate / 1e6
            q.put((free + delay / 1000, data))
            if not data:
                return
            time.sleep(max(0, free - time.monotonic()))

    def give(self, q, b):
        with contextlib.suppress(OSError):
            while data := (got := q.get())[1]:
                time.sleep(max(0, got[0] - time.monotonic()))
                b.sendall(data)
            b.shutdown(socket.SHUT_RDWR)


def measure(program, port, option):
    d = x.Display()
    got = [0]

    def swallow(c, n):
        c.recv(48)
        while data := c.recv(65536):
            got[0] += len(data)

    d.port, d.count = raw_server(swallow)
    d.name = f"{x.AT}:{d.port - 6000}"
    sh(x.XAUTH, "-q", "-f", d.file, "add", d.name + ".0", ".", os.urandom(16).hex())
    line = Line(port)
    home = new_home([line.port])
    more = ["-F", "none", "-o", f"UserKnownHostsFile={home}/.ssh/known_hosts", "-i", f"{home}/.ssh/id_ed25519"] if program.endswith("ssh") and "bssh" not in program else []
    t = Terminal(home, *more, "-Y", "-tt", "-p", line.port, x.AT, f"stty raw -echo; ({x.program('flood') if option else 'true'} &) 2>/dev/null; echo ready; cat", env=x.TERM | d.env(), program=program)
    t.expect("ready", 20)
    if option:
        wait_for(lambda: got[0] > 1 << 20, "the window", 20)
    times, begun, before = [], time.monotonic(), got[0]
    while time.monotonic() - begun < 5:
        at = time.monotonic()
        t.send("k").expect("k", 20)
        times.append((time.monotonic() - at) * 1000)
        time.sleep(0.05)
    drawn = (got[0] - before) * 8 / 1e6 / (time.monotonic() - begun)
    t.p.kill()
    t.p.wait()
    os.close(t.fd)
    return times, drawn


@case
def keys():
    for name, program, port in (("bssh, bssh-server", bssh, x.good), ("bssh, sshd", bssh, x.plain), ("ssh, bssh-server", shutil.which("ssh"), x.good), ("ssh, sshd", shutil.which("ssh"), x.plain)):
        for option in (False, True):
            times, drawn = measure(program, port, option)
            times.sort()
            print(f"{name:20} {'window draws' if option else 'quiet':13} key back after {statistics.median(times):6.1f} ms, one in twenty after more than {times[len(times) * 19 // 20]:6.1f} ms; window {drawn:5.1f} Mbit/s", flush=True)


def setup():
    x.setup()
    (dir / "program.py").write_text(x.PROGRAM.replace("XAUTH", x.XAUTH) + "\nif what == 'flood':" + FLOOD.replace("\n", "\n    "))


main(setup)
