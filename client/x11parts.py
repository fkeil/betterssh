"""What client/x11.py and bench/x11.py share: a display of the test's own, and the program on the server that wants to it. No display of the user's is ever asked."""
from rig import *

AT = "127.0.0.1"
XAUTH = shutil.which("xauth")
TERM = {"TERM": "xterm-256color"}
NAME = b"MIT-MAGIC-COOKIE-1"

# What runs on the server: a program that wants to the display.
PROGRAM = r'''
import os, random, socket, struct, subprocess, sys, threading, time
name = os.environ["DISPLAY"]
host, rest = name.rsplit(":", 1)
def cookie():
    said = subprocess.run(["XAUTH", "list", name], capture_output=True, text=True).stdout.split()
    return bytes.fromhex(said[2])
def dial():
    s = socket.create_connection((host, 6000 + int(rest.split(".")[0])))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s
def hello(order="<", name=b"MIT-MAGIC-COOKIE-1", data=None):
    data = cookie() if data is None else data
    fill = lambda b: b + bytes(-len(b) % 4)
    return (b"l" if order == "<" else b"B") + b"\0" + struct.pack(order + "HHHHH", 11, 0, len(name), len(data), 0) + fill(name) + fill(data)
def whole(s, n):
    out = bytearray()
    while len(out) < n:
        try: got = s.recv(min(n - len(out), 65536))
        except ConnectionResetError: break
        if not got: break
        out += got
    return bytes(out)
def end(s):
    """What comes until the end."""
    s.settimeout(15)
    out = b""
    try:
        while got := s.recv(65536): out += got
    except ConnectionResetError: pass
    except TimeoutError: return "nothing"
    return out
what, *args = sys.argv[1:]
if what == "talk":
    for order in "<>":
        s = dial(); s.sendall(hello(order) + b"ping"); print(whole(s, 4).decode(), end=" "); s.shutdown(1); print(end(s))
elif what == "attack":
    good = cookie()
    bad = {"another cookie": hello(data=os.urandom(16)), "one bit": hello(data=bytes([good[0] ^ 1]) + good[1:]), "none": hello(name=b"", data=b""), "another name": hello(name=b"XDM-AUTHORIZATION-1"),
        "a long name": b"l\0" + struct.pack("<HHHHH", 11, 0, 65535, 65535, 0), "too long": hello(data=good + bytes(4)), "no x11": b"GET / HTTP/1.0\r\n\r\n", "the other order": b"B" + hello()[1:]}
    for word, b in bad.items():
        s = dial(); s.sendall(b); print(word + ":", end(s))
    # Nothing at all, and the end; and piece by piece.
    s = dial(); s.shutdown(1); print("nothing:", end(s))
    s = dial()
    for c in hello() + b"slow": s.sendall(bytes([c]))
    print(whole(s, 4).decode())
elif what == "stay":
    s = dial(); s.sendall(hello() + b"here"); print(whole(s, 4).decode(), flush=True)
    print("ended" if end(s) != "nothing" else "still there", flush=True)
elif what == "slow":
    # Time between connecting and the first message, as programs have that read the file of cookies then.
    good = cookie(); s = dial(); time.sleep(float(args[0]))
    try: s.sendall(hello(data=good) + b"slow")
    except OSError: pass
    print(whole(s, 4))
elif what == "late":
    for wait in (0, float(args[0])):
        time.sleep(wait); s = dial(); s.sendall(hello() + b"ping"); print(end(s) if wait else whole(s, 4))
elif what == "bulk":
    n = int(args[0]); data = random.Random(1).randbytes(n)
    s = dial(); s.sendall(hello())
    print("begun", flush=True)
    threading.Thread(target=lambda: s.sendall(data), daemon=True).start()
    print(whole(s, n) == data, flush=True)
elif what == "hold":
    # Of somebody who has no cookie: half of them say nothing, half say nearly all of it.
    held = [dial() for _ in range(int(args[0]))]
    for s in held[::2]: s.sendall(hello(data=bytes(16))[:47])
    print("held", flush=True)
    time.sleep(float(args[1]))
elif what == "among":
    # One connects, then the others who have no cookie, and only then it says who it is.
    s = dial(); held = [dial() for _ in range(int(args[0]))]
    time.sleep(0.5)
    try: s.sendall(hello() + b"here")
    except OSError: pass
    print(whole(s, 4))
elif what == "many":
    all = [dial() for _ in range(int(args[0]))]
    for s in all:
        try: s.sendall(hello() + b"ping")
        except OSError: pass
    print(sum(whole(s, 4) == b"ping" for s in all), len(all))
'''


class Display:
    """It takes the real cookie only, and says back what comes after that. A `limited` one says as an X server does that programs with this cookie may do little."""

    def __init__(self, cookie=True, closed=False, limited=False):
        self.real, self.hellos, self.closed, self.limited = os.urandom(16), [], closed, limited
        self.deaf = False
        self.port, self.count = raw_server(self.serve)
        self.name, self.file = f"{AT}:{self.port - 6000}", tempfile.mktemp(dir=dir, prefix="xauth-")
        if cookie:
            sh(XAUTH, "-q", "-f", self.file, "add", self.name + ".0", ".", self.real.hex())
        else:
            self.real = b""

    def serve(self, c, n):
        if self.closed:
            return c.close()

        def whole(n):
            out = b""
            while len(out) < n and (got := c.recv(n - len(out))):
                out += got
            return out

        head = whole(12)
        order = {b"l": "<", b"B": ">"}[head[:1]]
        name, data = struct.unpack(order + "HH", head[6:10])
        text = whole((name + 3) // 4 * 4 + (data + 3) // 4 * 4)
        self.hellos.append((order, text[:name], text[(name + 3) // 4 * 4:][:data]))
        if self.hellos[-1][1:] != ((NAME, self.real) if self.real else (b"", b"")):
            c.close()
            return
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        asked = 0
        while got := c.recv(65536):
            if got == b"\x6e\0\1\0" and self.limited:
                # bssh itself, which asks for the list of hosts, at the start and again for each program: BadAccess, the first time behind a welcome without anything in it.
                asked += 1
                if asked == 1:
                    self.hellos.pop()
                elif self.deaf:
                    continue
                # In between it says something to everybody.
                got = (b"\1\0" + struct.pack("<HHH", 11, 0, 0) if asked == 1 else bytes([34]) + bytes(31)) + b"\0\x0a" + struct.pack("<H", asked) + bytes(6) + b"\x6e" + bytes(21)
            c.sendall(got)
        c.close()

    def env(self, **more):
        return {**more, "DISPLAY": self.name + ".0", "XAUTHORITY": str(self.file)}


def program(*words):
    return f"python3 {dir}/program.py " + " ".join(map(str, words))


def servers():
    return (("sshd", plain), ("bssh-server", good))


def setup():
    global plain, good
    (dir / "program.py").write_text(PROGRAM.replace("XAUTH", XAUTH))
    (dir / "tmp").mkdir(mode=0o700)
    os.environ["TMPDIR"] = str(dir / "tmp")
    plain = sshd("plain", f"X11Forwarding yes\nX11DisplayOffset {offset()}\nXAuthLocation {XAUTH}")
    good = own_server()


def own_server():
    """A bssh-server that has no sessions of another case."""
    return real_server(f"X11Forwarding yes\nX11DisplayOffset {offset()}\nXAuthLocation {XAUTH}\n")[0]


def offset():
    """Somewhere away from the displays that a user has."""
    return 200 + os.getpid() % 400
