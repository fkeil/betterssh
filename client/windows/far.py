#!/usr/bin/env python3
"""Stands for bssh.exe in the Windows VM, so that tests written for Linux can start it here: far.py ARGUMENTS

Its home directory is copied there and back. Pipes stay pipes, and a terminal becomes a pseudo console. The servers are here, and the VM
reaches them at the same ports of its own loopback. SIGTERM is a closed window, or Ctrl-Break where there is none. See far.cs.
LOOK: SIGUSR1 searches the memory of bssh.exe, as memtest/look.c does it here.
FAR_PORT: where far.cs listens. FAR_DIR: this directory is another one there. FAR_LINE: this command line instead of bssh. FAR_PORTS: ports of
servers that are not in the arguments."""
import base64, contextlib, fcntl, json, os, pathlib, re, select, signal, socket, struct, sys, termios, threading, time, tty

THERE = os.environ.get("FAR_THERE", "C:/Users/bssh/AppData/Local/Temp")
here, home = os.environ["FAR_DIR"], pathlib.Path(os.environ["BSSH_TEST_HOME"])
there = f"{THERE}/{os.path.basename(here)}"
# Our own files: where they are here, and where there.
OWN_FILES = ((".cache/bssh/", "AppData/Local/bssh/"), (".config/bssh/", "AppData/Roaming/bssh/"))
# What the console itself says at the start and the end.
OWN = re.compile(rb"\x1b\[\?9001[hl]\x1b\[\?1004[hl]|\x1b\[\?25l\x1b\[2J\x1b\[m\x1b\[H|\x1b\]0;[^\x07]*\.exe *\x07(\x1b\[\?25h)?")
s = None


def connect():
    c = socket.create_connection(("127.0.0.1", int(os.environ["FAR_PORT"])))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return c


def ask(c, what):
    data = json.dumps(what).encode()
    c.sendall(struct.pack("<i", len(data)) + data)


def give(kind, data=b""):
    with lock:
        s.sendall(kind + struct.pack("<i", len(data)) + data)


def take(n):
    out = b""
    while len(out) < n:
        got = s.recv(n - len(out))
        if not got:
            sys.exit("far.py: the VM went away")
        out += got
    return out


def split(args):
    """The arguments as they are there, and the files, the ports of servers and the ports of forwards in them."""
    if args[:1] in (["vault"], ["theme"]):
        return [a.replace(here, there) for a in args], [a for a in args if a.startswith(here + "/")], set(), []
    # bssh's own word for the panel stands in front of everything, a task too.
    front = args[:1] if args[:1] in (["--panel"], ["--no-panel"], ["--desktop-clipboard"], ["--no-desktop-clipboard"]) else []
    args = args[len(front):]
    task = args[:2] if args[:2] == ["key", "add"] or args[:1] == ["mfa"] else args[:1] if args[:1] in (["attach"], ["sessions"], ["desktop"]) else []
    out, files, ports, own, host, i = [*front, *task], [], set(), [], False, len(task)
    while i < len(args):
        a = args[i]
        i += 1
        if not a.startswith("-") or a == "-":
            out.append(a)
            if not host and "@" not in a and "-l" not in out:  # The user's name is another one there.
                out[-1:] = ["-l", os.environ["USER"], a]
            if host:
                return out + args[i:], files, ports, own
            host = True
            continue
        parts = [a]
        if len(a) == 2 and a[1] in "bceiFEIJlLmoOpQRSWwDB" and i < len(args):
            parts.append(args[i])
            i += 1
        value = parts[-1] if len(parts) > 1 else a[2:]
        if a[1] == "J":
            parts[-1] = re.sub(r"(^-J|^|,)(ssh://)?(?=[\w.]+(:|,|$))", rf"\g<1>\g<2>{os.environ['USER']}@", parts[-1])
        files += re.findall(re.escape(here) + r"/[^\s:=]+", value)
        if a[1] == "p":
            ports.add(int(value))
        if a[1] == "J":
            ports |= {int(n) for n in re.findall(r":(\d+)", value)}
        if a[1] == "L":
            own.append(int(re.match(r"(?:127\.0\.0\.1:)?(\d+):", value)[1]))
        out += [p.replace(here, there) for p in parts]
    return out, files, ports, own


def carry(a, b):
    with contextlib.suppress(OSError):
        while data := a.recv(65536):
            b.sendall(data)
        b.shutdown(socket.SHUT_WR)


def bridge(path):
    """The port of an agent with this socket."""
    l = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            a, _ = l.accept()
            b = socket.socket(socket.AF_UNIX)
            b.connect(path)
            for x in ((a, b), (b, a)):
                threading.Thread(target=carry, args=x, daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return l.getsockname()[1]


def forward(port):
    """A port that bssh.exe listens at there can be reached here, once it does."""
    def far(what):
        c = connect()
        ask(c, {what: port})
        return c if c.recv(1) else None

    # No connection is made to see that: bssh would carry it.
    while not (c := far("listens")):
        time.sleep(0.05)
    c.close()
    for l in listener(port):
        while True:
            a, _ = l.accept()
            if b := far("dial"):
                for x in ((a, b), (b, a)):
                    threading.Thread(target=carry, args=x, daemon=True).start()
            else:
                a.close()


def listener(port):
    l = socket.socket()
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port))
    l.listen(100)
    yield l


def content(path, name):
    with contextlib.suppress(OSError):
        data = pathlib.Path(path).read_bytes()
        if name.endswith(".toml"):
            data = data.replace(here.encode(), there.encode())
        return [{"path": name, "mode": os.stat(path).st_mode & 0o777, "data": base64.b64encode(data).decode()}]
    return []


def main():
    global s, lock
    lock = threading.Lock()
    args, extra, ports, own = split(sys.argv[1:])
    ports |= set(map(int, os.environ.get("FAR_PORTS", "").split()))
    extra += map(str, pathlib.Path(here).glob("certs/*.pem"))
    files = []
    for f in home.rglob("*"):
        rel = str(f.relative_to(home))
        if f.is_file() and f.stat().st_size < 2_000_000 and (rel.startswith((".ssh/", ".cache/", ".config/", "keys/")) or "/" not in rel):
            for a, b in OWN_FILES:
                rel = rel.replace(a, b)
            files += content(f, f"{there}/{home.name}/{rel}")
    for f in extra:
        if not f.startswith(str(home) + "/"):
            files += content(f, f.replace(here, there)) + (content(f + ".pub", f.replace(here, there) + ".pub") if os.path.exists(f + ".pub") else [])
    config = home / ".ssh/config"
    if config.exists():
        ports |= {int(n) for n in re.findall(r"(?m)^\s*Port (\d+)", config.read_text(errors="replace"))}
    is_tty = os.isatty(0) and os.isatty(1)
    size = lambda: struct.unpack("HHHH", fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8)))[:2]
    rows, cols = size() if is_tty else (0, 0)
    env = {k: v for k, v in os.environ.items() if k not in ("PATH", "HOME", "HISTFILE", "USER", "LOGNAME", "LANG") and not k.startswith("FAR_")}
    env["BSSH_TEST_HOME"] = f"{there}/{home.name}"
    env.setdefault("SSH_AUTH_SOCK", "//./pipe/no-agent-in-tests")
    what = {"home": env["BSSH_TEST_HOME"], "files": files, "env": env, "tty": is_tty, "rows": rows, "cols": cols, "ports": sorted(p for p in ports if p > 1), "args": [os.environ.get("FAR_EXE", "C:/b/out/bssh-x64.exe"), *args]}
    for sock in [env["SSH_AUTH_SOCK"], *re.findall(r"IdentityAgent=(\S+)", " ".join(sys.argv))]:
        if os.path.exists(sock):
            pipe = f"bssh-test-{os.getpid()}"
            what["agent"] = {"pipe": pipe, "port": bridge(sock)}
            env["SSH_AUTH_SOCK"] = f"//./pipe/{pipe}"
            what["args"] = [a.replace(sock.replace(here, there), env["SSH_AUTH_SOCK"]) for a in what["args"]]
            break
    if "FAR_LINE" in os.environ:
        what["cwd"] = f"{there}/{home.name}"
        what["line"] = os.environ["FAR_LINE"].replace(here, there)
    sent = {f["path"]: f["data"] for f in files}
    s = connect()
    ask(s, what)
    for p in own:
        threading.Thread(target=forward, args=(p,), daemon=True).start()
    before = termios.tcgetattr(0) if is_tty else None
    ended = []

    def stop(sig, _):
        ended.append(sig)
        give(b"x" if is_tty else b"c" if sig == signal.SIGINT else b"b")

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, stop)
    look = os.environ.get("LOOK")
    signal.signal(signal.SIGUSR1, lambda *_: give(b"s", pathlib.Path(look).read_bytes()) if look else give(b"m"))
    if is_tty:
        tty.setraw(0)
        signal.signal(signal.SIGWINCH, lambda *_: give(b"r", struct.pack("<hh", *reversed(size()))))

    def keys():
        with contextlib.suppress(OSError):
            while data := os.read(0, 65536):
                give(b"i", data.replace(here.encode(), there.encode()))
            give(b"q")

    threading.Thread(target=keys, daemon=True).start()
    code = 0
    names = [(there.replace("/", sep).encode(), here.encode()) for sep in "/\\"]
    try:
        while True:
            kind, n = struct.unpack("<ci", take(5))
            data = take(n)
            if kind in b"oe":
                if kind == b"e" or is_tty or "-G" in args:
                    for a, b in names:
                        data = data.replace(a, b)
                if is_tty:  # How the console writes a blank at the end of a line.
                    data = OWN.sub(b"", data.replace(b"\x1b[1C", b" "))
                try:
                    while data:
                        data = data[os.write(1 if kind == b"o" else 2, data):]
                except BrokenPipeError:
                    # The program there has to see it, too.
                    s.close()
                    code = 255
                    break
            if kind == b"f":
                for f in json.loads(data):
                    rel = f["path"].split(f"/{home.name}/", 1)[1]
                    for a, b in OWN_FILES:
                        rel = rel.replace(b, a)
                    path = home / rel
                    data = base64.b64decode(f["data"])
                    if rel.endswith(".toml"):
                        data = data.replace(there.encode(), here.encode())
                    if f["data"] != sent.get(f["path"]):  # Another program may have changed the one here meanwhile.
                        for d in reversed(path.relative_to(home).parents):
                            (home / d).mkdir(mode=0o700, exist_ok=True)
                        path.write_bytes(data)
                        path.chmod(0o600)
            if kind == b"m":  # The settings of the console, in answer to SIGUSR1.
                pathlib.Path(os.environ["FAR_NOTES"]).write_text(data.decode())
            if kind == b"s":
                pathlib.Path(f"{look}.found").write_bytes(data)
            if kind == b"x":
                code, took = struct.unpack("<II", data)
                if "FAR_NOTES" in os.environ:  # How many ms the program went on after a signal.
                    pathlib.Path(os.environ["FAR_NOTES"]).write_text(str(took))
                break
    finally:
        if is_tty:
            termios.tcsetattr(0, termios.TCSADRAIN, before)
    sys.stdout.flush()
    if code == 0xC000013A:  # Ended by Ctrl-C, Ctrl-Break or the closed window.
        sig = ended[0] if ended else signal.SIGINT
        signal.signal(sig, signal.SIG_DFL)
        os.kill(os.getpid(), sig)
    os._exit(code & 255)


main()
