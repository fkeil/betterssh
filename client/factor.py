#!/usr/bin/env python3
"""The second factor from the client's side, against the real server and a small one that loses its answers: client/factor.py [PATTERN]

The first factor is always a key here; what passwords have to do with it is in client/passwords.py. See rig.py."""
import shlex
from rig import *

AT = "127.0.0.1"
WHO = f"{me}@{AT}"
WINDOWS = "FAR_PORT" in os.environ
TERM = {"TERM": "xterm-256color", "LC_ALL": "C.UTF-8"}
TICKET, CODE = "A second factor can be set up for this account with an enrolment code of the administrator.", "Verification code: "
APP, WORDS, KEPT = "The first code that the app shows:", "Code from the app (only Enter: ", "type the name of a new file for them:"


class Server:
    """The bssh-server of this repository with a second factor for everybody."""

    def __init__(self, settings="Mfa required\n"):
        store = pathlib.Path(tempfile.mkdtemp(dir=dir, prefix="mfa-"))
        self.port, self.there = real_server(f"{settings}MfaStore {store}\n")
        self.file = store / str(os.getuid())
        self.conf = next(f for f in dir.glob("real*.conf") if f"Port {self.port}\n" in f.read_text())
        self.home = new_home([self.port])

    def ticket(self):
        return re.search(r"\n    ([A-Z2-7-]{19})\n", sh(real, "-f", self.conf, "mfa", "ticket", me))[1]

    def rewind(self):
        """The codes of this time step are good again. Only while nobody logs in."""
        self.file.write_text(re.sub(r"(?m)^used .*$", "used 0", self.file.read_text()))

    def seed(self):
        return bytes.fromhex(re.search(r"(?m)^seed (\S+)$", self.file.read_text())[1])

    def enrol(self):
        """Sets one up. Returns the seed and the recovery codes."""
        ticket = self.ticket()
        t = self.terminal("mfa", "setup").expect("ode").expect(": ").send(ticket + "\r").expect(APP)
        seed = secret(t)
        codes = recovery(t.send(totp(seed) + "\r").expect(KEPT))
        t.send("\r").expect("The second factor is set up").end(0)
        self.rewind()
        return seed, codes

    def terminal(self, *args, size=(60, 100), home=None, more=(), **env):
        task = args if args and args[0] in ("mfa", "key", "attach", "sessions") else ()
        return Terminal(home or self.home, *task, "-p", self.port, *more, WHO, *args[len(task):], size=size, env={**TERM, **env})


def totp(seed, step=0):
    b = hmac.new(seed, struct.pack(">Q", int(time.time()) // 30 + step), hashlib.sha1).digest()
    at = b[19] & 15
    return "%06d" % ((struct.unpack(">I", b[at:at + 4])[0] & 0x7FFFFFFF) % 1000000)


def wrong(seed):
    """Six digits that are no code now, nor in the steps next to it."""
    return next(c for c in ("111111", "222222", "333333", "444444") if c not in {totp(seed, i) for i in (-1, 0, 1, 2)})


def page(t):
    """What came since the last page began, without the colours. A Windows console clears first, and jumps over blanks."""
    text = re.split(r"\x1b\[H\x1b\[2J|\x1b\[2J\x1b\[\?25l\x1b\[H", t.out.decode(errors="replace").replace("\r\n", "\n"))[-1]
    return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", re.sub(r"\x1b\[(\d+)X", lambda m: " " * int(m[1]), text))


def secret(t):
    """The secret for typing, which is that of the address, and that of the picture if there is one."""
    text = page(t)
    groups = re.search(r"\n    ((?:[A-Z2-7]{4} ){7}[A-Z2-7]{4})\n", text)[1].replace(" ", "")
    address = re.search(r"\n(otpauth://\S+(?:\n\S+)*)\n\n", text)[1].replace("\n", "")
    equal(re.fullmatch(r"otpauth://totp/([^:?&]+):([^:?&]+)\?secret=([A-Z2-7]{32})&issuer=([^:?&]+)", address).groups(), (os.uname().nodename, f"{me}@{os.uname().nodename}", groups, os.uname().nodename))
    if "▄" in text:
        equal(picture(text), address, "the QR code")
    return base64.b32decode(groups)


def recovery(t):
    codes = re.findall(r"[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}", page(t))[-10:]  # A console paints the same page over itself.
    equal(len(codes), 10, page(t))
    return codes


def picture(text):
    """Reads the QR code on a screen, as a camera would: version, mask, the bits, and the bytes in them. Without correcting errors."""
    lines = [l for l in text.split("\n") if len(l) > 20 and not set(l) - set(" ▀▄█")]
    rows = [[c in "█" + half for c in l] for l in lines for half in "▀▄"]
    dark = [r[2:-2] for r in rows[2:]]
    n = len(dark[0])
    dark, version = dark[:n], (n - 17) // 4
    equal((n % 4, any(any(r[:2] + r[-2:]) for r in rows), any(rows[0] + rows[1])), (1, False, False), "the border")
    mask = sum(dark[8][x] << (4 - x) for x in (2, 3, 4)) ^ 5
    masks = (lambda x, y: (x + y) % 2, lambda x, y: y % 2, lambda x, y: x % 3, lambda x, y: (x + y) % 3, lambda x, y: (x // 3 + y // 2) % 2, lambda x, y: x * y % 2 + x * y % 3, lambda x, y: (x * y % 2 + x * y % 3) % 2, lambda x, y: ((x + y) % 2 + x * y % 3) % 2)
    marks = [] if version == 1 else [6, n - 7] if version < 7 else [6, (n - 1) // 2, n - 7]  # up to version 13

    def fixed(x, y):
        return x == 6 or y == 6 or (x < 9 and (y < 9 or y >= n - 8)) or (x >= n - 8 and y < 9) or (version > 6 and (x < 6 and y >= n - 11 or y < 6 and x >= n - 11)) or any(
            abs(x - a) < 3 and abs(y - b) < 3 and not (6 in (a, b) and (a, b) in ((6, 6), (6, n - 7), (n - 7, 6))) for a in marks for b in marks)

    bits, up = [], True
    for right in [c for c in range(n - 1, 0, -2) if c > 6] + [5, 3, 1]:
        for y in range(n - 1, -1, -1) if up else range(n):
            bits += [dark[y][x] != (masks[mask](x, y) == 0) for x in (right, right - 1) if not fixed(x, y)]
        up = not up
    words = [sum(b << (7 - i) for i, b in enumerate(bits[k:k + 8])) for k in range(0, len(bits) // 8 * 8, 8)]
    checks, blocks = {4: (20, 1), 5: (26, 1), 6: (18, 2), 7: (20, 2), 8: (24, 2), 9: (30, 2)}[version]
    size = len(words) - checks * blocks
    data = b"".join(bytes(words[i] for i in range(b, size - size % blocks, blocks)) + (bytes([words[size - blocks + b]]) if size % blocks and b >= blocks - size % blocks else b"") for b in range(blocks))
    whole = int.from_bytes(data, "big")
    at = len(data) * 8
    equal(whole >> (at - 4), 4, "the mode")
    length = whole >> (at - 12) & 255
    return bytes(whole >> (at - 20 - 8 * i) & 255 for i in range(length)).decode()


# --- at the login ---


@case
def the_first_login():
    """With an enrolment code: through the whole way, and on into the shell."""
    s = Server()
    # Without one there is no way, and it says whom to ask.
    has(run(s.home, "-p", s.port, "-oBatchMode=yes", WHO, "echo in")[1], "wants a second factor", f"bssh-server mfa ticket {me}")
    ticket = s.ticket()
    out, err, code = run(s.home, "-p", s.port, "-oBatchMode=yes", WHO, "echo in")
    equal((out, code), ("", 255))
    has(err, "wants an enrolment code for a second factor, and BatchMode is on")
    t = s.terminal(more=["-v"]).expect(TICKET).expect(CODE)
    equal(t.echoes(), False)
    t.send("AAAA-BBBB-CCCC-DDDD\r").expect("does not take that enrolment code").end(255)
    (s.home / "mine").write_text("old")
    t = s.terminal(more=["-v"]).expect(CODE).send(ticket.lower().replace("-", " ") + "\r").expect("\x1b[?1049h").expect(APP)
    seed = secret(t)
    first = totp(seed)
    t.send(wrong(seed) + "\r").expect("says that this is not the code").expect(APP)
    equal(secret(t), seed)
    t.send("\r").expect(APP).send(first + "\r").expect("Each one gets you in once").expect(KEPT)
    codes = recovery(t)
    t.send("~/mine\r").expect("There is a file ").expect("mine already").expect(KEPT).send("no/where\r").expect("cannot be written").expect(KEPT)
    equal(recovery(t), codes)
    t.send("~/recovery codes\r").expect("\x1b[?1049l").expect("which only you can read").expect("The second factor is set up").expect("$ ").send("echo i''n; exit\r").expect("in\r\n")
    out = t.end(0)
    file = s.home / "recovery codes"
    equal(((s.home / "mine").read_text(), re.findall(r"(?m)^[A-Z2-7-]{14}$", file.read_text())), ("old", codes))
    if not WINDOWS:
        equal(file.stat().st_mode & 0o777, 0o600)
    # Nothing of it stays on the usual screen, and `-v` does not tell it.
    rest = re.sub(r"(?s)\x1b\[\?1049h.*?\x1b\[\?1049l", "", out)
    for x in (ticket, ticket.replace("-", ""), base64.b32encode(seed).decode(), first, *codes, "▀"):
        equal(x in rest, False, x)
    # The next login, with codes that are wrong, used, and right.
    t = s.terminal("echo in").expect(CODE).send(wrong(seed) + "\r").expect("does not take that code: it is wrong, or was used before").expect(CODE).send(first + "\r").expect("does not take that code").expect(CODE)
    s.rewind()
    t.send(totp(seed) + "\r").expect("in\r\n").end(0)
    # One recovery code, once.
    s.terminal("echo in").expect(CODE).send(codes[3].lower().replace("-", "") + "\r").expect("in\r\n").end(0)
    s.terminal("echo in").expect(CODE).send(codes[3] + "\r").expect("does not take that code").expect(CODE).send("\x04").expect("Permission denied").end(255)
    # A program gets a reason.
    out, err, code = run(s.home, "-p", s.port, WHO, "echo in")
    equal((out, code), ("", 255))
    has(err, "wants a code, and there is no terminal to ask at")
    # In the wrong hands: too many wrong codes with this key.
    t = s.terminal("echo in")
    for _ in range(3):
        t.expect(CODE).send(wrong(seed) + "\r")
    t.expect("Permission denied").end(255)
    t = s.terminal("echo in")
    while b"too many wrong" not in t.out:
        t.expect(CODE).send(wrong(seed) + "\r").expect("wrong")
    out = t.end(255)
    has(out, "takes none with it for a while, 15 minutes at least", f"bssh-server mfa unlock {me}")


@case
def ordinary_ssh():
    """The same server with SSH-2, where it asks everything in words."""
    s = Server("Mfa required\nNativeProtocol no\n")
    ticket = s.ticket()
    t = s.terminal("echo in").expect(CODE).send(ticket + "\r").expect("otpauth://").expect(": ")
    said = re.sub(r"\r\n\(\S+\) ", "", t.out.decode())
    seed = base64.b32decode(re.search(r"secret=([A-Z2-7]{32})", said)[1])
    # Every line says whose it is.
    for line in t.out.decode().split("\r\n"):
        equal(line == "" or line.startswith(f"({WHO}) "), True, line)
    t.send(wrong(seed) + "\r").expect(": ")
    first = totp(seed)
    t.send(first + "\r").expect("nter")
    codes = re.findall(r"[A-Z2-7]{4}-?[A-Z2-7]{4}-?[A-Z2-7]{4}\b", t.out.decode().split("otpauth")[-1])
    t.send("\r").expect("in\r\n").end(0)
    t = s.terminal("echo in").expect(CODE).send(first + "\r").expect("Permission denied, please try again").expect(CODE)  # A new one would be good.
    s.rewind()
    t.send(totp(seed) + "\r").expect("in\r\n").end(0)
    out, err, code = run(s.home, "-p", s.port, "-oBatchMode=yes", WHO, "echo in")
    equal((out, code), ("", 255))
    # No bssh mfa there, with a reason.
    has(s.terminal("mfa", "status").end(255), "speaks ordinary SSH only, so bssh cannot tell or change")


@case
def through_a_jump_host():
    """Both ask, and each question says who asks. The key needs its passphrase only once, however many codes it takes."""
    a, b = Server("Mfa required\nMfaMaxAge 1s\n"), Server()
    one, two = a.enrol()[0], b.enrol()[0]
    home = new_home([a.port, b.port], key="ed25519-locked", config=f"Host first\n  HostName {AT}\n  Port {a.port}\n  HostKeyAlias [{AT}]:{a.port}\n")
    locked = home / ".ssh/id_ed25519"
    pathlib.Path(f"{locked}.pub").write_text((dir / "user-ed25519-locked.pub").read_text())
    net = Net(a.port)
    (home / ".ssh/config").write_text((home / ".ssh/config").read_text().replace(f"Port {a.port}", f"Port {net.port}", 1))
    t = b.terminal(home=home, more=["-J", f"{me}@first"])
    t.expect("Enter passphrase").send("secret words\r").expect(f"({me}@[{AT}]:{a.port}) {CODE}").send(wrong(one) + "\r").expect("does not take that code").expect(f"({me}@[{AT}]:{a.port}) {CODE}").send(totp(one) + "\r")
    t.expect("Enter passphrase").send("secret words\r").expect(f"({WHO}) {CODE}").send(totp(two) + "\r").expect("$ ").send("x=4\"\"2; echo fir''st\r").expect("first").expect("$ ")
    # The jump host is lost for good and wants all of it again, in the middle of the session. The screen stays as it is.
    a.rewind()
    time.sleep(1)
    at = len(t.out)
    net.cut()
    t.expect("\x1b[?1049h").expect("Enter passphrase").send("secret words\r").expect(f"({me}@[{AT}]:{a.port}) {CODE}").send(totp(one) + "\r").expect("\x1b[?1049l")
    t.send("echo $x\r").expect("42").expect("$ ").send("exit\r").end(0)
    has(re.sub(r"(?s)\x1b\[\?1049h.*?\x1b\[\?1049l", "|", t.out[at:].decode()), "|", "echo $x")


# --- bssh mfa ---


@case
def all_of_bssh_mfa():
    s = Server("Mfa available\n")

    def said(*args, code=0, seed=None):
        t = s.terminal("mfa", *args)
        if seed:
            s.rewind()
            t.expect(CODE).send(totp(seed) + "\r")
        return t.end(code)

    has(said("status"), f"{WHO.replace('@', '@[')}]:{s.port}: not set up")
    has(said("codes", code=1), "No second factor is set up")
    has(said("remove"), "No second factor is set up")
    t = s.terminal("mfa", "setup").expect(f"bssh-server mfa ticket {me}): ")
    equal(t.echoes(), False)
    has(t.send("AAAAAAAAAAAAAAAA\r").end(1), "does not take that enrolment code: it is wrong, has expired, or was used already")
    seed, codes = s.enrol()
    has(said("status", seed=seed), "set up, 10 recovery codes left")
    # Without a terminal it can still tell the state, though not here, where somebody has to type the code.
    has(run(s.home, "mfa", "codes", "-oBatchMode=yes", "-p", s.port, WHO)[1], "bssh mfa asks questions, so it needs a terminal")
    # New recovery codes, and the old ones are worth nothing.
    s.rewind()
    t = s.terminal("mfa", "codes").expect(CODE).send(totp(seed) + "\r").expect(KEPT)
    new = recovery(t)
    equal(set(new) & set(codes), set())
    t.send("\r").expect("good from now on").end(0)
    s.terminal("echo in").expect(CODE).send(codes[0] + "\r").expect("does not take that code").expect(CODE).send(new[0] + "\r").expect("in\r\n").end(0)
    # Another app, with a window that has room for only one thing at a time, and after a change of mind.
    s.rewind()
    s.terminal("mfa", "setup", size=(29, 90)).expect(CODE).send(totp(seed) + "\r").expect(WORDS).send("\x04").expect("\x1b[?1049l").end(1)
    s.rewind()
    t = s.terminal("mfa", "setup", size=(29, 90)).expect(CODE).send(totp(seed) + "\r").expect(WORDS + "the secret to type):")
    address = picture(page(t))
    equal("secret=" in page(t), False)
    other = secret(t.send("\r").expect(WORDS + "the QR code):"))
    has(address, base64.b32encode(other).decode())
    t.send("\r").expect(WORDS + "the secret").send(totp(other) + "\r").expect(KEPT).send("\r").end(0)
    s.rewind()
    s.terminal("echo in").expect(CODE).send(totp(seed) + "\r").expect("does not take that code").expect(CODE).send(totp(other) + "\r").expect("in\r\n").end(0)
    s.rewind()
    t = s.terminal("mfa", "remove").expect(CODE).send(totp(other) + "\r").expect("Remove it? (yes/no): ").send("no\r").end(1)
    s.rewind()
    t = s.terminal("mfa", "remove").expect(CODE).send(totp(other) + "\r").expect("Remove it? (yes/no): ").send("yes\r").expect("is removed").end(0)
    has(said("status"), "not set up")
    # Where the policy says no.
    s = Server("Mfa off\n")
    has(said("status"), "not used on this server")
    has(said("setup", code=1), "for no second factor, so there is nothing to change")
    s = Server()
    seed = s.enrol()[0]
    has(said("remove", code=1, seed=seed), f"requires a second factor for {me}, so it cannot be removed")


@case
def no_picture():
    """A window that is too small, letters that a terminal does not have, and one that is none."""
    s = Server("Mfa available\n")
    ticket = s.ticket()
    for size, env, why in (((20, 90), {}, "too small"), ((60, 30), {}, "too small"), ((60, 90), {"LC_ALL": "C"}, ""), ((60, 90), {"LC_ALL": "", "LANG": "de_DE.ISO-8859-1"}, ""), ((60, 90), {"TERM": "dumb"}, "")):
        if WINDOWS and not why:
            continue  # A console has all of that.
        t = s.terminal("mfa", "setup", size=size, **env).expect("): ").send(ticket + "\r").expect(APP)
        equal("▀" in page(t), False)
        has(page(t), why, "Add it to an app")
        if size[1] > 80:
            secret(t)
        equal("\x1b" in t.out.decode(), env.get("TERM") != "dumb")
        t.send("\x04").end(1)


@case
def nothing_stays_in_memory():
    """Of an enrolment at the login, and of the codes after that."""
    if WINDOWS:
        return  # The search is a library for Linux.
    s = Server()
    home, ticket = s.home, s.ticket()

    def client():
        return s.terminal(f"echo in; cat # {CONTROL}", **searching(home)).expect(CODE)

    def look(t, **secrets):
        return search(t, home, {k: v.encode() if isinstance(v, str) else v for k, v in secrets.items()})

    t = client().send(ticket + "\r").expect(APP)
    seed = secret(t)
    letters = base64.b32encode(seed).decode()
    of_app = {"ticket": ticket, "seed": seed, "letters": letters, "groups": " ".join(re.findall("....", letters))}
    equal(look(t, **of_app), {"control", "groups", "letters", "seed"}, "while they are on the screen")
    codes = recovery(t.send(totp(seed) + "\r").expect(KEPT))
    # The search takes nothing shorter than 16 bytes, so these are two at a time: from the network, and as on the page.
    of_codes = {"came": "\x0c".join(["", *codes[:2]]).replace("-", ""), "shown": "    ".join(codes[:2])}
    equal("shown" in look(t, **of_codes), True, "while they are on the screen")
    equal(look(t.send("\r").expect("in\r\n"), **of_app, **of_codes), {"control"})
    t.send("\x03").end()
    s.rewind()
    typed = codes[7].replace("-", "--")
    t = client().send(typed + "\r").expect("in\r\n")
    equal(look(t, typed=typed), {"control"})
    t.send("\x03").end()


# --- when something goes wrong ---


class Old:
    """A session of a server with MfaMaxAge that has lost its connection, after the time in which it could have come back without another login.
    `program` runs in it, and has printed `waits`."""

    def __init__(self, program, waits, *args):
        self.s = Server("Mfa required\nMfaMaxAge 2s\n")
        self.seed = self.s.enrol()[0]
        self.net = Net(self.s.port)
        self.home = new_home([self.net.port])
        self.t = t = Terminal(self.home, *args, "-p", self.net.port, WHO, env=TERM, size=(30, 100))
        t.expect(CODE).send(totp(self.seed) + "\r").expect("$ ").send("x=4\"\"2; " + program + "\r").expect(waits)
        self.cut()

    def cut(self, typed=""):
        time.sleep(2.1)
        self.s.rewind()
        self.net.cut(closed=True)
        self.at = len(self.t.out)
        time.sleep(0.3)
        self.t.send(typed)
        time.sleep(0.7)
        self.net.open()

    def asked(self):
        return self.t.expect("wants another login with a second factor before it goes on").expect(CODE)

    def after(self):
        """What the usual screen got since the cut, with a | for what was on a page of its own."""
        return re.sub(r"(?s)\x1b\[\?1049h.*?\x1b\[\?1049l", "|", self.t.out[self.at:].decode())


@case
def a_code_in_the_middle_of_a_session():
    """The server does not let the connection back in without another login. The session goes on in the same window, and so do forwardings."""
    listen = free_port()

    def forwarded():
        with socket.create_connection((AT, listen), 5) as c:
            c.settimeout(5)
            return len(c.recv(4)) > 0

    o = Old("echo beg''in; (sleep 2.6; echo betw''een) &", "begin", "-L", f"{listen}:{AT}:{raw_server(lambda c, _: c.sendall(b"hello"))[0]}")
    # What was written in between is there afterwards, once, and nothing else has changed on the screen.
    t = o.asked().send(wrong(o.seed) + "\r").expect("does not take that code").expect(CODE).send(totp(o.seed) + "\r").expect("\x1b[?1049l").expect("between")
    t.send("echo $x\r").expect("42").expect("$ ")
    text = o.after()
    equal("What you typed" in t.out.decode(), False)
    equal((text.count("|"), text.count("between"), "begin" in text and not WINDOWS, "\x1b[2J" in text), (1, 1, False, False), text)  # A console paints by itself.
    equal(forwarded(), True)
    # And once more, a while after that.
    o.cut("echo la''te\r")
    o.t.expect("What you typed after the connection was lost did not get there")
    o.t.expect(CODE).send(totp(o.seed) + "\r").expect("\x1b[?1049l").send("echo $((x + 1))\r").expect("43").expect("$ ")
    equal("late" in t.out.decode(), False)
    t.send("exit 6\r").end(6)


@case
def a_code_while_a_program_has_the_screen():
    """It is told to paint it again."""
    script = r"trap 'printf \"\\033[2J[%s]\" \"$(stty size)\"' WINCH; printf '\\033[?1049h\\033[2Jpain''ted'; while :; do sleep 0.2; done"
    o = Old(f'sh -c "{script}"', "painted")
    t = o.asked().send(totp(o.seed) + "\r").expect("[30 100]")
    equal("\x1b[?1049l" in t.out[o.at:].decode(), False)
    t.send("\x03").expect("$ ").send("exit 0\r").end(0)


@case
def no_code_in_the_middle_of_a_session():
    """Whoever has had enough hears how to come back, and can."""
    o = Old("echo go''ne", "gone")
    out = o.asked().send("\x04").end(255)
    # The console of Windows may erase the rest of the line in between.
    again = re.search(r"was not touched. To come back to it: bssh attach (.*?)\r?\n", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.split("\x1b[?1049l")[-1]))[1]
    t = Terminal(o.home, "attach", *shlex.split(again), env=TERM, size=(30, 100)).expect(CODE).send(totp(o.seed) + "\r")
    t.expect("gone").send("echo $x\r").expect("42").expect("$ ").send("exit 0\r").end(0)


@case
def the_session_has_ended_meanwhile():
    o = Old("echo go''ne", "gone")
    o.asked()
    # In another window.
    o.s.terminal("attach").expect(CODE).send(totp(o.seed) + "\r").expect("gone").expect("$ ").send("exit 0\r").end(0)
    o.s.rewind()
    out = o.t.send(totp(o.seed) + "\r").end(255)
    has(out.split("\x1b[?1049l")[-1], "There is no session on 127.0.0.1 to come back to.")
    equal("was not touched" in out, False)


@case
def an_answer_gets_lost():
    """The server has set it up, or has not, and the client finds out."""
    for word, done in (("lost", True), ("late", True), ("gone", False)):
        port = with_port_file(f"factor-{word}", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", f"factor={word}"])
        home = new_home([port])
        t = Terminal(home, "-p", port, WHO, "echo in", env=TERM, size=(60, 100)).expect("nrolment code").expect(CODE).send("ticket\r").expect(APP).send("123456\r").expect("did not say whether the new app counts now")
        if done:
            t.expect(CODE).send("123456\r").expect(KEPT)
            has(page(t), "NEWC-ODEB-AAAA", "NEWC-ODEC-AAAA")
            t.send("\r")
        else:
            t.expect(CODE).send("ticket\r").expect(APP).send("123456\r").expect(KEPT).send("\r").expect("is set up")
        t.expect("in\r\n").end(0)


@case
def the_server_does_not_know():
    port = with_port_file("factor-unsure", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", "factor=unsure"])
    for wish in ("status", "setup"):
        Terminal(new_home([port]), "mfa", wish, "-p", port, WHO, env=TERM).expect(CODE).send("123456\r").expect("is not known now, try again later").end(1)


@case
def a_key_needs_a_new_code():
    """Status 9 at the registration of a key: a new login with a code, and then it goes on by itself."""
    port = with_port_file("factor-key", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", "factor=on", "register=9,add", "flags=6"])
    home = new_home([port])
    t = Terminal(home, "key", "add", "-p", port, WHO, env=TERM).expect(CODE).send("123456\r").expect("[new]: ").send("new\r").expect("for none: ").send("\r")
    t.expect("wants to see a new code for that").expect(CODE).send("123456\r").expect("Trying the key").expect("takes the key, and asks for something else after it")
    t.end(0)


@case
def security_keys():
    """In an agent, played by a library: a touch is one factor, with a PIN it is two (auth.md A11.3)."""
    if WINDOWS:
        return  # No agent there has such a library.
    s = Server("Mfa required\nMfaMaxAge 2s\n")
    provider = dir / "soft_key.so"
    sh("cc", "-shared", "-fPIC", "-O1", "-o", provider, root / "hostfiles/testdata/soft_key.c", "-lcrypto")
    env = home_env(dir / "home")
    sh("ssh-keygen", "-q", "-t", "ed25519-sk", "-w", provider, "-N", "", "-C", "", "-f", dir / "sk", env=env)
    with open(s.there / "authorized", "a") as f:
        f.write((dir / "sk.pub").read_text())
    seed = s.enrol()[0]
    home = new_home([s.port], key=None)
    for flags, more in ((5, False), (1, True), (0, None)):
        sock = dir / f"sk-agent{flags}"
        started.append(subprocess.Popen(["ssh-agent", "-D", "-a", sock, "-P", provider], env={**env, "SOFT_KEY_FLAGS": str(flags), "SOFT_KEY_COUNTER": "0"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        wait_for(sock.exists, "the agent")
        sh("ssh-add", "-q", "-S", provider, dir / "sk", env={**env, "SSH_AUTH_SOCK": str(sock)})
        t = s.terminal("echo in", home=home, SSH_AUTH_SOCK=str(sock)).expect("Touch the security key when it blinks: ")
        if more is None:
            t.expect("Permission denied").end(255)
            continue
        if more:
            t.expect(CODE).send(totp(seed) + "\r")
        t.expect("in\r\n").end(0)
    # A touch and a PIN lead back into a session, too, where the server wants another login.
    net = Net(s.port)
    t = Terminal(new_home([net.port], key=None), "-p", net.port, WHO, env={**TERM, "SSH_AUTH_SOCK": str(dir / "sk-agent5")}, size=(30, 100)).expect("$ ").send("x=4\"\"2; echo rea''dy\r").expect("ready")
    time.sleep(2.1)
    net.cut()
    t.expect("wants another login").expect("Touch the security key").expect("\x1b[?1049l").send("echo $x\r").expect("42").expect("$ ").send("exit 0\r").end(0)
    # The file alone is of no use.
    out, err, code = run(home, "-p", s.port, "-i", dir / "sk", WHO, "echo in")
    has(err, "is on a security key. bssh reaches that only through ssh-agent: ssh-add")


main(lambda: None)
