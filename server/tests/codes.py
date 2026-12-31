"""What the tests of the second factor share: an app that shows codes, and how `nativedrive` sets one up. And the part of whole.py about
it, for what needs root: passwords, and a store that no account may read."""
import hashlib, hmac, os, re, struct, subprocess, time
from common import *
import drive


def totp(seed, step=0, now=None):
    """The code that an app shows, or that of an earlier or later time step."""
    b = hmac.new(seed, struct.pack(">Q", int(now or time.time()) // 30 + step), hashlib.sha1).digest()
    at = b[19] & 15
    return "%06d" % ((struct.unpack(">I", b[at:at + 4])[0] & 0x7FFFFFFF) % 1000000)


def text(x):
    return x.encode().hex() or "-"


def ask(d, what, answer, seconds=20):
    d.do(what)
    return d.wait("(?:" + answer + ") .*|ended .*|refused .*", seconds) or "nothing"


def enrol(d, first=""):
    """The seed and the recovery codes, or `None` and why."""
    said = ask(d, "enrol " + text(first), "challenge").split()
    if said[:2] != ["challenge", "0"]:
        return None, said
    seed = bytes.fromhex(said[2])
    codes = ask(d, "confirm " + text(totp(seed)), "codes").split()
    return (seed, codes[2:]) if codes[:2] == ["codes", "0"] else (None, codes)


def admin(s, *words):
    return run([s.exe, "-f", s.dir + "/conf", "mfa", *words])


def ticket(s, user=ME):
    return re.search(rb"\n    ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})\n", admin(s, "ticket", user)[1]).group(1).decode()


def rewind(path):
    """The steps of the clock are free again. Only while nobody logs in."""
    old = open(path).read()
    open(path, "w").write(re.sub(r"(?m)^used .*$", "used 0", old))


LABEL = text("Verification code: ")
OUT = "failure 5 3 0"


class Rooted:
    """A server with a store of its own. The limits for passwords allow an account five tries, so tests that need more start it again."""

    def __init__(self, w, settings, *with_keys):
        drive.PROGRAM = "/test/nativedrive"
        self.w = w
        s = self.s = Server("/usr/sbin/bssh-server", w.QUIET, "/srv", client="/test/bssh")
        self.store = s.dir + "/mfa"
        os.mkdir(self.store, 0o700)
        s.settings += "PasswordLogin always\nMfaStore %s\n%s" % (self.store, settings)
        w.prepare(s, *with_keys)
        s.start(w.root_with_groups)

    def again(self):
        self.s.stop()
        self.s.start(self.w.root_with_groups)

    def file(self, uid):
        return "%s/%d" % (self.store, uid)

    def begin(self, user, password=None):
        d = drive.Drive(self.s, user=user)
        d.wait("ready 0")
        d.do("password " + text(password) if password else "key")
        d.first = d.wait("success .*|failure .*|code .*|prompt .*|ended .*", 20) or "nothing"
        return d

    def login(self, user, password, code):
        """What came of it, and how long that took."""
        d = self.begin(user, password)
        if not d.first.startswith("code "):
            return d, d.first, 0
        began = time.monotonic()
        said = ask(d, "answer " + text(code), "success|failure|prompt")
        return d, said, time.monotonic() - began

    def ends(self, user, password, code):
        d, said, took = self.login(user, password, code)
        d.quit()
        return said, took

    def dialog(self, user, *answers, **more):
        return self.w.with_password(self.s, user, *answers, method="keyboard-interactive", **more)


def is_in(r):
    return bool(re.fullmatch(r"success \d+ 86400 64", r[0]))


def is_out(r):
    return r[0] == OUT and 2 <= r[1] < 3.2


def an_account(w):
    """Everything that happens to an account that has only a password."""
    x = Rooted(w, "Mfa available\n")
    s, OLD, ends = x.s, w.OLD, x.ends
    t = ticket(s, "ben")
    d = x.begin("ben", OLD)
    check("codes: a client of the native protocol says itself that it has a ticket", is_in((d.first,)), d.said)
    seed, codes = enrol(d, t)
    check("codes: set up after a password", seed and len(codes) == 10, d.said)
    d.run("cat %s; ls %s; id -u" % (x.file(1002), x.store))
    d.wait("exit .*")
    st = os.stat(x.file(1002))
    check("codes: the account cannot read its file", d.data(1).count(b"Permission denied") == 2 and d.data(1).endswith(b"1002\n") and (st.st_uid, st.st_mode & 0o7777) == (0, 0o600), d.data(1))
    d.quit()

    rewind(x.file(1002))
    code = totp(seed)
    wrong = "%06d" % ((int(code) + 1) % 1000000)
    d, e = x.begin("ben", OLD), x.begin("ben", "wrong")
    check("codes: the question is the same after any password", d.first == e.first == "code - " + LABEL, (d.said, e.said))
    d.quit()
    e.quit()
    said = all_at_once([lambda: ends("ben", "wrong", code), lambda: ends("ben", OLD, wrong), lambda: ends("ben", "wrong", wrong), lambda: ends("ben", OLD, "")])
    check("codes: and so is the answer to whatever was wrong", all(is_out(x) for x in said), said)
    x.again()
    check("codes: a good code with a wrong password is still good", is_in(ends("ben", OLD, code)), s.log()[-1500:])
    check("codes: but only once", is_out(ends("ben", OLD, code)))
    r = x.dialog("ben", OLD, codes[0])
    check("codes: an ordinary client gets both questions", w.is_in(r, "ben") and re.fullmatch(r"\(.*\) Password: \n\(.*\) Verification code: \n", r[3]), r)
    plain, bad = all_at_once([lambda: w.with_password(s, "ben", OLD), lambda: w.with_password(s, "ben", "wrong")])
    clean = lambda r: (r[0], r[1], re.sub(rb"port \d+", b"", r[2]))
    check("codes: the plain password method is always a no", clean(plain) == clean(bad) and w.is_out(plain) and abs(plain[4] - bad[4]) < 1, (plain, bad))

    x.again()
    admin(s, "unlock", "ben")
    said = all_at_once([lambda: ends("ben", OLD, wrong)] * 5)
    check("codes: five wrong ones", all(is_out(x) for x in said), said)
    check("codes: are in the log", "the second factor of ben is locked after the password for 15 minutes" in s.log(), s.log()[-1500:])
    x.again()
    check("codes: a password learns nothing of that", is_out(ends("ben", OLD, codes[1])))
    check("codes: until it is unlocked", admin(s, "unlock", "ben")[0] == 0 and is_in(ends("ben", OLD, codes[1])), s.log()[-1000:])

    d, said, _ = x.login("ben", OLD, codes[2])
    check("codes: a login to look at", is_in((said,)), d.said)
    d.run("cat")
    d.wait("open 1")
    new, more = enrol(d)
    check("codes: a new app", new, d.said)
    check("codes: the process for that is gone", eventually(lambda: not s.role("=mfa") and not s.role("=net")), s.processes())
    seen = {}
    for p, r in s.processes().items():
        try:
            seen[r, p] = [w.finds(p, y) for y in (codes[2].encode(), more[0].encode(), new, new.hex().encode(), seed)]
        except (FileNotFoundError, ProcessLookupError):
            pass    # it has ended since the list was made, and its memory with it
    check("codes: no process has them in its memory", len(seen) >= 6 and not any(any(y) for y in seen.values()), seen)
    d.quit()
    log = s.log()
    check("codes: nor has the log", not any(y in log for y in [*codes, *more, t, OLD, seed.hex(), new.hex()]), log)
    s.stop()


def others(w):
    """An account that needs one and has none, whose password has expired as well, one that needs none, and one that does not exist."""
    x = Rooted(w, "Mfa available\nMfa required user=carl\n")
    s, OLD, NEW, LONG = x.s, w.OLD, w.NEW, w.LONG

    def carl():
        r = x.dialog("carl", OLD, "000000")
        check("codes: a wrong code hears nothing about the password", w.is_out(r) and b"expired" not in r[2] and "expired" not in r[3], r)
        r = x.ends("carl", OLD, "A" * 16)
        check("codes: nor in the native protocol", is_out(r), r)
        t = ticket(s, "carl")
        r = x.dialog("carl", OLD, t, OLD, NEW, NEW, "@first", "")
        check("codes: ticket, new password, app and session in one dialog", w.is_in(r, "carl"), (r, s.log()[-1500:]))
        codes = re.findall(r"^    ([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})$", r[3], re.M)
        r = x.dialog("carl", NEW, codes[0])
        check("codes: and then both", w.is_in(r, "carl"), r)

    def lena():
        d = x.begin("lena", LONG)
        check("codes: nobody is asked who has none", is_in((d.first,)), d.said)
        d.quit()
        a, b = x.begin("lena", "wrong"), x.begin("nobody-here", OLD)
        check("codes: nor is a stranger", a.first == b.first == OUT, (a.said, b.said))
        a.quit()
        b.quit()
        t = ticket(s, "lena")
        r = x.dialog("lena", LONG, "")
        check("codes: with a ticket in the store an ordinary client is asked, and need not answer", w.is_in(r, "lena") and "just press Enter" in r[3], r)
        r = w.with_password(s, "lena", LONG)
        check("codes: and the plain method goes on", w.is_in(r, "lena"), r)
        r = x.dialog("lena", LONG, t, "@first", "")
        check("codes: or uses it", w.is_in(r, "lena"), r)
        check("codes: which closes the plain method", w.is_out(w.with_password(s, "lena", LONG)))

    all_at_once([carl, lena])
    s.stop()


def strangers(w):
    """Names that nobody has, where everybody needs one."""
    x = Rooted(w, "Mfa required\n")
    names = (("nobody-here", w.OLD), ("gina", "wrong"), ("gina", w.OLD), ("eve", w.OLD))
    ds = [x.begin(*n) for n in names]
    check("codes: a stranger is asked as well where everybody is", all(d.first == "code - " + LABEL for d in ds), [d.said for d in ds])
    said = [ask(d, "answer " + text("123456"), "success|failure") for d in ds]
    check("codes: and gets the same answer", said == [OUT] * 4, said)
    for d in ds:
        d.quit()
    check("codes: nothing is left", eventually(lambda: x.s.is_at_rest(), 10), x.s.processes())
    x.s.stop()


def clock(w):
    """The disk is full, and the clock is wrong. Alone in its machine."""
    x = Rooted(w, "Mfa available\n", "anna")
    s, OLD, ends = x.s, w.OLD, x.ends
    d = x.begin("ben", OLD)
    seed, codes = enrol(d, ticket(s, "ben"))
    d.quit()
    old = open(x.file(1002)).read()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=8k,mode=700", "tmpfs", x.store], check=True)
    w.write(x.file(1002), old, 0, 0o600)
    w.write(x.store + "/other", "x" * 4096, 0, 0o600)
    check("codes: a full disk lets nobody in", is_out(ends("ben", OLD, codes[0])) and open(x.file(1002)).read() == old, s.log()[-1500:])
    check("codes: as the log says", "/1002 cannot be written" in s.log(), s.log()[-1500:])
    check("codes: nor does it take an unlock", admin(s, "unlock", "ben")[0] == 1)
    os.unlink(x.store + "/other")
    check("codes: with room again the same code is good", is_in(ends("ben", OLD, codes[0])), s.log()[-1500:])
    subprocess.run(["umount", x.store], check=True)

    x.again()
    now = time.time()
    rewind(x.file(1002))
    check("codes: a code before the clock goes wrong", is_in(ends("ben", OLD, totp(seed))))
    t = ticket(s, "anna")
    time.clock_settime(time.CLOCK_REALTIME, now - 3600)
    check("codes: a clock an hour back takes no code", is_out(ends("ben", OLD, totp(seed))) and is_out(ends("ben", OLD, totp(seed, now=now))))
    check("codes: but a recovery code", is_in(ends("ben", OLD, codes[1])))
    d = x.begin("anna")
    check("codes: and tickets are worth nothing", ask(d, "enrol " + text(t), "challenge").startswith("challenge 2 "), d.said)
    d.quit()
    x.again()
    time.clock_settime(time.CLOCK_REALTIME, now + 90000)
    check("codes: one a day ahead takes only what an app shows then", is_out(ends("ben", OLD, totp(seed, now=now + 60))) and is_in(ends("ben", OLD, totp(seed))))
    time.clock_settime(time.CLOCK_REALTIME, now + 60)
    check("codes: once it is right again no code is good for a day", is_out(ends("ben", OLD, totp(seed))))
    check("codes: so the administrator has to help", admin(s, "reset", "ben")[0] == 0 and is_in((x.begin("ben", OLD).first,)))
    s.stop()
