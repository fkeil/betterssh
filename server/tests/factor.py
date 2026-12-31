#!/usr/bin/env python3
"""The second factor at a login (auth.md A7 to A10), as an ordinary user, whose first factor here is always a key: enrolment, codes, the
policy, what a damaged store does, and the administrator's commands. `factor.py PROGRAM CLIENT DRIVER [PART...]`; the arguments are
those of native.py. What passwords have to do with it is in whole.py."""
import base64, fcntl, os, re, signal, sys
from common import *
import drive
from drive import Drive
from codes import admin, ask, enrol, rewind, ticket, totp

os.umask(0o022)
EXE, CLIENT, drive.PROGRAM = map(os.path.abspath, sys.argv[1:4])

# For `ssh`: a line of $ANSWERS for each question. `@first`: the first code of the app that ssh has just shown the seed for.
ASKPASS = r"""#!/usr/bin/env python3
import base64, hashlib, hmac, os, re, struct, sys, time
question = sys.argv[1]
path = os.environ["ANSWERS"]
lines = open(path).read().split("\n")
open(path + ".asked", "a").write(question + "\n")
if lines == [""]:
    sys.exit(1)
open(path, "w").write("\n".join(lines[1:]))
answer = lines[0]
if answer == "@first":
    seen = re.search(r"secret=([A-Z2-7]{32})", open(path + ".asked").read())
    seed = base64.b32decode(seen.group(1))
    b = hmac.new(seed, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = b[19] & 15
    answer = "%06d" % ((struct.unpack(">I", b[at:at + 4])[0] & 0x7FFFFFFF) % 1000000)
print(answer)
"""


def server(settings):
    """It has run without a second factor before, so that a look at the home is behind it."""
    s = Server(EXE, "PerSourcePenalties no\nMaxStartups 100\nPerSourceMaxStartups none\n").start()
    s.stop()
    s.store = s.dir + "/mfa"
    s.file = "%s/%d" % (s.store, os.getuid())
    os.mkdir(s.store, 0o700)
    open(s.dir + "/askpass", "w").write(ASKPASS)
    os.chmod(s.dir + "/askpass", 0o755)
    s.base, s.runs = s.settings, 0
    s.settings = s.base + settings + "MfaStore %s\n" % s.store
    return s.start()


def again(s, settings=None):
    s.stop()
    if settings is not None:
        s.settings = s.base + settings + "MfaStore %s\n" % s.store
    # Otherwise the lines of the last start would count for this one.
    os.rename(s.dir + "/log", s.dir + "/log.old%d" % len(os.listdir(s.dir)))
    s.start()


def login(s, code=None, key="key"):
    """With a key, and with a code if one is asked for."""
    d = Drive(s, key=key)
    d.wait("ready 0")
    d.do("key")
    d.first = d.wait("success .*|failure .*|code .*|ended .*|over", 20) or "nothing"
    d.last = d.first
    if code is not None and d.first.startswith("code "):
        d.last = ask(d, "answer " + (code.encode().hex() or "-"), "success|failure")
    return d


def ends(s, code=None, key="key"):
    d = login(s, code, key)
    d.quit()
    return d.last


def is_in(said, flags=2):
    return said.startswith("success %d " % flags)


def no(said, reason):
    return said.startswith("failure ") and said.endswith(" %d" % reason)


def with_ssh(s, *answers, key="key", words=("echo in",), options=(), more={}):
    """An ordinary client. What it was asked comes last."""
    with lock:
        s.runs += 1
        path = "%s/answers%d" % (s.dir, s.runs)
    open(path, "w").write("\n".join(answers))
    env = {**os.environ, "SSH_ASKPASS": s.dir + "/askpass", "SSH_ASKPASS_REQUIRE": "force", "ANSWERS": path, **more}
    o = s.options(key, *options)
    o[o.index("BatchMode=yes")] = "BatchMode=no"
    with open(path + ".err", "wb") as err:
        try:
            r = subprocess.run(["ssh", *o, "-p", str(s.port), ME + "@127.0.0.1", *words], stdout=subprocess.PIPE, stderr=err, stdin=subprocess.DEVNULL, env=env, timeout=40)
            code, out = r.returncode, r.stdout
        except subprocess.TimeoutExpired:
            code, out = "timeout", b""
    asked = open(path + ".asked").read() if os.path.exists(path + ".asked") else ""
    return code, out, open(path + ".err").read(), asked


def is_ssh_in(r):
    return r[0] == 0 and r[1] == b"in\n"


def life():
    """One account from its first ticket on, with `available`."""
    s = server("Mfa available\n")
    try:
        d = login(s)
        check("life: without a second factor nobody is asked", is_in(d.last), d.said)
        check("life: the state", ask(d, "mfa", "mfa") == "mfa 1 0 0 0", d.said)
        check("life: no enrolment without a ticket", ask(d, "enrol -", "challenge").startswith("challenge 2 "), d.said)
        check("life: nor with a wrong one", ask(d, "enrol " + ("A" * 16).encode().hex(), "challenge").startswith("challenge 2 "), d.said)
        check("life: nothing to confirm", ask(d, "confirm " + b"123456".hex(), "codes") == "codes 2", d.said)
        check("life: nor to renew", ask(d, "newcodes", "codes") == "codes 1", d.said)
        check("life: there is no file yet", os.listdir(s.store) == [], os.listdir(s.store))
        t = ticket(s)
        said = ask(d, "enrol " + t.lower().encode().hex(), "challenge").split()
        check("life: a ticket, a seed", said[1] == "0" and len(said[2]) == 40 and said[3] == ME + "@" + said[4] == ME + "@" + os.uname().nodename, said)
        seed = bytes.fromhex(said[2])
        check("life: a wrong first code", ask(d, "confirm " + b"12345".hex(), "codes") == "codes 3", d.said)
        check("life: which changes nothing", is_in(ends(s)))
        first = totp(seed)
        codes = ask(d, "confirm " + first.encode().hex(), "codes").split()[2:]
        check("life: ten recovery codes", len(codes) == 10 and all(re.fullmatch("[A-Z2-7]{12}", c) for c in codes), d.said)
        check("life: the state afterwards", ask(d, "mfa", "mfa") == "mfa 1 1 10 1", d.said)
        text = open(s.file).read()
        check("life: a file for nobody else", os.stat(s.file).st_mode & 0o777 == 0o600 and os.listdir(s.store) == [os.path.basename(s.file)], os.listdir(s.store))
        check("life: neither ticket nor codes are in it", not any(c in text for c in codes + [t, t.replace("-", "")]), text)
        check("life: the ticket is used up", ask(d, "enrol " + t.encode().hex(), "challenge").startswith("challenge 2 "), d.said)
        d.quit()

        check("life: the code of the enrolment is used", no(ends(s, first), 0))
        rewind(s.file)
        # The same one three times, although the next 30 s may begin meanwhile.
        used = totp(seed)
        d = login(s, used)
        check("life: a login with a code", d.first == "code - " + b"Verification code: ".hex() and is_in(d.last), d.said)
        d.run("echo out")
        check("life: which is one like any other", d.has(1, b"out\n"), d.said)
        d.quit()
        check("life: not twice", no(ends(s, used), 0))
        again(s)
        check("life: not even after a restart", no(ends(s, used), 0))
        d = login(s, "")
        check("life: an empty code", no(d.last, 0), d.said)
        # The key is good for another try on the same connection.
        d.do("key")
        d.wait("code .*")
        check("life: a recovery code, as people type it", is_in(ask(d, "answer " + (codes[0][:4].lower() + "-" + codes[0][4:] + " ").encode().hex(), "success|failure")), d.said)
        check("life: one less", ask(d, "mfa", "mfa") == "mfa 1 1 9 1", d.said)
        d.quit()
        check("life: which is gone", no(ends(s, codes[0]), 0))
        check("life: the others are not", is_in(ends(s, codes[1])))
        check("life: the log says so", eventually(lambda: "has used a recovery code, 8 are left" in s.log()), s.log())

        rewind(s.file)
        same = totp(seed)
        ds = all_at_once([lambda: login(s)] * 6)
        said = all_at_once([lambda d=d: ask(d, "answer " + same.encode().hex(), "success|failure") for d in ds])
        check("life: the same code six times at once is good once", sorted(is_in(x) for x in said) == [False] * 5 + [True], said)
        for d in ds:
            d.quit()

        # With an ordinary client.
        admin(s, "unlock", ME)
        rewind(s.file)
        r = with_ssh(s, totp(seed))
        check("life: ssh is asked after its key", is_ssh_in(r) and r[3].endswith(") Verification code: \n"), r)
        r = with_ssh(s, "000000", codes[2])
        check("life: ssh may try twice", is_ssh_in(r) and r[3].count("Verification code") == 2, r)
        r = with_ssh(s, "000000", "", codes[2], "x")
        check("life: ssh gets out in the end", r[0] == 255 and r[1] == b"", r)
        r = with_ssh(s)
        check("life: ssh without an answer", r[0] == 255 and r[1] == b"", r)

        # A new app in the place of the old one, new codes, and none any more.
        admin(s, "unlock", ME)
        d = login(s, codes[3])
        new, more = enrol(d)
        check("life: another app", new and new != seed and len(more) == 10 and is_in(d.last), d.said)
        rewind(s.file)
        check("life: the old one is worth nothing", no(ends(s, totp(seed)), 0) and no(ends(s, codes[4]), 0))
        check("life: new recovery codes", len(ask(d, "newcodes", "codes").split()) == 12 and no(ends(s, more[0]), 0), d.said)
        check("life: the new app is", is_in(ends(s, totp(new))))
        check("life: and then none", ask(d, "unenrol", "removed") == "removed 0" and is_in(ends(s)) and ask(d, "mfa", "mfa") == "mfa 1 0 0 1", d.said)
        check("life: that one only comes with a ticket again", ask(d, "enrol -", "challenge").startswith("challenge 2 "), d.said)
        check("life: the file is gone", os.listdir(s.store) == [], os.listdir(s.store))
        d.quit()
        text = s.log()
        for line in ("set up", "removed"):
            check("life: the log has: " + line, re.search(r"Second factor of %s from 127.0.0.1 port \d+ %s\n" % (ME, line), text), text)
        check("life: no secret is in the log", not any(x in text for x in [*codes, *more, seed.hex(), new.hex(), base64.b32encode(seed).decode(), t]), text)
    finally:
        s.clear()


def required():
    """Nobody gets in without one, and the way to the first one."""
    s = server("Mfa required\n")
    try:
        check("required: without a ticket", no(ends(s), 4))
        r = with_ssh(s, "x")
        check("required: ssh hears why", r[0] == 255 and "Ask the administrator" in r[2] and r[3] == "", r)
        t = ticket(s)
        check("required: a wrong ticket", no(ends(s, "A" * 16), 4))
        d = login(s, t)
        check("required: a right one is good for one thing", is_in(d.last, 10), d.said)
        d.quit()
        # The driver's engine keeps to the rules itself. What the server's does without that is in native/session.
        for command in ("list", "attach %s 0 80 24 1000" % ("00" * 16), "register %s/key x" % s.dir):
            d = login(s, t)
            d.do(command)
            check("required: not for `%s`" % command.split()[0], d.wait("refused .*"), d.said)
            d.quit()
        d, other = login(s, t), login(s, t)
        check("required: two with the same ticket", is_in(d.last, 10) and is_in(other.last, 10), (d.said, other.said))
        theirs = bytes.fromhex(ask(other, "enrol -", "challenge").split()[2])
        seed, codes = enrol(d)
        check("required: the first gets it", seed and len(codes) == 10, d.said)
        check("required: the second does not", ask(other, "confirm " + totp(theirs).encode().hex(), "codes") == "codes 2" and is_in(ends(s, codes[0])), other.said)
        other.quit()
        d.run("echo out")
        check("required: the login goes on as an ordinary one", d.has(1, b"out\n"), d.said)
        check("required: which cannot give it up", ask(d, "unenrol", "removed") == "removed 4", d.said)
        d.do("cut")
        check("required: and comes back without a code", d.wait("resumed"), d.said)
        d.wait("opened .*")
        check("required: but changes nothing then", ask(d, "newcodes", "codes") == "codes 1" and ask(d, "enrol -", "challenge").startswith("challenge 1 "), d.said)
        d.quit()

        # The same with an ordinary client, all in one dialog.
        check("required: a reset", admin(s, "reset", ME)[0] == 0 and no(ends(s), 4))
        t = ticket(s)
        r = with_ssh(s, t, "000000", "@first", "")
        shown = re.findall(r"^    ([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})$", r[3], re.M)
        check("required: ssh sets one up", is_ssh_in(r) and len(shown) == 10 and "otpauth://totp/" in r[3], (r, s.log()[-900:]))
        r = with_ssh(s, shown[0])
        check("required: ssh with a recovery code", is_ssh_in(r), r)
        check("required: the log has it", "Second factor of %s set up from 127.0.0.1\n" % ME in s.log(), s.log())
        admin(s, "reset", ME)
        t = ticket(s)
        r = with_ssh(s, t, *["000000"] * 5)
        check("required: five wrong first codes", r[0] == 255 and "was not set up" in r[2] and r[3].count("first code") == 5, r)
        r = with_ssh(s, t, "@first")
        check("required: gone before the end, but set up", b"set up, 10 recovery codes" in admin(s, "status", ME)[1], r)
        check("required: a ticket does not count as a code", no(ends(s, t), 0))
    finally:
        s.clear()


def policy():
    """For whom it is, and what a restricted key may."""
    s = server("Mfa available\n")
    try:
        d = login(s, "")
        seed, codes = enrol(d, ticket(s))
        for settings, asks in (
            ("Mfa off\n", False),
            ("Mfa required\nMfa off user=%s\n" % ME, False),
            ("Mfa off\nMfa required user=%s\n" % ME, True),
            ("Mfa required\nMfaAfter password\n", False),
            ("Mfa available\nMfaAfter password\nMfaAfter any user=%s\n" % ME, True),
            ("Mfa off\nMfa available group=%s\n" % grp_name(), True),
            ("Mfa required\nMfa off group=%s\n" % grp_name(), False),
        ):
            again(s, settings)
            x = login(s)
            check("policy: " + settings.replace("\n", "; "), x.first.startswith("code ") if asks else is_in(x.first), x.said)
            x.quit()
        again(s, "")
        x = login(s)
        check("policy: nothing about it", is_in(x.last) and ask(x, "mfa", "mfa") == "mfa 0 0 0 0" and ask(x, "enrol -", "challenge").startswith("challenge 4 ") and ask(x, "unenrol", "removed") == "removed 4", x.said)
        x.quit()

        # A restricted key: the code of the owner's app is asked for, but no ticket counts, and nothing can be changed.
        s.lines.append('restrict,command="echo only" ' + keygen(s.dir + "/tool"))
        again(s, "Mfa available\n")
        admin(s, "reset", ME)
        t = ticket(s)
        x = login(s, key="tool")
        check("policy: a restricted key", is_in(x.last, 0) and ask(x, "mfa", "mfa") == "mfa 1 0 0 0", x.said)
        check("policy: which may not change anything", [ask(x, c, w).split()[1] for c, w in (("enrol " + t.encode().hex(), "challenge"), ("enrol -", "challenge"), ("unenrol", "removed"), ("newcodes", "codes"))] == ["4"] * 4, x.said)
        x.quit()
        r = with_ssh(s, t, key="tool")
        check("policy: nor is ssh asked for a ticket", r[1] == b"only\n" and r[3] == "", r)
        r = with_ssh(s, "")
        check("policy: with another key it is, and may say nothing", is_ssh_in(r) and r[3].count("Verification") == 1 and "just press Enter" in r[3], r)
        again(s, "Mfa required\n")
        x = login(s, t, key="tool")
        check("policy: a restricted key where one is needed", no(x.first, 4), x.said)
        x.quit()
        d = login(s, t)
        seed, codes = enrol(d)
        rewind(s.file)
        code = totp(seed)
        check("policy: and with one", is_in(ends(s, code, "tool"), 0) and no(ends(s, code, "tool"), 0))
        d.quit()
    finally:
        s.clear()


def grp_name():
    import grp
    return grp.getgrgid(os.getgid()).gr_name


def guesses():
    """Wrong codes shut out the key that they came with, and no other."""
    s = server("Mfa available\n")
    try:
        seed, codes = enrol(login(s), ticket(s))
        said = [ends(s, "000000", "first") for _ in range(5)]
        check("guesses: five", all(no(x, 0) for x in said[:4]) and no(said[4], 1), said)
        check("guesses: then the right one is no better", no(ends(s, codes[0], "first"), 1))
        r = with_ssh(s, codes[0], key="first")
        check("guesses: ssh hears that, too", r[0] == 255 and "Try again later" in r[2], r)
        check("guesses: it counts across protocols and restarts", again(s) is None and no(ends(s, codes[0], "first"), 1))
        check("guesses: with the other key it is good", is_in(ends(s, codes[0])))
        check("guesses: the state", b"locked for 1" in admin(s, "status", ME)[1], admin(s, "status", ME))
        check("guesses: unlocked", admin(s, "unlock", ME)[0] == 0 and is_in(ends(s, codes[1], "first")))
        check("guesses: the log", "is locked after this key for 15 minutes" in open(sorted(x.path for x in os.scandir(s.dir) if x.name.startswith("log.old"))[-1]).read())
        # Six tries on one connection, as for keys.
        d = login(s, "000000")
        for _ in range(6):
            if d.last.startswith("ended") or d.last == "nothing":
                break
            d.do("key")
            d.last = d.wait("code .*|ended .*", 5) or "nothing"
            if d.last.startswith("code"):
                d.last = ask(d, "answer 30", "success|failure")
        check("guesses: a connection has an end", d.last.startswith("ended"), d.said)
        d.quit()
        # Guesses at the first code of a new app end there, and lock nobody out.
        admin(s, "unlock", ME)
        d = login(s, codes[2])
        ask(d, "enrol -", "challenge")
        said = [ask(d, "confirm 3030", "codes") for _ in range(6)]
        check("guesses: a new app has five", said == ["codes 3"] * 5 + ["codes 2"], said)
        said = [ask(d, "enrol -", "challenge").split()[1] for _ in range(5)]
        check("guesses: and there are five of these", said == ["0"] * 4 + ["5"], said)
        d.quit()
        check("guesses: the old one is as it was", is_in(ends(s, codes[3])))
    finally:
        s.clear()


def tickets():
    """Where an enrolment code is asked for, nothing else is one: a login that has shown no second factor may only say that it has a
    ticket, and must not find out there whether it has guessed a code."""
    s = server("Mfa available\nMfaAfter password\n")
    try:
        seed, codes = enrol(login(s), ticket(s))
        rewind(s.file)

        def start(d, text):
            return ask(d, "enrol " + text.encode().hex(), "challenge").split()[1]

        def padded(text):
            return [text, text + " " * (16 - len(text)), "-" * (16 - len(text)) + text, " " * 30 + text]

        d = login(s)
        check("tickets: a login without a code", is_in(d.last) and ask(d, "mfa", "mfa") == "mfa 1 1 10 0", d.said)
        before = open(s.file).read()
        for name, text in (("a wrong code", "000000"), ("the code of the app", totp(seed)), ("a recovery code", codes[0])):
            # One login may begin five times.
            x = login(s)
            said = [start(x, p) for p in padded(text)]
            check("tickets: %s is none" % name, said == ["2"] * 4, said)
            check("tickets: nor does %s begin anything" % name, ask(x, "confirm " + totp(seed).encode().hex(), "codes") == "codes 2", x.said)
            x.quit()
        # The same while there is one.
        t = ticket(s)
        waiting = open(s.file).read()
        check("tickets: a code is none while one waits either", [start(d, p) for p in (padded(totp(seed))[1], padded(codes[0])[1], "A" * 16)] == ["2"] * 3, d.said)
        check("tickets: nothing was used up or counted", waiting.startswith(before[:-len("end\n")]) and open(s.file).read() == waiting, (before, waiting, open(s.file).read()))
        check("tickets: the ticket is one", start(d, t) == "0", d.said)
        d.quit()
        check("tickets: and it all still counts at a login", again(s, "Mfa available\n") is None and is_in(ends(s, totp(seed))) and is_in(ends(s, codes[0])))
    finally:
        s.clear()


def sessions():
    """What goes on without a code, and what does not."""
    s = server("Mfa available\n")
    try:
        old, waits = login(s), login(s)
        old.run("cat", pty=1)
        old.wait("open 1")
        handle = next(l.split()[1] for l in old.said if l.startswith("opened"))
        d = login(s)
        seed, codes = enrol(d, ticket(s))
        old.do("cut")
        check("sessions: one from before comes back", old.wait("resumed"), old.said)
        said = ask(waits, "attach %s 1 80 24 1000" % handle, "attached|attachfail")
        check("sessions: a login from before gets to none any more", said == "attachfail 1", said)
        check("sessions: the log says why", eventually(lambda: "needs a second factor by now" in s.log()), s.log())
        check("sessions: one with a code does", ask(d, "attach %s 1 80 24 1000" % handle, "attached|attachfail").startswith("attached"), d.said)
        waits.quit()
        d.do("detach")
        d.wait("ended .*")
        d.quit()
        old.quit()

        again(s, "Mfa available\nMfaMaxAge 2s\n")
        d, waits = login(s, codes[0]), login(s, codes[1])
        d.run("cat", pty=1)
        d.wait("open 1")
        handle = next(l.split()[1] for l in d.said if l.startswith("opened"))
        d.do("cut")
        check("sessions: with MfaMaxAge one comes back", d.wait("resumed"), d.said)
        began = time.monotonic()
        eventually(lambda: time.monotonic() - began > 2.1)
        d.do("cut")
        check("sessions: until that is over", d.wait("ready 1") and "resumed" not in d.said[d.at:], d.said)
        said = ask(waits, "attach %s 0 80 24 1000" % handle, "attached|attachfail")
        check("sessions: neither does an old login attach", said == "attachfail 1", said)
        waits.quit()
        e = login(s, codes[2])
        check("sessions: a new one does", ask(e, "attach %s 0 80 24 1000" % handle, "attached|attachfail").startswith("attached"), e.said)
        e.quit()
        d.quit()

        # One that has shown no code comes back for as long as none is needed.
        admin(s, "reset", ME)
        old, d = login(s), login(s)
        old.run("cat", pty=1)
        old.wait("open 1")
        handle = next(l.split()[1] for l in old.said if l.startswith("opened"))
        began = time.monotonic()
        eventually(lambda: time.monotonic() - began > 2.1)
        old.do("cut")
        check("sessions: without a second factor there is no last one", old.wait("resumed"), old.said)
        seed, codes = enrol(d, ticket(s))
        old.do("cut")
        check("sessions: once the account has one the old login ends", old.wait("ready 1") and "resumed" not in old.said[old.at:], old.said)
        check("sessions: which the log says", re.search("resume of session %s of .* declined: its login is older than MfaMaxAge" % handle[:8], s.log()), s.log()[-1500:])
        e = login(s, codes[0])
        check("sessions: its terminals wait for a new one", ask(e, "attach %s 0 80 24 1000" % handle, "attached|attachfail").startswith("attached"), e.said)
        for x in (e, d, old):
            x.quit()
    finally:
        s.clear()


def counts():
    """What one login may ask, however often its connection breaks, and what comes afterwards."""
    s = server("Mfa available\n")
    try:
        d, e = login(s), login(s)
        d.run("cat", pty=1)
        d.wait("open 1")
        handle = next(l.split()[1] for l in d.said if l.startswith("opened"))
        wrong = "enrol " + ("A" * 16).encode().hex()

        def begin(x, n):
            return "".join(ask(x, wrong, "challenge").split()[1] for _ in range(n))

        def back(x):
            x.do("cut")
            check("counts: it comes back", x.wait("resumed") and x.wait("opened .*"), x.said)

        check("counts: five times", (got := begin(d, 7)) == "2222255", got)
        for _ in range(2):
            back(d)
            check("counts: and none more after a resume", (got := begin(d, 3)) == "555", got)
        # 13 until here.
        for n in range(37):
            if n == 20:
                back(d)
            said = ask(d, "mfa", "mfa")
            if said != "mfa 1 0 0 0":
                check("counts: 50 questions", False, (n, said))
        check("counts: the 51st gets no answer, and does not look like `Mfa off`", ask(d, "mfa", "mfa") == "mfa 3 0 0 0", d.said[-3:])
        back(d)
        check("counts: nor does the next one after a resume", ask(d, "mfa", "mfa") == "mfa 3 0 0 0", d.said[-3:])

        # Another login takes its own numbers along to the session.
        check("counts: another login has its own", (got := begin(e, 4)) == "2222", got)
        said = ask(e, "attach %s 1 80 24 1000" % handle, "attached|attachfail")
        check("counts: it attaches", said.startswith("attached"), e.said)
        check("counts: and has one left there", (got := begin(e, 2)) == "25", got)
        e.quit()
        d.quit()
    finally:
        s.clear()


def broken():
    """A store that cannot be used lets nobody in, except those who need none."""
    s = server("Mfa available\n")
    try:
        seed, codes = enrol(login(s), ticket(s))
        whole = open(s.file).read()
        open_one = login(s, codes[2])

        def closed(name):
            x = login(s, codes[0])
            check("broken: " + name, no(x.last, 0), x.said)
            x.quit()

        def put(text):
            open(s.file, "w").write(text)

        for name, text in (("an empty file", ""), ("half a file", whole[:len(whole) // 2]), ("no last line", whole.replace("end\n", "")), ("no seed", re.sub("(?m)^seed.*\n", "", whole)), ("a line too much", whole + "x\n"), ("too long", "#" * 9000)):
            put(text)
            closed(name)
        check("broken: the administrator hears of it", admin(s, "status", ME)[0] == 1 and admin(s, "ticket", ME)[0] == 1)
        put(whole)
        os.chmod(s.file, 0o640)
        closed("others may read it")
        os.chmod(s.file, 0o600)
        os.rename(s.file, s.file + ".x")
        os.symlink(s.file + ".x", s.file)
        closed("a link")
        os.unlink(s.file)
        os.rename(s.file + ".x", s.file)
        os.chmod(s.store, 0o750)
        closed("a directory for others")
        os.chmod(s.store, 0o500)
        closed("one that cannot be written")
        os.chmod(s.store, 0o700)
        os.chmod(s.dir, 0o777)
        closed("one that somebody else could replace")
        check("broken: as the log says", "a directory above %s belongs to somebody else, or others may write to it" % s.store in s.log(), s.log())
        os.chmod(s.dir, 0o700)
        os.rename(s.store, s.store + ".x")
        closed("none")
        check("broken: a question about it does not get the answer of `Mfa off`", ask(open_one, "mfa", "mfa") == "mfa 3 0 0 0", open_one.said[-3:])
        open_one.quit()
        r = with_ssh(s, codes[0])
        check("broken: none, with ssh", r[0] == 255 and r[1] == b"", r)
        check("broken: which the log says", "there is no " + s.store in s.log(), s.log())
        again(s)
        check("broken: and at the start, too", "nobody gets in who may need a second factor" in s.log() and "install -d -m 700 " + s.store in s.log(), s.log())
        again(s, "Mfa available\nMfa off user=%s\n" % ME)
        check("broken: who needs none gets in", is_in(ends(s)))
        again(s, "Mfa available\n")
        os.rename(s.store + ".x", s.store)
        check("broken: nothing was lost", is_in(ends(s, codes[0])))

        # Somebody has the lock, and processes die.
        def hold():
            f = os.open(s.store, os.O_RDONLY)
            fcntl.flock(f, fcntl.LOCK_EX)
            return f

        d = login(s, codes[1])
        f = hold()
        for _ in range(5):  # It waits for the lock for 5 s. On a busy computer it may have ended before it is found and killed.
            d.do("newcodes")
            found = []
            eventually(lambda: found.extend(s.role("=mfa")) or found, 5)
            try:
                os.kill(found[0], signal.SIGKILL)
                break
            except (IndexError, ProcessLookupError):
                d.wait("codes .*")
        else:
            check("broken: the process that changes it was there to be killed", False, d.said)
        check("broken: the process that changes it is killed", d.wait("codes .*") == "codes 5", d.said)
        check("broken: the lock is held for too long", ask(d, "newcodes", "codes") == "codes 5", d.said)
        d.do("newcodes")
        d.run("echo out")
        check("broken: a program waits for that, and runs", d.wait("codes .*") == "codes 5" and d.has(1, b"out\n"), d.said)
        os.close(f)
        d.do("newcodes", "newcodes")
        check("broken: two questions at once", d.wait("ended .*ProtocolError.*"), d.said)
        d.quit()
        d = login(s)
        f = hold()
        d.do("answer " + codes[2].encode().hex())
        eventually(lambda: s.role("=login"))
        os.kill(s.role("=login")[-1], signal.SIGKILL)
        check("broken: the login process is killed", no(d.wait("success .*|failure .*") or "", 0), d.said)
        os.close(f)
        d.quit()
        d = login(s)
        os.kill(s.role("=login")[-1], signal.SIGKILL)
        check("broken: before the code", d.wait("ended .*|failure .*") and not any(x.startswith("success") for x in d.said), d.said)
        d.quit()
    finally:
        s.clear()


def commands():
    """What the administrator can do, without a server that runs."""
    s = server("Mfa off\nMfa required group=nosuchgroup\nMfaAfter password user=nosuchuser\n")
    try:
        check("commands: names that nobody has are in the log", "group=nosuchgroup: there is no such group" in s.log() and "user=nosuchuser: there is no such account" in s.log(), s.log())
        s.stop()
        for words in ((), ("ticket",), ("status", ME, "x"), ("nonsense", ME)):
            r = admin(s, *words)
            check("commands: usage for %r" % (words,), r[0] == 2 and b"usage" in r[2] and r[1] == b"", r)
        check("commands: nobody of that name", admin(s, "ticket", "nosuchuser")[0] == 1)
        r = admin(s, "ticket", ME)
        check("commands: a ticket, though nobody would ask", r[0] == 0 and b"Mfa is off for" in r[1], r)
        r = admin(s, "status")
        check("commands: the state of all", r[0] == 0 and r[1] == b"%s: Mfa off, not set up, an enrolment code waits\n" % ME.encode(), r)
        open(s.file, "w").write("damaged")
        r = admin(s, "reset", ME)
        check("commands: a reset takes a damaged file, too", r[0] == 0 and os.listdir(s.store) == [] and admin(s, "reset", ME)[0] == 0, r)
        check("commands: nothing is left to show", admin(s, "status") == (0, b"", b""), admin(s, "status"))
        os.rmdir(s.store)
        r = admin(s, "ticket", ME)
        check("commands: without the directory", r[0] == 1 and b"install -d -m 700 " in r[2] and not os.path.exists(s.store), r)
    finally:
        s.clear()




def fido():
    """Security keys, played by a library: a touch is one factor, with a PIN it is two."""
    s = server("Mfa required\n")
    agents = []
    try:
        provider = s.dir + "/soft_key.so"
        here = os.path.dirname(os.path.abspath(__file__)) + "/../../hostfiles/testdata/soft_key.c"
        r = run(["cc", "-shared", "-fPIC", "-O1", "-o", provider, here, "-lcrypto"])
        check("fido: the library", r[0] == 0, r)
        for kind in ("ed25519", "ecdsa"):
            run(["ssh-keygen", "-q", "-t", kind + "-sk", "-w", provider, "-N", "", "-C", "", "-f", s.dir + "/" + kind])
            s.lines.append(open(s.dir + "/%s.pub" % kind).read().strip())

        def attempt(flags, counter=0, key="ed25519"):
            return with_ssh(s, key=key, options=("-o", "SecurityKeyProvider=" + provider), more={"SOFT_KEY_FLAGS": str(flags), "SOFT_KEY_COUNTER": str(counter)})

        def said():
            return re.findall(r"(?m)^warning: .*$", s.log())

        again(s, "Mfa required\n")
        for kind in ("ed25519", "ecdsa"):
            check("fido: %s, a touch and a PIN" % kind, is_ssh_in(r := attempt(5, key=kind)), r)
            r = attempt(1, key=kind)
            check("fido: %s, only a touch" % kind, r[0] == 255 and "in" not in r[1].decode(), r)
            r = attempt(4, key=kind)
            check("fido: %s, a PIN without a touch" % kind, r[0] == 255, r)
        check("fido: the log says what it was", s.log().count("which has asked for a PIN or a finger") == 2, s.log())

        # The same with bssh's own protocol, where only an agent has such a key.
        for flags in (5, 1):
            sock = "%s/agent%d" % (s.dir, flags)
            agents.append(subprocess.Popen(["ssh-agent", "-D", "-a", sock, "-P", provider], env={**os.environ, "SOFT_KEY_FLAGS": str(flags), "SOFT_KEY_COUNTER": "0"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            check("fido: an agent", eventually(lambda: os.path.exists(sock)))
            env = {**os.environ, "SSH_AUTH_SOCK": sock}
            r = run(["ssh-add", "-q", "-S", provider, s.dir + "/ed25519"], env=env)
            check("fido: has the key", r[0] == 0, r)
            r = run([CLIENT, *[o.replace("IdentityAgent=none", "IdentityAgent=" + sock) for o in s.options("ed25519.pub")], "-p", str(s.port), ME + "@127.0.0.1", "echo in"], env=env)
            check("fido: bssh, flags %d" % flags, (r[1] == b"in\n") == (flags == 5) and (r[0] == 0) == (flags == 5), (r, s.log()[-600:]))
        check("fido: with that protocol", "bssh: sk-ssh-ed25519@openssh.com" in s.log(), s.log())
        d = login(s)
        check("fido: another key needs a code all the same", not is_in(d.last), d.said)
        d.quit()

        again(s, "Mfa required\nMfaSkVerified no\n")
        check("fido: MfaSkVerified no", (r := attempt(5))[0] == 255, r)

        # A counter that does not go up may mean two devices with one key. That is news, and no reason to refuse anybody.
        again(s, "Mfa required\n")
        for counter, warned in ((0, 0), (0, 0), (7, 0), (8, 0), (8, 1), (3, 2), (0, 2), (9, 2)):
            check("fido: counter %d" % counter, is_ssh_in(r := attempt(5, counter)) and len(said()) == warned, (r, said()))
        check("fido: another key has its own", is_ssh_in(attempt(5, 2, "ecdsa")) and len(said()) == 2, said())
        check("fido: a login that fails says nothing", attempt(4, 1)[0] == 255 and len(said()) == 2, said())
        check("fido: the warning", re.search(r"^warning: the counter of the security key sk-ssh-ed25519@openssh.com SHA256:\S+ of %s from 127.0.0.1 port \d+ has not gone up \(3 after 8\), so somebody may have a copy of it$" % ME, said()[1]) if len(said()) > 1 else False, said())
    finally:
        for a in agents:
            a.terminate()
            a.wait()
        s.clear()


PARTS = {f.__name__: f for f in (life, required, policy, guesses, tickets, sessions, counts, broken, commands, fido)}
all_at_once([PARTS[p] for p in sys.argv[4:] or PARTS], 8)
finish("factor")
