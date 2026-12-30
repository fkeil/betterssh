"""The part of whole.py about attaching on the server itself (protocol.md 8.8.8): other accounts, root, second factors and passwords."""
import os, re, shutil, time
from common import *
import codes, drive
from drive import Inside, by_native

ALONE = "exec >/dev/null; stty -echo -opost; echo up >/dev/tty; exec cat >/dev/tty"


def begin(x, user, password=None, code=None):
    """A login with the native protocol, and whether it is one."""
    d = x.login(user, password, code)[0] if code else x.begin(user, password)
    check("inside: %s has a login" % user, eventually(lambda: any(l.startswith("success") for l in d.said), 5), d.said)
    return d


def waiting(x, user, password=None):
    """The handle of a session of this account that nobody is in."""
    d = begin(x, user, password)
    d.run(ALONE, pty=1)
    d.has(1, b"up\n")
    handle = next(l.split()[1] for l in d.said if l.startswith("opened"))
    d.do("detach")
    d.wait("ended .*Detached.*")
    d.quit()
    return handle


def attach(e, handle):
    e.do("attach %s 0 80 24 100000" % handle)
    return (e.wait("attached .*|attachfail .*|ended .*") or "nothing").split(" ")[:2]


def listed(e):
    since = len(e.said)
    e.do("list")
    e.wait("list .*", 5)
    return [l.split()[1] for l in e.said[since:] if l.startswith("entry")]


def is_in(e):
    return e.first == "success 0 86400 0"


GONE, NO_LOGIN, NOT_ALLOWED = ["attachfail", "1"], "no LocalNo.NoLogin", "no LocalNo.NotAllowed"


def accounts(w):
    """The ordinary socket: who is behind it, and who gets what."""
    x = codes.Rooted(w, "", "anna", "root")
    s = x.s
    s.socket = "/run/bssh/attach.sock"
    st = [os.stat(p) for p in ("/run/bssh", s.socket)]
    check("inside: the socket is root's, and everybody may connect", [(y.st_uid, y.st_mode & 0o7777) for y in st] == [(0, 0o755), (0, 0o666)], st)
    hers, his = waiting(x, "anna"), waiting(x, "ben", w.OLD)
    a, b, r = begin(x, "anna"), begin(x, "ben", w.OLD), begin(x, "root")
    a.run("echo $BSSH_ATTACH")
    check("inside: a session knows where it is", a.has(1, b"/run/bssh/attach.sock\n"), a.said)

    e = Inside(s, by_native(a))
    check("inside: a program of a login", is_in(e), (e.said, a.said, s.log()[-1500:]))
    pid = s.role("=local")[0]
    y = {l.split(":")[0]: l.split(":")[1].split() for l in open("/proc/%d/status" % pid).read().splitlines()}
    check("inside: a process of the account speaks for it", set(y["Uid"]) == {"1001"} and int(y["CapEff"][0], 16) == 0 and int(y["CapPrm"][0], 16) == 0, y)
    w.closed_to_the_account(s, "=local")
    f = Inside(s, by_native(b))
    check("inside: everybody sees their own sessions", hers in listed(e) and his in listed(f) and his not in listed(e) and hers not in listed(f), (e.said, f.said))
    check("inside: and gets no others", attach(f, hers) == GONE and attach(e, his) == GONE, (e.said, f.said))
    check("inside: but those", attach(e, hers)[0] == "attached" and attach(f, his)[0] == "attached", (e.said, f.said))
    e.type(1, "hello\n")
    check("inside: and has them", e.has(1, b"hello\n"), e.said)

    # Root is an account like the others.
    g = Inside(s, by_native(r))
    check("inside: root gets no session of others", is_in(g) and hers not in listed(g) and attach(g, hers) == GONE, g.said)
    said = run(["/test/nativedrive", "local", s.socket], b"list\n")[1]
    check("inside: nor anything without a login", said.decode() == NO_LOGIN + "\n", said)
    # In the login of one account with the number of another.
    become = "exec python3 -I -c 'import os, sys; os.setgroups([]); os.setgid(1001); os.setuid(1001); os.execv(sys.argv[1], sys.argv[1:])' "
    h = Inside(s, by_native(r, 3), become)
    check("inside: nor does it as somebody else", h.first == NO_LOGIN and "the login that it runs in is that of root" in s.log(), (h.said, s.log()[-800:]))
    shutil.copy("/test/nativedrive", "/usr/bin/as-ben")
    os.chown("/usr/bin/as-ben", 1002, 1002)
    os.chmod("/usr/bin/as-ben", 0o4755)
    i = Inside(s, by_native(a, 3), program="/usr/bin/as-ben")
    check("inside: a program that changes who it is", i.first == NO_LOGIN and re.search("of uid 1002: the login that it runs in is that of anna", s.log()), (i.said, s.log()[-800:]))

    # The password changes while a login goes on.
    j = Inside(s, by_native(b, 3))
    late = waiting(x, "ben", w.OLD)
    shadow = open("/etc/shadow").read()
    other = run(["openssl", "passwd", "-6", w.NEW])[1].decode().strip()
    w.write("/etc/shadow", re.sub(r"(?m)^ben:[^:]*:", lambda _: "ben:%s:" % other, shadow), mode=0o640)
    check("inside: a login with an old password attaches to nothing", attach(j, late) == GONE and "the password has changed" in s.log(), (j.said, s.log()[-800:]))
    w.write("/etc/shadow", shadow, mode=0o640)
    check("inside: and with it back it does", attach(j, late)[0] == "attached", j.said)
    for d in (e, f, g, h, i, j, a, b, r):
        d.quit()
    check("inside: no process is left for that", eventually(lambda: not s.role("=local")), s.processes())
    s.stop()
    check("inside: nor the socket", eventually(lambda: not os.path.exists(s.socket)))


def rooted(w, name, settings, *with_keys):
    path = "/run/%s/attach.sock" % name
    x = codes.Rooted(w, settings + "LocalAttach %s\n" % path, *with_keys)
    x.s.socket = path
    return x


def factors(w):
    """A login has what its own proof is worth now."""
    x = rooted(w, "factors", "Mfa available\n")
    s = x.s
    his = waiting(x, "gina", w.OLD)
    d = begin(x, "gina", w.OLD)
    e, f = Inside(s, by_native(d)), Inside(s, by_native(d, 3))
    check("inside: without a second factor, where none is needed", is_in(e) and is_in(f), (e.said, f.said))
    said = codes.ask(e, "enrol " + codes.text(codes.ticket(s, "gina")), "challenge")
    check("inside: none is set up from there, not even with a ticket", said.startswith("challenge 4 "), e.said)
    seed, more = codes.enrol(begin(x, "gina", w.OLD), codes.ticket(s, "gina"))
    check("inside: one is set up elsewhere", seed and len(more) == 10, s.log()[-1000:])
    check("inside: now the login from before attaches to nothing", attach(f, his) == GONE and "it needs a second factor by now" in s.log(), (f.said, s.log()[-1000:]))
    g = Inside(s, by_native(d, 4))
    check("inside: nor does the next program of it", attach(g, his) == GONE, g.said)
    c = begin(x, "gina", w.OLD, more[0])
    h = Inside(s, by_native(c))
    check("inside: a login with a code does", is_in(h) and attach(h, his)[0] == "attached", (h.said, s.log()[-1000:]))
    # The login itself is new enough for all of these.
    said = [codes.ask(h, "newcodes", "codes"), codes.ask(h, "unenrol", "removed|challenge|codes|mfa"), codes.ask(h, "enrol -", "challenge")]
    check("inside: but the second factor is not changed from there", said[0] == "codes 4" and said[2].startswith("challenge 4 ") and codes.admin(s, "status", "gina")[1] and os.path.exists(x.file(1007)), said)
    for y in (e, f, g, h, c, d):
        y.quit()
    s.stop()


def ages(w):
    """MfaMaxAge: a code is not asked for again, so that is a no."""
    x = rooted(w, "ages", "Mfa available\nMfaMaxAge 8s\n")
    s = x.s
    seed, more = codes.enrol(begin(x, "hugo", w.OLD), codes.ticket(s, "hugo"))
    a = begin(x, "hugo", w.OLD, more[0])
    a.run(ALONE, pty=1)
    a.has(1, b"up\n")
    handle = next(l.split()[1] for l in a.said if l.startswith("opened"))
    d = begin(x, "hugo", w.OLD, more[1])
    began = time.monotonic()
    e = Inside(s, by_native(d))
    check("inside: a login that is new enough", is_in(e) or time.monotonic() - began > 7, (e.said, s.log()[-800:]))
    time.sleep(max(0, began + 8.5 - time.monotonic()))
    check("inside: once it is too old it attaches to nothing", attach(e, handle) == GONE, (e.said, s.log()[-800:]))
    f = Inside(s, by_native(d, 3))
    check("inside: and no other program of it gets in", f.first == NOT_ALLOWED and "its login is older than MfaMaxAge" in s.log(), (f.said, s.log()[-800:]))
    for y in (e, f, a, d):
        y.quit()
    s.stop()


def doors(w):
    """PasswordLogin until-key: a login with a password, once the account has a key."""
    x = rooted(w, "doors", "")
    x.s.settings = x.s.settings.replace("PasswordLogin always", "PasswordLogin until-key")
    x.again()
    s = x.s
    # What whole.py has put there is a link to somewhere else.
    if os.path.islink("/home/ivan/.ssh/authorized_keys"):
        os.unlink("/home/ivan/.ssh/authorized_keys")
    his = waiting(x, "ivan", w.OLD)
    d = begin(x, "ivan", w.OLD)
    e = Inside(s, by_native(d))
    check("inside: a password, as long as there is no key", is_in(e), e.said)
    w.give_key("ivan", s.key)
    check("inside: then it attaches to nothing", attach(e, his) == GONE, (e.said, s.log()[-800:]))
    for y in (e, d):
        y.quit()
    s.stop()
