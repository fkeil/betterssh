#!/usr/bin/env python3
"""`bssh install`, `bssh update` and `bssh uninstall` (docs/install.md) against a place for releases of its own, which sends the program from one server to
another as GitHub does. The program is out/bssh-tried (client/tried.blood): bssh that knows this place and the key of this run. That the bssh that people get
knows neither is a case here, too.

    client/update.py [PATTERN]"""
import sys

sys.dont_write_bytecode = True
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "cockpit"))
from window import *
import grp, itertools, pwd
import vault_servers as vs

tried = os.environ.get("BSSH_TRIED", str(root / "out" / "bssh-tried"))
SECRETS.clear()  # Nobody types one here, and copies of a program have all kinds of words in them.
COMPUTER = "linux-" + {"x86_64": "x86_64", "aarch64": "arm64"}[os.uname().machine]
LIST = "bssh-release.txt"
LICENCES = ("LICENSE", "NOTICE", "THIRD-PARTY.txt", "bssh-ksm-licences.txt")
KSM = b"#!/bin/sh\necho %s\n"


def sign(text, key="one"):
    f = tempfile.NamedTemporaryFile(dir=dir)
    f.write(text)
    f.flush()
    return base64.b64encode(subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", dir / f"{key}.pem", "-in", f.name], check=True, capture_output=True).stdout).decode()


def program(version):
    """The program that says it is this version."""
    return pathlib.Path(tried).read_bytes() + f"BSSH-TRIED {version}".ljust(32).encode()


def pack(files):
    return b"bssh-pack 1\n" + b"".join(b"%s %d %s\n" % (b"x" if runs else b"-", len(b), n.encode()) for n, runs, b in files) + b"\n" + b"".join(b for _, _, b in files)


def files_of(version, **other):
    return [("bssh", True, other.get("program") or program(version)), ("bssh-ksm", True, KSM % version.encode()), *((n, False, n.encode()) for n in LICENCES)]


class Hub:
    """Two servers. The first sends everybody to the newest release, and from there to the second, whose addresses are long and signed."""

    def __init__(self):
        self.files, self.latest = {}, None
        certificate = dir / "certs" / "good"
        hub = self

        class Front(vs.Https):
            def answer(self, method, path, headers, body):
                m = re.fullmatch(r"/latest/download/([^/]+)", path)
                if m and hub.latest:
                    return 302, b"", f"Location: https://localhost:{self.port}/download/v{hub.latest}/{m[1]}"
                if path in hub.files:
                    return 302, b"", f"Location: {hub.store.url}/{len(path)}/{path.replace('/', '%2F')}?sig={'x' * 800}%3D&se=2026"
                return 404, b"Not Found"

        class Store(vs.Https):
            def answer(self, method, path, headers, body):
                return 200, hub.files.get(path.split("/", 2)[2].split("?")[0].replace("%2F", "/"), b"")

        self.front, self.store = Front(certificate), Store(certificate)

    def publish(self, version, files=None, key="one", date="2026-12-31", latest=True):
        p = pack(files or files_of(version))
        self.files[f"/download/v{version}/bssh-{COMPUTER}.pack"] = p
        self.tell(version, f"bssh-release 1\nversion {version}\ndate {date}\npackage {COMPUTER} {len(p)} {hashlib.sha256(p).hexdigest()} bssh-{COMPUTER}.pack\n".encode(), key)
        if latest:
            self.latest = version
        return self

    def tell(self, version, body, key="one"):
        self.files[f"/download/v{version}/{LIST}"] = f"signature {sign(body, key)}\n\n".encode() + body

    def asked(self):
        return [(p.split("?")[0].split("/")[-1].split("%2F")[-1]) for _, p, _, _ in self.front.asked + self.store.asked]


def world(hub, home=None, **more):
    """A home whose bssh belongs to this hub. `more`: lines for its file, see client/tried.blood."""
    home = home or new_home(key="ed25519")
    say = {"at": f"https://localhost:{hub.front.port}", "host": f"127.0.0.1:{hub.store.port}", "ca": dir / "certs" / "ca.pem", "key": public["one"], **more}
    (home / "world").write_text("".join(f"{k} {v}\n" for k, v in say.items() if v is not None))
    homes[home] = {"BSSH_TEST_UPDATE": str(home / "world"), "PATH": f"{home}/.local/bin:/usr/bin:/bin"}
    return home


def link(home):
    return home / ".local" / "bin" / "bssh"


def share(home):
    return home / ".local" / "share" / "bssh"


def package(home, version, files=None):
    """What somebody has unpacked."""
    there = home / f"package-{version}"
    there.mkdir(exist_ok=True)
    for n, runs, b in files or files_of(version):
        # By another program: one that is started at this moment elsewhere in here would keep a file of ours open, and Linux starts none that somebody can write to.
        subprocess.run(["sh", "-c", 'rm -f "$1" && cat >"$1" && chmod "$2" "$1"', "sh", there / n, "775" if runs else "664"], input=b, check=True)
    return there / "bssh"


def install(home, version, code=0, files=None):
    out, err, got = run(home, "install", program=package(home, version, files))
    equal((out, got), ("", code), err)
    return err


def bare(home, version, extra=()):
    """Installed without the program for it, which some cases do not need to try: that is one of the others."""
    install(home, version)
    (share(home) / "news").unlink()
    return home


def counts(home):
    """The version that the link leads to, as it says itself."""
    out, err, code = run(home, "-V", program=link(home))
    equal((out, code), ("", 0), err)
    return err.strip().removeprefix("bssh ")


def versions(home):
    return sorted(p.name for p in (share(home) / "versions").iterdir())


def update(home, *args, **more):
    out, err, code = run(home, "update", *args, program=link(home), **more)
    equal(out, "", err)
    return err, code


def looked(home, days=0, seen=None):
    """When it looked for a new version last."""
    (share(home) / "looked").write_text(f"at {int(time.time() - days * 86400)}\n" + (f"seen {seen}\n" if seen else ""))
    (share(home) / "looked").chmod(0o644)


def goes_on_behind(home):
    """Whether a bssh of this home looks for a new version."""
    for p in pathlib.Path("/proc").glob("[0-9]*"):
        with contextlib.suppress(OSError):
            if b"\0update\0--behind\0" in (p / "cmdline").read_bytes() and f"BSSH_TEST_HOME={home}\0".encode() in (p / "environ").read_bytes():
                return True
    return False


def quiet(home):
    # Twice, because it has another name for a moment when it begins.
    for _ in range(2):
        wait_for(lambda: not goes_on_behind(home), "the end of what goes on behind", 60)
        time.sleep(0.1)


def at_terminal(home, port, *args, **more):
    """A shell on a server, as a person starts it."""
    return Terminal(home, *args, "-p", port, "127.0.0.1", program=link(home), env={"TERM": "xterm-256color"}, **more)


# --- install ---


@case
def an_update_leaves_a_link_that_is_not_its_own():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    old = share(home) / "versions" / "0.1.0" / "bssh"
    own = home / "my-own-build"
    for what in ("link", "file"):
        link(home).unlink()
        link(home).symlink_to(own) if what == "link" else link(home).write_text("mine")
        out, err, code = run(home, "update", program=old)
        equal(code, 255, err)
        has(err, f"{link(home)} is there already, and it does not come from `bssh install`")
        looked(home, days=2)
        run(home, "update", "--behind", program=old)
        has((share(home) / "looked").read_text(), "it does not come from `bssh install`")
        equal((os.readlink(link(home)) == str(own) if what == "link" else link(home).read_text() == "mine", versions(home)), (True, ["0.1.0"]))
    # Nobody has asked for a package that has no place.
    equal({n for n in hub.asked()}, {LIST})


@case
def who_can_write_above_it():
    # What was missing is new, and nobody else can write there, whatever the umask says.
    for mask, want in (("000", 0o755), ("002", 0o755), ("027", 0o750), ("077", 0o700)):
        home = world(Hub())
        subprocess.run(["sh", "-c", f'umask {mask}; exec "$@"', "sh", package(home, "0.1.0"), "install"], env=home_env(home), check=True, capture_output=True)
        equal([stat.S_IMODE((home / p).stat().st_mode) for p in (".local", ".local/bin", ".local/share")], [want] * 3, mask)
        equal([stat.S_IMODE((share(home) / p).stat().st_mode) for p in (".", "versions", "versions/0.1.0", "versions/0.1.0/bssh", "versions/0.1.0/LICENSE")], [0o700] * 3 + [0o755, 0o644], mask)
    # Others who can write to one of them could put anything into the place of bssh.
    for bad in (".local", ".local/bin", ".local/share"):
        home = world(Hub())
        (home / ".local/bin").mkdir(parents=True), (home / ".local/share").mkdir()
        (home / bad).chmod(0o777)
        has(install(home, "0.1.0", code=255), f"others can write to {home / bad}, so they could put another program into the place of bssh. To repair that:   chmod go-w {home / bad}\n")
        equal((share(home).exists(), link(home).exists()), (False, False))
        sh("chmod", "go-w", home / bad)
        equal("can write to" in install(home, "0.1.0"), False)
    # Where a link leads, and what is above that.
    home = world(Hub())
    far = home.parent / f"{home.name} far"
    (far / "bin").mkdir(parents=True), (home / ".local").mkdir()
    (home / ".local/bin").symlink_to(far / "bin")
    far.chmod(0o777)
    has(install(home, "0.1.0", code=255), f"others can write to {far}, ", f"chmod go-w '{far}'")
    far.chmod(0o755)
    install(home, "0.1.0")
    # A group: this user's own is no other, one with somebody else in it is, and of one that only looks empty nobody can be sure.
    me = pwd.getpwuid(os.getuid())
    tried_kinds = set()
    for gid in os.getgroups():
        with contextlib.suppress(KeyError):
            about = grp.getgrgid(gid)
            others = {m for m in about.gr_mem if m != me.pw_name} | {p.pw_name for p in pwd.getpwall() if p.pw_gid == gid and p.pw_uid != me.pw_uid}
            kind = "others" if others else "own" if gid == me.pw_gid and about.gr_name == me.pw_name else "perhaps"
            if kind in tried_kinds:
                continue
            tried_kinds.add(kind)
            home = world(Hub())
            (home / ".local/bin").mkdir(parents=True), (home / ".local/share").mkdir()
            os.chown(home / ".local/bin", -1, gid)
            (home / ".local/bin").chmod(0o775)
            err = install(home, "0.1.0", code=255 if kind == "others" else 0)
            equal((f"others can write to {home}/.local/bin" in err, f"the group of {home}/.local/bin can write to it, and bssh cannot tell" in err), (kind == "others", kind == "perhaps"), f"{about.gr_name}: {err}")
    if shutil.which("setfacl"):
        home = world(Hub())
        (home / ".local/bin").mkdir(parents=True, mode=0o755)
        if subprocess.run(["setfacl", "-m", "u:nobody:rwx", home / ".local/bin"], capture_output=True).returncode == 0:
            tried_kinds.add("list")
            has(install(home, "0.1.0"), f"the group of {home}/.local/bin can write to it, and bssh cannot tell")
    print(f"     groups that were there to try: {', '.join(sorted(tried_kinds))}")


@case
def installs_and_removes_and_leaves_the_rest():
    home = world(Hub())
    err = install(home, "0.1.0")
    has(err, f"bssh 0.1.0 is installed: {link(home)}\n", 'update = "off"')
    equal("PATH" in err, False, err)
    equal(os.readlink(link(home)), str(share(home) / "versions" / "0.1.0" / "bssh"))
    there = share(home) / "versions" / "0.1.0"
    equal(sorted((p.name, stat.S_IMODE(p.stat().st_mode)) for p in there.iterdir()), sorted([("bssh", 0o755), ("bssh-ksm", 0o755), *((n, 0o644) for n in LICENCES)]))
    # Nobody else may write there, or bssh would not start its bssh-ksm, and nobody else has to get in.
    equal([stat.S_IMODE(p.stat().st_mode) for p in (share(home), there.parent, there)], [0o700] * 3)
    equal(counts(home), "0.1.0")
    has(run(home, "install", program=link(home))[1], "bssh 0.1.0 is installed already")
    equal(versions(home), ["0.1.0"])
    # The same number once more is another program all the same.
    install(home, "0.1.0", files=files_of("0.1.0")[:1])
    equal(versions(home), ["0.1.0", "0.1.0-2"])
    equal((os.readlink(link(home)).split("/")[-2], counts(home)), ("0.1.0-2", "0.1.0"))
    (home / ".config" / "bssh").mkdir(parents=True)
    for name in (".config/bssh/hosts.toml", ".local/bin/other", ".local/share/bssh/mine"):
        (home / name).write_text("mine")
    out, err, code = run(home, "uninstall", program=link(home))
    equal((out, code), ("", 0), err)
    has(err, "bssh is removed", f"{share(home)} stays, because there is something in it that is not from bssh", f"{home}/.config/bssh")
    equal(sorted(p.name for p in share(home).iterdir()), ["mine"])
    equal(sorted(p.name for p in link(home).parent.iterdir()), ["other"])
    equal((home / ".config/bssh/hosts.toml").read_text(), "mine")
    out, err, code = run(home, "uninstall", program=package(home, "0.1.0"))
    equal(code, 255)
    has(err, "nothing to remove")
    install(home, "0.2.0")
    (share(home) / "mine").unlink()
    equal(run(home, "uninstall", program=package(home, "0.1.0"))[2], 0)
    equal(share(home).exists(), False)


@case
def replaces_nothing_that_is_not_its_own():
    home = world(Hub())
    link(home).parent.mkdir(parents=True)
    for what in ("file", "link", "broken link"):
        link(home).unlink(missing_ok=True)
        link(home).write_text("#!/bin/sh\n") if what == "file" else link(home).symlink_to("/bin/true" if what == "link" else "/nothing/there")
        has(install(home, "0.1.0", code=255), f"{link(home)} is there already, and it does not come from `bssh install`")
        equal(share(home).exists(), False)
    link(home).unlink()
    # A directory that others may write to is no place for a program that gets passwords.
    share(home).mkdir(parents=True)
    share(home).chmod(0o777)
    has(install(home, "0.1.0", code=255), f"{share(home)} has to be a directory of yours that nobody else may write to")
    share(home).chmod(0o755)
    install(home, "0.1.0")
    equal(stat.S_IMODE(share(home).stat().st_mode), 0o700)
    # An older one is what somebody wants who starts it.
    install(home, "0.3.0")
    has(install(home, "0.2.0"), "this is older than bssh 0.3.0")
    equal(counts(home), "0.2.0")


@case
def says_what_is_wrong_with_the_path():
    home = world(Hub())
    homes[home]["PATH"] = "/usr/bin:/bin"
    has(install(home, "0.1.0"), f"{home}/.local/bin is not on your PATH", f'export PATH="{home}/.local/bin:$PATH"')
    equal([p.name for p in home.iterdir() if p.name.startswith((".profile", ".bash", ".zsh"))], [])
    (home / "first").mkdir()
    (home / "first" / "bssh").write_text("")
    homes[home]["PATH"] = f"/usr/bin:{home}/first/:{home}/.local/bin"
    has(install(home, "0.1.0"), f"there is another bssh in {home}/first, and your PATH comes to that one first")
    homes[home]["PATH"] = f"/usr/bin:{home}/.local/bin/:{home}/first"
    equal("PATH" in install(home, "0.1.0"), False)
    for args in (("install", "x"), ("uninstall", "--check"), ("update", "--wait"), ("update", "--check", "x")):
        out, err, code = run(home, *args, program=link(home))
        equal(code, 255)
        has(err, f"usage: bssh {args[0]}")
    # In a window that closes at the end, somebody has to have read it.
    t = Terminal(home, "uninstall", "--wait", program=link(home)).expect("bssh is removed").expect("Press Enter").send("\r")
    t.end(0)


# --- update ---


@case
def gets_the_new_one_and_says_nothing_about_the_computer():
    hub = Hub().publish("0.1.0").publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    err, code = update(home, "--check")
    equal(code, 1)
    has(err, "a new version is installed by itself", "there is bssh 0.2.0 of 2026-12-31, and this is 0.1.0", "bssh update")
    equal((counts(home), versions(home), hub.asked()), ("0.1.0", ["0.1.0"], [LIST, LIST, LIST]))
    err, code = update(home)
    equal(code, 0, err)
    has(err, "bssh 0.2.0 is installed and counts from the next start")
    equal((counts(home), versions(home)), ("0.2.0", ["0.1.0", "0.2.0"]))
    equal(run(home, program=share(home) / "versions" / "0.2.0" / "bssh-ksm")[0], "0.2.0\n")
    has(update(home)[0], "bssh 0.2.0 is the newest there is. The last release is 0.2.0 of 2026-12-31")
    # Everything that the servers hear.
    for s, name in ((hub.front, "localhost"), (hub.store, "127.0.0.1")):
        equal({(m, tuple(h.items()), b) for m, _, h, b in s.asked}, {("GET", (("host", f"{name}:{s.port}"), ("user-agent", "bssh"), ("accept", "*/*"), ("accept-encoding", "identity"), ("connection", "close")), "")})
    equal(all("/0.1.0" not in p for s in (hub.front, hub.store) for _, p, _, _ in s.asked), True)


@case
def a_person_is_told_once_and_nobody_waits():
    port, there = real_server()
    hub = Hub().publish("0.2.0")
    home = bare(world(hub, new_home([port])), "0.1.0")
    # A server for the releases that never answers holds up nothing.
    gate = threading.Event()
    hub.front.trick(".", lambda *a: gate.wait(30))
    begun = time.time()
    t = at_terminal(home, port).expect("$ ")
    took = time.time() - begun
    wait_for(lambda: hub.front.asked, "the look")
    t.send("echo it works | tr a-z A-Z\r").expect("IT WORKS").send("exit\r")
    said = t.end(0)
    equal((took < 25, "0.2.0" in said, "new" in said), (True, False, False), said)
    equal(counts(home), "0.1.0")
    hub.front.tricks.clear()
    gate.set()
    quiet(home)
    # It was looked for today already.
    n = len(hub.front.asked)
    at_terminal(home, port).expect("$ ").send("exit\r").end(0)
    equal((len(hub.front.asked), counts(home)), (n, "0.1.0"))
    has(update(home, "--check")[0], "when it looked last, this went wrong: ")
    looked(home, days=1.1)
    old = at_terminal(home, port).expect("$ ")
    wait_for(lambda: counts(home) == "0.2.0", "the update")
    # The one that runs goes on, with its own bssh-ksm.
    old.send("echo it goes on | tr a-z A-Z\r").expect("IT GOES ON")
    quiet(home)
    new = at_terminal(home, port).expect("bssh is now 0.2.0").expect("$ ")
    quiet(home)
    equal(versions(home), ["0.1.0", "0.2.0"], "the one before still runs")
    new.send("exit\r").end(0)
    old.send("exit\r")
    equal("0.2.0" in old.end(0), False)
    equal("is now" in at_terminal(home, port).expect("$ ").send("exit\r").end(0), False, "a second time")
    # Nobody runs it any more. It goes with the next look.
    looked(home, days=2)
    at_terminal(home, port).expect("$ ").send("exit\r").end(0)
    wait_for(lambda: versions(home) == ["0.2.0"], "the end of the old one")


@case
def the_list_says_it_too():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    w = Window(home, program=link(home)).see("bssh")
    wait_for(lambda: counts(home) == "0.2.0", "the update")
    equal("0.2.0" in w.screen.text(), False, w.screen.text())
    w.send(ESC).end(0)
    quiet(home)
    w = Window(home, program=link(home)).see("bssh is now 0.2.0")
    wait_for(lambda: versions(home) == ["0.2.0"], "the end of the old one")
    w.send(ESC).end(0)
    w = Window(home, program=link(home)).see("bssh")
    w.send(ESC)
    equal("is now" in w.end(0), False)


@case
def only_a_person_is_told_and_looks():
    port, there = real_server()
    hub = Hub().publish("0.1.0")
    home = bare(world(hub, new_home([port])), "0.1.0")
    (home / "ssh").symlink_to(link(home))
    news = share(home) / "news"

    def looks(session):
        looked(home, days=2)
        news.write_text("quiet 0.1.0\n")
        news.chmod(0o600)
        hub.front.asked.clear()
        session()
        quiet(home)
        return (len(hub.front.asked) > 0, not news.exists())

    def script(*args, program=link(home), **more):
        """As cron and other programs start it: no terminal anywhere, and somebody who says `exit`."""
        def go():
            p = subprocess.run([program, *map(str, args), "-p", str(port), "127.0.0.1"], env=home_env(home, **more), input="exit\n", capture_output=True, text=True, timeout=30, start_new_session=True)
            equal((p.returncode, "bssh is now" in p.stderr), (0, False), p.stderr)
        return go

    def person(*args, shell=None, program=link(home)):
        return lambda: Terminal(home, *args, "-p", port, "127.0.0.1", program=program, shell=shell, env={"TERM": "xterm-256color"}).expect("$ ").send("exit\r").end(0)
    nobody = [("no terminal", script()), ("-tt", script("-tt")), ("-tt and BatchMode", script("-tt", "-o", "BatchMode=yes")), ("--as-ssh -tt", script("--as-ssh", "-tt")), ("ssh -tt", script("-tt", program=home / "ssh")),
        ("BatchMode at a terminal", person("-o", "BatchMode=yes")), ("--as-ssh at a terminal", person("--as-ssh")), ("ssh at a terminal", person(program=home / "ssh")), ("stderr elsewhere", person(shell='exec "$@" 2>/dev/null')),
        ("stdin from elsewhere", lambda: Terminal(home, "-tt", "-p", port, "127.0.0.1", program=link(home), shell='echo exit | "$@"', env={"TERM": "xterm-256color"}).end(0))]
    for name, session in nobody:
        equal(looks(session), (False, False), name)
    equal(looks(person()), (True, True), "a person")
    # The list of hosts goes by the same rule.
    def shows(shell):
        def go():
            w = Terminal(home, program=link(home), shell=shell, env={"TERM": "xterm-256color"}).expect("bssh")
            time.sleep(0.3)
            w.send(ESC).end(0)
        return go
    equal(looks(shows('exec "$@" 2>/dev/null')), (False, False), "the list with stderr elsewhere")
    equal(looks(shows('exec "$@"')), (True, True), "the list")


@case
def does_what_the_user_wants():
    port, there = real_server()
    hub = Hub().publish("0.2.0")
    settings = lambda home, text: ((home / ".config" / "bssh").mkdir(0o700, parents=True, exist_ok=True), (home / ".config" / "bssh" / "settings.toml").write_text(text), (home / ".config" / "bssh" / "settings.toml").chmod(0o600))
    off = [('update = "off"', {}, "settings.toml says so"), ('update = "never"', {}, "none of"), ("update = false", {}, "none of"), ("update = ", {}, "settings.toml"), ("", {"BSSH_UPDATE": "off"}, "BSSH_UPDATE says so"),
        ('update = "auto"', {"BSSH_UPDATE": "0"}, "BSSH_UPDATE is none of")]
    for text, env, why in off:
        home = bare(world(hub, new_home([port])), "0.1.0")
        settings(home, text)
        homes[home] |= env
        at_terminal(home, port).expect("$ ").send("exit\r").end(0)
        run(home, "update", "--behind", program=link(home))
        equal(((share(home) / "looked").exists(), hub.front.asked), (False, []), text)
        with_check = update(home, "--check")
        equal(with_check[1], 1)
        has(with_check[0], "does not look for a new version by itself, because", why)
        hub.front.asked.clear()
    # By hand it is what somebody wants at this moment.
    equal((update(home)[1], counts(home)), (0, "0.2.0"))
    home = bare(world(hub, new_home([port])), "0.1.0")
    settings(home, 'update = "ask"\n')
    at_terminal(home, port).expect("$ ").send("exit\r").end(0)
    wait_for(lambda: (share(home) / "news").exists(), "the look")
    quiet(home)
    # Who calls it `ssh` expects nothing of ours, and takes it from nobody.
    said = at_terminal(home, port, "--as-ssh").expect("$ ").send("exit\r").end(0)
    equal("0.2.0" in said, False, said)
    equal(run(home, "-p", port, "127.0.0.1", "true", program=link(home)), ("", "", 0))
    at_terminal(home, port).expect("bssh 0.2.0 is there. To install it: bssh update").expect("$ ").send("exit\r").end(0)
    equal("0.2.0" in at_terminal(home, port).expect("$ ").send("exit\r").end(0), False)
    equal((counts(home), versions(home)), ("0.1.0", ["0.1.0"]))


@case
def looks_once_a_day():
    hub = Hub()
    home = bare(world(hub), "0.1.0")
    behind = lambda: equal(run(home, "update", "--behind", program=link(home)), ("", "", 0))
    for days, n in ((None, 1), (0, 1), (0.9, 1), (1.1, 2), (-1, 3), (-400, 4)):
        if days is not None:
            looked(home, days)
        behind()
        equal(len(hub.front.asked), n, f"after {days} days")
    has((share(home) / "looked").read_text(), "trouble localhost")
    (share(home) / "looked").write_bytes(b"\0at x\nseen\nat 99999999999999999999999\n\xff")
    behind()
    equal(len(hub.front.asked), 5)
    # A copy that nobody has installed asks nobody.
    equal(run(home, "update", "--behind", program=package(home, "0.1.0")), ("", "", 0))
    equal(len(hub.front.asked), 5)


@case
def another_copy_is_only_told():
    hub = Hub().publish("0.2.0")
    home = world(hub)
    p = package(home, "0.1.0")
    before = {x.name: x.read_bytes() for x in p.parent.iterdir()}
    for args in ((), ("--check",)):
        out, err, code = run(home, "update", *args, program=p)
        equal(code, 1, err)
        has(err, "there is bssh 0.2.0", "it does not replace itself", "https://github.com/fkeil/betterssh/releases")
    equal(({x.name: x.read_bytes() for x in p.parent.iterdir()}, share(home).exists()), (before, False))
    # Also one that only looks like it.
    fake = home / "elsewhere" / "versions" / "0.1.0"
    fake.mkdir(parents=True)
    sh("cp", p, fake / "bssh")  # By another program, as in `package`.
    has(run(home, "update", program=fake / "bssh")[1], "it does not replace itself")


# --- what must not happen ---


@case
def believes_only_what_is_signed():
    hub = Hub().publish("0.1.0").publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    at, name = f"/download/v0.2.0/{LIST}", f"/download/v0.2.0/bssh-{COMPUTER}.pack"
    good, packed = hub.files[at], hub.files[name]
    head, body = good.split(b"\n\n", 1)
    elsewhere = Hub().publish("0.2.0")
    located = lambda to: (302, b"", f"Location: {to}")

    def refuses(why, code=255):
        err, got = update(home)
        equal(got, code, err)
        has(err, why)
        equal((counts(home), versions(home)), ("0.1.0", ["0.1.0"]), why)
        hub.files[at], hub.files[name], hub.latest = good, packed, "0.2.0"
        hub.front.tricks.clear(), hub.store.tricks.clear()

    unsigned = "is not signed with a key that this bssh knows"
    for wrong in (b"\n\n" + body, b"signature \n\n" + body, head[:-8] + b"AAAAAAA=\n\n" + body, head + b"\n\n" + body.replace(b"0.2.0", b"0.3.0"), head + b"\n\n" + body + b"x", f"signature {sign(body, 'two')}\n\n".encode() + body):
        hub.files[at] = wrong
        refuses(unsigned)
    for wrong in (body, b"", b"\0" * 1000):
        hub.files[at] = wrong
        refuses("there is no list of a release")
    hub.files[at] = good + b" " * 70000
    refuses("longer than 64 KiB")
    # The one that is signed belongs to another package, or to no package at all.
    for wrong, why in ((packed[:-1], "bytes, and the list of the release says"), (packed + b"x", "longer than"), (packed[:-1] + b"x", "is not the one that the list of the release means"), (b"", "has 0 bytes")):
        hub.files[name] = wrong
        refuses(why)
    hub.store.trick("pack", lambda s, t, *a: t.sendall(vs.answer(200, packed)[:-1000]))
    refuses("ended the connection in the middle")
    # Signed, and wrong all the same: nobody but we could do that.
    for files, why in (([("../bssh", True, b"x")], "wrong list of files"), ([("bssh", True, b"x"), ("BSSH", True, b"x")], "a file twice"), ([("other", True, b"x")], "has no bssh in it"), ([("/tmp/bssh", True, b"x")], "wrong list")):
        hub.publish("0.2.0", files)
        refuses(why)
    hub.publish("0.2.0", files_of("0.2.0", program=b"#!/bin/sh\nexit 1\n"))
    refuses('does not run on this computer ("")')
    hub.publish("0.2.0", files_of("0.3.0"))
    refuses('does not run on this computer ("bssh 0.3.0")')
    hub.tell("0.2.0", b"bssh-release 1\nversion 0.2.0\ndate 2026-12-31\npackage other-arm64 3 " + b"ab" * 32 + b" x.pack\n")
    refuses(f"bssh 0.2.0 has no package for this computer ({COMPUTER})")
    # Where it may go.
    for to, why in ((f"https://localhost:{elsewhere.front.port}/x", f"sends us to localhost:{elsewhere.front.port}, and bssh does not go there"), (f"http://localhost:{hub.front.port}/x", "without https"), ("/x", "without https"),
            (f"https://u:p@127.0.0.1:{hub.store.port}/x", "that is none"), ("https://localhost:1/x", "does not go there")):
        for s in (hub.front, hub.store):
            s.trick(".", located(to))
            refuses(why)
    equal(elsewhere.front.asked, [])
    hub.front.trick(".", located(f"https://localhost:{hub.front.port}/round"))
    refuses("from one to the next without an end")
    hub.front.trick(".", (500, b"x"))
    refuses("HTTP 500")
    hub.latest = "0.9.9"
    refuses("there is nothing at this address")


@case
def nothing_older_comes_back():
    hub = Hub().publish("0.1.0").publish("0.2.0").publish("0.3.0")
    home = bare(world(hub), "0.2.0")
    for shown in ("0.1.0", "0.2.0"):
        hub.latest = shown
        equal(update(home), (f"bssh: bssh 0.2.0 is the newest there is. The last release is {shown} of 2026-12-31.\n", 0))
    # A list that is signed, and newer than this one, but older than what was there before.
    looked(home, days=2, seen="0.4.0")
    hub.latest = "0.3.0"
    err, code = update(home)
    equal(code, 255)
    has(err, "this is bssh 0.3.0, but bssh 0.4.0 was there before. Somebody shows an old list")
    equal(run(home, "update", "--behind", program=link(home)), ("", "", 0))
    has((share(home) / "looked").read_text(), "seen 0.4.0", "trouble this is bssh 0.3.0")
    equal((counts(home), versions(home)), ("0.2.0", ["0.2.0"]))
    # The copy that somebody still runs does not go back to what is new for it alone.
    old = package(home, "0.1.0")
    hub.publish("0.4.0", latest=True)
    equal(update(home)[1], 0)
    equal(run(share(home).parent.parent.parent, "update", program=share(home) / "versions" / "0.2.0" / "bssh")[1].count("bssh 0.4.0 is the newest there is"), 1)
    del old


@case
def what_was_seen_once_is_never_forgotten():
    hub = Hub().publish("0.1.0").publish("0.2.0").publish("0.3.0").publish("0.4.0")
    seen = lambda home: re.findall(r"^seen (.*)$", (share(home) / "looked").read_text(), re.M)

    def old_list(home, version="0.2.0"):
        """What whoever has the account shows from now on."""
        hub.latest = version
        err, code = update(home)
        equal(code, 255, err)
        has(err, f"this is bssh {version}, but bssh 0.3.0 was there before")
        equal((counts(home), seen(home)), ("0.1.0", ["0.3.0"]))
    # Somebody only looked.
    hub.latest = "0.3.0"
    home = bare(world(hub), "0.1.0")
    equal((update(home, "--check")[1], seen(home)), (1, ["0.3.0"]))
    old_list(home)
    # An update that came no further than the list.
    hub.latest = "0.3.0"
    home = bare(world(hub), "0.1.0")
    hub.store.trick("pack", (500, b"no"))
    equal((update(home)[1], seen(home)), (255, ["0.3.0"]))
    hub.store.tricks.clear()
    old_list(home)
    # An old list for one that has the newest already: nobody would install it, and it changes nothing.
    hub.latest = "0.3.0"
    home = bare(world(hub), "0.3.0")
    looked(home, days=2, seen="0.3.0")
    (share(home) / "looked").chmod(0o664)
    hub.latest = "0.1.0"
    run(home, "update", "--behind", program=link(home))
    equal(seen(home), ["0.3.0"])
    equal((update(home)[1], update(home, "--check")[1], seen(home)), (0, 0, ["0.3.0"]))
    # Many at once that are shown different ones.
    home = bare(world(hub), "0.1.0")
    turns = itertools.count()
    shown = ["0.2.0", "0.4.0", "0.1.0", "0.3.0"]
    hub.front.trick("latest", lambda s, t, *a: t.sendall(vs.answer(302, b"", f"Location: https://localhost:{hub.front.port}/download/v{shown[next(turns) % 4]}/{LIST}")))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: update(home, "--check"), range(24)))
    hub.front.tricks.clear()
    equal(seen(home), ["0.4.0"])


@case
def a_slow_server_holds_up_nothing():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    gate = threading.Event()
    packed = hub.files[f"/download/v0.2.0/bssh-{COMPUTER}.pack"]

    def slowly(s, t, *a):
        t.sendall(vs.answer(200, packed)[:5000])
        gate.wait(60)
        t.sendall(vs.answer(200, packed)[5000:])
    hub.store.trick("pack", slowly)
    behind = subprocess.Popen([link(home), "update", "--behind"], env=home_env(home), stdin=subprocess.DEVNULL)
    wait_for(lambda: any("pack" in p for _, p, _, _ in hub.store.asked), "the package")
    # It has begun with the package, and everybody else can do what they want.
    install(home, "0.3.0")
    equal((counts(home), behind.poll()), ("0.3.0", None))
    gate.set()
    behind.wait(30)
    equal((counts(home), [v for v in versions(home) if v.startswith("0.2")]), ("0.3.0", []), "what came too late")
    # So also an uninstall, and what comes afterwards does not bring anything back.
    hub.publish("0.4.0")
    packed = hub.files[f"/download/v0.4.0/bssh-{COMPUTER}.pack"]
    gate.clear()
    hub.store.asked.clear()
    looked(home, days=2)
    behind = subprocess.Popen([link(home), "update", "--behind"], env=home_env(home), stdin=subprocess.DEVNULL)
    wait_for(lambda: any("pack" in p for _, p, _, _ in hub.store.asked), "the package")
    equal(run(home, "uninstall", program=link(home))[2], 0)
    gate.set()
    behind.wait(30)
    equal((share(home).exists(), os.path.lexists(link(home))), (False, False))
    # However many servers there are on the way, all of them together have one time.
    home = bare(world(hub, patience=3000), "0.1.0")
    hub.store.tricks.clear()
    for s in (hub.front, hub.store):
        s.trick(".", lambda s, t, *asked: (time.sleep(1.4), t.sendall(vs.answer(*s.answer(*asked)))))
    begun = time.time()
    err, code = update(home)
    took = time.time() - begun
    equal((code, "all of it together takes too long" in err, took >= 2.9), (255, True, True), f"{took:.1f} s: {err}")


@case
def a_reader_keeps_no_old_version():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    equal(update(home)[1], 0)
    old = share(home) / "versions" / "0.1.0"
    # Everybody who can read a program can do that, and only its user can say that it runs.
    with open(old / "bssh", "rb") as f:
        fcntl.flock(f, fcntl.LOCK_SH)
        run(home, "update", "--behind", program=link(home))
        equal(versions(home), ["0.2.0"])
    equal(stat.S_IMODE((share(home) / "versions" / "0.2.0" / ".running").stat().st_mode), 0o600)
    # Nor can others get at the lock of an update.
    equal(stat.S_IMODE(share(home).stat().st_mode), 0o700)


@case
def certificates_and_keys():
    hub = Hub().publish("0.2.0", key="two")
    home = bare(world(hub), "0.1.0")
    has(update(home)[0], "is not signed with a key")
    # Both keys count, for the time when one takes the place of the other.
    (world(hub, home) / "world").write_text((home / "world").read_text() + f"key {public['two']}\n")
    equal((update(home)[1], counts(home)), (0, "0.2.0"))
    home = bare(world(hub, ca=dir / "certs" / "stranger.pem", key=public["two"]), "0.1.0")
    err, code = update(home)
    has(err, "its certificate is not to be trusted")
    equal(("ca_file" in err, code, len(hub.store.asked) > 0), (False, 255, True))
    home = bare(world(hub, ca=None, key=public["two"]), "0.1.0")
    has(update(home)[0], "its certificate is not to be trusted")
    home = bare(world(hub, key=None), "0.1.0")
    has(update(home)[0], "this bssh was built without a key to check releases with")


@case
def a_full_disk_changes_nothing():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    # No file may be longer than this: the nearest to a full disk that needs no rights.
    for blocks in (0, 1, 4000):
        p = subprocess.run(["sh", "-c", f'trap "" XFSZ; ulimit -f {blocks}; exec "$@"', "sh", link(home), "update"], capture_output=True, text=True, env=home_env(home), timeout=20)
        equal(p.returncode, 255, p.stderr)
        has(p.stderr, "there is no room left on the disk")
        equal((counts(home), versions(home)), ("0.1.0", ["0.1.0"]))
    equal(update(home)[1], 0)


STEPS = ("made", "wrote", "ran", "named", "noted", "switched")


def killed_at(home, step, *args, program=None):
    """Runs until this step, and kills it there."""
    world_file = home / "world"
    before = world_file.read_text()
    world_file.write_text(f"{before}stop {step}\n")
    p = subprocess.Popen([program or link(home), *args], env=home_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for((home / "world.stopped").exists, f"the step {step}")
    p.kill()
    p.wait()
    (home / "world.stopped").unlink()
    world_file.write_text(before)


def killed_in_an_update(steps):
    hub = Hub().publish("0.2.0").publish("0.3.0")
    for step in steps:
        home = bare(world(hub), "0.1.0")
        killed_at(home, step, "update")
        equal(counts(home), "0.3.0" if step == "switched" else "0.1.0", step)
        err, code = update(home)
        equal((code, counts(home)), (0, "0.3.0"), f"{step}: {err}")
        equal([v for v in versions(home) if v.startswith(".")], [], step)
        run(home, "update", "--behind", program=link(home))
        equal(len(versions(home)), 1, f"{step}: {versions(home)}")


@case
def killed_in_an_update_early():
    killed_in_an_update(("got", "made", "wrote", "ran"))


@case
def killed_in_an_update_late():
    killed_in_an_update(("named", "noted", "switched"))


@case
def killed_in_an_installation():
    for step in STEPS:
        home = world(Hub())
        killed_at(home, step, "install", program=package(home, "0.1.0"))
        equal(link(home).exists(), step == "switched", step)
        install(home, "0.1.0")
        equal(counts(home), "0.1.0")
    install(home, "0.2.0")
    run(home, "update", "--behind", program=link(home))
    killed_at(home, "unlinked", "uninstall")
    equal((link(home).exists(), run(home, "uninstall", program=package(home, "0.1.0"))[2], share(home).exists()), (False, 0, False))


@case
def two_at_once():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    with (home / "world").open("a") as f:
        f.write("stop made\n")
    p = subprocess.Popen([link(home), "update"], env=home_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait_for((home / "world.stopped").exists, "the first one")
    other = package(home, "0.2.0")
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for out, err, code in pool.map(lambda a: run(home, a[0], program=a[1]), (("update", link(home)), ("uninstall", link(home)), ("install", other))):
            equal(code, 255)
            has(err, "another bssh is installing something at this moment")
    n = len(hub.front.asked)
    equal((run(home, "update", "--behind", program=link(home)), len(hub.front.asked)), (("", "", 0), n))
    p.kill()
    p.wait()
    world(hub, home)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda _: update(home), range(6)))
    equal(counts(home), "0.2.0")
    for err, code in results:
        equal((code == 0 and ("is installed and counts" in err or "is the newest" in err or "in the meantime" in err)) or (code == 255 and "another bssh is installing" in err), True, err)
    equal([v for v in versions(home) if v.startswith(".")], [])


@case
def an_update_that_comes_too_late():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    with (home / "world").open("a") as f:
        f.write("stop got\n")
    p = subprocess.Popen([link(home), "update"], env=home_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    wait_for((home / "world.stopped").exists, "the first one")
    has(run(home, "install", program=package(home, "0.3.0"))[1], "0.3.0 is installed")
    world(hub, home)
    has(p.communicate(timeout=30)[1], "another bssh has installed bssh 0.3.0")
    equal((p.returncode, counts(home)), (0, "0.3.0"))


@case
def nothing_comes_into_an_uninstall():
    hub = Hub().publish("0.2.0")
    home = bare(world(hub), "0.1.0")
    program = share(home) / "versions" / "0.1.0" / "bssh"
    before = (home / "world").read_text()
    (home / "world").write_text(before + "stop unlinked\n")
    p = subprocess.Popen([program, "uninstall"], env=home_env(home), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    wait_for((home / "world.stopped").exists, "the uninstall")
    # The link is gone, and the rest is about to. Others have a world without the stop.
    (home / "world2").write_text(before)
    env = home_env(home, BSSH_TEST_UPDATE=str(home / "world2"))
    others = [subprocess.Popen(a, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) for a in ([program, "update"], [package(home, "0.3.0"), "install"])]
    said = [(o.communicate(timeout=40)[1], o.returncode) for o in others]
    for err, code in said:
        equal(code, 255, err)
        has(err, "another bssh is installing something at this moment")
    (home / "world").write_text(before)
    has(p.communicate(timeout=30)[1], "bssh is removed")
    equal((p.returncode, share(home).exists(), os.path.lexists(link(home))), (0, False, False))


# --- the bssh that people get ---


@case
def the_real_one_knows_nothing_of_this():
    home = world(Hub())
    # With a key it would ask the real place.
    if not real_keys():
        out, err, code = run(home, "update")
        equal(code, 255)
        has(err, "built without a key", "https://github.com/fkeil/betterssh/releases")
    text = pathlib.Path(bssh).read_bytes()
    for word in (b"BSSH_TEST_UPDATE", b"BSSH-TRIED", public["one"].encode(), b"latest/download"):
        equal(word in text, word == b"latest/download", word)
    equal(b"BSSH_TEST_UPDATE" in pathlib.Path(tried).read_bytes(), True, "this test")
    sh(root / "release" / "version.sh", "--check")


def real_keys():
    return [k for k in re.findall(r'"([^"]*)"', re.search(r"pub const KEYS.*", (root / "client/update/keys.blood").read_text())[0]) if k]


@case
def one_of_a_package_changes_nothing():
    """As release/deb.sh puts it into /usr: whoever starts it hears what to do, and its files stay as they are."""
    hub = Hub().publish("0.1.0")
    home = world(hub)
    place, command = home / "usr" / "lib" / "bssh", home / "usr" / "bin" / "bssh"
    package(home, "0.1.0").parent.rename(home / "unpacked")
    place.parent.mkdir(parents=True)
    (home / "unpacked").rename(place)
    shutil.copy(root / "release" / "deb" / "bssh" / "packaged", place / "packaged")
    command.parent.mkdir()
    command.symlink_to("../lib/bssh/bssh")
    was = {p.name: (p.stat().st_mtime_ns, p.stat().st_ino) for p in place.iterdir()}

    def say(*args, code):
        out, err, got = run(home, *args, program=command)
        equal((out, got), ("", code), err)
        return err
    has(say("update", code=0), "bssh 0.1.0 is the newest there is")
    hub.publish("0.2.0")
    for args in (("update",), ("update", "--check")):
        err = say(*args, code=1)
        has(err, "there is bssh 0.2.0", "sudo apt install ./bssh_amd64.deb", "https://github.com/fkeil/betterssh/releases")
        equal("bssh install" in err, False, err)
    has(say("install", code=255), "is installed already", "./bssh install")
    has(say("uninstall", code=255), "sudo apt remove bssh")
    # With an installed one beside it each speaks for itself, and that of the package is removed by nobody else.
    install(home, "0.2.0")
    has(say("update", code=1), "there is bssh 0.2.0", "this is 0.1.0", "sudo apt install")
    equal(counts(home), "0.2.0")
    has(say("uninstall", code=0), "bssh is removed")
    equal(link(home).is_symlink(), False)
    # Neither does it look by itself.
    asked = len(hub.front.asked)
    say("update", "--behind", code=0)
    equal(len(hub.front.asked), asked)
    equal({p.name: (p.stat().st_mtime_ns, p.stat().st_ino) for p in place.iterdir()}, was)


@case
def what_make_sh_makes_is_what_a_bssh_takes():
    repo = dir / "a repository"
    for name in ("release/make.sh", "release/version.sh", "release/deb.sh", "release/winget.sh", *(str(p.relative_to(root)) for d in ("deb", "winget") for p in (root / "release" / d).rglob("*") if p.is_file()),
                 "server/install/bssh.service", "LICENSE", "NOTICE", "THIRD-PARTY.txt", "client/update/keys.blood", "client/update/version.blood", "client/package.blood", "ksm/Cargo.toml", "ksm/Cargo.lock", ".gitignore"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(root / name, repo / name)
    git = lambda *a: sh("git", "-C", repo, "-c", "user.name=x", "-c", "user.email=x@localhost", "-c", "commit.gpgsign=false", *a, env={"PATH": os.environ["PATH"], "HOME": str(dir), "GIT_CONFIG_NOSYSTEM": "1"})
    sh(repo / "release" / "version.sh", "0.2.0")
    keys = repo / "client/update/keys.blood"
    # It begins without the project's own key.
    keys.write_text(re.sub(r"(pub const KEYS.* = ).*", r'\1["", ""]', keys.read_text()))
    empty = keys.read_text()
    git("init", "-q")

    def commit():
        git("add", "-A")
        git("commit", "-q", "-m", "x", "--allow-empty")
        return git("log", "-1", "--format=%h of %cs").strip()

    def build(of, knows=public["one"], version="0.2.0", more="", without=None, debs=False):
        """Packages with the names and the texts of real ones, and scripts for programs."""
        here = f"# {knows} {more}"
        windows = f"MZ {here}".encode() + "ProductVersion\0\0".encode("utf-16-le") + f"{version}\0".encode("utf-16-le")
        shutil.rmtree(repo / "out", ignore_errors=True)
        for name, program, files in (("bssh-linux-x86_64", f'#!/bin/sh\n{here}\necho "bssh {version}" >&2\n'.encode(), ("bssh", "bssh-ksm", "bssh-server", "version.txt", *LICENCES)),
                *((f"bssh-windows-{a}", windows, ("bssh.exe", "bssh-ksm.exe", "vcruntime140.dll", "README.txt", "check.cmd", "check/version.txt", *LICENCES)) for a in ("x86_64", "arm64"))):
            to = repo / "out" / name
            (to / "check").mkdir(parents=True)
            for f in files:
                if f != without:
                    (to / f).write_bytes(program if f in ("bssh", "bssh.exe") else f"bssh package {of}\n".encode() if f.endswith("version.txt") else f"{name} {f}".encode())
                    (to / f).chmod(0o755)
            shutil.make_archive(str(to), "gztar" if "linux" in name else "zip", repo / "out", name)
        if debs:
            sh(repo / "release" / "deb.sh", repo / "out" / "bssh-linux-x86_64", repo / "out")

    def make(why=None, key="one", *args):
        p = subprocess.run([repo / "release" / "make.sh", *args, dir / f"{key}.pem" if isinstance(key, str) else key], capture_output=True, text=True, timeout=30, cwd="/")
        if why:
            has(p.stderr, why)
            equal((p.returncode != 0, (repo / "out" / "release-0.2.0" / LIST).exists()), (True, False), p.stderr)
        else:
            equal(p.returncode, 0, p.stderr)
        return p.stdout

    build(commit())
    equal(make(None, "one", "--public"), public["one"] + "\n")
    make("is not in client/update/keys.blood")
    keys.write_text(empty.replace('= ["', f'= ["{public["one"]}', 1))
    make("changes that are in no commit")
    now = commit()
    make("is not of this commit")
    build(f"{now}, changed")
    make("built with changes")
    for more, why in (({"knows": ""}, "does not know the public key"), ({"more": "BSSH_TEST_UPDATE"}, "is that of the tests"), ({"version": "0.1.0"}, "says that it is 0.1.0, and not 0.2.0"), ({"without": "bssh-ksm"}, "has no bssh-ksm"), ({"without": "bssh-ksm.exe"}, "has no bssh-ksm.exe")):
        build(now, **more)
        make(why)
    build(now)
    (repo / "out" / "bssh-windows-arm64.zip").unlink()
    make("windows-arm64.zip is not there")
    for f in DEBS:
        build(now, debs=True)
        (repo / "out" / f).unlink()
        make(f"{f} is not there")
    # Of other programs than those in the archive.
    build(now, more="older", debs=True)
    kept = (repo / "out" / DEBS[0]).read_bytes()
    build(now, debs=True)
    (repo / "out" / DEBS[0]).write_bytes(kept)
    make("bssh_amd64.deb is not made of")
    build(now, debs=True)
    make("is not in client/update/keys.blood", "two")
    sh("openssl", "genpkey", "-algorithm", "rsa", "-out", dir / "rsa.pem")
    make("is no Ed25519 key", "rsa")
    make("is no private key", dir / "certs" / "ca.pem")
    for mode in (0o640, 0o604):
        (dir / "two.pem").chmod(mode)
        make("Others can read", "two")
    (dir / "two.pem").chmod(0o600)
    shutil.copy(dir / "one.pem", repo / "out" / "one.pem")
    make("lies in the repository", repo / "out" / "one.pem")
    has(make(), "ok: out/release-0.2.0 is bssh 0.2.0", f"with the tag v0.2.0 on the commit {now.split()[0]}")
    made = repo / "out" / "release-0.2.0"
    equal(sorted(p.name for p in made.iterdir()), sorted(["bssh-linux-x86_64.pack", "bssh-linux-x86_64.tar.gz", *DEBS, LIST, "bssh-windows-arm64.pack", "bssh-windows-arm64.zip", "bssh-windows-x86_64.pack", "bssh-windows-x86_64.zip"]))
    # What winget gets is beside the release.
    texts = {p.name: p.read_text() for p in (repo / "out" / "winget-0.2.0").iterdir()}
    equal(sorted(texts), ["BetterSSH.bssh.installer.yaml", "BetterSSH.bssh.locale.en-US.yaml", "BetterSSH.bssh.yaml"])
    for text in texts.values():
        has(text, "PackageIdentifier: BetterSSH.bssh\nPackageVersion: 0.2.0\n")
    for a in ("x86_64", "arm64"):
        has(texts["BetterSSH.bssh.installer.yaml"], f"/releases/download/v0.2.0/bssh-windows-{a}.zip\n  InstallerSha256: {hashlib.sha256((made / f'bssh-windows-{a}.zip').read_bytes()).hexdigest().upper()}\n")
    hub = Hub()
    hub.latest, hub.files = "0.2.0", {f"/download/v0.2.0/{p.name}": p.read_bytes() for p in made.iterdir()}
    home = bare(world(hub), "0.1.0")
    err, code = update(home)
    equal((code, counts(home)), (0, "0.2.0"), err)
    # What docs/install.md tells people to enter who want to check the first download themselves.
    text = (root / "docs" / "install.md").read_text()
    commands = re.search(r"```\n(printf [^`]*)```", text)[1]
    has(commands, real_keys()[0], "bssh-linux-x86_64.tar.gz")

    def check(key="one", change=None):
        there = pathlib.Path(tempfile.mkdtemp(dir=dir))
        for name in (LIST, "bssh-linux-x86_64.tar.gz"):
            shutil.copy(made / name, there / name)
        if change:
            (there / change).write_bytes((there / change).read_bytes().replace(b"0.2.0", b"0.3.0") if change == LIST else b"x")
        p = subprocess.run(["bash", "-c", commands.replace(real_keys()[0], public[key])], cwd=there, capture_output=True, text=True)
        return "Signature Verified Successfully" in p.stdout, p.stdout.splitlines()[-1].startswith("download ") if p.stdout else False
    equal((check(), check("two"), check(change=LIST), check(change="bssh-linux-x86_64.tar.gz")), ((True, True), (False, True), (False, True), (True, False)))
    equal(sorted(l.split()[3] for l in (made / LIST).read_text().splitlines() if l.startswith("download ")), sorted(["bssh-linux-x86_64.tar.gz", *DEBS, "bssh-windows-arm64.zip", "bssh-windows-x86_64.zip"]))
    equal(sorted((p.name, p.read_bytes()[:20]) for p in (share(home) / "versions" / "0.2.0").iterdir() if p.name != "bssh"), sorted((n, f"bssh-linux-x86_64 {n}".encode()[:20]) for n in ("bssh-ksm", *LICENCES)))


DEBS = ("bssh_amd64.deb", "bssh-server_amd64.deb")
public = {}


def setup():
    vs.certificates(dir / "certs")
    for key in ("one", "two"):
        sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", dir / f"{key}.pem")
        public[key] = base64.b64encode(subprocess.run(["openssl", "pkey", "-in", dir / f"{key}.pem", "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout[-32:]).decode()
    if os.environ.get("BUILT") != "yes":
        subprocess.run(["blood", "build", "bssh.tried.main", "--dev", "-o", tried], check=True, cwd=root, env=blood, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main(setup)
