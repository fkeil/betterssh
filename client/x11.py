#!/usr/bin/env python3
"""Graphical programs of the server on this computer's display: client/x11.py [PATTERN]

Against the installed sshd and this repository's bssh-server. No display of the user's is ever asked: the client has a DISPLAY of the test's own,
which is a program here that speaks the first message of X11 and then says back what it gets, or an Xvfb with a file of cookies of its own, if
that is installed. See rig.py and docs/protocol.md section 6.8."""
import x11parts as x
from x11parts import *

# --- the way through ---


# No two cases get the same number, and two runs at a time hardly ever.
numbers = itertools.count(100 + os.getpid() % 90 * 10)


def xvfb(n=None):
    """A real X server with a file of cookies of its own: its number, the program, the file, and the cookie. `n`: that one again."""
    for n in itertools.islice(numbers, 50) if n is None else [n]:
        file = dir / f"xauth-of-xvfb{n}"
        if os.path.exists(f"/tmp/.X11-unix/X{n}") or os.path.exists(f"/tmp/.X{n}-lock"):
            continue
        file.unlink(missing_ok=True)
        real = os.urandom(16).hex()
        sh(XAUTH, "-q", "-f", file, "add", f":{n}", ".", real)
        # Without -noreset it forgets what it promised when its last client leaves.
        p = start(f"xvfb{n}", ["Xvfb", f":{n}", "-auth", file, "-nolisten", "tcp", "-noreset", "-screen", "0", "640x480x24"])
        wait_for(lambda: os.path.exists(f"/tmp/.X11-unix/X{n}") or p.poll() is not None, "Xvfb")
        if p.poll() is None:
            return n, p, file, real
    raise Wrong("no Xvfb")


def without(*programs):
    missing = [p for p in programs if not shutil.which(p)]
    if missing:
        print(f"     without {' and '.join(missing)}: left out")
    return bool(missing)


@case
def a_real_x_server():
    if without("Xvfb", "xdpyinfo"):
        return
    n, p, file, real = xvfb()
    env = {"DISPLAY": f":{n}", "XAUTHORITY": str(file)}
    ask = "xdpyinfo | grep -E 'dimensions|SECURITY'; echo $DISPLAY; " + XAUTH + " list"
    for kind, port in servers():
        home = new_home([port])
        for option, secure in (("-X", 0), ("-Y", 1)):
            out, err, code = run(home, option, "-p", port, AT, ask, env=env)
            equal((code, "640x480" in out, out.count("SECURITY"), "localhost:" in out, real in out), (0, True, secure, True, False), f"{kind} {option}\n{out}{err}")
            equal([l for l in err.split("\n") if l and "does not exist" not in l], [], f"{kind} {option}")
    for way, port in ((x.plain, x.good), (x.good, x.plain)):
        out, err, code = run(new_home([port, way]), "-Y", "-J", f"{AT}:{way}", "-p", port, AT, ask, env=env)
        equal((code, "640x480" in out), (0, True), f"behind a jump host\n{out}{err}")
    # What was made for that is gone.
    equal([f for f in os.listdir(dir / "tmp") if f.startswith("bssh-x11")], [], "left behind")


@case
def a_display_that_begins_anew():
    """Many desktops let their user's programs in without a cookie, and bssh is one. An X server that was started again does not know the cookie of the untrusted
    session any more. A program of the server that comes then must not get in as one of the user's."""
    if without("Xvfb", "xdpyinfo", "xhost"):
        return
    n, p, file, real = xvfb()
    env = {"DISPLAY": f":{n}", "XAUTHORITY": str(file)}
    open_to_me = lambda: subprocess.run(["xhost", f"+si:localuser:{me}"], env=home_env(dir, **env), check=True, capture_output=True)
    open_to_me()
    # SECURITY is in the list for trusted programs only.
    ask = "xdpyinfo >/dev/null 2>&1 && echo limited:$(xdpyinfo | grep -c dimensions):$(xdpyinfo | grep -c SECURITY) || echo no dis''play"
    t = Terminal(new_home([x.good]), "-X", "-p", x.good, AT, env=TERM | env, size=(30, 110)).expect("$ ")
    t.send(ask + "\r").expect("limited:1:0").expect("$ ")
    p.kill()
    p.wait()
    for left in (f"/tmp/.X11-unix/X{n}", f"/tmp/.X{n}-lock"):
        pathlib.Path(left).unlink(missing_ok=True)
    xvfb(n)
    open_to_me()
    t.send(ask + "\r").expect("X11 is off now").expect("no display").send("exit\r").end(0)


@case
def the_cookie_of_a_session_ends_with_it():
    """The display keeps an untrusted cookie while somebody is there with it, which is bssh, and forgets it soon after that. Here after one second, not sixty."""
    if without("Xvfb", "xdpyinfo"):
        return
    n, p, file, real = xvfb()
    fake, made = dir / "xauth-with-a-second", dir / "made-cookie"
    fake.write_text(f'#!/bin/sh\ncase "$3" in generate) [ "$7 $8" = "timeout 60" ] || exit 1; {XAUTH} -q "$1" "$2" "$3" "$4" "$5" "$6" "$7" 1; r=$?; cp "$2" {made}; exit $r;; esac\nexec {XAUTH} "$@"\n')
    fake.chmod(0o755)
    ask = "xdpyinfo | grep -c dimensions"
    out, err, code = run(new_home([x.good]), "-X", "-oForwardX11Timeout=0", f"-oXAuthLocation={fake}", "-p", x.good, AT, f"{ask}; sleep 4; {ask}", env={"DISPLAY": f":{n}", "XAUTHORITY": str(file)})
    equal((out, code), ("1\n1\n", 0), err)
    at_display = lambda: subprocess.run(["xdpyinfo"], env=home_env(dir, DISPLAY=f":{n}", XAUTHORITY=str(made)), capture_output=True).returncode
    # This one asks too seldom to keep it alive.
    time.sleep(3)
    equal(at_display(), 1, "somebody with the cookie of a session that is over")


@case
def a_program_that_takes_its_time():
    """The time for the first message begins when the program comes, also when nothing has happened for longer than that."""
    ask = f"{program('slow', 0.3)}; sleep 11; {program('slow', 0.3)}; {program('slow', 0.3)}"
    def one(kind, port, options):
        home, d = new_home([port]), Display()
        more = [] if options is None else [*options, "-o", f"UserKnownHostsFile={home}/.ssh/known_hosts", "-i", home / ".ssh/id_ed25519"]
        out, err, code = run(home, *more, "-Y", "-p", port, AT, ask, env=d.env(), timeout=40, program=None if options is None else "ssh")
        equal((out, code), ("b'slow'\n" * 3, 0), f"{kind}\n{err}")
        equal("wrong authentication" in err or "turned away" in err, False, f"{kind}\n{err}")

    with concurrent.futures.ThreadPoolExecutor() as pool:
        list(pool.map(lambda a: one(*a), (("bssh", x.good, None), ("bssh and sshd", x.plain, None), ("ssh", x.good, ["-F", "none", "-v"]))))


@case
def the_real_cookie_stays_here():
    for kind, port in servers():
        d = Display()
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, program("talk") + f"; {XAUTH} list", env=d.env())
        equal((out.split("\n")[:2], code), (["ping b''"] * 2, 0), f"{kind}\n{out}{err}")
        equal(d.hellos, [("<", NAME, d.real), (">", NAME, d.real)], kind)
        equal(d.real.hex() in out, False, "the real cookie")
        # A display that needs none.
        d = Display(cookie=False)
        equal(run(new_home([port]), "-Y", "-p", port, AT, program("talk"), env=d.env())[0], "ping b''\n" * 2, kind)
        equal([h[1:] for h in d.hellos], [(b"", b"")] * 2, kind)


@case
def who_does_not_have_the_cookie():
    for kind, port in servers():
        d = Display()
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, program("attack"), env=d.env(), timeout=60)
        lines = out.strip().split("\n")
        equal((lines[-1], code), ("slow", 0), f"{kind}\n{out}{err}")
        equal((len(lines), {l.split(": ")[1] for l in lines[:-1]}), (10, {"b''"}), f"{kind}\n{out}")
        equal((len(d.count), d.hellos), (1, [("<", NAME, d.real)]), f"{kind}: what the display saw")
        equal(err.count("wrong authentication"), 1, f"{kind}\n{err}")


@case
def who_only_holds_the_places():
    """Another account of the server needs no more than the number of the port to connect as often as it likes."""
    # Also 400 within one time there and back, when most of those that made room are not closed yet.
    for (kind, port), n in itertools.product(servers(), (70, 400)):
        d = Display()
        port = port if n == 70 else Net(port, delay=0.05).port
        hold = f"python3 {dir}/program.py hold {n} 60 >{dir}/held-{port}-{n} & until grep -q held {dir}/held-{port}-{n}; do sleep 0.05; done; {program('talk')}; {program('many', 32)}; kill $!"
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, hold, env=d.env(), timeout=40)
        equal((out, code), ("ping b''\n" * 2 + "32 32\n", 0), f"{kind} {n}\n{err}")
        # At an ordinary server 70 have room.
        equal(err.count("wrong authentication"), 0 if (kind, n) == ("sshd", 70) else 1, f"{kind}\n{err}")
        equal(len(d.hellos), 34, f"{kind}: what the display saw")


@case
def many_strangers_come_before_a_program_has_said_who_it_is():
    """At an ordinary server, where everybody gets to bssh's own gate."""
    d = Display()
    out, err, code = run(new_home([x.plain]), "-Y", "-p", x.plain, AT, program("among", 100), env=d.env(), timeout=40)
    equal((out, code), ("b'here'\n", 0), err)


@case
def as_many_as_there_may_be():
    for kind, port in servers():
        d = Display()
        n = 40 if kind == "bssh-server" else 32
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, program("many", n), env=d.env(), timeout=40)
        equal((out, code), (f"32 {n}\n", 0), f"{kind}\n{err}")


@case
def the_installed_ssh():
    """The same server for a client that is not bssh."""
    port = x.own_server()
    home = new_home([port])
    ssh = lambda *o, env, **more: run(home, "-F", "none", "-o", f"UserKnownHostsFile={home}/.ssh/known_hosts", "-i", home / ".ssh/id_ed25519", "-p", port, *o, env=env, program="ssh", timeout=40, **more)
    d = Display()
    out, err, code = ssh("-Y", AT, program("talk") + "; " + program("many", 40) + "; echo $DISPLAY", env=d.env())
    lines = out.split("\n")
    equal((lines[:3], code, d.hellos[0]), (["ping b''", "ping b''", "32 40"], 0, ("<", NAME, d.real)), err)
    # Its port ends with the program.
    number = int(lines[3].split(":")[1].split(".")[0])
    wait_for(lambda: not listens(6000 + number), "the end of the port")
    # Two sessions in one connection have a display each, and what the one has is not for the other.
    with contextlib.ExitStack() as after:
        control = ["-o", f"ControlPath={home}/c", "-o", "ControlMaster=auto"]
        first = subprocess.Popen(["ssh", "-F", "none", "-o", f"UserKnownHostsFile={home}/.ssh/known_hosts", "-i", f"{home}/.ssh/id_ed25519", "-p", str(port), *control, "-Y", AT, "echo $DISPLAY; cat"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=home_env(home, **d.env()), start_new_session=True)
        after.callback(first.kill)
        name = first.stdout.readline().decode()
        out, err, code = ssh(*control, "-Y", AT, "echo $DISPLAY; " + program("talk"), env=d.env())
        equal((code, out.split("\n")[1:3], out.split("\n")[0] + "\n" != name, name.startswith("localhost:")), (0, ["ping b''"] * 2, True, True), f"{name}{out}{err}")
        equal(ssh(*control, AT, "echo d=$DISPLAY", env=d.env())[0], "d=\n", "a session that did not ask")
        first.stdin.close()
        equal(first.wait(10), 0)
    # Why not, is in a message that ssh shows with -v.
    port = real_server()[0]
    home = new_home([port])
    out, err, code = ssh("-v", "-Y", AT, "echo d=$DISPLAY; exit 3", env=d.env())
    equal((out, code), ("d=\n", 3))
    has(err, 'the line "X11Forwarding yes" is missing')


# --- when it is off ---


@case
def off():
    d = Display(closed=True)
    for kind, port in servers():
        home = new_home([port])
        ask = lambda *o, env={}: run(home, *o, "-p", port, AT, "echo d=$DISPLAY; exit 3", env=env)
        equal(ask(env=d.env()), ("d=\n", "", 3), "by default")
        equal(ask("-X", "-x", env=d.env()), ("d=\n", "", 3))
        out, err, code = ask("-X")
        equal((out, code), ("d=\n", 3))
        has(err, "X11 is off: DISPLAY is not set here")
        # A line in a file is for all the places that it is used from.
        equal(ask("-oForwardX11=no", "-oForwardX11Trusted=yes"), ("d=\n", "", 3))
        out, err, code = ask("-Y", env=d.env(DISPLAY=":0;id") | {"DISPLAY": ":0;id"})
        equal((out, code), ("d=\n", 3))
        has(err, 'X11 is off: bssh cannot read DISPLAY ":0;id"')
        # This display has no untrusted access. Then there is none, and nobody makes it a trusted one.
        out, err, code = ask("-X", env=d.env())
        equal((out, code), ("d=\n", 3), err)
        has(err, "X11 is off: this display gives no untrusted access", "-Y asks for that")
        # An xauth that had to be stopped leaves its locks beside the file. bssh takes them away.
        stopped = dir / "stopped-xauth"
        stopped.write_text('#!/bin/sh\ntouch "$2" "$2-c" "$2-l"\nexit 1\n')
        stopped.chmod(0o755)
        # (In a place of its own, as the other cases have such directories at the same time.)
        own = dir / f"tmp-{port}"
        own.mkdir(exist_ok=True)
        out, err, code = ask("-X", f"-oXAuthLocation={stopped}", env=d.env() | {"TMPDIR": str(own)})
        equal((out, code, list(own.iterdir())), ("d=\n", 3, []), err)
        has(err, "xauth failed")
        # Nobody is at the display.
        out, err, code = run(home, "-Y", "-p", port, AT, program("stay"), env={"DISPLAY": f"{AT}:{free_port() - 6000}"})
        equal((out, code), ("\nended\n", 0), err)
        has(err, "the display here does not answer")
    # A display whose queue is full, which would hold up whoever waits for it.
    full = f"{dir}/full:0"
    with socket.socket(socket.AF_UNIX) as l, contextlib.ExitStack() as after:
        l.bind(full)
        l.listen(0)
        for _ in range(3):
            c = after.enter_context(socket.socket(socket.AF_UNIX))
            c.setblocking(False)
            with contextlib.suppress(BlockingIOError):
                c.connect(full)
        out, err, code = run(home, "-Y", "-p", port, AT, program("stay"), env={"DISPLAY": full}, timeout=20)
        equal((out, code), ("\nended\n", 0), err)
        has(err, "the display here does not answer")


@case
def the_server_says_no():
    d = Display()
    key = (dir / "user-ed25519.pub").read_text()
    for port, words in ((sshd("nox11", "X11Forwarding no"), ('refused it', "X11Forwarding yes")), (real_server()[0], ('with the line "X11Forwarding yes"',)),
                        (real_server("X11Forwarding yes\nXAuthLocation none\n")[0], ("has no xauth",)), (with_port_file("oldnative", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", "x11=no"]), ("too old",))):
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, "echo d=$DISPLAY; exit 3", env=d.env())
        equal((out, code), ("d=\n", 3), err)
        has(err, "X11 is off: ", *words)
    port, there = real_server("X11Forwarding yes\n")
    for line, shown in (("restrict ", False), ("no-X11-forwarding ", False), ("restrict,X11-forwarding ", True)):
        (there / "authorized").write_text(line + key)
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, "echo d=$DISPLAY; exit 3", env=d.env())
        equal((out.startswith("d=localhost:"), code, "the line of your key" in err), (shown, 3, not shown), f"{line}\n{out}{err}")
    (there / "authorized").write_text(f'command="{program("talk")}" {key}')
    equal(run(new_home([port]), "-Y", "-p", port, AT, "true", env=d.env())[0], "ping b''\n" * 2, "a forced command")


@case
def a_server_that_opens_what_nobody_asked_for():
    d = Display()
    for bad in ("x11", "x11-early", "x11-many", "x11-other", "x11-again"):
        port = with_port_file(f"native{bad}", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", f"bad={bad}"])
        for option in ("-Y", "-x"):
            if (bad, option) != ("x11", "-x") and option == "-x":
                continue
            out, err, code = run(new_home([port]), option, "-p", port, AT, "true", env=d.env())
            equal((out, code), ("", 255), f"{bad}\n{err}")
            has(err, "the server broke the rules of the protocol")
    equal(d.hellos, [], "what the display saw")


@case
def where_it_is_written():
    d = Display()
    port = x.good
    for file, options, want in (("version = 1\nx11 = \"trusted\"\n", [], True), ("version = 1\nx11 = \"trusted\"\n", ["-x"], False), (f'version = 1\nx11 = "trusted"\n[host.box]\naddress = "{AT}"\nport = {port}\nx11 = false\n', [], False),
                                (f'version = 1\n[host.box]\naddress = "{AT}"\nport = {port}\nx11 = false\n', ["-Y"], True), ("version = 1\n", ["-oForwardX11=yes", "-oForwardX11Trusted=yes"], True)):
        home = new_home([port])
        for d1 in (home / ".config", home / ".config/bssh"):
            d1.mkdir(mode=0o700)
        (home / ".config/bssh/hosts.toml").write_text(file)
        (home / ".config/bssh/hosts.toml").chmod(0o600)
        out, err, code = run(home, *options, "-p", port, AT, "echo d=$DISPLAY", env=d.env())
        equal((out.startswith("d=localhost:"), code, err if not want else ""), (want, 0, ""), f"{file} {options}\n{out}{err}")
    home = new_home([port], config="ForwardX11 yes\nForwardX11Trusted yes\n")
    has(run(home, "-p", port, AT, "echo d=$DISPLAY", env=d.env())[0], "d=localhost:")
    # A word that bssh does not know, or a line that it cannot read, is less than what ssh_config says and never more.
    for line in ('x11 = "no"', 'x11 = "untrusted"', "x11 = 0", 'x11 = "trusted'):
        (home / ".config/bssh").mkdir(mode=0o700, parents=True, exist_ok=True)
        (home / ".config").chmod(0o700)
        (home / ".config/bssh/hosts.toml").write_text(f"version = 1\n{line}\n")
        (home / ".config/bssh/hosts.toml").chmod(0o600)
        out, err, code = run(home, "-p", port, AT, "echo d=$DISPLAY", env=d.env())
        equal((out, code), ("d=\n", 0), f"{line}\n{err}")
        has(err, "hosts.toml")
    # The same for a file that is there and is not used. The command line counts all the same.
    for mode, at, there, options, want in ((0o660, 0o700, True, [], "d=\n"), (0o000, 0o700, True, [], "d=\n"), (0o600, 0o777, True, [], "d=\n"), (0o660, 0o700, True, ["-Y", "-C"], "d=localhost:"), (0o600, 0o777, False, [], "d=localhost:")):
        home = new_home([port], config="ForwardX11 yes\nForwardX11Trusted yes\nCompression yes\n")
        (home / ".config/bssh").mkdir(mode=0o700, parents=True)
        (home / ".config").chmod(0o700)
        if there:
            (home / ".config/bssh/hosts.toml").write_text("version = 1\nx11 = false\ncompression = false\n")
            (home / ".config/bssh/hosts.toml").chmod(mode)
        (home / ".config/bssh").chmod(at)
        out, err, code = run(home, *options, "-p", port, AT, "echo d=$DISPLAY", env=d.env())
        if there:
            (home / ".config/bssh/hosts.toml").chmod(0o600)  # For who looks for secrets at the end.
        equal((out.startswith(want), code), (True, 0), f"{mode:o} {at:o} {options}\n{out}{err}")
        for word in ("X11", "compression"):
            equal(f"{word} is off: " in err, want == "d=\n", f"{mode:o} {at:o} {options}\n{err}")
    # -X that is not what it says.
    for config, file, options, said in (("ForwardX11Trusted yes\n", "", ["-X"], "ForwardX11Trusted is yes in ssh_config"), ("", 'x11 = "trusted"\n', ["-X"], 'hosts.toml says x11 = "trusted"'),
                                        ("ForwardX11Trusted yes\n", "", ["-Y"], None), ("", "", ["-X", "-oForwardX11Trusted=yes"], "after -o"), ("ForwardX11Trusted yes\n", "", ["-oForwardX11=yes"], None)):
        home = new_home([port], config=config)
        (home / ".config/bssh").mkdir(mode=0o700, parents=True)
        (home / ".config").chmod(0o700)
        (home / ".config/bssh/hosts.toml").write_text(f"version = 1\n{file}")
        (home / ".config/bssh/hosts.toml").chmod(0o600)
        out, err, code = run(home, *options, "-p", port, AT, program("talk"), env=d.env())
        equal((out, err == ""), ("ping b''\n" * 2, said is None), f"{config}{file}{options}\n{err}")
        has(err, *(["-X gives full access here", said] if said else []))
    # The clipboard of Windows is for the display that bssh brings along there. Here it is the user's own.
    for option, file, count in (("--x11-clipboard", "", 1), ("--no-x11-clipboard", "x11_clipboard = true\n", 0), ("--", "x11_clipboard = true\n", 1), ("--", "", 0)):
        (home / ".config/bssh/hosts.toml").write_text(f"version = 1\n{file}")
        err = run(home, *([] if option == "--" else [option]), "-v", "-Y", "-p", port, AT, "true", env=d.env())[1]
        equal(err.count("x11_clipboard has no effect here"), count, f"{option} {file}\n{err}")
    home = new_home([port], config="ForwardX11 yes\nForwardX11Trusted yes\n")
    # For all the computers where there is no display, that file says nothing.
    equal(run(home, "-p", port, AT, "echo d=$DISPLAY"), ("d=\n", "", 0))
    for word in ("sessions", "attach"):
        has(run(home, word, "-X", "-p", port, AT)[1], "-X means nothing here")


@case
def an_untrusted_display_closes():
    """The cookie of an untrusted display comes from a program that stands for xauth here."""
    d = Display(limited=True)
    fake = dir / "xauth-that-gives"
    fake.write_text(f'#!/bin/sh\necho "$@" >>{dir}/xauth-asked\ncase "$3" in list) echo "x:0  MIT-MAGIC-COOKIE-1  {d.real.hex()}";; esac\n')
    fake.chmod(0o755)
    for kind, port in servers():
        t0 = time.time()
        out, err, code = run(new_home([port]), "-X", "-oForwardX11Timeout=5", f"-oXAuthLocation={fake}", "-p", port, AT, program("late", "5.5"), env=d.env(), timeout=40)
        equal((out, code), ("b'ping'\nb''\n", 0), f"{kind}\n{err}")
        equal(err.count("ForwardX11Timeout"), 1, err)
    said = (dir / "xauth-asked").read_text().split("\n")
    has(said[0], f"generate {d.name}.0 MIT-MAGIC-COOKIE-1 untrusted timeout 60")
    ask = lambda d, *words: run(new_home([x.good]), "-X", "-oForwardX11Timeout=0", f"-oXAuthLocation={fake}", "-p", x.good, AT, " ".join(words) or program("talk"), env=d.env(), timeout=40)
    equal(ask(d)[0], "ping b''\n" * 2)
    # The display begins anew and lets everybody in, and nobody tells bssh that its connection is over, as over a network. It gets no answer there then.
    d = Display(limited=True)
    fake.write_text(f'#!/bin/sh\ncase "$3" in list) echo "x:0  MIT-MAGIC-COOKIE-1  {d.real.hex()}";; esac\n')
    port = x.good
    t = Terminal(new_home([port]), "-X", f"-oXAuthLocation={fake}", "-p", port, AT, env=TERM | d.env()).expect("$ ")
    t.send(program("slow", 0) + "\r").expect("b'slow'").expect("$ ")
    d.deaf = True
    t.send(program("slow", 0) + "\r").expect("X11 is off now").expect("b''").send("exit\r").end(0)
    equal(len(d.hellos), 1, "what the display saw of the programs")
    # A display that takes the cookie and does not say that it limits anything.
    d = Display()
    fake.write_text(f'#!/bin/sh\ncase "$3" in list) echo "x:0  MIT-MAGIC-COOKIE-1  {d.real.hex()}";; esac\n')
    out, err, code = ask(d)
    has(err, "X11 is off: this display gives no untrusted access", "-Y asks for that")
    equal(len(d.hellos), 1, "what the display saw: only bssh itself")


# --- dropouts, leaving, coming back ---


@case
def a_resume_keeps_them():
    d = Display()
    net = Net(x.good)
    home = new_home([net.port])
    p = subprocess.Popen([bssh, "-Y", "-p", str(net.port), AT, program("bulk", str(80 << 20))], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home, **d.env()), cwd=home, start_new_session=True)
    started.append(p)
    equal(p.stdout.readline(), b"begun\n")
    for n in range(1, 4):
        time.sleep(0.1)
        net.cut()
        wait_for(lambda: len(net.count) > n, "the next connection", 20)
    out, err = p.communicate(timeout=60)
    equal((out, p.returncode, len(d.hellos)), (b"True\n", 0, 1), err.decode())


@case
def leaving_ends_them():
    d = Display()
    port = x.own_server()
    home = new_home([port])
    who = f"{me}@{AT}"
    t = Terminal(home, "-Y", "-p", port, who, env=TERM | d.env(), size=(30, 110)).expect("$ ")
    t.send(f"{program('stay')} & \r").expect("here")
    # The page says what is there.
    t.send("\x1ds").expect("X11").expect("trusted").expect("1 connected").send("q").expect("\x1b[?1049l")
    # Once, and what it costs; then it is done.
    t.send("\x1dd").expect("Graphical programs lose their windows here for good").expect("press Ctrl+] d again").send("\x1dd").expect("Detached.").end(0)
    wait_for(lambda: len(d.hellos) == 1, "the one connection")
    # The shell goes on, its DISPLAY leads nowhere, and nobody else can take that port.
    t = Terminal(home, "attach", "-p", port, who, env=TERM | d.env()).expect("ended")
    t.send(f"echo; {program('stay')}\r").expect("ended", 20)
    t.send("python3 -c 'import os,socket; n=int(os.environ[\"DISPLAY\"].split(\":\")[1].split(\".\")[0]); s=socket.socket(); print(\"ta\"+\"ken\", s.connect_ex((\"127.0.0.1\", 6000+n)))'\r").expect("taken 0")
    equal(len(d.hellos), 1, "what the display saw")
    t.send("exit\r").end(0)


@case
def taken_over():
    d = Display()
    port = x.own_server()
    home = new_home([port])
    who = f"{me}@{AT}"
    t = Terminal(home, "-Y", "-p", port, who, env=TERM | d.env()).expect("$ ").send(f"echo na''me; {program('stay')} &\r").expect("name").expect("here")
    out = run(home, "sessions", "-p", port, who)[0]
    name = out.split("\n")[1].split()[0]
    u = Terminal(home, "attach", "-p", port, who, name, env=TERM).expect("the windows of its graphical programs").expect("(yes/no)").send("yes\r").expect("ended")
    t.expect("goes on in another client", 20).end(255)
    u.send("\rexit\r").end(0)


@case
def a_moment_after_the_end():
    """The end of a program that has a window comes a little before that of its connection. That is not worth a word."""
    for kind, port in servers():
        d, said = Display(), dir / f"moment-{port}"
        out, err, code = run(new_home([port]), "-Y", "-p", port, AT, f"{program('stay')} >{said} 2>&1 & until grep -qs here {said}; do sleep 0.05; done; (sleep 0.4; kill $!) >/dev/null 2>&1 & echo over", env=d.env())
        equal((out, code, [l for l in err.split("\n") if l and "does not exist" not in l], len(d.hellos)), ("over\n", 0, [], 1), kind)


@case
def after_the_end_of_the_shell():
    """The client stays as long as a program does that has a window, as ssh does."""
    for kind, port in servers():
        d = Display()
        t = Terminal(new_home([port]), "-Y", "-p", port, AT, env=TERM | d.env()).expect("$ ")
        t.send(f"trap '' HUP; {program('stay')} >{dir}/stay-{port} 2>&1 & \r").expect("$ ")
        wait_for(lambda: d.hellos, "the program")
        t.send("exit\r").expect("bssh stays for them")
        equal(t.p.poll(), None, kind)
        t.p.send_signal(signal.SIGINT)
        t.end()
        # Somebody who only holds connections is not waited for, and is no program that is connected.
        t = Terminal(new_home([port]), "-Y", "-p", port, AT, env=TERM | d.env(), size=(30, 110)).expect("$ ")
        t.send(f"trap '' HUP; {program('hold', 5, 60)} >{dir}/held-{port} 2>&1 & \r").expect("$ ")
        held = dir / f"held-{port}"
        wait_for(lambda: held.exists() and "held" in held.read_text(), "who holds them")
        t.send("echo se''en\r").expect("seen")
        t.send("\x1ds").expect("X11").expect("trusted")
        t.send("q").expect("\x1b[?1049l")
        equal(b"1 connected" in t.out or b"5 connected" in t.out, False, kind)
        t.send("exit\r").end(0)


if not XAUTH:
    print("without xauth nothing of this can be tried: left out")
    sys.exit(0)
main(setup)
