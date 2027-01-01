#!/usr/bin/env python3
"""The remote desktop of the host (docs/cli.md section 18): client/desktop.py [PATTERN]

What stands for the desktop is a port that answers the first message of a viewer as a remote desktop does, and for the viewer a script
with FreeRDP's name that notes its arguments and says a word through the way that bssh opened. Every home here names the port of its
desktop in hosts.toml: without that a test has none, so that no rig ever asks what really listens at port 3389 of this computer. See rig.py,
focus.py and cockpit/window.py."""
from focus import *

cases.clear()  # Those of focus.py have their own run.

# The first message of a viewer, and the answer of a desktop to it: a connection confirm that chooses CredSSP.
HELLO = bytes([3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0])
CONFIRM = bytes.fromhex("030000130ed00000123400021f080002000000")
VIEWER = """#!/usr/bin/env python3
import os, select, socket, sys
here = os.path.dirname(os.path.abspath(__file__))
n = len([f for f in os.listdir(here) if f.startswith("started")])
host, port = [a for a in sys.argv if a.startswith("/v:")][0][3:].split(":")
with socket.create_connection((host, int(port))) as c:
    c.sendall(bytes.fromhex("%s"))
    answer = c.recv(100)
    c.sendall(b"a word from the viewer")
    word = c.recv(100)
    open(os.path.join(here, f"started{n}"), "w").write(repr((sys.argv[1:], answer.hex(), word, os.isatty(0))))
    # Until the test says so; or until the way is gone, or the test itself, so that none of these is ever left behind.
    while not os.path.exists(os.path.join(here, "stop")) and os.path.exists(here):
        if select.select([c], [], [], 0.05)[0] and not c.recv(100):
            break
""" % HELLO.hex()


def desktop(answer=CONFIRM):
    """Something at a port of the server's computer: it answers a viewer's first message with `answer` and says the rest back. Returns the port
    and what came first in each connection."""
    asked = []

    def serve(c, n):
        first = c.recv(100)
        asked.append(first)
        if answer is None:
            return time.sleep(30)
        c.sendall(answer)
        while data := c.recv(100):
            c.sendall(data.upper())

    return raw_server(serve)[0], asked


def home_with(port, at, more="", viewer="xfreerdp3"):
    """A home that knows the host `box` and where its desktop is. `viewer`: the name of the one that is installed there, or None.
    Returns it and the environment in which only that viewer can be found."""
    home = home_for(port)
    book = home / ".config" / "bssh" / "hosts.toml"
    book.parent.mkdir(parents=True, mode=0o700)
    write(book, f'[host.box]\naddress = "127.0.0.1"\nport = {port}\ndesktop_port = {at}\n{more}')
    book.chmod(0o600)
    # Nothing else is there, so that no viewer of this computer is ever started: only what the rig itself needs to start a terminal.
    programs = home / "programs"
    programs.mkdir()
    if WINDOWS:  # There the viewer is the one of the system, whatever the PATH is.
        return home, {}
    for name in ("setsid", "sh"):
        (programs / name).symlink_to(shutil.which(name))
    if viewer:
        (programs / viewer).write_text(VIEWER)
        (programs / viewer).chmod(0o700)
        (programs / "python3").symlink_to(sys.executable)
    return home, {"PATH": str(programs)}


def noted(home, n=0):
    """What the viewer noted when it was started for the n-th time: its arguments, the answer to its hello, the answer to its word, and
    whether it has a terminal."""
    file = home / "programs" / f"started{n}"
    wait_for(file.exists, "the viewer")
    return wait_for(lambda: file.read_text() and eval(file.read_text()), "what the viewer noted")


def said(w, text, what=None):
    """An answer of bssh in the shell, whatever the width breaks it into."""
    bare = lambda t: re.sub(r"\s+", "", t)  # A row ends where the window does, and a blank there is not on the screen.
    return w.until(lambda: bare(text) in bare(left(w)) or bare(text) in bare(w.screen.text()), what or text)


def way_of(w):
    """The port of this computer that bssh says the desktop is at."""
    said(w, " on this computer")
    return int(re.search(r"is at 127\.0\.0\.1:(\d+) on this computer", w.screen.text().replace("\n", ""))[1])


def calm(w):
    """The shell beside the panel is as without the question: a command, its output, a prompt, and no word of bssh's. Returns the panel."""
    beside(w.key("echo it is $((6 * 7))\r").until(lambda: "it is 42" in left(w), "the shell"))
    lines = lines_of(left(w))
    at = [i for i, x in enumerate(lines) if x.endswith("$ echo it is $((6 * 7))")]
    equal((len(at), lines[at[0] + 1 : -1], lines[-1].endswith("$"), "desktop" in left(w).lower()), (1, ["it is 42"], True, False), "the shell without a word about the desktop")
    return panel(w)


def closed(port):
    return wait_for(lambda: not listens(port), f"the end of the way at port {port}")


@case
def no_desktop_and_nobody_hears_of_it():
    port, _ = real_server()
    nothing = free_port()
    home, env = home_with(port, nothing)
    # The panel has no word about it, and the shell is as without the question.
    w = beside(Window(home, "--panel", "box", size=(30, 123), env=env))
    equal([x for x in ("Desktop", "remote desktop") if x in calm(w)], [], "the panel without a desktop")
    has(session_page(w), "Beside the shell")
    equal("Remote desktop" in w.screen.text(), False, "the page without a desktop")
    beside(w.key(ESC))
    # The key asks again, and says what the host said.
    said(w.key(MENU + "r"), f"[No remote desktop answers on box: nothing listens at port {nothing} there.]")
    equal(list((home / "programs").glob("started*")), [], "no viewer without a desktop")
    w.key("\rexit\r").end(0)


@case
def a_host_that_forwards_nothing():
    for port in (sshd("closed", "AllowTcpForwarding no"), real_server("AllowTcpForwarding no\n")[0]):
        at, asked = desktop()
        home, env = home_with(port, at)
        w = beside(Window(home, "--panel", "box", size=(30, 123), env=env))
        equal("Desktop" in calm(w), False, "a desktop where nothing is forwarded")
        said(w.key(MENU + "r"), "[box does not forward connections, so bssh cannot get to a desktop there (")
        equal((asked, list((home / "programs").glob("started*"))), ([], []), "nobody got to the desktop")
        w.key("\rexit\r").end(0)


@case_if(not WINDOWS)
def a_desktop_answers_and_the_key_opens_it():
    for port in (real_server()[0], plain):
        at, asked = desktop()
        home, env = home_with(port, at)
        w = beside(Window(home, "--panel", "box", size=(30, 123), env=env), "Desktop    Ctrl+] r", "r     remote desktop")
        # bssh asked as a viewer does, once, and the shell saw nothing of it.
        equal((asked, "desktop" in left(w).lower()), ([HELLO], False), "the question")
        w.shot("desktop-there")
        # Nothing listens here before the user says so.
        ports = [p for p in range(20000, 30000) if listens(p)]
        w.key(MENU + "r")
        here = way_of(w)
        equal(here in ports, False, "a way before the key")
        said(w, f"[The desktop of box is at 127.0.0.1:{here} on this computer until the viewer or this session ends. xfreerdp3 is started. Log in there as {me}.]")
        # The viewer got bssh's words and no others, has no terminal, and talks to the desktop.
        equal(noted(home), ([f"/v:127.0.0.1:{here}", f"/u:{me}", "/t:box - bssh", "/cert:tofu", "-clipboard"], CONFIRM.hex(), b"A WORD FROM THE VIEWER", False))
        stands(w, f"Desktop    port {here}")
        w.shot("desktop-open")
        # Only this computer can come in.
        equal([s.getsockname()[0] for s in [socket.create_connection(("127.0.0.1", here))]], ["127.0.0.1"])
        with socket.socket(socket.AF_INET6) as s:
            equal(s.connect_ex(("::1", here)) != 0, True, "nothing at ::1")
        # A second time there is no second viewer and no second way.
        said(w.key("\r" + MENU + "r"), f"[The desktop of box is open in the viewer already, at 127.0.0.1:{here} on this computer.]")
        equal(len(list((home / "programs").glob("started*"))), 1, "one viewer")
        # The viewer ends, and the way with it.
        (home / "programs" / "stop").write_text("")
        said(w, "[The viewer has ended, and with it the way to the desktop of box.")
        closed(here)
        stands(w, "Desktop    Ctrl+] r")
        # And again, at the same port: what a viewer has kept about the address is still about this host.
        (home / "programs" / "stop").unlink()
        w.key("\rclear\r" + MENU + "r")
        equal((way_of(w), noted(home, 1)[0][0]), (here, f"/v:127.0.0.1:{here}"), "the second time")
        # The session ends: nothing listens any more.
        w.key("\rexit\r").end(0)
        closed(here)
        (home / "programs" / "stop").write_text("")


@case_if(not WINDOWS)
def without_a_viewer_bssh_says_the_address():
    port, _ = real_server()
    at, asked = desktop()
    home, env = home_with(port, at, viewer=None)
    # Without the panel: the key is the same, and the pages say it.
    w = Window(home, "box", size=(30, 100), env=env).prompt()
    has(session_page(w), "Remote desktop one answers there: Ctrl+] r opens it in a viewer here")
    has(w.screen.text(), "r Desktop")
    page(w.key("?"), "Keys", "the remote desktop of the host, in a viewer here")
    # From the page, too.
    page(w.key("s"), "Session")
    shell(w.key("r"))
    here = way_of(w)
    said(w, f"[The desktop of box is at 127.0.0.1:{here} on this computer until this session ends. bssh found no viewer to start (sdl-freerdp3, sdl-freerdp, xfreerdp3, xfreerdp): give that address to one. Log in there as {me}.]")
    # Whatever is given the address gets to the desktop.
    with socket.create_connection(("127.0.0.1", here)) as c:
        c.sendall(HELLO)
        equal(c.recv(100), CONFIRM)
        c.sendall(b"by hand")
        equal(c.recv(100), b"BY HAND")
    has(session_page(w), f"Remote desktop at 127.0.0.1:{here} on this computer")
    shell(w.key(ESC))
    # Again: the same way.
    w.key("\rclear\r" + MENU + "r")
    equal(way_of(w), here, "the way the second time")
    w.key("\rexit\r").end(0)
    closed(here)


@case
def what_answers_there_must_be_a_desktop():
    port, _ = real_server()
    # An SSH server, a web server, something that says nothing, something that ends at once, and half an answer.
    for answer, why in ((b"SSH-2.0-OpenSSH_9.9\r\n", "what answers there is something else"), (b"HTTP/1.1 400 Bad Request\r\n\r\n", "what answers there is something else"),
                        (CONFIRM[:5] + b"\xe0" + CONFIRM[6:], "what answers there is something else"), (b"", "what listens there ended the connection without a word"),
                        (None, "nothing answered there in 5 seconds")):
        at, asked = desktop(answer) if answer != b"" else raw_server(lambda c, n: c.close())
        home, env = home_with(port, at)
        w = beside(Window(home, "--panel", "box", size=(30, 123), env=env))
        # It never keeps the shell waiting.
        equal("Desktop" in calm(w), False, f"a desktop after {answer!r}")
        said(w.key(MENU + "r"), f"[No remote desktop answers on box at port {at} there: {why}.]")
        beside(w.key("\recho $((5 * 5)) more\r").until(lambda: "25 more" in left(w), "the shell after it"))
        equal(list((home / "programs").glob("started*")), [], "no viewer")
        w.key("exit\r").end(0)


@case_if(not WINDOWS)
def only_for_a_person_at_a_session_of_bssh():
    port, _ = real_server()
    at, asked = desktop()
    home, env = home_with(port, at)
    # Called as ssh, with a command, in a pipe, for a script, or without the keys: the host is not asked, and its log stays as it is.
    Window(home, "--as-ssh", "box", env=env).prompt().key("exit\r").end(0)
    Window(home, "-e", "none", "box", env=env).prompt().key("exit\r").end(0)
    Window(home, "box", env={**env, "TERM": "dumb"}).prompt().key("exit\r").end(0)
    equal(run(home, "box", "echo plain", env=env), ("plain\n", "", 0))
    equal(run(home, "-tt", "box", "echo plain", env=env)[2], 0)
    equal(asked, [], "questions that nobody asked for")
    # A test that names no port has no desktop at all: the usual port of this computer is not the test's to ask.
    w = Window(home_for(port), "box", env=env).prompt()
    said(w.key(MENU + "r"), "[No remote desktop answers on box at port 3389 there: bssh_test_home is set, and hosts.toml names no desktop_port.]")
    w.key("\rexit\r").end(0)
    # `desktop = false`: not by itself, but the key still works.
    home, env = home_with(port, at, "desktop = false\n")
    w = beside(Window(home, "--panel", "box", size=(30, 123), env=env))
    equal(("Desktop" in calm(w), asked), (False, []), "with desktop = false")
    w.key(MENU + "r")
    here = way_of(w)
    equal((asked[0], noted(home)[0][0]), (HELLO, f"/v:127.0.0.1:{here}"))
    (home / "programs" / "stop").write_text("")
    w.key("\rexit\r").end(0)


@case_if(not WINDOWS)
def the_clipboard_only_if_the_user_says_so():
    port, _ = real_server()
    at, asked = desktop()
    for more, args, want in (("", [], "-clipboard"), ("desktop_clipboard = true\n", [], "+clipboard"), ("desktop_clipboard = true\n", ["--no-desktop-clipboard"], "-clipboard"),
                             ("", ["--desktop-clipboard"], "+clipboard"), ('desktop_clipboard = "yes"\n', [], "-clipboard")):
        home, env = home_with(port, at, more)
        out, err, code = command(home, env, *args, "desktop", "box")
        equal((noted(home)[0][-1], code), (want, 0), f"{more!r} {args}")


def command(home, env, *args, stop=True, seconds=10):
    """`bssh desktop` until the viewer has noted what it got, and then its end."""
    p = subprocess.Popen([bssh, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home, **env), cwd=home, start_new_session=True)
    try:
        if stop:
            noted(home)
            (home / "programs" / "stop").write_text("")
        out, err = p.communicate(timeout=seconds)
    finally:
        if p.poll() is None:
            p.kill()
    return out.decode(), err.decode(), p.returncode


@case_if(not WINDOWS)
def the_command_opens_it_without_a_shell():
    for port in (real_server()[0], plain):
        at, asked = desktop()
        home, env = home_with(port, at)
        out, err, code = command(home, env, "desktop", "box")
        here = int(re.search(r"127\.0\.0\.1:(\d+)", err)[1])
        equal((out, err, code), ("", f"The desktop of box is at 127.0.0.1:{here} on this computer until the viewer ends, or Ctrl+C. xfreerdp3 is started. Log in there as {me}.\n", 0))
        # Here the viewer has the terminal of bssh, to ask what it has to ask: in this test there is none.
        equal(noted(home)[:3], ([f"/v:127.0.0.1:{here}", f"/u:{me}", "/t:box - bssh", "/cert:tofu", "-clipboard"], CONFIRM.hex(), b"A WORD FROM THE VIEWER"))
        closed(here)
        # No desktop: an error, and no way.
        home, env = home_with(port, free_port())
        out, err, code = command(home, env, "desktop", "box", stop=False)
        equal((out, code), ("", 255))
        has(err, "No remote desktop answers on box: nothing listens at port ")
    # Without a viewer it says the address and stays until Ctrl+C.
    home, env = home_with(port, at, viewer=None)
    p = subprocess.Popen([bssh, "desktop", "box"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home, **env), cwd=home, start_new_session=True)
    started.append(p)
    line = p.stderr.readline().decode()
    here = int(re.search(r"127\.0\.0\.1:(\d+)", line)[1])
    equal(line, f"The desktop of box is at 127.0.0.1:{here} on this computer until Ctrl+C. bssh found no viewer to start (sdl-freerdp3, sdl-freerdp, xfreerdp3, xfreerdp): give that address to one. Log in there as {me}.\n")
    with socket.create_connection(("127.0.0.1", here)) as c:
        c.sendall(HELLO)
        equal(c.recv(100), CONFIRM)
    p.send_signal(signal.SIGINT)
    equal(p.wait(10), 0, "the end with Ctrl+C")
    closed(here)
    # What it is not: a session, or something that takes a command.
    for args, text in ((["desktop"], "usage: bssh"), (["desktop", "box", "ls"], "usage: bssh"), (["desktop", "-N", "box"], "-N means nothing here"), (["desktop", "-L", "1:x:2", "box"], "-L means nothing here")):
        out, err, code = run(home, *args, env=env)
        equal((out, code), ("", 255), f"{args}")
        has(err, text)


@case_if(not WINDOWS)
def names_that_are_no_names_stay_out_of_the_command_line():
    port, _ = real_server()
    at, asked = desktop()
    # The account and the host as the user wrote them: what a viewer could read as an option of its own is not passed on.
    home, env = home_with(port, at)
    config = home / ".ssh" / "config"
    config.write_text(config.read_text().replace("Host box", "Host box /v:elsewhere +drives"))
    out, err, code = command(home, env, "desktop", "/v:elsewhere")
    here = int(re.search(r"127\.0\.0\.1:(\d+)", err)[1])
    equal((noted(home)[0], code), ([f"/v:127.0.0.1:{here}", f"/u:{me}", "/cert:tofu", "-clipboard"], 0), "a host with the name of an option")


def viewers_there(port, stop=False):
    """The viewers of Windows in the VM that were given this port, by the numbers of their processes; `stop` ends them."""
    found = f"Get-CimInstance Win32_Process -Filter \"Name='mstsc.exe'\" | Where-Object {{ $_.CommandLine -like '*mstsc.exe* /v:127.0.0.1:{port}' }}"
    return vm(found + (" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force; 'stopped' }" if stop else " | ForEach-Object { $_.ProcessId }")).split()


@case_if(WINDOWS)
def on_windows_the_viewer_of_the_system_gets_the_address():
    """With the real mstsc, which nobody sees there: it is started once, from the directory of Windows, with the address and nothing
    else, and comes through bssh's way to what stands for the desktop. What it leaves in the account there goes away again."""
    port, _ = real_server()
    at, asked = desktop()
    own = ("'HKCU:/Software/Microsoft/Terminal Server Client'", "(Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Default.rdp')")
    before = vm("; ".join(f"Test-Path {x}" for x in own)).split()
    home, env = home_with(port, at)
    here = 0
    try:
        w = beside(Window(home, "--panel", "box", size=(30, 123), env=env), "Desktop    Ctrl+] r")
        equal((asked, "desktop" in left(w).lower()), ([HELLO], False), "the question")
        w.key(MENU + "r")
        here = way_of(w)
        said(w, f"[The desktop of box is at 127.0.0.1:{here} on this computer until the viewer or this session ends. mstsc is started. Log in there as {me}. What it shares with the desktop, "
                "the clipboard and printers among it, is what its own options say.]")
        # The viewer asks as bssh did, for one protocol more, and says nothing about who it is.
        wait_for(lambda: len(asked) > 1, "the viewer at the desktop")
        equal((asked[1][:3], asked[1][4:7], asked[1][11:], b"mstshash" in asked[1]), (b"\x03\x00\x00", b"\x0e\xe0\x00", b"\x01\x00\x08\x00\x0b\x00\x00\x00", False), "the first message of mstsc")
        stands(w, f"Desktop    port {here}")
        equal(len(viewers_there(here)), 1, "one viewer")
        equal(vm(f"(Get-CimInstance Win32_Process -Filter \"Name='mstsc.exe'\" | Where-Object {{ $_.CommandLine -like '* /v:127.0.0.1:{here}' }}).ExecutablePath").strip().lower(), r"c:\windows\system32\mstsc.exe")
        # Again: no second one.
        said(w.key("\r" + MENU + "r"), f"[The desktop of box is open in the viewer already, at 127.0.0.1:{here} on this computer.]")
        equal((len(viewers_there(here)), len(asked)), (1, 2), "one viewer after the second key")
        # It ends, and the way with it.
        equal(viewers_there(here, stop=True), ["stopped"])
        said(w, "[The viewer has ended, and with it the way to the desktop of box.")
        stands(w, "Desktop    Ctrl+] r")
        w.key("\rexit\r").end(0)
        # The command: until the viewer ends.
        home, env = home_with(port, at)
        p = subprocess.Popen([bssh, "desktop", "box"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home, **env), cwd=home, start_new_session=True)
        started.append(p)
        wait_for(lambda: len(asked) > 3, "the viewer of the command at the desktop")
        equal(viewers_there(here, stop=True), ["stopped"])
        out, err = p.communicate(timeout=20)
        equal((out, err.decode().replace("\r\n", "\n"), p.returncode), (b"", f"The desktop of box is at 127.0.0.1:{here} on this computer until the viewer ends, or Ctrl+C. mstsc is started. Log in there as {me}. What it shares with the desktop, "
                                             "the clipboard and printers among it, is what its own options say.\n", 0))
    finally:
        if here:
            viewers_there(here, stop=True)
        for was, x in zip(before, own):
            if was == "False":
                vm(f"Remove-Item -Recurse -Force -ErrorAction Ignore {x}")


def setup():
    global plain
    plain = sshd("plain")
    if pictures:
        os.makedirs(pictures, exist_ok=True)


if __name__ == "__main__":
    main(setup)
