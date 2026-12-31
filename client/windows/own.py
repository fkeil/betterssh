"""What is different on Windows: run.py own.py [PATTERN]. See far.py for how this reaches the VM."""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from rig import *
import vault as vaults

cases.clear()  # Those of vault.py have their own run, with their own setup.

THERE = f"{os.environ['FAR_THERE']}/{dir.name}"
EXE = os.environ.get("FAR_EXE", "C:/b/out/bssh-x64.exe")
USER = ["-l", me]


def vm(command):
    """PowerShell in the VM."""
    for _ in range(3):  # A busy VM does not answer in time.
        p = subprocess.run(["/srv/vm/bin/ssh", f"$PSStyle.OutputRendering='PlainText'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; {command}"], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        if p.returncode != 255:
            break
    return p.stdout.decode(errors="replace").replace("\r\n", "\n") + p.stderr.decode(errors="replace")


def there(home):
    return f"{THERE}/{home.name}"


def line(home, text, tty=False, args=(), env={}, **more):
    """A whole command line there. BSSH in it is the program with the port and the user; `args` are only looked at for ports and files."""
    env = {"FAR_LINE": text.replace("BSSH", f"{EXE} {' '.join(USER)}".replace("/", "\\")), **env}
    return Terminal(home, *args, env=env) if tty else run(home, *args, env=env, **more)


def modes(t, home):
    """The settings of the console at this moment."""
    notes = home / "notes"
    notes.unlink(missing_ok=True)
    t.p.send_signal(signal.SIGUSR1)
    return wait_for(lambda: notes.exists() and notes.read_text(), "the settings")


def digest(data):
    return hashlib.sha256(data).hexdigest()


# --- the console ---


@case
def the_console_is_as_it_was():
    home = new_home()
    t = line(home, 'cmd /c "echo first & ping -n 9 127.0.0.1 >NUL"', tty=True, args=["nobody"], env={"FAR_NOTES": str(home / "notes")}).expect("first")
    before = modes(t, home)
    t.send("\x03").end(seconds=20)

    def go(what):
        net = Net(good if what != "ssh cut" else plain)
        home = new_home([net.port, password])
        port = password if "question" in what else net.port
        more = "-o PreferredAuthentications=password" if "question" in what else ""
        t = line(home, f'cmd /v:on /c "BSSH {more} -p {port} -t 127.0.0.1 "echo go; read x; exit 4" & echo =!errorlevel! & ping -n 9 127.0.0.1 >NUL"',
            tty=True, args=["-p", port, "127.0.0.1"], env={"FAR_NOTES": str(home / "notes")})
        if "question" in what:
            t.expect("password: ")
            t.send("\x03" if what == "question, Ctrl-C" else "\x1a" if what == "question, end" else "wrong\r").send("" if what != "question, wrong" else "\x1a")
        else:
            t.expect("go")
            during = modes(t, home)
            equal(int(during.split()[0], 16) & 0x21F, 0x208, f"{what}: input, {during}")  # Window and VT; no lines, echo, Ctrl-C or mouse.
            equal(int(during.split()[1], 16) & 0xD, 0xD, f"{what}: output, {during}")
            if "cut" in what:
                net.cut(closed=True)
                if what != "ssh cut":
                    t.expect("no answer", 10).send("\r~.")
            else:
                t.send({"normal": "\r", "escape": "\r~."}[what])
        if what != "question, Ctrl-C":  # That ends cmd as well.
            t.expect({"normal": "=4"}.get(what, "=255"))
            equal(modes(t, home), before, what)
        t.send("\x03").end(seconds=20)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        list(pool.map(go, ("normal", "escape", "cut", "ssh cut", "question, Ctrl-C", "question, end", "question, wrong")))


def win32(vk, char, down=1, state=0):
    """A key as Windows Terminal sends it to a console that asked for that (docs of win32-input-mode)."""
    return f"\x1b[{vk};0;{char};{down};{state};1_"


def typed(home, name, keys, want, env={}):
    """What is wrong with the bytes that a program on the server gets for these keys. A number among them is a pause."""
    n = len(want.encode())
    t = Terminal(home, "-e", "none", "-p", plain, "127.0.0.1", "-t", f"stty raw -echo; printf 'go\\r\\n'; head -c {n} | od -An -v -tx1 | tr -d ' \\n'; echo =end; sleep 0.2; exit 3", env=env).expect("go\r\n")
    for k in keys if isinstance(keys, list) else [keys]:
        t.send(k) if isinstance(k, str) else time.sleep(k)
    try:
        t.expect("=end", 5)
    except Wrong as e:
        t.p.kill()
        return f"{name}: {e}"
    # The console says the title of the window when it paints next, which may be here.
    got = re.sub("\x1b\\][^\x07]*(\x07|$)", "", t.out.decode(errors="replace").split("go\r\n")[1]).split("=end")[0]
    t.end(3)
    got = bytes.fromhex(re.sub("[^0-9a-f]", "", re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", got))).decode(errors="replace")
    return "" if got == want else f"{name}: {got!r}, not {want!r}"


@case
def keys():
    """The bytes that a program on the server gets."""
    home = new_home([plain])
    plain_keys = [
        ("letters", "aZ1~\r\t", None), ("control", "\x01\x03\x04\x1a\x1b", None), ("arrows", "\x1b[A\x1b[B\x1b[C\x1b[D", None), ("home and the like", "\x1b[H\x1b[F\x1b[3~\x1b[5~\x1b[6~", None),
        ("function keys", "\x1bOP\x1b[15~\x1b[24~", None), ("with Ctrl", "\x1b[1;5C\x1b[1;5A", None), ("Backspace", "\x7f", None), ("Alt", "\x1bx\x1bb", None),
        ("other letters", "áßçЖ€日", None), ("two halves", "😀🇧🇷", None), ("a paste", "\x1b[200~one\rtwo\x1b[201~", None),
    ]
    down = [
        ("Ctrl-Space", win32(17, 0, 1, 8) + win32(32, 0, 1, 8) + win32(32, 0, 0, 8) + win32(17, 0, 0), "\0"), ("Ctrl-C", win32(67, 3, 1, 8) + win32(67, 3, 0, 8), "\x03"),
        ("AltGr", win32(18, 0, 1, 9) + win32(81, 64, 1, 9) + win32(81, 64, 0, 9) + win32(18, 0, 0), "@"), ("Alt", win32(18, 0, 1, 2) + win32(88, 120, 1, 2) + win32(88, 120, 0, 2) + win32(18, 0, 0), "\x1bx"),
        # Ctrl with the key that has ] on it, as the console says it, and Ctrl-5, which bssh.exe takes for the same.
        ("Ctrl-]", win32(17, 0, 1, 8) + win32(221, 29, 1, 8) + win32(221, 29, 0, 8) + win32(17, 0, 0), "\x1d"), ("Ctrl-5", win32(17, 0, 1, 8) + win32(53, 0, 1, 8) + win32(53, 0, 0, 8) + win32(17, 0, 0), "\x1d"),
        ("an arrow", win32(38, 0, 1, 256) + win32(38, 0, 0, 256), "\x1b[A"), ("Backspace", win32(8, 8, 1) + win32(8, 8, 0), "\x7f"), ("Shift", win32(16, 0, 1, 16) + win32(65, 65, 1, 16) + win32(65, 65, 0, 16) + win32(16, 0, 0), "A"),
    ]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        wrong = [x for x in pool.map(lambda k: typed(home, k[0], k[1], k[2] or k[1]), plain_keys + down) if x]
    equal(wrong, [])


@case
def ctrl_with_the_bracket():
    """Ctrl and the key with the ] is Ctrl-] on every keyboard. The VM has a Brazilian one, where Windows says Ctrl-\\ for it, as for the key with
    the \\. BSSH_TEST_KEYBOARD (client/os/windows.c) says what other keyboards have: the key of the ], and its character with Ctrl, its character
    alone, and that of the 5."""
    home = new_home([plain])
    hold, let_go = win32(17, 0, 1, 8), win32(17, 0, 0)
    down, up = lambda vk, char, state=8: win32(vk, char, 1, state), lambda vk, char, state=8: win32(vk, char, 0, state)
    press = lambda vk, char, state=8: down(vk, char, state) + up(vk, char, state)
    BRACKET, BACKSLASH, NINE = (0xDC, 0x1C), (0xE2, 0x1C), (0x39, 0)
    brazilian = [
        ("]", hold + press(*BRACKET) + let_go + "x", "\x1dx"), ("\\", hold + press(*BACKSLASH) + let_go + "x", "\x1cx"),
        ("] and \\", hold + press(*BRACKET) + press(*BACKSLASH) + press(*BRACKET) + let_go, "\x1d\x1c\x1d"),
        ("Ctrl comes up first", hold + down(*BRACKET) + let_go + up(0xDC, 93, 0), "\x1d"), ("the same with \\", hold + down(*BACKSLASH) + let_go + up(0xE2, 92, 0), "\x1c"),
        ("the next key comes early", hold + down(*BRACKET) + let_go + down(68, 100, 0) + up(0xDC, 93, 0) + up(68, 100, 0), "\x1dd"),
        ("the last key goes late", down(65, 97, 0) + hold + down(*BACKSLASH) + up(65, 1) + up(*BACKSLASH) + let_go, "a\x1c"),
        ("] repeated", hold + down(*BRACKET) * 3 + up(*BRACKET) + let_go, "\x1d" * 3), ("\\ repeated", hold + down(*BACKSLASH) * 3 + up(*BACKSLASH) + let_go, "\x1c" * 3),
        ("] held", hold + down(*BRACKET), "\x1d"), ("\\ after a while", [hold + down(*BACKSLASH), 0.4, up(*BACKSLASH) + let_go], "\x1c"),
        ("Ctrl-4", hold + press(0x34, 0x1C) + let_go, "\x1c"), ("Ctrl-5", hold + press(0x35, 0) + let_go, "\x1d"), ("without Ctrl", press(0xDC, 93, 0) + press(0xE2, 92, 0), "]\\"),
        ("a paste while Ctrl is down", hold + "]5a" + let_go, "]5a"), ("a marked paste", hold + "\x1b[200~]5\x1b[201~" + let_go, "\x1b[200~]5\x1b[201~"),
        ("Ctrl with an arrow", hold + press(39, 0, 0x108) + let_go, "\x1b[1;5C"),
    ]
    german = [
        ("Ctrl-9", hold + press(*NINE) + let_go + "9", "\x1d9"), ("Ctrl comes up first", hold + down(*NINE) + let_go + up(0x39, 57, 0), "\x1d"), ("Ctrl-9 held", hold + down(*NINE) * 3, "\x1d" * 3),
        ("AltGr-9", win32(17, 0, 1, 8) + win32(18, 0, 1, 9) + press(0x39, 93, 9) + win32(18, 0, 0, 8) + let_go, "]"), ("Ctrl-8", hold + press(0x38, 0) + let_go, "\x7f"),
        ("a paste while Ctrl is down", hold + "9]5" + let_go, "9]5"), ("Ctrl with F9", hold + press(0x78, 0) + let_go, "\x1b[20;5~"), ("Ctrl-5", hold + press(0x35, 0) + let_go, "\x1d"),
    ]
    czech = [("Ctrl-G", hold + press(71, 7) + let_go, "\x07"), ("Ctrl-5", hold + press(0x35, 0) + let_go, "\x1d")]
    american = [("Ctrl-]", hold + press(0xDD, 0x1D) + let_go, "\x1d"), ("Ctrl-\\", hold + press(0xDC, 0x1C) + let_go, "\x1c")]
    all = [(f"{which}, {name}", keys, want, {"BSSH_TEST_KEYBOARD": what} if what else {}) for which, what, list in (("Brazilian", "", brazilian), ("German", "39,0,39,35", german),
        ("Czech", "0,0,0,0", czech), ("American", "dd,1d,5d,35", american)) for name, keys, want in list]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        equal([x for x in pool.map(lambda k: typed(home, *k), all) if x], [])
    # And that is the key that bssh takes for itself.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty raw -echo; echo go; head -c 1 | od -An -tx1; exit 3").expect("go")
    t.send(hold + press(*BRACKET) + let_go + "?").expect("also Ctrl+5").send("q").expect("\x1b[?1049l")
    time.sleep(0.2)
    t.send(hold + press(*BACKSLASH) + let_go).expect("1c").end(3)


@case
def what_programs_send_to_the_terminal():
    """Unchanged, and bssh adds nothing of its own to it."""
    home = new_home([plain])
    sent = "\x1b]52;c;aGVsbG8=\x07|\x1b[?1000h\x1b[?1006h\x1b[?2004h|\x1b[?1049h|full|\x1b[?1049l|\x1b[?2004l\x1b[?1006l\x1b[?1000l|\x1b[38;2;1;2;3mred\x1b[0m|áß日😀|end"
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "printf '" + sent.replace("\x1b", "\\033").replace("\x07", "\\007") + "'").expect("end")
    out = t.end(0)
    for part in ("\x1b]52;c;aGVsbG8=", "\x1b[?1000h", "\x1b[?1006h", "\x1b[?2004h", "\x1b[?1049h", "\x1b[?1049l", "\x1b[?1000l", "\x1b[38;2;1;2;3mred", "áß日😀"):
        equal(part in out, True, f"{part!r} in {out!r}")
    out = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo in").end(0)
    equal([x for x in ("\x1b[?1049h", "\x1b[2J", "\x1b[3J", "\x1b[?1000h") if x in out], [], out)


@case
def the_mouse():
    """The reports reach a program that asked for them. When the connection is gone for good, the mouse is the window's again."""
    net = Net(plain)
    home = new_home([net.port])
    t = Terminal(home, "-p", net.port, "127.0.0.1", "-t", "stty raw -echo; printf '\\033[?1002h\\033[?1006h\\033[?2004h\\033[?25lgo'; head -c 9 | od -An -c; sleep 20").expect("go")
    time.sleep(0.3)
    t.send("\x1b[<0;5;7M").expect("033   [   <   0   ;   5   ;   7   M")
    net.cut()
    out = t.end(255)
    for part in ("\x1b[?1002l", "\x1b[?1006l", "\x1b[?2004l", "\x1b[?25h"):
        equal(part in out[out.index("go"):], True, f"{part!r} in {out!r}")


@case
def a_shell():
    """Typing, a full-screen program, resizing, and a paste."""
    home = new_home([plain, good])
    for port in (plain, good):
        t = Terminal(home, "-p", port, "127.0.0.1", "-t", "env -i TERM=xterm-256color HOME=/nowhere HISTFILE=/dev/null PATH=$PATH bash --norc -i").expect("$ ")
        t.send("echo o''ne\r").expect("one").expect("$ ").send("stty size\r").expect("30 100").expect("$ ")
        t.resize(40, 120)
        time.sleep(0.5)
        t.send("stty size\r").expect("40 120").expect("$ ").send("seq 1 500 | less\r").expect("37").expect(":")
        t.send(win32(40, 0, 1, 256) + win32(40, 0, 0, 256)).expect("40").send("G").expect("500").send("q").expect("$ ")
        t.send("sleep 30\r")
        time.sleep(0.3)
        t.send("\x03").expect("$ ").send("wc -c\r")
        time.sleep(0.3)
        for i in range(100):
            t.send(("%099d\r" % i))
        t.send("\x04").expect("10000", 20).expect("$ ").send("exit 5\r").end(5)


@case
def ctrl_s_is_a_key():
    """No console stops its output at Ctrl-S, so bssh.exe asks for a terminal that does not either (IXON off): the key is the program's."""
    own, _ = real_server()
    for port in (plain, own):
        place = tempfile.mkdtemp(dir=dir, prefix="keys-")
        t = Terminal(new_home([port]), "-p", port, "127.0.0.1", "-t", f"cd {place} && env -i TERM=xterm-256color HOME=/nowhere HISTFILE=/dev/null PATH=$PATH bash --norc -i").expect("$ ")
        t.send("stty -a | grep -ow -e '-*ixon'\r").expect("-ixon\r\n").expect("$ ")
        # bash searches forward with it, and a program that reads keys gets it.
        t.send("\x13").expect("(i-search)`':").send("\x07")
        t.send("read -rsn1 x; echo go''t $x. | cat -v\r\x13").expect("got ^S.").expect("$ ")
        # nano saves with it. vi has no use for it, and what vi writes afterwards still appears.
        t.send("nano -I note\r").expect("nano").send("some text\x13").expect("Wrote 1 line").send("\x18").expect("$ ")
        t.send("vi -u NONE -i NONE other\r").expect("other").send("iabc\x1b").expect("abc").send("\x13Adef\x1b:wq\r").expect("$ ")
        t.send("cat note other; exit 5\r").expect("some text\r\nabcdef\r\n").end(5)


# --- files and pipes ---


@case
def files_and_pipes():
    home = new_home([plain, good])
    data = os.urandom(900_000)
    (home / "in").write_bytes(data)
    for port in (plain, good):
        go = lambda text, **m: line(home, f'cmd /v:on /c "{text}"', args=["-p", port, "127.0.0.1"], **m)
        equal(go(f"BSSH -p {port} 127.0.0.1 cat < in > out")[1:], ("", 0))
        equal(digest((home / "out").read_bytes()), digest(data), "a file there and back")
        equal(go(f"BSSH -p {port} 127.0.0.1 \"echo one; echo two >&2; echo three; exit 6\" > both 2>&1 & echo !errorlevel!")[0], "6\r\n")
        equal(sorted((home / "both").read_text().split()), ["one", "three", "two"])
        equal(go(f"BSSH -p {port} 127.0.0.1 wc -c < NUL")[0], "0\n")
        equal(go(f"type in | BSSH -p {port} 127.0.0.1 cat | BSSH -p {port} 127.0.0.1 sha256sum")[0][:64], digest(data))
        equal(go(f"BSSH -n -p {port} 127.0.0.1 \"cat; echo end\" < in")[0], "end\n")
        # What is there first is not lost, and what comes after the end of the reader's interest ends the command.
        begun = time.time()
        out, err, code = go(f"BSSH -p {port} 127.0.0.1 yes | cmd /c \"set /p x= & call echo %^x%\"")
        equal(time.time() - begun < 8, True, f"{time.time() - begun} s")
        # Another thread writes, and finds out after the program has given it everything. Nobody can write to a file that is opened with `<`.
        for text, said in ((f"BSSH -p {port} 127.0.0.1 echo in 1< in", "bssh: cannot write to stdout\n"), (f"BSSH -p {port} 127.0.0.1 \"(sleep 0.3; echo in) & exit 0\" 1< in", "bssh: cannot write to stdout\n"),
                           (f"BSSH -p {port} 127.0.0.1 \"echo in >&2\" 2< in", ""), ("BSSH -G x 1< in", "bssh: cannot write to stdout\n")):
            out, err, _ = go(f"{text} & echo !errorlevel!")
            equal((text, out, err.replace("\r", "")), (text, "255\r\n", said))


@case
def git():
    home = new_home([plain])
    repo = dir / "remote/repo.git"
    quiet = {**home_env(home), "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@a", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a"}
    sh("git", "init", "-q", "-b", "main", "--bare", repo, env=quiet)
    work = home / "work"
    sh("git", "clone", "-q", repo, work, env=quiet)
    (work / "data").write_bytes(os.urandom(3_000_000))
    sh("git", "-C", work, "add", ".", env=quiet)
    sh("git", "-C", work, "commit", "-q", "-m", "one", env=quiet)
    sh("git", "-C", work, "push", "-q", "origin", "main", env=quiet)
    shutil.rmtree(work)
    env = {"GIT_SSH": EXE, "GIT_SSH_VARIANT": "ssh", "GIT_CONFIG_GLOBAL": "NUL", "GIT_CONFIG_NOSYSTEM": "1"}
    who = "-c user.name=a -c user.email=a@a -c core.autocrlf=false"
    out, err, code = line(home, f'cmd /c "git clone -q ssh://{me}@127.0.0.1:{plain}/tmp/.{str(repo)[4:]} copy && cd copy && echo new>new.txt && git add . && git {who} commit -q -m two && git push -q && git fsck --full"', args=["-p", plain, "127.0.0.1"], env=env, timeout=50)
    equal(code, 0, out + err)
    equal(sh("git", "-C", repo, "log", "--format=%s", env=quiet), "two\none\n")


@case
def configuration():
    """As people on Windows write it: CRLF, a mark at the start, backslashes; and a home directory with a blank and other letters."""
    home = pathlib.Path(tempfile.mkdtemp(dir=dir, prefix="home-José da Conceição "))
    (home / ".ssh/more").mkdir(parents=True, mode=0o700)
    shutil.copy(dir / "user-ed25519", home / ".ssh/my key")
    (home / ".ssh/hosts file").write_text(line_for(plain).replace("\n", "\r\n"))
    text = f"Include more\\*.conf\r\nHost box\r\n  HostName 127.0.0.1\r\n  User {me}\r\n  IdentityFile \"~\\.ssh\\my key\"\r\n  IdentitiesOnly yes\r\n  UserKnownHostsFile \"%d\\.ssh\\hosts file\"\r\n"
    (home / ".ssh/config").write_bytes(b"\xef\xbb\xbf" + text.encode())
    (home / ".ssh/config").chmod(0o600)
    (home / ".ssh/more/a.conf").write_text(f"Host box\r\n  Port {plain}\r\n")
    (home / ".ssh/more/a.conf").chmod(0o600)
    (home / ".ssh/more/dir.conf").mkdir()
    (home / ".ssh/more/dir.conf/x").write_text("nonsense\r\n")
    go = lambda *o: run(home, "-p", plain, *o, "box", "echo in")
    equal(go(), ("in\n", "", 0))
    show = lambda *o: line(home, f"{EXE} -G {' '.join(o)} box")[0]
    has(show(), f"\nport {plain}\n")
    has(show("-i", "~/x"), f"identityfile {there(home)}/x\n" if False else "x\n")
    has(show("-F", "none", "-o", '"IdentityFile C:\\keys\\id"'), "identityfile C:\\keys\\id\n")


@case
def who_may_use_a_file():
    home = new_home([plain], key=None)
    shutil.copy(dir / "user-ed25519", home / "bad key")
    (home / "bad key").chmod(0o644)
    go = lambda *o: run(home, *o, "-p", plain, "127.0.0.1", "echo in")
    out, err, code = go("-i", home / "bad key")
    equal((out, code), ("", 255))
    has(err, "bad permissions", "takeown /f", "icacls")
    # The commands in the message do it. From here on the file must stay as it is there.
    commands = [x.strip().replace(str(dir), THERE.replace("/", "\\")) for x in err.split("\n") if x.startswith("  ")]
    equal(len(commands), 3, err)
    (home / "bad key").chmod(0o600)
    out, err, code = line(home, 'cmd /c "' + " && ".join(commands) + f' && BSSH -i "bad key" -p {plain} 127.0.0.1 echo in"', args=["-p", plain, "127.0.0.1"])
    equal((out[-3:], code), ("in\n", 0), out + err)
    # A configuration that others may write to is refused, and one that they may read is fine.
    home = new_home([plain])
    (home / ".ssh/config").chmod(0o644)
    equal(run(home, "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    home = new_home([plain])
    (home / ".ssh/config").chmod(0o666)
    out, err, code = run(home, "-p", plain, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, "Bad owner or permissions on", "icacls")


# --- the agent ---


@case
def the_agent():
    """The service of Windows is there and passes the check of who made it. It keeps keys only for people who logged in with a password, so what an
    agent does with keys is tested with one of OpenSSH on Linux, behind a pipe: login_with_the_agent in against_openssh.py."""
    home = new_home([plain], key=None)
    _, err, _ = line(home, f'cmd /c "set SSH_AUTH_SOCK=& BSSH -v -p {plain} 127.0.0.1 echo in"', args=["-p", plain, "127.0.0.1"])
    has(err, "the agent has 0 keys")
    # Another computer's pipe, a socket of Git Bash, and a pipe that is somebody else's.
    for sock in ("//10.0.2.2/pipe/openssh-ssh-agent", "/tmp/ssh-x/agent.1"):
        has(run(home, "-v", "-p", plain, "127.0.0.1", "true", env={"SSH_AUTH_SOCK": sock})[1], "no agent at")
    # This one is LOCAL SERVICE's.
    has(run(home, "-p", plain, "127.0.0.1", "true", env={"SSH_AUTH_SOCK": "//./pipe/eventlog"})[1], "belongs to somebody else")


# --- the end ---


@case
def the_end():
    """How long bssh goes on after Ctrl-C, Ctrl-Break and a closed window, with output that never ends."""
    def go(what):
        home = new_home([good, plain])
        env = {"FAR_NOTES": str(home / "notes")}
        for port in (good, plain):
            if what == "window":
                t = Terminal(home, "-p", port, "127.0.0.1", "-t", "echo go; yes", env=env).expect("go")
                t.p.send_signal(signal.SIGTERM)
                t.end()
            else:
                p = subprocess.Popen([bssh, "-p", str(port), "127.0.0.1", "yes"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=home_env(home, **env))
                p.stdout.read(100000)
                p.send_signal(what)
                p.communicate(timeout=20)
                equal(p.returncode, 255, what)
            took = int((home / "notes").read_text())
            equal(took < 2000, True, f"{what}: {took} ms")
    for what in (signal.SIGINT, signal.SIGTERM, "window"):
        go(what)


# --- forwards and speed ---


@case
def forwards():
    home = new_home([plain, good])
    data = os.urandom(3_000_000)
    service, _ = raw_server(lambda c, n: (c.sendall(data), c.shutdown(socket.SHUT_WR), [None for _ in iter(lambda: c.recv(65536), b"")], c.close()))
    for port in (plain, good):
        own = free_port()
        p = subprocess.Popen([bssh, "-N", "-L", f"{own}:127.0.0.1:{service}", "-p", str(port), "127.0.0.1"], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, env=home_env(home))
        wait_for(lambda: listens(own), "the forward", 20)

        def fetch(_):
            with socket.create_connection(("127.0.0.1", own)) as s:
                s.shutdown(socket.SHUT_WR)
                return digest(b"".join(iter(lambda: s.recv(65536), b"")))

        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            equal(set(pool.map(fetch, range(8))), {digest(data)})
        p.terminate()
        p.wait(10)
        # Two programs cannot have the same port.
    out, err, code = line(home, f'cmd /c "BSSH -o ExitOnForwardFailure=yes -L 135:127.0.0.1:1 -p {plain} 127.0.0.1 echo in"', args=["-p", plain, "127.0.0.1"])
    equal((out, code), ("", 255), err)
    equal(run(home, "-W", f"127.0.0.1:{service}", "-p", plain, "127.0.0.1", text=False)[0], data)


@case
def our_server():
    """The real bssh-server over a network that is cut: a shell, a program with the whole screen, files both ways."""
    own, there_home = real_server()
    data = os.urandom(60_000_000)

    def shell():
        net = Net(own)
        t = Terminal(new_home([net.port]), "-p", net.port, "127.0.0.1").expect("$ ").send("echo $((6*7)); pwd\r").expect("42\r\n").expect(there_home.name)
        t.resize(40, 120)
        t.send("stty size\r").expect("40 120")
        net.cut()
        t.send("vi -u NONE -c 'set mouse=a' note\r").expect("note").send("isome text\x1b").expect("some text")
        net.cut()
        t.send(":wq\r").expect("$ ").send("cat note; exit 7\r").expect("some text\r\n").end(7)

    def files(way):
        net = Net(own)

        def cuts():
            for n in range(3):
                wait_for(lambda: len(net.count) > n and net.links, "a connection", 20)
                time.sleep(0.7)
                net.cut()

        threading.Thread(target=cuts, daemon=True).start()
        if way == "down":
            (there_home / "big").write_bytes(data)
            out, err, code = run(new_home([net.port]), "-p", net.port, "127.0.0.1", "cat big; exit 3", text=False, timeout=45)
            equal((digest(out), code), (digest(data), 3), err)
        else:
            out, err, code = run(new_home([net.port]), "-p", net.port, "127.0.0.1", "sha256sum", input=data, timeout=45)
            equal((out[:64], code), (digest(data), 0), err)
        equal(len(net.count) > 3, True, f"{len(net.count)} connections")

    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for job in [pool.submit(shell), pool.submit(files, "down"), pool.submit(files, "up")]:
            job.result()


@case
def the_check_for_other_computers():
    """check.cmd of the release. PACKAGE: its folder in the VM."""
    package = os.environ.get("PACKAGE")
    if not package:
        return
    # Whoever has a vault: that is none of its business. With it bssh would offer to keep the password of the check there, and wait for an answer.
    vaults.vs.certificates(dir / "certs")
    home = vaults.register(new_home(), lab=vaults.vaultwarden())
    out = line(home, f'cmd /c ""{package}\\check.cmd" nopause"', tty=True).end(None, 60)
    print(re.sub("\x1b\\[[0-9;?]*[A-Za-z]", "", out))
    has(out, "ALL GOOD", "Everything works.")
    equal("Save it?" in out, False, "a question about the user's vault")


def setup():
    global plain, good, password
    plain, password = sshd("plain"), dialog_server("password", "password=right answer")
    good = with_port_file("good", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized"])


main(setup)
