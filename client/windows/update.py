#!/usr/bin/env python3
"""`bssh install`, `bssh update` and `bssh uninstall` in the Windows VM: client/windows/update.py C:/WHERE/bssh-tried.exe [PATTERN]

The program is client/tried.blood, built there. The place for releases is here, and the VM reaches it at the same ports of its own. Every case has a home, and
a place in the registry, of its own: nothing touches the PATH of the user there, or the list of installed apps."""
import sys

sys.dont_write_bytecode = True
import pathlib

exe = sys.argv.pop(1)
sys.path[:0] = [str(pathlib.Path(__file__).resolve().parent.parent), str(pathlib.Path(__file__).resolve().parent.parent / "cockpit")]
import update as linux
from update import *

cases.clear()  # Those of Linux came along.
VM = "/srv/vm/bin"
number = f"{os.getpid()}"
THERE = f"C:/Users/bssh/AppData/Local/Temp/bssh-update-{number}"
REGISTRY = f"Software\\bssh-test-{number}\\"
APPS = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\bssh"
STARTED = r"""
$ProgressPreference = 'SilentlyContinue'; $OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8
while ($null -ne ($l = [Console]::In.ReadLine())) {
  $all = try { Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($l))) 2>&1 | Out-String -Width 4000 } catch { "THROWN $_" }
  [Console]::Out.WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$all))); [Console]::Out.Flush()
}
"""


class Shell:
    """A PowerShell that stays, because starting one takes a second. With the ports of a hub, if there is one."""

    def __init__(self, *ports):
        # On both kinds of address: Windows takes two seconds to believe that nobody listens at ::1.
        ways = [x for p in ports for at in ("127.0.0.1", "[::1]") for x in ("-R", f"{at}:{p}:127.0.0.1:{p}")]
        code = base64.b64encode(STARTED.encode("utf-16-le")).decode()
        self.p = subprocess.Popen([f"{VM}/ssh", *ways, f"pwsh -NoProfile -NonInteractive -EncodedCommand {code}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.lock = threading.Lock()
        shells.append(self)

    def do(self, text):
        with self.lock:
            self.p.stdin.write(base64.b64encode(text.encode()) + b"\n")
            self.p.stdin.flush()
            line = b""
            while not line.endswith(b"\n"):
                if not select.select([self.p.stdout], [], [], 40)[0]:
                    raise Wrong(f"no answer from the VM to: {text}")
                more = os.read(self.p.stdout.fileno(), 65536)
                if not more:
                    break
                line += more
        if not line:
            raise Wrong("the VM went away")
        said = base64.b64decode(line).decode().replace("\r\n", "\n").strip()
        if said.startswith("THROWN"):
            raise Wrong(said)
        return said


shells = []


class There:
    """A home in the VM, and what goes on in it."""

    def __init__(self, hub, name, **more):
        self.sh = Shell(hub.front.port, hub.store.port) if hub else Shell()
        self.home, self.registry = f"{THERE}/{name}", f"{REGISTRY}{name}\\"
        self.root = f"{self.home}/AppData/Local/Programs/bssh"
        self.bin = f"{self.root}/bin"
        say = {"at": f"https://localhost:{hub.front.port}", "host": f"127.0.0.1:{hub.store.port}", "key": public["one"]} if hub else {}
        say |= {"ca": f"{THERE}/ca.pem", "registry": self.registry, **more}
        self.world = "".join(f"{k} {v}\n" for k, v in say.items())
        self.sh.do(f"New-Item -ItemType Directory -Force '{self.home}' | Out-Null; $env:BSSH_TEST_HOME='{self.home}'; $env:BSSH_TEST_UPDATE='{self.home}/world'; $env:BSSH_UPDATE=''")
        self.told(self.world)

    def told(self, text):
        self.sh.do(f"[IO.File]::WriteAllText('{self.home}/world', '{text}')")

    def package(self, version):
        """What somebody has unpacked."""
        to = f"{self.home}/package-{version}"
        self.sh.do(f"""New-Item -ItemType Directory -Force '{to}' | Out-Null
            Copy-Item '{THERE}/tried.exe' '{to}/bssh.exe'; Copy-Item '{THERE}/vcruntime140.dll' '{to}/'
            $f = [IO.File]::Open('{to}/bssh.exe', 'Append'); $b = [Text.Encoding]::ASCII.GetBytes('{f"BSSH-TRIED {version}".ljust(32)}'); $f.Write($b, 0, 32); $f.Close()
            [IO.File]::WriteAllText('{to}/bssh-ksm.exe', 'ksm {version}'); [IO.File]::WriteAllText('{to}/README.txt', 'readme'); [IO.File]::WriteAllText('{to}/other.txt', 'x')""")
        return f"{to}/bssh.exe"

    def run(self, program, *args, stdin=None):
        """What it says, and its exit status."""
        given = f"'{stdin}' | " if stdin is not None else ""
        said = self.sh.do(f"{given}& '{program}' {' '.join(args)} 2>&1 | % {{ \"$_\" }}; \"exit $LASTEXITCODE\"")
        text, code = said.rsplit("exit ", 1) if "exit " in said else (said, "-1")
        return text.strip(), int(code)

    def good(self, program, *args, **more):
        text, code = self.run(program, *args, **more)
        equal(code, 0, text)
        return text

    def bssh(self, *args):
        return self.run(f"{self.bin}/bssh.exe", *args)

    def installed(self, version):
        self.good(self.package(version), "install")
        self.sh.do(f"Remove-Item '{self.root}/news'")
        return self

    def counts(self):
        text, code = self.bssh("-V")
        equal(code, 0, text)
        return text.removeprefix("bssh ")

    def versions(self):
        return self.sh.do(f"(Get-ChildItem -Force '{self.root}/versions' -ErrorAction Ignore).Name -join ' '").split()

    def set_path(self, value, kind="ExpandString"):
        text = base64.b64encode((value or "").encode()).decode()
        self.sh.do(f"""$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('{self.registry}Environment')
            {f"$k.DeleteValue('Path', $false)" if value is None else f"$k.SetValue('Path', [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{text}')), '{kind}')"}; $k.Close()""")

    def path(self):
        said = self.sh.do(f"""$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('{self.registry}Environment')
            if ($k -and $k.GetValueNames() -contains 'Path') {{ [string]$k.GetValueKind('Path') + '|' + $k.GetValue('Path', $null, 'DoNotExpandEnvironmentNames') + '|' }} else {{ 'none' }}""").replace("\n", "")
        return None if said == "none" else tuple(said.split("|")[:2])

    def app(self):
        return dict(l.split("=", 1) for l in self.sh.do(f"""$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('{self.registry}{APPS}'); if ($k) {{ $k.GetValueNames() | % {{ $_ + '=' + $k.GetValue($_) }} }}""").splitlines())

    def exists(self, path):
        return self.sh.do(f"Test-Path '{path}'") == "True"

    def wait(self, f, what, seconds=30):
        return wait_for(lambda: f() or time.sleep(0.2), what, seconds)

    def looked(self, days):
        self.sh.do(f"[IO.File]::WriteAllText('{self.root}/looked', \"at {int(time.time() - days * 86400)}`n\")")

    def behind(self):
        """Starts it as a terminal would, and waits until it has done everything."""
        equal(self.bssh("update", "--behind"), ("", 0))

    def left(self):
        """Starts something of the installed bssh that goes on until somebody ends it."""
        self.sh.do(f"""$i = [Diagnostics.ProcessStartInfo]::new('{self.bin}/bssh.exe', 'install --wait'); $i.RedirectStandardInput = $true; $i.RedirectStandardError = $true; $i.UseShellExecute = $false
            $global:left = [Diagnostics.Process]::Start($i); while (($l = $left.StandardError.ReadLine()) -notmatch 'Press Enter') {{ if ($null -eq $l) {{ throw 'it ended' }} }}""")

    def end_left(self):
        self.sh.do("$left.StandardInput.WriteLine(''); $left.WaitForExit(); $left.ExitCode")

    def begin(self, program, *args):
        """Starts it and does not wait."""
        self.sh.do(f"$global:p = Start-Process '{program}' -ArgumentList '{' '.join(args)}' -PassThru -WindowStyle Hidden; $null = $p.Handle")

    def ended(self):
        return int(self.sh.do("if ($p.WaitForExit(30000)) { $p.ExitCode } else { 'it goes on' }"))

    def stopped_at(self, step, program, *args):
        self.told(f"{self.world}stop {step}\n")
        self.begin(program, *args)
        self.sh.do(f"""for ($i = 0; $i -lt 300 -and -not (Test-Path '{self.home}/world.stopped'); $i++) {{ Start-Sleep -Milliseconds 50 }}
            if (-not (Test-Path '{self.home}/world.stopped')) {{ throw 'it did not stop at {step}' }}; Remove-Item '{self.home}/world.stopped'""")

    def killed_at(self, step, program, *args):
        self.stopped_at(step, program, *args)
        self.sh.do("Stop-Process -Force $p; $p.WaitForExit()")
        self.told(self.world)


def windows_files(version):
    return [("bssh.exe", True, windows_program + f"BSSH-TRIED {version}".ljust(32).encode()), ("bssh-ksm.exe", True, f"ksm {version}".encode()), ("vcruntime140.dll", False, runtime), ("README.txt", False, b"readme")]


def back(path):
    return path.replace("/", "\\")


@case
def installs_and_removes():
    t = There(None, "plain")
    t.set_path("%USERPROFILE%\\x;C:\\b")
    said = t.good(t.package("0.1.0"), "install")
    has(said, f"bssh 0.1.0 is installed: {back(t.bin)}\\bssh.exe", "its directory is on your PATH now. Open a new terminal, and type: bssh")
    equal("may be able to write" in said, False, said)
    equal(t.path(), ("ExpandString", f"%USERPROFILE%\\x;C:\\b;{back(t.bin)}"))
    equal(t.sh.do(f"(Get-ChildItem '{t.root}/versions/0.1.0').Name -join ' '"), "bssh-ksm.exe bssh.exe README.txt vcruntime140.dll")
    equal(t.sh.do(f"$i = Get-Item '{t.bin}'; [string]$i.LinkType + ' ' + $i.Target"), f"Junction {back(t.root)}\\versions\\0.1.0")
    # Only the user, the system and administrators, and nothing from above.
    rules = t.sh.do(f"foreach ($f in '{t.root}', '{t.root}/versions/0.1.0/bssh-ksm.exe') {{ (Get-Acl $f).Sddl }}").splitlines()
    for r in rules:
        equal([(a.split(";")[0], a.split(";")[2]) for a in re.findall(r"\(([^)]*)\)", r.split("D:")[1])], [("A", "FA")] * 3, r)
        has(r, ";SY)", ";BA)")
    has(rules[0], "D:P")
    equal(t.counts(), "0.1.0")
    a = t.app()
    size = int(a.pop("EstimatedSize"))
    equal(a, {"DisplayName": "bssh (Better SSH)", "DisplayVersion": "0.1.0", "Publisher": "Better SSH", "DisplayIcon": f"{back(t.bin)}\\bssh.exe", "InstallLocation": back(t.root), "URLInfoAbout": "https://github.com/fkeil/betterssh",
        "UninstallString": f'"{back(t.bin)}\\bssh.exe" uninstall --wait', "QuietUninstallString": f'"{back(t.bin)}\\bssh.exe" uninstall', "NoModify": "1", "NoRepair": "1"})
    equal(size * 1024 > len(windows_program), True, size)
    # Once more, from the installed one and from the package.
    has(t.bssh("install")[0], "bssh 0.1.0 is installed already", "was on your PATH already")
    t.good(t.package("0.1.0"), "install")
    equal((t.versions(), t.path()[1].count(";")), (["0.1.0", "0.1.0-2"], 2))
    t.sh.do(f"[IO.Directory]::CreateDirectory('{t.home}/AppData/Roaming/bssh'); [IO.File]::WriteAllText('{t.home}/AppData/Roaming/bssh/hosts.toml', 'mine'); [IO.File]::WriteAllText('{t.root}/mine', 'mine')")
    # As Windows' list of apps does it: the program that ends here lies in what has to go.
    has(t.sh.do(f"'' | cmd /c '\"{a['UninstallString']}\"' 2>&1 | % {{ \"$_\" }}; $LASTEXITCODE"), "bssh is removed", "Press Enter", "there is something in it that is not from bssh")
    equal((t.path(), t.app()), (("ExpandString", "%USERPROFILE%\\x;C:\\b"), {}))
    t.wait(lambda: t.sh.do(f"(Get-ChildItem -Force '{t.root}/..').Name -join ' '") == "bssh", "the end of the files")
    equal(t.sh.do(f"(Get-ChildItem -Force '{t.root}').Name -join ' '"), "mine")
    equal(t.sh.do(f"[IO.File]::ReadAllText('{t.home}/AppData/Roaming/bssh/hosts.toml')"), "mine")
    text, code = t.run(t.package("0.1.0"), "uninstall")
    equal(code, 255)
    has(text, "nothing to remove")


def path_goes_and_comes(name, table):
    """`table`: what the PATH is before, and with bssh on it. HERE is the directory of bssh."""
    t = There(None, name).installed("0.1.0")
    here = back(t.bin)
    for before, kind, after in table:
        t.set_path(before, kind)
        want = (kind, after.replace("HERE", here))
        has(t.good(f"{t.bin}/bssh.exe", "install"), "on your PATH now")
        equal(t.path(), want, f"{before!r}")
        has(t.good(f"{t.bin}/bssh.exe", "install"), "was on your PATH already")
        equal(t.path(), want, f"{before!r} again")
        # The way back, letter by letter.
        t.good(f"{t.root}/versions/0.1.0/bssh.exe", "uninstall")
        equal(t.path(), (kind, before) if before else None, f"{before!r} after")
        t.installed("0.1.0")


@case
def the_path_stays_what_it_is():
    path_goes_and_comes("path", ((None, "ExpandString", "HERE"), ("", "String", "HERE"), ("C:\\a", "String", "C:\\a;HERE"), ("C:\\a;", "String", "C:\\a;HERE;"),
        ("%SystemRoot%\\x;%NOTHING%;;C:\\ä ö", "ExpandString", "%SystemRoot%\\x;%NOTHING%;;C:\\ä ö;HERE")))


@case
def a_long_path_and_one_with_quotes():
    long = ";".join(f"C:\\some directory\\number {i}" for i in range(120))
    path_goes_and_comes("long", ((long, "ExpandString", f"{long};HERE"), (long, "String", f"{long};HERE"), ('C:\\a;"C:\\b;c', "String", 'HERE;C:\\a;"C:\\b;c'), ('"C:\\b;c";D:\\', "String", '"C:\\b;c";D:\\;HERE')))


@case
def a_path_that_has_it_or_cannot_have_it():
    t = There(None, "has").installed("0.1.0")
    here = back(t.bin)
    for one in (here.upper(), here + "\\", f'"{here}"', here.replace("\\", "/"), "%BSSH_TEST_HOME%\\AppData\\Local\\Programs\\bssh\\bin\\\\", f"C:\\a;{here.lower()}\\;C:\\b"):
        t.set_path(one)
        has(t.good(f"{t.bin}/bssh.exe", "install"), "was on your PATH already")
        equal(t.path(), ("ExpandString", one))
    # What cannot be changed without a loss stays.
    for value, kind, why in ((";".join(["C:\\x" * 100] * 80)[:31990], "ExpandString", "so long that nothing more goes into it"), ("x", "MultiString", "could not be changed")):
        if kind == "MultiString":
            t.sh.do(f"[Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('{t.registry}Environment').SetValue('Path', [string[]]('a','b'), 'MultiString')")
        else:
            t.set_path(value, kind)
        was = t.path()
        text, code = t.bssh("install")
        equal((code, t.path()), (1, was), text)
        has(text, why, here)


@case
def updates_while_the_old_one_runs():
    hub = Hub()
    t = There(hub, "running").installed("0.1.0")
    hub.publish("0.2.0", windows_files("0.2.0"))
    t.left()
    text, code = t.bssh("update", "--check")
    equal(code, 1, text)
    has(text, "there is bssh 0.2.0")
    text, code = t.bssh("update")
    equal((code, t.counts(), t.versions(), t.app()["DisplayVersion"]), (0, "0.2.0", ["0.1.0", "0.2.0"], "0.2.0"), text)
    equal(t.sh.do(f"[IO.File]::ReadAllText('{t.bin}/bssh-ksm.exe')"), "ksm 0.2.0")
    equal(t.sh.do(f"[IO.File]::ReadAllText('{t.root}/versions/0.1.0/bssh-ksm.exe')"), "ksm 0.1.0")
    t.behind()
    equal(t.versions(), ["0.1.0", "0.2.0"], "the old one still runs")
    # Someone who removes it in the middle of that loses no session.
    t.end_left()
    t.behind()
    equal(t.versions(), ["0.2.0"])
    t.left()
    text, code = t.run(t.package("0.2.0"), "uninstall")
    equal((code, t.app(), t.path()), (0, {}, None), text)
    has(text, "a bssh is still running", "-removed")
    equal(t.exists(t.root), False)
    t.end_left()
    t.wait(lambda: t.sh.do(f"(Get-ChildItem -Force '{t.root}/..').Name -join ' '") == "", "the end of the files")
    servers = {(tuple(h.items())[1:]) for s in (hub.front, hub.store) for _, _, h, _ in s.asked}
    equal(servers, {(("user-agent", "bssh"), ("accept", "*/*"), ("accept-encoding", "identity"), ("connection", "close"))})


@case
def updates_by_itself_and_says_so_once():
    hub = Hub().publish("0.2.0", windows_files("0.2.0"))
    t = There(hub, "itself").installed("0.1.0")
    # A real console of Windows, over the ssh server of the VM.
    command = f"$env:BSSH_TEST_HOME='{t.home}'; $env:BSSH_TEST_UPDATE='{t.home}/world'; & '{t.bin}/bssh.exe'; 'ended'"
    code = base64.b64encode(command.encode("utf-16-le")).decode()
    seen = []
    for part in (("bssh",), ("bssh is now 0.2.0",), ("bssh",)):
        w = Terminal(dir / "home", program=f"{VM}/ssh", *["-tt", f"pwsh -NoProfile -EncodedCommand {code}"], env={"TERM": "xterm-256color", "HOME": REAL_HOME}, size=(36, 120))
        # Whoever is asked for a colour answers here, as a terminal does.
        w.expect(part[0], 30)
        if not seen:
            t.wait(lambda: t.counts() == "0.2.0", "the update")
        if len(seen) == 1:
            t.wait(lambda: t.versions() == ["0.2.0"], "the end of the old one")
        time.sleep(1)
        while w.more(0):
            pass
        w.send(ESC)
        w.expect("ended", 20)
        seen.append(w.out.decode(errors="replace"))
        w.end(seconds=20)
    equal(["is now 0.2.0" in s for s in seen], [False, True, False])
    t.behind()
    equal(t.app()["DisplayVersion"], "0.2.0")


@case
def a_slow_server_holds_up_nothing_there():
    hub = Hub().publish("0.2.0", windows_files("0.2.0"))
    t = There(hub, "slow").installed("0.1.0")
    packed, gate = hub.files[f"/download/v0.2.0/bssh-{linux.COMPUTER}.pack"], threading.Event()

    def slowly(s, c, *a):
        c.sendall(vs.answer(200, packed)[:5000])
        gate.wait(60)
        c.sendall(vs.answer(200, packed)[5000:])
    hub.store.trick("pack", slowly)
    t.begin(f"{t.bin}/bssh.exe", "update", "--behind")
    t.wait(lambda: any("pack" in p for _, p, _, _ in hub.store.asked), "the package")
    # It has begun with the package, and everybody else can do what they want.
    t.installed("0.3.0")
    gate.set()
    equal((t.ended(), t.counts(), [v for v in t.versions() if v.startswith("0.2")]), (0, "0.3.0", []))
    # What it has seen is remembered, whoever looked.
    hub.store.tricks.clear()
    hub.publish("0.5.0", windows_files("0.5.0")).publish("0.4.0", windows_files("0.4.0"))
    hub.latest = "0.5.0"
    equal(t.bssh("update", "--check")[1], 1)
    hub.latest = "0.4.0"
    text, code = t.bssh("update")
    equal((code, t.counts()), (255, "0.3.0"), text)
    has(text, "this is bssh 0.4.0, but bssh 0.5.0 was there before")


@case
def nothing_comes_into_an_uninstall_there():
    hub = Hub().publish("0.2.0", windows_files("0.2.0"))
    t = There(hub, "into").installed("0.1.0")
    program, other = f"{t.root}/versions/0.1.0/bssh.exe", t.package("0.3.0")
    t.stopped_at("unlinked", program, "uninstall")
    # The junction is gone, and the rest is about to. Others have a world without the stop.
    t.sh.do(f"[IO.File]::WriteAllText('{t.home}/world2', '{t.world}'); $env:BSSH_TEST_UPDATE='{t.home}/world2'")
    for what in ((other, "install"), (program, "update")):
        text, code = t.run(*what)
        equal(code, 255, text)
        has(text, "another bssh is installing something at this moment")
    t.told(t.world)
    equal(t.ended(), 0)
    equal((t.exists(t.root), t.path(), t.app()), (False, None, {}))
    t.wait(lambda: t.sh.do(f"(Get-ChildItem -Force '{t.root}/..').Name -join ' '") == "", "the end of the files")


@case
def others_who_can_write_above_it():
    t = There(None, "above")
    t.sh.do(f"New-Item -ItemType Directory '{t.home}/AppData/Local/Programs' | Out-Null; icacls '{t.home}/AppData/Local/Programs' /grant '*S-1-1-0:(OI)(CI)M' | Out-Null")
    has(t.good(t.package("0.1.0"), "install"), f"somebody else may be able to write to {back(t.home)}\\AppData\\Local\\Programs, ", f'icacls "{back(t.home)}\\AppData\\Local\\Programs"')
    # What is bssh's own has rules of its own.
    equal("WD" in t.sh.do(f"(Get-Acl '{t.root}').Sddl.Split('D:')[1]"), False)


@case
def believes_only_what_is_signed_there():
    hub = Hub().publish("0.1.0", windows_files("0.1.0")).publish("0.2.0", windows_files("0.2.0"))
    t = There(hub, "wrong").installed("0.1.0")
    name = f"/download/v0.2.0/bssh-{linux.COMPUTER}.pack"
    good = dict(hub.files)

    def refuses(why):
        text, code = t.bssh("update")
        equal((code, t.counts(), t.versions()), (255, "0.1.0", ["0.1.0"]), text)
        has(text, why)
        hub.files = dict(good)
        hub.front.tricks.clear(), hub.store.tricks.clear()

    hub.files[f"/download/v0.2.0/{LIST}"] = good[f"/download/v0.2.0/{LIST}"].replace(b"0.2.0\n", b"0.3.0\n")
    refuses("is not signed with a key")
    hub.files[name] = good[name][:-1] + b"x"
    refuses("is not the one that the list of the release means")
    hub.store.trick("pack", lambda s, c, *a: c.sendall(vs.answer(200, good[name])[:-1000]))
    refuses("ended the connection in the middle")
    hub.front.trick(".", (302, b"", f"Location: http://localhost:{hub.front.port}/"))
    refuses("without https")
    hub.publish("0.2.0", [("nul.txt", False, b"x"), *windows_files("0.2.0")])
    refuses("wrong list of files")
    hub.publish("0.2.0", [("bssh.exe", True, b"MZ nothing that runs")])
    refuses("does not run on this computer")


def killed(steps, name):
    hub = Hub().publish("0.2.0", windows_files("0.2.0"))
    t = There(hub, name)
    for step in steps:
        t.installed("0.1.0")
        t.killed_at(step, f"{t.bin}/bssh.exe", "update")
        equal(t.counts(), "0.2.0" if step == "switched" else "0.1.0", step)
        text, code = t.bssh("update")
        equal((code, t.counts()), (0, "0.2.0"), f"{step}: {text}")
        t.behind()
        equal(len(t.versions()), 1, f"{step}: {t.versions()}")


@case
def killed_early():
    killed(("got", "made", "wrote", "ran"), "early")


@case
def killed_late():
    killed(("named", "noted", "switched"), "late")
    t = There(None, "first")
    for step in ("wrote", "named", "noted"):
        t.killed_at(step, t.package("0.1.0"), "install")
        equal(t.exists(f"{t.bin}/bssh.exe"), False)
    t.installed("0.1.0")
    t.killed_at("unlinked", f"{t.bin}/bssh.exe", "uninstall")
    text, code = t.run(t.package("0.1.0"), "uninstall")
    equal((code, t.exists(t.root), t.path(), t.app()), (0, False, None, {}), text)


def windows_setup():
    global windows_program, runtime
    setup()
    first = Shell()
    first.do(f"New-Item -ItemType Directory '{THERE}' | Out-Null; Copy-Item '{exe}' '{THERE}/tried.exe'; Copy-Item (Get-Command vcruntime140.dll -ErrorAction Ignore).Source '{THERE}/vcruntime140.dll' -ErrorAction Ignore")
    sh(f"{VM}/push", dir / "certs" / "ca.pem", f"{THERE}/ca.pem")
    sh(f"{VM}/pull", f"{THERE}/tried.exe", dir / "tried.exe")
    sh(f"{VM}/pull", f"{THERE}/vcruntime140.dll", dir / "vcruntime140.dll")
    windows_program, runtime = (dir / "tried.exe").read_bytes(), (dir / "vcruntime140.dll").read_bytes()
    linux.COMPUTER = "windows-" + ("arm64" if first.do("$env:PROCESSOR_ARCHITECTURE") == "ARM64" else "x86_64")


if __name__ == "__main__":
    os.environ["BUILT"] = "yes"
    try:
        main(windows_setup)
    finally:
        for s in shells:
            with contextlib.suppress(OSError):
                s.p.stdin.close()
            with contextlib.suppress(subprocess.TimeoutExpired):
                s.p.wait(3)
            s.p.kill()
        subprocess.run([f"{VM}/ssh", f"Remove-Item -Recurse -Force -ErrorAction Ignore '{THERE}'; Remove-Item -Recurse -Force -ErrorAction Ignore 'HKCU:/{REGISTRY}'; Test-Path '{THERE}'"], timeout=60)
