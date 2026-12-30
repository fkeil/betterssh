#!/usr/bin/env python3
"""`bssh key add` for the OpenSSH server of Windows: client/windows/enrol.py [PATTERN]

All of it takes about two minutes, because PowerShell starts so slowly there. bssh runs here. Each case has an sshd of its own in the VM, started from the one that is installed there, at a port of the VM's loopback and
with another USERPROFILE and ProgramData, so the VM's own server and its key files are left alone. See /srv/vm/bin/start."""
import json, os, pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from rig import *

VM = "/srv/vm/bin"
USER = "bssh"
SHARED = "all administrators of 127.0.0.1 share one key file. The key will let you in as any of them. Add it? (yes/no): "
OWN, COMMON = "profile/.ssh/authorized_keys", "data/ssh/administrators_authorized_keys"
SCRIPT = r"""
$ErrorActionPreference='Stop'
$sshd=(Get-Command sshd.exe -ea 0).Source; if(!$sshd){$sshd="$env:ProgramFiles\OpenSSH\sshd.exe"}
$root=(New-Item -ItemType Directory "$env:TEMP\bssh-enrol-$PID").FullName
$running=@()
try{
$ask=[Console]::In.ReadLine()|ConvertFrom-Json
foreach($c in $ask){
$d="$root\$($c.name)"
foreach($p in 'profile','data\ssh'){$null=New-Item -ItemType Directory -Force "$d\$p"}
foreach($f in $c.files){$null=New-Item -ItemType Directory -Force (Split-Path "$d\$($f.path)");[IO.File]::WriteAllBytes("$d\$($f.path)",[Convert]::FromBase64String($f.data));if($f.fixed){(Get-Item "$d\$($f.path)").IsReadOnly=$true}}
$null=icacls "$d\host" /inheritance:r /grant:r "$(whoami):F" 'SYSTEM:F'
$keys=($c.reads|%{"$d\$_".Replace('\','/')}) -join ' '
[IO.File]::WriteAllText("$d\conf","Port $($c.port)`nListenAddress 127.0.0.1`nHostKey $d/host`nPidFile none`nStrictModes no`nPasswordAuthentication no`nAuthorizedKeysFile $keys`nSetEnv USERPROFILE=$d\profile ProgramData=$d\data`n".Replace("$d/",$d.Replace('\','/')+'/'))
$running+=Start-Process -PassThru -WindowStyle Hidden $sshd -ArgumentList '-D','-f',"$d\conf",'-E',"$d\log"}
'ready'
$null=[Console]::In.ReadLine()
$out=foreach($c in $ask){$d="$root\$($c.name)"
@{name=$c.name;log=[string](Get-Content -Raw "$d\log" -ea 0);files=@(foreach($p in 'profile\.ssh\authorized_keys','data\ssh\administrators_authorized_keys'){if(Test-Path "$d\$p"){@{path=$p.Replace('\','/');data=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$d\$p"));rule=(Get-Acl "$d\$p").Sddl}}})}}
'files '+(ConvertTo-Json -Depth 5 -Compress @($out))
}finally{
$running|Stop-Process -Force -ea 0
Start-Sleep -Milliseconds 300
Get-ChildItem -Recurse -File $root|%{$_.IsReadOnly=$false}
Remove-Item -Recurse -Force $root}
"""
DELETED, WORKS = "The new key was deleted", "The key works"


class Plan:
    """A server whose user has `content` in the key file, what bssh asks and says there, and what is in the file at the end: `content` and `gap`,
    and the new key if it works. `common`: the file is that of all administrators. `key`: not a new one, but this one."""

    def __init__(self, name, content, *steps, gap=b"", common=False, reads=("user.pub", OWN, COMMON), fixed=False, key=None):
        self.name, self.content, self.steps, self.gap, self.reads, self.key = name, content, steps, gap, reads, key
        self.path, self.works, self.common, self.fixed, self.blob = COMMON if common else OWN, WORKS in steps, common, fixed, None

    def ask(self):
        """For the script in the VM."""
        self.port = free_port()
        files = {"host": (dir / "host-ed25519").read_bytes(), "user.pub": (dir / "user-ed25519.pub").read_bytes()}
        if not self.common:
            files["data/ssh/sshd_config"] = b"# somebody who wants no common file\nPort 22\n"
        if self.content is not None:
            files[self.path] = self.content
        return {"name": self.name, "port": self.port, "reads": self.reads, "files": [{"path": k, "data": b64(v), "fixed": self.fixed and k == self.path} for k, v in files.items()]}

    def run(self):
        to = f"{USER}@127.0.0.1"
        home = new_home([self.port])
        # Nothing may be written before it is certain that it goes to the right place. The shell there is PowerShell.
        out, err, _ = run(home, "-p", self.port, to, "echo $env:USERPROFILE $env:ProgramData", timeout=40)
        if not re.fullmatch(rf".*\\{self.name}\\profile\s+.*\\{self.name}\\data\s*", out):
            raise Wrong(f"this sshd does not keep to its own directories: {out} {err}")
        if self.key:
            shutil.copy(dir / f"user-{self.key}", home / ".ssh/id_ecdsa")
        t = Terminal(home, "key", "add", "-p", self.port, to).expect("[new]: ", 30).send("1\r" if self.key else "\r")
        if not self.key:
            t.expect("for none: ").send("\r")
        for s in self.steps:
            t = t.send(s[1:]) if s.startswith(">") else t.expect(s, 60)
        text = t.end(0 if self.works else 1, 60)
        clean(text)
        made = home / f".ssh/id_ed25519_{USER}@127.0.0.1_{self.port}"
        equal(made.exists(), self.works and not self.key, text)
        if made.exists():
            self.blob = sh("ssh-keygen", "-y", "-P", "", "-f", made).split()[1].encode()
            (home / ".ssh/id_ed25519").unlink()
            equal(run(home, "-p", self.port, to, "echo in", timeout=40)[::2], ("in\r\n", 0))

    def check(self, files):
        got = files.get(self.path)
        data = base64.b64decode(got["data"])
        before = (self.content or b"") + self.gap
        line = rb"ssh-ed25519 " + re.escape(self.blob) + rb" bssh:[^ \r\n]+\n" if self.blob else b""
        equal((data[:len(before)], bool(re.fullmatch(line, data[len(before):]))), (before, True), (self.name, data))
        if self.common and self.content is None:
            equal(sorted(re.findall(r"\(.*?\)", got["rule"])), ["(A;;FA;;;BA)", "(A;;FA;;;SY)"], got["rule"])


def b64(data):
    return base64.b64encode(data).decode()


def setup():
    global vm, plans
    key = lambda name: (dir / f"user-{name}.pub").read_bytes().strip()
    others = b"# mine\r\n" + key("ecdsa")
    same = b"\r\n" + key("stranger") + b" x\r\n"
    limited = b"\r\nrestrict " + key("stranger") + b"\r\n"
    plans = [p for p in (
        Plan("fresh", None, WORKS),
        Plan("no_line_end", others, WORKS, gap=b"\n"),
        Plan("common_fresh", None, SHARED, ">yes\r", WORKS, common=True),
        Plan("common_others", others + b"\r\n", SHARED, ">yes\r", WORKS, common=True),
        Plan("common_no", others, SHARED, ">no\r", DELETED, common=True),
        Plan("utf16", "# mine\r\n".encode("utf-16"), "is in UTF-16", DELETED),
        Plan("read_only", others, "could not write", "authorized_keys. Is the disk full", DELETED, fixed=True),
        Plan("there_already", others + same, WORKS, key="stranger"),
        Plan("limited", others + limited, "with restrictions that only you can take away there: restrict ssh-ed25519", key="stranger", reads=["user.pub"]),
        # sshd reads another file, so the line goes away again. Only the line end behind the last line stays.
        Plan("useless", others, "Trying the key", "The key was taken off 127.0.0.1 again", DELETED, gap=b"\n", reads=["user.pub"]),
    ) if only.search(p.name)]
    (dir / "enrol.ps1").write_text(SCRIPT)
    there = f"C:/enrol-{os.getpid()}.ps1"
    sh(f"{VM}/push", dir / "enrol.ps1", there)
    asks = [p.ask() for p in plans]
    vm = subprocess.Popen([f"{VM}/ssh", *(x for p in plans for x in ("-L", f"127.0.0.1:{p.port}:127.0.0.1:{p.port}")), f"try {{ & {there} }} finally {{ Remove-Item {there} }}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    vm.stdin.write(json.dumps(asks) + "\n")
    vm.stdin.flush()
    if vm.stdout.readline().strip() != "ready":
        sys.exit("the VM is not ready")
    ended = threading.Semaphore(0)
    for p in plans:
        def one(p=p):
            try:
                p.run()
            finally:
                ended.release()
        one.__name__ = p.name
        case(one)

    def files():
        for _ in plans:
            ended.acquire()
        vm.stdin.write("\n")
        vm.stdin.close()
        said = vm.stdout.read()
        vm.wait(20)
        got = {c["name"]: {f["path"]: f for f in c["files"]} for c in json.loads(said[said.index("files ") + 6:])}
        for p in plans:
            p.check(got[p.name])
    files.__name__ = "the files of " + " ".join(p.name for p in plans)
    case(files)


try:
    main(setup)
finally:
    if "vm" in globals() and vm.poll() is None:
        with contextlib.suppress(OSError):
            vm.stdin.close()
        vm.wait(20)
