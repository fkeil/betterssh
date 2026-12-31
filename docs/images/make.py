#!/usr/bin/env python3
"""The pictures of the README: docs/images/make.py PACKAGE [DIR]. PACKAGE is out/bssh-linux-x86_64, as release.sh makes it.

Real screens of the real programs, with people and hosts that do not exist: a small virtual machine (server/tests/machine.py) has the accounts,
three servers with names and addresses of their own, and a terminal whose screen is kept (client/cockpit/vt.py). It sends what the terminal got,
and the pictures are drawn here. Needs what machine.py needs, and Pillow."""
import base64, os, re, shutil, subprocess, sys, tempfile, termios, time

ROWS, COLS = 26, 112
THEMES = ["tokyo-night", "gruvbox-light", "dracula", "nord"]
HOSTS = {"web1": "203.0.113.20", "bastion": "198.51.100.7", "db1": "10.0.4.12"}
PEOPLE = ["anna", "deploy"]

IN_VAULT = 'credential = "infisical://lab/p/prod/ssh/SSH_KEY_ANNA_DB1"\n'
HOSTS_TOML = """version = 1

[host.web1]
address = "web1.example.com"
user = "deploy"
group = "prod"
tags = ["eu", "web"]

[host.db1]
address = "10.0.4.12"
user = "anna"
jump = "anna@bastion.example.com"
group = "prod"
tags = ["eu", "db"]
credential = "infisical://lab/p/prod/ssh/SSH_KEY_ANNA_DB1"

[host.api]
address = "api.example.com"
user = "deploy"
group = "prod"

[host.nas]
address = "nas.example.lan"
user = "anna"
group = "home"

[host.pi]
address = "pi.example.lan"
user = "anna"
group = "home"
"""
VAULTS_TOML = """version = 1
favourite = "home"

[vault.home]
type = "vaultwarden"
url = "https://vault.example.lan"
client_id = "user.0b7c1f3e-0000-4000-8000-000000000001"
device_id = "0b7c1f3e-0000-4000-8000-0000000000aa"
login = "prompt"

[vault.lab]
type = "infisical"
url = "https://infisical.example.lan"
client_id = "0b7c1f3e-0000-4000-8000-000000000002"
project_id = "p"
env = "prod"
path = "/ssh"
login = "prompt"

[vault.old]
type = "kdbx"
path = "/home/anna/passwords.kdbx"
login = "prompt"
"""


def outside(package, to):
    here = os.path.dirname(os.path.abspath(__file__))
    sys.dont_write_bytecode = True
    sys.path[:0] = [here + "/../../server/tests", here + "/../../client/cockpit"]
    import machine, vt
    kernel = next(k for k in machine.KERNELS if k and os.access(k, os.R_OK))
    with tempfile.TemporaryDirectory(prefix="bssh-pictures.") as t:
        for name, program in (("server", "bssh-server"), ("bssh-for-server", "bssh"), ("nativedrive", "bssh")):
            os.symlink(os.path.abspath(f"{package}/{program}"), f"{t}/{name}")
        root = t + "/root"
        os.mkdir(root)
        machine.pack(root, t + "/server")
        shutil.copy(__file__, root + "/test/make.py")
        shutil.copy(here + "/../../client/cockpit/vt.py", root + "/test")
        # Without it bash does not know the terminal and writes too many lines.
        info = next(f for d in ("/usr/share/terminfo", "/lib/terminfo", "/usr/lib/terminfo") if os.path.exists(f := d + "/x/xterm-256color"))
        os.makedirs(root + "/usr/share/terminfo/x")
        shutil.copy(info, root + "/usr/share/terminfo/x")
        with open(root + "/init", "w") as f:
            f.write(re.sub(r"(?m)^python3 .*$", lambda _: "python3 -I -c \"import sys; sys.path.insert(0, '/test'); import make; make.inside()\" 2>&1", machine.INIT))
        with open(t + "/image", "wb") as out:
            names = subprocess.run(["find", ".", "-print0"], cwd=root, capture_output=True, check=True).stdout
            subprocess.run(["cpio", "-o", "-0", "-H", "newc", "-R", "0:0", "--quiet"], input=names, stdout=out, cwd=root, check=True)
        out = subprocess.run(["qemu-system-x86_64", "-M", "q35", "-accel", "kvm", "-accel", "tcg,thread=multi", "-cpu", "max", "-smp", "4", "-m", "2048", "-nographic", "-vga", "none", "-no-reboot", "-nic", "none",
                              "-kernel", kernel, "-initrd", t + "/image", "-append", "console=ttyS0 panic=-1 quiet"], stdin=subprocess.DEVNULL, capture_output=True, timeout=150).stdout.decode(errors="replace")
    shots = re.findall(r"PICTURE (\S+) (\d+) (\d+) (\S+) END", out)
    if "THE END 0" not in out:
        print(re.sub(r"PICTURE .* END", "PICTURE", out)[-6000:])
    for name, rows, cols, data in shots:
        screen = vt.Screen(int(rows), int(cols))
        screen.feed(base64.b64decode(data))
        screen.png(f"{to}/{name}.png")
        print(name)
    # The three states of one session as one moving picture.
    from PIL import Image
    if len(states := [f"{to}/resume-{i}.png" for i in (1, 2, 3) if os.path.exists(f"{to}/resume-{i}.png")]) == 3:
        frames = [Image.open(f).convert("P", palette=Image.Palette.ADAPTIVE, colors=64) for f in states]
        frames[0].save(f"{to}/resume.gif", save_all=True, append_images=frames[1:], duration=[2000, 3500, 3500], loop=0)
        for f in states:
            os.unlink(f)
    # The same page in four themes, two by two.
    if all(os.path.exists(f"{to}/theme-{i}.png") for i in THEMES):
        parts = [Image.open(f"{to}/theme-{i}.png").convert("RGB") for i in THEMES]
        (w, h), gap = parts[0].size, 12
        whole = Image.new("RGBA", (2 * w + gap, 2 * h + gap))
        for i, part in enumerate(parts):
            whole.paste(part, (i % 2 * (w + gap), i // 2 * (h + gap)))
        whole.quantize(255).save(f"{to}/themes.png", optimize=True)
        for i in THEMES:
            os.unlink(f"{to}/theme-{i}.png")
    sys.exit(0 if "THE END 0" in out else 1)


# --- in the machine ---


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def run(*argv, **more):
    return subprocess.run(argv, check=True, capture_output=True, text=True, **more).stdout


def setting():
    crypted, today = run("openssl", "passwd", "-6", "correct horse 7").strip(), int(time.time()) // 86400
    write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbssh:x:900:900::/nonexistent:/bin/false\n" + "".join(f"{n}:x:{1000 + i}:{1000 + i}::/home/{n}:/bin/bash\n" for i, n in enumerate(PEOPLE)))
    write("/etc/group", "root:x:0:\nbssh:x:900:\ntty:x:5:\nshadow:x:42:\n" + "".join(f"{n}:x:{1000 + i}:\n" for i, n in enumerate(PEOPLE)))
    write("/etc/shadow", "".join(f"{n}:{c}:{today}:0:99999:7:::\n" for n, c in [("root", "!"), ("bssh", "!")] + [(n, crypted) for n in PEOPLE]), 0o600)
    write("/etc/hosts", "127.0.0.1 localhost\n" + "".join(f"{a} {n} {n}.example.com\n" for n, a in HOSTS.items()))
    write("/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\nhosts: files\n")
    write("/etc/shells", "/bin/bash\n")
    write("/etc/profile", "PS1='\\[\\e[32m\\]\\u@\\h\\[\\e[0m\\]:\\[\\e[34m\\]\\w\\[\\e[0m\\]\\$ '\nHISTFILE=\nalias ls='ls --color'\n")
    write("/etc/pam.d/bssh", "auth required pam_unix.so\naccount required pam_unix.so\npassword required pam_deny.so\nsession required pam_permit.so\n")
    os.chmod("/", 0o755)
    os.chmod("/var", 0o755)
    known = ""
    for name, address in HOSTS.items():
        run("ip", "addr", "add", address + "/32", "dev", "lo")
        key = f"/etc/ssh/{name}"
        os.makedirs("/etc/ssh", exist_ok=True)
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        known += f"{name},{name}.example.com,{address} {open(key + '.pub').read()}"
        os.makedirs(f"/var/mfa-{name}", mode=0o700)
        write(f"/etc/bssh/{name}", f"Port 22\nListenAddress {address}\nHostKey {key}\nPerSourcePenalties no\nLocalAttach no\nMfa available\nMfaAfter password\nMfaStore /var/mfa-{name}\n")
        # Each server is a computer with a name of its own.
        if os.fork() == 0:
            os.unshare(os.CLONE_NEWUTS)
            run("hostname", name)
            log = os.open(f"/var/log/{name}", os.O_WRONLY | os.O_CREAT, 0o600)
            os.dup2(log, 1), os.dup2(log, 2)
            os.execve("/usr/sbin/bssh-server", ["bssh-server", "-f", f"/etc/bssh/{name}"], {"PATH": "/usr/bin:/bin"})
    run("hostname", "laptop")
    for i, n in enumerate(PEOPLE):
        os.makedirs(f"/home/{n}/.ssh", mode=0o700)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "anna@laptop", "-f", "/home/anna/.ssh/id_ed25519")
    for n in PEOPLE:
        write(f"/home/{n}/.ssh/authorized_keys", open("/home/anna/.ssh/id_ed25519.pub").read(), 0o600)
    write("/home/anna/.ssh/known_hosts", known, 0o600)
    write("/home/anna/.ssh/config", "Host git\n  HostName git.example.org\n  User git\nHost bastion\n  HostName bastion.example.com\n", 0o600)
    write("/home/anna/.config/bssh/hosts.toml", HOSTS_TOML.replace(IN_VAULT, ""), 0o600)
    write("/home/anna/notes.txt", "Backup runs at 02:00.\n")
    for d in ("releases/41", "releases/42", "shared"):
        os.makedirs(f"/home/deploy/shop/{d}")
    write("/home/deploy/shop/check.sh", "#!/bin/bash\nfor s in web worker mailer cache; do printf '  \\e[32mok\\e[0m    %s\\n' $s; sleep 0.2; done\n", 0o755)
    write("/home/deploy/shop/shop.toml", "port = 8080\n")
    for i, n in enumerate(PEOPLE):
        run("chown", "-R", f"{n}:{n}", f"/home/{n}")
        os.chmod(f"/home/{n}", 0o700)
    os.chmod("/home/anna/.config", 0o700)
    os.chmod("/home/anna/.config/bssh", 0o700)
    time.sleep(1)


class Window:
    """anna's terminal."""

    def __init__(self, *args, rows=ROWS, cols=COLS):
        import fcntl, pty, struct
        import vt
        self.rows, self.cols, self.out = rows, cols, b""
        self.screen = vt.Screen(rows, cols)
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.setgroups([])
            os.setgid(1000)
            os.setuid(1000)
            os.chdir("/home/anna")
            time.sleep(0.2)
            env = {"HOME": "/home/anna", "USER": "anna", "PATH": "/test:/usr/bin:/bin", "TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8"}
            # From the prompt of the own computer, so that the picture shows what was typed.
            os.execve("/bin/bash", ["bash", "-l"], env) if not args else os.execve("/test/bssh", ["bssh", *args], env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("4H", rows, cols, 0, 0))

    def more(self, seconds):
        import select
        end = time.time() + seconds
        while (left := end - time.time()) > 0:
            if select.select([self.fd], [], [], left)[0]:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    return self
                self.out += data
                self.screen.feed(data)
                if self.screen.answers:
                    os.write(self.fd, self.screen.answers)
                    self.screen.answers = b""
        return self

    def see(self, *texts, seconds=15):
        end = time.time() + seconds
        while not all(t in self.screen.text() for t in texts):
            if time.time() > end:
                raise SystemExit(f"{texts!r} did not come:\n{self.screen.text()}")
            self.more(0.05)
        return self

    def key(self, text, pause=0.4):
        os.write(self.fd, text.encode())
        return self.more(pause)

    def shot(self, name):
        self.more(0.5)
        print(f"\nPICTURE {name} {self.rows} {self.cols} {base64.b64encode(self.out).decode()} END", flush=True)
        return self


def link(state):
    run("ip", "addr", state, HOSTS["web1"] + "/32", "dev", "lo")


def for_anna(path, text):
    write(path, text, 0o600)
    os.chown(path, 1000, 1000)


def inside():
    setting()
    # From the list, so that it has something to tell afterwards.
    listed = lambda w: w.see(":~$").key("bssh\r").see("Enter Connect", "web1")
    w = listed(Window()).key("db1").see("bastion").key("\r").see("anna@db1").key("hostname\r").key("cat notes.txt\r").key("uptime\r")
    w.key("\x1d").key("p").see("via", "Latency").more(4).shot("bastion").key("\x1d").key("p").key("exit\r", 1)

    w = Window().see(":~$").key("bssh deploy@web1\r").see("deploy@web1").key("cd shop; clear; ls\r").key("./check.sh\r", 1.5).key("uptime\r")
    w.key("\x1d").key("p").see("Link", "Connected", "Latency").shot("session").shot("resume-1")
    link("del")
    w.key("echo typed while the network was away\r").more(6).shot("resume-2")
    link("add")
    w.key(" ").see("Connected", "\ntyped while", seconds=40).shot("resume-3")
    w.key("exit\r", 1)
    # Left from the list, which remembers that.
    w = listed(Window()).key("web1\r").see("deploy@web1").key("\x1d").key("p").key("\x1d").key("d", 1).see("goes on there without you").shot("left")

    for_anna("/home/anna/.config/bssh/hosts.toml", HOSTS_TOML)
    for_anna("/home/anna/.config/bssh/vaults.toml", VAULTS_TOML)
    w = listed(Window()).key("\x1b[H")
    for _ in range(9):
        if "anna@10.0.4.12" in w.screen.text():
            break
        w.key("\x1b[B")
    w.see("anna@10.0.4.12").key("\x14", 2).see("Reachable").shot("hosts")
    w.key("\t").see("Vaults", "vault.example.lan").shot("vaults")
    for name in THEMES:
        w = Window(rows=20, cols=88).see(":~$").key(f"BSSH_THEME={name} bssh\r").see("Enter Connect", "web1").key("db1").see("bastion").shot(f"theme-{name}")

    ticket = re.search(r"\n    ([A-Z2-7-]{19})\n", run("/usr/sbin/bssh-server", "-f", "/etc/bssh/web1", "mfa", "ticket", "deploy"))[1]
    w = Window(rows=31).see(":~$").key("bssh mfa setup deploy@web1\r", 2)
    if "first code" not in w.screen.text():
        w.key(ticket + "\r", 2)
    w.see("The first code that the app shows").shot("second-factor")
    # Otherwise the machine is off before the console has sent everything.
    termios.tcdrain(1)
    time.sleep(1)


if __name__ == "__main__":
    outside(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)))
