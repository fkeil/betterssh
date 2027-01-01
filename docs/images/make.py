#!/usr/bin/env python3
"""The pictures of the README and of the guide: docs/images/make.py PACKAGE [DIR [SCENE ...]]. PACKAGE is out/bssh-linux-x86_64, as release.sh
makes it. Without a SCENE all of them are made, in the order of SCENES below, which takes some minutes.

Real screens of the real programs, with people and hosts that do not exist: a small virtual machine (server/tests/machine.py) has the accounts,
three servers with names and addresses of their own, and a terminal whose screen is kept (client/cockpit/vt.py). It sends what the terminal got,
and the pictures are drawn here. A moving picture is the same terminal at the moments that the scene names. Needs what machine.py needs, and Pillow.

The machine has no display and no remote desktop. For the scene `desktop` a port answers the first message of a viewer as a desktop does, and a
script with the name of a viewer stands for the viewer: what the terminal shows is what it shows with the real ones."""
import base64, os, re, shutil, subprocess, sys, tempfile, termios, time

ROWS, COLS = 26, 112
THEMES = ["tokyo-night", "gruvbox-light", "dracula", "nord"]
# What a viewer says first, and what a remote desktop answers (client/desktop.py has the same two).
HELLO = bytes([3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0])
CONFIRM = bytes.fromhex("030000130ed00000123400021f080002000000")
VIEWER = """#!/usr/bin/python3 -I
import socket, sys, time
host, port = [a for a in sys.argv if a.startswith("/v:")][0][3:].split(":")
with socket.create_connection((host, int(port))) as c:
    c.sendall(bytes.fromhex("%s"))
    c.recv(100)
    time.sleep(9)
""" % HELLO.hex()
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


def moving(frames, times, path):
    """One moving picture. All of its pictures have the same colours, and each is kept as what differs from the one before."""
    from PIL import Image
    # Every colour once, so that one that is seldom there, as the amber of a warning, counts as much as the ground.
    colours = sorted({c for f in frames for _, c in f.getcolors(1 << 24)})
    once = Image.new("RGB", (len(colours), 1))
    once.putdata(colours)
    palette = once.quantize(255, dither=Image.Dither.NONE)
    parts = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    parts[0].save(path, save_all=True, append_images=parts[1:], duration=times, loop=0)


def outside(package, to, scenes):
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
        with open(root + "/test/scenes", "w") as f:
            f.write(" ".join(scenes))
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
                              "-kernel", kernel, "-initrd", t + "/image", "-append", "console=ttyS0 panic=-1 quiet"], stdin=subprocess.DEVNULL, capture_output=True, timeout=600).stdout.decode(errors="replace")
    shots = re.findall(r"PICTURE (\S+) (\d+) (\d+) (\S+) END", out)
    films = re.findall(r"FILM (\S+) (\d+) (\d+) (\S+) (\S+) END", out)
    if "THE END 0" not in out:
        print(re.sub(r"(PICTURE|FILM) .* END", r"\1", out)[-6000:])
    for name, rows, cols, data in shots:
        screen = vt.Screen(int(rows), int(cols))
        screen.feed(base64.b64decode(data))
        screen.png(f"{to}/{name}.png")
        print(name)
    from PIL import Image
    for name, rows, cols, marks, data in films:
        data, screen, at, frames, times = base64.b64decode(data), vt.Screen(int(rows), int(cols)), 0, [], []
        # The cursor is there until a program hides it.
        screen.modes.add(25)
        with tempfile.NamedTemporaryFile(suffix=".png") as one:
            for mark in marks.split(","):
                end, ms = (int(n) for n in mark.split(":"))
                screen.feed(data[at:end])
                at = end
                screen.png(one.name, cursor=25 in screen.modes)
                frames.append(Image.open(one.name).convert("RGB"))
                times.append(ms)
        moving(frames, times, f"{to}/{name}.gif")
        print(name, "moving,", len(frames), "pictures,", os.path.getsize(f"{to}/{name}.gif") // 1000, "kB")
    # The three states of one session as one moving picture.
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
        self.rows, self.cols, self.out, self.frames = rows, cols, b"", []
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

    def frame(self, ms=1000, wait=0.3):
        """One picture of a moving one: the screen as it is after `wait`, shown for `ms`."""
        self.more(wait)
        self.frames.append((len(self.out), ms))
        return self

    def typed(self, text, ms=80):
        """Key by key, as a person types, with a picture for each."""
        for ch in text:
            self.key(ch, 0.12)
            self.frames.append((len(self.out), ms))
        return self

    def film(self, name):
        marks = ",".join(f"{at}:{ms}" for at, ms in self.frames)
        print(f"\nFILM {name} {self.rows} {self.cols} {marks} {base64.b64encode(self.out).decode()} END", flush=True)
        self.frames = []
        return self


def link(state):
    run("ip", "addr", state, HOSTS["web1"] + "/32", "dev", "lo")


def for_anna(path, text):
    write(path, text, 0o600)
    os.chown(path, 1000, 1000)


MENU = "\x1d"  # Ctrl+]
UP, DOWN, HOME, ESC = "\x1b[A", "\x1b[B", "\x1b[H", "\x1b"


def listed(w):
    """From the prompt of the own computer into the list of hosts."""
    return w.see(":~$").key("bssh\r").see("Enter Connect", "web1")


def in_web1(w, panel=False):
    """A shell on web1 that has done a little."""
    w.see(":~$").key("bssh deploy@web1\r").see("deploy@web1").key("cd shop; clear; ls\r").key("./check.sh\r", 1.5)
    return w.key(MENU).key("p").see("Link", "Connected", "Latency") if panel else w


def bastion():
    # From the list, so that it has something to tell afterwards.
    w = listed(Window()).key("db1").see("bastion").key("\r").see("anna@db1").key("hostname\r").key("cat notes.txt\r").key("uptime\r")
    w.key(MENU).key("p").see("via", "Latency").more(4).shot("bastion").key(MENU).key("p").key("exit\r", 1)


def session():
    w = in_web1(Window()).key("uptime\r")
    w.key(MENU).key("p").see("Link", "Connected", "Latency").shot("session").shot("resume-1")
    link("del")
    w.key("echo typed while the network was away\r").more(6).shot("resume-2")
    link("add")
    w.key(" ").see("Connected", "\ntyped while", seconds=40).shot("resume-3")
    w.key(MENU).key("p").key("exit\r", 1)


def left():
    # Left from the list, which remembers that.
    listed(Window()).key("web1\r").see("deploy@web1").key(MENU).key("d", 1).see("goes on there without you").shot("left")


def hosts():
    for_anna("/home/anna/.config/bssh/hosts.toml", HOSTS_TOML)
    for_anna("/home/anna/.config/bssh/vaults.toml", VAULTS_TOML)
    w = listed(Window()).key(HOME)
    for _ in range(9):
        if "anna@10.0.4.12" in w.screen.text():
            break
        w.key(DOWN)
    w.see("anna@10.0.4.12").key("\x14", 2).see("Reachable").shot("hosts")
    w.key("\t").see("Vaults", "vault.example.lan").shot("vaults")


def themes():
    for name in THEMES:
        Window(rows=20, cols=88).see(":~$").key(f"BSSH_THEME={name} bssh\r").see("Enter Connect", "web1").key("db1").see("bastion").shot(f"theme-{name}")


def factor():
    ticket = re.search(r"\n    ([A-Z2-7-]{19})\n", run("/usr/sbin/bssh-server", "-f", "/etc/bssh/web1", "mfa", "ticket", "deploy"))[1]
    w = Window(rows=31).see(":~$").key("bssh mfa setup deploy@web1\r", 2)
    if "first code" not in w.screen.text():
        w.key(ticket + "\r", 2)
    w.see("The first code that the app shows").shot("second-factor")


# --- the guide ---


def list_of_hosts():
    """The list: moving in it, searching, a test, the keys, a new host."""
    w = Window().see(":~$").frame(900).typed("bssh").key("\r").see("Enter Connect", "web1").frame(2500)
    for _ in range(3):
        w.key(DOWN, 0.2).frame(900)
    w.typed("db", 350).see("bastion").frame(2500).key("\x14", 2).see("Reachable").frame(3000)
    w.key("\x15").frame(1200).key("?").see("Keys").shot("list-keys").frame(4000).key(ESC).frame(1500).film("hosts")
    # A new host, as far as the form, and not saved.
    w.key("\x01").see("Add a host").key("files").key("\t").key("files.example.com").key("\t").key("anna").shot("form").key(ESC)


def connect():
    """From the list into a shell, some work, and out with the session left running."""
    w = listed(Window()).frame(1500).typed("web", 300).frame(1200).key("\r").see("deploy@web1").frame(2000)
    w.typed("cd shop").key("\r").typed("ls").key("\r").frame(1500).typed("./check.sh").key("\r", 1.5).see("cache").frame(2500)
    w.key(MENU).key("d", 1).see("goes on there without you").frame(5000).film("connect")
    # What the server keeps for this account, from the list.
    w.key("\x15").key("\x07", 2).see("SESSION", "STARTED").shot("list-sessions").key(ESC)


def attach():
    """What still runs on the server, and back into it."""
    w = Window().see(":~$").frame(900).typed("bssh sessions deploy@web1").key("\r").see("SESSION", "LAST USED").more(0.7).frame(3500)
    w.typed("bssh attach deploy@web1").key("\r").see("check.sh", "cache").frame(5000).film("attach")
    w.key("exit\r", 1)


def panel():
    """The panel beside the shell comes, stays while one works, and goes."""
    w = in_web1(Window()).frame(2000).key(MENU).key("p").see("Link", "Connected", "Latency").frame(3500)
    w.typed("uptime").key("\r").frame(2000).typed("./check.sh").key("\r", 1.5).see("Jitter").frame(3500)
    w.key(MENU).key("p").frame(2500).film("panel")
    w.key("exit\r", 1)


def keys():
    """The two pages of a session."""
    w = in_web1(Window()).frame(2000).key(MENU).key("?").see("Keys", "Esc").shot("keys").frame(5000)
    w.key("s").see("Session", "Come back").shot("page").frame(5000).key(ESC).frame(2000).film("keys")
    w.key("exit\r", 1)


def theme():
    """The themes, chosen in the list and in a session."""
    w = listed(Window()).frame(1500).key("\x19").see("Dracula").frame(2000)
    for _ in range(6):
        w.key(DOWN, 0.3).frame(1300)
    # The last one stays for the session below, and the command takes the first one back afterwards.
    w.key("\r").frame(2500).film("themes").key("\x11")
    w = in_web1(Window(), panel=True).key(MENU).key("t").see("Nord").shot("themes-session").key(ESC).key(MENU).key("p").key("exit\r", 1)
    Window().see(":~$").key("bssh theme default\r").see("from now on")


def desktop():
    """A host with a remote desktop: the panel says so, and the key opens it."""
    import socket, threading
    there = socket.create_server(("127.0.0.1", 3389))

    def answer():
        while True:
            try:
                c = there.accept()[0]
            except OSError:
                return
            # Enough for bssh's question, and for the script that stands for the viewer.
            c.recv(100) and c.sendall(CONFIRM)
            threading.Thread(target=lambda c=c: c.recv(100), daemon=True).start()

    threading.Thread(target=answer, daemon=True).start()
    write("/test/sdl-freerdp3", VIEWER, 0o755)
    w = in_web1(Window(), panel=True).see("Desktop").frame(3500)
    w.key(MENU).key("r").see("is started").shot("desktop").frame(6000).see("The viewer has ended", seconds=20).frame(4000).film("desktop")
    w.key(MENU).key("p").key("exit\r", 1)
    os.unlink("/test/sdl-freerdp3")
    # So that the wait for a connection ends, and no later scene finds a desktop.
    there.shutdown(socket.SHUT_RDWR)
    there.close()


SCENES = [bastion, session, left, hosts, themes, factor, list_of_hosts, connect, attach, panel, keys, theme, desktop]


def inside():
    setting()
    wanted = open("/test/scenes").read().split()
    for scene in SCENES:
        if not wanted or scene.__name__ in wanted:
            scene()
    # Otherwise the machine is off before the console has sent everything.
    termios.tcdrain(1)
    time.sleep(1)


if __name__ == "__main__":
    outside(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__)), sys.argv[3:])
