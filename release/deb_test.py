#!/usr/bin/env python3
"""The packages for Debian and Ubuntu, without root: release/deb_test.py DIRECTORY, which has bssh, bssh-server and perhaps bssh-ksm.

Makes them as release.sh does, looks at what is in them, and installs, updates and removes them with the dpkg of this computer, in a sandbox (bwrap) whose
/etc, /var and /usr are its own. `systemctl` there is a script that writes down what it is asked for. release/deb_machine.py does it on real systems."""
import os, pathlib, re, shutil, subprocess, sys, tempfile

root = pathlib.Path(__file__).resolve().parent.parent
CLIENT = {"usr/bin/bssh": "lrwxrwxrwx", "usr/lib/bssh/bssh": "-rwxr-xr-x", "usr/lib/bssh/bssh-ksm": "-rwxr-xr-x", "usr/lib/bssh/packaged": "-rw-r--r--", "usr/share/doc/bssh/bssh-ksm-licences.txt": "-rw-r--r--"}
SERVER = {"etc/bssh/server.conf": "-rw-r--r--", "etc/pam.d/bssh": "-rw-r--r--", "usr/lib/systemd/system/bssh.service": "-rw-r--r--", "usr/sbin/bssh-server": "-rwxr-xr-x",
          "usr/share/doc/bssh-server/README.Debian": "-rw-r--r--"}
# Which package of Debian has a library, and that the oldest system which we support has it under this name too.
LIBRARIES = {"libc.so.6": "libc6", "ld-linux-x86-64.so.2": "libc6", "libm.so.6": "libc6", "libgcc_s.so.1": "libgcc-s1", "libcrypto.so.3": "libssl3"}
SANDBOX = r"""
set -e
# Everything of this computer, and room beside it: the directories that the packages write to are new ones, with links to what is in the real ones.
export PATH=/stand-in:/host/usr/bin:/host/usr/sbin LC_ALL=C DEBIAN_FRONTEND=noninteractive
mkdir -p /usr/bin /usr/sbin /usr/local/sbin /usr/lib/systemd/system /usr/share/doc /etc/pam.d /var/lib/dpkg/info /var/lib/dpkg/updates /var/log /run/systemd/system
# What is a new directory already stays one.
for d in bin sbin share; do ln -s /host/usr/$d/* /usr/$d/ 2>/dev/null || true; done
# This computer may have them.
rm -f /usr/bin/bssh /usr/sbin/bssh-server
cp /host/etc/login.defs /host/etc/nsswitch.conf /etc/
echo root:x:0:0:root:/root:/bin/sh >/etc/passwd; echo root:x:0: >/etc/group; : >/etc/shadow; : >/etc/gshadow; : >/var/lib/dpkg/status
echo "# of sshd" >/etc/pam.d/sshd
"""
# The dpkg of this computer knows nothing of what is installed here, and root is not quite root.
DPKG = "dpkg --force-depends --force-not-root --force-unsafe-io --log=/var/log/dpkg.log"
bad = 0


def check(what, got, want=True):
    global bad
    good = got == want
    bad += not good
    print(("ok   " if good else "FAIL ") + what + ("" if good else f"\n     got  {got!r}\n     want {want!r}"), flush=True)


def sh(*args, **more):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True, **more).stdout


def fields(deb):
    return dict(l.split(": ", 1) for l in sh("dpkg-deb", "-f", deb).splitlines() if not l.startswith(" "))


def content(deb):
    """Name: what `tar` says about it, without directories."""
    found, open_ones, strangers = {}, [], []
    for l in sh("dpkg-deb", "-c", deb).splitlines():
        mode, owner, _, _, _, name = l.split(None, 5)
        name = name.split(" -> ")[0].removeprefix("./")
        if owner != "root/root":
            strangers.append(name)
        if mode[0] != "l" and (mode[5] == "w" or mode[8] == "w" or "s" in mode or mode[9] in "tT"):
            open_ones.append(name)
        if mode[0] != "d":
            found[name] = mode
        elif name.startswith("var/lib/bssh"):
            check(f"{name} is for root only", mode, "drwx------")
    check(f"{deb.name}: everything belongs to root, and nobody else can write to it", (strangers, open_ones), ([], []))
    return found


def sandbox(dir, *steps):
    """What the steps print: `### NAME` and the lines after it."""
    (dir / "stand-in").mkdir(exist_ok=True)
    (dir / "stand-in" / "systemctl").write_text('#!/bin/sh\necho "$*" >>/var/log/systemctl\ncase "$*" in *is-active*) [ -e /run/bssh-runs ] ;; esac\n')
    (dir / "stand-in" / "systemctl").chmod(0o755)
    script = SANDBOX + "\n".join(f"echo '### {name}'\n{text}" for name, text in steps)
    p = subprocess.run(["bwrap", "--unshare-all", "--die-with-parent", "--uid", "0", "--gid", "0", "--ro-bind", "/usr", "/host/usr", "--ro-bind", "/etc", "/host/etc", "--ro-bind", dir, "/packages",
        # The libraries have to be there before any program runs.
        "--ro-bind", "/usr/lib64", "/usr/lib64", *(x for d in sorted(pathlib.Path("/usr/lib").iterdir()) if d.name not in ("bssh", "systemd") and d.is_dir() for x in ("--ro-bind-try", d, d)),
        "--ro-bind", dir / "stand-in", "/stand-in", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc", "--dev", "/dev", "--dir", "/tmp", "--clearenv", "/host/usr/bin/bash", "-c", script],
        capture_output=True, text=True, timeout=60)
    parts = re.split(r"^### (.*)\n", p.stdout, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2])), p.stdout + p.stderr


def main():
    programs = pathlib.Path(sys.argv[1]).resolve()
    if not shutil.which("dpkg-deb"):
        sys.exit("skip: there is no dpkg-deb here")
    with tempfile.TemporaryDirectory(prefix="bssh-deb.") as t:
        t = pathlib.Path(t)
        given = t / "given"
        given.mkdir()
        keeper = (programs / "bssh-ksm").exists()
        for f in ("bssh", "bssh-server", *(["bssh-ksm"] if keeper else [])):
            # Those of a test are big, and only their size would be tested with them.
            sh("strip", "-o", given / f, programs / f)
        if keeper:
            shutil.copy(root / "ksm" / "LICENCES.txt", given / "bssh-ksm-licences.txt")

        def make(n, source, umask=0o022):
            (t / n).mkdir()
            # Packing the programs well takes a processor some twenty seconds, and nobody gets these packages. A dpkg before 1.21.10 does it all the same.
            sh(root / "release" / "deb.sh", source, t / n, umask=umask, env=os.environ | {"DPKG_DEB_COMPRESSOR_LEVEL": "0"})
            return [p.read_bytes() for p in sorted((t / n).iterdir())]
        make("0", given)
        # Small ones are enough for this.
        same = []
        for n, umask in enumerate((0o022, 0o077)):
            small = t / f"small{n}"
            small.mkdir()
            for f in given.iterdir():
                (small / f.name).write_bytes(f.read_bytes()[:100000])
                os.utime(small / f.name, (n, n))
            same.append(make(f"same{n}", small, umask))
        check("the same programs give the same packages", same[0] == same[1])
        client, server = t / "0" / "bssh_amd64.deb", t / "0" / "bssh-server_amd64.deb"

        version = sh(root / "release" / "version.sh").strip()
        for deb, name, own in ((client, "bssh", CLIENT), (server, "bssh-server", SERVER)):
            f, c = fields(deb), content(deb)
            check(f"{name}: name, version and processor", (f["Package"], f["Version"], f["Architecture"]), (name, version, "amd64"))
            want = {k: v for k, v in own.items() if keeper or "ksm" not in k} | {f"usr/share/doc/{name}/{d}": "-rw-r--r--" for d in ("copyright", "changelog.gz", "LICENSE", "NOTICE", "THIRD-PARTY.txt")}
            check(f"{name}: these files and no others", c, want)
            needs = {l for p in c if c[p] == "-rwxr-xr-x" for l in re.findall(r"NEEDED\s+(\S+)", sh("objdump", "-p", given / pathlib.Path(p).name))}
            check(f"{name}: it depends on what has the libraries", [l for l in needs if not re.search(rf"(^|[ |]){LIBRARIES.get(l, 'unknown ' + l)} \(", f["Depends"])], [])
        check("bssh-server: the settings of an administrator stay when a new one comes", sh("dpkg-deb", "-I", server, "conffiles").split(), ["/etc/bssh/server.conf", "/etc/pam.d/bssh"])
        for s in ("preinst", "postinst", "prerm", "postrm"):
            sh("sh", "-n", root / "release/deb/bssh-server" / s)
        check("bssh: nothing runs when it is installed", [f for f in ("preinst", "postinst", "prerm", "postrm") if f" {f} " in sh("dpkg-deb", "-I", client)], [])
        conf = (root / "release/deb/bssh-server/server.conf").read_text()
        check("bssh-server: it begins beside sshd", re.findall(r"^[^#\n].*", conf, re.M), ["Port 2222"])
        (t / "etc").mkdir()
        (t / "etc" / "server.conf").write_text(conf + f"HostKey {t}/key\nUsePAM no\nNetUser {os.environ.get('USER', 'nobody')}\n")
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", t / "key")
        said = subprocess.run([programs / "bssh-server", "-t", "-f", t / "etc" / "server.conf"], capture_output=True, text=True)
        check("bssh-server can use these settings", said.returncode, 0)

        if not shutil.which("bwrap") or "0" != subprocess.run(["bwrap", "--unshare-all", "--uid", "0", "--ro-bind", "/", "/", "id", "-u"], capture_output=True, text=True).stdout.strip():
            print("WITHOUT installing them: bwrap does not run here")
            sys.exit(1 if bad else 0)
        install = f"{DPKG} -i /packages/0/bssh_amd64.deb /packages/0/bssh-server_amd64.deb 2>&1"
        asked = "cat /var/log/systemctl 2>/dev/null || true; : >/var/log/systemctl"
        there = "ls -d /usr/bin/bssh /usr/lib/bssh /usr/sbin/bssh-server /usr/lib/systemd/system/bssh.service /etc/bssh/server.conf /etc/pam.d/bssh /var/lib/bssh/mfa 2>/dev/null || true"
        said, all = sandbox(t,
            ("install", install), ("asked", asked), ("there", there), ("runs", "/usr/bin/bssh -V 2>&1; readlink -f /usr/bin/bssh"),
            ("account", "getent passwd bssh; stat -c %a /var/lib/bssh /var/lib/bssh/mfa; ls /etc/systemd/system 2>/dev/null || true"),
            ("says", "/usr/bin/bssh install 2>&1 || true; /usr/bin/bssh uninstall 2>&1 || true"),
            ("changed", "echo 'Port 2200' >/etc/bssh/server.conf; touch /run/bssh-runs"), ("again", install), ("asked again", asked), ("settings", "cat /etc/bssh/server.conf; rm /run/bssh-runs"),
            ("remove", f"{DPKG} -r bssh bssh-server 2>&1"), ("asked at the end", asked), ("stays", there),
            ("purge", f"{DPKG} -P bssh-server 2>&1"), ("nothing", there + "; getent passwd bssh || true; cat /etc/pam.d/sshd"),
            ("factors", f"{DPKG} -i /packages/0/bssh-server_amd64.deb 2>&1; : >/var/lib/bssh/mfa/1000; {DPKG} -P bssh-server 2>&1; ls /var/lib/bssh/mfa; rm -r /var/lib/bssh"),
            ("by hand", f": >/usr/local/sbin/bssh-server; {DPKG} -i /packages/0/bssh-server_amd64.deb 2>&1 || true; dpkg -l bssh-server 2>/dev/null | grep ^i || true"),
            ("the end", "true"))
        if "the end" not in said:
            print(all)
            check("dpkg in the sandbox", False)
            sys.exit(1)
        g = said.get
        check("install: nothing is started or switched on, and it says how", (g("asked").splitlines(), "not started" in g("install")), (["daemon-reload", "--quiet is-active bssh.service"], True))
        every = ["/etc/bssh/server.conf", "/etc/pam.d/bssh", "/usr/bin/bssh", "/usr/lib/bssh", "/usr/lib/systemd/system/bssh.service", "/usr/sbin/bssh-server", "/var/lib/bssh/mfa"]
        check("install: everything is there", sorted(g("there").split()), every)
        check("the command runs out of its own directory", g("runs").split("\n")[:2], [f"bssh {version}", "/usr/lib/bssh/bssh"])
        check("the account owns nothing, and only root sees the second factors", (g("account").split("\n")[0].split(":")[5:], g("account").split("\n")[1:]), (["/nonexistent", "/usr/sbin/nologin"], ["700", "700", ""]))
        check("bssh leaves itself to the package", ("is installed already" in g("says"), "sudo apt remove bssh" in g("says")), (True, True))
        check("a new one: the server goes on, and it says so", ("systemctl restart bssh" in g("again"), g("asked again").splitlines()), (True, ["daemon-reload", "--quiet is-active bssh.service"]))
        check("a new one: the settings are those of the administrator", g("settings"), "Port 2200\n")
        check("remove: the server stops, and sshd is nobody's business", g("asked at the end").splitlines(), ["stop bssh.service", "--quiet disable bssh.service", "daemon-reload"])
        check("remove: the settings stay", sorted(g("stays").split()), ["/etc/bssh/server.conf", "/etc/pam.d/bssh"])
        check("purge: nothing stays, and nothing of sshd goes", g("nothing"), "# of sshd\n")
        check("purge: the second factors of accounts stay, and it says so", ("/var/lib/bssh stays" in g("factors"), g("factors").splitlines()[-1]), (True, "1000"))
        check("beside one of install.sh it is not installed, and says why", ("sudo sh install.sh remove" in g("by hand"), re.findall("^ii.*", g("by hand"), re.M)), (True, []))
        if bad:
            print(all)
    print("the packages: all good" if not bad else f"{bad} failed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
