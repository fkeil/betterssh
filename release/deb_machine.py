#!/usr/bin/env python3
"""The packages for Debian and Ubuntu on whole systems, with systemd, apt and an sshd that runs: release/deb_machine.py IMAGE...

An image is one that a distribution offers for clouds (qcow2, with cloud-init). Each is started as a virtual machine of its own, and stays as it is: what
changes goes into a file that is deleted. First ./release.sh. Needs qemu and some two minutes. It is not part of ./test.sh, which has release/deb_test.py."""
import concurrent.futures, functools, http.server, os, pathlib, re, shutil, subprocess, sys, tempfile, threading

root = pathlib.Path(__file__).resolve().parent.parent
IN_THERE = r"""#!/bin/bash
# As root, in the machine. The first serial line belongs to whoever logs in there.
exec >/dev/ttyS1 2>&1
cd /root; export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 HOME=/root
bad=0
check() { # WHAT GOT WANT
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1"; echo "     got  $2"; echo "     want $3"; bad=1; fi
}
says() { if grep -qF -- "$3" <<<"$2"; then echo "ok   $1"; else echo "FAIL $1"; echo "$2"; bad=1; fi; }
get() { curl -sf "$AT/$1" -o "$1" || wget -q "$AT/$1" -O "$1"; }
for f in bssh_amd64.deb bssh-server_amd64.deb newer-bssh_amd64.deb newer-bssh-server_amd64.deb bssh-linux-x86_64.tar.gz; do get $f; done
tar xf bssh-linux-x86_64.tar.gz
apt() { apt-get -y -q -o Dpkg::Use-Pty=0 "$@" 2>&1; }
sshd() { md5sum /etc/ssh/* /etc/pam.d/sshd 2>/dev/null; systemctl show -p MainPID,ActiveState,UnitFileState ssh; }
state() { echo "$(systemctl is-enabled bssh 2>/dev/null || true) $(systemctl is-active bssh)"; }
listens() { ss -Hltn "sport = :2222" | wc -l; }
number() { systemctl show -p MainPID --value bssh; }
systemctl start ssh
. /etc/os-release; echo "### $PRETTY_NAME"
was=$(sshd)

said=$(apt install ./bssh_amd64.deb ./bssh-server_amd64.deb); check "apt installs both" $? 0
says "it says how to start the server" "$said" "sudo systemctl enable --now bssh"
check "the server neither runs nor starts with the computer" "$(state) $(listens)" "disabled inactive 0"
check "sshd is the same" "$(sshd)" "$was"
# Small systems leave out /usr/share/doc.
check "nothing is missing" "$(dpkg --verify bssh bssh-server | grep -v ' /usr/share/doc/'; dpkg --audit)" ""
check "bssh runs" "$(bssh -V 2>&1)" "bssh $VERSION_HERE"
check "every library is there" "$(ldd /usr/lib/bssh/bssh /usr/lib/bssh/bssh-ksm /usr/sbin/bssh-server | grep 'not found')" ""
bssh-server -t; check "the settings can be used" $? 0

systemctl enable --now bssh 2>/dev/null; sleep 1
check "started by hand, beside sshd" "$(state) $(sshd)" "enabled active $was"
useradd -m -s /bin/bash anna; echo "anna:a long password of hers" | chpasswd
ssh-keygen -q -t ed25519 -N '' -f key
# First with the password, which counts only as long as there is no key.
printf '#!/bin/sh\necho "a long password of hers"\n' >ask; chmod 700 ask
o="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/root/known"
check "a password, asked by the rules for PAM" "$(SSH_ASKPASS=/root/ask SSH_ASKPASS_REQUIRE=force ssh -p 2222 $o -o PreferredAuthentications=password anna@127.0.0.1 id -un 2>/dev/null)" anna
install -d -o anna -m 700 /home/anna/.ssh; install -o anna -m 600 key.pub /home/anna/.ssh/authorized_keys
key() { bssh -p 2222 $o -i key -o BatchMode=yes anna@127.0.0.1 "$@" 2>/dev/null; }
check "a key, with bssh" "$(key id -un)" anna
check "a key, with ssh" "$(ssh -p 2222 $o -i key -o BatchMode=yes anna@127.0.0.1 id -un 2>/dev/null)" anna
check "the login is one of systemd's sessions" "$(key 'test -n "$XDG_SESSION_ID" && test -d "$XDG_RUNTIME_DIR" && echo yes')" yes
echo put >file; echo "put file there" | sftp -q -P 2222 $o -i key -b - anna@127.0.0.1 >/dev/null 2>&1; check "sftp" "$(cat /home/anna/there)" put

echo "# of the administrator" >>/etc/bssh/server.conf
before=$(number)
bssh -p 2222 $o -i key anna@127.0.0.1 'echo in; sleep 40; echo out' >long 2>/dev/null & long=$!
for _ in $(seq 50); do grep -q in long && break; sleep 0.1; done
said=$(apt install ./newer-bssh_amd64.deb ./newer-bssh-server_amd64.deb); check "apt installs a newer one" $? 0
says "it says that the old server goes on" "$said" "sudo systemctl restart bssh"
check "the server goes on, and takes logins" "$(number) $(key id -un)" "$before anna"
check "the settings of the administrator stay" "$(tail -n 1 /etc/bssh/server.conf)" "# of the administrator"
systemctl restart bssh; sleep 1
check "after a restart too" "$([ "$(number)" != "$before" ] && key id -un)" anna

for a in "" remove; do said=$(cd bssh-linux-x86_64; sh install.sh $a 2>&1); check "install.sh $a leaves the package alone" "$? $(grep -c 'apt remove bssh-server' <<<"$said") $(state)" "1 1 enabled active"; done

said=$(apt remove bssh bssh-server); check "apt removes both" $? 0
check "the server is gone" "$(systemctl is-active bssh) $(listens) $(ls /usr/bin/bssh /usr/sbin/bssh-server /usr/lib/bssh /etc/systemd/system/multi-user.target.wants/bssh.service 2>/dev/null)" "inactive 0 "
wait $long; check "whoever was in there could finish" "$(tr '\n' ' ' <long)" "in out "
check "the settings stay" "$(ls /etc/bssh/server.conf /etc/pam.d/bssh | wc -l)" 2
apt purge bssh-server >/dev/null
check "purge: nothing stays" "$(ls -d /etc/bssh /etc/pam.d/bssh /var/lib/bssh /run/bssh 2>/dev/null; getent passwd bssh)" ""
check "sshd is the same" "$(sshd)" "$was"

(cd bssh-linux-x86_64; sh install.sh >/dev/null 2>&1); check "install.sh still installs" "$(state)" "enabled active"
said=$(apt install ./bssh-server_amd64.deb); check "no package beside it" "$? $(state)" "100 enabled active"
says "and why" "$said" "sudo sh install.sh remove"
(cd bssh-linux-x86_64; sh install.sh remove >/dev/null 2>&1)
apt install ./bssh-server_amd64.deb >/dev/null; check "after that it can come" "$? $(state)" "0 disabled inactive"
check "sshd is the same" "$(sshd)" "$was"
echo "THE END $bad"
sync; poweroff
"""


def newer(deb, to):
    """The same with a higher number."""
    with tempfile.TemporaryDirectory() as t:
        subprocess.run(["dpkg-deb", "-R", deb, t + "/x"], check=True)
        control = pathlib.Path(t, "x", "DEBIAN", "control")
        control.write_text(re.sub(r"(?m)^(Version: .*)$", r"\1+1", control.read_text()))
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "-z1", "-b", t + "/x", to], check=True, stdout=subprocess.DEVNULL)


def boot(image, seed, port, dir):
    disk = dir / (image.name + ".changes")
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image.resolve(), disk, "8G"], check=True)
    command = ["qemu-system-x86_64", "-M", "q35", "-accel", "kvm", "-accel", "tcg,thread=multi", "-cpu", "max", "-smp", "2", "-m", "1536", "-display", "none", "-serial", "null", "-serial", "stdio", "-monitor", "none", "-no-reboot",
               "-drive", f"if=virtio,format=qcow2,file={disk}", "-nic", "user,model=virtio-net-pci", "-smbios", f"type=1,serial=ds=nocloud-net;s=http://10.0.2.2:{port}/"]
    try:
        out = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=400).stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"") + b"\ntoo slow\n"
    disk.unlink()
    text = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1bc|\r", "", out.decode(errors="replace"))
    good = "THE END 0" in text and "FAIL" not in text
    print(f"== {image.name}\n{text}", flush=True)
    return good


def main():
    images = [pathlib.Path(p) for p in sys.argv[1:]]
    if not images or not all(shutil.which(p) for p in ("qemu-system-x86_64", "qemu-img", "dpkg-deb")):
        sys.exit("usage: release/deb_machine.py IMAGE...     (qcow2 images with cloud-init, and qemu)")
    version = subprocess.run([root / "release" / "version.sh"], capture_output=True, text=True, check=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="bssh-machine.", dir=root / "out") as t:
        seed = pathlib.Path(t, "seed")
        seed.mkdir()
        for f in ("bssh_amd64.deb", "bssh-server_amd64.deb"):
            shutil.copy(root / "out" / f, seed)
            newer(seed / f, seed / f"newer-{f}")
        shutil.copy(root / "out" / "bssh-linux-x86_64.tar.gz", seed)

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=seed))
        port = server.server_address[1]
        (seed / "meta-data").write_text("instance-id: bssh\nlocal-hostname: test\n")
        (seed / "vendor-data").write_text("")
        script = IN_THERE.replace("exec >", f"AT=http://10.0.2.2:{port}; VERSION_HERE={version}\nexec >", 1)
        (seed / "user-data").write_text("#cloud-config\nwrite_files:\n- path: /root/there.sh\n  content: |\n" + "".join("    " + l + "\n" for l in script.splitlines()) + "runcmd:\n- [bash, /root/there.sh]\n")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            good = list(pool.map(lambda i: boot(i, seed, port, pathlib.Path(t)), images))
    sys.exit(0 if all(good) else 1)


if __name__ == "__main__":
    main()
