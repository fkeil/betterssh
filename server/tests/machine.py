#!/usr/bin/env python3
"""The server as root, with accounts and PAM of its own: in small virtual machines, because that needs root and must not touch this
one. `machine.py PROGRAM [PART...]` packs programs of this machine and whole.py into a file system in memory and boots it with a
kernel; BSSH_TEST_KERNEL says which. It needs qemu, busybox and what whole.py runs. Nine machines side by side take a minute, or two on a busy computer without KVM."""
import concurrent.futures, glob, os, re, shutil, subprocess, sys, sysconfig, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAMS = ["bash", "python3", "ssh", "scp", "sftp", "ssh-keygen", "git", "rsync", "openssl", "diff"]
MODULES = ["unix", "permit", "deny", "env", "limits", "exec", "motd", "nologin", "faildelay", "group"]
SHARES = ["passwords keys_of_accounts owners pam_sessions slow", "other secrets", "sshd registering displays", "names daily", "native", "codes", "inside", "clock", "lies"]
KERNELS = [os.environ.get("BSSH_TEST_KERNEL", ""), "/boot/vmlinuz", *glob.glob(os.path.expanduser("~/go/pkg/mod/github.com/u-root/u-root@*/pkg/boot/bzimage/testdata/bzImage-debian-signed-*"))]

INIT = """#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root LANG=C.UTF-8
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts -o mode=620,ptmxmode=666 devpts /dev/pts
mount -t tmpfs -o mode=1777 tmpfs /tmp
ln -sf /proc/self/fd /dev/fd
echo 1 > /proc/sys/kernel/printk
ifconfig lo up
hostname test
cd /test
# Commas, because the kernel splits its line at blanks.
parts=$(tr ' ' '\\n' < /proc/cmdline | grep ^parts= | cut -d= -f2 | tr , ' ')
python3 -I -c "import sys; sys.path.insert(0, '/test'); sys.argv = ['whole.py', '/usr/sbin/bssh-server'] + '$parts'.split(); import whole; whole.main()" 2>&1
echo "THE END $?"
poweroff -f
"""


def copy(path, root):
    """The file, under every name on the way to it, and the libraries it needs."""
    if os.path.exists(root + path):
        return
    os.makedirs(os.path.dirname(root + path), exist_ok=True)
    shutil.copy(os.path.realpath(path), root + path)
    out = subprocess.run(["ldd", path], capture_output=True, text=True).stdout
    for lib in re.findall(r"(/\S+) \(0x", out):
        copy(lib, root)


def pack(root, exe):
    # As on a real system, whoever runs this: nobody else can write to the directories of root.
    os.umask(0o022)
    for d in ("bin", "proc", "sys", "dev", "tmp", "root", "home", "test", "etc/pam.d", "etc/bssh", "var/log", "run", "srv", "usr/sbin"):
        os.makedirs(root + "/" + d)
    copy("/usr/bin/busybox", root)
    os.symlink("/usr/bin/busybox", root + "/bin/busybox")
    open(root + "/etc/passwd", "w").write("root:x:0:0:root:/root:/bin/bash\n")
    for p in PROGRAMS:
        copy(shutil.which(p), root)
    for p in ("/usr/bin/bash", "/usr/bin/id", "/usr/sbin/unix_chkpwd"):
        copy(p, root)
    os.symlink("/usr/bin/bash", root + "/bin/bash")
    copy("/usr/lib/openssh/sftp-server", root)
    core = subprocess.run(["git", "--exec-path"], capture_output=True, text=True).stdout.strip()
    os.makedirs(root + core)
    for p in ("git", "git-upload-pack", "git-receive-pack"):
        os.symlink("/usr/bin/git", root + core + "/" + p)
        if p != "git" and not os.path.lexists(root + "/usr/bin/" + p):
            os.symlink("git", root + "/usr/bin/" + p)
    modules = [d for d in glob.glob("/usr/lib/*/security") + ["/usr/lib/security", "/usr/lib64/security"] if os.path.exists(d + "/pam_unix.so")][0]
    # The rules of this machine's sshd, for docs/server.md says that they fit.
    wanted = set(MODULES)
    for f in glob.glob("/etc/pam.d/common-*") + glob.glob("/etc/pam.d/sshd"):
        shutil.copy(f, root + "/etc/pam.d")
        wanted |= set(re.findall(r"^[^#\n]*\bpam_(\w+)\.so", open(f).read(), re.M))
    for m in sorted(m for m in wanted if os.path.exists("%s/pam_%s.so" % (modules, m))):
        copy("%s/pam_%s.so" % (modules, m), root)
    for lib in glob.glob(os.path.dirname(modules) + "/libpam.so.0") + glob.glob(os.path.dirname(modules) + "/libgcc_s.so.1"):
        copy(lib, root)
    std = sysconfig.get_path("stdlib")
    shutil.copytree(std, root + std, ignore=shutil.ignore_patterns("test", "idlelib", "tkinter", "ensurepip", "__pycache__", "config-*", "pydoc_data", "site-packages", "dist-packages", "lib2to3", "*.a"))
    for so in glob.glob(root + std + "/lib-dynload/*.so"):
        for lib in re.findall(r"(/\S+) \(0x", subprocess.run(["ldd", so], capture_output=True, text=True).stdout):
            copy(lib, root)
    shutil.copy(exe, root + "/usr/sbin/bssh-server")
    for lib in re.findall(r"(/\S+) \(0x", subprocess.run(["ldd", exe], capture_output=True, text=True).stdout):
        copy(lib, root)
    for f in ("codes.py", "common.py", "daily.py", "drive.py", "inside.py", "liar.py", "whole.py"):
        shutil.copy(HERE + "/" + f, root + "/test")
    for f in ("bssh", "nativedrive"):
        path = os.path.join(os.path.dirname(exe), "bssh-for-server" if f == "bssh" else f)
        shutil.copy(path, root + "/test/" + f)
        for lib in re.findall(r"(/\S+) \(0x", subprocess.run(["ldd", path], capture_output=True, text=True).stdout):
            copy(lib, root)
    open(root + "/init", "w").write(INIT)
    os.chmod(root + "/init", 0o755)


def main():
    kernel = next((k for k in KERNELS if k and os.access(k, os.R_OK)), None)
    if not kernel or not shutil.which("qemu-system-x86_64") or not os.path.exists("/usr/bin/busybox"):
        sys.exit("skip  root mode: no kernel that can be read (BSSH_TEST_KERNEL), qemu-system-x86_64 or busybox")
    with tempfile.TemporaryDirectory(prefix="bssh-machine.") as t:
        root = t + "/root"
        os.mkdir(root)
        pack(root, sys.argv[1])
        with open(t + "/image", "wb") as out:
            names = subprocess.run(["find", ".", "-print0"], cwd=root, capture_output=True, check=True).stdout
            subprocess.run(["cpio", "-o", "-0", "-H", "newc", "-R", "0:0", "--quiet"], input=names, stdout=out, cwd=root, check=True)
        shares = [" ".join(sys.argv[2:])] if len(sys.argv) > 2 else SHARES
        with concurrent.futures.ThreadPoolExecutor() as pool:
            good = list(pool.map(lambda parts: boot(kernel, t + "/image", parts), shares))
    sys.exit(0 if all(good) else 1)


def boot(kernel, image, parts):
    command = ["qemu-system-x86_64", "-M", "q35", "-accel", "kvm", "-accel", "tcg,thread=multi", "-cpu", "max", "-smp", "4", "-m", "2048", "-nographic", "-vga", "none", "-no-reboot",
               "-nic", "none", "-kernel", kernel, "-initrd", image, "-append", "console=ttyS0 panic=-1 quiet parts=" + parts.replace(" ", ",")]
    try:
        out = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=170).stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"") + b"\ntoo slow\n"
    text = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1bc|\r", "", out.decode(errors="replace"))
    good = "THE END 0" in text and " 0 failed" in text
    # The kernel may have written something in front of it.
    lines = [l for l in text.splitlines() if not good or re.search("ok   |FAIL", l)]
    print("\n".join(lines).replace("as root", "as root (%s)" % parts), flush=True)
    return good


if __name__ == "__main__":
    main()
