#!/usr/bin/env python3
"""The client against the installed sshd, and against servers that misbehave: client/against_openssh.py [PATTERN]

Takes about 25 seconds. Needs what test.sh needs, and git, rsync, scp and setsid. See rig.py."""
from rig import *

# --- known hosts ---


@case
def unknown_host_yes():
    gone = []
    port, count = relay(lambda n: plain, gone)
    home = new_home()
    t = Terminal(home, "-p", port, "127.0.0.1", "echo in")
    t.expect("can't be established").expect(prints["ed25519"]).expect("(yes/no/[fingerprint])? ")
    # Nobody waits at the other end while a person thinks.
    wait_for(lambda: gone == [1], "the end of the first connection")
    equal((home / ".ssh/known_hosts").exists(), False, "written before the answer")
    t.send("perhaps\r").expect("Please type 'yes', 'no' or the fingerprint: ").send("yes\r").expect("Permanently added").expect("in")
    t.end(0)
    equal(len(count), 2, "connections")
    equal((home / ".ssh/known_hosts").read_text(), line_for(port), "known_hosts")
    equal(run(home, "-p", port, "127.0.0.1", "echo in"), ("in\n", "", 0))


@case
def unknown_host_other_answers():
    home = new_home()
    has(Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("])? ").send("no\r").end(255), "Host key verification failed.")
    Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("])? ").send("\x04").end(255)
    equal((home / ".ssh/known_hosts").exists(), False)
    Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("])? ").send("SHA256:abc\r").expect("fingerprint: ").send(prints["ed25519"] + "\r").expect("in").end(0)
    # Stdin and stdout belong to the command; the question goes to the terminal.
    shutil.rmtree(home / ".ssh")
    (home / "in").write_text("yes\n")
    t = Terminal(home, "-i", dir / "user-ed25519", "-o", "HashKnownHosts=no", "-p", plain, "127.0.0.1", "cat", shell='"$@" <in >out')
    t.expect("])? ").send("yes\r").end(0)
    equal((home / "out").read_text(), "yes\n")
    equal(stat.S_IMODE((home / ".ssh").stat().st_mode), 0o700)


@case
def unknown_host_settings():
    for options, code, message in [
        ([], 255, "nobody to ask"),
        (["-oBatchMode=yes"], 255, "nobody to ask"),
        (["-oStrictHostKeyChecking=yes"], 255, "requested strict checking"),
        (["-oStrictHostKeyChecking=accept-new"], 0, "Permanently added"),
        (["-oStrictHostKeyChecking=no"], 0, "Permanently added"),
        (["-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null"], 0, "Permanently added"),
    ]:
        home = new_home()
        out, err, got = run(home, *options, "-p", plain, "127.0.0.1", "true")
        equal(got, code, f"{options}\n{err}")
        has(err, message)
        equal((home / ".ssh/known_hosts").exists(), code == 0 and len(options) == 1, f"{options}: written")


@case
def hashed_name_is_good_for_ssh():
    home = new_home()
    equal(run(home, "-oHashKnownHosts=yes", "-oStrictHostKeyChecking=accept-new", "-p", plain, "127.0.0.1", "true")[2], 0)
    text = (home / ".ssh/known_hosts").read_text()
    equal((text.startswith("|1|"), "127.0.0.1" in text), (True, False), text)
    sh("ssh-keygen", "-F", f"[127.0.0.1]:{plain}", "-f", home / ".ssh/known_hosts")
    equal(run(home, "-oStrictHostKeyChecking=yes", "-oBatchMode=yes", f"-oUserKnownHostsFile={home}/.ssh/known_hosts", f"-i{dir}/user-ed25519", "-p", plain, "127.0.0.1", "echo in", program="ssh")[0], "in\n")


@case
def changed_and_revoked_keys():
    for strict in ("ask", "no", "accept-new"):
        home = new_home()
        (home / ".ssh/known_hosts").write_text("# one\n" + line_for(plain, "other"))
        out, err, code = run(home, f"-oStrictHostKeyChecking={strict}", "-p", plain, "127.0.0.1", "echo in")
        equal((out, code), ("", 255))
        has(err, "IDENTIFICATION HAS CHANGED", f"{home}/.ssh/known_hosts:2", prints["ed25519"])
    home = new_home([plain])
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(f"@revoked * {(dir / 'host-ed25519.pub').read_text()}")
    has(run(home, "-p", plain, "127.0.0.1", "echo in")[1], "REVOKED")
    home = new_home([plain])
    list = home / "revoked"
    list.write_text((dir / "host-ed25519.pub").read_text().strip() + " bob's old key\n")
    has(run(home, f"-oRevokedHostKeys={list}", "-p", plain, "127.0.0.1", "echo in")[1], "is revoked by")
    list.write_text((dir / "host-other.pub").read_text())
    equal(run(home, f"-oRevokedHostKeys={list}", "-p", plain, "127.0.0.1", "echo in")[0], "in\n")
    sh("ssh-keygen", "-k", "-f", list, dir / "host-other.pub")
    has(run(home, f"-oRevokedHostKeys={list}", "-p", plain, "127.0.0.1", "echo in")[1], "binary revocation list")
    has(run(home, f"-oRevokedHostKeys={home}/none", "-p", plain, "127.0.0.1", "echo in")[1], "Can't read")


@case
def no_room_for_a_known_host():
    # Half a line would be a line that nobody can read, or one that means something else.
    home = new_home()
    file = home / ".ssh/known_hosts"
    file.write_text(line_for(other, "other"))

    def little():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (file.stat().st_size + 30, resource.RLIM_INFINITY))

    p = subprocess.run([bssh, "-oStrictHostKeyChecking=accept-new", "-p", str(plain), "127.0.0.1", "echo in"], stdin=subprocess.DEVNULL, capture_output=True, env=home_env(home), preexec_fn=little, timeout=10)
    equal((p.stdout, p.returncode, file.read_text()), (b"in\n", 0, line_for(other, "other")))
    has(p.stderr.decode(), "Failed to add the host")


@case
def host_with_an_authority():
    line = f"@cert-authority [127.0.0.1]:* {(dir / 'host-other.pub').read_text()}"
    for strict in ("no", "accept-new", "ask"):
        home = new_home()
        (home / ".ssh/known_hosts").write_text(line)
        out, err, code = run(home, f"-oStrictHostKeyChecking={strict}", "-p", plain, "127.0.0.1", "echo in")
        equal((out, code), ("", 255))
        has(err, "certificate authority")
    Terminal(home, "-p", plain, "127.0.0.1", "echo in").expect("certificate authority").expect("])? ").send("yes\r").expect("in").end(0)


@case
def key_that_changes_after_the_question():
    port, _ = relay(lambda n: plain if n == 1 else other)
    home = new_home()
    out = Terminal(home, "-p", port, "127.0.0.1", "echo in").expect("])? ").send("yes\r").end(255)
    has(out, "another host key than the one you accepted")
    equal((home / ".ssh/known_hosts").exists(), False)


@case
def recorded_kinds_of_key():
    home = new_home()
    (home / ".ssh/known_hosts").write_text(line_for(plain, "ecdsa"))
    equal(run(home, "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    has(run(home, "-oHostKeyAlgorithms=ssh-ed25519", "-p", plain, "127.0.0.1", "echo in")[1], "HAS CHANGED")
    (home / ".ssh/known_hosts").write_text(line_for(0, name="box"))
    equal(run(home, "-oHostKeyAlias=box", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))


# --- login ---


@case
def whose_home_it_is():
    # As ssh does it: the home of the account, whatever $HOME says. Root with another user's $HOME would trust that user's files. `-G` reads and writes nothing else.
    elsewhere = new_home([], config="Port 77\n")
    env = {k: v for k, v in home_env(elsewhere).items() if k != "BSSH_TEST_HOME"}
    for program in (bssh, "ssh"):
        text = subprocess.run([program, "-F", "none", "-G", "x"], capture_output=True, text=True, env=env, cwd=elsewhere, stdin=subprocess.DEVNULL).stdout
        equal([l.split()[1:] for l in text.splitlines() if l.startswith("userknownhostsfile ")], [[f"{REAL_HOME}/.ssh/known_hosts", f"{REAL_HOME}/.ssh/known_hosts2"]], program)
    has(run(elsewhere, "-v", "-G", "x")[1], f"BSSH_TEST_HOME is set, so the home directory is {elsewhere}")
    has(run(elsewhere, "-G", "x")[0], "port 77")
    # Whoever can only set variables brings no home of their own: not with a directory of somebody else, and not with one that others can fill.
    link = dir / "link-to-a-home"
    link.symlink_to(elsewhere)
    has(run(link, "-v", "-G", "x")[1], f"the home directory is {elsewhere}")
    for place, mode in ((elsewhere, 0o777), (elsewhere, 0o770), (elsewhere, 0o702), (link, 0o777), ("/usr", None), ("/tmp", None), (elsewhere / "none", None), (elsewhere / ".ssh/config", None)):
        elsewhere.chmod(mode or 0o700)
        out, err, code = run(elsewhere, "-G", "x", env={"BSSH_TEST_HOME": str(place)})
        equal((out, code), ("", 255), f"{place} {mode}")
        has(err, f"BSSH_TEST_HOME: {place} is not a directory that belongs to you")


@case
def login_with_files():
    for key in ("ed25519", "ecdsa", "rsa", "ed25519-locked", "rsa-pem"):
        home = new_home([plain], key=None)
        t = Terminal(home, "-i", dir / f"user-{key}", "-p", plain, "127.0.0.1", "echo in")
        if key == "ed25519-locked":
            t.expect("Enter passphrase for key '").send("wrong\r").expect("Bad passphrase, try again").send("secret words\r")
        t.expect("in").end(0)
    # Without somebody to ask, the locked key is of no use.
    out, err, code = run(home, "-i", dir / "user-ed25519-locked", "-p", plain, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, f"{me}@127.0.0.1: Permission denied (publickey).")
    # A key that others can read is not used.
    bad = home / "bad"
    shutil.copy(dir / "user-ed25519", bad)
    bad.chmod(0o644)
    out, err, code = run(home, "-i", bad, "-p", plain, "127.0.0.1", "echo in")
    equal((out, code), ("", 255))
    has(err, "bad permissions")


@contextlib.contextmanager
def agent(home, *keys):
    sock = home / "agent"
    p = subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=home_env(home))
    started.append(p)
    wait_for(sock.exists, "the agent")
    for k in keys:
        sh("ssh-add", "-q", *k, env=home_env(home, SSH_AUTH_SOCK=str(sock)))
    try:
        yield str(sock)
    finally:
        p.terminate()
        p.wait()


@case
def login_with_the_agent():
    home = new_home([plain], key=None)
    with agent(home, [dir / "user-stranger"], [dir / "user-rsa"], [dir / "user-ed25519"]) as sock:
        env = {"SSH_AUTH_SOCK": sock}
        go = lambda *o: run(home, *o, "-p", plain, "127.0.0.1", "echo in", env=env)
        equal(go(), ("in\n", "", 0))
        equal(go("-oIdentityAgent=none")[2], 255)
        equal(run(home, f"-oIdentityAgent={sock}", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
        equal(go("-oIdentitiesOnly=yes")[2], 255)
        # The file has the public key only; the agent has the other half.
        equal(go("-oIdentitiesOnly=yes", "-i", f"{dir}/user-ed25519.pub"), ("in\n", "", 0))
        (home / "old.pub").write_bytes((dir / "user-ed25519.pub").read_bytes().strip() + b"\tJos\xe9's\n")
        equal(go("-oIdentitiesOnly=yes", "-i", f"{home}/old.pub"), ("in\n", "", 0))
        _, err, _ = go("-v", "-oIdentitiesOnly=yes", "-i", f"{dir}/user-rsa.pub")
        equal(err.count("offering"), 1, err)
    # A key that the agent may use for one server only: this needs the binding to the connection.
    home = new_home([plain, other], key=None)
    (home / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "other"))
    with agent(home, ["-H", home / ".ssh/known_hosts", "-h", f"[127.0.0.1]:{plain}", dir / "user-ed25519"]) as sock:
        go = lambda port: run(home, "-p", port, "127.0.0.1", "echo in", env={"SSH_AUTH_SOCK": sock})
        equal(go(plain), ("in\n", "", 0))
        equal(go(other)[2], 255)


@case
def login_with_a_password():
    home = new_home([password, code, second], key=None)
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1", "echo in")
    t.expect(f"{me}@127.0.0.1's password: ")
    equal(t.echoes(), False)
    t.send("wrong\r").expect("Permission denied, please try again.").expect("password: ").send("right answer\r").expect("in")
    equal("right answer" in t.end(0), False, "the password is on the screen")
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1", "echo in")
    for _ in range(3):
        t.expect("password: ").send("wrong\r")
    has(t.end(255), "Permission denied (publickey,password,keyboard-interactive).")
    Terminal(home, "-p", password, "127.0.0.1", "echo in").expect(f"({me}@127.0.0.1) Password: ").send("right answer\r").expect("in").end(0)
    t = Terminal(home, "-p", code, "127.0.0.1", "echo in").expect("Password: ").send("right answer\r").expect("code: ").send("123456789012\r").expect("in").end(0)
    home = new_home([second])
    t = Terminal(home, "-p", second, "127.0.0.1", "echo in").expect("code: ").send("123456789012\r").expect("in").end(0)


@case
def login_without_an_answer():
    home = new_home([password], key=None)
    for options in ([], ["-oBatchMode=yes"]):
        started_at = time.time()
        out, err, got = run(home, *options, "-p", password, "127.0.0.1", "echo in")
        equal((out, got, time.time() - started_at < 5), ("", 255, True), err)
        has(err, "Permission denied (")
    # Ctrl-D and Ctrl-C at the prompt.
    Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1").expect("password: ").send("\x04").end(255)
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1").expect("password: ").send("\x03")
    t.end(-signal.SIGINT)
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", password, "127.0.0.1").expect("password: ")
    t.p.terminate()
    t.end(-signal.SIGTERM)


# --- session ---


def known_home(**more):
    return new_home([plain], **more)


@case
def exit_status():
    home = known_home()
    go = lambda command, *o: run(home, *o, "-p", plain, "127.0.0.1", command)
    for n in (0, 1, 7, 128, 254, 255):
        equal(go(f"exit {n}"), ("", "", n))
    equal(go("kill -TERM $$"), ("", "", 255))
    equal(go("echo out; echo err >&2; exit 3"), ("out\n", "err\n", 3))
    equal(go("nothing-like-this 2>/dev/null")[2], 127)
    out, err, got = run(home, "-p", 1, "127.0.0.1", "true")
    equal((out, err, got), ("", "bssh: connect to host 127.0.0.1 port 1: Connection refused\n", 255))
    equal(run(home, "-q", "-p", 1, "127.0.0.1", "true"), ("", "", 255))
    equal(run(home, "-E", home / "log", "-p", 1, "127.0.0.1", "true"), ("", "", 255))
    has((home / "log").read_text(), "Connection refused")
    # The first address of a name may be the wrong one.
    equal(run(home, "-p", plain, f"-oHostKeyAlias=[127.0.0.1]:{plain}", "localhost", "echo in"), ("in\n", "", 0))
    equal(run(home, "-b", "127.0.0.1", "-4", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    equal(run(home, "-6", "-p", plain, "127.0.0.1", "true")[2], 255)
    out, err, got = run(home, "nothing.invalid", "true")
    equal((out, got), ("", 255))
    has(err, "Could not resolve hostname nothing.invalid")


@case
def streams():
    home = known_home()
    go = lambda command, *o, **m: run(home, *o, "-p", plain, "127.0.0.1", command, **m)
    big = os.urandom(20_000_000)
    out, err, got = go("cat", input=big, text=False, timeout=30)
    equal((hashlib.sha256(out).digest(), err, got), (hashlib.sha256(big).digest(), "", 0), "20 MB there and back")
    # A server that takes nothing for a while and sends all the time.
    net = Net(int(plain))
    held = new_home([net.port])
    p = subprocess.Popen([bssh, "-p", str(net.port), "127.0.0.1", "cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=home_env(held), start_new_session=True)
    threading.Timer(0.1, lambda: (net.stall("up"), time.sleep(0.7), net.flow())).start()
    equal((p.communicate(big, timeout=15)[0] == big, p.returncode), (True, 0), "20 MB with a pause")
    # The command sees the end of its input and still answers.
    equal(go("sha256sum | cut -c1-64", input=big), (hashlib.sha256(big).hexdigest() + "\n", "", 0))
    equal(go("head -c 3000000 /dev/zero | tr '\\0' x >&2; echo done")[0:1], ("done\n",))
    equal(go("cat; echo end", "-n", input=b"not this"), ("end\n", "", 0))
    equal(go("echo $XX_A $XX_B$YY", "-oSendEnv=XX_*", "-oSetEnv=XX_B=set", env={"XX_A": "sent", "YY": "no"})[0], "sent set\n")
    p = subprocess.Popen([bssh, "-p", str(plain), "-s", "127.0.0.1", "sftp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=home_env(home))
    p.stdin.write(b"\0\0\0\5\1\0\0\0\3")
    p.stdin.flush()
    equal(p.stdout.read(9)[4:], b"\2\0\0\0\3")
    p.stdin.close()
    equal(p.wait(5), 0)
    # A command that does not read its input.
    equal(go("exec <&-; sleep 0.3; echo in", input=big), ("in\n", "", 0))


@case
def upload_through_new_keys():
    # New keys while there is input: for a moment nothing can be sent, and that is not the input's end. The way is slow, so that the moment is long.
    net = Net(int(plain), delay=0.05)
    home = new_home([net.port])
    p = subprocess.Popen([bssh, "-oRekeyLimit=default 1s", "-p", str(net.port), "127.0.0.1", "wc -c"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    end, sent = time.time() + 4, 0
    with contextlib.suppress(BrokenPipeError):
        while time.time() < end:
            sent += os.write(p.stdin.fileno(), bytes(65536))
    out, err = p.communicate(timeout=20)
    equal((int(out), err, p.returncode), (sent, b"", 0))


@case
def slow_or_closed_output():
    home = known_home()
    argv = [bssh, "-p", str(plain), "127.0.0.1"]
    # Slow: everything comes, and bssh neither fills its memory nor spins.
    p = subprocess.Popen([*argv, "head -c 30000000 /dev/zero; exit 6"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=home_env(home))
    time.sleep(1.5)
    status = pathlib.Path(f"/proc/{p.pid}/status").read_text()
    equal(int(re.search(r"VmHWM:\s+(\d+)", status)[1]) < 60000, True, "memory")
    equal(cpu(p.pid) < 0.5, True, f"{cpu(p.pid)} s of work while it waits")
    equal((len(p.stdout.read()), p.wait()), (30000000, 6))
    # Closed: the command does not run on for ever.
    p = subprocess.Popen([*argv, "yes"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home))
    p.stdout.read(10)
    p.stdout.close()
    equal((p.wait(10), p.stderr.read()), (255, b""))
    # It cannot be written for another reason, and that is said.
    p = subprocess.run([*argv, "echo in"], stdin=subprocess.DEVNULL, stdout=open("/dev/full", "wb"), stderr=subprocess.PIPE, env=home_env(home), timeout=10)
    equal((p.stderr, p.returncode), (b"bssh: cannot write to stdout\n", 255))
    lost_output(home, plain)
    # The same for what bssh itself prints.
    p = subprocess.run([bssh, "-G", "x"], stdout=open("/dev/full", "wb"), stderr=subprocess.PIPE, env=home_env(home), timeout=10)
    equal((p.stderr, p.returncode), (b"bssh: cannot write to stdout\n", 255))
    # A forwarded connection stays, whatever else comes from stdin.
    echo, _ = raw_server(lambda c, n: copy_back(c))
    port = free_port()
    p = subprocess.Popen([bssh, "-L", f"{port}:127.0.0.1:{echo}", *argv[1:], "echo in; sleep 0.5; echo more; exec sleep 1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home))
    p.stdout.read(3)
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(b"x")
        equal(s.recv(1), b"x")
        p.stdout.close()
        time.sleep(0.6)
        with contextlib.suppress(BrokenPipeError):
            p.stdin.write(b"typed")
            p.stdin.close()
        time.sleep(0.2)
        s.sendall(b"y")
        equal(s.recv(1), b"y")
    equal((p.wait(10), p.stderr.read()), (255, b""))
    p = subprocess.run(["sh", "-c", '"$@" 2>&-', "sh", *argv, "echo err >&2; echo in; exit 4"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=home_env(home), timeout=10)
    equal((p.stdout, p.returncode), (b"in\n", 4))


def cpu(pid):
    f = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


@case
def quiet_while_nothing_happens():
    home = known_home()
    for shell in ('"$@"', '"$@" </dev/null', '"$@" <&-'):
        t = Terminal(home, "-tt" if shell == '"$@"' else "-T", "-p", plain, "127.0.0.1", "echo go; sleep 2; echo done", shell="exec " + shell).expect("go")
        before = cpu(t.p.pid)
        time.sleep(1.5)
        equal(cpu(t.p.pid) - before < 0.05, True, f"{shell}: {cpu(t.p.pid) - before} s of work in 1.5 s")
        t.expect("done").end(0)


@case
def terminal():
    home = known_home()
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty size; echo $TERM; tty; read x; stty size; exit 9", size=(33, 101))
    t.expect("33 101").expect("xterm-test").expect("/dev/pts")
    t.resize(44, 88)
    time.sleep(0.3)
    has(t.send("\r").expect("44 88").end(9), "Connection to 127.0.0.1 closed.")
    # The settings of the terminal are the same there.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty -a; echo end", shell='old=$(stty -g); stty 19200 -ixon intr ^g; "$@"; stty $old')
    has(t.expect("end").end(0), "speed 19200 baud", " cs8 ", " -ixon ", "intr = ^G")
    # Also the one that holds the output at Ctrl-S: here it is the user's own, and only bssh.exe switches it off (client/windows/own.py).
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty -a; echo end", shell='old=$(stty -g); stty ixon; "$@"; stty $old')
    has(t.expect("end").end(0), " ixon ")
    # A shell, and Ctrl-C goes to it and not to bssh.
    t = Terminal(home, "-p", plain, "127.0.0.1", env={"PS1": "$ "})
    t.send("echo a$((1+1))b\r").expect("a2b").send("sleep 9\r")
    time.sleep(0.3)
    t.send("\x03").send("echo c$((1+2))d; exit 5\r").expect("c3d").end(5)
    # Whether there is a terminal.
    ask = lambda *o, shell=None: Terminal(home, *o, "-p", plain, "127.0.0.1", "test -t 0 && echo yes. || echo no.", shell=shell)
    ask().expect("no.").end(0)
    ask("-t").expect("yes.").end(0)
    has(ask("-t", shell='"$@" </dev/null').expect("no.").end(0), "Pseudo-terminal will not be allocated")
    ask("-tt", shell='"$@" </dev/null').expect("yes.").end(0)
    t = Terminal(home, "-T", "-p", plain, "127.0.0.1").send("test -t 0 || echo no$((1+1)); exit\r\x04").expect("no2").end(0)


@case
def escape_keys():
    home = known_home()
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; exec cat -v").expect("go")
    t.send("\r~?").expect("terminate connection").send("~#").expect("~# is not available in bssh").send("~~x\r").expect("~x").send("a~.\r").expect("a~.")
    has(t.send("~.").end(255), "Connection to 127.0.0.1 closed.")
    t = Terminal(home, "-e", "^]", "-p", plain, "127.0.0.1", "-t", "echo go; exec cat -v").expect("go").send("~.\r").expect("~.").send("\x1d.").end(255)
    t = Terminal(home, "-e", "none", "-p", plain, "127.0.0.1", "-t", "echo go; read x; exit 3").expect("go").send("~.\r").end(3)
    # Without a terminal there are no such keys.
    equal(run(home, "-p", plain, "127.0.0.1", "cat", input=b"~.\n~?\n")[0], "~.\n~?\n")
    # Output without end keeps neither these keys nor Ctrl-C waiting.
    # What `yes` writes, and not the y in the title of the window (cli.md section 15).
    YES = "y\r\ny\r\n"
    Terminal(home, "-p", plain, "127.0.0.1", "-t", "yes").expect(YES).send("\r~.").end(255, 3)
    Terminal(home, "-p", plain, "127.0.0.1", "-t", "trap : INT; yes; exit 6").expect(YES).send("\x03").end(6, 3)
    # They work as soon as Ctrl-C does not, and what is typed waits.
    home = new_home([nasty["mute"]])
    is_raw = lambda t: not termios.tcgetattr(t.fd)[3] & termios.ISIG
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty["mute"], "127.0.0.1").expect("password: ").send("right answer\r")
    wait_for(lambda: is_raw(t), "a raw terminal")
    t.send("\x03x\r~?").expect("terminate connection").send("\r~.").end(255, 3)
    net = Net(int(plain), delay=0.15)
    home = new_home([net.port, plain])
    t = Terminal(home, "-p", net.port, "127.0.0.1", "-t", "echo go; read x; read y; echo $y$x; exit 3")
    wait_for(lambda: is_raw(t), "a raw terminal")
    equal(b"go" in t.out, False)
    t.send("early\rbird\r").expect("go").expect("birdearly").end(3)
    # A server that takes no more input does not keep them waiting either, and neither does a forwarded connection that is still open.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "stty raw -echo; echo go; exec sleep 30").expect("go")
    for _ in range(60):
        t.send("x" * 1000)
        time.sleep(0.002)
    t.send("\r~.").end(255, 3)
    echo, _ = raw_server(lambda c, n: copy_back(c))
    port = free_port()
    t = Terminal(home, "-p", plain, "-L", f"{port}:127.0.0.1:{echo}", "127.0.0.1", "-t", "echo go; read x").expect("go")
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall(b"x")
        equal(s.recv(1), b"x")
        t.send("\r")
        wait_for(lambda: not is_raw(t), "the terminal as it was")
        # The session's window is nobody's any more.
        t.resize(40, 120)
        time.sleep(0.2)
        s.sendall(b"y")
        equal(s.recv(1), b"y")
        t.send("\x03").end(255, 3)
    # Suspended, the terminal is the shell's again.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; exec cat", shell='set -m; "$@"; echo stopped; fg; echo "=$?"').expect("go").send("\r~\x1a").expect("stopped")
    has(t.send("back\r").expect("back").send("\r~.").end(0), "=255")
    # The same when somebody else stops it, also after the key was used once.
    t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; exec cat", shell='set -m; "$@"; echo stopped 1; fg; echo "stopped 2 $(stty -a | grep -ow -e "-*icanon")"; fg; echo "=$?"').expect("go")
    t.send("\r~\x1a").expect("stopped 1").send("back\r").expect("back")
    pid = int(sh("pgrep", "-s", os.getsid(t.p.pid), "-x", "bssh"))
    os.kill(pid, signal.SIGTSTP)
    t.expect("stopped 2 icanon")
    has(t.send("again\r").expect("again").send("\r~.").end(0), "=255")


@case
def signals_and_lost_connections():
    home = known_home()
    for how in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        t = Terminal(home, "-p", plain, "127.0.0.1", "-t", "echo go; sleep 20").expect("go")
        t.p.send_signal(how)
        t.end(255)
    cut = []
    port, connections = raw_server(lambda c, n: cut.append(c) or through(c, plain))
    home = new_home([port])
    t = Terminal(home, "-p", port, "127.0.0.1", "-t", "echo go; sleep 20").expect("go")
    cut[0].shutdown(socket.SHUT_RDWR)
    has(t.end(255), "Connection closed by [127.0.0.1]:")


@case
def what_a_dead_connection_leaves():
    """Modes that a program there had switched on are switched off when it can no longer do that, and only then."""
    on = "printf '\\033[?1002h\\033[?1006h\\033[?2004h\\033[?1049h\\033[?25lgo'; "
    off = "\x1b[?1002l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[?25h"
    net = Net(int(plain))
    home = new_home([net.port, plain])
    for end in ("cut", "escape", "signal"):
        t = Terminal(home, "-p", net.port, "127.0.0.1", "-t", on + "sleep 20").expect("go")
        {"cut": net.cut, "escape": lambda: t.send("\r~."), "signal": t.p.terminate}[end]()
        equal(t.end(255).split("go")[1].count(off), 1, end)
    # A title or something to copy that was cut off would swallow all that follows.
    t = Terminal(home, "-p", net.port, "127.0.0.1", "-t", "printf 'go\\033]52;c;AAAA'; sleep 20").expect("AAAA")
    net.cut()
    equal(t.end(255).split("AAAA")[1][0], "\x18")
    # The program came to its own end, and may have meant it.
    equal("\x1b" in OWN_TITLE.sub("", Terminal(home, "-p", plain, "127.0.0.1", "-t", on + "exit 3").end(3).split("go")[1]), False)
    out, _, _ = run(home, "-tt", "-p", plain, "127.0.0.1", on + "kill -9 $$")
    equal(out.split("go")[1], "", "a file")


def through(c, port):
    with socket.create_connection(("127.0.0.1", port)) as d:
        while True:
            r, _, _ = select.select([c, d], [], [])
            data = r[0].recv(65536)
            if not data:
                return
            (d if r[0] is c else c).sendall(data)


# --- forwards and jump hosts ---


@case
def server_alive():
    net = Net(int(plain))
    home = new_home([net.port])
    ask = ("-oServerAliveInterval=1", "-p", net.port, "127.0.0.1")
    # Somebody who answers but has nothing to say is not dead.
    equal(run(home, "-oServerAliveCountMax=1", *ask, "sleep 2.5; echo in; exit 3"), ("in\n", "", 3))
    p = subprocess.Popen([bssh, "-oServerAliveCountMax=2", *map(str, ask), "echo go; sleep 30"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home))
    p.stdout.read(3)
    net.stall("down")
    begun = time.time()
    has(p.stderr.read().decode(), f"Timeout, server [127.0.0.1]:{net.port} not responding.")
    equal((p.wait(), 2 < time.time() - begun < 4.5), (255, True), f"after {time.time() - begun} s")
    net.cut()


@case
def forwards():
    home = known_home()
    echo, _ = raw_server(lambda c, n: [c.sendall(b"hello "), copy_back(c)])
    port, dead = free_port(), free_port()
    p = subprocess.Popen([bssh, "-N", "-L", f"{port}:127.0.0.1:{echo}", "-L", f"127.0.0.1:{dead}:127.0.0.1:1", "-p", str(plain), "127.0.0.1"], stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    wait_for(lambda: listens(dead), "the forward")

    def once(size):
        data = os.urandom(size)
        with socket.create_connection(("127.0.0.1", port)) as s:
            threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR))).start()
            got = b""
            while part := s.recv(65536):
                got += part
        equal(got == b"hello " + data, True, f"{size} bytes through the forward: {len(got)}")

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for f in [pool.submit(once, size) for size in (0, 1, 100000, 3000000, 5, 6, 7, 1000000) * 2]:
            f.result(15)
    with socket.create_connection(("127.0.0.1", dead)) as s:
        equal(s.recv(10), b"")
    # More connections than there are channels: they wait.
    many = [socket.create_connection(("127.0.0.1", port)) for _ in range(80)]
    for s in many:
        s.shutdown(socket.SHUT_WR)
    for s in many:
        equal(s.recv(10), b"hello ")
        s.close()
    # The port is taken.
    out, err, got = run(home, "-L", f"{port}:127.0.0.1:1", "-p", plain, "127.0.0.1", "echo in")
    equal((out, got), ("in\n", 0))
    has(err, "Address already in use", "Could not request local forwarding.")
    equal(run(home, "-oExitOnForwardFailure=yes", "-L", f"{port}:127.0.0.1:1", "-p", plain, "127.0.0.1", "echo in")[::2], ("", 255))
    equal(run(home, "-oClearAllForwardings=yes", "-L", f"{port}:127.0.0.1:1", "-p", plain, "127.0.0.1", "echo in"), ("in\n", "", 0))
    p.terminate()
    equal(p.wait(5), 255)
    has(p.stderr.read().decode(), "refused")


@case
def more_connections_than_channels():
    # They come at once and at several ports, so that every listener is ready in the same moment.
    home = known_home()
    echo, _ = raw_server(lambda c, n: copy_back(c))
    ports = [free_port() for _ in range(8)]
    p = subprocess.Popen([bssh, "-N", *[x for q in ports for x in ("-L", f"127.0.0.1:{q}:127.0.0.1:{echo}")], "-p", str(plain), "127.0.0.1"], stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    wait_for(lambda: listens(ports[-1]), "the forwards")

    def say(s):
        s.sendall(b"x")
        equal(s.recv(1), b"x")

    many = [socket.create_connection(("127.0.0.1", ports[n % 8])) for n in range(59)]
    for s in many:
        say(s)
    p.send_signal(signal.SIGSTOP)
    late = [socket.create_connection(("127.0.0.1", q)) for q in ports]
    p.send_signal(signal.SIGCONT)
    time.sleep(0.3)
    equal(p.poll(), None)
    for s in many:
        say(s)
        s.close()
    for s in late:
        say(s)
        s.close()
    p.terminate()
    equal((p.wait(5), p.stderr.read()), (255, b""))


@case
def many_forwards():
    home = known_home()
    echo, _ = raw_server(lambda c, n: copy_back(c))
    # Two listeners each, for both kinds of address.
    ports = [free_port() for _ in range(150)]
    p = subprocess.Popen([bssh, *[x for q in ports for x in ("-L", f"{q}:127.0.0.1:{echo}")], "-p", str(plain), "127.0.0.1", "echo go; cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=home_env(home), start_new_session=True)
    equal(p.stdout.read(3), b"go\n")
    for q in (ports[0], ports[-1]):
        with socket.create_connection(("127.0.0.1", q)) as s:
            s.sendall(b"x")
            equal(s.recv(1), b"x")
    equal((*p.communicate(b"in"), p.returncode), (b"in", b"", 0))


@case
def forward_to_a_slow_reader():
    # The service sends all it has and closes. Whoever reads slowly still gets everything, even after the session's end.
    home, size = known_home(), 12_000_000
    # It answers whoever asked and has nothing more to say.
    service, _ = raw_server(lambda c, n: [c.recv(1) and c.recv(1) == b"" and c.sendall(b"z" * size), c.close()])
    port = free_port()
    p = subprocess.Popen([bssh, "-L", f"{port}:127.0.0.1:{service}", "-p", str(plain), "127.0.0.1", "sleep 1"], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, env=home_env(home), start_new_session=True)
    wait_for(lambda: listens(port), "the forward")
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        s.connect(("127.0.0.1", port))
        s.sendall(b"x")
        s.shutdown(socket.SHUT_WR)
        got = 0
        while part := s.recv(65536):
            got += len(part)
            time.sleep(0.01)
    equal((got, p.wait(5), p.stderr.read()), (size, 0, b""))


def copy_back(c):
    while data := c.recv(65536):
        c.sendall(data)
    c.close()


@case
def stdin_and_stdout_through():
    home = known_home()
    echo, _ = raw_server(lambda c, n: [c.sendall(b"hello "), copy_back(c)])
    data = os.urandom(3_000_000)
    # A shell in it: the options win over `-tt` of the file, and a command has no meaning.
    for more in ([], ["-tt", "-L", f"{free_port()}:127.0.0.1:1"]):
        out, err, got = run(home, *more, "-W", f"127.0.0.1:{echo}", "-p", plain, "127.0.0.1", input=data, text=False)
        equal((out == b"hello " + data, err, got), (True, "", 0), f"{len(out)} bytes")
    out, err, got = run(home, "-W", "127.0.0.1:1", "-p", plain, "127.0.0.1")
    equal((out, got), ("", 255))
    has(err, "open failed: connect failed: Connection refused", "stdio forwarding failed")
    (home / ".ssh/known_hosts").write_text(line_for(closed) + line_for(plain) + line_for(other, "other", "inner"))
    out, err, got = run(home, "-W", f"127.0.0.1:{echo}", "-p", closed, "127.0.0.1")
    equal((out, got), ("", 255))
    has(err, "open failed: administratively prohibited", "stdio forwarding failed")
    # The other end closes first: whoever reads stdout sees it, though stdin is still open.
    once, _ = raw_server(lambda c, n: [c.sendall(b"bye"), c.close()])
    p = subprocess.Popen([bssh, "-W", f"127.0.0.1:{once}", "-p", str(plain), "127.0.0.1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=home_env(home), start_new_session=True)
    equal(p.stdout.read(), b"bye")
    p.stdin.close()
    equal(p.wait(5), 0)
    # What people have it for.
    r = subprocess.run(["ssh", "-F", "none", "-i", home / ".ssh/id_ed25519", "-o", f"UserKnownHostsFile={home}/.ssh/known_hosts", "-o", "HostKeyAlias=inner", "-o", f"ProxyCommand={bssh} -W %h:%p -p {plain} 127.0.0.1",
                        "-p", str(other), "127.0.0.1", "cat; exit 3"], input=data, capture_output=True, timeout=20, env=home_env(home))
    equal((r.stdout == data, r.stderr, r.returncode), (True, b"", 3))


@case
def jump_hosts():
    home = new_home([plain, other, third])
    (home / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "other") + line_for(third, "third"))
    big = os.urandom(5_000_000)
    for jumps in (f"127.0.0.1:{plain}", f"{me}@127.0.0.1:{plain},ssh://127.0.0.1:{third}"):
        out, err, got = run(home, "-J", jumps, "-p", other, "127.0.0.1", "cat; exit 7", input=big, text=False)
        equal((hashlib.sha256(out).digest(), err, got), (hashlib.sha256(big).digest(), "", 7), jumps)
    # From the configuration, with a name that only the jump host has to know, and settings of its own for the jump host.
    config = f"Host inner\n ProxyJump gate\n HostName 127.0.0.1\n Port {other}\nHost gate\n HostName 127.0.0.1\n Port {plain}\n IdentityFile {dir}/user-rsa\n"
    home2 = new_home([], config=config)
    (home2 / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "other"))
    equal(run(home2, "inner", "echo in"), ("in\n", "", 0))
    t = Terminal(home2, "inner", "-t", "echo go; read x; echo $x; exit 2").expect("go").send("typed\r").expect("typed").end(2)
    # Every server is asked about under its own name, and the first connection stays while a person thinks.
    (home2 / ".ssh/known_hosts").write_text(line_for(plain))
    t = Terminal(home2, "inner", "echo in").expect(f"'[127.0.0.1]:{other}'").expect("])? ")
    time.sleep(0.5)
    t.send("yes\r").expect("in").end(0)
    equal((home2 / ".ssh/known_hosts").read_text(), line_for(plain) + line_for(other, "other"))
    # The jump host leads somewhere else.
    (home / ".ssh/known_hosts").write_text(line_for(plain) + line_for(other, "third"))
    has(run(home, "-J", f"127.0.0.1:{plain}", "-p", other, "127.0.0.1", "echo in")[1], "HAS CHANGED", f"[127.0.0.1]:{other}")
    # It refuses, or cannot get there.
    (home / ".ssh/known_hosts").write_text(line_for(closed) + line_for(plain))
    has(run(home, "-J", f"127.0.0.1:{closed}", "-p", other, "127.0.0.1", "echo in")[1], f"The jump host [127.0.0.1]:{closed} refused to connect to 127.0.0.1 port {other}: administratively prohibited")
    has(run(home, "-J", f"127.0.0.1:{plain}", "-p", 1, "127.0.0.1", "echo in")[1], "The jump host", "connect failed")
    has(run(home, "-J", f"127.0.0.1:{plain}", "-p", plain, "127.0.0.1", "echo in")[1], "twice on the way")
    # Each password is for the server that the prompt names.
    home = new_home([password, second], key=None)
    t = Terminal(home, "-J", f"127.0.0.1:{password}", "-p", code, "127.0.0.1", "-oStrictHostKeyChecking=accept-new", "echo in")
    t.expect("Password: ").send("right answer\r").expect("Password: ").send("right answer\r").expect("code: ").send("123456789012\r").expect("in").end(0)


# --- other programs ---


@case
def jump_hosts_that_go_away():
    # The way to the server ends together with a question from it, and nobody is left to take the answer.
    first, second = Net(int(plain)), Net(int(sshd("asks", "ClientAliveInterval 1", host_keys=["other"])))
    home = new_home([first.port])
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(line_for(second.port, "other"))
    p = subprocess.Popen([bssh, "-J", f"127.0.0.1:{first.port}", "-p", str(second.port), "127.0.0.1", "echo go; cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=home_env(home), start_new_session=True, bufsize=0)
    p.stdout.read(3)
    first.stall("down")
    time.sleep(1.6)
    second.cut()
    for _ in range(3):
        time.sleep(0.1)
        p.stdin.write(b"x")
    time.sleep(0.2)
    first.flow()
    equal((p.wait(5), p.stderr.read().decode()), (255, f"Connection closed by [127.0.0.1]:{second.port}\n"))
    # The jump host's last bytes and its end arrive together: the output and the exit status in them count.
    net = Net(int(plain))
    home = new_home([net.port])
    with open(home / ".ssh/known_hosts", "a") as f:
        f.write(line_for(other, "other"))
    p = subprocess.Popen([bssh, "-J", f"127.0.0.1:{net.port}", "-p", str(other), "127.0.0.1", "echo go; sleep 0.5; echo out; echo err >&2; exit 7"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=home_env(home), start_new_session=True)
    p.stdout.read(3)
    net.stall("down")
    time.sleep(1)
    net.links[0]["ends"][1].shutdown(socket.SHUT_RD)
    net.flow()
    out, err = p.communicate(timeout=5)
    equal((out, err.decode().splitlines()[:1], p.returncode), (b"out\n", ["err"], 7))


@case
def git_rsync_scp():
    home = known_home()
    git = lambda *a: sh("git", "-c", "user.name=x", "-c", "user.email=x@x", "-c", "init.defaultBranch=main", *a, cwd=home, env=home_env(home, GIT_SSH_COMMAND=bssh, GIT_CONFIG_NOSYSTEM="1"))
    git("init", "-q", "--bare", home / "far.git")
    git("clone", "-q", f"ssh://{me}@127.0.0.1:{plain}{home}/far.git", "near")
    (home / "near/file").write_text("text\n")
    git("-C", "near", "add", "file")
    git("-C", "near", "commit", "-q", "-m", "one")
    git("-C", "near", "push", "-q", "origin", "HEAD:main")
    git("clone", "-q", "-b", "main", f"ssh://{me}@127.0.0.1:{plain}{home}/far.git", "again")
    equal((home / "again/file").read_text(), "text\n")
    (home / "tree/sub").mkdir(parents=True)
    (home / "tree/sub/big").write_bytes(os.urandom(3_000_000))
    env = home_env(home)
    sh("rsync", "-a", "-e", f"{bssh} -p {plain}", f"{home}/tree/", f"127.0.0.1:{home}/copy/", env=env)
    sh("rsync", "-a", "-e", f"{bssh} -p {plain}", f"{me}@127.0.0.1:{home}/copy/", f"{home}/back/", env=env)
    equal((home / "back/sub/big").read_bytes() == (home / "tree/sub/big").read_bytes(), True, "rsync")
    sh("scp", "-q", "-S", bssh, "-P", plain, home / "tree/sub/big", f"127.0.0.1:{home}/scp", env=env)
    sh("scp", "-q", "-S", bssh, "-P", plain, f"127.0.0.1:{home}/scp", home / "scp-back", env=env)
    equal((home / "scp-back").read_bytes() == (home / "tree/sub/big").read_bytes(), True, "scp")


# --- servers that misbehave ---


@case
def texts_with_control_characters():
    home = new_home([nasty["escapes"]])
    t = Terminal(home, "-p", nasty["escapes"], "127.0.0.1", "x")
    t.expect("Welcome\\033[2J").expect("Name\\033").expect("Instruction\\033").expect("Code\\033").send("1\r").expect("first")
    out = t.end(255)
    clean(out)
    has(out, "Received disconnect from", "Go away\\033[2J")
    # Text of several lines cannot pass for another server's question.
    home, port = new_home([nasty["menu"]]), nasty["menu"]
    t = Terminal(home, "-oPreferredAuthentications=keyboard-interactive", "-p", port, "127.0.0.1", "x").expect("Two").expect("2. Call").expect("target's password: ")
    lines = t.out.decode().replace("\r\n", "\n").split("\n")
    equal(([x for x in lines if not x.startswith(f"({me}@127.0.0.1) ")], len(lines)), ([], 7), "lines without a name")
    t.send("\x03").end(-signal.SIGINT)
    home = new_home([banner])
    out, err, got = run(home, "-p", banner, "127.0.0.1", "echo in")
    equal((out, got), ("in\n", 0))
    clean(err)
    has(err, "Hello \\033]0;title\\007")
    equal(run(home, "-q", "-p", banner, "127.0.0.1", "echo in"), ("in\n", "", 0))


@case
def servers_that_refuse():
    home = new_home([nasty[m] for m in nasty])
    t = Terminal(home, "-p", nasty["never"], "127.0.0.1", "x")
    for _ in range(3):
        t.expect("password: ").send("another secret\r")
    has(t.end(255), "Permission denied (publickey,password,keyboard-interactive).")
    for mode, message in (("nosession", "refused a session"), ("noshell", "refused to start")):
        t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty[mode], "127.0.0.1", "x").expect("password: ").send("right answer\r")
        has(t.end(255), message)
    for mode in ("cut", "bye"):
        t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty[mode], "127.0.0.1", "-t", "x").expect("password: ").send("right answer\r").expect("first").end(255)
    # The command had ended, but nobody can say whether everything came.
    t = Terminal(home, "-oPreferredAuthentications=password", "-p", nasty["exitcut"], "127.0.0.1", "x").expect("password: ").send("right answer\r").expect("first")
    has(t.end(0), f"Connection closed by [127.0.0.1]:{nasty['exitcut']}")
    # What comes on a new channel with an old number does not end up in the old one's output.
    port = free_port()
    t = Terminal(home, "-oPreferredAuthentications=password", "-L", f"{port}:127.0.0.1:1", "-p", nasty["reuse"], "127.0.0.1", "x").expect("password: ").send("right answer\r").expect("last")
    equal("xxx" in t.end(5), False)
    t = Terminal(home, "-p", nasty["quiet"], "127.0.0.1", "x").expect("Welcome").send("\x03").end(-signal.SIGINT)
    # Questions without end, all of them empty: the user can still leave.
    t = Terminal(home, "-p", nasty["ask"], "127.0.0.1", "x").expect("Code").send("1\r")
    time.sleep(0.5)
    t.send("\x03").end(-signal.SIGINT)


@case
def servers_that_do_not_speak_ssh():
    def talk(*parts, wait=0):
        def go(c, n):
            with contextlib.suppress(OSError):
                for p in parts:
                    c.sendall(p)
                time.sleep(wait)
                c.close()

        return raw_server(go)[0]

    home = new_home()
    for port in (
        talk(b""), talk(b"\0" * 100000), talk(b"HTTP/1.1 400 Bad Request\r\n\r\n"), talk(b"SSH-1.5-old\r\n"), talk(b"x\n" * 100000), talk(b"SSH-2.0-" + b"y" * 1000000),
        talk(b"SSH-2.0-x\r\n" + os.urandom(100000)), talk(b"SSH-2.0-x\r\n\xff\xff\xff\xff"), talk(b"SSH-2.0-x\r\n"),
    ):
        out, err, got = run(home, "-p", port, "127.0.0.1", "x", timeout=10)
        equal((out, got, err != ""), ("", 255, True), err)
        clean(err)
    begun = time.time()
    out, err, got = run(home, "-oConnectTimeout=1", "-p", talk(wait=9), "127.0.0.1", "x", timeout=10)
    equal((got, 0.9 < time.time() - begun < 3), (255, True), err)
    has(err, "timed out")


@case
def no_secret_stays_in_memory():
    key = key_secrets("user-long")
    locked = dir / "user-long-locked"
    home = known_home(key=None)
    # Only what is there can be missing.
    equal(in_memory(home, "-p", long_password, "-oPreferredAuthentications=password", "-oUserKnownHostsFile=/dev/null", "-oStrictHostKeyChecking=no", typed=[("password: ", LONG)], secrets={"password": LONG.encode()}), {"control"})
    equal(in_memory(home, "-p", plain, "-i", dir / "user-long", secrets=key), {"control"})
    equal(in_memory(home, "-p", plain, "-i", locked, typed=[("passphrase", LONG)], secrets={**key, "passphrase": LONG.encode()}), {"control"})


def setup():
    global plain, other, third, closed, banner, password, long_password, code, second, nasty
    plain, other, third = sshd("plain"), sshd("other", host_keys=["other"]), sshd("third", host_keys=["third"])
    closed, banner = sshd("closed", "AllowTcpForwarding no"), sshd("banner", f"Banner {dir}/banner")
    password, long_password = dialog_server("password", "password=right answer"), dialog_server("long", f"password={LONG}")
    code = dialog_server("code", "password=right answer", "code=123456789012")
    second = dialog_server("second", "password=x", "code=123456789012", "second=yes")
    nasty = {m: with_port_file(m, [hostile, dir / "host-ed25519", "PORT", m]) for m in ("escapes", "never", "ask", "menu", "noshell", "nosession", "mute", "exitcut", "cut", "bye", "reuse", "quiet")}


main(setup)
