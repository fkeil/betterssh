#!/usr/bin/env python3
"""Compares `bssh -G` with the installed `ssh -G`: client/compare_config.py BSSH. No network, nothing but temporary files.

Every case is a configuration file and a command line. Both programs must print the same for every setting that bssh
honours, or both must refuse. Cases of the second table are those where bssh must stop although ssh goes on."""
import os, pwd, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

BSSH = os.path.abspath(sys.argv[1])
# What bssh prints from its own lists, or on purpose differently.
OWN = {"ciphers", "macs", "kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "requiredrsasize"}

# Every file that a pattern finds adds one line of its own.
SETS = ["*", "?", "[a-c]", "[!a-c]", "[^a-c]", "[ac]", "[]a]", "[!]a]", "[a-]", "[a", "[", "\\[a", "\\a", "\\*", "a\\*", "a*", "[*]", "[[:digit:]]", "[[:alpha:]]", "[![:alnum:]]", "[[:punct:]]", "[[:x:]]", ".*", ".h", "[.]h", "\\.h", "?h", "[c-a]", "[\\]]", "[\\a-b]", "ü", "?x", "[ä-ü]", "a[b*]c", "a[*b]", "[a-c][b]", "a/b", "../*", "..", "\\"]

SAME = [
    # Hosts, users, ports
    ("", "foo"), ("", "me@foo"), ("", "ssh://me@foo:2222"), ("", "ssh://foo/"), ("", "ssh://a%20b@h:5"), ("", "me@x@foo"), ("", "FOO"), ("", "::1"),
    ("", "[::1]"), ("", "-l a b@foo"), ("", "b@foo -l a"), ("", "-p 5 -p 6 foo"), ("", "-p5 foo -p 6"), ("", "-oPort=7 -p 8 foo"), ("", "-p 8 -o port=7 foo"),
    ("Port 9\nUser cfg\n", "foo"), ("Port 9\nUser cfg\n", "-p 1 x@foo"), ("", "-p 0 foo"), ("", "-p 65536 foo"), ("", "-p x foo"), ("", "@foo"), ("", "-- -foo"), ("", "foo;x"),
    ("", "a;b@foo"), ("", "-- foo -p 5"), ("", "foo -- -p 5"), ("", "foo uptime -p 5"), ("", "-o User=a\\ b foo"), ("", "foo -o"), ("", "ssh://foo/path"), ("", "ssh://foo:x"),
    # First value wins, blocks, patterns
    ("Port 1\nPort 2\n", "foo"), ("Host foo\n Port 1\nHost *\n Port 2\n User u\n", "foo"), ("Host FOO\nPort 1\n", "foo"), ("Host f?o\nPort 1\n", "foo"), ("Host *o !foo\nPort 1\n", "foo"),
    ("Host !foo\nPort 1\n", "bar"), ("Host !foo *\nPort 1\n", "bar"), ("Host \"a b\" foo\nPort 1\n", "foo"), ("Host *.example.org\nHostName %h.lan\nPort 3\n", "a.example.org"),
    ("Host a,b\nPort 1\n", "a"), ("Host f*f*o\nPort 1\n", "fxfoo"), ("HostName Real\nHostName Other\n", "foo"), ("HostName 10.0.0.%h\n", "7"), ("HostName %%x\n", "foo"), ("HostName %z\n", "foo"),
    # Tokens in User: only from files and -o.
    *[(f"User {u}\nPort 5\nHostName real\nUserKnownHostsFile /k-%r-%C", "foo") for u in ("%u-x", "%h", "%r", "%n-%p-%k-%L", "%C", "%j-j", "%%a", "%z", "a%", "${TEST_DIR}", "$TEST_DIR", "${NOPE}", "${TEST", "${TOKEN}-%u", "${BAD}", "%u;b", "a;b", "~/x", "%i%d%l")],
    *[(f"User other\nUserKnownHostsFile /k-%r-%C", line) for line in ("-l %u-x foo", "%u-x@foo", "ssh://%25u-x@foo", "-oUser=%u-x foo", "-oUser=%u-x -l b foo", "-l %z foo", "-oUser=%z foo")],
    ("User %u-x\nMatch user @ME-x\nPort 9\nMatch user %u-x\nIdentityFile seen", "foo"), ("UserKnownHostsFile /k-${TOKEN}", "foo"), ("User %u-x\nInclude @DIR/sub/%u.conf", "foo"),
    # Match
    ("Match all\nPort 1\n", "foo"), ("Match host foo\nPort 1\n", "foo"), ("Match host FOO,x\nPort 1\n", "foo"), ("Match host *,!foo\nPort 1\n", "foo"), ("Match !host foo\nPort 1\n", "foo"),
    ("Match !host bar\nPort 1\n", "foo"), ("HostName Bar\nMatch host bar\nPort 1\n", "foo"), ("HostName Bar\nMatch originalhost bar\nPort 1\n", "foo"),
    ("HostName Bar\nMatch originalhost foo host bar\nPort 1\n", "foo"), ("Match user me\nPort 1\n", "me@foo"), ("Match user me\nPort 1\n", "foo"), ("User me\nMatch user me\nPort 1\n", "foo"),
    ("Match localuser @ME\nPort 1\n", "foo"), ("Match localuser nobody,!@ME\nPort 1\n", "foo"), ("Match host=foo\nPort 1\n", "foo"), ("Match host foo user=me\nPort 1\n", "me@foo"),
    ("Match host\nPort 1\n", "foo"), ("Match host bar exec \"touch /nonexistent/x\"\nPort 1\n", "foo"), ("Match exec true host bar\nPort 1\n", "foo"), ("Match nonsense x\nPort 1\n", "foo"),
    ("Host other\nMatch host foo\nPort 1\n", "foo"), ("Match host foo # comment\nPort 1\n", "foo"),
    # Quoting, spacing, comments
    ("Port=1", "foo"), ("Port = 1", "foo"), ("\"Port\" 1", "foo"), ("  pOrT\t1  # c", "foo"), ("Port 1\r\nUser x\r\n", "foo"), ("User 'a b'", "foo"), ("User \"a", "foo"), ("User a b", "foo"), ("User a\\ b", "foo"),
    ("User a\\\"b", "foo"), ("User \"a'b\"", "foo"), ("Port", "foo"), ("Port ", "foo"), ("Port 1x", "foo"), ("Port 0", "foo"), ("User \"\"", "foo"), ("#x\n\n  # y\nPort 4", "foo"), ("User a#b", "foo"), ("User a #b", "foo"),
    ("IdentityFile \"~/my keys/a\"", "foo"), ("Bogus 1", "foo"), ("Host bar\nBogus 1", "foo"), ("IgnoreUnknown Bog*,x\nBogus 1", "foo"), ("Bogus 1\nIgnoreUnknown Bog*", "foo"), ("Host bar\nPort x", "foo"),
    # Files
    ("IdentityFile ~/x\nIdentityFile ~/x\nIdentityFile %d/y", "foo"), ("IdentityFile none", "foo"), ("Host foo\nIdentityFile a\nHost *\nIdentityFile b", "foo"), ("IdentityFile a", "-i /etc/passwd foo"),
    ("", "-i /nonexistent foo"), ("IdentityFile ${HOME}/x", "foo"), ("UserKnownHostsFile ~/a %h-%p-%r /c", "me@foo"), ("UserKnownHostsFile none", "foo"), ("UserKnownHostsFile a none", "foo"),
    ("UserKnownHostsFile a\nUserKnownHostsFile b", "foo"), ("GlobalKnownHostsFile /x /y", "foo"), ("UserKnownHostsFile /k-%n-%k-%h-%p-%u-%i-%%", "foo"), ("HostKeyAlias Al\nUserKnownHostsFile /k-%k", "foo"),
    ("HostName real\nUserKnownHostsFile /k-%n-%k-%h", "foo"), ("UserKnownHostsFile /k-%C-%L-%l", "foo"), ("UserKnownHostsFile /k-%C-%j\nProxyJump a@b:3,c", "me@foo"), ("UserKnownHostsFile ${TEST_DIR}/x", "foo"),
    ("UserKnownHostsFile \"/a b\" c", "foo"),
    # Include
    ("Include sub/*.conf\nPort 9", "foo"), ("Include @DIR/sub/one.conf\nPort 9", "foo"), ("Host bar\nInclude @DIR/sub/one.conf\nHost foo\nPort 9", "foo"), ("Host foo\nInclude @DIR/sub/match.conf\nUser after", "foo"),
    ("Include @DIR/sub/*.conf\nUser z", "foo"), ("Include @DIR/nothing @DIR/sub/two.conf", "foo"), ("Include @DIR/loop.conf", "foo"), ("Include ${TEST_DIR}/sub/one.conf", "foo"), ("Include @DIR/open.conf\nPort 9", "foo"),
    ("Include @DIR/sub/t??.conf", "foo"), ("Include", "foo"), ("Host bar\nInclude @DIR/sub/match.conf", "foo"), ("Include @DIR/sub/%h.conf", "one"),
    *[(f"Include @DIR/set/{p}", "foo") for p in (*SETS, "[b-c]*", "**", "")], ("Include @DIR/s[t-v]b/one.conf", "foo"), ("Include @DIR/s\\ub/one.conf", "foo"), ("Include @DIR/s?t/[ab]", "foo"),
    # Forwards and jumps
    ("LocalForward 80 a:90\nLocalForward *:80 [::1]:90\nLocalForward [::1]:5 a:1\nLocalForward localhost:6 a:1", "foo"), ("", "-L 1:h:2 -L x:1:h:2 -L :1:h:2 foo -L [::1]:1:[::2]:2"), ("", "-L 1:h foo"), ("", "-L 0:h:1 foo"),
    ("", "-L 1:h:0 foo"), ("", "-L 1:h:x foo"), ("", "-L 1:h:2:3:4 foo"), ("LocalForward 1 a:1\nClearAllForwardings yes", "foo"), ("LocalForward 1:a:2", "foo"),
    ("ProxyJump a", "foo"), ("ProxyJump u@a:1,b,[::1]:3", "foo"), ("ProxyJump none\nProxyJump a", "foo"), ("ProxyJump a", "-J none foo"), ("ProxyJump a", "-J x@y:4 foo"), ("ProxyCommand none\nProxyJump a", "foo"),
    ("", "-W a:1 foo"), ("ExitOnForwardFailure no\nClearAllForwardings no\nLocalForward 1 a:2", "-W [::1]:1 foo"), ("RequestTTY yes", "-W a:1 -t foo"), ("", "-W a foo"), ("", "-W a:1 -W a:1 foo"),
    ("ProxyJump a # comment", "foo"), ("", "-J a -J b foo"), ("", "-J a,,b foo"), ("ProxyJump ssh://u@a:5", "foo"), ("", "-J u@10.0.0.1 foo"), ("", "-J a:x foo"),
    # The rest
    ("SendEnv A B*\nSendEnv -B*\nSetEnv X=1 X=2 Y=\"a b\"\nSetEnv Z=1", "foo"), ("SetEnv X", "foo"), ("SendEnv A=B", "foo"), ("EscapeChar ^a", "foo"), ("EscapeChar none", "foo"), ("EscapeChar ab", "foo"), ("EscapeChar x", "-e none foo"),
    ("RekeyLimit 1G 1h", "foo"), ("RekeyLimit 5M", "foo"), ("RekeyLimit default none", "foo"), ("RekeyLimit 1K 1h30m", "foo"), ("RekeyLimit 4", "foo"), ("RekeyLimit x", "foo"), ("ConnectTimeout 5", "foo"), ("ConnectTimeout 1m", "foo"),
    ("ServerAliveInterval 1m\nServerAliveCountMax 7", "foo"), ("ServerAliveInterval none", "foo"), ("ServerAliveInterval x", "foo"), ("ServerAliveCountMax 0", "foo"), ("ServerAliveCountMax -1", "foo"),
    ("ConnectTimeout none", "foo"), ("ConnectTimeout x", "foo"), ("RemoteCommand  echo \"x y\"  # z ", "foo"), ("RemoteCommand none", "foo"), ("RequestTTY yes", "foo"), ("RequestTTY force", "foo"), ("RequestTTY maybe", "foo"),
    ("", "-t foo"), ("", "-tt foo"), ("", "-T foo"), ("", "-t -T foo"), ("RequestTTY no", "-t foo"), ("", "-N foo"), ("", "-n foo"), ("", "-s foo sftp"), ("", "-s foo"), ("", "-N -s foo x"), ("SessionType none", "foo"),
    ("", "-4 foo"), ("", "-6 foo"), ("", "-4 -6 foo"), ("AddressFamily inet", "-6 foo"), ("BindAddress 1.2.3.4", "foo"), ("BindAddress 1.2.3.4", "-b ::1 foo"), ("StrictHostKeyChecking no", "foo"), ("StrictHostKeyChecking YES", "foo"),
    ("StrictHostKeyChecking accept-new", "foo"), ("StrictHostKeyChecking x", "foo"), ("BatchMode yes", "foo"), ("BatchMode maybe", "foo"), ("PreferredAuthentications password,publickey", "foo"), ("PubkeyAuthentication no", "foo"),
    ("PubkeyAuthentication host-bound", "foo"), ("ChallengeResponseAuthentication no", "foo"), ("NumberOfPasswordPrompts 1", "foo"), ("NumberOfPasswordPrompts x", "foo"), ("ConnectionAttempts 3", "foo"), ("HashKnownHosts yes", "foo"),
    ("IdentitiesOnly yes", "foo"), ("IdentityAgent none", "foo"), ("IdentityAgent $FOO", "foo"), ("LogLevel verbose", "foo"), ("LogLevel x", "foo"), ("", "-q foo"), ("", "-o LogLevel=DEBUG3 foo"), ("Ciphers nonsense", "foo"), ("Ciphers aes256-ctr,3des-cbc", "foo"),
    ("KexAlgorithms -diffie*", "foo"), ("KexAlgorithms x", "foo"), ("HostKeyAlgorithms ^ssh-ed25519,rsa*", "foo"), ("MACs +hmac-sha1", "foo"), ("MACs +x", "foo"), ("ForwardAgent no\nForwardX11 no\nTunnel no", "foo"),
    ("ServerAliveInterval 10\nCompression yes\nGSSAPIAuthentication yes\nUseRoaming no", "foo"), ("ExitOnForwardFailure yes", "foo"), ("StdinNull yes", "foo"), ("CanonicalizeHostname no\nKnownHostsCommand none\nForkAfterAuthentication no", "foo"),
    ("RefuseConnection \"go away\"", "foo"), ("Host bar\nRefuseConnection \"go away\"", "foo"), ("RevokedHostKeys /x", "foo"), ("Host bar\nProxyCommand nc %h %p", "foo"),
    # Graphical programs
    ("", "-X foo"), ("", "-Y foo"), ("", "-X -x foo"), ("", "-x -X foo"), ("", "-Y -x foo"), ("", "-YX foo"), ("ForwardX11 no", "-X foo"), ("ForwardX11 yes", "-x foo"), ("ForwardX11 yes\nForwardX11Trusted no", "foo"),
    ("ForwardX11Trusted yes", "-X foo"), ("ForwardX11Trusted no", "-Y foo"), ("", "-oForwardX11=no -X foo"), ("", "-X -oForwardX11=no foo"), ("ForwardX11 maybe", "foo"), ("ForwardX11Trusted", "foo"),
    ("ForwardX11Timeout 5m\nXAuthLocation /opt/x/xauth", "foo"), ("ForwardX11Timeout 0", "foo"), ("ForwardX11Timeout x", "foo"), ("ForwardX11Timeout 1h30m", "foo"), ("XAuthLocation \"/a b/xauth\"", "foo"), ("XAuthLocation /a b", "foo"),
    ("", "-x -a -k -C foo"), ("Compression no", "-C foo"), ("Compression no\nCompression yes", "foo"), ("Compression yes", "-o Compression=no foo"), ("Compression delayed", "foo"), ("", "-xoPermitLocalCommand=no -oClearAllForwardings=yes -oRemoteCommand=none -oRequestTTY=no -oControlMaster=no -oForwardAgent=no -p 22 -l user -s -- host sftp"),
    ("", "-o SendEnv=GIT_PROTOCOL -p 2222 git@host"), ("", "-l user host rsync --server -vlogDtpre.iLsfxCIvu . x"), ("", "-o bogus=1 foo"), ("", "-o Host=x foo"), ("", "-o foo"), ("", "-Z foo"), ("", ""), ("", "-p 5"),
]
# bssh stops here: the message must have these words.
STOPS = [
    ("ProxyCommand nc %h %p", "foo", "line 1: bssh does not support ProxyCommand"), ("ProxyCommand ssh -W %h:%p gate", "foo", "Try: ProxyJump gate"), ("ProxyCommand nc x 1\nProxyJump a", "foo", "ProxyCommand"),
    ("Host foo\nMatch exec true\nPort 1", "foo", "line 2: bssh cannot tell"), ("Match final\nPort 1", "foo", "line 1: bssh cannot tell"), ("Match host foo localnetwork 10.0.0.0/8", "foo", "Match localnetwork"),
    ("CanonicalizeHostname yes", "foo", "canonicalizehostname"), ("KnownHostsCommand /bin/x", "foo", "knownhostscommand"), ("BindInterface lo", "foo", "bindinterface"), ("ForkAfterAuthentication yes", "foo", "forkafterauthentication"),
    ("SetupTimeOut 5", "foo", "setuptimeout"), ("LocalForward /a /b", "foo", "socket file"), ("Ciphers 3des-cbc", "foo", "no cipher"), ("KexAlgorithms sntrup761x25519-sha512", "foo", "no key exchange"), ("HostKeyAlgorithms ssh-rsa", "foo", "no key algorithm"),
    ("IdentityFile ~root/x", "foo", "write the whole path"), ("", "-A foo", "-A"), ("", "-NfL 1:a:1 foo", "-f"), ("", "-R 1:a:1 foo", "-R"), ("", "-D 1 foo", "-D"), ("", "-M foo", "-M"), ("", "-O exit foo", "-O"),
    ("", "-c aes256-ctr foo", "-c"), ("", "-m x foo", "-m"), ("", "-y foo", "-y"), ("", "-Q cipher", "-Q"),
]
# Goes on, without the feature: the message must have these words, and nothing else may be said.
WARNS = [
    ("ForwardAgent yes", "foo", "forwardagent"), ("RemoteForward 1 a:1", "foo", "remoteforward"), ("DynamicForward 1", "foo", "dynamicforward"), ("PermitLocalCommand yes\nLocalCommand x", "foo", "localcommand"), ("LocalCommand x", "foo", ""),
    ("CheckHostIP yes", "foo", "checkhostip"), ("ObscureKeystrokeTiming yes", "foo", "obscurekeystroketiming"), ("RemoteForward 1 a:1\nClearAllForwardings yes", "foo", ""), ("Compression yes", "foo", ""), ("CertificateFile x", "foo", "certificatefile"),
]
LISTS = [
    ("Ciphers aes128-ctr,aes256-gcm@openssh.com,3des-cbc", "ciphers aes128-ctr,aes256-gcm@openssh.com"), ("Ciphers ^aes256-ctr", "ciphers aes256-ctr,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes192-ctr,aes128-ctr"),
    ("Ciphers -aes*", "ciphers chacha20-poly1305@openssh.com"), ("KexAlgorithms -*nistp*,diffie*,*libssh*", "kexalgorithms mlkem768x25519-sha256,curve25519-sha256"), ("MACs hmac-sha1,hmac-sha2-512", "macs hmac-sha2-512"),
    ("HostKeyAlgorithms +ssh-rsa", "hostkeyalgorithms ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256"), ("PubkeyAcceptedKeyTypes rsa*", "pubkeyacceptedalgorithms rsa-sha2-512,rsa-sha2-256"),
    ("RequiredRSASize 1024", "requiredrsasize 2048"), ("RequiredRSASize 4096", "requiredrsasize 4096"),
]

me = pwd.getpwuid(os.getuid())
root = tempfile.TemporaryDirectory(prefix="bssh-config-")
base = root.name
os.makedirs(base + "/sub")
files = {"sub/one.conf": "Port 1\nUser one\n", "sub/two.conf": "User two\nIdentityFile two\n", "sub/match.conf": "Match host nothing\nPort 5\n", "loop.conf": f"Include {base}/loop.conf\n", "open.conf": "Port 2\n"}
os.makedirs(base + "/set")
files |= {f"set/{name}": f"IdentityFile set{n}\n" for n, name in enumerate(("a", "b", "c", "d", "-", "]", "[", "[a", "*", "a*", "ab", "5", ".h", "ü", "üx", "x", "!", "abc", "a*c", "\\", "\\a", "Z"))}
for name, text in files.items():
    with open(f"{base}/{name}", "w") as f: f.write(text)
    os.chmod(f"{base}/{name}", 0o666 if name == "open.conf" else 0o600)
env = {"PATH": os.environ["PATH"], "HOME": me.pw_dir, "TEST_DIR": base, "TOKEN": "a%u%z", "BAD": "a;b", "LC_ALL": "C.UTF-8"}

def words(line):
    import shlex
    return shlex.split(line)
def run(number, program, config, line):
    path = f"{base}/{number}.cfg"
    with open(path, "w", newline="") as f: f.write(config.replace("@DIR", base).replace("@ME", me.pw_name))
    r = subprocess.run([program, "-F", path, "-G"] + words(line), env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20, cwd=base)
    return r.returncode, r.stdout, r.stderr
def settings(text):
    out = {}
    for l in text.splitlines():
        key, _, value = l.partition(" ")
        out.setdefault(key, []).append(value)
    return out

def same(job):
    n, (config, line) = job
    a, b = run(n, "ssh", config, line), run(n, BSSH, config, line)
    if a[0] != b[0]: return f"exit {a[0]} from ssh ({a[2].strip()[:200]}), {b[0]} from bssh ({b[2].strip()[:200]})"
    if a[0] != 0: return None
    theirs, ours = settings(a[1]), settings(b[1])
    # Debian's own default for BatchMode.
    if theirs.get("batchmode") == ["yes"] and "alive" not in config.lower() and "debian" in open("/etc/os-release").read(): theirs["serveraliveinterval"] = ["0"]
    # Debian's ssh goes on with a trusted display where OpenSSH's own takes an untrusted one, and so does bssh.
    if theirs.get("forwardx11trusted") == ["yes"] and "forwardx11trusted" not in f"{config} {line}".lower() and "-Y" not in line: theirs["forwardx11trusted"] = ["no"]
    # `ssh -C` compresses, but -G has no name for the number that -C sets (ssh.c and readconf.c of 10.2p1).
    if theirs.get("compression") == ["UNKNOWN"] and " -C " in f" {line} ": theirs["compression"] = ["yes"]
    wrong = [f"{k}: ssh {theirs.get(k)}, bssh {ours[k]}" for k in ours if k not in OWN and theirs.get(k) != ours[k]]
    wrong += [f"bssh lacks {k}" for k in ("proxyjump", "localforward", "sendenv", "setenv", "hostkeyalias", "bindaddress", "remotecommand", "identityagent") if k in theirs and k not in ours]
    return "; ".join(wrong) or None
def stops(job):
    n, (config, line, text) = job
    code, _, err = run(n, BSSH, config, line)
    return None if code == 255 and text in err else f"exit {code}: {err.strip()}"
def warns(job):
    n, (config, line, text) = job
    code, _, err = run(n, BSSH, config, line)
    return None if code == 0 and (text in err if text else err == "") and err.count("\n") == (1 if text else 0) else f"exit {code}: {err.strip()}"
def lists(job):
    n, (config, text) = job
    code, out, err = run(n, BSSH, config, "foo")
    return None if code == 0 and text in out.splitlines() else f"exit {code}: {err.strip()} {[l for l in out.splitlines() if l.split()[0] == text.split()[0]]}"
def home(_):
    """Without -F the files come from the home directory, and a file others can write is refused."""
    os.makedirs(base + "/home/.ssh")
    os.chmod(base + "/home", 0o700)
    with open(base + "/home/.ssh/config", "w") as f: f.write("Host foo\nPort 77\nInclude more\n")
    with open(base + "/home/.ssh/more", "w") as f: f.write("User included\n")
    for n in ("config", "more"): os.chmod(f"{base}/home/.ssh/{n}", 0o600)
    go = lambda: subprocess.run([BSSH, "-G", "foo"], env=env | {"BSSH_TEST_HOME": base + "/home"}, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    r = go()
    if "port 77" not in r.stdout or "user included" not in r.stdout or f"userknownhostsfile {base}/home/.ssh/known_hosts" not in r.stdout: return r.stdout + r.stderr
    os.chmod(base + "/home/.ssh/config", 0o660)
    r = go()
    return None if r.returncode == 255 and "Bad owner or permissions" in r.stderr else "a file others can write was read"

jobs, number = [], 0
for check, table in ((same, SAME), (stops, STOPS), (warns, WARNS), (lists, LISTS), (home, [("home", "")])):
    for case in table:
        number += 1
        jobs.append((check, (number, case)))
with ThreadPoolExecutor(os.cpu_count()) as pool: results = list(pool.map(lambda j: j[0](j[1]), jobs))
failed = [(j, r) for j, r in zip(jobs, results) if r]
for (check, (_, case)), r in failed: print(f"FAIL {check.__name__} {case!r}\n     {r}")
print(f"{'FAILED' if failed else 'PASS'}: {len(jobs) - len(failed)} of {len(jobs)} configurations as in {subprocess.run(['ssh', '-V'], capture_output=True, text=True).stderr.strip()}")
sys.exit(1 if failed else 0)
