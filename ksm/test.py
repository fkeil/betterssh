#!/usr/bin/env python3
"""`bssh-ksm` against client/keeper_server.py: ksm/test.py PATH-OF-bssh-ksm. What bssh makes of its answers is in client/keeper.py."""
import concurrent.futures, json, os, pathlib, struct, subprocess, sys, tempfile, time

here = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(here), str(here.parent / "client")]
import helper, vault_servers as vs
from keeper_server import HOST, Keeper, b64, sealed, unb64

program = os.path.abspath(sys.argv[1])
dir = pathlib.Path(tempfile.mkdtemp(prefix="bssh-ksm-"))
vs.certificates(dir / "certs")
CA = (dir / "certs/ca.pem").read_text()
cases = []


def case(f):
    cases.append(f)
    return f


def equal(got, wanted, what=""):
    assert got == wanted, f"{what}: {got!r} instead of {wanted!r}"


def new(cert="keeper"):
    return Keeper(dir / "certs" / cert)


def ask(s, ca=CA, ms=15000, **q):
    return helper.ask(program, q, {"address": f"127.0.0.1:{s.port}", "ca": ca, "key": s.server_key}, ms)


def why(a):
    assert a["ok"] is False, a
    return a["why"]


def raw(data, args=(), env={}):
    return subprocess.run([program, *args], input=data, capture_output=True, env=env, timeout=20)


@case
def a_token_becomes_a_configuration():
    s = new()
    token = s.token()
    equal(ask(s, do="look", text=token), {"ok": True, "kind": "token", "host": HOST})
    a = ask(s, do="bind", token=token)
    equal((a["ok"], a["host"], a["creates"]), (True, HOST, True))
    c = json.loads(unb64(a["config"]))
    equal(sorted(c), ["appKey", "appOwnerPublicKey", "clientId", "hostname", "privateKey", "serverPublicKeyId"])
    equal((unb64(c["appKey"]) == s.app, len(a["config"]) < 1000), (True, True))
    # Only one request: whoever saves the configuration should not have to wait for anything else.
    equal([n for n, _ in s.calls], ["get_secret"])
    equal(ask(s, do="look", text=a["config"])["kind"], "configuration")
    equal(len(ask(s, do="folders", config=a["config"])["folders"]), 1)
    equal(why(ask(s, do="bind", token=token)), "denied", "a spent token")
    equal(why(ask(s, do="bind", token=new().token())), "denied", "a token that nobody knows")


@case
def the_answer_to_a_token_gets_lost():
    s = new()
    s.trick("get_secret", vs.cut_after, 1)
    a = ask(s, do="bind", token=s.token())
    equal((a["ok"], len(s.calls), s.calls[0][1]["publicKey"] == s.calls[1][1]["publicKey"]), (True, 2, True))
    s.trick("get_secret", vs.cut_after)
    equal(why(ask(s, do="bind", token=s.token())), "network")
    equal(len(s.calls), 4)


@case
def odd_answers_to_a_token():
    """The token is spent with the first answer, so what is good in that has to come out, whatever else is in it."""
    for what, change, creates in (("a short point", {"appOwnerPublicKey": b64(b"\x02" + os.urandom(32))}, False), ("as DER", {"appOwnerPublicKey": b64(os.urandom(91))}, False), ("no base64", {"appOwnerPublicKey": "%%%"}, False),
                                  ("no key of the owner", {"appOwnerPublicKey": None}, False), ("other parts", {"records": "x", "folders": [5], "warnings": 7, "expiresOn": "x"}, True)):
        s = new()
        s.trick("get_secret", sealed(lambda j: j | change), 1)
        a = ask(s, do="bind", token=s.token())
        equal((a["ok"], a.get("creates")), (True, creates), what)
        equal(ask(s, do="list", config=a["config"])["ok"], True, what)


@case
def what_is_left_of_a_token():
    """After every failure: whether it is still good."""
    dead = new()
    dead.close()
    for what, trick, said, left in (
        ("no", (403, {"error": "throttled"}), "throttled", "good"), ("version", (400, {"error": "invalid_client_version"}), "version", "good"), ("a page", (403, "<html>"), "protocol", "good"),
        ("a broken server", (502, "<html>"), "server", "perhaps"), ("nobody there", vs.cut_before, "network", "perhaps"), ("lost", vs.cut_after, "network", "perhaps"), ("cut", vs.half, "network", "perhaps"),
        ("somebody else's", (200, os.urandom(200)), "protocol", "perhaps"), ("endless", vs.endless, "long", "perhaps"),
        ("no JSON", sealed(lambda j: b"\xff{"), "protocol", "used"), ("no key", sealed(lambda j: j | {"encryptedAppKey": None}), "protocol", "used"), ("a short key", sealed(lambda j: j | {"encryptedAppKey": "AAAA"}), "protocol", "used"),
        ("a key for somebody else", sealed(lambda j: j | {"encryptedAppKey": b64(os.urandom(60))}), "protocol", "used"),
    ):
        s = new()
        s.trick("get_secret", trick)
        a = ask(s, do="bind", token=s.token())
        equal((why(a), a.get("token")), (said, left), what)
    # Nothing gets to a server that has another certificate, or that is not there.
    s = new("othername")
    a = ask(s, do="bind", token=s.token())
    equal((why(a), a.get("token")), ("tls", "good"))
    a = ask(dead, do="bind", token=dead.token())
    equal((why(a), a.get("token")), ("network", "good"))
    equal("token" in ask(new(), do="list", config="x"), False)


@case
def another_key_of_the_server():
    """A server that always wants another one of its keys. The SDK alone would go on for ever: with a key for tests it changes nothing, so that the
    change itself is not tried here."""
    s = new()
    s.key_id = "7"
    equal(why(ask(s, do="list", config=s.configuration())), "protocol")
    equal(len(s.asked), 8)
    s.key_id = "4711"
    equal(why(ask(s, do="list", config=s.configuration())), "refused")


@case
def only_keepers_own_hosts():
    s = new()
    equal(why(ask(s, do="look", text="evil.example:" + s.token()[3:])), "region")
    equal(why(ask(s, do="bind", token="evil.example:" + s.token()[3:])), "region")
    equal(why(ask(s, do="list", config=s.configuration(hostname="evil.example"))), "region")
    equal(why(ask(s, do="look", text=s.token()[3:])), "noregion")
    equal(why(ask(s, do="look", text="nothing")), "form")
    equal(why(ask(s, do="look", text=s.configuration(appKey=None))), "unbound")
    equal(why(ask(s, do="list", config=s.configuration(privateKey=b64(b"x" * 100)))), "damaged")
    equal(why(helper.ask(program, {"do": "list", "config": s.configuration()}, {"address": "10.1.2.3:443", "ca": CA, "key": s.server_key})), "internal", "a test somewhere else")
    equal(s.asked, [])


@case
def damaged_answers():
    s = new()
    c = s.configuration()
    s.new_record("login", "one", [("password", None, "x")], folder=s.folder)
    r = {"recordUid": "a", "recordKey": "AAAA", "data": "AAAA"}
    for what, trick, said in (
        ("no JSON", sealed(lambda j: b"\xff{"), "protocol"), ("a list", sealed(lambda j: b"[]"), "protocol"), ("deep", sealed(lambda j: b"[" * 100000), "protocol"),
        ("records are a text", sealed(lambda j: j | {"records": "x"}), "protocol"), ("not encrypted", (200, {"records": []}), "protocol"), ("nothing", (200, b""), "protocol"),
        ("another key", (200, os.urandom(200)), "protocol"), ("a page", (403, "<html>\x1b[2J"), "protocol"), ("a page of a broken server", (502, "<html>"), "server"),
        ("somewhere else", (302, "", "Location: https://evil.example/"), "protocol"), ("cut", vs.half, "network"), ("nobody there", vs.cut_before, "network"),
        ("endless", vs.endless, "long"), ("throttled", (403, {"error": "throttled", "retry_after": 30}), "throttled"), ("version", (400, {"error": "invalid_client_version"}), "version"),
    ):
        s.tricks[:] = []
        s.trick("get_secret", trick)
        started = time.time()
        equal(why(ask(s, do="list", config=c)), said, what)
        assert time.time() - started < 8, what
    # Parts of it that make no sense. The SDK alone would end with a panic at most of these.
    for what, change in (("no records", lambda j: {}), ("no folders", lambda j: {"records": []}), ("warnings", lambda j: j | {"warnings": [5]}), ("expiresOn", lambda j: j | {"expiresOn": "x"}), ("appData", lambda j: j | {"appData": 7}),
                         ("the key of an application", lambda j: j | {"encryptedAppKey": "AAAA"}), ("appOwnerPublicKey", lambda j: j | {"encryptedAppKey": "AAAA", "appOwnerPublicKey": 5})):
        s.tricks[:] = []
        s.trick("get_secret", sealed(change))
        equal(ask(s, do="list", config=c)["ok"], True, what)
    for what, change, lost in (("a folder without a key", lambda j: j | {"folders": [{"folderUid": "x", "folderKey": "%%%", "records": [r]}]}, 2), ("odd records", lambda j: j | {"records": [5, r, r | {"recordUid": "a\"b"}, r | {"data": None}]}, 4),
                               ("another key", lambda j: j | {"folders": [j["folders"][0] | {"folderKey": b64(os.urandom(60))}]}, 1)):
        s.tricks[:] = []
        s.trick("get_secret", sealed(change))
        equal(ask(s, do="list", config=c)["unreadable"], lost, what)


@case
def too_much_and_too_slow():
    s = new()
    c = s.configuration()
    for i in range(6):
        s.new_record("login", f"r{i}", [("note", None, "x" * 900000)], folder=s.folder, more={"edit": True})
    # However slow this computer is just now: without optimizing, the program needs seconds for this.
    equal(len(ask(s, ms=60000, do="list", config=c)["records"]), 6, "long, but nothing of it is in the answer")
    u = s.new_record("login", "long", [("note", None, "x" * 5000000)], folder=s.folder)
    equal(why(ask(s, ms=60000, do="read", config=c, uid=u)), "long")
    s.trick("get_secret", vs.mute)
    started = time.time()
    equal(why(ask(s, ms=700, do="list", config=c)), "timeout")
    assert time.time() - started < 3


@case
def certificates():
    for cert, ca in (("othername", CA), ("keeper", (dir / "certs/stranger.pem").read_text())):
        s = new(cert)
        equal(why(ask(s, ca=ca, do="list", config=s.configuration())), "tls", cert)
        equal(s.asked, [])


@case
def records():
    s = new()
    c = s.configuration()
    title = "ssh key \u00e9\"\\\n\x1b[2J \u202e"
    made = ask(s, do="create", config=c, folder=s.folder, record={"type": "login", "title": title, "fields": [{"type": "password", "value": ["\u0000\"\\\u2028"]}], "custom": [{"type": "text", "label": "bssh.target", "value": ["ssh://a@b", 5]}]})
    equal(made["ok"], True)
    got = ask(s, do="read", config=c, uid=made["uid"])
    equal((got["title"], got["fields"][0]["value"], got["targets"]), (title, ["\u0000\"\\\u2028"], ["ssh://a@b"]))
    equal([r["uid"] for r in ask(s, do="list", config=c, title=title)["records"]], [made["uid"]])
    equal(ask(s, do="list", config=c, title="other")["records"], [])
    equal("fields" in ask(s, do="list", config=c)["records"][0], False)
    equal(why(ask(s, do="read", config=c, uid="nobody")), "missing")
    # A record that comes instead of the one that was asked for.
    other = s.new_record("login", "other", [], folder=s.folder)
    s.trick("get_secret", sealed(lambda j: j | {"folders": [j["folders"][0] | {"records": [s.given(other, s.folders[s.folder]["key"])]}] if j["folders"] else []}), 1)
    equal(why(ask(s, do="read", config=c, uid=made["uid"])), "missing")
    # A share that is only for reading, a folder that is not shared, one of Keeper Drive without anything in it.
    read = s.new_folder("Read", edit=False)
    own = s.new_record("login", "mine", [], folder=read)
    record = {"type": "login", "title": "x", "fields": [], "custom": []}
    a = ask(s, do="create", config=c, folder=read, record=record)
    equal((why(a), "no permission" in a["said"]), ("readonly", True))
    equal(why(ask(s, do="delete", config=c, uid=own)), "readonly")
    equal(why(ask(s, do="delete", config=c, uid="nobody")), "missing")
    equal([r["editable"] for r in ask(s, do="list", config=c, title="mine")["records"]], [False])
    for f in ("nobody", s.new_folder("Drive", drive=True)):
        equal(why(ask(s, do="create", config=c, folder=f, record=record)), "nofolder")
    equal(why(ask(s, do="create", config=s.configuration(appOwnerPublicKey=None), folder=s.folder, record=record)), "noowner")
    equal(ask(s, do="delete", config=c, uid=made["uid"]), {"ok": True})
    f = ask(s, do="folders", config=c)
    equal((sorted((x["name"], x["records"], x["locked"]) for x in f["folders"]), f["records"], f["unreadable"]), ([("Read", 1, 1), ("Servers", 1, 0)], 2, 0))
    s.new_record("login", "in the drive", [], folder=next(u for u, x in s.folders.items() if x["drive"]))
    equal([(x["name"], x["records"], x["parent"]) for x in ask(s, do="folders", config=c)["folders"]][-1], ("Drive", 1, ""))
    # Folders that are each other's parents.
    a, b = s.new_folder("A", s.folder), s.new_folder("B", s.folder)
    s.trick("get_folders", sealed(lambda j: {"folders": [f | {"parent": {a: b, b: a}.get(f["folderUid"], "")} for f in j["folders"]]}))
    equal(why(ask(s, do="create", config=c, folder=a, record=record)), "nofolder")


@case
def the_address_of_a_device():
    s = new()
    c = s.configuration()
    next(iter(s.clients.values()))["refused"] = "\x1b[2J this address"
    a = ask(s, do="list", config=c)
    equal((why(a), a["said"]), ("denied", "access_denied: \x1b[2J this address"))


@case
def a_wrong_key_of_the_application():
    s = new()
    u = s.new_record("login", "one", [("password", None, "x")], folder=s.folder)
    c = s.configuration(appKey=b64(os.urandom(32)))
    equal((ask(s, do="list", config=c)["records"], ask(s, do="list", config=c)["unreadable"]), ([], 1))
    equal(why(ask(s, do="read", config=c, uid=u)), "unreadable")


@case
def questions_that_are_none():
    good = helper.frame(b'{"ms": 5000, "ask": {"do": "hello"}}')
    equal(raw(good).returncode, 0)
    for data in (b"", b"hello", good[:-1], b"X" + good[1:], helper.FRONT + struct.pack("<I", 1 << 30) + b"{}"):
        p = raw(data)
        equal((p.returncode, p.stdout, p.stderr), (2, b"", b""), data[:20])
    for text in (b"", b"[]", b"{}", b"\xff", b'{"ms":1000,"ask":{"do":"other"}}', b'{"ms":1000,"ask":{"do":"list"},"test":{}}', b'{"ask":{"do":"hello"}}', b"[" * 100000):
        p = raw(helper.frame(text))
        equal((p.returncode, p.stdout[12:], p.stderr), (0, b'{"ok":false,"why":"internal"}', b""), text[:40])
    equal(raw(b"", ["--help"]).returncode, 2)


@case
def nothing_from_outside_and_nothing_left_behind():
    """Variables that the SDK and its libraries listen to change nothing, no file appears, and the process lets nobody look into it."""
    s = new()
    home = dir / "home"
    home.mkdir()
    q = json.dumps({"ms": 15000, "ask": {"do": "list", "config": s.configuration()}, "test": {"address": f"127.0.0.1:{s.port}", "ca": CA, "key": s.server_key}}).encode()
    env = {"KSM_CONFIG": "x", "KSM_CONFIG_FILE": str(home / "c.json"), "KSM_HOSTNAME": "evil.example", "KSM_SKIP_VERIFY": "true", "KSM_TOKEN": "US:x", "KSM_CACHE_DIR": str(home), "HTTPS_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9",
        "RUST_LOG": "trace", "RUST_BACKTRACE": "full", "SSLKEYLOGFILE": str(home / "keys"), "HOME": str(home), "TMPDIR": str(home)}
    p = subprocess.run([program], input=helper.frame(q), capture_output=True, env=env, cwd=home, timeout=20)
    equal((p.returncode, p.stderr, json.loads(p.stdout[12:])["ok"], len(s.asked)), (0, b"", True, 1))
    equal(list(home.iterdir()), [])
    p = subprocess.run([program], input=helper.frame(q), capture_output=True, env=env | {"KSM_SKIP_VERIFY": "true"}, cwd=home, timeout=20)
    s.trick("get_secret", vs.mute)
    p = subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    p.stdin.write(helper.frame(q))
    p.stdin.flush()
    end = time.time() + 10
    while len(s.asked) < 3 and time.time() < end:
        time.sleep(0.01)
    limits = pathlib.Path(f"/proc/{p.pid}/limits").read_text()
    equal([l.split()[4:6] for l in limits.split("\n") if l.startswith("Max core")], [["0", "0"]])
    try:
        pathlib.Path(f"/proc/{p.pid}/mem").open("rb").close()
        raise AssertionError("its memory can be read")
    except PermissionError:
        pass
    p.kill()
    p.wait()
    p.stdin.close()
    p.stdout.close()
    equal([f.name for f in home.iterdir()], [])


@case
def another_rustup():
    """ksm/rust.sh starts only the file that it knows, whatever checksum lies beside another one."""
    place, mark = dir / "rust", dir / "started"
    place.mkdir()
    (place / "init").write_text(f"#!/bin/sh\ntouch '{mark}'\n")
    (place / "curl").write_text(f'''#!/bin/sh
while [ $# -gt 0 ]; do
    case $1 in -o) case $2 in *.sha256) sha256sum '{place}/init' > "$2" ;; *) cp '{place}/init' "$2" ;; esac; shift ;; esac
    shift
done
''')
    (place / "curl").chmod(0o755)
    p = subprocess.run([here / "rust.sh"], env={"PATH": f"{place}:{os.environ['PATH']}", "BSSH_RUST": str(place / "own")}, capture_output=True, text=True)
    equal((p.returncode, "is not the file that ksm/rust.sh knows" in p.stderr, mark.exists()), (1, True, False), p.stderr)


def one(f):
    try:
        f()
    except Exception as e:
        return f"{f.__name__}: {type(e).__name__}: {e}"


try:
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        wrong = [w for w in pool.map(one, [c for c in cases if len(sys.argv) < 3 or sys.argv[2] in c.__name__]) if w]
finally:
    for f in sorted(dir.rglob("*"), reverse=True):
        f.rmdir() if f.is_dir() else f.unlink()
    dir.rmdir()
print("\n".join(wrong) or f"bssh-ksm: {len(cases)} cases, all fine")
sys.exit(bool(wrong))
