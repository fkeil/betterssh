#!/usr/bin/env python3
"""Vaults of Keeper (docs/vaults.md section 7.9), against a server that this script starts: client/keeper.py [PATTERN]

It needs `bssh-ksm` beside bssh (ksm/build.sh) and Python's `cryptography`. keeper_server.py stands for Keeper: what the real service does is only
known from the source code of its SDKs. The cases that are the same for every kind of vault are those of vault.py and saved.py."""
import saved as sv, vault as v
from saved import *
import cockpit as page
from keeper_server import HOST as REGION, Keeper, b64, sealed, unb64

common = [v.passwords_and_api_keys, v.keys_go_into_a_vault, v.a_new_key_goes_into_a_vault, v.the_server_does_not_take_the_key, v.a_key_from_a_vault_and_a_second_factor, sv.keys_go_from_files_into_a_vault,
    sv.a_password_is_kept, sv.a_password_that_is_wrong_now, sv.no_password_stays_in_memory]
cases[:] = common
HELPER = pathlib.Path(bssh).with_name("bssh-ksm")
TOKEN = "One-time token, or a configuration in base64: "
SHOWN = "Type yes when you have it, and it goes away from this screen:"


class Vault(Keeper):
    """With what vault.py wants to know."""
    scheme = "ksm"

    def __init__(self, **more):
        super().__init__(dir / "certs/keeper", **more)
        self.items = self.records
        self.config = self.configured()

    def configured(self, **changed):
        c = self.configuration(**changed)
        never(c)
        return c

    def fresh(self, region="EU"):
        t = self.token(region)
        SECRETS.append(t[3:])
        return t

    def entry(self, home, name, login):
        homes[home] = self.env()
        return f'\n[vault.{name}]\ntype = "keeper"\nurl = "https://{REGION}"\nfolder = "{self.folder}"\nlogin = "{login}"\n'

    def env(self):
        return {"BSSH_TEST_KEEPER": self.switch((dir / "certs/ca.pem").read_text())}

    def unlock(self, t, name, config=None):
        return t.expect(f'Keeper configuration (base64) of the vault "{name}"').expect(": ").send(f"{config or self.config}\r")

    def kept(self):
        out = []
        for r in (x["data"] for x in self.records.values()):
            one = {f["type"]: f["value"][0] for f in r["fields"]}
            equal(r["type"], "sshKeys" if "keyPair" in one else "login" if "url" in one else "serverCredentials")
            out.append((r["title"], one["keyPair"]["privateKey"] if "keyPair" in one else one["password"], [one["url"]] if "url" in one else [f["value"][0] for f in r["custom"] if f["label"] == "bssh.target"]))
        return out


def never(config):
    """No file has any of it, and nothing says it."""
    c = json.loads(unb64(config))
    SECRETS.extend([config, *(c[k] for k in ("privateKey", "appKey") if len(c.get(k, "")) > 20)])


def keeper():
    return known(Vault())


v.KINDS[:], v.MORE[:] = [keeper], []


def at_home(s):
    home = new_home(key=None)
    homes[home] = s.env()
    return home


def begin(t, name="lab"):
    """All questions up to the token."""
    t.expect("  4  Keeper (Secrets Manager)").expect("The number: ").send("4\r").expect("A short name for it: ").send(f"{name}\r")
    return t.expect("Lock external WAN IP Address").expect(TOKEN)


def shown_once(t):
    """The configuration that is on a page of its own. Afterwards that page is not there any more."""
    t.expect(SHOWN)
    config = max(re.findall(r"[A-Za-z0-9+/=]{200,}", re.sub(r"\r\n", "\n", t.out.decode())), key=len)
    never(config)
    t.send("\r").expect(SHOWN).send("yes\r").expect("\x1b[?1049l")
    return config


def without_pages(text):
    """What stays on the screen."""
    return re.sub(r"(?s)\x1b\[\?1049h.*?\x1b\[\?1049l", "", text)


def nothing_secret(text):
    clean(without_pages(text))
    equal([x for x in SECRETS if x in without_pages(text)], [])


# --- the list of vaults ---


@case
def a_token_without_a_keychain():
    s = keeper()
    home, token = at_home(s), s.fresh()
    # Whoever hears what that means can still say no.
    t = begin(vault(home, "add")).send(f"{token}\r").expect("There is no keychain that bssh can use here.").expect("which uses it up, and shows that once on this screen").expect("(yes/no): ").send("no\r")
    nothing_secret(t.expect("The token was not used, and is still good.").end(1))
    equal((s.calls, settings(home, "vaults.toml")), ([], None))
    t = begin(vault(home, "add")).send("hello\r").expect("neither a one-time token nor a configuration").expect(TOKEN).send(f"{token[3:]}\r").expect("The beginning of the token is missing").expect(TOKEN).send(f"  {token} \r")
    t.expect("(yes/no): ").send("yes\r").expect(f"Using the token at {REGION}")
    config = shown_once(t)
    t.expect("Which folder do new keys and passwords go into?").expect("  1  Servers (0 records)").expect("The number [1]: ").send("\r")
    t.expect('New ones go into the folder "Servers"').expect('The vault "lab" is registered.')
    nothing_secret(t.end(0))
    has(settings(home, "vaults.toml"), f'[vault.lab]\ntype = "keeper"\nurl = "https://{REGION}"\nfolder = "{s.folder}"\nlogin = "prompt"\n')
    equal(run(home, "vault", "list")[0].split("\n")[1].split(), ["lab", "keeper", "prompt", f"https://{REGION}"])
    equal(json.loads(unb64(config))["hostname"], REGION)
    t = s.unlock(vault(home, "test"), "lab", "nothing").expect("neither a one-time token nor a configuration")
    s.unlock(t, "lab", token).expect("This is a one-time token.")
    nothing_secret(s.unlock(t, "lab", config).expect("lab: the certificate, the login and reading are fine.").expect("Saving was not tried.").end(0))
    # The token is spent.
    t = begin(vault(home, "add"), "other").send(f"{token}\r").expect("(yes/no): ").send("yes\r").expect("Keeper does not take it").expect("A token is good once").expect("try again?").expect("(yes/no)").send("no\r")
    nothing_secret(t.expect("No vault was registered.").end(1))
    vault(home, "remove", "lab").expect("does not find it any more. (yes/no): ").send("yes\r").end(0)
    equal(settings(home, "vaults.toml"), "version = 1\n")


@case
def a_configuration_and_the_folders():
    s = keeper()
    home = at_home(s)
    inner = s.new_folder("db \x1b[31m\u202e", s.folder)
    closed, drive = s.new_folder("Only to read", edit=False), s.new_folder("Drive", drive=True)
    for f in (s.folder, closed, closed, drive):
        s.new_record("login", "x", [("login", None, "a"), ("password", None, DB)], folder=f)
    t = begin(vault(home, "add")).send(f"{s.config}\r").expect("Which folder")
    text = t.expect("The number: ").send("\r").expect("Please type a number from 1 to 4: ").send(f"{inner}\r").expect("registered").end(0)
    nothing_secret(text)
    lines = sorted(re.findall(r"(?m)^  \d  (.*)$", text.split("Which folder")[1]))
    equal(lines, ["Drive (one record)", "Only to read (2 records, only for reading)", "Servers (one record)", "Servers/db ?[31m? (0 records)"])
    has(settings(home, "vaults.toml"), f'folder = "{inner}"')
    # Everything that is saved goes there.
    for title, folder in (("one", inner), ("two", drive)):
        put(home, "vaults.toml", re.sub(r'folder = ".*"', f'folder = "{folder}"', settings(home, "vaults.toml")))
        t = piped(home, DB, "save", "password", title, "--to", "lab", "--target", f"anna@{title}", "--stdin")
        id = v.saved(s.unlock(t, "lab"), "lab", s)
        r = s.records[id[len("ksm://lab/"):]]
        equal((r["folder"], r["data"]["type"], r["data"]["title"]), (folder, "serverCredentials", title))
        shown = lambda name: [(f["type"], f["label"], f["value"]) for f in r["data"][name]]
        equal(shown("fields"), [("login", "", ["anna"]), ("host", "", [{"hostName": title, "port": "22"}]), ("password", "", [DB])])
        equal(shown("custom"), [("text", "bssh.target", [f"ssh://anna@{title}:22"])])
    # In a folder that is only for reading.
    put(home, "vaults.toml", re.sub(r'folder = ".*"', f'folder = "{closed}"', settings(home, "vaults.toml")))
    before = len(s.records)
    t = piped(home, DB, "save", "password", "three", "--to", "lab", "--target", "anna@three", "--stdin")
    nothing_secret(s.unlock(t, "lab").expect("may only read there").expect('with "Can Edit"').end(1))
    s.unlock(vault(home, "test"), "lab").expect('It may only read what is in the folder "Only to read", so bssh cannot save anything there').end(0)
    # Nobody shares it any more.
    s.folders[closed]["shared"] = False
    t = piped(home, DB, "save", "password", "three", "--to", "lab", "--target", "anna@three", "--stdin")
    s.unlock(t, "lab").expect("the folder is not shared with this application").end(1)
    s.unlock(vault(home, "test"), "lab").expect(f"The folder {closed} is not shared with it").end(0)
    equal(len(s.records), before)


@case
def what_is_wrong_with_a_configuration():
    s = keeper()
    home = at_home(s)
    lock = "Access is locked to another IP address"

    def told(config, *says, at=1):
        t = begin(vault(home, "add")).send(f"{config}\r")
        for x in says:
            t.expect(x)
        t.send("\x04")
        text = t.end(at)
        nothing_secret(text)
    # Nothing is asked for these.
    told(s.configured(hostname="evil.example.com"), "not one of Keeper's own", TOKEN)
    told(s.configured(hostname="keepersecurity.eu.evil.example.com"), "not one of Keeper's own", TOKEN)
    told(s.configured(appKey=""), "never bound", TOKEN)
    told(s.configured(privateKey="AAAA"), "cannot be right", TOKEN)
    told(f"evil.example.com:{s.fresh()[3:]}", "not one of Keeper's own", TOKEN)
    told(s.config[:700], "neither a one-time token nor a configuration", TOKEN)
    equal((s.calls, s.connections), ([], 0))
    again = "try again?"
    # Somebody has bound it at another address, or has taken it away.
    client = json.loads(unb64(s.config))["clientId"]
    s.clients[client]["refused"] = lock
    told(s.config, "Keeper refuses this device", lock, "(IP lock)", again)
    s.clients[client]["refused"] = "\x1b]0;x\x07\u202eevil\r\nmore"
    told(s.config, "Keeper refuses this device", again)
    s.clients[client]["refused"] = None
    # The key of another application opens nothing.
    told(s.configured(appKey=b64(os.urandom(32))), "key of another application", again)
    # Nothing is shared.
    s.folders[s.folder]["shared"] = False
    told(s.config, "No folder is shared with this application", '"Can Edit"', again)
    s.folders[s.folder]["shared"] = True
    # A vault of one region does not take the configuration of another.
    register(home, lab=s)
    other = s.configured(hostname="keepersecurity.com")
    s.unlock(vault(home, "test"), "lab", other).expect(f"This configuration is for keepersecurity.com, and the vault \"lab\" is at {REGION}").send("\x04").end(1)
    equal(settings(home, "vaults.toml").count("[vault."), 1)


@case
def a_server_that_behaves_badly():
    s = keeper()
    s.new_record("login", "x", [("password", None, DB)], folder=s.folder)
    home = register(new_home(key=None), lab=s)
    deep = "[" * 100000
    for trick, says in ((vs.cut_before, "no connection to Keeper, or it broke"), (vs.half, "Keeper"), (b"SSH-2.0-x\r\n\r\n", "Keeper"), (vs.answer(200, "no secret"), "not one of Keeper"), (vs.endless, "longer than bssh takes"),
            (vs.answer(500, "<html>"), "Keeper has a problem"), (vs.answer(302, "", "Location: https://evil.example.com/"), "Keeper"), (vs.answer(403, {"error": "throttled"}), "too many requests"),
            (vs.answer(403, {"error": "access_denied", "message": "\x1b]0;x\x07\u202eevil\r\nmore"}), "refuses this device"), (vs.answer(403, "<html>Just a moment"), "Keeper"), (vs.answer(400, {"error": "invalid_client_version"}), "A newer bssh may help"),
            (sealed(lambda j: b"no JSON"), "Keeper"), (sealed(lambda j: deep.encode()), "Keeper"), (sealed(lambda j: {**j, "folders": 7}), "Keeper"), (sealed(lambda j: {**j, "folders": [{"folderUid": s.folder, "folderKey": "x"}]}), "")):
        s.tricks = []
        s.trick(".", trick)
        begun = time.time()
        text = s.unlock(vault(home, "-v", "test"), "lab").end(seconds=30)
        nothing_secret(text)
        has(text, says)
        equal(("panick" in text, "evil\r" in text, time.time() - begun < 20), (False, False, True), text)
    s.tricks = []
    # Text of a record goes nowhere but into its place.
    s.new_folder("\x1b]0;x\x07\u202e\r\nyes")
    s.unlock(vault(home, "test"), "lab").expect("are fine").end(0)


# --- the program beside bssh ---


@contextlib.contextmanager
def with_helper(name, text=None):
    """A bssh of its own, with this beside it."""
    d = dir / f"beside-{name}-{uuid4()}"
    d.mkdir()
    # Other programs make these files: whatever another thread starts at this moment would have a file of ours open for writing, and then nobody can start it ("Text file busy").
    subprocess.run(["cp", bssh, d / "bssh"], check=True)
    if text is not None:
        subprocess.run(["tee", d / "bssh-ksm"], input=text.encode(), stdout=subprocess.DEVNULL, check=True)
        (d / "bssh-ksm").chmod(0o755)
    yield d / "bssh"
    shutil.rmtree(d)


@case
def a_helper_that_does_not_work():
    if WINDOWS:
        return  # vault.http has tests for what it says, and helper_start is tried by every other case.
    s = keeper()
    home = register(new_home(key=None), lab=s)
    mark = home / "was started"
    # Whoever can write into this directory, or into one of PATH, has no say.
    (home / "bssh-ksm").write_text(f"#!/bin/sh\ntouch '{mark}'\n")
    (home / "bssh-ksm").chmod(0o755)
    env = {"PATH": f"{home}:{os.environ['PATH']}"}

    def told(name, text, *says, mode=0o755):
        with with_helper(name, text) as program:
            if text is not None:
                program.with_name("bssh-ksm").chmod(mode)
            begun = time.time()
            both(program, says)
            equal((time.time() - begun < 5, mark.exists(), s.calls), (True, False, []), name)

    def both(program, says):
        for args in (("vault", "test"), ("vault", "add")):
            t = Terminal(home, *args, program=program, env=env)
            if args[1] == "test":
                s.unlock(t, "lab")
            else:
                t.expect("The number: ").send("4\r").expect("A short name for it: ").send("new\r")
            for x in says:
                t.expect(x)
            if args[1] == "add":  # Before anybody has typed a token.
                equal(TOKEN in t.out.decode(), False)
                t.expect("try again?").expect("(yes/no)").send("no\r")
            nothing_secret(t.end(1))
    front = "printf 'BSSHKSM1"
    told("missing", None, "does not lie beside bssh", "ksm/build.sh")
    told("silent", "#!/bin/sh\nexit 3\n", "ended without an answer (exit status 3)")
    told("crash", "#!/bin/sh\nkill -SEGV $$\n", "was ended by signal 11")
    told("noise", "#!/bin/sh\nyes; exit 0\n", "says something that makes no sense")
    told("long", f"#!/bin/sh\n{front}\\377\\377\\377\\177'; yes\n", "says more than bssh wants to hear")
    told("half", f"#!/bin/sh\n{front}\\100\\000\\000\\000{{'\n", "ended without an answer")
    told("odd", f"#!/bin/sh\n{front}\\002\\000\\000\\000{{}}'\n", "bssh-ksm")
    told("odd too", f"#!/bin/sh\n{front}\\002\\000\\000\\000[['\n", "bssh-ksm")
    told("open", "#!/bin/sh\nexit 3\n", "is not used: others may change it", mode=0o777)
    told("no program", "\x7fELFnothing", "cannot be started")


@case
def a_helper_that_hangs():
    if WINDOWS:
        return
    s = keeper()
    home = register(new_home(key=None), lab=s)
    with with_helper("hang", "#!/bin/sh\necho $$ > \"$0.pid\"\nexec sleep 300\n") as program:
        pid = lambda: int(program.with_name("bssh-ksm.pid").read_text())
        begun = time.time()
        nothing_secret(s.unlock(Terminal(home, "vault", "test", program=program), "lab").expect("takes too long", 20).end(1))
        equal((time.time() - begun < 16, pathlib.Path(f"/proc/{pid()}").exists()), (True, False))
        # Nobody has to wait for that.
        t = s.unlock(Terminal(home, "vault", "test", program=program), "lab")
        time.sleep(0.5)
        begun = time.time()
        t.send("\x03").end()
        equal(time.time() - begun < 3, True)
        wait_for(lambda: not pathlib.Path(f"/proc/{pid()}").exists(), "the end of the program", 3)


@case
def nothing_secret_for_others_to_see():
    """What the program beside bssh is started with, and what is left afterwards: in bssh's memory, too."""
    if WINDOWS:
        return
    s, (port, _) = keeper(), native("flags=6")
    home = register(new_home([port], key=None), lab=s)
    seen = home / "seen"
    script = f"""#!/bin/bash
{{ echo "== $PPID $$"; tr '\\0' '|' </proc/$$/cmdline; echo; env -0 | tr '\\0' '|'; echo; ls -l /proc/$$/fd; readlink /proc/$$/cwd; grep -E 'CoreDumping|NoNewPrivs' /proc/$$/status; grep core /proc/$$/limits; }} >>'{seen}'
exec '{HELPER}'
"""
    with with_helper("watched", script) as program:
        at_work(unlock(with_password(Terminal(home, "-p", port, HOST, program=program)).expect(ASKS).send("yes\r").expect("[lab]: ").send("\r"), s, "lab").expect("The key works"))
        text = v.kept(s)[0][1]
        data = base64.b64decode("".join(text.split("\n")[1:-2]))
        pub = base64.b64decode(public_of(text)[1])[-32:]
        c = json.loads(unb64(s.config))
        find = {"seed": data[data.rindex(pub) - 32:data.rindex(pub)], "text": text.split("\n")[3].encode(), "config": s.config[200:300].encode(), "app": c["appKey"].encode(), "private": c["privateKey"][60:140].encode(), "raw": s.app}
        t = Terminal(home, "-v", "-p", port, HOST, f"echo in; cat # {CONTROL}", env=searching(home), program=program)
        unlock(t, s, "lab").expect("in\r\n")
        equal(pathlib.Path(f"/proc/{t.p.pid}/task/{t.p.pid}/children").read_text(), "", "no zombie")
        equal(search(t, home, find), {"control"})
        said = t.send("\x03").end()
        equal([l for l, x in find.items() if x.decode("latin-1") in said or x.hex() in said], [])
    runs = seen.read_text().split("== ")[1:]
    equal(len(runs) > 3, True)
    for r in runs:
        equal([x for x in (*SECRETS, *text.split("\n")[1:-2]) if x in r], [])
        one = r.split("\n")
        equal(one[1].split("|")[-2].endswith("/bssh-ksm"), True, r)
        # Those of 10 and above are bash's own, and so are these names.
        equal([e for e in one[2].split("|") if e and e.split("=")[0] not in ("PWD", "SHLVL", "_", "OLDPWD")], [], r)
        files = re.findall(r" (\d+) -> (\S+)", r)
        equal([(n, w) for n, w in files if int(n) < 10 and not (w.startswith("socket:") and n in "01" or w == "/dev/null" and n == "2" or w == "pipe:" or str(seen) in w or w.endswith("/bssh-ksm") or w.startswith("/proc/"))], [], r)


@case
def never_the_real_one():
    """A test that has no server of its own asks nobody."""
    s = keeper()
    home = register(new_home(key=None), lab=s)
    del homes[home]
    s.unlock(vault(home, "test"), "lab").expect("asks nothing in a test without a server of its own").end(1)
    equal(s.connections, 0)


@case
def a_slow_vault_beside_a_server():
    """The connection to the server lives on meanwhile."""
    s = keeper()
    port, _ = ordinary(account(), "alive=always")
    home = register(new_home([port], key=None), lab=s)
    s.trick("get_secret", lambda server, t, *r: (time.sleep(3), t.sendall(vs.answer(*server.answer(*r)))), 1)
    before = v.alive()
    t = login(home, port)
    unlock(with_password(t).expect(ASKS).send("yes\r").expect("[lab]: ").send("\r"), s, "lab").expect("came back from there as it was", 30)
    equal(v.alive() - before > 1, True)
    at_work(t.expect("The key works"))


# --- the keychain ---


def chained(s, **more):
    """A home with a keychain."""
    if not all(map(shutil.which, ("dbus-daemon", "gnome-keyring-daemon"))):
        print("skip the keychain: there is no gnome-keyring here")
        return None, None
    home = at_home(s)
    env = v.own_keychain(home, **more)
    homes[home] |= env
    return home, env["BSSH_TEST_KEYCHAIN"]


@case
def a_token_with_a_keychain():
    s = keeper()
    if WINDOWS or not (home := chained(s)[0]):
        return
    # The token is spent, and nothing is shared yet: that is no reason for another token.
    s.folders[s.folder]["shared"] = False
    token = s.fresh()
    t = begin(vault(home, "add")).send(f"{token}\r").expect("Keep it in the keychain of this computer?").expect("[yes] ").send("\r")
    t.expect("The configuration of \"lab\" is in the keychain. If you use the same name again").expect("No folder is shared with this application").expect("try again?").expect("(yes/no)").send("no\r").expect("No vault was registered.")
    nothing_secret(t.end(1))
    equal(settings(home, "vaults.toml"), None)
    s.folders[s.folder]["shared"] = True
    t = vault(home, "add").expect("The number: ").send("4\r").expect("A short name for it: ").send("lab\r").expect("already, from an earlier try. Go on with that?").expect("[yes] ").send("\r")
    t.expect("The number [1]: ").send("\r").expect('The vault "lab" is registered.')
    nothing_secret(t.end(0))
    has(settings(home, "vaults.toml"), 'login = "keychain"')
    vault(home, "test").expect("lab: the certificate, the login and reading are fine.").end(0)
    # A login with a key from there asks nothing at all.
    port, _ = native("flags=6")
    (home / ".ssh/known_hosts").write_text(line_for(port))
    at_work(with_password(login(home, port)).expect(ASKS).send("yes\r").expect("[lab]: ").send("\r").expect("The key works"))
    equal(run(home, "-p", port, "-oBatchMode=yes", HOST, "echo in"), ("in\n", "", 0))
    # Keeper lets this computer in no more.
    for c in s.clients.values():
        c["refused"] = "Device is locked to another address"
    nothing_secret(vault(home, "test").expect("Keeper refuses this device").end(1))
    vault(home, "remove", "lab").expect("and its login from the keychain?").expect("you would need a new one-time token").expect("(yes/no): ").send("yes\r").expect("not registered any more").end(0)
    # Nothing is left there.
    vault(home, "add").expect("The number: ").send("4\r").expect("A short name for it: ").send("lab\r").expect(TOKEN).send("\r").expect("Nothing was saved").end(1)


@case
def a_configuration_with_a_keychain():
    s = keeper()
    if WINDOWS or not (home := chained(s)[0]):
        return
    t = begin(vault(home, "add")).send(f"{s.config}\r").expect("[1]: ").send("\r").expect("Keep this login in the keychain of this computer? It opens everything that is shared with the application").expect("[yes] ").send("\r")
    nothing_secret(t.expect("is registered").end(0))
    vault(home, "test").expect("are fine").end(0)


@case
def a_keychain_that_goes_away():
    """Before the token is used, and right after it."""
    s = keeper()
    if WINDOWS or not (home := chained(s, locked=True)[0]):
        return
    t = begin(vault(home, "add")).send(f"{s.fresh()}\r").expect("Keep it in the keychain of this computer?").expect("[yes] ").send("\r").expect("The keychain does not keep anything now.").expect("Go on?").expect("(yes/no): ")
    equal(s.calls, [])
    t.send("no\r").expect("The token was not used, and is still good.").end(1)
    s = keeper()
    home, bus = chained(s)

    def gone(server, c, *r):
        v.keyrings[bus].terminate()
        v.keyrings[bus].wait()
        c.sendall(vs.answer(*server.answer(*r)))
    s.trick("get_secret", gone, 1)
    t = begin(vault(home, "add")).send(f"{s.fresh()}\r").expect("Keep it in the keychain of this computer?").expect("[yes] ").send("\r").expect("The keychain has not kept it after all.")
    config = shown_once(t)
    nothing_secret(t.expect("[1]: ").send("\r").expect("is registered").end(0))
    has(settings(home, "vaults.toml"), 'login = "prompt"')
    s.unlock(vault(home, "test"), "lab", config).expect("are fine").end(0)


# --- records ---


@case
def records_that_people_have_written():
    s, (port, _) = keeper(), native()
    home = register(new_home([port], key=None), lab=s)
    # As somebody does it in Keeper's own programs.
    mine = s.new_record("serverCredentials", "web \x1b[31m", [("host", None, {"hostName": HOST, "port": str(port)}), ("login", None, me), ("password", None, PASSWORD), ("fileRef", None, [])], folder=s.folder)

    def use(uid, more=""):
        put(home, "hosts.toml", f'version = 1\n[host.web]\naddress = "{HOST}"\nport = {port}\nuser = "{me}"\nauth = "password"\ncredential = "ksm://lab/{uid}{more}"\n')
        return unlock(login(home, port).expect(SENT).send("yes\r"), s, "lab")
    at_work(use(mine))

    def told(uid, *says, more=""):
        text = at_work(with_password(use(uid, more)))
        for x in says:
            has(text, x)
        nothing_secret(text)
    target = [("text", "bssh.target", f"ssh://{me}@{HOST}:{port}")]
    # It is for somebody else, or for nobody.
    told(s.new_record("serverCredentials", "x", [("login", None, "ben"), ("password", None, DB)], target and [("text", "bssh.target", f"ssh://ben@{HOST}:{port}")], folder=s.folder), "It was not sent")
    told(s.new_record("login", "x", [("login", None, me), ("password", None, DB)], folder=s.folder), "It was not sent")
    # The passphrase of a key is no password, and a key is none.
    key = new_key("record", "secret words").read_text()
    told(s.new_record("sshKeys", "x", [("login", None, me), ("keyPair", None, {"publicKey": "", "privateKey": key}), ("password", None, "secret words")], target, folder=s.folder), "The record is an SSH key, and no password")
    told(s.new_record("login", "x", [("login", None, me), ("password", None, key)], target, folder=s.folder), "a private key. It was not sent")
    told("AAAAAAAAAAAAAAAAAAAAAA", "there is no such record")
    # A record that somebody has damaged.
    bad = s.new_record("login", "x", [("password", None, DB)], target, folder=s.folder)
    s.records[bad]["sealed"] = os.urandom(200)
    told(bad, "goes on without the saved password")
    # A key that somebody has put there, with its passphrase beside it.
    port, _ = ordinary(account(), authorized=dir / "authorized")
    (home / ".ssh/known_hosts").write_text(line_for(port))
    key = s.new_record("sshKeys", "deploy", [("login", None, me), ("host", None, {"hostName": HOST, "port": str(port)}), ("password", "passphrase", "secret words"), ("keyPair", None, {"publicKey": (dir / "user-ed25519-locked.pub").read_text(), "privateKey": (dir / "user-ed25519-locked").read_text()})], folder=s.folder)
    put(home, "hosts.toml", f'version = 1\n[host.web]\naddress = "{HOST}"\nport = {port}\nuser = "{me}"\nauth = "key"\ncredential = "ksm://lab/{key}"\n')
    t = unlock(login(home, port), s, "lab")
    at_work(t)


@case
def the_answer_to_a_saving_gets_lost():
    s = keeper()
    home = register(new_home(key=None), lab=s)
    s.trick("create_secret", lambda server, t, *r: server.answer(*r), 1)
    t = piped(home, DB, "save", "password", "one", "--to", "lab", "--target", "anna@web1", "--stdin")
    v.saved(s.unlock(t, "lab"), "lab", s)
    equal((s.titles(), [n for n, _ in s.calls].count("create_secret")), (["one"], 1))
    # Something else comes back: it is taken out again if the user wants that.
    def other(server, t, *r):
        a = server.answer(*r)
        s.records[max(s.records, key=lambda u: s.records[u]["data"]["title"])]["data"]["fields"][-1]["value"] = ["other"]
        t.sendall(vs.answer(*a))
    s.trick("create_secret", other, 1)
    t = piped(home, DB, "save", "password", "two", "--to", "lab", "--target", "anna@web2", "--stdin")
    s.unlock(t, "lab").expect("still in the vault, as ksm://lab/").expect("gives back something else than what was saved").end(1)


# --- the list of hosts ---


@case
def the_page_of_the_vaults():
    """cli.md section 13: Ctrl+A, a test, an import and a removal, as with any other vault."""
    s = keeper()
    home = page.home_with(book="version = 1\n")
    homes[home] = s.env()
    (home / ".ssh/work").write_text(new_key("page").read_text())
    (home / ".ssh/work").chmod(0o600)
    w = page.in_vaults(page.Window(home).in_list().see("Tab Vaults: none").key(page.TAB))
    w.key("\x01").in_session().see("bssh: bssh vault add").expect("The number: ").send("4\r").expect("A short name for it: ").send("office\r").expect(TOKEN).send(f"{s.config}\r").expect("The number [1]: ").send("\r")
    page.back_to_vaults(w, 'The vault "office" is registered.')
    w.see("The vault office is registered.", "╭─ office ─", "Kind       Keeper", f"https://{REGION}", f"Folder     {s.folder}", "Favourite  no").whole().shot("vaults-keeper")
    w.key("\r").in_session().see("bssh: bssh vault test office")
    page.back_to_vaults(s.unlock(w, "office"), "office: the certificate, the login and reading are fine")
    w.see("Tested     fine, just now")
    page.in_vaults(w.key("f").see("bssh: bssh vault favourite office")).see("Favourite  yes: offered first for a new key")
    w.key("\x07").in_session().see("bssh: bssh vault scan").expect("  2  work").expect(": ").send("2\r").expect("For which login is it?").expect(": ").send("me@box1\r").expect("another one").expect(": ").send("\r")
    s.unlock(w.expect("The key: ssh-"), "office").expect("Name in the vault").expect(": ").send("\r").expect("came back from there as it was").expect("(yes/no): ").send("yes\r").expect("is deleted.")
    page.back_to_vaults(w).see("1 more host of the list has a key or a password in a vault.", "box1")
    equal((len(v.kept(s)), is_there(home / ".ssh/work")), (1, False))
    w.key("\x12").in_session().see("bssh: bssh vault remove office").expect("(yes/no): ").send("yes\r")
    page.back_to_vaults(w).see("The vault office is not registered any more.")
    w.quit()


if __name__ == "__main__":
    if not HELPER.exists() and not WINDOWS:
        sys.exit(f"{HELPER} is missing: ksm/build.sh {HELPER}")
    main(lambda: vs.certificates(dir / "certs"))
