#!/usr/bin/env python3
"""Vaults (docs/vaults.md sections 7 to 9), against servers that this script starts: client/vault.py [PATTERN]

See rig.py for the servers and terminals, and vault_servers.py for the vaults. A keychain is tried only with one of this script's own."""
from rig import *
from register import ASKS, PASSWORD, account, at_work, lines, login, native, ordinary, with_password
import json, vault_servers as vs

cases.clear()  # Those of register.py have their own run.
WINDOWS = "FAR_PORT" in os.environ
OWN = ".config/bssh"
MASTER, CLIENT = "correct horse battery staple", "the client secret of a machine"
API = "9f3kd72mxq0wz5tb1hv8pr6yc4nlsg"  # Nothing with the alphabet in it: Windows has that in its own libraries.
DB = "p\"a\\ss wörd"
SECRETS += [MASTER, CLIENT, API, DB, "a token that nobody may see"]
HOST = "127.0.0.1"
KEEP = "Save it? (yes/no/never) [no] "


def infisical(cert="good", **more):
    return known(vs.Infisical(dir / "certs" / cert, **more))


def vaultwarden(cert="good", **more):
    return known(vs.Vaultwarden(dir / "certs" / cert, **more))


def known(s):
    """client/windows/far.py has to hear of the port."""
    os.environ["FAR_PORTS"] = f"{os.environ.get('FAR_PORTS', '')} {s.port}"
    return s


# What the cases that are for every kind of vault are tried with. client/keeper.py has others, which are not of vault_servers.py: they know
# themselves how they are registered, opened and looked into.
KINDS, MORE = [infisical, vaultwarden], [lambda: vaultwarden(version="1.38.0"), lambda: infisical(old=True)]


def is_infisical(s):
    return isinstance(s, vs.Infisical)


def scheme(s):
    return "infisical" if is_infisical(s) else getattr(s, "scheme", "vaultwarden")


def settings(home, name):
    f = home / OWN / name
    return f.read_text() if f.exists() else None


def put(home, name, data):
    """A file of bssh's own, that nobody else may write to."""
    f = home / OWN / name
    f.write_bytes(data.encode())
    f.chmod(0o600)


def register(home, login="prompt", ca="ca.pem", favourite=None, told=True, **vaults):
    """Writes vaults.toml, as `vault add` does."""
    own = home / OWN
    own.mkdir(parents=True, exist_ok=True)
    for d in (own, own.parent):
        d.chmod(0o700)
    out = "version = 1\n" + (f'favourite = "{favourite}"\n' if favourite else "")
    for name, s in vaults.items():
        if hasattr(s, "entry"):
            out += s.entry(home, name, login)
            continue
        out += f'\n[vault.{name}]\ntype = "{"infisical" if is_infisical(s) else "vaultwarden"}"\nurl = "{s.url}"\n' + (f'ca_file = "{dir}/certs/{ca}"\n' if ca else "") + f'client_id = "{s.client}"\nlogin = "{login}"\n'
        out += f'project_id = "{s.project}"\nenv = "{s.env}"\npath = "/ssh"\n' + ("server_can_read_ack = true\n" if told else "") if is_infisical(s) else f'device_id = "{uuid4()}"\n'
    f = own / "vaults.toml"
    f.write_text(out)
    f.chmod(0o600)
    return home


def uuid4():
    return str(vs.uuid.uuid4())


def unlock(t, s, name, secret=None, password=None):
    """Types the login of a vault."""
    if hasattr(s, "unlock"):
        return s.unlock(t, name)
    if is_infisical(s):
        return t.expect(f'client secret of the vault "{name}"').expect(": ").send(f"{secret or s.secret}\r")
    t.expect(f'API client_secret of the vault "{name}"').expect(": ").send(f"{secret or s.secret}\r")
    return t.expect(f'master password of the vault "{name}"').expect(": ").send(f"{password or s.password}\r")


def vault(home, *args, **o):
    return Terminal(home, "vault", *args, **o)


def piped(home, value, *args):
    """With this on stdin, and a terminal all the same."""
    if not WINDOWS:
        return vault(home, *args, shell=f"printf %s '{value}' | \"$@\"")
    (home / "piped").write_text(value)
    line = subprocess.list2cmdline([os.environ.get("FAR_EXE", "C:/b/out/bssh-x64.exe").replace("/", "\\"), "vault", *args])
    t = vault(home, *args, env={"FAR_LINE": f'cmd /c "{line} < piped"'})
    t.more(10)
    (home / "piped").unlink()  # It is there by now, and here it would be a secret in a file.
    return t


def add(home, s, name="lab", ca="ca.pem", url=None):
    """All questions up to the login."""
    return add_in(vault(home, "add"), s, name, ca, url)


def add_in(t, s, name="lab", ca="ca.pem", url=None):
    t.expect("Which kind of vault is it?").expect("The number: ").send("1\r" if is_infisical(s) else "2\r")
    t.expect("A short name for it: ").send(f"{name}\r")
    t.expect("Address of the server").expect(": ").send(f"{url or s.url}\r")
    t.expect("File with the certificate").expect(": ").send(f"{dir}/certs/{ca}\r" if ca else "\r")
    t.expect("lient").expect(": ").send(f"{s.client}\r")
    if is_infisical(s):
        t.expect("Project ID").expect(": ").send(f"{s.project}\r")
        t.expect("Environment [prod]: ").send("\r")
        t.expect("Folder [/ssh]: ").send("\r")
    return t


def kept(s):
    """What is in a vault, as its owner sees it: name, value, and whom it is for."""
    if hasattr(s, "kept"):
        return s.kept()
    if is_infisical(s):
        return [(k[1], v["value"], [m["value"] for m in v["metadata"] if m["key"].startswith("bssh.target")] or [l[12:] for l in v["comment"].split("\n") if l.startswith("bssh.target=")]) for k, v in s.secrets.items()]
    out = []
    for i in map(s.opened, s.items.values()):
        if i["deletedDate"]:
            continue
        # As the clients of Bitwarden do it: nothing in one item can take the place of something in another.
        equal(bool(i["key"]), True, "a key of its own")
        if i["type"] == 5:
            out.append((i["name"], i["sshKey"]["privateKey"], [f["value"] for f in i["fields"] if f["name"] == "bssh.target"]))
        else:
            for u in i["login"]["uris"]:
                equal(base64.b64decode(u["uriChecksum"]), hashlib.sha256(u["uri"].encode()).digest(), "the checksum of an address")
            out.append((i["name"], i["login"]["password"], [u["uri"] for u in i["login"]["uris"]]))
    return out


def public_of(text):
    """What ssh-keygen says about a private key."""
    f = pathlib.Path(tempfile.mkstemp(dir=dir, prefix="id_ed25519")[1]).rename(dir / f"check-{uuid4()}")
    try:
        f.write_text(text)
        f.chmod(0o600)
        return sh("ssh-keygen", "-y", "-P", "", "-f", f).split()
    finally:
        f.unlink()


# --- the list of vaults ---


@case
def a_vault_is_added():
    for make in (infisical, vaultwarden, lambda: vaultwarden(version="1.38.0"), lambda: infisical(old=True)):
        s, home = make(), new_home(key=None)
        t = add(home, s)
        unlock(t, s, "lab", secret="not the right one").expect("does not take the client").expect("Invalid credentials" if is_infisical(s) else "Incorrect client_secret")
        if not is_infisical(s):
            unlock(t, s, "lab", password="not the right one").expect("The master password of \"lab\" is not right")
        unlock(t, s, "lab").expect("The login works, and so does reading").expect("There is no keychain that bssh can use here").expect('The vault "lab" is registered.')
        text = t.end(0)
        clean(text)
        toml = settings(home, "vaults.toml")
        for secret in SECRETS + ["not the right one"]:
            equal((secret in text, secret in toml), (False, False), secret)
        has(toml, "version = 1\n", "[vault.lab]", f'url = "{s.url}"', f'client_id = "{s.client}"', 'login = "prompt"', f'ca_file = "{dir}/certs/ca.pem"')
        if not WINDOWS:
            equal(oct((home / OWN / "vaults.toml").stat().st_mode & 0o777), "0o600")
        # Nothing was written there.
        equal({m for m, p, *_ in s.asked if "login" not in p and "token" not in p}, {"GET"})
        # The master password goes nowhere in any form.
        k = vs.stretch(MASTER, "anna@example.com", 100000)
        for form in (MASTER, MASTER.replace(" ", "+"), MASTER.replace(" ", "%20"), base64.b64encode(k[:32]).decode(), k.hex()):
            equal([a for a in s.asked if form in a[1] + a[3]], [])

        out, err, code = run(home, "vault", "list")
        equal((out.split("\n")[1].split(), err, code), (["lab", "infisical" if is_infisical(s) else "vaultwarden", "prompt", s.url], "", 0))
        t = vault(home, "test", "lab")
        unlock(t, s, "lab").expect("lab: the certificate, the login and reading are fine").end(0)
        # A second one.
        other = infisical()
        t = add(home, other, "work")
        unlock(t, other, "work").expect("is registered").end(0)
        equal(run(home, "vault", "favourite", "work")[2], 0)
        has(settings(home, "vaults.toml"), 'favourite = "work"', "[vault.lab]", "[vault.work]")
        has(run(home, "vault", "list")[0], "\nwork *")
        equal("keychain" in vault(home, "remove", "work").expect("(yes/no): ").send("no\r").expect("Everything is as it was").end(1), False)
        vault(home, "remove", "work").expect("(yes/no): ").send("yes\r").end(0)
        equal(settings(home, "vaults.toml"), toml)
        has(run(home, "vault", "favourite", "work")[1], 'There is no vault with the name "work"')


@case
def answers_that_make_no_sense():
    s, home = infisical(), new_home(key=None)
    t = vault(home, "add").expect("The number: ").send("5\r").expect("Please type a number from 1 to 4: ").send("1\r")
    t.expect("A short name").send("a b\r").expect("At most 32 letters").send("lab\r")
    t.expect("Address").expect(": ").send("http://127.0.0.1\r").expect("https only").expect("The address: ").send("https://anna:pw@127.0.0.1\r").expect("The address: ").send(f"{s.url}\r")
    t.expect("File").expect(": ").send("ca.pem\r").expect("the whole path").expect(": ").send(f"{dir}/no-such-file\r").expect("is not there").expect(": ").send(f"{dir}/certs/ca.pem\r")
    t.expect("Client ID").expect(": ").send("a b\r").expect("characters in it").expect(": ").send(f"{s.client}\r")
    t.expect("Project ID").expect(": ").send("project-2\r").expect("Environment").expect(": ").send("\r").expect("Folder").expect(": ").send("ssh\r").expect("like /ssh").expect(": ").send("/ssh\r")
    unlock(t, s, "lab").expect("That does not work.").expect("not a member of this project").expect("Change something and try again?").expect("(yes/no)").send("\r")
    # What was typed is still there.
    t.expect("The number [1]: ").send("\r").expect("[lab]: ").send("\r").expect(f"[{s.url}]: ").send("\r").expect("ca.pem]: ").send("\r").expect(f"[{s.client}]: ").send("\r")
    t.expect("[project-2]: ").send(f"{s.project}\r").expect("[prod]: ").send("\r").expect("[/ssh]: ").send("\r")
    unlock(t, s, "lab").expect("is registered").end(0)
    before = settings(home, "vaults.toml")
    # Enough of it, at any place.
    vault(home, "add").expect("The number: ").send("\x04").end(1)
    t = add(home, s, "other").expect("client secret").expect(": ").send("\r").expect("Nothing was saved")
    t.end(1)
    vault(home, "add").expect("The number: ").send("1\r").expect("A short name").send("lab\r").expect('There is a vault "lab" already').send("\x04").end(1)
    equal(settings(home, "vaults.toml"), before)


@case
def certificates():
    """Nothing is said to a server that cannot prove who it is."""
    if not WINDOWS:
        time.sleep(1.1)  # The old one is valid for the second in which it was made.
    for cert, ca, why in (("othername", "ca.pem", "name"), ("unknown", "ca.pem", ""), ("old", "ca.pem", "expired"), ("good", None, ""), ("good", "stranger.pem", "")):
        s = infisical(cert)
        home = register(new_home(key=None), ca=ca, lab=s)
        t = unlock(vault(home, "test"), s, "lab")
        t.expect("certificate").expect(why)
        clean(t.end(1))
        equal(s.asked, [], cert)
    # A file that others may write to decides nothing.
    if not WINDOWS:
        s = infisical()
        home = register(new_home(key=None), lab=s)
        mine = home / "ca.pem"
        shutil.copy(dir / "certs/ca.pem", mine)
        mine.chmod(0o666)
        f = home / OWN / "vaults.toml"
        f.write_text(f.read_text().replace(f"{dir}/certs/ca.pem", str(mine)))
        has(vault(home, "test").end(1), "others may write to it")
        for path, mode in ((f, 0o666), (f.parent, 0o777)):
            path.chmod(mode)
            has(run(home, "vault", "list")[1], "is not used")
            path.chmod(0o700)
        f.unlink()
        f.symlink_to(dir / "certs/ca.pem")
        has(run(home, "vault", "list")[1], "is not used")
        equal(s.asked, [])


@case
def a_server_that_behaves_badly():
    s = infisical()
    home = register(new_home(key=None), lab=s)
    token = "a token that nobody may see"
    login, look = "POST /api/v1/auth", "GET /api/v4"
    for pattern, trick, says in ((login, vs.cut_before, "without an answer|ended|closed|cut"), (login, vs.half, "ended|closed|cut"), (login, vs.answer(200, {"accessToken": 7}), "no token"), (login, b"SSH-2.0-x\r\n\r\n", "HTTP"),
            (login, vs.answer(200, "[" * 100000), "no token"), (login, vs.endless, "long"), (login, vs.answer(500, "<html>"), "HTTP 500"), (login, vs.answer(429, {}, "Retry-After: 7"), "7 seconds"),
            (login, vs.answer(307, "", "Location: https://evil.example.com/x"), "elsewhere to https://evil.example.com"), (look, vs.answer(302, "", f"Location: {s.url}/other"), "elsewhere"),
            (login, vs.answer(401, {"message": f"no: {CLIENT}"}), "does not take"), (login, vs.answer(400, {"message": "\x1b]0;x\x07\u202eevil\r\nmore"}), "does not take"),
            (look, vs.answer(401, {"message": "gone"}), "does not accept the login"), (login, vs.answer(403, "<html>Just a moment"), r"\(HTTP 403 for /api/v1/auth/universal-auth/login\) is not one of Infisical"),
            (look, vs.answer(403, "<html>Log in first"), r"\(HTTP 403 for /api/v4/secrets\) is not one of the vault itself"), (look, vs.answer(401, ""), "through to it"), (look, vs.answer(200, "{}"), "not that of Infisical"), (login, vs.answer(200, {"accessToken": "a\r\nX: y"}), "")):
        s.tricks = []
        s.trick(pattern, trick)
        t = vault(home, "-v", "test")
        for _ in range(3 if says == "does not take" else 1):
            unlock(t, s, "lab")
        text = t.end(1, seconds=20)
        clean(text)
        equal(bool(re.search(says, text)), True, f"{says!r} in {text}")
        equal([x for x in (CLIENT, token, "evil\r") if x in text], [])
    # What is only unusual works.
    for trick in (vs.slowly, vs.chunked):
        s.tricks = []
        s.trick(".", trick)
        unlock(vault(home, "test"), s, "lab").expect("are fine").end(0)


@case
def libssl_only_for_a_vault():
    """Loading it takes time that a login without a vault should not cost. Where it is missing, everything else works."""
    if WINDOWS:
        return  # There it is inside the program.
    equal("libssl" in sh("ldd", bssh), False)
    s, home = infisical(), new_home(key=None)
    register(home, lab=s)
    (home / "libssl.so.3").write_text("no library")
    t = unlock(vault(home, "test", "lab", env={"LD_LIBRARY_PATH": str(home)}), s, "lab").expect("bssh needs OpenSSL's libssl.so.3 for this")
    t.end(1)
    equal(s.asked, [])


@case
def a_new_account_of_vaultwarden():
    """Encryption V2 is seen at the login, whatever the server says about it."""
    for version in ("1.38.0", "1.37.5"):
        s = vaultwarden(version=version, v2=True)
        home = register(new_home(key=None), lab=s)
        text = unlock(vault(home, "test"), s, "lab").end(1)
        has(text, "V2")
        equal([a[1] for a in s.asked], ["/identity/connect/token"])
    # The mail address may have to be asked for.
    s = vaultwarden(salt=False)
    unlock(vault(register(new_home(key=None), lab=s), "test"), s, "lab").expect("are fine").end(0)


# --- saving ---


def stays(t):
    """If bssh offers to delete the file of a key: no."""
    while b"\nDelete " not in t.out[t.at:] and (t.more(0.1) or t.p.poll() is None):
        pass
    if b"\nDelete " in t.out[t.at:]:
        t.expect("\nDelete ").expect("? (yes/no): ").send("\r").expect("stays as it is")
    return t


def saved(t, name, s, code=0):
    """The end of a saving, and the place it says on stdout. A file that the key came from stays."""
    t.expect(f'Saved in the vault "{name}", and it came back from there as it was.')
    text = stays(t).end(code)
    clean(text)
    equal([x for x in SECRETS if x in text], [])
    return re.search(rf"{scheme(s)}://\S+", text)[0]


@case
def passwords_and_api_keys():
    for make in KINDS + MORE:
        s, other, home = make(), infisical(), new_home(key=None)
        register(home, lab=s, other=other)
        t = vault(home, "save", "password", "db-admin").expect("For which login is it?").expect(": ").send("admin@db1\r").expect("For another one as well?").expect(": ").send("admin@[::1]:2222\r")
        t.expect("another one").expect(": ").send("\r").expect("Where should it be kept?").expect('the vault "lab"').expect('the vault "other"').expect(": ").send("lab\r")
        t.expect("The password: ").send(f"{DB}\r").expect("The same again: ").send(f"{DB}x\r").expect("These were not the same.").expect("The password: ").send(f"{DB}\r").expect("The same again: ").send(f"{DB}\r")
        unlock(t, s, "lab")
        id = saved(t, "lab", s)
        (name, value, targets), = kept(s)
        equal((value, targets), (DB, ["ssh://admin@db1:22", "ssh://admin@[::1]:2222"]))
        equal(bool(re.fullmatch(r"SSH_PW_DB_ADMIN_[0-9A-F]{8}" if is_infisical(s) else "db-admin", name)), True, name)
        equal([len(re.findall(rf"(?m)^{x}$", settings(home, "hosts.toml"))) for x in ('auth = "password"', f'credential = "{id}"', "secret_host_keys.*")], [2, 2, 0])

        # An API key from another program, without a question but for the login of the vault.
        def pipe(value, *args):
            return piped(home, value, "save", "api", *args)
        t = pipe(API + "\n", "github", "--to", "lab", "--target", "https://api.github.com", "--account", "ci-bot", "--stdin")
        saved(unlock(t, s, "lab"), "lab", s)
        name, value, targets = kept(s)[1]
        equal((value, targets, "GITHUB" in name or name == "api github"), (API, ["https://api.github.com"], True), name)
        if is_infisical(s) and not s.old:
            equal(s.secrets[("/ssh", name)]["metadata"][-1]["value"], "ci-bot")
        # Once more, under the name that is taken now.
        t = pipe(API, "github", "--to", "lab", "--target", "https://api.github.com", "--account", "ci-bot", "--stdin")
        unlock(t, s, "lab").expect("There is something with the name").end(1)
        for args, why in ((("x", "--stdin"), "needs --to and --target"), (("x", "--to", "nowhere"), "There is no vault"), (("x", "--stdin", "--to", "lab", "--target", "http//x"), "")):
            has(pipe(API, *args).end(), why)
        has(pipe("", "x", "--stdin", "--to", "lab", "--target", "https://x").end(1), "nothing on stdin")
        equal(len(kept(s)), 2)
        # Without a name bssh proposes one.
        t = vault(home, "save", "password", "--to", "lab", "--target", "anna@web1").expect("The password: ").send("x y\r").expect("again: ").send("x y\r")
        unlock(t, s, "lab").expect("Name in the vault [").expect("]: ").send("\r")
        saved(t, "lab", s)
        # The favourite is what Enter means.
        register(home, lab=s, other=other, favourite="other")
        t = vault(home, "save", "password", "--target", "anna@web2").expect("your favourite").expect("[other]: ").send("\r").expect("The password: ").send("z\r").expect("again: ").send("z\r")
        unlock(t, other, "other").expect("Name in the vault").expect(": ").send("MINE\r")
        saved(t, "other", other)
        equal(kept(other), [("MINE", "z", ["ssh://anna@web2:22"])])
        equal(id.startswith("infisical://lab/project-1/prod/ssh/SSH_PW" if is_infisical(s) else f"{scheme(s)}://lab/"), True, id)


@case
def what_goes_wrong_while_saving():
    s = infisical()
    home = register(new_home(key=None), lab=s)

    def put(value, *says, code=1, target="anna@web1"):
        t = piped(home, value, "save", "password", "x", "--to", "lab", "--target", target, "--stdin")
        text = unlock(t, s, "lab").end(code, seconds=20)
        clean(text)
        has(text, *says)
        equal([x for x in SECRETS if x in text], [])
        s.tricks = []
    # Infisical would take the blank away, so nothing is sent.
    put(" x", "Infisical would take away")
    equal(kept(s), [])
    # The answer is lost, but not what was saved: it is looked up, and not sent again.
    s.folders.add("/ssh")
    s.trick("POST /api/v4/secrets", vs.cut_after)
    put(DB, "came back from there as it was", code=0)
    equal([a[0] for a in s.asked if a[0] == "POST" and "/secrets/" in a[1]], ["POST"])
    equal([k[1] for k in kept(s)], [DB])
    # The request is lost.
    s.secrets.clear()
    s.trick("POST /api/v4/secrets", vs.cut_before)
    put(DB, "ended the connection")
    equal(kept(s), [])
    # Something else comes back.
    s.trick("GET /api/v4/secrets/SSH_PW.*", vs.answer(200, {"secret": {"secretKey": "SSH_PW_X_4B68AB38", "secretValue": "other"}}))
    s.tricks[-1][2] = 0
    s.trick("POST /api/v4/secrets", lambda server, t, *r: (s.answer(*r), next(iter(s.secrets.values())).update(value="other"), t.sendall(vs.answer(200, {"secret": {}}))))
    put(DB, "gives back something else than what was saved", "still in the vault, as infisical://lab/")
    s.secrets.clear()
    # The server repeats what it got, and somebody has to agree first.
    s.trick("POST /api/v4/secrets", lambda server, t, m, p, h, b: t.sendall(vs.answer(422, {"message": b})))
    put(DB, "HTTP 422")
    s.trick("POST /api/v4/secrets", vs.answer(200, {"approval": {"id": "1"}}))
    put(DB, "approve")
    s.trick("POST /api/v4/secrets", vs.answer(403, {"message": "You are not allowed to create"}))
    put(DB, "may not do that")
    equal(kept(s), [])
    # The user hears once who can read it.
    register(home, lab=s, told=False)
    t = vault(home, "save", "password", "--to", "lab", "--target", "anna@web1").expect("so that its server can read it").expect("(yes/no): ").send("no\r")
    t.expect("Nothing was saved").end(1)
    t = vault(home, "save", "password", "x", "--to", "lab", "--target", "anna@web1").expect("(yes/no): ").send("yes\r").expect("The password: ").send("z\r").expect("again: ").send("z\r")
    saved(unlock(t, s, "lab"), "lab", s)
    has(settings(home, "vaults.toml"), "server_can_read_ack = true")


@case
def keys_go_into_a_vault():
    for make in KINDS:
        s, home = make(), new_home(key=None)
        register(home, lab=s)
        # A plain one.
        shutil.copy(dir / "user-ed25519", home / "deploy")
        t = vault(home, "save", "key", "~/deploy", "--target", "deploy@web1", "--target", "deploy@web2:2222").expect("The key: ssh-ed25519 SHA256:")
        unlock(t, s, "lab").expect("Name in the vault [").expect("]: ").send("\r")
        id = saved(t, "lab", s)
        name, value, targets = kept(s)[0]
        equal((value, targets), ((dir / "user-ed25519").read_text(), ["ssh://deploy@web1:22", "ssh://deploy@web2:2222"]))
        equal(name.startswith("SSH_KEY_DEPLOY_WEB1_22_") if is_infisical(s) else name == "ssh key deploy@web1:22", True, name)
        equal((home / "deploy").read_text(), value)
        hosts = settings(home, "hosts.toml")
        equal((hosts.count(f'credential = "{id}"'), hosts.count("[host.")), (2, 2), hosts)
        # One with a passphrase: only Infisical takes it as it is.
        t = vault(home, "save", "key", dir / "user-ed25519-locked", "--target", "deploy@web1", "--name", "locked").expect("Enter passphrase for key").expect(": ").send("wrong\r").expect("Bad passphrase").expect(": ").send("secret words\r")
        unlock(t, s, "lab").expect("came back from there as it was").expect("deploy@web1:22 has a key in the vault").expect("(yes/no): ").send("yes\r")
        id = re.search(r"\n((infisical|vaultwarden|ksm)://\S+)", stays(t).end(0))[1]
        value, want = kept(s)[1][1], (dir / "user-ed25519-locked").read_text()
        if scheme(s) != "vaultwarden":
            equal(value, want)
        else:
            equal(public_of(value)[:2], (dir / "user-ed25519-locked.pub").read_text().split()[:2])
        equal(settings(home, "hosts.toml").count(id), 1)
        # An old format, and things that are no keys.
        t = vault(home, "save", "key", dir / "user-rsa-pem", "--target", "deploy@web3")
        if scheme(s) != "vaultwarden":
            unlock(t, s, "lab").expect("Name in the vault").expect(": ").send("\r")
            saved(t, "lab", s)
        else:
            t.expect("ssh-keygen -p -f").end(1)
        for f, why in ((dir / "user-ed25519.pub", "This is the public half"), (dir / "nothing", "There is no file"), (dir / "banner", "no private key"), (dir, "cannot read")):
            has(vault(home, "save", "key", f).end(1), why)
        # A new one.
        before = len(kept(s))
        t = vault(home, "keygen", "deploy", "--to", "lab", "--target", "deploy@web9").expect("The new key: ssh-ed25519")
        unlock(t, s, "lab").expect("came back from there as it was").expect("bssh uses it for deploy@web9:22 from now on").expect("authorized_keys")
        text = t.end(0)
        line = re.search(r"^ssh-ed25519 \S+ deploy$", text, re.M)[0].split()
        equal(public_of(kept(s)[before][1]), line)
        equal([f.name for f in (home / ".ssh").iterdir()], ["config"])


# --- the login ---


def offer(home, port, *more):
    return with_password(login(home, port, *more)).expect(ASKS).send("yes\r")


def one_reading(s):
    """The requests for that. Keeper has no login of its own."""
    return ["POST"] if scheme(s) == "ksm" else ["POST", "GET"]


def in_vault(home, s, port, name="lab"):
    """The new key is in the vault, for this login, and nowhere else."""
    (title, value, targets), = kept(s)
    equal(targets, [f"ssh://{me}@{HOST}:{port}"])
    has(settings(home, "hosts.toml"), f'address = "{HOST}"', f"port = {port}", f'user = "{me}"', 'auth = "key"', f'credential = "{scheme(s)}://{name}/')
    equal([f.name for f in (home / ".ssh").iterdir() if f.name.startswith("id_")], [])
    body = "".join(value.split("\n")[1:-2])
    for f in home.rglob("*"):
        if f.is_file():
            equal(body[80:160] in f.read_text(errors="replace"), False, f)
    return public_of(value)


@case
def a_new_key_goes_into_a_vault():
    for make in KINDS + MORE[:1]:
        s, there = make(), account()
        port, log = native("flags=6")
        plain, _ = ordinary(there)
        for p in (port, plain):
            home = register(new_home([p], key=None), lab=s)
            t = offer(home, p).expect("Where should it be kept?").expect('1  the vault "lab"').expect("2  a file in ~/.ssh").expect("[lab]: ").send("\r")
            unlock(t, s, "lab").expect('The new key is in the vault "lab", and came back from there as it was.').expect("The key works")
            if p == port:
                t.expect('only the key in the vault "lab"')
            text = at_work(t)
            clean(text)
            equal([x for x in SECRETS if x in text], [])
            public = in_vault(home, s, p)
            equal(public[2], f"{me}@{HOST}", "the comment")
            equal(public[1] in (log.read_text() if p == port else lines(there)), True)
            # The next login takes it from there.
            asked = len(s.asked)
            t = login(home, p)
            unlock(t, s, "lab").expect("$ ").send("exit 3\r")
            equal("'s password: " in t.end(3), False)  # The word alone is in what bssh says while a slow computer makes the key of a vault.
            equal([a[0] for a in s.asked[asked:]], one_reading(s))
            # Another login does not ask the vault for anything.
            asked = len(s.asked)
            t = login(home, p, "-l", "somebody").expect("assword: ").send("\x03")
            t.end()
            equal(len(s.asked), asked)
            # In a script nobody can type the login of the vault.
            out, err, code = run(home, "-p", p, "-oBatchMode=yes", HOST, "echo in")
            equal((out, code), ("", 255))
            has(err, "has to be typed, and nobody can be asked now")
            (s.secrets if is_infisical(s) else s.items).clear()


@case
def the_vault_is_not_there():
    """A clear sentence, and the other ways to log in go on."""
    s = infisical()
    port, _ = native("flags=6")
    home = register(new_home([port], key=None), lab=s)
    at_work(unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("The key works"))
    # Nobody answers, the key is gone, the vault is not registered any more, the file is broken.
    t = login(home, port).expect("client secret").expect(": ").send("wrong\r").expect("Invalid credentials").expect(": ").send("\r").expect("goes on without the key").expect("assword: ")
    at_work(t.send(f"{PASSWORD}\r").expect(ASKS).send("no\r").expect(KEEP).send("\r"))
    secrets = dict(s.secrets)
    s.secrets.clear()
    t = unlock(login(home, port), s, "lab").expect("goes on without the key").expect("There is no").expect("assword: ")
    at_work(t.send(f"{PASSWORD}\r").expect(ASKS).send("no\r").expect(KEEP).send("\r"))
    s.secrets.update({k: {**v, "value": "no key"} for k, v in secrets.items()})
    unlock(login(home, port), s, "lab").expect("bssh cannot read the key").expect("assword: ").send("\x04").end()
    s.secrets.update(secrets)
    s.close()
    t = unlock(login(home, port), s, "lab").expect("goes on without the key").expect(f"127.0.0.1:{s.port}").expect("assword: ")
    at_work(t.send(f"{PASSWORD}\r").expect(ASKS).send("no\r").expect(KEEP).send("\r"))
    file = home / OWN / "vaults.toml"
    text = file.read_text()
    file.write_text(text + "\npassword = 1\n")
    login(home, port).expect('bssh does not know "password"').expect("assword: ").send("\x04").end()
    file.unlink()
    login(home, port).expect('There is no vault with the name "lab"').expect("assword: ").send("\x04").end()
    file.write_text(text)
    file.chmod(0o600)
    hosts = home / OWN / "hosts.toml"
    hosts.write_text(hosts.read_text() + "[host.x\n")
    login(home, port).expect("hosts.toml line").expect("assword: ").send("\x04").end()


@case
def the_vault_does_not_take_the_new_key():
    s = infisical()
    port, log = native("flags=6")
    home = register(new_home([port], key=None), lab=s)
    s.trick("POST /api/v4/secrets", vs.answer(403, {"message": "You are not allowed to create"}), 2)
    t = unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("The new key is not in the vault").expect("may not do that")
    # The server has heard nothing yet. A file is still possible.
    equal(log.exists(), False)
    t.expect("Where should it be kept?").expect(": ").send("2\r").expect("Passphrase for the new key").expect(": ").send("\r").expect("The new key is in").expect("The key works")
    at_work(t)
    equal((kept(s), settings(home, "hosts.toml")), ([], None))
    # It arrives in another form: it is taken out again, and the login goes on with the password.
    s = infisical()
    port, log = native("flags=6")
    home = register(new_home([port], key=None), lab=s)
    s.trick("POST /api/v4/secrets", lambda server, t, *r: (s.answer(*r), [v.update(value=v["value"][:-40] + "\n") for v in s.secrets.values()], t.sendall(vs.answer(200 if s.secrets else 404, {"secret": {}, "message": "Folder with path '/ssh' not found"}))))
    t = unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("It was taken out of the vault again.").expect("gives back something else").expect("Where should it be kept?").expect(": ").send("\x04")
    at_work(t.expect("The login with your password goes on.").expect(KEEP).send("\r"))
    equal((kept(s), settings(home, "hosts.toml"), log.exists()), ([], None, False))


@case
def the_server_does_not_take_the_key():
    """Then nothing stays in the vault, and what was there before counts again."""
    for make in KINDS:
        s = make()
        port, _ = native("flags=6", "register=3")
        home = register(new_home([port], key=None), lab=s)
        t = unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("does not let this login add a key").expect("The new key is not needed.").expect("It was taken out of the vault again.").expect("goes on")
        at_work(t.expect(KEEP).send("\r"))
        equal(kept(s), [])
        equal(settings(home, "hosts.toml"), None)
        # The key that the login had before.
        old = f'version = 1\n# mine\n[host.web]\naddress = "{HOST}"\nport = {port}\nuser = "{me}"\nauth = "key"\ncredential = "infisical://gone/p/e/K"\n'
        put(home, "hosts.toml", old)
        t = login(home, port).expect('There is no vault with the name "gone"')
        t = unlock(with_password(t).expect(ASKS).send("yes\r").expect("Which one?").expect("[new]: ").send("\r").expect("[lab]: ").send("\r"), s, "lab").expect("It was taken out of the vault again.")
        at_work(t.expect(KEEP).send("\r"))
        equal((kept(s), settings(home, "hosts.toml")), ([], old))
    # Whatever else was there comes back as well, letter by letter.
    s, entry = infisical(), f'[host.web]\r\naddress = "{HOST}"\r\nport = {port}\r\nuser = "{me}"\r\n'
    for old in ("\ufeff# mine\r\n", "version = 1\n\n[host.other]\naddress = \"web9\"\n", f"\ufeffversion = 1\r\n{entry}auth =  'password'  # the one on paper\r\ntag = [ \"a\" ]\r\n",
        f'version = 1\r\n{entry}credential = "prompt"', f"version = 1\r\n{entry}"):
        port, _ = native("flags=6", "register=3")
        old = re.sub(r"port = \d+", f"port = {port}", old)
        home = register(new_home([port], key=None), lab=s)
        put(home, "hosts.toml", old)
        t = unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("It was taken out of the vault again.")
        at_work(t.expect(KEEP).send("\r"))
        equal((kept(s), (home / OWN / "hosts.toml").read_bytes()), ([], old.encode()))
    # The connection ends in the middle: the vault is asked all the same.
    port, _ = native("flags=6", "register=cut")
    s = infisical()
    home = register(new_home([port], key=None), lab=s)
    t = unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("Nobody can tell whether", 30)
    t.end(255)
    # The server may have it.
    in_vault(home, s, port)


def alive():
    """How many times bssh has answered servers that ask whether it is there."""
    return sum(f.read_text(errors="replace").count("the client is alive") for f in dir.glob("plain*.log"))


@case
def an_account_with_argon2id():
    """Its key needs much memory, and time, in which the connection to the server has to live on."""
    s, home = vaultwarden(version="1.38.0", rounds=3, argon=(64, 4)), new_home(key=None)
    t = add(home, s)
    unlock(t, s, "lab", password="not the right one").expect("The master password of \"lab\" is not right", 30)
    unlock(t, s, "lab").expect("The login works, and so does reading", 30).expect('The vault "lab" is registered.').end(0)
    s = vaultwarden(rounds=10, argon=(64, 4))
    port, _ = ordinary(account(), "alive=always")
    home = register(new_home([port], key=None), lab=s)
    t = offer(home, port).expect("[lab]: ").send("\r")
    before, start = alive(), time.time()
    unlock(t, s, "lab").expect("came back from there as it was", 60)
    if time.time() - start > 2:  # Which a fast computer may not need.
        equal((alive() - before > 1, "This takes a moment." in t.out.decode()), (True, True), "the connection lives on")
    clean(at_work(t.expect("The key works")))
    in_vault(home, s, port)
    unlock(login(home, port), s, "lab").expect("$ ", 60).send("exit 3\r").end(3)


@case
def a_configuration_of_openssl():
    """The file that OPENSSL_CONF names can have code loaded, so bssh does not read it."""
    home, s = new_home(key=None), vaultwarden()
    register(home, lab=s)
    port, _ = native("flags=6")
    (home / ".ssh/known_hosts").write_text(line_for(port))
    conf, mark = home / "openssl.cnf", home / "loaded"
    if WINDOWS:
        module, env = "C:/nothing/there.dll", {"OPENSSL_CONF": f"{os.environ['FAR_THERE']}/{dir.name}/{home.name}/openssl.cnf"}
    else:
        module, env = home / "module.so", {"OPENSSL_CONF": str(conf)}
        (home / "module.c").write_text(f'#include <stdio.h>\n__attribute__((constructor)) static void hello(void) {{ FILE *f = fopen("{mark}", "a"); if (f) fclose(f); }}\n')
        sh("cc", "-shared", "-fPIC", "-o", module, home / "module.c")
    # With this first line it is an error, too, if the module does not work.
    conf.write_text(f"config_diagnostics = 1\nopenssl_conf = start\n[start]\nproviders = all\n[all]\nit = it\n[it]\nmodule = {module}\nactivate = 1\n")
    if not WINDOWS:
        subprocess.run(["openssl", "rand", "1"], env={**os.environ, **env}, capture_output=True)
        equal(mark.exists(), True, "the module works")
        mark.unlink()
    t = vault(home, "keygen", "deploy", "--to", "lab", "--target", "deploy@web9", env=env).expect("The new key: ssh-ed25519")
    unlock(t, s, "lab").expect("came back from there as it was").end(0)
    unlock(vault(home, "test", "lab", env=env), s, "lab").expect("lab: the certificate, the login and reading are fine").end(0)
    at_work(unlock(with_password(login(home, port, env=env)).expect(ASKS).send("yes\r").expect("[lab]: ").send("\r"), s, "lab").expect("The key works"))
    equal((mark.exists(), len(kept(s))), (False, 2))


@case
def files_that_notepad_has_written():
    """They begin with a byte order mark. bssh writes into them, and can read them afterwards."""
    s, home = vaultwarden(), new_home(key=None)
    port, _ = native("flags=6")
    (home / ".ssh/known_hosts").write_text(line_for(port))
    own = register(home, lab=s) / OWN
    for f in ("vaults.toml", "hosts.toml"):
        put(home, f, "\ufeff# Größe\r\n")
    unlock(add(home, s), s, "lab").expect('The vault "lab" is registered.').end(0)
    has(run(home, "vault", "list")[0], "\nlab ", s.url)
    at_work(unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab").expect("The key works"))
    unlock(login(home, port), s, "lab").expect("$ ").send("exit 3\r").end(3)
    for f in ("vaults.toml", "hosts.toml"):
        text = (own / f).read_bytes().decode()
        equal((text.startswith("\ufeffversion = 1"), text.count("\ufeff"), "# Größe\r\n" in text), (True, 1, True), text)


@case
def odd_addresses():
    s, home = infisical(), new_home(key=None)
    register(home, lab=s)
    port, _ = native("flags=6")
    (home / ".ssh/known_hosts").write_text(line_for(port))
    # Letters that take more than one byte.
    for x in ("anna@[::1]é", "é@[::1é]:22", "anna@é:é", "é", "https://é:1é", "anna@[::1]:é"):
        text = vault(home, "save", "password", "--to", "lab", "--target", x).send("\x03").end()
        equal(("trap" in text.lower() or "internal" in text, s.asked), (False, []), text)
    for id in ("file:///é", "file:///éa:b", "é:/", "lab://é", "vaultwarden://é/é"):
        put(home, "hosts.toml", f'version = 1\n[host.web]\naddress = "{HOST}"\nport = {port}\nuser = "{me}"\ncredential = "{id}"\n')
        login(home, port).expect("assword: ").send("\x04").end(255)
    (home / OWN / "hosts.toml").unlink()
    # A key in a vault is used only where hosts.toml says so.
    for args in (("-i", "infisical://lab/project-1/prod/ssh/A"), ("-oIdentityFile=vaultwarden://lab/x",)):
        login(home, port, *args).expect(f"{args[-1].split('=')[-1]}: bssh uses a key in a vault only for the logins that it was saved for").expect("assword: ").send("\x04").end(255)
    equal(s.asked, [])


@case
def a_key_with_a_passphrase_and_one_of_two_vaults():
    s, other = infisical(), vaultwarden()
    there = account()
    port, _ = ordinary(there, authorized=dir / "authorized")
    home = register(new_home([port], key=None), lab=s, other=other)
    t = vault(home, "save", "key", dir / "user-ed25519-locked", "--target", f"{me}@{HOST}:{port}", "--name", "x", "--to", "lab").expect("Enter passphrase").expect(": ").send("secret words\r")
    saved(unlock(t, s, "lab"), "lab", s)
    t = unlock(login(home, port), s, "lab").expect(f'in the vault "lab": ').send("no\r").expect("Bad passphrase, try again: ").send("secret words\r")
    at_work(t)
    # Without a favourite Enter chooses nothing.
    port, _ = native("flags=6")
    home = register(new_home([port], key=None), lab=s, other=other)
    t = offer(home, port).expect("3  a file in ~/.ssh").expect(": ").send("\r").expect("Please type a number from 1 to 3, or a name: ").send("other\r")
    at_work(unlock(t, other, "other").expect("The key works"))
    in_vault(home, other, port, "other")


@case
def a_key_from_a_vault_and_a_second_factor():
    """The vault is asked once per login, and not again when the code is due."""
    for make in KINDS:
        s, store = make(), pathlib.Path(tempfile.mkdtemp(dir=dir, prefix="mfa-"))
        port, _ = real_server(f"Mfa required\nMfaStore {store}\n")
        conf = next(f for f in dir.glob("real*.conf") if f"Port {port}\n" in f.read_text())
        home = register(new_home([port], key=None), lab=s)
        t = vault(home, "save", "key", dir / "user-ed25519", "--target", f"{me}@{HOST}:{port}", "--name", "mine").expect("The key: ssh-ed25519")
        saved(unlock(t, s, "lab"), "lab", s)
        ticket = re.search(r"\n    ([A-Z2-7-]{19})\n", sh(real, "-f", conf, "mfa", "ticket", me))[1]

        def code():
            seed = bytes.fromhex(re.search(r"(?m)^seed (\S+)$", (store / str(os.getuid())).read_text())[1])
            b = hmac.new(seed, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
            return "%06d" % ((struct.unpack(">I", b[(at := b[19] & 15):at + 4])[0] & 0x7FFFFFFF) % 1000000)

        # Without a terminal for the login of the vault there is no key, and no way in.
        equal(run(home, "-p", port, "-oBatchMode=yes", f"{me}@{HOST}", "echo in")[::2], ("", 255))
        asked = len(s.asked)
        t = unlock(Terminal(home, "-p", port, f"{me}@{HOST}", size=(60, 100)), s, "lab").expect("Verification code: ").send(ticket + "\r")
        seed = base64.b32decode(re.search(r"[?&]secret=([A-Z2-7]{32})", re.sub(r"\s", "", t.expect("The first code that the app shows:").out.decode()))[1])
        b = hmac.new(seed, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
        t.send("%06d\r" % ((struct.unpack(">I", b[(at := b[19] & 15):at + 4])[0] & 0x7FFFFFFF) % 1000000))
        t.expect("type the name of a new file for them:").send("\r").expect("The second factor is set up").expect("$ ").send("exit 3\r").end(3)
        equal([a[0] for a in s.asked[asked:]], one_reading(s))
        # The codes of this time step are good again.
        f = store / str(os.getuid())
        f.write_text(re.sub(r"(?m)^used .*$", "used 0", f.read_text()))
        asked = len(s.asked)
        t = unlock(Terminal(home, "-p", port, f"{me}@{HOST}"), s, "lab").expect("Verification code: ").send(code() + "\r").expect("$ ").send("exit 4\r")
        t.end(4)
        equal([a[0] for a in s.asked[asked:]], one_reading(s))


@case
def nothing_secret_is_left_behind():
    """In the memory of the client after the login, and in what -v says."""
    for s in (infisical(), vaultwarden(), vaultwarden(rounds=2, argon=(16, 2))):
        port, _ = native("flags=6")
        home = register(new_home([port], key=None), lab=s)
        t = unlock(offer(home, port).expect("[lab]: ").send("\r"), s, "lab")
        at_work(t.expect("The key works"))
        text = kept(s)[0][1]
        data = base64.b64decode("".join(text.split("\n")[1:-2]))
        pub = base64.b64decode(public_of(text)[1])[-32:]
        seed = data[data.rindex(pub) - 32:data.rindex(pub)]
        find = {"client": s.secret.encode(), "seed": seed, "text": text.split("\n")[3].encode()}
        t = Terminal(home, "-v", "-p", port, HOST, f"echo in; cat # {CONTROL}", env=searching(home))
        unlock(t, s, "lab").expect("in\r\n")
        find["token"] = next(a for a in reversed(s.asked) if "authorization" in a[2])[2]["authorization"].removeprefix("Bearer ").encode()
        if not is_infisical(s):
            k = s.master()
            find |= {"master": s.password.encode(), "key": k, "stretched": vs.halves(k)[:32], "account": s.key[:32], "item": vs.unseal(next(iter(s.items.values()))["key"], s.key)[:32]}
        found = search(t, home, find)
        equal(found, {"control"}, type(s).__name__ + str(getattr(s, "argon", "")))
        said = t.send("\x03").end()
        equal([l for l, x in find.items() if x.decode("latin-1") in said or x.hex() in said], [])


# --- the keychain ---


keyrings = {}  # Their processes.


def own_keychain(home, locked=False):
    """A gnome-keyring of this script's own, on a bus of its own that starts nothing by itself. Returns the environment that leads there."""
    place = pathlib.Path(tempfile.mkdtemp(dir=dir, prefix="bus-"))
    bus = f"unix:path={place}/bus"
    (place / "bus.xml").write_text(f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>{bus}</listen><policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>""")
    env = {"PATH": os.environ["PATH"], "HOME": str(place), "XDG_RUNTIME_DIR": str(place), "XDG_DATA_HOME": str(place), "DBUS_SESSION_BUS_ADDRESS": bus}
    started.append(subprocess.Popen(["dbus-daemon", "--nofork", "--config-file", place / "bus.xml"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait_for((place / "bus").exists, "the bus")

    def daemon(*args):
        p = subprocess.Popen(["gnome-keyring-daemon", "--foreground", "--components=secrets", *args], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        started.append(p)
        if args:
            p.stdin.write(b"nobody needs this one")
        p.stdin.close()
        p.stdout.readline()  # It says where it is when it is there.
        return p
    p = daemon("--unlock")
    if locked:
        p.terminate()
        p.wait()
        p = daemon()
    keyrings[bus] = p
    return {"DBUS_SESSION_BUS_ADDRESS": bus, "BSSH_TEST_KEYCHAIN": bus, "XDG_RUNTIME_DIR": str(place), "XDG_DATA_HOME": str(place)}


@case
def a_login_in_the_keychain():
    if WINDOWS:
        env, home = {"BSSH_TEST_KEYCHAIN": "yes"}, new_home(key=None)
    elif not all(map(shutil.which, ("dbus-daemon", "gnome-keyring-daemon"))):
        return print("skip a login in the keychain: there is no gnome-keyring here")
    else:
        home = new_home(key=None)
        env = own_keychain(home)
    for name, s in (("lab" + uuid4()[:8], infisical()), ("home" + uuid4()[:8], vaultwarden())):
        def there(*args):
            return Terminal(home, *args, env=env)
        entries = [f"{name}/client-secret"] + ([] if is_infisical(s) else [f"{name}/master-password"])
        t = add_in(there("vault", "add"), s, name)
        t = unlock(t, s, name).expect("reading.")
        if WINDOWS:
            # It may have come together with the text before it.
            wait_for(lambda: re.search(rb"There is no keychain|Keep this login", t.out) or (t.more(0.1) and None), "what the keychain says")
            if b"There is no keychain" in t.out:
                t.end(0)
                return print("skip a login in the keychain: a login over the network, as this one with sshd, has no Credential Manager")
        t.expect("Keep this login in the keychain of this computer?")
        if not is_infisical(s):
            t.expect("the master password for everything")
        t.expect("(yes/no) [yes] ").send("\r").expect("is registered").end(0)
        toml = settings(home, "vaults.toml")
        has(toml, 'login = "keychain"')
        equal([x for x in SECRETS if x in toml], [])
        there("vault", "test", name).expect("are fine").end(0)
        # A login with a key from there asks nothing at all.
        port, _ = native("flags=6")
        (home / ".ssh/known_hosts").write_text(line_for(port))
        t = Terminal(home, "-p", port, HOST, env=env).expect("assword: ").send(f"{PASSWORD}\r").expect(ASKS).send("yes\r").expect("name of a vault").expect(": ").send(f"{name}\r")
        if is_infisical(s):
            t.expect("so that its server can read it").expect("(yes/no): ").send("yes\r")
        at_work(t.expect("The key works"))
        equal(run(home, "-p", port, "-oBatchMode=yes", HOST, "echo in", env=env), ("in\n", "", 0))
        # Somebody has changed it in the vault.
        s.secret = "a token that nobody may see"
        t = there("vault", "test", name).expect("in the keychain does not work any more")
        unlock(t, s, name).expect("Keep this login in the keychain?").expect("[yes] ").send("\r").expect("are fine").end(0)
        there("vault", "test", name).expect("are fine").end(0)
        there("vault", "remove", name).expect("and its login from the keychain?").expect("(yes/no): ").send("yes\r").expect("not registered any more").end(0)
        f = home / OWN / "vaults.toml"
        f.write_text(toml)
        t = there("vault", "test", name).expect("The keychain does not give the login")
        t.expect(": ").send("\r").end(1)
        f.unlink()
        # Without the word of the test, bssh stays away from any keychain.
        if not WINDOWS:
            t = Terminal(home, "vault", "test", name, env={"DBUS_SESSION_BUS_ADDRESS": env["DBUS_SESSION_BUS_ADDRESS"]})
            t.end(1)


@case
def a_keychain_that_stays_locked():
    if WINDOWS or not all(map(shutil.which, ("dbus-daemon", "gnome-keyring-daemon"))):
        return
    s, home = infisical(), new_home(key=None)
    env = own_keychain(home, locked=True)
    t = unlock(add_in(Terminal(home, "vault", "add", env=env), s, "lab"), s, "lab").expect("Keep this login").expect("[yes] ").send("\r")
    t.expect("The keychain does not take it, so bssh asks for this login each time.").expect("is registered").end(0)
    has(settings(home, "vaults.toml"), 'login = "prompt"')


if __name__ == "__main__":
    main(lambda: vs.certificates(dir / "certs"))
