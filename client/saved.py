#!/usr/bin/env python3
"""What people have already, and passwords in vaults (docs/vaults.md sections 4, 7.5, 7.7 and 10): KeePass files, keys that go from files into a
vault, and the password of a login: client/saved.py [PATTERN]. client/vault.py has everything else about vaults, and its helpers are used here."""
from vault import *

sys.path.insert(0, str(root / "vault/kdbx/testdata"))
import make_files as kdbx

cases.clear()
KDBX, TYPED = "the password of a KeePass file", "typed for another server"
SECRETS += [KDBX, TYPED]
KEY_NO = "no\r"
SENT = "Send the saved password to this server? (yes/no): "


no_escapes = clean


def unpainted(text):
    """The console of Windows breaks long lines itself and paints the last letter again, and moves its cursor as it likes."""
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", re.sub(r"(.)\n\x1b\[\d+;\d+H\1", r"\1", text)) if WINDOWS else text


def clean(text):
    no_escapes(unpainted(text))


def new_key(name, passphrase="", comment="bssh test"):
    """A key that is in no other test. Returns its file."""
    f = dir / f"{name}-{uuid4()}"
    sh("ssh-keygen", "-q", "-ted25519", "-N", passphrase, "-C", comment, "-f", f)
    return f


def keepass(home, name="mine", entries=lambda x: "", register=True, **more):
    """A KeePass file in this home, and its entry in vaults.toml. `entries` gets an Xml of make_files.py."""
    def content():
        x = kdbx.Xml()
        body = entries(x)
        return x, kdbx.document(kdbx.group(b"\1" * 16, "Root", body))

    f = home / f"{name}.kdbx"
    kdbx.write(str(f)[:-5], content=content, **{"password": KDBX, **more})
    f.chmod(0o600)
    if register:
        own = home / OWN / "vaults.toml"
        put_in(home, "vaults.toml", (own.read_text() if own.exists() else "version = 1\n") + f'\n[vault.{name}]\ntype = "kdbx"\npath = "{there(f)}"\nlogin = "prompt"\n')
    return f


def put_in(home, name, text):
    for d in (home / OWN, (home / OWN).parent):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
    put(home, name, text)


def there(f):
    return f"{os.environ['FAR_THERE']}/{dir.name}/{f.relative_to(dir)}" if WINDOWS else str(f)


def open_file(t, name="mine", password=KDBX):
    return t.expect(f'database password of the vault "{name}"').expect(": ").send(f"{password}\r")


def print_of(name="ed25519"):
    return sh("ssh-keygen", "-l", "-f", dir / f"host-{name}.pub").split()[1]


def is_noted(home, what, id, prints=None):
    """What hosts.toml says about the one login in it."""
    text = settings(home, "hosts.toml")
    has(text, f'{what} = "{id}"')
    if prints is not None:
        equal(re.findall(r"(?m)^secret_host_keys = (.*)$", text), [json.dumps(prints)] if prints else [], text)


# --- KeePass ---


@case
def a_keepass_file():
    home, key = new_home(key=None), new_key("one", "secret words")
    f = keepass(home, register=False, kdf=kdbx.ARGON2ID, entries=lambda x: x.entry(1, "web \x1b[31m", "deploy", "secret words", "ssh://web1:2222", files=[("id_ed25519", key.read_bytes())])
        + x.entry(2, "db", "admin", DB, "ssh://db1", more=[("KP2A_URL", "ssh://db2")]) + x.entry(3, "shop", "me", DB, "https://shop.example.com") + x.entry(4, "nobody", "", DB, "ssh://web4"))
    before = f.read_bytes()
    t = vault(home, "add").expect("The number: ").send("3\r").expect("A short name for it: ").send("mine\r").expect("with its whole path: ").send("mine.kdbx\r").expect("The file: ")
    t.send(f"{there(dir)}/nothing.kdbx\r").expect("is not there").expect("The file: ").send(f"{there(f)}\r")
    open_file(t, password="not the right one").expect("The password does not open this KeePass file")
    clean(open_file(t).expect("The password is right.").expect('The vault "mine" is registered.').end(0))
    has(settings(home, "vaults.toml"), '[vault.mine]\ntype = "kdbx"\npath = "', 'login = "prompt"')
    equal(run(home, "vault", "list")[0].split("\n")[1].split()[:3], ["mine", "kdbx", "prompt"])
    open_file(vault(home, "test", "mine")).expect("mine: ").end(0)
    # Only for reading.
    has(vault(home, "save", "password", "--to", "mine", "--target", "a@b").end(1), "bssh only reads")
    has(vault(home, "save", "password", "--target", "a@b").end(1), "")
    has(vault(home, "favourite", "mine").end(1), "KeePass")
    # What is in it for logins.
    t = open_file(vault(home, "link", "mine")).expect("nobody: The entry does not say for which user it is.").expect("1  web ?[31m  (SSH key for deploy@web1:2222)").expect("2  db  (password for admin@db1:22, admin@db2:22)")
    t.expect("Which ones should bssh use?").expect(": ").send("3\r").expect("Please type numbers from 1 to 2").expect(": ").send("2 1\r")
    text = t.expect("bssh uses it for admin@db1:22 from now on. Before it sends it for the first time").expect("bssh uses it for deploy@web1:2222 from now on.").end(0)
    clean(text)
    equal("shop" in text, False)
    equal([x for x in SECRETS if x in text], [])
    has(settings(home, "hosts.toml"), 'user = "deploy"\nauth = "key"\ncredential = "kdbx://mine/uuid/01010101010101010101010101010101"', 'user = "admin"\nauth = "password"\ncredential = "kdbx://mine/uuid/02020202020202020202020202020202"')
    equal(f.read_bytes(), before)
    vault(home, "remove", "mine").expect("(yes/no): ").send("yes\r").end(0)
    equal((f.read_bytes(), settings(home, "vaults.toml")), (before, "version = 1\n"))


@case
def logins_with_keepass():
    """A key that needs its passphrase, which is in the entry, and a password."""
    home, key = new_home(key=None), new_key("two", "secret words")
    port, _ = with_key(key)
    simple, _ = native()
    (home / ".ssh/known_hosts").write_text(line_for(port) + line_for(simple))
    f = keepass(home, kdf=kdbx.ARGON2ID, rounds=2, kib=20000, entries=lambda x: x.entry(1, "a", me, "secret words", f"ssh://{HOST}:{port}", files=[("id_ed25519", key.read_bytes())]) + x.entry(2, "b", me, PASSWORD, f"ssh://{HOST}:{simple}"))
    open_file(vault(home, "link", "mine")).expect("Which ones").expect(": ").send("all\r").end(0)
    text = at_work(open_file(login(home, port)))
    equal(("assphrase" in text, "'s password" in text), (False, False), text)
    t = open_file(login(home, simple).expect("bssh has not sent the saved password").expect(f"Host key now: {print_of()}").expect(SENT).send("yes\r"))
    text = at_work(t)
    equal("'s password" in text, False, text)
    clean(text)
    is_noted(home, "credential", "kdbx://mine/uuid/02020202020202020202020202020202")
    has(settings(home, "hosts.toml"), f'secret_host_keys = ["{print_of()}"]')
    # From now on without that question.
    equal(SENT in at_work(open_file(login(home, simple))), False)
    # The file is gone, or the password is wrong: the other ways go on.
    at_work(with_password(open_file(login(home, simple), password="x").expect("does not open this KeePass file").expect(": ").send("\r").expect("goes on without the saved password")))
    f.unlink()
    at_work(with_password(login(home, simple).expect("goes on without the saved password").expect("is not there")))


def with_key(key):
    """A server that takes this key."""
    allowed = dir / f"allowed-{uuid4()}"
    allowed.write_text(sh("ssh-keygen", "-y", "-P", "secret words", "-f", key) + "\n")
    return ordinary(account(), authorized=allowed)


# --- keys in files ---


def ssh_dir(home):
    """Every kind of file that a scan can meet. Returns the texts of the three keys that it offers."""
    ssh, texts = home / ".ssh", {}
    for name, source in (("id_ed25519", new_key("scan")), ("work", new_key("scan")), (f"id_ed25519_ben@web7_2200", new_key("scan"))):
        (ssh / name).write_text(texts.setdefault(name, source.read_text()))
        shutil.copy(f"{source}.pub", ssh / f"{name}.pub")
    (ssh / "locked").write_text(new_key("scan", "secret words").read_text())
    (ssh / "putty.ppk").write_text("PuTTY-User-Key-File-3: ssh-ed25519\n")
    (ssh / "notes").write_text("nothing\n")
    (ssh / "sub").mkdir()
    (ssh / "sub/deep").write_text(new_key("scan").read_text())
    if not WINDOWS:
        (ssh / "link").symlink_to(ssh / "sub/deep")
    (ssh / "config").write_text("HashKnownHosts no\nHost web1\n  HostName web1.example.com\n  User anna\n  Port 2222\n  IdentityFile ~/.ssh/work\nHost db*\n  IdentityFile ~/.ssh/work\n")
    for f in ssh.iterdir():
        if f.is_file() and not f.is_symlink():
            f.chmod(0o600)
    if not WINDOWS:
        (ssh / "work").chmod(0o640)
    return texts


def in_windows(line):
    """What cmd says to this, in the VM where the files are."""
    return Terminal(new_home(key=None), env={"FAR_LINE": f'cmd /c "{line}"'}).end(0)


def change(f):
    """Somebody else writes to the file while bssh waits for an answer."""
    if WINDOWS:
        in_windows(f"echo.>> {there(f)}".replace("/", "\\"))
    else:
        with f.open("a") as out:
            out.write("\n")


def is_there(f):
    return "yes, it is" in in_windows("if exist " + there(f).replace("/", "\\") + " echo yes, it is") if WINDOWS else f.exists()


WARNS = "Deleting it does not make sure that the key is gone from this computer: an SSD, a file system with snapshots, a cloud folder or a backup may keep copies."


@case
def keys_go_from_files_into_a_vault():
    for make in (infisical, vaultwarden):
        s, home = make(), new_home(key=None)
        texts = ssh_dir(home)
        ssh = home / ".ssh"
        # Without a terminal, or without a vault, it is only a list.
        out, err, code = run(home, "vault", "scan")
        equal(([l.split()[1] for l in out.split("\n")[1:-1]], code), (sorted(texts), 0), out + err)
        has(err, "One more has a passphrase", "putty.ppk is a key of PuTTY", "bssh vault add")
        equal(("others on this computer may read it" in out, "deep" in out, "link" in out), (not WINDOWS, False, False), out)
        register(home, lab=s)
        t = vault(home, "scan").expect("Which ones should go into a vault?").expect(": ").send("4\r").expect("Please type numbers from 1 to 3").expect(": ").send("all\r")
        order = sorted(texts)
        logins = {"id_ed25519": None, "work": "ssh://anna@web1.example.com:2222", "id_ed25519_ben@web7_2200": "ssh://ben@web7:2200"}
        for name in order:
            t.expect(f".ssh/{name}:")
            if logins[name]:
                t.expect(f"It seems to be for {logins[name][6:]}. Is that right?").expect("[yes] ").send("\r")
            else:
                t.expect("For which login is it?").expect(": ").send("me@box1\r").expect("For another one as well?").expect(": ").send("\r")
            t.expect("The key: ssh-ed25519")
            if name == order[0]:  # Once for all of them.
                unlock(t, s, "lab")
            t.expect("Name in the vault").expect(": ").send("\r").expect("came back from there as it was").expect("The key is in the vault, and the file")
            begun = t.at
            t.expect(f"Delete ~/.ssh/{name}? (yes/no): ")
            equal(b"ssh, scp and git use this file" in t.out[begun:t.at], name in ("id_ed25519", "work"), name)
            # Only a clear yes deletes, and only what bssh has saved.
            if name == "work":
                t.send("yes\r").expect("is deleted.").expect("work.pub, is still there")
            elif name == "id_ed25519":
                t.send("\r").expect("stays as it is")
            else:
                change(ssh / name)
                t.send("yes\r").expect("was not deleted: it was changed meanwhile")
        text = unpainted(t.end(0))
        clean(text)
        equal(text.count(WARNS), 3)
        equal([n for n in order if is_there(ssh / n)], [n for n in order if n != "work"])
        equal(((ssh / "work.pub").exists(), (ssh / "id_ed25519").read_text()), (True, texts["id_ed25519"]))
        equal(sorted(v for _, v, _ in kept(s)), sorted(texts.values()))
        equal({t for _, _, all in kept(s) for t in all}, {"ssh://me@box1:22", "ssh://anna@web1.example.com:2222", "ssh://ben@web7:2200"})


@case
def a_file_that_is_not_deleted():
    s, home = infisical(), new_home(key=None)
    register(home, lab=s)

    def key_in(name):
        f = home / name
        f.write_text(new_key("stays").read_text())
        f.chmod(0o600)
        return f
    first = key_in("first")

    def save(f, name):
        return unlock(vault(home, "save", "key", f, "--target", "a@b", "--name", name), s, "lab").expect("came back from there as it was")
    # Not in a script, or when the vault gives back something else.
    s.trick("POST /api/v4/secrets", lambda server, t, *r: (s.answer(*r), [v.update(value=v["value"][:-40] + "\n") for v in s.secrets.values()], t.sendall(vs.answer(200 if s.secrets else 404, {"secret": {}, "message": "Folder with path '/ssh' not found"}))))
    t = vault(home, "save", "key", first, "--target", "a@b", "--name", "x")
    text = unlock(t, s, "lab").expect("What is in the vault now is not to be trusted. Take it out again?").expect(": ").send("yes\r").end(1)
    equal(("Delete " in text, first.exists()), (False, True), text)
    s.secrets.clear()
    s.tricks.clear()
    if not WINDOWS:
        # Another name for the same file, and a link to it.
        second = key_in("second")
        os.link(second, home / "other")
        has(save(second, "y").end(0), "does not offer to delete it: it has another name as well")
        third = key_in("third")
        (home / "way").symlink_to(third)
        text = save(home / "way", "z").expect("has a key in the vault").expect("(yes/no): ").send("yes\r").end(0)
        has(text, "does not offer to delete it: it is a link")
        equal((second.exists(), third.exists()), (True, True))


# --- passwords ---


@case
def a_password_is_kept():
    for make, server in ((infisical, native), (vaultwarden, native), (vaultwarden, lambda: ordinary(account())), (infisical, lambda: ordinary(account()))):
        s, (port, _) = make(), server()
        home = register(new_home([port], key=None), lab=s)

        def typed(answer):
            t = with_password(login(home, port))
            if server is not native:
                t.expect(ASKS).send("no\r")
            return t.expect(f"bssh can keep the password for {me}@[{HOST}]:{port} in the vault \"lab\"").expect(KEEP).send(answer)
        for no in ("\r", "no\r"):
            at_work(typed(no))
        equal((kept(s), settings(home, "hosts.toml")), ([], None))
        t = unlock(typed("yes\r"), s, "lab").expect('The password is in the vault "lab", and came back from there as it was.').expect(print_of())
        text = at_work(t)
        clean(text)
        equal([x for x in SECRETS if x in text], [])
        (name, value, targets), = kept(s)
        equal((value, targets), (PASSWORD, [f"ssh://{me}@{HOST}:{port}"]))
        id = f"infisical://lab/project-1/prod/ssh/{name}" if is_infisical(s) else f"vaultwarden://lab/{next(iter(s.items))}"
        is_noted(home, "credential", id, [print_of()])
        for f in home.rglob("*"):
            equal(f.is_file() and PASSWORD.encode() in f.read_bytes(), False, f)
        # The next login needs only the vault, asks nothing else, and is no login that somebody has typed.
        text = at_work(unlock(login(home, port), s, "lab"))
        equal(("'s password" in text, "yes/no" in text), (False, False), text)
        # Without a terminal only keys count, so nothing waits for the login of the vault, and the vault is not asked.
        asked = len(s.asked)
        for more in (("-oBatchMode=yes",),) if WINDOWS else (("-oBatchMode=yes",), ()):
            out, _, code = run(home, "-p", port, *more, HOST, "echo in")
            equal((out, code, len(s.asked)), ("", 255, asked))
    # Never.
    port, _ = native()
    home = register(new_home([port], key=None), lab=s)
    at_work(with_password(login(home, port)).expect(KEEP).send("never\r").expect("does not ask about").expect("bssh vault save password"))
    equal((home / OWN / "no_password_offer").read_text(), f"{me}@[{HOST}]:{port}\n")
    equal("yes/no" in at_work(with_password(login(home, port))), False)
    # Without a vault that takes something there is no such question.
    port, _ = native()
    home = new_home([port], key=None)
    keepass(home)
    equal("yes/no" in at_work(with_password(login(home, port))), False)


@case
def a_password_that_was_saved_by_hand():
    """`bssh vault save password` knows no server yet, so bssh shows the host key once."""
    s, (port, _) = vaultwarden(), native()
    home = register(new_home([port], key=None), lab=s)
    t = vault(home, "save", "password", "--target", f"{me}@{HOST}:{port}", "--name", "x").expect("The password: ").send(f"{PASSWORD}\r").expect("again: ").send(f"{PASSWORD}\r")
    unlock(t, s, "lab").expect("Before it sends it for the first time, it shows the server's host key and asks.").end(0)
    id = f"vaultwarden://lab/{next(iter(s.items))}"
    is_noted(home, "credential", id, [])
    asked = len(s.asked)
    at_work(with_password(login(home, port).expect(SENT).send("no\r").expect("The saved password was not sent.")))
    equal(len(s.asked), asked, "the vault was not asked")
    is_noted(home, "credential", id, [])
    at_work(unlock(login(home, port).expect(print_of()).expect(SENT).send("yes\r"), s, "lab"))
    is_noted(home, "credential", id, [print_of()])
    equal("yes/no" in at_work(unlock(login(home, port), s, "lab")), False)
    # With one key for all items the server could put another item's password in its place.
    item = s.items[next(iter(s.items))]
    s.items[item["id"]] = s.sealed_with_the_account(item)
    at_work(with_password(unlock(login(home, port), s, "lab").expect("has no key of its own").expect("It was not sent.")))


@case
def a_password_goes_to_no_other_server():
    s, (port, _), (other, log) = infisical(), native(), native()
    home = register(new_home([port, other], key=None), lab=s)
    at_work(unlock(with_password(login(home, port)).expect(KEEP).send("yes\r"), s, "lab"))
    # Somebody has changed the note on this computer: the vault says whom it is for.
    good = settings(home, "hosts.toml")
    put(home, "hosts.toml", good.replace(f"port = {port}", f"port = {other}"))
    t = unlock(login(home, other), s, "lab").expect(f"it is for ssh://{me}@{HOST}:{port}, and not for ssh://{me}@{HOST}:{other}. It was not sent").expect("'s password: ")
    t.send("\x04").end(255)
    # Another port, user or name is another login, and nobody asks the vault.
    put(home, "hosts.toml", good)
    asked = len(s.asked)
    login(home, other).expect("'s password: ").send("\x04").end(255)
    login(home, port, "-l", "somebody").expect("'s password: ").send("\x04").end(255)
    login(home, port, "-oHostName=localhost", f"-oHostKeyAlias=[{HOST}]:{port}").expect("'s password: ").send("\x04").end(255)
    equal(len(s.asked), asked)


@case
def another_host_key():
    """The user has let the connection pass, but the password goes only where it was before."""
    s, there_ = infisical(), account()
    ports = [plain_server(there_, k) for k in ("ed25519", "other")]
    now = [0]
    port, _ = relay(lambda n: ports[now[0]].pop(0))
    home = register(new_home([port], key=None), lab=s)
    at_work(unlock(with_password(login(home, port)).expect(ASKS).send("no\r").expect(KEEP).send("yes\r"), s, "lab"))
    now[0] = 1
    has(login(home, port).end(255), "REMOTE HOST IDENTIFICATION HAS CHANGED")
    (home / ".ssh/known_hosts").write_text(line_for(port, "other"))
    asked = len(s.asked)
    t = login(home, port).expect("The server has another host key than when the password").expect(f"Then: {print_of()}").expect(f"Host key now: {print_of('other')}").expect(SENT).send("\r").expect("The saved password was not sent.")
    text = at_work(with_password(t).expect(ASKS).send("no\r"))
    equal((len(s.asked), KEEP in text), (asked, False), text)
    is_noted(home, "credential", re.search(r'credential = "(.*)"', settings(home, "hosts.toml"))[1], [print_of()])
    at_work(unlock(login(home, port).expect(SENT).send("yes\r"), s, "lab"))
    has(settings(home, "hosts.toml"), f'secret_host_keys = ["{print_of()}", "{print_of("other")}"]')


def plain_server(there_, key, *more):
    """The ports of servers for one connection each."""
    return [with_port_file(f"kept-{uuid4()}", ["/usr/bin/env", f"HOME={there_}", "PS1=$ ", drive, "server", f"hostkey={dir}/host-{key}", f"authorized={there_}/.ssh/authorized_keys", "port=PORT", "version=SSH-2.0-drive", f"password={PASSWORD}", *more])
        for _ in range(4)]


@case
def a_password_that_is_wrong_now():
    for make in (infisical, vaultwarden):
        s, (port, _) = make(), native()
        home = register(new_home([port], key=None), lab=s)
        t = vault(home, "save", "password", "--target", f"{me}@{HOST}:{port}", "--name", "x").expect("The password: ").send("an old one\r").expect("again: ").send("an old one\r")
        unlock(t, s, "lab").expect("from now on").end(0)
        t = unlock(login(home, port).expect(SENT).send("yes\r"), s, "lab").expect(f"{HOST} does not take the saved password for {me}@[{HOST}]:{port}.")
        text = at_work(with_password(t).expect("is not the right one any more.").expect("Save the one that you typed in its place? (yes/no/never) [no] ").send("\r"))
        equal(kept(s)[0][1], "an old one")
        t = unlock(login(home, port).expect(SENT).send("yes\r"), s, "lab").expect("does not take the saved password")
        t = unlock(with_password(t).expect("in its place?").expect("[no] ").send("yes\r"), s, "lab").expect("came back from there as it was").expect("The old one was taken out of the vault.")
        at_work(t)
        equal([v for _, v, _ in kept(s)], [PASSWORD])
        equal("yes/no" in at_work(unlock(login(home, port), s, "lab")), False)


@case
def a_server_that_asks_for_the_password_itself():
    """In a dialog, and then for a code, which nobody has saved."""
    s, there_ = vaultwarden(), account()
    ports = plain_server(there_, "ed25519", "code=123456")
    port, _ = relay(lambda n: ports.pop(0))
    home = register(new_home([port], key=None), lab=s)
    dialog = login(home, port).expect("assword: ").send(f"{PASSWORD}\r").expect("code: ").send("123456\r")
    t = unlock(dialog.expect(ASKS).send("no\r").expect(KEEP).send("yes\r"), s, "lab")
    at_work(t)
    equal([v for _, v, _ in kept(s)], [PASSWORD])
    text = at_work(unlock(login(home, port), s, "lab").expect("code: ").send("123456\r"))
    equal(("yes/no" in text, "assword: " in text.replace("master password", "")), (False, False), text)


@case
def a_key_after_the_password():
    for keeps in (True, False):
        s, (port, _) = infisical(), native("flags=6")
        home = register(new_home([port], key=None), lab=s)
        at_work(unlock(with_password(login(home, port)).expect(ASKS).send("no\r").expect(KEEP).send("yes\r"), s, "lab"))
        t = unlock(Terminal(home, "key", "add", "-p", port, HOST), s, "lab").expect("Where should it be kept?").expect("[lab]: ").send("\r")
        t = unlock(t, s, "lab").expect("The key works").expect("It opens no login to").expect("Take it out of the vault?").expect("(yes/no): ").send("no\r" if keeps else "yes\r")
        if not keeps:
            t = unlock(t, s, "lab").expect("The old one was taken out of the vault.")
        t.end(0)
        equal(sorted(v == PASSWORD for _, v, _ in kept(s)), [False, True] if keeps else [False])
        text = settings(home, "hosts.toml")
        equal(('auth = "key"' in text, "password_fallback" in text, "secret_host_keys" in text), (True, keeps, keeps), text)
        text = at_work(unlock(login(home, port), s, "lab"))
        equal("yes/no" in text, False, text)


@case
def no_password_stays_in_memory():
    if WINDOWS:
        return
    s, long, find = vaultwarden(), native_with(PASSWORD * 3), {"typed": PASSWORD.encode() * 3}
    home = register(new_home([long], key=None), lab=s)
    for first in (True, False):
        t = Terminal(home, "-p", long, HOST, env=searching(home))
        if first:
            t.expect("assword: ").send(f"{PASSWORD * 3}\r").expect(KEEP).send("yes\r")
        unlock(t, s, "lab").expect("$ ").send(f"echo i''n; cat # {CONTROL}\r").expect("in\r\n")
        equal(search(t, home, find), {"control"}, f"first: {first}")
        t.send("\x03").expect("$ ").send("exit 0\r").end(0)


def native_with(password):
    return with_port_file(f"kept-{uuid4()}", [hostile, dir / "host-ed25519", "PORT", "native", dir / "authorized", f"password={password}"])


if __name__ == "__main__":
    main(lambda: vs.certificates(dir / "certs"))
