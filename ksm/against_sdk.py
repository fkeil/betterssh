#!/usr/bin/env python3
"""Tries client/keeper_server.py with Keeper's own SDK for Python, and what `bssh-ksm` writes with that SDK:

    python3 -m venv DIR && DIR/bin/pip install keeper-secrets-manager-core==18.0.0
    DIR/bin/python ksm/against_sdk.py PATH-OF-bssh-ksm

This is not a part of test.sh, because the SDK does not belong to this project. It never reaches Keeper: every other address is refused."""
import os, pathlib, socket, sys, tempfile

here = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(here), str(here.parent / "client")]
import helper, vault_servers as vs
from keeper_server import HOST, Keeper, b64, unb64

program = sys.argv[1]
dir = pathlib.Path(tempfile.mkdtemp(prefix="bssh-ksm-"))
vs.certificates(dir / "certs")
os.environ["REQUESTS_CA_BUNDLE"] = str(dir / "certs/ca.pem")
s = Keeper(dir / "certs/keeper")

import urllib3.util.connection as at
connect = at.create_connection


def only_ours(address, *args, **more):
    assert address == (HOST, 443), address
    return connect(("127.0.0.1", s.port), *args, **more)


at.create_connection = only_ours
from keeper_secrets_manager_core import SecretsManager
from keeper_secrets_manager_core.configkeys import ConfigKeys
from keeper_secrets_manager_core.core import CreateOptions
from keeper_secrets_manager_core.dto.dtos import RecordCreate, RecordField
from keeper_secrets_manager_core.exceptions import KeeperError
from keeper_secrets_manager_core.storage import InMemoryKeyValueStorage

ours = lambda **q: helper.ask(program, q, {"address": f"127.0.0.1:{s.port}", "ca": (dir / "certs/ca.pem").read_text(), "key": s.server_key})


def same(got, wanted, what):
    if got != wanted:
        raise SystemExit(f"{what}:\n  {got!r}\ninstead of\n  {wanted!r}")
    print("ok  ", what)


try:
    # A token, with the SDK for Python.
    token, store = s.token(), InMemoryKeyValueStorage()
    sm = SecretsManager(token=token, config=store, server_public_key=s.server_key, server_public_key_id="1")
    same(sm.get_secrets(), [], "binding with the SDK for Python")
    same(unb64(store.get(ConfigKeys.KEY_APP_KEY)), s.app, "the key of the application")
    try:
        SecretsManager(token=token, config=InMemoryKeyValueStorage(), server_public_key=s.server_key, server_public_key_id="1").get_secrets()
        raise SystemExit("a token was good for two")
    except KeeperError as e:
        same("access_denied" in str(e), True, "a token is good once")

    # What that SDK writes comes back from bssh-ksm.
    r = RecordCreate("login", "from the SDK \u00e9\"\\")
    r.fields = [RecordField(field_type="login", value="anna"), RecordField(field_type="password", value="p\"w\\ \u00fc")]
    r.custom = [RecordField(field_type="text", label="bssh.target", value="ssh://anna@web1")]
    uid = sm.create_secret(s.folder, r)
    inner = s.new_folder("Inside", s.folder)
    below = sm.create_secret_with_options(CreateOptions(s.folder, inner), r)
    config = s.configuration()
    got = ours(do="read", config=config, uid=uid)
    same((got["ok"], got["title"], got["type"], got["targets"], got["editable"], got["folder"]), (True, r.title, "login", ["ssh://anna@web1"], True, s.folder), "bssh-ksm reads what the SDK for Python wrote")
    same([f["value"] for f in got["fields"]], [["anna"], ["p\"w\\ \u00fc"]], "its fields")
    same(sorted(x["uid"] for x in ours(do="list", config=config)["records"]), sorted([uid, below]), "and all of them")
    same(sorted((f["name"], f["parent"]) for f in ours(do="folders", config=config)["folders"]), [("Inside", s.folder), ("Servers", "")], "the folders of bssh-ksm")
    same(sorted((f.name, f.parent_uid or "") for f in sm.get_folders()), [("Inside", s.folder), ("Servers", "")], "the folders of the SDK for Python")

    # And the other way round.
    bound = ours(do="bind", token=s.token())
    same(bound["ok"], True, "binding with bssh-ksm")
    keys = {"type": "sshKeys", "title": "ssh key \u00e9 \"x\"", "fields": [{"type": "login", "value": ["root"]}, {"type": "keyPair", "value": [{"publicKey": "ssh-ed25519 AAAA", "privateKey": "-----BEGIN\nx\n"}]},
        {"type": "host", "value": [{"hostName": "web1", "port": "22"}]}], "custom": [{"type": "text", "label": "bssh.target", "value": ["ssh://root@web1"]}, {"type": "text", "label": "bssh.target", "value": ["ssh://root@web2"]}]}
    drive = s.new_folder("Drive", drive=True)
    s.new_record("login", "first", [("password", None, "x")], folder=drive)
    for name, folder in (("a shared folder", s.folder), ("a folder inside", inner), ("a folder of Keeper Drive", drive)):
        made = ours(do="create", config=bound["config"], folder=folder, record=keys)
        same(made["ok"], True, f"bssh-ksm writes into {name}")
        same(s.records[made["uid"]]["folder"], folder, "and there it is")
        back = sm.get_secrets([made["uid"]])[0]
        same((back.title, back.type, back.field("login", single=True), back.field("keyPair", single=True), back.custom_field("bssh.target")), (keys["title"], "sshKeys", "root", keys["fields"][1]["value"][0], ["ssh://root@web1"]), "the SDK for Python reads it")
        same(ours(do="delete", config=bound["config"], uid=made["uid"])["ok"], True, "and bssh-ksm deletes it")
        same(made["uid"] in s.records, False, "it is gone")
finally:
    s.close()
    for f in sorted(dir.rglob("*"), reverse=True):
        f.rmdir() if f.is_dir() else f.unlink()
    dir.rmdir()
