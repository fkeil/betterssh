"""Keeper Secrets Manager for client/keeper.py: a server on 127.0.0.1 that behaves as the source code of Keeper's official SDKs says, or worse.
Its cryptography is Python's `cryptography`, nothing of bssh's or of the Rust SDK's. `ksm/against_sdk.py` tries it with Keeper's own Python SDK.

What the real service says when it refuses something is only known from the examples in those sources. Nothing here is a vault that anybody should use."""
import base64, hashlib, hmac, json, os, threading
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from vault_servers import Https, answer

CURVE = ec.SECP256R1()
HOST = "keepersecurity.eu"


def b64(b):
    return base64.b64encode(b).decode()


def url64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64(s):
    return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_") + "=" * (-len(s) % 4))


def seal(data, key):
    n = os.urandom(12)
    return n + AESGCM(key).encrypt(n, data, None)


def unseal(data, key):
    return AESGCM(key).decrypt(data[:12], data[12:], None)


def cbc(data, key):
    """The names of ordinary folders are older than the rest."""
    iv, n = os.urandom(16), 16 - len(data) % 16
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + e.update(data + bytes([n]) * n) + e.finalize()


def point(private):
    return private.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def shared(private, other):
    return hashlib.sha256(private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE, other))).digest()


def uid():
    """Never one that starts with a minus: some programs would take it for an option, and Keeper's makes none either."""
    while (u := url64(os.urandom(16)))[0] == "-":
        pass
    return u


class Refused(Exception):
    """The status and the JSON with it."""


class Keeper(Https):
    """`folders`: UID to a dict. `records`: UID to a dict with `data` as a Python object. `clients`: what was bound."""

    def __init__(self, certificate, **more):
        super().__init__(certificate, **more)
        self.key, self.owner = ec.generate_private_key(CURVE), ec.generate_private_key(CURVE)
        self.app, self.tokens, self.clients, self.folders, self.records = os.urandom(32), {}, {}, {}, {}
        # The number of the key that a client has to use, or nothing: any. `locked`: only for whom has bound it. `extra`: more in every answer.
        self.key_id, self.versions, self.extra, self.calls = None, ("mr", "mp"), {}, []
        self.folder = self.new_folder("Servers")

    # --- what somebody does in Keeper's own programs ---

    def new_folder(self, name, parent=None, edit=True, drive=False):
        u = uid()
        self.folders[u] = {"name": name, "key": os.urandom(32), "parent": parent, "edit": edit, "drive": drive, "shared": True}
        return u

    def new_record(self, kind, title, fields, custom=(), folder=None, **more):
        """`fields`, `custom`: (type, label or nothing, value)."""
        shown = lambda all: [{"type": t, **({"label": l} if l else {}), "value": v if isinstance(v, list) else [v]} for t, l, v in all]
        u = uid()
        self.records[u] = {"key": os.urandom(32), "folder": folder, "data": {"type": kind, "title": title, "fields": shown(fields), "custom": shown(custom), **more}}
        return u

    def token(self, region="EU"):
        secret = os.urandom(32)
        self.tokens[b64(hmac.digest(secret, b"KEEPER_SECRETS_MANAGER_CLIENT_ID", "sha512"))] = {"secret": secret, "by": None, "done": False}
        return f"{region}:{url64(secret)}"

    def configuration(self, **changed):
        """One that Keeper's own programs have made: base64 of JSON."""
        k, client = ec.generate_private_key(CURVE), b64(os.urandom(64))
        self.clients[client] = {"key": k.public_key(), "refused": None}
        der = k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        return b64(json.dumps({"hostname": HOST, "clientId": client, "privateKey": b64(der), "serverPublicKeyId": "10", "appKey": b64(self.app), "appOwnerPublicKey": b64(point(self.owner)), **changed}, indent=2).encode())

    @property
    def server_key(self):
        return url64(point(self.key))

    def switch(self, ca):
        """What tells bssh to ask this server instead of Keeper's: see client/vaults.blood."""
        return json.dumps({"address": f"127.0.0.1:{self.port}", "ca": ca, "key": self.server_key})

    def titles(self):
        return sorted(r["data"]["title"] for r in self.records.values())

    # --- the protocol ---

    def text(self, body):
        return body

    def answer(self, method, path, headers, body):
        try:
            if method != "POST" or not path.startswith("/api/rest/sm/v1/"):
                raise Refused(404, {"error": "not_found"})
            if self.key_id and headers["publickeyid"] != self.key_id:
                raise Refused(401, {"error": "key", "key_id": int(self.key_id), "message": "invalid key id"})
            sent = unb64(headers["transmissionkey"])
            key = unseal(sent[65:], shared(self.key, sent[:65]))
            ask = json.loads(unseal(body, key))
            self.calls.append((path.rsplit("/", 1)[1], ask))
            if ask["clientVersion"][:2] not in self.versions:
                raise Refused(400, {"error": "invalid_client_version", "additional_info": f"{ask['clientVersion']} is not registered"})
            is_new, public = self.who(ask)
            kind, _, signature = headers["authorization"].partition(" ")
            assert kind == "Signature", kind
            try:
                public.verify(unb64(signature), sent + body, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                raise Refused(403, {"error": "access_denied", "message": "Signature is invalid"})
            out = getattr(self, path.rsplit("/", 1)[1])(ask)
            if is_new:
                out |= {"encryptedAppKey": url64(seal(self.app, self.tokens[ask["clientId"]]["secret"])), "appOwnerPublicKey": url64(point(self.owner))}
            out |= self.extra
            return 200, seal(json.dumps(out).encode(), key) if out or path.endswith("get_secret") else b""
        except Refused as e:
            return e.args
        except InvalidTag:
            return 400, {"error": "bad_request", "message": "unable to decrypt"}

    def who(self, ask):
        """A token is good for one device. Until that one has come back without it, it may ask again: its answer may have been lost."""
        c, t = ask["clientId"], self.tokens.get(ask["clientId"])
        denied = Refused(403, {"error": "access_denied", "message": "Unable to validate application access"})
        if "publicKey" in ask and ask["publicKey"]:
            if not t or t["done"] or t["by"] not in (None, ask["publicKey"]):
                raise denied
            t["by"] = ask["publicKey"]
            self.clients[c] = {"key": ec.EllipticCurvePublicKey.from_encoded_point(CURVE, unb64(ask["publicKey"])), "refused": None}
            return True, self.clients[c]["key"]
        if c not in self.clients:
            raise denied
        if self.clients[c]["refused"]:
            raise Refused(403, {"error": "access_denied", "message": self.clients[c]["refused"]})
        if t:
            t["done"] = True
        return False, self.clients[c]["key"]

    def top(self, u):
        while self.folders[u]["parent"]:
            u = self.folders[u]["parent"]
        return u

    def given(self, u, key):
        r = self.records[u]
        return {"recordUid": u, "recordKey": b64(seal(r["key"], key)), "data": b64(r["sealed"] if "sealed" in r else seal(json.dumps(r["data"]).encode(), r["key"])), "revision": 1,
            "isEditable": self.folders[self.top(r["folder"])]["edit"] if r["folder"] else r.get("edit", False), "files": [],
            **({"innerFolderUid": r["folder"]} if r["folder"] and self.folders[r["folder"]]["parent"] else {}), **r.get("more", {})}

    def get_secret(self, ask):
        wanted = [u for u in self.records if not ask.get("requestedRecords") or u in ask["requestedRecords"]]
        folders = []
        for f, x in self.folders.items():
            inside = [u for u in wanted if self.records[u]["folder"] and self.top(self.records[u]["folder"]) == f]
            # A folder of Keeper Drive is there only with something in it.
            if ask.get("requestedFolders") and f not in ask["requestedFolders"]:
                continue
            if not x["parent"] and x["shared"] and (inside or not x["drive"] and not ask.get("requestedRecords")):
                folders.append({"folderUid": f, "folderKey": b64(seal(x["key"], self.app)), "records": [self.given(u, x["key"]) for u in inside],
                    **({"data": url64(seal(json.dumps({"name": x["name"]}).encode(), x["key"]))} if x["drive"] else {})})
        return {"records": [self.given(u, self.app) for u in wanted if not self.records[u]["folder"]], "folders": folders, "expiresOn": 0, "warnings": None}

    def get_folders(self, ask):
        out = []
        for f, x in self.folders.items():
            if x["shared"] and not x["drive"]:
                out.append({"folderUid": f, "folderKey": b64(cbc(x["key"], self.folders[self.top(f)]["key"]) if x["parent"] else seal(x["key"], self.app)), "data": url64(cbc(json.dumps({"name": x["name"]}).encode(), x["key"])),
                    **({"parent": x["parent"]} if x["parent"] else {})})
        return {"folders": out}

    def create_secret(self, ask):
        f = self.folders.get(ask["folderUid"])
        if not f or f["parent"] or not f["shared"]:
            raise Refused(403, {"error": "access_denied", "message": "Folder is not shared with the application"})
        if not f["edit"]:
            raise Refused(403, {"error": "access_denied", "message": "Unable to create a record in this folder: no permission to edit"})
        assert ask["recordUid"] not in self.records
        if f["drive"]:
            key = unseal(unb64(ask["recordKey"]), f["key"])
            assert "folderKey" not in ask and len(unb64(ask["data"])) >= 412
        else:
            sent = unb64(ask["recordKey"])
            key = unseal(sent[65:], shared(self.owner, sent[:65]))
            assert key == unseal(unb64(ask["folderKey"]), f["key"]), "two keys"
        self.records[ask["recordUid"]] = {"key": key, "folder": ask.get("subFolderUid") or ask["folderUid"], "data": json.loads(unseal(unb64(ask["data"]), key).decode().rstrip())}
        return {}

    def delete_secret(self, ask):
        out = []
        for u in ask["recordUids"]:
            r = self.records.get(u)
            code = "doesnt_exist" if not r else "ok" if r["folder"] and self.folders[self.top(r["folder"])]["edit"] else "access_denied"
            if code == "ok":
                del self.records[u]
            out.append({"recordUid": u, "responseCode": code, "errorMessage": "" if code == "ok" else "no"})
        return {"records": out}


def sealed(change):
    """A trick: the right answer, changed by `change(its JSON)` before it is encrypted."""
    def one(server, t, method, path, headers, body):
        with server.lock:
            status, b = server.answer(method, path, headers, body)
            sent = unb64(headers["transmissionkey"])
        key = unseal(sent[65:], shared(server.key, sent[:65]))
        new = change(json.loads(unseal(b, key)) if b else {})
        t.sendall(answer(status, seal(new if isinstance(new, bytes) else json.dumps(new).encode(), key)))
    return one
