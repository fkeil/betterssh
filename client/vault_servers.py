"""Vaults that client/vault.py talks to: HTTPS servers on 127.0.0.1 that behave as the public source code of Infisical, and of Vaultwarden
1.37.5 and 1.38.0, says, or worse. Their encryption is written with Python and the openssl program, not with anything of bssh's own.

Nothing here is a vault that anybody should use."""
import base64, hashlib, hmac, itertools, json, os, re, socket, ssl, subprocess, threading, time, urllib.parse, uuid


class Raw(Exception):
    """What goes to the client instead of an answer: bytes, or a function that gets the connection."""


class Https:
    """`tricks`: a pattern for `METHOD /path`, and what to do instead of answering, for as many times as given (-1: always)."""

    def __init__(self, certificate, at="127.0.0.1", port=0):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate)
        self.asked, self.tricks, self.connections, self.lock = [], [], 0, threading.Lock()
        self.listener = socket.create_server((at, port))
        self.port = self.listener.getsockname()[1]
        self.url = f"https://127.0.0.1:{self.port}"
        threading.Thread(target=self.run, daemon=True).start()

    def close(self):
        self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()

    def trick(self, pattern, what, times=-1):
        self.tricks.append([re.compile(pattern), what, times])
        return self

    def run(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            c.settimeout(60)
            with self.context.wrap_socket(c, server_side=True) as t:
                self.serve(t)
        except (OSError, ValueError):
            c.close()

    def serve(self, t):
        got = b""
        while b"\r\n\r\n" not in got:
            more = t.recv(65536)
            if not more:
                return
            got += more
        head, body = got.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        method, path, _ = lines[0].split(" ")
        headers = {k.lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:])}
        while len(body) < int(headers.get("content-length", 0)):
            body += t.recv(65536)
        with self.lock:
            self.asked.append((method, path, headers, self.text(body)))
        trick = None
        for x in self.tricks:
            if x[2] != 0 and x[0].search(f"{method} {path}"):
                x[2] -= 1
                trick = x[1]
                break
        if callable(trick):
            trick(self, t, method, path, headers, self.text(body))
        elif trick is not None:
            t.sendall(trick if isinstance(trick, bytes) else answer(*trick))
        else:
            with self.lock:
                a = self.answer(method, path, headers, self.text(body))
            t.sendall(answer(*a))

    def text(self, body):
        return body.decode()

    def answer(self, method, path, headers, body):
        return 404, {}


def answer(status, body, *more):
    b = body if isinstance(body, bytes) else body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode()
    return "\r\n".join([f"HTTP/1.1 {status} X", "Content-Type: application/json; charset=utf-8", f"Content-Length: {len(b)}", "Connection: close", *more, "", ""]).encode() + b


# --- what goes wrong ---

def cut_before(server, t, *_):
    """The request arrived and nothing happened."""


def cut_after(server, t, *request):
    """It happened, and nobody hears about it."""
    with server.lock:
        server.answer(*request)


def half(server, t, *request):
    with server.lock:
        a = answer(*server.answer(*request))
    t.sendall(a[:len(a) - 20])


def slowly(server, t, *request):
    with server.lock:
        a = answer(*server.answer(*request))
    for i in range(0, len(a), 40):
        t.sendall(a[i:i + 40])
        time.sleep(0.002)


def chunked(server, t, *request):
    with server.lock:
        status, body = server.answer(*request)[:2]
    b = json.dumps(body).encode()
    t.sendall(f"HTTP/1.1 {status} OK\r\nTransfer-Encoding: chunked\r\n\r\n".encode() + b"".join(b"%x;x=y\r\n%s\r\n" % (len(p), p) for p in (b[i:i + 7] for i in range(0, len(b), 7))) + b"0\r\nA: b\r\n\r\n")


def endless(server, t, *_):
    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"accessToken\":\"")
    while True:
        t.sendall(b"x" * 65536)


def mute(server, t, *_):
    t.recv(1)


# --- Infisical ---

class Infisical(Https):
    """`old`: only the addresses of version 3, and no metadata."""

    def __init__(self, certificate, old=False, **more):
        super().__init__(certificate, **more)
        self.old, self.client, self.secret = old, "client-1", "the client secret of a machine"
        self.project, self.env = "project-1", "prod"
        self.tokens, self.folders, self.secrets = set(), {"/"}, {}

    def error(self, status, message, name="Error"):
        return status, {"reqId": "req-1", "statusCode": status, "message": message, "error": name}

    def answer(self, method, path, headers, body):
        path, _, query = path.partition("?")
        q = {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}
        j = json.loads(body) if body else {}
        if (method, path) == ("POST", "/api/v1/auth/universal-auth/login"):
            if (j["clientId"], j["clientSecret"]) != (self.client, self.secret):
                return self.error(401, "Invalid credentials", "UnauthorizedError")
            token = f"token {uuid.uuid4()}".replace(" ", ".")
            self.tokens.add(token)
            return 200, {"accessToken": token, "expiresIn": 7200, "accessTokenMaxTTL": 7200, "tokenType": "Bearer"}
        front = "/api/v3/secrets/raw" if self.old else "/api/v4/secrets"
        folders = "/api/v1/folders" if self.old else "/api/v2/folders"
        if path != folders and path != front and not path.startswith(front + "/"):
            return 404, {"message": f"Route {method}:{path} not found", "error": "Not Found", "statusCode": 404}
        if headers.get("authorization", "").removeprefix("Bearer ") not in self.tokens:
            return self.error(401, "Token missing", "UnauthorizedError")
        said = j if method in ("POST", "PATCH", "DELETE") else q
        if said.get("workspaceId" if self.old else "projectId") != self.project:
            return self.error(403, "You are not a member of this project", "PermissionDenied")
        if said.get("environment") != self.env:
            return self.error(404, f"Environment with slug '{said.get('environment')}' not found", "NotFound")
        if path == folders:
            where = (said["path"].rstrip("/") + "/" + said["name"])
            for i in range(1, where.count("/") + 1):
                self.folders.add("/".join(where.split("/")[:i + 1]))
            return 200, {"folder": {"id": "f", "name": said["name"]}}
        folder, name = said.get("secretPath", "/"), urllib.parse.unquote(path[len(front) + 1:])
        if folder not in self.folders:
            return self.error(404, f"Folder with path '{folder}' in environment with slug '{self.env}' not found", "NotFound")
        key = (folder, name)
        if method == "GET" and not name:
            return 200, {"secrets": [self.shown(k, q) for k in self.secrets if k[0] == folder], "imports": []}
        if method == "POST":
            if key in self.secrets:
                return self.error(400, f"Secret '{name}' already exists in path '{folder}'", "BadRequest")
            v = j["secretValue"]
            # secret-router.ts: val.at(-1) === "\n" ? `${val.trim()}\n` : val.trim()
            v = v.strip() + "\n" if v.endswith("\n") else v.strip()
            self.secrets[key] = {"value": v, "comment": j.get("secretComment", ""), "metadata": [] if self.old else j.get("secretMetadata", [])}
            return 200, {"secret": self.shown(key, {"viewSecretValue": "true"})}
        if key not in self.secrets:
            return self.error(404, f"Secret with name '{name}' not found", "NotFound")
        s = self.shown(key, q)
        if method == "DELETE":
            del self.secrets[key]
        return 200, {"secret": s}

    def shown(self, key, q):
        s = self.secrets[key]
        seen = q.get("viewSecretValue", "true") == "true"
        return {"id": "s", "_id": "s", "workspace": self.project, "environment": self.env, "version": 1, "type": "shared", "secretKey": key[1], "secretValue": s["value"] if seen else "<hidden-by-infisical>",
            "secretValueHidden": not seen, "secretComment": s["comment"], "secretPath": key[0], **({} if self.old else {"secretMetadata": s["metadata"]}), "tags": []}


# --- Vaultwarden ---

def openssl(what, key, iv, data):
    return subprocess.run(["openssl", "enc", what, "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()], input=data, capture_output=True, check=True).stdout


def seal(data, key):
    iv = os.urandom(16)
    c = openssl("-e", key[:32], iv, data)
    return "2." + "|".join(base64.b64encode(x).decode() for x in (iv, c, hmac.digest(key[32:], iv + c, "sha256")))


def unseal(text, key):
    if not text.startswith("2."):
        raise ValueError(text[:4])
    iv, c, mac = (base64.b64decode(x, validate=True) for x in text[2:].split("|"))
    if not hmac.compare_digest(hmac.digest(key[32:], iv + c, "sha256"), mac):
        raise ValueError("mac")
    return openssl("-d", key[:32], iv, c)


def master_key(password, email, rounds, argon=None):
    """`argon`: MiB and lanes of Argon2id. Nothing means PBKDF2."""
    salt = email.strip().lower().encode()
    if argon:
        ask = {"pass": password.encode().hex(), "salt": hashlib.sha256(salt).hexdigest()}
        return subprocess.run(["openssl", "kdf", "-keylen", "32", "-binary", *(x for name, v in ask.items() for x in ("-kdfopt", f"hex{name}:{v}")), "-kdfopt", f"iter:{rounds}", "-kdfopt", f"memcost:{argon[0] * 1024}", "-kdfopt", f"lanes:{argon[1]}", "ARGON2ID"],
            capture_output=True, check=True).stdout
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)


def halves(k):
    """The keys that open the key of the account."""
    return b"".join(hmac.digest(k, what + b"\1", "sha256") for what in (b"enc", b"mac"))


def stretch(*args):
    return halves(master_key(*args))


class Vaultwarden(Https):
    """`version`: "1.37.5" or "1.38.0". `v2`: the account has the new encryption. `argon`: MiB and lanes of Argon2id."""

    def __init__(self, certificate, version="1.37.5", v2=False, salt=True, rounds=100000, argon=None, **more):
        super().__init__(certificate, **more)
        self.version, self.v2, self.salt, self.argon = version, v2, salt, argon
        self.user, self.email, self.secret, self.password = str(uuid.uuid4()), "Anna@Example.com", "9f3kd72mxq0wz5tb1hv8pr6yc4nlsg", "correct horse battery staple"
        self.client, self.rounds, self.key = f"user.{self.user}", rounds, os.urandom(64)
        self.kdf = {"KdfType": 1 if argon else 0, "Iterations": rounds, "Memory": argon[0] if argon else None, "Parallelism": argon[1] if argon else None}
        self.akey = seal(self.key, halves(self.master()))
        self.private = seal(b"an RSA key that nobody needs here", self.key)
        self.tokens, self.items = set(), {}

    def master(self):
        return master_key(self.password, self.email, self.rounds, self.argon)

    def error(self, message, status=400):
        m = {"message": message, "object": "error"}
        return status, {"error": "", "error_description": "", "errorModel": m, "exceptionMessage": None, "exceptionStackTrace": None, "innerExceptionMessage": None, "message": message, "object": "error", "validationErrors": {"": [message]}}

    def client_version(self, headers):
        return tuple(int(x) for x in headers.get("bitwarden-client-version", "0.0.0").split("."))

    def answer(self, method, path, headers, body):
        path, _, query = path.partition("?")
        if (method, path) == ("POST", "/identity/connect/token"):
            return self.login(headers, {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()})
        if headers.get("authorization", "").removeprefix("Bearer ") not in self.tokens:
            return 401, {"error": {"code": 401, "reason": "Unauthorized", "description": "The request requires user authentication."}}
        if (method, path) == ("GET", "/api/accounts/profile"):
            return 200, {"id": self.user, "email": self.email, "object": "profile", "key": self.akey, "privateKey": self.private}
        if (method, path) == ("GET", "/api/sync"):
            shown = [c for c in self.items.values() if c["type"] != 5 or self.client_version(headers) >= (2024, 12, 0)]
            return 200, {"profile": {"id": self.user, "email": self.email}, "folders": [], "collections": [], "policies": [], "ciphers": shown, "domains": None, "sends": [], "object": "sync"}
        if (method, path) == ("POST", "/api/ciphers"):
            return self.create(json.loads(body))
        m = re.fullmatch(r"/api/ciphers/([^/]+)(/delete)?", path)
        if not m:
            return 404, {"error": {"code": 404, "reason": "Not Found", "description": "The requested resource could not be found."}}
        if m[1] not in self.items:
            return self.error("Cipher doesn't exist")
        if m[2] and method == "PUT":
            self.items[m[1]]["deletedDate"] = "2026-12-30T10:00:00.000000Z"
            return 200, {}
        return 200, self.items[m[1]]

    def login(self, headers, form):
        if form.get("grant_type") != "client_credentials" or form.get("scope") != "api":
            return self.error("Invalid type")
        for k in ("client_id", "client_secret", "device_identifier", "device_name", "device_type"):
            if not form.get(k):
                return self.error(f"{k} cannot be blank")
        int(form["device_type"])
        if not form["client_id"].startswith("user."):
            return self.error("Malformed client_id")
        if form["client_id"] != self.client:
            return self.error("Invalid client_id")
        if form["client_secret"] != self.secret:
            return self.error("Incorrect client_secret")
        if self.version == "1.38.0":
            if "bitwarden-client-version" not in headers:
                return 400, {"error": "version_header_missing", "error_description": "No client version header found", "ErrorModel": {"Message": "No client version header found", "Object": "error"}}
            if self.v2 and self.client_version(headers) < (2026, 10, 1):
                return 400, {"error": "invalid_client_version", "error_description": "Please update your app to continue using Bitwarden", "ErrorModel": {"Message": "Please update your app to continue using Bitwarden", "Object": "error"}}
        token = f"jwt.{uuid.uuid4()}"
        self.tokens.add(token)
        pair = {"wrappedPrivateKey": self.private, "publicKey": "cHVibGlj", "Object": "publicKeyEncryptionKeyPair"}
        unlock = {"Kdf": self.kdf, "MasterKeyEncryptedUserKey": self.akey, "MasterKeyWrappedUserKey": self.akey, "Salt": self.email}
        if self.version == "1.38.0":
            unlock = {k[0].lower() + k[1:]: v for k, v in unlock.items()}
        keys = {"publicKeyEncryptionKeyPair": pair, "Object": "privateKeys"}
        if self.v2:
            pair["wrappedPrivateKey"] = "7." + base64.b64encode(os.urandom(200)).decode()
            keys |= {"signatureKeyPair": {"wrappedSigningKey": "7.AAAA", "verifyingKey": "AAAA"}, "securityState": {"securityState": "AAAA", "securityVersion": 2}}
        return 200, {"access_token": token, "expires_in": 7200, "token_type": "Bearer", "Key": self.akey, "PrivateKey": pair["wrappedPrivateKey"], "Kdf": self.kdf["KdfType"], "KdfIterations": self.kdf["Iterations"], "KdfMemory": self.kdf["Memory"], "KdfParallelism": self.kdf["Parallelism"],
            "ForcePasswordReset": False, "scope": "api", "AccountKeys": keys, "UserDecryptionOptions": {"HasMasterPassword": True, "MasterPasswordUnlock" if self.version == "1.37.5" else "masterPasswordUnlock": unlock if self.salt else None, "Object": "userDecryptionOptions"}}

    def create(self, j):
        if self.version == "1.37.5" and "encryptedFor" not in j:
            return 422, {"error": {"code": 422, "reason": "Unprocessable Entity", "description": "The request was well-formed but was unable to be followed due to semantic errors."}}
        if j.get("encryptedFor", self.user) != self.user:
            return self.error("Invalid user cipher", 422)
        part = {1: "login", 2: "secureNote", 5: "sshKey"}.get(j["type"])
        if not j.get("name") or not isinstance(j.get(part), dict):
            return self.error("Data missing")
        i = str(uuid.uuid4())
        item = {"object": "cipherDetails", "id": i, "type": j["type"], "creationDate": "2026-12-30T09:00:00.000000Z", "revisionDate": "2026-12-30T09:00:00.000000Z", "deletedDate": None, "reprompt": 0, "organizationId": None,
            "key": j.get("key"), "attachments": None, "organizationUseTotp": True, "collectionIds": [], "name": j["name"], "notes": j.get("notes"), "fields": j.get("fields") or [], "passwordHistory": [],
            **{k: None for k in ("login", "secureNote", "card", "identity", "sshKey")}, "folderId": None, "favorite": False, "edit": True, "viewPassword": True}
        item[part] = dict(j[part])
        if j["type"] == 1:
            item["login"]["uri"] = (item["login"].get("uris") or [{"uri": None}])[0]["uri"]
        self.items[i] = item
        return 200, item

    def opened(self, item):
        """An item as its owner sees it."""
        key = unseal(item["key"], self.key) if item["key"] else self.key

        def plain(x):
            if isinstance(x, dict):
                return {k: plain(v) for k, v in x.items()}
            if isinstance(x, list):
                return [plain(v) for v in x]
            return unseal(x, key).decode() if isinstance(x, str) and x.startswith("2.") else x
        return plain({**item, "key": None}) | {"key": item["key"]}

    def sealed_with_the_account(self, item):
        """The same item, as clients before 2024 have written them: without a key of its own."""
        key = unseal(item["key"], self.key)

        def again(x):
            if isinstance(x, dict):
                return {k: again(v) for k, v in x.items()}
            if isinstance(x, list):
                return [again(v) for v in x]
            return seal(unseal(x, key), self.key) if isinstance(x, str) and x.startswith("2.") else x
        return again({**item, "key": None})

    def put(self, name, **parts):
        """An item that another client has made, with a key of its own as those do."""
        own = os.urandom(64)
        text = lambda x: {k: text(v) for k, v in x.items()} if isinstance(x, dict) else [text(v) for v in x] if isinstance(x, list) else seal(x.encode(), own) if isinstance(x, str) else x
        _, item = self.create({"name": seal(name.encode(), own), "encryptedFor": self.user, "key": seal(own, self.key), **{k: text(v) for k, v in parts.items()}})
        return item["id"]


# --- certificates ---

def certificates(dir):
    """An authority, and certificates that it, or somebody else, has made. Each file has a certificate and its key."""
    def ssl_(*args, **more):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, **more)

    dir.mkdir()
    for ca in ("ca", "stranger"):
        ssl_("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", dir / f"{ca}.key", "-out", dir / f"{ca}.pem", "-days", "30", "-subj", f"/CN=Test {ca}", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    for name, ca, names, days in (("good", "ca", "IP:127.0.0.1,DNS:localhost", 20), ("othername", "ca", "DNS:vault.example.com", 20), ("unknown", "stranger", "IP:127.0.0.1", 20), ("old", "ca", "IP:127.0.0.1", 0),
            ("keeper", "ca", "DNS:keepersecurity.eu,DNS:keepersecurity.com", 20)):
        ssl_("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", dir / f"{name}.key", "-out", dir / f"{name}.csr", "-subj", f"/CN={name}")
        (dir / f"{name}.ext").write_text(f"subjectAltName={names}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n")
        ssl_("x509", "-req", "-in", dir / f"{name}.csr", "-CA", dir / f"{ca}.pem", "-CAkey", dir / f"{ca}.key", "-set_serial", next(serials), "-days", days, "-extfile", dir / f"{name}.ext", "-out", dir / f"{name}.crt")
        (dir / name).write_text((dir / f"{name}.crt").read_text() + (dir / f"{name}.key").read_text())
    for f in dir.iterdir():
        f.chmod(0o600)
    if "FAR_PORT" in os.environ:
        time.sleep(3)  # The clock of the Windows VM may be a little behind, and a certificate of this very second is not valid yet there.


serials = itertools.count(1000)
