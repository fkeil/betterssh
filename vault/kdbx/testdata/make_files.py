#!/usr/bin/env python3
"""Writes the KeePass files (KDBX 4) that the tests open, worked out without any code of bssh: with Python's hashlib, hmac and zlib, and the openssl
program (3.2 or newer for Argon2). The layout is the one of https://keepass.info/help/kb/kdbx.html. Two keys for ssh are
in them, from keys.txt (each line is one, in base64). They were made for this, and nothing accepts them. Run it in this directory to write everything
anew; the random parts are fixed, so the same comes out. client/vault.py makes files of its own with it."""
import base64, gzip, hashlib, hmac, struct, subprocess

AES, CHACHA, TWOFISH = (bytes.fromhex(x) for x in ("31c1f2e6bf714350be5805216afc5aff", "d6038a2b8b6f4cb5a524339a31dbb59a", "ad68f29f576f4bb9a36ad47af965346c"))
ARGON2D, ARGON2ID, AES_KDF = (bytes.fromhex(x) for x in ("ef636ddf8c29444b91f7a9a403e30a0c", "9e298b1956db4773b23dfc3ec6f0a1e6", "c9d9f39a628a4460bf740d08c18a4fea"))
PASSWORD = "Größe 7"
SEED, SALT, STREAM = bytes(range(32)), bytes(range(100, 132)), bytes(range(64))
BIN = bytes([0xbb] * 16)

def sha256(*b): return hashlib.sha256(b"".join(b)).digest()
def sha512(*b): return hashlib.sha512(b"".join(b)).digest()
def argon2(name, password, rounds, kib, lanes):
    opts = [f"hexpass:{password.hex()}", f"hexsalt:{SALT.hex()}", f"iter:{rounds}", f"memcost:{kib}", f"lanes:{lanes}"]
    out = subprocess.run(["openssl", "kdf", "-keylen", "32", *[x for o in opts for x in ("-kdfopt", o)], name], capture_output=True, text=True, check=True).stdout
    return bytes.fromhex(out.strip().replace(":", ""))
def openssl(cipher, key, iv, data, *more): return subprocess.run(["openssl", "enc", "-" + cipher, "-K", key.hex(), "-iv", iv.hex(), *more], input=data, capture_output=True, check=True).stdout
def aes_kdf(key, rounds):
    # Zeros in CBC mode encrypt the last block again and again, which is what is wanted here.
    return sha256(*[openssl("aes-256-cbc", SALT, half, bytes(16 * rounds), "-nopad")[-16:] for half in (key[:16], key[16:])])
def chacha(key, nonce, data): return openssl("chacha20", key, bytes(4) + nonce, data)

def item(kind, key, value): return bytes([kind]) + struct.pack("<I", len(key)) + key.encode() + struct.pack("<I", len(value)) + value
def field(id, data): return bytes([id]) + struct.pack("<I", len(data)) + data

class Xml:
    """The inside: attachments in front, then the entries, with the protected values encrypted one after the other."""
    def __init__(self):
        key = sha512(STREAM)
        self.stream, self.files = chacha(key[:32], key[32:44], bytes(1 << 16)), []
    def protect(self, value):
        now, self.stream = self.stream[:len(value)], self.stream[len(value):]
        return bytes(a ^ b for a, b in zip(value, now))
    def esc(self, s): return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    def pair(self, key, value, protect=False):
        if protect: return f'<String><Key>{self.esc(key)}</Key><Value Protected="True">{base64.b64encode(self.protect(value.encode())).decode()}</Value></String>'
        return f"<String><Key>{self.esc(key)}</Key><Value>{self.esc(value)}</Value></String>" if value else f"<String><Key>{key}</Key><Value/></String>"
    def attach(self, name, data):
        self.files.append(data)
        return f'<Binary><Key>{self.esc(name)}</Key><Value Ref="{len(self.files) - 1}"/></Binary>'
    def entry(self, id, title, user="", password="", url="", more=(), files=(), old=""):
        s = f"\n\t<Entry><UUID>{base64.b64encode(bytes([id] * 16)).decode()}</UUID><IconID>0</IconID>" + self.pair("Title", title) + self.pair("UserName", user) + self.pair("Password", password, True) + self.pair("URL", url)
        for k, v in more: s += self.pair(k, v)
        for n, d in files: s += self.attach(n, d)
        if old: s += "<History>" + self.entry(id, title + " (old)", user, old, url) + "</History>"
        return s + "</Entry>"
def settings(kind, name, encoding="utf-16"):
    text = f'<?xml version="1.0" encoding="{encoding}"?>\n<EntrySettings xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n  <AllowUseOfSshKey>true</AllowUseOfSshKey>\n  <Location>\n    <SelectedType>{kind}</SelectedType>\n    <AttachmentName>{name}</AttachmentName>\n    <FileName />\n  </Location>\n</EntrySettings>'
    return b"\xff\xfe" + text.encode("utf-16-le") if encoding == "utf-16" else text.encode()

def group(id, name, body): return f"\n<Group><UUID>{base64.b64encode(id).decode()}</UUID><Name>{name}</Name>{body}</Group>"
def document(body): return f'<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<KeePassFile>\n<Meta><Generator>bssh tests</Generator><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{base64.b64encode(BIN).decode()}</RecycleBinUUID></Meta>\n<Root>{body}\n<DeletedObjects/></Root></KeePassFile>'.encode()

def inside():
    x = Xml()
    first = x.entry(1, "web <1> & more", "deploy", "pass & <word> é", "ssh://Web1.example.com", old="the one before", more=[("KP2A_URL", "ssh://10.0.0.5:2222"), ("KP2A_URL_1", "https://web1.example.com")])
    # The password of an entry with a key is the passphrase of that.
    key_entry = x.entry(2, "a key", "anna", "", "ssh://web2.example.com:2200", files=[("notes.txt", b"nothing"), ("id_ed25519", KEYS[0])])
    named = x.entry(3, "a key with settings", "", "words 3", "ssh://ops@[2001:db8::1]", files=[("one", KEYS[0]), ("two", KEYS[1]), ("KeeAgent.settings", settings("attachment", "two"))])
    others = x.entry(4, "no login", "me", "secret 4", "https://shop.example.com")
    others += x.entry(5, "two users", "me", "secret 5", "ssh://you@web5.example.com")
    others += x.entry(6, "outside", "me", "words 6", "ssh://web6.example.com", files=[("KeeAgent.settings", settings("file", "", "utf-8"))])
    others += x.entry(7, "two keys", "me", "words 7", "ssh://web7.example.com", files=[("a", KEYS[0]), ("b", KEYS[1])])
    others += x.entry(8, "putty", "me", "words 8", "ssh://web8.example.com", files=[("k.ppk", b"PuTTY-User-Key-File-3: ssh-ed25519\r\n")])
    others += x.entry(9, "refers", "me", "{REF:P@I:01010101010101010101010101010101}", "ssh://web9.example.com")
    others += x.entry(10, "nobody", "", "secret 10", "ssh://web10.example.com")
    others += x.entry(12, "no password", "me", "", "ssh://web12.example.com")
    others += x.entry(14, "a key that is gone", "me", "words 14", "ssh://web14.example.com", files=[("KeeAgent.settings", settings("attachment", "lost"))])
    deleted = x.entry(11, "thrown away", "deploy", "secret 11", "ssh://web11.example.com")
    last = x.entry(13, "after the bin", "deploy", "secret 13", "ssh://web13.example.com")
    body = group(b"\x01" * 16, "Root", first + group(b"\x02" * 16, "Servers &amp; more", key_entry + named) + others + group(BIN, "Recycle Bin", group(b"\x03" * 16, "inside", deleted)) + group(b"\x04" * 16, "Last", last))
    return x, document(body)

def write(name, cipher=AES, kdf=ARGON2D, zipped=True, rounds=2, kib=64, lanes=2, version=(1, 4), stream=3, change=lambda b: b, settings_of=None, password=PASSWORD, more=b"", plain=None, size=None, content=None):
    x, xml = (content or inside)()
    data = field(1, struct.pack("<I", stream)) + field(2, STREAM) + b"".join(field(3, b"\x01" + f) for f in x.files) + field(0, b"") + xml if plain is None else plain
    if zipped:
        data = gzip.compress(data, mtime=0)
        if size is not None: data = data[:-4] + struct.pack("<I", size)
    first = sha256(sha256(password.encode()))
    if kdf == AES_KDF: t, d = aes_kdf(first, rounds), item(5, "R", struct.pack("<Q", rounds)) + item(0x42, "S", SALT)
    else:
        d = item(0x42, "S", SALT) + item(4, "P", struct.pack("<I", lanes)) + item(5, "M", struct.pack("<Q", kib * 1024)) + item(5, "I", struct.pack("<Q", rounds)) + item(4, "V", struct.pack("<I", 0x13))
        t = argon2("ARGON2D" if kdf == ARGON2D else "ARGON2ID", first, rounds, kib, lanes) if settings_of is None else bytes(32)
    iv = bytes(range(50, 62 if cipher == CHACHA else 66))
    d = b"\x00\x01" + item(0x42, "$UUID", kdf) + (d if settings_of is None else settings_of) + b"\x00"
    head = struct.pack("<IIHH", 0x9aa2d903, 0xb54bfb67, *version) + field(2, cipher) + field(3, struct.pack("<I", int(zipped))) + field(4, SEED) + field(7, iv) + field(11, d) + more + field(0, b"\r\n\r\n")
    enc, mac = sha256(SEED, t), sha512(SEED, t, b"\x01")
    if cipher == CHACHA: data = chacha(enc, iv, data)
    else: data = openssl("aes-256-cbc", enc, iv, data)
    check = lambda n, b: hmac.new(sha512(struct.pack("<Q", n), mac), b, hashlib.sha256).digest()
    out = head + sha256(head) + check(2**64 - 1, head)
    # Small blocks, so that there is more than one.
    parts = [data[i:i + 3000] for i in range(0, len(data), 3000)] + [b""]
    for n, p in enumerate(parts): out += check(n, struct.pack("<QI", n, len(p)) + p) + struct.pack("<I", len(p)) + p
    open(f"{name}.kdbx", "wb").write(change(out))

if __name__ == "__main__":
    with open("keys.txt") as f: KEYS = [base64.b64decode(l) for l in f.read().split("\n") if l]
    write("argon2d_aes")
    write("argon2id_chacha20", cipher=CHACHA, kdf=ARGON2ID, zipped=False, lanes=1)
    write("aes_kdf", kdf=AES_KDF, rounds=1000)
    write("twofish", cipher=TWOFISH, zipped=False, plain=b"")
    write("old", version=(1, 3), plain=b"")
    write("bomb", plain=bytes(70 << 20))
    write("lies", size=100)
    write("salsa", stream=2)
