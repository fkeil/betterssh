#!/usr/bin/env python3
"""For every key file in a make_fixtures.sh directory: which bytes must not stay in memory after loading it.

Writes NAME.pieces, one "label hex" line per 16-byte piece, all bytes inverted so that reading the list puts
no secret into memory. Usage: pieces.py DIR PASSPHRASE
"""
import base64
import hashlib
import pathlib
import sys

ROOT, PASSPHRASE = pathlib.Path(sys.argv[1]), sys.argv[2].encode()


def pem(path):
    lines = path.read_text().splitlines()
    body = [l for l in lines if l and not l.startswith("-") and ":" not in l]
    return lines, body, base64.b64decode("".join(body))


def der(data):
    """DER as nested lists; leaves are (tag, content)."""
    out, at = [], 0
    while at < len(data):
        tag, size, at = data[at], data[at + 1], at + 2
        if size >= 0x80:
            count = size & 0x7F
            size, at = int.from_bytes(data[at:at + count], "big"), at + count
        content, at = data[at:at + size], at + size
        out.append(der(content) if tag == 0x30 else (tag, content))
    return out


def openssh_secrets(path):
    data = pem(path)[2]
    at = len(b"openssh-key-v1\0")

    def string():
        nonlocal at
        size = int.from_bytes(data[at:at + 4], "big")
        at += 4 + size
        return data[at - size:at]

    string(), string(), string()
    at += 4
    string()
    data, at = string(), 8
    kind = string()
    if kind == b"ssh-ed25519":
        string()
        return ed25519_secrets(string()[:32])
    if kind.startswith(b"ecdsa"):
        string(), string()
        size = {b"256": 32, b"384": 48, b"521": 66}[kind[-3:]]
        return {"d": string().lstrip(b"\0").rjust(size, b"\0")}
    string(), string()
    d, qi, p, q = (string().lstrip(b"\0") for _ in range(4))
    n = {"d": d, "qi": qi, "p": p, "q": q}
    for name, prime in ("dp", p), ("dq", q):
        value = int.from_bytes(d, "big") % (int.from_bytes(prime, "big") - 1)
        n[name] = value.to_bytes(len(prime), "big")
    return n


def ed25519_secrets(seed):
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] = h[31] & 127 | 64
    return {"seed": seed, "scalar": bytes(h[:32]), "prefix": bytes(h[32:])}


def file_key(path):
    """The key that decrypts the file, where this script can derive it."""
    lines, _, data = pem(path)
    if "BEGIN ENCRYPTED" in lines[0]:
        (_, (kdf, cipher)), _ = der(data)[0]
        size = {"2a864886f70d0307": 24, "60864801650304012a": 32, "608648016503040102": 16}[cipher[0][1].hex()]
        params = [v[1] for v in kdf[1] if isinstance(v, tuple)]
        numbers = [int.from_bytes(v, "big") for v in params[1:]]
        if kdf[0][1].hex() == "2b06010401da47040b":
            n, r, p = numbers[:3]
            return hashlib.scrypt(PASSPHRASE, salt=params[0], n=n, r=r, p=p, maxmem=1 << 28, dklen=size)
        return hashlib.pbkdf2_hmac("sha256", PASSPHRASE, params[0], numbers[0], size)
    for line in lines:
        if line.startswith("DEK-Info: "):
            cipher, iv = line.split()[1].split(",")
            size = {"DES-EDE3-CBC": 24, "AES-128-CBC": 16, "AES-256-CBC": 32}[cipher]
            key = b""
            while len(key) < size:
                key += hashlib.md5(key[-16:] + PASSPHRASE + bytes.fromhex(iv)[:8]).digest()
            return key[:size]
    return None


def cut(secret):
    """Two pieces, skipping the first 16 bytes, where free() writes; both byte orders."""
    out = []
    for s in secret, secret[::-1]:
        starts = {16, len(s) - 16} if len(s) >= 32 else {0, len(s) - 16}
        out += [s[i:i + 16] for i in starts]
    return out


base = {(ROOT / f"{n}.pub").read_text().split()[1]: n for n in ("ed25519", "p256", "p384", "p521", "rsa2048", "rsa3072")}
for pub in ROOT.glob("*.pub"):
    path = pub.with_suffix("")
    source = base.get(pub.read_text().split()[1])
    secrets = openssh_secrets(ROOT / source) if source else ed25519_secrets(pem(path)[2][-32:])
    pieces = [(label, p) for label, secret in secrets.items() for p in cut(secret)]
    if "enc" in path.name:
        # HMAC keeps its key as these two blocks.
        for label, mask in ("passphrase", 0), ("ipad", 0x36), ("opad", 0x5C):
            pieces += [(label, bytes(b ^ mask for b in PASSPHRASE[i:i + 16])) for i in (16, len(PASSPHRASE) - 16)]
        key = file_key(path)
        if key:
            pieces += [("filekey", p) for p in cut(key)]
    else:
        pieces += [("text", line[24:40].encode()) for line in pem(path)[1] if len(line) >= 40]
    pub.with_suffix(".pieces").write_text("".join(f"{l} {bytes(~b & 255 for b in p).hex()}\n" for l, p in pieces))
(ROOT / "passphrase.inverted").write_text(bytes(~b & 255 for b in PASSPHRASE).hex() + "\n")
