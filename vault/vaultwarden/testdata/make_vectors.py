#!/usr/bin/env python3
"""Writes vectors.txt: texts that Bitwarden's V1 encryption has made, worked out without any code of bssh, with Python's hashlib, hmac and
cryptography and with `openssl kdf` (3.2 or newer) for Argon2id.

The rows of kind `bitwarden` are from Bitwarden's own test account, test@bitwarden.com with the password asdfasdfasdf, as it is published in
sdk-internal, crates/bitwarden-core/src/client/test_accounts.rs: its clients have made them. Run it with that file as the argument to write everything anew."""
import base64, hashlib, hmac, re, subprocess, sys
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def expand(key, info): return hmac.new(key, info + b"\x01", hashlib.sha256).digest()
def stretch(master): return expand(master, b"enc") + expand(master, b"mac")
def b64(b): return base64.b64encode(b).decode()
def seal(text, key, iv):
    pad = padding.PKCS7(128).padder()
    c = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).encryptor()
    data = c.update(pad.update(text) + pad.finalize()) + c.finalize()
    return f"2.{b64(iv)}|{b64(data)}|{b64(hmac.new(key[32:], iv + data, hashlib.sha256).digest())}"
def unseal(text, key):
    iv, data, mac = (base64.b64decode(p) for p in text[2:].split("|"))
    assert hmac.compare_digest(mac, hmac.new(key[32:], iv + data, hashlib.sha256).digest())
    c = Cipher(algorithms.AES(key[:32]), modes.CBC(iv)).decryptor()
    pad = padding.PKCS7(128).unpadder()
    return pad.update(c.update(data) + c.finalize()) + pad.finalize()
def pbkdf2(password, mail, rounds): return hashlib.pbkdf2_hmac("sha256", password, mail.strip().lower().encode(), rounds)
def argon2(password, mail, rounds, mib, lanes):
    salt = hashlib.sha256(mail.strip().lower().encode()).hexdigest()
    opts = [f"hexpass:{password.hex()}", f"hexsalt:{salt}", f"iter:{rounds}", f"memcost:{mib * 1024}", f"lanes:{lanes}"]
    out = subprocess.run(["openssl", "kdf", "-keylen", "32", *[x for o in opts for x in ("-kdfopt", o)], "ARGON2ID"], capture_output=True, text=True, check=True).stdout
    return bytes.fromhex(out.strip().replace(":", ""))

rows = []
sql = open(sys.argv[1], encoding="utf-8").read()
sql = sql[sql.index("INSERT INTO vault_dev.dbo.[User]"):sql.index("INSERT INTO vault_dev.dbo.Organization")]
sealed_key, sealed_private = re.findall(r"N '(2\.[^']*)'", sql)
user = unseal(sealed_key, stretch(pbkdf2(b"asdfasdfasdf", "test@bitwarden.com", 600000)))
private = unseal(sealed_private, user)
serialization.load_der_private_key(private, None)  # It really is the RSA key of the account.
rows.append(("bitwarden", b"asdfasdfasdf".hex(), "test@bitwarden.com", "pbkdf2 600000 0 0", sealed_key, user.hex(), sealed_private, hashlib.sha256(private).hexdigest()))
key, iv = bytes((7 * i + 3) % 256 for i in range(64)), bytes(range(16))
password, mail = "correct horse \u00e9".encode(), "Anna@Example.com"
for name, master in (("pbkdf2 6000 0 0", pbkdf2(password, mail, 6000)), ("argon2 3 16 4", argon2(password, mail, 3, 16, 4))):
    text = "Gr\u00fc\u00dfe".encode()
    rows.append(("made", password.hex(), mail, name, seal(key, stretch(master), iv), key.hex(), seal(text, key, iv), hashlib.sha256(text).hexdigest()))
print("# Written by make_vectors.py: kind, password in hex, mail address, key derivation, sealed account key, account key in hex, a text sealed with it, SHA-256 of the text.")
for r in rows: print(";".join(r))
