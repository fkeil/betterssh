#!/usr/bin/env python3
"""Writes schedule.txt next to this script: two connections, byte for byte, computed from docs/protocol.md
alone (sections 4.1 to 4.7, 6.1, 7.2, 8.2, 10). Shares no code with the Blood side. Python's standard library has
SHA-256 and HMAC; X25519, Ed25519 and AES blocks come from the openssl command; ChaCha20, Poly1305 and GHASH are
written out below and checked against the RFCs first."""
import hashlib, hmac, pathlib, struct, subprocess, tempfile

here = pathlib.Path(__file__).parent
rows = []
H = lambda b: hashlib.sha256(b).digest()
u8 = lambda x: struct.pack(">B", x)
u16 = lambda x: struct.pack(">H", x)
u32 = lambda x: struct.pack(">I", x)
u64 = lambda x: struct.pack(">Q", x)
op8 = lambda b: u8(len(b)) + b
op16 = lambda b: u16(len(b)) + b
sshstring = lambda b: u32(len(b)) + b


def out(name, b):
    rows.append(f"{name}|{b.hex()}")
    return b


def openssl(*args, data=b""):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


# Keys. PKCS#8 and SubjectPublicKeyInfo are a fixed prefix and 32 bytes for these types (RFC 8410).
PRIV = {"x": bytes.fromhex("302e020100300506032b656e04220420"), "ed": bytes.fromhex("302e020100300506032b657004220420")}
PUB = {"x": bytes.fromhex("302a300506032b656e032100"), "ed": bytes.fromhex("302a300506032b6570032100")}


def in_files(*blobs):
    d = tempfile.TemporaryDirectory()
    paths = []
    for i, b in enumerate(blobs):
        p = pathlib.Path(d.name) / str(i)
        p.write_bytes(b)
        paths.append(str(p))
    return d, paths


def public(kind, private):
    d, (p,) = in_files(PRIV[kind] + private)
    with d:
        return openssl("pkey", "-inform", "DER", "-in", p, "-pubout", "-outform", "DER")[-32:]


def x25519(private, peer):
    d, (p, q) = in_files(PRIV["x"] + private, PUB["x"] + peer)
    with d:
        return openssl("pkeyutl", "-derive", "-keyform", "DER", "-inkey", p, "-peerform", "DER", "-peerkey", q)


def ed25519_sign(private, message):
    d, (p, q) = in_files(PRIV["ed"] + private, message)
    with d:
        return openssl("pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", p, "-in", q)


def mlkem(seed):
    """Section 4.3: the public key for a FIPS 203 seed, then a ciphertext and its secret. The ciphertext is random,
    so this part of schedule.txt changes with every run."""
    d, (key, ek, ct, ss) = in_files(b"", b"", b"", b"")
    with d:
        openssl("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + seed.hex(), "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", ek)
        openssl("pkeyutl", "-encap", "-inkey", ek, "-pubin", "-keyform", "DER", "-out", ct, "-secret", ss)
        openssl("pkeyutl", "-decap", "-inkey", key, "-in", ct, "-secret", ss + "2")
        a, b = pathlib.Path(ss).read_bytes(), pathlib.Path(ss + "2").read_bytes()
        assert a == b and len(a) == 32
        return pathlib.Path(ek).read_bytes()[-1184:], pathlib.Path(ct).read_bytes(), a


# RFC 8439.
def chacha_block(key, counter, nonce):
    s = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key) + (counter,) + struct.unpack("<3I", nonce))
    w = s[:]

    def q(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            w[x] = (w[x] + w[y]) & 0xFFFFFFFF
            v = w[z] ^ w[x]
            w[z] = ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF

    for _ in range(10):
        q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15)
        q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(w, s)))


def poly1305(key, m):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    a = 0
    for i in range(0, len(m), 16):
        a = (a + int.from_bytes(m[i:i + 16] + b"\1", "little")) * r % (2**130 - 5)
    return ((a + int.from_bytes(key[16:], "little")) % 2**128).to_bytes(16, "little")


pad16 = lambda b: b + bytes(-len(b) % 16)
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))


def chacha_seal(key, nonce, aad, p):
    c = b"".join(xor(p[i:i + 64], chacha_block(key, 1 + i // 64, nonce)) for i in range(0, len(p), 64))
    mac = pad16(aad) + pad16(c) + struct.pack("<QQ", len(aad), len(c))
    return c + poly1305(chacha_block(key, 0, nonce)[:32], mac)


# NIST SP 800-38D.
def aes_blocks(key, b):
    return openssl("enc", "-aes-256-ecb", "-nopad", "-K", key.hex(), data=b)


def gcm_seal(key, nonce, aad, p):
    h = int.from_bytes(aes_blocks(key, bytes(16)), "big")
    n = (len(p) + 15) // 16
    stream = aes_blocks(key, b"".join(nonce + u32(i + 1) for i in range(n + 1)))
    c = xor(p, stream[16:])

    def mul(x, y):
        z = 0
        for i in range(127, -1, -1):
            if x >> i & 1:
                z ^= y
            y = y >> 1 ^ (0xE1 << 120 if y & 1 else 0)
        return z

    s = 0
    m = pad16(aad) + pad16(c) + u64(8 * len(aad)) + u64(8 * len(c))
    for i in range(0, len(m), 16):
        s = mul(s ^ int.from_bytes(m[i:i + 16], "big"), h)
    return c + xor(s.to_bytes(16, "big"), stream[:16])


assert chacha_seal(bytes(range(0x80, 0xA0)), bytes.fromhex("070000004041424344454647"), bytes.fromhex("50515253c0c1c2c3c4c5c6c7"),
                   b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
                   )[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"  # RFC 8439 section 2.8.2
assert gcm_seal(bytes(32), bytes(12), b"", bytes(16)).hex() == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"  # GCM spec, case 14
SEAL = {1: chacha_seal, 2: gcm_seal}

# Section 4.5.
extract = lambda salt, ikm: hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, n):
    t = b""
    okm = b""
    i = 1
    while len(okm) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:n]


label = lambda secret, name, ctx, n: expand(secret, u16(n) + op8(b"bssh1 " + name) + op8(ctx), n)
derive = lambda secret, name, th: label(secret, name, th, 32)
E = H(b"")
mac = lambda secret, th: hmac.new(label(secret, b"finished", b"", 32), th, hashlib.sha256).digest()


class Way:
    """One direction under one secret (section 4.2)."""

    def __init__(self, suite, secret):
        self.suite, self.secret, self.n = suite, secret, 0
        self.key, self.iv = label(secret, b"key", b"", 32), label(secret, b"iv", b"", 12)

    def seal(self, kind, flags, payload):
        head = u8(kind) + u8(flags | 1) + u32(len(payload) + 16)
        nonce = xor(self.iv, bytes(4) + u64(self.n))
        self.n += 1
        return head + SEAL[self.suite](self.key, nonce, head, payload)


BANNER = b"SSH-2.0-bssh_0.1 native=1\r\n"


class Transcript:
    """Section 4.4."""

    def __init__(self):
        self.b = b"bssh-v1 transcript\0" + op8(BANNER)

    def clear(self, payload):
        self.b += u8(1) + u8(0) + u32(len(payload)) + payload
        return u8(1) + u8(0) + u32(len(payload)) + payload

    def sealed(self, way, payload):
        self.b += u8(1) + u8(1) + u32(len(payload) + 16) + payload
        return way.seal(1, 0, payload)

    def hash(self):
        return H(self.b)


fixed = lambda text: H(text.encode())


def hello(random, suites, group, share, resume):
    b = b"\1BSSH" + u8(1) + u16(1) + random + u8(len(suites)) + b"".join(map(u16, suites)) + op8(b"\1")
    b += u8(1) + u16(group) + op16(share)
    if not resume:
        return b + u16(0)
    n = len(resume)
    data_len = 1 + n * 20 + n * 32
    b += u16(4 + data_len) + u16(1) + u16(data_len) + u8(n) + b"".join(i + u32(a) for i, a, _ in resume)
    head = u8(1) + u8(0) + u32(len(b) + n * 32)
    covered = H(b"bssh-v1 binder\0" + head + b)
    for _, _, psk in resume:
        early = extract(bytes(32), psk)
        b += hmac.new(derive(early, b"binder", E), covered, hashlib.sha256).digest()
    return b


def connection(name, suite, resume=(), index=0xFF, seed=b""):
    t = Transcript()
    c_eph, s_eph = fixed(name + " client key"), fixed(name + " server key")
    ek, ct, kem_secret = mlkem(seed) if seed else (b"", b"", b"")
    group = 0x11EC if seed else 0x001D
    out(name + "_client_key", seed + c_eph)
    out(name + "_hello", t.clear(hello(fixed(name + " client random"), [1, 2], group, ek + public("x", c_eph), resume)))
    full = index == 0xFF
    sh = b"\2" + u16(1) + fixed(name + " server random") + u16(suite) + u8(1 if full else 0) + u16(group)
    sh += op16(ct + public("x", s_eph)) + u8(index) + u16(0)
    flight = t.clear(sh)
    shared = x25519(s_eph, public("x", c_eph))
    assert shared == x25519(c_eph, public("x", s_eph))
    shared = out(name + "_shared", kem_secret + shared)
    th1 = out(name + "_th1", t.hash())
    psk = bytes(32) if full else resume[index][2]
    early = extract(bytes(32), psk)
    hs = extract(derive(early, b"derived", E), shared)
    c_hs, s_hs = Way(suite, derive(hs, b"c hs", th1)), Way(suite, derive(hs, b"s hs", th1))
    out(name + "_c_hs_key_iv", c_hs.key + c_hs.iv)
    out(name + "_s_hs_key_iv", s_hs.key + s_hs.iv)
    if full:
        host = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        blob = sshstring(b"ssh-ed25519") + sshstring(public("ed", host))
        flight += t.sealed(s_hs, b"\3" + op16(blob))
        session_id = out(name + "_session_id", b"bssh-v1\0" + t.hash())
        flight += t.sealed(s_hs, b"\4" + op16(sshstring(b"ssh-ed25519") + sshstring(ed25519_sign(host, session_id))))
    else:
        flight += t.sealed(s_hs, b"\7" + u64(3))
    flight += t.sealed(s_hs, b"\5" + out(name + "_server_finished", mac(s_hs.secret, t.hash())))
    out(name + "_flight", flight)
    th2 = out(name + "_th2", t.hash())
    last = b"" if full else t.sealed(c_hs, b"\7" + u64(0))
    last += t.sealed(c_hs, b"\6" + out(name + "_client_finished", mac(c_hs.secret, t.hash())))
    out(name + "_client_last", last)
    th3 = out(name + "_th3", t.hash())
    master = extract(derive(hs, b"derived", E), bytes(32))
    c_app, s_app = Way(suite, derive(master, b"c app", th2)), Way(suite, derive(master, b"s app", th2))
    out(name + "_c_app", c_app.secret)
    out(name + "_s_app", s_app.secret)
    pair = derive(master, b"resume id", th3)[:16], derive(master, b"resume", th3)
    out(name + "_resume_id", pair[0])
    out(name + "_resume_psk", pair[1])
    return c_app, s_app, pair


c_app, s_app, pair = connection("full", 1)
out("full_methods", c_app.seal(2, 0, b"\5"))  # AuthMethods and its reply
out("full_methods_reply", s_app.seal(2, 0, b"\6\3"))
out("full_rekey", c_app.seal(7, 0, b"\1"))
after = Way(1, derive(c_app.secret, b"upd", b""))
out("full_after_rekey", after.seal(6, 0, u64(0)))

other = fixed("another id")[:16], fixed("another secret")
out("other_id", other[0])
out("other_psk", other[1])
c_app, s_app, _ = connection("resume", 2, [(*other[:1], 1, other[1]), (pair[0], 5, pair[1])], 1)
# The client's frame 3 again: CH_DATA "ls" on channel 1, with REPLAY and, as its first probe, ACKREQ.
out("resume_replay", c_app.seal(3, 4 | 8, u64(3) + b"\4" + u32(1) + b"\0" + b"ls"))
out("resume_opened", s_app.seal(8, 0, b"\7" + fixed("handle")[:16]))
connection("hybrid", 2, seed=fixed("ml-kem d") + fixed("ml-kem z"))
(here / "schedule.txt").write_text("\n".join(rows) + "\n")
