#!/usr/bin/env python3
"""Writes wycheproof.txt next to this script. See README.md."""
import json, pathlib, sys

here = pathlib.Path(__file__).parent
src = pathlib.Path(sys.argv[1])
rows = []


def tests(name):
    seen = {}
    for g in json.loads((src / f"{name}.json").read_text())["testGroups"]:
        for t in g["tests"]:
            key = (g.get("keySize"), g.get("ivSize"), g.get("tagSize"), t["result"], tuple(t.get("flags", [])))
            seen[key] = seen.get(key, 0) + 1
            if seen[key] <= (12 if name.startswith("mlkem") else 3):
                yield g, t


def row(kind, t, *fields):
    rows.append("|".join([kind, str(t["tcId"]), t["result"], *fields]))


for name, group in [("x25519_test", "x25519"), ("ecdh_secp256r1_ecpoint_test", "p256"),
                    ("ecdh_secp384r1_ecpoint_test", "p384"), ("ecdh_secp521r1_ecpoint_test", "p521")]:
    n = {"x25519": 32, "p256": 32, "p384": 48, "p521": 66}[group]
    for g, t in tests(name):
        d = bytes.fromhex(t["private"])
        d = d.lstrip(b"\0").rjust(n, b"\0") if group != "x25519" else d
        row("ecdh", t, group, t["public"], d.hex(), t["shared"])
for g, t in tests("ed25519_test"):
    row("ed25519", t, g["publicKey"]["pk"], t["msg"], t["sig"])
for size, h in [("256", "256"), ("384", "384"), ("521", "512")]:
    for g, t in tests(f"ecdsa_secp{size}r1_sha{h}_p1363_test"):
        row("ecdsa", t, "p" + size, g["publicKey"]["uncompressed"], t["msg"], t["sig"])
for name, h in [("rsa_signature_2048_sha256_test", "256"), ("rsa_signature_2048_sha512_test", "512"),
                ("rsa_signature_4096_sha512_test", "512")]:
    for g, t in tests(name):
        row("rsa", t, h, g["publicKey"]["modulus"], g["publicKey"]["publicExponent"], t["msg"], t["sig"])
for name, alg in [("chacha20_poly1305_test", "chacha"), ("aes_gcm_test", "gcm")]:
    for g, t in tests(name):
        if g["ivSize"] == 96 and g["tagSize"] == 128 and g["keySize"] != 192:
            row("aead", t, alg + str(g["keySize"]), t["key"], t["iv"], t["aad"], t["msg"], t["ct"], t["tag"])
for g, t in tests("hkdf_sha256_test"):
    row("hkdf", t, t["ikm"], t["salt"], t["info"], str(t["size"]), t["okm"])
for name, h in [("hmac_sha1_test", "1"), ("hmac_sha256_test", "256"), ("hmac_sha512_test", "512")]:
    for g, t in tests(name):
        if g["tagSize"] == {"1": 160, "256": 256, "512": 512}[h]:
            row("hmac", t, h, t["key"], t["msg"], t["tag"])
for g, t in tests("mlkem_768_test"):
    if len(t["seed"]) == 128:
        row("mlkem", t, t["seed"], t.get("ek", ""), t["c"], t["K"])
for g, t in tests("mlkem_768_encaps_test"):
    if t["result"] == "invalid":
        row("mlkem_ek", t, t["ek"])
(here / "wycheproof.txt").write_text("\n".join(rows) + "\n")
