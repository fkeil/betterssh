#!/usr/bin/env python3
"""Writes modp.txt next to this script: Diffie-Hellman in groups 14 and 16, worked out by Python alone.
Each line: group, a, g^a, b, g^b, g^ab, p. The primes come from their formula in RFC 3526."""
import hashlib, pathlib


def arctan_inverse(x, one):
    total = term = one // x
    n, sign = 3, -1
    while term:
        term //= x * x
        total += sign * (term // n)
        n, sign = n + 2, -sign
    return total


one = 1 << 4300
pi = 4 * (4 * arctan_inverse(5, one) - arctan_inverse(239, one))
rows = []
for group, bits, c in (("14", 2048, 124476), ("16", 4096, 240904)):
    p = 2**bits - 2 ** (bits - 64) - 1 + 2**64 * ((pi >> (4300 - (bits - 130))) + c)
    a, b = (int.from_bytes(hashlib.shake_256(f"bssh {group} {s}".encode()).digest(64), "big") for s in "ab")
    # A result that starts with a zero byte: its width must stay.
    while pow(2, a * b, p) >> (bits - 8):
        b += 1
    rows.append("|".join([group] + [n.to_bytes(bits // 8, "big").hex() for n in (a, pow(2, a, p), b, pow(2, b, p), pow(2, a * b, p), p)]))
(pathlib.Path(__file__).parent / "modp.txt").write_text("".join(f"modp|{r}\n" for r in rows))
