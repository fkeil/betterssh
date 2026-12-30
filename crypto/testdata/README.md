# Test vectors

One vector per line: a name, then `|`-separated hex fields.

- `wycheproof.txt`: from [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1`, commit
  `cb2308fa39a7451e03405ef4796d62dc9924d82d`, Copyright Google LLC and the C2SP contributors, licensed under the
  [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). Changed: at most three cases (ML-KEM: twelve)
  for each combination of flags and result, and converted from JSON by `gen_vectors.py DIR`.
- `standards.txt`: copied by hand from RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF), RFC 4231
  (HMAC-SHA-2), RFC 2202 (HMAC-SHA-1), FIPS 180-4 (SHA-2), NIST SP 800-38A F.5 (AES-CTR),
  draft-ietf-sshm-chacha20-poly1305-02 appendix A, and OpenBSD's
  `regress/lib/libutil/bcrypt_pbkdf/bcrypt_pbkdf_test.c`.
- `modp.txt`: written by `gen_modp.py`, which uses nothing but Python's integers and the formulas of RFC 3526.
