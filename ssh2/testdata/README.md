# Test data

- `rfc9500.pem`: the published test keys of RFC 9500 (testRSA2048, testECCP256, testECCP384, testECCP521), copied from the
  RFC. Everybody has these private keys; they protect nothing.
- `security_keys.txt`: name, key blob, signed message and signature, in hex. Taken from `regress/unittests/sshsig/testdata`
  (`ed25519_sk`, `ecdsa_sk`) of OpenSSH, tag `V_10_2_P1`, under OpenSSH's BSD licence. The message is the blob that `sshsig.c`
  signs for `signed-data`.
