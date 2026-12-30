# Test data

- `security_keys.txt`: name, key blob, signed message and signature, in hex. Taken from `regress/unittests/sshsig/testdata`
  (`ed25519_sk`, `ecdsa_sk`) of OpenSSH, tag `V_10_2_P1`, under OpenSSH's BSD licence. The message is the blob that `sshsig.c`
  signs for `signed-data`.
