#!/bin/bash
# Fills directory $1 with key files from the real ssh-keygen and openssl: NAME and NAME.pub. Names with
# "enc" use the passphrase $2.
set -e; cd "$1"; umask 077; P=${2:-correct horse}
{
  ssh-keygen -q -t ed25519 -N '' -C 'user@host' -f ed25519 &
  for b in 256 384 521; do ssh-keygen -q -t ecdsa -b $b -N '' -C 'user@host' -f p$b & done
  for b in 2048 3072; do ssh-keygen -q -t rsa -b $b -N '' -C 'user@host' -f rsa$b & done
  wait
}
# as NAME FROM SSH-KEYGEN-OPTIONS...: the same key, rewritten in another format
as() { local n=$1 f=$2; shift 2; cp $f $n; cp $f.pub $n.pub; ssh-keygen -q -p -P '' -f $n "$@" >/dev/null; }
for c in aes256-ctr aes192-ctr aes128-ctr aes256-cbc aes192-cbc aes128-cbc aes256-gcm@openssh.com aes128-gcm@openssh.com chacha20-poly1305@openssh.com; do
  as enc-$c ed25519 -N "$P" -a 2 -Z $c &
done
for k in p256 p384 p521 rsa2048; do
  as enc-$k $k -N "$P" -a 2 &
  as pem-$k $k -N '' -m PEM & as pem-enc-$k $k -N "$P" -m PEM &
  as pkcs8-$k $k -N '' -m PKCS8 & as pkcs8-enc-$k $k -N "$P" -m PKCS8 &
done
# ossl NAME FROM OPENSSL-ARGUMENTS...
ossl() { local n=$1 f=$2; shift 2; openssl "$@" -out $n 2>/dev/null; cp $f.pub $n.pub; }
wait
ossl ossl-enc-scrypt p256 pkcs8 -topk8 -scrypt -in pkcs8-p256 -passout "pass:$P" &
ossl ossl-enc-3des p256 pkcs8 -topk8 -v2 des3 -in pkcs8-p256 -passout "pass:$P" &
ossl ossl-enc-iter rsa2048 pkcs8 -topk8 -v2 aes-256-cbc -iter 50000 -in pkcs8-rsa2048 -passout "pass:$P" &
ossl ossl-enc-dek-3des rsa2048 rsa -traditional -des3 -in pkcs8-rsa2048 -passout "pass:$P" &
ossl ossl-enc-dek-256 p384 ec -aes256 -in pkcs8-p384 -passout "pass:$P" &
ossl ossl-ed25519-raw ed25519 genpkey -algorithm ed25519 &
wait
ssh-keygen -y -f ossl-ed25519-raw >ossl-ed25519-raw.pub 2>/dev/null || {
  # Older ssh-keygen cannot read Ed25519 in PKCS#8.
  printf 'ssh-ed25519 ' >ossl-ed25519-raw.pub
  { printf '\0\0\0\013ssh-ed25519\0\0\0\040'; openssl pkey -in ossl-ed25519-raw -pubout -outform DER | tail -c 32; } | base64 -w0 >>ossl-ed25519-raw.pub
}
# Keys bssh must refuse.
mkdir refused
openssl genrsa -traditional -out refused/rsa1024 1024 2>/dev/null &
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out refused/secp256k1 2>/dev/null &
openssl genpkey -algorithm X25519 -out refused/x25519 2>/dev/null &
openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES -in pkcs8-p256 -passout "pass:$P" -out refused/enc-pbes1 2>/dev/null &
wait
