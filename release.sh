#!/usr/bin/env bash
# Builds what is given to others: out/bssh-linux-x86_64.tar.gz with the programs and the installer of the server, and the same programs as packages for
# Debian and Ubuntu (release/deb.sh). They run on every 64-bit Intel or AMD processor, and with glibc 2.34 or newer (Ubuntu 22.04, Debian 12) and
# OpenSSL 3. Without Rust (ksm/build.sh) there is no bssh-ksm in them, and their bssh knows no vaults of Keeper.
cd "$(dirname "$0")" || exit 1
set -e
export PATH="$HOME/.blood/bin:$PATH"
export BLOOD_NO_RELR=1    # Otherwise glibc 2.36 is needed.
export BLOOD_CPU=generic  # Otherwise the processor needs AVX2.
to=out/bssh-linux-x86_64
rm -rf "$to" out/bssh_amd64.deb out/bssh-server_amd64.deb && mkdir -p "$to"
blood build bssh.main --release -o "$to/bssh" & a=$!
blood build server.main --release -o "$to/bssh-server" & b=$!
ksm/build.sh "$to/bssh-ksm" 2>out/ksm.log & c=$!
wait "$a" && wait "$b"
keeper=0; wait "$c" || keeper=$?
[ $keeper = 0 ] || [ $keeper = 3 ] || { tail -n 30 out/ksm.log; exit 1; }
for p in "$to"/bssh*; do
    if objdump -p -T "$p" | grep -E 'GLIBC_(2\.(3[5-9]|[4-9][0-9])|ABI)'; then echo "$p needs a newer glibc than 2.34"; exit 1; fi
done
echo "bssh package $(git log -1 --format='%h of %cs')$([ -z "$(git status --porcelain)" ] || echo ', changed')" >"$to/version.txt"
# Nothing about the computer that builds it.
if grep -qaF "$PWD" "$to"/bssh*; then echo "a program has the directory of the build in it: $PWD"; exit 1; fi
cp server/install/install.sh server/install/bssh.service LICENSE NOTICE THIRD-PARTY.txt "$to/"
[ $keeper = 0 ] && cp ksm/LICENCES.txt "$to/bssh-ksm-licences.txt"
tar -C out --owner=0 --group=0 --numeric-owner -czf "$to.tar.gz" "$(basename "$to")"
echo "ok: $to.tar.gz"
deb=0; release/deb.sh "$to" out || deb=$?
[ $deb = 0 ] || [ $deb = 3 ] || exit 1
[ $deb = 0 ] || echo "WITHOUT the packages for Debian and Ubuntu"
[ $keeper = 0 ] || { echo "WITHOUT Keeper:"; cat out/ksm.log; }
