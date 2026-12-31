#!/usr/bin/env bash
# The number of bssh. client/update/version.blood is the place for it, and two others need a copy: the package, which Windows shows among the
# properties of bssh.exe, and bssh-ksm.
#
#     release/version.sh            says it
#     release/version.sh --check    fails if one of the copies is another one
#     release/version.sh 0.2.0      changes all of them
cd "$(dirname "$0")/.." || exit 1
set -e
place=client/update/version.blood
one() { sed -n "$2" "$1" | head -n 1; }
now() {
    one $place 's/^pub const NUMBER: str = "\(.*\)"$/\1/p'
    one client/package.blood 's/^    version: "\(.*\)"$/\1/p'
    one ksm/Cargo.toml 's/^version = "\(.*\)"$/\1/p'
    sed -n '/^name = "bssh-ksm"$/{n;s/^version = "\(.*\)"$/\1/p}' ksm/Cargo.lock
}
case "$1" in
    "") now | head -n 1; exit ;;
    --check) ;;
    *)
        [[ "$1" =~ ^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$ ]] || { echo "A version is three numbers, as in 0.2.0" >&2; exit 1; }
        sed -i "s/^pub const NUMBER: str = \".*\"$/pub const NUMBER: str = \"$1\"/" $place
        sed -i "s/^    version: \".*\"$/    version: \"$1\"/" client/package.blood
        sed -i "0,/^version = \".*\"$/s//version = \"$1\"/" ksm/Cargo.toml
        sed -i "/^name = \"bssh-ksm\"$/{n;s/^version = \".*\"$/version = \"$1\"/}" ksm/Cargo.lock ;;
esac
[ "$(now | wc -l)" = 4 ] && [ "$(now | sort -u | wc -l)" = 1 ] || { echo "The number of bssh is not the same everywhere:" $(now) "($place, client/package.blood, ksm/Cargo.toml, ksm/Cargo.lock). To set it: release/version.sh 0.2.0" >&2; exit 1; }
