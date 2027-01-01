#!/usr/bin/env bash
# Makes a release out of what release.sh and windows/release.sh have built: the list that every bssh asks for, signed, and a package for each computer
# (docs/install.md). It uploads nothing, and tells what to do with the result.
#
#     release/make.sh KEY.pem            the private key, which lies somewhere else and is only yours to read
#     release/make.sh --public KEY.pem   what goes into client/update/keys.blood for this key, once
#
# How to make a key, with a password on it: docs/install.md section 5
cd "$(dirname "$0")/.." || exit 1
set -e -o pipefail
no() { echo "$*" >&2; exit 1; }
only_public=0
if [ "$1" = --public ]; then only_public=1; shift; fi
key=$1
[ $# = 1 ] && [ -n "$key" ] || no "usage: release/make.sh [--public] KEY.pem"

# The key. Whoever has it can put a program on every computer with bssh.
[ -f "$key" ] && [ -O "$key" ] || no "$key has to be a file of yours"
case "$(stat -Lc %a "$key")" in *00) ;; *) no "Others can read $key. If nobody has, now nobody can:   chmod 600 $key" ;; esac
case "$(realpath "$key")" in "$(realpath .)"/*) no "$key lies in the repository, from where it could get to everybody. Please keep it somewhere else" ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
openssl pkey -in "$key" -pubout -out "$work/public.pem" || no "$key is no private key, or the password is wrong"
[ "$(openssl pkey -pubin -in "$work/public.pem" -noout -text | head -n 1)" = "ED25519 Public-Key:" ] || no "$key is no Ed25519 key"
public=$(openssl pkey -pubin -in "$work/public.pem" -outform DER | tail -c 32 | base64 -w 0)
[ $only_public = 0 ] || { echo "$public"; exit; }

# One state of the sources for everything.
release/version.sh --check
version=$(release/version.sh)
[ -z "$(git status --porcelain)" ] || no "There are changes that are in no commit. A release is made of a commit."
commit=$(git log -1 --format=%h)
sed -n '/^pub const KEYS/p' client/update/keys.blood | grep -qF "\"$public\"" || no "The public key of $key is not in client/update/keys.blood, so no bssh would take this release. It is   $public"

to=out/release-$version
rm -rf "$to" && mkdir -p "$to"
body=$work/body
printf 'bssh-release 1\nversion %s\ndate %s\n' "$version" "$(date -u +%F)" >"$body"

# COMPUTER ARCHIVE PROGRAM FILE...: the files of a package that belong to an installed bssh. `x` in front of a program.
package() {
    local computer=$1 archive=$2 program=$3 dir=$work/$1/$(basename "$2" | sed 's/\.\(tar\.gz\|zip\)$//') f name n
    shift 3
    [ -f "$archive" ] || no "$archive is not there. To build it: release.sh, and windows/release.sh for Windows"
    mkdir -p "$work/$computer"
    case "$archive" in *.zip) unzip -q "$archive" -d "$work/$computer" ;; *) tar -xzf "$archive" -C "$work/$computer" ;; esac
    local from; from=$(cat "$dir/version.txt" "$dir/check/version.txt" 2>/dev/null | head -n 1 || true)
    case "$from" in "bssh package $commit of "*changed*) no "$archive was built with changes that are in no commit" ;; "bssh package $commit of "*) ;; *) no "$archive is not of this commit ($commit), but: ${from:-nobody knows}. Please build it again" ;; esac
    for f in "$@"; do [ -f "$dir/${f#x}" ] || no "$archive has no ${f#x}"; done
    # What this very program knows. A bssh with another key would never take the next release.
    grep -qF "$public" "$dir/$program" || no "$program in $archive does not know the public key of $key"
    for f in BSSH_TEST_UPDATE BSSH-TRIED; do ! grep -qF "$f" "$dir/$program" || no "$program in $archive is that of the tests"; done
    case "$computer" in
        windows-*) says=$(python3 -I - "$dir/$program" <<'END'
import re, sys
# The value of ProductVersion in the resources, as Windows shows it.
b = open(sys.argv[1], "rb").read().split("ProductVersion\0".encode("utf-16-le"))
m = re.match(rb"(?:\0\0)*((?:[0-9.]\0)+)", b[-1]) if len(b) > 1 else None
print(m[1].decode("utf-16-le") if m else "nothing")
END
        ) ;;
        *) says=$("$dir/$program" -V 2>&1); says=${says#bssh } ;;
    esac
    [ "$says" = "$version" ] || no "$program in $archive says that it is $says, and not $version"
    name=bssh-$computer.pack
    { echo "bssh-pack 1"; for f in "$@"; do n=-; [ "$f" = "${f#x}" ] || n=x; echo "$n $(stat -c %s "$dir/${f#x}") ${f#x}"; done; echo; for f in "$@"; do cat "$dir/${f#x}"; done; } >"$to/$name"
    [ "$(stat -c %s "$to/$name")" -le 134217728 ] || no "$name is longer than a bssh takes"
    echo "package $computer $(stat -c %s "$to/$name") $(sha256sum <"$to/$name" | cut -d ' ' -f 1) $name" >>"$body"
    offer "$archive"
}
offer() { # ARCHIVE: for people who check the first download themselves (docs/install.md section 4). No bssh reads this line.
    cp "$1" "$to/"
    echo "download $(stat -c %s "$1") $(sha256sum <"$1" | cut -d ' ' -f 1) $(basename "$1")" >>"$body"
}
package linux-x86_64 out/bssh-linux-x86_64.tar.gz bssh xbssh xbssh-ksm LICENSE NOTICE THIRD-PARTY.txt bssh-ksm-licences.txt
for a in x86_64 arm64; do package windows-$a out/bssh-windows-$a.zip bssh.exe xbssh.exe xbssh-ksm.exe vcruntime140.dll README.txt LICENSE NOTICE THIRD-PARTY.txt bssh-ksm-licences.txt; done
# Those for Debian and Ubuntu have to be made of the programs that were looked at above: then the same bytes come out once more.
mkdir "$work/deb"
release/deb.sh "$work/linux-x86_64/bssh-linux-x86_64" "$work/deb" >/dev/null || no "The packages for Debian and Ubuntu cannot be made"
for f in bssh_amd64.deb bssh-server_amd64.deb; do
    [ -f "out/$f" ] || no "out/$f is not there. To build it: release.sh"
    cmp -s "out/$f" "$work/deb/$f" || no "out/$f is not made of out/bssh-linux-x86_64.tar.gz and this commit. Please run release.sh again"
    offer "out/$f"
done

openssl pkeyutl -sign -rawin -inkey "$key" -in "$body" -out "$work/signature"
openssl pkeyutl -verify -rawin -pubin -inkey "$work/public.pem" -in "$body" -sigfile "$work/signature" >/dev/null || no "The signature is wrong. Nothing is ready"
{ echo "signature $(base64 -w 0 "$work/signature")"; echo; cat "$body"; } >"$to/bssh-release.txt"
# For winget. Beside the release, because nobody uploads it there.
rm -rf "out/winget-$version"
release/winget.sh "$to" "out/winget-$version" >/dev/null || no "The files for winget cannot be made"
cat "$body"
cat <<END

ok: $to is bssh $version. All of its files belong into one release on GitHub:
  1. Make a release as a draft, with the tag v$version on the commit $commit.
  2. Upload every file of $to into it, with these names.
  3. Look at it, and publish it as the latest release, not as a pre-release. From then on every bssh that looks for it installs it.
For winget, once the release is public: out/winget-$version (docs/install.md section 5).
A release that turns out to be bad is not taken back: every bssh that has seen its number refuses an older one. Make a new one with a higher number.
END
