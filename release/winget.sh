#!/usr/bin/env bash
# Makes the three files with which winget finds bssh, out of release/winget and the signed list of a release. It sends them nowhere (docs/install.md section 5).
#
#     release/winget.sh DIRECTORY TO     DIRECTORY has the bssh-release.txt of the release and its zips
here=$(cd "$(dirname "$0")" && pwd) || exit 1
set -e -o pipefail
umask 022
no() { echo "$*" >&2; exit 1; }
[ $# = 2 ] && [ -f "$1/bssh-release.txt" ] || no "usage: release/winget.sh DIRECTORY TO     with the bssh-release.txt of a release in DIRECTORY"
from=$1 to=$2
said() { sed '1,/^$/d' "$from/bssh-release.txt" | awk -v n="$#" -v a="$1" -v b="$2" '$1 == a && (n == 1 || $4 == b) { print n == 1 ? $2 : $3; exit }'; }
version=$(said version) date=$(said date)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || no "$from/bssh-release.txt has no version or no date"
change=(-e "s/@VERSION@/$version/g" -e "s/@DATE@/$date/")
for computer in x86_64 arm64; do
    zip=bssh-windows-$computer.zip sum=$(said download "bssh-windows-$computer.zip")
    [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || no "$from/bssh-release.txt has no $zip"
    [ "$(sha256sum <"$from/$zip" | cut -d ' ' -f 1)" = "$sum" ] || no "$from/$zip is not the one in bssh-release.txt"
    # What winget starts in it.
    unzip -l "$from/$zip" | tr '\\' / | grep -q " bssh-windows-$computer/bssh\.exe\$" || no "$zip has no bssh-windows-$computer/bssh.exe"
    change+=(-e "s/@${computer^^}@/${sum^^}/")
done
mkdir -p "$to"
for f in "$here"/winget/*.yaml; do sed "${change[@]}" "$f" >"$to/$(basename "$f")"; done
if grep -n '@[A-Z0-9_]*@' "$to"/*.yaml >&2; then no "something has no value"; fi
echo "ok: $to"
