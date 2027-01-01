#!/usr/bin/env bash
# Makes the packages for Debian and Ubuntu out of a directory that release.sh has built: bssh_amd64.deb with the client, and bssh-server_amd64.deb.
# What is in them beside the programs is in release/deb. The same programs, commit and dpkg give the same bytes, and release/make.sh relies on that.
#
#     release/deb.sh DIRECTORY TO        ends with 3 if this computer has no dpkg-deb
cd "$(dirname "$0")/.." || exit 1
set -e -o pipefail
umask 022
[ $# = 2 ] && [ -f "$1/bssh" ] && [ -d "$2" ] || { echo "usage: release/deb.sh DIRECTORY TO" >&2; exit 1; }
command -v dpkg-deb >/dev/null || { echo "there is no dpkg-deb here" >&2; exit 3; }
from=$1 to=$2 version=$(release/version.sh)
# The time of every file, and that of the changelog.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
# With more than one thread xz cuts the data in other places.
export SOURCE_DATE_EPOCH DPKG_DEB_THREADS_MAX=1 LC_ALL=C
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# PACKAGE: what both have, and then the file itself.
finish() {
    local root=$work/$1 doc=$work/$1/usr/share/doc/$1 f
    install -d "$doc" "$root/DEBIAN"
    install -m 644 release/deb/copyright LICENSE NOTICE THIRD-PARTY.txt "$doc/"
    printf '%s (%s) stable; urgency=medium\n\n  * What is new: https://github.com/fkeil/betterssh/releases/tag/v%s\n\n -- %s  %s\n' "$1" "$version" "$version" \
        "$(sed -n 's/^Maintainer: //p' "release/deb/$1/control")" "$(date -u -R -d "@$SOURCE_DATE_EPOCH")" | gzip -9n >"$doc/changelog.gz"
    for f in preinst postinst prerm postrm conffiles; do
        [ ! -f "release/deb/$1/$f" ] || install -m "$([ $f = conffiles ] && echo 644 || echo 755)" "release/deb/$1/$f" "$root/DEBIAN/"
    done
    (cd "$root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z | xargs -0 md5sum) >"$root/DEBIAN/md5sums"
    sed "s/@VERSION@/$version/; s/@SIZE@/$(du -sk --apparent-size --exclude=DEBIAN "$root" | cut -f 1)/" "release/deb/$1/control" >"$root/DEBIAN/control"
    find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    # Not zstd, which an older dpkg does not know.
    dpkg-deb --root-owner-group -Zxz --build "$root" "$to/$1_amd64.deb" >/dev/null
    echo "ok: $to/$1_amd64.deb"
}

# bssh-ksm has to lie beside bssh, and is no command for people. So both are in a directory of their own, and the PATH has a link.
root=$work/bssh
install -d "$root/usr/bin" "$root/usr/lib/bssh" "$root/usr/share/doc/bssh"
install -m 755 "$from/bssh" "$root/usr/lib/bssh/"
install -m 644 release/deb/bssh/packaged "$root/usr/lib/bssh/"
ln -s ../lib/bssh/bssh "$root/usr/bin/bssh"
if [ -f "$from/bssh-ksm" ]; then
    install -m 755 "$from/bssh-ksm" "$root/usr/lib/bssh/"
    install -m 644 "$from/bssh-ksm-licences.txt" "$root/usr/share/doc/bssh/"
fi
finish bssh

root=$work/bssh-server
install -d "$root/usr/sbin" "$root/usr/lib/systemd/system" "$root/etc/bssh" "$root/etc/pam.d" "$root/usr/share/doc/bssh-server"
# For second factors, which are off until the settings say otherwise. The server never makes this itself.
install -d -m 700 "$root/var" "$root/var/lib" "$root/var/lib/bssh" "$root/var/lib/bssh/mfa"
chmod 755 "$root/var" "$root/var/lib"
install -m 755 "$from/bssh-server" "$root/usr/sbin/"
sed 's|/usr/local/sbin/|/usr/sbin/|' server/install/bssh.service >"$root/usr/lib/systemd/system/bssh.service"
install -m 644 release/deb/bssh-server/server.conf "$root/etc/bssh/"
install -m 644 release/deb/bssh-server/pam "$root/etc/pam.d/bssh"
install -m 644 release/deb/bssh-server/README.Debian "$root/usr/share/doc/bssh-server/"
finish bssh-server
