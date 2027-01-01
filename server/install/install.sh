#!/bin/sh
# Puts bssh-server beside the running SSH server, on port 2222. Run as root on a TEST machine. "install.sh remove" takes it away again.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this as root: sudo sh install.sh"; exit 1; }
# What is in /etc belongs to that package then, and its server would be stopped by "remove".
[ ! -e /usr/sbin/bssh-server ] || { echo "This computer has the package bssh-server, which is another way to install the same. To remove that: apt remove bssh-server"; exit 1; }
if [ "${1:-}" = remove ]; then
    systemctl disable --now bssh.service || true
    rm -f /etc/systemd/system/bssh.service /usr/local/sbin/bssh-server /etc/pam.d/bssh /etc/bssh/server.conf
    rmdir /etc/bssh 2>/dev/null || true
    # Of a server that was killed.
    rm -f /run/bssh/attach.sock
    rmdir /run/bssh 2>/dev/null || true
    rmdir /var/lib/bssh/mfa /var/lib/bssh 2>/dev/null || true
    [ ! -d /var/lib/bssh ] || echo "/var/lib/bssh stays, because there are second factors of accounts in it."
    systemctl daemon-reload
    # Only the account that this script makes.
    if [ "$(getent passwd bssh | cut -d: -f6)" = /nonexistent ]; then userdel bssh; fi
    echo "Removed. The normal SSH server was not touched."
    exit 0
fi
[ -e /etc/pam.d/sshd ] || { echo "/etc/pam.d/sshd is missing: install openssh-server first"; exit 1; }
for f in /etc/bssh/server.conf /etc/pam.d/bssh /etc/systemd/system/bssh.service; do
    [ ! -e "$f" ] || { echo "$f is there already. Run \"sh install.sh remove\" first."; exit 1; }
done
install -m 755 bssh-server /usr/local/sbin/bssh-server
id bssh >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin bssh
cp /etc/pam.d/sshd /etc/pam.d/bssh
mkdir -p /etc/bssh
# For second factors, which are off until the settings say otherwise. The server never makes this itself.
install -d -m 700 /var/lib/bssh /var/lib/bssh/mfa
echo "Port 2222" > /etc/bssh/server.conf
install -m 644 bssh.service /etc/systemd/system/bssh.service
/usr/local/sbin/bssh-server -t
systemctl daemon-reload
systemctl enable --now bssh.service
sleep 1
systemctl --no-pager --lines 5 status bssh.service
echo "Ready. From another computer: ./bssh -p 2222 user@this-machine"
