#!/bin/sh
# Puts bssh-server beside the running SSH server, on port 2222. Run as root on a TEST machine. "install.sh remove" takes it away again.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this as root: sudo sh install.sh"; exit 1; }
if [ "${1:-}" = remove ]; then
    systemctl disable --now bssh.service || true
    rm -f /etc/systemd/system/bssh.service /usr/local/sbin/bssh-server /etc/pam.d/bssh /etc/bssh/server.conf
    rmdir /etc/bssh 2>/dev/null || true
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
echo "Port 2222" > /etc/bssh/server.conf
install -m 644 bssh.service /etc/systemd/system/bssh.service
/usr/local/sbin/bssh-server -t
systemctl daemon-reload
systemctl enable --now bssh.service
sleep 1
systemctl --no-pager --lines 5 status bssh.service
echo "Ready. From another computer: ./bssh -p 2222 user@this-machine"
