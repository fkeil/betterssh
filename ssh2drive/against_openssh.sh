#!/usr/bin/env bash
# Runs the engine against the installed OpenSSH, both ways: ssh2drive/against_openssh.sh [PATTERN]
# Not part of test.sh. For about a minute it runs sshd and the test driver on 127.0.0.1 as this user; both let in only keys
# made for this run. Nothing outside a temporary directory is read or changed.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export PATH="$HOME/.blood/bin:$PATH"
only=${1:-.}
sshd=$(command -v sshd || echo /usr/sbin/sshd)
me=$(id -un)
sftp_server=/usr/lib/openssh/sftp-server
mkdir -p out
blood build ssh2drive.main --release -o out/ssh2drive >/dev/null || exit 1
drive=$PWD/out/ssh2drive
dir=$(mktemp -d)
mkdir "$dir/result"
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$dir"' EXIT
export HOME=$dir # No program below finds a real ~/.ssh.
unset SSH_AUTH_SOCK

declare -A made=([ed25519]="-t ed25519" [ecdsa256]="-t ecdsa -b 256" [ecdsa384]="-t ecdsa -b 384" [ecdsa521]="-t ecdsa -b 521" [rsa]="-t rsa -b 2048")
for k in "${!made[@]}"; do
    for who in host user; do ssh-keygen -q ${made[$k]} -N '' -C '' -f "$dir/$who-$k" & done
done
head -c 100000000 /dev/urandom >"$dir/big" &
wait
head -c 5000000 "$dir/big" >"$dir/small"
cc -shared -fPIC -O1 -o "$dir/soft_key.so" hostfiles/testdata/soft_key.c -lcrypto || exit 1
for t in ed25519 ecdsa; do for n in 1 2 3; do ssh-keygen -q -t "$t-sk" -w "$dir/soft_key.so" -N '' -C '' -f "$dir/sk-$t-$n" >/dev/null || exit 1; done; done
{
    cat "$dir"/user-*.pub "$dir"/sk-*-1.pub
    sed 's/^/no-touch-required /' "$dir"/sk-*-2.pub
    sed 's/^/verify-required /' "$dir"/sk-*-3.pub
} >"$dir/authorized"

sshd_on() { # NAME EXTRA-LINE: writes the port to $dir/NAME.port
    local port
    for port in $(shuf -n 20 -i 42000-60000); do
        {
            printf 'ListenAddress 127.0.0.1:%s\n' "$port"
            for k in "${!made[@]}"; do printf 'HostKey %s/host-%s\n' "$dir" "$k"; done
            cat <<C
AuthorizedKeysFile $dir/authorized
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PerSourcePenalties no
MaxStartups 100
PidFile none
UseDNS no
LogLevel DEBUG1
Subsystem sftp $sftp_server
AcceptEnv LANG
KexAlgorithms +diffie-hellman-group16-sha512,diffie-hellman-group14-sha256
$2
C
        } >"$dir/$1.conf"
        "$sshd" -e -D -f "$dir/$1.conf" 2>"$dir/$1.log" &
        sleep 0.3
        if kill -0 $! 2>/dev/null; then echo "$port" >"$dir/$1.port"; return; fi
    done
    echo "sshd does not start"; cat "$dir/$1.log"; exit 1
}
drive_on() { # NAME ARGS..: one connection at a time
    local name=$1; shift
    local hosts=()
    for k in "${!made[@]}"; do hosts+=("hostkey=$dir/host-$k"); done
    "$drive" server "${hosts[@]}" authorized="$dir/authorized" port="$dir/$name.port" sftp="$sftp_server" "$@" 2>"$dir/$name.log" &
    for _ in $(seq 50); do [ -s "$dir/$name.port" ] && break; sleep 0.05; done
}
report() { # NAME GOT WANT
    set -- "$1" "${2//$'\r'/}" "$3"
    [ "$2" = "$3" ] && echo "ok   $1" || { echo "FAIL $1"; echo "     got  ${2:0:600}"; echo "     want ${3:0:300}"; }
}
wanted() { [[ $1 =~ $only ]]; }
# ours NAME WANT ARGS..: the driver as a client; what it prints and its exit code
ours() {
    local name=$1 want=$2; shift 2
    wanted "$name" || return 0
    local host=ed25519
    for a in "$@"; do case $a in host=ecdsa-sha2-nistp*) host=ecdsa${a#host=ecdsa-sha2-nistp} ;; host=rsa*) host=rsa ;; esac; done
    report "$name" "$(timeout 50 "$drive" client name="$me" port="$(cat "$dir/sshd.port")" hostkey="$dir/host-$host.pub" key="$dir/user-ed25519" "$@" 2>&1 </dev/null; echo "=$?")" "$want"
}
known() { sed "s/^/[127.0.0.1]:$1 /" "$dir"/host-*.pub >"$dir/known-$1"; }
opts=(-F none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o UpdateHostKeys=no)
# theirs NAME WANT SERVER ARGS..: OpenSSH's client
theirs() {
    local name=$1 want=$2 port; port=$(cat "$dir/$3.port"); shift 3
    wanted "$name" || return 0
    known "$port"
    report "$name" "$(timeout 50 ssh "${opts[@]}" -i "$dir/user-ed25519" -o UserKnownHostsFile="$dir/known-$port" -p "$port" "$@" 2>&1 </dev/null; echo "=$?")" "$want"
}

kexes="mlkem768x25519-sha256 curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 diffie-hellman-group16-sha512 diffie-hellman-group14-sha256"
hosts="ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-512 rsa-sha2-256"
ciphers="chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com aes256-ctr aes192-ctr aes128-ctr"
macs="hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-sha2-256 hmac-sha2-512"
hi=$'hello\n=3'

client_algorithms() {
    for x in $kexes; do ours "client kex $x" "$hi" kex="$x" run='echo hello; exit 3'; done
    for x in $hosts; do ours "client host $x" "$hi" host="$x" run='echo hello; exit 3'; done
    for x in $ciphers; do ours "client cipher $x" "$hi" cipher="$x" run='echo hello; exit 3'; done
    for x in $macs; do ours "client mac $x" "$hi" cipher=aes128-ctr mac="$x" run='echo hello; exit 3'; done
    for x in ed25519:ssh-ed25519 ecdsa256:ecdsa-sha2-nistp256 ecdsa384:ecdsa-sha2-nistp384 ecdsa521:ecdsa-sha2-nistp521 rsa:rsa-sha2-512 rsa:rsa-sha2-256; do
        wanted "client user key $x" || continue
        report "client user key $x" "$(timeout 20 "$drive" client name="$me" port="$(cat "$dir/sshd.port")" hostkey="$dir/host-ed25519.pub" key="$dir/user-${x%%:*}" sig="${x#*:}" run='echo hello; exit 3' 2>&1 </dev/null; echo "=$?")" "$hi"
    done
}
client_sessions() {
    ours "client signal from the command" $'drive: killed by TERM\n=254' run='kill -TERM $$'
    ours "client sends a signal" $'drive: killed by USR1\n=254' signal=USR1 run='exec sleep 20'
    ours "client pty" $'17 91\n/dev/pts\n=0' pty=yes run='stty size; dirname $(tty)'
    ours "client env and stderr" $'C\nerr\n=0' run='echo $LANG; sleep 0.1; echo err >&2'
    ours "client asks whether sshd is there" $'drive: the server is alive\ndone\n=0' alive=yes run='sleep 0.8; echo done'
    wanted "client direct-tcpip" && report "client direct-tcpip" "$(timeout 20 "$drive" client name="$me" port="$(cat "$dir/sshd.port")" hostkey="$dir/host-ed25519.pub" key="$dir/user-ed25519" tcp="$(cat "$dir/sshd.port")" </dev/null 2>&1 | head -c 15)" "SSH-2.0-OpenSSH"
    wanted "client sftp" && report "client sftp" "$({ printf '\0\0\0\5\1\0\0\0\3'; sleep 1; } | timeout 20 "$drive" client name="$me" port="$(cat "$dir/sshd.port")" hostkey="$dir/host-ed25519.pub" key="$dir/user-ed25519" subsystem=sftp | head -c 9 | od -An -tx1 | cut -c13-27)" " 02 00 00 00 03"
}
through() { # NAME SERVER ARGS..: 100 MB there and back at once, with our client
    local name=$1 server=$2 err=$dir/err-$BASHPID; shift 2
    wanted "$name" || return 0
    timeout 55 "$drive" client name="$me" port="$(cat "$dir/$server.port")" hostkey="$dir/host-ed25519.pub" key="$dir/user-ed25519" run=cat "$@" <"$dir/big" 2>"$err" | cmp - "$dir/big" >/dev/null &&
        echo "ok   $name" || { echo "FAIL $name"; cat "$err"; }
}
server_algorithms() {
    for x in $kexes; do theirs "server kex $x" "$hi" plain -o KexAlgorithms="$x" 127.0.0.1 'echo hello; exit 3'; done
    for x in $hosts; do theirs "server host $x" "$hi" plain -o HostKeyAlgorithms="$x" 127.0.0.1 'echo hello; exit 3'; done
}
server_ciphers() {
    for x in $ciphers; do theirs "server cipher $x" "$hi" ciphers -o Ciphers="$x" 127.0.0.1 'echo hello; exit 3'; done
    for x in $macs; do theirs "server mac $x" "$hi" ciphers -o Ciphers=aes128-ctr -o MACs="$x" 127.0.0.1 'echo hello; exit 3'; done
    for x in ecdsa256 ecdsa384 ecdsa521 rsa; do
        wanted "server user key $x" || continue
        port=$(cat "$dir/ciphers.port")
        report "server user key $x" "$(timeout 20 ssh "${opts[@]}" -i "$dir/user-$x" -o UserKnownHostsFile="$dir/known-$port" -p "$port" 127.0.0.1 'echo hello; exit 3' 2>&1 </dev/null; echo "=$?")" "$hi"
    done
}
# Real sk-* keys of ssh-keygen, with a device made of software. The number behind the type is the line in `authorized`.
server_security_keys() {
    local port case key flags want
    port=$(cat "$dir/sk.port"); known "$port"
    for t in ed25519 ecdsa; do
        for case in "1 1 in" "1 0 no" "1 5 in" "2 0 in" "2 1 in" "3 1 no" "3 5 in" "3 4 no"; do
            read -r key flags want <<<"$case"
            wanted "server security key $t $case" || continue
            report "server security key $t $case" "$(SOFT_KEY_FLAGS=$flags timeout 20 ssh "${opts[@]}" -q -i "$dir/sk-$t-$key" -o SecurityKeyProvider="$dir/soft_key.so" -o UserKnownHostsFile="$dir/known-$port" -p "$port" 127.0.0.1 'echo in' 2>/dev/null </dev/null || echo no)" "$want"
        done
    done
}
server_sessions() {
    theirs "server signal" "=255" sessions 127.0.0.1 'kill -TERM $$'
    theirs "server pty" $'xterm-test\n0 0\nConnection to 127.0.0.1 closed.\n=0' sessions -o SetEnv=LANG=C -tt 127.0.0.1 'echo xterm-test; stty size'
    theirs "server env" $'=0' sessions -o SendEnv=LANG 127.0.0.1 'true'
    theirs "server big stderr" $'100000\n=0' sessions 127.0.0.1 'head -c 100000 /dev/zero | tr "\0" x >&2; true' >"$dir/stderr"
    theirs "server alive" $'done\n=0' sessions -o ServerAliveInterval=1 -o ServerAliveCountMax=1 127.0.0.1 'sleep 3.5; echo done'
    theirs "server asks whether ssh is there" $'done\n=0' alive 127.0.0.1 'sleep 0.8; echo done'
    wanted "server asks" && report "server heard an answer" "$(grep -c 'the client is alive' "$dir/alive.log")" 1
    theirs "server unknown key" "me@127.0.0.1: Permission denied (publickey)."$'\n=255' sessions -o IdentityFile="$dir/none" -o PubkeyAuthentication=no me@127.0.0.1 true
    if wanted "server forwarding"; then
        port=$(cat "$dir/sessions.port"); there=$(cat "$dir/sshd.port")
        got=$(timeout 20 ssh "${opts[@]}" -i "$dir/user-ed25519" -o UserKnownHostsFile="$dir/known-$port" -p "$port" -W 127.0.0.1:"$there" 127.0.0.1 </dev/null 2>&1 | head -c 15)
        report "server forwarding" "$got" "SSH-2.0-OpenSSH"
    fi
    if wanted "server several sessions"; then
        port=$(cat "$dir/sessions.port")
        ssh "${opts[@]}" -i "$dir/user-ed25519" -o UserKnownHostsFile="$dir/known-$port" -p "$port" -M -S "$dir/mux" -N 127.0.0.1 2>"$dir/mux.log" &
        master=$!
        for _ in $(seq 50); do [ -S "$dir/mux" ] && break; sleep 0.1; done
        for i in 1 2 3 4 5; do ssh "${opts[@]}" -S "$dir/mux" 127.0.0.1 "sha256sum; exit $i" <"$dir/small" >"$dir/mux-$i" 2>&1 & done
        wait $(jobs -p | grep -vx "$master")
        report "server several sessions" "$(cat "$dir"/mux-[1-5] | sort -u)" "$(sha256sum <"$dir/small")"
        kill "$master"
    fi
}
server_dialogs() {
    printf '#!/bin/sh\necho "$1" >>%s/asked\ncase $1 in *code*) echo 123456 ;; *) cat %s/word ;; esac\n' "$dir" "$dir" >"$dir/askpass"
    chmod +x "$dir/askpass"
    export SSH_ASKPASS=$dir/askpass SSH_ASKPASS_REQUIRE=force
    local opts=(-o BatchMode=no -o NumberOfPasswordPrompts=1 "${opts[@]}")
    echo 'right answer' >"$dir/word"
    theirs "server password" $'in\n=0' password -o PreferredAuthentications=password 127.0.0.1 'echo in'
    theirs "server dialog" $'in\n=0' password -o PreferredAuthentications=keyboard-interactive 127.0.0.1 'echo in'
    theirs "server dialog with code" $'in\n=0' code -o PreferredAuthentications=keyboard-interactive 127.0.0.1 'echo in'
    theirs "server key and code" $'in\n=0' second 127.0.0.1 'echo in'
    theirs "server code without the key" $'me@127.0.0.1: Permission denied (publickey,keyboard-interactive).\n=255' second -o PreferredAuthentications=keyboard-interactive me@127.0.0.1 'echo in'
    echo 'wrong answer' >"$dir/word"
    theirs "server wrong password" $'me@127.0.0.1: Permission denied (publickey,password,keyboard-interactive).\n=255' password -o PreferredAuthentications=password me@127.0.0.1 'echo in'
    theirs "server wrong dialog" $'me@127.0.0.1: Permission denied (publickey,password,keyboard-interactive).\n=255' password -o PreferredAuthentications=keyboard-interactive me@127.0.0.1 'echo in'
}
copy() { # NAME SERVER ARGS..: 100 MB with scp, there and back
    local name=$1 port; port=$(cat "$dir/$2.port"); shift 2
    wanted "$name" || return 0
    known "$port"
    local all=("${opts[@]}" -i "$dir/user-ed25519" -o UserKnownHostsFile="$dir/known-$port" -P "$port" "$@")
    local t=$dir/copy-$port
    timeout 50 scp -q "${all[@]}" "$dir/big" "127.0.0.1:$t" && timeout 50 scp -q "${all[@]}" "127.0.0.1:$t" "$t-back" &&
        cmp "$dir/big" "$t" && cmp "$dir/big" "$t-back" && echo "ok   $name" || echo "FAIL $name"
}
sftp_batch() {
    wanted "server sftp" || return 0
    local port; port=$(cat "$dir/sftp.port")
    known "$port"
    printf 'mkdir %s/d\nput %s/small %s/d/x\nrename %s/d/x %s/d/y\nget %s/d/y %s/y\nls -l %s/d\n' "$dir" "$dir" "$dir" "$dir" "$dir" "$dir" "$dir" "$dir" >"$dir/batch"
    timeout 30 sftp -q "${opts[@]}" -i "$dir/user-ed25519" -o UserKnownHostsFile="$dir/known-$port" -P "$port" -b "$dir/batch" 127.0.0.1 >"$dir/sftp.out" 2>&1 &&
        cmp "$dir/small" "$dir/y" && echo "ok   server sftp" || { echo "FAIL server sftp"; cat "$dir/sftp.out"; }
}

sshd_on sshd ""
sshd_on often "RekeyLimit 16M"
drive_on alive alive=yes; drive_on sk; drive_on plain; drive_on ciphers; drive_on sessions; drive_on sftp
drive_on password password="right answer"
drive_on code password="right answer" code=123456
drive_on second password=x code=123456 second=yes
drive_on scp1; drive_on scp2 rekey=16000000

run() { "$@" >"$dir/result/$1-$BASHPID" 2>&1 & jobs_+=($!); }
jobs_=()
run client_algorithms; run client_sessions; run server_algorithms; run server_ciphers; run server_sessions; run server_security_keys; run server_dialogs; run sftp_batch
wait "${jobs_[@]}"; jobs_=()
run through "client 100 MB, own rekeying" sshd rekey=16000000
run through "client 100 MB, sshd rekeying" often cipher=aes256-gcm@openssh.com
run through "client 100 MB, both rekeying, aes-ctr" often rekey=11000000 cipher=aes256-ctr mac=hmac-sha2-256
run copy "server scp 100 MB, ssh rekeying" scp1 -o RekeyLimit=16M
run copy "server scp 100 MB, own rekeying" scp2
wait "${jobs_[@]}"
cat "$dir"/result/*
for n in often sshd; do printf 'sshd "%s": %s key exchanges\n' "$n" "$(grep -c 'SSH2_MSG_NEWKEYS received' "$dir/$n.log")"; done
if grep -q FAIL "$dir"/result/*; then
    [ -n "${KEEP:-}" ] && cp -r "$dir" "$KEEP"
    echo FAILED; exit 1
fi
printf 'PASS: %s checks with %s\n' "$(cat "$dir"/result/* | grep -c '^ok')" "$(ssh -V 2>&1)"
