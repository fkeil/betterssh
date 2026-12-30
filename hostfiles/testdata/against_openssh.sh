#!/usr/bin/env bash
# Runs both case tables against the installed ssh and sshd. Not part of test.sh: for a few seconds it runs
# an sshd on 127.0.0.1 as this user, which lets in one throwaway key.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
sshd=$(command -v sshd || echo /usr/sbin/sshd)
port=${1:-42922}
dir=$(mktemp -d)
daemon=
trap '[ -z "$daemon" ] || kill "$daemon" 2>/dev/null; rm -rf "$dir"' EXIT
for k in host other user; do ssh-keygen -q -t ed25519 -N '' -C '' -f "$dir/$k"; done
ssh-keygen -q -t ecdsa -N '' -C '' -f "$dir/ecdsa"
public() { cut -d' ' -f1,2 "$dir/$1.pub"; }
host=$(public host) other=$(public other) ecdsa=$(public ecdsa) user=$(public user)
cat >"$dir/sshd_config" <<C
ListenAddress 127.0.0.1:$port
HostKey $dir/host
AuthorizedKeysFile $dir/authorized
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitUserEnvironment yes
PerSourcePenalties no
PidFile none
UseDNS no
C
wrong=0 count=0
check() { # got want case
    count=$((count + 1))
    [ "$1" = "$2" ] || { wrong=$((wrong + 1)); echo "OpenSSH says $1, table says $2: $3"; }
}
report() { echo "$1: $count cases, $wrong differ"; [ "$wrong" = 0 ]; }
options=(-F none -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i "$dir/user" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o UpdateHostKeys=no)

# Its own sshd, so that both tables run at the same time.
sed "s|^AuthorizedKeysFile.*|AuthorizedKeysFile $dir/user.pub|" "$dir/sshd_config" >"$dir/inetd_config"
known_table() {
    while IFS= read -r line; do
        case $line in '#'* | '') continue ;; esac
        read -r want name p _ <<<"$line"
        text=${line#* => }
        text=${text//KEY/$host} text=${text//OTHER/$other} text=${text//ECDSA/$ecdsa}
        printf '%s\n' "${text// ;; /$'\n'}" >"$dir/recorded"
        out=$(ssh "${options[@]}" -o UserKnownHostsFile="$dir/recorded" -o HostKeyAlgorithms=ssh-ed25519 \
            -o ProxyCommand="$sshd -i -f $dir/inetd_config" -p "$p" "$name" true 2>&1 </dev/null) && got=Known || case $out in
            *'REVOKED HOST KEY'*) got=Revoked ;;
            *'IDENTIFICATION HAS CHANGED'*) got=Changed ;;
            *'host key is known for'*) got=Unknown ;;
            *) got="? $out" ;;
        esac
        check "$got" "$want" "$line"
    done <"$here/known_cases.txt"
    report known_hosts
}

"$sshd" -D -f "$dir/sshd_config" 2>"$dir/log" &
daemon=$!
known_table &
known=$!
printf '[127.0.0.1]:%s %s\n' "$port" "$host" >"$dir/known"
for _ in $(seq 50); do ssh-keyscan -p "$port" 127.0.0.1 >/dev/null 2>&1 && break; sleep 0.1; done
while IFS= read -r line; do
    case $line in '#'* | '') continue ;; esac
    want=${line#* } want=${want%% *} text=${line#* } text=${text#* }
    printf '%s\n' "${text//KEY/$user}" >"$dir/authorized"
    # Not the exit status: a forced command of the table may fail.
    out=$(ssh -v "${options[@]}" -o UserKnownHostsFile="$dir/known" -p "$port" 127.0.0.1 true 2>&1 </dev/null) || true
    case $out in
        *'Authenticated to 127.0.0.1'*) got=yes ;;
        *'Permission denied (publickey)'*) got=no ;;
        *) got="? $out" ;;
    esac
    check "$got" "$want" "$line"
done <"$here/authorized_cases.txt"
status=0
report authorized_keys || status=1
wait "$known" || status=1
ssh -V
exit "$status"
