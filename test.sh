#!/usr/bin/env bash
# Every check: ./test.sh   Needs blood, clang, gcc, objdump, python3, openssl, OpenSSH with its sshd, git, rsync and
# setsid. Logs stay in out/. With Rust (ksm/build.sh) and Python's `cryptography` it tries vaults of Keeper as well.
cd "$(dirname "$0")" || exit 1
export PATH="$HOME/.blood/bin:$PATH"
export BLOOD_NO_RELR=1 # Otherwise a release build needs glibc 2.36.
mkdir -p out && rm -rf out/*.log
keys=$(mktemp -d) # Throwaway private keys: not in the repository's folder.
trap 'rm -rf "$keys"' EXIT
blood check >out/check.log 2>&1 || { cat out/check.log; exit 1; }

declare -A job
run() { local name=$1; shift; "$@" >"out/$name.log" 2>&1 & job[$name]=$!; }

c_warnings() { # COMPILER
    local flags=(-std=c11 -O2 -Wall -Wextra -Werror -fsyntax-only)
    "$1" "${flags[@]}" -Icrypto/c -Icrypto/vendor/compat -Icrypto/vendor/openssh crypto/c/*.c crypto/vendor/openssh/*.c &&
        "$1" "${flags[@]}" server/os/c/*.c keys/c/*.c memtest/look.c client/names.c ssh2drive/os/drive.c nativedrive/drive.c hostfiles/testdata/soft_key.c smoke/apart/net/os.c client/os/*.c client/cockpit/run.c
}
memory() { # NAME MODE: looks for key material left in memory
    blood build memtest.main "$2" -o "out/memtest-$1" && wait_for_fixtures && MEMTEST_DIR=$keys "out/memtest-$1" &&
        MEMTEST_DIR=$keys MEMTEST_HARDEN=1 "out/memtest-$1"
}
fixtures() {
    local pass='correct horse battery staple, and then some more of it'
    keys/testdata/make_fixtures.sh "$keys" "$pass" && python3 -I memtest/pieces.py "$keys" "$pass" && touch "$keys/.done"
}
wait_for_fixtures() { for _ in $(seq 300); do [ -e "$keys/.done" ] && return; sleep 0.1; done; echo "no test keys"; return 1; }
smoke() { blood build smoke.main -o out/smoke && out/smoke; }
apart() { blood build smoke.apart.main -o out/apart && out/apart; } # the server's processes, over socketpairs
server() { # as an ordinary user on 127.0.0.1; server/tests/machine.py tests it as root, in 90 s
    blood build server.main -o out/bssh-server || return 1
    local all=() bad=0 p
    server/tests/pam/run.sh & all+=($!)
    server/tests/daily.py out/bssh-server & all+=($!)
    # Not out/bssh, which another job builds meanwhile.
    blood build bssh.main -o out/bssh-for-server || bad=1
    server/tests/daily.py out/bssh-server --client out/bssh-for-server & all+=($!)
    server/tests/daily.py out/bssh-server --client out/bssh-for-server --ssh2 & all+=($!)
    blood build nativedrive.main -o out/nativedrive || bad=1
    for_older out/bssh-server && for_older out/bssh-for-server || bad=1
    server/tests/native.py out/bssh-server out/bssh-for-server out/nativedrive & all+=($!)
    server/tests/attach.py out/bssh-server out/bssh-for-server out/nativedrive & all+=($!)
    server/tests/pack.py out/bssh-server out/bssh-for-server out/nativedrive & all+=($!)
    server/tests/local.py out/bssh-server out/bssh-for-server out/nativedrive & all+=($!)
    server/tests/register.py out/bssh-server out/bssh-for-server out/nativedrive & all+=($!)
    server/tests/factor.py out/bssh-server out/bssh-for-server out/nativedrive & all+=($!)
    server/tests/liar.py out/bssh-server & all+=($!)
    server/tests/attack.py out/bssh-server cuts crowds files waiting memory kills & all+=($!) # `strangers` and `stuck` wait for time limits
    for p in "${all[@]}"; do wait "$p" || bad=1; done
    [ "$bad" = 0 ] && echo "the server: all good"
}
windows() { # ARCH: compiles, but does not link or run
    rm -rf "out/windows-$1" && mkdir "out/windows-$1" && blood build smoke.main --target "windows-$1" --emit ir -o "out/windows-$1/smoke.ll" &&
        blood build bssh.main --target "windows-$1" --emit ir -o "out/windows-$1/bssh.ll"
}
for_older() { # PROGRAM: it needs nothing newer than glibc 2.34, so it starts on Ubuntu 22.04 and Debian 12
    local names
    names=$(objdump -p -T "$1") && [[ $names == *GLIBC_2.* ]] || return 1
    ! grep -E 'GLIBC_(2\.(3[5-9]|[4-9][0-9])|ABI)' <<<"$names" || { echo "$1 does not start with an older glibc"; return 1; }
}
# Keeper: 0 if bssh-ksm lies beside out/bssh and is good, 3 if this computer cannot have it, for the reason that it says.
helper() {
    ksm/build.sh --dev out/bssh-ksm; local r=$?
    [ $r = 0 ] || { rm -f out/bssh-ksm; return $r; }
    python3 -c 'import cryptography' || { echo "Python has no \`cryptography\` here, so vaults of Keeper are not tried"; return 3; }
    ksm/build.sh --test && ksm/test.py out/bssh-ksm
}
client() { # against sshd, against a small server with bssh's own protocol, and `-G` against that of `ssh`
    helper >out/ksm.log 2>&1 & local ksm=$!
    blood build bssh.main --dev -o out/bssh && blood build bssh.testserver.main --dev -o out/testserver && blood build bssh.tried.main --dev -o out/bssh-tried &&
        blood build ssh2drive.main --release -o out/ssh2drive || return 1
    # Under names of their own: the job `server` builds these meanwhile.
    blood build server.main --dev -o out/server-for-client && blood build nativedrive.main --dev -o out/drive-for-client || return 1
    local all=() bad=0 p without=
    for_older out/bssh || bad=1
    export BUILT=yes
    client/against_openssh.py & all+=($!)
    client/native.py & all+=($!)
    client/attach.py & all+=($!)
    client/x11.py & all+=($!)
    # In parts: the screens of one script are read by one processor, and those of the panel and of the themes are many.
    client/cockpit.py '^(?!.*theme)' & all+=($!)
    client/cockpit.py 'theme' & all+=($!)
    client/focus.py '^(?!.*the_panel)(?!.*theme)' & all+=($!)
    client/focus.py '^(?!with)(?!.*theme).*the_panel' & all+=($!)
    client/focus.py '^with_the_panel' & all+=($!)
    client/focus.py 'theme' & all+=($!)
    client/desktop.py & all+=($!) # the remote desktop, with a port that answers like one and a script for the viewer
    client/here.py & all+=($!)
    client/factor.py & all+=($!)
    client/register.py & all+=($!) # client/passwords.py does this with real accounts, in 60 s
    client/vault.py & all+=($!) # against servers of its own that behave like Infisical and Vaultwarden
    client/saved.py & all+=($!) # KeePass, scan, import and saved passwords, with the same servers
    client/update.py & all+=($!) # install, update and uninstall, with a place for releases of its own
    client/compare_config.py out/bssh & all+=($!)
    wait "$ksm"
    local keeper=$?
    # The packages for Debian and Ubuntu, out of programs that are there by now.
    rm -rf out/for-deb && mkdir out/for-deb && ln -s ../bssh ../bssh-ksm out/for-deb/ && ln -s ../server-for-client out/for-deb/bssh-server
    release/deb_test.py out/for-deb & all+=($!)
    case $keeper in
        0) client/keeper.py & all+=($!) ;; # against a server of its own that stands for Keeper
        3) without=", WITHOUT Keeper: $(tail -n 1 out/ksm.log)" ;;
        *) tail -n 30 out/ksm.log; bad=1 ;;
    esac
    for p in "${all[@]}"; do wait "$p" || bad=1; done
    [ "$bad" = 0 ] && echo "the client: all good$without"
}

run fixtures fixtures
run lint blood lint
# Hundreds of `ssh-keygen` one after another: 10 s alone, and more than the usual 30 s beside everything else here.
slow='keys.key files, public keys and signatures agree with ssh-keygen=120'
run test-dev blood test --timeout="$slow"
run test-release blood test --release --timeout="$slow"
run memory-dev memory dev --dev
run memory-release memory release --release
run smoke smoke
run apart apart
run client client
run server server
run windows-x64 windows x64
run windows-arm64 windows arm64
run c-clang c_warnings clang
run c-gcc c_warnings gcc

failed=0
for name in fixtures lint c-clang c-gcc smoke apart client server windows-x64 windows-arm64 test-dev test-release memory-dev memory-release; do
    if wait "${job[$name]}"; then
        echo "ok   $name: $(tail -n 1 "out/$name.log")"
    else
        failed=1
        echo "FAIL $name (out/$name.log)"
        tail -n 30 "out/$name.log"
    fi
done
[ "$failed" = 0 ] && echo PASS || { echo FAILED; exit 1; }
