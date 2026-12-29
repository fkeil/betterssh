#!/bin/bash
# Every check in the spike: ./test.sh   (about 15 s)
cd "$(dirname "$0")"; export PATH="$HOME/.blood/bin:$PATH"; mkdir -p out/win; rc=0
fail() { echo "FAIL $*"; rc=1; }
blood check >out/check.log 2>&1 || { cat out/check.log; exit 1; }

# Tests, builds and Windows IR side by side; the timed runs come after, on a quiet machine.
declare -A job
run() { local n=$1; shift; "$@" >"out/$n.log" 2>&1 & job[$n]=$!; }
run unit-dev blood test --skip-tag must_trap wire evp bssh
run unit-release blood test --release --skip-tag must_trap wire evp bssh
run trap blood test wire --tag must_trap
for t in bssh.server:bssh-server bssh.e2e:bssh-e2e bssh.relay:bssh-relay wipe:wipe; do
  run build-${t##*:} blood build ${t%%:*}.main -o out/${t##*:}
done
for n in server relay; do run win-$n blood build bssh.$n.main --target windows-x64 --emit ir -o out/win/$n.ll; done
for n in "${!job[@]}"; do
  if wait ${job[$n]}; then [ $n != trap ] || fail "the heap budget did not trap"
  else [ $n = trap ] || { fail "$n"; tail -n 20 out/$n.log; }; fi
done
grep -q heap_budget_exceeded out/trap.log && echo "ok   the heap budget traps when code does allocate" || fail "no budget trap"
tail -qn1 out/unit-dev.log out/unit-release.log out/win-server.log out/win-relay.log
out/wipe || fail wipe
cc -O2 repro/openssl_chacha_stack.c wipe/probe.c -lcrypto -o out/repro_chacha && out/repro_chacha | sed 's/^/info libcrypto alone: /' | grep -v ' 0 copies'
timeout 20 out/bssh-relay || fail relay
./e2e.sh || fail e2e
echo "num  server binary: $(stat -c %s out/bssh-server) bytes"
[ $rc = 0 ] && echo PASS || echo "FAILED"; exit $rc
