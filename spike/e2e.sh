#!/bin/bash
# Runs the end-to-end scenarios side by side, then the speed numbers alone. Needs out/ built.
cd "$(dirname "$0")"; rc=0; pids=()
for s in shell bulk reconnect exit signals; do
  timeout 40 out/bssh-e2e out/bssh-server $s >out/$s.log 2>&1 & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p" || rc=1; done
cat out/{shell,bulk,reconnect,exit,signals}.log
timeout 40 out/bssh-e2e out/bssh-server speed || rc=1
if pgrep -f 'out/bssh-server 65536' >/dev/null; then echo "FAIL a server is still running"; rc=1; fi
exit $rc
