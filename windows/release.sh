#!/usr/bin/env bash
# Runs release.ps1 in the Windows VM and brings both zips to out/. Both are built at the same time, which takes a few minutes. The VM must run: /srv/vm/bin/start --wait
cd "$(dirname "$0")/.." || exit 1
set -e
vm=/srv/vm/bin
there=C:/bssh-release
mkdir -p out
list=$(mktemp) && trap 'rm -f "$list"' EXIT
git ls-files -z | tar -czf "$list" --null -T -
$vm/push "$list" $there.tgz
$vm/ssh "if (Test-Path $there) { Remove-Item -Recurse -Force $there }; New-Item -ItemType Directory $there | Out-Null; tar -xzf $there.tgz -C $there; Remove-Item $there.tgz"
# check.cmd shows it, so that whoever sends a result back does not have to know which package it was.
version="bssh package $(git log -1 --format='%h of %cs')$([ -z "$(git status --porcelain)" ] || echo ', changed')"
$vm/ssh "Set-Content -Encoding ascii $there/windows/version.txt '$version'"
# Once for the VM, as openssl.ps1.
$vm/ssh "if (-not (Test-Path C:/bssh-rust/rustup/toolchains)) { & $there/windows/rust.ps1 }"
$vm/ssh "& $there/windows/release.ps1 arm64" & arm=$!
$vm/ssh "& $there/windows/release.ps1 x86_64"
wait $arm
for a in arm64 x86_64; do $vm/pull $there/out/bssh-windows-$a.zip out/; done
$vm/ssh "Remove-Item -Recurse -Force $there"
ls -l out/bssh-windows-*.zip
