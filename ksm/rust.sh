#!/usr/bin/env bash
# Puts a Rust into .rust/ here (or into BSSH_RUST) that only ksm/build.sh uses. It changes nothing in ~/.cargo, ~/.rustup or a profile of the
# shell. To get rid of it, delete the directory.
cd "$(dirname "$0")/.." || exit 1
set -e
version=1.100.1 rustup=1.29.4
own=${BSSH_RUST:-$PWD/.rust}
mkdir -p "$own" && own=$(cd "$own" && pwd)
case $(uname -s)-$(uname -m) in
    Linux-x86_64) for=x86_64-unknown-linux-gnu ;;
    Linux-aarch64) for=aarch64-unknown-linux-gnu ;;
    Darwin-x86_64) for=x86_64-apple-darwin ;;
    Darwin-arm64) for=aarch64-apple-darwin ;;
    *) echo "no Rust for this computer"; exit 1 ;;
esac
new=$(mktemp -d) && trap 'rm -rf "$new"' EXIT
at=https://static.rust-lang.org/rustup/archive/$rustup/$for/rustup-init
curl -fsS --proto '=https' -o "$new/rustup-init" "$at" -o "$new/rustup-init.sha256" "$at.sha256"
(cd "$new" && awk '{print $1 "  rustup-init"}' rustup-init.sha256 | if command -v sha256sum >/dev/null; then sha256sum -c --quiet; else shasum -a 256 -c --quiet; fi)
chmod +x "$new/rustup-init"
RUSTUP_HOME=$own/rustup CARGO_HOME=$own/cargo RUSTUP_INIT_SKIP_PATH_CHECK=yes "$new/rustup-init" -y --no-modify-path --profile minimal --default-toolchain "$version"
echo "ok: Rust $version is in $own"
