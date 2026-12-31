#!/usr/bin/env bash
# Puts a Rust into .rust/ here (or into BSSH_RUST) that only ksm/build.sh uses. It changes nothing in ~/.cargo, ~/.rustup or a profile of the
# shell. To get rid of it, delete the directory.
cd "$(dirname "$0")/.." || exit 1
set -e
# The sums are those of https://static.rust-lang.org/rustup/archive/VERSION/COMPUTER/rustup-init.sha256. They are here and not looked up, so that
# another file is noticed even if it comes from there with a sum of its own.
version=1.100.1 rustup=1.29.4
own=${BSSH_RUST:-$PWD/.rust}
mkdir -p "$own" && own=$(cd "$own" && pwd)
case $(uname -s)-$(uname -m) in
    Linux-x86_64) for=x86_64-unknown-linux-gnu sum=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13 ;;
    Linux-aarch64) for=aarch64-unknown-linux-gnu sum=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125 ;;
    Darwin-x86_64) for=x86_64-apple-darwin sum=f97e49b1b02ec47930267463c8f1167971e1cef8b664ef98eabb891cdd420d40 ;;
    Darwin-arm64) for=aarch64-apple-darwin sum=217d1f3386b158fa54c14e234bf59b060abfb955d511e2603e94ace0467796f8 ;;
    *) echo "no Rust for this computer"; exit 1 ;;
esac
new=$(mktemp -d) && trap 'rm -rf "$new"' EXIT
curl -fsS --proto '=https' -o "$new/rustup-init" "https://static.rust-lang.org/rustup/archive/$rustup/$for/rustup-init"
(cd "$new" && echo "$sum  rustup-init" | if command -v sha256sum >/dev/null; then sha256sum -c --quiet; else shasum -a 256 -c --quiet; fi) || { echo "rustup-init is not the file that ksm/rust.sh knows, so it is not started" >&2; exit 1; }
chmod +x "$new/rustup-init"
RUSTUP_HOME=$own/rustup CARGO_HOME=$own/cargo RUSTUP_INIT_SKIP_PATH_CHECK=yes "$new/rustup-init" -y --no-modify-path --profile minimal --default-toolchain "$version"
echo "ok: Rust $version is in $own"
