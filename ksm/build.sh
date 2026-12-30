#!/usr/bin/env bash
# Builds bssh-ksm, the program that asks Keeper for bssh (docs/vaults.md section 2): ksm/build.sh [--dev] FILE, or its unit tests: --test
# FILE has to be called bssh-ksm and lie beside bssh. It needs Rust 1.88 or newer and a C compiler, and gets the crates of Cargo.lock from
# crates.io the first time. Everything that Rust writes goes into .rust/ here (or into BSSH_RUST), and nothing into ~/.cargo.
# ksm/rust.sh puts a Rust of its own there. Without Rust this ends with 3: bssh works without the program, except for vaults of Keeper.
here=$(cd "$(dirname "$0")" && pwd) || exit 1
mode=--release
[ "$1" = --dev ] && { mode=; shift; }
[ "$*" = --test ] && mode=--test
[ $# = 1 ] || { sed -n '2,3p' "$0" >&2; exit 2; }
own=${BSSH_RUST:-$here/../.rust}
mkdir -p "$own" && own=$(cd "$own" && pwd) || exit 1
export CARGO_HOME=$own/cargo CARGO_TARGET_DIR=$own/target RUSTUP_AUTO_INSTALL=0
cargo=$(ls -d "$own"/rustup/toolchains/*/bin/cargo 2>/dev/null | tail -n 1)
if [ -n "$cargo" ]; then
    PATH=$(dirname "$cargo"):$PATH
else
    PATH=$PATH:$HOME/.cargo/bin
fi
if ! cargo --version >/dev/null 2>&1; then
    echo "bssh-ksm is not built, because there is no Rust here. bssh works without it, except for vaults of Keeper. For a Rust of its own in ${own#"$PWD/"}: ksm/rust.sh" >&2
    exit 3
fi
# No path of this computer in what others get. The character between the two is one that no path has.
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$own=/rust"$'\x1f'"--remap-path-prefix=$here=/bssh-ksm"
# See the file: a new compiler with a new glibc would ask for one that Ubuntu 22.04 does not have.
[ "$(uname -s)" = Linux ] && export CFLAGS="-include $here/older_glibc.h -ffile-prefix-map=$own=/rust"
if [ "$mode" = --test ]; then
    cargo test --quiet --locked --manifest-path "$here/Cargo.toml" && exec "$here/licences.py" --check
    exit 1
fi
cargo build $mode --locked --manifest-path "$here/Cargo.toml" || exit 1
install -m 755 "$CARGO_TARGET_DIR/$([ -n "$mode" ] && echo release || echo debug)/bssh-ksm" "$1"
