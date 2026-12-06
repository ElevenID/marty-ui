#!/bin/bash
set -euo pipefail

image=${1:?Rust builder image required}
source=${2:?Expected source commit required}
[[ $source =~ ^[0-9a-f]{40}$ ]]
[[ $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image") == "$source" ]]

docker run --rm --interactive --read-only --network none --cap-drop ALL \
    --tmpfs /tmp:rw,exec,size=128m --platform linux/amd64 "$image" /bin/bash -s <<'GUEST'
set -euo pipefail
source /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 26.04 && $(dpkg --print-architecture) == amd64 ]]
[[ $(rustc -V) =~ ^rustc\ 1\.95\.0\  ]]
[[ $(cargo -V) =~ ^cargo\ 1\.95\.0\  ]]
[[ $(cargo chef --version) == 'cargo-chef-chef 0.1.78' ]]
[[ $(mold --version) =~ ^mold\ 2\.41\.0\  ]]
[[ $(sccache --version) == 'sccache 0.16.0' ]]
if [[ -n ${RUSTFLAGS:-} || -n ${RUSTC_WRAPPER:-} ]]; then
    echo 'The shared image must leave compiler settings to each consumer' >&2
    exit 1
fi
pkg-config --exists openssl
python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
git --version

work=$(mktemp -d)
cd "$work"
export CARGO_NET_OFFLINE=true RUSTFLAGS='-C link-arg=-fuse-ld=mold'
mkdir src
cat > Cargo.toml <<'MANIFEST'
[package]
name = "marty-rust-builder-smoke"
version = "0.0.0"
edition = "2024"
MANIFEST
cat > src/main.rs <<'RUST'
use std::ffi::{CStr, c_char};

#[link(name = "crypto")]
unsafe extern "C" {
    fn OpenSSL_version(kind: i32) -> *const c_char;
}

fn main() {
    let version = unsafe { CStr::from_ptr(OpenSSL_version(0)) };
    assert!(version.to_bytes().starts_with(b"OpenSSL 3."));
}
RUST
cargo generate-lockfile --offline
cargo chef prepare --recipe-path recipe.json
cargo chef cook --locked --release --recipe-path recipe.json
cargo run --locked --release
readelf -p .comment target/release/marty-rust-builder-smoke | grep -F 'mold 2.41.0'
GUEST
