#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go mod verify
go vet -mod=readonly ./...
go test -race -mod=readonly ./...

# Compile the actual transport module with the service lockfile and public
# JSON dependency. This narrow test needs no private workspace credentials.
mkdir -p "$work/src"
cp ../../rust/Cargo.lock "$work/"
cp ../../rust/crates/service-runtime/src/oid4vcgo_shadow.rs "$work/src/lib.rs"
cat > "$work/Cargo.toml" <<'CARGO'
[package]
name = "observer-pipe-test"
version = "0.1.0"
edition = "2021"

[dependencies]
serde_json = { version = "1", features = ["preserve_order", "raw_value", "arbitrary_precision"] }
CARGO
export CARGO_TARGET_DIR="$work/target"
go build -mod=readonly -o "$CARGO_TARGET_DIR/debug/deps/marty-oid4vcgo-shadow" .
cargo test --manifest-path "$work/Cargo.toml" --lib -- --include-ignored --nocapture --test-threads=1 | tee "$work/results"
grep -Eq '(^| )oid4vcgo_shadow issuer_match$' "$work/results"
grep -Eq '(^| )oid4vcgo_shadow dcql_match$' "$work/results"
