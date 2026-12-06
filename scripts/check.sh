#!/usr/bin/env bash
# Release checks. Needs stable and Rust 1.94, plus podman or docker for disposable databases and Hydra.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo +1.94 check --locked --workspace --all-targets --all-features
cargo check --locked -p flagstone --no-default-features
cargo check --locked -p flagstone --features accounts
cargo check --locked -p flagstone --features smtp
cargo check --locked -p flagstone-server --no-default-features
cargo check --locked -p flagstone --features passkeys
cargo check --locked -p flagstone --features otel
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }-D warnings" cargo doc --locked -p flagstone -p flagstone-macros --all-features --no-deps
# As docs.rs builds it, with no features.
RUSTDOCFLAGS="${RUSTDOCFLAGS:+$RUSTDOCFLAGS }-D warnings" cargo doc --locked -p flagstone -p flagstone-macros --no-deps
scripts/test.sh --locked -p flagstone
scripts/test.sh --locked --all-features
scripts/hydra-test.sh
cargo audit
