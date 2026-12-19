default:
    @just --list

fmt:
    cargo fmt

check:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test

build:
    cargo build --release

install-local:
    cargo install --path . --force
