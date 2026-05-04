default: lint test

test:
    nix flake check -L

build:
    nix build

fmt:
    cargo fmt --all

lint:
    cargo clippy --all-features --all-targets -- -D warnings

check:
    cargo check --all-features

regen-fixtures:
    @echo "Manual: needs hardware. See plan."
