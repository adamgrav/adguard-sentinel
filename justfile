set shell := ["bash", "-euo", "pipefail", "-c"]

fmt:
  cargo fmt --all
  nixfmt flake.nix

fmt-check:
  cargo fmt --all -- --check
  nixfmt --check flake.nix

lint:
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

test:
  cargo test --locked --workspace --all-features

build:
  cargo build --locked --workspace --all-targets --all-features

schema-check:
  bash tools/check-schemas.sh

doc-check:
  cargo build --quiet --locked -p sentinel-cli
  python3 tools/check-docs.py

# Requires network access to refresh the RustSec advisory database.
advisories:
  cargo deny --locked check advisories

dependency-policy:
  cargo deny --locked check licenses bans sources

supply-chain: advisories dependency-policy

# Checks whose result depends only on the commit. CI runs their flake-check
# equivalents, and runs advisories on a schedule so a new advisory cannot block
# unrelated changes.
gate: fmt-check lint test build schema-check doc-check dependency-policy

check: gate advisories
