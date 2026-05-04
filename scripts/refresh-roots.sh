#!/usr/bin/env bash
# Build the trust-roots derivation via Nix and copy the result into
# `roots-snapshot/` so non-Nix users can `cargo build` without installing Nix.
# Run periodically (when FIDO MDS3 publishes a new blob, or vendor roots
# rotate); commit the resulting snapshot.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(nix build .#trustRoots --print-out-paths --no-link)
rm -rf roots-snapshot
cp -rL "$out" roots-snapshot
chmod -R u+w roots-snapshot
echo "refreshed roots-snapshot/ from $out"
