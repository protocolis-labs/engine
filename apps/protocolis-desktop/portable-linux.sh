#!/usr/bin/env bash
# Assemble a relocatable Linux directory, using the same system libraries as the Debian package.
set -euo pipefail
cd "$(dirname "$0")"
release=${CARGO_TARGET_DIR:-src-tauri/target}/release
out=$(realpath "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dir=$tmp/Protocolis
mkdir -p "$dir/resources"
install -m755 "$release/protocolis-desktop" "$dir/protocolis-desktop"
install -m644 src-tauri/resources/viewer-bridge.cjs "$dir/resources/"
install -m644 THIRD_PARTY_NOTICES.md THIRD_PARTY_LICENSES.txt README.md "$dir/"
tar -C "$tmp" -czf "$out" Protocolis
