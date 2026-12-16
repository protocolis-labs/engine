#!/usr/bin/env bash
# Native build only. Stage a self-contained directory for the engine package,
# keeping executable permissions and the macOS bundle intact across CI jobs.
set -euo pipefail
cd "$(dirname "$0")"
platform=${1:?expected darwin-arm64, win32-x64 or linux-x64}
case "$platform" in
  darwin-arm64) args=(--bundles app) ;;
  win32-x64|linux-x64) args=(--no-bundle) ;;
  *) echo "Unsupported desktop platform: $platform" >&2; exit 1 ;;
esac
node -e 'if (process.platform + "-" + process.arch !== process.argv[1]) throw Error("Not the requested native platform")' "$platform"
npx --yes --package=@tauri-apps/cli@2.9.6 -- tauri build --ci "${args[@]}" -- --locked

release=${CARGO_TARGET_DIR:-src-tauri/target}/release
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp THIRD_PARTY_NOTICES.md THIRD_PARTY_LICENSES.txt "$stage/"
if [[ $platform == darwin-arm64 ]]; then
  app="$release/bundle/macos/Protocolis.app"
  test -x "$app/Contents/MacOS/protocolis-desktop"
  cmp src-tauri/resources/viewer-bridge.cjs "$app/Contents/Resources/resources/viewer-bridge.cjs"
  cp -R "$app" "$stage/"
else
  exe=protocolis-desktop
  if [[ $platform == win32-x64 ]]; then exe+=.exe; fi
  test -s "$release/$exe"
  cp "$release/$exe" "$stage/"
  chmod 755 "$stage/$exe"
  mkdir "$stage/resources"
  cp src-tauri/resources/viewer-bridge.cjs "$stage/resources/"
fi
mkdir -p assets
out="$PWD/assets/$platform.tar.gz"
(cd "$stage" && COPYFILE_DISABLE=1 tar -czf "$out" *)
cd assets
if command -v sha256sum >/dev/null; then
  sha256sum "$platform.tar.gz" > "$platform.tar.gz.sha256"
else
  shasum -a 256 "$platform.tar.gz" > "$platform.tar.gz.sha256"
fi
tar -tzf "$platform.tar.gz"
