# Protocolis Desktop

A native window for the local Broker. The desktop launches the installed Protocolis engine and displays its viewer. It does not install an engine, start a system service, or require a Protocolis account.

## Install

1. Install Node.js 24 or 26 and the matching 1.x engine for your user. In a terminal, run `npm install -g @protocolis/engine@1.0.0`, then check `apc --version`. Use the same OS account for the app. If you have not set up a vault yet, follow the engine's Broker instructions.
2. Download the package and corresponding `.sha256` file from the official GitHub release. Desktop filenames include the first 12 characters of the desktop build commit; it may be newer than the engine tag. **These packages are unsigned and the Mac app is not notarized.** Compare the SHA-256 digest before opening. An unsigned app may be blocked by your OS or administrator.
3. Open Protocolis. On first use, review the engine terms and license. You can save a copy, decline and quit, or explicitly agree. If already accepted for this engine and settings folder, the viewer starts directly. Unlock the local vault if prompted. Closing the window asks the viewer to finish saving before it stops the child process.

### Linux x86-64

Built on Ubuntu 24.04 (glibc 2.39). Requires GTK 3, WebKitGTK **4.1**, libsoup 3, SQLite 3, a graphical session and a session D-Bus. The packages use system libraries, not a bundled browser.

- Ubuntu 24.04: install the downloaded `.deb` with `sudo apt install ./<filename>.deb`, then launch Protocolis from the applications menu.
- Portable archive: ensure the runtime packages are installed (Arch: `gtk3 webkit2gtk-4.1 libsoup3 sqlite`; Ubuntu 24.04: `libgtk-3-0t64 libwebkit2gtk-4.1-0 libsoup-3.0-0 libsqlite3-0`). Verify with `sha256sum -c <filename>.tar.gz.sha256`, extract with `tar -xzf <filename>.tar.gz` into a new directory, and run `./Protocolis/protocolis-desktop`. Keep the `resources` directory next to the executable.

### macOS (Apple silicon)

Compare `shasum -a 256 <filename>.dmg` with the checksum. Open the disk image and copy Protocolis to Applications. Requires the system WKWebView. This download has no Developer ID signature or notarization.

### Windows x86-64

Compare `Get-FileHash <filename>.exe -Algorithm SHA256` in PowerShell with the checksum. Run the installer and open Protocolis from Start. Requires Microsoft Edge WebView2.

### Engine discovery

The desktop looks for `apc` in PATH, the login shell's PATH on Unix and common install folders. To select a specific engine, set `PROTOCOLIS_APC` to its absolute executable path (`apc.cmd` on Windows) when launching the desktop. A successful explicit choice is remembered. Terms status, agreement and viewer launch all use that command and the same absolute settings root. Use `APC_SETTINGS_ROOT` only if you also use it for your CLI. No viewer opens on a failed terms check.

## Build

Install [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for the platform, stable Rust, Node.js and npm. From this directory:

```sh
npx --yes --package=@tauri-apps/cli@2.9.6 -- tauri build --ci --bundles deb -- --locked
bash portable-linux.sh ./Protocolis-linux-x86_64.tar.gz
```

Use `dmg` instead of `deb` on macOS, `nsis` on Windows. The second command is Linux only. The splash is static. The installed engine supplies the Broker interface. See `THIRD_PARTY_NOTICES.md` and `THIRD_PARTY_LICENSES.txt` for the native dependencies.
