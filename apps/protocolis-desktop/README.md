# Protocolis Desktop

The native Broker window is included with `@protocolis/engine` starting with 1.0.1. It uses the viewer in that same installation. There is no separate desktop installer or background service to configure.

```sh
npm install -g @protocolis/engine
apc desktop
```

Use Node.js 24 or 26 on a supported desktop platform. Run the command as the user who owns the local settings and vault. The window checks the engine terms before opening the viewer. If required, review both documents and choose whether to agree, save a copy or decline and quit. Unlock the vault when prompted. Closing the window first asks the viewer to finish saving.

- **Linux:** closing then hides the window. The app and an open vault keep running, and auto-lock still applies. Run `apc desktop` again to show the same window. Press Ctrl+Q to quit, for example before updating.
- **Windows and macOS:** closing quits the app and stops its viewer.

With the theme **System**, Protocolis is dark or light as the computer is. On Linux it also takes the desktop's own colours from its GTK theme.

## Requirements

- **macOS, Apple silicon:** system WKWebView. No Developer ID signing or notarization.
- **Windows x64:** Microsoft Edge WebView2 runtime. The application is unsigned.
- **Linux x64:** built on Ubuntu 24.04 (glibc 2.39). Requires a graphical session, session D-Bus, GTK 3, WebKitGTK **4.1**, libsoup 3 and SQLite 3. Ubuntu 24.04 packages: `libgtk-3-0t64 libwebkit2gtk-4.1-0 libsoup-3.0-0 libsqlite3-0`. Arch packages: `gtk3 webkit2gtk-4.1 libsoup3 sqlite`.

Operating-system or administrator policies may prevent launch. Use `apc viewer` for the browser interface if the native application is not available.

## Build and runtime contract

Install the [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for the host platform, stable Rust, Node.js and npm. From this directory run `bash build-runtime.sh linux-x64`, substituting `win32-x64` (Git Bash) or `darwin-arm64` on those hosts. This builds only for the native host. `assets/` receives a tar archive and SHA-256 checksum for the package build. The archive contents belong under `vendor/desktop/<platform>/` in the engine package.

`apc desktop` launches the executable with no arguments. It supplies absolute paths `PROTOCOLIS_NODE` (the running Node executable), `PROTOCOLIS_APC` (the installed `src/apc.mjs`) and `APC_SETTINGS_ROOT` (the same CLI settings directory). The app uses that exact pair for terms status, explicit agreement if chosen, and the viewer. Neither the launcher nor the app passes `PROTOCOLIS_ACCEPT_TERMS` to authorize a desktop session.

The splash is static. The engine supplies the Broker interface. See `THIRD_PARTY_NOTICES.md` and `THIRD_PARTY_LICENSES.txt` for the desktop dependency inventory and notices.
