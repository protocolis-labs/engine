# Protocolis

Protocolis is a fork of [KeeWebX](https://github.com/gynet/keewebx), v0.2.3,
commit `ae949bd` (full revision recorded in `docs/origin.json`), by gynet and
contributors, derived from KeeWeb by Antelle. KeeWebX, KeeWeb and its kdbxweb
fork are MIT licensed. Original copyright and license files are retained in
`packages/core/LICENSE` and `packages/db/LICENSE`. The omitted extension's
license is retained in `docs/upstream-extension.LICENSE`.

Copied directly with `git archive` from that committed tree: `package.json`,
`bun.lock`, `bunfig.toml`, `packages/core/`, and `packages/db/`. No local
KeeWebX edits, browser extension package, e2e suites, screenshots or CI were copied.

Protocolis changes the application branding, adds a persistent top-level
Broker / Sessions / Engine tab strip, and connects Sessions (Sessions,
Procedures, Sites) and Engine to the APC viewer API. These views reuse KeeWeb's
list/details and settings markup, theme styles, dropdowns and modal dialogs.
Tab switching preserves the Broker view; Engine changes apply immediately.
The locked Broker home is a Protocolis composition with the theme-coloured glyph,
bound vault unlock, live status links and quiet access to KeeWeb storage providers.
The bound vault is a KeeWeb storage provider over the viewer API, using revisions
and KeeWeb's existing conflict merge path. The header supports macOS overlay
controls and Tauri dragging. KeeWeb's master-password and KDBX cryptography remain
unchanged. FileModel now gives Credentials its own key-file buffer before clearing
the input; this fixes inherited raw 32-byte key corruption after opening.
The database implementation is unchanged. Loopback HTTP accepts both
localhost and 127.0.0.1. The fragment viewer token is removed at startup and
stored only in sessionStorage (or in memory when storage is unavailable).

Build changes remove the root extension/e2e dependencies and scripts, output
the web bundle to `dist/`, record actual bundle inputs, and generate the bundled
license notices. The database webpack config only adds build provenance;
database code is unchanged. The test-only Argon2 helper now uses the app's existing WebAssembly payload because the inherited ASM test payload hangs on parallelism-4 fixtures; the old payload is retained. The inherited WebDAV corruption test now always changes a byte (its fixed X replacement was occasionally identical to the randomized original). The fork has its own Bun lockfile and dependencies.

See `THIRD_PARTY_NOTICES.md` for the package inventory, selected licenses and
full license text. These notices and the original MIT licenses ship in `dist/`.

Round 4 adds first-run vault creation to the Protocolis home using KeeWeb SecureInput,
password-strength estimation and FileModel.create/kdbxweb. The Protocolis storage
provider uploads only encrypted KDBX bytes with an exclusive creation precondition.
No cryptographic implementation or dependency was changed.
