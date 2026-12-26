# Protocolis web interface

From the engine checkout, run `node src/apc.mjs viewer` (or `apc viewer`).
Open its printed `open` URL. On a port you name (`--port N`) the viewer keeps one token across its own restarts, held
owner-only in `viewers/held-port-N.json` beside the APC settings, so a window that is already open goes on working;
`apc viewer --port N --new-token` mints a new one (and fails rather than start if the new one cannot be kept). The
`viewers` folder must be private to you (mode 0700): otherwise a viewer on a named port writes no token there at all and
says how to fix it. Run as a systemd service it writes no token to the journal: its start
lines name that file instead. The page never asks for a token: a window whose token the viewer refuses says
"Reopen this window." Broker is the default tab and uses KeeWebX's
KDBX workflow behind a Protocolis home screen. On a new install, **Create your vault** asks for a name (Protocolis by default)
and a master password twice. KeeWeb creates the encrypted database locally, the
viewer stores it under the broker state root in `vaults/`, and opens it. The TUI
offers the same step. Existing bindings and files are never overwritten by creation.

The broker's bound vault is
selected automatically; enter its master password and press Enter. A bound key
file is fetched automatically when unlocking. Other files, new vaults, demo and
storage providers remain available as text links. Sessions, Engine and Relay work without an
open vault. Switching tabs preserves the vault and its current view.
Use Option+1/2/3 on macOS or Alt+1/2/3 elsewhere to switch between Broker, Relay and Sessions; the next number opens
Settings › Engine and speed. History is the last item in the menu of Sessions. **Import passwords** is under Vaults, and
under Vault in Settings.

The theme **System** (`sys`) is Protocolis dark or light, whichever the computer uses. In the Linux desktop window it takes
the desktop's own colours from its GTK theme and follows a change at once.

The viewer serves the committed `dist/`; Bun is needed only to rebuild:

```sh
cd apps/protocolis-ui
bun install
bun run build
```

Never install at the engine worktree root: its dependencies may be shared.

Sessions polls every five seconds with ETags. Engine polls every two seconds.
Engine's last section, Failures, is read-only: `GET /v1/failures` every five seconds,
which is the engine's failure-log reader as an agent sees it (account sites digested,
no phrase text); a class opens its detail. With the log off it shows the line that turns it on.
An ordinary browser tab takes its token from the URL fragment, removes it from the URL,
and retains it in sessionStorage. An expired tab displays “Reopen this window.”
The managed LOCAL desktop holds its credential in page memory. After a refusal or a
document reload it asks the native shell to verify the managed viewer and reconnect.
Sessions uses KeeWeb's list and details layout with label/site filtering.
Errors appear below the pane, above the footer, clear of native window controls.
An unresponsive session retains its validated owner identity for graceful Close;
an owner that still cannot answer remains Running with an explanation. A changed
owner is refused and refreshed, never closed using the old selection.
Engine applies select/checkbox changes immediately; text values apply on
Enter or leaving the field. To set or clear the relay PIN, Broker uses the unlocked bound
file’s session credential. If the file is locked or a different vault is open,
a dialog asks for the bound vault password. For each change the authenticated
local viewer reopens the bound KDBX read-only, using its linked key file when
configured. The PIN form clears the submitted credential after use.
Opening and creation decrypt in the browser. To save an existing bound entry field, the unlocked viewer sends a typed edit and its session unlock proof to its authenticated local backend. The proof is not a licence credential, never goes to a hosted server, and is not written to the vault or logs.

Broker commits an active entry editor before Save, Lock or changing workspace
tabs. With Auto-save enabled, edits to the writable bound vault save automatically;
turning Auto-save off keeps explicit Save available. A local browser-cache write
does not mark the bound vault saved: the encrypted file must reach APC successfully.
Edits made during an earlier save are written afterward before the file is clean.
Lock and the desktop's save-before-close handshake wait for pending vault writes
and settings requests. A failed save keeps the app and its unsaved changes open.
The persistence and close regression checks are documented in
`docs/persistence-2026-10-24.md`.

Relay is the fourth workspace tab in the app and TUI. The app polls while visible
and shows a pending count in its footer; the TUI shows the same queue. Review the
destination, source and any embedded/form destinations, then enter the masked
four-digit relay PIN. Remembering a site is a separate, unchecked choice. Each
approval is pinned to the displayed request and revalidated by the owner; expired,
changed and already handled requests cannot reuse an approval. PIN lockout remains
shared across interfaces. `apc relay [session-label]` opens this TUI tab rather than
a separate stream. Closing a panel never approves or cancels the agent's request.

Verification consent offers chat and a verification window as separate allowed
methods. The numbered order is a preference; the agent can choose another
selected method when it fits better. Window permission is separate: ask first
or allow opening without asking. Turning help off preserves these choices.
Changes apply to new sessions and remaining interactive puzzles; automatic
checkbox, hold and wait checks retain their existing behavior.

`packages/core` and `packages/db` contain the fork. See `NOTICE.md` for the
exact upstream revision and changes, `THIRD_PARTY_NOTICES.md` for the shipped
licenses, and `docs/` for bundle inputs and verification receipts. No browser
extension package is included. Existing vault and extension protocol identifiers
remain unchanged to preserve compatibility.

Unit tests: run `bun test` in each package. Engine viewer tests are
`node --test tests/viewer-api*.test.mjs` from the engine root. The headless
smoke scripts in `scripts/` use the engine checkout's Playwright and accept
`PUI_CHROMIUM` for an existing Chromium executable; set `TMPDIR` to a short,
private scratch directory before running them. The fixture script only mutates
throwaway state. The separately named real-read script performs GETs only,
checks the canonical engine sessions root, and retains labels and group names.

Round 2: `scripts/round2-headless.test.mjs` tests the built app and captures
fixture screenshots at 1440×900 and 1024×700. `scripts/round2-visuals.mjs`
captures all fourteen themes and produces the side-by-side gallery at
`docs/round2/index.html`. `round2-reference.mjs` is only for the round-1 dist;
its saved KeeWeb demo/reference screenshots are retained in that directory.
Use `TMPDIR=~/.cache/pui21`; keep at least 1.5 GiB free before browser/build runs.

Round 3: `scripts/round3-headless.test.mjs` exercises bound/unbound/missing-file
homes, password and key-file unlock, the real 412 -> reload -> merge -> save
path, and the desktop overlay flag. Fixture screenshots
and comparison pairs are in `docs/round3/index.html`. `round3-reference.mjs` is
only for the pre-round-3 dist; its saved open-screen references remain there.

`GET /v1/vault` returns path-free metadata and the encrypted file's SHA-256
revision. File/key bytes use their separate authenticated endpoints. The rebuilt viewer commits supported bound field edits through `POST /v1/vault/edits` under the broker writer's common lock. A stale edit to another field is preserved. For a same-field conflict the pending edit stays open, the disk value stays current, and neither is selected until the person decides. Edit kinds without a typed backend operation (including key/KDF changes) stop with an unsaved warning; there is no fallback that uploads the browser's old file. The existing encrypted-file PUT API remains for compatibility and is not used for these saves. Creation uses `If-None-Match: *` with an optional URI-encoded `X-Vault-Name`
and a 1 MiB cap. The engine requires a KDBX signature; vault creation sends no master password. The separate PIN-administration check is described above.
Names are sanitised and fall back to Protocolis. A pre-existing binding or target
file returns 409. The bound save path above remains unchanged.

Round 4: `scripts/round4-headless.test.mjs` covers create, password validation,
refusal recovery and next-launch unlock against a fixture viewer. It also drives
the terminal harness in both directions: TUI-created vault opened by the app,
app-created vault opened by the TUI. Screenshots and receipts are in `docs/round4/`.

`TMPDIR=~/.cache/pui21 python3 scripts/round4-pty.py` exercises the first-run
CLI in a real OS pseudo-terminal on macOS/Linux, including the next-launch unlock.

Round 5: the workspace tabs and KeeWeb help/settings/generator/lock controls share
one global footer; there is no header. File controls and Open / New sit under
Trash at the bottom of the Broker menu. Sessions has a counted left menu;
Engine has section navigation that follows scrolling. All three menus share
KeeWeb's persisted width and resize behavior. `?shell=mac-overlay` adds a 38 px
inset to left columns only. The empty insets, home top band, and footer spacer
carry `data-tauri-drag-region` directly, with no interactive children.

`round5-headless.test.mjs` exercises fixture vaults, the global shortcuts, menu
navigation, colours, resize/scroll persistence and overlay layout. It captures
Solarized Dark/Light at both target sizes in `docs/round5/`. The regression runner
`round5-regressions.mjs` reruns rounds 2–4 into that directory. The optional private
comparison from `round5-gallery.mjs` requires explicit input/output paths outside
the repository; the owner's reference is never copied into the app or its docs.

Login (22 Oct, owner's request): no Unlock button. The master-password field is one
rectangle with an eye inside it (show/hide) and KeeWeb's enter glyph just outside it.
KeeWeb's SecureInput keeps only placeholder characters in the field; showing the
password decodes it into the field, and hiding it or unlocking encodes it back through
SecureInput. A wrong password outlines the field in red with KeeWeb's shake; the message
is read to screen readers rather than printed. The engine opens no windows (the
challenge view is the only opener): Protocolis Desktop reveals the vault through its
own `reveal_vault` command, so a browser's right-click menu on the vault line offers
Copy path only. `.pui-app` paints the base background explicitly, because the desktop
app's WebKit view showed a lighter canvas through the transparent columns.
