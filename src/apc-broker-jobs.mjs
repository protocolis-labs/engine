// The broker's jobs and the command for each (D-526 piece 4): the table
// `apc broker --help` prints and `help broker` opens with. It ships here, in
// src, so the shell help never depends on a file beside the package; the agent
// reference (AGENT-REFERENCE.md, read whole by agents) carries it verbatim at
// the top of its broker section, and tests/apc-broker-find.test.mjs holds the
// two byte-identical.
export const BROKER_JOBS_TABLE = [
  "| job | how (values never come back, except a saved address, email or phone number, and a person's home and work address, that the person left readable) |",
  "|---|---|",
  "| sign in with a saved login | `signIn {login?, submit?, fields?}`: finds the login, the boxes (in a frame too) and the form's own button in one call; the reply says what the page shows (`help signIn`) |",
  "| find an entry | `brokerFind {words, limit?, after?}` (shell: `apc broker find WORDS`): ids, titles, sites, folders, field names, protected or not; `words` that are one pasted page address or host (`brokerFind {words:\"https://portal.example.com/login\"}`) answer every login saved for that site in one call, each with its `match` (`exact` host first, then `site`: the same site); none saved for it: the logins whose words hold the site's name (`match: words`), else \"No login for this site.\"; a saved address, email or phone number and a person's home and work address also come with `values` (their saved words), unless the person hid the entry (`hiddenFromAgent: true`); no words: every entry, 25 at a time, `next` is the `after` of the next page |",
  "| import a key from a page open here | `brokerTransferOpen`, `brokerPrivateDiscover`, `brokerPrivateCopy`, `brokerPrivateStore` (below) |",
  "| import from the person's own browser, signed in there | KeeVault: `keevault_private_copy {target: {tabId, origin, selector}, mode}`, then `keevault_private_store {slot, ref, fieldLabel}` into the entry, when APC's vault is the KeeVault file (`apc status`: broker.vaultBound); APC reads the file again at its next broker op: no second sign-in |",
  "| import with no extension | the person: `apc broker`, the entry, `a` (add field), the label, paste (hidden), ⏎ |",
  "| create an entry | `brokerCreateEntry {type, title, origin?}`, then import into it; for a password export use `brokerImportPlan {path, select?}` then `brokerImportWrite {path, planId, select?}` — never open or quote the file; the person approves that one plan once in Relay before anything is saved, unless they have turned the transfer gate off; afterwards tell them to delete the plain-text export |",
  "| release to a site | `brokerFill {values}` or `brokerPrivateFill`: the transfer gate decides |",
  "| name an entry in a ref | `broker://host/Field` is the entry saved for that host (`www.`-insensitive); `broker://@Title/Field` is the entry with that title (a whole title first, then a substring; exactly one must match); `broker://id=<encoded-id>/<encoded-field>` selects an exact id (encode each component with `encodeURIComponent`); `brokerFind {words}` returns a ready `reference` on every field; ids retain the same site binding and transfer gate |",
  "| a page asks for a passkey | the reply's `challenge`; the broker's own passkey for the site: `brokerPasskey {action}` (`help passkey`) |",
].join('\n');
