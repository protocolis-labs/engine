// BROKERHELP1812 (18 Dec 2026): one short card per broker op, so `help <op>` answers the question an agent asks: what
// the op is for, what each parameter must look like, one command it can copy, what comes back, and what to do when it
// is refused. Pure data and text: no vault, page, session, clock or file. Every example is synthetic (example.com,
// placeholders in <angle brackets>) and is checked by the engine's own command check in the tests; no card, refusal
// line or reply hint ever repeats a caller's own keys or values.
//
// A card: { use, params: { name: shape }, required: [names], example, reply, refusals: { code-or-exact-error: next step },
// notes?: [..], first?: 'a better first choice' }. `params` holds exactly the names the op's parameter list allows
// (tests/brokerhelp1812-cards.test.mjs holds them to AGENT_OP_PARAMETERS).
const card = value => Object.freeze({ ...value, params: Object.freeze({ ...value.params }), required: Object.freeze([...(value.required ?? [])]),
  refusals: Object.freeze({ ...(value.refusals ?? {}) }), notes: Object.freeze([...(value.notes ?? [])]) });

const LOCKED = 'broker vault is locked';
const UNLOCK = 'try {"op":"brokerUnlock"} once; otherwise ask the person to unlock it';
const PERSON_ENTRY = 'this edit is not available on the person’s entry. For a login: brokerUpdateField for Password or UserName, brokerProposeEntryTidy for metadata';
const APPROVAL = 'only after the person approves: brokerTransferComplete with both returned IDs';
const RELAY = 'ask the person to review in apc relay; never ask for their PIN';
const SESSION = 'the transferSession string from brokerTransferOpen';
const TARGET = 'exact page origin and CSS selector; for a frame add "frame":{"selector":"<iframe CSS>","origin":"<frame origin>"}';
const ENTRY_ID = 'an entry id, as brokerFind and brokerList give it';
const IDENTITY = 'account page id from identityStatus';

export const OP_CARDS = Object.freeze({
  signIn: card({
    use: 'finds and fills a saved login on this page, then presses the sign-in button.',
    params: {
      login: 'one entry id, title or search string (≤200 chars); default: login saved for this site',
      submit: 'false fills and stops (state "filled")',
      fields: '{"username":"<box label>","password":"<box label>"} from describe',
      within: 'frame name from describe', transferSession: SESSION,
      reload: 'true permits reload if needed; false never reloads',
      provider: 'provider name from the account offer',
      identityId: IDENTITY, accountId: 'id from the account offer',
      accountPosition: 'with provider, the number shown by a linked account in Broker → Accounts, not the site suggestion order. Use instead of login, identityId or accountId',
      requestId: 'resume the live sign-in a reply named', restart: 'true starts this sign-in over',
    },
    example: { op: 'signIn' },
    reply: 'state, login, steps. Check state and next: waiting or code_needed is not signed_in.',
    refusals: { broker_locked: 'ask the person to unlock the vault', fields_not_a_sign_in: 'check for a sign-up or password reset; ask the person before proceeding' },
    notes: ['Avoid eval before sign-in. If rejected, do not retry; tell the person.'],
  }),
  brokerFind: card({
    use: 'finds vault entries: their ids, titles, sites and field names. Never a secret value.',
    params: {
      words: 'words from a title, site, folder or field name (at most 200 characters), or ONE pasted page address or host to list every login saved for that site. Without it: the whole vault, a page at a time',
      limit: '1–25 entries', after: 'the previous reply’s next string',
    },
    example: { op: 'brokerFind', words: 'example.com' },
    reply: 'total, entries [{id, title, site, fields [{label, protected, reference}]}]; for a pasted address: entries [{id, title, site, match}]; next when more remain; note when no login is saved for the site',
    refusals: { [LOCKED]: UNLOCK, broker_find_invalid: 'send words as one string of at most 200 characters' },
    notes: ['Check the site and account first. match:"words" is only a search hit. Search by title rather than host for fields and references.'],
  }),
  brokerList: card({
    use: 'lists the vault\'s entries a page at a time: ids, titles, types, field names. Use it to pick a saved card or address by its title.',
    params: { limit: '1–25 entries', after: 'the previous reply’s next string' },
    example: { op: 'brokerList' },
    reply: 'entries (each with id, title, type, fields), total, next when more remain; a saved address, e-mail or phone the person left readable also has values',
    refusals: { [LOCKED]: UNLOCK },
    first: 'brokerFind {words} when you know a title or a site.',
  }),
  brokerByTitle: card({
    use: 'lists the entries whose title contains some words: title, site, type and field names. No ids.',
    params: { title: 'words the title contains' },
    required: ['title'],
    example: { op: 'brokerByTitle', title: 'Example' },
    reply: 'matches [{title, origin, type, fields}]',
    refusals: { [LOCKED]: UNLOCK },
    first: 'brokerFind {words}: it also gives each entry\'s id and each field\'s reference.',
  }),
  brokerFill: card({
    use: 'types saved fields into boxes of the page in view, each box named by you. The values are never shown to you.',
    params: {
      values: 'an object of 1 to 32 boxes: {"<the box\'s label as describe shows it, or its name or id>": "<a reference>"}. A reference is a field\'s reference from brokerFind, or broker://<host>/<Field> (the entry saved for that site), or broker://@<Title>/<Field>',
      within: 'a frame\'s name as describe prints it: fill only in that frame of the page\'s own site',
      transferSession: SESSION + '; without it the reply gives a temporary one when approval is needed',
      identityId: 'not taken here: on an account\'s page use brokerPrivateFill with that identityId',
    },
    required: ['values'],
    example: { op: 'brokerFill', values: { Email: 'broker://example.com/UserName', Password: 'broker://example.com/Password' } },
    reply: 'filled ("Email:filled,Password:filled"), checked, secretExposed:false',
    refusals: {
      broker_locked: UNLOCK, broker_approval_required: APPROVAL, broker_relay_required: RELAY,
      broker_reference_ambiguous: 'send brokerFind {words} and use one field\'s reference from its reply',
      broker_field_absent: 'the entry has no field of that name: brokerFind shows its field names',
    },
    notes: ['Each box must match exactly one field of the page; look with describe first. After a fill, eval is paused on that page until it navigates.'],
    first: 'signIn for a sign-in form.',
  }),
  brokerPrivateFill: card({
    use: 'types saved data into one box by CSS selector, including in a frame or account page.',
    params: {
      transferSession: SESSION, entryId: ENTRY_ID,
      field: 'the field\'s exact name in that entry (brokerFind lists them), such as "Password"; not Title, URL or Notes',
      parts: 'in place of field, for a message body: a list of your own text and {"field":"<name>"} items, all from this entry',
      target: TARGET, identityId: IDENTITY,
    },
    required: ['transferSession', 'entryId', 'target'],
    example: { op: 'brokerPrivateFill', transferSession: '<transferSession>', entryId: '<entryId>', field: 'Password', target: { origin: 'https://example.com', selector: '#password' } },
    reply: 'filled:true, secretExposed:false; with parts also placed:"start", fields, template, and kept or confirmed',
    refusals: {
      broker_transfer_session_invalid: 'open a new session with brokerTransferOpen and send again', broker_approval_required: APPROVAL, broker_relay_required: RELAY,
      broker_origin_mismatch: 'the entry is not saved for that origin: choose the entry saved for it (brokerFind with the page\'s address)',
    },
    first: 'signIn for a sign-in form; brokerFill when the box has a label on the page\'s own site.',
  }),
  brokerPersonalFill: card({
    use: 'fills a saved card and saved addresses into a checkout or address form in one call.',
    params: {
      origin: 'the page\'s exact origin, such as "https://shop.example"',
      records: 'map roles to entry ids from brokerList: card, billing, shipping, profile, email, phone; address instead of billing/shipping',
      documents: 'list of document slot ids from records.profile; not on the account lane', frames: '[{"selector":"<the iframe>","origin":"<the frame\'s origin>"}]: frames that hold boxes (a payment provider\'s)',
      within: 'a CSS selector of the form\'s region, such as "#checkout"',
      identityId: IDENTITY, transferSession: SESSION,
    },
    required: ['origin', 'records'],
    example: { op: 'brokerPersonalFill', origin: 'https://shop.example', records: { card: '<card entry id>', billing: '<address entry id>' } },
    reply: 'what was filled and what was not, by field; no value',
    refusals: { broker_approval_required: APPROVAL, broker_relay_required: RELAY },
    notes: ['Never guess between several saved cards or addresses: ask the person which. A refused partial batch is not retried blindly: look at the page first.'],
  }),
  brokerPersonalRef: card({
    use: 'makes a reference to one field of a saved personal record (a bank account, a wallet) for ONE site, to use as a value in brokerFill.',
    params: { entryId: ENTRY_ID, field: 'the field\'s exact name in that record', origin: 'the exact origin of the page it will be filled on' },
    required: ['entryId', 'field', 'origin'],
    example: { op: 'brokerPersonalRef', entryId: '<entryId>', field: 'account number', origin: 'https://bank.example' },
    reply: 'ref (use it as a value in brokerFill), entryId, field, origin, valueMasked',
    first: 'brokerPersonalFill for a card or an address.',
  }),
  brokerSaveAddress: card({
    use: 'saves an address, an e-mail or a phone number the person gave you, so later forms can be filled from it.',
    params: {
      values: '{"<label>":"<words>"} with an address\'s own labels: full name, company, address line 1, address line 2, city, state, postal code, country, phone, email',
      title: 'a name for it, such as "Home"',
    },
    required: ['values'],
    example: { op: 'brokerSaveAddress', values: { 'address line 1': '12 Example Lane', city: 'Testville', 'postal code': '00000', country: 'Testland' }, title: 'Home' },
    reply: 'addressSaved receipts; a duplicate is not saved twice',
    refusals: { broker_address_field_invalid: 'only an address\'s own labels are taken: remove the other field', broker_address_value_refused: 'a card number is never saved this way: remove it' },
  }),
  brokerSignup: card({
    use: 'after the person\'s yes to a new account: creates a pending entry with their e-mail and a generated password, and returns references to fill. See ## Creating an account (signup) with {"op":"help","topic":"signup"}.',
    params: {
      url: 'the sign-up page\'s address (http or https)', identity: 'the title of a saved e-mail identity (brokerFind {words:"email-identity"} lists them)',
      entryId: 'alone: make a new password for that still-pending entry and fill its boxes again',
      title: 'the entry\'s title (the host by default)', length: 'the password\'s length, 12 to 128 (20 by default)',
      classes: 'a list of character classes: "lower", "upper", "digits", "symbols"', folder: 'the vault folder ("Signups" by default)',
    },
    example: { op: 'brokerSignup', url: 'https://example.com/signup', identity: 'Email' },
    reply: 'entry (its id), refs {username, password}, identity, generated {entropyBits}',
    refusals: {
      [LOCKED]: UNLOCK,
      'no email identities stored — create one first (type email-identity)': 'file the e-mail the person gave: {"op":"brokerCreateEntry","type":"email-identity","title":"Email","username":"name@example.com"}',
    },
    notes: ['Then fill by the labels describe shows: brokerFill {"values":{"Email":"<refs.username>","Password":"<refs.password>","Confirm password":"<refs.password>"}}. Never type a password yourself.',
      'Once the site accepted the account: brokerCompleteSignup {entryId}.'],
  }),
  brokerCompleteSignup: card({
    use: 'turns a pending sign-up entry into a login once the site has accepted the account.',
    params: { entryId: 'the id of the entry brokerSignup made', fields: 'what the site issued that should be kept (recovery codes): [{"label":"<name>","value":"<words>"}]' },
    required: ['entryId'],
    example: { op: 'brokerCompleteSignup', entryId: '<entryId>' },
    reply: 'the entry as a login',
    refusals: { [LOCKED]: UNLOCK, broker_field_reserved: 'Title, URL and APC fields cannot be set here: leave them out' },
  }),
  brokerCreateEntry: card({
    use: 'creates a vault entry. For a login it generates the password unless you pass one; the password is not returned.',
    params: {
      type: 'login, signup-pending, email-identity, api-key, access-token, client-secret, private-key, totp-seed, address, email, phone; other vault types include profile, card, bank-account, crypto-wallet, oauth-profile',
      title: 'the entry\'s title', origin: 'the site it belongs to, such as "https://example.com"', folder: 'a vault folder',
      username: 'the user name or e-mail', password: 'leave out so APC generates it; never invent one',
      fields: 'more fields: [{"label":"<name>","value":"<words>"}]', notes: 'plain notes', tags: 'a list of words',
      generate: 'false: make no password', length: 'generated password length (20 by default)',
      classes: 'list from "lower", "upper", "digits", "symbols"', passphraseWords: '4–12: generate a passphrase instead',
    },
    required: ['type', 'title'],
    example: { op: 'brokerCreateEntry', type: 'login', title: 'Example', origin: 'https://example.com', username: 'name@example.com' },
    reply: 'entry (its id), generated {entropyBits} or false',
    refusals: { [LOCKED]: UNLOCK, broker_type_invalid: 'use one of the types above', broker_field_reserved: 'Title, URL and APC fields are not set through fields: use title and origin' },
    notes: ['A reply with outcome "unknown" means the entry may exist: look with brokerFind before creating again.'],
  }),
  brokerImportPlan: card({
    use: 'reads a password export inside APC and returns a summary without returning any password, code, note or file line.',
    params: { path: 'the ordinary export file path; APC reads it and the agent must not open it', select: '{sites?: ["https://example.com"], users?: ["name@example.com"]}', mapping: 'the column roles returned by a columns plan' },
    required: ['path'],
    example: { op: 'brokerImportPlan', path: '<path to passwords.csv>' },
    reply: 'source, counts, masked lists, planId and approval summary; no secret values',
    refusals: { import_not_recognised: 'choose an ordinary unencrypted CSV or JSON password export; nothing was saved', import_encrypted: 'export it again without encryption; nothing was saved', import_too_large: 'choose a smaller export; nothing was saved', broker_locked: UNLOCK },
    notes: ['Do not open the file yourself. Unless the person has turned the transfer gate off, they approve the matching plan in Relay before brokerImportWrite saves anything. Tell them to delete the plain-text export afterwards.'],
  }),
  brokerImportWrite: card({
    use: 'writes exactly the previously summarized password export, after the person has approved that plan in Relay (nobody is asked when they have turned the transfer gate off).',
    params: { path: 'the same ordinary export file path', planId: 'the 64-hex planId from brokerImportPlan', select: 'the same site/user selection', mapping: 'the same column mapping' },
    required: ['path', 'planId'],
    example: { op: 'brokerImportWrite', path: '<path to passwords.csv>', planId: '<64-hex planId>' },
    reply: 'counts of imported, marked, skipped and unreadable entries; no secret values',
    refusals: { broker_import_approval_required: RELAY, import_plan_changed: 'run brokerImportPlan again; nothing was saved', broker_locked: UNLOCK },
    notes: ['Approval is one-use and bound to this file, selection, mapping and vault revision. Imported entries are person-owned, but the normal site release gate still applies.'],
  }),
  brokerAddField: card({
    use: 'adds a field to an entry an agent created.',
    params: { entryId: ENTRY_ID, label: 'the new field\'s name', value: 'its words', secret: 'false stores it readable; otherwise it is protected' },
    required: ['entryId', 'label', 'value'],
    example: { op: 'brokerAddField', entryId: '<entryId>', label: 'Recovery code', value: '<words the site showed>' },
    reply: 'the changed entry',
    refusals: { [LOCKED]: UNLOCK, broker_person_entry: PERSON_ENTRY, broker_field_reserved: 'Title, URL and APC fields cannot be added: choose another label' },
    first: 'brokerPrivateStore to keep a secret shown on a page without reading it.',
  }),
  brokerUpdateField: card({
    use: 'updates a saved field in the vault, not the website. For a login a person saved or adopted, replace Password or UserName. Previous values stay in vault history.',
    params: {
      entryId: 'exact id from brokerFind; verify the site and account first',
      label: 'exact existing field name; on a person’s login use Password or UserName',
      value: 'authorized replacement text, never a guess. Do not ask for passwords in chat',
      secret: 'omit on person logins: both fields stay protected. On agent entries: true or false',
      expectedUsername: 'optional exact current username on a person’s login, if known',
    },
    required: ['entryId', 'label', 'value'],
    example: { op: 'brokerUpdateField', entryId: '<entryId>', label: 'UserName', value: 'name@example.com' },
    reply: 'updated:true. Transfer mode off saves eligible changes directly; pending is not saved.',
    refusals: { [LOCKED]: UNLOCK, broker_entry_changed: 'stop and check the login and username again',
      broker_person_entry: 'check eligibility and field; never make a duplicate to get around a refusal',
      broker_relay_required: 'ask the person to review in Relay. Approval saves it. Never ask for their PIN or send brokerTransferComplete' },
    notes: ['For a pending signup, use brokerSignup with its entryId to regenerate a rejected password instead.'],
  }),
  brokerUpdateEntry: card({
    use: 'changes the title, notes or folder of an entry an agent created.',
    params: { entryId: ENTRY_ID, title: 'a new title', notes: 'new notes', folder: 'a vault folder' },
    required: ['entryId'],
    example: { op: 'brokerUpdateEntry', entryId: '<entryId>', notes: 'created for the trial account' },
    reply: 'the changed entry',
    refusals: { [LOCKED]: UNLOCK, broker_person_entry: 'the entry is the person\'s own: propose the change with brokerProposeEntryTidy, which they approve' },
  }),
  brokerRemoveEntry: card({
    use: 'moves an entry an agent created to the vault\'s Recycle Bin. Nothing is removed for good.',
    params: { entryId: ENTRY_ID },
    required: ['entryId'],
    example: { op: 'brokerRemoveEntry', entryId: '<entryId from brokerFind>' },
    reply: 'the removed entry\'s facts',
    refusals: { [LOCKED]: UNLOCK, broker_person_entry: PERSON_ENTRY, broker_recycle_bin_absent: 'this vault has no Recycle Bin, so nothing is removed: tell the person' },
  }),
  brokerProposeEntryTidy: card({
    use: 'proposes changes to a login the PERSON saved (its title, folder, site, notes or user name); they approve or decline it in Relay.',
    params: { entryId: ENTRY_ID, changes: 'one list of [{"field":"Title"|"Folder"|"URL"|"Notes"|"UserName","value":"<new words>"}]; a site is one exact https origin' },
    required: ['entryId', 'changes'],
    example: { op: 'brokerProposeEntryTidy', entryId: '<entryId>', changes: [{ field: 'Title', value: 'Example (work)' }] },
    reply: 'what waits for the person\'s decision',
    refusals: { [LOCKED]: UNLOCK, broker_tidy_ineligible: 'passwords, codes and keys are never changed this way: send only title, folder, site, notes or user name', broker_tidy_origin_invalid: 'send the site as https://host with no path' },
  }),
  brokerAudit: card({
    use: 'reports on the vault\'s health as the vault itself measures it. No value is shown.',
    params: {},
    example: { op: 'brokerAudit' },
    reply: 'the vault\'s audit',
    refusals: { [LOCKED]: UNLOCK },
  }),
  brokerMarkVerified: card({
    use: 'records that a saved login was seen to work, for exactly one entry named by its site or its title.',
    params: { origin: 'the entry\'s site, such as "https://example.com"', title: 'or words of its title; exactly one entry must match' },
    example: { op: 'brokerMarkVerified', origin: 'https://example.com' },
    reply: 'the entry\'s verified mark',
    refusals: { [LOCKED]: UNLOCK },
  }),
  brokerUnlock: card({
    use: 'opens the vault with the passphrase the person saved for APC (its keychain or environment). Send it with no parameters.',
    params: { passphrase: 'not yours to supply: never ask the person for it in chat and never type one', create: 'true creates a new vault; only when the person asked for one' },
    example: { op: 'brokerUnlock' },
    reply: 'alreadyUnlocked or viaKeychain, then the vault\'s entries as brokerList gives them',
    refusals: { broker_vault_locked: 'no saved passphrase could open it: ask the person to unlock the vault themselves (apc broker, in their own terminal), then go on' },
  }),
  brokerLock: card({
    use: 'locks the vault and ends every open transfer session.',
    params: {},
    example: { op: 'brokerLock' },
    reply: 'locked:true',
  }),
  brokerAttach: card({
    use: 'binds APC to another vault file. The person\'s decision: do it only when they ask and name the file.',
    params: {
      path: 'the vault file\'s absolute path', keyFile: 'its key file\'s absolute path, when it has one',
      passphrase: 'not yours to supply: never ask for it in chat', create: 'true creates the file; only when the person asked',
    },
    required: ['path'],
    example: { op: 'brokerAttach', path: '/home/person/vaults/example.kdbx' },
    reply: 'attached, unlocked (false until it is unlocked), keyBound',
    notes: ['It locks the vault in use and ends every open transfer session first.'],
  }),
  brokerConfirm: card({
    use: 'reads settings or sets legacy transferConfirmation. This does not grant transfer approval or change transferMode. Change only at the person’s request.',
    params: { mode: '"on" or "off"; anything else only reads the settings' },
    required: ['mode'],
    example: { op: 'brokerConfirm', mode: 'status' },
    reply: 'the Broker\'s settings',
  }),
  brokerPasskey: card({
    use: 'uses the Broker\'s own passkey for the site of the page in view: says whether one is kept, arms a sign-in, or makes a new one.',
    params: {
      action: '"status" (what the vault holds here), "sign-in" (arm it for 60 s, then press the page\'s own passkey button), "register" (on the page that adds a passkey), "save" (store a made key again), "cancel"',
      entryId: 'the entry to use, when several are saved for the site', transferSession: SESSION, identityId: IDENTITY,
      replace: 'true lets register replace the passkey the entry holds',
    },
    example: { op: 'brokerPasskey', action: 'status' },
    reply: 'status includes origin, engine and armed. Arming is not proof of sign-in; check the site afterwards.',
    refusals: { [LOCKED]: UNLOCK, broker_relay_required: RELAY, broker_approval_required: APPROVAL, broker_read_only: 'the vault cannot be written, so no passkey can be kept: tell the person' },
    notes: ['A device\'s own passkey (a fingerprint, a phone) is the person\'s to give: take the page\'s other way in or ask them.'],
  }),
  brokerOAuthSetup: card({
    use: 'files or updates the saved profile of a provider account (Google, Microsoft, GitHub) in the vault. Set-up is the person\'s: do it only when they ask.',
    params: {
      provider: 'the provider\'s name, such as "google"', entryId: 'the profile entry to update', accountId: 'the account\'s id', account: 'the account\'s label',
      create: 'true makes a new profile', credentialEntryId: 'the saved login this profile signs in with',
      clientId: 'an OAuth client id', scopes: 'the scopes asked', clientSecret: 'never typed by you', refreshToken: 'never typed by you',
      recoveryCodes: 'never typed by you', title: 'the profile\'s title',
    },
    required: ['provider'],
    example: { op: 'brokerOAuthSetup', provider: 'google', credentialEntryId: '<entryId of the saved login>' },
    reply: 'the profile\'s facts; no secret',
    first: 'identitySetup, which also registers the account for sign-in.',
  }),
  brokerOAuthRef: card({
    use: 'makes a reference to one field of a saved provider profile, for the identity sign-in lane. Plain facts come back readable; secrets come back masked.',
    params: { provider: 'the provider\'s name, such as "google"', field: 'the field\'s exact name in the profile', accountId: 'which account, when several are saved', entryId: 'the same, by the profile\'s entry id' },
    required: ['provider', 'field'],
    example: { op: 'brokerOAuthRef', provider: 'google', field: 'client id' },
    reply: 'ref, provider, accountId, field, and value or valueMasked',
    refusals: { broker_field_invalid: 'the profile has no such field: brokerFind shows its field names' },
    notes: ['An oauth:// reference is not taken by brokerFill: sign in through the identity lane (identityLogin, identityConnect).'],
  }),
  brokerHeadlessLogin: card({
    use: 'runs sign-in steps in a headless Firefox session, not the page in view.',
    params: {
      url: 'the sign-in page\'s https address',
      steps: 'a list, in order, of {"fill":{"selector":"<CSS>","value":"<text or a broker:// reference>"}}, {"click":{"selector":"<CSS>"}} or {"click":{"text":"<words>"}}, {"wait":<ms>}, {"passkey":{"action":"sign-in"}}',
      sessionId: 'a name to go on with the same browser session later', holdMs: 'how long to keep the page open afterwards',
    },
    required: ['url'],
    example: { op: 'brokerHeadlessLogin', url: 'https://example.com/login', steps: [{ fill: { selector: '#email', value: 'broker://example.com/UserName' } }, { fill: { selector: '#password', value: 'broker://example.com/Password' } }, { click: { selector: 'button[type=submit]' } }] },
    reply: 'what each step did; no value',
    refusals: { 'url required': 'send url as an https address', broker_oauth_identity_lane_required: 'an oauth:// reference signs in through identityLogin, not here' },
    first: 'signIn on the page in view; a provider account: identityLogin.',
  }),
  brokerTransferOpen: card({
    use: 'opens a private transfer session: the handle for moving a secret between a page and the vault without it ever appearing in a reply.',
    params: {},
    example: { op: 'brokerTransferOpen' },
    reply: 'transferSession (pass it to the ops below), expiresAt',
    notes: ['To keep a key a page shows: brokerTransferOpen → brokerPrivateDiscover → brokerPrivateCopy → brokerPrivateStore → brokerTransferClose.',
      'To move a value from one page to another box: … brokerPrivateCopy (with destinationOrigin) → brokerPrivatePaste. To type a saved field into one exact box: brokerPrivateFill.'],
  }),
  brokerTransferClose: card({
    use: 'ends a private transfer session and wipes what it held. Send it when the task is done.',
    params: { transferSession: SESSION },
    required: ['transferSession'],
    example: { op: 'brokerTransferClose', transferSession: '<transferSession>' },
    reply: 'ok',
    refusals: { broker_close_unconfirmed: 'the clean-up could not be confirmed: do not reuse the session; open a new one if needed' },
  }),
  brokerTransferRelease: card({
    use: 'discards one captured value (a slot) or one waiting transfer of a session, without sending it anywhere.',
    params: { transferSession: SESSION, transferId: 'the waiting transfer to discard (from a broker_approval_required reply)', slot: 'or the captured value to discard (from brokerPrivateCopy)' },
    required: ['transferSession'],
    example: { op: 'brokerTransferRelease', transferSession: '<transferSession>', slot: '<slot>' },
    reply: 'released:true',
    refusals: { broker_private_slot_invalid: 'that slot or transfer is already gone: nothing to do' },
  }),
  brokerTransferComplete: card({
    use: 'goes on with a transfer that waited for the person\'s approval: after they approved, it delivers the value.',
    params: {
      transferSession: 'the transferSession of the reply that asked for approval', transferId: 'its transferId',
      cancel: 'true discards the waiting transfer instead', pin: 'never sent by an agent: it is refused', approved: 'never sent by an agent: it grants nothing',
      relayApproved: 'never sent by an agent: it grants nothing',
    },
    required: ['transferSession', 'transferId'],
    example: { op: 'brokerTransferComplete', transferSession: '<transferSession>', transferId: '<transferId>' },
    reply: 'the delivery\'s own reply (as the fill or paste would have answered)',
    refusals: {
      broker_approval_pending: 'the person has not decided yet: wait, then send it again', broker_relay_required: RELAY,
      broker_transfer_cancelled: 'it was declined or cancelled: do not send it again; tell the person', broker_pin_agent_input_forbidden: 'remove pin: only the person enters it, in apc relay',
    },
  }),
  brokerPrivateDiscover: card({
    use: 'looks at the page for secrets it shows (an API key, a token) and gives each an opaque handle. It never returns the secret or its label.',
    params: { transferSession: SESSION, source: '{"origin":"<the page\'s exact origin>"}', identityId: IDENTITY },
    required: ['transferSession', 'source'],
    example: { op: 'brokerPrivateDiscover', transferSession: '<transferSession>', source: { origin: 'https://example.com' } },
    reply: 'sources [{captureHandle, origin, sensitiveKind, expiresAt}] (a handle lasts one minute and allows one capture), scope:"main-frame"',
    refusals: { broker_transfer_session_invalid: 'open a new session with brokerTransferOpen', broker_destination_invalid: 'source.origin must be the page\'s exact origin (scheme and host, no path)' },
    notes: ['No sources: name the one element yourself in brokerPrivateCopy with source {"origin","selector"}. Several of one kind: do not guess; look with describe.'],
  }),
  brokerPrivateCopy: card({
    use: 'captures one value from the page into a slot of the session. The value goes into no reply.',
    params: {
      transferSession: SESSION,
      source: '{"origin":"<page origin>","captureHandle":"<from brokerPrivateDiscover>"}, or {"origin":"<page origin>","selector":"<CSS of the one element>"}; in a frame add "frame":{"selector","origin"}',
      destinationOrigin: 'the exact origin it will be pasted on, when that is another site than the source',
      mode: '"field" (the default: the box or display named), "selection" (the text selected in it), or "copy-button" (press the page\'s own copy button once)',
      identityId: IDENTITY,
    },
    required: ['transferSession', 'source'],
    example: { op: 'brokerPrivateCopy', transferSession: '<transferSession>', source: { origin: 'https://example.com', captureHandle: '<captureHandle>' } },
    reply: 'slot (pass it to brokerPrivateStore or brokerPrivatePaste), sourceOrigin, destinationOrigin, expiresAt, secretExposed:false',
    refusals: { broker_capture_handle_invalid: 'the handle is spent or expired: send brokerPrivateDiscover again', broker_transfer_session_invalid: 'open a new session with brokerTransferOpen' },
    notes: ['After "copy-button" with an unknown outcome, look at the page with describe before pressing Copy again: the press may have made or rotated a key.'],
  }),
  brokerPrivatePaste: card({
    use: 'types a captured slot into one exact box, without the value appearing anywhere you can read.',
    params: { transferSession: SESSION, slot: 'the slot from brokerPrivateCopy (used once)', target: TARGET, identityId: IDENTITY },
    required: ['transferSession', 'slot', 'target'],
    example: { op: 'brokerPrivatePaste', transferSession: '<transferSession>', slot: '<slot>', target: { origin: 'https://example.com', selector: '#api-key' } },
    reply: 'pasted:true, secretExposed:false',
    refusals: {
      broker_destination_mismatch: 'stop and verify the intended destination with the person; do not redirect a captured slot',
      broker_private_slot_invalid: 'the slot is spent or expired: capture again', broker_approval_required: APPROVAL, broker_relay_required: RELAY,
    },
  }),
  brokerPrivateStore: card({
    use: 'stores a captured slot as a protected field of an existing vault entry, without the value appearing anywhere you can read.',
    params: {
      transferSession: SESSION, slot: 'the slot from brokerPrivateCopy', entryId: 'the entry to store it in: one saved for the site the value came from',
      field: 'the field\'s exact name, such as "API Key"; a missing field is created',
      replace: 'true to replace a field that already holds a value', expectedModifiedAt: 'with replace: the entry\'s modifiedAt as brokerFind gives it',
    },
    required: ['transferSession', 'slot', 'entryId', 'field'],
    example: { op: 'brokerPrivateStore', transferSession: '<transferSession>', slot: '<slot>', entryId: '<entryId>', field: 'API Key' },
    reply: 'stored:true, secretExposed:false',
    refusals: {
      broker_private_replace_required: 'the field already holds a value: send replace:true with expectedModifiedAt, only if the person wants it replaced',
      broker_private_field_invalid: 'not Title, URL, Notes, UserName or an APC field, and never into a card: choose another field name',
      broker_entry_absent: 'check the entry id and site with brokerFind',
    },
  }),
});

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const hasOpCard = op => typeof op === 'string' && Object.hasOwn(OP_CARDS, op);
export const opExample = op => (hasOpCard(op) ? JSON.stringify(OP_CARDS[op].example) : null);
export const opRequired = op => (hasOpCard(op) ? OP_CARDS[op].required : []);

// The card as text: at most CARD_BOUND characters (the tests hold every card to it).
export const CARD_BOUND = 1_600;
export function opCard(op) {
  if (!hasOpCard(op)) return null;
  const one = OP_CARDS[op], names = Object.keys(one.params), lines = [`${op}: ${one.use}`];
  for (const name of names) lines.push(`  ${name}${one.required.includes(name) ? ' (required)' : ''}: ${one.params[name]}`);
  if (names.length === 0) lines.push('  no parameters');
  lines.push(`example: ${JSON.stringify(one.example)}`);
  if (one.reply) lines.push(`ok reply: ${one.reply}`);
  const refusals = Object.entries(one.refusals);
  if (refusals.length) lines.push(`if refused: ${refusals.map(([code, step]) => `${code} → ${step}`).join('; ')}`);
  for (const note of one.notes) lines.push(`note: ${note}`);
  if (one.first) lines.push(`first choice: ${one.first}`);
  return lines.join('\n');
}

// ` Example: {...}` for a refusal or a warning the command check writes about a carded op; '' for any other op.
export const opExampleWords = op => (hasOpCard(op) ? ` Example: ${opExample(op)}` : '');

// The delivered copy of a reply (never the owner's own, never the journal), as waitTruth and verificationSay do it:
//  - a carded op that was refused gains `nextStep` when the card knows that refusal (by its code, else by its exact
//    error words), and `example` when the refusal is about the command's shape;
//  - a listing of entries gains `use`: how an entry and a field's reference are used.
// Fixed words only: nothing of the command or of the reply is repeated. A reply that already holds the key keeps its own.
const SHAPE_CODES = new Set(['invalid_parameters', 'invalid_command', 'broker_reference_invalid', 'broker_find_invalid',
  'broker_page_invalid', 'broker_private_payload_invalid', 'broker_address_values_invalid', 'broker_personal_selection_invalid']);
const SEARCH = 'For ids and field references: {"op":"brokerFind","words":"<title words>"}.';
const LOGIN = 'Verify the site and account first. For a matching login on this page: {"op":"signIn","login":"<entry id>"}.';
const FILL = 'For a matching field, use its reference with a label from describe: {"op":"brokerFill","values":{"<label>":"<reference>"}}.';
function listingHint(op, reply) {
  if (op === 'brokerByTitle' && reply.matches?.length) return SEARCH;
  if (!Array.isArray(reply.entries) || !reply.entries.length) return null;
  if (op === 'brokerList') return SEARCH;
  if (op !== 'brokerFind') return null;
  const wordsOnly = reply.entries.every(row => row?.match === 'words');
  if (wordsOnly) return `Word matches are not verified sites. ${SEARCH}`;
  const login = reply.entries.some(row => row?.type === 'login' || ['exact', 'site'].includes(row?.match));
  const refs = reply.entries.some(row => Array.isArray(row?.fields) && row.fields.some(field => typeof field?.reference === 'string'));
  return [login && LOGIN, refs ? FILL : SEARCH].filter(Boolean).join(' ');
}
export function opCardSay(command, reply) {
  const op = command?.op;
  if (!hasOpCard(op) || !record(reply)) return reply;
  if (reply.ok === false) {
    if (reply.retrySafe === false || reply.outcome === 'unknown' || reply.next || reply.reconcile) return reply;
    const known = OP_CARDS[op].refusals, step = typeof reply.code === 'string' && Object.hasOwn(known, reply.code) ? known[reply.code]
      : typeof reply.error === 'string' && Object.hasOwn(known, reply.error) ? known[reply.error] : null;
    const shape = SHAPE_CODES.has(reply.code) || (op === 'brokerFill' && reply.code === 'broker_fill_refused' && reply.cause === 'unknown');
    if (step === null && !shape) return reply;
    return { ...reply, ...(step !== null && !Object.hasOwn(reply, 'nextStep') ? { nextStep: step } : {}),
      ...(shape && !Object.hasOwn(reply, 'example') ? { example: opExample(op) } : {}) };
  }
  if (reply.ok === true && !Object.hasOwn(reply, 'use')) {
    const use = listingHint(op, reply);
    if (use) return { ...reply, use };
  }
  return reply;
}

// `help broker` and like words: which op does the job. One line each, most common first.
export const BROKER_CHOOSER_TOPICS = new Set(['broker', 'vault', 'credentials', 'credential']);
const CHOOSER = [
  ['sign in on the page with a saved login', 'signIn'],
  ['find an entry, its id and its field references', 'brokerFind'],
  ['type saved fields into boxes you name', 'brokerFill'],
  ['type one field into one exact box (another site\'s frame, an account page)', 'brokerPrivateFill'],
  ['fill a saved address or card', 'brokerPersonalFill'],
  ['create an account and keep its new password', 'brokerSignup'],
  ['update a saved login password or username', 'brokerUpdateField'],
  ['save a new entry, or add a field to one', 'brokerCreateEntry, brokerAddField'],
  ['take a key shown on a page into the vault without reading it', 'brokerTransferOpen (its card gives the order)'],
  ['the vault is locked', 'brokerUnlock'],
  ['a page asks for a passkey', 'brokerPasskey'],
];
export function brokerChooser(word) {
  const asked = typeof word === 'string' ? word.trim().toLowerCase() : '';
  const all = Object.keys(OP_CARDS);
  // A word that is no op but begins several carded ops ("brokerTransfer", "brokerPrivate") lists those.
  const family = asked.length >= 6 && !all.some(op => op.toLowerCase() === asked) ? all.filter(op => op.toLowerCase().startsWith(asked)) : [];
  if (!BROKER_CHOOSER_TOPICS.has(asked) && family.length < 2) return null;
  const head = 'The broker types saved fields into pages without showing you secrets. Read a whole section with help topic "section:<heading>".';
  if (family.length >= 2 && !BROKER_CHOOSER_TOPICS.has(asked)) return [head, `Ops that begin with "${family[0].slice(0, asked.length)}":`,
    ...family.map(op => `- ${op}: ${OP_CARDS[op].use}`), 'Each has its own card: {"op":"help","topic":"<op>"}.'].join('\n');
  return [head, 'Which op:', ...CHOOSER.filter(([, ops]) => ops.split(/[ ,]+/u).some(op => hasOpCard(op))).map(([job, ops]) => `- ${job}: ${ops}`),
    'Each op has its own card with its parameters and one example: {"op":"help","topic":"<op>"}.',
    `All broker ops: ${all.join(', ')}.`].join('\n');
}
