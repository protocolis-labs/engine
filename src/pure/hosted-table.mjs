// HOSTEDSWITCH (HOSTED-SWITCH-BUILD-BRIEF.md §2, 10.3, 10.5, 10.16, 10.17.4, a reviewer's rulings of 1 Dec): the hosted
// service's own table. Pure: data and one predicate (hostedOpAllowed); no I/O. src/apc-hosted.mjs and a hosted owner read it,
// and only when the process was started hosted. On a person's own machine no line of it is ever consulted.
//
// HOSTED_SETTINGS: a value for EVERY leaf of the settings model (SETTINGS_FIELDS) and replay.mode. `null` is "absent":
// the stock default of this release, exactly as a settings file that leaves the key out. Each non-null value is the one
// in effect on a hosted start today (adapter v7.12, ADAPTER-SEEDED-KEYS.md, A1-A14), or, for a safety key, the value
// a reviewer ruled. What the start record names replaces the table's value for that key (a group whole); a SAFETY key comes
// from this table only (a record that names one is refused at start), and replay.mode is the table's always.

// The safety keys (10.3, 10.16.1, 10.17.5; signed by a reviewer 1 Dec): ONE SEAM. A ruling that changes the list changes
// this array and the values below, nothing else.
export const HOSTED_SAFETY_KEYS = Object.freeze([
  // the adapter's six fatal keys (A5-A10)
  'broker.transferMode', 'broker.siteBinding', 'broker.addressSave', 'broker.paymentMode', 'broker.passkeyCapture', 'engine.cardFill',
  // the release floor: the two words that send a release to a person or a reviewing model
  'broker.sobrietyPolicy', 'broker.sobrietyEscalation',
  // the PIN that approves a release, and the legacy classifier word
  'broker.pinSalt', 'broker.pinHash', 'broker.pinEnabled', 'broker.classifier',
  // each provider's sign-in default and mode ("use" signs in without asking)
  'broker.oauth.google.default', 'broker.oauth.google.mode', 'broker.oauth.microsoft.default', 'broker.oauth.microsoft.mode',
  'broker.oauth.github.default', 'broker.oauth.github.mode',
  // the window keys, and which side runs a task
  'engine.handoff', 'engine.signIn.person', 'engine.apcCloud.use',
  // D2 (a reviewer 3 Dec 15:19Z, signed: 23 keys): a start record cannot turn the remember-this-device tick on for every
  // login; only that login's own switch (exactly true) does (rememberDeviceAllowed, src/apc-signin-op.mjs)
  'engine.signIn.rememberDevice',
  // the site-account rows (no vault on a hosted copy in this release, 10.4)
  'siteAccounts',
]);

export const HOSTED_SETTINGS = Object.freeze({
  schema: 'apc-settings.v1',
  engine: Object.freeze({
    idleTimeoutMs: 21_600_000, // the stock default (required by the schema)
    claimIdleMs: null, // no session claims or account tabs hosted
    useOpenSession: false, // SAFETY: a hosted copy never goes on in another session
    stateRoot: null, // EXP239_STATE_ROOT, set by the starter, is where state lives
    knowledgeRoot: null,
    agentModel: null,
    taskDone: Object.freeze({ items: null, checkedFinish: null }),
    handoff: 'off', // SAFETY: no window, ever (§2, §3.5)
    // A14: the adapter's help-with-checks block. NOT a safety key (a reviewer 1 Dec): it travels in the record as the adapter
    // sets it; a window it asks for is refused by §3.5 whatever it says.
    challenge: Object.freeze({ person: null, enabled: true, methods: Object.freeze(['chat']), window: 'ask', autoSolve: null }),
    signIn: Object.freeze({ person: 'agent', rememberDevice: false }), // SAFETY: never "window"; never ticks for every login (D2)
    sites: null,
    keepAwake: null,
    keepAwakeExcept: null,
    closeAfterMs: null,
    siteKnowledge: Object.freeze({ remember: null, use: null }),
    accountLane: Object.freeze({ eval: null }),
    // ENTRYHINTS1112 (owner, 11 Dec 2026: on by default, hosted included): each key at the engine's own default.
    entryHints: Object.freeze({ enabled: null, outside: null, landing: null, probe: null, shared: null, waitMs: null,
      // GLM Worker 3, 11 Dec: pinned OFF, not null. The cookie store on the hosted service is a tenant session's; no ruling
      // lets the reader run there, so a hosted record cannot turn it on. Off is also the engine's own default.
      signInRebuild: 'off' }),
    // A1-A3: the adapter's first-start seeds, from ONE named mode (adaptive): the record carries its own choice each start.
    presentation: Object.freeze({ arrivalMotion: 'off', taskLinks: 'on', navigationRanker: 'model2vec', windowGrow: null }),
    verification: Object.freeze({ settleWaits: null }),
    fast: Object.freeze({ mode: null, url: null, model: null, handbackModel: null }),
    agentMode: Object.freeze({ enabled: null, model: null }),
    apcCloud: Object.freeze({ url: null, use: 'local' }), // SAFETY: a hosted run is never sent on to another service
    proxy: Object.freeze({ enabled: null, server: null, bypass: null }), // A12: the customer's bridge travels in the record
    replies: null,
    stealth: null, // STEALTHSWITCH1612: absent is on, as before
    captchaVision: Object.freeze({ enabled: 'off', url: null, model: null }), // CAPTCHAVISION1712: never on the hosted service
    browser: Object.freeze({ hostGraphics: 'off', searchTyping: null, webrtcPolicy: null }), // A4
    cookieBanners: 'reject', // A11: the service's own policy; the record carries it at every start
    cardFill: 'engine', // SAFETY: the engine's own hand, present (absent would mean "auto")
  }),
  broker: Object.freeze({
    transferMode: 'approval', // SAFETY: the hosted floor, never off (a release that would wait for a person is refused)
    paymentMode: null, // SAFETY: absent, as adapter v7.12 requires (A8)
    siteBinding: true, // SAFETY: on
    pinSalt: null, pinHash: null, pinEnabled: null, // SAFETY: no PIN on a hosted copy
    classifier: null, // SAFETY
    sobrietyPolicy: 'human', // SAFETY: never a reviewing model
    sobrietyEscalation: 'none', // SAFETY: never a reviewing model
    oauth: Object.freeze({
      google: Object.freeze({ default: null, mode: null }),
      microsoft: Object.freeze({ default: null, mode: null }),
      github: Object.freeze({ default: null, mode: null }),
    }),
    addressSave: 'off', // SAFETY: off, present
    passkeyCapture: 'on-request', // SAFETY: present, never automatic
    paymentSiteCheck: 'on', // AGENTPAYS01431: hosted keeps every site refusal (and the legacy wallet rule)
    agentImport: null, // a password-file import requires the person's local vault and Relay PIN; hosted has neither
  }),
  siteAccounts: Object.freeze([]), // SAFETY: none
  // F1 (a reviewer 1 Dec): recording and replay are off on hosted; a record cannot turn them on, replay.json is not read.
  replay: Object.freeze({ mode: 'off' }),
});

// The op table (10.5): every op the session program has, allowed or refused in hosted mode. Allowed is at most what
// adapter v7.12 serves today; refused by name in the brief: §3.1 the vault and settings changers (and, with no vault at all,
// 10.4, every writer of one), §3.3 the personal fill and private store, §3.4 the Firefox-lane sign-in, §3.5 showing a
// window, 10.6 every account op, and (a reviewer 1 Dec) brokerSignup and brokerCompleteSignup. Everything the adapter does
// not serve today is refused too. A new op fails the static row until it is classified here.
const ALLOWED = ['hello', 'ping', 'status', 'taskReport', 'closePopup', 'challengeTools', 'challengeResolve', 'clearCookies',
  'brokerFill', 'brokerFind', 'signIn', 'navigate', 'observe', 'read', 'dismissConsent', 'settle', 'localStorage', 'eval', 'ariaRegion',
  'frameworkState', 'help', 'network', 'screenshot', 'image', 'responses', 'readData', 'embeddedState', 'describe', 'scan', 'extract',
  'find', 'document', 'refine', 'clickPhrase', 'primeOrigin', 'holdChallenge', 'check', 'fill', 'submit', 'press', 'back', 'forward',
  'search', 'hover', 'explore', 'scroll', 'verify', 'finish', 'dismiss', 'drag', 'waitFor', 'advance', 'readDocument',
  'handoff']; // handoff: only in the forms HOSTED_ALLOWED_FORMS gives it (M2)
const REFUSED = ['settings', 'session', 'taskContract', 'sessions', 'close', 'recipe', 'replay', 'claim', 'release', 'reuse', 'firefoxRead',
  'profile', 'brokerAttach', 'brokerUnlock', 'brokerSignup', 'brokerCompleteSignup', 'brokerRemoveEntry', 'brokerPersonalRef',
  'brokerPersonalFill', 'brokerTransferOpen', 'brokerTransferClose', 'brokerTransferRelease', 'brokerPrivateDiscover',
  'brokerPrivateCopy', 'brokerPrivatePaste', 'brokerPrivateFill', 'brokerPrivateStore', 'brokerTransferComplete', 'brokerUpdateEntry',
  'brokerUpdateField', 'brokerImportPlan', 'brokerImportWrite', 'brokerAudit', 'brokerByTitle', 'brokerConfirm', 'brokerOAuthSetup', 'brokerOAuthRef', 'sessionAuth',
  'brokerMarkVerified', 'brokerHeadlessLogin', 'brokerLock', 'brokerList', 'brokerPasskey', 'brokerCreateEntry',
  'brokerAddField', 'brokerSaveAddress', 'brokerProposeEntryTidy', 'siteAdopt',
  'compact', // release A (0.10.14.1): publishes automatic recordings; recording and replay are off hosted (F1)
  'identityStatus', 'identitySetup', 'identityRead', 'identityLogin', 'identityConnect',
  'identityRespondChallenge', 'identityObserve', 'identityPage', 'identityTab', 'identityNavigate', 'identityClose', 'identityForget', 'identityPin',
  'identityShutdown', 'dispatch', 'runFlow', 'journal', 'capability', 'artifacts', 'download', 'upload',
  // ENTRYHINTS1112: the adapter does not serve this op yet (this table allows no more than the adapter serves). A hosted
  // run still gets `entries` on its navigate replies; the op is allowed here when the adapter serves it.
  'siteMap', 'site'];
export const HOSTED_OPS = Object.freeze(Object.fromEntries([...ALLOWED.map(op => [op, 'allowed']), ...REFUSED.map(op => [op, 'refused'])]));

// M2 (a reviewer 1 Dec, after the verify): an allowed op that has window-capable forms is allowed ONLY in the forms listed
// here. `handoff` in its `challenge` mode (the adapter's help with checks: a picture and a typed answer, never a window)
// answers exactly as on a person's machine; mode `local`, or no mode at all, could show a window (§3.5) and is refused.
// ONE SEAM: a ruling that allows another form, or limits another op to its forms, changes this object only.
// n1 (the re-check): a handoff that carries `identityId` goes to an account profile's window before its mode is read
// (owner.mjs, the handoff case), so the allowed form names its absence: `identityId: undefined` matches only a command
// without one.
export const HOSTED_ALLOWED_FORMS = Object.freeze({ handoff: Object.freeze([Object.freeze({ mode: 'challenge', identityId: undefined })]) });
/** Whether a command is allowed on hosted by the op table: its op is allowed and, where the op is limited to some forms,
 *  the command has one of them. Anything else, an op the table does not know included, is refused (deny by default). */
export function hostedOpAllowed(command) {
  const op = command?.op;
  // (Own keys only: an op named like an Object.prototype member, __proto__ or constructor, is unknown, so refused.)
  if (typeof op !== 'string' || !Object.hasOwn(HOSTED_OPS, op) || HOSTED_OPS[op] !== 'allowed') return false;
  const forms = Object.hasOwn(HOSTED_ALLOWED_FORMS, op) ? HOSTED_ALLOWED_FORMS[op] : undefined;
  return forms === undefined || forms.some(form => Object.entries(form).every(([key, value]) => command[key] === value));
}

// 10.6: the account lane is refused whole, with its own code. Every identity op and the account sign-in.
export const HOSTED_ACCOUNT_OPS = Object.freeze(REFUSED.filter(op => op.startsWith('identity') || op === 'sessionAuth'));

// The refusals' fixed codes and plain reasons. A reason names no value; its next step needs no person.
export const HOSTED_REFUSAL = Object.freeze({
  op: 'hosted_refused',
  account: 'hosted_account_refused',
  listedPage: 'hosted_listed_page',
  release: 'hosted_release_refused', // §3.7, moved to step 5 (the port): pinned, not reached in this release
  secondTask: 'hosted_second_task',
});
export const HOSTED_REASONS = Object.freeze({
  op: 'This op is not available on the hosted service.',
  account: 'Account sign-ins and the account lane are not available on the hosted service.',
  // a reviewer 1 Dec (listed move d): a sign-up whose password rests in a stand-in vault that ends with the copy is an
  // account nobody can enter again.
  signup: 'Signing up is not available on the hosted service: the new password would be kept only in this copy, which ends with the task, so nobody could sign in to the account again.',
  secondTask: 'This hosted copy serves one task, and it has served it. Start a new task on a new copy.',
  // M2: a handoff that could show a window (mode local, or no mode).
  window: 'No window can be shown on the hosted service. Help with a check is handoff in its challenge mode.',
});
export const HOSTED_SIGNUP_OPS = Object.freeze(['brokerSignup', 'brokerCompleteSignup']);
