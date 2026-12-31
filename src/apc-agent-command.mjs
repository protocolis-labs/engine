import { projectReferenceFeatures, referenceHelp, referenceSections } from './apc-agent-help.mjs';
import { BROKER_JOBS_TABLE } from './apc-broker-jobs.mjs';
import { opCard, opExampleWords, opRequired, hasOpCard, brokerChooser } from './pure/op-cards.mjs';
import { extractCondition } from './extract-condition.mjs';
import { normalizeVerifyAnswer } from './task-answer-values.mjs';
import { normalizeEffort, validateHostfacts, HOSTFACTS_REASONS } from './hostfacts/reader.mjs';
import { helpTaskContract } from './task-contract-protocol.mjs';
import { argumentSpelling } from './pure/argument-spelling.mjs';
import { opNearest, opNearestGuidance } from './pure/op-nearest.mjs';
import { canonicalSiteOrigin } from './pure/apc-settings-schema.mjs';
import { confirmPickError } from './pure/verify-candidates.mjs';
import { normalizeComplexity, normalizeDriveMode } from './apc-capability-profile.mjs';
import { gearStep, gearSignal, gearSummary, validDriveState } from './pure/gearbox.mjs';
import { POSITION_NOT_BESIDE, positionGiven, positionOf } from './pure/position-input.mjs';
import { validAgentName } from './apc-host-context.mjs';
import { existsSync } from 'node:fs';
import { loadSiteRouterSettings } from './apc-site-router-settings.mjs';
import { isHosted } from './apc-hosted.mjs';

// Public socket parameters, shared by validation and op help. Validate at
// ingress, before leases, account routing or page actions; owner-internal
// commands retain their private parameters. Values are checked by each op.
const account = 'identityId?, provider?, accountId?, account?, siteOrigin?, relyingPartyUrl?, useDifferentAccount?';
const setup = 'provider, entryId?, accountId?, account?, create?, credentialEntryId?, clientId?, scopes?, clientSecret?, refreshToken?, recoveryCodes?, title?';
const auth = `${account}, url?, navigate?, requestId?, timeoutMs?, expectedAuthenticated?`;
const page = 'action, identityId?, provider?, accountId?, account?, siteOrigin?, label?, value?, phrase?, group?, checked?, at?, of?, limit?, timeoutMs?, paths?, path?, viaPhrase?, drop?, download?, awaitReply?, replyTimeoutMs?, pick?, key?, links?, dialog?, within?, to?, toPick?, times?, text?, words?, original?, around?, frame?, show?, query?, full?, what?, fields?, budget?, sort?, keys?, like?, since?, body?, contains?, pages?, then?';

export const AGENT_OP_PARAMETERS = Object.freeze({
  settings: 'set?, site?, idle?, closeAfter?, remove?, forgetAccount?', session: 'closeIn?, closeAt?, idle?',
  taskContract: 'contract, claims?', hello: 'replayCapable?', ping: 'whose?', sessions: '', status: '', compact: 'status?', close: '', taskReport: '',
  // ENTRYHINTS1112: a site's map for a task (its entry pages and subdomains); needs no page.
  siteMap: 'site, for?, waitMs?',
  // Explicitly run one person-installed mapped-site operation without a browser.
  site: 'site, operation?, input?, login?, autoSignIn?, again?, downloadPath?, out?, code?, challenge?',
  // POPUP0104: close one kept pop-up by its id ("w1"); the working page returns to the page that opened it.
  closePopup: 'popup, identityId?',
  recipe: 'id?, requestId?, slots?, from?, lookFirst?, run?, complete?, allow?', replay: 'id?, slots?, from?, lookFirst?, allow?',
  claim: 'agent?, ttlMs?', release: '', reuse: 'lease?, check?, agent?',
  firefoxRead: 'url, timeoutMs?', profile: 'origin?', challengeTools: '', challengeResolve: 'gateBudgetMs?',
  brokerAttach: 'path, keyFile?, passphrase?, create?', brokerUnlock: 'passphrase?, create?',
  clearCookies: 'domainContains?',
  // SIGNUPPW0105: {entryId} alone regenerates a still-pending entry's password within the page's rules and refills its boxes.
  brokerSignup: 'url?, entryId?, title?, identity?, length?, classes?, folder?', brokerCompleteSignup: 'entryId, fields?',
  brokerRemoveEntry: 'entryId', brokerPersonalRef: 'entryId, field, origin',
  brokerPersonalFill: 'origin, records, documents?, frames?, within?, identityId?, transferSession?',
  brokerTransferOpen: '', brokerTransferClose: 'transferSession',
  brokerTransferRelease: 'transferSession, transferId?, slot?',
  brokerPrivateDiscover: 'transferSession, source, identityId?',
  brokerPrivateCopy: 'transferSession, source, destinationOrigin?, mode?, identityId?',
  brokerPrivatePaste: 'transferSession, slot, target, identityId?',
  brokerPrivateFill: 'transferSession, entryId, field?, parts?, target, identityId?',
  brokerPrivateStore: 'transferSession, slot, entryId, field, replace?, expectedModifiedAt?',
  // pin, approved, relayApproved: accepted to be refused by the owner in its own
  // words (an agent never supplies the approval factor).
  brokerTransferComplete: 'transferSession, transferId, cancel?, pin?, approved?, relayApproved?',
  brokerFill: 'values, transferSession?, identityId?',
  // SIGNIN0104: one call that signs in with a saved login; it finds the boxes (frames included) itself.
  signIn: 'login?, submit?, fields?, transferSession?, reload?, accountPosition?',
  brokerUpdateEntry: 'entryId, title?, notes?, folder?', brokerUpdateField: 'entryId, label, value, secret?, expectedUsername?',
  brokerAudit: '', brokerByTitle: 'title', brokerConfirm: 'mode', brokerOAuthSetup: setup,
  brokerOAuthRef: 'provider, field, accountId?, entryId?', sessionAuth: '', brokerMarkVerified: 'origin?, title?',
  brokerHeadlessLogin: 'url, steps?, sessionId?, holdMs?', brokerLock: '', brokerList: 'limit?, after?',
  brokerFind: 'words?, limit?, after?', brokerPasskey: 'action?, entryId?, transferSession?, identityId?, replace?',
  handoff: 'action?, mode?, text?, window?, picture?, personSaidYes?, personAskedAfterClose?, restart?, confirm?, identityId?, ref?',
  brokerCreateEntry: 'type, title, origin?, folder?, username?, password?, fields?, notes?, tags?, generate?, length?, classes?, passphraseWords?',
  brokerImportPlan: 'path, select?, mapping?', brokerImportWrite: 'path, planId, select?, mapping?',
  brokerAddField: 'entryId, label, value, secret?',
  // ADDRESSSAVE: values maps an address's fields (address line 1, city, postal code, email, phone...) to their words.
  brokerSaveAddress: 'values, title?',
  // PET0912: one exact list of non-secret changes ({field, value}) to a login a person saved; the person's release gate decides.
  brokerProposeEntryTidy: 'entryId, changes',
  identityStatus: '', identitySetup: setup, identityRead: `${account}, url, timeoutMs?, expectedAuthenticated?`,
  identityLogin: `${auth}, steps?`, identityConnect: auth,
  identityRespondChallenge: 'identityId, challengeId, code, requestId?, expectedAuthenticated?',
  identityObserve: `${account}, timeoutMs?, expectedAuthenticated?`, identityPage: page,
  identityTab: 'identityId, action, url?, tabId?, label?, value?, phrase?, group?, checked?, limit?, timeoutMs?, pick?, key?, within?, text?, query?, full?, ms?, gone?',
  identityNavigate: `${account}, url, timeoutMs?, wallPatienceMs?, then?`,
  identityClose: `${account}, timeoutMs?`, identityForget: `${account}, timeoutMs?, device?`, identityPin: `${account}, idle?`, identityShutdown: '',
  navigate: 'url?, back?, forward?, record?, task?, taskBy?, budget?, today?, then?, identityId?, login?', observe: 'gateBudgetMs?', read: 'limit?, frame?, show?, identityId?',
  dismissConsent: 'then?, identityId?', settle: 'ms?, then?, identityId?',
  dispatch: 'dispatchClass, values?, activate?, fillEmptyOnly?, forceFills?, transferSession?',
  localStorage: 'keyContains?',
  runFlow: 'bindings?, message?, startUrl?, maxSteps?, credentials?, phrases?, startSettleMs?, tail?, tailSettleMs?, awaitReply?, replyTimeoutMs?, gateBudgetMs?',
  eval: 'source?, expression?, then?, identityId?', ariaRegion: 'phrase?, selector?, point?, token?, scope?, live?, maxNodes?', frameworkState: 'markers?', journal: 'limit?', capability: 'url?', artifacts: '',
  help: 'topic?, full?', network: 'since?, contains?, body?, limit?, identityId?', screenshot: 'path?, identityId?',
  image: 'words?, pick?, path?, original?, identityId?',
  responses: 'sinceMs?, urlContains?', readData: 'url', download: 'url?, path, identityId?',
  upload: 'paths?, path?, phrase?, label?, viaPhrase?, drop?, pick?, identityId?, then?', embeddedState: 'maximumBytes?',
  describe: 'links?, query?, full?, identityId?',
  scan: 'query?, frame?, interactive?, limit?, offset?, text?, identityId?',
  extract: 'what?, near?, fields?, sort?, pages?, limit?, links?, from?, where?, offset?, budget?, keys?, like?, pageTurn?, show?, identityId?',
  find: 'text, around?, frame?, show?, identityId?', document: 'maximumBytes?',
  refine: 'filters?, sort?, address?, then?, identityId?',
  clickPhrase: 'phrase, within?, pick?, download?, dialog?, settle?, follow?, confirm?, then?, text?, identityId?',
  primeOrigin: 'url, stages?', holdChallenge: 'holdMs?',
  check: 'phrase, checked?, group?, pick?, within?, confirm?, then?, identityId?',
  fill: 'label, value, group?, pick?, within?, typeOnly?, confirm?, then?, identityId?',
  submit: 'label?, value?, group?, awaitReply?, replyTimeoutMs?, confirm?, then?, identityId?',
  press: 'key, label?, within?, pick?, settle?, dialog?, confirm?, then?, identityId?',
  back: 'then?, identityId?', forward: 'then?, identityId?', search: 'text, label?, then?, identityId?',
  hover: 'phrase, pick?, within?, then?, identityId?', explore: 'budgetMs?, limit?', scroll: 'to?, times?, frame?, then?, identityId?',
  verify: 'answer?, identityId?', finish: 'text?, what?, from?, close?, ref?, refs?, identityId?', dismiss: 'then?, identityId?',
  drag: 'phrase, to, within?, pick?, toPick?, settle?, confirm?, then?, identityId?',
  waitFor: 'text?, gone?, timeoutMs?, ms?, then?, identityId?', advance: 'then?, identityId?',
  // DOCREAD0105: a document's text (tier 1: digital PDFs) by its address, a link's words or the one held; on demand.
  readDocument: 'url?, link?, pages?',
  // Hand this session's signed-in browser to an installed mapped site (a sign-in a browser must pass).
  siteAdopt: 'site, login?',
});

const deleteNames = new Set(['brokerDeleteEntry', 'deleteEntry', 'brokerDelete']);
const removeEntryExample = entryId => ({ op: 'brokerRemoveEntry', entryId });
const deleteHelp = 'To move an agent-created entry to the Recycle Bin, use ' +
  JSON.stringify(removeEntryExample('<entryId from brokerFind>')) + '.';

const names = signature => signature.split(/,\s*/u).filter(Boolean).map(key => key.replace(/\?$/u, ''));
// Keys accepted beyond the frozen short signatures: scanned refs (SCANHINT-OFF)
// and change waits, whose anchored form is documented in the reference.
// ADAPTIVE30: read's `from` (a character offset into the page's text) is what an adaptive read's pointer sends; quiet,
// so read's help and refusal bytes stay main's (the reference documents it).
// COUNT33 (FC-0298): extract's `has` (words an item says) and `count` (the number and its first three), quiet so
// extract's help and refusal bytes stay main's; the reference documents them.
// SEARCHPLACE (0.10.4): search's `place` (the place field beside its words), quiet so search's help and refusal bytes
// stay main's; the search reply and describe's place line name the call that takes it.
// REL0105-WINDOWS (Gap 5, rule A): describe's `within` (the region it is limited to), quiet so describe's help bytes stay.
const QUIET_KEYS = Object.freeze({ describe: ['within'], read: ['within'], find: ['within'], clickPhrase: ['target', 'pressRoles'], check: ['target'], fill: ['target'], press: ['target'], hover: ['target'],
  scroll: ['target'], drag: ['target', 'toTarget'], waitFor: ['change', 'around'], extract: ['has', 'count', 'tieBreak'], scan: ['retain'], search: ['place'],
  // C22: the drive's one bounded ask at a hand-up for the by-hand routes (the owner's held failures of the lower gears); quiet, so help bytes stay.
  // LOOPONE (0.10.4) Step 2: `turnBack`, the own agent's loop telling the owner it used the task's one turn-back; quiet, so help bytes stay.
  taskReport: ['byHand', 'turnBack'],
  // DOCREAD0105: what a readDocument reply hands back ready-made (more's next: doc, from; a page's picture: pageImage), and the
  // rarely needed (limit, boxes, path), quiet: the op's signature stays its three inputs.
  // (DOCREAD0108: `ocr`, the explicit read of the pages named by the scan reader, which a reply offers ready-made.)
  readDocument: ['from', 'limit', 'boxes', 'doc', 'pageImage', 'path', 'held', 'ocr', 'render', 'refetch'], // (EDGE-NAV K5: refetch)
  // EDGE-NAV K1b: navigate's `brokerAuth` ({entryId}: answer the site's sign-in box from that vault entry), quiet so
  // navigate's help and refusal bytes stay; the refusals that need it (http_auth_required, http_auth_in_address) name it.
  navigate: ['brokerAuth', 'page'],
  // EDGEFRAMES F6 (2 Dec 2026): signIn and brokerFill can be pointed at one frame (`within`: its name as describe and fill
  // candidates print it), quiet so their help and refusal bytes stay.
  // PROVIDERKEEP1112 Part A: signIn also accepts provider, identityId, accountId quietly to select an account profile.
  // GOOGLESIGNIN1212 parts 3+4 (T6 / T10): signIn also takes `requestId` (resume the named live sign-in) and `restart`
  // (start the entry over) quietly; measured on the base: both were dropped here as unknown keys, so the public command
  // could neither resume a named transaction nor start over.
  signIn: ['within', 'provider', 'identityId', 'accountId', 'requestId', 'restart'], brokerFill: ['within'] });
const required = signature => signature.split(/,\s*/u).filter(key => key && !key.endsWith('?'));
const envelope = ['op', 'id', 'lease', 'expect', 'presentation', 'consumerId', 'agentName', 'clientAgentId', 'invocationId', 'agentModel', 'environmentModel', 'settingsModel', 'agentEffort', 'complexity', 'driveMode', 'driveExpectedMode', 'driveRoutingRevoked', 'driveAvailable', 'gearbox', 'gearboxDoneToAgent', 'arrivalMotion', 'windowGrow', 'gear', 'decider', 'drive', 'driveState', 'driveStart', 'drivePageProof', 'documentIdentity', 'hostfacts', 'batchIndex', 'batchSize', 'outputPrefix', 'hostCtx', 'metaDropped', 'metadataReasons', 'replay'];
const views = { describe: ['links', 'query', 'full'], read: ['limit', 'frame', 'show'], extract: ['what', 'limit', 'links', 'fields', 'sort', 'pages', 'show'],
  find: ['text', 'around', 'frame', 'show'], scan: ['query', 'frame', 'interactive', 'limit', 'offset', 'text'] };
// ACCTEVAL (23 Oct 2026): eval joins the account lane (the owner decided it is a
// legitimate tool there; engine.accountLane.eval turns it off), so an agent can
// inspect and drive a controlled editor on a signed-in page.
const accountPageOps = new Set(['describe', 'fill', 'check', 'clickPhrase', 'read', 'upload', 'submit', 'press',
  'hover', 'drag', 'scroll', 'find', 'scan', 'extract', 'network', 'screenshot', 'image', 'eval', 'download',
  // PROVIDERKEEP1112 part D (a reviewer's order, 15:08Z): what a task needs after a provider sign-in, first lifts.
  'back', 'forward', 'waitFor', 'dismiss', 'dismissConsent', 'closePopup', 'settle', 'search', 'advance',
  // D09: finish and verify read their evidence from the account's own page (the owner's taskPageFor).
  'verify', 'finish']);
// The ops an identityId may ride on, as the lane refusal lists them (scan takes
// the key only to refuse it by name, so it is not offered here).
export const ACCOUNT_LANE_OPS = Object.freeze(['navigate', ...[...accountPageOps].filter(op => op !== 'scan')]);
export const UNSUPPORTED_ON_LANE = 'unsupported_on_lane';
// An op that does not take identityId, sent with one: a gap of the lane, not a
// mistake in the arguments, and classed apart from one (failure-class: lane).
const laneRefusal = op => `${op} is not available on the account lane; account-lane ops: ${ACCOUNT_LANE_OPS.join(', ')}`;
// PROVIDERKEEP1112 part D (row D11): an op with an equal on the account lane names it: the words, and the call to make.
const LANE_EQUALS = Object.freeze({
  observe: id => ({ words: 'observe the account\'s page with identityObserve', next: { op: 'identityObserve', identityId: id } }),
  signIn: id => ({ words: 'sign in on the account\'s own profile with identityLogin; from the site\'s own page, signIn with provider (no identityId) takes the account route itself', next: { op: 'identityLogin', identityId: id } }),
  challengeResolve: id => ({ words: 'a check on the account\'s page is the person\'s: hand that account\'s own window off with handoff and its identityId', next: { op: 'handoff', action: 'show', identityId: id } }),
  holdChallenge: id => ({ words: 'a check on the account\'s page is the person\'s: hand that account\'s own window off with handoff and its identityId', next: { op: 'handoff', action: 'show', identityId: id } }),
  readDocument: id => ({ words: 'save the account\'s document with download (its identityId and a path), then read that file', next: { op: 'download', identityId: id, path: '<file>' } }),
  document: id => ({ words: 'save the account\'s document with download (its identityId and a path), then read that file', next: { op: 'download', identityId: id, path: '<file>' } }),
  readData: id => ({ words: 'save the account\'s data with download (its identityId and a path), then read that file', next: { op: 'download', identityId: id, path: '<file>' } }),
});
// The ops that touch no page (the owner's own: owner.mjs takes this set).
// Every other op acts on or reads the page, and a dialog the page opens
// while it runs is answered as its `dialog` asks.
export const AGENT_PAGE_FREE_OPS = Object.freeze(new Set(['settings', 'session', 'taskContract', 'hello', 'recipe', 'replay', 'ping', 'taskReport', 'help', 'sessions', 'claim', 'release', 'reuse', 'status', 'compact', 'journal', 'siteMap', 'site',
  'brokerTransferOpen', 'brokerTransferClose', 'brokerTransferRelease', 'brokerTransferComplete', 'brokerPrivateStore',
  'profile', 'challengeTools', 'artifacts', 'firefoxRead', 'close', 'brokerAttach', 'brokerUnlock',
  'brokerSignup', 'brokerCompleteSignup', 'brokerRemoveEntry', 'brokerUpdateEntry', 'brokerUpdateField',
  'brokerAudit', 'brokerByTitle', 'brokerConfirm', 'brokerOAuthSetup', 'brokerOAuthRef', 'brokerPersonalRef', 'brokerMarkVerified',
  'brokerHeadlessLogin', 'brokerLock', 'brokerList', 'brokerFind', 'brokerCreateEntry', 'brokerImportPlan', 'brokerImportWrite', 'brokerAddField', 'brokerSaveAddress', 'brokerProposeEntryTidy', 'responses',
  'identityStatus', 'identitySetup', 'identityRead', 'identityLogin', 'identityConnect', 'identityRespondChallenge', 'identityObserve',
  'identityPage', 'identityTab', 'identityNavigate', 'identityClose', 'identityForget', 'identityPin', 'identityShutdown']));
const pageOp = op => !AGENT_PAGE_FREE_OPS.has(op);
// The page ops whose required parameters are checked here, before the op
// runs: an op missing its words answers with what it takes, never a
// driver's error about an empty phrase.
const CHECKED = new Set(['clickPhrase', 'fill', 'check', 'find', 'search', 'hover', 'drag', 'press', 'waitFor', 'readData', 'download']);
// Every name a parameter has anywhere: an unknown key that is one of these
// is named in the refusal (it is APC's word, never the caller's secret).
const VOCABULARY = new Set([...envelope, 'dialog', 'waitFor', 'find',
  ...Object.values(AGENT_OP_PARAMETERS).flatMap(names), ...Object.values(views).flat()]);
// Dropping these on a write could change its target, account or consent.
// Never pass unsupported keys to an owner/backend, even when harmless.
const REPLAY_ONLY_KEYS = new Set(['run', 'complete', 'slots', 'lookFirst', 'record', 'replayCapable']);
const TARGET_KEYS = new Set(['within', 'pick', 'toPick', 'group', 'frame', 'selector', 'target', 'toTarget', 'origin', 'pressRoles',
  'identityId', 'provider', 'accountId', 'account', 'siteOrigin', 'relyingPartyUrl', 'useDifferentAccount',
  'entryId', 'credentialEntryId', 'transferSession', 'transferId', 'slot', 'approved', 'relayApproved', 'pin',
  'create', 'clientSecret', 'refreshToken', 'password', 'passphrase', 'secret', 'force', 'confirm', 'dryRun',
  'checked', 'activate', 'fillEmptyOnly', 'forceFills', 'typeOnly', 'cancel', 'replace', 'device', 'download', 'path', 'paths']);
// (Correction round, main's point 6: only `within` is touched, and refused only on the looks that cannot honour it in
// this round; every other key a look does not take is dropped with its warning, as on the base.)
const WITHIN_REFUSED = new Set(['scan', 'extract']);
const READ_ONLY = new Set(['hello', 'ping', 'sessions', 'status', 'profile', 'challengeTools', 'read', 'describe',
  'find', 'scan', 'extract', 'network', 'responses', 'document', 'localStorage', 'frameworkState', 'embeddedState',
  'journal', 'capability', 'artifacts', 'help', 'verify', 'waitFor', 'settle', 'readDocument']);
export const isAgentReadOnlyOp = op => READ_ONLY.has(op);
const ACCOUNT_KEYS = new Set(names(account));
const warningFor = key => `ignored parameter ${VOCABULARY.has(key) || /^[A-Za-z][A-Za-z0-9_]{0,39}$/u.test(key) ? key : '[unknown]'}`;
// An unknown flag that holds an act back (a false value, a negation, a trial
// run): dropping it would do more than the caller asked, so the act refuses.
const RESTRAINT = /^(?:(?:no|not|non|dont|skip|avoid|prevent|without|disable)(?:[A-Z_-]|$)|(?:preview|simulat|dry[_-]?run|test|safe|read[_-]?only|noop))/u;
function unsafeExtra(op, key, value) {
  if (ACCOUNT_KEYS.has(key)) return true;
  // IMAGE27: the inline picture mode is the owner's environment, never a picture command's key.
  if ((key === 'inline' || key === 'bytes') && (op === 'image' || op === 'screenshot' || op === 'identityPage')) return true;
  // REL0105-WINDOWS (Gap 5, rule A): a scope a page look does not take is refused, never dropped and the look made
  // over a wider scope (the page) with a warning.
  if (READ_ONLY.has(op)) return key === 'within' && WITHIN_REFUSED.has(op);
  return TARGET_KEYS.has(key) || key === 'dialog' || value === false || RESTRAINT.test(key);
}
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const only = (value, keys) => Object.keys(value).every(key => keys.includes(key));
const changeError = value => value.change !== true && (typeof value.change !== 'string' || !value.change.trim() || value.change.length > 200)
  ? 'waitFor change takes true or nonempty words at most 200 characters'
  : value.around !== undefined && (!Number.isSafeInteger(value.around) || value.around < 0 || value.around > 50)
    ? 'waitFor change around must be an integer from 0 to 50' : null;
const viewHelp = op => `then ${op} takes ${views[op].map(key => `${key}${op === 'find' && key === 'text' ? '' : '?'}`).join(', ')}`;
const thenForms = 'then takes one view: "describe", "read", "extract", "find" or "waitFor" with text beside it, '
  + '{op:"extract",…}, {find:"words",around?}, {find:{text,around?}}, {waitFor:"words",around?,timeoutMs?}, '
  + '{query:"words"}, {extract:{…}} (or true), {describe:{…}} or {read:{…}}';

// PAIR29: the read that confirms a write, named with the act (`confirm`):
// words the page must show after it, words it must no longer show, or a
// change as waitFor change takes it. Checked here as `then` is, before the
// act runs: a malformed confirmation refuses, never an act with no check.
const CONFIRM_OPS = new Set(['clickPhrase', 'check', 'fill', 'submit', 'press', 'drag']);
// ENUM29: `pick` is the chooser's pick among the reads the engine enumerated (Fast and Ultrafast mode), carried into the
// receipt as `confirm.pick` with `confirm.source: "enumerated"`; it names no words of its own and widens nothing.
const CONFIRM_KEYS = ['shows', 'gone', 'change', 'around', 'timeoutMs', 'pick'];
const CONFIRM_FORMS = 'confirm takes the words the page must show after the act, or {shows?, gone?, change?: true | words, around?, timeoutMs?} '
  + '(at least one of shows, gone or change; words at most 200 characters; timeoutMs at most 30000)';
export function confirmError(spec) {
  const words = value => typeof value === 'string' && value.trim().length > 0 && value.length <= 200;
  if (typeof spec === 'string') return words(spec) ? null : CONFIRM_FORMS;
  if (!record(spec) || !only(spec, CONFIRM_KEYS)) return CONFIRM_FORMS;
  if (spec.pick !== undefined) {
    const pickProblem = confirmPickError(spec.pick);
    if (pickProblem !== null) return `${pickProblem} (the chooser's pick among the reads APC enumerated, in Fast and Ultrafast mode)`;
  }
  if (spec.shows === undefined && spec.gone === undefined && spec.change === undefined) return CONFIRM_FORMS;
  if (spec.shows !== undefined && !words(spec.shows)) return CONFIRM_FORMS;
  if (spec.gone !== undefined && !words(spec.gone)) return CONFIRM_FORMS;
  if (spec.change !== undefined && spec.change !== true && !words(spec.change)) return CONFIRM_FORMS;
  if (spec.around !== undefined && (spec.change === undefined || !Number.isSafeInteger(spec.around) || spec.around < 0 || spec.around > 50)) {
    return 'confirm around takes an integer from 0 to 50, beside change';
  }
  if (spec.timeoutMs !== undefined && (!Number.isSafeInteger(spec.timeoutMs) || spec.timeoutMs < 0 || spec.timeoutMs > 30_000)) {
    return 'confirm timeoutMs takes an integer from 0 to 30000';
  }
  return null;
}

function thenError(spec, command) {
  if (spec === undefined || spec === null) return null;
  const check = (op, args, extra = []) => !record(args) || !only(args, [...views[op], ...extra])
    || (op === 'describe' && args.full !== undefined && typeof args.full !== 'boolean')
    || (op === 'find' && typeof args.text !== 'string') ? viewHelp(op) : null;
  if (typeof spec === 'string') {
    if (!Object.hasOwn(views, spec)) return thenForms;
    return spec === 'find' && typeof command.text !== 'string' ? viewHelp('find') : null;
  }
  if (!record(spec)) return thenForms;
  if (Object.hasOwn(spec, 'op')) {
    return typeof spec.op === 'string' && Object.hasOwn(views, spec.op) ? check(spec.op, spec, ['op']) : thenForms;
  }
  if (Object.hasOwn(spec, 'find')) {
    if (typeof spec.find === 'string') return only(spec, ['find', 'around', 'frame', 'show']) ? null : 'then find takes find, around?, frame?, show?';
    return only(spec, ['find']) ? check('find', spec.find) : viewHelp('find');
  }
  if (Object.hasOwn(spec, 'waitFor')) {
    if (record(spec.waitFor)) {
      if (!only(spec, ['waitFor', 'timeoutMs']) || !only(spec.waitFor, ['change', 'around'])) {
        return 'then waitFor takes {waitFor:{change,around?},timeoutMs?}';
      }
      return changeError(spec.waitFor)
        ?? (spec.timeoutMs !== undefined && (!Number.isSafeInteger(spec.timeoutMs) || spec.timeoutMs < 0)
          ? 'then waitFor timeoutMs must be a nonnegative integer' : null);
    }
    return typeof spec.waitFor === 'string' && only(spec, ['waitFor', 'around', 'timeoutMs'])
      ? null : 'then waitFor takes waitFor (text), around?, timeoutMs?';
  }
  if (Object.hasOwn(spec, 'query')) return typeof spec.query === 'string' && only(spec, ['query']) ? null : 'then query takes query (text)';
  for (const op of ['extract', 'describe', 'read', 'scan']) {
    if (Object.hasOwn(spec, op)) return only(spec, [op]) && spec[op] !== true ? check(op, spec[op]) : only(spec, [op]) ? null : viewHelp(op);
  }
  return thenForms;
}

// Strip harmless view metadata, but never silently select one of several
// requested views/actions. Required words and malformed shapes still refuse.
function cleanThen(spec, warnings) {
  if (!record(spec)) return spec;
  const clean = (value, keys) => {
    if (!record(value)) return value;
    const out = { ...value };
    for (const key of Object.keys(out)) if (!keys.includes(key)) {
      if (ACCOUNT_KEYS.has(key) || Object.hasOwn(AGENT_OP_PARAMETERS, key) || Object.hasOwn(views, key) || ['waitFor', 'query'].includes(key)) continue;
      warnings.push(warningFor(key)); delete out[key];
    }
    return out;
  };
  if (typeof spec.op === 'string' && Object.hasOwn(views, spec.op)) return clean(spec, ['op', ...views[spec.op]]);
  const forms = ['find', 'waitFor', 'query', 'extract', 'describe', 'read', 'scan'].filter(key => Object.hasOwn(spec, key));
  if (forms.length !== 1) return spec;
  const form = forms[0];
  const keys = form === 'find' && typeof spec.find === 'string' ? ['find', 'around', 'frame', 'show']
    : form === 'waitFor' ? ['waitFor', 'around', 'timeoutMs'] : [form];
  const out = clean(spec, keys);
  if (Object.hasOwn(views, form) && record(out[form])) out[form] = clean(out[form], views[form]);
  return out;
}

const siteRouterAvailable = () => !isHosted()
  && existsSync(new URL('./apc-site-router.mjs', import.meta.url)) && loadSiteRouterSettings().enabled === 'on';
export function agentCommandHelp(op, { replay = true } = {}) {
  if (deleteNames.has(op)) op = 'brokerRemoveEntry';
  if (op === 'site' && !siteRouterAvailable()) return null;
  if (typeof op !== 'string' || !Object.hasOwn(AGENT_OP_PARAMETERS, op)) return null;
  if (op === 'taskContract') return 'taskContract takes contract, claims?; no binding or common envelope fields.';
  if (!replay && ['recipe', 'replay'].includes(op)) return null;
  const signature = replay ? AGENT_OP_PARAMETERS[op] : AGENT_OP_PARAMETERS[op].split(/,\s*/u)
    .filter(name => !(op === 'navigate' && name === 'record?' || op === 'hello' && name === 'replayCapable?')).join(', ');
  if (op === 'brokerRemoveEntry') return `${op} takes ${signature}. ${deleteHelp}`;
  const timing = op === 'navigate' ? '; with identityId: timeoutMs?, wallPatienceMs?'
    : accountPageOps.has(op) ? '; with identityId: timeoutMs?' : '';
  return `${op} takes ${signature || 'no parameters'}${timing} (common: id?, lease?, expect?${pageOp(op) ? ', dialog?' : ''}).`;
}

// help {topic}: an op's parameters — the schema its refusals quote — above
// its entry in the reference, both within the one 6,000-character bound
// (the entry is cut to what is left and keeps its pointer to the rest).
export const AGENT_HELP_BOUND = 6_000;
// By default an op's help is its entry's start (its syntax, example and main
// rules — what a lookup is for), cut at a paragraph near 2,400 characters with
// the way to the rest: an answer an agent carries on every later turn.
export const AGENT_HELP_SHORT = 2_400;
export function agentHelp(referenceText, topic, { full = false, replay = true } = {}) {
  if (typeof topic === 'string') topic = topic.trim();
  const page = typeof topic === 'string' && /#([1-9]\d{0,4})$/u.exec(topic);
  const at = page ? Number(page[1]) : 1;
  if (page) topic = topic.slice(0, page.index).trim();
  if (typeof topic === 'string' && topic.toLowerCase() === 'broker') topic = 'broker';
  if (topic === 'delete' || deleteNames.has(topic)) topic = 'brokerRemoveEntry';
  if(topic === 'taskContract')return {text:helpTaskContract()};
  const parameters = agentCommandHelp(topic, { replay });
  const card = parameters === null ? brokerChooser(topic) : opCard(topic);
  // The broker section and the shell share one opening table. On the short path follow it with
  // the card index; the extended reference already includes the table, so page it unchanged.
  const lead = topic === 'broker' ? (page || full ? '' : `${BROKER_JOBS_TABLE}\n\n${card}`)
    : [parameters, card].filter(Boolean).join('\n\n');
  if (card && !page && !full) return { text: `${lead}\n\n(extended help: ${JSON.stringify({ op: 'help', topic, full: true })})` };
  const projected = projectReferenceFeatures(referenceText, { replay, siteOperations: siteRouterAvailable() });
  // An explicit section lookup also reaches headings with their own special answers (options, verify, ...).
  if (typeof topic === 'string' && topic.startsWith('section:')) {
    const found = referenceSections(projected).find(section => section.title === topic.slice(8).trim());
    if (found) return partOf(found.body, topic, at);
  }
  const reference = referenceHelp(projected, topic, { legacyText: referenceText, bound: Number.MAX_SAFE_INTEGER });
  const whole = lead ? { text: reference.text ? `${lead}\n\n${reference.text}` : lead } : reference;
  if (whole.text && (page || full || parameters === null)) return partOf(whole.text, topic, at);
  if (full === true || parameters === null || typeof whole.text !== 'string' || whole.text.length <= AGENT_HELP_SHORT) return whole;
  const rest = `\n\n(the rest: {"op":"help","topic":${JSON.stringify(`${topic}`.trim())},"full":true})`;
  const room = AGENT_HELP_SHORT - rest.length;
  const paragraph = whole.text.lastIndexOf('\n\n', room);
  return { text: `${whole.text.slice(0, paragraph > room * 0.6 ? paragraph : room).trimEnd()}${rest}` };
}

// BROKERHELP1812: keep the whole text, including paragraph breaks. Every next command uses the same projected lookup.
function partOf(text, topic, at) {
  if (text.length <= AGENT_HELP_BOUND && at === 1) return { text };
  const room = AGENT_HELP_BOUND - 80 - JSON.stringify(topic).length;
  if (room < 1000) return { text: 'Use a shorter topic or section:<heading> to page this answer.' };
  const parts = [];
  while (text.length > room) {
    let cut = text.lastIndexOf('\n\n', room);
    if (cut < room / 2) cut = text.lastIndexOf('\n', room);
    if (cut < room / 2) cut = room;
    if (/[\uD800-\uDBFF]/u.test(text[cut - 1])) cut--;
    parts.push(text.slice(0, cut));
    text = text.slice(cut);
  }
  parts.push(text);
  if (at > parts.length) return { text: `Only ${parts.length} part(s). Start with ${JSON.stringify({ op: 'help', topic })}` };
  const next = at < parts.length ? `; next: ${JSON.stringify({ op: 'help', topic: `${topic}#${at + 1}` })}` : ', the last';
  return { text: `${parts[at - 1]}\n\n(part ${at} of ${parts.length}${next})` };
}

// UF24 (25 Oct 2026): the line a help index leads with while the person's fast mode is on (Engine settings), so an agent
// runs `apc drive` first (fast) or as the whole run (ultrafast). The owner's help and the CLI's passive help both say it
// (FASTHELP28); nothing for Standard or an unknown mode.
export function fastHelpLine(mode) {
  return mode === 'ultrafast' ? 'ULTRAFAST MODE is on: run `apc drive --url URL -- TASK`; its output is the result (done with the answer shown, or stopped with the reason). Do not continue the task by hand.'
    : mode === 'fast' ? 'FAST MODE is on: run `apc drive --url URL -- TASK` first; it runs the routine steps and hands over with the page shown, then carry on from there.' : '';
}

// WAITTRUTH0101 (0.10.1): a wait without text runs as `settle` (below): it returns once the page has been quiet, and its time
// is cut to 30 s. Its reply said neither (measured: a 60 s wait answered `settled` after 0.5 s). On the delivered copy of that
// reply (never the owner's own, never the journal): `waitedMs`, the op's own time, when no view rode on it; and, when a time
// was asked and the reply came on quiet before it, or the time was cut, one closed line that says so and names the form that
// holds until the page changes. `command` is the caller's own, as sent. When the wait returns is unchanged.
const SETTLE_CAP_MS = 30_000;
export function waitTruth(command, reply) {
  const bare = command?.op === 'settle' || (command?.op === 'waitFor' && command.text === undefined && command.change === undefined);
  const tookMs = reply?.timing?.durationMs;
  if (!bare || !record(reply) || reply.ok !== true || typeof reply.settled !== 'boolean' || Object.hasOwn(reply, 'waitedMs')
    || Object.hasOwn(reply, 'note') || !Number.isSafeInteger(tookMs) || tookMs < 0) return reply;
  const asked = command.ms ?? (command.op === 'waitFor' ? command.timeoutMs : undefined);
  const timed = Number.isSafeInteger(asked) && asked >= 0, cut = timed && asked > SETTLE_CAP_MS;
  const early = timed && reply.settled && tookMs < Math.min(asked, SETTLE_CAP_MS);
  const seconds = ms => `${Math.round(ms / 100) / 10} s`;
  return { ...reply, ...(command.then === undefined && reply.view === undefined ? { waitedMs: tookMs } : {}),
    ...(cut || early ? { note: `returned after ${seconds(tookMs)}${early ? ' on a quiet page' : ''}, not the ${seconds(asked)} asked${cut ? ' (cut to 30 s)' : ''}: `
      + `a wait without text ends when the page is quiet. To hold until the page changes: {"op":"waitFor","change":true,"timeoutMs":${Math.min(60_000, asked)}}` } : {}) };
}

// CHECKHOLD0101 (0.10.1): whether a reply says the page is a site's AUTOMATIC check, in the owner's own words and no others: a
// challenge that asks nothing of the visitor. navigate says it `walled` with `lifts: "waiting"` (src/browser-agent-journey-logic.mjs
// wallLifts); read says it `walled` with `demandsAction: false`; a view carried on a reply is read the same way. A check that
// asks a person to act (`demandsAction: true`, `lifts: "unknown"`), a hard block (`lifts: "unlikely"`, `blocked`) and a reply
// that says nothing of a wall are not one. One definition, read by the agent loop and the drive CLI.
export const automaticCheck = reply => record(reply) && ((reply.walled === true && (reply.lifts === 'waiting' || reply.demandsAction === false))
  || automaticCheck(reply.view));

// A finish whose `conditions` named none (false, []) declines tier 3's
// default check. The mark is an own symbol key: object spread and rest copy
// it, JSON and Object.keys never show it.
export const FINISH_UNCHECKED = Symbol.for('apc.finishUnchecked');
// COUNT33 (FC-0298): extract's conditions are applied or refused here, at the one validation every command passes
// (the client and the owner's socket alike), before any path runs. A malformed where, has or count is refused; a path
// that does not apply them — a `then` view, the account lane — refuses them by name, never reads plainly with an
// "ignored parameter" warning (a count that silently counts everything is a false answer).
const CONDITION_KEYS = ['where', 'has', 'count'];
function extractConditionRefusal(input) {
  const names = spec => record(spec) && CONDITION_KEYS.some(key => spec[key] !== undefined);
  if (input.tieBreak !== undefined || input.then?.tieBreak !== undefined || input.then?.extract?.tieBreak !== undefined) {
    if (input.op !== 'extract' || input.identityId !== undefined || input.from === 'data' || input.then?.tieBreak !== undefined || input.then?.extract?.tieBreak !== undefined
      || typeof input.sort !== 'string' || !input.sort.trim().replace(/^-/u, '').trim() || input.sort.length > 41
      || typeof input.tieBreak !== 'string' || !input.tieBreak.trim() || input.tieBreak.length > 40) {
      return 'tieBreak takes an ID column alongside a numeric sort in a standalone table extract';
    }
  }
  const lane = 'the account lane does not apply where, has or count to a list: read it there with extract, then judge the records';
  if (input.op === 'extract') {
    if (typeof input.identityId === 'string' && names(input)) return lane;
    const read = extractCondition({ op: 'conditions', where: input.where, has: input.has, count: input.count });
    return read.error ?? null;
  }
  if (input.op === 'identityPage' && input.action === 'extract' && names(input)) return lane;
  const then = input.then;
  if (then === undefined || then === null) return null;
  const extractView = then === 'extract' || (record(then) && (then.op === 'extract' || then.extract !== undefined));
  const inside = record(then) && (names(then) || names(then.extract));
  if (inside || (extractView && names(input))) {
    return 'a then view does not apply where, has or count: send {"op":"extract", …} with them as its own command';
  }
  return null;
}

// GEARBOX34: validDriveState lives in src/pure/gearbox.mjs (one check shared with the handshake projection).
export { validDriveState };

const FINISH_LIST_LIMIT = 20;
const validFinishListItem = value => typeof value === 'string' && value.trim().length > 0 && value.trim().length <= 400;

// A batch may report invalid_parameters for every slot. Identify the count refusal from
// this command's own inputs, including validation of its other fields and every list item.
export function finishExceedsCountOnly(command) {
  return command?.op === 'finish' && Array.isArray(command.text) && command.text.length > FINISH_LIST_LIMIT
    && command.text.every(validFinishListItem)
    && !prepareAgentCommand({ ...command, text: command.text.slice(0, FINISH_LIST_LIMIT) }).error;
}

export function prepareAgentCommand(input, { replay = true, replies = 'full' } = {}) {
  if (record(input) && input.op === 'show') {
    return { error: { ok: false, code: 'invalid_command',
      error: 'show is a list of commands in verify\'s reply, not an op; run the commands it holds.' } };
  }
  if (record(input) && deleteNames.has(input.op)) {
    // Return only a vault id or the help placeholder, never arbitrary caller text.
    const entryId = typeof input.entryId === 'string' && /^[A-Za-z0-9+/]{22}==$/u.test(input.entryId)
      ? input.entryId : '<entryId from brokerFind>';
    return { error: { ok: false, code: 'invalid_command', error: 'Use brokerRemoveEntry to move an agent-created entry to the Recycle Bin.',
      next: removeEntryExample(entryId) } };
  }
  if (input === null || typeof input !== 'object' || Array.isArray(input)
    || typeof input.op !== 'string' || !Object.hasOwn(AGENT_OP_PARAMETERS, input.op)
    || input.op === 'site' && !siteRouterAvailable()) {
    const nearest = record(input) ? opNearest(input.op) : [];
    const guidance = record(input) ? opNearestGuidance(input.op) : '';
    const suggestion = nearest.length ? `; nearest: ${nearest.map(candidate => {
      const op = typeof candidate === 'string' ? candidate : candidate.op;
      const intent = typeof candidate === 'string' ? op : `${op} with checked:false`;
      return `${intent} (${agentCommandHelp(op, { replay })})`;
    }).join(', ')}` : guidance ? `; ${guidance}` : '';
    return { error: { ok: false, code: 'invalid_command',
      error: `command needs a known op${suggestion}; use {"op":"help"} for operations`,
      ...(nearest.length ? { nearest } : {}) } };
  }
  input = { ...input };
  const warnings = [];
  const metadataFields = ['agentName', 'clientAgentId', 'agentModel', 'environmentModel', 'settingsModel', 'hostCtx', 'hostfacts', 'agentEffort', 'complexity', 'driveMode', 'driveExpectedMode', 'driveRoutingRevoked', 'driveAvailable', 'consumerId', 'drivePageProof'];
  const metaDropped = Array.isArray(input.metaDropped) ? input.metaDropped.filter(field => metadataFields.includes(field)) : [];
  const metadataReasons = {};
  if (record(input.metadataReasons)) for (const field of metadataFields) {
    if ([...HOSTFACTS_REASONS, 'invalid'].includes(input.metadataReasons[field])) metadataReasons[field] = input.metadataReasons[field];
  }
  delete input.metaDropped; delete input.metadataReasons;
  const dropMetadata = field => { delete input[field]; metaDropped.push(field); metadataReasons[field] ??= 'invalid'; };
  let finishUnchecked = false;
  const help = agentCommandHelp(input.op, { replay });
  const refuse = (reason, extra = '') => ({ error: { ok: false, code: 'invalid_parameters', error: `${reason}; ${help}${extra}${opExampleWords(input.op)}` } });
  const conditionRefused = extractConditionRefusal(input);
  if (conditionRefused) return refuse(conditionRefused);
  if (input.replay !== undefined) {
    const stamp = input.replay;
    if (!record(stamp) || !only(stamp, ['run', 'k', 'attempt', 'readiness', 'lookFirst'])
      || typeof stamp.run !== 'string' || !stamp.run || stamp.run.length > 128
      || !Number.isSafeInteger(stamp.k) || stamp.k < 1 || stamp.k > 33
      || !Number.isSafeInteger(stamp.attempt) || stamp.attempt < 0 || stamp.attempt > 2
      || stamp.lookFirst !== undefined && stamp.lookFirst !== true
      || stamp.readiness !== undefined && (!record(stamp.readiness) || !only(stamp.readiness, ['op', 'delayMs'])
        || stamp.readiness.op !== 'waitFor' || !Number.isSafeInteger(stamp.readiness.delayMs)
        || stamp.readiness.delayMs < 0 || stamp.readiness.delayMs > 3000)) return refuse('invalid replay envelope');
    // Account routing and broker operations must never see this envelope.
    if (!['navigate', 'back', 'forward', 'clickPhrase', 'fill', 'check', 'search', 'refine', 'scroll', 'hover',
      'waitFor', 'dismiss', 'submit', 'press', 'read', 'describe', 'find', 'extract'].includes(input.op)
      || input.identityId !== undefined) return { error: { ok: false, acted: false, code: 'replay_refused', reason: 'forbidden_op' } };
  }
  if (replay && input.replayCapable !== undefined && typeof input.replayCapable !== 'boolean') return refuse('replayCapable must be boolean');
  // FIELDFIX24B K43: settle finish's existing list-answer handling before spelling
  // from. Keep its warning at its original position among ingress warnings.
  let finishListWarning = false;
  if (input.op === 'finish') {
    // (FINISH REPORT, F-LIVE-1: a finish that names a `report` selects the engine's own record and takes no words of the
    // caller's, so no answer spelling is read as its text. Live, the agent's `answers` beside the selection were turned into
    // text here and the engine refused the very command its own hint had printed.)
    if (!Object.hasOwn(input, 'text') && input.report === undefined) for (const key of ['answer', 'answers', 'words', 'phrase', 'value', 'values']) {
      if (!Object.hasOwn(input, key) || !(typeof input[key] === 'string' || Array.isArray(input[key]))) continue;
      input.text = input[key]; delete input[key]; break;
    }
    if (Array.isArray(input.text) && input.what !== undefined) { delete input.what; finishListWarning = true; }
  }
  // CONSENT27: an assertion is a boolean, never a truthy spelling or number.
  if (input.op === 'handoff' && input.personSaidYes !== undefined && typeof input.personSaidYes !== 'boolean') {
    return refuse('personSaidYes must be boolean');
  }
  // WINDOWS01013: the statement that the person asked again after their close (W5), and hide with restart (W7).
  for (const key of ['personAskedAfterClose', 'restart', 'confirm']) {
    if (input.op === 'handoff' && input[key] !== undefined && typeof input[key] !== 'boolean') return refuse(`${key} must be boolean`);
  }
  if (input.op === 'handoff' && input.ref !== undefined) {
    if (!['show', 'answer'].includes(input.action) || input.identityId !== undefined
      || (input.mode !== undefined && input.mode !== 'challenge') || typeof input.ref !== 'string' || !input.ref.trim()) {
      return refuse('ref takes a listed verification check ref for challenge show or answer');
    }
    input.mode = 'challenge';
  }
  if (input.op === 'clickPhrase' && Object.hasOwn(input, 'pressRoles') && input.pressRoles !== 'navigation') return refuse('pressRoles takes navigation');
  const takes = names(AGENT_OP_PARAMETERS[input.op]);
  if (takes.includes('identityId') && Object.hasOwn(input, 'identityId') && typeof input.identityId !== 'string') {
    return refuse('identityId must be a string');
  }
  if (typeof input.identityId === 'string' && (input.op === 'navigate' || accountPageOps.has(input.op))) takes.push('timeoutMs');
  const spelled = argumentSpelling({ op: 'spell', command: input, takes });
  if (spelled.correction) return refuse(spelled.correction);
  input = spelled.command;
  warnings.push(...spelled.warnings);
  const allowed = new Set([...envelope, ...names(AGENT_OP_PARAMETERS[input.op])].filter(key => replay || !REPLAY_ONLY_KEYS.has(key)));
  // SCANHINT-OFF (17 Oct 2026): a scanned ref is taken by the acts (`target`, drag's `toTarget`) without a word of
  // it in their signatures or refusal wording — measured on GLM-flash, the new words sent the agent to read help
  // (eight help calls on one task) and the miss offer was taken once in fourteen; the reference's scan section
  // documents the refs for agents that find scan in help.
  for (const key of QUIET_KEYS[input.op] ?? []) allowed.add(key);
  if (input.op === 'fill') allowed.add('ref'); // Only advertised alongside a long field in describe.
  if (input.op === 'read' && replies === 'adaptive') for (const key of ['from', 'scope', 'end']) allowed.add(key);
  if (pageOp(input.op)) allowed.add('dialog');
  // POPUP0104: any page op may name the kept pop-up it acts in ("popup":"w1") or the main page ("main"); quiet, so
  // every op's help and refusal bytes stay main's (the reference documents it). The owner checks the name.
  if (pageOp(input.op)) allowed.add('popup');
  // finish also takes `conditions` (tier 3, CHECKED). It stays out of the
  // signature so finish's help and refusal bytes remain main's frozen ones.
  if (input.op === 'finish') allowed.add('conditions');
  // ONEDECL (0.10.4): and `stated`, what the caller states the task asks, weighed by final finish (outside the signature too).
  if (input.op === 'finish') allowed.add('stated');
  // ANSWERPARTS (0.10.4): and `answers`, the caller's own account of what the task asks for (src/pure/finish-answers.mjs),
  // outside the signature too: finish's help and refusal bytes stay as they are.
  if (input.op === 'finish') allowed.add('answers');
  // COVERAGE01427 (step C): and `asks`, the task's report asks the caller held before it answered (its coverage, the one push).
  if (input.op === 'finish') allowed.add('asks');
  // FINISH REPORT (0.10.6): and `report`, the owner-issued reference of one act's record (the owner alone judges it), outside
  // the signature too.
  if (input.op === 'finish') allowed.add('report');
  if (typeof input.identityId === 'string') {
    if (input.op === 'navigate' || accountPageOps.has(input.op)) allowed.add('timeoutMs');
    if (input.op === 'navigate') allowed.add('wallPatienceMs');
    // HELPSCHEMA29 (FC-0240): an account's navigate names the relying site its
    // choice is remembered for, as a sign-in reply offers it ({op:"navigate",
    // url, identityId, siteOrigin}) and the reference's sign-in steps say (the
    // account lane reads it: siteOf); its page acts take it too, as the offer's
    // next step says ("press its provider control with the same identityId
    // and siteOrigin"). Quiet: the help bytes stay main's. A web origin only.
    if (input.op === 'navigate' || accountPageOps.has(input.op)) {
      allowed.add('siteOrigin');
      if (input.siteOrigin !== undefined && input.siteOrigin !== null && canonicalSiteOrigin(input.siteOrigin) === null) {
        return refuse('siteOrigin must be an https (or loopback http) web origin, such as https://example.com');
      }
    }
  }
  if (allowed.has('then') && input.then === true) input.then = 'describe';
  // A shorthand view's arguments beside `then` belong to that view: its words
  // beside "waitFor" too, as beside "find".
  if (allowed.has('then') && typeof input.then === 'string' && Object.hasOwn(views, input.then)) {
    for (const key of views[input.then]) allowed.add(key);
  }
  const waitBeside = allowed.has('then') && input.then === 'waitFor' && typeof input.text === 'string';
  if (waitBeside) for (const key of ['text', 'around', 'timeoutMs']) allowed.add(key);
  // Request-local ergonomics are public only at their observation root. Keep
  // legacy help/error bytes unchanged when no option was requested.
  const leverOptions = { describe: ['more', 'frames', 'delta'], read: ['frames'],
    find: ['near', 'frames'], extract: ['positions'], scroll: ['positions'], eval: ['autoreturn'] };
  // (eval's autoreturn is the one option the account lane takes too: the
  // kernel prepares the body itself, with no lever behind it.)
  for (const key of leverOptions[input.op] ?? []) if (input.identityId === undefined || input.op === 'eval') allowed.add(key);
  // A finish's answer given as answer/answers (or words, value), a find's words
  // as words/query/phrase: the one spelling the card uses (text) — never a
  // dropped parameter, an error and a call again.
  const textAliases = { find: ['words', 'query', 'phrase'] };
  if (!Object.hasOwn(input, 'text')) {
    for (const key of textAliases[input.op] ?? []) {
      if (!Object.hasOwn(input, key) || !(typeof input[key] === 'string' || Array.isArray(input[key]))) continue;
      input.text = input[key]; delete input[key]; break;
    }
  }
  // hover's words given as label, text or name (the words a person points
  // at): its phrase — never over a phrase given, nor a key its op or its
  // view takes (then:"find"'s text).
  const phraseAliases = { hover: ['label', 'text', 'name'] };
  if (!Object.hasOwn(input, 'phrase')) {
    for (const key of phraseAliases[input.op] ?? []) {
      if (allowed.has(key) || typeof input[key] !== 'string') continue;
      input.phrase = input[key]; delete input[key]; break;
    }
  }
  // IMAGE27: image's words given as text, phrase, query, label, name or alt
  // (the spellings the other by-words ops take): its words — never a dropped
  // key and the largest picture in view instead of the one named.
  const wordAliases = { image: ['text', 'phrase', 'query', 'label', 'name', 'alt'] };
  if (!Object.hasOwn(input, 'words')) {
    for (const key of wordAliases[input.op] ?? []) {
      if (allowed.has(key) || typeof input[key] !== 'string') continue;
      input.words = input[key]; delete input[key]; break;
    }
  }
  // POSITION (0.10.5 row 5): clickPhrase `at` and drag `path` (a list of points), with `of`, point inside the surface the
  // phrase names (src/pure/position-input.mjs). Quiet keys, as `target` is: the op signatures every refusal quotes stay
  // as they are, and help clickPhrase and help drag document them. Beside a position nothing is dropped: the points'
  // form is checked here, before any page is read, and every other key the act does not apply is refused by name.
  const positional = positionGiven(input);
  if (positional) for (const key of input.op === 'drag' ? ['path', 'of', 'at'] : ['at', 'of']) allowed.add(key);
  const unknown = Object.keys(input).filter(key => !allowed.has(key));
  // Never drop a binding and accidentally drive the account's sign-in page.
  if (Object.hasOwn(input, 'tabId') && input.op !== 'identityTab') return refuse('tabId requires identityTab');
  if (input.op === 'identityTab') {
    if (!input.identityId || typeof input.action !== 'string') return refuse('name an exact account and tab action');
    if (['claim', 'list'].includes(input.action) && Object.hasOwn(input, 'tabId')) {
      return refuse('claim and list take no tabId; other actions require the returned tabId');
    }
    if (['claim', 'navigate'].includes(input.action) ? typeof input.url !== 'string' : Object.hasOwn(input, 'url')) {
      return refuse('only claim and navigate take a required https url');
    }
  }
  if (positional) {
    const position = positionOf(input);
    if (position.error) return refuse(position.error);
    const beside = [...new Set([...unknown, ...POSITION_NOT_BESIDE[input.op].filter(key => Object.hasOwn(input, key))]
      .map(key => (VOCABULARY.has(key) || /^[A-Za-z][A-Za-z0-9_]{0,39}$/u.test(key) ? key : '[unknown]')))];
    if (beside.length > 0) {
      return refuse(`${beside.join(', ')} ${beside.length === 1 ? 'is' : 'are'} not taken beside a position (at, path): `
        + 'it takes phrase, of, pick, settle, confirm and then; wheel, held keys, more than one pointer, frames and timing are not in this version');
    }
  }
  if (input.op === 'download' && typeof input.identityId === 'string' && input.url !== undefined) {
    return { error: { ok: false, code: UNSUPPORTED_ON_LANE,
      error: 'download by url is not available on the account lane: navigate the account\'s page to it (navigate with its identityId), then download with no url saves the held download',
      // (The address is the agent's own, already in its command: a placeholder here. A URL inside the serialized `next`
      // would be rewritten by the reply's receipt projection, which reads a URL up to the next whitespace.)
      next: JSON.stringify({ op: 'navigate', identityId: input.identityId, url: '<the same url>' }) } };
  }
  // (A page op only: an op that touches no page — ping, a broker op — has no
  // lane to be missing from, and keeps the parameter refusal.)
  if (unknown.includes('identityId') && pageOp(input.op)) {
    const equal = Object.hasOwn(LANE_EQUALS, input.op) ? LANE_EQUALS[input.op](typeof input.identityId === 'string' ? input.identityId : '<identityId>') : null;
    if (equal) return { error: { ok: false, code: UNSUPPORTED_ON_LANE, error: `${input.op} is not available on the account lane: ${equal.words}`, next: JSON.stringify(equal.next) } };
    return { error: { ok: false, code: UNSUPPORTED_ON_LANE, error: `${laneRefusal(input.op)}; ${help}` } };
  }
  const unsafe = unknown.filter(key => unsafeExtra(input.op, key, input[key]));
  if (unsafe.length) {
    const said = unsafe.filter(key => VOCABULARY.has(key) && (replay || !REPLAY_ONLY_KEYS.has(key)) || key === 'inline' || key === 'bytes');
    // REL0105-WINDOWS (Gap 5, rule A): a look refused a within says which looks take one.
    const way = READ_ONLY.has(input.op) && unsafe.includes('within') ? ' (describe within, read within and find within take a region)' : '';
    return refuse(`unsupported action parameter${said.length ? ` ${said.join(', ')}` : ''}${way}`);
  }
  for (const key of unknown) {
    warnings.push(warningFor(hasOpCard(input.op) && !VOCABULARY.has(key) ? '[unknown]' : key));
    delete input[key];
  }
  // BROKERHELP1812: a carded op that lost a parameter here, or came without one its list requires, is told what it takes
  // and shown the card's own example. A warning only: the command goes on as before, and the owner answers it.
  if (hasOpCard(input.op)) {
    const absent = opRequired(input.op).filter(name => input[name] == null);
    const malformed = input.op === 'brokerFill' && input.values != null && (!record(input.values)
      || !Object.keys(input.values).length || Object.keys(input.values).length > 32
      || Object.values(input.values).some(value => typeof value !== 'string' || !/^(?:broker|broker-personal):\/\//u.test(value)));
    const reason = malformed ? 'values maps 1–32 box labels to broker references. ' : absent.length ? `missing ${absent.join(', ')}: ` : '';
    if (unknown.length || reason) warnings.push(`${reason}${help}${opExampleWords(input.op)}`);
  }
  // FRONTDOOR23 FC-0094: page dialogs are scopes, never script-dialog answers.
  if (pageOp(input.op) && input.dialog !== undefined && input.dialog !== null
    && input.dialog !== 'accept' && input.dialog !== 'dismiss'
    && !(record(input.dialog) && typeof input.dialog.accept === 'boolean'
      && (input.dialog.text === undefined || typeof input.dialog.text === 'string'))) {
    return refuse('dialog answers a script dialog (alert/confirm/prompt); to act inside a page dialog use within:"dialog" or its heading');
  }
  if (input.presentation !== undefined && !['compact-v1', 'verbose-v1', 'raw-v1'].includes(input.presentation)) return refuse('invalid presentation mode');
  // MOTIONLEAN36: arrivalMotion (on|off) is this request's arrival motion; the owner reads it, else the saved switch.
  // WINDOWGROW: windowGrow (off|run|all) is this request's elastic window, the same way.
  for (const [key, values] of [['gearbox', ['shadow', 'off']], ['gearboxDoneToAgent', ['on', 'off']], ['arrivalMotion', ['on', 'off']], ['windowGrow', ['off', 'run', 'all']], ['gear', ['standard', 'fast', 'ultrafast']], ['decider', ['chooser', 'agent', 'opening']]]) {
    if (input[key] !== undefined && !values.includes(input[key])) return refuse(`invalid ${key}`);
  }
  if (input.drive !== undefined && (typeof input.drive !== 'boolean' || !['hello', 'status'].includes(input.op))) return refuse('invalid drive');
  if (Object.hasOwn(input, 'drivePageProof') && (input.drivePageProof !== true
    || !['hello', 'describe', 'read'].includes(input.op))) return refuse('invalid drivePageProof');
  if (input.driveState !== undefined && (input.op !== 'status' || !validDriveState(input.driveState))) return refuse('invalid driveState');
  // Presentation metadata is validated here, then stripped at owner ingress.
  // No identity, broker, or integrity backend receives these fields.
  for (const field of ['agentModel', 'environmentModel', 'settingsModel']) {
    if (input[field] !== undefined && (typeof input[field] !== 'string' || !input[field].trim()
      || input[field].length > 256 || /[\x00-\x1f\x7f]/u.test(input[field]))) dropMetadata(field);
  }
  if (input.hostfacts !== undefined && !validateHostfacts(input.hostfacts)) dropMetadata('hostfacts');
  for (const [field, normalize] of [['complexity', normalizeComplexity], ['driveMode', normalizeDriveMode], ['driveExpectedMode', normalizeDriveMode]]) {
    if (input[field] === undefined) continue;
    const normalized = normalize(input[field]);
    if (normalized) input[field] = normalized;
    else dropMetadata(field);
  }
  if (input.driveRoutingRevoked !== undefined && typeof input.driveRoutingRevoked !== 'boolean') dropMetadata('driveRoutingRevoked');
  if (input.driveAvailable !== undefined && typeof input.driveAvailable !== 'boolean') dropMetadata('driveAvailable');
  if (input.agentEffort !== undefined) {
    const effort = normalizeEffort(input.agentEffort);
    if (!record(input.agentEffort) || !only(input.agentEffort, ['host', 'scale', 'value'])
      || Object.keys(input.agentEffort).length !== 3 || !effort
      || effort.host !== input.agentEffort.host || effort.scale !== input.agentEffort.scale
      || effort.value !== input.agentEffort.value) dropMetadata('agentEffort');
  }
  if (input.outputPrefix !== undefined && (typeof input.outputPrefix !== 'string' || input.outputPrefix.length > 128 || /[\r\n]/u.test(input.outputPrefix))) return refuse('invalid outputPrefix');
  if (input.batchIndex !== undefined || input.batchSize !== undefined) {
    if (!Number.isSafeInteger(input.batchIndex) || !Number.isSafeInteger(input.batchSize)
      || input.batchIndex < 0 || input.batchIndex >= input.batchSize || input.batchSize > 10000
      || typeof input.invocationId !== 'string') return refuse('invalid batch metadata');
  }
  if (input.hostCtx !== undefined && (!record(input.hostCtx)
    || !only(input.hostCtx, ['host', 'version', 'sessionKey', 'agentKey', 'effort', 'declared', 'subagent'])
    || typeof input.hostCtx.host !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/u.test(input.hostCtx.host)
    || Object.values(input.hostCtx).some(value => typeof value !== 'string' || !value.trim() || value.length > 256)
    || ['declared', 'subagent'].some(key => input.hostCtx[key] !== undefined && input.hostCtx[key] !== 'true'))) {
    dropMetadata('hostCtx');
  }
  if (input.agentName !== undefined && !validAgentName(input.agentName)) dropMetadata('agentName');
  if (input.clientAgentId !== undefined && (typeof input.clientAgentId !== 'string' || !input.clientAgentId.trim()
    || input.clientAgentId.length > 128)) dropMetadata('clientAgentId');
  if (input.consumerId !== undefined && (typeof input.consumerId !== 'string' || input.consumerId.trim().length === 0 || input.consumerId.length > 128)) {
    return refuse('consumerId must be a nonempty string at most 128 characters');
  }
  if (input.invocationId !== undefined && (typeof input.invocationId !== 'string' || !input.invocationId.trim() || input.invocationId.length > 128)) {
    return refuse('invocationId must be a nonempty string at most 128 characters');
  }
  if (input.drop !== undefined && typeof input.drop !== 'boolean') return refuse('drop must be boolean');
  if (input.full !== undefined && typeof input.full !== 'boolean'
    && !(input.op === 'describe' && input.identityId === undefined && input.full === 'controls')) return refuse('full must be boolean');
  if (input.op === 'navigate') {
    if (Object.hasOwn(input, 'record')) {
      if (input.record !== true) return refuse('record must be true');
      if (input.replay !== undefined) return refuse('record cannot accompany replay');
      if (input.identityId !== undefined) return refuse('record cannot accompany identityId');
      if (input.back !== undefined || input.forward !== undefined || ['back', 'forward'].includes(input.url)) {
        return refuse('record requires a session navigate URL');
      }
    }
    if (input.taskBy !== undefined && (!['drive', 'drive-run', 'host'].includes(input.taskBy) || input.task === undefined)) return refuse('taskBy must be drive, drive-run or host and requires task');
    if (input.task === undefined) for (const key of ['budget', 'today']) {
      if (input[key] !== undefined) { warnings.push(warningFor(key)); delete input[key]; }
    }

    if (input.task !== undefined && (typeof input.task !== 'string' || !input.task.trim())) return refuse('task must be nonempty text');
    if (input.budget !== undefined && (!Number.isSafeInteger(input.budget) || input.budget < 1)) return refuse('budget must be a positive integer');
    if (input.today !== undefined && (typeof input.today !== 'string' || !/^\d{4}-\d{2}-\d{2}$/u.test(input.today)
      || !Number.isFinite(Date.parse(`${input.today}T12:00:00Z`))
      || new Date(`${input.today}T12:00:00Z`).toISOString().slice(0, 10) !== input.today)) return refuse('today must be a valid YYYY-MM-DD date');
    if (input.task !== undefined && (input.identityId !== undefined || input.back !== undefined || input.forward !== undefined
      || ['back', 'forward'].includes(input.url))) return refuse('task registration requires a session navigate URL');
  }
  if (input.op === 'finish') {
    if (finishListWarning) warnings.push(`${warningFor('what')}: text list supplied`);
    // Only a from that cannot be a record number (a source name, null, an object) is ignored; any numeric
    // from, in range or not, was meant as a selector and keeps its refusal.
    if (input.from !== undefined && input.what === undefined && typeof input.from !== 'number'
      && !(typeof input.from === 'string' && input.from.trim() !== '' && Number.isFinite(Number(input.from.trim())))) {
      warnings.push(`${warningFor('from')}: requires a record number with what`); delete input.from;
    }
  }
  if (input.op === 'finish' && input.ref !== undefined
    && (typeof input.ref !== 'string' || !input.ref.trim() || input.ref.length > 256)) {
    return refuse('ref must be a nonempty answer reference of at most 256 characters');
  }
  // (A list of up to twenty answers, each up to 400 characters: the first ten
  // are shown on one screen, the rest looked for; a long answer is matched by
  // its first 200 characters. Measured 12 Oct 2026: the old 10/200 bound
  // refused 16 (Grok) and 44 (flash) finishes per 100 runs, mostly one item
  // a few characters over.)
  if (input.op === 'finish' && Array.isArray(input.text)
    && (input.text.length < 1 || input.text.length > FINISH_LIST_LIMIT
      || !input.text.every(validFinishListItem)
      || input.what !== undefined || input.ref !== undefined || input.refs !== undefined)) {
    const limits = input.text.flatMap((value, index) => typeof value === 'string' && value.trim().length > 400
      ? [`item ${index + 1} has ${value.trim().length} characters; each at most 400`] : []);
    if (input.text.length > FINISH_LIST_LIMIT) limits.unshift(`${input.text.length} items; at most ${FINISH_LIST_LIMIT} per call`);
    return refuse('text takes the answer\'s words, or a list of 1–20 of them (each at most 400 characters; matched by their first 200), without what, ref or refs',
      limits.length ? ` ${limits.join('; ')}.` : '');
  }
  if (input.op === 'finish' && input.refs !== undefined
    && (!Array.isArray(input.refs) || input.refs.length < 1 || input.refs.length > 5
      || input.refs.some(ref => typeof ref !== 'string' || !ref.trim() || ref.length > 256)
      || input.ref !== undefined || input.text !== undefined || input.what !== undefined)) {
    return refuse('refs takes 1–5 answer references, without ref, text or what');
  }
  if (input.op === 'finish' && input.conditions !== undefined) {
    if (input.conditions === 'all') input.conditions = ['all'];
    if (!Array.isArray(input.conditions) || input.conditions.length < 1 || input.conditions.length > 8) {
      warnings.push(`${warningFor('conditions')}: takes 1–8 entries`); delete input.conditions;
      // A `conditions` that names none (false, []) declines this finish's check.
      finishUnchecked = true;
    }
  }
  // (stated: 1-12 plain objects; each entry's shape is the final-finish check's own reading. Anything else is dropped, said.)
  if (input.op === 'finish' && input.stated !== undefined && (!Array.isArray(input.stated) || input.stated.length < 1
    || input.stated.length > 12 || !input.stated.every(entry => record(entry)))) {
    warnings.push(`${warningFor('stated')}: takes 1–12 entries`); delete input.stated;
  }
  if (input.op === 'verify' && input.answer !== undefined) {
    try {
      const normalized = normalizeVerifyAnswer(input.answer);
      warnings.push(...normalized.warnings);
      // Keep a scalar a scalar; lists remain lists after bounding.
      input.answer = typeof input.answer === 'string' ? normalized.entries[0] : normalized.entries;
    } catch { return refuse('answer takes a string or a list of nonempty strings'); }
  }
  const command = { ...input };
  command.then = cleanThen(command.then, warnings);
  if (command.then === undefined) delete command.then;
  if (command.then === true) command.then = 'describe';
  // A numeric read shorthand is a character limit, not another action.
  if (record(command.then) && Object.keys(command.then).length === 1 && typeof command.then.read === 'number') {
    if (!Number.isSafeInteger(command.then.read) || command.then.read < 1) return refuse('then read limit must be a positive integer');
    command.then = { read: { limit: command.then.read } };
  }
  if (command.op === 'scroll' && command.then === 'find' && command.text === undefined && typeof command.to === 'string') {
    command.text = command.to;
  }
  if (command.op === 'waitFor') {
    for (const key of ['ms', 'timeoutMs']) if (command[key] !== undefined && (!Number.isSafeInteger(command[key]) || command[key] < 0)) {
      return refuse(`${key} must be a nonnegative integer`);
    }
    if (command.gone !== undefined && typeof command.gone !== 'boolean') return refuse('gone must be boolean');
    if (command.change !== undefined) {
      const error = changeError(command);
      if (error) return refuse(error);
      if (command.text !== undefined || command.gone !== undefined) return refuse('waitFor change takes no text or gone');
    }
    if (command.text === undefined && command.change === undefined) {
      if (command.gone === true) return refuse('waitFor gone needs text');
      command.op = 'settle';
      command.ms = Math.min(SETTLE_CAP_MS, command.ms ?? command.timeoutMs ?? 1_000);
      delete command.timeoutMs;
      delete command.gone;
    } else {
      if (command.change === undefined && (typeof command.text !== 'string' || !command.text.trim() || command.text.length > 200)) return refuse('waitFor needs nonempty text at most 200 characters');
      if (command.ms !== undefined) {
        if (command.timeoutMs === undefined) command.timeoutMs = command.ms;
        else warnings.push(warningFor('ms'));
        delete command.ms;
      }
    }
  }
  if (command.op === 'settle' && command.ms !== undefined && (!Number.isSafeInteger(command.ms) || command.ms < 0)) return refuse('ms must be a nonnegative integer');
  // "then":"waitFor" with its words beside it is {waitFor: words}: on the
  // account lane `timeoutMs` stays the account's own bound.
  if (waitBeside) {
    const onAccount = typeof command.identityId === 'string';
    command.then = { waitFor: command.text, ...(command.around !== undefined ? { around: command.around } : {}),
      ...(!onAccount && command.timeoutMs !== undefined ? { timeoutMs: command.timeoutMs } : {}) };
    // An act whose own words are `text` (search) keeps them: it waits for
    // the words it looked for, as "then":"find" finds them.
    if (command.op !== 'waitFor' && !required(AGENT_OP_PARAMETERS[command.op]).includes('text')) delete command.text;
    delete command.around;
    if (!onAccount) delete command.timeoutMs;
  }
  // {extract: true} (or describe, read): the view with its defaults.
  if (record(command.then) && Object.keys(command.then).length === 1
    && ['extract', 'describe', 'read', 'scan'].some(view => command.then[view] === true)) {
    command.then = Object.keys(command.then)[0];
  }
  // PAIR29: a confirmation is checked before the act, as a view is; a null
  // one is none. Not on the account lane: its acts are the kernel's.
  if (command.confirm === null) delete command.confirm;
  if (command.confirm !== undefined && CONFIRM_OPS.has(command.op)) {
    if (command.identityId !== undefined) return refuse('confirm is not available on the account lane');
    const confirmProblem = confirmError(command.confirm);
    if (confirmProblem !== null) return refuse(confirmProblem);
    if (typeof command.confirm === 'string') command.confirm = { shows: command.confirm };
  }
  const viewError = thenError(command.then, command);
  // LIVEFIX23 F8: a bad look never voids an otherwise valid act. Validate
  // the remaining fields on this then-less copy, retaining main's then
  // refusal if any of those checks also fail. Only the refusal path changes.
  if (viewError !== null) delete command.then;
  if (command.op === 'clickPhrase' && Object.hasOwn(command, 'text') && !['find', 'scan'].includes(command.then)) {
    if (Object.hasOwn(command, 'phrase') && command.phrase !== command.text) return refuse(viewError ?? 'phrase and its text alias disagree');
    command.phrase = command.text;
    delete command.text;
  }
  // The browser's Back or Forward asked for as a navigation: back:true,
  // forward:true, or the word as its address ("url":"back") — that step.
  if (command.op === 'navigate' && (command.url === 'back' || command.url === 'forward')
    && !Object.hasOwn(command, 'back') && !Object.hasOwn(command, 'forward')) {
    command[command.url] = true;
    delete command.url;
  }
  if (command.op === 'navigate' && (Object.hasOwn(command, 'back') || Object.hasOwn(command, 'forward'))) {
    if ((command.back === true) === (command.forward === true) || command.url !== undefined || command.identityId !== undefined
      || (command.back !== undefined && command.back !== true) || (command.forward !== undefined && command.forward !== true)) {
      return refuse(viewError ?? 'navigate needs url or exactly one of back:true and forward:true');
    }
    command.op = command.back === true ? 'back' : 'forward';
    delete command.back;
    delete command.forward;
  }
  if (command.op === 'navigate' && command.url === undefined) return refuse(viewError ?? 'navigate needs url (or back:true, forward:true)');
  // ENROLL-OWNSTORE H8: a file:// address into the broker's own files, or a folder holding them, is never opened; and no
  // file:// address at all while this process's browser has no file gate (fail closed).
  const fileRefusal = command.op === 'navigate' ? fileLoadRefusal(command.url) : null;
  if (fileRefusal) return refuse(fileRefusal === 'gate' ? FILE_GATE_UNAVAILABLE_WORDS : 'navigate cannot open that address');
  const byRef = ['clickPhrase', 'fill', 'check', 'press', 'hover', 'scroll', 'drag'].includes(command.op);
  const fieldRef = command.op === 'fill' && command.ref !== undefined;
  if (fieldRef && (typeof command.ref !== 'string' || !/^f-[0-9a-f]{24}$/u.test(command.ref)
      || ['label', 'target', 'group', 'pick', 'within', 'identityId'].some(key => command[key] !== undefined))) {
    return refuse(viewError ?? 'fill takes a described field ref instead of a label or other selector on the warm page');
  }
  const accountScan = typeof command.identityId === 'string' || ['identityPage', 'identityNavigate'].includes(command.op);
  const scanThen = command.then === 'scan' || record(command.then) && (command.then.op === 'scan' || Object.hasOwn(command.then, 'scan'));
  if (accountScan && (command.op === 'scan' || command.op === 'identityPage' && command.action === 'scan' || scanThen
    || byRef && (command.target !== undefined || command.toTarget !== undefined))) {
    return refuse(viewError ?? 'scan and target refs are unavailable on the account lane');
  }
  if (byRef) for (const key of ['target', ...(command.op === 'drag' ? ['toTarget'] : [])]) {
    if (command[key] !== undefined && (typeof command[key] !== 'string' || !command[key].trim())) return refuse(viewError ?? `${key} needs a nonempty scan ref`);
  }
  // Required parameters, named from the schema (never their values).
  if (CHECKED.has(command.op)) {
    const missing = required(AGENT_OP_PARAMETERS[command.op]).filter(key => command[key] === undefined || command[key] === null)
      .filter(key => !(fieldRef && key === 'label') && !(byRef && command.target !== undefined && ['phrase', 'label'].includes(key))
        && !(command.op === 'drag' && command.toTarget !== undefined && key === 'to')
        // POSITION (0.10.5 row 5): a path is drawn inside the one surface its phrase names: no `to`.
        && !(command.op === 'drag' && Array.isArray(command.path) && key === 'to'));
    if (missing.length > 0) {
      const findWords = command.op === 'clickPhrase' && command.then === 'find' && missing.includes('phrase')
        ? ' (text beside then:"find" is the words to find)' : '';
      return refuse(viewError ?? `${command.op} needs ${missing.join(', ')}${findWords}`);
    }
  }
  // Object copies retain the error for dispatch; JSON snapshots used by the
  // recorder omit symbols, so neither the bad view nor its error is replayed.
  if (viewError !== null) command[Symbol.for('apc.invalidThen')] = viewError;
  // The declined check rides on the command itself (FINISH_UNCHECKED), so a
  // copy made after the ingress (the owner's effective command) keeps it.
  if (finishUnchecked) command[FINISH_UNCHECKED] = true;
  return { command, ...(warnings.length ? { warnings } : {}),
    ...(metaDropped.length ? { metaDropped: [...new Set(metaDropped)] } : {}),
    ...(Object.keys(metadataReasons).length ? { metadataReasons } : {}),
    ...(finishUnchecked ? { finishUnchecked } : {}) };
}
// ENROLL-OWNSTORE H8: the one refuse list's file:// test, closed while the browser has no file gate.
import { FILE_GATE_UNAVAILABLE_WORDS, fileLoadRefusal } from './browser-file-gate.mjs';
