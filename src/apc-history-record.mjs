// The history record in a running session. The session tells it of each act at the two places where the engine
// already knows what it needs to: before a write is pressed, and when the reply is ready. It decides nothing itself:
// a result word here is another word for what the reply and the engine's own reading of the act already say.
//
// It never throws into the session and never holds an act up. A write's first row is in its file before the press, so
// it outlives the session program however that ends. The file is not forced onto the disk itself there: on a busy disk
// that held writes up for seconds (measured), and it is what stands between a row and a machine that loses power in
// the seconds after. A row that could not be saved is counted; `unsaved()` says so for the reply.
import { openHistory, pruneHistory } from './apc-history.mjs';
import { HISTORY_APPROVALS } from './pure/history-row.mjs';
import { journalActOutcome, journalNavigationMatch } from './pure/act-journal.mjs';
import { actWriteVerdict, moneyActName } from './apc-act-write.mjs';
import { WRITE_EVIDENCE_LOOKS } from './apc-write-evidence.mjs';

// Commands that get no row. They look (at a page, at an account's own window, at what the vault holds), or they keep
// the books of the session and of the gate that guards the vault, and change nothing a person would call done.
// Every command the session program handles is sorted: it is here, or it gets a row. A test holds the session
// program's own list against this one, so that a command added later is sorted by a person. One that nobody has
// sorted gets a row: better a row too many than an action with none.
const LOOKS = new Set([...WRITE_EVIDENCE_LOOKS,
  // a page, and an account's own window
  'ariaRegion', 'firefoxRead', 'hover', 'image', 'observe', 'readData', 'screenshot', 'scroll',
  'identityObserve', 'identityRead', 'identityStatus',
  // what the vault holds, and the bookkeeping of its gate
  'brokerAudit', 'brokerByTitle', 'brokerFind', 'brokerList', 'brokerOAuthRef', 'brokerPersonalRef', 'brokerPrivateDiscover',
  'brokerImportPlan', 'brokerTransferClose', 'brokerTransferOpen', 'brokerTransferRelease',
  // the session itself (`replay` answers only that it is not carried out this way)
  'claim', 'close', 'compact', 'recipe', 'release', 'replay', 'reuse', 'sessionAuth', 'sessions', 'settings', 'siteMap', 'taskContract']);
LOOKS.delete('finish');
// In an account's own window, a page of it or a tab of it, the act is named in `action`: such a command is what that
// name is. Its acts are sorted by a list of their own, because some have the names of commands of the session itself
// and are not those commands: closing an account's tab is an act, and the session's own `close` has its own row.
const ACCOUNT_WINDOW = new Set(['identityPage', 'identityTab']);
const inner = command => (ACCOUNT_WINDOW.has(command.op) && typeof command.action === 'string' ? command.action : null);
const kindOf = command => inner(command) ?? command.op;
// What only looks at an account's window, or keeps the books of its tabs. Anything else done there gets a row.
const ACCOUNT_LOOKS = new Set(['describe', 'text', 'find', 'extract', 'network', 'screenshot', 'image', 'hover', 'scroll', 'waitFor', 'settle',
  'list', 'status', 'release']);
// The acts an account's window takes. A row is called by the command and the act, where the act is one of these: any
// other word in its place is whatever a caller wrote there, and stays out of the row.
const ACCOUNT_ACTS = new Set(['fill', 'check', 'click', 'upload', 'submit', 'press', 'drag', 'eval', 'download', 'back', 'forward', 'dismiss', 'dismissConsent',
  'closePopup', 'search', 'advance', 'claim', 'close', 'navigate']);
const actionOf = command => { const act = inner(command); return act !== null && ACCOUNT_ACTS.has(act) ? `${command.op}.${act}` : command.op; };
// An agent may send a page command with the account it is for. The session program carries it out in that account's
// window, as the command of that window, and hands the record that command before the act and the command as it was
// sent after it. Both are read as the window's command here (the names are the session program's own table).
const WINDOW_NAMES = { describe: 'describe', fill: 'fill', check: 'check', clickPhrase: 'click', read: 'text', upload: 'upload', submit: 'submit', press: 'press', hover: 'hover',
  drag: 'drag', scroll: 'scroll', find: 'find', extract: 'extract', network: 'network', screenshot: 'screenshot', image: 'image', eval: 'eval', back: 'back', forward: 'forward',
  waitFor: 'waitFor', dismiss: 'dismiss', dismissConsent: 'dismissConsent', closePopup: 'closePopup', settle: 'settle', search: 'search', advance: 'advance' };
const inWindow = command => {
  if (command === null || typeof command !== 'object' || typeof command.identityId !== 'string') return command;
  if (command.op === 'download' && command.url === undefined) return { ...command, op: 'identityPage', action: 'download' };
  if (Object.hasOwn(WINDOW_NAMES, command.op)) return { ...command, op: 'identityPage', action: WINDOW_NAMES[command.op] };
  return command.op === 'navigate' ? { ...command, op: 'identityNavigate' } : command;
};
// The commands that act in an account's own profile; an account's window handed to a person is one of them. None
// touches the session's page, so where the session's page stood says nothing of them: such an act happened on the
// page its reply names (the account's page; where a sign-in landed; where it stopped; the window that was shown),
// else at the address it was sent to, and where there is neither the row names no place.
// (So are the others that name an account: a saved value put into its page or taken from it, a passkey for it. The
// steps of a sign-in run in another browser are off the session's page too, and so is a sign-in the engine says it
// took to an account's window.)
// (A waiting transfer that is completed names no account and no page, and may have been carried out when the
// person said yes: where it went in is not known to the record.)
const elsewhere = (command, said = {}) => /^identity[A-Z]/u.test(command?.op ?? '') || ['brokerHeadlessLogin', 'brokerTransferComplete'].includes(command?.op) || said.lane === 'account'
  || [command?.identityId, command?.target?.identityId, command?.source?.identityId].some(account => typeof account === 'string');
// (An empty address is the engine's word for a page that is no web page: that is no place, and nothing else is read.)
const address = value => (typeof value === 'string' ? value : null);
// (Where a sign-in was verified on a page the engine opened beside the account's own, `accountPage` is the account's.)
const placeOf = (command, said) => address(said.page) ?? address(said.page?.url) ?? address(said.accountPage) ?? address(said.landedOn)
  ?? (address(said.stoppedAt?.origin) !== null && address(said.stoppedAt.path) !== null ? `${said.stoppedAt.origin}${said.stoppedAt.path}` : null)
  ?? (command.op === 'handoff' ? address(said.url) : null) ?? (/^identity[A-Z]|^handoff$/u.test(command.op) ? address(command.url) : null);
// A reply that is not an error is not yet the engine's word that a command did what its name says. Where a command's
// reply has a member that says it did not, or leaves it open, that member is read here, as [result, reason]; null is
// "nothing against it". Nothing was pressed or shown is failed; pressed and not seen to take is unclear. A command
// that is not listed has no such member: a test holds this against every command that gets a row.
const count = value => (Number.isFinite(value) ? value : 0);
const FLOW_UNREAD = new Set(['tail_unverified', 'stalled_unsettled', 'indeterminate']);
const FLOW_STOPS = { gated: 'challenge', blocked: 'page_refused' };
const some = value => Array.isArray(value) && value.length > 0;
// A saved value put into a page: written and not found again as written; a profile of which nothing went in, or of
// which some boxes were refused or left empty; a passkey made ready, which the page's own button uses later or not.
const fillSaid = said => (said.confirmed === false ? ['unclear', 'no_confirmation_seen'] : said.fieldCount === 0 ? ['failed', null]
  : some(said.refused) || some(said.leftEmpty) ? ['unclear', 'not_verified'] : typeof said.armed === 'string' ? ['unclear', 'not_verified'] : null);
// Why an exploration stopped before it pressed anything, in the record's words.
const EXPLORE_ENDS = { deadline: 'timed_out', navigated: null, dialog: null };
const SAID = {
  // (No step control is not found; several, with none chosen, is only not pressed.)
  advance: said => (said.activated === false ? ['failed', said.matched === 0 ? 'not_found' : null] : null),
  // A banner. Not dismissed is nothing done, unless the reply names the control that was pressed or the answer that
  // was given: that one was answered and not seen to go. (The session's own command answers "dismissed" straight
  // after any press, so its bare "not dismissed" is no press.)
  dismiss: said => (said.acted === false ? ['failed', 'not_found'] : null),
  dismissConsent: said => (said.dismissed !== false ? null
    : said.matchedLabel !== undefined || (said.cookieBanner !== undefined && said.cookieBanner?.outcome !== 'none_recognized') ? ['unclear', 'no_confirmation_seen'] : ['failed', 'not_found']),
  search: said => (said.sent === false || said.searched === false ? ['failed', 'not_found']
    : said.unchanged === true ? ['unclear', 'no_confirmation_seen'] : null),
  // (Set wider than was asked: the engine says the condition still has to be checked.)
  refine: said => (some(said.notOffered) ? ['unclear', 'not_found'] : some(said.criteria) && said.criteria.some(row => row?.status === 'wider') ? ['unclear', 'not_verified'] : null),
  primeOrigin: said => (said.completed === undefined && said.stagesCompleted === undefined && said.stoppedBecause === undefined ? null
    : said.completed === true ? null : ['unclear', said.stoppedBecause === 'deadline' ? 'timed_out' : 'not_verified']),
  // A flow is done where it reached its end. Before that: its last step unread, part of it run, or nothing pressed.
  // (`gated` is a wall; `blocked` is the page refusing the form or a field.)
  runFlow: said => (said.status === 'completed' ? null
    : FLOW_UNREAD.has(said.status) ? ['unclear', 'no_confirmation_seen']
      : [count(said.activations) > 0 ? 'unclear' : 'failed', FLOW_STOPS[said.status] ?? (count(said.activations) > 0 ? 'not_verified' : null)]),
  // Widgets pressed to see what they hold. One not known to be put back is open; stopped before anything was
  // pressed, or with nothing that was pressed arriving, nothing was done.
  explore: said => {
    if (count(said.notUndone) > 0) return ['unclear', 'not_verified'];
    const pressed = count(said.tried?.disclosure) + count(said.tried?.tab) + count(said.tried?.hover);
    if (pressed > 0) return count(said.missed) >= pressed ? ['failed', null] : null;
    return said.ended === undefined && said.partial !== true ? null : ['failed', typeof said.ended !== 'string' ? null : Object.hasOwn(EXPLORE_ENDS, said.ended) ? EXPLORE_ENDS[said.ended] : 'challenge'];
  },
  // (Read past by another browser, the wall on the session's own page stands.)
  challengeResolve: said => (said.resolved === false ? ['failed', 'challenge'] : said.via === 'firefox-kernel' ? ['unclear', 'challenge'] : null),
  holdChallenge: said => (said.outcome === 'pre_action_refused' ? ['failed', null]
    : said.cleared !== false ? null : said.state === null ? ['unclear', 'no_confirmation_seen'] : ['failed', 'challenge']),
  // A window for the person. Shown is the engine's word, or a window of the view that asks a person to pass a check;
  // a picture made for the agent to pass on is not known to have reached anyone.
  handoff: (said, command) => (said.handoff === 'unavailable' ? ['failed', null]
    : command.action === 'show' ? (said.shown === true || said.kind === 'window' ? null : said.kind === 'picture' ? ['unclear', 'not_verified'] : ['failed', null])
      : command.action === 'hide' ? (said.shown === true || said.needed === false ? ['failed', null] : null)
        : command.action === 'answer' && said.kind === 'picture' ? ['unclear', 'challenge'] : null),
  brokerHeadlessLogin: said => ['unclear', said.challenge === true ? 'challenge' : 'not_verified'],
  brokerPrivateFill: fillSaid,
  brokerPersonalFill: fillSaid,
  // (A passkey made ready, as above; and a save with nothing waiting to be saved.)
  brokerPasskey: said => fillSaid(said) ?? (said.unsaved === false && said.saved !== true ? ['failed', 'not_found'] : null),
  // (A waiting transfer answers with the reply of the command that waited, whichever of those it was.)
  brokerTransferComplete: said => (said.repeated === true ? ['done', null] : fillSaid(said)),
  // (A pop-up the session still lists as kept was not seen to close. An account's window numbers its list anew.)
  closePopup: (said, command) => (said.closeConfirmed === false ? ['unclear', 'no_confirmation_seen']
    : !ACCOUNT_WINDOW.has(command.op) && some(said.popups) && said.popups.some(row => row?.window === said.closed) ? ['unclear', 'no_confirmation_seen'] : null),
  // (Fields that ended with another value than was sent.)
  dispatch: said => (some(said.mismatches) ? ['unclear', 'no_confirmation_seen'] : null),
  brokerSignup: said => (said.regenerated === true && said.fill?.ok !== true ? ['unclear', 'no_confirmation_seen'] : null),
  // (Not closed by this command: where no browser of the account runs it is closed all the same; else it is open.)
  identityClose: said => (said.closed === false && said.identity?.browser !== 'stopped' ? ['unclear', 'no_confirmation_seen'] : null),
  identityNavigate: said => (said.blocked === true || said.challenge === true || (said.wall && typeof said.wall === 'object' && said.wall.cleared !== true) ? ['unclear', 'challenge'] : null),
  identitySetup: said => (said.registered === false ? ['unclear', 'not_verified'] : null),
  clearCookies: said => (said.saved === false || said.persisted === false ? ['unclear', 'no_confirmation_seen'] : null),
};
// A reply that is an error is a failure, unless the engine's own reply says more. Its words that an act was made:
// its plain one (`acted`), its word for each kind of act, the words of an act that reached the page or ran, a count
// of presses made. Its words that it does not know: a value of unknown or unconfirmed, boxes partly written, a
// second try that is not safe, a result it withheld. Its words that a command was not begun: `acted: false`, and
// an end at its limit while it still waited its turn.
const MADE = ['activated', 'filled', 'pressed', 'sent', 'toggled', 'attached', 'locked', 'ran', 'unfinished', 'effectDispatched', 'delivered', 'unconfirmed', 'navigated', 'partial'];
// The engine's words for an act, which say with `false` that it was not made.
const NOT_MADE = ['activated', 'filled', 'pressed', 'toggled', 'attached', 'moved', 'advanced'];
const MAYBE = new Set(['unknown', 'unconfirmed']);
// An act in an account's tab after which the tab left its site, its account or its document: the engine withholds the
// result and says to verify what came of it. (Sent to an address, such a tab is refused before anything is done.)
const WITHHELD = new Set(['identity_tab_origin_changed', 'identity_tab_account_changed', 'identity_tab_document_changed']);
const notBegun = said => said.acted === false
  || (said.sent === false && said.activated !== true && said.pressed !== true && said.acted !== true)
  || (said.searched === false && said.activated !== true && said.pressed !== true && said.acted !== true)
  || said.phase === 'queue' || ['focus_unconfirmed', 'slider_value_unread'].includes(said.reason);
function made(said, code, kind) {
  if (said.acted === true || MAYBE.has(said.acted) || MAYBE.has(said.outcome) || MAYBE.has(said.activated) || said.retrySafe === false || count(said.acts) > 0) return true;
  // (`dropped` is a drop made for a drag only: for a passkey it says the key was lost.)
  if (MADE.some(word => said[word] === true) || (kind === 'drag' && said.dropped === true)) return true;
  // (A step control that was pressed, where the step did not move.)
  if (kind === 'advance' && said.advanced === false && typeof said.phrase === 'string') return true;
  if (WITHHELD.has(code)) return kind !== 'navigate' && kind !== 'claim';
  // (An account's session that could not be saved: the act's own reply is kept beside that error, and stands
  // unless its own word says nothing was done.)
  return ['session_not_saved', 'identity_challenge_outcome_unknown'].includes(code) && !NOT_MADE.some(word => said[word] === false);
}
// The commands that sign an account in, in the account's own profile.
const ACCOUNT_SIGN_INS = new Set(['identityLogin', 'identityConnect', 'identityRespondChallenge']);
const SESSION_CHANGES = ['closeIn', 'closeAt', 'idle'];
// Settings only a person changes that an agent's command does not list at all: a try at one of them is still told.
const UNLISTED_PERSON_SETTINGS = new Set(['engine.history.enabled', 'engine.history.keepDays', 'engine.logs.diagnostics', 'engine.logs.keepDays', 'engine.logs.maxMiB']);
const SETTING_NAME = /^[a-z][A-Za-z0-9.]{0,63}$/u;
// A key by its name. A single character is something typed, and is never kept.
const NAMED_KEY = /^(?:(?:Control|Ctrl|Shift|Alt|Option|Meta|Cmd|Command)\+)*(?:Enter|Return|Tab|Escape|Esc|Backspace|Delete|Space|Home|End|PageUp|PageDown|Insert|Arrow(?:Up|Down|Left|Right)|F(?:[1-9]|1[0-2])|(?<=\+)[A-Za-z0-9])$/u;

// The engine's own codes, as the record's reasons. A code that is not here gives no reason of its own.
const REFUSED = new Map([
  ['broker_approval_denied', 'approval_refused'], ['broker_relay_required', 'approval_no_answer'], ['broker_approval_required', 'approval_needed'],
  ['broker_approval_pending', 'approval_needed'], ['broker_payment_approval_pending', 'approval_needed'], ['broker_pin_setup_required', 'approval_needed'],
  ['broker_human_approval_private', 'approval_needed'], ['broker_origin_mismatch', 'outside_scope'], ['broker_adoption_required', 'not_allowed'],
  ['person_in_control', 'not_allowed'], ['person_has_page', 'not_allowed'], ['session_leased', 'not_allowed'], ['lease_expired', 'not_allowed'],
  ['session_busy', 'not_allowed'], ['session_changed', 'not_allowed'], ['hosted_refused', 'not_allowed'], ['settings_person_only', 'not_allowed'],
  ['replay_disabled', 'not_allowed'], ['rate_limited', 'not_allowed'], ['popup_open', 'not_allowed'], ['task_scope', 'outside_scope'], ['outside_scope', 'outside_scope'],
]);
const FAILED = new Map([
  ['op_deadline', 'timed_out'], ['timeout', 'timed_out'], ['not_found', 'not_found'], ['phrase_not_found', 'not_found'], ['label_not_found', 'not_found'],
  ['broker_field_absent', 'not_found'], ['broker_entry_absent', 'not_found'], ['challenge', 'challenge'], ['walled', 'challenge'], ['blocked', 'challenge'],
  ['sign_in_failed', 'sign_in_failed'], ['identity_connect_timeout', 'timed_out'], ['broker_transfer_cancelled', 'cancelled'], ['browser_kernel_page_navigating', 'not_reached'],
]);
// The commands whose question a person can answer with a no: changes to an entry they saved.
const DECLINED_OPS = new Set(['brokerUpdateField', 'brokerProposeEntryTidy']);
const APPROVAL_OPS = { brokerPrivateFill: 'credential', brokerFill: 'credential', brokerTransferComplete: 'credential', signIn: 'credential', fillSecret: 'credential' };
// The engine's readings of what an act did to the page, where it saw something, as the record's word for what changed.
const SEEN_EFFECTS = { target_state: 'control', region_state: 'content', new_node: 'content' };
const ANSWERS = { approval_refused: 'no', approval_no_answer: 'no_answer', nobody_present: 'no_answer' };

// Members of a command that hold what is typed into the page.
const TYPED_MEMBERS = ['value', 'values', 'secret', 'text', 'key', 'keys', 'password', 'passphrase', 'passphraseWords', 'pin', 'code', 'recoveryCodes',
  'clientSecret', 'refreshToken', 'username', 'email', 'source', 'query', 'place', 'address', 'body', 'notes', 'changes'];
// The texts in a command's member: itself, or those inside a list or a table (a few levels, a bounded number).
const texts = (value, depth = 0) => (typeof value === 'string' ? [value]
  : depth < 3 && value !== null && typeof value === 'object' ? Object.values(value).flatMap(one => texts(one, depth + 1)) : []);

const folded = text => text.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const TYPED_REMEMBERED = 400;
const TYPED_MARK = '[typed]';
const nameOf = command => command?.phrase ?? command?.label;
const flat = reply => (reply?.result !== null && typeof reply?.result === 'object' ? reply.result : reply) ?? {};

// Whether a command is one the record keeps a row for at all.
export function historyKeeps(command) {
  const op = command?.op;
  if (typeof op !== 'string') return false;
  if (op === 'session') return SESSION_CHANGES.some(key => command[key] !== undefined);
  // A few commands look or act by what they carry: reading a setting or changing it (the engine writes it for `on`
  // and `off`, and reads it for any other word); asking what passkey is kept, or about the window a person is handed
  // (what either does with no action named), or using them; a connect that is asked not to send, which only looks.
  if (op === 'brokerConfirm') return command.mode === 'on' || command.mode === 'off';
  if (op === 'brokerPasskey' || op === 'handoff') return command.action !== undefined && command.action !== 'status';
  if (op === 'identityConnect') return command.submit !== false;
  const act = inner(command);
  return act === null ? !LOOKS.has(op) : !ACCOUNT_LOOKS.has(act);
}

// Whether, by what is known before it is pressed, an act is one that sends: by the engine's own rule for that.
export function historyWriteBefore(command) {
  if (actWriteVerdict(command, null).write === true) return true;
  return ['clickPhrase', 'press'].includes(command?.op) && typeof nameOf(command) === 'string' && moneyActName(nameOf(command)) === true;
}

// What a row says of the command itself: nothing that was typed.
function described(command) {
  const op = kindOf(command), named = typeof nameOf(command) === 'string' ? nameOf(command) : null;
  if (op === 'fill' || op === 'fillSecret' || op === 'select' || op === 'upload') return { name: null, fields: named === null ? [] : [named] };
  if (op === 'press') return { name: named ?? (typeof command.key === 'string' && NAMED_KEY.test(command.key) ? command.key : null), fields: [] };
  if (op === 'signIn') return { name: typeof command.login === 'string' ? command.login : null, fields: [] };
  return { name: named, fields: [] };
}

/**
 * What came of an act, in the record's words, from the reply as it is sent and the engine's reading of it.
 * Gives { result, reason, approval, write, changed }.
 */
export function historyOutcome(command, reply, { before = null, after = null, card = false } = {}) {
  const op = command.op, kind = kindOf(command), said = flat(reply), code = typeof said.code === 'string' ? said.code : typeof said.refused === 'string' ? said.refused : null;
  const facts = reply?.[Symbol.for('apc.actWrite')] ?? null;
  const write = historyWriteBefore(command) || (facts !== null && actWriteVerdict(command, facts).write === true);
  const changed = [];
  if (typeof before === 'string' && typeof after === 'string' && before !== after) {
    changed.push('address');
    try { if (new URL(before).origin + new URL(before).pathname !== new URL(after).origin + new URL(after).pathname) changed.push('page'); } catch { /* not two addresses */ }
  }
  // What a person was asked: a saved card (the host's own question, or a payment approval), else a saved login.
  const asked = card || said.approvalBy === 'host' || /payment/u.test(code ?? '') ? 'card' : APPROVAL_OPS[op] ?? (/^broker/u.test(op) ? 'credential' : null);
  // A person's yes, where the reply itself says there was one.
  const yes = said.ok !== false && said.approved === true && asked !== null ? { kind: asked, answer: 'yes' } : null;
  const out = (result, reason = null, approval = yes) => ({ result, reason, approval, write, changed });
  // Held: the engine did not send it again.
  if (code === 'write_outcome_unknown') return out('held', typeof nameOf(command) === 'string' && moneyActName(nameOf(command)) ? 'repeat_of_unconfirmed_purchase' : 'repeat_of_unconfirmed_write');
  // An act that was made, and that the site then answered with a rate limit: the engine marks the reply an error
  // and says what it read the limit from (`basis`); the page has the act all the same. A limit met before anything
  // is done has no such mark, and is a refusal.
  // (The mark is also put on a limit seen while nothing was pressed: there the act's own word says so.)
  if (said.refused === 'rate_limited' && said.basis !== undefined && !NOT_MADE.some(word => said[word] === false)) return out('unclear', 'page_refused');
  // Refused: the engine's no, or a person's.
  if (REFUSED.has(code)) {
    // (Asked and still waiting says which step comes next, or that it is pending. "Not approved" is a person's no
    // only for a change to a saved entry, which its person can decline; a held card or login has no way to be refused
    // that the engine hears of, so there it is a question that ended with no yes.)
    const reason = code === 'broker_relay_required' && (said.next === 'brokerTransferComplete' || said.status === 'pending') ? 'approval_needed'
      : code === 'broker_approval_denied' && !DECLINED_OPS.has(op) ? 'approval_no_answer' : REFUSED.get(code);
    return out('refused', reason, asked !== null && ANSWERS[reason] ? { kind: asked, answer: ANSWERS[reason] } : null);
  }
  if (op === 'finish') {
    if (said.ok === false) return out('failed', FAILED.get(code) ?? null);
    return said.taskVerified === false ? out('unclear', 'not_verified') : out('confirmed');
  }
  // A sign-in says for itself what came of it, in the engine's own word. Only "signed in" is one: a password the
  // page rejected failed, fields filled and not sent are done as asked, and a sign-in that stopped at a code, a
  // choice, a passkey or a person, or that the engine could not read, is not known to have signed anyone in.
  if (op === 'signIn' && said.ok !== false) {
    if (said.repeated === true || said.replayed === true) return out('done');
    if (said.state === 'signed_in') { changed.push('signed_in'); return out('confirmed'); }
    if (said.state === 'rejected') return out('failed', 'sign_in_failed');
    if (said.state === 'filled') { changed.push('field'); return out('done'); }
    return out('unclear', 'not_verified');
  }
  // (One that ran out of time after it began may have typed what it had: it is not known to have failed.)
  if (op === 'signIn' && FAILED.get(code) === 'timed_out' && !notBegun(said)) return out('unclear', 'timed_out');
  // An account sign-in says it with `authenticated`. Only true is a sign-in: a connect that was asked not to send, a
  // step that waits for a code or a person, and a page the engine does not know are not.
  if (ACCOUNT_SIGN_INS.has(op)) {
    if (said.repeated === true || said.replayed === true) return out('done');
    // (The engine's `authentication: 'failed'` says "not verified": it is given while a code is only waited for.)
    if ([code, said.pendingAction, said.stepKind].includes('password_rejected')) return out('failed', 'sign_in_failed');
    if (said.ok !== false) {
      if (said.authenticated === true) { changed.push('signed_in'); return out('confirmed'); }
      return out('unclear', 'not_verified');
    }
    // (One that ran out of time after it began may have sent what it had: it is not known to have failed.)
    if (FAILED.get(code) === 'timed_out' && !notBegun(said)) return out('unclear', 'timed_out');
  }
  // A file fetched is there only where the engine says it saved one, or answers the path and the bytes it wrote.
  // Received and held, or still coming, is not a saved file.
  if (kind === 'download' && said.ok !== false) {
    const saved = said.saved ?? said.download?.saved;
    if (saved === true || (saved === undefined && typeof said.path === 'string' && Number.isFinite(said.bytes))) { changed.push('file'); return out('confirmed'); }
    return out('unclear', 'not_verified');
  }
  // A file given to a page: attached is the engine's word that the page has it. Only handed over is not known to
  // have arrived. (Where the engine says neither, its reply is an error, and that is read below like any other.)
  if (kind === 'upload' && said.ok !== false) {
    if (said.attached === true) { changed.push('file'); return out('confirmed'); }
    return out('unclear', 'no_confirmation_seen');
  }
  // What the reply's own member says of the command, where it has one.
  if (command.op === 'clickPhrase' && command.download !== undefined && said.ok !== false
    && (said.download?.received === false || said.download?.saved === false)) return out('unclear', 'not_verified');
  const own = said.ok !== false && Object.hasOwn(SAID, kind) ? SAID[kind](said, command) : null;
  if (own !== null) return out(own[0], own[1]);
  // What the engine itself reads of the act (the same reading its journal takes).
  const witness = { inputDelivered: reply?.[Symbol.for('apc.inputDelivered')], ...(op === 'check' ? { askedChecked: command.checked !== false } : {}),
    ...(op === 'navigate' ? { landedAsAsked: journalNavigationMatch(command.url, said.page?.url) } : {}) };
  let reading = null;
  try { reading = journalActOutcome(op, said, witness, command); } catch { reading = null; }
  // A write the engine marked as of unknown outcome.
  const evidence = said.writeEvidence;
  if (evidence && typeof evidence === 'object' && evidence.outcome === 'unknown' && evidence.delivery !== 'withheld') return out('unclear', 'no_confirmation_seen');
  if (reading === 'state') { if (op === 'fill' || op === 'check') changed.push('field'); return out('confirmed'); }
  // An act that is no write, and that the engine saw the page change for (its own reading of the act's effect).
  const effect = SEEN_EFFECTS[said.effect?.reading] ?? (said.changed === true || (typeof said.appeared === 'string' && said.appeared !== '') ? 'content' : null);
  if (!write && said.ok === true && effect !== null && reading !== 'notSent' && reading !== 'wrongDestination') { changed.push(effect); return out('confirmed'); }
  if (reading === 'notSent') return out('failed', FAILED.get(code) ?? null);
  if (reading === 'wrongDestination') return out('failed', 'not_reached');
  // Not carried out, as far as the engine knows. A write whose input may have reached the page is not known to have
  // failed, and neither is an act the engine's own word says was made.
  // (The engine's word that a command was not begun stands over a write's doubt.)
  if (said.ok === false) {
    const why = FAILED.get(code) ?? (said.blocked || said.walled ? 'challenge' : null);
    if (notBegun(said)) return out('failed', why);
    if (write && reading === 'unknown' && witness.inputDelivered !== false) return out('unclear', FAILED.get(code) ?? 'no_confirmation_seen');
    if (made(said, code, kind)) return out('unclear', FAILED.get(code) ?? 'no_confirmation_seen');
    return out('failed', why);
  }
  // Carried out, and nothing the engine reads confirms it. For a write that is unclear; for anything else it is done.
  const unconfirmed = said.unconfirmed === true || said.acted === 'unconfirmed' || reading === 'unknown';
  return write && unconfirmed ? out('unclear', 'no_confirmation_seen') : out('done');
}

/**
 * createHistoryRecord({ dir, session: { id, label }, agent, scrub, enabled, clock })
 *   agent, enabled   functions asked when a row is made: what the caller declared of itself (or null), and whether
 *                    history is on (asked again at most every fifteen seconds). With history off nothing is opened
 *                    and nothing is written.
 *   keepDays         a function: for how many days history is kept. A little after the session's file is opened, files
 *                    older than that are removed (src/apc-history.mjs, pruneHistory), off the session's own path.
 */
export function createHistoryRecord({ dir, session, agent = () => null, scrub: callerScrub, enabled = () => true, keepDays = null, clock = Date.now, pruneAfterMs = 30_000, askEveryMs = 15_000 } = {}) {
  let writer = null, acts = 0, tasks = 0, pending = null, isOn = false, askedAt = null, lost = 0, lostSince = null, ended = false, activeCommand = null;
  const deliveredTransfers = new Set(), completionTransfers = new Set(), completedRequests = new Set();
  // Whose command each waiting transfer came from: the fill after the person's yes is that caller's act.
  const transferCallers = new Map();
  // What was typed in this session, kept in memory only: a page can repeat it in a control's name or an address, and
  // a later row must not carry it there. The caller's scrub runs first; without one, no text is kept at all.
  const typed = new Set();
  const note = command => {
    for (const key of TYPED_MEMBERS) {
      for (const value of texts(command?.[key]).slice(0, 64)) {
        // (A few letters are a word of the page as much as something typed; three digits are a card's code.)
        if ((key === 'key' && NAMED_KEY.test(value)) || value.length < (/^[0-9]+$/u.test(value) ? 3 : 4)) continue;
        typed.add(value);
        if (typed.size > TYPED_REMEMBERED) typed.delete(typed.values().next().value);
      }
    }
    // Inside the steps of an account sign-in: what a fill types (a code, for one). Never a selector, and not a
    // reference to a saved entry, which is no text anybody typed.
    for (const step of Array.isArray(command?.steps) ? command.steps.slice(0, 64) : []) {
      const text = step?.fill?.value;
      if (typeof text !== 'string' || /^broker(?:-oauth)?:\/\//u.test(text) || text.length < (/^[0-9]+$/u.test(text) ? 3 : 4)) continue;
      typed.add(text);
      if (typed.size > TYPED_REMEMBERED) typed.delete(typed.values().next().value);
    }
  };

  // What was typed is looked for as it was typed, and also in the forms a page gives it: other case, and with its
  // spaces and marks written another way (an address writes "blue widgets" as blue-widgets or blue+widgets).
  const scrub = typeof callerScrub !== 'function' ? undefined : text => {
    let out = callerScrub(text);
    if (typeof out !== 'string') return out;
    const longestFirst = (a, b) => b.length - a.length;
    for (const value of [...typed].sort(longestFirst)) {
      if (/^[0-9]{3}$/u.test(value)) { out = out.replace(new RegExp(`(?<![0-9])${value}(?![0-9])`, 'gu'), TYPED_MARK); continue; }
      if (out.includes(value)) out = out.split(value).join(TYPED_MARK);
      const plain = folded(value);
      if (plain.length >= 4 && folded(out).includes(plain)) out = TYPED_MARK;
    }
    return out;
  };
  const on = () => {
    const now = Date.now();
    if (askedAt === null || now - askedAt >= askEveryMs || now < askedAt) {
      askedAt = now;
      const was = isOn;
      try { isOn = enabled() === true; } catch { isOn = false; }
      // Turned off, or on again, while this session's file is open: the file says so. Rows that stop are then not
      // read as a session that did nothing, whoever changed the setting and however.
      if (was !== isOn && writer !== null && !ended) {
        try { writer.append({ action: 'setting.changed', phase: 'single', setting: 'engine.history.enabled', value: isOn, result: 'done', changed: ['setting'] }); } catch { /* never into the session */ }
      }
    }
    return isOn;
  };
  // The file is opened with the first row there is to write; its second row says the session opened.
  const ready = command => {
    if (!on()) return false;
    if (writer === null) {
      let who = null;
      try { who = agent(command); } catch { who = null; }
      // (`dir` may be a function: where the folder is can itself fail to be read, and that is a row not saved.)
      const folder = typeof dir === 'function' ? dir() : dir;
      writer = openHistory({ dir: folder, session, agent: who, scrub, clock });
      if (lost > 0) { writer.append({ action: 'history.gap', phase: 'single', missed: lost, since: lostSince }); lost = 0; lostSince = null; }
      writer.append({ action: 'session.opened', phase: 'single', agent: null });
      if (typeof keepDays === 'function') {
        const timer = setTimeout(() => { try { pruneHistory({ dir: folder, keepDays: keepDays() }); } catch { /* never into the session */ } }, pruneAfterMs);
        timer.unref?.();
      }
    }
    return true;
  };
  const put = input => {
    // (The session's close is the last row of its record: what comes after is neither written nor counted as lost.)
    if (ended) return null;
    try {
      const command = activeCommand ?? input;
      if (!ready(command)) return null;
      const who = Object.hasOwn(input, 'agent') ? input.agent ?? null : agent(command) ?? null;
      return writer.append({ ...input, ...(who === null ? { agent: null } : { agent: who }), task: tasks > 0 ? `t${tasks}` : null });
    } catch {
      // The record could not even be opened: counted, and told of like any row that was not saved.
      lost += 1; lostSince ??= clock();
      return null;
    }
  };
  // A setting an agent changed: one row for each, named as the engine's reply names it, with its value where that is a
  // number or yes/no. A change the engine refused because only a person makes it: one row, refused. Looking at the
  // settings changes nothing and so leaves nothing, and neither does a change that names no setting the engine knows
  // (its name is typed text).
  const settings = (command, reply) => {
    const row = more => put({ action: 'setting.changed', phase: 'single', ...more });
    if (reply?.ok === true) {
      for (const one of Array.isArray(reply.changed) ? reply.changed : []) {
        if (typeof one?.key === 'string' && SETTING_NAME.test(one.key)) row({ setting: one.key, value: command.set?.[one.key], result: 'done', changed: ['setting'] });
      }
      return;
    }
    const named = typeof reply?.key === 'string' ? reply.key : null;
    if (named === null || !SETTING_NAME.test(named)) return;
    if (reply.code === 'settings_person_only' || (reply.code === 'settings_unknown' && UNLISTED_PERSON_SETTINGS.has(named))) row({ setting: named, result: 'refused', reason: 'not_allowed' });
  };
  return {
    // The session serves. (Called or not, the file begins the same way with the first row.)
    opened() { try { ready(); } catch { /* never into the session */ } },
    /** Before an act is carried out. For a write, its `started` row, in the file when this returns: true if it is. */
    before(sent, address) {
      try {
        const command = inWindow(sent);
        activeCommand = command;
        pending = null;
        note(command);
        if (!historyKeeps(command)) return false;
        // (A task begins where the caller states one.)
        if (typeof command.task === 'string' && command.task.trim() !== '') tasks += 1;
        if (elsewhere(command)) address = placeOf(command, {});
        if (command.op === 'brokerTransferComplete' && typeof command.transferId === 'string' && deliveredTransfers.has(command.transferId)) return false;
        if ((command.op === 'signIn' || ACCOUNT_SIGN_INS.has(command.op)) && typeof command.requestId === 'string'
          && completedRequests.has(command.requestId)) return false;
        pending = { op: command.op, name: nameOf(command) ?? null, agent: agent(command) ?? null, address: typeof address === 'string' ? address : null,
          transferId: command.op === 'brokerTransferComplete' && typeof command.transferId === 'string' ? command.transferId : null, act: null };
        if (!historyWriteBefore(command) || !on()) return false;
        const act = `a${acts += 1}`;
        const saved = put({ action: actionOf(command), phase: 'started', act, address, write: true, ...described(command) });
        if (saved?.ok !== true) return false;
        pending.act = act;
        return true;
      } catch { return false; }
    },
    /** When the reply is ready. `addresses` are the page's address before and after, where the session has them. */
    after(sent, reply, { before = null, after = null, card = false } = {}) {
      try {
        const command = inWindow(sent);
        activeCommand = command;
        note(command);
        if (command?.op === 'settings') { settings(command, reply); return; }
        if (!historyKeeps(command)) return;
        const waitingTransfer = flat(reply).transferId;
        if (typeof waitingTransfer === 'string' && !transferCallers.has(waitingTransfer)) transferCallers.set(waitingTransfer, agent(command) ?? null);
        // A repeated completion receipt is informational: the original delivery already has the row.
        if (command.op === 'brokerTransferComplete' && flat(reply).repeated === true) return;
        if (flat(reply).repeated === true && (command.op === 'signIn' || ACCOUNT_SIGN_INS.has(command.op))) return;
        if ((command.op === 'signIn' || ACCOUNT_SIGN_INS.has(command.op)) && typeof command.requestId === 'string' && flat(reply).repeated !== true) {
          const said = flat(reply);
          const waiting = ['code_needed', 'choose_method', 'passkey', 'person_needed', 'waiting', 'mfa'].some(word => [said.state, said.stepKind, said.pendingAction].includes(word));
          if (!waiting && (said.authenticated === true || ['signed_in', 'rejected', 'filled'].includes(said.state))) {
            completedRequests.add(command.requestId);
          }
        }
        if (command.op === 'brokerTransferComplete') {
          const transferId = typeof command.transferId === 'string' ? command.transferId : null;
          const pendingCode = ['broker_relay_required', 'broker_approval_pending', 'broker_payment_approval_pending'].includes(flat(reply).code);
          if (transferId !== null && !pendingCode && flat(reply).ok === true && flat(reply).filled === true) {
            completionTransfers.add(transferId);
            if (deliveredTransfers.has(transferId)) return;
          }
        }
        // The act that was begun last, if this is its reply (one act runs at a time; a look's reply may come between).
        const begun = pending !== null && pending.op === command.op && pending.name === (nameOf(command) ?? null) ? pending : null;
        if (begun !== null) pending = null;
        before ??= begun?.address ?? null;
        // (A script's reply carries the script's own answer where the others carry their members: the page stands beside it.)
        const away = elsewhere(command, flat(reply));
        if (away) { before = null; after = placeOf(command, flat(reply)) ?? placeOf(command, reply ?? {}); }
        const outcome = historyOutcome(command, reply, { before, after, card });
        const address = away ? after : after ?? before ?? (typeof command.url === 'string' ? command.url : null);
        if (begun !== null && begun.act !== null) { put({ action: actionOf(command), phase: 'ended', act: begun.act, address, ...described(command), ...outcome, write: true }); return; }
        put({ action: actionOf(command), phase: 'single', act: outcome.write ? `a${acts += 1}` : null, address, ...described(command), ...outcome });
      } catch { /* never into the session */ } finally { activeCommand = null; }
    },
    /**
     * What came of a question the engine put to a person, at the moment it is known: 'yes', 'no', 'no_answer' (the
     * wait ended with none) or 'nobody' (there was no one to ask). `kind` is 'card' or 'credential'.
     */
    approval(kind, answer, address = null) {
      if (!HISTORY_APPROVALS.includes(kind) || !['yes', 'no', 'no_answer', 'nobody'].includes(answer)) return;
      put({ action: `approval.${kind}`, phase: 'single', address, agent: null, result: answer === 'yes' ? 'confirmed' : 'refused',
        reason: answer === 'yes' ? null : answer === 'no' ? 'approval_refused' : answer === 'nobody' ? 'nobody_present' : 'approval_no_answer',
        approval: { kind, answer: answer === 'yes' ? 'yes' : answer === 'no' ? 'no' : 'no_answer' } });
    },
    /** A held transfer delivered after approval gets its own durable row even when no completion command follows it. */
    delivered(address = null, transferId = null) {
      if (typeof transferId === 'string') {
        deliveredTransfers.add(transferId);
        if (pending?.op === 'brokerTransferComplete' && pending.transferId === transferId && pending.act !== null) {
          const act = pending.act, caller = pending.agent; pending = null;
          put({ action: 'brokerTransferComplete', phase: 'ended', act, address, name: null, agent: caller, fields: [], result: 'confirmed', reason: null,
            approval: null, write: true, changed: ['field'] });
          return;
        }
        if (completionTransfers.has(transferId)) return;
      }
      put({ action: 'brokerTransferComplete', phase: 'single', act: `a${acts += 1}`, address,
        name: null, agent: transferCallers.get(transferId) ?? null, fields: [], result: 'confirmed', reason: null, approval: null, write: true, changed: ['field'] });
    },
    /** The session ends. */
    closed(reason = 'session_closed') {
      if (ended) return;
      if (writer !== null) { put({ action: 'session.closed', phase: 'single', reason, agent: null }); writer.close(); }
      ended = true;
    },
    /** { missed, since } while rows could not be saved, else null. */
    unsaved() {
      try {
        const waiting = writer?.unsaved() ?? null;
        if (lost === 0) return waiting;
        return { missed: lost + (waiting?.missed ?? 0), since: new Date(lostSince).toISOString() };
      } catch { return null; }
    },
    get file() { return writer?.file ?? null; },
  };
}
