// Person-facing History vocabulary shared by the CLI, terminal and web screens.
// JSONL keeps the raw action/result words; these projections are only for people.
// Each recorded act as [what is said when it was carried out, the same with "to"/"Did not" before it, what it was
// done to where the row names nothing]. Without the third, the words stand by themselves and a name follows a colon.
// tests/history-c8.test.mjs holds this list against the record's own: an act without words here fails it.
const PRESS = ['Pressed', 'press', 'the control'], FILL = ['Filled in', 'fill in', 'the requested fields'];
export const HISTORY_ACTION_WORDS = Object.freeze({
  // a page
  clickPhrase: PRESS, click: PRESS, press: ['Pressed a key', 'press a key'], fill: FILL, fillSecret: FILL,
  select: ['Selected', 'select', 'an option'], download: ['Downloaded', 'download', 'a file'], drag: ['Dragged', 'drag', 'something on the page'],
  submit: ['Sent the form', 'send the form'], check: ['Set an option', 'set an option'], upload: ['Uploaded a file', 'upload a file'],
  back: ['Went back a page', 'go back a page'], forward: ['Went forward a page', 'go forward a page'], advance: ['Went to the next step', 'go to the next step'],
  search: ['Searched the site', 'search the site'], refine: ['Set the filters', 'set the filters'], explore: ['Tried the controls on the page', 'try the controls on the page'],
  dismiss: ['Closed what covered the page', 'close what covered the page'], dismissConsent: ['Answered the cookie banner', 'answer the cookie banner'],
  closePopup: ['Closed a pop-up window', 'close a pop-up window'], eval: ['Ran code on the page', 'run code on the page'],
  dispatch: ['Carried out a step on the page', 'carry out a step on the page'], runFlow: ['Ran a series of steps', 'run a series of steps'],
  challengeResolve: ['Answered a check on the page', 'answer a check on the page'], holdChallenge: ['Answered a press-and-hold check', 'answer a press-and-hold check'],
  finish: ['Finished the task', 'finish the task'], handoff: ['Updated the window handover', 'update the window handover'],
  primeOrigin: ['Visited the site first', 'visit the site first'], clearCookies: ['Cleared cookies', 'clear cookies'],
  site: ['Ran a mapped-site operation', 'run a mapped-site operation'], 'site.run': ['Ran a mapped-site operation', 'run a mapped-site operation'], 'site.signIn': ['Signed in to a mapped site', 'sign in to a mapped site'],
  siteAdopt: ['Passed the sign-in to a mapped site', 'pass the sign-in to a mapped site'], siteClearData: ['Cleared stored site data', 'clear stored site data'],
  // an account's own window
  claim: ['Started using an account tab', 'start using an account tab'], close: ['Closed an account tab', 'close an account tab'],
  identityPage: ["Acted in the account's window", "act in the account's window"], identityTab: ["Acted in the account's window", "act in the account's window"],
  identityNavigate: ["Opened a page in the account's window", "open a page in the account's window"], identityClose: ["Closed the account's window", "close the account's window"],
  identitySetup: ['Set up an account', 'set up an account'], identityForget: ['Removed the account from APC', 'remove the account from APC'],
  identityShutdown: ['Shut down the account browsers', 'shut down the account browsers'], identityPin: ['Changed account idle pin', 'change the account idle pin'], identityRespondChallenge: ['Answered a sign-in check', 'answer a sign-in check'],
  // the vault
  brokerAttach: ['Connected a vault', 'connect a vault'], brokerUnlock: ['Unlocked the vault', 'unlock the vault'], brokerLock: ['Locked the vault', 'lock the vault'],
  brokerCreateEntry: ['Created a vault entry', 'create a vault entry'], brokerUpdateEntry: ['Changed a vault entry', 'change a vault entry'], brokerRemoveEntry: ['Removed a vault entry', 'remove a vault entry'],
  brokerAddField: ['Added a vault field', 'add a vault field'], brokerUpdateField: ['Changed a vault field', 'change a vault field'], brokerSaveAddress: ['Saved contact details', 'save contact details'],
  brokerProposeEntryTidy: ['Proposed changes to a saved login', 'propose changes to a saved login'], brokerMarkVerified: ['Marked a login as working', 'mark a login as working'],
  brokerSignup: ['Prepared a new login', 'prepare a new login'], brokerCompleteSignup: ['Saved the new login', 'save the new login'], brokerOAuthSetup: ['Set up an account', 'set up an account'],
  brokerFill: ['Filled in saved details', 'fill in saved details'], brokerPersonalFill: ['Filled in personal details', 'fill in personal details'], brokerPrivateFill: ['Filled in a saved value', 'fill in a saved value'],
  brokerPrivateCopy: ['Took a private value from the page', 'take a private value from the page'], brokerPrivatePaste: ['Pasted a private value', 'paste a private value'],
  brokerPrivateStore: ['Saved a private value in the vault', 'save a private value in the vault'], brokerImportWrite: ['Imported passwords into the vault', 'import passwords into the vault'], brokerTransferComplete: ['Completed a transfer', 'complete a transfer'],
  brokerConfirm: ['Changed the transfer approval setting', 'change the transfer approval setting'], brokerPasskey: ['Worked with a passkey', 'work with a passkey'],
});
const EVENT_WORDS = Object.freeze({
  'session.opened': 'Session started', 'session.closed': 'Session ended',
  'history.gap': 'Some actions were not recorded', 'history.opened': 'History opened', 'history.removed': 'Older history records removed',
});
const SIGN_INS = new Set(['signIn', 'identityLogin', 'identityConnect', 'brokerHeadlessLogin']);
const OPENS = new Set(['navigate', 'open']);
export const historyActionHasWords = action => {
  const act = text(action).replace(/^identity(?:Page|Tab)\./u, '');
  return Object.hasOwn(HISTORY_ACTION_WORDS, act) || SIGN_INS.has(act) || OPENS.has(act);
};
export const HISTORY_REASON_WORDS = Object.freeze({
  repeat_of_unconfirmed_purchase: 'The same purchase was pressed a moment before and its result was not known.',
  repeat_of_unconfirmed_write: 'The same change was attempted a moment before and its result was not known.',
  approval_refused: 'The person refused this action.', approval_needed: 'A person still needs to approve this action.',
  approval_no_answer: 'No answer was received from the person.', nobody_present: 'No person was available to answer.',
  no_confirmation_seen: 'No confirmation was seen.', awaiting_result: 'The result has not arrived yet.',
  not_verified: 'The result could not be verified.', timed_out: 'The action took too long to finish.',
  not_allowed: 'This action was not allowed.', outside_scope: 'This action was outside the allowed scope.',
  not_found: 'The requested item was not found.', not_reached: 'The requested page was not reached.',
  page_refused: 'The page refused this action.', sign_in_failed: 'Signing in did not work.',
  challenge: 'The site showed a robot or security check.', card_not_allowed: 'This card was not allowed here.', credential_not_allowed: 'This login was not allowed here.',
  session_closed: 'The session ended first.', idle: 'The session ended because it was idle.', cancelled: 'It was cancelled.', engine_error: 'The engine had an error.',
});
export const HISTORY_RESULT_WORDS = Object.freeze({
  confirmed: 'Worked', done: 'Done', unclear: 'Could not be confirmed', failed: 'Did not work',
  refused: 'Refused', held: 'Stopped before it happened',
});
// What the check of a record's file found. Never more than that: a file nobody is seen to have edited is not proved genuine.
export const HISTORY_RECORD_WORDS = Object.freeze({ whole: 'no edits found', edited: 'edited after it was written', unfinished: 'the end is missing or cut off', missing: 'a file is missing' });
export const historyRecordWords = state => HISTORY_RECORD_WORDS[state] ?? 'not known';
const text = value => String(value ?? '').replace(/[\x00-\x1f\x7f]/gu, ' ').trim();
const host = value => { try { return new URL(value).host || 'the site'; } catch { return text(value) || 'the site'; } };

// A row says no more than its result does: only an act that was carried out is said as done. One that was stopped was
// not done, one that failed was tried (it may have been made before it failed), one without a result was only begun.
const said = (result, [did, act]) => (result === 'held' || result === 'refused' ? `Did not ${act}` : result === 'failed' ? `Tried to ${act}`
  : result == null || result === '' ? `Started to ${act}` : did);

export function historyActionWords(row) {
  const action = text(row?.action), name = text(row?.name), result = row?.result;
  if (Object.hasOwn(EVENT_WORDS, action)) return EVENT_WORDS[action];
  if (action === 'approval.card' || action === 'approval.credential') {
    const kind = action.endsWith('.card') ? 'card' : 'login';
    return result === 'confirmed' ? `Person approved the ${kind}` : `Person did not approve the ${kind}`;
  }
  if (action === 'setting.changed') {
    const setting = text(row?.setting) || 'a setting';
    const value = row?.value === true ? ' to on' : row?.value === false ? ' to off' : row?.value == null ? '' : ` to ${text(row.value)}`;
    return `${said(result, ['Changed', 'change'])} ${setting}${value}`;
  }
  // In an account's own window the act follows the dot; it is the same act there.
  const act = action.replace(/^identity(?:Page|Tab)\./u, '');
  if (SIGN_INS.has(act)) {
    if (result === 'unclear') return 'Sign-in could not be confirmed';
    return said(result === 'done' ? 'failed' : result, [act !== 'signIn' ? 'Signed in to the account' : name ? `Signed in with ${name}` : 'Signed in to the site', 'sign in']);
  }
  // The row's site is where the page ended up, which is only the page asked for when it was reached.
  if (OPENS.has(act)) return said(result, [`Opened ${host(row?.site)}`, 'open the page']);
  if (act === 'site.run' || act === 'site.signIn') {
    const operation = text(row?.name), target = host(row?.site);
    const isSignIn = act === 'site.signIn';
    if (result === 'unclear') return isSignIn ? `Could not confirm sign in to ${target}` : `Could not confirm ${operation || 'the mapped-site operation'} on ${target}`;
    return said(result, [isSignIn ? `Signed in to ${target}` : `Ran ${operation || 'the mapped-site operation'} on ${target}`,
      isSignIn ? `sign in to ${target}` : `run ${operation || 'the mapped-site operation'} on ${target}`]);
  }
  const words = Object.hasOwn(HISTORY_ACTION_WORDS, act) ? HISTORY_ACTION_WORDS[act] : null;
  if (words === null) return name ? `Action on ${name}` : 'Action recorded';
  const on = name || (Array.isArray(row?.fields) ? row.fields.map(text).filter(Boolean).join(', ') : '');
  return words[2] !== undefined ? `${said(result, words)} ${on || words[2]}` : `${said(result, words)}${on ? `: ${on}` : ''}`;
}

export const historyAgentWords = row => {
  if (!row?.agent) return '';
  const name = text(row.agent.name), model = text(row.agent.model);
  const declared = [name, model].filter(Boolean).join(', ');
  return declared ? `${declared}, as it named itself` : '';
};
export const historyResultCode = result => result == null || result === '' ? 'none' : text(result);
export function historyResultWords(result) {
  if (result == null || result === '') return 'No result recorded';
  return HISTORY_RESULT_WORDS[result] ?? 'No result recorded';
}
export function historyReasonWords(row) {
  if (!row?.reason || (row.action === 'session.closed' && row.reason === 'session_closed')) return ''; // a session's end is not its own reason
  return HISTORY_REASON_WORDS[row.reason] ?? 'The reason was not explained.';
}
export const historyIsSessionBoundary = row => row?.action === 'session.opened' || row?.action === 'session.closed';
const historyWarningTime = value => {
  const at = Date.parse(value);
  return Number.isFinite(at) ? new Date(at).toLocaleString('en-US') : 'an unknown time';
};
export function historyRecordWarnings(record) {
  const warnings = (record?.files ?? []).filter(file => file?.state !== 'whole' && Number(file?.untrusted) > 0).map(file => {
    const count = `${file.untrusted} line${file.untrusted === 1 ? '' : 's'}`;
    const session = file.session ? ` in session ${text(file.session)}` : '';
    const from = file.from ? ` from ${historyWarningTime(file.from)}` : '';
    return `${count} could not be trusted${session}${from} (${text(file.file) || 'unnamed file'}).`;
  });
  warnings.push(...(record?.gaps ?? []).map(gap => `Some actions were not recorded: ${text(gap.file) || 'a history file'} is missing.`));
  return warnings;
}
