// Value-free display projections. Do not forward commands, errors, field values,
// broker references, procedure targets or page text into this surface.
export const settingWords = Object.freeze({
  'engine.idleTimeoutMs': 'idle limit', 'engine.closeAfterMs': 'session lifetime',
  'engine.sites': 'site session rules', 'engine.keepAwake': 'keep signed-in sessions awake', 'engine.keepAwakeExcept': 'keep-awake site exceptions', 'engine.signIn.person': 'sign-in route',
  'engine.challenge.person': 'verification consent', 'engine.handoff': 'local handoff window',
  'engine.challenge': 'verification help', 'engine.challenge.enabled': 'verification help',
  'engine.challenge.methods': 'verification help methods', 'engine.challenge.window': 'verification window consent',
  'engine.agentModel': 'declared model', 'engine.taskDone.items': 'task report detail',
  'engine.siteKnowledge.remember': 'site knowledge remembering', 'engine.siteKnowledge.use': 'site knowledge use',
  'replay.mode': 'replay preference', siteAccounts: 'remembered account choices',
});
const actions = Object.freeze({ navigate: 'Opened page', click: 'Clicked', clickPhrase: 'Clicked',
  fill: 'Filled fields', fillSecret: 'Filled a secret', press: 'Pressed a key', submit: 'Submitted',
  read: 'Read page', describe: 'Inspected page', extract: 'Extracted data', scan: 'Scanned page',
  find: 'Found a target', scroll: 'Scrolled', hover: 'Hovered', drag: 'Dragged', eval: 'Ran page code',
  waitFor: 'Waited for a condition', dismiss: 'Dismissed an overlay', dismissConsent: 'Dismissed consent',
  start: 'Started a flow', advance: 'Advanced a flow', readDocument: 'Read a document', finish: 'Finished', refine: 'Refined results',
  replay: 'Replayed a procedure', record: 'Recorded a procedure', close: 'Closed session',
  'session.idleClose': 'Closed for being idle', 'session.deadlineClose': 'Closed at its close time',
  check: 'Checked a condition', back: 'Went back', forward: 'Went forward', reload: 'Reloaded page',
  search: 'Searched', observe: 'Observed page', verify: 'Verified a result', runFlow: 'Ran a flow',
  dispatch: 'Dispatched fields', settle: 'Waited for page', screenshot: 'Captured screenshot',
  upload: 'Uploaded a file', download: 'Downloaded a file', readData: 'Read site data', network: 'Read network activity',
  responses: 'Read responses', document: 'Read document', embeddedState: 'Read embedded state', frameworkState: 'Read application state',
  localStorage: 'Read local storage', ariaRegion: 'Inspected page region', firefoxRead: 'Read in Firefox',
  primeOrigin: 'Prepared site', holdChallenge: 'Waited for verification', challengeResolve: 'Checked verification',
  clearCookies: 'Cleared cookies', handoff: 'Used local handoff', recipe: 'Used a recorded procedure',
  brokerAttach: 'Attached a vault', brokerUnlock: 'Unlocked vault', brokerLock: 'Locked vault',
  brokerSignup: 'Started sign-up', brokerCompleteSignup: 'Completed sign-up', brokerRemoveEntry: 'Removed saved entry',
  brokerPersonalRef: 'Prepared personal data', brokerPersonalFill: 'Filled personal data', brokerFill: 'Filled saved credentials', signIn: 'Signed in with a saved login',
  brokerTransferOpen: 'Opened secret transfer', brokerTransferClose: 'Closed secret transfer', brokerTransferRelease: 'Released secret transfer',
  brokerPrivateDiscover: 'Located private data', brokerPrivateCopy: 'Copied private data', brokerPrivatePaste: 'Pasted private data',
  brokerPrivateFill: 'Filled private data', brokerPrivateStore: 'Stored private data', brokerTransferComplete: 'Completed secret transfer',
  brokerUpdateEntry: 'Updated saved entry', brokerUpdateField: 'Updated saved field', brokerByTitle: 'Looked up saved entry',
  brokerConfirm: 'Confirmed transfer mode', brokerOAuthSetup: 'Set up account connection', brokerOAuthRef: 'Prepared account credential',
  brokerMarkVerified: 'Marked sign-in verified', brokerHeadlessLogin: 'Signed in', brokerList: 'Listed saved entries',
  brokerFind: 'Found saved entry', brokerPasskey: 'Used passkey', brokerCreateEntry: 'Created saved entry', brokerSaveAddress: 'Saved address', brokerProposeEntryTidy: 'Proposed saved entry change', brokerAddField: 'Added saved field',
  identitySetup: 'Set up account', identityRead: 'Read account page', identityLogin: 'Signed in to account', identityConnect: 'Connected account',
  identityRespondChallenge: 'Answered verification', identityObserve: 'Observed account page', identityPage: 'Acted on account page',
  identityNavigate: 'Opened account page', identityClose: 'Closed account page', identityForget: 'Forgot account connection', identityPin: 'Changed account idle pin', identityShutdown: 'Closed account browser',
  challenge: 'Handled verification', signIn: 'Signed in', signOut: 'Signed out',
  // PASSKEYCAPTURE0108 (B8)
  'passkey.added': 'Added a passkey',
});
export const isSessionAction = op => Object.hasOwn(actions, op);
const count = n => Number.isSafeInteger(n) && n >= 0 ? n : 0;
export function finishActivitySummary(response) {
  const rows = Array.isArray(response?.checked?.rows) ? response.checked.rows : [];
  const proven = Number.isSafeInteger(response?.checked?.shown) ? count(response.checked.shown) : rows.filter(row => row?.status === 'shown').length;
  const total = Math.max(rows.length, count(response?.checked?.total) + count(response?.checked?.unchecked));
  const certified = response?.ok === true && response?.bounded !== true && response?.from !== 'page' &&
    ['VERIFIED-DONE (against the task)', 'VERIFIED-DONE (against your contract)'].includes(response?.taskDone?.status);
  return { outcome: certified ? 'certified' : 'not-certified', proven, total };
}
export function projectSessionActivity(events, changes = [], session) {
  const projected = [], finishes = new Map();
  let pendingFinish = null;
  for (const row of events) {
    if (row.op === 'finish') pendingFinish = row;
    if (row.op === 'finish.activity' && pendingFinish) { finishes.set(pendingFinish, row.finishSummary); pendingFinish = null; }
  }
  for (const row of events) {
    if (row.op === 'settings.agentSet') continue; // merged from the durable agent log below
    const action = actions[row.op]; if (!action) continue;
    let site = '—'; try { const url = new URL(row.page?.origin); if (/^https?:$/u.test(url.protocol)) site = url.host; } catch {}
    if (row.op === 'challengeResolve' && row.ok === true) {
      // Older journals recorded only command success, not the site's verdict.
      const outcome = row.resolved === true ? 'resolved' : row.resolved === false ? 'unresolved' : 'unconfirmed';
      const result = Number.isSafeInteger(row.solverAnswers) && row.solverAnswers >= 0
        ? ` · ${row.solverAnswers} ${row.solverAnswers === 1 ? 'answer' : 'answers'}` : '';
      projected.push({ at: row.at, action, outcome, site, result });
      continue;
    }
    const outcome = row.ok === true ? 'ok' : `failed${/^[a-z][a-z0-9_]{1,80}$/u.test(row.code ?? '') ? `: ${row.code.replaceAll('_', ' ')}` : ': code not recorded'}`;
    const finish = row.op === 'finish' ? finishes.get(row) ?? row.finishSummary : null;
    // PASSKEYCAPTURE0108 (B8): which login, which relying party, where it is kept, and the two steps that undo it.
    const added = row.op === 'passkey.added'
      ? ` · login "${`${row.entryTitle ?? ''}`.slice(0, 120)}" · rpId ${`${row.rpId ?? ''}`.slice(0, 253)} · kept in its APC Passkey field · to undo: remove the APC Passkey field from that entry in the vault (KeeVault), and remove the passkey on the site's own security page` : null;
    const result = added ?? (row.op !== 'finish' ? '' : finish?.outcome === 'certified'
      ? finish.total > 0 ? ` · ${count(finish.proven)} of ${count(finish.total)} conditions proven` : ' · certified; condition count not recorded'
      : ` · not certified${finish ? `; ${count(finish.proven)} of ${count(finish.total)} conditions proven` : ''}`);
    projected.push({ at: row.at, action, outcome, site, result });
  }
  const durable = changes.filter(row => row.session === session);
  const merged = [...durable, ...events.filter(row => row.op === 'settings.agentSet' && row.session === session
    && !durable.some(change => change.key === row.key && change.from === row.from && change.to === row.to
      && Math.abs(Date.parse(change.time) - Date.parse(row.at)) < 2000)).map(row => ({ ...row, time: row.at }))];
  const seen = new Set();
  for (const row of merged) {
    if (!settingWords[row.key]) continue;
    const id = `${row.time}:${row.key}`; if (seen.has(id)) continue; seen.add(id);
    // The value is deliberately omitted, including a freely declared model name.
    projected.push({ at: row.time, action: `Agent changed ${settingWords[row.key]}`, outcome: 'ok', site: '—', result: '' });
  }
  return projected.reverse().sort((a, b) => (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0)).slice(0, 60);
}
