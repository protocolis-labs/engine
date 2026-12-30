// Shared human Relay panel. Both UIs observe the owner's existing queue and
// approve exactly the request they displayed; neither owns another queue,
// receives transfer values, nor verifies the PIN outside the owner.
import { createHash } from 'node:crypto';
import path from 'node:path';
import { lstatSync, readFileSync } from 'node:fs';
import { discoverBrokerRelaySessions, paymentConfirmationProof, requestBrokerRelay, safeRelayTerminalText } from './apc-broker-relay.mjs';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { exactApprovalText } from './request-approval-display.mjs';
import { acquireBindingLock, loadBinding } from './apc-broker-binding.mjs';
import { clearPaymentApproval, listPaymentApprovals, loadApcSettings } from './apc-settings.mjs';
import { defaultCoordinatorSocketPath, requestCoordinator } from './job-coordinator.mjs';
import { discoverStandaloneRelayOwners } from './request-standalone-relay.mjs';

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const fail = (status, code, message) => { throw Object.assign(new Error(message), { status, code }); };
const text = value => safeRelayTerminalText(value);
const origin = value => {
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol) ? text(url.origin) : '-'; }
  catch { return '-'; }
};
const errors = Object.freeze({
  broker_pin_incorrect: [403, 'Incorrect relay PIN. Try again.'],
  broker_pin_locked: [429, 'Too many incorrect PIN attempts. Try again in five minutes.'],
  broker_pin_unavailable: [409, 'Relay PIN verification is unavailable. Check the relay PIN in Engine settings.'],
  broker_transfer_invalid: [409, 'This request expired or was already handled. Refresh before approving.'],
  broker_transfer_policy_changed: [409, 'This request changed. Refresh and review it again.'],
  broker_relay_busy: [409, 'This request is already being checked. Refresh before approving again.'],
  relay_rate_limited: [429, 'The relay is busy. Wait briefly and refresh.'],
});

// PET0912: a change an agent asks to make to a saved entry. Every change is its own line, already escaped by the owner;
// a site change's disclosure is a line of its own and is never joined to another. `whole` tells a narrow screen to wrap
// these lines in full, never to cut them.
export function relayTidyDisplay(tidy) {
  const reviewable = Array.isArray(tidy.lines) && tidy.lines.length > 0;
  const lines = reviewable ? [`Requested by: ${text(tidy.requester)}`, `Saved entry: ${text(tidy.title ?? '(no title)')} · ${text(tidy.entryId)}`,
    ...(tidy.vault ? [`Vault: ${text(tidy.vault)}`] : []), ...tidy.lines.map(line => text(line.text)),
    tidy.lines.some(line => line.kind === 'credential') ? `${tidy.pin ? 'PIN approval' : 'Confirmation'} saves this replacement. The previous value stays in vault history, not Relay.`
    : tidy.pin ? 'Approving with your PIN makes exactly these changes. You can undo them here in Relay.'
      : 'Confirming makes exactly these changes. No PIN is needed because this entry\'s password is released without one. You can undo them here in Relay.']
    : ['The details of this change can be read only in Relay on this computer. Refresh, or open apc relay in your own terminal.'];
  return Object.freeze({ action: 'Change a saved entry', lines: Object.freeze(lines), rememberLabel: null, whole: true, tidy: true,
    ...(reviewable ? {} : { unreviewable: true }), ...(tidy.pin ? {} : { pinRequired: false }) });
}

export function relayTransferDisplay(transfer) {
  const destination = transfer.destination;
  if (destination.action === 'entry-tidy' && destination.tidy) return relayTidyDisplay(destination.tidy);
  const action = destination.importApproval === true ? `Import ${['new', 'same', 'different', 'unread'].reduce((sum, key) => sum + (Number(destination.counts?.[key]) || 0), 0)} logins?`
    : destination.action === 'passkey-register' ? 'Add a new broker passkey to your account'
    : destination.action === 'passkey-sign-in' ? 'Sign in once with the broker’s passkey'
    : destination.paymentApproval === 'confirm' ? 'Approve payment details' : 'Approve private transfer';
  if (destination.importApproval === true) {
    const siteWord = value => { try { const url = new URL(value); return url.protocol === 'http:' ? `http://${url.host} (not encrypted)` : url.host; } catch { return text(value); } };
    const known = new Set((destination.existing ?? []).flatMap(row => row.sites ?? []));
    const other = (destination.sites ?? []).filter(site => !known.has(site)).map(siteWord);
    const existing = (destination.existing ?? []).map(row => ({ title: text(row.title), sites: (row.sites ?? []).map(siteWord) }));
    const importDisplay = Object.freeze({ file: text(destination.file ?? 'passwords.csv'), session: text(transfer.session ?? 'the agent'),
      total: ['new', 'same', 'different', 'unread'].reduce((sum, key) => sum + (Number(destination.counts?.[key]) || 0), 0),
      newCount: Number(destination.counts?.new) || 0, knownCount: existing.length, unreadCount: Number(destination.counts?.unread) || 0,
      existing: Object.freeze(existing), otherSites: Object.freeze(other.slice(0, 64)), otherTotal: Math.max(other.length, Number(destination.siteMore) + other.length),
      siteMore: Number(destination.siteMore) || 0 });
    const lines = [`From ${importDisplay.file}, asked for by an agent in session "${importDisplay.session}". Nothing is saved until you approve.`,
      `${importDisplay.newCount} new · ${importDisplay.knownCount} for sites you already have · ${importDisplay.unreadCount} could not be read`,
      ...(existing.length ? ['You already have a login for these. Yours stays. The new one is added beside it and marked.', ...existing.map(row => `  ${row.title}  ${row.sites.join(', ')}`)] : []),
      `Other sites (${importDisplay.otherTotal}) ${other.slice(0, 12).join(', ')}${other.length > 12 ? ', and more' : ''}`,
      'Choose a four-digit PIN to approve this import.'];
    return Object.freeze({ action, lines: Object.freeze(lines), rememberLabel: null, import: importDisplay });
  }
  const lines = [`Destination: ${origin(destination.origin)}`];
  if (destination.humanSources) lines.push(`Saved entry: ${text(destination.humanSources)}`);
  if (destination.fields?.length) lines.push(`Fields: ${destination.fields.map(text).join(', ')}`);
  for (const frame of destination.frameOrigins ?? []) lines.push(`Embedded origin: ${origin(frame)}`);
  if (destination.escalationReason) lines.push(`Review reason: ${text(destination.escalationReason).replaceAll('_', ' ')}`);
  for (const form of destination.observedFormOrigins ?? []) lines.push(`Form destination: ${origin(form)}`);
  for (const source of [destination.source, ...(destination.sources ?? [])].filter(Boolean))
    lines.push(`Source: ${source.kind === 'vault' ? 'vault' : 'page'} · ${origin(source.origin)} · field: ${text(source.field)}`);
  const confirmationOnly = destination.paymentApproval === 'confirm';
  if (destination.paymentRemember === true)
    lines.push('Approving remembers this site for the wallet items shown. You can clear this permission in Relay.');
  for (const receiver of destination.paymentRememberReceivers ?? [])
    lines.push(`Approving remembers embedded receiver ${origin(receiver)} for this site in release-without-asking mode.`);
  const remember = destination.remember;
  // Spell out the persistent grant separately from this one approval. It is
  // never preselected, even when the older CLI suggests a default.
  const rememberLabel = remember ? (remember.passkey
    ? `Allow this broker passkey at ${origin(remember.origin)} for future sign-ins`
    : `Remember ${origin(remember.origin)} as an allowed site for this saved entry`) : null;
  for (const pair of remember?.relationships ?? [])
    lines.push(`Remembered access would include: page ${origin(pair.pageOrigin)} · frame ${origin(pair.frameOrigin)}${pair.formOrigins.length ? ` · forms ${pair.formOrigins.map(origin).join(', ')}` : ''}`);
  return Object.freeze({ action, lines: Object.freeze(lines), rememberLabel, ...(confirmationOnly ? {pinRequired: false} : {}) });
}

/** REQUEST33: a write waiting on a person, as it will be sent. */
export function relayRequestDisplay(display) {
  const exact = exactApprovalText;
  const lines = [`Destination: ${exact(display.url ?? display.origin)}`, `Write: ${exact(display.method)} ${exact(display.path)}`];
  if (display.accountBindingSha256) lines.push(`Account fingerprint: ${text(display.accountBindingSha256)}`);
  for (const [name, value] of Object.entries(display.headers ?? {})) lines.push(`Header: ${exact(name)}: ${exact(value)}`);
  if (display.body !== null) lines.push(`Body (${display.bodyBytes} bytes): ${exact(display.body)}`);
  if (display.credentials === 'ambient_session_cookie') lines.push('Credentials: current account session cookie (kept private)');
  if (display.credentials === 'broker_bearer') lines.push('Credentials: broker-managed bearer header (kept private)');
  if (display.read) lines.push(`Then reads: ${exact(display.read.method)} ${exact(display.read.url ?? display.read.path)}`);
  for (const clause of display.expect ?? []) lines.push(`Expects: ${exact(clause.path)} = ${exact(JSON.stringify(clause.equals))}`);
  if (display.form === 'read_write_read') lines.push(`Lighter form, declared by ${text(display.formDeclaredBy)}`);
  if (display.inference) lines.push(`Mapping: ${text(display.inference)}`);
  return Object.freeze({ action: 'Approve one write', lines: Object.freeze(lines), rememberLabel: null });
}

export function createRelayPanel({ env = process.env, sessionsRoot = resolveLegacyApcPaths({ env,
  packageRoot: path.join(import.meta.dirname, '..') }).sessionsRoot, request = requestBrokerRelay,
  clock = Date.now, sessionLabel = null, coordinator = requestCoordinator, coordinatorSocketPath = defaultCoordinatorSocketPath(), standaloneRoot = path.dirname(coordinatorSocketPath) } = {}) {
  const capability = () => {
    try {
      const file = `${coordinatorSocketPath}.relay-capability`;
      const stat = lstatSync(file);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || (stat.mode & 0o777) !== 0o600
        || (typeof process.getuid === 'function' && stat.uid !== process.getuid())) return null;
      const value = readFileSync(file, 'utf8');
      return /^[a-f0-9]{64}$/u.test(value) ? value : null;
    } catch { return null; }
  };
  const ownerProof = (socketPath, subject) => { try { return paymentConfirmationProof(socketPath, subject); } catch { return null; } };
  // PET0912: the changes agents made to saved entries, newest first, once each (every session reads the same vault).
  const tidyChanges = async sessions => {
    const seen = new Map();
    for (const session of sessions) {
      const proof = ownerProof(session.socketPath, 'tidy-history');
      if (proof === null) continue;
      let answer;
      try { answer = await request({ socketPath: session.socketPath, request: { op: 'tidy-history', ownerProof: proof }, timeoutMs: 2_000 }); } catch { continue; }
      for (const change of answer?.ok === true ? answer.changes : []) if (!seen.has(change.id)) seen.set(change.id, { socketPath: session.socketPath, change });
    }
    return [...seen.values()].sort((left, right) => right.change.changedAt.localeCompare(left.change.changedAt)).slice(0, 32);
  };
  const pendingWrites = async () => {
    if (sessionLabel !== null) return [];
    const owners = [{ socketPath: coordinatorSocketPath, capability: capability() },
      ...discoverStandaloneRelayOwners({ root: standaloneRoot })];
    const groups = await Promise.all(owners.map(async owner => {
      try {
        const answer = await coordinator({ socketPath: owner.socketPath, command: 'session.request.pending', payload: { relayCapability: owner.capability }, timeoutMs: 2_000 });
        return (answer?.requests ?? []).filter(row => row.display?.expiresMs > clock() && ((row.flowId && row.operationId) || row.jobId)).map(row => {
          const id = hash(['request', owner.socketPath, row.flowId ?? null, row.operationId ?? null, row.jobId ?? null]);
          return { write: row, owner, view: Object.freeze({ id, expect: hash([id, row.display]), session: 'request', transferId: row.operationId ?? row.jobId,
            destination: { action: 'request', origin: row.display.origin }, expiresAt: new Date(row.display.expiresMs).toISOString(),
            display: relayRequestDisplay(row.display) }) };
        });
      } catch { return []; }
    }));
    return groups.flat();
  };
  const read = async () => {
    // `listen` is the established presence poll: it doesn't consume the
    // approval/list abuse budget. A dead endpoint gets at most half a second.
    // PET0912: this panel is the owner's own surface; it proves that to each session to read a pending entry change in
    // full. A session that cannot take the proof (an engine from before it) is asked again without it.
    const sessions = await discoverBrokerRelaySessions({ sessionsRoot, listen: true,
      request: async options => {
        const proof = ownerProof(options.socketPath, 'tidy-review');
        if (proof !== null) {
          try { const answer = await request({ ...options, request: { ...options.request, ownerProof: proof }, timeoutMs: 500 }); if (answer?.ok === true) return answer; }
          catch { /* asked again below */ }
        }
        return await request({ ...options, timeoutMs: 500 });
      } });
    const available = sessionLabel === null ? sessions : sessions.filter(row => row.label === sessionLabel);
    const rows = [];
    for (const session of available) for (const transfer of session.transfers) {
      if (transfer.approved || !(Date.parse(transfer.expiresAt) > clock())) continue;
      const id = hash([session.label, session.socketPath, transfer.transferId]);
      const expect = hash([id, transfer]);
      rows.push({ socketPath: session.socketPath, view: Object.freeze({ id, expect, session: session.label,
        transferId: transfer.transferId, destination: transfer.destination, expiresAt: transfer.expiresAt,
        display: relayTransferDisplay({ ...transfer, session: session.label }) }) });
    }
    rows.push(...await pendingWrites());
    return { sessions: available.map(row => ({ label: row.label, pending: rows.filter(item => item.view.session === row.label).length })), rows, available };
  };
  const chosen = async input => {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(key => !['id', 'expect'].includes(key))
      || typeof input.id !== 'string' || !/^[a-f0-9]{64}$/u.test(input.id) || typeof input.expect !== 'string' || !/^[a-f0-9]{64}$/u.test(input.expect))
      fail(400, 'invalid_request', 'Select a current request.');
    const { rows } = await read();
    const row = rows.find(item => item.view.id === input.id && item.view.expect === input.expect);
    if (!row) fail(409, 'relay_request_changed', 'This request changed or expired. Refresh and review it again.');
    return row;
  };
  const grantsFor = vaultPath => vaultPath ? listPaymentApprovals(vaultPath, { env }).map(({ origin, entryId }) => ({
    id: hash(['payment', vaultPath, origin, entryId]), origin, entryId,
  })) : [];
  return Object.freeze({
    forgetPayment(input) {
      if (typeof input?.id !== 'string' || !/^[a-f0-9]{64}$/u.test(input.id) || Object.keys(input).length !== 1)
        fail(400, 'invalid_request', 'Select a remembered payment permission.');
      const unlock = acquireBindingLock({ env });
      try {
        const { vaultPath } = loadBinding({ env });
        const grant = grantsFor(vaultPath).find(row => row.id === input.id);
        if (!grant) fail(409, 'payment_grant_changed', 'This payment permission changed. Refresh Relay.');
        clearPaymentApproval(vaultPath, grant.origin, grant.entryId, { env });
        return { ok: true, forgotten: true };
      } finally { unlock(); }
    },
    async snapshot() {
      const { sessions, rows, available } = await read();
      const settings = loadApcSettings({ env });
      let changes = [];
      try { changes = (await tidyChanges(available)).map(({ change }) => Object.freeze({ id: change.id, entryId: text(change.entryId), requester: text(change.requester),
        changedAt: text(change.changedAt), undone: change.undone, undoableHere: change.undoableHere, lines: Object.freeze(change.lines.map(line => text(line.text))) })); }
      catch { changes = []; }
      let remembered;
      try {
        remembered = { rememberedPayments: grantsFor(loadBinding({ env }).vaultPath).map(grant => ({
          ...grant, entryId: text(grant.entryId),
        })) };
      }
      catch { remembered = { rememberedPaymentsError: 'Remembered payments could not be loaded.' }; }
      return Object.freeze({ sessions, ...remembered, requests: rows.map(row => row.view), ...(changes.length ? { entryChanges: Object.freeze(changes) } : {}),
        pinSet: typeof settings.broker.pinHash === 'string' && typeof settings.broker.pinSalt === 'string' });
    },
    // PET0912: the owner declines a pending entry change (nothing is written), or undoes an applied one.
    async decline(input) {
      const row = await chosen(input);
      if (row.write || (row.view.display.tidy !== true && row.view.destination?.importApproval !== true)) fail(400, 'invalid_request', 'Only a pending entry change or password import can be declined here.');
      const proof = ownerProof(row.socketPath, `tidy-decline-${row.view.transferId}`);
      let result = null;
      try { if (proof !== null) result = await request({ socketPath: row.socketPath, request: { op: 'decline', transferId: row.view.transferId, ownerProof: proof }, timeoutMs: 5000 }); }
      catch { result = null; }
      if (result?.ok === true && result.declined === true) return Object.freeze({ ok: true, declined: true, transferId: row.view.transferId });
      fail(503, 'relay_unavailable', 'The change could not be declined. Refresh before acting again.');
    },
    async undoEntryChange(input) {
      if (!input || typeof input !== 'object' || Object.keys(input).length !== 1 || typeof input.id !== 'string' || !/^[a-f0-9]{64}$/u.test(input.id))
        fail(400, 'invalid_request', 'Select a change to undo.');
      const { available } = await read();
      const found = (await tidyChanges(available)).find(item => item.change.id === input.id);
      if (!found || found.change.undone || !found.change.undoableHere) fail(409, 'relay_request_changed', 'This change cannot be undone here. Refresh Relay.');
      const proof = ownerProof(found.socketPath, `tidy-undo-${input.id}`);
      let result = null;
      try { if (proof !== null) result = await request({ socketPath: found.socketPath, request: { op: 'tidy-undo', id: input.id, ownerProof: proof }, timeoutMs: 30_000 }); }
      catch { result = null; }
      if (result?.ok === true && result.undone === true) return Object.freeze({ ok: true, undone: true });
      fail(409, 'relay_request_changed', 'The entry changed after this change, so it was not undone. Nothing was overwritten.');
    },
    async approve(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input)
        || Object.keys(input).some(key => !['id', 'expect', 'pin', 'rememberOrigin'].includes(key))
        || typeof input.id !== 'string' || !/^[a-f0-9]{64}$/u.test(input.id)
        || typeof input.expect !== 'string' || !/^[a-f0-9]{64}$/u.test(input.expect)
        || (input.pin !== undefined && (typeof input.pin !== 'string' || !/^\d{4}$/u.test(input.pin)))
        || (input.rememberOrigin !== undefined && typeof input.rememberOrigin !== 'boolean'))
        fail(400, 'invalid_request', 'Select a current request and enter its four-digit relay PIN.');
      // Look up the endpoint ourselves. Never accept a socket or arbitrary
      // session path from a web client, and never reuse a stale displayed row.
      const { rows } = await read();
      const row = rows.find(item => item.view.id === input.id && item.view.expect === input.expect);
      if (!row) fail(409, 'relay_request_changed', 'This request changed or expired. Refresh and review it again.');
      if (row.view.display.unreviewable === true) fail(409, 'relay_request_changed', 'This change can be reviewed only in Relay on this computer.');
      const confirmationOnly = !row.write && row.view.display.pinRequired === false;
      if (confirmationOnly ? input.pin !== undefined : input.pin === undefined)
        fail(400, 'invalid_request', confirmationOnly ? 'Approve this payment without a PIN.' : 'Enter the four-digit relay PIN.');
      const tidy = row.view.display.tidy === true; // PET0912: an entry change is one decision on one exact patch, never a standing grant
      if (input.rememberOrigin === true && (confirmationOnly || tidy || !row.view.destination.remember))
        fail(400, 'invalid_request', 'This request does not offer a remembered site permission.');
      let result;
      if (row.write) {
        try {
          result = await coordinator({ socketPath: row.owner.socketPath, command: 'session.request.approve', timeoutMs: 60_000, sensitive: true, payload: {
            ...(row.write.flowId && row.write.operationId ? { flowId: row.write.flowId, operationId: row.write.operationId } : { jobId: row.write.jobId }),
            pin: input.pin, displaySha256: row.write.display.displaySha256, relayCapability: row.owner.capability } });
        } catch { fail(503, 'relay_unavailable', 'Approval could not be confirmed. Refresh before acting again.'); }
        if (result?.ok === true && result.approved === true) return Object.freeze({ ok: true, approved: true, transferId: row.write.operationId ?? row.write.jobId });
        const known = Object.hasOwn(errors, result?.code);
        const [status, message] = known ? errors[result.code] : [503, 'Approval could not be confirmed. Refresh before acting again.'];
        fail(status, known ? result.code : 'relay_unavailable', message);
      }
      try {
        result = await request({ socketPath: row.socketPath, request: { op: 'approve',
          transferId: row.view.transferId, ...(confirmationOnly
            ? {confirmationProof: paymentConfirmationProof(row.socketPath, row.view.transferId)} : {pin: input.pin}),
          ...(confirmationOnly || tidy || input.rememberOrigin === undefined ? {} : { rememberOrigin: input.rememberOrigin }) }, timeoutMs: 5000 });
      } catch {
        fail(503, 'relay_unavailable', 'Approval could not be confirmed. Refresh before acting again.');
      }
      if (result?.ok === true && result.approved === true && result.transferId === row.view.transferId)
        return Object.freeze({ ok: true, approved: true, transferId: result.transferId });
      const known = Object.hasOwn(errors, result?.code);
      const [status, message] = known ? errors[result.code] : [503, 'Approval could not be confirmed. Refresh before acting again.'];
      fail(status, known ? result.code : 'relay_unavailable', message);
    },
  });
}
