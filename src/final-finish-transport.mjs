// Native socket/fd3 metadata only. No page field or public JSON member can
// opt a reply into this channel. Issuance/admission remain owner responsibilities.
const PREFIX = '\x1eAPC-FINAL-FINISH/1 ';
const OWNER_PREFIX = '\x1eAPC-FINAL-FINISH-OWNER/1 ';
const READ_PREFIX = '\x1eAPC-FINAL-FINISH-READ/1 ';
const privateReplies = new WeakMap();
const privateMissingReads = new WeakMap();
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exactKeys = (value, keys) => record(value) && Object.keys(value).length === keys.length
  && keys.every(key => Object.hasOwn(value, key));
const invalidReply = () => ({ ok: false, error: 'invalid native continuation reply' });

export function finalFinishCapsule(value) {
  if (!exactKeys(value, ['token', 'runId', 'expiresAtMs'])
    || typeof value.token !== 'string' || !/^[a-f0-9]{64}$/u.test(value.token)
    || typeof value.runId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/u.test(value.runId)
    || !Number.isFinite(value.expiresAtMs) || value.expiresAtMs < 0) return null;
  return Object.freeze({ token: value.token, runId: value.runId, expiresAtMs: value.expiresAtMs });
}

function missingReadOf(value) {
  if (!record(value) || !exactKeys(value, Object.hasOwn(value, 'cut') ? ['status', 'count', 'document', 'cut'] : ['status', 'count', 'document'])
    || !['complete', 'cut', 'unknown'].includes(value.status)
    || !Number.isSafeInteger(value.count) || value.count < 1 || value.count > 20
    || !(value.document === null || typeof value.document === 'string' && /^[0-9a-f]{64}$/u.test(value.document))
    || value.status === 'complete' && value.document === null) return null;
  const cut = value.status === 'cut' && ['frames', 'time'].includes(value.cut) ? value.cut : null;
  return Object.freeze({ status: value.status, count: value.count, document: value.document, ...(cut ? { cut } : {}) });
}

export function encodeFinalFinishWire(answer, continuation = null, missingRead = null) {
  const capsule = finalFinishCapsule(continuation);
  const read = missingReadOf(missingRead);
  if (read && record(answer))
    return READ_PREFIX + JSON.stringify({ answer, missingRead: read, ...(capsule ? { continuation: capsule } : {}) });
  return capsule && record(answer)
    ? PREFIX + JSON.stringify({ answer, continuation: capsule }) : JSON.stringify(answer);
}

export function isFinalFinishWire(line) { return typeof line === 'string' && line.startsWith('\x1eAPC-FINAL-FINISH'); }

// Reserved malformed frames never fall through to the legacy raw-string path.
// The original string may contain a token even when its JSON is incomplete.
export function decodeFinalFinishWire(line) {
  if (!isFinalFinishWire(line)) return null;
  if (line.startsWith(OWNER_PREFIX)) {
    try {
      const value = JSON.parse(line.slice(OWNER_PREFIX.length));
      const ownerChanged = finalFinishOwnerChange(value?.ownerChanged);
      if (!exactKeys(value, ['answer', 'ownerChanged']) || !ownerChanged || !ownerRefusal(value.answer))
        return { answer: invalidReply() };
      return { answer: value.answer, ownerChanged };
    } catch { return { answer: invalidReply() }; }
  }
  if (line.startsWith(READ_PREFIX)) {
    try {
      const value = JSON.parse(line.slice(READ_PREFIX.length));
      const hasContinuation = record(value) && Object.hasOwn(value, 'continuation');
      const keys = hasContinuation ? ['answer', 'missingRead', 'continuation'] : ['answer', 'missingRead'];
      const capsule = hasContinuation ? finalFinishCapsule(value.continuation) : null;
      if (!exactKeys(value, keys) || !record(value.answer) || hasContinuation && !capsule)
        return { answer: invalidReply() };
      const read = missingReadOf(value.missingRead);
      return { answer: value.answer, ...(capsule ? { continuation: capsule } : {}), ...(read ? { missingRead: read } : {}) };
    } catch { return { answer: invalidReply() }; }
  }
  if (!line.startsWith(PREFIX)) return { answer: invalidReply() };
  try {
    const value = JSON.parse(line.slice(PREFIX.length));
    const capsule = finalFinishCapsule(value?.continuation);
    if (!exactKeys(value, ['answer', 'continuation']) || !record(value.answer) || !capsule)
      return { answer: invalidReply() };
    return { answer: value.answer, continuation: capsule };
  } catch { return { answer: invalidReply() }; }
}

export function finalFinishReplyCapsule(answer) {
  return record(answer) ? privateReplies.get(answer) ?? null : null;
}

export function finishMissingReadOf(answer) {
  return record(answer) ? privateMissingReads.get(answer) ?? null : null;
}

// Select this reply shape only on a finish sent to a matching registry that
// advertises it. A previous selection never opts another slot or owner in.
export function finishMissingReadContext(context, op, supported) {
  if (!context) return null;
  if (op === 'finish' && supported === true) return { ...context, missingRead: 1 };
  if (!Object.hasOwn(context, 'missingRead')) return context;
  const { missingRead, ...legacy } = context;
  return legacy;
}

// These records are written only to the native private fd3/in-memory lane.
// The public answer is rendered before this record is made.
export function finalFinishPrivateRecord(answer, end, continuation = null, missingRead = null) {
  const capsule = finalFinishCapsule(continuation);
  const read = missingReadOf(missingRead);
  return { answer, end, ...(capsule && record(answer) ? { continuation: capsule } : {}),
    ...(read && record(answer) ? { missingRead: read } : {}) };
}

export function finalFinishCollectedReply(entry) {
  const answer = entry.answer, capsule = finalFinishCapsule(entry.continuation);
  if (record(answer)) {
    if (capsule) privateReplies.set(answer, capsule);
    else privateReplies.delete(answer);
    const read = missingReadOf(entry.missingRead);
    if (read) privateMissingReads.set(answer, read);
    else privateMissingReads.delete(answer);
  }
  return answer;
}

// Separate private native request framing. This is selected only after the
// sender's existing owner-status probe verified a registry advertising v1.
// It is removed before command admission, task journals and model history.
const REQUEST_PREFIX = '\x1eAPC-FINAL-FINISH-REQUEST/1 ';
export function finalFinishNativeContext(value) {
  if (!record(value) || !['protocol', 'runId', 'consumerId', 'deadlineAtMs', 'owner'].every(key => Object.hasOwn(value, key))
    || Object.keys(value).some(key => !['protocol', 'runId', 'consumerId', 'deadlineAtMs', 'owner', 'continuation', 'missingRead'].includes(key))
    || Object.hasOwn(value, 'missingRead') && value.missingRead !== 1
    || value.protocol !== 1 || typeof value.runId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/u.test(value.runId)
    || typeof value.consumerId !== 'string' || !value.consumerId.trim() || value.consumerId.length > 128
    || !Number.isFinite(value.deadlineAtMs) || value.deadlineAtMs < 0
    || !exactKeys(value.owner, ['id', 'generation', 'pid']) || typeof value.owner.id !== 'string' || !value.owner.id
    || !Number.isSafeInteger(value.owner.generation) || value.owner.generation < 1
    || !Number.isSafeInteger(value.owner.pid) || value.owner.pid < 1) return null;
  const hasContinuation = Object.hasOwn(value, 'continuation');
  const continuation = hasContinuation ? finalFinishCapsule(value.continuation) : null;
  if (hasContinuation && (!continuation || continuation.runId !== value.runId)) return null;
  return Object.freeze({ protocol: 1, runId: value.runId, consumerId: value.consumerId,
    deadlineAtMs: value.deadlineAtMs, owner: Object.freeze({ ...value.owner }),
    ...(continuation ? { continuation } : {}), ...(value.missingRead === 1 ? { missingRead: 1 } : {}) });
}
export function encodeFinalFinishRequest(command, context) {
  const selected = finalFinishNativeContext(context);
  return selected ? REQUEST_PREFIX + JSON.stringify({ command, context: selected }) : JSON.stringify(command);
}
export function decodeFinalFinishRequest(line) {
  if (typeof line !== 'string' || !line.startsWith('\x1eAPC-FINAL-FINISH-REQUEST')) return null;
  if (!line.startsWith(REQUEST_PREFIX)) return { error: true };
  try {
    const value = JSON.parse(line.slice(REQUEST_PREFIX.length)), context = finalFinishNativeContext(value?.context);
    return exactKeys(value, ['command', 'context']) && context && record(value.command)
      ? { command: value.command, context } : { error: true };
  } catch { return { error: true }; }
}

// A registry read may retire an already verified identity; it never grants a
// new owner authority or renews this run. Actual admission still checks identity.
export function finalFinishOwnerMatches(context, record, socketPath) {
  return !!context && record?.schema === 'apc-warm-session-registry.v1'
    && record.socketPath === socketPath && record.finalFinishProtocol === 1
    && record.id === context.owner.id && record.generation === context.owner.generation
    && record.pid === context.owner.pid;
}
export function finalFinishRetirementRecord(entry) {
  return exactKeys(entry, ['finalFinishRetired']) && entry.finalFinishRetired === true;
}

const ownerIdentity = value => exactKeys(value, ['id', 'generation', 'pid'])
  && typeof value.id === 'string' && value.id.length > 0
  && Number.isSafeInteger(value.generation) && value.generation > 0
  && Number.isSafeInteger(value.pid) && value.pid > 0;
const sameOwner = (a, b) => a.id === b.id && a.generation === b.generation && a.pid === b.pid;
const ownerRefusal = answer => record(answer) && answer.ok === false
  && answer.code === 'invalid_command' && answer.error === 'command is not JSON';
export function finalFinishOwnerChange(value) {
  if (!exactKeys(value, ['expected', 'actual']) || !ownerIdentity(value.expected)
    || !ownerIdentity(value.actual) || sameOwner(value.expected, value.actual)) return null;
  return Object.freeze({ expected: Object.freeze({ ...value.expected }), actual: Object.freeze({ ...value.actual }) });
}
// Only the owner's pre-admission mismatch branch supplies this option. No
// public answer member can promote itself into a private control frame.
export function encodeFinalFinishOwnerChanged(answer, ownerChanged) {
  const change = finalFinishOwnerChange(ownerChanged);
  if (!change || !ownerRefusal(answer)) throw new TypeError('invalid native owner change');
  return OWNER_PREFIX + JSON.stringify({ answer, ownerChanged: change });
}
export function finalFinishOwnerChangeMatches(ownerChanged, sentContext) {
  const change = finalFinishOwnerChange(ownerChanged), sent = finalFinishNativeContext(sentContext);
  return !!change && !!sent && sameOwner(change.expected, sent.owner);
}
