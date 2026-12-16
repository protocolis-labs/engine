// GEARBOX34 round C: validated projection of an owner's hello or status reply for the gearbox options.
// Spec: gearbox.spec.md "Handshake projection". Pure, JSON in and out.
import { validDriveState, validGearPolicy, DRIVE_STATE_READS } from './gearbox.mjs';
import { documentIdentityOf } from './look-skip.mjs';

const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const closed = (x, keys) => object(x) && Object.keys(x).every(k => keys.includes(k));
// The owner's hello and status replies are untrusted wire. The gearbox reads its
// options and receipt cells from this projection only: a failed closed check is absent, never an error, so
// nothing on the wire reaches gearStart's programmer-error throw.
// modelRuleProblems permits a 64-character id; the source adds the five-character rule: prefix.
const DOCUMENT_KEYS = ['kernelEpoch', 'documentGeneration', 'since'];
export function projectGearboxHandshake(reply) {
  const out = {};
  if (!object(reply)) return out;
  const has = key => Object.hasOwn(reply, key);
  if (has('gearbox') && ['shadow', 'off'].includes(reply.gearbox)) out.gearbox = reply.gearbox;
  if (has('gearboxDoneToAgent') && ['on', 'off'].includes(reply.gearboxDoneToAgent)) out.gearboxDoneToAgent = reply.gearboxDoneToAgent;
  if (has('gearPolicy') && validGearPolicy(reply.gearPolicy)) out.gearPolicy = structuredClone(reply.gearPolicy);
  if (has('gearPolicySource') && typeof reply.gearPolicySource === 'string' && reply.gearPolicySource.length <= 69
    && /^rule:[a-z0-9][a-z0-9-]*$/u.test(reply.gearPolicySource)) out.gearPolicySource = reply.gearPolicySource;
  if (has('driveState') && validDriveState(reply.driveState)) out.driveState = structuredClone(reply.driveState);
  // REFUSEDUP0104: the optional drive-state keys the owner says it reads (only names this build knows).
  if (has('driveStateReads') && Array.isArray(reply.driveStateReads)) out.driveStateReads = DRIVE_STATE_READS.filter(key => reply.driveStateReads.includes(key));
  // REFUSEDUP0104: the owner states that its bound task's one correction is spent (the SHA-256 of that task's words).
  if (has('finishSpentTask') && typeof reply.finishSpentTask === 'string' && /^[a-f0-9]{64}$/u.test(reply.finishSpentTask)) out.finishSpentTask = reply.finishSpentTask;
  // TASKSTATEJOINS W2 completion: the owner states which task is bound on the session (the same hash), spent or not.
  if (has('boundTask') && typeof reply.boundTask === 'string' && /^[a-f0-9]{64}$/u.test(reply.boundTask)) out.boundTask = reply.boundTask;
  if (has('driveDocument') && object(reply.driveDocument) && closed(reply.driveDocument, DOCUMENT_KEYS)
    && documentIdentityOf({ driveDocument: reply.driveDocument })) out.driveDocument = structuredClone(reply.driveDocument);
  // The unrouted receipt is one atomic cell: partial or unknown tokens carry no evidence.
  if (has('requested') && has('served') && has('reason') && reply.requested === 'auto'
    && ['fast', 'ultrafast', 'off'].includes(reply.served) && reply.reason === 'unrouted') {
    out.requested = 'auto'; out.served = reply.served; out.reason = 'unrouted';
  }
  return out;
}

