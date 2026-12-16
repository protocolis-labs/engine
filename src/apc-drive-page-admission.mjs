// Private native-stage admission. No transport, browser, settings or model work.
import { documentIdentityOf, documentGate } from './pure/look-skip.mjs';

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
export const validPhysicalPage = value => typeof value === 'string'
  && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(value);
const keys = ['kernelEpoch', 'documentGeneration', 'generation', 'since', 'documentSince'];

// Inspect every document alias (including page/view and nested explicit identities).
// Session generation is owner identity, not a document alias.
export function fullDriveDocument(value) {
  const identity = documentIdentityOf(value);
  if (!identity || !positive(identity.kernelEpoch) || !positive(identity.documentGeneration)) return null;
  const parts = [value, value?.page, value?.model, value?.view, value?.view?.model,
    value?.confirm, value?.confirm?.observed];
  const explicit = [];
  const walk = node => {
    if (!object(node) && !Array.isArray(node)) return;
    for (const [key, child] of Object.entries(node)) {
      if (key === 'documentIdentity' || key === 'driveDocument') explicit.push(child);
      else if (key !== 'session') walk(child);
    }
  };
  walk(value);
  if (explicit.some(part => !object(part) || !positive(part.kernelEpoch) || !positive(part.documentGeneration)
    || !documentIdentityOf({ driveDocument: part }))) return null;
  const all = [...parts, ...explicit].filter(object);
  let since = identity.since;
  for (const part of all) for (const key of keys) {
    if (!Object.hasOwn(part, key)) continue;
    const v = part[key];
    if (key === 'since' || key === 'documentSince') {
      if (!Number.isFinite(v) || since !== null && v !== since) return null;
      since = v;
    } else if (!positive(v) || v !== identity[key === 'generation' ? 'documentGeneration' : key]) return null;
  }
  return { kernelEpoch: identity.kernelEpoch, documentGeneration: identity.documentGeneration, ...(since !== null ? { since } : {}) };
}

// A missing document is allowed only at the original hello. Explicit aliases,
// including invalid/partial ones, must never be reinterpreted as absence.
export function hasDriveDocument(value) {
  const parts = [value, value?.page, value?.model, value?.view, value?.view?.model,
    value?.confirm, value?.confirm?.observed];
  if (parts.some((part, index) => object(part) && keys.some(key =>
    (index !== 0 || key !== 'kernelEpoch') && Object.hasOwn(part, key)))) return true;
  const walk = node => (object(node) || Array.isArray(node)) && Object.entries(node).some(([key, child]) =>
    key === 'documentIdentity' || key === 'driveDocument' || key !== 'session' && walk(child));
  return Boolean(walk(value));
}

export function consistentDriveDocuments(values) {
  if (!Array.isArray(values) || !values.length) return null;
  const docs = values.map(fullDriveDocument);
  if (docs.some(doc => !doc)) return null;
  const since = docs.find(doc => doc.since != null)?.since ?? null;
  // Only an absent optional since is inherited, after all full identities and
  // supplied aliases were checked. Never mutate/relabel the source replies.
  const normalized = docs.map(doc => ({ ...doc, since: doc.since ?? since }));
  const current = normalized[0];
  const accepted = documentGate({ current, items: normalized.map(documentIdentity => ({
    documentIdentity, value: { documentIdentity },
  })) }).complete;
  return accepted ? { kernelEpoch: current.kernelEpoch, documentGeneration: current.documentGeneration,
    ...(current.since !== null ? { since: current.since } : {}) } : null;
}

const sessionOf = value => {
  const session = value?.session;
  if (!object(session) || Object.keys(session).some(key => !['label', 'id', 'generation', 'pid'].includes(key))
    || !['label', 'id'].every(key => typeof session[key] === 'string' && session[key].trim() && session[key].length <= 256)
    || !positive(session.generation) || !positive(session.pid)) return null;
  return { label: session.label, id: session.id, generation: session.generation, pid: session.pid };
};
const healthy = reply => object(reply) && reply.ok === true && !reply.error && !reply.code
  && reply.revoked !== true && reply.routing !== 'revoked' && !reply.driveRevocation
  && (reply.modeChoice === undefined || reply.modeChoice?.mode === 'auto');
const sameSession = (a, b) => a && b && ['label', 'id', 'generation', 'pid'].every(key => a[key] === b[key]);
export function drivePageProof(reply) {
  const session = sessionOf(reply), document = fullDriveDocument(reply), binding = reply?.driveBinding;
  return healthy(reply) && session && document && object(binding)
    && Object.keys(binding).length === 1 && validPhysicalPage(binding.physicalPage)
    ? { session, physicalPage: binding.physicalPage, kernelEpoch: document.kernelEpoch, document } : null;
}
export function drivePageOriginProof(reply) {
  if (hasDriveDocument(reply)) return drivePageProof(reply);
  const session = sessionOf(reply), binding = reply?.driveBinding;
  return healthy(reply) && session && positive(reply.kernelEpoch) && object(binding)
    && Object.keys(binding).length === 1 && validPhysicalPage(binding.physicalPage)
    ? { session, physicalPage: binding.physicalPage, kernelEpoch: reply.kernelEpoch, document: null } : null;
}

export function sameDriveOwner(origin, reply) {
  return Boolean(origin && sameSession(origin.session, sessionOf(reply))
    && reply?.kernelEpoch === origin.kernelEpoch);
}
export function sameDrivePage(origin, reply) {
  const proof = drivePageProof(reply);
  return Boolean(origin && proof && sameSession(origin.session, proof.session)
    && origin.physicalPage === proof.physicalPage && origin.kernelEpoch === proof.document.kernelEpoch);
}
// Implicit client hellos are routing projections, not binding evidence. Reject
// routing conflicts; only explicit raw replies establish owner/page identity.
export function proofTransport(result, origin) {
  if (!result || result.exit !== 0 || result.revoked || result.driveStopped || result.driveStartTrimmed
    || result.driveHeld || result.code || !Array.isArray(result.replies) || result.replies.length !== 1) return false;
  const hellos = result.hellos ?? (result.hello ? [result.hello] : []);
  return Array.isArray(hellos) && hellos.every(reply => healthy(reply) && reply.modeChoice?.mode === 'auto'
    && (!Object.hasOwn(reply, 'session') || sameSession(origin?.session, sessionOf(reply)))
    && (!Object.hasOwn(reply, 'kernelEpoch') || reply.kernelEpoch === origin?.kernelEpoch));
}

export function freshPageAdmission({ original, originDocument, budget, deadline, clock = Date.now }) {
  const retained = Object.freeze({ turns: budget?.turns, noProgressTurns: budget?.noProgressTurns });
  const origin = originDocument && fullDriveDocument({ driveDocument: originDocument });
  let attempts = 0, finished = false;
  const closed = reason => ({ admission: 'closed', reason, attempts });
  return {
    begin() {
      if (attempts) return closed('attempt_spent');
      if (!original || !sessionOf({ session: original.session }) || !validPhysicalPage(original.physicalPage)
        || !origin || !positive(original.kernelEpoch)
        || original.document !== null && (!fullDriveDocument({ driveDocument: original.document })
          || original.document.kernelEpoch !== original.kernelEpoch)
        || origin.kernelEpoch !== original.kernelEpoch) return closed('origin_unproved');
      if (!positive(retained.turns) || !positive(retained.noProgressTurns)) return closed('budget');
      if (!Number.isFinite(deadline) || clock() >= deadline) return closed('wall');
      attempts++;
      return { admission: 'acquire', attempts };
    },
    finish(replies) {
      if (attempts !== 1 || finished) return closed('attempt_spent');
      finished = true; // a delivered acquisition can never be admitted twice
      if (!Number.isFinite(deadline) || clock() >= deadline) return closed('wall');
      if (!Array.isArray(replies) || replies.length !== 3 || replies[0]?.modeChoice?.mode !== 'auto'
        || replies.some(reply => !sameDrivePage(original, reply))) return closed('binding_unproved');
      const document = consistentDriveDocuments(replies);
      if (!document || document.kernelEpoch !== origin.kernelEpoch) return closed('document_unproved');
      return { admission: 'admitted', attempts: 1, budget: retained, document, wallMs: deadline - clock() };
    },
  };
}
