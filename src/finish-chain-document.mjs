import { documentIdentityOf } from './pure/look-skip.mjs';

// Identity fields co-observed on one owner reply describe the same document.
// A partial read may overlap a later attested screen or another bound read.
// A kernel epoch detects an owner change, but one epoch can host many documents.
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const fields = [
  ['url', ['url'], value => typeof value === 'string'],
  ['kernelEpoch', ['kernelEpoch'], Number.isSafeInteger],
  ['generation', ['documentGeneration', 'generation'], Number.isSafeInteger],
  ['since', ['documentSince', 'since'], Number.isFinite],
  ['committedDocumentId', ['committedDocumentId'], value => typeof value === 'string' || Number.isSafeInteger(value)],
];
const surfaces = reply => !object(reply) ? [] : [reply, reply.page, reply.model, reply.view, reply.view?.model,
  reply.confirm, reply.confirm?.observed, reply.confirm?.change, reply.confirm?.observed?.change,
  reply.driveDocument, reply.documentIdentity].filter(object);

export function createChainDocument(reportsChange, previousUrl = '') {
  const values = new Map();
  let groups = [], missing = false, first = true;
  const differs = (field, value) => {
    if (values.has(field)) return value !== values.get(field);
    values.set(field, value);
    return false;
  };
  // Each group contains distinct fields linked by co-observation. There are at
  // most five groups, independent of how many intervening commands were sent.
  const link = (keys, endpoint, requiresBinding) => {
    const group = { keys: new Set(keys), bound: endpoint, requiresBinding };
    groups = groups.filter(other => {
      if (!keys.some(key => other.keys.has(key))) return true;
      for (const key of other.keys) group.keys.add(key);
      group.bound ||= other.bound;
      group.requiresBinding ||= other.requiresBinding;
      return false;
    });
    groups.push(group);
  };
  return {
    observe(reply, envelope, endpoint, needsIdentity, readOnly) {
      const keys = new Set();
      for (const part of [...surfaces(reply), ...surfaces(envelope)]) {
        if (reportsChange(part) || part.navigationPending === true || part.pageChanged === true
          || part.newPage === true || part.navigation === true || object(part._landed)) return true;
        for (const [field, aliases, valid] of fields) {
          for (const alias of aliases) {
            const value = part[alias];
            if (value == null || value === '' && field === 'url') continue;
            if (!valid(value)) { missing = true; continue; }
            if (differs(field, value)) return true;
            if (field !== 'kernelEpoch') keys.add(field);
          }
        }
      }
      for (const source of [reply, envelope]) {
        if (object(source) && ['driveDocument', 'documentIdentity'].some(key => Object.hasOwn(source, key))
          && !documentIdentityOf(source)) missing = true;
        const binding = source?.screenProof?.document;
        if (binding == null) continue;
        if (differs('binding', binding)) return true;
        keys.add('binding');
      }
      if (first && endpoint) {
        if (previousUrl && !values.has('url')) values.set('url', previousUrl); // a conflict signal, not an attested URL
        first = false;
      }
      if (keys.size) link([...keys], endpoint, !readOnly);
      else if (!endpoint && needsIdentity && !readOnly) missing = true;
      return false;
    },
    markUnbound() { missing = true; },
    bound() { return !missing && groups.length > 0 && groups.every(group => group.bound || !group.requiresBinding); },
  };
}
