// Optional output advice, never an action token. Synchronous and deterministic;
// validates the complete delivered snapshot plus exact array slots/full row bytes.
import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.mjs';
import { sameDocumentIdentity } from './pure/look-skip.mjs';
const hash = value => createHash('sha256').update(canonicalJson(value)).digest('hex');
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
const keys = (value, expected) => value && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).sort().join(',') === expected.slice().sort().join(',');
function snapshot(model) {
  // Adaptive adds this alias to the model after reading the reply. Its identity
  // is validated independently; all owner-delivered model bytes remain bound.
  const { navigationRank, documentIdentity, ...body } = model;
  return body;
}
export function makeNavigationHint(model, document, task, order) {
  try {
    if (!sameDocumentIdentity(document, document) || typeof task !== 'string' || !task.trim()
      || !Array.isArray(model.links) || !order.length || order.length > 32) return null;
    const hint = { version: 'navigation-rank.v1', modelDigest: model.modelDigest,
      snapshot: hash(snapshot(model)), document, task: hash(task),
      order: order.map(at => ({ at, row: hash(model.links[at]) })) };
    return validateNavigationHint(model, { hint, document, task }) ? hint : null;
  } catch { return null; }
}
export function validateNavigationHint(model, { hint = model?.navigationRank, document = model?.documentIdentity, task } = {}) {
  // No hashing, allocations or async work for the absent/off path.
  if (!hint) return null;
  try {
    if (!keys(hint, ['version', 'modelDigest', 'snapshot', 'document', 'task', 'order'])
      || hint.version !== 'navigation-rank.v1' || !digest(hint.modelDigest)
      || hint.modelDigest !== model.modelDigest || !digest(hint.snapshot) || !digest(hint.task)
      || typeof task !== 'string' || hash(task) !== hint.task
      || !sameDocumentIdentity(hint.document, document)
      || !Array.isArray(model.links) || model.links.length > 1024
      || !Array.isArray(hint.order) || hint.order.length < 1 || hint.order.length > 32
      || hash(snapshot(model)) !== hint.snapshot) return null;
    const seen = new Set();
    for (const row of hint.order) {
      if (!keys(row, ['at', 'row']) || !Number.isSafeInteger(row.at) || row.at < 0
        || row.at >= model.links.length || seen.has(row.at) || !digest(row.row)
        || model.links[row.at]?.foreground === true || hash(model.links[row.at]) !== row.row) return null;
      seen.add(row.at);
    }
    return new Map(hint.order.map((row, rank) => [row.at, { rank, row: row.row }]));
  } catch { return null; }
}
