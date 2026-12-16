// Invocation-local observation policy. It selects existing public read operations;
// it never manufactures targets, declares task completion, or changes effort/budgets.
import { declaredCapability, normalizeComplexity } from './apc-capability-profile.mjs';
import { documentIdentityOf, sameDocumentIdentity, documentGate } from './pure/look-skip.mjs';

export const OBSERVATION_MODES = Object.freeze(['legacy', 'adaptive']);
export const OBSERVE_TOOL = Object.freeze({ type: 'function', function: {
  name: 'apc_observe', description: 'Request missing page evidence without acting. Use targets for actionable controls, facts for visible text, or both. Optional query narrows the observation. Results may remain incomplete; completion still requires APC finish.',
  parameters: { type: 'object', properties: {
    need: { type: 'string', enum: ['targets', 'facts', 'both'] },
    query: { type: 'string', minLength: 1, maxLength: 160 },
  }, required: ['need'], additionalProperties: false },
} });
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const carries = x => x === true || typeof x === 'number' && x > 0 || typeof x === 'string' && x.length > 0
  || Array.isArray(x) && x.length > 0 || object(x) && Object.keys(x).length > 0;
const reads = new Set(['read', 'describe', 'find', 'scan', 'help', 'status', 'hello']);
export function observationDocumentState(result) {
  if (!Array.isArray(result?.replies)) return { status: 'conflict', identity: null };
  const rows = result.replies.filter(object);
  const parts = rows.flatMap(r => [r, r.model, r.view?.model, r.confirm, r.confirm?.observed,
    r.documentIdentity, r.driveDocument]).filter(object);
  const fields = [['kernelEpoch'], ['documentGeneration', 'generation'], ['since', 'documentSince']];
  if (fields.some(keys => {
    const values = parts.flatMap(p => keys.map(k => p[k]).filter(x => x != null));
    return values.some(x => !Number.isFinite(x) || x !== values[0]);
  })) return { status: 'conflict', identity: null };
  const identities = rows.map(documentIdentityOf);
  const identity = identities.at(-1) ?? null;
  if (!identities.some(Boolean)) {
    // A legacy reply without an identity can be presented as unbound, never
    // combined into a certified current-document snapshot.
    const declared = rows.some(r => ['documentIdentity', 'driveDocument'].some(k => Object.hasOwn(r, k))
      || [r, r.model, r.view?.model, r.confirm, r.confirm?.observed].filter(object).some(p =>
        ['kernelEpoch', 'documentGeneration', 'generation'].some(k => p[k] != null && !Number.isSafeInteger(p[k]))
        || ['since', 'documentSince'].some(k => p[k] != null && !Number.isFinite(p[k]))
        || Number.isSafeInteger(p.kernelEpoch) && (Number.isSafeInteger(p.documentGeneration) || Number.isSafeInteger(p.generation))));
    return { status: declared ? 'conflict' : 'unbound', identity: null };
  }
  const coherent = identity && documentGate({ current: identity,
    items: rows.map((value, i) => ({ documentIdentity: identities[i], value })) }).complete;
  return { status: coherent ? 'bound' : 'conflict', identity: coherent ? identity : null };
}
export function observationCoverage(reply) {
  if (!object(reply) || reply.ok !== true || reply.code || carries(reply.error) || carries(reply.unknown)
    || carries(reply.unconfirmed) || carries(reply.changed) || carries(reply.refLost)) return 'unavailable';
  if (reply.complete === false || ['partial', 'bounded', 'truncated', 'framesCut', 'framesUnread', 'unreadFrames',
    'unlooked', 'omitted', 'hiddenTruncated', 'pending'].some(k => carries(reply[k])) || reply.query?.truncated === true) return 'partial';
  return 'bounded'; // successful output is never proof that the whole task is covered
}
export function parseObservationRequest(call) {
  if (call?.function?.name !== 'apc_observe') return null;
  try {
    const a = typeof call.function.arguments === 'string' ? JSON.parse(call.function.arguments) : call.function.arguments;
    if (!object(a) || Object.keys(a).some(k => !['need', 'query'].includes(k)) || !['targets', 'facts', 'both'].includes(a.need)
      || a.query !== undefined && (typeof a.query !== 'string' || !a.query.trim() || a.query.length > 160 || /[\x00-\x1f\x7f]/u.test(a.query))) return null;
    return { need: a.need, ...(a.query !== undefined ? { query: a.query.trim() } : {}) };
  } catch { return null; }
}
export function observationCommands({ need, query }) {
  if (!parseObservationRequest({ function: { name: 'apc_observe', arguments: { need, ...(query === undefined ? {} : { query }) } } }))
    throw TypeError('invalid_observation_request');
  const targets = { op: 'describe', ...(query ? { query } : {}) };
  const facts = query ? { op: 'find', text: query, around: 2, show: false } : { op: 'read', limit: 120, show: false };
  return need === 'targets' ? [targets] : need === 'facts' ? [facts] : [targets, facts];
}

export function createAgentObservationPolicy({ model, complexity, agentMode = true } = {}) {
  if (typeof agentMode !== 'boolean') throw TypeError('invalid_observation_agent_mode');
  // Seeds affect guidance/initial support only, never proof or admission.
  const capability = declaredCapability(model)?.class ?? 'unknown';
  const shape = normalizeComplexity(complexity) ?? 'unknown';
  let facts = 'unseen', targets = 'unseen', empty = false, unavailable = false;
  let revision = 0, explicit = 0, commands = 0, elapsedMs = 0;
  let lastEffort = null, reason = 'none', identity = null;
  const events = [];
  const event = row => { if (events.length < 64) events.push(row); };
  return Object.freeze({
    observe(batch, result) {
      const document = observationDocumentState(result), current = document.identity;
      if (document.status !== 'bound' || !sameDocumentIdentity(identity, current)) {
        revision++; facts = targets = 'unseen'; empty = false;
      }
      identity = current;
      if (document.status === 'conflict') { unavailable = true; facts = targets = 'unavailable'; return; }
      // Invalidate conservatively on every action, even failed/uncertain ones.
      // No cached page text, identity or executable reference is ever retained.
      if (batch.some(c => !reads.has(c.op) || c.then !== undefined)) {
        revision++; facts = targets = 'unseen'; empty = false; unavailable = false;
      }
      const replies = result?.replies;
      if (result?.code || result?.exit || !Array.isArray(replies) || replies.length !== batch.length) { unavailable = true; return; }
      unavailable = replies.some(r => observationCoverage(r) === 'unavailable');
      for (let i = 0; i < batch.length; i++) {
        const c = batch[i], r = replies[i];
        if (!['read', 'describe', 'find', 'scan'].includes(c.op)) continue;
        const coverage = observationCoverage(r);
        if (c.op === 'read') {
          empty = typeof r?.text !== 'string' || !r.text.trim();
          facts = empty && coverage !== 'unavailable' ? 'missing' : coverage;
        }
        // A query or find result is deliberately not treated as whole-page coverage.
        if (c.op === 'describe' || c.op === 'scan') targets = coverage === 'unavailable' ? coverage : c.query ? 'partial' : coverage;
        if (c.op === 'find' && (r?.found === false || coverage === 'partial')) facts = 'partial';
      }
    },
    prepare({ effort = 'unknown', route = 'apc', remainingMs, turn = 0, request = null } = {}) {
      if (!['unknown', 'default', 'low', 'medium', 'high', 'xhigh'].includes(effort)) effort = 'unknown';
      if (request && !parseObservationRequest({ function: { name: 'apc_observe', arguments: request } }))
        return { commands: [], note: 'Invalid observation request.' };
      const effortChanged = lastEffort !== effort;
      lastEffort = effort;
      if (effortChanged) event({ kind: 'effort', turn, requested: effort, agentMode });
      // Partial page output, a model label, or increased reasoning does not prove
      // that the task needs another browser read. Only an explicit request adds
      // evidence. No pre-chat guidance is injected into the original prompt.
      if (!request) return { commands: [], note: '' };
      if (route !== 'apc') return { commands: [], note: 'Use current MCP tools for observations; old APC targets are unavailable.' };
      // Admission is checked between settled requests, not by abandoning an
      // in-flight operation. The original owner/task deadlines remain in force.
      if (!(remainingMs >= 5000) || commands >= 8 || elapsedMs >= 5000)
        return { commands: [], note: 'Observation allowance exhausted; original task/time/turn limits still apply.' };
      if (explicit >= 4)
        return { commands: [], note: 'Explicit observation allowance exhausted. Use existing APC tools within the original task budget.' };
      const next = observationCommands(request);
      if (commands + next.length > 8) return { commands: [], note: 'Observation allowance exhausted.' };
      explicit++; commands += next.length; reason = 'agent_request';
      event({ kind: 'request', reason, turn, revision, operations: next.map(c => c.op), requested: effort });
      return { commands: next, note: 'Requested page evidence; partial or absent content is not a negative fact. APC finish remains required.', reason };
    },
    account(ms) { if (Number.isFinite(ms) && ms > 0) elapsedMs += ms; },
    snapshot() { return { policy: 'agent-observation-request-only-v2', agentMode, capability, capabilityEvidence: 'uncalibrated_policy_seed', complexity: shape,
      automaticBatches: 0, explicitBatches: explicit, commands, ms: elapsedMs, facts, targets,
      requestedEffort: lastEffort, coverage: 'not_task_completeness', events: events.map(x => ({ ...x })) }; },
  });
}
