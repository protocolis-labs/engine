// READCOST34: JSON-only post-step look policy. The table is the decision source.
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const json = (x, seen = new Set()) => {
  if (x === null || typeof x === 'string' || typeof x === 'boolean') return true;
  if (typeof x === 'number') return Number.isFinite(x);
  if (typeof x !== 'object' || seen.has(x) || (!Array.isArray(x) && Object.getPrototypeOf(x) !== Object.prototype && Object.getPrototypeOf(x) !== null)) return false;
  seen.add(x);
  const valid = Object.values(x).every(v => json(v, seen));
  seen.delete(x);
  return valid;
};
const valid = (x, keys) => object(x) && json(x) && Object.keys(x).every(k => keys.includes(k));
const invalid = () => ({ error: 'invalid_input' });
const copy = x => JSON.parse(JSON.stringify(x));
const freeze = x => { if (x && typeof x === 'object') { Object.values(x).forEach(freeze); Object.freeze(x); } return x; };
const operations = ['FIND', 'WAIT', 'FILL', 'CHECK', 'SELECT', 'CLICK', 'SEARCH', 'DISMISS', 'PRESS'];
const commands = { FIND: ['find'], WAIT: ['waitFor'], FILL: ['fill'], CHECK: ['check'], SELECT: ['fill', 'select'], CLICK: ['clickPhrase'], SEARCH: ['search', 'press'], DISMISS: ['dismiss'], PRESS: ['press'] };
const common = [['refused', 'full', 'refused'], ['page_changed', 'full', 'page_changed'], ['layer_changed', 'full', 'layer_changed']];
export const tables = freeze({
  look: operations.flatMap(op => [...common, ...(op === 'FIND' ? [['ordinary', 'none', 'find_read_only']]
    : op === 'WAIT' ? [['wait_false', 'none', 'wait_unchanged'], ['wait_true', 'full', 'wait_met'], ['ordinary', 'full', 'wait_unknown']]
    : ['FILL', 'CHECK', 'SELECT'].includes(op) ? [['same_document', 'read', 'same_document_field'], ['ordinary', 'full', 'field_unproven']]
    : [['ordinary', 'full', 'unsafe_operation']])].map(([fact, look, reason]) => ({ id: `${op}/${fact}`, op, fact, look, reason }))),
});
const present = x => x !== undefined && x !== null && x !== false && x !== '' && (!Array.isArray(x) || x.length > 0);
function layer(reply) {
  if (['appeared', 'opened', 'dialog', 'dialogs', 'newPage', 'navigated', 'navigation', 'pageChanged', 'loaded'].some(k => present(reply[k]))) return true;
  const effect = reply.effect;
  if (!present(effect)) return false;
  if (object(effect) && Object.keys(effect).length === 0) return false;
  // Unknown effects are conservatively new surface evidence; no page prose is interpreted.
  if (typeof effect === 'string') return !['none', 'unchanged', 'filled', 'checked', 'selected'].includes(effect);
  if (!object(effect)) return true;
  return Object.entries(effect).some(([key, value]) => present(value) && !(['kind', 'type'].includes(key) && ['none', 'unchanged', 'filled', 'checked', 'selected'].includes(value)));
}
const url = state => state.url ?? state.model?.url;
const optionalTypes = (value, shape) => Object.entries(shape).every(([key, type]) => value[key] == null || typeof value[key] === type);
const fieldShape = field => object(field) && optionalTypes(field, { label: 'string', placeholder: 'string', name: 'string', group: 'string', value: 'string', checked: 'boolean' });
const modelShape = model => object(model) && (model.fields === undefined || (Array.isArray(model.fields) && model.fields.every(fieldShape)));
const commandShape = command => object(command) && typeof command.op === 'string' && optionalTypes(command, { label: 'string', phrase: 'string', group: 'string', value: 'string', text: 'string', checked: 'boolean' });
const stateShape = state => object(state) && (state.model === undefined || modelShape(state.model))
  && (state.dialogs === undefined || Array.isArray(state.dialogs));
const receiptUrl = reply => reply.page?.url ?? reply.model?.url ?? reply.view?.model?.url;
const identities = value => [value, value?.page, value?.model, value?.view, value?.view?.model,
  value?.confirm, value?.confirm?.observed, value?.driveDocument].filter(object);
const identityKeys = ['since', 'documentGeneration', 'generation', 'kernelEpoch'];
const identityValues = (value, key) => identities(value).map(part => part[key]).filter(Number.isFinite);
function documentChanged(reply, previous) {
  const confirmation = reply.confirm;
  if ([confirmation, confirmation?.change, confirmation?.observed, confirmation?.observed?.change]
    .filter(object).some(part => ['navigated', 'navigation', 'newPage', 'pageChanged'].some(key => present(part[key])))) return true;
  return identityKeys.some(key => {
    const before = identityValues(previous, key), after = identityValues(reply, key);
    return before.length > 0 && after.some(value => before.some(old => old !== value));
  });
}
function sameDocument(reply, previous) {
  // An address can survive a reload/repost. A shared document identity proves continuity.
  return ['since', 'documentGeneration', 'generation'].some(key => {
    const before = identityValues(previous, key), after = identityValues(reply, key);
    return before.length > 0 && after.length > 0 && before.every(old => after.every(value => value === old));
  });
}
const completeOwnerIdentity = reply => !object(reply.driveDocument)
  || (Number.isSafeInteger(reply.driveDocument.kernelEpoch) && Number.isSafeInteger(reply.driveDocument.documentGeneration));
// A LOOK may cross a reload at an unchanged URL. Compare all evidence, including
// evidence inside the model; a partially missing owner identity is not proof.
function mixedDocuments(replies) {
  if (replies.some(r => object(r.driveDocument)) && replies.some(r => !object(r.driveDocument))) return true;
  return identityKeys.some(key => {
    const values = replies.flatMap(reply => identityValues(reply, key));
    return values.some(value => value !== values[0]);
  });
}
function factOf(op, reply, previous) {
  if (reply.error || (reply.ok !== true && !(op === 'WAIT' && reply.met === false))) return 'refused';
  if (typeof receiptUrl(reply) === 'string' && typeof url(previous) === 'string' && receiptUrl(reply) !== url(previous)) return 'page_changed';
  if (layer(reply) || documentChanged(reply, previous)) return 'layer_changed';
  if (op === 'WAIT' && reply.met === false) return 'wait_false';
  if (op === 'WAIT' && reply.met === true) return 'wait_true';
  if (['FILL', 'CHECK', 'SELECT'].includes(op) && reply.ok === true && typeof reply.page?.url === 'string'
    && typeof url(previous) === 'string' && reply.page.url === url(previous) && sameDocument(reply, previous)) return 'same_document';
  return 'ordinary';
}
export function lookAfter(input) {
  if (!valid(input, ['op', 'command', 'reply', 'previous']) || !operations.includes(input.op) || !commandShape(input.command)
    || !commands[input.op].includes(input.command.op) || !object(input.reply) || !stateShape(input.previous)) return invalid();
  const row = tables.look.find(r => r.op === input.op && r.fact === factOf(input.op, input.reply, input.previous));
  return { look: row.look, reason: row.reason };
}

// Before the batched send, select an eligible minimum. Actual receipts must validate it.
export function planLook(input) {
  if (!valid(input, ['op', 'commands', 'previous']) || !operations.includes(input.op) || !Array.isArray(input.commands)
    || !input.commands.length || input.commands.some(c => !commandShape(c)) || !stateShape(input.previous)) return invalid();
  if (input.commands.length !== 1) return { look: 'full', reason: 'unsafe_operation' };
  const command = input.commands[0];
  if (!commands[input.op].includes(command.op)) return invalid();
  const reply = { ok: true, ...(typeof url(input.previous) === 'string' ? { page: { url: url(input.previous) } } : {}), ...(input.op === 'WAIT' ? { met: false } : {}) };
  const field = ['FILL', 'CHECK', 'SELECT'].includes(input.op) && typeof url(input.previous) === 'string';
  // Planning is only an optimistic batch shape; the actual receipt must prove continuity.
  const row = field ? tables.look.find(r => r.op === input.op && r.fact === 'same_document') : null;
  const planned = row ? { look: row.look, reason: row.reason }
    : lookAfter({ op: input.op, command, reply, previous: input.previous });
  if (planned.look === 'read' && patchModel({ model: input.previous.model ?? {}, command, reply }).patched !== true) return { look: 'full', reason: 'field_unproven' };
  return planned;
}

const label = field => field.label || field.placeholder || field.name || '';
const group = x => x === 'default' || x === '' || x == null ? null : x;
function fieldIndex(model, command) {
  const name = command.label ?? command.phrase;
  const matches = (model.fields ?? []).map((field, index) => ({ field, index })).filter(({ field }) => object(field)
    && label(field) === name && (command.group === undefined || group(field.group) === group(command.group)));
  return matches.length === 1 ? matches[0].index : -1;
}
export function patchModel(input) {
  if (!valid(input, ['model', 'command', 'reply']) || !modelShape(input.model) || !commandShape(input.command) || !object(input.reply)
    || !optionalTypes(input.reply, { value: 'string', checked: 'boolean' })) return invalid();
  const { model, command, reply } = input;
  const result = copy(model);
  if (!['fill', 'check', 'select'].includes(command.op) || reply.ok !== true) return { model: result, patched: false };
  const at = fieldIndex(model, command);
  if (at < 0) return { model: result, patched: false };
  const key = command.op === 'check' ? 'checked' : 'value';
  const value = reply[key] ?? command[key];
  if (typeof value !== (key === 'checked' ? 'boolean' : 'string')) return { model: result, patched: false };
  result.fields[at][key] = value;
  return { model: result, patched: true };
}

export function lookChanged(input) {
  if (!valid(input, ['before', 'after']) || !stateShape(input.before) || !stateShape(input.after)
    || (input.before.text !== undefined && typeof input.before.text !== 'string') || (input.after.text !== undefined && typeof input.after.text !== 'string')
    || (input.after.reply !== undefined && !object(input.after.reply)) || (input.after.command !== undefined && !commandShape(input.after.command))) return invalid();
  const { before, after } = input;
  if (documentChanged(after.reply ?? {}, before) || documentChanged(after, before) || layer(after.reply ?? {}) || (Array.isArray(after.model?.dialogs) && after.model.dialogs.length && JSON.stringify(after.model.dialogs) !== JSON.stringify(before.model?.dialogs ?? [])) || (Array.isArray(after.dialogs) && after.dialogs.length && JSON.stringify(after.dialogs) !== JSON.stringify(before.dialogs ?? []))) return { changed: true, reason: 'layer_changed' };
  if (typeof url(before) === 'string' && typeof url(after) === 'string' && url(before) !== url(after)) return { changed: true, reason: 'page_changed' };
  if (after.text === undefined || before.text === after.text) return { changed: false, reason: 'unchanged' };
  if (typeof before.text !== 'string') return { changed: true, reason: 'text_changed' };
  const command = after.command;
  if (command && object(before.model) && object(after.model) && Array.isArray(before.model.fields) && Array.isArray(after.model.fields)) {
    const at = fieldIndex(before.model, command), next = fieldIndex(after.model, command);
    if (at >= 0 && next >= 0 && command.op !== 'check') {
      const oldValue = before.model.fields[at].value, newValue = after.model.fields[next].value;
      const oldLines = before.text.split('\n'), newLines = after.text.split('\n');
      if (typeof oldValue === 'string' && typeof newValue === 'string' && oldValue !== newValue && oldLines.length === newLines.length) {
        let changes = 0;
        const name = label(before.model.fields[at]);
        const exactFieldChange = oldLines.every((line, i) => {
          if (line === newLines[i]) return true;
          changes++;
          return (line === oldValue && newLines[i] === newValue)
            || (line === `${name}: ${oldValue}` && newLines[i] === `${name}: ${newValue}`);
        });
        if (exactFieldChange && changes === 1) return { changed: false, reason: 'field_words_only' };
      }
    }
  }
  return { changed: true, reason: 'text_changed' };
}

// Nominal Mac estimate from the design, not observed latency: 500ms full, 70ms read.
export function lookSummary(rows) {
  if (!Array.isArray(rows) || !json(rows) || rows.some(r => !object(r) || !['full', 'read', 'none'].includes(r.chosen)
    || typeof r.reason !== 'string' || typeof r.fallback !== 'boolean' || !Number.isFinite(r.ms) || r.ms < 0)) return invalid();
  const summary = { full: 0, read: 0, none: 0, fallback: 0, msSaved: 0 };
  for (const row of rows) {
    summary[row.chosen]++;
    summary.fallback += Number(row.fallback);
    summary.msSaved += (row.chosen === 'none' ? 500 : row.chosen === 'read' ? 430 : 0) - (row.fallback ? 500 : 0);
  }
  summary.msSaved = Math.max(0, summary.msSaved);
  return summary;
}

// Receipt assessment keeps the driver's orchestration free of look policy branches.
export function assessLook(input) {
  if (!valid(input, ['plan', 'op', 'command', 'reply', 'previous', 'after', 'replies', 'requireIdentity', 'lookOffset']) || !object(input.plan)
    || (input.requireIdentity !== undefined && typeof input.requireIdentity !== 'boolean')
    || (input.lookOffset !== undefined && (!Number.isSafeInteger(input.lookOffset) || input.lookOffset < 0))
    || !['full', 'read', 'none'].includes(input.plan.look) || typeof input.plan.reason !== 'string'
    || !stateShape(input.previous) || !stateShape(input.after) || !object(input.previous.model)
    || !Array.isArray(input.replies) || input.replies.some(r => !object(r))) return invalid();
  const { plan, op, command, reply, previous, after, replies } = input;
  let model = after.model ?? previous.model;
  const availability = fullLookAvailable({ replies: input.requireIdentity === true ? replies.slice(input.lookOffset ?? 0) : replies,
    ...(input.requireIdentity === true ? { requireIdentity: true } : {}) });
  const fresh = availability.fresh;
  const result = (fallback, reason) => ({ model: copy(fallback && fresh ? after.model ?? model : model), fallback, fresh, reason });
  const actual = lookAfter({ op, command, reply, previous });
  if (actual.error) return actual;
  if (plan.look === 'full') return result(input.requireIdentity === true ? !fresh : availability.reason === 'document_changed', availability.reason ?? plan.reason);
  if (actual.look !== plan.look) return result(true, actual.reason);
  if (plan.look === 'read') {
    const patched = patchModel({ model: previous.model, command, reply });
    if (patched.error) return patched;
    if (!patched.patched) return result(true, 'field_unproven');
    model = patched.model;
    const read = replies.at(-1);
    if (replies.length < 2 || read.ok !== true || read.error || typeof read.text !== 'string' || read.action === 'find'
      || !(typeof read.scope === 'string' || typeof read.lines === 'number')) return result(true, 'read_unavailable');
  }
  if (input.requireIdentity === true && !documentGate({ current: documentIdentityOf(previous), items: replies.map(value => ({ documentIdentity: documentIdentityOf(value), value })) }).complete) return result(true, 'look_unavailable');
  for (const receipt of replies) {
    const changed = lookChanged({ before: previous, after: { ...after, model, command, reply: receipt } });
    if (changed.error) return changed;
    if (changed.changed) return result(true, changed.reason);
  }
  return result(false, actual.reason);
}

export function fullLookAvailable(input) {
  if (!valid(input, ['replies', 'requireIdentity'])
    || (input.requireIdentity !== undefined && typeof input.requireIdentity !== 'boolean') || !Array.isArray(input.replies) || input.replies.some(r => !object(r))) return invalid();
  const { replies } = input, read = replies.at(-1);
  // Auto supplies command-aligned describe/read receipts, never an incidental act model.
  if (input.requireIdentity === true && (replies.length !== 2 || replies.some(reply => !completeOwnerIdentity(reply)))) return { fresh: false };
  if (!read || read.ok !== true || read.error || read.action === 'find' || typeof read.text !== 'string'
    || !(typeof read.scope === 'string' || typeof read.lines === 'number') || layer(read)) return { fresh: false };
  let at = -1, model = null;
  for (let i = 0; i < replies.length - 1; i++) {
    const r = replies[i], m = r.model ?? r.view?.model;
    if (r.ok === true && !r.error && object(m) && typeof m.schema === 'string' && m.schema.startsWith('apc-surface-model')) {
      at = i; model = m;
    }
  }
  if (at < 0 || replies.slice(at + 1).some(r => r.ok !== true || r.error)) return { fresh: false };
  if (input.requireIdentity !== true && mixedDocuments(replies.slice(at))) return { fresh: false, reason: 'document_changed' };
  if (input.requireIdentity === true && !documentGate({ current: documentIdentityOf(read), items: replies.slice(at).map(value => ({ documentIdentity: documentIdentityOf(value), value })) }).complete)
    return { fresh: false, reason: documentIdentityOf(read) && documentIdentityOf(replies[at]) ? 'document_changed' : 'look_unavailable' };
  if (typeof read.page?.url === 'string' && typeof model.url === 'string' && read.page.url !== model.url) return { fresh: false };
  return { fresh: true };
}


// One document boundary for Auto. Producers attach identity; consumers never relabel.
export function documentIdentityOf(value) {
  if (!object(value)) return null;
  // Explicit invalid provenance cannot fall back to another alias or a model's since.
  if (['documentIdentity', 'driveDocument'].some(key => Object.hasOwn(value, key) && !identityShape(value[key]))) return null;
  const parts = [value.documentIdentity, value.driveDocument, value, value.model, value.view?.model,
    value.confirm, value.confirm?.observed].filter(object);
  if (parts.some(part => ['kernelEpoch', 'documentGeneration', 'generation'].some(key => part[key] != null && !Number.isSafeInteger(part[key]))
    || ['since', 'documentSince'].some(key => part[key] != null && !Number.isFinite(part[key])))) return null;
  const values = key => parts.map(p => p[key]).filter(Number.isFinite);
  const epoch = values('kernelEpoch'), generation = [...values('documentGeneration'), ...values('generation')], since = [...values('since'), ...values('documentSince')];
  if ([epoch, generation, since].some(xs => xs.some(x => x !== xs[0]))) return null;
  if (!(epoch.length && generation.length) && !since.length) return null;
  return { kernelEpoch: epoch[0] ?? null, documentGeneration: generation[0] ?? null, since: since[0] ?? null };
}
const identityShape = value => object(value) && Object.keys(value).every(key => ['kernelEpoch', 'documentGeneration', 'since'].includes(key))
  && ['kernelEpoch', 'documentGeneration'].every(key => value[key] == null || Number.isSafeInteger(value[key]))
  && (value.since == null || Number.isFinite(value.since))
  && ((Number.isSafeInteger(value.kernelEpoch) && Number.isSafeInteger(value.documentGeneration))
    || value.kernelEpoch == null && value.documentGeneration == null && Number.isFinite(value.since));
export function sameDocumentIdentity(a, b) {
  return Boolean(identityShape(a) && identityShape(b) && ['kernelEpoch', 'documentGeneration', 'since'].every(key => (a[key] ?? null) === (b[key] ?? null)));
}
export function documentGate({ current, items = [] } = {}) {
  const nested = value => {
    if (!value || typeof value !== 'object') return true;
    if (Object.hasOwn(value, 'documentIdentity') && !sameDocumentIdentity(current, value.documentIdentity)) return false;
    return Object.entries(value).every(([key, child]) => key === 'documentIdentity' || nested(child));
  };
  if (!Array.isArray(items)) return { items: [], dropped: [], complete: false };
  const kept = [], dropped = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (item && sameDocumentIdentity(current, item.documentIdentity) && nested(item.value)) kept.push(item);
    else dropped.push(i);
  }
  return { items: kept, dropped, complete: dropped.length === 0 };
}
