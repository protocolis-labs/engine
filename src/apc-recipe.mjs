import { recipeSlotParts, recipeSlotValue, recipePathSlotValue, recipeBoundValueDigest } from './apc-recipe-slot-shapes.mjs';
// Pure recording core. Inputs are respond-seam receipts, not an authority to
// act. In particular, a recipe can never grant access to a credential.
import { createHash, createHmac } from 'node:crypto';
import { domainToUnicode } from 'node:url';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';
import { getDomain, getDomainWithoutSuffix } from 'tldts';
import { personalIn } from './browser-page-facet-address.mjs';
import { sameTaskFinishRevision } from './task-page-revision.mjs';
import { projectWitness, checkStep, isReadOnlyCommand, recipeUrlShape, validRecipePathShape, literalPathSegment, actedAnywhere } from './apc-recipe-replay.mjs';
import { recipeCaseFold } from './apc-recipe-casefold.mjs';
import { WRITE_WORDS } from './apc-act-write.mjs';

import { recipePageBlocked } from './apc-recipe-page-state.mjs';
import { sendContinuation, SHAPE_VERSIONS, SEND_BARRIERS } from './pure/send-continuation.mjs';

export const RECIPE_SCHEMA = 'apc-recipe.v1';
// Shape semantics cannot be recovered from a prior wildcard. Old recordings
// must be re-recorded; the store leaves old versions and their sidecars intact.
// 6 (17 Oct 2026) may hold sends before its last step; 5 (one barrier, last) stays valid and written otherwise.
export const RECIPE_SHAPE_VERSION = 6;
export const RECIPE_SHAPE_MIN_VERSION = 5;
export const RECIPE_LIMITS = Object.freeze({ steps: 32, slots: 16, bytes: 32 * 1024 });
const READS = new Set(['describe', 'read', 'extract', 'find', 'waitFor']);
const PARAMETERS = Object.freeze({
  find: ['text', 'around', 'frame', 'show', 'dialog'],
  navigate: ['url', 'back', 'forward', 'dialog'], back: ['dialog'], forward: ['dialog'],
  clickPhrase: ['phrase', 'within', 'pick', 'dialog', 'settle', 'follow', 'text'],
  fill: ['label', 'value', 'group', 'pick', 'within', 'typeOnly', 'dialog'],
  check: ['phrase', 'checked', 'group', 'pick', 'within', 'dialog'],
  search: ['text', 'label', 'dialog'], refine: ['filters', 'sort', 'address', 'dialog'],
  scroll: ['to', 'times', 'dialog'], hover: ['phrase', 'pick', 'within', 'dialog'],
  waitFor: ['text', 'gone', 'timeoutMs', 'ms', 'dialog'], dismiss: ['dialog'], dismissConsent: ['dialog'],
  submit: ['label', 'value', 'group', 'awaitReply', 'replyTimeoutMs', 'dialog'],
  press: ['key', 'label', 'within', 'pick', 'settle', 'dialog'],
  describe: ['links', 'query', 'full', 'dialog'], read: ['limit', 'frame', 'show', 'dialog'],
  extract: ['what', 'near', 'fields', 'sort', 'pages', 'limit', 'links', 'from', 'where', 'offset', 'budget', 'keys', 'like', 'pageTurn', 'show', 'dialog'],
});
// Protocol counts are not page content. Keep only native bounded integers;
// this exemption never applies recursively to where/like or data-tree keys.
// The engine's full drive observation has one fixed breadth. It is a
// protocol constant on this command, including in the final privacy scan.
const driveLookCount = (command, key) => command.op === 'describe' && command.full === true && key === 'links' && command.links === 300;
function numericOption(op, key, value) {
  const bounds = { limit: [1, op === 'read' ? 16_384 : 200], pages: [1, 10], offset: [0, 100_000],
    budget: [0, 8_000], times: [1, 10], timeoutMs: [0, 60_000], ms: [0, 30_000],
    replyTimeoutMs: [0, 90_000], links: [0, 200], pick: [0, 7], around: [0, 5], frame: [0, 15] };
  const range = bounds[key];
  return range && Number.isSafeInteger(value) && value >= range[0] && value <= range[1];
}
export const IGNORED = new Set(['hello', 'help', 'ping', 'verify', 'taskReport', 'settle']);
const FORBIDDEN = /^(?:broker|identity|challenge)|^(?:upload|download|runFlow|dispatch|clearCookies|holdChallenge)$/u;
const SENDING = WRITE_WORDS; // the one list every place that falls back to words shares (src/apc-act-write.mjs)
const SLOT_KINDS = new Set(['value', 'refine', 'query', 'path', 'identity', 'dialog', 'text', 'credential']);
const EFFECTS = ['target_state', 'region_state', 'new_node', 'nothing', 'unreadable'];
// Closed vocabulary from vendor/playwright-aria/upstream/injected/roleUtils.ts.
// The pin is owner evidence, never a bindable command argument. Unknown
// page-controlled roles (including tag-name fallbacks) cannot become pins.
const PIN_ROLES = new Set(('alert alertdialog application article banner blockquote button caption cell checkbox code columnheader combobox '
  + 'complementary contentinfo definition deletion dialog directory document emphasis feed figure form generic grid gridcell group heading img '
  + 'insertion link list listbox listitem log main mark marquee math menu menubar menuitem menuitemcheckbox menuitemradio meter navigation none note '
  + 'option paragraph presentation progressbar radio radiogroup region row rowgroup rowheader scrollbar search searchbox separator slider '
  + 'spinbutton status strong subscript superscript switch tab table tablist tabpanel term textbox time timer toolbar tooltip tree treegrid treeitem').split(' '));
// Protocol vocabulary is not page content. Any other value in these fields
// needs the same provenance/scan as an ordinary literal (or becomes a pause).
const KIND_WORDS = Object.freeze({
  widgetKind: ['tab', 'switch', 'checkbox', 'radio', 'option', 'treeitem', 'menuitem', 'menuitemradio', 'menuitemcheckbox'],
  focusRole: ['textbox', 'button', 'link', 'combobox', 'checkbox', 'radio', 'searchbox', 'spinbutton'],
  searchedBy: ['Enter', 'button'],
  layer: ['dialog', 'consent', 'modal', 'popover'],
});
const decode = value => String(value).replace(/(?:%[0-9a-f]{2})+/giu, part => {
  try { return decodeURIComponent(part); } catch { return part; }
});
const choiceWidget = (kind, state) => ['radio', 'checkbox', 'menuitemradio', 'menuitemcheckbox', 'option', 'treeitem', 'switch'].includes(kind)
  || typeof state?.selected === 'boolean' || typeof state?.checked === 'boolean';
// One comparison form for issued strings and page literals. A transform can
// expose another encoding, so a single ordered pass is not sufficient.
function normalizeToFixedPoint(value) {
  let current = String(value ?? '');
  for (let round = 0; round < 8; round++) {
    const next = decode(current.normalize('NFKC'))
      .replace(/\bxn--[a-z0-9-]+/giu, host => domainToUnicode(host) || host)
      .normalize('NFKC').replace(/\s+/gu, ' ').trim().toUpperCase().toLowerCase();
    if (next === current) return next;
    current = next;
  }
  return current;
}
const wordsOf = value => recipePathSlotValue(normalizeToFixedPoint(value)).replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
  .replace(/\b0+(?=\d)/gu, '');
// Adjacent parts share the path-slot accent/separator equality class.
const joinedWords = value => {
  const parts = wordsOf(value).split(' ').filter(Boolean), joined = [...parts];
  for (let start = 0; start < parts.length; start++) {
    let word = parts[start];
    for (let end = start + 1; end < Math.min(parts.length, start + 8); end++) { word += parts[end]; joined.push(word); }
  }
  return joined;
};
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const unwrap = value => object(value?.result) ? { ...value, ...value.result } : value ?? {};
const revisionOf = row => row.revision ?? row.meta?.revision ?? null;
const keysOnly = (value, keys) => object(value) && Object.keys(value).every(key => keys.includes(key));
const stable = value => Array.isArray(value) ? value.map(stable) : object(value)
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, stable(value[key])])) : value;
export const recipeDigest = recipe => {
  const { recordDigest, ...body } = recipe;
  return createHash('sha256').update(JSON.stringify(stable(body))).digest('hex');
};
function strings(value, out = [], depth = 0) {
  if (depth > 32) throw new Error('bounds');
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) for (const item of value) strings(item, out, depth + 1);
  else if (object(value)) for (const item of Object.values(value)) strings(item, out, depth + 1);
  return out;
}
// Only data-bearing literals enter the scan. Schema keys, op names, kinds,
// counts and digests are not page or agent content.
function literalContents(recipe, includeOrigins = true, includeShapes = true, originsOnly = false) {
  const out = [];
  const add = value => { if (!originsOnly && (typeof value === 'string' || Number.isFinite(value))) out.push(String(value)); };
  const origin = value => {
    try { if (includeOrigins) out.push(domainToUnicode(new URL(value).hostname)); } catch { throw new Error('address'); }
  };
  const at = place => { if (place) {
    origin(place.origin);
    if (includeShapes && !validRecipePathShape(place.pathShape)) add(place.pathShape);
  } };
  const data = value => {
    if (typeof value === 'string' || Number.isFinite(value)) add(value);
    else if (Array.isArray(value)) value.forEach(data);
    else if (object(value) && !value.$slot) {
      if (value.$url) {
        origin(value.$url.origin); value.$url.path.forEach(data);
        value.$url.query.forEach(q => { data(q.key); data(q.value); }); data(value.$url.hash);
      } else for (const [key, child] of Object.entries(value)) { add(key); data(child); }
    }
  };
  const template = value => {
    for (const [key, child] of Object.entries(value ?? {})) {
      if (key === 'then') template(child);
      else if (key === 'dialog') { if (object(child)) data(child.text); }
      else if (!['op', 'key'].includes(key) && !numericOption(value.op, key, child) && !driveLookCount(value, key)) data(child);
    }
  };
  at({ origin: recipe.origin, pathShape: recipe.entryKey });
  for (const step of recipe.steps) {
    template(step.template); at(step.shapes?.before); at(step.shapes?.after); at(step.witness?.page); at(step.pin?.destShape);
    for (const facet of step.witness?.facets ?? []) data(facet.name);
    data(step.pin?.windowTarget);
    for (const key of ['widgetKind', 'focusRole', 'searchedBy']) {
      if (!KIND_WORDS[key].includes(step.witness?.[key])) data(step.witness?.[key]);
    }
    if (!KIND_WORDS.layer.includes(step.layer?.kind)) data(step.layer?.kind);
  }
  return out;
}
function screenPersonal(recipe) {
  // Observed routing origins are mandated metadata, including IP hosts.
  // Exclude only those structured origins; every other literal stays screened.
  if (literalContents(recipe, false).some(text => personalIn(normalizeToFixedPoint(text)) || /[\x00-\x1f\x7f]/u.test(text))) throw new Error('literal_scan');
}
function hasBrokerRef(value) {
  return strings(value).some(text => text.startsWith('broker'));
}
function uncertainInput(reply) {
  const acted = actedAnywhere(reply), seen = new Set();
  const failed = value => {
    if (!value || typeof value !== 'object' || seen.has(value)) return false;
    seen.add(value);
    return value.ok === false || Object.values(value).some(failed);
  };
  return acted === 'unknown' || acted === true && failed(reply);
}
function clickWithoutInput(command, reply) {
  const acted = actedAnywhere(reply), activated = unwrap(reply).activated;
  return command.op === 'clickPhrase' && activated !== true && (activated === false || acted === false)
    && acted !== true && acted !== 'unknown';
}
function pageUrl(reply, row) {
  return reply._landed?.url ?? row?.reply?._landed?.url ?? row?.pageUrl ?? row?.meta?.pageUrl ?? reply.page?.url ?? reply.view?.page?.url ?? reply.model?.page?.url ?? null;
}
function place(url, shapeKey, privateValue) {
  if (!url) return null;
  try {
    const u = new URL(url);
    if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password) throw new Error();
    return { origin: u.origin, pathShape: recipeUrlShape(u, shapeKey, privateValue) };
  } catch { throw new Error('address'); }
}
// The sole provenance decision: exact page text/hrefs observed before input.
// Receipt prose, URL receipts and arbitrary metadata are deliberately absent.
// They can echo agent commands without demonstrating page-provided content.
function pageProvided(records, close) {
  const candidates = [], origins = new Set(), issued = new Map(), pageTexts = new Map();
  let index = 0;
  // Same native page-text vocabulary as projectWitness (§11). Hrefs also
  // establish address provenance here, but never general read presence.
  const textKeys = new Set(['text', 'name', 'label', 'title', 'heading', 'href', 'destination', 'description', 'content',
    'value', 'line', 'phrase', 'headings', 'alerts', 'images', 'draggables', 'placeholder', 'shows', 'options',
    'context', 'says', 'buttons', 'sample', 'under', 'before', 'after', 'columns', 'rows',
    'price', 'date', 'time', 'author', 'reviews', 'rating', 'image', 'markers', 'pages', 'facet', 'results']);
  const containers = new Set(['page', 'model', 'controls', 'links', 'sections', 'items', 'records', 'children', 'fields',
    'activations', 'steps', 'dialogs', 'list', 'lines', 'hits', 'facts', 'hidden', 'facets', 'groups', 'sort', 'range',
    'tables', 'also', 'frames', 'next', 'previous']);
  const contextual = (key, ancestors) => key === 'next' && ancestors.at(-1) === 'list'
    || key === 'current' && ancestors.at(-1) === 'sort'
    || ['min', 'max'].includes(key) && ancestors.at(-1) === 'range'
    || key === 'applied' && ancestors.includes('facets') || key === 'path' && ancestors.includes('hidden');
  const collect = (value, key = '', ancestors = []) => {
    if (key === 'name' && (ancestors.includes('fields') || ancestors.includes('frames'))) return;
    if (key === 'label' && ancestors.includes('dialogs') && value === 'dialog') return;
    if (['next', 'previous'].includes(value) && (key === 'next' && ancestors.at(-1) === 'list'
      || key === 'phrase' && ['next', 'previous'].includes(ancestors.at(-1)))) return;
    if (typeof value === 'string' && (textKeys.has(key) || contextual(key, ancestors))) {
      if (!pageTexts.has(value)) {
        const words = wordsOf(value);
        pageTexts.set(value, { text: ` ${words} `, tokens: new Set(words.split(' ').filter(Boolean)) });
      }
      candidates.push({ ...pageTexts.get(value), index });
    }
    else if (Array.isArray(value)) value.forEach(item => collect(item,
      key === 'lines' ? 'line' : ['items', 'records'].includes(key) ? 'content' : key, ancestors));
    else if (object(value)) for (const [k, v] of Object.entries(value)) {
      if (!(k === 'label' && v === value.alias) && (textKeys.has(k) || containers.has(k) || contextual(k, [...ancestors, key]))) collect(v, k, [...ancestors, key]);
    }
  };
  // All command data participates, not just fill values. Compare each page
  // occurrence to earlier commands so a later click cannot taint a label the
  // page originally supplied. Task words have the explicit structural exception.
  const supply = (value, numbers = false) => {
    if (typeof value === 'string' || numbers && Number.isFinite(value)) {
      for (const token of [wordsOf(value), ...joinedWords(value)]) if (token && !issued.has(token)) issued.set(token, index);
    } else if (Array.isArray(value)) value.forEach(child => supply(child, numbers));
    else if (object(value)) for (const [key, child] of Object.entries(value)) { supply(key); supply(child, numbers); }
  };
  const commandData = command => {
    for (const [key, value] of Object.entries(command)) {
      if (['op', 'task'].includes(key)) continue;
      supply(value, ['where', 'like'].includes(key) || key !== 'then' && (object(value) || Array.isArray(value)));
    }
  };
  for (const row of records) {
    if (row === close) break;
    index += 1;
    const c = row.command ?? {}, reply = unwrap(row.reply);
    commandData(c);
    if (['fill', 'submit', 'search', 'refine', 'eval'].includes(c.op) || c.value !== undefined || c.dialog?.text !== undefined
      || c.op === 'clickPhrase' && c.text !== undefined || c.op === 'press' && !/^(?:enter|return)$/iu.test(c.key ?? '')) break;
    if (['eval', 'finish', 'verify'].includes(c.op) || reply.ok !== true) continue;
    try { origins.add(domainToUnicode(new URL(pageUrl(reply, row)).hostname)); } catch {}
    for (const key of [...containers, ...(READS.has(c.op) && c.op !== 'waitFor' ? textKeys : [])]) if (reply[key] !== undefined) collect(reply[key], key);
    if (c.op === 'read') collect(reply.text, 'text');
    const view = viewOf(c), viewReply = unwrap(reply.view);
    if (view && viewReply.ok === true) {
      for (const key of [...containers, ...textKeys]) if (viewReply[key] !== undefined) collect(viewReply[key], key);
      if (view.op === 'read') collect(viewReply.text, 'text');
    }
  }
  const queries = new Map();
  return (literal, routingOrigin = false, structuralToken = false) => {
    if (typeof literal !== 'string' || literal.length === 0) return false;
    if (routingOrigin) return origins.has(literal);
    if (!queries.has(literal)) {
      const words = wordsOf(literal), tokens = [words, ...joinedWords(literal)];
      queries.set(literal, { words, issuedAt: Math.min(...tokens.filter(token => issued.has(token)).map(token => issued.get(token))) });
    }
    const query = queries.get(literal);
    return candidates.some(candidate => query.issuedAt > candidate.index && (structuralToken
      ? candidate.tokens.has(query.words) : candidate.text.includes(` ${query.words} `)));
  };
}
function sensitive(records, options, includeTasks = true, provided = () => false, shapes = false, finishDomainLabel = null, otherValues = []) {
  const values = [], tasks = [options.taskText ?? ''], answers = [], finishTexts = [];
  strings(options.answers ?? [], answers);
  const tokens = value => joinedWords(value).filter(token => token.length >= 3);
  const collect = value => {
    if (typeof value === 'number' || typeof value === 'boolean') values.push(String(value));
    else strings(value, values);
  };
  otherValues.forEach(collect);
  const collectCommand = c => {
    if (['fill', 'submit'].includes(c.op)) collect(c.value);
    if (['search', 'waitFor', 'clickPhrase'].includes(c.op)) collect(c.text);
    if (c.op === 'describe') collect(c.query);
    if (c.op === 'refine') { collect(c.filters); collect(c.sort); }
    if (c.where !== undefined) collect(c.where);
    if (c.like !== undefined) collect(c.like);
    if (c.dialog?.text) collect(c.dialog.text);
    for (const key of ['url', 'from']) if (typeof c[key] === 'string' && /^https?:/u.test(c[key])) {
      const u = new URL(c[key]);
      // URL paths and query names are agent input too. Page-first structural
      // words remain eligible; URL receipts alone cannot establish provenance.
      for (const value of [...(shapes ? [] : [decode(u.pathname)]), ...u.searchParams.keys()]) {
        if (wordsOf(value).split(' ').some(token => token && !provided(token, false, true))) collect(value);
      }
      for (const value of u.searchParams.values()) collect(value);
      if (u.hash) collect(u.hash.slice(1));
    }
    const view = viewOf(c);
    if (view) collectCommand(view);
  };
  let typedKeys = '';
  for (const row of records) {
    const c = row.command ?? {};
    if (c.op === 'press' && typeof c.key === 'string' && [...c.key].length === 1) {
      typedKeys += c.key; collect(typedKeys);
    } else typedKeys = '';
    if (c.task) tasks.push(c.task);
    collectCommand(c);
    if (c.op === 'finish') { strings(c.text, finishTexts); strings(c.what, answers); }
    if (c.op === 'verify') strings(c.answer, answers);
  }
  const needles = new Set();
  const add = (source, structural = false, answerOrigin = false) => {
    const parts = wordsOf(source).split(' ');
    for (let i = 0; i < parts.length; i++) {
      const a = parts[i], b = parts[i + 1];
      if (a.length >= 3 && (!answerOrigin || a !== finishDomainLabel)
        && (!structural || !provided(a, false, true))) needles.add(a);
      if (a && b && a.length + b.length >= 3 && (!structural || !provided(a, false, true) || !provided(b, false, true))) {
        needles.add(a + b); needles.add(b + a);
      }
    }
  };
  [...values, ...answers].forEach(v => add(v));
  finishTexts.forEach(v => add(v, false, true));
  if (includeTasks) tasks.forEach(v => add(v, true));
  const exactValues = new Set(values.map(wordsOf).filter(Boolean));
  const privateText = shapes ? [...values, ...answers, ...finishTexts, ...(includeTasks ? tasks : [])].map(normalizeToFixedPoint) : [];
  return text => exactValues.has(wordsOf(text)) || tokens(text).some(token => needles.has(token))
    || shapes && normalizeToFixedPoint(text).length >= 3 && privateText.some(value => value.includes(normalizeToFixedPoint(text)));
}
const FIND_TASK_STOPWORDS = new Set('a an to of in on at is it by or as be do go if me my no so up us we'.split(' '));
function taskFindOverlap(records, options) {
  const tokens = new Set([options.taskText ?? '', ...records.map(row => row.command?.task ?? '')]
    .flatMap(text => wordsOf(text).split(' ')).filter(token => token.length >= 2 && !FIND_TASK_STOPWORDS.has(token)));
  return text => wordsOf(text).split(' ').some(token => tokens.has(token));
}
// REPLAYDESIGN27: an op that can land on more than one document inside one command (a paginating extract) cannot say
// which of its landings wrote by itself; with own writes it is a barrier, never a permitted step.
const multiLanding = command => {
  if (command?.op === 'extract' && Number(command.pages) > 1) return true;
  // A paginating view on another command (`then: {op:'extract', pages}` or `then:'extract'` with `pages`) too.
  let view = null; try { view = viewOf(command); } catch { return true; }
  return view?.op === 'extract' && Number(view.pages) > 1;
};
function writeSeen(row, reply, url) {
  if (['sent', 'effectDispatched', 'uploaded', 'attached'].some(key => reply[key] === true)) {
    if (row.command.op !== 'submit' || row.form?.method?.toUpperCase() !== 'GET') return true;
  }
  if (row.ownWrites === true && (multiLanding(row.command) || row.ownWritesElsewhere === true)) return true;
  const observation = row.writeObservation ?? row.meta?.writeObservation;
  const site = address => { try { const host = new URL(address).hostname; return getDomain(host) ?? host; } catch { return null; } };
  return (observation?.requests ?? []).some(request => {
    const method = String(request.method ?? '').toUpperCase();
    if (!method || ['GET', 'HEAD', 'OPTIONS'].includes(method)) return false;
    return request.resourceType === 'document' || request.topLevel === true || (site(url) !== null && site(request.url) === site(url));
  });
}
export const protectedInput = (row, reply = unwrap(row.reply)) => ['fill', 'submit'].includes(row.command.op)
  && Boolean(row.protectedField || row.meta?.protectedField || reply.protectedField || reply.field?.protected || reply.protected === true);
const protectedDigest = (value, key) => createHmac('sha256', key).update(recipePathSlotValue(value)).digest('hex');
export function recipeProtectedDigests(records, key) {
  return new Set(records.filter(row => object(row?.command) && protectedInput(row))
    .flatMap(row => strings([row.command.value, row.command.dialog?.text])).map(value => protectedDigest(value, key)));
}
// Recording coverage probes and sealing must agree on which acts can send.
export function recipeActNeedsWriteWitness(command) {
  return ['clickPhrase', 'search', 'check', 'refine', 'dismiss', 'submit', 'press'].includes(command.op);
}
// A bare wait is passive, but its dialog policy can accept a consequential
// dialog. Keep this classification shared with recording and replay lineage.
export const recipeSettleMayAct = (command, rawReply = {}) => command?.op === 'settle'
  && (command.dialog !== undefined && command.dialog !== null && command.dialog !== 'dismiss'
    || (unwrap(rawReply)?.dialogs ?? []).some(dialog => dialog.accepted === true || dialog.answered === 'accepted'));
function barrierOf(row, reply, url) {
  const c = row.command, op = c.op;
  if (protectedInput(row, reply) || (row.act ?? row.meta?.act)?.protectedContext === true) return { kind: 'credential' };
  // Legacy consent dismissal accepts controls; it is not a proof that an
  // already-recorded blocking layer was conditionally closed.
  if (op === 'dismissConsent') return { kind: 'consequential', reason: 'sending' };
  if (op === 'dismiss' && !(row.layer ?? row.meta?.layer)?.kind) return { kind: 'agent', reason: 'layer_unknown' };
  if (c.pick !== undefined) return { kind: 'agent', reason: 'positional_pick' };
  if (reply.opened?.length || reply.held?.length || c.follow === true) return { kind: 'agent', reason: 'window' };
  if (c.dialog === 'accept' || c.dialog?.accept === true || c.dialog?.action === 'accept'
    || (reply.dialogs ?? []).some(dialog => dialog.accepted === true || dialog.answered === 'accepted')) return { kind: 'consequential', reason: 'dialog_accept' };
  const observation = row.writeObservation ?? row.meta?.writeObservation;
  const form = row.form ?? row.meta?.form ?? reply.form;
  const get = form?.method?.toUpperCase() === 'GET';
  if (recipeActNeedsWriteWitness(c) && observation?.observable !== true) return { kind: 'consequential', reason: 'write_unobservable' };
  if (writeSeen(row, reply, url)) return { kind: 'consequential', reason: 'write_observed' };
  if (['clickPhrase', 'submit', 'press', 'search'].includes(op) && form?.method && !get) return { kind: 'consequential', reason: 'form_method' };
  if (!get && (op === 'submit' || (op === 'press' && /^(?:enter|return)$/iu.test(c.key ?? ''))
    || (['clickPhrase', 'press'].includes(op) && SENDING.test(`${c.phrase ?? ''} ${c.label ?? ''}`)))) return { kind: 'consequential', reason: 'sending' };
  return null;
}
const VIEW_KEYS = { waitFor: ['text', 'gone', 'timeoutMs', 'ms'], describe: ['links', 'query', 'full'], read: ['limit', 'frame', 'show'],
  extract: ['what', 'limit', 'links', 'fields', 'sort', 'pages', 'show'], find: ['text', 'around', 'frame', 'show'] };
export function viewOf(command) {
  const spec = command.then;
  if (spec == null) return null;
  const keep = (source, op) => Object.fromEntries(VIEW_KEYS[op].filter(key => source[key] !== undefined).map(key => [key, source[key]]));
  let view;
  if (typeof spec === 'string' && VIEW_KEYS[spec]) {
    view = { op: spec, ...keep(command, spec) };
    if (command.op === 'refine') delete view.sort;
  } else if (object(spec)) {
    if (VIEW_KEYS[spec.op]) view = { op: spec.op, ...keep(spec, spec.op) };
    else if (typeof spec.query === 'string') view = { op: 'describe', query: spec.query };
    else if (spec.find !== undefined) view = { op: 'find', text: spec.find };
    else if (spec.waitFor !== undefined) view = { op: 'waitFor', text: spec.waitFor };
    else for (const op of ['describe', 'read', 'extract']) if (spec[op] !== undefined) view = { op, ...keep(object(spec[op]) ? spec[op] : {}, op) };
  }
  if (!view && command.op !== 'settle') throw new Error('unsupported_then');
  return view;
}

// Steps after a send are kept only when they fit; else the recording ends at the last send that fits (at worst its first).
// REPLAYFIX26: the keyed digest (store shape key, the same digest setup takes of a bound value) of each
// identity slot's recorded value. Never the value itself: no plaintext of any slot leaves the episode. The
// store keeps it in a private sidecar so replay can tell a caller's re-bound value from a recipe that failed.
export const recipeSlotRecorded = new WeakMap();
function assemble(records, close, options, initialUrl, sealUrl, protectedDigests) {
  for (let sends = SEND_BARRIERS; ;) {
    const progress = { continued: 0 };
    try { return assembleUpTo(records, close, options, initialUrl, sealUrl, protectedDigests, sends, progress); }
    catch (error) { if (!progress.continued) throw error; sends = progress.continued - 1; }
  }
}
function assembleUpTo(records, close, options, initialUrl, sealUrl, protectedDigests, sends, progress) {
  // Scan the whole episode, including URLs before/after a credential barrier.
  // An echoed protected input is neither a bindable operand nor a confirmable
  // digest. No length or id-class exception applies to this discard.
  if (protectedDigests.size || options.protectedDigests?.size) for (const value of [initialUrl, sealUrl, ...strings(records)]) {
    if (typeof value !== 'string') continue;
    let url;
    try { url = new URL(value); } catch { continue; }
    if (['http:', 'https:'].includes(url.protocol)
      && recipeSlotParts(url.href).slice(1).some(part => (protectedDigests.has(protectedDigest(part, options.shapeKey))
        || options.protectedKey && options.protectedDigests?.has(protectedDigest(part, options.protectedKey))))) throw new Error('credential_echo');
  }
  const provided = pageProvided(records, close), hits = sensitive(records, options, true, provided), privateHits = sensitive(records, options, false, provided);
  const taskFindHits = taskFindOverlap(records, options);
  const slots = [], slotValues = [], used = new Map();
  const keepPath = segment => literalPathSegment(segment) && provided(segment) && !hits(segment);
  // §16b: store-owned HMACs preserve route identity without persisting any
  // landed path words. This changes no replay-command provenance rule.
  const shapeInputs = new Map(), shapeUpdates = [], explicitInputs = [], pathInputs = [];
  const commandInputs = (command, index, explicit = explicitInputs, paths = pathInputs) => {
    const typed = (value, kind) => { explicit.push([value, kind]); paths.push({ raw: value, kind, index }); };
    if (['fill', 'submit'].includes(command.op)) typed(command.value, 'value');
    if (Object.hasOwn(PARAMETERS, command.op)) for (const key of ['text', 'query']) {
      if (PARAMETERS[command.op].includes(key) && command[key] !== undefined) explicit.push([command[key], 'text']);
    }
    if (command.op === 'search') paths.push({ raw: command.text, kind: 'text', index });
    typed(command.dialog?.text, 'dialog');
    if (command.op === 'refine') for (const key of ['filters', 'sort', 'address']) {
      if (command[key] !== undefined) typed(command[key], key === 'address' ? 'identity' : 'refine');
    }
  };
  // Typed provenance is episode-wide, but each input retains its issuing row
  // for temporal shape projection. A later fill may identify an earlier
  // composed operand without turning pages before that navigate into slots.
  const typedInputs = [];
  records.forEach((row, index) => { if (!protectedInput(row)) commandInputs(row.command, index, [], typedInputs); });
  const typedParts = new Set(typedInputs.flatMap(input => recipeSlotParts(input.raw).map(recipePathSlotValue)));
  const composedParts = new Set();
  const earlierUrlParts = new Set();
  const observeUrl = value => {
    try {
      const url = new URL(value);
      if (['http:', 'https:'].includes(url.protocol)) {
        for (const part of recipeSlotParts(url.href).slice(1)) earlierUrlParts.add(recipePathSlotValue(part));
      }
    } catch {}
  };
  observeUrl(initialUrl);
  let firstPageCommand = true;
  records.forEach((row, index) => {
    if (!protectedInput(row)) commandInputs(row.command, index);
    // Entry URLs retain route identity. Later composed URLs, even in a gap,
    // are run inputs and their decoded query values must not be confirmable.
    if (!firstPageCommand && row.command.op === 'navigate' && !provided(row.command.url)) {
      try {
        const raw = row.command.url, parts = recipeSlotParts(raw), allowed = new Set();
        const url = new URL(raw), route = /^#(?:!\/|\/)/u.test(url.hash) ? url.hash.slice(url.hash.startsWith('#!') ? 2 : 1).split('?')[0] : '';
        const start = parts.length - [url.pathname, route].flatMap(path => path.split('/').filter(Boolean)).length;
        parts.forEach((part, ordinal) => {
          if (ordinal < start) return;
          const normalized = recipePathSlotValue(part);
          // Prior agent operands can recur in URL receipts. Page-provided
          // parts and ordinary untyped route words still keep their identity.
          const typed = typedParts.has(normalized), composed = composedParts.has(normalized);
          if (provided(part) || provided(decode(part)) || earlierUrlParts.has(normalized) && !typed && !composed) return;
          if (!literalPathSegment(part) || typed) allowed.add(ordinal);
        });
        explicitInputs.push([raw, 'identity']); pathInputs.push({ raw, kind: 'identity', index, allowed });
        parts.slice(1).forEach(part => composedParts.add(recipePathSlotValue(part)));
      } catch {} // Refused malformed navigates contribute no composed input.
    }
    if (typeof row.command.from === 'string' && /^https?:/u.test(row.command.from) && !provided(row.command.from)) explicitInputs.push([row.command.from, 'identity']);
    if (unwrap(row.reply)?.ok === true && (!IGNORED.has(row.command.op) || recipeSettleMayAct(row.command, row.reply)) && row.command.op !== 'finish'
      && !clickWithoutInput(row.command, row.reply)) firstPageCommand = false;
    observeUrl(pageUrl(unwrap(row.reply), row));
    strings(row.reply).forEach(observeUrl);
  });
  let finalShapes = false;
  const sourceName = match => {
    if (typeof match === 'string') return match;
    const key = `source:${match.slot}:${match.part}`;
    if (!used.has(key)) {
      if (slots.length >= RECIPE_LIMITS.slots) throw new Error('slot_bound');
      const name = `s${slots.length + 1}`;
      slots.push({ name, kind: 'query', source: match }); used.set(key, name);
    }
    return used.get(key);
  };
  const privateValue = (value, component, limit = Infinity) => {
    if (!finalShapes) return null;
    if (component === 'path') {
      const normalized = recipePathSlotValue(value);
      // Unlike query equality, read needles, labels, answers and task words
      // never parameterize a path. Only these explicit input channels do.
      for (const { raw, kind, index, allowed } of pathInputs) {
        if (index > limit) continue;
        const parts = recipeSlotParts(raw);
        const part = parts.findIndex((candidate, ordinal) => (!allowed || allowed.has(ordinal)) && recipePathSlotValue(candidate) === normalized);
        if (part < 0) continue;
        const name = slot(raw, kind).$slot;
        return sourceName(typeof raw === 'string' && part === 0 ? name : { slot: name, part });
      }
      return null;
    }
    value = recipeSlotValue(value);
    if (!shapeInputs.has(value)) {
      // Refused inputs and gap steps have no executable template. If one of
      // their values occurs in a shape it still needs a bindable privacy slot.
      const input = explicitInputs.find(([raw]) => recipeSlotParts(raw).some(part => recipeSlotValue(part) === value));
      if (input) slot(...input);
    }
    const match = shapeInputs.get(value);
    if (!match) return null;
    return sourceName(match);
  };
  const privateAt = limit => (value, component) => privateValue(value, component, limit);
  const safePlace = (url, limit = Infinity) => {
    const projected = place(url, options.shapeKey, privateAt(limit));
    if (projected) shapeUpdates.push(() => { projected.pathShape = recipeUrlShape(url, options.shapeKey, privateAt(limit)); });
    return projected;
  };
  const boundedWord = text => {
    if (typeof text !== 'string' || text.length > 64 || /[\x00-\x1f\x7f]/u.test(text)) throw new Error('literal_scan');
    return text;
  };
  const literal = text => {
    boundedWord(text);
    if (!provided(text) || personalIn(normalizeToFixedPoint(text)) || hits(text)) throw new Error('literal_scan');
    return text;
  };
  const slot = (value, kind) => {
    const key = `${kind}:${JSON.stringify(value)}`;
    if (!used.has(key)) {
      if (slots.length >= RECIPE_LIMITS.slots) throw new Error('slot_bound');
      const name = `s${slots.length + 1}`;
      slots.push({ name, kind }); used.set(key, name);
      slotValues.push(value);
      recipeSlotParts(value).forEach((part, index) => {
        const normalized = recipeSlotValue(part);
        if (normalized.length >= 3 && !shapeInputs.has(normalized)) shapeInputs.set(normalized,
          typeof value === 'string' && index === 0 ? name : { slot: name, part: index });
      });
    }
    return { $slot: used.get(key) };
  };
  const address = value => {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('address');
    if (!provided(value)) return slot(value, 'identity');
    // URL pieces are data, not a string-interpolation language. I2 must bind
    // path/query slots with the appropriate URL encoding before execution.
    return { $url: { origin: url.origin,
      path: url.pathname.split('/').map(part => !part ? '' : keepPath(decode(part)) ? literal(decode(part)) : slot(decode(part), 'identity')),
      query: [...url.searchParams].map(([key, value]) => ({ key: content(key), value: slot(value, 'query') })),
      hash: url.hash ? slot(decode(url.hash.slice(1)), 'query') : null } };
  };
  const content = value => { try { return literal(value); } catch (error) { if (error.message !== 'literal_scan') throw error; return slot(value, 'identity'); } };
  const structure = (value, kind = null) => {
    if (Array.isArray(value)) return value.map(item => structure(item, kind));
    if (object(value)) {
      // An object key cannot itself be bound. Bind the whole object if its
      // names were not page-provided; never serialize those names as keys.
      if (Object.keys(value).some(key => !provided(key) || hits(key) || personalIn(normalizeToFixedPoint(key)))) return slot(value, kind ?? 'identity');
      return Object.fromEntries(Object.entries(value).map(([key, item]) => [literal(key), structure(item, kind)]));
    }
    if (kind !== null) return slot(value, kind);
    if (typeof value === 'string') return content(value);
    if (Number.isFinite(value)) return provided(String(value)) && !hits(String(value)) && !personalIn(normalizeToFixedPoint(value)) ? value : slot(value, 'identity');
    if (typeof value === 'boolean' || value === null) return value;
    throw new Error('template');
  };
  const commandTemplate = (command, reply) => {
    const c = command;
    if (!Object.hasOwn(PARAMETERS, c.op)) throw new Error('unsupported_op');
    const template = { op: c.op };
    for (const key of PARAMETERS[c.op]) {
      if (c[key] === undefined) continue;
      if (key === 'url' || (key === 'from' && /^https?:/u.test(c[key]))) template[key] = address(c[key]);
      else if (c.op === 'find' && key === 'text') template[key] = literal(c[key]);
      else if (['value', 'text', 'query'].includes(key)) template[key] = structure(c[key], key === 'value' ? 'value' : 'text');
      else if (['where', 'like'].includes(key)) template[key] = structure(c[key], 'identity');
      else if (c.op === 'refine' && ['filters', 'sort'].includes(key)) template[key] = structure(c[key], 'refine');
      else if (key === 'dialog') template[key] = typeof c[key] === 'string' ? c[key]
        : Object.fromEntries(Object.entries(c[key]).map(([k, v]) => [k, k === 'text' ? slot(v, 'dialog') : v]));
      else if (typeof c[key] === 'number' && !['where', 'like'].includes(key)) {
        template[key] = numericOption(c.op, key, c[key]) || options.teachRoute && driveLookCount(c, key) ? c[key] : structure(c[key]);
      }
      else if (c.op === 'press' && key === 'key') template[key] = c[key];
      else if (['clickPhrase', 'check'].includes(c.op) && key === 'phrase'
        && (c.op === 'check' || reply.context || [...c[key]].length === 1 || /^\p{Nd}+$/u.test(c[key])
          || choiceWidget(reply.widget?.kind, reply.widget) || choiceWidget(reply._recipeChoice))) template[key] = slot(c[key], 'identity');
      else {
        try { template[key] = structure(c[key]); }
        catch (error) { if (error.message !== 'literal_scan') throw error; template[key] = slot(c[key], 'identity'); }
      }
    }
    const view = viewOf(c);
    if (view) template.then = commandTemplate(view, reply.view ?? {});
    return template;
  };
  // Emit teacher-window evidence at the exact source of each retained step.
  // Omitted entry navigations, skipped reads and truncated barriers never
  // shift it onto a different command. This metadata is outside the recipe.
  const warmRows = options.warmSteps ? [] : null;
  const warmLandings = options.warmLanding ? [] : null; // B3 rule set 3: an act row's recorded allowance, by step
  const warmSaid = options.warmLooks ? [] : null; // rule set 8: the keyed commitment of what a look's reply said, by step
  // B16 (prototype, family 20): by step, whether a look's recorded row may have moved the view (mayMoveView, rule set 10's
  // test). A route sends no such look after its first input: its plan ends there (warmPlan, `moves`).
  const warmMoved = options.warmMoves ? [] : null;
  const routeLinks = options.teachRoute ? new Map() : null;
  // B2-1: what a recorded link click needs to be taught (outside the recipe; only commitments of it are ever kept): its
  // name, its destination, the page it was clicked on and the landing, and the link names of that page's own most
  // recent look in document order (R3). A click on a page with no look of its own carries no look.
  const routeClicks = options.teachRoute ? new Map() : null;
  // B3 search (prototype): a recorded site search's page and landing (outside the recipe; kept only sealed).
  const routeSearches = options.teachRoute ? new Map() : null;
  // Rule set 10: a find of its own whose words the recipe cannot keep (its step stays a gap): the words, its options and
  // the keyed commitment of what it said, by step (outside the recipe; the teacher keeps only where in the task the words
  // are and commitments). Only a find that left the page where it was, with no write seen in its window.
  const routeFinds = options.teachRoute && options.warmFinds === true ? new Map() : null;
  // Rule set 10, attack 13b (3b): a route sends its finds with show:false, so it reproduces no placement a find made. A
  // find is taught (and a kept one committed for comparison) only when nothing before it on its page can have moved the
  // view: the route then looks in the view the recording looked in. What moves it, as the owner does it: a find that
  // found something and did not say show:false (its first hit is brought into view after the reply is made; show:true
  // by wheel input), a read or describe that placed a line or fact (its reply says inView), a list read that placed its
  // list (show not false, records read) or turned pages, a finish, and anything else that is not a pure look (an act, a
  // scroll, a failed act). The entry navigation opens the page with its view unmoved.
  let viewMoved = false, priorRow = null;
  // Rule set 10, a placing look before a find (CAPTURE-F12-ARXIV: the drive's opening read places the heading line on every
  // visit): a read or describe whose only move is the placement its reply states (inView; not show:true) no longer keeps
  // a find from being taught by itself, because every visit makes that look again. Beside viewMoved (unchanged, read by
  // everything else): `findBlocked`, every other move as viewMoved has it, and `placements`, the inView values every
  // reply on the page stated since the entry navigation's reply, in order (values, not step positions). A taught find
  // keeps their keyed commitment ("view"); a route sends that find only after this visit's placements commit equal.
  let findBlocked = false, placements = [];
  // Rule set 10, attack 13c (13c.2): a find also keeps how old its page was when it read it: from the reply of the entry
  // navigation that opened the page to the find's own reply (attack 13d: never less the find's own duration, which the
  // page controls), both on the owner's clock (the recorder's times, kept beside the rows: options.warmReplied), rounded
  // up to the next 250 ms. A route sends that find no earlier in its own page's life. Unknown, or over 20 s: not taught.
  let pageOpenedAt = null;
  const repliedAt = row => { const at = options.warmReplied?.get?.(row); return Number.isFinite(at) ? at : null; };
  const pageAge = row => {
    const read = repliedAt(row);
    if (!Number.isFinite(pageOpenedAt) || !Number.isFinite(read) || read < pageOpenedAt) return null;
    const age = Math.ceil((read - pageOpenedAt) / 250) * 250;
    return age <= 20_000 ? age : null;
  };
  const lookMoves = (command, answer) => {
    switch (command?.op) {
      case 'find': return command.show === true || command.show !== false && answer?.found !== false;
      case 'read': return command.show === true || answer?.inView !== undefined;
      case 'describe': return answer?.inView !== undefined;
      case 'extract': return Number(command.pages) > 1 || command.show !== false && (answer?.count ?? 0) > 0;
      default: return true;
    }
  };
  const mayMoveView = row => {
    const c = row?.command, answer = unwrap(row?.reply) ?? {};
    if (!c || typeof c !== 'object') return true;
    if (['hello', 'help', 'ping', 'taskReport'].includes(c.op)) return false;
    if (c.op === 'settle' && recipeSettleMayAct(c, answer)) return true;
    let view = null;
    try { view = viewOf(c); } catch { return true; }
    const own = ['settle', 'navigate'].includes(c.op) ? false : lookMoves(c, answer);
    return own || (view ? lookMoves(view, unwrap(answer.view) ?? {}) : false);
  };
  const placingLook = (command, answer) => answer?.inView !== undefined && (command?.op === 'describe' || command?.op === 'read' && command.show !== true);
  const movesUnplaced = row => {
    const c = row?.command, answer = unwrap(row?.reply) ?? {};
    if (!c || typeof c !== 'object') return true;
    if (['hello', 'help', 'ping', 'taskReport'].includes(c.op)) return false;
    if (c.op === 'settle' && recipeSettleMayAct(c, answer)) return true;
    let view = null;
    try { view = viewOf(c); } catch { return true; }
    const moves = (command, reply) => !placingLook(command, reply) && lookMoves(command, reply);
    const own = ['settle', 'navigate'].includes(c.op) ? false : moves(c, answer);
    return own || (view ? moves(view, unwrap(answer.view) ?? {}) : false);
  };
  // What a reply stated it placed: its own inView (a navigation's own reply opens the page) and its view's.
  const placedBy = row => {
    const c = row?.command, answer = unwrap(row?.reply) ?? {}, view = unwrap(answer.view);
    return [...(c?.op !== 'navigate' && answer.inView !== undefined ? [answer.inView] : []), ...(view?.inView !== undefined ? [view.inView] : [])];
  };
  const lookOf = (index, url) => {
    for (let i = index - 1; i >= 0; i--) {
      const prior = records[i], result = unwrap(prior.reply);
      const observed = pageUrl(result, prior);
      if (observed && observed !== url) return null;
      const links = result.view?.model?.links ?? result.model?.links;
      if (Array.isArray(links)) return result.ok === true ? links.map(link => ({ phrase: link?.phrase, href: link?.href })) : null;
      if (!isReadOnlyCommand(prior.command)) return null;
    }
    return null;
  };
  const steps = [], gaps = []; let barrier = null, barriers = 0, ended = false, currentUrl = initialUrl, currentLimit = -1;
  // Held before its step is pushed; the recipe's barrier is the first. Only a send keeps the recording going.
  const hold = (b, bound, act = null) => {
    barriers += 1;
    if (!barrier) barrier = { k: steps.length + 1, ...b };
    if (progress.continued < sends && sendContinuation({ op: 'records', kind: b.kind, bound, act, ordinal: barriers }).continues === true) progress.continued++;
    else ended = true;
  };
  const add = (command, reply, row, index) => {
    // A listed navigation needs a name paired with that address on the
    // preceding document. An arbitrary recipe literal cannot prove this pair.
    if (routeLinks && command.op === 'navigate') {
      for (let i = index - 1; i >= 0; i--) {
        const prior = records[i], result = unwrap(prior.reply);
        const observed = pageUrl(result, prior);
        if (observed && observed !== currentUrl) break;
        const links = result.view?.model?.links ?? result.model?.links;
        if (Array.isArray(links)) {
          const targets = links.filter(link => link?.href === command.url);
          if (result.ok === true && targets.length === 1 && typeof targets[0].phrase === 'string'
            && links.filter(link => link?.phrase === targets[0].phrase).length === 1) routeLinks.set(steps.length + 1, targets[0].phrase);
          break;
        }
        if (!isReadOnlyCommand(prior.command)) break;
      }
    }
    if (warmRows) warmRows[steps.length] = row.warmWindowClean === true;
    if (warmLandings) warmLandings[steps.length] = Array.isArray(row.warmLanding) ? row.warmLanding : null;
    // (placing look) a find is committed unless something before it moved the view that a visit does not make again; a
    // kept find (below) keeps the rule it had (viewMoved).
    if (warmSaid) warmSaid[steps.length] = isReadOnlyCommand(command) && !(command.op === 'find' && findBlocked) ? options.warmLookSaid?.(reply, command) ?? null : null;
    if (warmMoved) warmMoved[steps.length] = isReadOnlyCommand(command) && mayMoveView(row);
    if (steps.length >= RECIPE_LIMITS.steps) throw new Error('step_bound');
    if (command.op === 'eval') {
      const observation = row.writeObservation ?? row.meta?.writeObservation;
      const wrote = writeSeen({ ...row, command }, reply, currentUrl);
      if (wrote || observation?.observable !== true) {
        const b = { kind: 'consequential', reason: wrote ? 'write_observed' : 'write_unobservable' };
        hold(b, false); steps.push({ barrier: b });
      } else { gaps.push(steps.length + 1); steps.push({ gap: 'agent_js' }); }
      return;
    }
    const b = barrierOf({ ...row, command }, reply, currentUrl);
    if (b?.kind === 'credential') { hold(b, false); steps.push({ barrier: b }); return; }
    // Keep the preceding after-limit even when refused/ignored inputs occur
    // between retained steps. Their input history only affects later pages.
    const before = safePlace(currentUrl, currentLimit), landedUrl = pageUrl(reply, row), clickedOn = currentUrl;
    if (landedUrl) currentUrl = landedUrl;
    currentLimit = index;
    const after = safePlace(currentUrl, index);
    if (command.op === 'press' && !/^(?:enter|return)$/iu.test(command.key ?? '')) {
      // Every key press is an observed act, but only Enter is executable by
      // replay. The handback retains no key, label, target or command slot.
      if (b) { hold(b, false); steps.push({ barrier: b }); }
      else { gaps.push(steps.length + 1); steps.push({ gap: 'agent_step', gapClass: 'act' }); }
      return;
    }
    const view = viewOf(command);
    const sensitiveFind = c => c?.op === 'find' && (!provided(c.text) || hits(c.text) || taskFindHits(c.text) || personalIn(normalizeToFixedPoint(c.text)));
    const gap = sensitiveFind(command) || sensitiveFind(view) ? 'find_sensitive'
      : checkStep(reply, reply, { ...command, ...(view ? { then: view } : {}) }, options.shapeKey,
        { recording: true, recordingPathSlots: command.op === 'navigate' && !provided(command.url) }).verdict !== 'pass' ? 'unwitnessed' : null;
    if (gap && !b) {
      if (routeFinds && gap === 'find_sensitive' && command.op === 'find' && !view && command.then === undefined && typeof command.text === 'string'
        && Object.keys(command).every(key => ['op', 'text', 'around', 'show', 'id', 'invocationId', 'consumerId', 'lease'].includes(key))
        // (attack 13, 13.2a) a find that asked to be shown moved the view by input: not taught (a route's find never scrolls).
        && (command.around === undefined || Number.isSafeInteger(command.around)) && (command.show === undefined || command.show === false)
        // (attack 13b, 13b.4b) a find that said its words are in a part the page holds shut (or that its look into shut parts
        // was cut) answered "behind a control": its outcome on that page is an act, not a look. Not taught.
        && reply.hidden === undefined && reply.hiddenTruncated === undefined
        && currentUrl === clickedOn && writeSeen({ ...row, command }, reply, currentUrl) === false && typeof warmSaid?.[steps.length] === 'string'
        && pageAge(row) !== null)
        routeFinds.set(steps.length + 1, { text: command.text, ...(command.around !== undefined ? { around: command.around } : {}), said: warmSaid[steps.length],
          age: pageAge(row), placed: placements.slice() });
      gaps.push(steps.length + 1);
      steps.push({ gap, ...(gap === 'unwitnessed' ? { gapClass: isReadOnlyCommand(command) ? 'read' : 'act' } : {}) });
      return;
    }
    // (placing look) a find the recipe keeps is committed only where nothing moved the view, as before.
    if (warmSaid && command.op === 'find' && viewMoved) warmSaid[steps.length] = null;
    // Even a barrier must never persist a sensitive find needle.
    const safeCommand = sensitiveFind(view) ? { ...command, then: undefined } : command;
    const witnessCommand = { ...command, ...(view ? { then: view } : {}) };
    const witness = projectWitness(witnessCommand, reply, options.shapeKey, privateAt(index), row.act ?? row.meta?.act);
    shapeUpdates.push(() => { witness.page = projectWitness(witnessCommand, reply, options.shapeKey, privateAt(index)).page; });
    const layer = row.layer ?? row.meta?.layer;
    const metadata = [...['widgetKind', 'focusRole', 'searchedBy'].map(key => [witness[key], KIND_WORDS[key]]), [layer?.kind, KIND_WORDS.layer]];
    // Facet names are semantic witnesses, not bindable command parameters.
    // Pause when we cannot retain them; do not weaken the witness.
    if (witness.facets.some(f => !provided(f.name) || hits(f.name) || personalIn(normalizeToFixedPoint(f.name)))
      || metadata.some(([value, vocabulary]) => value != null && !vocabulary.includes(value)
        && (!provided(value) || hits(value) || personalIn(normalizeToFixedPoint(value))))
      || typeof safeCommand.dialog === 'string' && !['accept', 'dismiss'].includes(safeCommand.dialog)) {
      if (b) throw new Error('literal_scan');
      gaps.push(steps.length + 1); steps.push({ gap: 'page_literal' }); return;
    }
    let pin = null;
    if (row.pin) {
      try {
        if (row.pin.role !== undefined && !PIN_ROLES.has(row.pin.role)) throw new Error('literal_scan');
        pin = Object.fromEntries(['role', 'region', 'nameRel', 'windowTarget'].filter(key => row.pin[key] !== undefined)
          .map(key => [key, key === 'windowTarget' ? literal(row.pin[key]) : boundedWord(row.pin[key])]));
        if (row.pin.destination) pin.destShape = safePlace(row.pin.destination, index);
      } catch (error) {
        if (error.message !== 'literal_scan' || b) throw error;
        gaps.push(steps.length + 1); steps.push({ gap: 'page_literal' }); return;
      }
    }
    const template = commandTemplate(safeCommand, { ...reply, _recipeChoice: row.pin?.role });
    if (reply.effect?.reading !== undefined && !EFFECTS.includes(reply.effect.reading)) throw new Error('effect_schema');
    const rawLanding = reply._landed ?? row.reply?._landed;
    const step = { op: template.op, template, shapes: { before, after }, landed: rawLanding === 'pending' ? 'pending' : rawLanding ? true : null,
      safety: { writeObservable: (row.writeObservation ?? row.meta?.writeObservation)?.observable === true,
        formMethod: (row.form ?? row.meta?.form ?? reply.form)?.method ? ((row.form ?? row.meta?.form ?? reply.form).method.toUpperCase() === 'GET' ? 'GET' : 'nonGET') : null,
        dialogAccepted: (reply.dialogs ?? []).some(d => d.accepted === true || d.answered === 'accepted'),
        sending: b?.reason === 'sending',
        // REPLAYDESIGN27: this act's landing wrote by itself (writes attributed to no input); replay performs the step
        // only on a run the agent allowed. A read never carries it (the start page's own writes are tolerated nowhere);
        // acts are what the engine dispatches input for, a paginating extract among them.
        ...(row.ownWrites === true && !isReadOnlyCommand(command) && !b ? { landingWrote: true } : {}) },
      witness, pin, effect: reply.effect?.reading ?? null, layer: null, wrote: writeSeen({ ...row, command }, reply, currentUrl) };
    if (layer) step.layer = { kind: boundedWord(layer.kind), modal: layer.modal === true };
    if (b) { step.barrier = b; hold(b, true, template.op); }
    if (routeSearches && command.op === 'search') routeSearches.set(steps.length + 1, { page: clickedOn, landing: landedUrl ?? null });
    if (routeClicks && command.op === 'clickPhrase' && typeof command.phrase === 'string')
      routeClicks.set(steps.length + 1, { name: command.phrase, destination: row.pin?.destination ?? null, page: clickedOn,
        landing: landedUrl ?? null, links: lookOf(index, clickedOn) });
    steps.push(step);
  };
  let entered = false;
  for (const [index, row] of records.entries()) {
    if (row === close) break;
    if (warmSaid) {
      if (priorRow) { viewMoved ||= mayMoveView(priorRow); findBlocked ||= movesUnplaced(priorRow); placements.push(...placedBy(priorRow)); }
      priorRow = row;
    }
    const c = row.command, reply = unwrap(row.reply);
    if (ended) break;
    if (c.op === 'settle') {
      if (recipeSettleMayAct(c, reply)) {
        if (reply.ok === true) {
          const b = { kind: 'consequential', reason: 'dialog_accept' };
          hold(b, false); steps.push({ barrier: b });
        }
        continue;
      }
      currentUrl = pageUrl(reply, row) ?? currentUrl;
      const view = viewOf(c);
      if (view && isReadOnlyCommand(view) && unwrap(reply.view)?.ok === true) add(view, unwrap(reply.view), row, index);
      continue;
    }
    if (IGNORED.has(c.op) || c.op === 'finish' || reply.ok !== true || clickWithoutInput(c, row.reply)) continue;
    if (!entered && c.op === 'navigate' && c.url) {
      entered = true; currentUrl = pageUrl(reply, row); currentLimit = index; viewMoved = false; findBlocked = false; placements = []; pageOpenedAt = repliedAt(row);
      const entryBarrier = barrierOf(row, reply, currentUrl);
      if (entryBarrier) { hold(entryBarrier, false); steps.push({ barrier: entryBarrier }); continue; }
      const view = viewOf(c);
      if (view) add(view, unwrap(reply.view), row, index);
      continue;
    }
    entered = true;
    add(c, reply, row, index);
  }
  if (!steps.length) throw new Error('empty');
  const finalPlace = safePlace(pageUrl(unwrap(close.reply), close) ?? sealUrl ?? currentUrl);
  if (!finalPlace) throw new Error('missing_place');
  // Allocate once, then re-project with each page's observation limit. Query
  // equality is unchanged; path inputs cannot rewrite an earlier page.
  finalShapes = true;
  for (const update of shapeUpdates) update();
  const recipe = { schema: RECIPE_SCHEMA,
    shapeVersion: sendContinuation({ op: 'version', steps: steps.length, barriers: steps.flatMap((step, i) => step.barrier ? [i + 1] : []) }).version,
    id: '', origin: finalPlace.origin, entryKey: finalPlace.pathShape,
    slots, steps, gaps, barrier,
    finalReads: steps.flatMap((step, i) => READS.has(step.op) || step.template?.then ? [i + 1] : []),
    provenance: { recordedAt: options.recordedAt ?? null, build: options.build ?? null, closure: 'agent_finish', restAtClose: Boolean(unwrap(close.reply).rest?.length) },
    // REPLAYDESIGN27: recorded on pages that write by themselves (load-time telemetry). Replay tolerates a page's own
    // writes only on the recorded landing of a landing-wrote step, and only where the agent allowed it; never at the start.
    ...(records.some(row => row?.ownWrites === true) ? { ownWrites: true } : {}) };
  // B15 (prototype, commit B): a slot value or a template literal this recording would store that is a protected value
  // this session saw (either key), as a whole, or holds a run of two to eight consecutive words that is one (spaced as a
  // protected value is digested, or joined), is never stored: the recording is refused with the literal code, as an echoed
  // protected input in an address is (above). A single word inside a longer name is not checked.
  const protectedText = text => protectedDigests.has(protectedDigest(text, options.shapeKey))
    || Boolean(options.protectedKey) && options.protectedDigests?.has(protectedDigest(text, options.protectedKey)) === true;
  const protectedEcho = value => {
    if (protectedText(value)) return true;
    const parts = wordsOf(value).split(' ').filter(Boolean);
    for (let at = 0; at < parts.length; at++) for (let end = at + 2; end <= Math.min(parts.length, at + 8); end++) {
      const run = parts.slice(at, end);
      if (protectedText(run.join(' ')) || protectedText(run.join(''))) return true;
    }
    return false;
  };
  if ([...strings(slotValues), ...literalContents(recipe, false)].some(protectedEcho)) throw new Error('literal_scan');
  // Never scan schema metadata as if it were user content.
  screenPersonal(recipe);
  // Only a finish-text token equal to the registrable-domain label is exempt
  // in a structured origin. Other sources and every subdomain stay private.
  // Shapes contain only keyed digests; command literals retain the stricter
  // agent-URL provenance scan. Personal-data scanning above covers both.
  const contentLiterals = new Set(literalContents(recipe, false, false));
  if ([...contentLiterals].some(hits)) throw new Error('literal_scan');
  const slotHits = sensitive([], {}, false, provided, false, null, slotValues);
  const originHits = (hostname, includeTasks) => {
    const strictHits = includeTasks ? hits : privateHits;
    const host = new URL(`https://${hostname}`).hostname;
    // Session-protected input is never an answer exemption, even when the
    // current episode has no matching literals. Check every hostname label
    // in both URL and Unicode forms before any literal-scan early return.
    const labels = [...new Set([...host.split('.'), ...domainToUnicode(host).split('.')])];
    if (labels.some(value => protectedDigests.has(protectedDigest(value, options.shapeKey))
      || options.protectedKey && options.protectedDigests?.has(protectedDigest(value, options.protectedKey)))) return true;
    // Deliberately ICANN-only: tenant names under private suffixes are not exempt.
    const domain = getDomain(host, { allowPrivateDomains: false });
    const label = getDomainWithoutSuffix(host, { allowPrivateDomains: false });
    if (!domain || !label) return strictHits(hostname);
    const subdomain = host === domain ? '' : host.slice(0, -(domain.length + 1));
    const finishTokens = new Set(records.filter(row => row.command?.op === 'finish')
      .flatMap(row => strings(row.command.text)).flatMap(text => wordsOf(text).split(' ')).filter(Boolean));
    if (subdomain && (strictHits(domainToUnicode(subdomain)) || domainToUnicode(subdomain).split('.')
      .some(part => finishTokens.has(normalizeToFixedPoint(part))))) return true;
    if (!strictHits(hostname)) return false;
    if (slotHits(hostname)) return true;
    // A protected value from an earlier episode must not acquire the answer
    // exemption merely because the current answer echoes its domain label.
    if (protectedDigests.has(protectedDigest(label, options.shapeKey))
      || protectedDigests.has(protectedDigest(domainToUnicode(label), options.shapeKey))
      || options.protectedKey && [label, domainToUnicode(label)].some(value => options.protectedDigests?.has(protectedDigest(value, options.protectedKey)))) return true;
    return sensitive(records, options, includeTasks, provided, false, normalizeToFixedPoint(label))(hostname);
  };
  // A structured origin must be scanned even when its hostname is also an
  // ordinary page-provided literal. Content equality grants no exemption.
  if (literalContents(recipe, true, false, true).some(text =>
    originHits(text, false) || originHits(text, true) && !provided(text, true))) throw new Error('literal_scan');
  recipe.id = `recipe-${recipeDigest(recipe).slice(0, 24)}`;
  recipe.recordDigest = recipeDigest(recipe);
  const valid = validateRecipe(recipe);
  if (!valid.ok) throw new Error(valid.reason);
  const recorded = {};
  slots.forEach((slot, index) => {
    const value = slotValues[index];
    // The same scalar kinds setup digests (recipeSlotDigests): strings, booleans and finite numbers.
    if (slot.source || slot.kind !== 'identity' || !(typeof value === 'string' || typeof value === 'boolean'
      || typeof value === 'number' && Number.isFinite(value))) return;
    try { recorded[slot.name] = recipeBoundValueDigest(String(value), options.shapeKey); } catch { /* none */ }
  });
  if (Object.keys(recorded).length) recipeSlotRecorded.set(recipe, recorded);
  if (warmRows) options.warmSteps.set(recipe, Object.fromEntries(steps.flatMap((_, i) => warmRows[i] ? [] : [[i + 1, 1]])));
  if (warmLandings) options.warmLanding.set(recipe, Object.fromEntries(steps.flatMap((_, i) => warmLandings[i] ? [[i + 1, warmLandings[i]]] : [])));
  if (warmSaid) options.warmLooks.set(recipe, Object.fromEntries(steps.flatMap((_, i) => typeof warmSaid[i] === 'string' ? [[i + 1, warmSaid[i]]] : [])));
  if (warmMoved) options.warmMoves.set(recipe, steps.flatMap((step, i) => warmMoved[i] === true && step.op ? [i + 1] : []));
  if (routeLinks) options.teachRoute(recipe, new Map(slots.map(({ name }, i) => [name, slotValues[i]])), routeLinks, routeClicks, routeSearches, routeFinds);
  return recipe;
}

/** Build only from in-memory, owner-observed receipts. `revision` is the
 * private respond-seam revision; absent stamps never prove stable closure.
 * No time, IO, owner state or authority is read or written by this module. */
export function buildRecipes(records, options = {}) {
  const recipes = [], diagnostics = [];
  if (!Array.isArray(records)) return { recipes, diagnostics: [{ reason: 'records' }] };
  if (!Buffer.isBuffer(options.shapeKey) || options.shapeKey.length !== 32) return { recipes, diagnostics: [{ reason: 'shape_key' }] };
  // A warm follow-up can inherit an echoed URL without repeating the fill.
  // Collect across all supplied records, not just the episode being sealed.
  let protectedDigests;
  try {
    protectedDigests = new Set([...(options.protectedKey ? [] : options.protectedDigests ?? []), ...recipeProtectedDigests(records, options.shapeKey)]);
  } catch { return { recipes, diagnostics: [{ reason: 'record' }] }; }
  let episode = null, lastUrl = null, sessionBudget = null;
  const episodes = [];
  const start = () => {
    const next = { rows: [], previousRevision: null, invalid: null, closed: false, refusedFinish: false, close: null, index: null, initialUrl: lastUrl, failedRead: false, budget: sessionBudget };
    episodes.push(next); return next;
  };
  for (const [index, row] of records.entries()) {
    try {
      const c = row?.command, reply = unwrap(row?.reply);
      if (!object(c) || typeof c.op !== 'string') throw new Error('record');
      if (!episode || (episode.closed && (c.op === 'navigate' || (!isReadOnlyCommand(c) && (!IGNORED.has(c.op) || recipeSettleMayAct(c, reply)) && c.op !== 'finish')))
        || ((episode.invalid || episode.refusedFinish) && c.op === 'navigate')) episode = start();
      const observedUrl = pageUrl(reply, row);
      if (observedUrl) lastUrl = observedUrl;
      // Match the recorder's dormant state after an ok finish. Passive rows
      // may update the observed address but cannot extend or reseal a closed
      // episode. Protected digests above still cover the complete input.
      if (episode.closed) continue;
      episode.rows.push(row);
      // Keep the complete issued history for provenance and privacy scans.
      // assemble prunes failed/refused steps, never their input history.
      if (c.budget !== undefined && c.op === 'navigate') episode.budget = sessionBudget = c.budget;
      if (FORBIDDEN.test(c.op) || c.download === true || Object.keys(c).some(key => /^(?:identity|account|provider|credential|transferSession)/u.test(key)) || hasBrokerRef(c)) episode.invalid = 'discard_op';
      if (!Object.hasOwn(PARAMETERS, c.op) && !READS.has(c.op) && !IGNORED.has(c.op) && !['finish', 'eval'].includes(c.op)) episode.invalid = 'discard_op';
      if (PARAMETERS[c.op]) {
        // PAIR29: the agent's named confirmation of an act (`confirm`) is kept with the issued command for provenance and
        // never enters the template: replay verifies the act by the engine's own reads, as it does today.
        const extras = ['op', 'then', 'confirm', 'task', 'taskBy', 'budget', 'today', 'expect', 'lease', 'id', 'presentation', 'consumerId', 'invocationId'];
        if (c.then) {
          viewOf(c); extras.push(...Object.values(VIEW_KEYS).flat());
        }
        if (!episode.invalid && Object.keys(c).some(key => !PARAMETERS[c.op].includes(key) && !extras.includes(key))) episode.invalid = 'parameters';
      }
      if (recipePageBlocked(reply)) episode.invalid = 'wall';
      if ((!IGNORED.has(c.op) || recipeSettleMayAct(c, reply)) && !isReadOnlyCommand(c) && uncertainInput(row.reply)) episode.invalid = 'uncertain_act';
      if (c.op === 'finish') {
        if (reply.ok !== true) { episode.refusedFinish = true; episode.previousRevision = revisionOf(row); continue; }
        episode.closed = true;
        let reason = episode.invalid;
        if (!reason && !sameTaskFinishRevision(episode.previousRevision, revisionOf(row))) reason = 'unstable_revision';
        if (!reason && ['changed', 'refLost', 'unknown', 'navigated', 'unconfirmed'].some(key => reply[key] === true)) reason = 'finish_uncertain';
        const remaining = row.budgetRemaining ?? row.meta?.budgetRemaining;
        if (!reason && (remaining !== undefined && remaining !== null ? !Number.isFinite(remaining) || remaining <= 6 : episode.budget !== null)) reason = 'budget_prompted';
        if (!reason && episode.failedRead) reason = 'unrecovered_read';
        if (reason) diagnostics.push({ index, reason });
        else {
          episode.close = row; episode.sealUrl = lastUrl; episode.index = index; episode.closed = true;
        }
      } else if (c.op === 'settle' && !recipeSettleMayAct(c, reply) && c.then !== undefined) {
        let view;
        try { view = viewOf(c); } catch { episode.failedRead = true; }
        if (view && !isReadOnlyCommand(view)) episode.invalid = 'discard_op';
        else episode.failedRead = unwrap(reply.view)?.ok !== true;
      } else if (!IGNORED.has(c.op) || recipeSettleMayAct(c, reply)) {
        const preInputRefusal = clickWithoutInput(c, row.reply) || reply.ok === false && (reply.code === 'invalid_parameters'
          || ['op_deadline', 'client_gone'].includes(reply.code) && reply.acted === false && ['queue', 'gesture', 'search'].includes(reply.phase))
          && reply.acted !== true && reply.acted !== 'unknown' && reply.unknown !== true;
        if (!preInputRefusal && isReadOnlyCommand(c)) {
          if (reply.ok !== true) episode.failedRead = true;
          else episode.failedRead = false;
        } else if (!preInputRefusal && (reply.ok !== true || reply.unconfirmed || ['unknown', 'unconfirmed'].includes(reply.acted)
          || ['op_deadline', 'target_replaced'].includes(reply.code))) episode.invalid = 'uncertain_act';
      }
      episode.previousRevision = revisionOf(row);
    } catch { diagnostics.push({ index, reason: 'record' }); if (episode) episode.invalid = 'record'; }
  }
  for (const ep of episodes) if (ep.close && !ep.invalid) {
    try { recipes.push(assemble(ep.rows, ep.close, options, ep.initialUrl, ep.sealUrl, protectedDigests)); }
    catch (error) { diagnostics.push({ index: ep.index, reason: error.message }); }
  }
  return { recipes, diagnostics };
}

// Closed at every level, including the slot and URL encoding instructions.
const closed = (properties, required = Object.keys(properties)) => ({ type: 'object', properties, required, additionalProperties: false });
const nullable = schema => ({ anyOf: [schema, { type: 'null' }] });
const word = { type: 'string', maxLength: 64, pattern: '^[^\\u0000-\\u001f\\u007f]*$' };
const boolean = { type: 'boolean' }, tri = nullable(boolean);
const count = { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER };
const indexSchema = { type: 'integer', minimum: 1, maximum: 32 };
const arrayOf = (items, maxItems = 64) => ({ type: 'array', items, maxItems });
const slotSchema = closed({ $slot: { type: 'string', pattern: '^s[1-9][0-9]?$' } });
const placeSchema = closed({ origin: { type: 'string', maxLength: 255 }, pathShape: { type: 'string', maxLength: RECIPE_LIMITS.bytes },
  pathClasses: arrayOf({ enum: ['numeric', 'hex', 'uuid', 'alphanumeric', 'slug', 'text'] }) }, ['origin', 'pathShape']);
const urlSchema = closed({ $url: closed({ origin: { type: 'string', maxLength: 255 },
  path: arrayOf({ anyOf: [word, slotSchema] }), query: arrayOf(closed({ key: { anyOf: [word, slotSchema] }, value: slotSchema })), hash: nullable(slotSchema) }) });
const safeValue = { anyOf: [word, boolean, { type: 'number' }, { type: 'null' }, slotSchema,
  arrayOf({ anyOf: [word, boolean, { type: 'number' }, slotSchema] })] };
const dataTree = { anyOf: [word, boolean, { type: 'number' }, { type: 'null' }, slotSchema, arrayOf({ $ref: '#/$defs/dataTree' }),
  { type: 'object', maxProperties: 32, propertyNames: word, additionalProperties: { $ref: '#/$defs/dataTree' }, not: { required: ['$slot'] } }] };
const slotTree = { anyOf: [slotSchema, arrayOf({ $ref: '#/$defs/slotTree' }),
  { type: 'object', maxProperties: 32, propertyNames: word, additionalProperties: { $ref: '#/$defs/slotTree' }, not: { required: ['$slot'] } }] };
function templateSchema(op, withThen = true) {
  const properties = { op: { const: op } };
  for (const key of PARAMETERS[op]) {
    properties[key] = key === 'url' ? { anyOf: [urlSchema, slotSchema] }
      : op === 'refine' && ['filters', 'sort'].includes(key) ? slotTree
      : op === 'find' && key === 'text' ? word
      : op === 'check' && key === 'phrase' ? slotSchema
      : op === 'clickPhrase' && key === 'phrase' ? { anyOf: [word, slotSchema] }
      : key === 'where' ? slotTree
      : key === 'like' ? { anyOf: [slotSchema, arrayOf(slotSchema)] }
      : ['value', 'text', 'query'].includes(key) ? slotSchema
      : key === 'dialog' ? { anyOf: [{ enum: ['accept', 'dismiss'] }, closed({ action: { enum: ['accept', 'dismiss'] }, accept: boolean, text: slotSchema }, [])] }
      : key === 'from' ? { anyOf: [urlSchema, safeValue] } : safeValue;
  }
  // WARMR11: one shared definition, referenced from every op's template. Inlined (as before) Ajv generated this
  // 335 KB anyOf nineteen times over, a 10.7 MiB validator; referenced, it is generated once (3.4 MiB). Same verdicts.
  if (withThen) properties.then = { $ref: '#/$defs/then' };
  const required = { fill: ['label', 'value'], search: ['text'], clickPhrase: ['phrase'], check: ['phrase'], hover: ['phrase'], press: ['key'] };
  return closed(properties, ['op', ...(required[op] ?? [])]);
}
const thenSchema = { anyOf: ['describe', 'read', 'extract', 'find', 'waitFor'].map(name => templateSchema(name, false)) };
const witnessProperties = {
  op: { enum: Object.keys(PARAMETERS) }, ok: boolean, page: nullable(placeSchema), landed: { enum: [null, false, true, 'pending'] },
  activated: tri, confirmed: tri, readback: tri, checked: tri,
  facets: arrayOf(closed({ name: word, status: { enum: ['applied', 'inside', 'already', 'earlier', 'not_held'] } })),
  searchedBy: nullable(word), layerGone: tri, effectRead: boolean, opened: boolean,
  evidence: arrayOf(closed({ kind: { enum: ['find', 'extract'] }, count })), readPresent: boolean, controlsPresent: boolean, moved: tri, hovered: tri, met: tri,
  effectReading: { enum: [null, ...EFFECTS] }, widgetKind: nullable(word),
  widgetState: nullable(closed({ checked: boolean, pressed: boolean, selected: boolean }, [])), pager: boolean,
  pressed: tri, sent: tri, focusRole: nullable(word), followed: boolean,
  view: nullable(closed({ op: { enum: [...READS] }, ok: boolean, readPresent: boolean, controlsPresent: boolean, blocked: boolean, unconfirmed: boolean })),
  thin: { const: true },
  expanded: closed({ before: boolean, after: tri }),
};
const witnessSchema = closed(witnessProperties, Object.keys(witnessProperties).filter(key => !['thin', 'expanded'].includes(key)));
const barrierFields = { kind: { enum: ['agent', 'consequential'] }, reason: { enum: ['positional_pick', 'window', 'dialog_accept', 'write_unobservable', 'write_observed', 'form_method', 'sending', 'layer_unknown'] } };
const ordinaryBarrier = closed(barrierFields);
const stepSchema = { anyOf: [closed({ gap: { enum: ['agent_js', 'find_sensitive', 'unwitnessed', 'page_literal'] } }),
  closed({ gap: { const: 'unwitnessed' }, gapClass: { enum: ['read', 'act'] } }), closed({ barrier: closed({ kind: { const: 'credential' } }) }),
  closed({ gap: { const: 'agent_step' }, gapClass: { const: 'act' } }), closed({ barrier: ordinaryBarrier }),
  ...Object.keys(PARAMETERS).map(op => closed({ op: { const: op }, template: templateSchema(op),
    shapes: closed({ before: nullable(placeSchema), after: nullable(placeSchema) }), landed: { enum: [null, true, 'pending'] }, witness: witnessSchema,
    pin: nullable(closed({ role: { enum: [...PIN_ROLES] }, region: { enum: ['nav', 'dialog', 'main', 'page'] }, nameRel: { enum: ['equal', 'prefix', 'contains'] }, windowTarget: word, destShape: nullable(placeSchema) }, [])),
    safety: closed({ writeObservable: boolean, formMethod: { enum: [null, 'GET', 'nonGET'] }, dialogAccepted: boolean, sending: boolean, landingWrote: { const: true } },
      ['writeObservable', 'formMethod', 'dialogAccepted', 'sending']),
    effect: { enum: [null, ...EFFECTS] }, layer: nullable(closed({ kind: word, modal: boolean })), wrote: boolean, barrier: ordinaryBarrier,
  }, ['op', 'template', 'shapes', 'landed', 'witness', 'pin', 'effect', 'layer', 'wrote', 'safety']))] };
const schema = { ...closed({ schema: { const: RECIPE_SCHEMA }, shapeVersion: { enum: [...SHAPE_VERSIONS] },
  id: { type: 'string', pattern: '^recipe-[a-f0-9]{24}$' },
  origin: { type: 'string', maxLength: 255 }, entryKey: { type: 'string', maxLength: RECIPE_LIMITS.bytes },
  slots: arrayOf(closed({ name: { type: 'string', pattern: '^s[1-9][0-9]?$' }, kind: { enum: [...SLOT_KINDS] },
    source: closed({ slot: { type: 'string', pattern: '^s[1-9][0-9]?$' }, part: { type: 'integer', minimum: 0, maximum: 4096 } }),
  }, ['name', 'kind']), 16),
  steps: { ...arrayOf(stepSchema, 32), minItems: 1 }, gaps: arrayOf(indexSchema, 32),
  barrier: nullable({ anyOf: [closed({ k: indexSchema, ...barrierFields }), closed({ k: indexSchema, kind: { const: 'credential' } })] }),
  finalReads: arrayOf(indexSchema, 32), provenance: closed({ recordedAt: nullable(word), build: nullable(word), closure: { const: 'agent_finish' }, restAtClose: boolean }),
  recordDigest: { type: 'string', pattern: '^[a-f0-9]{64}$' },
  ownWrites: { const: true },
}, ['schema', 'shapeVersion', 'id', 'origin', 'entryKey', 'slots', 'steps', 'gaps', 'barrier', 'finalReads', 'provenance', 'recordDigest']), $defs: { slotTree, dataTree, then: thenSchema } };
// WARMR11 (release A, rule R11): the shape validator ships already generated, so no person's machine runs
// Ajv's code generation over this schema (1.6 s of a 4.4 s owner start in Oct, STARTLAZY; ~2 s cold on a Mac
// and 5.9 s on W5 in Nov). scripts/generate-recipe-validator.mjs writes RECIPE_SHAPE_VALIDATOR_MODULE from
// THIS schema with THESE options; tests/apc-recipe-validator-generated.test.mjs regenerates and compares it.
// The module carries the hash of the schema it was made from. At first need the live schema is hashed: a
// mismatch refuses every recipe with the fixed reason 'validator_stale' and never compiles here instead.
// Output-format options (code.source, code.esm) are the generator's own; they change no verdict.
export const RECIPE_SHAPE_AJV_OPTIONS = Object.freeze({ strict: false });
export const RECIPE_SHAPE_VALIDATOR_MODULE = './apc-recipe-shape-validator.generated.mjs';
export const RECIPE_VALIDATOR_REFUSALS = Object.freeze(['validator_stale', 'validator_unavailable']);
// The live schema object, for the generator and its tests only. Ajv reads it; nothing writes it.
export const recipeShapeSchema = () => schema;
export function recipeShapeSchemaHash() {
  const material = JSON.stringify(stable({ ajvOptions: RECIPE_SHAPE_AJV_OPTIONS, schema }));
  return `sha256:${createHash('sha256').update(material).digest('hex')}`;
}
const requireGenerated = createRequire(import.meta.url);
let shapeValidator = null, shapeValidatorLoad = null;
function loadShapeValidator() {
  if (shapeValidatorLoad) return shapeValidatorLoad;
  const started = performance.now();
  let generated = null, reason = null, hashMs = null;
  // Imported only here, at first need (a recording's begin, a replay's load, the first recipe validated):
  // never at the owner's start. require() of this ESM module is synchronous on the supported Node (22.19+).
  try { generated = requireGenerated('./apc-recipe-shape-validator.generated.mjs'); }
  catch { reason = 'validator_unavailable'; }
  if (generated) {
    const hashed = performance.now(), live = recipeShapeSchemaHash();
    hashMs = performance.now() - hashed;
    if (typeof generated.validate !== 'function' || generated.SCHEMA_HASH !== live) reason = 'validator_stale';
  }
  shapeValidator = reason ? null : generated.validate;
  shapeValidatorLoad = Object.freeze({ ok: !reason, reason, ms: performance.now() - started, hashMs });
  return shapeValidatorLoad;
}
const validateShape = recipe => {
  const load = loadShapeValidator();
  if (!load.ok) throw new Error(load.reason); // fail closed: refused with a fixed reason, never compiled here
  return shapeValidator(recipe);
};
// Loads the generated validator where the add-on is turned on (a recording's begin, a replay's load), never
// inside a bounded step (17 Oct 2026, agent-contract-real RC7 r3 C3/C5). False when it refused to load.
export function warmRecipeValidator() {
  return loadShapeValidator().ok;
}
// How the first load went ({ ok, reason, ms, hashMs }), or null before the first need. Read-only.
export const recipeValidatorLoad = () => shapeValidatorLoad;

// Digest verification detects corruption; it never grants authority.
export function validateRecipe(recipe) {
  try {
    if (!validateShape(recipe)) throw new Error('schema');
    if (Buffer.byteLength(JSON.stringify(recipe)) > RECIPE_LIMITS.bytes) throw new Error('byte_bound');
    if (!Array.isArray(recipe.steps) || !recipe.steps.length || recipe.steps.length > RECIPE_LIMITS.steps) throw new Error('step_bound');
    if (!Array.isArray(recipe.slots) || recipe.slots.length > RECIPE_LIMITS.slots) throw new Error('slot_bound');
    const names = new Map(), usedNames = new Set();
    for (const s of recipe.slots) {
      if (!keysOnly(s, ['name', 'kind', 'source']) || !/^s[1-9]\d?$/u.test(s.name) || names.has(s.name) || !SLOT_KINDS.has(s.kind)) throw new Error('slot_schema');
      if (s.source && (s.kind !== 'query' || !names.has(s.source.slot)
        || recipe.slots.find(root => root.name === s.source.slot)?.source
        || names.get(s.source.slot) === 'credential')) throw new Error('slot_schema');
      names.set(s.name, s.kind);
    }
    const validPlace = candidate => {
      if (candidate === null) return;
      const parsed = new URL(candidate.origin);
      if (!['http:', 'https:'].includes(parsed.protocol) || parsed.origin !== candidate.origin
        || !validRecipePathShape(candidate.pathShape)) throw new Error('place_schema');
      for (const [, name] of candidate.pathShape.matchAll(/:(s[1-9]\d?)(?=[/?&#]|$)/gu)) {
        if (!names.has(name) || names.get(name) === 'credential') throw new Error('slot_schema');
        usedNames.add(name);
        const source = recipe.slots.find(slot => slot.name === name).source;
        if (source) usedNames.add(source.slot);
      }
    };
    const walk = (value, kind) => {
      if (Array.isArray(value)) return value.forEach(child => walk(child, kind));
      if (!object(value)) return;
      if ('$slot' in value && (!keysOnly(value, ['$slot']) || !names.has(value.$slot))) throw new Error('slot_schema');
      if ('$slot' in value) {
        if (names.get(value.$slot) !== kind || recipe.slots.find(slot => slot.name === value.$slot)?.source) throw new Error('slot_kind');
        usedNames.add(value.$slot);
        return;
      }
      if ('$url' in value && (!keysOnly(value, ['$url']) || !keysOnly(value.$url, ['origin', 'path', 'query', 'hash']))) throw new Error('url_schema');
      if ('$url' in value) {
        const url = value.$url;
        if (new URL(url.origin).origin !== url.origin || !/^https?:\/\//u.test(url.origin)
          || url.path.some(part => typeof part === 'string' && part !== '' && !literalPathSegment(decode(part)))) throw new Error('url_schema');
        walk(url.path, 'identity');
        for (const item of url.query) { walk(item.key, 'identity'); walk(item.value, 'query'); }
        walk(url.hash, 'query');
        return;
      }
      for (const child of Object.values(value)) walk(child, kind);
    };
    const walkTemplate = template => {
      for (const [key, value] of Object.entries(template)) {
        if (key === 'then') { walkTemplate(value); continue; }
        if (key === 'dialog') { if (object(value)) walk(value.text, 'dialog'); continue; }
        const kind = key === 'value' ? 'value'
          : template.op === 'refine' && ['filters', 'sort'].includes(key) ? 'refine'
          : ['text', 'query'].includes(key) ? 'text' : 'identity';
        walk(value, kind);
      }
    };
    for (const step of recipe.steps) {
      if (keysOnly(step, ['gap']) && ['agent_js', 'find_sensitive', 'unwitnessed', 'page_literal'].includes(step.gap)) continue;
      if (keysOnly(step, ['gap', 'gapClass']) && step.gap === 'unwitnessed' && ['read', 'act'].includes(step.gapClass)) continue;
      if (keysOnly(step, ['gap', 'gapClass']) && step.gap === 'agent_step' && step.gapClass === 'act') continue;
      if (keysOnly(step, ['barrier']) && keysOnly(step.barrier, ['kind', 'reason']) && ['agent', 'consequential'].includes(step.barrier.kind)) continue;
      if (keysOnly(step, ['barrier']) && keysOnly(step.barrier, ['kind']) && step.barrier.kind === 'credential') continue;
      if (!keysOnly(step, ['op', 'template', 'shapes', 'landed', 'witness', 'pin', 'effect', 'layer', 'wrote', 'barrier', 'safety'])
        || !Object.hasOwn(PARAMETERS, step.op) || step.template?.op !== step.op
        || !keysOnly(step.template, ['op', 'then', ...PARAMETERS[step.op]]) || !keysOnly(step.shapes, ['before', 'after'])
        || typeof step.wrote !== 'boolean') throw new Error('step_schema');
      if (step.op === 'clickPhrase' && !step.template.phrase?.$slot
        && ([...step.template.phrase].length === 1 || /^\p{Nd}+$/u.test(step.template.phrase)
          || choiceWidget(step.witness.widgetKind, step.witness.widgetState))) throw new Error('phrase_slot');
      walkTemplate(step.template);
      validPlace(step.shapes.before); validPlace(step.shapes.after); validPlace(step.witness.page);
      if (step.pin?.destShape) validPlace(step.pin.destShape);
      if (step.op === 'press' && !/^(?:enter|return)$/iu.test(step.template.key ?? '')) throw new Error('op_schema');
      if (step.op === 'dismissConsent' && step.barrier?.kind !== 'consequential') throw new Error('op_schema');
      if (step.op === 'dismiss' && !step.layer && !step.barrier) throw new Error('op_schema');
      const safety = step.safety;
      const derived = barrierOf({ command: step.template, layer: step.layer,
        writeObservation: { observable: safety.writeObservable }, form: { method: safety.formMethod } },
      { opened: step.witness.opened ? [{}] : [], dialogs: safety.dialogAccepted ? [{ answered: 'accepted' }] : [] }, null);
      if ((derived || step.wrote || safety.sending) && !step.barrier) throw new Error('barrier');
      if (step.barrier && derived && step.barrier.kind !== derived.kind) throw new Error('barrier');
      if (step.witness.op !== step.op) throw new Error('witness_schema');
    }
    // Protected fields have only a kind-only credential barrier, never a
    // bindable command. A credential slot cannot authorize release or input.
    validPlace({ origin: recipe.origin, pathShape: recipe.entryKey });
    if (usedNames.size !== names.size) throw new Error('slot_kind');
    const expectedGaps = recipe.steps.flatMap((step, i) => step.gap ? [i + 1] : []);
    const expectedReads = recipe.steps.flatMap((step, i) => READS.has(step.op) || step.template?.then ? [i + 1] : []);
    const barriers = recipe.steps.flatMap((step, i) => step.barrier ? [{ k: i + 1, ...step.barrier }] : []);
    if (JSON.stringify(recipe.gaps) !== JSON.stringify(expectedGaps) || JSON.stringify(recipe.finalReads) !== JSON.stringify(expectedReads)
      || JSON.stringify(recipe.barrier) !== JSON.stringify(barriers[0] ?? null)) throw new Error('indices');
    // Where barriers may sit (each was derived from the stored safety fields above first).
    const shaped = sendContinuation({ op: 'shape', version: recipe.shapeVersion, steps: recipe.steps.length,
      barriers: barriers.map(({ k, kind }) => ({ k, kind, bound: Boolean(recipe.steps[k - 1].template), act: recipe.steps[k - 1].template?.op ?? null })) });
    if (shaped.ok !== true) throw new Error(shaped.why ?? 'indices');
    validPlace({ origin: recipe.origin, pathShape: recipe.entryKey });
    if (!keysOnly(recipe.provenance, ['recordedAt', 'build', 'closure', 'restAtClose']) || recipe.provenance.closure !== 'agent_finish'
      || typeof recipe.provenance.restAtClose !== 'boolean') throw new Error('provenance_schema');
    if (hasBrokerRef(recipe)) throw new Error('broker_ref');
    screenPersonal(recipe);
    if (recipeDigest(recipe) !== recipe.recordDigest) throw new Error('digest');
    return { ok: true };
  } catch (error) { return { ok: false, reason: error.message }; }
}

// A stored gap is an agent handback; it does not itself provide replay value.
export function recipeReplayableBeforeStop(recipe) {
  return (recipe?.steps ?? []).slice(0, (recipe?.barrier?.k ?? recipe?.steps?.length + 1) - 1)
    .filter(step => !step.gap && !step.barrier).length;
}

// Read-only privacy predicate for FAILLOG22 replay-parity contracts.
export { sensitive };
