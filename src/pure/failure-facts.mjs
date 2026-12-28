// ff1 privacy projection. Every output object is constructed from closed fields.
// No reply, command, candidate, error text or URL is copied into the result.
import codes from './failure-codes.json' with { type: 'json' };
import aliases from './failure-vocabulary.json' with { type: 'json' };
import { foldFailureText, needleTokenHit, spacelessFailureText } from './failure-address.mjs';

export const FAILURE_FACTS_VERSION = 'ff1';
export const FAILURE_ENVELOPE_KEYS = Object.freeze(['op', 'id', 'lease', 'expect', 'presentation', 'consumerId',
  'clientAgentId', 'invocationId', 'agentModel', 'environmentModel', 'settingsModel', 'agentEffort', 'hostfacts',
  'batchIndex', 'batchSize', 'outputPrefix', 'hostCtx', 'metaDropped', 'metadataReasons', 'replay']);
// Fallback for offline transcript classification; the adapter supplies the live vocabulary.
export const FAILURE_OPS = Object.freeze(['settings','session','taskContract','hello','ping','sessions','status','compact','close','closePopup','taskReport',
  'recipe','replay','claim','release','firefoxRead','profile','challengeTools','challengeResolve','brokerAttach','brokerUnlock',
  'clearCookies','brokerSignup','brokerCompleteSignup','brokerRemoveEntry','brokerPersonalRef','brokerPersonalFill',
  'brokerTransferOpen','brokerTransferClose','brokerTransferRelease','brokerPrivateDiscover','brokerPrivateCopy','brokerPrivatePaste',
  'brokerPrivateFill','brokerPrivateStore','brokerTransferComplete','brokerFill','signIn','brokerUpdateEntry','brokerUpdateField','brokerAudit',
  'brokerByTitle','brokerConfirm','brokerOAuthSetup','brokerOAuthRef','sessionAuth','brokerMarkVerified','brokerHeadlessLogin',
  'brokerLock','brokerList','brokerFind','brokerPasskey','handoff','brokerCreateEntry','brokerAddField','brokerSaveAddress','brokerProposeEntryTidy','siteMap','identityStatus','identitySetup',
  'identityRead','identityLogin','identityConnect','identityRespondChallenge','identityObserve','identityPage','identityNavigate',
  'identityClose','identityForget','identityPin','identityShutdown','navigate','observe','read','dismissConsent','settle','dispatch','localStorage',
  'runFlow','eval','ariaRegion','frameworkState','journal','capability','artifacts','help','network','screenshot','image','responses','readData',
  'download','upload','embeddedState','describe','scan','extract','find','document','refine','clickPhrase','primeOrigin','holdChallenge',
  'check','fill','submit','press','back','forward','search','hover','explore','scroll','verify','finish','dismiss','drag','waitFor','advance','readDocument','siteAdopt',...aliases.opAliases]);
export const FAILURE_READ_OPS = Object.freeze(['read','describe','scan','extract','find','observe','network','responses','readData',
  'document','localStorage','frameworkState','embeddedState','ariaRegion','identityRead','identityObserve','firefoxRead','waitFor','text','readDocument']);
export const FAILURE_TARGET_TYPES = Object.freeze(['link','button','control','text','textbox','searchbox','combobox','listbox','radio',
  'checkbox','option','switch','menuitem','menuitemradio','menuitemcheckbox','gridcell','slider','spinbutton','tab','treeitem','image',
  'input','select','textarea','file','password','email','number','date','time','range','submit','reset','unknown']);
export const FAILURE_LAYERS = Object.freeze(['adblock','consent','newsletter','dialog','frame','content','none']);
export const FAILURE_READING = Object.freeze(['target_state','region_state','new_node','nothing','unreadable','none','unchanged','no_effect']);
const htmlTags = 'a abbr address area article aside audio b base bdi bdo blockquote body br button canvas caption cite code col colgroup data datalist dd del details dfn dialog div dl dt em embed fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hgroup hr html i iframe img input ins kbd label legend li link main map mark menu meta meter nav noscript object ol optgroup option output p picture pre progress q rp rt ruby s samp script search section select slot small source span strong style sub summary sup table tbody td template textarea tfoot th thead time title tr track u ul var video wbr'.split(' ');
const pressKeys = ['Enter','Escape','Tab','Shift+Tab','Space','Backspace','Delete','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','PageUp','PageDown','Home','End'];
const keyAliases = { return:'Enter', enter:'Enter', esc:'Escape', escape:'Escape', tab:'Tab', space:'Space', spacebar:'Space',
  backspace:'Backspace', delete:'Delete', del:'Delete', up:'ArrowUp', down:'ArrowDown', left:'ArrowLeft', right:'ArrowRight',
  arrowup:'ArrowUp', arrowdown:'ArrowDown', arrowleft:'ArrowLeft', arrowright:'ArrowRight', pageup:'PageUp', pagedown:'PageDown',
  home:'Home', end:'End', 'shift+tab':'Shift+Tab' };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const fold = value => typeof value === 'string' ? value.normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim() : '';
const count = value => Number.isSafeInteger(value) && value >= 0 ? Math.min(value, 2147483647) : null;
const members = (values, value) => values.includes(value);

function vocabularyParts(vocabulary) {
  const v = object(vocabulary) ? vocabulary : {};
  const signatureMap = object(v.byOp) ? v.byOp : object(v.parametersByOp) ? v.parametersByOp :
    Object.values(v).some(value => typeof value === 'string') && !v.ops ? v : {};
  const ops = Array.isArray(v.ops) ? v.ops : Array.isArray(v.opNames) ? v.opNames : Object.keys(signatureMap).length ? Object.keys(signatureMap) : FAILURE_OPS;
  const names = Array.isArray(v.parameters) ? v.parameters : Array.isArray(v.parameterNames) ? v.parameterNames :
    Object.values(signatureMap).flatMap(value => Array.isArray(value) ? value : typeof value === 'string' ? value.split(/,\s*/u).map(key => key.replace(/\?$/u, '')) : []);
  return { ops, names, signatureMap };
}

export function failureOpName(command, vocabulary) {
  const { ops } = vocabularyParts(vocabulary);
  const raw = object(command) && command.op === 'identityPage' ? command.action : object(command) ? command.op : command;
  return typeof raw === 'string' && (ops.includes(raw) || aliases.opAliases.includes(raw)) ? raw : 'unknown';
}

function shape(value) {
  if (value === undefined) return 'absent';
  if (typeof value === 'string') {
    if (!value.length) return 'str0';
    if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/u.test(value.trim())) return 'numstr';
    const first = value.trim()[0], last = value.trim().at(-1);
    if ((first === '{' && last === '}') || (first === '[' && last === ']')) return 'jsonstr';
    return value.length > 200 ? 'strL' : 'str';
  }
  if (typeof value === 'boolean') return 'bool';
  if (typeof value === 'number') return Number.isSafeInteger(value) ? 'int' : 'num';
  if (Array.isArray(value)) {
    const types = [...new Set(value.map(item => item === null ? 'null' : Array.isArray(item) ? 'arr' : typeof item === 'object' ? 'obj' :
      typeof item === 'string' ? 'str' : typeof item === 'number' ? 'num' : typeof item === 'boolean' ? 'bool' : 'other'))];
    return `arr:${types.length === 0 ? 'empty' : types.length === 1 ? types[0] : 'mixed'}:${Math.min(value.length, 4096)}`;
  }
  return object(value) ? `obj:${Math.min(Object.keys(value).length, 4096)}` : 'absent';
}

export function argShapes(command, vocabulary) {
  if (!object(command)) return {};
  const { names } = vocabularyParts(vocabulary);
  const known = key => names.includes(key) || aliases.aliases.includes(key);
  const out = {};
  for (const key of Object.keys(command).sort()) {
    if (FAILURE_ENVELOPE_KEYS.includes(key) || !known(key)) continue;
    const value = command[key];
    let valueShape = shape(value);
    if (key === 'key') valueShape = pressKeys.includes(value) ? value : typeof value === 'string' && keyAliases[fold(value)]
      ? `alias:${keyAliases[fold(value)]}` : 'other';
    else if (key === 'then' && typeof value === 'string' && ['describe','read','extract','find','waitFor','scan'].includes(value)) valueShape = value;
    else if (key === 'then' && object(value)) {
      const view = typeof value.op === 'string' ? value.op : Object.keys(value).find(name => ['describe','read','extract','find','waitFor','scan'].includes(name));
      if (['describe','read','extract','find','waitFor','scan'].includes(view)) valueShape = view;
    } else if (command.op === 'scroll' && key === 'to' && ['top','bottom','left','right','up','down'].includes(value)) valueShape = value;
    else if (key === 'dialog' && ['accept','dismiss'].includes(value)) valueShape = value;
    else if (key === 'mode' && ['compact','full','verbose','json','text','auto'].includes(value)) valueShape = value;
    out[key] = valueShape;
  }
  return out;
}

export function phraseShape(words) {
  const text = fold(words);
  if (/^(?:https?:\/\/|file:|data:|blob:|\/\/)/u.test(text)) return 'url';
  if (/^[+-]?[\d\s.,]+$/u.test(text) && /\d/u.test(text)) return 'numeric';
  if (/^(?:\d+(?:st|nd|rd|th)|first|second|third|fourth|fifth|last|next|previous)$/u.test(text)) return 'ordinal';
  if (/^(?:#|\.|\[|\/\/)|(?:^|\s)(?:xpath|css|selector)\s*[:=]/u.test(text)) return 'selector';
  if (/^(?:click|press|select|choose|open|go to|find|fill|type|scroll|submit)\s/u.test(text)) return 'instruction';
  if (text.length > 80 || text.split(' ').length > 10) return 'long';
  if (text && !/[\p{L}\p{N}]/u.test(text)) return 'icon';
  return text.includes(' ') ? 'label' : 'word';
}

export function exactLabels(candidates, asked) {
  const wanted = fold(asked);
  return wanted && Array.isArray(candidates) ? candidates.filter(row => object(row) && fold(row.label) === wanted).length : 0;
}
export function sameDestination(candidates) {
  const groups = new Map();
  for (const row of Array.isArray(candidates) ? candidates : []) if (row?.type === 'link' && typeof row.href === 'string' && row.href) groups.set(row.href, (groups.get(row.href) ?? 0) + 1);
  return Math.max(0, ...groups.values());
}
export function contextOnly(candidates) {
  if (!Array.isArray(candidates) || candidates.length < 2) return 0;
  const groups = new Map();
  for (const row of candidates) {
    if (!object(row) || !fold(row.label) || !fold(row.context)) continue;
    // Compare only the closed candidate identity fields; labels/context stay in memory.
    const key = [fold(row.label), row.type ?? '', row.region ?? '', row.frame ?? '', row.frameName ?? '', row.href ?? '', row.group ?? '', row.under ?? ''].join('\u0000');
    const group = groups.get(key) ?? [];
    group.push(fold(row.context)); groups.set(key, group);
  }
  return Math.max(0, ...[...groups.values()].filter(group => new Set(group).size > 1).map(group => group.length));
}

// Anchors refer exclusively to engine-owned wording. rx operates on the shaped text.
export const FAILURE_ERROR_TEMPLATES = Object.freeze([
  { id:['finish','args','empty_answer'].join('.'), anchor:'finish takes text', rx:'^finish takes text' },
  { id:['finish','args','shape','text'].join('.'), anchor:'text takes the answer', rx:'^text takes the answer' },
  { id:['finish','args','shape','from'].join('.'), anchor:'from takes the record number', rx:'^from takes the record number' },
  { id:['finish','not_met','words_missing','list'].join('.'), anchor:'the page does not show the missing words as given', rx:'^the page does not show the missing words as given' },
  { id:['finish','not_met','words_missing','text'].join('.'), anchor:'the page does not show those words', rx:'^the page does not show those words' },
  { id:['finish','not_met','list_not_ok'].join('.'), anchor:'no list those words name shows an item here', rx:'^no list those words name shows an item here' },
  { id:['finish','not_met','unmet_condition'].join('.'), anchor:'unmet:', rx:'^unmet:' },
  { id:['finish','not_met','list_short'].join('.'), anchor:'listed —', rx:'^<n> of <n> listed' },
  { id:['eval','args','no_source'].join('.'), anchor:'eval needs its JavaScript as source', rx:'^eval needs its javascript as source' },
  { id:['eval','page_error','no_value'].join('.'), anchor:'eval ran but returned no value', rx:'^eval ran but returned no value' },
  { id:['extract','args','shape','fields'].join('.'), anchor:'fields is a list of up to', rx:'^fields is a list of up to' },
  { id:['press','args','shape','key'].join('.'), anchor:'key must be one of', rx:'^key must be one of' },
  { id:['search','absent','search_field'].join('.'), anchor:'no search field:', rx:'^no search field:' },
  { id:['dismiss','refused_state','only_agree'].join('.'), anchor:'its controls only agree', rx:'^its controls only agree' },
  { id:['dismiss','absent','close_control'].join('.'), anchor:'it has no control that closes it', rx:'^it has no control that closes it' },
  { id:['press','covered','content'].join('.'), anchor:'a different control lies over this one:', rx:'^a different control lies over this one:' },
  { id:['press','covered','closed_panel'].join('.'), anchor:'a closed menu or panel holds it;', rx:'^a closed menu or panel holds it;' },
  { id:['press','covered','hover_panel'].join('.'), anchor:'a menu shown only while pointed at holds it;', rx:'^a menu shown only while pointed at holds it;' },
  { id:['press','covered','reopen_failed'].join('.'), anchor:'the menu did not show it again after hovering', rx:'^the menu did not show it again after hovering' },
  { id:['press','covered','reopen_refused'].join('.'), anchor:'the menu showed it again', rx:'^the menu showed it again' },
  { id:['press','covered','unshown'].join('.'), anchor:'it is laid out but not shown', rx:'^it is laid out but not shown' },
  { id:['dismiss','layer_remains','content'].join('.'), anchor:'a covering layer remains after', rx:'^a covering layer remains after' },
  { id:['clickPhrase','unconfirmed','pager'].join('.'), anchor:'pressed once, but the pager did not prove that this list advanced', rx:'^pressed once, but the pager did not prove that this list advanced' },
  { id:['fill','unconfirmed','shown_amount_differs'].join('.'), anchor:'the slider stands at position', rx:'^the slider stands at position' },
  { id:['fill','unconfirmed','no_shown_amount'].join('.'), anchor:'the slider has no markup-tied shown amount', rx:'^the slider has no markup-tied shown amount' },
  { id:['clickPhrase','navigation','pending'].join('.'), anchor:'the click is loading another page that has not arrived yet:', rx:'^the click is loading another page that has not arrived yet:' },
  { id:['clickPhrase','no_effect','text'].join('.'), anchor:'pressing these words (not marked as a control) changed nothing here:', rx:'^pressing these words changed nothing here:' },
  { id:['deadline','watchdog'].join('.'), anchor:'engine-watchdog: operation exceeded its absolute bound', rx:'^engine-watchdog: operation exceeded its absolute bound' },
]);

const errorTemplatePatterns = FAILURE_ERROR_TEMPLATES.map(row => new RegExp(row.rx, 'u'));
export function errorTemplate(text, needles = [], askedNeedles = []) {
  if (typeof text !== 'string' || !text) return { rx: null, shaped: '' };
  const original = typeof text === 'string' ? text.slice(0, 8192).normalize('NFKC').toLowerCase() : '';
  let shaped = foldFailureText(original.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)]*/gu, '<url>')
    .replace(/"[^"\n]*"|'[^'\n]*'|`[^`\n]*`/gu, '<q>')
    .replace(/\([^)]*\)/gu, '<p>').replace(/<[^>]*>/gu, ' ').split(';', 1)[0]
    .replace(/\d+/gu, '<n>').replace(/[\x00-\x1f\x7f]/gu, ' ').replace(/\s+/gu, ' ').trim());
  // The live writer supplies a bounded, pre-normalised Set. Offline callers
  // may still supply arrays, normalised once at this compatibility boundary.
  const normalized = values => {
    // The writer attaches the bounded prefix index when it builds its live Set.
    if (values instanceof Set && values.prefixes instanceof Set) return values;
    const out = new Set();
    for (const value of values instanceof Set || Array.isArray(values) ? values : []) {
      if (typeof value !== 'string') continue;
      const parts = foldFailureText(value).match(/[\p{L}\p{N}]+/gu) ?? [];
      for (const part of parts) if (part.length >= 3 || part.length >= 2 && spacelessFailureText(part)) out.add(part);
      for (let index = 0; index + 1 < parts.length; index += 1) {
        const joined = parts[index] + parts[index + 1];
        if (joined.length >= 3) { out.add(joined); out.add(parts[index + 1] + parts[index]); }
      }
    }
    return out;
  };
  const words = normalized(needles), asked = normalized(askedNeedles);
  const has = word => needleTokenHit(word, words) || needleTokenHit(word, asked);
  if (words.size || asked.size) {
    const tokens = [...shaped.matchAll(/[\p{L}\p{N}]+/gu)], hidden = new Set();
    for (let index = 0; index < tokens.length; index += 1) {
      if (has(tokens[index][0])) hidden.add(index);
      if (index + 1 < tokens.length) {
        const joined = tokens[index][0] + tokens[index + 1][0];
        if (words.has(joined) || asked.has(joined)) { hidden.add(index); hidden.add(index + 1); }
      }
    }
    let ordinal = 0;
    // Mask a whole hyphen/underscore component if one of its letter/number words
    // is withheld. These separators do not merge the comparison tokens.
    shaped = shaped.replace(/[\p{L}\p{N}]+(?:[_-][\p{L}\p{N}]+)*/gu, component => {
      let withheld = false;
      for (const _word of component.matchAll(/[\p{L}\p{N}]+/gu)) if (hidden.has(ordinal++)) withheld = true;
      return withheld ? '<w>' : component;
    }).slice(0, 512);
  } else shaped = shaped.slice(0, 512);
  // Match original engine text after removal but before needle masking too: target
  // words may also be ordinary words in a fixed anchor. No message leaves this helper.
  const rx = FAILURE_ERROR_TEMPLATES.find((row,index) => errorTemplatePatterns[index].test(shaped))?.id ??
    FAILURE_ERROR_TEMPLATES.find(row => row.id !== ['finish','not_met','list_short'].join('.') && original.startsWith(row.anchor.toLowerCase()))?.id ??
    (/\bsyntaxerror\b/u.test(shaped) ? ['eval','page_error','syntax'].join('.') : /\breferenceerror\b/u.test(shaped) ? ['eval','page_error','reference'].join('.') :
      /\btypeerror\b/u.test(shaped) ? ['eval','page_error','type'].join('.') : /deadline|timed? ?out|unresponsive/u.test(shaped) ? ['deadline','page_action'].join('.') : null);
  return { rx:rx ? `rx:${rx}` : null, shaped };
}

// Shared by the live writer and offline classifier. A page's thrown words
// cannot select a template or supply a confirmable unkeyed template digest.
// readData and download forward the eval result of page-session fetches,
// including exceptions thrown by the page's fetch/response implementations.
const pageAuthoredErrorOps = new Set(['eval','frameworkState','embeddedState','localStorage','readData','download']);
export function failureErrorProjection(command, payload, needles = [], askedNeedles = [], { runClass, partition } = {}) {
  // Real-use records cannot prove interpolated message words free of page data.
  if (runClass === 'field' || partition === 'canonical') return { withholdError: true, errorTpl: null, shaped: '' };
  const source = projectedReply(payload), op = failureOpName(command);
  const error = typeof source.error === 'string' && source.error.length <= 8192 ? source.error : null;
  // Eval currently drops runtime error.code. Only this fixed runtime wording,
  // paired with the owner's unfinished marker, identifies its own deadline.
  // A page throw is wrapped as "page evaluation failed: ...", even when its
  // words cause the owner to set unfinished, and never meets this signature.
  const evalDeadline = op === 'eval' && source.unfinished === true
    && error === 'the page did not answer before its deadline';
  const engineTemplate = error !== null && FAILURE_ERROR_TEMPLATES.some(row =>
    op === 'eval' && row.id.startsWith('eval.') && error.toLowerCase().startsWith(row.anchor.toLowerCase())
      || row.id === 'deadline.watchdog' && error === row.anchor);
  const extractKeys = op === 'extract' && error !== null
    && (/^where /u.test(error) || /^no field /u.test(error));
  const withholdError = extractKeys || pageAuthoredErrorOps.has(op) && !evalDeadline && !engineTemplate;
  if (withholdError) return { withholdError: true, errorTpl: null, shaped: '' };
  if (error !== null) {
    const template = errorTemplate(error, needles, askedNeedles);
    return { withholdError: false, errorTpl: template.rx, shaped: template.shaped };
  }
  // `next` is engine guidance only when its wording is in the closed registry.
  // In particular, arbitrary deadline/TypeError words cannot use fallbacks.
  if (typeof source.next === 'string' && source.next.length <= 8192) {
    const template = errorTemplate(source.next, needles, askedNeedles);
    if (FAILURE_ERROR_TEMPLATES.some(row => template.rx === `rx:${row.id}`))
      return { withholdError: false, errorTpl: template.rx, shaped: template.shaped };
  }
  return { withholdError: false, errorTpl: null, shaped: '' };
}

export function projectedReply(payload) {
  if (object(payload)) return payload;
  if (typeof payload !== 'string') return {};
  const text = payload.trim();
  try { const parsed = JSON.parse(text); if (object(parsed)) return parsed; } catch { /* compact receipt */ }
  const out = {};
  if (/^(?:not ok|not_ok|failed|error)(?:\b|:)/iu.test(text)) out.ok = false;
  else if (/^ok(?:\b|:)/iu.test(text)) out.ok = true;
  // A JSON value scanner, never an eval: actionReceipt uses JSON.stringify for
  // every key=value. Nested candidates/cover objects must stay structured until
  // this module projects their closed fields.
  const valueAt = start => {
    let end = start, quoted = false, escaped = false, depth = 0;
    for (; end < text.length; end += 1) {
      const char = text[end];
      if (quoted) { if (escaped) escaped = false; else if (char === '\\') escaped = true; else if (char === '"') quoted = false; continue; }
      if (char === '"') { quoted = true; continue; }
      if (char === '{' || char === '[') depth += 1;
      else if (char === '}' || char === ']') { depth -= 1; if (depth === 0) { end += 1; break; } }
      else if (depth === 0 && /\s/u.test(char)) break;
    }
    try { return { value:JSON.parse(text.slice(start,end)),end }; } catch { return null; }
  };
  const notOk = /(?:^|\n)not ok:\s*/u.exec(text);
  const embedded = notOk ? valueAt(notOk.index + notOk[0].length) : null;
  if (object(embedded?.value)) {
    for (const key of Object.keys(embedded.value)) out[key] = embedded.value[key];
    out.ok = false;
    return out;
  }
  const pattern = /\b([A-Za-z][A-Za-z0-9_]*)=/gu;
  let receiptValues = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const parsed = valueAt(pattern.lastIndex);
    if (parsed) { out[match[1]] = parsed.value; pattern.lastIndex = parsed.end; receiptValues += 1; }
  }
  const effect = /\beffect:\s*(target_state|region_state|new_node|nothing|unreadable|none|unchanged|no_effect)(?:\b|$)/u.exec(text);
  if (effect) out.effect = { reading:effect[1] };
  // A structured action receipt is not an error string. In particular its
  // next= guidance must reach failureErrorProjection's closed registry check.
  if (!receiptValues && typeof out.error !== 'string') out.error = text.replace(/^(?:not ok|not_ok|failed|error|ok):?\s*/iu, '');
  return out;
}

export function projectFacts({ command = {}, payload = {}, lane = 'chrome', landing = null, flags = {}, prev = null,
  vocabulary, derived = {}, shape: _shape } = {}) {
  const source = projectedReply(payload);
  const op = failureOpName(command, vocabulary);
  const out = { op, lane: lane === 'account' || command?.op === 'identityPage' || command?.identityId !== undefined ? 'account' : 'chrome', delivered:flags?.delivered === true };
  if (derived.textDerived === false) out.textDerived = false;
  const { names, signatureMap } = vocabularyParts(vocabulary);
  if (typeof source.ok === 'boolean') out.ok = source.ok;
  let dropped = false;
  const registered = (target, key, value) => {
    if (value === undefined || value === null) return;
    if (typeof value === 'string' && codes.includes(value)) target[key] = value;
    else dropped = true;
  };
  const blocked = source.blocked === true || source.walled === true || source.status === 'blocked';
  for (const key of ['code','refused','reason','status','phase','acted','via','met']) {
    if (blocked && ['code','reason'].includes(key)) continue;
    if (['acted','met'].includes(key) && typeof source[key] === 'boolean') out[key] = source[key];
    else registered(out,key,source[key]);
  }
  // The owner drops these two engine codes. Recover only their exact fixed
  // signatures, without template shaping or a digest, including field rows.
  // Page eval throws have an additional wrapper and cannot match either one.
  if (!blocked && source.code == null && source.ok === false) {
    if (source.error === 'engine-watchdog: operation exceeded its absolute bound') registered(out,'code','op_watchdog');
    else if (op === 'eval' && source.unfinished === true && source.error === 'the page did not answer before its deadline')
      registered(out,'code','page_evaluation_deadline');
  }
  for (const key of ['activated','forced','disabled','unconfirmed','confirmed','settled','appeared','asText','hidden','bounded','noResults','blocked','walled']) {
    if (typeof source[key] === 'boolean') out[key] = source[key];
  }
  // A page finish states no answer evidence, like the existing bounded acceptance.
  if (op === 'finish' && source.ok === true && source.from === 'page') out.bounded = true;
  for (const key of ['appeared','noResults']) if (typeof source[key] === 'string' && source[key].length > 0) out[key] = true;
  if (op === 'press' && source.activated === undefined && typeof source.pressed === 'boolean') out.activated = source.pressed;
  if (op === 'drag' && source.activated === undefined && typeof source.dragged === 'boolean') out.activated = source.dragged;
  // fc1.2 (PAIR29): a check delivered its press (toggled) and a send its message (sent) as a press/click did.
  if (op === 'check' && source.activated === undefined && typeof source.toggled === 'boolean') out.activated = source.toggled;
  if (op === 'submit' && source.activated === undefined && typeof source.sent === 'boolean') out.activated = source.sent;
  for (const key of ['asText','hidden']) if (Array.isArray(source[key])) out[key] = source[key].length > 0;
  for (const key of ['matched','shown']) if (count(source[key]) !== null) out[key] = count(source[key]);
  if (typeof source.shown === 'boolean') out.shown = source.shown;
  if (op === 'drag' && count(source.targets) !== null) out.toMatched = count(source.targets);
  for (const key of ['opened','dialogs','nearest']) {
    // A numeric fill nearest is a page amount. Candidate arrays and booleans
    // retain the ordinary count contract (including date-picker misses).
    if (key === 'nearest' && op === 'fill' && typeof source[key] === 'number') continue;
    if (Array.isArray(source[key])) out[key] = source[key].length;
    else if (typeof source[key] === 'boolean') out[key] = source[key] ? 1 : 0;
    else if (count(source[key]) !== null) out[key] = count(source[key]);
  }
  if (object(source.effect)) {
    const effect = {};
    if (FAILURE_READING.includes(source.effect.reading)) effect.reading = source.effect.reading;
    if (typeof source.effect.changed === 'boolean') effect.changed = source.effect.changed;
    if (typeof source.effect.why === 'string') {
      const tokens = source.effect.why.split(', ');
      const reasons = tokens.filter(reason => codes.includes(reason));
      if (reasons.length !== tokens.length) dropped = true;
      if (reasons.length) effect.why = reasons.join(', ');
    } else if (source.effect.why != null) dropped = true;
    if (Object.keys(effect).length) out.effect = effect;
  }
  if (op === 'drag' && source.dragged === true && source.dropped === false && source.effect === undefined) out.effect = { reading:'nothing' };
  // A notice's words are agent-facing only. The log keeps the closed reason
  // for a refusal, or the warning's provenance, never the page text itself.
  if (source.refused === 'rate_limited') {
    if (members(['notice.shown','notice.gone','http','http.document','repeat','backoff'],source.basis)) out.rate = { basis:source.basis };
    else if (source.basis === undefined && source.activated !== true) out.rate = { basis:'backoff' };
  } else if (object(source.rateWarning)) {
    const rate = { warned:true }, warning = source.rateWarning;
    if (members(['shown','gone','unrendered'],warning.seen)) rate.seen = warning.seen;
    if (typeof warning.fresh === 'boolean') rate.fresh = warning.fresh;
    if (members(['own','frame','next'],warning.doc)) rate.doc = warning.doc;
    if (warning.status === 429 || warning.status === 503) rate.status = `s${warning.status}`;
    out.rate = rate;
    if (members(['document','path','target','state','value'],source.progress)) out.progress = source.progress;
  }
  out.landed = landing === 'pending' || source.ok !== false && source.navigating === true ? 'pending' : landing === true ? 'same_site' : landing === 'site' ? 'other_site' : 'none';
  // A destination refusal has the same closed histogram as a source refusal.
  // Source candidates retain priority when both ends are ambiguous.
  const targetCandidates = op === 'drag' && !Array.isArray(source.candidates) && Array.isArray(source.targetCandidates);
  const candidates = targetCandidates ? source.targetCandidates : source.candidates;
  if (Array.isArray(candidates)) {
    const regions = {}, types = {};
    let frames = 0;
    for (const row of candidates) {
      if (!object(row)) continue;
      const region = members(['nav','dialog','main','page'], row.region) ? row.region : 'page';
      regions[region] = (regions[region] ?? 0) + 1;
      const type = FAILURE_TARGET_TYPES.includes(row.type) ? row.type : 'unknown';
      types[type] = (types[type] ?? 0) + 1;
      if (row.frame) frames += 1;
    }
    out.candidates = { n:candidates.length, regions, types, inFrames:frames };
  }
  const lookSource = object(source.look) ? source.look : source.scanned !== undefined || source.truncated !== undefined ? source : null;
  if (lookSource) {
    const look = {};
    if (typeof lookSource.scanned === 'boolean' || count(lookSource.scanned) !== null) look.scanned = lookSource.scanned;
    if (typeof lookSource.truncated === 'boolean') look.truncated = lookSource.truncated;
    if (members(['frames','time'], lookSource.cut)) look.cut = lookSource.cut;
    if (Object.keys(look).length) out.look = look;
  }
  if (members(['frames','time'], source.cut)) out.cut = source.cut;
  else if (count(source.framesUnread) > 0) out.cut = 'frames';
  const coverSource = [source.coveredBy, source.covered, source.blocking, source.stillCovering].find(object);
  if (coverSource || source.stillCovering === true) {
    const cover = {};
    if (coverSource) {
      const layer = coverSource.layer ?? coverSource.kind;
      if (FAILURE_LAYERS.includes(layer)) cover.layer = layer;
      for (const key of ['modal','consent']) if (typeof coverSource[key] === 'boolean') cover[key] = coverSource[key];
      if (typeof coverSource.tag === 'string') cover.tag = htmlTags.includes(coverSource.tag.toLowerCase()) ? coverSource.tag.toLowerCase() : 'custom';
      if (coverSource.inFrame === true || coverSource.frame) cover.inFrame = true;
    }
    if (source.stillCovering) cover.stillCovering = true;
    if (Object.keys(cover).length) out.cover = cover;
  }
  if (object(source.recovered)) {
    const recovered = {};
    if (members(['page_rotated','browser_relaunched','owner_restarted'], source.recovered.kind)) recovered.kind = source.recovered.kind;
    if (members(['crash','oom','target_closed','deadline','rotation_stalled'], source.recovered.cause)) recovered.cause = source.recovered.cause;
    if (Object.keys(recovered).length) out.recovered = recovered;
  }
  if (object(source.restored)) {
    const restored = {}; registered(restored,'status',source.restored.status);
    if (Object.keys(restored).length) out.restored = restored;
  }
  if (source.restarted === true || object(source.restarted)) out.restarted = true;
  if (source.view?.ok === false) { out.viewFailed = true; registered(out,'viewCode',source.view.code); }
  if (Array.isArray(source.failedCalls)) {
    const failedCalls = {};
    for (const row of source.failedCalls) {
      const status = row?.status;
      const bucket = Number.isInteger(status) && status >= 100 && status < 600 ? `${Math.floor(status / 100)}xx` : 'other';
      failedCalls[bucket] = (failedCalls[bucket] ?? 0) + 1;
    }
    out.failedCalls = failedCalls;
  }
  if (object(source.timing)) {
    const timing = {};
    for (const key of ['durationMs','queueMs']) if (Number.isFinite(source.timing[key]) && source.timing[key] >= 0) timing[key] = Math.min(86400000, Math.round(source.timing[key] * 1000) / 1000);
    if (Object.keys(timing).length) out.timing = timing;
  }
  const args = argShapes(command,vocabulary);
  if (Object.keys(args).length) out.args = args;
  const unknown = [], signature = signatureMap[command.op];
  const allowedForOp = Array.isArray(signature) ? signature : typeof signature === 'string' ? signature.split(/,\s*/u).map(key => key.replace(/\?$/u,'')) : [];
  if (flags.ingressRefused === true) {
    for (const key of Object.keys(object(command) ? command : {})) if (!FAILURE_ENVELOPE_KEYS.includes(key) && !allowedForOp.includes(key)) unknown.push(key);
  } else if (Array.isArray(source.warnings)) {
    for (const warning of source.warnings) {
      const match = typeof warning === 'string' ? /^ignored parameter ([A-Za-z][A-Za-z0-9_]{0,39}|\[unknown\])$/u.exec(warning) : null;
      if (match) unknown.push(match[1]);
    }
  }
  if (unknown.length) {
    const keys = [], seen = new Set(); let other = 0;
    for (const key of unknown) if (names.includes(key) || aliases.aliases.includes(key) || FAILURE_ENVELOPE_KEYS.includes(key)) {
      if (!seen.has(key)) { keys.push(key); seen.add(key); }
    } else other += 1;
    out.argsUnknown = { keys:keys.sort(), other };
  }
  const asked = ['phrase','label','within','to','group','name','text','what','query'].map(key => command?.[key]).find(value => typeof value === 'string');
  if (asked !== undefined) out.phraseShape = phraseShape(asked);
  const calculated = { exactLabels:exactLabels(candidates,targetCandidates ? command?.to : command?.phrase ?? command?.label),
    sameDestination:sameDestination(candidates),contextOnly:contextOnly(candidates) };
  for (const key of ['exactLabels','sameDestination','contextOnly']) if (count(derived?.[key]) !== null) out[key] = count(derived[key]);
  else if (Array.isArray(candidates)) out[key] = calculated[key];
  if (object(derived.relations)) {
    const relations = {};
    for (const key of ['openedWindow','currentPage','partialWords']) if (typeof derived.relations[key] === 'boolean') relations[key] = derived.relations[key];
    if (Object.keys(relations).length) out.relations = relations;
  }
  const seqSource = object(derived.seq) ? derived.seq : object(prev) ? prev : null;
  if (seqSource) {
    const seq = {};
    if (members(['retry_after_ok','look_loop'], seqSource.kind)) seq.kind = seqSource.kind;
    if (seqSource.prevOp !== undefined) seq.prevOp = failureOpName(seqSource.prevOp,vocabulary);
    for (const key of ['prevOk','sameDoc']) if (typeof seqSource[key] === 'boolean') seq[key] = seqSource[key];
    if (count(seqSource.readsSinceAct) !== null) seq.readsSinceAct = count(seqSource.readsSinceAct);
    if (Object.keys(seq).length) out.seq = seq;
  }
  if (Array.isArray(source.missing)) out.missingWords = 'list';
  else if (typeof source.missing === 'string') out.missingWords = 'text';
  // An explicit adapter projection (including null) is authoritative. Page
  // errors are withheld before any shaping, registry matching or hashing.
  const hasTemplate = Object.hasOwn(derived,'errorTpl');
  const projectedError = derived.textDerived === false || hasTemplate && typeof derived.withholdError === 'boolean' ? null : failureErrorProjection(command, source,
    derived.needles instanceof Set || Array.isArray(derived.needles) ? derived.needles : []);
  const withheld = derived.textDerived === false || derived.withholdError === true || projectedError?.withholdError === true;
  const templateId = withheld ? null : hasTemplate ? derived.errorTpl : projectedError.errorTpl;
  if (typeof templateId === 'string' && (FAILURE_ERROR_TEMPLATES.some(row => templateId === `rx:${row.id}`)
    || [['rx:eval','page_error','syntax'].join('.'),['rx:eval','page_error','reference'].join('.'),['rx:eval','page_error','type'].join('.'),['rx:eval','page_error','other'].join('.'),['rx:deadline','page_action'].join('.')].includes(templateId))) out.errorTpl = templateId;
  if (!withheld && typeof derived.tpl === 'string' && /^[0-9a-f]{16}$/u.test(derived.tpl)) out.tpl = derived.tpl;
  if (dropped) out.codeDropped = true;
  return out;
}
