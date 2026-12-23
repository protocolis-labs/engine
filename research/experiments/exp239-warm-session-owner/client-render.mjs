import { neutralSurfaceLabel } from '../../../src/surface-label-vocabulary.mjs';
import { leverEnabled, runWithLeverDecisions, hasLeverContext } from '../../../src/apc-lever-context.mjs';
import { decodeTaskReply, renderTaskDone } from '../../../src/task-reply-codec.mjs';
import { renderFindNear } from '../../../src/find-near.mjs';
import { recipeGapLabel } from '../../../src/apc-recipe-gap-label.mjs';
import { gridRowsText, gridWindowExplainsIncomplete } from '../../../src/browser-grid-row-positions.mjs';
import { AGENT_OP_PARAMETERS } from '../../../src/apc-agent-command.mjs';
import { projectFreshness } from '../../../src/page-freshness-projection.mjs';
import { formatFreshnessLine } from '../../../src/pure/page-freshness.mjs';

export const REPLAY_GAP_CONTINUATION = 'continue by hand; the printed resume works only if the page did not change';

import { renderFrameIdentity } from '../../../src/frame-identity.mjs';
// How client.mjs prints an owner's answer for an agent: compact text, one
// line per thing, the envelope (timing, session, kernel epoch, schema) left
// out — every character an early answer prints is paid for again on every
// later turn. `--json` prints the answer as given; `--verbose` keeps the
// envelope. Pure functions: no I/O.

// (taskPieces: a describe's list of the task's pieces, for the drive (src/pure/task-pieces.mjs), never the agent's text.)
const ENVELOPE = new Set(['timing', 'session', 'kernelEpoch', 'schema', 'candidateOnly', '_client', 'action', 'browserAuthority', '_presentation', '_landed', '_landedSite', 'taskPieces']);

// The protocol's own keys, at an answer's top level only: what the page or
// the caller's script answered (an eval's object, a record) is never touched.
export function stripEnvelope(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return value;
  return Object.fromEntries(Object.entries(value).filter(([key]) => !ENVELOPE.has(key)));
}
import { searchNoticeLine } from '../../../src/pure/search-notice.mjs';
import { byHandLines } from '../../../src/pure/by-hand-route.mjs';
import { filterElsewhereLines } from '../../../src/pure/filter-elsewhere.mjs';

// What a specialised rendering did not say, said after it (dialogs, windows,
// the page acted on): nothing an answer carries is dropped.
const rest = (answer, consumed) => {
  const left = Object.fromEntries(Object.entries(answer).filter(([key]) => !consumed.has(key)));
  return Object.keys(left).length > 0 ? `\n${JSON.stringify(left)}` : '';
};
const EXTRACT_KEYS = new Set(['ok', 'count', 'shown', 'items', 'rows', 'columns', 'next', 'pages', 'frame', 'complete', 'truncated',
  'under', 'region', 'also', 'says', 'previous', 'whatMatched', 'perPage', 'stopped', 'sorted', 'sortedOver', 'lastPage',
  'morePages', 'grown', 'pending', 'at', 'sortColumn', 'fieldsMatched', 'fieldsMissing', 'parts', 'data', 'from', 'source', 'cut', 'read', 'unmatched',
  'total', 'where', 'fields', 'cellsCut', 'cellLimit', 'cellsCutWhileReading', 'renderedRows', 'totalRows', 'frameOrigin', 'cellsFitted',
  'undrawn', 'onScreen', 'bounded', 'dates', 'sortedBy', 'readOn', 'readCut', 'nearField',
  // SECTIONED LISTS and RAILS (0.10.4): said in the head.
  'grouped', 'rail',
  // COUNT33 (FC-0298): a condition's count, said in the head; the parts it named, on each record's line.
  'matched', 'matchedPerPage', 'whereLacking', 'has', 'partsNamed', 'counted', 'unexamined', 'whereUndecided', 'incomplete']);
const STOPPED = { several_next: 'several controls say next', next_not_clicked: 'its next could not be clicked',
  same_page: 'next left the list as it was', time: 'the time bound ran out', unreadable: 'a page could not be read',
  different_list: 'next led to another list', still_loading: 'the next page was still loading' };
const FIND_KEYS = new Set(['ok', 'found', 'matches', 'hits', 'omitted', 'complete', 'hidden', 'shown', 'onScreen']);
// ADAPTIVE30: the one pointer line an adaptive reply's cut carries (src/pure/adaptive-reply.mjs).
import { readPointer, rowsPointer, elisionPointer } from '../../../src/pure/adaptive-reply.mjs';
import { extractCondition } from '../../../src/extract-condition.mjs';
// Table-only presentation: keep cell bytes and row order, compact horizontal strays.
export function extractTableLines(columns, rows) {
  const hasHeader = Array.isArray(columns) && columns.length > 0;
  const empty = value => value === undefined || (typeof value === 'string' && value.trim() === '');
  const repeated = [];
  let width = hasHeader ? columns.length : 0;
  for (const row of rows) {
    let same = row.length >= 3 && typeof row[0] === 'string' && !empty(row[0]);
    for (let j = 1; same && j < row.length; j++) same = row[j] === row[0];
    repeated.push(same);
    if (!same && row.length > width) width = row.length;
  }
  const kept = [];
  for (let j = 0; j < width; j++) {
    let used = hasHeader && !empty(columns[j]);
    for (let i = 0; !used && i < rows.length; i++) {
      if (!repeated[i] && !empty(rows[i][j])) used = true;
    }
    if (used) kept.push(j);
  }
  // If all ordinary columns are empty, preserve the entire original table.
  const fallback = width > 0 && kept.length === 0;
  const drop = !fallback && kept.length < width;
  const project = row => drop ? kept.filter(j => j < row.length).map(j => row[j]) : row;
  const lines = [];
  if (hasHeader) lines.push(project(columns).join(' | '));
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    if (!fallback && repeated[i]) lines.push(`${row[0]} ×${row.length}`);
    else lines.push(project(row).map(value => value === null ? '(missing)' : value).join(' | '));
  }
  return lines;
}

const quote = text => JSON.stringify(`${text ?? ''}`);
const clip = (text, max) => {
  const value = `${text ?? ''}`;
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
};

// An address as short as it can be said: its path (and query) on the
// page's own site, the whole of it elsewhere; long ones cut in the middle.
export function shortHref(href, pageUrl) {
  let text = `${href ?? ''}`;
  try {
    const url = new URL(href);
    const page = pageUrl ? new URL(pageUrl) : null;
    text = page && url.origin === page.origin ? `${url.pathname}${url.search}${url.hash}` : `${url.host}${url.pathname}${url.search}`;
  } catch { /* as given */ }
  return text.length <= 60 ? text : `${text.slice(0, 28)}…${text.slice(-28)}`;
}

// CONTACTLINK0106: a link's destination as the page gives it. A web address prints as before (shortHref). Any other
// (mail, phone, an app) keeps its scheme and is never cut in its middle: the address is what the reader wants. What a
// plain address pre-fills after "?" (a mail's subject and body) is not its destination.
export function linkAddress(href, pageUrl) {
  const text = `${href ?? ''}`;
  // (A web link pays no pattern work here: DOCREAD0105's F10 holds describe to none per link.)
  const head = text.slice(0, 8).toLowerCase();
  if (head.startsWith('http://') || head.startsWith('https://') || !/^[a-z][a-z0-9+.-]*:/iu.test(text)) return shortHref(href, pageUrl);
  const whole = /^[a-z][a-z0-9+.-]*:\/\//iu.test(text) ? text : text.split('?')[0];
  return whole.length <= 120 ? whole : `${whole.slice(0, 119)}…`;
}

function fieldLine(field) {
  const parts = [];
  const choice = ['checkbox', 'radio', 'switch'].includes(field.type);
  if (choice) {
    parts.push(`check ${quote(field.label)} ${field.type} ${field.checked ? '[x]' : '[ ]'}${field.stateFrom ? ` (by its ${field.stateFrom})` : ''}`);
    if (field.verificationNote) parts.push(`— ${field.verificationNote}`);
  } else {
    parts.push(`field ${quote(field.label)}${field.caption ? ` caption ${quote(field.caption)}` : ''} ${field.type}`);
    if (field.ref) parts.push(`${field.labelEnd ? `ends ${quote(field.labelEnd)} ` : ''}fill ref ${quote(field.ref)}`);
    // 0.10.14 item 10 (the owner's ask): `empty` only where the model KNOWS the value is '' and the field shows nothing of
    // its own; never for a hidden, masked or unknown value (an agent would type over a filled box). A placeholder is the
    // page's hint, never a value: labelled, and printed only when no value is.
    if (field.value) parts.push(`= ${quote(clip(field.value, 60))}`);
    else if (field.value === '' && !field.shows) parts.push('empty');
    if (field.shows) parts.push(`shows ${quote(clip(field.shows, 40))}`);
    if (field.placeholder && !field.value) parts.push(`placeholder ${quote(clip(field.placeholder, 40))}`);
    if (Array.isArray(field.options) && field.options.length > 0) {
      parts.push(`options: ${field.options.slice(0, 8).map(option => clip(option, 24)).join(' | ')}${field.options.length > 8 ? ` | … (${field.options.length})` : ''}`);
    }
    if (field.min !== undefined || field.max !== undefined) parts.push(`${field.min ?? ''}..${field.max ?? ''}${field.step !== undefined ? ` step ${field.step}` : ''}`);
  }
  if (field.group && field.group !== 'default') parts.push(`(group ${quote(clip(field.group, 30))})`);
  if (field.name) parts.push(`name ${quote(field.name)}`);
  if (field.alias && field.alias !== field.label) parts.push(`alias ${quote(field.alias)}`);
  for (const flag of ['required', 'disabled', 'invalid', 'hidden', 'multiple']) if (field[flag]) parts.push(flag);
  if (field.combobox && !field.shows) parts.push('picker');
  if (field.frame) parts.push(`in frame ${shortHref(field.frame)}`);
  return parts.join(' ');
}

export function renderModel(model) {
  if (!model || typeof model !== 'object') return '';
  const lines = [];
  const readiness = model.readiness ?? {};
  const state = readiness.settled === false ? 'not settled' : readiness.settled === true ? 'settled' : 'ready';
  lines.push(`page ${quote(clip(model.title ?? '', 80))} ${model.url ?? ''} (${state})`);
  const { settled: _settled, waitedMs: _waited, ...readinessDetails } = readiness;
  if (Object.keys(readinessDetails).length) lines.push(`readiness ${JSON.stringify(readinessDetails)}`);
  if (model.wall) lines.push(`wall: ${model.wall.kind}${model.wall.demand ? ` — ${model.wall.demand}` : ''}`);
  if (model.frameset === true) {
    lines.push(`page made of frames: ${(model.frameNames ?? []).map(name => quote(name)).join(' · ')} — read reads each`);
    const originNote = origin => {
      try { return origin && origin !== new URL(model.url).origin ? ` from ${origin} (another site's page)` : ''; }
      catch { return ''; }
    };
    const own = { ...model };
    for (const [key, sources] of Object.entries(model.frameSources ?? {})) {
      const values = model[key] ?? [];
      const named = new Set(sources.map(source => source.at));
      const groups = new Map();
      for (const source of sources) {
        if (key === 'headings' && source.at >= 8) continue;
        const value = values[source.at];
        if (value === undefined) continue;
        const label = `frame ${quote(source.frameName)}${originNote(source.frame)}`;
        if (!groups.has(label)) groups.set(label, []);
        groups.get(label).push(key === 'steps' ? `${quote(value.phrase)}${value.current ? '*' : ''}${value.disabled ? ' (disabled)' : ''}`
          : quote(clip(value, key === 'headings' ? 60 : 40)));
      }
      for (const [label, words] of groups) lines.push(`${key === 'steps' ? 'tabs' : key} (${label}): ${words.join(' · ')}`);
      own[key] = values.filter((_, at) => !named.has(at) && (key !== 'headings' || at < 8));
    }
    model = own;
  }
  if (model.query) {
    // A query of several words no one item says: the items that say some of
    // them (src/pure/name-match.mjs, partial), and the words none says.
    const some = Array.isArray(model.query.some) && model.query.some.length > 0 ? model.query.some : null;
    const count = Number.isSafeInteger(model.query.someCount) ? model.query.someCount : some?.length ?? 0;
    const partial = some === null ? '' : ` — no one item says all its words; ${count} ${count === 1 ? 'says' : 'say'} some: ${
      some.map(item => `${item.kind} ${quote(clip(item.phrase, 60))}`).join(' · ')}${Array.isArray(model.query.unsaid) && model.query.unsaid.length > 0
      ? ` · none says ${model.query.unsaid.map(word => quote(word)).join(', ')}` : ''}`;
    lines.push(`query ${quote(model.query.text)}: ${model.query.matches} match${model.query.matches === 1 ? '' : 'es'}${model.query.truncated ? `, ${model.query.returned} shown` : ''}${partial}`);
    if (model.query.textIn?.length) {
      for (const hit of model.query.textIn.slice(0, 3)) {
        let origin = '';
        try { if (hit.frameOrigin && hit.frameOrigin !== new URL(model.url).origin) origin = ` from ${hit.frameOrigin} (another site's page)`; } catch {}
        lines.push(`words in frame ${quote(hit.frame)}${origin}: ${quote(hit.line)}`);
      }
      lines.push(`find ${JSON.stringify({ text: model.query.text })} shows all`);
    }
  }
  for (const dialog of model.dialogs ?? []) {
    // An embed's consent placeholder is said as what it is (CONSENTLOAD).
    lines.push(`dialog ${quote(clip(dialog.label, 60))}${dialog.loadConsent ? ' (asks to load content: a consent, not a check)' : ''}`
      // ONTOP01015 (D11): a cut text is said to be cut. The mark is drawn here, from the flag (the text itself carries none);
      // where the whole text is, and how to find words past the cut, is the reply's own next.
      + `${dialog.buttons?.length ? `: ${dialog.buttons.join(' | ')}` : ''}${dialog.says ? ` — says ${quote(`${dialog.says}${dialog.saysCut === true ? '…' : ''}`)}` : ''}`);
  }
  if (model.list) {
    const { count, under, sample, next, says, rail } = model.list;
    // (RAILS 0.10.4: a recommendations rail or a one-row scroller read as the page's list is said as what it is.)
    const railSaid = rail === 'recommendations' ? ' (a recommendations rail)' : rail === 'scroller' ? ' (a one-row scroller)' : '';
    lines.push(`list: ${count} items${under ? ` under ${quote(under)}` : ''}${railSaid}${says ? ` (page says ${quote(says)})` : ''} — extract reads them`
      + `${sample?.length ? `: ${sample.map(title => quote(clip(title, 50))).join(' · ')} …` : ''}${next ? ` · next: ${quote(next)}` : ''}`);
  }
  if (model.headings?.length) {
    lines.push(`headings: ${model.headings.slice(0, 8).map(heading => clip(heading, 60)).join(' · ')}${model.headings.length > 8 ? ` · … (${model.headings.length})` : ''}`);
  }
  for (const alert of model.alerts ?? []) lines.push(`alert ${quote(clip(alert, 120))}`);
  // The same line many times (a Delete in every row, an empty quantity in
  // each) is said once, with how many: `within` picks one.
  const once = rendered => {
    const counts = new Map();
    for (const line of rendered) counts.set(line, (counts.get(line) ?? 0) + 1);
    return [...counts].map(([line, count]) => (count > 1 ? `${line} ×${count}` : line));
  };
  const ownFields = (model.fields ?? []).filter(field => field.listed !== true || field.ref);
  // The choices of one named group (a facet's checkboxes, a set of radios)
  // on one line: the group and kind said once, each choice by its words and
  // state — check takes the phrase and the group, never the form's name.
  const grouped = field => ['checkbox', 'radio', 'switch'].includes(field.type) && field.group && field.group !== 'default';
  const fieldLines = [];
  for (let at = 0; at < ownFields.length;) {
    const field = ownFields[at];
    let end = at + 1;
    while (grouped(field) && end < ownFields.length && grouped(ownFields[end]) && ownFields[end].type === field.type
      && ownFields[end].group === field.group && (ownFields[end].frame ?? '') === (field.frame ?? '')) end += 1;
    // (Choices that share their words keep their own lines, each with its name: one line would lose which is which.)
    const labels = ownFields.slice(at, end).map(item => `${item.label ?? ''}`.trim().toLowerCase());
    if (end - at < 2 || labels.some(label => !label) || new Set(labels).size < labels.length) {
      for (const item of ownFields.slice(at, end)) fieldLines.push(fieldLine(item));
    } else {
      const choice = item => [`${quote(item.label)} ${item.checked ? '[x]' : '[ ]'}${item.stateFrom ? ` (by its ${item.stateFrom})` : ''}`,
        ...(item.verificationNote ? [`— ${item.verificationNote}`] : []),
        ...(item.alias && item.alias !== item.label ? [`alias ${quote(item.alias)}`] : []),
        ...['required', 'disabled', 'invalid', 'hidden'].filter(flag => item[flag])].join(' ');
      fieldLines.push(`check group ${quote(clip(field.group, 30))} (${field.type}${field.frame ? ` in frame ${shortHref(field.frame)}` : ''}): `
        + ownFields.slice(at, end).map(choice).join(' · '));
    }
    at = end;
  }
  lines.push(...once(fieldLines));
  // A checkbox the page also makes a button (a menu's toggle) is one thing:
  // said once, as the choice it is, with its state.
  const choices = new Set((model.fields ?? []).filter(field => ['checkbox', 'radio', 'switch'].includes(field.type))
    .map(field => `${field.type}|${field.label}|${field.frame ?? ''}`));
  const controls = (model.activations ?? []).filter(control => !choices.has(`${control.type}|${control.phrase}|${control.frame ?? ''}`));
  const controlLine = control => {
    const parts = [`control ${quote(control.phrase)}`];
    if (control.type && control.type !== 'button') parts.push(control.type);
    // A widget's state, and what said it when no ARIA did (a class, its look).
    const by = control.stateFrom && control.stateFrom !== 'aria' ? ` (by its ${control.stateFrom})` : '';
    if (control.selected) parts.push(`selected${by}`);
    if (typeof control.pressed === 'boolean') parts.push(`${control.pressed ? 'pressed' : 'not pressed'}${by}`);
    if (typeof control.checked === 'boolean') parts.push(`${control.checked ? '[x]' : '[ ]'}${by}`);
    // A control with no words, named by its icon or its page's token.
    if (control.nameFrom) parts.push(`(no words: named by its ${control.nameFrom})`);
    if (control.disabled) parts.push('disabled');
    if (control.region === 'dialog') parts.push(`in dialog${control.context ? ` ${quote(control.context)}` : ''}`);
    if (control.frame) parts.push(`in frame ${shortHref(control.frame)}`);
    return parts.join(' ');
  };
  lines.push(...once(controls.filter(control => control.listed !== true).map(controlLine)));
  // What every item of the page's list holds (a Compare box, a colour's
  // choice, Add to cart in each card) is said once for the list, by kind and
  // the words its names start with — `within` acts on one item's.
  const held = new Map();
  const shape = name => {
    const head = /^(.{3,}?[:,(])/u.exec(`${name ?? ''}`);
    return head ? `${head[1]} …` : `${name ?? ''}`;
  };
  for (const field of (model.fields ?? []).filter(item => item.listed === true && !item.ref)) {
    const key = `${['checkbox', 'radio', 'switch'].includes(field.type) ? 'check' : 'field'} ${quote(shape(field.label))} ${field.type}`;
    held.set(key, (held.get(key) ?? 0) + 1);
  }
  for (const control of controls.filter(item => item.listed === true)) {
    const key = `control ${quote(shape(control.phrase))}${control.type && control.type !== 'button' ? ` ${control.type}` : ''}`;
    held.set(key, (held.get(key) ?? 0) + 1);
  }
  if (held.size > 0) {
    const kinds = [...held].sort((a, b) => b[1] - a[1]);
    lines.push(`in the list's items: ${kinds.slice(0, 4).map(([line, count]) => (count > 1 ? `${line} ×${count}` : line)).join(' · ')}`
      + `${kinds.length > 4 ? ` · … ${kinds.length - 4} more kinds` : ''}`);
  }
  // Say that the final controls were cut, with only the open layer's known remainder counted.
  if (model.activationsCapped === true) {
    const more = Number.isSafeInteger(model.activationsMoreInLayers) && model.activationsMoreInLayers >= 0
      ? `; ${model.activationsMoreInLayersIsFloor === true ? 'at least ' : ''}${model.activationsMoreInLayers} more in the open menu` : '';
    lines.push(`more controls not listed (describe {query:"words"} narrows)${more}`);
  }
  if (model.steps?.length) lines.push(`tabs: ${model.steps.map(step => `${step.phrase}${step.current ? '*' : ''}${step.current && ['class', 'style'].includes(step.stateFrom) ? ` (by its ${step.stateFrom})` : ''}${step.disabled ? ' (disabled)' : ''}`).join(' | ')}`);
  // A link whose words are another's to the same address cut short (a
  // card's "A Light in the ..." beside "A Light in the Attic") is said once,
  // by the whole words; links to one address that say different things stay
  // apart (they may be different acts).
  const stem = phrase => `${phrase ?? ''}`.replace(/\s*(?:\.\.\.|…)$/u, '').toLowerCase();
  const cut = phrase => /(?:\.\.\.|…)$/u.test(`${phrase ?? ''}`.trim());
  const listed = [];
  const here = `${model.url ?? ''}`.split('#')[0];
  for (const link of model.links ?? []) {
    // A link to this page itself (its fragments are gone from the address)
    // is an act of its own, never merged.
    const twin = link.href === here ? null : listed.find(had => had.href === link.href && (`${had.phrase}`.toLowerCase() === `${link.phrase}`.toLowerCase()
      || (cut(link.phrase) && stem(had.phrase).startsWith(stem(link.phrase)))
      || (cut(had.phrase) && stem(link.phrase).startsWith(stem(had.phrase)))));
    if (!twin) listed.push({ ...link });
    // One of them says words (a twin named only by its file or icon): those
    // words, and no "no words" on the line.
    else if (twin.nameFrom && !link.nameFrom) { twin.phrase = link.phrase; delete twin.nameFrom; }
    else if (`${link.phrase ?? ''}`.length > `${twin.phrase ?? ''}`.length) twin.phrase = link.phrase;
  }
  for (const link of listed) {
    // A link with no words, named by its file or its icon (as a control is).
    lines.push(`link ${quote(link.phrase)}${link.nameFrom ? ` (no words: named by its ${link.nameFrom})` : ''} → ${linkAddress(link.href, model.url)}${link.download ? ' (download)' : ''}${link.selected
      ? ` selected${link.stateFrom && link.stateFrom !== 'aria' ? ` (by its ${link.stateFrom})` : ''}` : ''}`);
  }
  // DOCREAD0105: a page that links a PDF (the reader's one page-level fact, pdfLinked) says once, in a few words, the op
  // that reads one; no other page pays anything for it.
  if (model.pdfLinked === true) lines.push('readDocument {url} reads a PDF link, no download');
  if (model.compactLinks && model.linksTotal > listed.length) {
    lines.push(`${model.linksTotal - listed.length}${model.linksCapped ? '+' : ''} more links (describe {links:200} or {query:"words"})`);
  } else if (model.linksTotal) {
    const omitted = model.linksTotal > listed.length;
    lines.push(`links: ${listed.length} shown of ${model.linksTotal}${model.linksCapped ? '+' : ''}${omitted
      ? ` — ${listed.length < 200 ? 'describe {links:200} or ' : ''}describe {query:"words"} finds the others` : ''}`);
  }
  // COMPILEMENU28: the menus the page laid out but has not shown, by their
  // words and how many items each holds (+: more than the compile kept).
  if (Array.isArray(model.menus) && model.menus.length > 0) {
    const menu = item => `${quote(item.phrase)}${item.count > 0 ? ` (${item.count}${item.capped ? '+' : ''})` : ''}`;
    lines.push(`menus: ${model.menus.map(menu).join(' · ')}${model.menusTotal > model.menus.length ? ` · … (${model.menusTotal})` : ''}`);
  }
  // A picture whose words a link or a heading here already says (a card's
  // thumbnail beside its title) is said once, by that link or heading.
  const said = [...listed.map(link => link.phrase), ...(model.headings ?? [])].map(words => `${words ?? ''}`.toLowerCase().replace(/\s+/gu, ' ').trim())
    .filter(words => words.length >= 8);
  // POSITION (0.10.5 row 5): where a person points, each surface by its name (as clickPhrase, drag and image take it) and
  // its size; a picture that is also a surface (an svg drawn as an image) is said once, by its surface.
  if (model.surfaces?.length) {
    lines.push(`surfaces (at or path in CSS px): ${model.surfaces.map(surface => `${quote(surface.name)} ${surface.width}×${surface.height}`).join(' · ')}`
      + `${model.surfacesMore > 0 ? ` · … (${model.surfaces.length + model.surfacesMore})` : ''}`);
  }
  const surfaceNames = new Set((model.surfaces ?? []).map(surface => `${surface.name ?? ''}`.toLowerCase().replace(/\s+/gu, ' ').trim()));
  const pictures = (model.images ?? []).filter(image => {
    const words = `${image ?? ''}`.toLowerCase().replace(/\s+/gu, ' ').trim();
    return (words.length < 8 || !said.some(text => text.includes(words.replace(/\s*(?:…|\.\.\.)$/u, '')))) && !surfaceNames.has(words);
  });
  if (pictures.length) lines.push(`images: ${pictures.map(image => quote(clip(image, 40))).join(' · ')}`);
  // (FINISH REPORT, R-9: the hint stands on the draggable surface alone, as the grid line's does.)
  if (model.draggables?.length) lines.push(`draggables (drag {phrase, to}): ${model.draggables.map(item => quote(clip(item, 40))).join(' · ')}`);
  // GRID23 (FC-0104): a labelled grid by the page's own axis words, what stands in which cell, and that drag takes a cell's
  // words; said only on a page that has one.
  for (const grid of model.grids ?? []) {
    const axis = labels => (labels.length > 3 ? `${labels[0]}…${labels[labels.length - 1]}` : labels.join(' '));
    // (H7: the example is the model's, printed by the kernel's own address printer, so the engine accepts what it prints.)
    const extent = grid.places ? `places ${JSON.stringify(grid.places)}`
      : `${grid.columns.length}×${grid.rows.length}, columns ${axis(grid.columns)}, rows ${axis(grid.rows)}`;
    lines.push(`grid ${quote(grid.name)} ${extent}`
      + ` (drag {phrase, to} by cell, as ${quote(grid.example ?? '')}): ${grid.items || 'nothing'}`
      + `${grid.occupancy === 'unknown' ? ' · other cells unknown' : Number.isSafeInteger(grid.empty) ? ` · ${grid.empty} empty` : ''}${grid.more ? ' · more not said' : ''}`);
  }
  for (const frame of model.frames ?? []) {
    if (leverEnabled('TU-OBS4')) {
      lines.push(`frame ${quote(frame.name)}${renderFrameIdentity(frame)}: ${neutralSurfaceLabel(clip(frame.shows, 80))}`);
    } else lines.push(`frame ${quote(frame.name)}: ${neutralSurfaceLabel(clip(frame.shows, 80))}`);
  }
  if (model.busy) lines.push('busy');
  // REL0105-WINDOWS (Gap 5): the region a describe was limited to.
  if (model.within && typeof model.within.words === 'string') lines.push(`within ${quote(clip(model.within.words, 80))}: only what is inside it is listed`);
  // (N1: a region taken by its whole name among several says so, and what else the words matched.)
  if (model.within && typeof model.within.region === 'string' && Array.isArray(model.within.candidates)) {
    const others = model.within.candidates.filter(name => name !== model.within.region).map(name => quote(clip(name, 60)));
    lines.push(`within ${quote(clip(model.within.words, 80))} took the region named exactly ${quote(clip(model.within.region, 60))}; the words also matched: ${others.join(', ')}`);
  }
  return lines.join('\n');
}

export function renderExtract(answer) {
  const lines = [];
  const perPage = Array.isArray(answer.perPage) && answer.perPage.length > 1 ? answer.perPage : null;
  const head = [`${answer.count ?? 0} item${answer.count === 1 ? '' : 's'}${perPage ? ` over ${perPage.length} ${answer.grown ? 'loads' : 'pages'} (${perPage.join(' + ')})` : ''}`];
  // COUNT33 (FC-0298): how many of the items read the conditions kept — over every page, before any bound — with
  // each page's share, and the items without a field a condition names. A count's answer: its first three.
  if (Number.isSafeInteger(answer.matched) && answer.from !== 'data') {
    const where = answer.where && typeof answer.where === 'object' ? Object.entries(answer.where)
      .filter(([, wanted]) => typeof wanted === 'string' || typeof wanted === 'number').map(([name, wanted]) => `${name} ${quote(wanted)}`) : [];
    const said = [...(where.length > 0 ? [`match ${where.join(' and ')}`] : []), ...(typeof answer.has === 'string' ? [`say ${quote(answer.has)}`] : [])];
    const shares = Array.isArray(answer.matchedPerPage) && answer.matchedPerPage.length > 1 ? ` (${answer.matchedPerPage.join(' + ')})` : '';
    head.push(`${answer.matched} ${said.length > 0 ? said.join(' and ') : 'match'}${shares}`);
    for (const [name, count] of Object.entries(answer.whereLacking ?? {})) head.push(`${count} without ${name}`);
    // Past the items examined the count is not whole, and says so.
    if (answer.unexamined > 0) head.push(`${answer.unexamined} more not examined, so the count is not whole`);
  }
  // Items whose field is there but cannot be read as the condition's kind: counted apart, never a silent miss.
  for (const [name, one] of Object.entries(answer.whereUndecided ?? {})) {
    head.push(`${one.count} undecided: ${name} ${one.example ? quote(one.example) : ''} cannot be read for the condition`.replace(/  +/gu, ' '));
  }
  if (answer.counted === true) head.push(answer.shown > 0 ? `the first ${answer.shown} as evidence` : 'none to show');
  // Records read from the page's own data (extract {"from":"data"}): where from, and of how many.
  if (answer.from === 'data') {
    head.push(`from the page's own data (${answer.source})${answer.total !== undefined && answer.total !== answer.count ? `, of ${answer.total}` : ''}`);
    // A bounded read: filters and sorts ran over the first records only.
    if (answer.cut === true) head.push(`only the first ${answer.read} records were read`);
    if (answer.unmatched === true) head.push('tied to no list the page shows: its largest set of records');
  }
  if (answer.whatMatched === false) head.push('no list matched those words: the page\'s own list');
  // SECTIONED LISTS (0.10.4): one list read across the groups the page sets out under their own headings.
  if (answer.grouped && Number.isSafeInteger(answer.grouped.groups)) head.push(`one list over ${answer.grouped.groups} groups in page order, each record with its group's heading as ${quote(answer.grouped.by)}`);
  // RAILS (0.10.4): a rail read as the list is said as what it is.
  if (answer.rail === 'recommendations') head.push('a recommendations rail, not the page\'s results');
  else if (answer.rail === 'scroller') head.push('a one-row scroller, not the page\'s results');
  // Parts asked for that the items do not have: said, with the ones they have.
  const parts = Array.isArray(answer.parts) && answer.parts.length > 0 ? `: they have ${answer.parts.join(', ')}` : '';
  if (answer.from !== 'data' && answer.items?.some(item => item.text)
    && Array.isArray(answer.fieldsMissing) && answer.fieldsMissing.length > 0) {
    head.push(`no ${answer.fieldsMissing.map(quote).join(', ')} field${answer.fieldsMissing.length === 1 ? '' : 's'} in these items: their text is kept`);
  } else if (answer.fieldsMatched === false) head.push(`none of those fields is a part of these items${parts} — read whole`);
  else if (Array.isArray(answer.fieldsMissing) && answer.fieldsMissing.length > 0) {
    head.push(`no ${answer.fieldsMissing.map(quote).join(', ')} in these items${parts}`);
  }
  if (answer.under) head.push(`under ${quote(answer.under)}`);
  if (answer.region === 'nav') head.push('in the page\'s navigation');
  if (leverEnabled('TU-OBS3')) {
    const positioned = gridRowsText(answer);
    if (positioned) head.push(positioned);
    else if (Number.isSafeInteger(answer.renderedRows)) head.push(`${answer.renderedRows} rendered rows${Number.isSafeInteger(answer.totalRows) ? ` of ${answer.totalRows}` : ''}`);
  } else if (Number.isSafeInteger(answer.renderedRows)) head.push(`${answer.renderedRows} rendered rows${Number.isSafeInteger(answer.totalRows) ? ` of ${answer.totalRows}` : ''}`);
  // Items the page lays out but draws transparent until they scroll into view.
  if (answer.undrawn > 0) head.push(`${answer.undrawn} more not drawn yet — scroll to them, then extract again`);
  if (answer.unmaterialized > 0) head.push(`unmaterialized: ${answer.unmaterialized} inspected source records have no readable data`);
  if (answer.fieldsEmpty > 0) head.push(`${answer.fieldsEmpty} inspected source records have none of the requested fields`);
  if (answer.counted !== true && answer.shown !== undefined && answer.shown < (Number.isSafeInteger(answer.matched) ? answer.matched : answer.count ?? 0)) head.push(`${answer.shown} shown`);
  // Bounds over the records read (where {field: {min, max}}): what each kept, and what it could not read.
  if (Number.isSafeInteger(answer.readOn) && answer.readOn > 1) head.push(`read on over ${answer.readOn} pages for the bound`);
  if (answer.readCut === true && Number.isSafeInteger(answer.read)) head.push(`only the first ${answer.read} records were read`);
  for (const bound of Array.isArray(answer.bounded) ? answer.bounded : []) {
    const notes = [bound.unread > 0 ? `${bound.unread} unread` : null, bound.missing > 0 ? `${bound.missing} without it` : null,
      bound.coarse > 0 ? `${bound.coarse} by month or year` : null, bound.yearless > 0 ? `${bound.yearless} without a year` : null].filter(Boolean);
    head.push(`${bound.field} within the ${bound.mode === 'date' ? 'dates' : 'numbers'} asked: ${bound.kept} kept${notes.length > 0 ? ` (${notes.join(', ')})` : ''}`);
  }
  if (typeof answer.sorted === 'string') {
    head.push(`sorted by ${answer.sorted.startsWith('-') ? `${answer.sorted.slice(1)}, most first` : answer.sorted}${answer.dates === true ? ` (as dates${answer.sortedBy ? `, in ${answer.sortedBy}` : ''})` : ''}${answer.sortedOver ? ` (over the first ${answer.sortedOver})` : ''}`);
  }
  if (answer.sorted === false) head.push('not sorted: no part or column of that name');
  if (answer.says) head.push(`page says ${quote(answer.says)}`);
  if (answer.pages) head.push(answer.pages);
  // The list read near the field the words named (WHATNEAR), in their place.
  if (typeof answer.nearField === 'string' && answer.nearField) head.push(`the list near the field ${quote(answer.nearField)}`);
  // Where the reviewer's screen now stands: the list, from its first record.
  if (answer.onScreen === true) head.push('on screen from the first');
  else if (answer.onScreen === false) head.push('not fully in view');
  // Where the list goes on: its next page; the last page only where its
  // pager proves it; pages further on with no link to the next; else no
  // control that goes on was found (the page's own count may settle it).
  if (answer.next) head.push(`next: ${quote(answer.next.phrase)}`);
  else if (answer.lastPage) head.push(`last page (back: ${quote(answer.previous?.phrase ?? '')})`);
  else if (answer.morePages) head.push('more pages (no link to the next one)');
  else if ((answer.count ?? 0) > 0 && answer.from !== 'data') head.push('no next-page control');
  let count33Incomplete = null;
  // COUNT33: a count's completeness, decided once over the whole extract, with why it is not whole.
  const INCOMPLETE = { undecided: 'undecided', ambiguous: 'ambiguous', unscoped: 'with nested items', clipped: 'clipped', capped: 'past a bound',
    unexamined: 'not examined', scan: 'page not wholly scanned', unrecorded: 'read without a record' };
  if (answer.incomplete && typeof answer.incomplete === 'object') {
    // (A walk not proved whole says its sign in words: a next still there, signs of more results, the page's own total.)
    const SIGNS = { load_more: 'a load-more control', next_control: 'a next control the pager did not take', link_rel_next: 'a next link in the page\'s head',
      page_numbers: 'page numbers past this one', still_loading: 'the list still loading more' };
    count33Incomplete = `not complete: ${Object.entries(answer.incomplete).map(([reason, count]) => (reason === 'stopped' ? `the walk stopped (${STOPPED[count] ?? count})`
      : reason === 'data_reader_may_omit_records' ? 'the page\'s data reader may leave records out'
        : reason === 'more_pages' || reason === 'total_said' || reason === 'next_unverified' ? `${count}`
          : reason === 'more_signs' ? `signs of more results (${`${count}`.split(', ').map(sign => SIGNS[sign] ?? sign).join(', ')})` : `${count} ${INCOMPLETE[reason] ?? reason}`)).join(', ')}`;
  }
  const count33CompletenessAt = head.length + Number(!!answer.stopped) + Number(!!answer.at) + Number(!!answer.frame);
  if (answer.stopped) head.push(`stopped: ${STOPPED[answer.stopped] ?? answer.stopped}${answer.pending ? ` (${quote(answer.pending)})` : ''}`);
  if (answer.at) head.push(`the page is now ${shortHref(answer.at, answer.at)}`);
  if (answer.frame) head.push(`in frame ${shortHref(answer.frame)}${answer.frameOrigin ? ` from ${answer.frameOrigin} (another site's page)` : ''}`);
  if (leverEnabled('TU-OBS3')) {
    if (answer.complete === false && !gridWindowExplainsIncomplete(answer)) head.push('not all of the page was looked at');
  } else if (answer.complete === false) head.push('not all of the page was looked at');
  // A bounded answer says where the rest begins: one call reads on.
  if (answer.offset) head.push(`from item ${answer.offset + 1}`);
  if (answer.truncated) {
    head.push(Number.isSafeInteger(answer.shown) && !answer.pages && (answer.rows || answer.items || answer.from === 'data')
      ? `cut to its bound — the rest: {"offset":${answer.nextOffset ?? (answer.offset ?? 0) + answer.shown}}` : 'cut to its bound');
  }
  if (answer.cellsCut > 0) {
    // What reads the rest depends on what the cut was: the usual cap, a cell
    // longer than the widest one, or a first row cut to fit the bound.
    const how = answer.cellsFitted === true ? 'to fit the answer\'s bound — that row read alone (offset) takes the usual cap'
      : answer.cellLimit >= 3_200 ? 'the most a cell takes — find with the cell\'s words reads the lines around them'
        : 'extract with fields naming one or two columns allows 3200 characters per cell within the same total budget; use offset to read later rows';
    head.push(`${answer.cellsCut} cells cut${answer.cellsCutWhileReading ? ' while reading pages' : ''} at ${answer.cellLimit} characters — ${how}`);
  }
  // COUNT33's whole-walk reason replaces the generic scan warning in exactly its original head position.
  if (count33Incomplete !== null) {
    if (head[count33CompletenessAt] === 'not all of the page was looked at') head.splice(count33CompletenessAt, 1);
    head.splice(count33CompletenessAt, 0, count33Incomplete);
  }
  lines.push(head.join(' · '));
  if (answer.materializeCandidates?.length > 0) {
    lines.push(`nearby controls (candidates; effect not established): ${answer.materializeCandidates.map(control => quote(control.phrase)).join(' · ')}`);
  }
  if (answer.data) {
    lines.push(`data: this list is drawn from ${answer.data.count} records in the page's own data (${answer.data.source}): `
      + `${(answer.data.fields ?? []).join(', ')} — extract {"from":"data"} reads ${Number.isSafeInteger(answer.data.read)
        ? `the first ${answer.data.read}` : 'them all'} (where, sort, fields, limit)`);
  }
  for (const other of answer.also ?? []) {
    lines.push(`also: ${other.count} items like ${quote(other.sample)}${other.region === 'nav' ? ' (navigation)' : ''} — extract {"what":"<their words>"}`);
  }
  lines.push(...extractTableLines(answer.columns, answer.rows ?? []));
  // The parts a call named that the line does not already say (an author, a rating, a part of the item's own markup).
  const SAID = new Set(['title', 'price', 'date', 'label', 'text', 'markers', 'image', 'href', 'missing']);
  const namedOf = item => (Array.isArray(answer.partsNamed) ? [...new Set(answer.partsNamed.map(name => extractCondition({ op: 'field', keys: Object.keys(item), name }).key)
    .filter(key => key !== null && !SAID.has(key) && item[key] !== undefined && item[key] !== null))] : [])
    .map(key => `${key}: ${clip(Array.isArray(item[key]) ? item[key].join(', ') : `${item[key]}`, 80)}`);
  (answer.items ?? []).forEach((item, index) => {
    const parts = [item.title ? clip(item.title, 100) : null, item.price ?? null, item.date ?? null, ...namedOf(item),
      item.label ? clip(`${item.label}: ${item.text ?? ''}`, 120) : item.text ? clip(item.text, 120) : null,
      item.markers?.length ? item.markers.map(marker => `[${marker}]`).join(' ') : null,
      item.image ? `img ${quote(clip(item.image, 40))}` : null, item.href ?? null,
      item.missing?.length ? `missing: ${item.missing.join(', ')}` : null].filter(Boolean);
    lines.push(`${index + 1}. ${parts.join(' | ')}`);
  });
  if (leverEnabled('TU-OBS3')) return `${lines.join('\n')}${rest(answer, new Set([...EXTRACT_KEYS, 'firstRow', 'lastRow', 'lastIsFinal', 'incompleteReasons', 'collectionCount']))}`;
  return `${lines.join('\n')}${rest(answer, EXTRACT_KEYS)}`;
}

// Words the page holds shut, and the controls that show them.
export function hiddenLine(ways) {
  const part = { tab: 'a tab not shown', details: 'a closed details', section: 'a part not shown' };
  return `hidden: ${ways.map(way => `in ${part[way.how] ?? part.section} — clickPhrase ${way.path.map(quote).join(', then ')} shows it`).join('; ')}`;
}

export function renderFind(answer) {
  const lines = [`${answer.matches ?? 0} match${answer.matches === 1 ? '' : 'es'}${answer.omitted ? `, ${answer.omitted} not shown` : ''}${answer.complete === false ? ' (not all of the page was read)' : ''}${answer.shown === true ? ' · shown' : answer.shown === false ? ' · not shown' : ''}${answer.onScreen === true ? ' · the first on screen' : ''}`];
  for (const hit of answer.hits ?? []) {
    for (const line of hit.before ?? []) lines.push(`  ${line}`);
    lines.push(`> ${hit.line}${hit.frame ? `  (frame ${shortHref(hit.frame)})` : ''}`);
    for (const line of hit.after ?? []) lines.push(`  ${line}`);
  }
  if (Array.isArray(answer.hidden) && answer.hidden.length > 0) lines.push(hiddenLine(answer.hidden));
  // The reply owns this treatment: later decision contexts must not hide an
  // inventory already delivered by either the option or pre-expansion path.
  const frameInventory = Array.isArray(answer.frames);
  if (frameInventory) for (const frame of answer.frames) {
    lines.push(`Frame scope: ${quote(frame.name)} (${shortHref(frame.address)})`);
  }

  if (answer.coverage) {
    renderFindNear(answer, lines, shortHref);
    return `${lines.join('\n')}${rest(answer, new Set([...FIND_KEYS, 'coverage', 'near', ...(frameInventory ? ['frames'] : [])]))}`;
  }
  return `${lines.join('\n')}${rest(answer, frameInventory ? new Set([...FIND_KEYS, 'frames']) : FIND_KEYS)}`;
}

// A number as a person reads it (25,000).
const figure = value => (typeof value === 'number' ? (Math.abs(value) >= 10_000
  ? value.toLocaleString('en-US', { maximumFractionDigits: 2 }) : `${Number(value.toFixed(2))}`) : `${value}`);
// What a criterion asked, in a few words: ≤ 25,000; 120–730; "Honda"; on.
function askedWords(asked) {
  if (asked === true) return 'on';
  if (asked === false) return 'off';
  if (typeof asked === 'number') return figure(asked);
  if (Array.isArray(asked)) return asked.map(value => quote(value)).join(', ');
  if (asked && typeof asked === 'object') {
    if (asked.min !== undefined && asked.max !== undefined) return `${figure(asked.min)}–${figure(asked.max)}`;
    if (asked.max !== undefined) return `≤ ${figure(asked.max)}`;
    if (asked.min !== undefined) return `≥ ${figure(asked.min)}`;
  }
  return asked === undefined ? '' : quote(asked);
}
const usedWords = used => (used && typeof used === 'object' && !Array.isArray(used)
  ? (used.min !== undefined && used.max !== undefined ? `${figure(used.min)}–${figure(used.max)}`
    : used.max !== undefined ? `≤ ${figure(used.max)}` : used.min !== undefined ? `≥ ${figure(used.min)}` : '') : '');
// Where a slider's handles stand ("0–1,000", "max 1,000").
const leftWords = left => (left.min !== undefined && left.max !== undefined ? `${figure(left.min)}–${figure(left.max)}`
  : Object.entries(left).map(([side, value]) => (side === 'at' ? figure(value) : `${side} ${figure(value)}`)).join(', '));

// refine's answer: one line per criterion — what was asked, what became of
// it, where, and on what evidence — then the results before and after.
const REASON_WORDS = { outside_request: 'outside request', not_found: 'not found', not_offered: 'not offered', selected_not_applied: 'selected but not applied', dropped_after_apply: 'dropped after applying',
  no_change: 'no change', results_moved: 'results moved, control unconfirmed', not_applied: 'not applied', ambiguous: 'ambiguous' };

// REFINECONTRACT (15 Nov 2026): the reply names what the page does not offer (`notOffered`, the engine's own judgement,
// src/pure/refine-contract.mjs) and what it said absent without a whole look (`unchecked`, with why). Said per
// criterion in plain words; a reply without these fields renders as before.
const CHECK_WORDS = names => (names.length > 0 && names.every(name => name === 'sort') ? 'compare the results yourself instead'
  : names.length > 1 ? 'check them on each result instead' : 'check it on each result instead');
// (The page not drawn, options read in part, a sort's words shown or unread: the criterion's own line already says so.)
const SAID_ON_ITS_LINE = new Set(['page_not_drawn', 'options_read_in_part', 'sort_words_unread', 'sort_words_shown']);
const UNCHECKED_WORDS = { no_inventory: "the page's panels were not looked into", page_read_in_part: 'the page was read only in part',
  panels_unopened: 'a panel that could hold it was left unopened', open_limit: 'the limit of panels opened was reached',
  time_limit: 'time ran out', deadline: 'time ran out', responsive_limit: 'a responsive panel could not be opened again',
  press_missed: 'a press on a panel missed', no_change: 'the page stopped answering presses', aborted: 'the call ended' };
const contractNames = list => new Map((Array.isArray(list) ? list : []).filter(item => item && typeof item === 'object' && typeof item.name === 'string')
  .map(item => [item.name, item]));

// Only compress the fully shared sort-control grammar. These are displayed
// option words, not inferred aliases; any other shape keeps its old rendering.
function sharedSortMiss(item) {
  if (item.name !== 'sort' || item.status !== 'failed' || item.why !== 'no_such_order'
    || !Array.isArray(item.options) || item.options.length < 2) return null;
  let leading = null;
  const directions = new Set();
  const columns = new Set();
  for (const option of item.options) {
    if (typeof option !== 'string') return null;
    const match = option.match(/^([\p{L}\p{N}]+(?:[ \t]+[\p{L}\p{N}]+)*?)[ \t]+(ascending|descending|asc|desc)[ \t]+(\S(?:[^\r\n]*\S)?)$/iu);
    if (!match || /\b(?:ascending|descending|asc|desc)\b/iu.test(match[3])) return null;
    if (leading !== null && leading !== match[1]) return null;
    leading = match[1];
    directions.add(match[2]);
    columns.add(match[3]);
  }
  return { leading, directions: [...directions], columns: [...columns] };
}

// FILTERFIX36 begin
// What a refine with the lane's switch on adds to a criterion that does not hold: the controls that say sort where
// no sort control was recognised, and what the look showed where no facet could be listed. Absent, nothing is said.
const sortWordsSaidAs = entries => (entries.length === 0 ? 'no control here says sort'
  : `sort words on: ${entries.slice(0, 6).map(one => (one?.text ? `the text ${quote(clip(one.text, 40))}`
    : `${quote(clip(one?.phrase, 60))}${one?.beside ? ` (beside ${quote(clip(one.beside, 40))})` : ''}`)).join(', ')}`);
function refineSeesSaid(sees) {
  const names = list => list.slice(0, 8).map(text => quote(clip(text, 40))).join(', ');
  const parts = [];
  if (Array.isArray(sees.closed) && sees.closed.length > 0) parts.push(`in closed panels: ${names(sees.closed)}`);
  if (Array.isArray(sees.panels) && sees.panels.length > 0) parts.push(`panels not opened: ${names(sees.panels)}`);
  if (Array.isArray(sees.bar) && sees.bar.length > 0) parts.push(`filter buttons: ${names(sees.bar)}`);
  if (sees.sort && typeof sees.sort === 'object') {
    parts.push(`the sort ${quote(clip(sees.sort.label, 40))}${Array.isArray(sees.sort.options) && sees.sort.options.length > 0 ? ` offers: ${names(sees.sort.options)}` : ''}`);
  }
  if (parts.length === 0) {
    parts.push(sees.drawn === false ? 'the page showed no results list and no filters (it may not have drawn yet: look again, then refine)'
      : 'no filters read on this page');
  }
  if (Array.isArray(sees.sortWords) && sees.sortWords.length > 0) parts.push(sortWordsSaidAs(sees.sortWords));
  return parts.join('; ');
}
// FILTERFIX36 end
// REL0105 H3 R1: why refine made no value-setting act for a criterion, by name (src/browser-page-facets.mjs unactedOf,
// openSortMenu): said where "already so" would stand, which is said only of a state read as set.
const MENU_UNREAD = { no_list: 'no list was found where its press opened one', no_options: 'its list showed no options',
  not_attributed: 'its button never said it opened a list', press_missed: 'its press did not land' };
function unactedWords(unacted) {
  if (!unacted || typeof unacted !== 'object' || typeof unacted.why !== 'string') return null;
  const others = Number.isSafeInteger(unacted.others) && unacted.others > 0 ? unacted.others : null;
  switch (unacted.why) {
    case 'shared_key': return `not pressed: its form key (name and value) is shared by ${others === null ? 'other controls'
      : `${others} other control${others === 1 ? '' : 's'}`}, so it identifies none of them`;
    case 'copies_disagree': return 'not pressed: its copies elsewhere on the page do not read the same';
    case 'not_found_again': return 'not pressed: its control was not found again';
    case 'press_missed': return 'not pressed: the press did not land';
    case 'menu_unread': return `not chosen: its menu's options were not read (${MENU_UNREAD[unacted.cause] ?? MENU_UNREAD.no_options})`
      + `${unacted.closed === true ? '; closed again' : unacted.leftOpen === true ? '; it may still be open' : ''}`;
    default: return 'not pressed';
  }
}
export function renderRefine(answer) {
  const criteria = Array.isArray(answer.criteria) ? answer.criteria : [];
  const held = criteria.filter(item => ['applied', 'inside'].includes(item.status)
    || (item.status === 'already_applied' && item.already === true && item.by?.includes('state')
      && typeof item.readback?.on === 'boolean' && Array.isArray(item.readback.controls) && item.readback.controls.length > 0
      && item.readback.controls.every(control => typeof control.checked === 'boolean' && control.checked === item.readback.on))).length;
  const before = answer.results?.before ?? {};
  const after = answer.results?.after ?? {};
  const count = side => (side.count !== undefined ? figure(side.count) : side.shown !== undefined ? `${figure(side.shown)} shown` : '?');
  // TOGGLECHIP: a chip on that lets more through than asked is not held; said apart.
  const wider = criteria.filter(item => item.status === 'wider').length;
  const head = [`refine: ${held} of ${criteria.length} held${wider > 0 ? `, ${wider} by a wider chip` : ''}${Number.isSafeInteger(answer.acts) ? ` in ${answer.acts} act${answer.acts === 1 ? '' : 's'}` : ''}`];
  // (Moved with the count as it was: its list did. Never "2000 → 2000" as the whole story.)
  const listMoved = count(before) === count(after) && criteria.some(item => item.reason === 'results_moved' || item.by?.includes('list'));
  if (answer.results) head.push(`results ${listMoved ? `${count(after)}, its list changed` : `${count(before)} → ${count(after)}`}${after.says ? ` (${quote(after.says)})` : ''}`);
  if (answer.opened) head.push(`opened ${quote(answer.opened)}`);
  if (answer.committed) head.push(`pressed ${quote(answer.committed)}`);
  if (answer.sent) head.push(`sent the form (${quote(answer.sent)})`);
  // (Its hold window ended the wait: what the page does after that is not read here.)
  if (Number.isSafeInteger(answer.heldFor)) head.push(`page still busy at ${Math.round(answer.heldFor / 100) / 10} s`);
  // What went by the page's address, and what refine learned of it.
  const address = answer.address && typeof answer.address === 'object' ? answer.address : null;
  if (address && (address.navigations > 0 || address.criteria > 0)) {
    head.push(`${address.criteria} by address in ${address.navigations} navigation${address.navigations === 1 ? '' : 's'}`
      + ` (${address.actsSaved ?? 0} act${address.actsSaved === 1 ? '' : 's'} saved)`);
  }
  if (address && (address.learned > 0 || address.dropped > 0)) {
    head.push(`address rules: ${[address.learned > 0 ? `${address.learned} learned` : null, address.dropped > 0 ? `${address.dropped} dropped` : null].filter(Boolean).join(', ')}`);
  }
  if (answer.settled === false) head.push('the page was still changing');
  if (answer.error) head.push(answer.error);
  // What does not hold, by what became of it (the site does not offer it,
  // it shows chosen while the results never took it, it fell once applied…).
  const notOffered = contractNames(answer.notOffered), unchecked = contractNames(answer.unchecked);
  // (Each criterion's own line says "not offered on this page" where something else held; a call that held nothing
  // keeps its lines as they were and says it once, below: nothing to apply.)
  const anyHeld = criteria.some(item => ['applied', 'inside', 'already_applied', 'wider'].includes(item.status)); // candidate c2: a wider chip is held (REFINE_HELD)
  const reasons = new Map();
  for (const item of criteria) {
    const reason = anyHeld && notOffered.has(item.name) ? 'not_offered' : item.reason;
    if (reason) reasons.set(reason, (reasons.get(reason) ?? 0) + 1);
  }
  // A call that asked several things and got some (live, Coursera 16 Nov): its first line names what applied and what
  // did not, each with its reason, so the agent never asks again for what already took. (Calls that held all, or
  // nothing, or asked one thing, read as before.)
  // (A name is said once, however many criteria share it. A wider chip is said wider, never applied: the line's
  // halves never contradict its own count.)
  const APPLIED = ['applied', 'inside', 'already_applied'];
  const heldNames = [...new Set(criteria.filter(item => APPLIED.includes(item.status)).map(item => item.name))];
  const widerNames = [...new Set(criteria.filter(item => item.status === 'wider').map(item => item.name))];
  const unheld = criteria.filter(item => !APPLIED.includes(item.status) && item.status !== 'wider');
  const mixed = criteria.length > 1 && heldNames.length + widerNames.length > 0 && unheld.length > 0
    && criteria.every(item => typeof item.name === 'string' && item.name);
  if (mixed) {
    // A name on more than one side names its value on each side (Brand "Sony" applied, Brand "Samsung" not).
    const sides = name => new Set(criteria.filter(item => item.name === name).map(item => (APPLIED.includes(item.status) ? 'applied'
      : item.status === 'wider' ? 'wider' : 'not')));
    const split = name => sides(name).size > 1;
    const said = (items, side) => {
      const seen = new Set();
      return items.filter(item => {
        const key = split(item.name) ? `${item.name}\u0000${JSON.stringify(item.asked)}` : item.name;
        return !seen.has(key) && seen.add(key);
      }).map(item => (split(item.name) ? `${item.name} ${askedWords(item.asked)}`.trim() : quote(item.name)));
    };
    if (heldNames.length > 0) head.push(`applied: ${said(criteria.filter(item => APPLIED.includes(item.status))).join(', ')}`);
    if (widerNames.length > 0) head.push(`wider: ${said(criteria.filter(item => item.status === 'wider')).join(', ')}`);
    // (In the reply's own words for the agent, never a raw status: a criterion with no reason of its own is said as
    // its status reads in the lines below.)
    const STATUS_WORDS = { unmapped: 'not found', failed: 'not applied', ambiguous: 'ambiguous', other: 'outside request' };
    const names = said(unheld);
    const seenNot = new Set();
    const unheldOnce = unheld.filter(item => {
      const key = split(item.name) ? `${item.name}\u0000${JSON.stringify(item.asked)}` : item.name;
      return !seenNot.has(key) && seenNot.add(key);
    });
    head.push(`not held: ${unheldOnce.map((item, at) => {
      const reason = anyHeld && notOffered.has(item.name) ? 'not_offered' : item.reason;
      const words = REASON_WORDS[reason] ?? STATUS_WORDS[item.status] ?? 'not held';
      return `${names[at]} ${words}${['not_offered', 'not_found'].includes(reason) ? ' on this page' : ''}`;
    }).join('; ')}`);
  } else if (reasons.size > 0) head.push(`not held: ${[...reasons].map(([reason, times]) => `${times} ${REASON_WORDS[reason] ?? reason}`).join('; ')}`);
  const lines = [head.join(' · ')];
  for (const item of criteria) {
    const asked = item.name === 'sort' ? quote(item.asked) : askedWords(item.asked);
    const where = [item.facet ? quote(item.facet) : item.control ? quote(item.control) : null, item.kind && item.kind !== 'options' ? item.kind : null]
      .filter(Boolean).join(' ');
    const how = [item.opened ? `opened ${quote(item.opened)}` : item.pressed ? `pressed ${quote(item.pressed)}` : item.expanded ? 'opened' : null, item.more ? 'after Show more' : null,
      item.searched ? `searched ${quote(item.searched)}` : null,
      item.submit ? `${item.why === 'pending_submit' ? 'needs submit' : 'submit'} ${quote(item.submit)}` : null,
      item.already ? 'already so' : null, unactedWords(item.unacted), item.mappedBy === 'option' ? 'placed by its option' : null,
      item.reapplied ? 'taken again after a later act undid it' : null,
      item.restored ? `put back to ${quote(item.restored)}` : null].filter(Boolean);
    // What was chosen, where it is not the words asked (an option's own
    // words, a bucket, the nearest stop).
    const picked = item.option ? [item.option] : Array.isArray(item.chosen) ? item.chosen : typeof item.chosen === 'string' ? [item.chosen] : [];
    const echoes = picked.length > 0 && Array.isArray(item.asked) && picked.length === item.asked.length
      && picked.every((value, index) => `${value}`.toLowerCase() === `${item.asked[index]}`.toLowerCase());
    const chosen = picked.length > 0 && !echoes ? `→ ${picked.map(quote).join(', ')}`
      : item.kind === 'slider' && item.status === 'applied' && item.held ? `→ ${usedWords(item.held)}`
        : item.used && ['inside', 'other', 'nearest'].includes(item.status) ? `→ ${usedWords(item.used)}` : '';
    // A criterion that does not hold says what became of it first, the
    // particular why after.
    const why = item.why && item.why !== item.reason && !(item.why === 'no_change' && item.reason !== 'selected_not_applied') ? ` (${item.why})` : '';
    const state = anyHeld && notOffered.has(item.name) ? `not offered on this page${why} — ${CHECK_WORDS([item.name])}`
      : item.reason ? `${REASON_WORDS[item.reason] ?? item.reason}${why}${unchecked.has(item.name) && !SAID_ON_ITS_LINE.has(unchecked.get(item.name).why)
        ? ` — not a sure absence: ${UNCHECKED_WORDS[unchecked.get(item.name).why] ?? `the look stopped (${clip(unchecked.get(item.name).why, 40)})`}; it may still be on the page` : ''}`
        : `${item.status}${item.why ? ` (${item.why})` : ''}`;
    const sortMiss = sharedSortMiss(item);
    const subject = sortMiss ? `- no ${asked} sort here; it sorts by (each ${quote(`${sortMiss.leading} ${sortMiss.directions.join('|')} …`)}): `
      + sortMiss.columns.slice(0, 24).map(quote).join(', ') + (sortMiss.columns.length > 24 ? `, +${sortMiss.columns.length - 24}` : '')
      : `- ${item.name}${asked ? ` ${asked}` : ''}: ${state}`;
    let line = subject + `${chosen ? ` ${chosen}` : ''}`
      + `${where ? ` — ${where}` : ''}${how.length > 0 ? ` (${how.join(', ')})` : ''}${Array.isArray(item.by) && item.by.length > 0 ? ` · by ${item.by.join(', ')}` : ''}`;
    if (item.candidates) {
      line += ` — which: ${item.candidates.map(candidate => (typeof candidate === 'string' ? quote(candidate)
        : quote(candidate.facet ?? candidate.value ?? JSON.stringify(candidate)))).join(' | ')}`;
    }
    if (item.available) line += ` — facets here: ${item.available.map(quote).join(', ')}`;
    // FILTERFIX36 begin
    if (item.sees && typeof item.sees === 'object' && !Array.isArray(item.sees)) line += ` — ${refineSeesSaid(item.sees)}`;
    if (Array.isArray(item.sortWords)) line += ` — ${sortWordsSaidAs(item.sortWords)}${item.sortWords.length > 0 ? ' — clickPhrase one, then the order' : ''}`;
    if (item.panelClosed === true) line += ' — its panel is closed again; the page still shows it';
    // FILTERFIX36 end
    if (item.options && !sortMiss) line += ` — it offers: ${item.options.slice(0, 12).map(option => quote(clip(option, 30))).join(', ')}${item.options.length > 12 ? ', …' : ''}`;
    // FILTER-COMMAND option-miss begin
    if (item.optionScan?.exhaustive === false) {
      const scan = item.optionScan;
      line += ` — read ${scan.read} of ${scan.total === null ? 'an unknown number of' : `about ${scan.total}`} options; not an exhaustive absence check`;
      if (scan.scrolls === true) line += '; the panel scrolls';
      if (scan.search?.label) line += `; search field ${quote(scan.search.label)} (${scan.search.kind}) = ${quote(scan.search.current ?? '')}`;
      if (item.next) line += `; next ${JSON.stringify(item.next)}`;
    }
    // FILTER-COMMAND option-miss end
    if (item.missing) line += ` — missing: ${item.missing.map(quote).join(', ')}`;
    // TOGGLECHIP: which chip was taken for the asked pair, and what else it lets through ("the chip …"). WRONGPICK 0.10.4:
    // why an option was not taken, its three notes all "the page offers …" (the opposite of a yes; a bound that leaves the
    // number out; one of several grades). No other note is printed here.
    if (typeof item.note === 'string' && /^(?:the chip |the page offers )/u.test(item.note)) line += ` — ${clip(item.note, 300)}`;
    if (Array.isArray(item.held) && item.held.length > 0) line += ` — holds only: ${item.held.map(quote).join(', ')}`;
    // Where a slider stands after a failure (it was not moved, or moved back).
    if (item.left && typeof item.left === 'object' && Object.keys(item.left).length > 0) line += ` — left at ${leftWords(item.left)}`;
    lines.push(line);
  }
  // FILTERFIX36 A3 begin
  // A not-ok refine that left something applied says so in one line: what stays, and what alone is left to redo.
  const heldSaid = answer.held && typeof answer.held === 'object' && !Array.isArray(answer.held)
    && Number.isSafeInteger(answer.held.count) && Number.isSafeInteger(answer.held.of) ? answer.held : null;
  const absentNames = [...notOffered.keys()];
  // (REFINE-REOPEN: the reply's own call for what its look could not check, said on this line; anything else stays as JSON.)
  const readyCall = answer.next && typeof answer.next === 'object' && !Array.isArray(answer.next) && answer.next.op === 'refine' ? answer.next : null;
  const absentSaid = absentNames.slice(0, 13).map(name => quote(clip(name, 40))).join(', ');
  if (heldSaid && answer.ok === false && (heldSaid.count > 0 || heldSaid.wider > 0)) {
    const kept = Array.isArray(heldSaid.names) ? heldSaid.names.slice(0, 13).map(name => quote(clip(name, 40))) : [];
    const redo = criteria.filter(item => !['applied', 'inside', 'already_applied', 'wider'].includes(item.status) && !notOffered.has(item.name)).slice(0, 13).map(item => quote(clip(item.name, 40)));
    const widerSaid = Number.isSafeInteger(heldSaid.wider) && heldSaid.wider > 0
      ? `, ${heldSaid.wider} by a wider chip${Array.isArray(heldSaid.widerNames) ? ` (${heldSaid.widerNames.slice(0, 13).map(name => quote(clip(name, 40))).join(', ')})` : ''}` : '';
    lines.push(`held ${heldSaid.count} of ${heldSaid.of}${kept.length > 0 ? ` (stays applied: ${kept.join(', ')})` : ''}${widerSaid}${redo.length > 0 ? ` — redo only: ${redo.join(', ')}` : ''}`
      + `${absentNames.length > 0 ? ` — not offered here: ${absentSaid} (${CHECK_WORDS(absentNames)})` : ''}${readyCall ? ` — ready call: ${JSON.stringify(readyCall)}` : ''}`);
  }
  // REFINECONTRACT: an ok reply that left criteria the page does not offer; a call the page offers nothing of.
  if (answer.ok === true && absentNames.length > 0) lines.push(`everything asked that this page offers is applied; not offered here: ${absentSaid} — ${CHECK_WORDS(absentNames)}`);
  if (answer.ok === false && absentNames.length > 0 && absentNames.length === criteria.length) {
    lines.push(`nothing to apply: this page offers none of what was asked (${absentSaid}) — ${CHECK_WORDS(absentNames)}, or use a page that offers ${absentNames.length > 1 ? 'them' : 'it'}`);
  }
  // FILTERFIX36 A3 end
  if (Array.isArray(answer.applied) && answer.applied.length > 0) lines.push(`applied now: ${answer.applied.map(chip => clip(chip, 40)).join(' · ')}`);
  // What was set before refine and a navigation lost (the answer is not ok).
  if (Array.isArray(answer.lost) && answer.lost.length > 0) {
    lines.push(`lost — set before refine, gone after its navigation: ${answer.lost.map(item => (item.sort ? `sort ${quote(item.sort)}`
      : item.chip ? `chip ${quote(item.chip)}`
        : `${quote(item.facet)}${item.chosen ? ` ${askedWords(item.chosen)}` : item.used ? ` ${usedWords(item.used)}` : ''}`)).join(' · ')}`);
  }
  if (answer.page?.url) lines.push(`page ${answer.page.url}${Array.isArray(answer.page.query) ? ` query=${JSON.stringify(answer.page.query)}` : ''}`);
  // The panels refine looked into or passed by, by their words and kind (the
  // page's own path to each is refine's, not the agent's to use).
  const inventory = answer.inventory && typeof answer.inventory === 'object' && !Array.isArray(answer.inventory) ? answer.inventory : null;
  if (inventory) {
    const { opened, unopened, retained, complete, ...others } = inventory;
    const counted = entries => {
      const counts = new Map();
      for (const entry of entries) {
        const key = entry && typeof entry === 'object' ? `${quote(clip(entry.words ?? '', 40))}${entry.kind ? ` (${entry.kind})` : ''}` : JSON.stringify(entry);
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
      return [...counts].map(([key, times]) => (times > 1 ? `${key} ×${times}` : key)).join(' · ');
    };
    const unread = (unopened ?? []).filter(one => one.shown !== false);
    const inaccessible = (unopened ?? []).filter(one => one.shown === false);
    const said = [['opened', opened], ['unopened', unread], ['not actionable', inaccessible], ['kept open', retained]]
      .filter(([, entries]) => Array.isArray(entries) && entries.length > 0).map(([name, entries]) => `${name} ${counted(entries)}`);
    if (complete === false) said.push('not all looked into');
    if (said.length > 0 || Object.keys(others).length > 0) lines.push(`panels: ${said.join('; ')}${Object.keys(others).length ? ` ${JSON.stringify(others)}` : ''}`);
  }
  if (answer.effect !== undefined) lines.push(`effect: ${effectWords(answer.effect)}`);
  const consumed = new Set(['ok', 'criteria', 'results', 'opened', 'committed', 'sent', 'settled', 'error', 'applied', 'page', 'acts', 'address', 'lost', 'memory',
    ...(inventory ? ['inventory'] : []), 'effect']);
  // FILTERFIX36 A3 begin
  if (heldSaid) consumed.add('held');
  if (Array.isArray(answer.notOffered)) consumed.add('notOffered');
  if (Array.isArray(answer.unchecked)) consumed.add('unchecked');
  if (readyCall && heldSaid && answer.ok === false && heldSaid.count > 0) consumed.add('next');
  // FILTERFIX36 A3 end
  return `${lines.join('\n')}${rest(answer, consumed)}`;
}

// describe's facets: each group on a line, the sort, what is applied.
export function renderFacets(facets) {
  if (!facets || typeof facets !== 'object') return '';
  const lines = ['facets (refine {"filters":{"<facet>":…},"sort":"…"} sets them):'];
  for (const group of facets.groups ?? []) {
    let shape = '';
    if (group.options) {
      shape = `${group.options.map(option => clip(option, 32)).join(' | ')}${group.more === true ? ' | …' : group.more ? ` | … +${group.more}` : ''}`;
    } else if (group.range) {
      shape = `${group.range.min !== undefined ? `min [${group.range.min}]` : ''}${group.range.min !== undefined && group.range.max !== undefined ? ' – ' : ''}`
        + `${group.range.max !== undefined ? `max [${group.range.max}]` : ''}`;
    } else if (group.slider) {
      shape = `${figure(group.slider.from ?? '?')}–${figure(group.slider.to ?? '?')}${group.slider.step ? ` step ${figure(group.slider.step)}` : ''}`
        + ` at ${(group.slider.at ?? []).map(value => figure(value ?? '?')).join('–')}`;
    }
    if (group.kind === 'popup') shape = 'a button that opens it';
    lines.push(`  ${quote(group.facet)} ${group.kind}${group.collapsed ? ' (closed)' : ''}: ${shape}${group.item ? ' — in a result item' : ''}`);
  }
  if (facets.groupsHeld > 0) lines.push(`  +${facets.groupsHeld} more group${facets.groupsHeld === 1 ? '' : 's'} not shown`);
  if (facets.sort) {
    lines.push(`  sort ${quote(facets.sort.label)}: ${(facets.sort.options ?? []).map(option => `${clip(option, 28)}${option === facets.sort.current ? '*' : ''}`).join(' | ')}`);
  }
  if (Array.isArray(facets.applied) && facets.applied.length > 0) lines.push(`  applied: ${facets.applied.map(chip => clip(chip, 40)).join(' · ')}`);
  if (facets.results) lines.push(`  results: ${quote(facets.results)}`);
  return lines.join('\n');
}

// What a successful action's answer says only for the record — how many
// controls were looked at, that nothing was cut or forced, that one matched
// — is left out; a miss keeps all of it (how far the look reached).
function quiet(answer) {
  if (answer.ok !== true) return answer;
  const { scanned: _scanned, ...out } = answer;
  if (out.truncated === false) delete out.truncated;
  if (out.forced === false) delete out.forced;
  if (out.matched === 1) delete out.matched;
  return out;
}

// Only action receipts use key=value. Page/caller data (eval, network, etc.)
// retain their JSON and timing-looking data keys. Values keep JSON quoting,
// including empty strings, null, arrays and nested records.
const ACTION_RECEIPTS = new Set(['navigate', 'back', 'forward', 'clickPhrase', 'fill', 'check',
  'submit', 'press', 'hover', 'drag', 'scroll', 'upload', 'waitFor', 'search', 'screenshot', 'dismiss']);

// The rows a fill's own field filters, as the page shows them now (FILLROWS):
// how many and the list's heading, its columns, a line per row (or item) —
// past those said, how the rest is read.
function listedLines(listed, label) {
  const count = Number.isSafeInteger(listed.count) ? listed.count : 0;
  const said = (Array.isArray(listed.rows) ? listed.rows : Array.isArray(listed.items) ? listed.items : []).length;
  const more = Number.isSafeInteger(listed.more) && listed.more > 0
    ? ` (the first ${said}${typeof label === 'string' && label ? `; extract ${JSON.stringify({ near: label, offset: said })} reads on` : ''})` : '';
  const lines = [`rows near the field now: ${count === 0 ? 'none' : count}${listed.under ? ` under ${quote(listed.under)}` : ''}`
    + `${listed.frame ? ` in frame ${shortHref(listed.frame)}` : ''}${more}`];
  if (Array.isArray(listed.rows) && Array.isArray(listed.columns) && listed.columns.length > 0) lines.push(listed.columns.join(' | '));
  for (const row of Array.isArray(listed.rows) ? listed.rows : []) lines.push(row.map(value => (value === null ? '(missing)' : value)).join(' | '));
  for (const item of Array.isArray(listed.items) ? listed.items : []) lines.push(`- ${item}`);
  return lines.join('\n');
}

// finish: whether the words are seen, the line that says them, and what the
// screen shows now, as a person reads it.
function renderFinish(answer) {
  // FINISH REPORT: `acts` (the whole run's ending) is the record's, not this line's; an optional report is said after the
  // finish's own words, never in their place.
  const { ok, line, screen, checked, gap, screenProof, acts, reportOption, ...others } = answer;
  const optional = typeof reportOption?.report === 'string' && reportOption.op === 'finish'
    ? `\nor end by reporting your last checked act as the engine recorded it: ${JSON.stringify({ op: 'finish', report: reportOption.report })}` : '';
  // Conditions checked in this finish lead: the verdict, then each row's id and status.
  const verdict = checked ? `${checked.line}\nchecked: ${checked.rows.map(r => `${r.id} ${r.status === 'unchecked' ? 'not checkable' : String(r.status).replace('_', ' ')}`).join(' · ') || 'none'}\n` : '';
  // The gap a finish stood on (FGAPS): one plain line after the verdict, so an
  // agent reads the finish is accepted and the gap is still stated.
  const said = typeof gap?.line === 'string' && gap.line ? `${gap.line}\n` : '';
  return `${verdict}${said}${ok === false ? 'not ok: ' : ''}${JSON.stringify(others)}${optional}${line ? `\nline: ${line}` : ''}${screen ? `\n— on screen:\n${screen}` : ''}`;
}
// The task's conditions as the ledger holds them: each by its id, its kind
// where it is not plain words, its words, and firm where it is not proposed.
function taskWords(task) {
  return task.map(item => (item && typeof item === 'object'
    ? `${item.id ?? '?'}${item.kind && item.kind !== 'words' ? ` ${item.kind}` : ''} ${quote(item.words)}${item.strength === 'firm' ? ' (firm)' : ''}`
    : JSON.stringify(item))).join(' · ');
}
// One combined qualifier budget; trim near items, then page-status items.
// The opening scope and the elsewhere observation always survive.
function scopedEffectWords(near, elsewhere, { quiet = true } = {}) {
  // Bare words are ASCII letters, digits and hyphens only. Quote all other
  // values so page text cannot start a new reply line; keep numbers as-is.
  const word = value => typeof value === 'number' || /^[A-Za-z0-9-]+$/u.test(value) ? value : quote(value);
  const items = [
    ...(near?.shown ?? []).map(node => `shown ${word(node.role ?? '')} ${quote(node.name)}`.trim()),
    ...(near?.state ?? []).map(change => `state ${word(change.role ?? '')} ${quote(change.name)} ${word(change.prop)} ${JSON.stringify(change.from)}→${JSON.stringify(change.to)}${change.redacted ? ' (redacted)' : ''}`.trim()),
    ...(near?.reresolved ? ['control re-found'] : []),
    ...(near?.count ?? []).map(change => `count ${word(change.role ?? '')} ${word(change.from)}→${word(change.to)}`.trim()),
    ...(near?.removed ?? []).map(node => `removed ${word(node.role ?? '')}${node.name || node.text ? ` ${quote(node.name || node.text)}` : ''}`.trim()),
    ...(near?.text ?? []).map(change => `text ${quote(change.from)}→${quote(change.to)}${change.redacted ? ' (redacted)' : ''}`),
  ];
  const status = (near?.announced ?? []).filter(text => String(text).trim()).map(text => quote(text));
  const page = [
    ...(elsewhere?.address ? [`address (${word(elsewhere.address)} part)`] : []),
    ...(elsewhere?.text ? [`visible text ${word(elsewhere.text[0])}→${word(elsewhere.text[1])} characters`] : []),
    ...(elsewhere?.nodes ? [`${word(elsewhere.nodes[0])}→${word(elsewhere.nodes[1])} elements`] : []),
  ];
  let kept = items.length, announced = status.length, pageDetail = true;
  const words = () => {
    const omitted = items.length - kept;
    const statusOmitted = status.length - announced;
    const opening = kept ? `near the control: ${items.slice(0, kept).join('; ')}${omitted ? ` (+${omitted} more)` : ''}`
      : items.length ? `near the control: ${omitted} changes not shown`
        : quiet ? 'no change seen near the control' : '';
    return opening + (announced ? `; page status: ${status.slice(0, announced).join('; ')}${statusOmitted ? ` (+${statusOmitted} more)` : ''}`
      : statusOmitted ? `; page status: ${statusOmitted} changes not shown` : '')
      + (page.length ? `; the page changed elsewhere meanwhile${pageDetail ? `: ${page.join(', ')}` : ''}` : '');
  };
  while (words().length > 160 && (kept || announced)) {
    if (kept) kept--; else announced--;
  }
  // Once both lists are omitted, their counts plus this bare observation
  // fit within 127 characters even at the maximum JavaScript array length.
  if (words().length > 160) pageDetail = false;
  return words();
}
// What an act was seen to do (its shadow effect): the reading, the element
// acted on, and what flipped, changed or appeared — every field, in words.
function effectWords(effect, { reloaded = false, documentWords = false } = {}) {
  if (!effect || typeof effect !== 'object' || Array.isArray(effect)) return JSON.stringify(effect);
  const { reading, attributable, target, flipped, region, added, why, acts, scope, near, elsewhere, ...others } = effect;
  // A bare slot never starts a new reply line: line breaks in it become one
  // space. A value without one keeps its bytes; the JSON keeps every value.
  const bare = value => `${value}`.replace(/(?:\r\n|[\r\n\u{2028}\u{2029}])+/gu, ' ');
  // The classifier's reason for its own reading (a same-document address
  // change) stays beside the reading; every other reason says what was not
  // read near the control.
  const reasons = typeof why === 'string' ? why.split(', ') : null;
  const readingWhy = reasons ? reasons.filter(reason => reason === 'url_changed').join(', ') : '';
  const unread = reasons ? reasons.filter(reason => reason !== 'url_changed').join(', ') : why;
  const addressOnly = readingWhy !== '' && ![flipped, region, added].some(list => Array.isArray(list) && list.length);
  const scoped = reading === 'nothing' || near || elsewhere
    ? scopedEffectWords(near, elsewhere, { quiet: !unread && (reading === 'nothing' || addressOnly) }) : null;
  const said = [];
  const newDocument = documentWords && reading === 'unreadable' && reasons?.includes('new_document');
  if (scoped) said.push(scoped.replace(/^; /u, ''));
  if (newDocument || (!scoped && (reading !== 'nothing' || !unread)) || (acts > 1 && reading !== 'nothing') || (readingWhy && reading !== 'nothing')) {
    said.push(newDocument ? (reloaded ? 'the page loaded again at the same address' : 'a new page loaded')
      : `${bare(reading ?? '?')}${reading === 'unreadable' && unread ? ` (${bare(unread)})` : readingWhy ? ` (${readingWhy})` : ''}`);
    if (newDocument) {
      const rest = reasons.filter(reason => reason !== 'new_document').join(', ');
      if (rest) said.push(`unreadable (${bare(rest)})`);
    }
  }
  if (unread && reading !== 'unreadable') said.push(`unreadable (${bare(unread)})`);
  if (target) said.push(bare(target));
  if (Array.isArray(flipped) && flipped.length) said.push(`flipped ${flipped.map(change => `${bare(change.state)} ${JSON.stringify(change.from)}→${JSON.stringify(change.to)}${change.redacted ? ' (redacted)' : ''}`).join(', ')}`);
  if (Array.isArray(region) && region.length) {
    said.push(`region ${region.map(change => `${bare(change.role ?? '')} ${quote(change.name)} ${bare(change.state)} ${JSON.stringify(change.from)}→${JSON.stringify(change.to)}${change.redacted ? ' (redacted)' : ''}`.trim()).join(', ')}`);
  }
  if (Array.isArray(added) && added.length) said.push(`added ${added.map(node => `${bare(node.role ?? '')} ${quote(node.name)}${node.in ? ` in ${bare(node.in)}` : ''}`.trim()).join(', ')}`);
  if (attributable === true) said.push('attributable');
  if (Number.isSafeInteger(acts)) said.push(`${acts} acts`);
  return `${said.join(' · ')}${Object.keys(others).length ? ` ${JSON.stringify(others)}` : ''}`;
}
function actionReceipt(answer, op) {
  const documentWords = op === 'clickPhrase' || op === 'press';
  const { ok, task, effect, ...values } = quiet(answer);
  if (typeof values.waitedMs === 'number') delete values.waitedMs;
  if (values.readiness && typeof values.readiness === 'object' && !Array.isArray(values.readiness)) {
    values.readiness = { ...values.readiness };
    if (typeof values.readiness.waitedMs === 'number') delete values.readiness.waitedMs;
  }
  return [ok === false ? 'not ok:' : 'ok', ...Object.entries(values).map(([key, value]) => `${key}=${JSON.stringify(value)}`),
    ...(effect !== undefined ? [`effect: ${effectWords(effect, { reloaded: answer.page?.reloaded === true, documentWords: documentWords && answer.ok === true })}`] : []),
    ...(documentWords && answer.ok === true && answer.page?.reloaded === true
      && !(effect?.reading === 'unreadable' && typeof effect?.why === 'string' && effect.why.split(', ').includes('new_document'))
      ? ['the page loaded again at the same address'] : []),
    ...(Array.isArray(task) ? [`task: ${taskWords(task)}`] : task !== undefined ? [`task=${JSON.stringify(task)}`] : [])].join(' ');
}

// Progress never echoes command bindings or live page text (JSON sends it to
// stderr). Only the final replies carry evidence; a progress line is no answer.
export function renderReplayStep(k, total, op, reply) {
  const words = `${reply?.replayStep?.reason ?? 'verified'}`.replace(/_/gu, ' ').replace(/\s+/gu, ' ').trim();
  return `replay ${k}/${total} ✓ ${op} ${clip(words, 64)}`;
}

function renderReplay(answer, { verbose }) {
  const lines = [];
  if (answer.ok === true && answer.status === 'procedure_completed') {
    lines.push('procedure_completed', `stepsVerified ${answer.stepsVerified}`);
    for (const k of answer.agentSteps ?? []) lines.push(`step ${k} was yours`);
    lines.push('task NOT verified — read and answer yourself');
    const verdicts = answer.owner?.verdicts ?? answer.verdicts;
    if (verdicts?.length) lines.push(`verdicts: ${JSON.stringify(verdicts)}`);
  } else {
    lines.push(answer.code ?? 'replay_handback');
    const stop = answer.replay;
    if (!stop && answer.reason) lines.push(`reason ${answer.reason}`);
    if (!stop && answer.acted !== undefined) lines.push(`acted ${answer.acted}`);
    if (answer.stepsVerified !== undefined) lines.push(`stepsVerified ${answer.stepsVerified}`);
    if (stop) lines.push(`replay{${answer.stepsVerified === undefined ? `verified ${stop.verified}/${stop.total}, ` : ''}step ${stop.step}, op ${stop.op}, phase ${stop.phase}, reason ${stop.reason}${stop.acted !== undefined ? `, acted ${stop.acted}` : ''}}`);
    if (answer.message === 'credential step: use the broker') {
      lines.push('credential step: use the broker');
    } else {
      if (answer.message) lines.push(answer.message);
      if (answer.reply) lines.push(renderAnswer(stop?.op, answer.reply, { verbose }));
      else if (answer._presentation?.text) lines.push(answer._presentation.text);
      if (answer.code === 'replay_paused') lines.push(`agent must do step ${stop?.step} itself (${recipeGapLabel(answer.gap?.kind ?? stop?.reason)}); ${answer.resume ? REPLAY_GAP_CONTINUATION : 'continue by hand'}`);
      if (answer.next) lines.push(JSON.stringify(answer.next));
      if (answer.resume) lines.push(JSON.stringify(answer.resume));
    }
    if (!answer.resume && answer.fix && answer.code !== 'replay_paused') lines.push(answer.fix);
    if (answer.continueAfter) lines.push(JSON.stringify(answer.continueAfter));
  }
  for (const read of answer.reads ?? []) {
    lines.push(`— replay ${read.k} ${read.op}:`, renderAnswer(read.op, read.reply, { verbose }));
  }
  return lines.join('\n');
}

export function renderScan(answer) {
  const { ok, lines = [], refs, count = 0, truncated, of, offset = 0, frames = [], framesUnread = 0, ...others } = answer;
  const summary = truncated ? `truncated: ${count} of ${of ?? count} · offset ${offset}` : `${count} elements · offset ${offset}`;
  const scope = frames.map(frame => `${frame.prefix || 'page'}${frame.name ? ` ${quote(frame.name)}` : ''}`).join(' · ');
  return [...lines, summary, `frames: ${scope || 'none'}${framesUnread ? ` · ${framesUnread} unread` : ''}`,
    ...(Object.keys(others).length ? [JSON.stringify(others)] : [])].join('\n');
}

// One answer, as an agent reads it. `op` is the command's op (or the
// view's); anything without its own form is compact JSON without envelope.
export function appendReplyNotices(body, answer) {
  // (TOOLASK: an outside agent's statement notes, then its one ask, src/caller-stated.mjs: each a line of its own, last.)
  const notices = [...(typeof answer?.taskConditionNotice === 'string' ? [answer.taskConditionNotice] : []),
    ...(typeof answer?.finalFinishObservation === 'string' ? [answer.finalFinishObservation] : []),
    ...(typeof answer?.statedNote === 'string' ? [answer.statedNote] : []),
    ...(typeof answer?.statedAsk === 'string' ? [answer.statedAsk] : [])].filter(line => typeof line === 'string');
  if (!notices.length) return body;
  const shown = new Set(body.split('\n'));
  // Also recognize an already delivered legacy describe delta's added line.
  // A removed (-) line does not count as delivery of a current notice.
  const missing = [...new Set(notices)].filter(line => !shown.has(line) && !shown.has('+ ' + line));
  return body + (missing.length ? '\n' + missing.join('\n') : '');
}
export function renderAnswer(op, answer, options = {}) {
  if (answer?.schema === 'task-reply.v2') answer = decodeTaskReply(answer);
  if (answer?.externalAppRequested === true) {
    const { externalAppRequested, ...rest } = answer;
    return `${renderAnswer(op, rest, options)}\nThis tab requested an external app. Clicks and keys may not reach the page. Check the result; do not repeat an uncertain action. For an authorized same-origin web option within this task, navigate to its address with "popup":"web" in a fresh tab.`;
  }
  // POPUP0104: while a kept pop-up is the working page, the reply's last line says which one, where and the way back.
  if (answer && typeof answer === 'object' && answer.inPopup && typeof answer.inPopup === 'object' && typeof answer.inPopup.line === 'string') {
    const { inPopup, ...rest } = answer;
    const body = renderAnswer(op, rest, options);
    return body.split('\n').includes(inPopup.line) ? body : `${body}\n${inPopup.line}`;
  }
  if (answer && (Object.hasOwn(answer, 'ownTableHeadings') || Object.hasOwn(answer, 'routePanel'))) {
    const { ownTableHeadings, routePanel, ...rest } = answer;
    return renderAnswer(op, rest, options);
  }
  // PIECES1 / R1: the page's offers are the drive's (src/apc-drive-ready-call.mjs); the agent reads the notice, never this field.
  if (answer && typeof answer === 'object' && Object.hasOwn(answer, 'taskConditionOffers')) {
    const { taskConditionOffers, ...rest } = answer;
    return renderAnswer(op, rest, options);
  }
  // CONDITIONUP: the rows of a filter the task asks for are the drive's too (src/apc-fast-drive.mjs); the agent reads the notice.
  if (answer && typeof answer === 'object' && Object.hasOwn(answer, 'taskConditionPending')) {
    const { taskConditionPending, ...rest } = answer;
    return renderAnswer(op, rest, options);
  }
  // SCANAFTER: a kept look's mark and what its settle gave the drive (its offers and pieces) are the drive's; never text.
  if (answer && typeof answer === 'object' && (Object.hasOwn(answer, 'scanAfterLook') || Object.hasOwn(answer, 'scanAfterKept') || Object.hasOwn(answer, 'scanAfterId'))) {
    const { scanAfterLook, scanAfterKept, scanAfterId, ...rest } = answer; // (SCANPAIR: and the look's id)
    return renderAnswer(op, rest, options);
  }
  if (answer?.writeEvidence?.outcome === 'unknown') {
    const { writeEvidence, ...rest } = answer;
    const input = writeEvidence.delivery === 'withheld'
      ? (writeEvidence.observation === 'held'
        ? 'nothing was pressed this time; the earlier write is unresolved'
        : 'nothing was pressed')
      : writeEvidence.delivery === 'delivered' ? 'input was delivered; a success message is not proof'
        : 'delivery is uncertain; a success message is not proof';
    const pending = typeof writeEvidence.pending === 'string'
      ? writeEvidence.pendingRelation === 'possible_unrelated'
        ? ` The page has a request in flight (${writeEvidence.pending}), but it may be unrelated to the write. Re-open the intended account, balance, order or receipt and report what it shows.`
        : ` The page says a request is still in flight (${writeEvidence.pending}); wait, then read the balance, order or receipt.`
      : writeEvidence.observation === 'held'
        ? ' Check the intended account, record and attempt; do not resend.'
        : writeEvidence.delivery === 'withheld' ? ''
          : ' Re-open the intended account, balance, order or receipt and report what it shows; do not resend.';
    const basis = op === 'finish' ? 'Page words only; write attempt: ' : '';
    return `${basis}${input}.${pending}\n${renderAnswer(op, rest, options)}`;
  }
  // Closed engine metadata is never printed as generic JSON or page prose.
  // Keep the advisory after an existing view and before task guidance.
  if (answer && typeof answer === 'object' && Object.hasOwn(answer, 'freshness')) {
    const { freshness, taskDone, ...rest } = answer;
    let body = renderAnswer(op, rest, options);
    const observation = projectFreshness(freshness);
    const line = ['describe', 'read', 'fill', 'brokerFill', 'brokerPersonalFill', 'brokerPrivateFill',
      'brokerPrivatePaste', 'submit', 'clickPhrase', 'press'].includes(op)
      || (rest.view?.op === 'describe' && observation?.phase === 'read')
      ? formatFreshnessLine(observation) : null;
    if (line && !body.split('\n').some(shown => shown === line || shown === '+ ' + line)) body += `\n${line}`;
    return taskDone ? `${body}\n${renderTaskDone(taskDone)}` : body;
  }
  if (!answer || typeof answer !== 'object') return renderAnswerBase(op, answer, options);
  // PROVIDERKEEP1112 (Verifier follow-up #1 & #2): after a routed account-lane signIn, a bare op on that site without
  // `identityId` puts the truthful persistent-profile guidance on LINE 1 of every rendered reply (read, describe, find, etc.).
  if (answer.accountLane && typeof answer.accountLane === 'object' && typeof answer.accountLane.notice === 'string' && answer.accountLane.notice.trim()) {
    const { accountLane, ...rest } = answer;
    const notice = accountLane.notice.trim();
    if (typeof rest.next === 'string') {
      if (rest.next === notice) delete rest.next;
      else if (rest.next.startsWith(`${notice} `)) rest.next = rest.next.slice(notice.length + 1);
    }
    return `${notice}\n${renderAnswer(op, rest, options)}`;
  }
  // 0.10.14 item 11: a passkey step whose hand-off leads with the saved password says its routes as lines, in their order
  // (the password route first, the window second), each as the reply gives it.
  if (answer.handoff && typeof answer.handoff === 'object' && typeof answer.handoff.password === 'string') {
    const { handoff, ...rest } = answer;
    const routes = Object.entries(handoff).filter(([, line]) => typeof line === 'string').map(([route, line]) => `- ${route}: ${line}`);
    return `${renderAnswer(op, rest, options)}\nhandoff, in this order:\n${routes.join('\n')}`;
  }
  // PROVIDERHINT01428 (the owner, 4 Dec 2026): the page's provider lines, each a plain line of its own after the answer with
  // its ready next, never buried in the reply's JSON (an offer listed as JSON was not acted on).
  if (Array.isArray(answer.providerHints) && answer.providerHints.length) {
    const { providerHints, ...rest } = answer;
    const lines = providerHints.filter(hint => typeof hint?.line === 'string')
      .map(hint => (hint.next && typeof hint.next === 'object' ? `${hint.line} next: ${JSON.stringify(hint.next)}` : hint.line));
    return lines.length ? `${renderAnswer(op, rest, options)}\n${lines.join('\n')}` : renderAnswer(op, rest, options);
  }
  // C22, THE BY-HAND ROUTE (src/pure/by-hand-route.mjs): a not-ok reply's ready calls for the controls it saw, after the
  // answer, one line per criterion: in the reply itself, so no describe is needed to find them.
  if (Object.hasOwn(answer, 'byHand')) {
    const { byHand, ...rest } = answer;
    const body = renderAnswer(op, rest, options);
    const lines = byHandLines(byHand);
    return lines.length > 1 ? `${body}\n${lines.join('\n')}` : body;
  }
  // C4 FILTER-ELSEWHERE (src/pure/filter-elsewhere.mjs): a refine that found no such filter here, its note a line of its own
  // after the answer (a separate line from any other note the reply carries, each stripped and rendered in turn).
  if (Object.hasOwn(answer, 'filterElsewhere')) {
    const { filterElsewhere, ...rest } = answer;
    const body = renderAnswer(op, rest, options);
    const shown = new Set(body.split('\n'));
    const added = filterElsewhereLines(filterElsewhere).filter(line => !shown.has(line));
    return added.length > 0 ? `${body}\n${added.join('\n')}` : body;
  }
  // SEARCHNOTICE (0.10.4): the site's own line about a search's words, and a results page not drawn yet, each a line
  // of its own after the answer (src/pure/search-notice.mjs), never a key=value or a JSON member.
  if (Object.hasOwn(answer, 'searchNotice') || (answer.drawn === false && typeof answer.undrawn === 'string')) {
    const { searchNotice, ...rest } = answer;
    const lines = [searchNoticeLine(searchNotice)];
    if (rest.drawn === false && typeof rest.undrawn === 'string') { lines.push(rest.undrawn); delete rest.drawn; delete rest.undrawn; }
    const body = renderAnswer(op, rest, options);
    const shown = new Set(body.split('\n'));
    const added = lines.filter(line => typeof line === 'string' && line.length > 0 && !shown.has(line));
    return added.length > 0 ? `${body}\n${added.join('\n')}` : body;
  }
  if (typeof answer.taskConditionNotice !== 'string' && typeof answer.finalFinishObservation !== 'string'
    && typeof answer.statedNote !== 'string' && typeof answer.statedAsk !== 'string') return renderAnswerBase(op, answer, options);
  const { taskConditionNotice, finalFinishObservation, statedNote, statedAsk, ...rest } = answer;
  return appendReplyNotices(renderAnswerBase(op, rest, options), answer);
}
function renderAnswerBase(op, answer, { verbose = false } = {}) {
  if (answer?.schema === 'task-reply.v2') answer = decodeTaskReply(answer);

  if (answer === null || typeof answer !== 'object') return `${answer}`;
  // Owner identity is protocol evidence, never an extra JSON line in a text
  // receipt (including verbose/nested views). Page text and result data stay intact.
  if (Object.hasOwn(answer, 'driveDocument')) {
    const { driveDocument, ...visible } = answer;
    answer = visible;
  }
  if (op === 'replay' && (answer.replay || answer.resume || answer.message || typeof answer.code === 'string' && answer.code.startsWith('replay_') || answer.status === 'procedure_completed')) return renderReplay(answer, { verbose });
  // Old owners can carry the old image hint beside a positive reading.
  // Repair only this exact engine-owned hint, including verbose rendering;
  // caller/page prose and all success/attribution fields stay untouched.
  if (ACTION_RECEIPTS.has(op) && answer.reason === 'image_effect_unconfirmed' && answer.unconfirmed === true
    && answer.next === 'pressed once, but no resulting change was observed: describe or wait before pressing again') {
    const { _presentation, ...rest } = answer;
    answer = { ...rest, next: 'pressed once, but its effect is unconfirmed: describe or wait before pressing again' };
  }
  if (!verbose && typeof answer._presentation?.text === 'string') {
    const refs = ACTION_RECEIPTS.has(op) && typeof answer.target === 'string'
      ? ['target', 'role', 'name'].filter(key => Object.hasOwn(answer, key)).map(key => `${key}=${JSON.stringify(answer[key])}`)
        .filter(field => !answer._presentation.text.includes(field)).join(' ') : '';
    return answer._presentation.text + (refs ? `\n${refs}` : '')
      + (answer.taskDone ? `\n${renderTaskDone(answer.taskDone)}` : '');
  }
  const clean = verbose ? answer : stripEnvelope(answer);
  const { view, taskDone, ...rest } = clean;
  // A scroll's line naming a shown frame's scrollers (FRAMEPROBE) is a line of its own.
  const inFrames = !verbose && op === 'scroll' && typeof rest.inFrames === 'string' ? rest.inFrames : null;
  if (inFrames !== null) delete rest.inFrames;
  // The rows a fill's field filters (FILLROWS) are lines of their own under its receipt.
  const listed = !verbose && op === 'fill' && rest.listed !== null && typeof rest.listed === 'object' && !Array.isArray(rest.listed) ? rest.listed : null;
  if (listed !== null) delete rest.listed;
  let body;
  if (op === 'finish') {
    body = renderFinish(rest);
  } else if (op === 'refine' && Array.isArray(rest.criteria)) {
    // Its criteria said one by one, whatever became of them: a miss is as
    // much the answer as a hit.
    body = `${rest.ok === false ? 'not ok: ' : ''}${renderRefine(rest)}`;
  } else if (rest.ok === false) {
    body = !verbose && ACTION_RECEIPTS.has(op) && rest.activated === true && rest.unconfirmed === true
      && (rest.effect?.near || rest.effect?.elsewhere)
      ? actionReceipt(rest, op) : `not ok: ${JSON.stringify(stripEnvelope(rest))}`;
  } else if (rest.model && (op === 'describe' || op === 'identityPage')) {
    const { model, ok, facts, hidden, facets, ...others } = rest;
    const extra = Object.keys(others).length > 0 ? `\n${JSON.stringify(others)}` : '';
    // What the page states as a name and a value, on one line.
    const stated = Array.isArray(facts) && facts.length > 0
      ? `\nfacts: ${facts.map(fact => `${clip(fact.key, 40)}: ${clip(fact.value, 80)}`).join(' · ')}` : '';
    const shut = Array.isArray(hidden) && hidden.length > 0 ? `\n${hiddenLine(hidden)}` : '';
    const filters = facets ? `\n${renderFacets(facets)}` : '';
    body = `${renderModel(model)}${stated}${shut}${filters}${extra}`;
  } else if (op === 'eval' && rest.result && typeof rest.result === 'object' && 'result' in rest.result) {
    // The value alone (the protocol keeps it inside its result record); after it, what an adaptive reply elided
    // from it and how to read that (ADAPTIVE30).
    body = JSON.stringify(rest.result.result);
    if (rest.elided && typeof elisionPointer === 'function' && elisionPointer(rest.elided)) body += `\n${elisionPointer(rest.elided)}`;
  } else if (op === 'help') {
    body = typeof rest.text === 'string' ? rest.text : `topics: ${(rest.topics ?? []).join(' · ')}`;
  } else if (op === 'scan' && Array.isArray(rest.lines)) {
    body = renderScan(rest);
  } else if (op === 'read' && typeof rest.text === 'string') {
    const { text, ok, scope, url, decodedBytes, framesCut, shown, more, ...others } = rest;
    const notes = [framesCut === true ? 'frames cut — read {frame: name}, scroll {frame: name} or find {text: words} reaches them' : '',
      shown === true ? 'shown' : shown === false ? 'not shown' : ''].filter(Boolean);
    // ADAPTIVE30: a cut read's one pointer line, after its text: the characters left and the call that reads them.
    const pointer = more !== undefined && typeof readPointer === 'function' ? readPointer(more) : null;
    body = `${Object.keys(others).length > 0 ? `${JSON.stringify(others)}\n` : ''}${notes.length ? `${notes.join(' · ')}\n` : ''}${text}${pointer ? `\n${pointer}` : ''}`;
  } else if (op === 'extract') {
    // ADAPTIVE30: a cut list's one pointer line, after its rows: the rows left and the extract that reads them.
    const pointer = rest.more !== undefined && typeof rowsPointer === 'function' ? rowsPointer(rest.more) : null;
    if (pointer) {
      const { more: _more, ...answer } = rest;
      body = `${renderExtract(answer)}\n${pointer}`;
    } else body = renderExtract(rest);
  } else if (op === 'find') {
    body = renderFind(rest);
  } else {
    // The address a describe after it says again (its first line) is said once.
    const described = !verbose && view?.op === 'describe' && typeof view.model?.url === 'string' ? view.model.url : null;
    const receipt = described !== null && rest.page && typeof rest.page === 'object' && Object.keys(rest.page).length === 1
      && rest.page.url === described ? Object.fromEntries(Object.entries(rest).filter(([key]) => key !== 'page')) : rest;
    body = receipt.ok === true && ACTION_RECEIPTS.has(op) && !verbose
      ? actionReceipt(receipt, op) : JSON.stringify(quiet(receipt));
  }
  if (leverEnabled('TU-OBS3')) {
    if (op === 'scroll' && gridRowsText(rest)) {
      const { firstRow, lastRow, lastIsFinal, renderedRows, totalRows, ...receipt } = rest;
      body = `${receipt.ok === true && !verbose ? actionReceipt(receipt) : JSON.stringify(quiet(receipt))}\n${gridRowsText(rest)}`;
    }
  }
  if (inFrames !== null) body += `\n${inFrames}`;
  if (listed !== null) body += `\n${listedLines(listed, rest.label)}`;
  if (view && typeof view === 'object') {
    const { op: viewOp, ...viewAnswer } = view;
    body += `\n— ${viewOp}:\n${renderAnswer(viewOp === 'text' ? 'read' : viewOp, verbose ? viewAnswer : stripEnvelope(viewAnswer), { verbose })}`;
  }
  return taskDone ? `${body}\n${renderTaskDone(taskDone)}` : body;
}

// An act written as a command's then ({"op":"navigate",…,"then":{"op":
// "clickPhrase",…}}) is the next command: it runs after, as two commands in
// one call do. A view — describe, read, extract, find — stays the command's
// own then.
const THEN_VIEWS = new Set(['describe', 'read', 'extract', 'find', 'scan']);
// The acts a command's own then named: one step the agent wrote, not a
// separate command of a batch — the client's page-change stop lets them run.
export const thenChained = new WeakSet();
export function expandThen(commands) {
  const keysOf = op => (AGENT_OP_PARAMETERS[op] ?? '').split(/,\s*/u).filter(Boolean).map(key => key.replace(/\?$/u, ''));
  const action = op => typeof op === 'string' && Object.hasOwn(AGENT_OP_PARAMETERS, op)
    && !THEN_VIEWS.has(op) && op !== 'waitFor';
  const routing = ['identityId', 'provider', 'accountId', 'account', 'siteOrigin', 'relyingPartyUrl', 'useDifferentAccount'];
  const expand = command => {
    let next = command?.then;
    let first = command && { ...command };
    let alias = false;
    // Named acts are the already-supported next-command form. The owner's
    // then remains a view; the client runs each act once, stopping on failure.
    if (action(next)) {
      const own = new Set(keysOf(command.op));
      const args = {};
      // A selector shared by both acts cannot be assigned to either from
      // beside a string alias. Keep the ambiguity for ingress to refuse.
      if (keysOf(next).some(key => key !== 'then' && !routing.includes(key) && own.has(key) && Object.hasOwn(command, key))) return [command];
      alias = true;
      for (const key of keysOf(next)) if (key !== 'then' && !own.has(key) && Object.hasOwn(command, key)) {
        args[key] = command[key]; delete first[key];
      }
      next = { op: next, ...args };
    } else if (next && typeof next === 'object' && !Array.isArray(next) && Object.keys(next).length === 1) {
      const [op] = Object.keys(next), value = next[op];
      if (action(op)) {
        alias = true;
        if (value && typeof value === 'object' && !Array.isArray(value)) next = { ...value, op };
        else if (typeof value === 'string' && op === 'eval') next = { op, source: value };
        else if (typeof value === 'string' && op === 'clickPhrase') next = { op, phrase: value };
      }
    }
    if (next === null || typeof next !== 'object' || Array.isArray(next) || typeof next.op !== 'string' || THEN_VIEWS.has(next.op)) {
      return [command];
    }
    if (alias) {
      const accepted = new Set(keysOf(next.op));
      for (const key of routing) if (command[key] !== undefined && next[key] === undefined) {
        // An alias must not switch a routed operation to the default page.
        if (!accepted.has(key)) return [command];
        next[key] = command[key];
      }
      for (const key of ['lease', 'expect']) if (command[key] !== undefined && next[key] === undefined) next[key] = command[key];
    }
    delete first.then;
    const chained = expand(next);
    if (chained.length > 0) thenChained.add(chained[0]);
    return [first, ...chained];
  };
  return commands.flatMap(expand);
}
