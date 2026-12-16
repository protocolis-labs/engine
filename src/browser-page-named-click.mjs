import { IsolatedPage, IsolatedFrame } from './browser-kernel-isolated-dom.mjs';
import { composeSecretPageFunction, gatherSurfaceFacts } from './browser-kernel-surface-model.mjs';
import { CLICK_LISTENER_TYPES } from './pure/click-target.mjs'; // HIDDENMARKS01431
import { nameKey, nameKeys } from './pure/control-name.mjs'; // HIDDENMARKS01431 round 3: the one name form's keys, in the page

// Reuse describe's actual referenced-name reader, including its text rules
// and duplicate-part handling. Keep the serialized readers self-contained.
const mainReader = gatherSurfaceFacts.toString();
const byIds = mainReader.slice(mainReader.indexOf('  const byIds ='), mainReader.indexOf('  // A field with no name of its own'));
const namedClickName = composeSecretPageFunction(new Function(`return function namedClickName(node) {
  const normalize = value => String(value ?? '').normalize('NFKC').replace(/\\s+/gu, ' ').trim();
  const controlText = __APC_READ_CONTROL_TEXT__;
  const readText = (node, options) => controlText(node, { ...options, looks: true });
  // Main's name reader bounds ID references at eight. An unread tail cannot
  // prove a full accessible-name match for this evidence-only rung.
  if (String(node.getAttribute('aria-labelledby') ?? '').split(/\\s+/u).filter(Boolean).length > 8) return '';
  ${byIds}
  return byIds(node, 'aria-labelledby') || normalize(node.getAttribute('aria-label'));
};`)());
const composeNamed = source => composeSecretPageFunction(new Function(`return (${source});`
  .replaceAll('__APC_NAMED_CLICK_NAME__', () => `(${namedClickName})`)
  .replaceAll('__APC_NAME_KEYS__', () => `(${nameKeys})`).replaceAll('__APC_NAME_KEY__', () => `(${nameKey})`))());

// LABELCTRL34: the candidate class only. This is serialized into the isolated
// world; registered listeners are inspected by the host, never hooked in-page.
// HIDDENMARKS01431 (src/pure/click-target.mjs): the class is wider by three kinds that carry no aria name and are named
// by their OWN words (the shown text and a visually hidden label, as describe reads a control's text):
//   the element that directly holds a visually hidden label (the label is there to name it);
//   a custom element (a row of a list a page built itself);
//   the summary of a <details>, which the browser activates by itself and no control scan lists: its own evidence, and
//   only for a look that asks for words (clickPhrase); describe does not list it, as before.
// The first two are evidence-only like every candidate here: the host must find a click listener registered on them.
// They are best effort and never cost an aria-named candidate its place: each kind has its own count (`ownMost`, given
// by the caller; nothing is taken when it gives none), spent only on an element that passed the cheap tests (not a
// control, not inside one, a box, and, when the caller gives the words it looks for, holding those words); their work
// stops after OWN_MS; when a candidate that passed is left out, the look says `ownWordsCut`.
export const namedClickCandidates = composeNamed(function namedClickCandidates({ excludedNames = [], target = null, query = '', ownWords = '', ownMost = 0, natives = false } = {}) {
  // (HIDDENMARKS01431 round 2: the query's words and the names they are looked for in, both in the one form)
  const queryWords = `${query ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().split(/\s+/u).filter(Boolean);
  const native = 'a[href], area[href], button, input, select, textarea, summary, [contenteditable]';
  const roles = new Set(['button', 'link', 'tab', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'treeitem',
    'checkbox', 'radio', 'switch', 'textbox', 'searchbox', 'combobox', 'listbox', 'option', 'slider', 'spinbutton', 'scrollbar',
    'grid', 'gridcell', 'tree', 'treegrid', 'tablist', 'menu', 'menubar', 'radiogroup', 'toolbar']);
  const up = node => node?.assignedSlot ?? node?.parentElement ?? node?.getRootNode?.()?.host ?? null;
  const control = node => node.matches(native) || `${node.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).some(role => roles.has(role));
  const visible = __APC_ELEMENT_VISIBLE__;
  const visibilityMemo = new WeakMap(), styles = new WeakMap(), hiddenMemo = new WeakMap();
  const styleOf = node => {
    if (!styles.has(node)) styles.set(node, node.ownerDocument.defaultView.getComputedStyle(node));
    return styles.get(node);
  };
  const hiddenByAncestors = node => {
    const chain = [];
    let hidden = false;
    for (let at = node; at; at = up(at)) {
      if (hiddenMemo.has(at)) { hidden = hiddenMemo.get(at); break; }
      chain.push(at);
      if (at.matches('[inert], [hidden], [aria-hidden="true"]')) { hidden = true; break; }
      const look = styleOf(at);
      if (look.display === 'none' || Number(look.opacity) === 0) { hidden = true; break; }
    }
    for (const at of chain) hiddenMemo.set(at, hidden);
    return hidden;
  };
  const roots = [document], found = [];
  const cut = reason => { found.complete = false; found.cut = reason; return found; };
  // (src/pure/click-target.mjs VISUALLY_HIDDEN_CLASS_NAMES, character for character: the guard compares them)
  const HIDDEN_CLASS = /^(?:cdk-visually-hidden|sr-only|sr-text|screen-reader-text|screen-reader-only|screenreader-only|visually-hidden|visuallyhidden|u-visually-hidden|hidden-visually|a11y-hidden|assistive-text|offscreen|element-invisible)$/iu;
  const OWN_MS = 150;
  const most = Number.isSafeInteger(ownMost) && ownMost > 0 ? Math.min(ownMost, 64) : 0;
  let holdersLeft = most, customLeft = most, ownSeen = 0, ownStopped = false;
  const insideControl = new WeakMap();
  // (the one place this function names the reader: the composer puts it in at its first mention only)
  const readOwnText = __APC_READ_CONTROL_TEXT__;
  const ownName = node => String(readOwnText(node, { looks: true }) ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
  // The words a caller looks for (clickPhrase's own): given words, so compared in the one form (src/pure/compared-text.mjs).
  const asked = `${ownWords ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
  const holdsAsked = node => {
    // (A host that draws words in its own shadow tree is named by them too: its light text cannot say no.)
    if (asked.length === 0 || node.shadowRoot) return true;
    const text = `${node.textContent ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase();
    return asked.every(word => text.includes(word));
  };
  const holdsHiddenLabel = node => {
    for (const child of node.children) for (const name of child.classList) if (HIDDEN_CLASS.test(name)) return true;
    return false;
  };
  const ownSummary = node => node.localName === 'summary' && node.parentElement?.localName === 'details'
    && node.parentElement.querySelector(':scope > summary') === node;
  // A candidate's hidden labels: its children that only a screen reader reads (by class, or clipped to a pixel).
  const hiddenLabels = node => {
    const out = [];
    for (const child of node.children) {
      let hidden = [...child.classList].some(name => HIDDEN_CLASS.test(name));
      if (!hidden) {
        const style = styleOf(child), box = child.getBoundingClientRect();
        hidden = (style.position === 'absolute' || style.position === 'fixed') && (box.width <= 2 || box.height <= 2)
          && (/hidden|clip/u.test(`${style.overflowX} ${style.overflowY}`) || (style.clip && style.clip !== 'auto') || /inset\(\s*50%|circle\(\s*0/u.test(style.clipPath ?? ''));
      }
      const text = hidden ? String(child.textContent ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim() : '';
      if (text && text.length <= 128) out.push(text);
      if (out.length >= 4) break;
    }
    return out;
  };
  const began = performance.now();
  let visited = 0;
  for (let index = 0; index < roots.length && index < 200; index++) {
    for (const node of target ? [target] : roots[index].querySelectorAll('*')) {
      if (++visited > 60_000) return cut({ reason: 'nodes', limit: 60_000 });
      // Emergency guard only; normal truncation is determined by node count.
      if (visited % 256 === 0 && performance.now() - began > 2_000) return cut({ reason: 'hard-time-stop', limitMs: 2_000 });
      if (!target && node.shadowRoot && roots.length < 200) roots.push(node.shadowRoot);
      const ariaNamed = node.hasAttribute('aria-label') || node.hasAttribute('aria-labelledby');
      // (own: named by its own words. A summary that carries an aria name keeps that name and the aria path.)
      // (A summary: only for the press's own look (`natives`), or when one element is read again; a listing leaves it out.)
      const summary = !ariaNamed && (target !== null || natives === true) && ownSummary(node);
      const holder = !ariaNamed && !summary && holdsHiddenLabel(node);
      const own = summary || holder || (!ariaNamed && node.localName.includes('-'));
      if (!ariaNamed && !own) continue;
      if (own) {
        if (!target) {
          // Best effort: the own-words kinds stop when their time or their count is spent; the aria-named go on.
          if (most === 0 || ownStopped) continue;
          if ((++ownSeen & 31) === 0 && performance.now() - began > OWN_MS) { ownStopped = true; found.ownWordsCut = most; continue; }
        }
        if (!summary && control(node)) continue;
        // (Inside a control: asked once for each element of the way up.)
        let inside = false;
        const way = [];
        for (let at = up(node); at; at = up(at)) {
          if (insideControl.has(at)) { inside = insideControl.get(at); break; }
          way.push(at);
          if (control(at)) { inside = true; break; }
        }
        for (const at of way) insideControl.set(at, inside);
        if (inside) continue;
        const ownBox = node.getBoundingClientRect();
        if (!(ownBox.width > 0 && ownBox.height > 0) || !holdsAsked(node)) continue;
        if (!target) {
          if ((holder || summary ? holdersLeft : customLeft) <= 0) { found.ownWordsCut = most; continue; }
          if (holder || summary) holdersLeft -= 1; else customLeft -= 1;
        }
        if ([...node.querySelectorAll(native + ', [role]')].some(control)) continue;
        let letters = 0, texts = 0;
        const walker = node.ownerDocument.createTreeWalker(node, NodeFilter.SHOW_TEXT);
        for (let text = walker.nextNode(); text && letters <= 512 && texts <= 64; text = walker.nextNode()) { texts += 1; letters += text.nodeValue.trim().length; }
        if (letters === 0 || letters > 512 || texts > 64) continue;
      } else {
        if (control(node)) continue;
        let represented = false;
        for (let at = up(node); at; at = up(at)) if (control(at)) { represented = true; break; }
        if (represented || [...node.querySelectorAll(native + ', [role]')].some(control)) continue;
      }
      const root = node.getRootNode();
      const phrase = own ? ownName(node) : (__APC_NAMED_CLICK_NAME__)(node);
      if (!phrase || phrase.length > 128 || excludedNames.includes(phrase)
        || queryWords.some(word => !phrase.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().includes(word)) || !visible(node, { labelledNative: true, memo: visibilityMemo })) continue;
      const box = node.getBoundingClientRect();
      if (!(box.width > 0 && box.height > 0)) continue;
      const points = [[.5, .5], [.15, .15], [.85, .15], [.15, .85], [.85, .85]];
      const hitRoot = typeof root.elementFromPoint === 'function' ? root : node.ownerDocument;
      if (typeof hitRoot.elementFromPoint !== 'function') continue;
      if (!points.some(([x, y]) => {
        const hit = hitRoot.elementFromPoint(box.left + box.width * x, box.top + box.height * y);
        return hit && (hit === node || node.contains(hit));
      })) continue;
      const style = styleOf(node);
      if (style.visibility === 'hidden' || style.visibility === 'collapse' || style.pointerEvents === 'none') continue;
      if (hiddenByAncestors(node) || node.hasAttribute('disabled') || node.closest('[aria-disabled="true"], fieldset[disabled]')) continue;
      // (An own-words row that says it is switched off, as the press on text reads it, is none.)
      if (own && (node.matches('.disabled') || style.cursor === 'not-allowed')) continue;
      // A listener on an item-serving container is delegation, not evidence
      // that the container itself is a control.
      const children = [...node.children];
      const named = child => (__APC_NAMED_CLICK_NAME__)(child) || child.getAttribute('alt')?.trim() || child.getAttribute('title')?.trim()
        || readOwnText(child, { looks: true }).trim();
      if (node.matches('ul, ol, menu, [role~=list], [role~=listbox], [role~=grid], [role~=tree], [role~=menu], [role~=tablist]')
        || children.filter(named).length >= 3) continue;
      found.push({ node, phrase, direct: false, ...(own ? { own: true, parts: summary ? [] : hiddenLabels(node) } : {}), ...(summary ? { native: true } : {}) });
    }
  }
  if (roots.length >= 200) return cut({ reason: 'roots', limit: 200 });
  return found;
});

// Called with main's actual inventory. No selector approximation of which
// controls main already represents: preserve its nodes and their answers.
export function unrepresentedNamedClicks(candidates, inventory) {
  const listed = ['activationElements', 'fieldElements', 'linkElements', 'stepElements', 'openerElements']
    .flatMap(key => inventory[key] ?? []);
  const contains = (parent, node) => {
    for (let at = node; at; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host ?? null) if (at === parent) return true;
    return false;
  };
  return candidates.filter(({ node }) => !listed.some(control => contains(node, control) || contains(control, node)));
}

function appendNamedClicks(state, evidence) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const { result, candidates, options } = state;
  const facts = result.facts ?? result;
  const query = `${options.query ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().split(/\s+/u).filter(Boolean);
  for (const { index, listener } of evidence) {
    const candidate = candidates[index];
    if (!candidate?.node?.isConnected) continue;
    const { node } = candidate;
    // (HIDDENMARKS01431: a candidate named by its own words is read again by those)
    const nameNow = candidate.own === true
      ? String((__APC_READ_CONTROL_TEXT__)(node, { looks: true }) ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim()
      : (__APC_NAMED_CLICK_NAME__)(node);
    if (nameNow !== candidate.phrase) continue;
    if (!listener) continue;
    // (HIDDENMARKS01431 round 3: the page-wide question is asked before this name's 40 ms begin. A name that still is not
    // read within them is left out, as before, and now COUNTED where it matters (`namedClicks.unnamed`): when the row
    // could have been what this look is for. For a press: an aria-named row whose name, in the one name form, IS the
    // phrase (the rung presses by the whole name), or a row named by its own words (it was sieved by them). For
    // describe: a row whose name holds the query's words (a plain listing is for every name). The count cuts nothing:
    // the rows beside it are listed and pressed as before; a press that finds no row says the look was bounded.)
    try { secret.mayHoldSecrets(node); } catch { /* the read decides */ }
    const bound = { visits: 6_000, until: Date.now() + 40, chars: 131_072 };
    const phrase = secret.redactBounded(node, { text: candidate.phrase, bound });
    if (bound.exhausted === true) {
      const words = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
      const could = state.press === true
        ? candidate.own === true || (__APC_NAME_KEYS__)(candidate.phrase).includes((__APC_NAME_KEY__)(state.asked))
        : words(state.asked).every(word => words(candidate.phrase).includes(word));
      if (could) facts.namedClicks = { ...(facts.namedClicks ?? {}), unnamed: (facts.namedClicks?.unnamed ?? 0) + 1 };
      continue;
    }
    if (!phrase || phrase === '[masked]' || secret.explicit(node) || query.some(word => !phrase.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().includes(word))) continue;
    // Existing rows retain their order and bytes, including their cap priority.
    if (facts.activations.length >= (options.withElements || options.controlLimit > 1 ? 400 : 48)) break;
    facts.activations.push({ phrase,
      region: node.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')
        ? 'nav' : node.closest('[role~="dialog"], [role~="alertdialog"], dialog[open]') ? 'dialog'
          : node.closest('main, article, [role~="main"]') ? 'main' : 'page',
      type: 'clickable', disabled: node.hasAttribute('disabled') || node.closest('[aria-disabled="true"], fieldset[disabled]') !== null,
      structuralSubmit: false, form: null, fieldset: null });
    if (candidate.own === true) (state.ownRows ??= []).push(facts.activations.length - 1);
    result.activationElements?.push(node);
  }
  // Mutate the retained isolated object; never serialize its DOM handles.
}
const append = composeNamed(appendNamedClicks);
const readers = new WeakMap();
// Describe already owns main's facts. Probe the small candidate reader first;
// do not ship the full main reader again unless own evidence needs inventory.
export const prepareCandidates = new Function(`return function({ options, excludedNames, ownWords, ownMost, natives }) {
  let candidates = (${namedClickCandidates})({ excludedNames, query: options.query, ownWords, ownMost, natives });
  const cut = candidates.complete === false ? { truncated: true, ...(candidates.cut ?? { limit: 128 }) } : null;
  return { result: null, candidates, options, cut, asked: ownWords, press: natives === true, originalCount: 0 };
};`)();

// Main's reader and result stay authoritative. A no-candidate page never
// gathers twice or sends the full facts into the isolated world and back.
export async function readNamedClickSurface(scope, reader, options, deadlineAtMs, { handle = false, original, onlyNew = false, ownWords = '', sieve = '' } = {}) {
  const supplied = original !== undefined;
  if (supplied && (original === null || Date.now() >= deadlineAtMs)) return original;
  if (!(scope instanceof IsolatedPage) && !(scope instanceof IsolatedFrame)) {
    return supplied ? original : (handle ? scope.evaluateHandle(reader, options) : scope.evaluate(reader, options));
  }
  let prepared = readers.get(reader);
  if (!supplied && !prepared) {
    prepared = new Function(`return function(input) {
      const { options, supplied, excludedNames, ownWords, ownMost, natives } = input;
      const read = (${reader});
      let result = supplied ? null : read(options);
      let candidates = (${namedClickCandidates})({ excludedNames, query: options.query, ownWords, ownMost, natives });
      const cut = candidates.complete === false ? { truncated: true, ...(candidates.cut ?? { limit: 128 }) } : null;
      return { result, candidates, options, cut, asked: ownWords, press: natives === true, originalCount: (result?.facts ?? result)?.activations.length ?? 0 };
    };`)();
    readers.set(reader, prepared);
  }
  let state;
  try {
    const baseFacts = original?.facts ?? original;
    // Already-named rows decide this class without a second inventory.
    const excludedNames = [...(baseFacts?.activations ?? []), ...(baseFacts?.links ?? []), ...(baseFacts?.steps ?? [])].map(row => row.phrase);
    if (supplied && baseFacts?.activations?.length >= (options.controlLimit > 1 ? 400 : 48)) return original;
    // (HIDDENMARKS01431: the own-words kinds. The words looked for are the press's phrase, else describe's query: they sieve
    // the candidates BEFORE the count is spent. A look for words may probe 24 of each kind, a plain listing 8. Only the
    // press's own look takes a <details>' summary. A frame's cut is not said.)
    const pressWords = typeof ownWords === 'string' && ownWords.trim().length > 0;
    const lookedFor = pressWords ? ownWords : [sieve, options?.query].find(words => typeof words === 'string' && words.trim().length > 0) ?? '';
    state = await scope.evaluateHandle(supplied ? prepareCandidates : prepared, { options, supplied, excludedNames,
      ownWords: lookedFor, ownMost: lookedFor ? 24 : 8, natives: pressWords });
    // (HIDDENMARKS01431: `natives` are the candidates that are their own evidence, a <details>' summary: no listener is asked
    // of them; `ownWordsCut` says the own-words budget ran out in this look.)
    const { count, scanCut, originalCount, natives, owns, ownCut } = await state.evaluate(state => ({
      count: state.candidates.length, scanCut: state.cut, originalCount: state.originalCount,
      natives: state.candidates.flatMap((candidate, index) => (candidate.native === true ? [index] : [])),
      owns: state.candidates.flatMap((candidate, index) => (candidate.own === true ? [index] : [])),
      ownCut: Number.isSafeInteger(state.candidates.ownWordsCut) ? state.candidates.ownWordsCut : null }));
    const ownIndex = new Set(owns);
    const ariaOf = list => list.filter(item => !ownIndex.has(item.index));
    let ownWordsCut = scope instanceof IsolatedFrame ? null : ownCut;
    const evidence = [];
    const types = [...CLICK_LISTENER_TYPES]; // (HIDDENMARKS01431: the one list, src/pure/click-target.mjs)
    const limit = options.withElements || options.controlLimit > 1 ? 128
      : Math.min(8, Math.max(0, 48 - (baseFacts?.activations.length ?? originalCount)));
    // Describe needs only enough evidenced rows to fill its own budget plus
    // one witnessed omission. Activation's wider gather still proves uniqueness.
    const batchSize = Math.max(1, Math.min(129, limit + 1));
    let prune;
    for (let start = 0; start < count; start += batchSize) {
      let nodes, incomplete = false;
      const end = Math.min(count, start + batchSize);
      try {
        nodes = await state.evaluateHandle((state, { start, end }) => state.candidates.slice(start, end).map(candidate => candidate.node), { start, end });
        if (typeof nodes.ownEventListenerIndices === 'function') {
          if (Date.now() >= deadlineAtMs) throw new Error('listener metadata deadline ended');
          const indices = await nodes.ownEventListenerIndices(types, { timeout: Math.max(1, deadlineAtMs - Date.now()) });
          if (Date.now() >= deadlineAtMs || !Array.isArray(indices)
            || indices.some(index => !Number.isSafeInteger(index) || index < 0 || index >= end - start)) throw new Error('incomplete listener metadata');
          evidence.push(...indices.map(index => ({ index: start + index, listener: true })));
        } else {
          const results = await Promise.all(Array.from({ length: end - start }, async (_, offset) => {
            const index = start + offset;
            let node;
            try {
              node = await state.evaluateHandle((state, index) => state.candidates[index].node, index);
              if (typeof node.hasEventListener !== 'function' || Date.now() >= deadlineAtMs) return { incomplete: true };
              const listener = await node.hasEventListener(types, { timeout: Math.max(1, Math.min(1000, deadlineAtMs - Date.now())) });
              if (Date.now() >= deadlineAtMs) return { incomplete: true };
              return listener ? { index, listener: true } : null;
            } catch { return { incomplete: true }; }
            finally { await node?.dispose().catch(() => {}); }
          }));
          incomplete = results.some(result => result?.incomplete);
          if (!incomplete) evidence.push(...results.filter(Boolean));
        }
      } catch { incomplete = true; }
      finally { await nodes?.dispose().catch(() => {}); }
      if (incomplete) { evidence.length = 0; break; }
      if (natives.length) {
        for (const index of natives) if (index >= start && index < end && !evidence.some(item => item.index === index)) evidence.push({ index, listener: true });
        evidence.sort((first, second) => first.index - second.index);
      }
      if (evidence.length) {
        prune ??= new Function(`return function(state, evidence) {
      const inventory = state.inventory ??= state.options.withElements && state.result ? state.result
        : (${reader})({ ...state.options, withElements: true, linkLimit: 200, grids: false });
      const admitted = new Set((${unrepresentedNamedClicks})(evidence .map(item => state.candidates[item.index]), inventory).map(item => item.node));
      return evidence.filter(item => admitted.has(state.candidates[item.index].node));
    };`)();
        const admitted = await state.evaluate(prune, evidence);
        evidence.splice(0, evidence.length, ...admitted);
        if (ariaOf(evidence).length > limit) break; // (the aria-named decide when the look has enough, as before)
      }
    }
    if (!evidence.length && supplied && ownWordsCut === null) return original;
    // The aria-named first, cut and said as before; the own-words kinds take the places left, and say so when one did not fit.
    const ariaEvidence = ariaOf(evidence), ownEvidence = evidence.filter(item => ownIndex.has(item.index));
    const cut = ariaEvidence.length ? (scanCut ?? (ariaEvidence.length > limit ? { truncated: true, limit } : null)) : (ownEvidence.length ? scanCut ?? null : null);
    if (scanCut) evidence.length = 0;
    else {
      const kept = ariaEvidence.slice(0, limit), room = Math.max(0, limit - kept.length);
      if (ownEvidence.length > room && !(scope instanceof IsolatedFrame)) ownWordsCut ??= room;
      evidence.splice(0, evidence.length, ...kept, ...ownEvidence.slice(0, room));
    }
    if (supplied) await state.evaluate((state, original) => { state.result = original; state.originalCount = original.activations.length; }, original);
    if (evidence.length) await state.evaluate(append, evidence);
    if (cut) await state.evaluate((state, cut) => { const facts = state.result.facts ?? state.result; facts.namedClicks = { ...(facts.namedClicks ?? {}), ...cut }; }, cut);
    // (never `truncated`: the aria-named candidates were all read, and the named-click rung goes on pressing them)
    if (ownWordsCut !== null) await state.evaluate((state, limit) => {
      const facts = state.result.facts ?? state.result;
      facts.namedClicks = { ...(facts.namedClicks ?? {}), ownWordsCut: limit };
    }, ownWordsCut);
    if (onlyNew) await state.evaluate(state => {
      const result = state.result, facts = result.facts ?? result;
      // (HIDDENMARKS01431: the rung's private look alone is told which of its rows are named by their own words; a look
      // that holds none is, to the letter, the look it was)
      const ownRows = (state.ownRows ?? []).map(index => index - state.originalCount).filter(index => index >= 0);
      if (ownRows.length > 0) facts.ownRows = ownRows;
      facts.activations = facts.activations.slice(state.originalCount);
      facts.fields = []; facts.links = []; facts.steps = [];
      if (result.facts) {
        result.activationElements = result.activationElements.slice(state.originalCount);
        result.fieldElements = []; result.linkElements = []; result.stepElements = [];
      }
    });
    return handle ? await state.evaluateHandle(state => state.result) : await state.evaluate(state => state.result);
  } finally { await state?.dispose().catch(() => {}); }
}

// A position is relative to the candidate's padding box, as IsolatedHandle's
// click API requires. Return retained descendant identities for host metadata;
// the final admission rechecks the same topmost node, never an approximate box.
export const namedClickHit = composeNamed(function namedClickHit(node, { position, point = null }) {
  if (!node.isConnected) return null;
  const rect = node.getBoundingClientRect(), style = node.ownerDocument.defaultView.getComputedStyle(node);
  // The input admission supplies its actual rounded frame-local point.
  // Only the read-only preflight estimates a point from the box.
  const round = value => (value * 100 | 0) / 100;
  const x = point?.x ?? round(rect.left + (parseInt(style.borderLeftWidth, 10) || 0) + position.x);
  const y = point?.y ?? round(rect.top + (parseInt(style.borderTopWidth, 10) || 0) + position.y);
  const hitAt = (x, y) => {
    let hit = node.ownerDocument.elementFromPoint(x, y);
    const roots = new Set();
    while (hit?.shadowRoot?.elementFromPoint) {
      if (roots.has(hit.shadowRoot) || roots.size >= 32) return null;
      roots.add(hit.shadowRoot);
      const inner = hit.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === hit) break;
      hit = inner;
    }
    return hit;
  };
  const hit = hitAt(x, y);
  // Native pointer hit testing can quantize fractional CSS boundaries. Choose
  // an interior point before any input, so its receipt cannot name a neighbour.
  if (!point && [[-1, 0], [1, 0], [0, -1], [0, 1]].some(([dx, dy]) => hitAt(x + dx, y + dy) !== hit)) return null;
  const descendants = [];
  for (let at = hit, hops = 0; at && at !== node; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode()?.host ?? null) {
    if (++hops > 32 || at.nodeType !== 1) return null;
    // Own names and own semantic/action facts disqualify a descendant. Plain
    // unlabelled glyphs/images remain the candidate's rendered content.
    if (at.hasAttribute('role') || at.hasAttribute('aria-label') || at.hasAttribute('aria-labelledby')
      || at.hasAttribute('onclick') || at.getAttribute('alt')?.trim() || at.getAttribute('title')?.trim()
      || at.matches('a[href], area[href], button, input, select, textarea, summary, [contenteditable]')
) return null;
    descendants.push(at);
    const parent = at.assignedSlot ?? at.parentElement ?? at.getRootNode()?.host ?? null;
    if (!parent) return null;
  }
  if (!hit || hit !== node && !descendants.length) return null;
  // An outside layer's chain ends at the document, never at the candidate.
  let inside = hit;
  for (let hops = 0; inside && inside !== node && hops <= 32; hops++) inside = inside.assignedSlot ?? inside.parentElement ?? inside.getRootNode()?.host ?? null;
  if (inside !== node) return null;
  // (HIDDENMARKS01431: a candidate with no aria name is named by its own words, as the look named it)
  return { hit, descendants, candidateName: (__APC_NAMED_CLICK_NAME__)(node)
    || String((__APC_READ_CONTROL_TEXT__)(node, { looks: true }) ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim(), receipt: { tag: hit.tagName, id: hit.id || null,
    label: hit === node ? (__APC_NAMED_CLICK_NAME__)(node) : null } };
});
