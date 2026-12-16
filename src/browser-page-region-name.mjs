// REL0105-WINDOWS (Gap 5, rule A): the ONE rule that names a region on a page, shared by clickPhrase's `within`
// (the activation reader, browser-kernel-playwright-runtime.mjs) and describe's `within` (the surface gather,
// browser-kernel-surface-model.mjs). Both take these as sources (composeSecretPageText's __APC_NAMED_REGION_*__), so
// the page runs one copy of the rule, never a second resolver. Serializable: no reference outside each function.
// ONE NAME FORM (0.10.5 switch, main 19 Nov 04:43Z): a region's name and a frame's title are compared with the words in
// the one name form (src/pure/control-name.mjs: format characters out, every space a space, a trailing key chord no word
// of a name), on both sides; the two functions that compare hold controlName's own source (withControlName), so they
// stay serializable.
import { withControlName } from './pure/control-name.mjs';

// The elements that can be a named region (clickPhrase's own list, unchanged).
export const NAMED_REGION_SELECTOR = 'dialog, [role~="dialog"], [role~="alertdialog"], [aria-modal="true"], [role~="region"], [role~="group"], '
  + '[role~="tabpanel"], [role~="form"], [role~="navigation"], [role~="complementary"], main, nav, aside, article, section, form, fieldset';

// A region's name: its aria-label, else the text of what aria-labelledby names, else its own first legend or heading
// (a direct child). `readText` is the reader's own control-text reader.
export function regionNameInPage(region, readText, doc = region.ownerDocument) {
  const refs = `${region.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 16);
  const heading = region.querySelector(':scope > legend, :scope > h1, :scope > h2, :scope > h3, :scope > h4, :scope > h5, :scope > h6');
  return region.getAttribute('aria-label') || refs.map(id => {
    const label = region.getRootNode().getElementById?.(id) ?? doc?.getElementById(id);
    return label ? readText(label) : '';
  }).join(' ') || (heading ? readText(heading) : '');
}

// describe's, read's and find's `within` by a NAME: the visible named regions whose name holds the words (the name rule
// above, clickPhrase's), looked for in the document and every open shadow root in it (clickPhrase's reach into shadow
// DOM), the outermost of nested matches kept. A name that fits more than one region is ambiguous (`ambiguous`: their
// names), never merged and never the first. The region WORDS (dialog, menu, main, nav, aside, page, frame) are not
// resolved here: they are clickPhrase's own functions (browser-page-within-scope.mjs), used as they are.
// Also the names of every visible named region (what a refusal lists). Bounded: 100,000 elements, 2,000 shadow
// roots, 4,000 regions, 24 names.
export const namedRegionsInPage = withControlName(function namedRegionsInPage(doc, { words, selector, nameOf }) {
  const controlName = __APC_CONTROL_NAME__;
  const loose = value => controlName(`${value ?? ''}`.normalize('NFKC')).name.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const wanted = loose(words);
  const visible = element => element.getClientRects().length > 0
    && (typeof element.checkVisibility === 'function'
      ? element.checkVisibility({ visibilityProperty: true, opacityProperty: true })
      : element.ownerDocument.defaultView?.getComputedStyle(element)?.visibility !== 'hidden');
  const roleOf = element => `${element.getAttribute('role') ?? ''}`.trim().split(/\s+/u)[0] || element.tagName.toLowerCase();
  // Up through a shadow root to its host, as clickPhrase's walks do.
  const up = node => node?.parentElement ?? node?.getRootNode?.()?.host ?? null;
  const holds = (outer, inner) => { for (let at = up(inner); at; at = up(at)) if (at === outer) return true; return false; };
  const roots = [doc];
  let budget = 100_000, cut = false;
  for (let at = 0; at < roots.length && !cut; at += 1) {
    if (typeof roots[at].querySelectorAll !== 'function') continue;
    for (const element of roots[at].querySelectorAll('*')) {
      if (--budget < 0) { cut = true; break; }
      if (element.shadowRoot && roots.length < 2_000) roots.push(element.shadowRoot);
    }
  }
  const found = [], names = [], seen = new Set();
  let looked = 0;
  for (const root of roots) {
    if (typeof root.querySelectorAll !== 'function') continue;
    for (const region of root.querySelectorAll(selector)) {
      if (++looked > 4_000) { cut = true; break; }
      if (!visible(region)) continue;
      const raw = `${nameOf(region) ?? ''}`;
      const said = raw.replace(/\s+/gu, ' ').trim().slice(0, 80);
      // (The name compared is read from the region's own name in the one form, then cut as `said` is: a format character
      // JavaScript counts as a space, U+FEFF, is no space of it. Without one, it is loose(said), as before.)
      const name = loose(controlName(raw).text.slice(0, 80));
      if (!name) continue;
      if (names.length < 24 && !seen.has(name)) { seen.add(name); names.push({ name: said, role: roleOf(region) }); }
      if (wanted && name.includes(wanted) && !found.some(item => item.region === region)) found.push({ region, name: said, key: name });
    }
  }
  // The outermost of nested matches: a region inside another the words name is part of it.
  const outermost = found.filter(item => !found.some(other => other !== item && holds(other.region, item.region)));
  // (L1: of several, the ONE whose whole name is the words is the one meant: "Inbox" beside "Inbox settings". Two or more
  // with that same whole name stay ambiguous: nothing here can address one of them.)
  const exact = outermost.length > 1 ? outermost.filter(item => item.key === wanted) : [];
  const meant = exact.length === 1 ? exact : outermost;
  const ambiguous = meant.length > 1 ? meant.map(item => item.name).slice(0, 8) : null;
  // (N1: a region taken by its whole name among several says the others: `candidates`, as the ambiguous refusal does.)
  const candidates = exact.length === 1 ? outermost.map(item => item.name).slice(0, 8) : null;
  return { regions: ambiguous ? [] : meant.map(item => item.region), names, ambiguous, cut, ...(candidates ? { candidates } : {}) };
});

// THE within resolution of describe, read and find (one function, used by the surface gather, the read and find page
// readers and their probe). A region WORD is resolved by clickPhrase's own functions, passed in as they are
// (browser-page-within-scope.mjs: `present` = withinRegionPresentInDocument, `member` = withinRegionInPage for one
// element): present first, then the outermost elements of that word that are members (so "main" is the whole main
// region, never its first articles); "frame" is the whole document of a child frame. A NAME is resolved by
// namedRegionsInPage (passed in as `named`): one region, or ambiguous, or none. Serializable: every helper comes in.
export function withinRegionsInPage(doc, { words, word = null, wordSelector = null, selector, nameOf, named, member, present }) {
  if (word !== null) {
    const empty = { word, regions: [], names: [], ambiguous: null, foundNames: [] };
    if (word === 'frame') return present('frame') === true && doc.body ? { ...empty, regions: [doc.body] } : empty;
    if (present(word) !== true || !wordSelector) return empty;
    const up = node => node?.parentElement ?? node?.getRootNode?.()?.host ?? null;
    const holds = (outer, inner) => { for (let at = up(inner); at; at = up(at)) if (at === outer) return true; return false; };
    const roots = [doc];
    let budget = 100_000;
    for (let at = 0; at < roots.length; at += 1) {
      if (typeof roots[at].querySelectorAll !== 'function') continue;
      for (const element of roots[at].querySelectorAll('*')) {
        if (--budget < 0) break;
        if (element.shadowRoot && roots.length < 2_000) roots.push(element.shadowRoot);
      }
    }
    const matching = [];
    for (const root of roots) {
      if (typeof root.querySelectorAll !== 'function') continue;
      for (const element of root.querySelectorAll(wordSelector)) if (matching.length < 4_000 && member(element)) matching.push(element);
    }
    return { ...empty, regions: matching.filter(element => !matching.some(other => other !== element && holds(other, element))).slice(0, 16) };
  }
  const found = named(doc, { words, selector, nameOf });
  return { word: null, regions: found.regions, names: found.names, ambiguous: found.ambiguous,
    foundNames: found.regions.map(region => `${nameOf(region) ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, 80)),
    ...(Array.isArray(found.candidates) ? { candidates: found.candidates } : {}) };
}

// L4: words that name no region but name a FRAME: one of this document's frames by its element's title, label or name,
// or by its address (its host, then the start of its path; a leading word "frame" and a scheme are let go), or this
// document itself when it is a frame (its own title or address). The frame's label (its title, else its host), or null.
// Only a pointer for the within_not_found refusal: it changes what nothing reads. Serializable; bounded: 64 frames.
export const frameNamedInPage = withControlName(function frameNamedInPage(doc, words) {
  const controlName = __APC_CONTROL_NAME__;
  const loose = value => controlName(`${value ?? ''}`.normalize('NFKC')).name.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const said = `${words ?? ''}`.normalize('NFKC').trim().replace(/^frame\s+/iu, '').trim();
  const wanted = loose(said);
  if (!wanted) return null;
  const bare = said.toLowerCase().replace(/^https?:\/\//u, '');
  const wantedHost = bare.split(/[/?#]/u)[0];
  const hostOf = address => { try { const url = new URL(address); return /^https?:$/u.test(url.protocol) ? url.host.toLowerCase() : ''; } catch { return ''; } };
  const addressed = address => {
    const host = hostOf(address);
    if (!host || !wantedHost.includes('.') || !(host === wantedHost || host.endsWith(`.${wantedHost}`))) return false;
    const rest = bare.slice(wantedHost.length);
    try { return rest === '' || rest === '/' || new URL(address).pathname.toLowerCase().startsWith(rest.split(/[?#]/u)[0]); } catch { return false; }
  };
  const named = value => { const name = loose(value); return name !== '' && name.includes(wanted); };
  const labelOf = (title, address) => `${title || hostOf(address) || 'frame'}`.replace(/\s+/gu, ' ').trim().slice(0, 80);
  for (const frame of [...(doc.querySelectorAll?.('iframe, frame') ?? [])].slice(0, 64)) {
    const title = frame.getAttribute('title') || frame.getAttribute('aria-label') || frame.getAttribute('name') || '';
    const address = `${frame.src ?? frame.getAttribute('src') ?? ''}`;
    if (named(title) || addressed(address)) return labelOf(title, address);
  }
  const view = doc.defaultView;
  if (view && view.parent !== view) {
    const address = `${doc.location?.href ?? ''}`;
    if (named(doc.title) || addressed(address)) return labelOf(doc.title, address);
  }
  return null;
});

// describe within: a frame whose element is inside the region (its address among `insideFrames`, read on the main
// document) is part of the region, and is read whole; any other frame is looked into for the region itself.
export function withinFrameOptions(options, frameAddress, insideFrames) {
  if (options?.within === undefined || !Array.isArray(insideFrames) || !insideFrames.includes(frameAddress)) return options;
  const { within: _within, withinVocabulary: _vocabulary, ...whole } = options;
  return whole;
}

// A `within` that names no region, on any op that takes it: refused, with the names of the regions that exist (never
// the op made over the whole page). Thrown by the op's reader as `withinRefusal`; the owner answers with it as is.
// (L4: words that name a frame, `frame` its label: the refusal says so and names within "frame", the form that reaches
// the page's frames.)
export function withinNotFound(op, words, names = [], { frame = null } = {}) {
  const said = (Array.isArray(names) ? names : []).filter(name => typeof name === 'string' && name).slice(0, 24);
  const framed = typeof frame === 'string' && frame ? frame.slice(0, 80) : null;
  const refusal = Object.freeze({ ok: false, code: 'within_not_found',
    error: `within "${words}" names no region on this page; nothing was ${op === 'describe' ? 'described' : op === 'find' ? 'searched' : 'read'}`,
    within: words, regions: Object.freeze(said), ...(framed ? { frame: framed } : {}),
    next: framed ? `${op} within "frame" (within ${JSON.stringify(words)} names a frame, ${JSON.stringify(framed)}, not a region; within "frame" reaches the page's frames)`
      : said.length > 0 ? `${op} within one of: ${said.map(name => JSON.stringify(name)).join(', ')}`
        : `${op} without within (no named region is shown)` });
  return Object.assign(new Error(refusal.error), { withinRefusal: refusal });
}

// A `within` whose name fits more than one region: refused, with the candidates (never merged, never the first).
export function withinAmbiguous(op, words, candidates = []) {
  const said = (Array.isArray(candidates) ? candidates : []).filter(name => typeof name === 'string' && name).slice(0, 8);
  const refusal = Object.freeze({ ok: false, code: 'within_ambiguous',
    error: `within "${words}" names ${said.length} regions on this page; nothing was ${op === 'describe' ? 'described' : op === 'find' ? 'searched' : 'read'}`,
    within: words, candidates: Object.freeze(said),
    next: `${op} within the whole name of one of: ${said.map(name => JSON.stringify(name)).join(', ')}` });
  return Object.assign(new Error(refusal.error), { withinRefusal: refusal });
}
