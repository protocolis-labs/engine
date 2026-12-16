// FILTERFIX36 S2 begin
import { pageFunctionOfText } from './page-function-text.mjs';
import { SEARCH_WIDER_SCORE, filterFixActs, formSendsHoldingFields, searchOpenerChoice, searchOpenerWider } from './browser-page-filterfix.mjs';
// FILTERFIX36 S2 end
// Search affordances are read through the runtime's isolated DOM facade.
// Selection and the trusted press share one held node; never re-find by text.
import { composeSecretPageFunction, gatherSurfaceFacts } from './browser-kernel-surface-model.mjs';
import { pressOnce } from './browser-page-surface-actions.mjs';

// The pre-C2S ordering, kept ahead of the wider link/icon fallbacks.
export function searchOpenerScore(phrase, control, title = '') {
  const squash = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const site = new Set(squash(title).split(' ').filter(word => word.length > 1));
  const plain = new Set(['search', 'open', 'toggle', 'show', 'the', 'a', 'site', 'this', 'website', 'box', 'bar', 'field',
    'button', 'icon', 'or', 'jump', 'to', 'go', 'here', 'now', 'our', 'all', 'start', 'quick']);
  const words = squash(`${phrase ?? ''}`.replace(/\([^)]*\)|\[[^\]]*\]|[⌘⌃⌥⇧]/gu, ' ')
    .replace(/(?:^|\s)(?:ctrl|cmd|command|control|alt|shift|option)\s*\+?\s*\S?(?=\s|$)/giu, ' ')).split(' ').filter(Boolean);
  if (!words.includes('search') || words.length > 8 || !words.every(word => plain.has(word) || site.has(word))) return 0;
  return (words.length === 1 ? 4 : /^(?:open|toggle|show)$/u.test(words[0]) || words.some(word => ['box', 'bar', 'field'].includes(word)) ? 3
    : words[0] === 'search' ? 2 : 1) + (control ? 1 : 0);
}

const searchOpenerNames = ['search', 'open search', 'show search'];

// A single explicitly named search control may disclose its field. Keep this
// separate from legacy ordering: ordinary disclosures are still not openers.
export function namedSearchOpener(candidate) {
  const name = candidate?.phrase?.trim().toLowerCase() ?? '';
  const siteName = name.split(/\s+/u);
  const named = searchOpenerNames.includes(name)
    || (siteName.length === 2 && siteName[0] === searchOpenerNames[0] && siteName[1].includes('.'));
  return candidate?.safe === true && !candidate.disabled && !candidate.submit
    && (candidate.button === true || candidate.inputButton === true) && !candidate.link && !candidate.toggle && !candidate.offCanvas
    && !candidate.menuItem && candidate.kind === 'reveal' && named;
}

export function uniqueNamedSearchOpener(candidates) {
  const named = candidates.filter(namedSearchOpener);
  return named.length === 1 ? named[0] : null;
}

export function searchOpenerAllowed(candidate, { stage, navigation = true, reveal = true } = {}) {
  // FILTERFIX36 S2 begin
  // The opener the lane admitted (openSearch gives it the lane's own score, which main's scoring never gives) is
  // held, when it is checked again before its press, to the lane's own conditions: the line below would refuse the
  // disclosure it may be.
  if (typeof SEARCH_WIDER_SCORE === 'number' && candidate?.score === SEARCH_WIDER_SCORE && typeof filterFixActs === 'function' && filterFixActs()
    && typeof searchOpenerWider === 'function') {
    return reveal !== false && searchOpenerWider([{ ...candidate, score: 0 }], searchOpenerScore) !== null;
  }
  // FILTERFIX36 S2 end
  if (!candidate || candidate.safe !== true || candidate.disclosure || candidate.disabled) return false;
  // A CSS menu's toggle off the view's sides (a closed drawer's content) is
  // pressed only through the control that opens its drawer; buttons and links
  // are scrolled to as before (a page wider than the view).
  if (candidate.offCanvas === true && candidate.toggle === true && !candidate.drawer) return false;
  if (candidate.kind === 'navigation' ? !navigation : !reveal) return false;
  if (stage === 'legacy') return candidate.score > 0;
  const search = /(?:^|[^\p{L}\p{N}])search(?:$|[^\p{L}\p{N}])/iu;
  // Preserve the existing refusal to turn a site's search into recruitment.
  const otherScope = /\bsearch\s+(?:for\s+)?(?:jobs|careers|vacancies)\b/iu.test(candidate.words);
  if (stage === 'link') return candidate.link && candidate.kind === 'navigation' && !otherScope
    && (search.test(candidate.words) || candidate.searchPath);
  return stage === 'button' && !candidate.link && candidate.button && candidate.iconOnly && search.test(candidate.words);
}

// Value-free metadata. This function is serialized into the isolated reader
// and used again on the same node immediately before trusted input.
export function searchOpenerFacts(node, fact = {}) {
  const doc = node.ownerDocument;
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const style = element => doc.defaultView.getComputedStyle(element);
  const visible = element => {
    const css = style(element);
    return element.getClientRects().length > 0 && css.display !== 'none' && css.visibility !== 'hidden' && css.opacity !== '0';
  };
  const link = node.matches('a[href]');
  // A label that toggles a checkbox is a CSS menu's button (a magnifier that
  // opens the header's search box): pressing it only shows or hides.
  const toggle = node.matches('label') && node.control?.matches?.('input[type="checkbox"]') === true;
  const button = node.matches('button, [role~="button"]') || toggle;
  const disabled = node.disabled === true || node.getAttribute('aria-disabled') === 'true';
  let safe = node.isConnected && visible(node) && !node.closest('[hidden], [inert], [aria-hidden="true"]');
  const ad = /(?:^|[^a-z0-9])(?:ad|ads|advert|advertisement|advertising|sponsored|sponsor|promoted)(?:$|[^a-z0-9])/iu;
  for (let at = node, depth = 0; at && depth < 32; at = at.parentElement ?? at.getRootNode()?.host, depth++) {
    const css = style(at);
    if (at.hidden || at.inert || at.getAttribute('aria-hidden') === 'true'
      || css.display === 'none' || css.visibility === 'hidden' || css.opacity === '0') safe = false;
    if (ad.test(['id', 'class', 'aria-label', 'role'].map(key => at.getAttribute(key) ?? '').join(' '))
      || [...at.attributes].some(attr => /^data-(?:ad(?:-|$)|sponsored|advert)/iu.test(attr.name)
        && !/^(?:false|0|none)$/iu.test(attr.value))
      || /(?:^|\s)sponsored(?:\s|$)/iu.test(at.getAttribute('rel') ?? '')) safe = false;
    if (at.matches('body, html')) break;
    // A card's visible sponsorship label, not an unrelated page's prose.
    if ([...at.children].some(child => visible(child) && /^(?:sponsored(?: content| links?)?|advertisement|advertising|ad)$/iu
      .test(norm(child.textContent)))) safe = false;
  }
  const phrase = norm(fact.phrase);
  const labelled = (node.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean).slice(0, 16)
    .map(id => (node.getRootNode()?.getElementById?.(id) ?? doc.getElementById(id))?.textContent ?? '').join(' ');
  const words = norm([phrase, node.getAttribute('aria-label'), node.getAttribute('title'), labelled, node.innerText].filter(Boolean).join(' '));
  let href = null, searchPath = false, kind = 'reveal';
  if (link) {
    try {
      const here = new URL(doc.location.href), target = new URL(node.href, here);
      safe &&= ['http:', 'https:'].includes(target.protocol) && target.origin === here.origin && !target.username && !target.password
        && !node.hasAttribute('download') && ['', '_self'].includes((node.getAttribute('target') ?? '').toLowerCase());
      href = target.href;
      // SEARCHOP-M1 (0.10.4): the site's search page itself, carrying no words of its own. A link to /search with a query
      // is a results page for other words (a results page's tabs: "AI Mode", "Images", "News"), which opens no search field
      // that the page does not already show: no opener (wv-Google_Search--4 pressed "AI Mode" so).
      searchPath = /\/search\/?$/iu.test(target.pathname) && target.search === '';
      kind = `${target.origin}${target.pathname}${target.search}` === `${here.origin}${here.pathname}${here.search}` ? 'reveal' : 'navigation';
    } catch { safe = false; }
  }
  const visibleWords = element => [...element.childNodes].map(child => {
    if (child.nodeType === 3) return child.data;
    if (child.nodeType !== 1 || child.matches('svg, img, [aria-hidden="true"]') || !visible(child)) return '';
    const css = style(child), box = child.getBoundingClientRect();
    if (box.width <= 2 || box.height <= 2 || (css.clip && css.clip !== 'auto') || (css.clipPath && css.clipPath !== 'none')) return '';
    return visibleWords(child);
  }).join(' ');
  const submit = node.matches('input[type="submit"], input[type="image"], button[type="submit"]')
    || (node.matches('button') && node.form != null && node.type === 'submit');
  // SEARCHOP-M1 (0.10.4): a send whose form holds a shown typed field of its own (a search box, a booking form's
  // fields) is no opener: pressed, it sends what those fields hold, words the search did not type (wv-Google_Search--4
  // sent a gear's leftover "Steam" so). Its form's members as the browser has them; no value is read. A form that
  // cannot be read is taken to hold one.
  let sendHolds = false;
  if (submit) {
    const form = node.form ?? node.closest('form');
    if (form) {
      try {
        const own = typeof HTMLFormElement === 'function' ? Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements') : null;
        let count = 0;
        for (const element of (own?.get ? own.get.call(form) : form.elements)) {
          if (++count > 400) { sendHolds = true; break; }
          const tag = `${element.tagName ?? ''}`.toUpperCase(), type = `${element.type ?? ''}`.toLowerCase();
          // (A form-associated custom element, a member of its form whose tag has a hyphen, takes typed words as a field does.)
          const typed = tag === 'TEXTAREA' || tag === 'SELECT' || tag.includes('-')
            || (tag === 'INPUT' && !['hidden', 'submit', 'button', 'image', 'reset', 'checkbox', 'radio'].includes(type));
          const shown = element.isConnected && (typeof element.checkVisibility === 'function'
            ? element.checkVisibility({ visibilityProperty: true }) : element.getClientRects().length > 0);
          if (element !== node && typed && element.disabled !== true && shown) { sendHolds = true; break; }
        }
      } catch { sendHolds = true; }
    }
  }
  return { safe: !!safe, disabled, link, button, phrase, words, href, kind, searchPath,
    inputButton: node.matches('input[type="button"]'),
    // A button's value is its public label, not an editable field value.
    ...(fact.named && node.matches('input[type="button"]') ? { buttonLabel: norm(node.value) } : {}),
    submit, ...(sendHolds ? { sendHolds: true } : {}),
    menuItem: /(?:^|\s)menuitem(?:checkbox|radio)?(?:\s|$)/iu.test(node.getAttribute('role') ?? ''),
    region: fact.region ?? (node.closest('nav, header, [role~="navigation"], [role~="banner"]') ? 'nav' : 'page'),
    iconOnly: button && !norm(visibleWords(node)),
    toggle,
    offCanvas: (() => { const box = node.getBoundingClientRect(); return box.right <= 0 || box.left >= doc.defaultView.innerWidth; })(),
    disclosure: fact.disclosure === true || node.hasAttribute('aria-expanded')
      || /^(?:true|menu|listbox|tree|grid)$/iu.test(node.getAttribute('aria-haspopup') ?? '')
      || /(?:^|\s)menuitem(?:checkbox|radio)?(?:\s|$)/iu.test(node.getAttribute('role') ?? '') };
}

// The control that opens the closed drawer holding `node` (a site's menu that
// slides in from a side): a shown control on the view whose aria-controls names
// one of node's holders, or the label of the checkbox a CSS menu hangs its
// drawer on (`#menu:checked ~ .drawer`). Null when there is none, or several.
export function searchDrawerOpener(node) {
  const doc = node.ownerDocument;
  const view = doc.defaultView;
  const onView = element => {
    const box = element.getBoundingClientRect(), css = view.getComputedStyle(element);
    return box.width > 1 && box.height > 1 && box.right > 0 && box.left < view.innerWidth
      && css.display !== 'none' && css.visibility !== 'hidden' && css.opacity !== '0'
      && !element.closest('[hidden], [inert], [aria-hidden="true"]');
  };
  const found = new Set();
  for (let at = node.parentElement, depth = 0; at && depth < 16 && !at.matches('body, html'); at = at.parentElement, depth++) {
    // Only a holder that is itself off the view is the drawer; a holder on
    // the view (the page's own wrapper) ends the search: what precedes it
    // (a theme switch, a notice's checkbox) opens something else.
    const box = at.getBoundingClientRect();
    const sized = box.width > 1 && box.height > 1;
    const off = sized && (box.right <= 0 || box.left >= view.innerWidth);
    if (sized && !off) break;
    if (!off) continue;
    if (at.id) {
      for (const control of doc.querySelectorAll('button, [role~="button"], a, label')) {
        if (control !== node && !at.contains(control) && (control.getAttribute('aria-controls') ?? '').split(/\s+/u).includes(at.id)
          && onView(control)) found.add(control);
      }
    }
    for (let sibling = at.previousElementSibling, steps = 0; sibling && steps < 8; sibling = sibling.previousElementSibling, steps++) {
      if (!sibling.matches('input[type="checkbox"]')) continue;
      for (const label of sibling.labels ?? []) if (label !== node && !at.contains(label) && onView(label)) found.add(label);
    }
    if (found.size > 0) break;
  }
  return found.size === 1 ? [...found][0] : null;
}

const scanSearchOpeners = composeSecretPageFunction(pageFunctionOfText(`${function scanSearchOpenersSource(named = false) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const inspect = __APC_SEARCH_FACTS__;
  const opener = __APC_SEARCH_DRAWER__;
  const { facts, activationElements, linkElements } = __APC_GATHER_SURFACE__({ withElements: true, linkLimit: 200, query: 'search' });
  const rows = [
    ...activationElements.map((node, index) => ({ node, fact: facts.activations[index] })),
    ...linkElements.map((node, index) => ({ node, fact: facts.links[index] })),
  ];
  const seen = new Set(rows.map(row => row.node));
  // A title or /search path need not be the link's accessible name. Bound
  // this independent scan without allowing ordinary content links to crowd
  // the header search out of the surface model's normal presentation cap.
  let count = 0;
  const says = /(?:^|[^\p{L}\p{N}])search(?:$|[^\p{L}\p{N}])/iu;
  for (const node of document.querySelectorAll('a[href], button, [role~="button"], label')) {
    if (++count > 5_000) break;
    if (seen.has(node)) continue;
    let searchPath = false;
    if (node.matches('a[href]')) {
      try { searchPath = /\/search\/?$/iu.test(new URL(node.href, location.href).pathname); } catch { continue; }
    }
    const named = [node.getAttribute('aria-label'), node.getAttribute('title'), node.innerText].filter(Boolean).join(' ');
    // A label counts only as a CSS menu's toggle (it presses a checkbox):
    // named Search, or, wordless, with its own markup or its icon's saying
    // search (`for="search-menu"`, an icon class "i-search").
    if (node.matches('label')) {
      if (node.control?.matches?.('input[type="checkbox"]') !== true) continue;
      const markup = [...node.attributes].map(attr => attr.value)
        .concat([...node.querySelectorAll('*')].slice(0, 12).map(child => child.getAttribute('class') ?? '')).join(' ');
      if (!says.test(named) && !(named.trim() === '' && says.test(markup))) continue;
    } else if (!says.test(named) && !searchPath) continue;
    rows.push({ node, fact: { phrase: secret.redactLabelled(node.getAttribute('aria-label') || node.getAttribute('title')
      || secret.redact(node, { rendered: true }) || 'Search'), legacyEligible: false } });
  }
  const drawers = [];
  const candidates = rows.map(({ node, fact }, index) => {
    const result = inspect(node, { ...fact, named });
    result.legacyEligible = fact.legacyEligible !== false;
    result.phrase = secret.redactLabelled(result.phrase);
    result.words = secret.redactLabelled(result.words);
    if (result.buttonLabel !== undefined) result.buttonLabel = secret.redactLabelled(result.buttonLabel);
    const drawer = result.offCanvas ? opener(node) : null;
    drawers[index] = drawer;
    if (drawer) result.drawer = secret.redactLabelled(drawer.getAttribute('aria-label') || secret.redact(drawer, { rendered: true }) || 'Menu');
    return result;
  });
  return { title: secret.redactLabelled(document.title), candidates, nodes: rows.map(row => row.node), drawers };
}.toString().replace('__APC_SEARCH_FACTS__', () => `(${searchOpenerFacts})`)
  .replace('__APC_SEARCH_DRAWER__', () => `(${searchDrawerOpener})`)
  .replace('__APC_GATHER_SURFACE__', () => `(${gatherSurfaceFacts})`)}`));

export async function openSearch(page, input = {}) {
  const deadline = input.deadlineAtMs;
  const remaining = () => Math.max(1, deadline - Date.now());
  // Only the final base miss can try a named opener. Either spent budget
  // means an earlier pass already pressed something, whose reply is preserved.
  const mayFallback = input.stage === 'button' && input.navigation !== false && input.reveal !== false;
  let scan = null, held = null, drawerHeld = null;
  try {
    scan = await page.evaluateHandle(scanSearchOpeners, mayFallback);
    const { title, candidates } = await scan.evaluate(result => ({ title: result.title, candidates: result.candidates }));
    const indexed = candidates.map((candidate, index) => ({ ...candidate, index,
      score: candidate.legacyEligible === false ? 0 : searchOpenerScore(candidate.phrase, !candidate.link, title) }));
    const choices = indexed.filter(candidate => searchOpenerAllowed(candidate, input));
    // FILTERFIX36 S2 begin
    // S2: a control that opens the page's search and that the grammar above does not take (a keyboard hint in its
    // name, a compound name, a disclosure, a link to the page itself) is pressed at the last stage, where nothing
    // was pressed before it and main has nothing left to press. S3: at the first stage it is pressed in place of a
    // form's own send that holds shown typed fields (a booking form's "Search flights"), which is no opener. The
    // choice itself is one pure function (searchOpenerChoice).
    if (typeof filterFixActs === 'function' && filterFixActs() && typeof searchOpenerWider === 'function' && typeof searchOpenerChoice === 'function'
      && input.reveal !== false) {
      const wider = searchOpenerWider(indexed, searchOpenerScore);
      const sends = wider !== null && input.stage === 'legacy' ? choices.filter(one => one.submit === true) : [];
      const answers = sends.length > 0 ? await scan.evaluate(formSendsHoldingFields, sends.map(one => one.index)).catch(() => []) : [];
      const next = searchOpenerChoice({ choices, wider, stage: input.stage, mayFallback, named: uniqueNamedSearchOpener(indexed) !== null,
        holding: sends.filter((_, at) => answers[at] === true) });
      if (next !== null) choices.splice(0, choices.length, ...next);
    }
    // FILTERFIX36 S2 end
    // SEARCHOP-M1 (0.10.4) invariant 1: no stage presses the send of a form that holds a shown typed field of its own,
    // whether or not the lane has an opener to stand in for it (S3 above acts only when it has one): pressed, that send
    // submits what the field holds, words the search did not type. (Its field is the search's to find; a send whose form
    // shows no field, a collapsed search's magnifier, is still an opener.)
    let pressable = choices.filter(one => !(one.submit === true && one.sendHolds === true));
    // (The sends taken out here by their own facts are put to the lane's S3 choice above, the same pure function: at the
    // first stage, where none of main's other choices is left, the site's own opener (the lane's) stands in, as S3 does
    // for the sends its own page read finds holding. That read can fail or see a page changed under it; the facts are
    // this filter's. A booking form's "Search flights" is never pressed; the site's search opener beside it is.)
    if (pressable.length < choices.length && typeof filterFixActs === 'function' && filterFixActs() && typeof searchOpenerWider === 'function'
      && typeof searchOpenerChoice === 'function' && input.reveal !== false) {
      const taken = choices.filter(one => one.submit === true && one.sendHolds === true);
      const standIn = searchOpenerChoice({ choices, wider: searchOpenerWider(indexed, searchOpenerScore), stage: input.stage,
        mayFallback, named: uniqueNamedSearchOpener(indexed) !== null, holding: taken });
      if (standIn !== null) pressable = standIn.filter(one => !taken.includes(one));
    }
    if (input.stage === 'legacy') pressable.sort((a, b) => b.score - a.score);
    const first = pressable[0];
    // The old path chose a phrase by score, then resolved duplicates of
    // that phrase in favour of the page's navigation/header.
    const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
    const fallback = mayFallback && pressable.length === 0
      ? uniqueNamedSearchOpener(indexed) : null;
    const chosen = fallback ?? (input.stage === 'legacy' && first ? pressable.find(candidate => candidate.region === 'nav'
      && normalize(candidate.phrase) === normalize(first.phrase)) ?? first : first);
    // Nothing to press at this stage: how many search-named candidates the scan
    // held at all (none means no stage will find one: the caller stops here).
    // (A CSS toggle off the view that no drawer opener reaches is never
    // pressable at any stage: it is not counted, so the caller still stops.)
    if (!chosen) return { activated: false, attempted: false,
      scanned: candidates.filter(candidate => !(candidate.offCanvas === true && candidate.toggle === true && !candidate.drawer)).length };
    held = await scan.evaluateHandle((result, index) => result.nodes[index], chosen.index);
    const target = held.asElement();
    const via = chosen.link ? 'search link' : 'search button';
    // In a closed drawer: its opener first, then the opener once on the view.
    let through = null;
    if (chosen.offCanvas && chosen.drawer) {
      drawerHeld = await scan.evaluateHandle((result, index) => result.drawers[index], chosen.index);
      const drawer = drawerHeld.asElement();
      // Still connected and on the view when it is pressed.
      const still = drawer ? await drawer.evaluate(node => { const box = node.getBoundingClientRect();
        return node.isConnected && box.width > 1 && box.right > 0 && box.left < node.ownerDocument.defaultView.innerWidth; }).catch(() => false) : false;
      // DEADEND23B B5: a time/abort stop is not evidence that the held opener changed.
      if (!still) return { activated: false, attempted: false, reason: 'search_opener_changed' };
      if (Date.now() >= deadline || input.signal?.aborted) return { activated: false, attempted: false, reason: 'op_deadline' };
      const opened = await pressOnce(drawer, Math.min(2_500, remaining()), { signal: input.signal, recoveryDeadlineAtMs: deadline });
      if (opened.activated !== true) return { ...opened, attempted: true, kind: chosen.kind, phrase: chosen.phrase, via, through: chosen.drawer };
      through = chosen.drawer;
      // A drawer slides in: on the view within a moment, or not at all.
      for (const until = Math.min(deadline - 500, Date.now() + 1_500); Date.now() < until;) {
        if (await target.evaluate(node => { const box = node.getBoundingClientRect();
          return box.right > 0 && box.left < node.ownerDocument.defaultView.innerWidth; }).catch(() => false)) break;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
    }
    await target.scrollIntoViewIfNeeded({ timeout: Math.min(2_000, remaining()) }).catch(() => {});
    const fresh = await target.evaluate(searchOpenerFacts, { phrase: chosen.phrase, disclosure: chosen.disclosure, named: !!fallback });
    if ((fallback && fresh.buttonLabel !== chosen.buttonLabel) || fresh.href !== chosen.href || fresh.words !== chosen.words
      || fresh.kind !== chosen.kind || (fresh.submit === true && fresh.sendHolds === true) || !(fallback ? namedSearchOpener(fresh) : searchOpenerAllowed({ ...fresh, score: chosen.score }, input))) {
      return through !== null
        ? { activated: false, attempted: true, kind: chosen.kind, phrase: chosen.phrase, via, through, reason: 'activation_unconfirmed' }
        : { activated: false, attempted: false, reason: 'search_opener_changed' };
    }
    // DEADEND23B S6: a positively observed facts change outranks a simultaneous stop.
    if (Date.now() >= deadline || input.signal?.aborted) {
      return through !== null
        ? { activated: false, attempted: true, kind: chosen.kind, phrase: chosen.phrase, via, through, reason: 'op_deadline' }
        : { activated: false, attempted: false, reason: 'op_deadline' };
    }
    const pressed = await pressOnce(target, Math.min(2_500, remaining()), { signal: input.signal, recoveryDeadlineAtMs: deadline });
    return { ...pressed, attempted: true, kind: chosen.kind, phrase: chosen.phrase, via, ...(through ? { through } : {}) };
  } finally {
    await held?.dispose().catch(() => {});
    await drawerHeld?.dispose().catch(() => {});
    await scan?.dispose().catch(() => {});
  }
}

// SEARCHPLACE (0.10.4): the other typed fields of the form the search's words just went into (the field holding the
// focus), so that its place field (city, ZIP, "near", "where") can be told from a field of another form (a newsletter's
// ZIP). The form is the field's own form; with none, the search landmark that holds it; with neither, the nearest
// block (four levels up at most) that holds two or three typed fields, and no other. Of each shown, enabled, editable
// one-line text field: its name, the words that name it (labels, aria-label, aria-labelledby, placeholder) and its
// value; at most eight, each word bounded. Never a password, e-mail, telephone or hidden field (only text and search
// fields are read). Serialized into the page: it closes over nothing.
export function searchFormFieldsInDocument() {
  const clip = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 120);
  let active = document.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  if (!active || typeof active.matches !== 'function' || !active.matches('input, textarea')) return { read: false };
  const shown = element => element.isConnected && (typeof element.checkVisibility === 'function'
    ? element.checkVisibility({ visibilityProperty: true }) : element.getClientRects().length > 0);
  const typed = element => element.tagName === 'INPUT' && ['text', 'search'].includes(`${element.type}`) && element.disabled !== true
    && element.readOnly !== true && shown(element);
  // A form's members as the browser has them (a field named "elements" cannot stand for them).
  const members = form => {
    const own = typeof HTMLFormElement === 'function' ? Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements') : null;
    return [...((own?.get ? own.get.call(form) : form.elements) ?? [])];
  };
  let scope = null, pool = [];
  const form = active.form ?? null;
  if (form) { scope = 'form'; pool = members(form); }
  else {
    const landmark = active.closest('[role~="search"], search');
    if (landmark) { scope = 'landmark'; pool = [...landmark.querySelectorAll('input')]; }
    else {
      for (let at = active.parentElement, depth = 0; at && depth < 4 && !at.matches('body, html'); at = at.parentElement, depth += 1) {
        const inside = [...at.querySelectorAll('input')].filter(typed);
        if (inside.length < 2) continue;
        if (inside.length <= 3 && !at.querySelector('form')) { scope = 'block'; pool = inside; }
        break;
      }
    }
  }
  if (scope === null) return { read: true, scoped: false, fields: [] };
  const byIds = element => `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)
    .map(id => document.getElementById(id)?.textContent ?? '').join(' ');
  const fields = pool.filter(element => element !== active && typed(element)).slice(0, 8).map(element => ({
    name: clip(element.getAttribute('name')),
    placeholder: clip(element.getAttribute('placeholder')),
    aria: clip(`${element.getAttribute('aria-label') ?? ''} ${byIds(element)}`),
    labels: [...(element.labels ?? [])].slice(0, 3).map(label => clip(label.textContent)).filter(Boolean),
    value: clip(element.value),
    type: 'text',
  }));
  return { read: true, scoped: true, scope, fields };
}
