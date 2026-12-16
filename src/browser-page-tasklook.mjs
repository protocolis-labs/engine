// Passive page evidence and answer references, serialized only in APC's isolated world.
import { pageFunctionOfText } from './page-function-text.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { taskRefTools } from './browser-page-taskrefs.mjs';
import { facetsInDocument } from './browser-page-facets.mjs';
import { extractInDocument } from './browser-page-surface-actions.mjs';
import { overlaysInDocument } from './browser-page-overlays.mjs';
import { containsTaskValue, taskValueOffsets, TASK_PRICE_PATTERN, taskPriceNumber } from './task-value-match.mjs';
export { taskValueOffsets } from './task-value-match.mjs';
import { wallProbeArgs } from './browser-kernel-wall-vocabulary.mjs';
import { taskFieldRole, taskDetailName } from './task-fields.mjs';
import { dayEvidence, dateMentions, dateFormatOf } from './browser-page-date-picker.mjs';

/** Compare the evidence, not timings, path ordinals or an inventory's budget. */
export function taskLookDigest(facets, items, scope = null) {
  const facts = facets?.facts ?? facets ?? {};
  const clean = value => {
    if (Array.isArray(value)) return value.map(clean);
    if (!value || typeof value !== 'object') return value;
    return Object.fromEntries(Object.keys(value).sort().filter(key => !['at', 'ms', 'complete'].includes(key) && !/At$/u.test(key))
      .map(key => [key, clean(value[key])]));
  };
  const conditions = scope?.conditions ?? [], answers = scope?.answers ?? [];
  const scoped = !!scope && (conditions.length > 0 || answers.length > 0);
  const norm = value => String(value ?? '').normalize('NFKC').toLowerCase().replace(/\s+/gu, ' ').trim();
  const names = [...conditions.flatMap(condition => [condition.name, condition.role]), ...(scope?.controlNames ?? [])].map(norm).filter(Boolean);
  const related = value => names.some(name => norm(value).includes(name) || name.includes(norm(value)) && norm(value));
  const needsList = !scoped || conditions.some(condition => ['sort', 'pick', 'range', 'facet', 'toggle'].includes(condition.kind));
  const sourceRows = items?.items ?? items?.rows ?? [];
  const indices = sourceRows.map((row, index) => ({ row, index })).filter(({ row, index }) => needsList || (scope?.memberIndices ?? []).includes(index) || answers.some(answer => norm(JSON.stringify(row)).includes(norm(answer))));
  const evidence = { groups: scoped ? (facts.groups ?? []).filter(group => related(group.title)) : facts.groups ?? [],
    chips: scoped ? (facts.chips ?? []).filter(chip => related(chip.facet ?? chip.text)) : facts.chips ?? [],
    sort: !scoped || conditions.some(condition => condition.kind === 'sort') ? facts.sort ?? null : null,
    count: needsList ? facts.count ?? null : null, listSig: needsList || indices.length ? items?.listSig ?? null : null,
    memberKeys: scoped ? indices.map(({ index }) => items?.memberKeys?.[index] ?? null) : (items?.memberKeys ?? []).slice(0, 6).map(key => String(key).replace(/\d/gu, '#')),
    // Keys may intentionally ignore a changed price: include readable records.
    records: scoped ? indices.map(({ row }) => row) : (items?.items ?? []).slice(0, 6), countItems: needsList ? items?.count ?? null : null };
  const text = JSON.stringify(clean(evidence));
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) hash = Math.imul(hash ^ text.charCodeAt(i), 0x01000193) >>> 0;
  return `tl1:${hash.toString(16)}`;
}

export { taskFieldRole } from './task-fields.mjs';

function taskLookInDocumentSource(input = {}) {
  const refTools = __APC_TASK_REF_TOOLS__;
  const rereadItems = __APC_TASK_ITEMS__;
  const engine = globalThis.__apcAriaEngine;
  if (!engine?.roleUtils) return { complete: false, settled: false, missing: 'engine' };
  const roles = engine.roleUtils;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const contains = __APC_CONTAINS_TASK_VALUE__;
  const offsetsOf = __APC_TASK_VALUE_OFFSETS__;
  const digestOf = __APC_TASK_DIGEST__;
  const fieldRole = __APC_TASK_FIELD_ROLE__;
  const propertyName = __APC_TASK_DETAIL_NAME__;
  const wallRules = __APC_TASK_WALL_RULES__;
  const wallChallenge = new RegExp(wallRules.challengeSource, wallRules.flags);
  const wallBlock = new RegExp(wallRules.blockSource, wallRules.flags);
  const wallDemand = new RegExp(wallRules.demandSource, wallRules.flags);
  const dateMentions = __APC_DATE_MENTIONS__;
  const weekdayOf = day => new Date(Date.UTC(day.y, day.m - 1, day.d)).getUTCDay();
  const dayEvidence = __APC_DAY_EVIDENCE__;
  const dateFormatOf = __APC_DATE_FORMAT__;
  const started = performance.now();
  const budget = Math.max(0, Math.min(4000, Number.isFinite(input.budgetMs) ? input.budgetMs : 4000));
  let complete = true;
  const incompleteReasons = new Set();
  const late = () => { if (performance.now() - started >= budget) { complete = false; incompleteReasons.add('page_deadline'); } return !complete; };
  const norm = value => String(value ?? '').normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const safe = value => norm(secret.redactLabelled(String(value ?? '')));
  const textBudget = { until: Date.now() + budget, visits: 100000, styles: 80000 };
  const wordCache = new Map();
  const words = element => {
    if (!wordCache.has(element)) wordCache.set(element, norm(secret.redact(element, { rendered: shown(element), separate: true, budget: textBudget })));
    if (textBudget.visits <= 0 || textBudget.styles <= 0 || Date.now() >= textBudget.until) { complete = false; incompleteReasons.add('text_read_budget'); }
    return wordCache.get(element);
  };
  const up = element => element?.parentElement ?? element?.getRootNode?.()?.host ?? null;
  let ancestry = new Map();
  const inAncestor = (element, selector) => {
    let memo = ancestry.get(selector);
    if (!memo) { memo = new WeakMap(); ancestry.set(selector, memo); }
    const trail = [];
    let match = null;
    for (let at = element; at; at = up(at)) {
      if (memo.has(at)) { match = memo.get(at); break; }
      trail.push(at);
      if (at.matches?.(selector)) { match = at; break; }
    }
    for (const at of trail) memo.set(at, match);
    return match;
  };
  let styles = new WeakMap(), presentations = new WeakMap(), visibilities = new WeakMap();
  const resetPresentation = () => { styles = new WeakMap(); presentations = new WeakMap(); visibilities = new WeakMap(); ancestry = new Map(); };
  const styleOf = element => {
    if (!styles.has(element)) {
      const style = getComputedStyle(element);
      // Snapshot only the presentation properties this reader uses. Native
      // CSSStyleDeclaration objects can be live; never retain one as evidence.
      styles.set(element, { display: style.display, visibility: style.visibility, opacity: style.opacity,
        textDecorationLine: style.textDecorationLine, textDecoration: style.textDecoration });
    }
    return styles.get(element);
  };
  const presented = element => {
    const trail = [];
    let visible = true;
    for (let at = element; at; at = up(at)) {
      if (presentations.has(at)) { visible = presentations.get(at); break; }
      trail.push(at);
      if (at.hidden || at.getAttribute('aria-hidden') === 'true') { visible = false; break; }
      const style = styleOf(at);
      if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse' || style.opacity === '0') { visible = false; break; }
    }
    for (const at of trail) presentations.set(at, visible);
    return visible;
  };
  const shown = element => {
    if (!element) return false;
    if (!visibilities.has(element)) visibilities.set(element, element.getClientRects().length > 0 && presented(element)
      && (typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true, opacityProperty: true })));
    return visibilities.get(element);
  };
  const boxOf = element => { const box = element.getBoundingClientRect(); return { x: box.x, y: box.y, width: box.width, height: box.height }; };
  // A span's boundary is not a value boundary: "$10" + ".99" and
  // "Red" + "uced" remain one value. Read only a block's own inline runs,
  // leaving its child blocks to their own occurrences. This also keeps an
  // earlier partial price from borrowing a later exact price in the block.
  const inline = element => /^(?:inline(?:-.+)?|contents)$/u.test(styleOf(element).display);
  let answerVisits = 0, answerChars = 0;
  const inlineWords = (root, visible) => {
    for (let ancestor = root; ancestor; ancestor = up(ancestor)) {
      if (secret.explicit(ancestor) || secret.classify(ancestor) || secret.protectedField(ancestor)) return '\u0000';
    }
    const visit = (element, depth = 0) => {
      if (++answerVisits > 60000 || depth > 60 || late()) { complete = false; incompleteReasons.add('answer_read_budget'); return '\u0000'; }
      if (secret.explicit(element) || secret.classify(element) || secret.protectedField(element)) return '\u0000';
      // A host's inline shadow text belongs to its surrounding inline run.
      // Block descendants are still visited separately by the root walker.
      const container = element.shadowRoot ?? element;
      const children = [...container.children].filter(child => !visible || shown(child) || styleOf(child).display === 'contents' && presented(child));
      const apart = children.length >= 2 && children.every(child => styleOf(child).display === 'inline-block')
        && ![...container.childNodes].some(child => child.nodeType === 3 && child.data.slice(0, 200000).trim());
      let out = '', previous = '', spaced = false;
      for (const child of container.childNodes) {
        if (child.nodeType === 3) {
          const remaining = Math.max(0, 2_000_000 - answerChars);
          const piece = child.data.slice(0, remaining);
          answerChars += piece.length;
          out += piece; spaced ||= /\s/u.test(piece);
          if (piece.length < child.data.length) { complete = false; incompleteReasons.add('answer_text_cap'); return `${out}\u0000`; }
          continue;
        }
        if (child.nodeType !== 1 || /^(?:script|style|noscript|template)$/u.test(child.localName)) continue;
        const display = styleOf(child).display;
        if (visible && !(display === 'contents' ? presented(child) : shown(child))) continue;
        if (!inline(child) || child.localName === 'br') { out += '\u0000'; previous = ''; spaced = false; continue; }
        const text = visit(child, depth + 1);
        if (apart && display === 'inline-block') {
          const before = norm(previous), after = norm(text), meet = `${before.slice(-1)}${after.slice(0, 1)}`;
          const cells = /(?:^|\s)(?:gridcell|cell|columnheader|rowheader)(?:\s|$)/u
            .test(`${child.previousElementSibling?.getAttribute('role') ?? ''} ${child.getAttribute('role') ?? ''}`);
          if (!spaced && before && after && (cells || before.length >= 2 && after.length >= 2
            && /^[\p{L}\p{N}]{2}$/u.test(meet) && !/^\p{N}{2}$/u.test(meet))) out += ' ';
          previous = text; spaced = false;
        }
        out += text;
      }
      return out;
    };
    return safe(visit(root));
  };
  const paths = new Map();
  const pathOf = element => {
    if (!element) return null;
    if (paths.has(element)) return paths.get(element);
    const parent = element.parentNode;
    const host = up(element);
    const tag = CSS.escape(element.localName);
    const ordinal = [...(parent?.children ?? [])].filter(child => child.localName === element.localName).indexOf(element) + 1;
    const path = host ? `${pathOf(host)} > ${tag}:nth-of-type(${ordinal})` : tag;
    paths.set(element, path); return path;
  };
  const nameOf = element => safe(roles.getElementAccessibleNameText?.(element, false)
    ?? roles.getElementAccessibleName?.(element, false)?.text ?? element.getAttribute('aria-label') ?? '').slice(0, 200);
  const panel = element => inAncestor(element, 'dialog,[role="dialog"],[aria-modal="true"],[role="listbox"],fieldset,details');
  const nav = element => inAncestor(element, 'nav,header,footer,aside,[role="navigation"],[role="banner"],[role="contentinfo"],[role="complementary"]');
  const queryInUrl = value => {
    if (!norm(value)) return false;
    try { return [...new URL(location.href).searchParams.values()].some(part => norm(part).toLowerCase() === norm(value).toLowerCase()); }
    catch { return false; }
  };
  const facetFacts = input.facets?.facts ?? input.facets ?? {};
  const facetPaths = new Set([...(facetFacts.groups ?? []).flatMap(group => [group, ...(group.options ?? [])]),
    ...(facetFacts.chips ?? [])].map(entry => input.facets?.paths?.[entry.at]).filter(Boolean));
  const thresholdLabel = text => /^(?:under|over|up to|less than|more than|at least|at most)\s+[$€£¥]?\s*\d[\d,.]*(?:\s*(?:and (?:under|over)|or (?:less|more)))?\s*$/iu.test(norm(text));
  const rangeLabel = text => /^[$€£¥]\s*\d[\d,.]*\s*[-–—]\s*[$€£¥]?\s*\d[\d,.]*$/u.test(norm(text));
  const excludedLabel = (element, text) => {
    // Preserve labelled data such as Price: $20. Filter thresholds and promo
    // copy are not facts about the answer, even in an otherwise plain div.
    for (let at = element; at; at = up(at)) if (facetPaths.has(pathOf(at))) return 'facet';
    if (thresholdLabel(text)) return 'facet';
    if (rangeLabel(text)) {
      const siblings = [...(up(element)?.children ?? [])].filter(shown);
      if (siblings.length >= 2 && siblings.every(sibling => thresholdLabel(words(sibling)) || rangeLabel(words(sibling)))) return 'facet';
    }
    if (/^(?:(?:save|saving|savings|discount|coupon)\s*:?\s*(?:\d+(?:\.\d+)?\s*%|[$€£¥]\s*\d)|(?:sponsored|promoted|advertisement|ad)(?:\s|[·:—–-]|$))/iu.test(norm(text))) return 'promo';
    return null;
  };
  const controls = [], fields = [], summary = [], details = [], actions = [], answers = (input.answers ?? []).slice(0, 12)
    .map(value => ({ value: String(value), complete: true, occurrences: [] }));
  const viewport = { x: scrollX, y: scrollY, width: innerWidth, height: innerHeight };
  let busy = null, blocking = null, search = null, heading = null, wall = null;
  const countRoles = new Set(['adults', 'children', 'infants', 'rooms', 'guests', 'passengers', 'seats', 'tickets', 'bedrooms', 'quantity']);
  const countValue = (value, role) => {
    const text = norm(value).toLowerCase();
    const number = /^\d+$/u.test(text) ? Number(text) : /^(\d+)\s+(?:adults?|children|child|kids?|infants?|babies|baby|rooms?|people|guests?|passengers?|travellers?|travelers?|seats?|tickets?|bedrooms?|units?|copies)$/u.exec(text)?.[1];
    return countRoles.has(role) && number != null ? Number(number) : value;
  };
  // A property is bound by an explicit same-section label, never its shape.
  const propertyPair = (element, allowPanel = false) => {
    if (!shown(element) || element.matches('html,body') || !allowPanel && panel(element) || nav(element) || inAncestor(element, 'form')) return null;
    let label = '', value = '';
    const inlineChildren = [...element.children].every(child => inline(child));
    if (!inlineChildren && element.localName !== 'dd' && !element.hasAttribute('aria-label')
      && !element.previousElementSibling?.matches('h2,h3,h4,h5,h6,[role=heading]')) return null;
    const direct = words(element);
    if (direct.length > 600) return null;
    const pair = /^([^:]{1,60}):\s*(\S[\s\S]*)$/u.exec(direct);
    if (pair && inlineChildren && !element.querySelector('h1,h2,h3,h4,[role=heading],input,select,button')) { label = pair[1]; value = pair[2]; }
    if (element.localName === 'dd' && element.previousElementSibling?.localName === 'dt' && shown(element.previousElementSibling)) {
      label = words(element.previousElementSibling); value = direct;
    }
    if (!label && element.hasAttribute('aria-label') && direct) { label = nameOf(element); value = direct; }
    if (!label && element.previousElementSibling?.matches('h2,h3,h4,h5,h6,[role=heading]')
      && shown(element.previousElementSibling)) { label = words(element.previousElementSibling); value = direct; }
    if (!label || !value || value.includes('[masked]') || label.includes('[masked]')) return null;
    return { label: propertyName(label), rawLabel: norm(label), value: norm(value) };
  };
  // Stability follows task evidence, not unrelated advertising or timers.
  // Re-read uncached inline runs and live IDL state on both sides of the walk.
  const stabilityScope = { conditions: input.conditions ?? [], answers: input.answers ?? [], controlNames: input.relevantControlNames ?? [], memberIndices: [] };
  const stabilityMembers = [];
  for (const path of input.items?.listAt?.paths ?? (input.items?.listAt?.path ? [input.items.listAt.path] : [])) {
    let holder = document.body;
    for (const index of path) holder = holder?.children?.[index];
    for (const element of holder?.children ?? []) {
      if (element.localName !== String(input.items.listAt.tag).toLowerCase() || !shown(element)) continue;
      const cls = input.items.listAt.cls;
      if (cls && !String(element.className).split(/\s+/u).includes(cls)) continue;
      if (stabilityMembers.length < 12) stabilityMembers.push(element);
    }
  }
  const scoped = stabilityScope.conditions.length > 0 || stabilityScope.answers.length > 0;
  const scopeNames = [...stabilityScope.conditions.flatMap(condition => [condition.name, condition.role]), ...stabilityScope.controlNames].map(value => norm(value).toLowerCase()).filter(Boolean);
  const scopeTerms = [...stabilityScope.answers, ...stabilityScope.conditions.flatMap(condition =>
    [condition.words, typeof condition.want === 'string' ? condition.want : null, condition.target])].filter(Boolean);
  const relevantName = label => !scoped || scopeNames.some(name => {
    const value = norm(label).toLowerCase();
    return value && (value.includes(name) || name.includes(value) || fieldRole(value) === name || propertyName(value) === name);
  });
  const relevantText = text => !scoped || scopeTerms.some(value => contains(text, value)
    || contains(text.replace(/s\b/giu, ''), String(value).replace(/s\b/giu, '')))
    || relevantName(text.split(':')[0]);
  let presentationSummaries = 0, evidenceSummaries = 0;
  const addSummary = row => {
    // These records also corroborate and contradict live fields. Keep every
    // role-bound value and task-relevant heading after the cosmetic quota;
    // dropping one could turn a visible contradiction into a held condition.
    const evidence = row.role && row.value != null || row.resultsHeading
      || scoped && relevantText(row.words);
    if (evidence) {
      if (evidenceSummaries >= 2000) { complete = false; incompleteReasons.add('summary_evidence_cap'); return; }
      evidenceSummaries++;
    } else {
      if (presentationSummaries >= 40) return;
      presentationSummaries++;
    }
    summary.push(row);
  };
  const relevantBusy = (element, text = '', label = '') => {
    if (!scoped || element.matches('html,body,main,[role="main"]')) return true;
    // Main/result loading remains a veto. Navigation, advertisements and
    // carousels only contribute busy state when their own evidence is wanted.
    const peripheral = nav(element) || inAncestor(element, '[aria-roledescription="carousel"]');
    return !peripheral || relevantText(text) || relevantName(label);
  };
  const surfaceDigest = () => {
    // Each stability snapshot is independent of both the preceding snapshot
    // and the evidence walk. Live control IDL state is never cached here.
    resetPresentation();
    let hash = 0x811c9dc5, scopedHash = 0x811c9dc5, visits = 0, chars = 0, okay = true;
    const progress = new Map();
    const feed = (value, relevant) => {
      const text = String(value ?? ''); chars += text.length;
      // Serialized paths and attribute slots are stability input, not page
      // text or output. Ordinary large tables can exceed two million bytes
      // before the existing node bound; retain an independent finite cap.
      if (chars > 8_000_000) { incompleteReasons.add('surface_character_cap'); okay = false; return; }
      if (late()) { okay = false; return; }
      for (let index = 0; index < text.length; index++) {
        hash = Math.imul(hash ^ text.charCodeAt(index), 0x01000193) >>> 0;
        if (relevant) scopedHash = Math.imul(scopedHash ^ text.charCodeAt(index), 0x01000193) >>> 0;
      }
      hash = Math.imul(hash ^ 0, 0x01000193) >>> 0;
      if (relevant) scopedHash = Math.imul(scopedHash ^ 0, 0x01000193) >>> 0;
    };
    const digestRoots = [document];
    answerVisits = 0; answerChars = 0;
    for (let rootIndex = 0; rootIndex < digestRoots.length && okay && !late(); rootIndex++) {
      const walker = document.createTreeWalker(digestRoots[rootIndex], NodeFilter.SHOW_ELEMENT);
      for (let element = walker.nextNode(); element && okay && !late(); element = walker.nextNode()) {
        if (++visits > 60000) { incompleteReasons.add('surface_node_cap'); okay = false; break; }
        if (element.shadowRoot) { if (digestRoots.length < 200) digestRoots.push(element.shadowRoot); else { incompleteReasons.add('surface_shadow_root_cap'); okay = false; break; } }
        if (/^(?:script|style|noscript|template)$/u.test(element.localName)) continue;
        let privateElement = false;
        for (let at = element; at; at = up(at)) if (secret.explicit(at) || secret.classify(at) || secret.protectedField(at)) { privateElement = true; break; }
        if (privateElement) continue;
        const progressValue = element.getAttribute('role') === 'progressbar'
          ? JSON.stringify([element.getAttribute('aria-valuenow'), element.getAttribute('aria-valuetext')]) : null;
        const visible = shown(element);
        const text = !inline(element) && (element.shadowRoot ?? element).childNodes.length ? inlineWords(element, visible) : '';
        const control = element.matches('input,select,option,textarea,button,[aria-checked],[aria-selected],[aria-pressed],[aria-valuenow]');
        const label = control ? safe([element.getAttribute('aria-label'), element.name, text, nameOf(element)].filter(Boolean).join(' ')) : '';
        const answerBearing = stabilityScope.answers.some(value => contains(text, value));
        const identityHeading = scoped && element.matches('h1,[role="heading"][aria-level="1"]')
          && !nav(element) && !panel(element) && !!inAncestor(element, 'main,[role="main"]');
        const relevant = relevantText(text) || control && relevantName(label) || identityHeading;
        if (answerBearing) {
          const owner = stabilityMembers.findIndex(member => {
            for (let at = element; at; at = up(at)) if (at === member) return true;
            return false;
          });
          if (owner >= 0 && !stabilityScope.memberIndices.includes(owner)) stabilityScope.memberIndices.push(owner);
        }
        if (progressValue !== null && relevantBusy(element, text, label)) progress.set(element, progressValue);
        let answerHit = null;
        if (visible && answerBearing) {
          const box = boxOf(element);
          const inView = box.width > 0 && box.height > 0 && box.x < innerWidth && box.y < innerHeight && box.x + box.width > 0 && box.y + box.height > 0;
          if (inView) {
            const hit = document.elementFromPoint(Math.max(0, Math.min(innerWidth - 1, box.x + box.width / 2)), Math.max(0, Math.min(innerHeight - 1, box.y + box.height / 2)));
            answerHit = [pathOf(hit), Boolean(hit && (hit === element || element.contains(hit)))];
          }
        }
        // Path, visibility and full matched run preserve duplicate/hidden and
        // same-member evidence; no occurrence quota is applied to this digest.
        feed(JSON.stringify([pathOf(element), visible, text, element.localName, element.getAttribute('role'),
          ...['aria-label', 'aria-labelledby', 'aria-describedby', 'aria-checked', 'aria-selected', 'aria-pressed', 'aria-expanded',
            'aria-valuenow', 'aria-valuetext', 'aria-busy', 'aria-current', 'placeholder', 'name', 'type'].map(name => safe(element.getAttribute(name))),
          element.matches('input,select,textarea') ? safe(element.value) : null,
          element.localName === 'input' ? element.checked === true : null,
          element.localName === 'option' ? element.selected === true : null,
          element.matches('dialog,details') ? element.open === true : null]), relevant);
        // Occlusion belongs only to answer stability, never the unscoped
        // lineage digest (whose noteAct read has no answer input).
        if (answerHit) {
          const hitText = JSON.stringify(answerHit);
          for (let index = 0; index < hitText.length; index++) scopedHash = Math.imul(scopedHash ^ hitText.charCodeAt(index), 0x01000193) >>> 0;
        }
      }
    }
    answerVisits = 0; answerChars = 0;
    return { hash: hash.toString(16), scopedHash: scopedHash.toString(16), complete: okay && !late(), progress };
  };
  const surfaceBefore = surfaceDigest();
  resetPresentation();
  let digest = null, baselineDigest = null, freshItems = null, freshFacets = null, digestComplete = input.frameOnly === true;
  if (!input.frameOnly && !late()) {
    baselineDigest = digestOf(input.facets, input.items, stabilityScope);
    const rereadFacets = __APC_TASK_FACETS__;
    freshFacets = rereadFacets({ looks: true, budgetMs: Math.min(800, Math.max(0, budget - (performance.now() - started))) });
    if (!late()) {
      freshItems = rereadItems({ ...(input.hints?.extract?.spec?.what ? { what: input.hints.extract.spec.what } : {}), keys: true, hrefsOf: true, links: true, limit: 12, budget: 12000, looks: true });
      digest = digestOf(freshFacets, freshItems, stabilityScope);
      if (freshFacets?.complete !== true) incompleteReasons.add('facets_reread_incomplete');
      if (freshItems?.complete !== true) incompleteReasons.add('items_reread_incomplete');
      digestComplete = freshFacets?.complete === true && freshItems?.complete === true && !late();
    }
  }
  if (!input.frameOnly && !late()) {
    const readLayers = __APC_TASK_LAYERS__;
    const layers = readLayers({ budgetMs: Math.max(0, Math.min(50, budget - (performance.now() - started))) });
    if (layers?.complete !== true) { complete = false; incompleteReasons.add('overlay_read_incomplete'); }
    const layer = layers?.overlays?.find(entry => entry.modal || entry.kind === 'adblock')
      ?? (layers?.locked ? layers?.overlays?.[0] : null);
    if (layer) blocking = { kind: layer.kind, box: layer.box ? { x: layer.box.left + scrollX, y: layer.box.top + scrollY,
      width: layer.box.right - layer.box.left, height: layer.box.bottom - layer.box.top } : null,
    closable: Boolean(layer.close), words: layer.name ?? '' };
    else if (layers?.locked) blocking = { kind: 'locked', box: null, closable: false };
  }
  const refs = input.answers?.length ? refTools(rereadItems) : null;
  const hintedTitles = new Set((input.hints?.extract?.titles ?? []).map(value => norm(value).toLowerCase()));
  // When extract returned only a requested price/spec column, reapply its
  // structural selection now to recover titles. Old keys are never reused.
  if (input.hints?.extract?.spec && hintedTitles.size === 0 && !late()) {
    const spec = input.hints.extract.spec;
    const selected = rereadItems({ ...spec, fields: ['title', 'name'], keys: false,
      limit: Math.max(1, Math.min(12, Number.isSafeInteger(spec.limit) ? spec.limit : 12)), budget: 12000 });
    if (selected?.complete === true) {
      for (const item of selected.items ?? []) if (item.title) hintedTitles.add(norm(item.title).toLowerCase());
      const column = (selected.columns ?? []).findIndex(name => /^(?:title|name)$/iu.test(String(name)));
      if (column >= 0) for (const row of selected.rows ?? []) if (row[column]) hintedTitles.add(norm(row[column]).toLowerCase());
    }
  }
  // Keep the current figure, not extract's first price substring. Strike style
  // and old/unit-price qualifiers belong to individual figures, not the card.
  const currentPriceOf = element => {
    for (let at = element; at; at = up(at)) {
      if (secret.explicit(at) || secret.classify(at) || secret.protectedField(at)) return null;
    }
    const price = new RegExp(__APC_TASK_PRICE_PATTERN__, 'giu');
    const priceNumber = __APC_TASK_PRICE_NUMBER__;
    let visits = 0, chars = 0, readable = true;
    const visit = (node, depth = 0) => {
      if (++visits > 1000 || depth > 60 || late()) { readable = false; return ''; }
      if (node.nodeType === 3) {
        chars += node.data.length;
        if (chars > 200000) { readable = false; return ''; }
        return node.data;
      }
      if (node.nodeType !== 1 || /^(?:script|style|noscript|template)$/u.test(node.localName)) return '';
      if (!presented(node)) return '';
      if (secret.explicit(node) || secret.classify(node) || secret.protectedField(node)) return '\u0000';
      const style = styleOf(node);
      if (/^(?:s|del|strike)$/u.test(node.localName) || /line-through/u.test(`${style.textDecorationLine ?? ''} ${style.textDecoration ?? ''}`)) return '\u0000';
      const text = [...(node.shadowRoot ?? node).childNodes].map(child => visit(child, depth + 1)).join('');
      return /^(?:inline(?:-.+)?|contents)$/u.test(style.display) ? text : ` ${text} `;
    };
    const text = safe(visit(element));
    if (!readable) return null;
    const matches = [...text.matchAll(price)];
    const current = [];
    for (const match of matches) {
      const before = text.slice(Math.max(0, match.index - 50), match.index);
      const after = text.slice(match.index + match[0].length, match.index + match[0].length + 30);
      if (priceNumber(match[0]) === null) continue;
      if (/\b(?:list(?:\s+price)?|was|original(?:ly|\s+price)?|regular(?:\s+price)?|retail(?:\s+price)?|msrp|rrp|save|saving|savings|discount)\s*:?\s*$/iu.test(before)
        || /^\s*(?:\/|per\s+)\s*(?:[\p{L}]|\d)/iu.test(after)) continue;
      if (/\b(?:from|starting(?:\s+(?:at|from))?|as low as|up to|around|approximately)\s*[:~]?\s*$/iu.test(before)
        || /^\s*(?:[-–—]\s*(?:[$€£¥₹₩]|USD|EUR|GBP|CAD|AUD)?\s*\d|(?:and up|or more)\b|\+)/iu.test(after)) return null;
      current.push(norm(match[0]));
    }
    return current.length === 1 ? current[0] : null;
  };
  const members = [];
  for (const path of input.items?.listAt?.paths ?? (input.items?.listAt?.path ? [input.items.listAt.path] : [])) {
    let holder = document.body;
    for (const index of path) holder = holder?.children?.[index];
    if (!holder) continue;
    for (const element of holder.children) {
      if (element.localName !== String(input.items.listAt.tag).toLowerCase() || !shown(element)) continue;
      const cls = input.items.listAt.cls;
      if (cls && !String(element.className).split(/\s+/u).includes(cls)) continue;
      const index = members.length;
      if (members.length >= 12) break;
      const currentPrice = currentPriceOf(element);
      members.push({ element, key: input.items.memberKeys?.[index] ?? null, index, priceComparable: currentPrice !== null, currentPrice,
        sponsored: [...element.querySelectorAll('span,small,p,[aria-label]')].some(mark => shown(mark)
          && /^(sponsored|promoted|advertisement|ad)$/iu.test(words(mark) || mark.getAttribute('aria-label') || '')) });
    }
  }
  const regionPathOf = element => {
    const steps = [];
    for (let at = element; at && at !== document.documentElement && steps.length < 64;) {
      if (at.parentElement) { const parent = at.parentElement; steps.push([...parent.children].indexOf(at)); at = parent; }
      else { const root = at.parentNode; if (!root?.host) return null; steps.push(`s${[...root.children].indexOf(at)}`); at = root.host; }
    }
    return steps.reverse().join('/');
  };
  const memberOf = element => members.find(member => {
    for (let at = element; at; at = up(at)) if (at === member.element) return true;
    return false;
  });
  const roots = [document];
  const headedRegions = new Map();
  let visited = 0;
  roles.beginAriaCaches?.();
  try {
    for (let rootIndex = 0; rootIndex < roots.length && !late(); rootIndex += 1) {
      const walker = document.createTreeWalker(roots[rootIndex], NodeFilter.SHOW_ELEMENT);
      for (let element = walker.nextNode(); element && !late(); element = walker.nextNode()) {
        if (++visited > 60000) { complete = false; incompleteReasons.add('element_cap'); break; }
        if (element.shadowRoot) { if (roots.length < 200) roots.push(element.shadowRoot); else complete = false; }
        if (/^(script|style|noscript|template)$/u.test(element.localName)) continue;
        const visible = shown(element);
        if (visible && element.matches('h2,h3,h4,h5,h6,[role="heading"]')
          && !element.matches('h1,[aria-level="1"]') && inAncestor(element, 'main,[role="main"]')
          && !nav(element) && !panel(element)) {
          const region = up(element);
          if (region && !region.matches('main,[role="main"]')) headedRegions.set(region, up(region));
        }
        const role = roles.getAriaRole(element) ?? '';
        const native = element.localName === 'input' && ['checkbox', 'radio'].includes(element.type);
        const control = element.matches('input,select,option,textarea,button,[role],[aria-pressed],[aria-checked],[aria-selected]');
        if (control) {
          const label = nameOf(element);
          if (secret.protectedField(element, label) || secret.classify(element)) continue;
          const states = {};
          if (roles.kAriaCheckedRoles?.includes(role)) states.checked = native || element.hasAttribute('aria-checked') ? roles.getAriaChecked(element) : null;
          if (roles.kAriaSelectedRoles?.includes(role)) states.selected = element.localName === 'option' || element.hasAttribute('aria-selected') ? roles.getAriaSelected(element) : null;
          if (roles.kAriaPressedRoles?.includes(role)) states.pressed = element.hasAttribute('aria-pressed') ? roles.getAriaPressed(element) : null;
          const aria = ['aria-checked', 'aria-selected', 'aria-pressed', 'aria-valuenow', 'aria-valuetext'].some(name => element.hasAttribute(name));
          const boundRole = fieldRole(label);
          const value = safe(element.value || element.getAttribute('aria-valuetext') || element.getAttribute('aria-valuenow')
            || (boundRole && role === 'button' ? label : '')).slice(0, 200);
          const path = pathOf(element);
          controls.push({ id: path, path, name: label, kind: role, value, visible, states, ...states,
            stateFrom: native || ['select', 'option', 'input', 'textarea'].includes(element.localName)
              || element.localName === 'button' && countRoles.has(boundRole) && typeof countValue(value, boundRole) === 'number' ? 'native' : aria ? 'aria' : 'stateless',
            inDialog: Boolean(inAncestor(element, 'dialog,[role="dialog"],[aria-modal="true"]')), words: label });
          if (boundRole && visible) {
            const format = dateFormatOf(`${label} ${element.getAttribute('placeholder') ?? ''}`);
            const order = format?.order.join('') ?? null;
            const dates = (input.conditions ?? []).filter(condition => condition.kind === 'date').map(condition => {
              const iso = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(String(condition.want ?? ''));
              return iso ? { id: condition.id, want: condition.want, evidence: dayEvidence(value, { y: +iso[1], m: +iso[2], d: +iso[3] }, { order }) } : null;
            }).filter(Boolean);
            fields.push({ id: path, role: boundRole, label, value: countValue(value, boundRole), visible,
              stateFrom: controls.at(-1).stateFrom, controlNames: [element.name].filter(Boolean),
              formId: pathOf(inAncestor(element, 'form')), inForm: Boolean(inAncestor(element, 'form')),
              inPanel: Boolean(panel(element)), inDialog: Boolean(inAncestor(element, 'dialog,[role=dialog],[aria-modal=true]')),
              dateOrder: order,
              ...(dates.length ? { dates, dayLevel: dates.find(date => date.evidence)?.evidence?.level ?? null } : {}),
              ...(role === 'combobox' ? { combobox: { expanded: roles.getAriaExpanded(element) ?? null, chosen: null } } : {}) });
          }
          if (visible && (role === 'searchbox' || element.type === 'search')) search = { words: value, visible: true, inUrl: queryInUrl(value) };
        }
        if (visible && !memberOf(element) && (element.matches('h1') || ['heading', 'status', 'alert', 'dialog'].includes(role))) {
          // Reuse the engine's one wall vocabulary. A heading on a short
          // replacement page or a self-contained status/dialog is a structural
          // wall candidate; ordinary article mentions are not scanned.
          const local = ['status', 'alert', 'dialog'].includes(role);
          const root = local ? element : document.body;
          const message = words(root);
          const applicationForm = [...root.querySelectorAll('form[action],textarea,input[type="text"]')].some(shown);
          if (!applicationForm && message.length > 0 && message.length < wallRules.maxChars) {
            const scanned = message.slice(0, wallRules.scanChars);
            const kind = wallChallenge.test(scanned) ? 'challenge' : wallBlock.test(scanned) ? 'block' : null;
            if (kind) wall ??= { id: pathOf(element), kind, demand: kind === 'challenge' && wallDemand.test(scanned), words: message.slice(0, 600) };
          }
        }
        if (visible && !panel(element) && (element.localName === 'nav' || role === 'navigation') && /\bbreadcrumbs?\b/iu.test(nameOf(element))) {
          // Summary output is bounded independently from the evidence walk.
          const box = boxOf(element);
          addSummary({ id: pathOf(element), words: words(element), visible: true, inForm: false, inPanel: false, breadcrumb: true,
            box: { ...box, x: box.x + scrollX, y: box.y + scrollY } });
        }
        if (visible && (element.getAttribute('aria-busy') === 'true'
          || (['status', 'alert'].includes(role) && /\b(loading|searching|please wait|updating|processing)\b/iu.test(words(element)))
          || (element.children.length === 0
            && (element.shadowRoot || element.matches('canvas,slot,input,textarea,select')
              || /\b(?:loading|searching|updating|processing)\b/iu.test([element.textContent, element.getAttribute('aria-label'), element.getAttribute('alt'), element.getAttribute('title')].join(' ')))
            && /^(?:loading|searching|updating|processing)(?:\s+(?:results|products|items|data))?(?:\s*[,;:]?\s*please wait)?[.!…\s]*$/iu.test(words(element))))) {
          if (relevantBusy(element, words(element), nameOf(element))) busy ??= { words: words(element).slice(0, 200) || 'busy', id: pathOf(element) };
        }
        if (visible && (element.getAttribute('aria-modal') === 'true' || element.localName === 'dialog' && element.open)) {
          blocking ??= { kind: 'dialog', box: { ...boxOf(element), x: boxOf(element).x + scrollX, y: boxOf(element).y + scrollY }, closable: [...element.querySelectorAll('button,[role="button"]')]
            .some(button => shown(button) && /^(close|dismiss|cancel|×)$/iu.test(nameOf(button))), words: words(element).slice(0, 600) };
        }
        if (visible && ['dialog', 'status', 'alert'].includes(role)) {
          const confirmation = words(element);
          const supported = { 'add to cart': /\b(?:added\s+to\s+(?:your\s+|the\s+)?(?:cart|basket)|in\s+your\s+(?:cart|basket))\b/iu,
            compare: /\b(?:added\s+to\s+(?:compare|comparison)|comparison\s+(?:list|ready)|comparing)\b/iu,
            'reserve it': /\b(?:reserved|reservation\s+confirmed)\b/iu, 'book it': /\b(?:booked|booking\s+confirmed)\b/iu };
          for (const condition of input.conditions ?? []) if (condition.kind === 'act' && supported[condition.name]?.test(confirmation)) {
            const candidates = [...element.querySelectorAll('p,dd,[aria-label]')];
            if (candidates.length > 100 || confirmation.length > 2000 || actions.length >= 20) { complete = false; break; }
            const variants = candidates.map(child => propertyPair(child, true)).filter(Boolean);
            actions.push({ id: pathOf(element), name: condition.name, role, visible: true, words: confirmation, details: variants });
          }
        }
        if (visible && !panel(element) && !nav(element) && !inAncestor(element, 'form')) {
          if (element.matches('h1,[role="heading"][aria-level="1"]') && !memberOf(element)
            && inAncestor(element, 'main,[role="main"]')) heading ??= words(element);
          const pair = propertyPair(element), member = memberOf(element);
          if (pair) {
            if (details.length >= 2000) { complete = false; incompleteReasons.add('detail_evidence_cap'); }
            else details.push({ id: pathOf(element), ...pair, words: words(element), visible: true,
              sectionKey: member?.key ?? (inAncestor(element, 'main,[role=main]') ? 'main' : null), memberKey: member?.key ?? null });
          }
          if (pair || element.matches('h1,h2,h3,[role="heading"],[role="status"]')) {
            // Summary output is bounded independently from the evidence walk.
            const label = pair?.rawLabel ?? words(element), role = fieldRole(label);
            const value = pair?.value ?? (countRoles.has(role) ? words(element) : null);
            const box = boxOf(element);
            const resultsHeading = !member && element.matches('h1,h2,h3,[role="heading"]')
              && members.some(entry => entry.element.parentElement?.parentElement === element.parentElement);
            addSummary({ id: pathOf(element), words: words(element), visible: true, inForm: false, inPanel: false, resultsHeading,
              box: { ...box, x: box.x + scrollX, y: box.y + scrollY },
              ...(role && value != null ? { role, name: role, value: countValue(value, role) } : {}) });
          }
        }
        if (!answers.length || !(element.shadowRoot ?? element).childNodes.length || inline(element)) continue;
        const text = inlineWords(element, visible);
        if (!text || text.includes('[masked]')) continue;
        for (const answer of answers) {
          if (!contains(text, answer.value)) continue;
          const box = boxOf(element), member = memberOf(element);
          const excludedFrom = excludedLabel(element, text);
          // Inline descendants inherit only their closest bounded property's label.
          let binding = null;
          for (let at = !nav(element) && !panel(element) && !inAncestor(element, 'form') ? element : null, depth = 0; at && depth < 4; at = up(at), depth += 1) {
            binding = propertyPair(at);
            if (binding || at === member?.element || at.matches('main,[role=main],section,article')) break;
          }
          const detail = binding && contains(binding.value, answer.value) ? binding : null;
          const inView = visible && box.width > 0 && box.height > 0 && box.x < innerWidth && box.y < innerHeight && box.x + box.width > 0 && box.y + box.height > 0;
          const hit = inView ? document.elementFromPoint(Math.max(0, Math.min(innerWidth - 1, box.x + box.width / 2)), Math.max(0, Math.min(innerHeight - 1, box.y + box.height / 2))) : null;
          let hitIsHost = false;
          for (let at = element.getRootNode?.()?.host; at; at = at.getRootNode?.()?.host) if (at === hit) hitIsHost = true;
          const covered = hit && hit !== element && !element.contains(hit) && !hitIsHost;
          for (const match of offsetsOf(text, answer.value)) {
            // An occurrence quota truncates this value, not the page traversal.
            if (answer.occurrences.length >= 20) { answer.complete = false; break; }
            const titleColumn = (input.items?.columns ?? []).findIndex(name => /^(?:title|name)$/iu.test(String(name)));
            const memberTitle = member ? input.items?.items?.[member.index]?.title
              ?? (titleColumn >= 0 ? input.items?.rows?.[member.index]?.[titleColumn] : null) : null;
            const hinted = Boolean(memberTitle && hintedTitles.has(norm(memberTitle).toLowerCase()));
            const pageValue = text.slice(match.offset, match.offset + match.length);
            const ref = visible ? refs?.register({ element, value: pageValue, member, items: input.items,
              what: input.hints?.extract?.spec?.what,
              displayOnly: Boolean(excludedFrom || nav(element) || panel(element) || member?.sponsored) }) : null;
            const main = inAncestor(element, 'main,[role="main"]');
            const section = inAncestor(element, 'section,article') ?? main;
            const mainHeadingRegion = Boolean(main && !nav(element) && !panel(element) && !member
              && !inAncestor(element, '[aria-roledescription="carousel"],[role="complementary"]')
              && (element.matches('h1,[role="heading"][aria-level="1"]')
                || section?.querySelector('h1,[role="heading"][aria-level="1"]')));
            answer.occurrences.push({ ...(ref ? { ref } : {}), pageValue, mainHeadingRegion, hinted,
              path: pathOf(element), ...match, pageWords: text.slice(0, 600), visible,
              ...(detail ? { attribute: detail.label, label: detail.label, context: words(element.parentElement ?? element).slice(0, 600),
                sectionKey: member?.key ?? (inAncestor(element, 'main,[role=main]') ? 'main' : null) } : {}),
              ...(excludedFrom ? { excludedFromAnswer: true } : {}),
              where: !visible ? 'hidden' : nav(element) ? 'nav' : panel(element) ? 'panel' : excludedFrom ?? (member ? 'item' : 'main'),
              member: member ? { listSig: input.items?.listSig ?? null, key: member.key, index: member.index, sponsored: member.sponsored } : null,
              box: { ...box, x: box.x + scrollX, y: box.y + scrollY }, inView, hit: Boolean(hit && !covered), coveredBy: covered ? { path: pathOf(hit), words: words(hit).slice(0, 200) } : null });
          }
        }
      }
    }
  } finally { roles.endAriaCaches?.(); }
  // Heterogeneous result cards may evade extract's homogeneous list detector.
  // Sibling named regions repeating a labelled property still prove a results
  // surface. Ordinary detail sections with different properties do not.
  const siblingProperties = new Map();
  let resultsPresent = members.length > 0;
  for (const [region, parent] of headedRegions) {
    if (resultsPresent || late()) break;
    const labels = new Set();
    let count = 0;
    for (const node of region.querySelectorAll('dt,p,div,dd')) {
      if (++count > 1000 || late()) break;
      if (!shown(node)) continue;
      const label = node.localName === 'dt' ? words(node) : propertyPair(node)?.label;
      if (label) labels.add(norm(label).toLowerCase());
    }
    const peers = siblingProperties.get(parent) ?? new Map();
    for (const label of labels) {
      if (peers.has(label) && peers.get(label) !== region) resultsPresent = true;
      peers.set(label, region);
    }
    siblingProperties.set(parent, peers);
  }
  const surfaceAfter = surfaceDigest();
  for (const [element, value] of surfaceAfter.progress) {
    if (surfaceBefore.progress.has(element) && surfaceBefore.progress.get(element) !== value) {
      busy ??= { words: 'Progress changed', id: pathOf(element) };
    }
  }
  if (!surfaceBefore.complete || !surfaceAfter.complete) incompleteReasons.add('surface_read_incomplete');
  digestComplete &&= surfaceBefore.complete && surfaceAfter.complete;
  // Include every owning member seen on either side, even when extract's
  // compact text omitted the answer-bearing detail (phone, hours, etc.).
  if (!input.frameOnly) {
    baselineDigest = digestOf(input.facets, input.items, stabilityScope);
    digest = digestOf(freshFacets, freshItems, stabilityScope);
  }
  baselineDigest = digestOf({ groups: [{ facets: baselineDigest, surface: surfaceBefore.scopedHash }] }, {});
  digest = digestOf({ groups: [{ facets: digest, surface: surfaceAfter.scopedHash }] }, {});
  if (!digestComplete) incompleteReasons.add('stability_read_incomplete');
  complete = complete && !late() && digestComplete;
  for (const answer of answers) answer.complete &&= complete;
  return { complete, settled: complete && !busy && !wall && digestComplete && digest === baselineDigest,
    digest, baselineDigest, digestComplete, stabilityScope, incompleteReasons: [...incompleteReasons], surfaceDigest: surfaceAfter.hash, baselineSurfaceDigest: surfaceBefore.hash, viewport, blocking, busy, wall, controls, fields, summary, search, answers, details, actions, heading,
    title: safe(document.title ?? '').slice(0, 300), resultsPresent,
    items: { listSig: input.items?.listSig ?? null, list: members.map(member => ({ id: `item:${member.key ?? member.index}`,
      key: member.key, index: member.index, regionPath: regionPathOf(member.element), visible: shown(member.element), sponsored: member.sponsored, priceComparable: member.priceComparable, currentPrice: member.currentPrice,
      box: { ...boxOf(member.element), x: boxOf(member.element).x + scrollX, y: boxOf(member.element).y + scrollY } })) },
    ms: Math.round(performance.now() - started) };
}

const substitutions = { __APC_TASK_REF_TOOLS__: taskRefTools, __APC_CONTAINS_TASK_VALUE__: containsTaskValue, __APC_TASK_DIGEST__: taskLookDigest,
  __APC_TASK_PRICE_NUMBER__: taskPriceNumber,
  __APC_TASK_VALUE_OFFSETS__: taskValueOffsets,
  __APC_TASK_FIELD_ROLE__: taskFieldRole, __APC_TASK_DETAIL_NAME__: taskDetailName, __APC_DATE_MENTIONS__: dateMentions, __APC_DAY_EVIDENCE__: dayEvidence,
  __APC_DATE_FORMAT__: dateFormatOf, __APC_TASK_FACETS__: facetsInDocument, __APC_TASK_ITEMS__: extractInDocument,
  __APC_TASK_LAYERS__: overlaysInDocument };
let source = taskLookInDocumentSource.toString().replace('__APC_TASK_WALL_RULES__', () => JSON.stringify(wallProbeArgs()))
  .replace('__APC_TASK_PRICE_PATTERN__', () => JSON.stringify(TASK_PRICE_PATTERN));
for (const [token, fn] of Object.entries(substitutions)) source = source.replace(token, () => `(${fn})`);
export const taskLookInDocument = composeSecretPageFunction(pageFunctionOfText(`${source}`));

/** Match the acted region's BEFORE path against the prior look's member paths.
 * No post-navigation DOM resolution, text, coordinates or first-match fallback.
 * The caller must establish that both receipts belong to the same revision. */
export function taskLineageMemberInDocument({ items, target } = {}) {
  if (!items?.listSig || items.complete !== true || target?.connected !== true || typeof target.path !== 'string'
    || !/^(?:s?\d+)(?:\/s?\d+)*$/u.test(target.path)) return null;
  const matches = (items.list ?? []).filter(item => item.visible === true && item.key && typeof item.regionPath === 'string'
    && item.regionPath && (target.path === item.regionPath || target.path.startsWith(`${item.regionPath}/`)));
  if (matches.length !== 1 || matches[0].sponsored) return null;
  const { index, key, title, href, sponsored } = matches[0];
  return { index, key, title, href, sponsored: sponsored === true, listSig: items.listSig };
}
