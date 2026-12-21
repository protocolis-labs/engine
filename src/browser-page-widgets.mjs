// Widget drivers (2026-09-27): custom widgets built from elements and ARIA
// roles — tabs, pills and other rows of like controls, switches, toggles,
// listboxes, menus and comboboxes that are no text box — operated through the
// existing ops (clickPhrase, check, fill) and confirmed by the widget's own
// state. What a widget shows is read in the isolated world only (the kernel's
// reader), found again there by where it is on the screen, else by what it
// is (the very node read before, else its role, its name and its place in
// the row it stands in); acts are the driver's trusted pointer. After an act, a widget whose own state did not change —
// or that is gone without its choice showing anywhere — is `unconfirmed`,
// with what it shows: never success.
import { choiceClassXPath, composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { elementAtPath, elementFingerprint, elementPath } from './browser-page-date-picker.mjs';
import { actReceipt } from './pure/act-receipt.mjs';
import { widgetNotice, widgetNoticeSource } from './pure/widget-notice.mjs';
import { NOTICE_CANDIDATE_SELECTORS } from './browser-page-notice-selectors.mjs';
import { chooseByKeys, optionIntoListView, pickerControlReads, pickerKeyState, pickerLeftFacts, pickerListOfControl, pickerReadsValue } from './browser-page-picker.mjs'; // REL0105 PICKER

const frozen = value => Object.freeze(value);
const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();

function within(promise, ms, fallback = null) {
  let timer = null;
  const settled = Promise.resolve(promise).catch(() => fallback);
  return Promise.race([settled, new Promise(resolve => {
    timer = setTimeout(() => resolve(fallback), Math.max(1, ms));
    timer.unref?.();
  })]).finally(() => clearTimeout(timer));
}

// The same widget, by what it is: its role, its name, and — one of a row —
// its place there, counted from either end (a pager's Next keeps its place
// from the end when a Prev comes before it), in a row where one of the rest
// is still there by a word (a sibling's words edited — Basic, Basic 1 — is
// the same row; a row put in its place — Starter, Team — is not). `at`,
// `of`: its place and the row's size; `group`: the row's names ('|').
// Self-contained: serialized into page functions as is.
function sameWidgetIdentity(a, b) {
  if (!a || !b || a.role !== b.role || a.name !== b.name) return false;
  const inRow = id => Number.isInteger(id.at) && Number.isInteger(id.of);
  if (!inRow(a) && !inRow(b)) return true;
  if (!inRow(a) || !inRow(b)) return false;
  if (a.at !== b.at && a.of - a.at !== b.of - b.at) return false;
  const rest = id => `${id.group ?? ''}`.split('|').filter((_, at) => at !== id.at).flatMap(name => name.split(' ')).filter(Boolean);
  const had = new Set(rest(a));
  const now = rest(b);
  return (had.size === 0 && now.length === 0) || now.some(word => had.has(word));
}

// What a press is held to: a widget whose state can be told before it — its
// own, or, the pointer resting on it, its row's chosen one read among the
// rest — never a disclosure, and one of a row only in a row to choose in.
// Self-contained: serialized into page functions as is.
function holdsChoice(state) {
  if (!state || state.kind === 'disclosure') return false;
  if (state.kind === 'group' && state.choiceRow !== true) return false;
  if (typeof state.on === 'boolean' || state.restAlike === true) return true;
  return state.pointed === true && typeof state.stateFrom === 'string' && Array.isArray(state.chosen) && state.chosen.length > 0;
}

// The first `limit` elements under `root` matching `selector`, in document
// order, visiting at most `budget` elements: no list of every control is
// made, and a page's millionth element is never looked at. Self-contained.
function firstMatching(root, selector, limit, budget = 200_000) {
  const found = [];
  const start = root?.nodeType === 9 ? root.documentElement : root;
  let node = start ?? null;
  for (let visits = 0; node && found.length < limit && visits < budget; visits += 1) {
    if (node !== root && node.matches?.(selector)) found.push(node);
    if (node.firstElementChild) {
      node = node.firstElementChild;
      continue;
    }
    while (node && node !== start && !node.nextElementSibling) node = node.parentElement;
    node = node && node !== start ? node.nextElementSibling : null;
  }
  return found;
}

// ---------------------------------------------------------------------------
// The page side: self-contained, composed with the surface model's readers.

// The control a person sees at a point, when its name holds the words (never
// a cover over it, never another control) — or, with `find`, the node read
// before (its `mark`) where it still is, else the one control whose role,
// name and place in its row are those — with the state it holds (widget
// reader: stateOf), what it is (`id`), its mark, where it is, and for an
// option of a popup list the control that owns the list and what that one
// shows.
// `known`: the row's chosen one as the kernel's own last confirmed press
// read it, for a row whose chosen one is under the pointer or the focus now.
function widgetAtSource({ x = null, y = null, words = '', find = null, known = null }) {
  const widget = __APC_WIDGET_READ__;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const readControlText = __APC_READ_CONTROL_TEXT__;
  const pathOf = __APC_PATH_OF__;
  const sameWidget = __APC_SAME_WIDGET__;
  const firstMatching = __APC_FIRST_MATCHING__;
  const holdsChoice = __APC_HOLDS_CHOICE__;
  widget.useLooks(true);
  widget.useMask({ node: node => secret.redact(node, { rendered: false }), text: text => secret.redactLabelled(text) });
  const readText = (node, options = {}) => readControlText(node, { ...options, looks: true });
  // Every node read here is marked in this world (the page's own never sees
  // it): the same node read again after a press says so by its mark.
  const store = globalThis.__apcWidgetMarks ?? (globalThis.__apcWidgetMarks = { marks: new WeakMap(), nodes: new Map(), next: 0 });
  const markOf = node => {
    let mark = store.marks.get(node);
    if (mark === undefined) {
      store.next += 1;
      mark = `m${store.next}`;
      store.marks.set(node, mark);
      store.nodes.set(mark, new WeakRef(node));
      if (store.nodes.size > 256) store.nodes.delete(store.nodes.keys().next().value);
    }
    return mark;
  };
  const squash = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const tokens = text => `${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ').filter(Boolean);
  const roleOf = element => `${element.getAttribute('role') ?? ''}`.toLowerCase().split(/\s+/u).filter(Boolean)[0] ?? element.localName;
  const nameOf = element => {
    const root = element.getRootNode?.();
    const lent = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)
      .map(id => (root?.getElementById?.(id) ?? document.getElementById(id))?.textContent ?? '').join(' ');
    const said = [readText(element), element.getAttribute('aria-label'), element.getAttribute('title'), lent].join(' ');
    if (tokens(said).length > 0) return said;
    const raw = readControlText(element, { looks: false });
    return tokens(raw).length > 0 ? raw : `${widget.iconName(element)?.name ?? ''}`;
  };
  const identityOf = (element, state) => ({ role: roleOf(element), name: tokens(nameOf(element)).join(' '),
    at: Number.isInteger(state?.at) ? state.at : null, of: Number.isInteger(state?.of) ? state.of : null,
    group: (state?.names ?? []).map(name => tokens(name).join(' ')).join('|') });
  const controlish = element => element.matches?.(`${widget.CONTROL}, [role~="combobox"], [aria-pressed], [aria-selected], [aria-checked], [aria-expanded], [onclick]`)
    || getComputedStyle(element).cursor === 'pointer';
  const LIST = '[role~="listbox"], [role~="menu"], [role~="tree"], [role~="grid"]';
  const FIELDS = 'input:not([type="hidden"]), select, textarea, [role~="combobox"], [contenteditable="true"]';
  // What a control shows as its committed value: its own value or words, and
  // the words drawn in the box around it (a chosen chip, a single value
  // beside the box) — never a label's, a list's or anything out of sight.
  const aroundText = node => {
    let around = node.parentElement;
    for (let depth = 0; around && depth < 4; depth += 1, around = around.parentElement) {
      if ([...around.querySelectorAll(FIELDS)].some(field => field !== node && !node.contains(field))) break;
      let out = '';
      const walker = document.createTreeWalker(around, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
        acceptNode: at => {
          if (at.nodeType === 3) return NodeFilter.FILTER_ACCEPT;
          if (at.tagName === 'LABEL' || at.matches(`${LIST}, [role~="option"]`)
            || (typeof at.checkVisibility === 'function' && !at.checkVisibility({ visibilityProperty: true, opacityProperty: true }))) return NodeFilter.FILTER_REJECT;
          return NodeFilter.FILTER_SKIP;
        },
      });
      for (let at = walker.nextNode(); at && out.length < 600; at = walker.nextNode()) out += ` ${at.data}`;
      const said = squash(out);
      if (said) return said.slice(0, 200);
    }
    return '';
  };
  const ownWords = node => ('value' in node && ['INPUT', 'TEXTAREA'].includes(node.tagName) ? `${node.value ?? ''}` : readText(node));
  // The control that owns an option's popup list: one that names the list
  // (aria-controls, aria-owns, its active option), else the focused control
  // that says it opens one, else the one set right before the list.
  const ownerOf = element => {
    const list = element.closest(LIST);
    if (!list) return null;
    const id = list.id;
    if (id) {
      for (const node of firstMatching(document, '[aria-controls], [aria-owns]', 400)) {
        const named = `${node.getAttribute('aria-controls') ?? ''} ${node.getAttribute('aria-owns') ?? ''}`.split(/\s+/u);
        if (node !== list && named.includes(id)) return node;
      }
    }
    for (const node of firstMatching(document, '[aria-activedescendant]', 100)) {
      const active = document.getElementById(node.getAttribute('aria-activedescendant'));
      if (active && list.contains(active)) return node;
    }
    let focused = document.activeElement;
    for (let depth = 0; focused?.shadowRoot?.activeElement && depth < 16; depth += 1) focused = focused.shadowRoot.activeElement;
    const opener = node => node && node !== document.body && (node.matches?.('[role~="combobox"], [aria-haspopup]') || node.hasAttribute?.('aria-expanded'));
    if (opener(focused) && !list.contains(focused)) return focused;
    for (let at = list.previousElementSibling, steps = 0; at && steps < 3; at = at.previousElementSibling, steps += 1) {
      if (opener(at)) return at;
    }
    return null;
  };
  const describeAt = at => {
    const state = widget.stateOf(at);
    const id = identityOf(at, state);
    // The kernel's own last confirmed press in this row knows its chosen
    // one when that one is under the pointer or the focus now.
    if (state && known && state.restAlike === true && Array.isArray(known.chosen) && known.group === id.group) {
      state.chosen = known.chosen;
      if (state.on === null) state.on = known.chosen.includes(id.name);
    }
    const shown = squash(readText(at)).slice(0, 120);
    const popupOption = state && ['option', 'menuitemradio', 'menuitemcheckbox', 'treeitem'].includes(state.kind)
      || at.matches?.('[role~="option"], [role~="menuitemradio"], [role~="menuitemcheckbox"]');
    const owner = popupOption ? ownerOf(at) : null;
    return { found: true, path: pathOf(at), mark: markOf(at), shown, id, ...(state ?? {}),
      editable: at.isContentEditable === true || ['INPUT', 'TEXTAREA'].includes(at.tagName),
      // A row's member is held to its choice only in a row that says it is
      // one to choose in (tabs, pills, a pager…); one under the pointer, by
      // its row's chosen one.
      stateful: holdsChoice(state),
      ...(owner ? { owner: { path: pathOf(owner), shows: squash(ownWords(owner)).slice(0, 120), around: aroundText(owner) } } : {}) };
  };
  const seen = node => __APC_ELEMENT_VISIBLE__(node, { labelledNative: true });
  if (find && typeof find === 'object') {
    // The very node, where it still is and shows.
    const again = typeof find.mark === 'string' ? store.nodes.get(find.mark)?.deref() ?? null : null;
    if (again?.isConnected && seen(again)) return describeAt(again);
    const matches = [];
    for (const node of firstMatching(document, `${widget.CONTROL}, [role~="combobox"], [aria-pressed], [aria-selected], [aria-checked], [onclick]`, 3_000)) {
      if (roleOf(node) !== find.role || !seen(node)) continue;
      if (tokens(nameOf(node)).join(' ') !== find.name) continue;
      if (!sameWidget(find, identityOf(node, widget.stateOf(node)))) continue;
      matches.push(node);
      if (matches.length >= 3) break;
    }
    return matches.length === 1 ? describeAt(matches[0]) : { found: false, matches: matches.length };
  }
  const want = tokens(words);
  let hit = document.elementFromPoint(x, y);
  for (let depth = 0; hit?.shadowRoot && depth < 16; depth += 1) {
    const inner = hit.shadowRoot.elementFromPoint(x, y);
    if (!inner || inner === hit) break;
    hit = inner;
  }
  for (let at = hit, depth = 0; at && depth < 16; depth += 1) {
    if (at.nodeType === 1 && controlish(at)) {
      const have = new Set(tokens(nameOf(at)));
      if (want.length === 0 || want.every(token => have.has(token))) return describeAt(at);
    }
    at = at.parentElement ?? at.getRootNode?.()?.host ?? null;
  }
  return { found: false };
}

// K21/K21b observe only popup completion and opening. These facts never
// change the ordinary widget name, state, option or visibility readers.
function widgetEffectsSource({ path, before = null, noticeState = null }) {
  const widgetNotice = __APC_WIDGET_NOTICE__;
  const noticeKind = noticeState && widgetNotice({ op: 'kind', kind: noticeState.kind, role: noticeState.role }).kind;
  const noticeEntered = noticeKind || before?.noticeCompletion ? performance.now() : null;
  const elementAt = __APC_ELEMENT_AT__;
  const pathOf = __APC_PATH_OF__;
  const firstMatching = __APC_FIRST_MATCHING__;
  const readText = __APC_READ_CONTROL_TEXT__;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const shown = node => Boolean(node?.isConnected && __APC_ELEMENT_VISIBLE__(node));
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const store = globalThis.__apcWidgetEffects ?? (globalThis.__apcWidgetEffects = { marks: new WeakMap(), nodes: new Map(), next: 0 });
  const mark = node => {
    let id = store.marks.get(node);
    if (!id) { id = `e${++store.next}`; store.marks.set(node, id); store.nodes.set(id, new WeakRef(node));
      if (store.nodes.size > 512) store.nodes.delete(store.nodes.keys().next().value); }
    return id;
  };
  const nodeAt = id => store.nodes.get(id)?.deref() ?? null;
  const words = node => {
    if (!node) return '';
    const value = ['INPUT', 'TEXTAREA', 'SELECT'].includes(node.tagName) ? `${node.value ?? ''}`
      : readText(node, { looks: true });
    return norm(secret.redactLabelled(value)).slice(0, 200);
  };
  const layerName = node => norm(secret.redactLabelled(node.getAttribute('aria-label') || words(node))).slice(0, 120);
  const LAYER = '[role~="menu"], [role~="listbox"], [role~="dialog"], [role~="alertdialog"], dialog, [popover]';
  const CONTAINER = `${LAYER}, [role~="grid"]`;
  // Past 128 layers the page's popups are not all seen: nothing is said opened.
  const found = [...document.querySelectorAll(LAYER)].slice(0, 129);
  const layersCapped = found.length > 128;
  const layers = found.slice(0, 128).filter(shown);
  // Words for "did the trigger now show this choice": numbers, and words of
  // two or more letters cut to three (Friday/Fri, November/Nov).
  const tokens = text => new Set((`${text ?? ''}`.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [])
    .filter(word => word.length >= 2 || /^\p{N}+$/u.test(word)).map(word => /^\p{N}+$/u.test(word) ? String(Number(word)) : word.slice(0, 3)));
  let regionNodes = null;
  const regions = () => regionNodes ?? (regionNodes = [...document.querySelectorAll('[role~="status"], [role~="alert"], [aria-live]')]);
  // DEADEND23B L1: D6 sees the action notice candidates; K21 stays live-only.
  const noticeSelectors = __APC_NOTICE_SELECTORS__;
  let noticeNodes = null;
  const noticeCandidates = () => noticeNodes ?? (noticeNodes = [...document.querySelectorAll(noticeSelectors.all)]);
  const announcements = () => regions().slice(0, 64)
    .filter(node => node.getAttribute('aria-live') !== 'off' && shown(node))
    .filter(node => {
      // A playing clock or caption is not the picker's announcement.
      if (/^\d+:\d{2}\s*\/\s*\d+:\d{2}$/u.test(words(node))) return false;
      for (let at = node, depth = 0; at && depth < 5 && !['BODY', 'HTML', 'MAIN'].includes(at.tagName); at = at.parentElement, depth += 1) {
        if (at.matches('video, audio') || at.querySelector('video, audio')) return false;
      }
      return true;
    }).map(node => ({ mark: mark(node), text: words(node) })).filter(item => item.text);
  // D6 adds only marks and lengths to the existing before-look, with no
  // notice redaction before a press.
  const noticeMarks = (toasts = false) => {
    // Keep D6's live-region cap, including inactive regions, independent of
    // toast volume. Neither a new toast nor its position can hide old evidence.
    if (!toasts && regions().length > 64) return null;
    const nodes = noticeCandidates().filter(node => node.matches('[role~="status"], [role~="alert"], [aria-live]') !== toasts);
    if (nodes.length > 64) return null;
    const out = [];
    for (const node of nodes) {
      if (performance.now() - noticeEntered >= 60) return null;
      if (node.getAttribute('aria-live') === 'off') continue;
      // Include hidden, nonempty regions too: revealing old text is no new notice.
      out.push({ mark: mark(node), length: norm(node.textContent).length });
    }
    return out;
  };
  const newNotice = (baseline, toastBaseline, name, siblings) => {
    const readNotice = (id, toast = false) => {
      const node = id && nodeAt(id);
      if (!shown(node)) return null;
      const raw = norm(readText(node, { looks: true }));
      if (!raw) return null;
      if (widgetNotice({ op: 'refusal', text: raw }).refused) return false;
      // read/appeared redact from body. The region-only read must honour all
      // of that root's private ancestors, including an enclosing shadow host.
      let masked = false;
      for (let at = node; at; at = at.parentElement ?? at.getRootNode?.()?.host ?? null) {
        if (secret.explicit(at) || secret.classify(at)?.wholeValue) { masked = true; break; }
      }
      const text = masked ? '[masked]' : norm(secret.redact(node, { rendered: true }));
      if (toast && !widgetNotice({ op: 'names-choice', name, siblings, text }).namesChoice) return null;
      return performance.now() - noticeEntered < 60 && text ? Array.from(text).slice(0, 200).join('') : null;
    };
    const changed = widgetNotice({ op: 'changed', before: baseline, after: noticeMarks() });
    // A selected live notice keeps D6's verdict, including its refusal.
    if (changed.mark) return readNotice(changed.mark) || null;
    let chosenNotice = null;
    for (const entry of noticeMarks(true) ?? []) {
      const fresh = widgetNotice({ op: 'changed', before: toastBaseline, after: [entry] });
      const text = readNotice(fresh.mark, true);
      if (text === false) return null;
      chosenNotice ??= text;
    }
    return performance.now() - noticeEntered < 60 ? chosenNotice : null;
  };
  if (before) {
    const target = nodeAt(before.target);
    const earlier = new Set(before.layers ?? []);
    const box = target?.getBoundingClientRect?.() ?? before.box;
    const named = `${target?.getAttribute?.('aria-controls') ?? ''} ${target?.getAttribute?.('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
    const distance = node => {
      const other = node.getBoundingClientRect();
      return Math.hypot(Math.max(0, other.left - box.right, box.left - other.right), Math.max(0, other.top - box.bottom, box.top - other.bottom));
    };
    // A trigger that still says it is collapsed opened nothing near it.
    const collapsed = target?.getAttribute?.('aria-expanded') === 'false';
    const opened = before.layersCapped || layersCapped ? null
      : layers.find(node => !earlier.has(mark(node)) && (named.includes(node.id) || !collapsed && distance(node) <= 96));
    if (opened) return { opened: { role: opened.getAttribute('role') || opened.localName, name: layerName(opened), path: pathOf(opened) } };
    if (before.completion && !shown(target) && !shown(nodeAt(before.completion.container))) {
      const owner = nodeAt(before.completion.owner);
      const ownerShows = shown(owner) ? words(owner) : '';
      // The trigger's new words must show the pressed choice (a clock in it that ticked is no completion).
      const chosen = tokens(before.completion.name);
      const fresh = [...tokens(ownerShows)].filter(word => !tokens(before.completion.ownerShows).has(word));
      if (ownerShows && ownerShows !== before.completion.ownerShows && fresh.some(word => chosen.has(word))) return { completed: { by: 'owner', ownerShows } };
      const had = new Map((before.completion.announcements ?? []).map(item => [item.mark, item.text]));
      // Its words must change, numbers aside: "Unread messages 10" → "11" or a clock's tick is no completion.
      const plain = text => `${text ?? ''}`.toLowerCase().replace(/[^\p{L}]+/gu, ' ').trim();
      // and, as the trigger's, its new words must name the pressed choice ("Appointment set for 07:30").
      const changed = announcements().find(item => had.get(item.mark) !== item.text && plain(item.text) && plain(item.text) !== plain(had.get(item.mark))
        && [...tokens(item.text)].some(word => !tokens(had.get(item.mark)).has(word) && chosen.has(word)));
      if (changed) return { completed: { by: 'announcement', announcement: changed.text } };
    }
    if (before.noticeCompletion && !shown(target) && !shown(nodeAt(before.noticeCompletion.container))) {
      const text = newNotice(before.noticeCompletion.announcements, before.noticeCompletion.toastAnnouncements, before.noticeCompletion.name, before.noticeCompletion.siblings);
      if (text) return { notice: { text, closed: true } };
    }
    return {};
  }
  const target = elementAt(path);
  if (!target) return null;
  const containers = [];
  for (let at = target.parentElement, depth = 0; at && depth < 12 && !['BODY', 'HTML'].includes(at.tagName); at = at.parentElement, depth += 1) {
    if (at.matches(CONTAINER) && shown(at)) containers.push(at);
  }
  let completion = null;
  const choice = target.matches('input[type="checkbox"], input[type="radio"], [role~="checkbox"], [role~="radio"], [role~="switch"], [role~="option"], [role~="menuitemcheckbox"], [role~="menuitemradio"]');
  if (choice && containers.length) {
    let container = containers[0], owner = null;
    const ownerNodes = document.querySelectorAll('[aria-controls], [aria-owns], [aria-expanded="true"]');
    const owners = [...ownerNodes].slice(0, 400);
    for (const layer of containers) {
      const found = layer.id ? owners.filter(node => !layer.contains(node)
        && `${node.getAttribute('aria-controls') ?? ''} ${node.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).includes(layer.id)) : [];
      if (found.length === 1) { container = layer; owner = found[0]; break; }
    }
    if (!owner) {
      let active = document.activeElement;
      while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
      if (active && !container.contains(active) && active.matches('[aria-expanded="true"], [aria-haspopup], input[aria-autocomplete], [role~="combobox"]')) owner = active;
      if (!owner) {
        const box = container.getBoundingClientRect();
        const expanded = owners.filter(node => {
          if (container.contains(node) || node.getAttribute('aria-expanded') !== 'true' || !shown(node)) return false;
          const other = node.getBoundingClientRect();
          return Math.hypot(Math.max(0, other.left - box.right, box.left - other.right), Math.max(0, other.top - box.bottom, box.top - other.bottom)) <= 96;
        });
        if (expanded.length === 1) owner = expanded[0];
      }
      // An unlinked popup may be laid out far below its opener. Only after
      // the named, focused and nearby tiers found none, a sole shown
      // expanded control on the page can own its completion — and only when
      // the list read is the page's whole list (a capped list proves no "sole").
      if (!owner && ownerNodes.length <= owners.length) {
        const expanded = owners.filter(node => node.getAttribute('aria-expanded') === 'true'
          && !container.contains(node) && shown(node));
        if (expanded.length === 1) owner = expanded[0];
      }
    }
    completion = { container: mark(container), name: norm(secret.redactLabelled(target.getAttribute('aria-label') || words(target))).slice(0, 200),
      ...(owner ? { owner: mark(owner), ownerShows: words(owner) } : {}), announcements: announcements() };
  }
  const noticeContainer = noticeKind ? containers.find(node => node.matches(LAYER)) : null;
  const noticeName = node => {
    for (let at = node; at; at = at.parentElement ?? at.getRootNode?.()?.host ?? null) {
      if (secret.explicit(at) || secret.classify(at)?.wholeValue) return '[masked]';
    }
    return norm(secret.redactLabelled(node.getAttribute('aria-label') || node.getAttribute('title') || words(node))).slice(0, 200);
  };
  // DEADEND23B H8: the same before-look records a complete bounded sibling
  // vocabulary. A capped/expired list cannot establish a distinguishing word.
  const siblingNames = () => {
    if (!noticeContainer) return null;
    const options = noticeContainer.querySelectorAll('[role~="option"], [role~="menuitem"], [role~="menuitemradio"], [role~="menuitemcheckbox"]');
    if (options.length > 200) return null;
    const names = [];
    for (const option of options) {
      if (performance.now() - noticeEntered >= 60) return null;
      if (option !== target && option.closest(LAYER) === noticeContainer) names.push(noticeName(option));
    }
    return names;
  };
  const noticeCompletion = noticeContainer ? { container: mark(noticeContainer), announcements: noticeMarks(),
    toastAnnouncements: noticeMarks(true), name: noticeName(target), siblings: siblingNames() } : null;
  const box = target.getBoundingClientRect();
  return { target: mark(target), box: { left: box.left, right: box.right, top: box.top, bottom: box.bottom },
    layers: layers.map(mark), ...(layersCapped ? { layersCapped: true } : {}), ...(completion ? { completion } : {}),
    ...(noticeCompletion ? { noticeCompletion } : {}) };
}

// The list a picker's trigger opened: the one it names (aria-controls,
// aria-owns, or the list its active option is in), else a list newly shown
// near it or floated over the page — never one shown before the press
// (`before`: their paths); its options (listbox options, menu items) with
// their words and place; which one is the value (its words exactly, one of
// a kind, or `pick`). (REL0105 H3 R3: `lists`, asked only by refine's sort, adds
// where the opened list is (`at`), the shown lists, whether the trigger says it is
// expanded, and whether it states that at all (`states`); fill never asks it.)
function pickerOptionsSource({ path, value, pick = null, before = null, lists: placed = false, meaning = undefined }) {
  const elementAt = __APC_ELEMENT_AT__;
  const pathOf = __APC_PATH_OF__;
  const query = __APC_OPEN_SHADOW_QUERY__;
  const deep = (root, selector, limit = 100_000) => query(root).all(selector, limit);
  const earlier = new Set(Array.isArray(before) ? before : []);
  // ONE NAME FORM (0.10.5 switch): an option's name and the value in the one name form (src/pure/control-name.mjs), on
  // both sides: the value names an option when nameKeys(option) holds nameKey(value).
  const nameKey = __APC_NAME_KEY__, nameKeys = __APC_NAME_KEYS__;
  // (H10, additive only: the second tier, below the option's own name, and the count read off an option's text.)
  const countedChoice = __APC_COUNTED_CHOICE__, optionCount = __APC_OPTION_COUNT__;
  const trigger = elementAt(path);
  if (!trigger) return { found: false };
  const doc = trigger.ownerDocument;
  const shown = element => __APC_ELEMENT_VISIBLE__(element);
  const sourceRoot = trigger.getRootNode?.() ?? doc;
  const byId = id => sourceRoot.getElementById?.(id) ?? doc.getElementById(id);
  const ids = `${trigger.getAttribute('aria-controls') ?? ''} ${trigger.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
  const active = trigger.getAttribute('aria-activedescendant');
  const named = [...ids.map(byId), active ? byId(active)?.closest('[role~="listbox"], [role~="menu"]') : null]
    .filter(Boolean).filter(shown);
  const LIST = '[role~="listbox"], [role~="menu"], [role~="tree"], [role~="grid"]';
  const OPTION = '[role~="option"], [role~="menuitem"], [role~="menuitemradio"], [role~="menuitemcheckbox"], [role~="treeitem"]';
  const box = trigger.getBoundingClientRect();
  const floated = element => {
    for (let at = element, depth = 0; at && depth < 5; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host ?? null, depth += 1) {
      if (['absolute', 'fixed'].includes(getComputedStyle(at).position)) return true;
    }
    return false;
  };
  const distance = element => {
    const other = element.getBoundingClientRect();
    const dx = Math.max(0, other.left - box.right, box.left - other.right);
    const dy = Math.max(0, other.top - box.bottom, box.top - other.bottom);
    return Math.hypot(dx, dy);
  };
  let lists = named;
  const shownLists = deep(doc, LIST, 256).filter(list => list !== trigger && !list.contains(trigger) && shown(list)).slice(0, 64);
  if (lists.length === 0) {
    lists = shownLists.filter(list => !earlier.has(pathOf(list)) && ((floated(list) && distance(list) <= 600) || distance(list) <= 48))
      .sort((a, b) => distance(a) - distance(b)).slice(0, 1);
  }
  if (lists.length === 0) {
    return { found: true, list: false, expanded: trigger.getAttribute('aria-expanded') === 'true', shownLists: shownLists.map(pathOf),
      triggerShown: shown(trigger), ...(placed === true ? { states: trigger.hasAttribute('aria-expanded') } : {}) };
  }
  const options = lists.flatMap(list => deep(list, OPTION, 200)).filter(shown).slice(0, 200);
  const textOf = option => `${option.innerText || option.textContent || ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const wanted = nameKey(typeof pick === 'string' ? pick : value);
  const exact = options.map((option, at) => (option.getAttribute('aria-disabled') !== 'true'
    && (nameKeys(textOf(option)).includes(wanted) || nameKeys(option.getAttribute('aria-label')).includes(wanted)) ? at : -1)).filter(at => at >= 0);
  // This rule is local to offered popup options, never general phrase matching.
  if (exact.length === 0 && !Number.isSafeInteger(pick)) {
    const verbs = options.map((option, at) => {
      if (option.getAttribute('aria-disabled') === 'true') return -1;
      const text = nameKey(textOf(option));
      const rest = text.replace(/^(?:search|add|create|use)\b[\s:]+/u, '').replace(/^["“‘']|["”’']$/gu, '').replace(/(?:…|\.{3})$/u, '').trim();
      return rest !== text && rest === wanted ? at : -1;
    }).filter(at => at >= 0);
    if (verbs.length === 1) exact.push(verbs[0]);
    // H10 (0.10.5, additive only), where neither chose: the one option whose NAME before its count in words the value
    // names, unique among the options (its words and its aria-label; countedChoice). The value's words are never stripped.
    const counted = exact.length === 0 ? countedChoice(options.map(option => [textOf(option), option.getAttribute('aria-label') ?? '']), wanted) : -1;
    if (counted >= 0 && options[counted].getAttribute('aria-disabled') !== 'true') exact.push(counted);
    // SELECTFILL01431, where all of those chose nothing and the fill asks (`meaning`: what its field's words say the
    // value is, or null): the one shared rule's MEANING step (src/pure/select-option-match.mjs). A month asked as 07
    // chooses "July", a year as 28 chooses "2028", a country as US chooses "United States". One option alone, or none.
    if (exact.length === 0 && meaning !== undefined) {
      const live = options.map((option, at) => ({ option, at })).filter(row => row.option.getAttribute('aria-disabled') !== 'true');
      const meant = (__APC_SELECT_MATCH__)(live.map(row => ({ value: row.option.getAttribute('data-value') ?? row.option.getAttribute('value') ?? '', text: textOf(row.option),
        key: row.option.getAttribute('data-value') ?? row.option.getAttribute('value') ?? nameKey(row.option.getAttribute('aria-label') || textOf(row.option)) })),
      typeof pick === 'string' ? pick : value, meaning, { steps: ['meaning'] });
      if (meant.state === 'chosen') exact.push(live[meant.index].at);
    }
  }
  const identities = new Set(exact.map(at => options[at].getAttribute('data-value') ?? options[at].getAttribute('value')
    ?? nameKey(options[at].getAttribute('aria-label') || textOf(options[at]))));
  const chosen = Number.isSafeInteger(pick) ? (pick >= 0 && pick < options.length ? pick : -1)
    : exact.length > 0 && identities.size === 1 ? exact[0] : -1;
  // Where the focus is: in the picker (its trigger, or the list it opened), a key there is the picker's.
  let focused = doc.activeElement;
  for (let depth = 0; focused?.shadowRoot?.activeElement && depth < 16; depth += 1) focused = focused.shadowRoot.activeElement;
  const focusIn = Boolean(focused && (focused === trigger || trigger.contains(focused) || lists.some(list => list.contains(focused))));
  // Whether the trigger sits in a dialog (a modal one, a popover that says it is one): a key pressed in the picker
  // may reach the dialog too, and close it with the list.
  let inDialog = false;
  for (let at = trigger, depth = 0; at && depth < 64 && !inDialog; depth += 1) {
    inDialog = at.nodeType === 1 && at.matches('dialog[open], [aria-modal="true"], [role~="dialog"], [role~="alertdialog"]');
    at = at.parentElement ?? at.getRootNode?.()?.host ?? null;
  }
  // Whether the trigger can take a press now: what is drawn over its middle (the list's own backdrop) would take it
  // instead, and a press that waits for the trigger only spends its bound.
  const middle = trigger.getBoundingClientRect();
  const root = typeof trigger.getRootNode?.()?.elementFromPoint === 'function' ? trigger.getRootNode() : doc;
  const over = middle.width > 0 && middle.height > 0 ? root.elementFromPoint(middle.left + middle.width / 2, middle.top + middle.height / 2) : null;
  const triggerCovered = Boolean(over && over !== trigger && !trigger.contains(over));
  // H10: the chosen option's name before its count in words, where no other option reads the same (countedChoice): the
  // control may show that name once it is chosen (the route's readback, pickerReadsValue).
  const countedName = chosen >= 0 ? optionCount(textOf(options[chosen])) : null;
  const countedNamed = countedName !== null && countedChoice(options.map(option => [textOf(option), option.getAttribute('aria-label') ?? '']),
    nameKey(countedName.name)) === chosen ? countedName.name : null;
  return {
    found: true, list: true, count: options.length, matches: exact.length, pick: chosen, focusIn, inDialog, triggerCovered,
    ...(placed === true ? { at: lists.map(pathOf), shownLists: shownLists.map(pathOf), expanded: trigger.getAttribute('aria-expanded') === 'true',
      states: trigger.hasAttribute('aria-expanded') } : {}),
    texts: options.slice(0, 16).map(option => textOf(option).slice(0, 80)),
    ...(chosen >= 0 ? { option: { path: pathOf(options[chosen]), text: textOf(options[chosen]).slice(0, 200),
      label: `${options[chosen].getAttribute('aria-label') ?? ''}`.slice(0, 200),
      value: `${options[chosen].getAttribute('data-value') ?? options[chosen].getAttribute('value') ?? ''}`.slice(0, 200),
      ...(countedNamed !== null ? { name: countedNamed.slice(0, 200) } : {}) } } : {}),
  };
}

// What a picker shows now: the trigger's words (or value) and the words its
// box draws around it (its committed value), whether its popup has closed
// (the trigger says so, or the option is out of sight), and the option's own
// state (aria-selected or aria-checked) — an active descendant's highlight is
// never a choice.
function pickerShowsSource({ path, option = null, value }) {
  const elementAt = __APC_ELEMENT_AT__;
  const readControlText = __APC_READ_CONTROL_TEXT__;
  const readText = node => readControlText(node, { looks: true });
  const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const trigger = elementAt(path);
  const chosen = option ? elementAt(option) : null;
  if (!trigger) return { found: false };
  const LIST = '[role~="listbox"], [role~="menu"], [role~="tree"], [role~="grid"]';
  const FIELDS = 'input:not([type="hidden"]), select, textarea, [role~="combobox"], [contenteditable="true"]';
  const words = 'value' in trigger && ['INPUT', 'TEXTAREA'].includes(trigger.tagName) ? `${trigger.value ?? ''}` : readText(trigger);
  let around = '';
  for (let at = trigger.parentElement, depth = 0; at && depth < 4 && !around; depth += 1, at = at.parentElement) {
    if ([...at.querySelectorAll(FIELDS)].some(field => field !== trigger && !trigger.contains(field))) break;
    let out = '';
    const walker = document.createTreeWalker(at, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode: node => {
        if (node.nodeType === 3) return NodeFilter.FILTER_ACCEPT;
        if (node.tagName === 'LABEL' || node.matches(`${LIST}, [role~="option"]`)
          || (typeof node.checkVisibility === 'function' && !node.checkVisibility({ visibilityProperty: true, opacityProperty: true }))) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_SKIP;
      },
    });
    for (let node = walker.nextNode(); node && out.length < 600; node = walker.nextNode()) out += ` ${node.data}`;
    around = norm(out).slice(0, 200);
  }
  const optionShown = __APC_ELEMENT_VISIBLE__(chosen);
  const closed = trigger.getAttribute('aria-expanded') === 'false' || !optionShown;
  const optionOn = chosen?.isConnected ? chosen.getAttribute('aria-selected') === 'true' || chosen.getAttribute('aria-checked') === 'true' : null;
  const wanted = norm(value);
  return {
    found: true,
    shows: `${words}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 120),
    around,
    showsValue: wanted.length > 0 && (norm(words).includes(wanted) || around.includes(wanted)),
    expanded: trigger.getAttribute('aria-expanded') === 'true',
    closed,
    ...(optionOn !== null ? { optionOn } : {}),
  };
}

// The controls named only by their icon or their page's tokens whose name
// is the words: a control with no words, label, title or value of its own
// (its hidden words count as words), named by the widget reader's cascade.
// A name only its part or its place gives (a carousel's wordless arrows:
// previous, next — src/pure/wordless-name.mjs, tier) is the last a phrase
// reaches: such a control is only counted (`weak`) unless `weak` asks for
// them too. Held for the press (`holdElements`): the first `hold` (24, at
// most 400: a press `within` some words looks past the first two dozen).
function iconTargetsSource({ wanted, holdElements = false, weak = false, hold = 24 } = {}) {
  const widget = __APC_WIDGET_READ__;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const readControlText = __APC_READ_CONTROL_TEXT__;
  const pathOf = __APC_PATH_OF__;
  const firstMatching = __APC_FIRST_MATCHING__;
  const wordless = __APC_WORDLESS_NAME__;
  const nameMatch = __APC_CONTROL_NAME_MATCH__;
  widget.useLooks(true);
  widget.useMask({ node: node => secret.redact(node, { rendered: false }), text: text => secret.redactLabelled(text) });
  const norm = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const controlWords = text => {
    const words = norm(text);
    return words && !/[\p{L}\p{N}]/u.test(words) ? wordless({ op: 'controlText', value: words }).words : words;
  };
  let found = [];
  let count = 0;
  let fallbackCount = 0;
  const subsets = [];
  let subsetCount = 0;
  // The first 4,000 controls in the page's order, found without a list of all of them.
  const nodes = firstMatching(document, 'button, [role~="button"], [role~="tab"], [role~="menuitem"], [role~="link"], [role~="option"], '
    + '[role~="switch"], [role~="checkbox"], a[href], a[title], a[aria-label], input[type="button"], input[type="submit"], input[type="image"]', 4_000);
  const layerMemo = new WeakMap();   // (one read of an unchanging page: dialog-layer answers shared, FIELDFIX21 R10e)
  for (const node of nodes) {
    if (!__APC_ELEMENT_VISIBLE__(node, { labelledNative: true, memo: layerMemo })) continue;
    if (node.getAttribute('aria-label') || node.getAttribute('aria-labelledby') || node.getAttribute('title')
      || node.getAttribute('value') || node.getAttribute('alt') || node.querySelector('img[alt]:not([alt=""]), svg title')) continue;
    if (controlWords(readControlText(node, { looks: true })) || controlWords(readControlText(node, { looks: false }))) continue;
    const icon = widget.iconName(node);
    if (!icon) continue;
    const exact = norm(icon.name) === wanted;
    if (!exact && !nameMatch({ op: 'icon', phrase: wanted, name: icon.name, nameFrom: icon.from }).matches) continue;
    const fallback = wordless({ op: 'tier', from: icon.from }).tier === 'fallback';
    if (!weak && fallback) { fallbackCount += 1; continue; }
    if (exact) count += 1; else subsetCount += 1;
    const matches = exact ? found : subsets;
    // Whether it can be pressed now (a carousel's arrow at its end): the press
    // sets a disabled one aside while a live one matches, as the text path does.
    const disabled = node.disabled === true || node.getAttribute('aria-disabled') === 'true';
    if (matches.length < (holdElements ? Math.max(1, Math.min(400, Number.isSafeInteger(hold) ? hold : 24)) : 9)) matches.push({ path: pathOf(node), from: icon.from, name: icon.name, ...(disabled ? { disabled: true } : {}),
      ...(fallback ? { fallback: true } : {}), ...(holdElements ? { node } : {}) });
  }
  // `node` is exposed only on an isolated evaluateHandle result. Ordinary
  // reads retain the public JSON shape and never serialize DOM objects.
  if (count === 0 && subsetCount > 0) { count = subsetCount; found = subsets; }
  return { count, found, ...(fallbackCount > 0 ? { weak: fallbackCount } : {}) };
}

// REL0105 PICKER (src/browser-page-picker.mjs): a picker's trigger, by its path, and the value: the list it names
// ('list'), the option of that name brought into view inside that list ('view'), what the control reads ('reads'), or
// what its keys stand on ('keys'). The option is found by its name, never by its place.
function pickerRouteSource({ op, path, value = '' }) {
  const elementAt = __APC_ELEMENT_AT__;
  const control = elementAt(path);
  if (!control) return null;
  if (op === 'list') return (__APC_PICKER_LIST__)(control, { value });
  if (op === 'view') return (__APC_LIST_VIEW__)(null, { control, value });
  if (op === 'reads') return (__APC_CONTROL_READS__)(control);
  return (__APC_KEY_STATE__)(control, { words: value });
}

// The press's before-read: the widget at the point and, only for a stateful
// widget, its popup facts (K21/K21b) in the same evaluation — no extra trip.
function widgetAtEffectsSource(argument) {
  const state = (__APC_WIDGET_AT_READ__)(argument);
  if (state?.found !== true || state.stateful !== true || !state.path) return state;
  let effects = null;
  try { effects = (__APC_WIDGET_EFFECTS_READ__)({ path: state.path,
    noticeState: { kind: state.kind, role: state.id?.role } }); } catch { effects = null; }
  return effects ? { ...state, effects } : state;
}

let composed = null;
function pieces() {
  if (composed !== null) return composed;
  const compose = (source, parts) => {
    let text = `${source}`;
    for (const [mark, part] of Object.entries(parts)) text = text.replace(mark, () => `(${part})`);
    return composeSecretPageFunction(new Function(`return (${text});`)());
  };
  const parts = { __APC_PATH_OF__: elementPath, __APC_ELEMENT_AT__: elementAtPath, __APC_FINGERPRINT__: elementFingerprint,
    __APC_SAME_WIDGET__: sameWidgetIdentity, __APC_FIRST_MATCHING__: firstMatching, __APC_HOLDS_CHOICE__: holdsChoice,
    __APC_WIDGET_NOTICE__: widgetNoticeSource, __APC_NOTICE_SELECTORS__: JSON.stringify(NOTICE_CANDIDATE_SELECTORS) };
  composed = { at: compose(widgetAtSource, parts), options: compose(pickerOptionsSource, parts), shows: compose(pickerShowsSource, parts),
    icons: compose(iconTargetsSource, parts), effects: compose(widgetEffectsSource, parts) };
  composed.atEffects = compose(widgetAtEffectsSource, { __APC_WIDGET_AT_READ__: composed.at, __APC_WIDGET_EFFECTS_READ__: composed.effects });
  composed.route = compose(pickerRouteSource, { ...parts, __APC_PICKER_LIST__: pickerListOfControl, __APC_LIST_VIEW__: optionIntoListView,
    __APC_KEY_STATE__: pickerKeyState, __APC_CONTROL_READS__: pickerControlReads });
  return composed;
}
export const widgetAt = () => pieces().at;
export const widgetEffects = () => pieces().effects;
export const widgetAtEffects = () => pieces().atEffects;
export const pickerOptions = () => pieces().options;
export const pickerShows = () => pieces().shows;
export const pickerRoute = () => pieces().route;
export const iconTargets = () => pieces().icons;

// ---------------------------------------------------------------------------
// Node side.

const TOGGLES = new Set(['toggle', 'switch', 'checkbox', 'menuitemcheckbox']);

export { firstMatching, holdsChoice, sameWidgetIdentity };

/**
 * The same widget: the very node read before (`sameNode`: its mark), whose
 * role it still has; else its role, its name and its place in the row it
 * stands in (sameWidgetIdentity) — never its DOM path alone.
 */
export function sameWidget(a, b, { sameNode = false } = {}) {
  if (!a || !b) return false;
  if (sameNode) return a.role === b.role;
  return sameWidgetIdentity(a, b);
}
const nodeOf = (before, after) => typeof before?.mark === 'string' && after?.mark === before.mark;

/**
 * Whether a widget's state after a press says the press took: a toggle's
 * state turned over; a chosen-one widget (a tab, an option, one of a row of
 * like controls) chosen now, or unchosen when it was (a chip pressed off);
 * or — read by class or look while the pointer and the focus rest on the
 * one pressed — the one chosen before lost its mark and the rest are alike
 * (the choice moved to it), or the chosen one moved to another (a pager's
 * Next). Null when it does not (or cannot be told).
 */
export function widgetConfirmed(before, after) {
  if (!before?.stateful || !after?.found) return null;
  if (before.id && after.id && !sameWidget(before.id, after.id, { sameNode: nodeOf(before, after) })) return null;
  if (TOGGLES.has(before.kind)) {
    // A switch said on only by a class token is off once the token is gone.
    const now = typeof after.on === 'boolean' ? after.on : before.on === true && before.stateFrom === 'class' && after.kind === before.kind ? false : null;
    return typeof now === 'boolean' && typeof before.on === 'boolean' && now !== before.on ? { on: now, stateFrom: after.stateFrom ?? before.stateFrom } : null;
  }
  if (after.on === true) return { on: true, stateFrom: after.stateFrom, ...(before.on === true ? { already: true } : {}) };
  if (before.on === true && after.on === false && after.stateFrom) return { on: false, stateFrom: after.stateFrom, deselected: true };
  const beforeChosen = before.chosen ?? [];
  if (after.restAlike === true && after.pointed === true) {
    if (before.on === true) return { on: true, stateFrom: before.stateFrom ?? after.stateFrom, already: true };
    // Another was the chosen one (read, the pointer on this one or not)
    // and lost its mark: the choice moved to the one pressed.
    const own = [before.shown, before.id?.name].filter(Boolean).map(squash);
    if (before.on !== true && beforeChosen.length > 0 && !beforeChosen.some(name => own.includes(squash(name)))) {
      return { on: true, stateFrom: after.stateFrom ?? before.stateFrom, moved: true };
    }
    return null;
  }
  // A pager's step (Next, Previous, an arrow) makes another page current:
  // that is what it does. Any other press that leaves another member chosen
  // is no confirmation (otherChosen says which).
  if (before.kind === 'group' && after.stateFrom && beforeChosen.length > 0 && (after.chosen?.length ?? 0) > 0
    && listOf(after.chosen) !== listOf(beforeChosen) && pagerStep(before)) {
    return { on: false, stateFrom: after.stateFrom, moved: true, chosen: after.chosen };
  }
  return null;
}

const listOf = values => JSON.stringify([...(values ?? [])].map(squash).sort());
// A pager's step: a control named only by stepping words (Next, Previous,
// First, Last, Older, Newer — "Go to next page"), by an arrow's name
// (chevron right) or drawn only as an arrow (›, »).
const STEP_CORE = new Set(['next', 'previous', 'prev', 'back', 'forward', 'older', 'newer', 'first', 'last']);
const STEP_FILLER = new Set(['page', 'go', 'to', 'the']);
const ARROW_WORDS = new Set(['chevron', 'arrow', 'angle', 'caret']);
const DIRECTIONS = new Set(['left', 'right', 'double']);
export function pagerStep(before) {
  const words = `${before?.id?.name ?? ''}`.split(' ').filter(Boolean);
  if (words.length > 0 && words.length <= 5) {
    if (words.every(word => STEP_CORE.has(word) || STEP_FILLER.has(word)) && words.some(word => STEP_CORE.has(word))) return true;
    if (words.every(word => ARROW_WORDS.has(word) || DIRECTIONS.has(word) || STEP_FILLER.has(word))
      && words.some(word => ARROW_WORDS.has(word)) && words.some(word => DIRECTIONS.has(word))) return true;
  }
  return /^[‹›«»←→<>⟨⟩❮❯◀▶⏮⏭]+$/u.test(`${before?.shown ?? ''}`.replace(/\s+/gu, ''));
}

/**
 * Another member of the row chosen by a press that did not choose the one
 * pressed (and is no pager's step): the words of what is chosen now, else
 * null — the answer's `chosen`, with reason `other_member_chosen`.
 */
export function otherChosen(before, after) {
  if (!before?.stateful || !after?.found || TOGGLES.has(before.kind) || after.on === true) return null;
  if (before.id && after.id && !sameWidget(before.id, after.id, { sameNode: nodeOf(before, after) })) return null;
  const now = after.chosen ?? [];
  if (now.length === 0 || listOf(now) === listOf(before.chosen ?? [])) return null;
  const own = [before.shown, before.id?.name].filter(Boolean).map(squash);
  if (now.some(name => own.includes(squash(name))) || pagerStep(before)) return null;
  return now;
}

/**
 * An option pressed in a popup list that closed: confirmed only where its
 * choice now shows — the owning control's words or committed value hold it
 * where they did not (or are it), or the list closed with the option saying
 * it is selected. Null when neither.
 */
export function ownerConfirmed(before, shows) {
  if (!before?.owner || !shows?.found) return null;
  const value = squash(before.shown);
  if (!value) return null;
  const had = squash(`${before.owner.shows} ${before.owner.around}`).includes(value);
  if (shows.showsValue === true && (!had || squash(shows.shows) === value || squash(shows.around) === value)) {
    return { on: true, stateFrom: 'shows' };
  }
  if (shows.optionOn === true && shows.closed === true) return { on: true, stateFrom: 'aria' };
  return null;
}

// What an unconfirmed widget shows, for the answer.
export function widgetView(state) {
  if (!state?.found) return null;
  const view = { kind: state.kind };
  if (TOGGLES.has(state.kind)) {
    if (typeof state.on === 'boolean') view[state.kind === 'toggle' ? 'pressed' : 'checked'] = state.on;
  } else if (typeof state.on === 'boolean') view.selected = state.on;
  // Its own class unread (the pointer on it), another of its row chosen: not it.
  else if (state.on === null && state.shown && Array.isArray(state.chosen) && state.chosen.length > 0
    && !state.chosen.some(name => squash(name) === squash(state.shown))) view.selected = false;
  if (Array.isArray(state.chosen) && state.chosen.length > 0) view.chosen = frozen(state.chosen.slice(0, 4));
  if (state.stateFrom) view.stateFrom = state.stateFrom;
  if (typeof state.expanded === 'boolean') view.expanded = state.expanded;
  if (state.shown) view.shows = state.shown;
  return frozen(view);
}

/**
 * Read the widget at a point (a control's middle, from the driver's own box)
 * through `read` (the kernel's isolated reader) — or, with `find`, the one
 * widget of that identity. Null when unread.
 */
export async function readWidgetAt(read, point, words, deadlineAtMs, { find = null, known = null, effects = false } = {}) {
  if (typeof read !== 'function' || (!point && !find)) return null;
  const left = Math.max(1, Math.min(800, deadlineAtMs - Date.now()));
  const argument = find ? { find, known } : { x: point.x, y: point.y, words, known };
  return within(Promise.resolve().then(() => read(effects ? widgetAtEffects() : widgetAt(), argument, Date.now() + left)), left, null).catch(() => null);
}

/**
 * After a press: the widget read again — at its point, else found by what it
 * is (a remount under a new wrapper) — until its state says the press took
 * (bounded by the op's own deadline). An option of a popup list that closed
 * is confirmed only by its owner showing the choice. Answers { confirmed,
 * state, gone } — `confirmed` null when the state never changed as it
 * should; `gone` when the widget is nowhere to be found.
 */
export async function awaitWidgetState(read, point, words, before, deadlineAtMs, { boundMs = 2_500, known = null, signal = null, effects = null, /* DEADEND23B N1 */ pressedAtMs = Date.now() } = {}) {
  const until = Math.min(deadlineAtMs - 200, Date.now() + boundMs);
  // (The op's end — its deadline, its client gone — ends the wait at once.)
  const stopped = () => signal?.aborted === true;
  let after = null;
  // The last look that found it: a look that came back empty — cut short at
  // the wait's end, or on a page too busy to answer — says nothing of the
  // widget, and never stands in for what was last seen of it.
  let seen = null;
  let everFound = false;
  let missing = 0;
  let notice = null;
  for (let look = 0; look < 60 && Date.now() < until && !stopped(); look += 1) {
    after = await readWidgetAt(read, point, words, until, { known });
    if ((!after?.found || !sameWidget(before?.id, after?.id, { sameNode: nodeOf(before, after) })) && before?.id && Date.now() < until) {
      after = await readWidgetAt(read, null, words, until, { find: { ...before.id, ...(before.mark ? { mark: before.mark } : {}) }, known });
    }
    everFound ||= after?.found === true;
    if (after?.found === true) seen = after;
    missing = after?.found === true ? 0 : missing + 1;
    const confirmed = widgetConfirmed(before, after);
    if (confirmed !== null) return { confirmed, state: after, gone: false };
    // K21/K21b: a press whose own state did not move may have completed its
    // popup (it closed, its trigger or an announcement changed) or opened one.
    // Asked only after the state read, so a press that confirms pays nothing.
    if (effects && Date.now() < until && !stopped()) {
      const left = Math.max(1, Math.min(500, until - Date.now()));
      const moved = await within(Promise.resolve().then(() => read(widgetEffects(), { path: before.path, before: effects }, Date.now() + left)), left, null);
      if (moved?.opened || moved?.completed) return { confirmed: { on: true, stateFrom: moved.opened ? 'popup' : moved.completed.by }, state: after, gone: !after?.found, effects: moved };
      if (moved?.notice) notice = moved.notice;
    }
    if (!everFound && missing >= 3) break;
    if (Date.now() >= until || stopped()) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  // DEADEND23B N1: notice-only tail begins
  // Keep the original widget and owner confirmations ahead of this tail.
  // A missing option with a usable D6 baseline needs only its effects read.
  const readLateNotice = async () => {
    const baseline = effects?.noticeCompletion;
    if (everFound || missing < 3 || notice || !baseline
      || !Array.isArray(baseline.announcements) && !Array.isArray(baseline.toastAnnouncements)) return;
    const noticeUntil = Math.min(until, pressedAtMs + 1_500);
    while (Date.now() < noticeUntil && !stopped()) {
      await new Promise(resolve => setTimeout(resolve, Math.min(100, noticeUntil - Date.now())));
      if (Date.now() >= noticeUntil || stopped()) break;
      const left = Math.max(1, Math.min(500, noticeUntil - Date.now()));
      const moved = await within(Promise.resolve().then(() => read(widgetEffects(), { path: before.path, before: effects }, Date.now() + left)), left, null);
      if (moved?.notice) { notice = moved.notice; break; }
    }
  };
  // DEADEND23B N1: notice-only tail ends
  const state = after?.found === true ? after : seen ?? after;
  if (before?.owner && Date.now() < deadlineAtMs - 50 && !stopped()) {
    const left = Math.max(1, Math.min(800, deadlineAtMs - Date.now()));
    const shows = await within(Promise.resolve().then(() => read(pickerShows(), { path: before.owner.path, option: before.path, value: before.shown },
      Date.now() + left)), left, null).catch(() => null);
    const confirmed = ownerConfirmed(before, shows);
    if (confirmed !== null) return { confirmed, state, gone: !everFound, owner: shows };
    await readLateNotice(); // DEADEND23B N1: owner did not confirm.
    return { confirmed: null, state, gone: !everFound, owner: shows, ...(notice ? { notice } : {}) };
  }
  await readLateNotice(); // DEADEND23B N1: no owner confirmation.
  return { confirmed: null, state, gone: !everFound, ...(notice ? { notice } : {}) };
}

// Widget or not, from the markup alone, asked in the driver's own utility
// world of the one element (a handle: never the page's controls again)
// before any scroll, box or read: a plain button pays one small query. It
// asks what the widget reader holds to a choice, of the same nodes: an ARIA
// state or a role that holds one, a native checkbox or radio, or — of the
// control and its four nearest ancestors, as choiceRowFor asks them — a
// member's or a row's role, a nav, or a class the shared choice-row table
// says is a row to choose in (choiceClassXPath: the same table, the same
// meaning), on those nodes or on the 64 siblings each side of the control
// and its three nearest ancestors (a marker only a sibling carries), so
// whatever the reader would hold to its choice is confirmed.
const LOWER = "'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'";
const roleIs = role => `contains(concat(' ', normalize-space(translate(@role, ${LOWER})), ' '), ' ${role} ')`;
export const MAY_HOLD_STATE_XPATH = `self::*[${[
  '@aria-pressed', '@aria-selected', '@aria-checked', "(@aria-current and @aria-current != 'false')",
  ...['switch', 'checkbox', 'menuitemcheckbox', 'treeitem'].map(roleIs),
  `(self::input and (translate(@type, ${LOWER}) = 'checkbox' or translate(@type, ${LOWER}) = 'radio'))`,
  `ancestor-or-self::*[position() <= 5][${[...['tab', 'option', 'radio', 'menuitemradio', 'tablist', 'radiogroup', 'listbox', 'group',
    'navigation'].map(roleIs), 'self::nav'].join(' or ')}]`,
  `(${['ancestor-or-self::*[position() <= 5]', 'ancestor-or-self::*[position() <= 4]/preceding-sibling::*[position() <= 64]',
    'ancestor-or-self::*[position() <= 4]/following-sibling::*[position() <= 64]'].join(' | ')})[${choiceClassXPath()}]`,
].join(' or ')}]`;

// Unknown (no answer in time, or no answer) is a maybe: the widget is read.
export async function mayHoldState(target, ms) {
  // Isolated element handles have evaluate, not Playwright's $. Use the same
  // markup predicate on the retained node. Only a definite miss on a plain
  // light-DOM submit button can skip the second scroll and widget read.
  if (target?.world && typeof target.$ !== 'function' && typeof target.count !== 'function') {
    const check = Promise.resolve().then(() => target.evaluate((node, xpath) => {
      const doc = node.ownerDocument;
      if (!node.isConnected || node.localName !== 'button' || node.type !== 'submit' || !node.form
        || node.childElementCount !== 0 || node.hasAttribute('role') || node.hasAttribute('aria-expanded')
        || doc.contentType !== 'text/html' || node.getRootNode() !== doc) return true;
      return doc.evaluate(xpath, node, null, doc.defaultView.XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue !== null;
    }, MAY_HOLD_STATE_XPATH));
    return (await within(check, Math.max(1, ms), true).catch(() => true)) !== false;
  }
  const query = typeof target?.count === 'function'
    ? Promise.resolve().then(() => target.locator(`xpath=${MAY_HOLD_STATE_XPATH}`).count()).then(count => count > 0)
    : Promise.resolve().then(() => target.$(`xpath=${MAY_HOLD_STATE_XPATH}`)).then(async handle => {
      if (!handle) return false;
      await handle.dispose?.().catch(() => {});
      return true;
    });
  return within(query, Math.max(1, ms), true).catch(() => true);
}

/**
 * One press of a control that may hold a state, confirmed by that state.
 * `target` is a handle, or a locator resolved here once (the markup query,
 * the scroll and the box then ask that one element); `press` makes the
 * press; `read` is the kernel's isolated reader; `readable` says the control
 * is one this can read (the main document, going nowhere else). Every wait
 * is clamped to the op's deadline, and ends with the op (`signal`: its
 * deadline, its client gone) — nothing is scrolled after it, and `press`
 * (which checks the same signal) makes no press. Answers { pressed, widget,
 * memory } — `widget` holds the answer's widget fields (unconfirmed with what
 * it shows, or the state it confirmed); `memory` the row's chosen one as
 * confirmed, for the next press in it.
 */
export async function pressWidget(target, { read, words, deadlineAtMs, readable, press, known = null, signal = null, markStateless = null }) {
  const stopped = () => signal?.aborted === true;
  const remaining = () => (stopped() ? 0 : deadlineAtMs - Date.now());
  // POINTERFIX1512: `markStateless` (the caller's, optional) is called just before the press, only where this read
  // established the control holds no state of its own (see pressHeld): the caller may then judge the press by whether a
  // click was observed reaching it. Anywhere else nothing is marked and the press is as before.
  const plain = async (stateless = false) => {
    if (stateless === true && typeof markStateless === 'function') markStateless();
    return { pressed: await press(), widget: {}, memory: null };
  };
  if (!readable || typeof read !== 'function' || remaining() < 900) return plain();
  let own = null;
  if (typeof target?.elementHandle === 'function') {
    own = await within(Promise.resolve().then(() => target.elementHandle({ timeout: Math.max(1, Math.min(1_000, remaining() - 700)) })),
      Math.max(1, Math.min(1_100, remaining() - 600)), null).catch(() => null);
    if (own === null) return plain();
  }
  const subject = own ?? target;
  try {
    return await pressHeld(subject, { read, words, deadlineAtMs, press, known, plain, remaining, stopped, signal, markStateless });
  } finally {
    await own?.dispose?.().catch(() => {});
  }
}

async function pressHeld(subject, { read, words, deadlineAtMs, press, known, plain, remaining, stopped, signal, markStateless }) {
  if (!(await mayHoldState(subject, Math.min(400, remaining() - 500)))) return plain(true);
  // (An op that ended while its markup was asked scrolls nothing.)
  if (stopped()) return plain();
  await within(Promise.resolve().then(() => subject.scrollIntoViewIfNeeded({ timeout: Math.max(1, Math.min(1_000, remaining() - 600)) })),
    Math.max(1, Math.min(1_100, remaining() - 500)), null).catch(() => {});
  const box = await within(Promise.resolve().then(() => subject.boundingBox({ timeout: Math.max(1, Math.min(1_000, remaining() - 600)) })),
    Math.max(1, Math.min(1_100, remaining() - 500)), null).catch(() => null);
  if (!box || !(box.width > 0 && box.height > 0)) return plain();
  const point = { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  // K21/K21b: what a stateful widget's press may open or complete is read
  // with it, in the same look; a widget that holds no state keeps the plain press below.
  const looked = await readWidgetAt(read, point, words, Math.min(deadlineAtMs - 500, Date.now() + 800), { known, effects: true });
  const { effects = null, ...seen } = looked ?? {};
  const before = looked ? seen : looked;
  const pressedAtMs = Date.now(); // DEADEND23B N1: include press delivery in the notice bound.
  // POINTERFIX1512: a control this read found stateless may be judged by the click witness; a stateful one keeps its own
  // after-state confirmation below, and an unread one is pressed as before.
  if (before?.stateful === false && typeof markStateless === 'function') markStateless();
  const pressed = await press();
  if (before?.stateful !== true || pressed.activated !== true || pressed.navigating === true) return { pressed, widget: {}, memory: null };
  const { confirmed, state, gone, owner, effects: moved, notice } = await awaitWidgetState(read, point, words, before, deadlineAtMs,
    { known, signal, effects: effects?.target ? effects : null, /* DEADEND23B N1 */ pressedAtMs });
  if (moved?.opened || moved?.completed) {
    return { pressed, widget: { widget: frozen({ kind: before.kind ?? 'disclosure', stateFrom: confirmed.stateFrom }),
      ...(moved.opened ? { opened: moved.opened.name || moved.opened.role, popup: frozen(moved.opened) } : { completed: frozen(moved.completed) }) }, memory: null };
  }
  if (confirmed === null) {
    const announced = gone && widgetNotice({ op: 'confirm', kind: before.kind, role: before.id?.role,
      gone, popupClosed: notice?.closed, notice: notice?.text });
    if (announced?.widget) return { pressed, widget: { widget: frozen(announced.widget) }, memory: null };
    const shows = gone ? frozen({ kind: before.kind, gone: true, ...(owner?.found ? { ownerShows: owner.shows } : {}) })
      : widgetView(state?.found ? state : { ...before, found: true });
    // Another of its row chosen instead of it: said, with what is chosen.
    const other = gone ? null : otherChosen(before, state);
    return { pressed, widget: { unconfirmed: true, reason: gone ? 'widget_gone' : other ? 'other_member_chosen' : 'widget_state_unchanged', widget: shows,
      ...(other ? { chosen: frozen([...other]) } : {}) }, memory: null };
  }
  const toggle = TOGGLES.has(before.kind);
  const widget = frozen({ kind: before.kind,
    ...(toggle ? { [before.kind === 'toggle' ? 'pressed' : 'checked']: confirmed.on }
      : confirmed.on === false && confirmed.chosen ? { selected: false, chosen: frozen([...confirmed.chosen]) }
        : confirmed.deselected ? { selected: false } : { selected: true }),
    ...(confirmed.stateFrom ? { stateFrom: confirmed.stateFrom } : {}), ...(confirmed.already ? { already: true } : {}) });
  const chosenNow = confirmed.on === true ? [before.id?.name].filter(Boolean) : (confirmed.chosen ?? []).map(squash);
  const memory = !toggle && before.id?.group && ['class', 'style'].includes(confirmed.stateFrom) && chosenNow.length > 0
    ? { group: before.id.group, chosen: chosenNow } : null;
  return { pressed, widget: { widget }, memory };
}

/**
 * A picker that is no text box — a listbox button, a menu button, a
 * select-only combobox — set to the option whose words are `value`, as a
 * person does it: opened with a press (unless open), the option pressed,
 * then read until the trigger (or the value its box draws) shows the
 * option's words where it did not, or the popup has closed with the option
 * saying it is selected. An active option's highlight alone is never a
 * choice. `scope` is the page or frame the trigger is in, `read` its
 * isolated reader, `point` the trigger's middle. Answers { chosen, shown, … }
 * or why not.
 */
export async function chooseFromPicker(scope, { read, point, words = '', value, pick = undefined, deadlineAtMs, signal = null, meaning = undefined }) {
  // (SELECTFILL01431: `meaning`, when the fill gives one, rides with every read that chooses the option.)
  const meant = meaning === undefined ? {} : { meaning };
  const remaining = () => Math.max(1, deadlineAtMs - Date.now());
  const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
  // The op's end (`signal`: its deadline, its client gone): no press after
  // it, and every wait ends with it.
  const stopped = () => signal?.aborted === true;
  const readOnce = (fn, argument, ms = 800) => within(Promise.resolve().then(() => read(fn, argument, Date.now() + Math.min(ms, remaining()))),
    Math.min(ms, remaining()), null).catch(() => null);
  const trigger = await readOnce(widgetAt(), { x: point.x, y: point.y, words });
  // A box to type in is fill's own (it types, then picks from what it offers).
  if (!trigger?.found || typeof trigger.path !== 'string' || trigger.editable === true) return { chosen: null, reason: 'trigger_unread' };
  const before = await readOnce(pickerShows(), { path: trigger.path, value });
  let options = trigger.expanded === true ? await readOnce(pickerOptions(), { path: trigger.path, value, pick, ...meant }) : null;
  // Whether this fill opened the list (a list it found open is the page's to keep open).
  let opened = false;
  let shownBefore = [];
  if (!(options?.list === true && options.count > 0)) {
    // The lists shown before the press are not what it opens.
    shownBefore = options?.shownLists ?? (await readOnce(pickerOptions(), { path: trigger.path, value, pick, before: [] }))?.shownLists ?? [];
    if (stopped()) return { chosen: null, reason: 'op_ended' };
    await scope.locator(trigger.path).click({ timeout: Math.min(3_000, remaining()) }).catch(() => {});
    opened = true;
    for (const until = Date.now() + Math.min(2_500, remaining() - 500); Date.now() < until && !stopped();) {
      options = await readOnce(pickerOptions(), { path: trigger.path, value, pick, before: shownBefore, ...meant });
      if (options?.list === true && options.count > 0) break;
      await pause(100);
    }
  }
  if (!(options?.list === true)) return { chosen: null, reason: 'no_list', options: frozen([]), matches: 0 };
  // A refused fill closes the list it opened, as a person does (src/pure/act-receipt.spec.md): Escape where the
  // focus is the picker's, else a press on its trigger again — in a dialog the trigger first, for a key there may
  // reach the dialog too and close it with the list. Each is read until the list is gone, within the fill's time. A
  // list gone with its field (a dialog that closed with it) is said (fieldGone). No read answered in time is no
  // proof it is open: read once more, and never pressed again blind — the trigger pressed again would open a list
  // the close had shut (closeUnread). A trigger something is drawn over (the list's own backdrop) is not pressed
  // again. One it could not close is said (leftOpen).
  const refuse = async answer => {
    if (!opened || stopped() || remaining() < 300) return answer;
    // 'closed', 'gone' (its trigger no longer in the page or no longer shown), 'open', or null (nothing read).
    const closedNow = async ms => {
      let seen = null;
      for (const until = Date.now() + Math.min(ms, remaining() - 100); ;) {
        const now = await readOnce(pickerOptions(), { path: trigger.path, value, before: shownBefore }, 300);
        if (now?.found === false || (now?.found === true && now.list !== true && now.triggerShown === false)) return 'gone';
        if (now?.found === true && now.list !== true) return 'closed';
        if (now?.list === true) seen = 'open';
        if (Date.now() >= until || stopped()) return seen;
        await pause(80);
      }
    };
    const escape = async () => {
      await within(Promise.resolve().then(() => scope.keyboard.press('Escape')), Math.min(1_000, remaining()), null).catch(() => {});
      return closedNow(500);
    };
    const again = async () => {
      await scope.locator(trigger.path).click({ timeout: Math.min(1_000, remaining() - 100) }).catch(() => {});
      return closedNow(500);
    };
    const keys = options.focusIn === true && typeof scope.keyboard?.press === 'function';
    // (A trigger something is drawn over is not pressed: the press would only wait out its bound.)
    const steps = (!keys ? [again] : options.inDialog === true ? [again, escape] : [escape, again])
      .filter(step => step !== again || options.triggerCovered !== true);
    for (const step of steps) {
      if (stopped() || remaining() <= 300) break;
      let state = await step();
      if (state === null && !stopped()) state = await closedNow(800);
      if (state === 'closed') return answer;
      if (state === 'gone') return { ...answer, fieldGone: true };
      if (state === null) return { ...answer, closeUnread: true };
    }
    return { ...answer, leftOpen: true };
  };
  if (options.pick < 0 || !options.option) {
    return refuse({ chosen: null, options: frozen(options.texts ?? []), matches: options.matches ?? 0 });
  }
  const option = options.option;
  // An option a numeric pick names that is not the value asked is never pressed (src/pure/act-receipt.mjs, option).
  if (Number.isSafeInteger(pick) && actReceipt({ op: 'option', value: `${value ?? ''}`,
    option: { text: option.text, label: option.label ?? null, value: option.value ?? null } }).agrees === false) {
    return refuse({ chosen: null, reason: 'value_mismatch', offered: option.text, options: frozen(options.texts ?? []), matches: options.matches ?? 0 });
  }
  if (stopped()) return { chosen: null, reason: 'op_ended', options: frozen(options.texts ?? []), matches: options.matches ?? 0 };
  // REL0105 PICKER (src/browser-page-picker.mjs): a picker that names its list, that list holding an option of this
  // exact name and taking one choice: the option is brought into view inside that list (found there by its name) before
  // its press; a press not delivered or not read is followed by the keys route; success is the control reading the
  // value, read fresh; a failure says its step and, read fresh, what the control was left as. Never a menu.
  const pickerList = await readOnce(pickerRoute(), { op: 'list', path: trigger.path, value: option.text });
  if (pickerList?.list === true && pickerList.shape === true && pickerList.multi !== true) {
    const reads = () => readOnce(pickerRoute(), { op: 'reads', path: trigger.path }, 500);
    const keyState = () => readOnce(pickerRoute(), { op: 'keys', path: trigger.path, value: option.text }, 500);
    const readsBefore = await reads();
    await readOnce(pickerRoute(), { op: 'view', path: trigger.path, value: option.text });
    const confirm = async () => {
      for (const until = Date.now() + Math.min(1_500, remaining() - 300); ;) {
        if (pickerReadsValue(await reads(), option.text, option.name ?? null)) return true;
        if (Date.now() >= until || stopped()) return false;
        await pause(100);
      }
    };
    const failed = async (reason, extra = {}) => {
      const answer = await refuse({ chosen: null, reason, ...extra, options: frozen(options.texts ?? []), matches: options.matches ?? 0 });
      const left = pickerLeftFacts(readsBefore, await reads(), await keyState());
      return { ...answer, ...left, ...(answer.leftOpen || left.leftOpen ? { leftOpen: true } : {}) };
    };
    let pressed = true;
    try { await scope.locator(option.path).click({ timeout: Math.min(3_000, remaining()) }); } catch { pressed = false; }
    if (pressed && await confirm()) return { chosen: option.text, shown: true, by: 'shows' };
    // (Keys go where the focus is, never moving it.)
    const keyed = await chooseByKeys({ read: keyState, remaining, stopped, send: async key => {
      try {
        const sent = await within(Promise.resolve().then(() => scope.keyboard.press(key)).then(() => true), Math.min(1_000, remaining()), false);
        return sent === true;
      } catch { return false; }
    } });
    if (keyed.entered !== true) return failed(keyed.reason, pressed ? {} : { press: 'option_not_pressed' });
    if (await confirm()) return { chosen: option.text, shown: true, by: 'shows' };
    return failed('value_not_read');
  }
  try {
    await scope.locator(option.path).click({ timeout: Math.min(3_000, remaining()) });
  } catch {
    return refuse({ chosen: null, reason: 'option_not_pressed', options: frozen(options.texts ?? []), matches: options.matches ?? 0 });
  }
  let after = null;
  for (const until = Date.now() + Math.min(1_500, remaining() - 300); ;) {
    after = await readOnce(pickerShows(), { path: trigger.path, option: option.path, value: option.text });
    const by = pickerConfirmedBy(before, after, option.text);
    if (by !== null) return { chosen: option.text, shown: true, by, ...(after?.shows ? { shows: after.shows } : {}) };
    if (Date.now() >= until || stopped()) break;
    await pause(100);
  }
  return { chosen: option.text, shown: false, ...(after?.shows ? { shows: after.shows } : {}),
    ...(typeof after?.expanded === 'boolean' ? { expanded: after.expanded } : {}) };
}

/** What confirms a picker's choice: `shows` or `aria-selected` (closed), else null. */
export function pickerConfirmedBy(before, after, text) {
  if (!after?.found) return null;
  const value = squash(text);
  if (after.showsValue === true && (before?.showsValue !== true || squash(after.shows) === value || squash(after.around) === value)) return 'shows';
  if (after.optionOn === true && after.closed === true) return 'aria-selected';
  return null;
}
