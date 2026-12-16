// Region snapshot: the accessible roles, names and states of the element an
// action touches and of the region it governs, read by Playwright's own aria
// engine (src/vendor/playwright-aria, Apache-2.0) in APC's isolated world.
//
// The engine and the page function below run only through the runtime's
// isolated reader (Runtime.callFunctionOn on the isolated world's global):
// the page's own world never runs a line of it, its prototypes are never
// touched, and nothing is dispatched, focused or written into the DOM.
//
// A region is:
//   - the target (found by the words it is named by, a CSS selector, a
//     point, or the token an earlier snapshot returned);
//   - what it governs: the elements its aria-controls / aria-owns name, and
//     the controllers whose aria-controls / aria-owns name it or an ancestor
//     (a date field above its calendar, a combobox above its listbox);
//   - its owning group: the nearest fieldset, details, list, table or ARIA
//     group-like role (radiogroup, listbox, menu, tablist, tree, grid,
//     toolbar, dialog …), else its form when small;
//   - optionally the page's live regions (status, alert, log, aria-live),
//     where pages announce an effect ("24 results");
//   - a panel beside it (kind "nearby"): the section, nav or dialog a
//     Close/Dismiss/Hide control sits in, or the one sibling menu, dialog
//     or panel it opens (else a <nav> or <menu> right next to it, which
//     proves a press only by closing). Only the panel's own lifecycle is
//     read (shown, open, hidden, aria-hidden, expanded): its appearing,
//     going away or turning proves the press, the words inside it never do.
// Each root is snapshotted in the engine's default mode (never "ai", which
// blanks names). States are read as declared: a state an element does not
// declare is null (unknown), never false.
//
// diffAriaRegions(before, after) matches nodes by their structural place
// (element-child path from the region root), then by role and name, and
// lists state flips, renames, text changes, new and removed nodes.
// classifyAriaEffect() sorts a diff into the four readings the Stage 2
// experiment scores: a state flip on the target, a change in the governed
// region, a new node, or nothing.

import { pageFunctionOfText } from './page-function-text.mjs';
import { maskEvidenceInDocument } from './browser-page-mask-evidence.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';

// Runs in the isolated world with `this` = that world's global object.
// Self-contained: it is sent as source.
const ariaRegionInPageSource = function ariaRegionInPage(input) {
  'use strict';
  // The world's global (called by object id or by execution context id).
  const global = globalThis;
  const engine = global.__apcAriaEngine;
  if (!engine || engine.version !== input.version) return { missing: 'engine' };
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const unreadFilled = element => { const set = global[Symbol.for('apc.broker.unreadFilled')]; return set instanceof WeakSet && set.has(element); };
  const sensitiveKindOf = (element, name) => {
    const kind = secret.protectedField(element, name) ?? secret.classify(element)?.sensitiveKind;
    // classify also reports personal fields; they are not secret values.
    // (FRICTION23 D9: but a box the broker wrote from an entry the agent may not read stays masked here too, its chosen
    // option with it; the reply scrub cannot know which option a hidden state's code chose.)
    return kind === 'personal-address' && !unreadFilled(element) ? null : kind;
  };
  const began = performance.now();
  const { roleUtils, ariaSnapshot } = engine;
  if (!global.__apcAriaRegions) Object.defineProperty(global, '__apcAriaRegions', { value: new Map(), configurable: true });
  const store = global.__apcAriaRegions;
  // Only this isolated world retains comparison material and input revisions.
  // The page sees no expando, attribute or injected main-world code; the owner
  // receives only presence, length and a change verdict, never this state.
  if (!global.__apcAriaValueEvidence) Object.defineProperty(global, '__apcAriaValueEvidence', { value: new WeakMap(), configurable: true });
  const valueEvidence = global.__apcAriaValueEvidence;
  const seenValues = new WeakMap(); // overlapping regions share this look
  const valueSnapshots = new WeakMap(); // retained with this token, inside the world
  const maskEvidence = (element, kind, raw, baseline) => (__APC_MASK_EVIDENCE__)(element, kind, raw,
    { valueEvidence, seenValues, valueSnapshots, baseline });
  const MAX_NODES = Number.isSafeInteger(input.maxNodes) ? Math.min(Math.max(input.maxNodes, 50), 5000) : 1500;
  const GROUP_LIMIT = 600; // elements; a larger owning group is not taken
  const words = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const lower = value => words(value).toLowerCase();

  // ---- the document, open shadow roots included ----
  const parentOf = element => element?.parentElement ?? (element?.parentNode?.nodeType === 11 ? element.parentNode.host : null);
  const shownish = element => {
    if (!__APC_ELEMENT_VISIBLE__(element)) return false;
    const rect = element.getBoundingClientRect();
    return !(rect.width <= 0 && rect.height <= 0);
  };
  const walk = function* (root, budget) {
    const stack = [root];
    let seen = 0;
    while (stack.length && seen < budget) {
      const node = stack.pop();
      if (node.nodeType === 1) { seen += 1; yield node; }
      const kids = [];
      if (node.shadowRoot) kids.push(...node.shadowRoot.children);
      kids.push(...(node.children ?? []));
      for (let at = kids.length - 1; at >= 0; at -= 1) stack.push(kids[at]);
    }
  };
  const byIdIn = (element, id) => {
    const root = element.getRootNode?.();
    return (root && typeof root.getElementById === 'function' ? root.getElementById(id) : null) ?? document.getElementById(id);
  };
  const idrefs = (element, name) => `${element.getAttribute(name) ?? ''}`.split(/\s+/u).filter(Boolean)
    .map(id => byIdIn(element, id)).filter(Boolean);

  // A path that finds an element again after a re-render: element-child
  // indices from the document (a shadow root is a step of its own).
  const pathOf = element => {
    const steps = [];
    for (let at = element; at && at !== document.documentElement && steps.length < 64;) {
      const parent = at.parentElement;
      if (parent) { steps.push([...parent.children].indexOf(at)); at = parent; continue; }
      const root = at.parentNode;
      if (root?.nodeType === 11 && root.host) { steps.push(`s${[...root.children].indexOf(at)}`); at = root.host; continue; }
      break;
    }
    return steps.reverse().join('/');
  };
  const byPath = path => {
    let at = document.documentElement;
    for (const step of `${path}`.split('/').filter(part => part !== '')) {
      if (!at) return null;
      if (step.startsWith('s')) at = at.shadowRoot?.children[Number(step.slice(1))] ?? null;
      else at = at.children[Number(step)] ?? null;
    }
    return at;
  };
  const relPath = (element, root) => {
    const steps = [];
    for (let at = element; at && at !== root && steps.length < 64;) {
      const parent = at.parentElement;
      if (parent) { steps.push([...parent.children].indexOf(at)); at = parent; continue; }
      const shadow = at.parentNode;
      if (shadow?.nodeType === 11 && shadow.host) { steps.push(`s${[...shadow.children].indexOf(at)}`); at = shadow.host; continue; }
      break;
    }
    return steps.reverse().join('/');
  };

  // ---- target ----
  const INTERACTIVE = new Set(['button', 'checkbox', 'combobox', 'gridcell', 'link', 'listbox', 'menuitem', 'menuitemcheckbox',
    'menuitemradio', 'option', 'radio', 'searchbox', 'slider', 'spinbutton', 'switch', 'tab', 'textbox', 'treeitem', 'cell', 'columnheader']);
  const CANDIDATES = 'a, button, input, select, textarea, summary, label, legend, option, [role], [tabindex], [aria-controls], '
    + '[aria-expanded], [aria-haspopup], [aria-pressed], [aria-checked], [aria-selected], th, td';
  let ambiguous = 0;
  const findByWords = phrase => {
    const wanted = lower(phrase);
    if (!wanted) return null;
    const scored = [];
    for (const element of walk(document.documentElement, 20000)) {
      if (!element.matches(CANDIDATES)) continue;
      let control = element;
      if (element.localName === 'label' && element.control) control = element.control;
      if (element.localName === 'legend') control = element.parentElement ?? element;
      const role = roleUtils.getAriaRole(control) ?? '';
      const name = lower(element.localName === 'label' || element.localName === 'legend'
        ? element.textContent : roleUtils.getElementAccessibleNameText(control, false));
      if (!name) continue;
      let score = name === wanted ? 3 : name.startsWith(wanted) ? 2 : (wanted.length >= 3 && name.includes(wanted)) ? 1 : 0;
      if (!score) continue;
      if (!shownish(control) && !shownish(element)) continue;
      if (INTERACTIVE.has(role)) score += 0.5;
      scored.push({ control, score, size: name.length });
    }
    scored.sort((a, b) => b.score - a.score || a.size - b.size);
    if (!scored.length) return null;
    ambiguous = scored.filter(item => item.score === scored[0].score && item.size === scored[0].size && item.control !== scored[0].control).length;
    return scored[0].control;
  };
  const deepPoint = (x, y) => {
    let at = document.elementFromPoint(x, y);
    for (let depth = 0; at?.shadowRoot && depth < 8; depth += 1) {
      const inner = at.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === at) break;
      at = inner;
    }
    return at;
  };

  roleUtils.beginAriaCaches();
  try {
    let entry = input.token ? store.get(input.token) ?? null : null;
    let target = null;
    let reresolved = false;
    // A control read beside a panel (kind "nearby") that went away is found
    // again at its place only as the same control drawn again (its element,
    // role and name); anything else standing there is another element, and
    // the panel's own lifecycle is what is read.
    const probed = entry?.roots.some(root => root.kind === 'nearby') === true;
    if (entry) {
      target = entry.target.deref() ?? null;
      if (!target?.isConnected && probed) {
        const again = byPath(entry.targetPath);
        const meta = entry.targetMeta;
        target = again && meta && again.localName === meta.tag && (roleUtils.getAriaRole(again) ?? null) === meta.role
          && words(roleUtils.getElementAccessibleNameText(again, false)).slice(0, 160) === meta.name ? again : null;
        if (target) reresolved = true;
      } else if (!target?.isConnected) { target = byPath(entry.targetPath) ?? (entry.phrase ? findByWords(entry.phrase) : null); reresolved = true; }
    } else if (input.scope === 'body') target = document.body;
    else if (Number.isSafeInteger(input.handle)) {
      // An element APC's isolated DOM named (the one an act was made on),
      // or the control a label names (`follow`).
      try {
        target = engine.kit.get(input.handle);
        if (target && input.follow === true) target = engine.kit.retarget(target, 'follow-label') ?? target;
      } catch { target = null; }
    } else if (typeof input.selector === 'string') target = document.querySelector(input.selector);
    else if (input.point && Number.isFinite(input.point.x)) target = deepPoint(input.point.x, input.point.y);
    else if (typeof input.phrase === 'string') target = findByWords(input.phrase);
    if (!target && !probed) return { ok: false, why: entry ? 'target_gone' : 'no_target', url: location.href, ms: performance.now() - began };

    // ---- region roots ----
    let roots = [];
    // Attribution is narrower than the diagnostic group snapshot: unrelated
    // changes elsewhere in a form/group/live region cannot prove this click.
    const attributed = entry ? (entry.attributed ?? []).map(ref => ref.deref()).filter(Boolean) : [target];
    const PANEL = '[role=menu], [role=listbox], [role=dialog], [role=region], details, section, nav, menu, [popover]';
    // Panels taken for being right next to the control only: they prove a
    // press by closing, never by opening.
    const closeOnly = new Set();
    const nearbyPanels = () => {
      const own = target.closest?.(PANEL);
      const dismisses = /^(?:close|dismiss|hide)(?:\s|$)/iu.test(words(roleUtils.getElementAccessibleNameText(target, false)));
      if (own && own !== target && own !== document.body && dismisses) return [own];
      const parent = parentOf(target);
      if (!parent || parent === document.documentElement) return [];
      // A sibling panel with a menu's role, or one beside a control that says
      // it expands; only where there is none, a <nav> or <menu> right next to
      // the control.
      const held = [...parent.children].filter(node => node !== target && node.matches(PANEL)
        && (node.matches('[role=menu], [role=listbox], [role=dialog], [popover], details[open]')
          || target.hasAttribute('aria-expanded')));
      const panels = held.length > 0 ? held : [...parent.children].filter(node => node !== target && node.matches('nav, menu')
        && (node.previousElementSibling === target || node.nextElementSibling === target));
      if (panels.length !== 1) return [];
      const controls = [...parent.querySelectorAll('button, a[href], input, [role=button], [tabindex]')]
        .filter(node => !panels[0].contains(node));
      if (controls.length !== 1 || controls[0] !== target) return [];
      if (held.length === 0) closeOnly.add(panels[0]);
      return panels;
    };
    // A panel read beside its control is read only for whether it is there
    // (panelState: shown, open, hidden, aria-hidden, expanded), never for
    // the words and names inside it: those change without any press (a
    // countdown, a chat's typing) and prove nothing. A panel the control
    // names (aria-controls) keeps its own reading.
    const nearbyOf = () => nearbyPanels().filter(panel => !attributed.some(owned => owned !== target
      && (owned === panel || owned.contains(panel))));
    // Shown: rendered and not made invisible. Never its size or opacity,
    // which change as its content arrives or it fades in, press or none —
    // except a dialog layer the page closed but left in place (faded to 0,
    // invisible or inert): its panel is closed (FIELDFIX21 K16, scoped).
    const panelShown = element => __APC_ELEMENT_VISIBLE__(element);
    const panelState = element => ({ shown: panelShown(element), open: element.hasAttribute('open'), hidden: element.hidden === true,
      'aria-hidden': element.getAttribute('aria-hidden') === 'true',
      expanded: element.hasAttribute('aria-expanded') ? element.getAttribute('aria-expanded') === 'true' : null });
    const identity = element => ({ tag: element.localName, role: roleUtils.getAriaRole(element) ?? null,
      name: words(roleUtils.getElementAccessibleNameText(element, false)).slice(0, 160) });
    const shapeOf = element => [...element.children].map(child => child.localName).join(',');

    const add = (element, kind) => {
      if (!element || element.nodeType !== 1) return;
      if (roots.some(root => root.element === element || root.element.contains(element))) return;
      roots = roots.filter(root => !element.contains(root.element));
      roots.push({ element, kind });
    };
    if (entry) {
      for (const root of entry.roots) {
        let element = root.ref.deref() ?? null;
        let unsure = false;
        let pathResolved = false;
        // A control gone from beside its panel, and not drawn again (above),
        // is read as gone: its going proves nothing.
        const frozen = root.kind === 'target' && !target;
        if (!element?.isConnected && !frozen) {
          // A live announcement belongs to the retained node, not its slot.
          // If that identity is gone, do not adopt a footer (or a replacement
          // announcement) at the old path. This skips the positional lookup.
          element = root.kind === 'live' ? null : byPath(root.path);
          pathResolved = element !== null;
          // A panel drawn again stands where it stood as the same element
          // with the same role (its name may change: a countdown in it). The
          // sibling that moved up into its place when it went away is not it,
          // as itself or drawn again under its own name.
          if (element && root.kind === 'nearby') {
            const now = identity(element);
            const meta = entry.targetMeta;
            const moved = element === root.next?.deref() || (!!root.nextMeta?.name && now.tag === root.nextMeta.tag
              && now.role === root.nextMeta.role && now.name === root.nextMeta.name && now.name !== root.name);
            const holdsAgain = () => !!meta?.tag && [...element.querySelectorAll(meta.tag)].some(node => (roleUtils.getAriaRole(node) ?? null) === meta.role
              && words(roleUtils.getElementAccessibleNameText(node, false)).slice(0, 160) === meta.name);
            const same = now.tag === root.tag && now.role === root.role;
            if (moved) element = null;
            // One that held the pressed control, where no element like it
            // with a control like it stands now, went away only if the sibling
            // after it stands there (its children and words alike); else what
            // stands there (a shell, a skeleton, a spinner, the control
            // hidden) is unknown and proves nothing.
            else if (root.holds === true && !(same && holdsAgain())) {
              const after = !!root.nextShape && now.tag === root.nextMeta?.tag && now.role === root.nextMeta?.role
                && shapeOf(element) === root.nextShape && words(element.textContent).slice(0, 200) === root.nextText;
              if (!after) unsure = true;
              element = null;
            } else if (!same) element = null;
          }
        }
        if (!element?.isConnected) element = null;
        roots.push({ element, kind: root.kind, path: root.path, ...(pathResolved ? { reresolved: true } : {}), ...(frozen ? { frozen: true } : {}), ...(root.closeOnly ? { closeOnly: true } : {}),
          ...(unsure ? { unsure: true } : {}) });
      }
    } else if (input.scope === 'body') {
      add(document.body, 'body');
    } else {
      const GROUP = 'fieldset, details, ul, ol, table, [role=group], [role=radiogroup], [role=listbox], [role=menu], [role=menubar], '
        + '[role=tablist], [role=tree], [role=treegrid], [role=grid], [role=toolbar], [role=dialog], [role=list], [role=table]';
      let group = null;
      for (let at = parentOf(target), depth = 0; at && at !== document.body && depth < 8; at = parentOf(at), depth += 1) {
        if (at.matches(GROUP)) { group = at; break; }
      }
      if (group && group.querySelectorAll('*').length > GROUP_LIMIT) group = null;
      if (!group) {
        const form = target.closest?.('form');
        if (form && form.querySelectorAll('*').length <= GROUP_LIMIT / 2) group = form;
      }
      add(group ?? target, group ? 'group' : 'target');
      if (group) add(target, 'target');
      for (const name of ['aria-controls', 'aria-owns']) for (const element of idrefs(target, name)) {
        attributed.push(element); add(element, 'controlled');
      }
      // Controllers of the target or an ancestor: who governs it.
      const ids = [];
      for (let at = target, depth = 0; at && depth < 8; at = parentOf(at), depth += 1) if (at.id) ids.push(at.id);
      if (ids.length) {
        let found = 0;
        const tab = roleUtils.getAriaRole(target) === 'tab' ? target : null;
        for (const element of walk(document.documentElement, 20000)) {
          if (found >= 4) break;
          // The reverse ARIA relationship is equally explicit: a tabpanel
          // labelled by this tab is the panel whose selection it controls.
          if (tab && element.matches('[role=tabpanel]') && idrefs(element, 'aria-labelledby').includes(tab)) {
            attributed.push(element); add(element, 'controlled'); found += 1; continue;
          }
          if (!element.hasAttribute('aria-controls') && !element.hasAttribute('aria-owns')) continue;
          const refs = `${element.getAttribute('aria-controls') ?? ''} ${element.getAttribute('aria-owns') ?? ''}`.split(/\s+/u);
          if (refs.some(ref => ids.includes(ref))) { add(element, 'controller'); found += 1; }
        }
      }
    }
    if (!entry && input.live !== false && input.scope !== 'body') {
      let live = 0;
      for (const element of walk(document.documentElement, 20000)) {
        if (live >= 6) break;
        if (!element.matches('[role=status], [role=alert], [role=log], [aria-live]:not([aria-live=off]), output')) continue;
        if (element.querySelectorAll('*').length > 60) continue;
        add(element, 'live');
        live += 1;
      }
    }
    // Panels come last, each a root of its own that no other root takes in.
    // After the press, one found beside the control (or beside the same
    // control drawn again, never another element standing in its place)
    // opened when it was not shown before: a hidden sibling, or a new element
    // that takes the place of no sibling that was shown.
    const alike = element => {
      const now = identity(element);
      return now.tag === entry.targetMeta?.tag && now.role === entry.targetMeta?.role && now.name === entry.targetMeta?.name;
    };
    if (target && input.scope !== 'body' && (!entry || target === entry.target.deref() || alike(target))) {
      for (const panel of nearbyOf()) {
        if (roots.some(root => root.kind === 'nearby' && root.element === panel)) continue;
        const only = closeOnly.has(panel) ? { closeOnly: true } : {};
        if (!entry) { roots.push({ element: panel, kind: 'nearby', ...only }); continue; }
        // One holding the control stood there, shown, when it was pressed.
        if (panel.contains(target)) continue;
        const known = entry.siblings?.find(sibling => sibling.ref.deref() === panel) ?? null;
        const role = roleUtils.getAriaRole(panel) ?? null;
        // A new element only when every sibling was read and none that was
        // shown went away as it came (drawn again): same element, and the
        // same role where it was read.
        if (!known && (!entry.siblings || entry.siblingsCut === true || entry.siblings.some(sibling => sibling.state.shown
          && !sibling.ref.deref()?.isConnected && sibling.tag === panel.localName && (!('role' in sibling) || sibling.role === role)))) continue;
        roots.push({ element: panel, kind: 'nearby', prior: known ? known.state : { shown: false }, ...only });
      }
    }

    // ---- snapshot ----
    const elementOf = node => {
      for (const symbol of Object.getOwnPropertySymbols(node)) {
        const value = node[symbol];
        if (value && value.nodeType === 1) return value;
      }
      return null;
    };
    const declared = (element, attribute) => element.hasAttribute(attribute);
    const valueOf = (element, role) => {
      const tag = element.localName;
      if (tag === 'select') {
        const chosen = [...element.selectedOptions].map(option => words(option.label || option.textContent));
        return chosen.join(', ').slice(0, 120);
      }
      if (tag === 'input' || tag === 'textarea') {
        if (['checkbox', 'radio', 'file', 'button', 'submit', 'reset', 'image', 'hidden'].includes(element.type)) return null;
        return `${element.value ?? ''}`.slice(0, 120);
      }
      if (['slider', 'spinbutton', 'progressbar', 'meter', 'scrollbar'].includes(role)) {
        return words(element.getAttribute('aria-valuetext') ?? element.getAttribute('aria-valuenow') ?? '').slice(0, 60) || null;
      }
      if (role === 'combobox' && element.isContentEditable) return words(element.textContent).slice(0, 120);
      return null;
    };
    const statesOf = (node, element, role, value) => {
      const states = {};
      if (roleUtils.kAriaCheckedRoles.includes(role)) {
        const native = element.localName === 'input' && ['checkbox', 'radio'].includes(element.type);
        states.checked = native || declared(element, 'aria-checked') ? node.checked : null;
      }
      if (roleUtils.kAriaSelectedRoles.includes(role)) {
        states.selected = element.localName === 'option' || declared(element, 'aria-selected') ? node.selected : null;
      } else if (declared(element, 'aria-selected')) {
        // Some selection controls keep their native button role. Preserve
        // their explicit boolean state rather than losing it at the ARIA
        // role boundary; an invalid/absent declaration remains unknown.
        const selected = element.getAttribute('aria-selected');
        states.selected = selected === 'true' ? true : selected === 'false' ? false : null;
      }
      // A persistent active class is another declared selection marker on
      // semantic tabs. Do not infer selection from arbitrary page classes.
      if (role === 'tab') states.active = element.classList?.contains('active') === true;
      if (element.localName === 'details') states.expanded = element.open === true;
      else if (roleUtils.kAriaExpandedRoles.includes(role)) states.expanded = node.expanded === undefined ? null : node.expanded;
      if (roleUtils.kAriaPressedRoles.includes(role)) states.pressed = declared(element, 'aria-pressed') ? node.pressed : null;
      if (roleUtils.kAriaDisabledRoles.includes(role)) states.disabled = node.disabled === true;
      if (node.level) states.level = node.level;
      const current = element.getAttribute('aria-current');
      if (current !== null && current !== 'false') states.current = current || 'true';
      if (value !== null) states.value = value;
      if (node.invalid) states.invalid = node.invalid;
      return states;
    };
    const found = performance.now();
    let total = 0;
    let cut = false;
    const regions = [];
    const outOf = new Map();
    for (const root of roots) {
      if (!root.element) {
        regions.push({ kind: root.kind, path: root.path, gone: true, nodes: [], ...(root.frozen ? { frozen: true } : {}), ...(root.unsure ? { unsure: true } : {}) });
        continue;
      }
      // A panel beside the control: its lifecycle only, no nodes.
      if (root.kind === 'nearby') {
        const { tag, role, name } = identity(root.element);
        regions.push({ identity: { tag, role, name }, ...(root.reresolved ? { reresolved: true } : {}), kind: 'nearby', path: root.path ?? pathOf(root.element), nodes: [], role, name, panel: panelState(root.element),
          ...(root.closeOnly ? { closeOnly: true } : {}),
          ...(root.prior ? { prior: root.prior } : {}) });
        continue;
      }
      const snapshot = ariaSnapshot.generateAriaTree(root.element, { mode: 'default' });
      const nodes = [];
      const visit = (node, depth) => {
        if (typeof node === 'string') return;
        if (total >= MAX_NODES) { cut = true; return; }
        const element = elementOf(node);
        if (node.role !== 'fragment' && element) {
          const childText = (node.children ?? []).filter(child => typeof child === 'string').join(' ');
          let value = valueOf(element, node.role);
          let text = words(childText).slice(0, 120);
          // Native values and ARIA editor/readonly values share one display
          // decision, before either state or text enters any receipt slot.
          // Personal-address values keep their existing bytes (select picks
          // in particular); only the secret contract's sensitive kinds mask.
          const textValue = !['input', 'textarea'].includes(element.localName)
            && ['textbox', 'searchbox', 'combobox'].includes(node.role);
          const kind = value !== null || textValue ? sensitiveKindOf(element, node.name) : null;
          let mask = null;
          if (kind != null) {
            // Measure/compare the full native value before the display clip.
            const raw = `${element.isContentEditable ? element.textContent : ['input', 'textarea'].includes(element.localName)
              ? element.value ?? '' : element.localName === 'select'
                ? [...element.selectedOptions].map(option => words(option.label || option.textContent)).join(', ')
                : value ?? childText}`;
            mask = maskEvidence(element, kind, raw, entry?.valueSnapshots);
            value = raw === '' ? '' : element.type === 'password' ? '•' : '[masked]';
            text = value;
          }
          const out = { k: relPath(element, root.element), r: node.role, n: words(node.name).slice(0, 160), s: statesOf(node, element, node.role, value), d: depth,
            ...(mask ? { mask } : {}) };
          // (D9: an option of such a dropdown never says it is the chosen one.)
          if (node.role === 'option' && out.s && typeof out.s === 'object' && unreadFilled(element.closest?.('select'))) out.s = { ...out.s, selected: null };
          if (text && (kind != null || text !== out.n)) out.tx = text;
          if (element === target) out.t = 1;
          if (attributed.some(root => root === element || root.contains(element))) out.a = 1;
          outOf.set(element, out);
          nodes.push(out);
          total += 1;
        }
        for (const child of node.children ?? []) visit(child, node.role === 'fragment' ? depth : depth + 1);
      };
      visit(snapshot.root, 0);
      const rootNode = outOf.get(root.element);
      regions.push({ kind: root.kind, path: root.path ?? pathOf(root.element), nodes, elements: root.element.querySelectorAll('*').length + 1,
        identity: { tag: root.element.localName, role: rootNode?.r ?? null, name: rootNode?.n ?? '' },
        ...(root.reresolved ? { reresolved: true } : {}) });
    }
    // A target the tree has no node for (a summary, a label, a plain div):
    // its nearest ancestor that has one stands for it.
    if (![...outOf.values()].some(node => node.t)) {
      for (let at = parentOf(target), depth = 0; at && depth < 6; at = parentOf(at), depth += 1) {
        const stand = outOf.get(at);
        if (stand) { stand.t = 1; stand.stand = 1; break; }
      }
    }
    const token = input.token ?? `r${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    const targetMeta = target ? identity(target) : entry.targetMeta;
    if (!entry) {
      // The control's siblings as they stood (bounded): what a panel found
      // beside it after the press was before.
      // (Their roles for the first 32 only: a role costs more to read.)
      const beside = [...(parentOf(target)?.children ?? [])].filter(element => element !== target);
      const siblings = beside.slice(0, 512).map((element, at) => ({ ref: new WeakRef(element), tag: element.localName,
        ...(at < 32 ? { role: roleUtils.getAriaRole(element) ?? null } : {}), state: panelState(element) }));
      // A panel's own identity, whether it held the control, and the sibling
      // after it, which moves up into its place when it goes.
      const panelMeta = element => {
        const next = element.nextElementSibling;
        return { ...identity(element), holds: element.contains(target), next: next ? new WeakRef(next) : null, nextMeta: next ? identity(next) : null,
          nextShape: next ? shapeOf(next) : null, nextText: next ? words(next.textContent).slice(0, 200) : null };
      };
      store.set(token, { target: new WeakRef(target), targetPath: pathOf(target), phrase: typeof input.phrase === 'string' ? input.phrase : null,
        targetMeta, valueSnapshots, siblings, siblingsCut: beside.length > siblings.length, attributed: attributed.map(element => new WeakRef(element)),
        roots: roots.map(root => ({ ref: new WeakRef(root.element), kind: root.kind, path: pathOf(root.element),
          ...(root.kind === 'nearby' ? panelMeta(root.element) : {}), ...(root.closeOnly ? { closeOnly: true } : {}) })) });
      if (store.size > 64) store.delete(store.keys().next().value);
    } else entry.valueSnapshots = valueSnapshots;
    return {
      ok: true, token, version: engine.version, url: location.href,
      target: !target ? { role: targetMeta?.role ?? null, name: targetMeta?.name ?? '', tag: targetMeta?.tag ?? null, path: entry.targetPath, connected: false }
        : { role: targetMeta.role, name: targetMeta.name,
          tag: target.localName, path: pathOf(target), connected: target.isConnected,
          ...(input.lineage === true ? { href: target.closest?.('a[href]')?.href ?? null,
            title: words(roleUtils.getElementAccessibleNameText(target.closest?.('a[href]') ?? target, false)).slice(0, 160) } : {}) },
      ...(ambiguous ? { ambiguous } : {}), ...(reresolved ? { reresolved: true } : {}), ...(cut ? { cut: true } : {}),
      regions, nodes: total, ms: Math.round((performance.now() - began) * 100) / 100,
      findMs: Math.round((found - began) * 100) / 100, snapMs: Math.round((performance.now() - found) * 100) / 100,
    };
  } finally {
    roleUtils.endAriaCaches();
  }
}

export const ariaRegionInPage = composeSecretPageFunction(pageFunctionOfText(`${ariaRegionInPageSource.toString()
  .replace('__APC_MASK_EVIDENCE__', () => maskEvidenceInDocument.toString())}`));

const STATE_KEYS = ['checked', 'selected', 'active', 'expanded', 'pressed', 'disabled', 'current', 'value', 'level', 'invalid'];
// A panel read beside its control (kind "nearby") changes only by these, in
// this order: it appeared or went away (shown), else its open, hidden,
// aria-hidden or expanded state turned. A state unknown before or after is
// no turn.
const PANEL_FACTS = ['shown', 'open', 'hidden', 'aria-hidden', 'expanded'];
function panelTurn(was, now) {
  for (const fact of PANEL_FACTS) {
    const from = was?.[fact] ?? null;
    const to = now?.[fact] ?? null;
    if (from !== null && to !== null && from !== to) return { prop: fact, from, to };
  }
  return null;
}

// Before/after for one token. Identity comes from structure (the node's
// element-child path in its region), then from role + name for what moved;
// state is compared apart from identity, so a node does not become "new"
// because it changed.
export function diffAriaRegions(before, after, { declaredStateChanges = null, maskedChanges = null } = {}) {
  const out = { targetChanges: [], stateChanges: [], renamed: [], textChanged: [], added: [], removed: [], regionsGone: [],
    navigated: before?.url !== after?.url, reresolved: after?.reresolved === true };
  if (!before?.ok || !after?.ok) return { ...out, unreadable: true };
  // A panel's one turn: appearing is something new there, the rest its state.
  // One taken only for standing right next to its control proves a press by
  // closing (going away, hidden, shut), never by opening.
  const panel = (turn, region) => {
    if (!turn) return;
    const closes = turn.prop === 'hidden' || turn.prop === 'aria-hidden' ? turn.to === true : turn.to === false;
    if (region.closeOnly === true && !closes) return;
    const change = { region: 'nearby', r: region.role ?? null, n: region.name ?? '', attributed: true };
    if (turn.prop === 'shown' && turn.to === true) out.added.push(change);
    else out.stateChanges.push({ ...change, ...turn });
  };
  const count = Math.max(before.regions.length, after.regions.length);
  for (let index = 0; index < count; index += 1) {
    const a = before.regions[index];
    const b = after.regions[index];
    if (!a && b) {
      if (b.kind === 'nearby') { panel(panelTurn(b.prior, b.panel), b); continue; }
      for (const node of b.nodes ?? []) if (node.n || node.tx) out.added.push({ region: b.kind, r: node.r, n: node.n, attributed: node.a === 1 });
      continue;
    }
    if (!a || !b) continue;
    if (b.gone) {
      out.regionsGone.push(a.kind);
      // (Unknown what stands in its place: no turn either way.)
      if (a.kind === 'nearby') { if (!b.unsure) panel(panelTurn(a.panel, { shown: false }), a); }
      // A control gone from beside its panel proves nothing by going.
      else if (!b.frozen) for (const node of a.nodes) if (node.n || node.tx) out.removed.push({ region: a.kind, r: node.r, n: node.n, ...(node.tx ? { tx: node.tx } : {}), attributed: node.a === 1 });
      continue;
    }
    // (Named as it was before: hidden, it has no name.)
    if (b.kind === 'nearby') { panel(panelTurn(a.panel, b.panel), { ...b, role: a.role ?? b.role, name: a.name || b.name }); continue; }
    const kind = b.kind;
    const byKey = new Map(a.nodes.map(node => [`${node.k}|${node.r}`, node]));
    const used = new Set();
    const pairs = [];
    const unmatched = [];
    for (const node of b.nodes) {
      const twin = byKey.get(`${node.k}|${node.r}`);
      if (twin && !used.has(twin)) { used.add(twin); pairs.push([twin, node]); } else unmatched.push(node);
    }
    // What moved or was redrawn: the same role and name elsewhere.
    const loose = new Map();
    for (const node of a.nodes) if (!used.has(node)) {
      const key = `${node.r}|${node.n}`;
      if (!loose.has(key)) loose.set(key, []);
      loose.get(key).push(node);
    }
    for (const node of unmatched) {
      const list = loose.get(`${node.r}|${node.n}`);
      const twin = list?.shift();
      if (twin) { used.add(twin); pairs.push([twin, node]); } else if (node.n || node.tx || STATE_KEYS.some(key => node.s?.[key] !== undefined && node.s?.[key] !== null && node.s?.[key] !== false)) {
        out.added.push({ region: kind, r: node.r, n: node.n, attributed: node.a === 1, ...(node.tx ? { tx: node.tx } : {}), d: node.d });
      }
    }
    for (const node of a.nodes) if (!used.has(node) && (node.n || node.tx)) out.removed.push({ region: kind, r: node.r, n: node.n, ...(node.tx ? { tx: node.tx } : {}), attributed: node.a === 1 });
    for (const [was, now] of pairs) {
      for (const key of STATE_KEYS) {
        // aria-current's default is false: absent is "not current", a
        // value, never unknown (the other states absent stay unknown).
        const from = was.s?.[key] ?? (key === 'current' ? false : null);
        const to = now.s?.[key] ?? (key === 'current' ? false : null);
        // The isolated reader can witness a fresh input even when both
        // displayed scalars are the same mask. No comparison token escapes.
        if (from === to && !(key === 'value' && was.mask && now.mask?.changed === true)) continue;
        // A state that became unknown (or known) is not a flip.
        if (from === null || to === null) {
          const change = { region: kind, r: now.r, n: now.n, prop: key, from, to };
          declaredStateChanges?.push(change);
          if (key === 'value' && now.mask) maskedChanges?.set(change, now);
          continue;
        }
        const change = { region: kind, r: now.r, n: now.n, attributed: was.a === 1 || now.a === 1, prop: key, from, to };
        if (key === 'value' && now.mask) maskedChanges?.set(change, now);
        if (now.t || was.t) out.targetChanges.push(change); else out.stateChanges.push(change);
      }
      if (was.n !== now.n) (now.t || was.t ? out.targetChanges : out.renamed).push({ region: kind, r: now.r, attributed: was.a === 1 || now.a === 1, prop: 'name', from: was.n, to: now.n });
      if ((was.tx ?? '') !== (now.tx ?? '')) {
        const change = { region: kind, r: now.r, n: now.n, attributed: was.a === 1 || now.a === 1, from: was.tx ?? '', to: now.tx ?? '' };
        out.textChanged.push(change);
        if (now.mask) maskedChanges?.set(change, now);
      }
    }
  }
  return out;
}

// The four readings, in order: the target's own state flipped; a state in
// the governed region flipped (or the target was renamed); something new
// appeared there; nothing. Live-region text is kept apart (`announced`),
// so it can be scored with or without.
export function classifyAriaEffect(diff) {
  if (!diff || diff.unreadable) return { reading: 'unreadable' };
  const targetState = diff.targetChanges.filter(change => change.prop !== 'name');
  const targetRenamed = diff.targetChanges.filter(change => change.prop === 'name');
  const governed = diff.stateChanges.filter(change => change.region !== 'live');
  const liveState = diff.stateChanges.filter(change => change.region === 'live');
  const attributed = [...diff.targetChanges, ...diff.stateChanges, ...diff.renamed, ...diff.textChanged, ...diff.added, ...diff.removed]
    .filter(change => change.attributed === true);
  const added = diff.added.filter(node => node.region !== 'live');
  const announced = [...diff.textChanged.filter(change => change.region === 'live'), ...liveState,
    ...diff.added.filter(node => node.region === 'live')];
  let reading = 'nothing';
  let why = null;
  if (targetState.length) reading = 'target_state';
  else if (governed.length || targetRenamed.length) reading = 'region_state';
  else if (added.length) reading = 'new_node';
  else if (attributed.length) reading = 'region_state';
  // A same-document navigation can select a view without changing any
  // words or ARIA state. Keep the existing reading vocabulary and report
  // the observed URL transition without echoing its parameters.
  else if (diff.navigated) { reading = 'region_state'; why = 'url_changed'; }
  return { reading, ...(why ? { why } : {}), ...(attributed.length ? { attributable: true } : {}), targetState, targetRenamed, governed, added: added.slice(0, 12), removed: diff.removed.slice(0, 12),
    renamed: diff.renamed.slice(0, 6),
    textChanged: diff.textChanged.filter(change => change.region !== 'live').slice(0, 6),
    announced: announced.slice(0, 6), navigated: diff.navigated, reresolved: diff.reresolved, regionsGone: diff.regionsGone };
}

// The shadow `effect` of an op's acts (check, fill, clickPhrase, refine): for
// each act, the region read before its input and again after the op, sorted
// into its reading. `acts`: [{ before, after, gone }] (after null when the
// document went away). Compact: the strongest reading; the acted element
// (`target`); what flipped on it (`flipped`: state, from, to) and in the
// region it governs (`region`: role, name, state, from, to); what appeared
// (`added`: role, name, in). Never a verdict on the op: its `ok` and every
// other field stand as the op gave them.
// Keep the maximum observed multiplicity for a shared region across acts;
// concatenating before/after views of the same removal would double-count it.
function mergeReceiptItems(groups) {
  const kept = new Map();
  for (const group of groups) {
    const seen = new Map();
    for (const item of group) {
      const key = JSON.stringify(item);
      const count = (seen.get(key) ?? 0) + 1;
      seen.set(key, count);
      if (count > (kept.get(key)?.count ?? 0)) kept.set(key, { item, count });
    }
  }
  return [...kept.values()].flatMap(({ item, count }) => Array.from({ length: count }, () => item));
}
// The reader retains Node references for the target and each region root.
// Descendant paths/names are observations, not Node identities. Build the
// receipt diff only from pairs those retained references actually establish;
// leave the classifier's positional diff untouched.
function receiptSnapshots(before, after) {
  if (!before?.ok || !after?.ok) return { before, after, targetGone: false, removed: [] };
  const modern = before.regions.some(region => region.identity) && after.regions.some(region => region.identity);
  const targetGone = after.target?.connected === false || (modern && after.reresolved === true);
  const targetSurvives = after.target?.connected === true && after.reresolved !== true;
  const a = [], b = [], removed = [];
  const pair = (was, now, left, right, key) => {
    if (!left || !right || left.r !== right.r) return;
    const clean = node => ({ ...node, k: key, ...(node.stand === 1 ? { t: 0 } : {}) });
    a.push({ ...was, nodes: [clean(left)] });
    b.push({ ...now, nodes: [clean(right)], gone: false });
  };
  if (targetSurvives) {
    const find = snapshot => snapshot.regions.flatMap(region => region.nodes
      .filter(node => node.t === 1 && node.stand !== 1).map(node => ({ region, node })))[0];
    const left = find(before), right = find(after);
    if (left && right) pair(left.region, right.region, left.node, right.node, 'target');
  }
  for (let index = 0; index < before.regions.length; index++) {
    const was = before.regions[index], now = after.regions[index];
    if (!now) continue;
    if (was.kind === 'nearby') {
      // Nearby lifecycle facts have their own retained-root/redraw guards in
      // the reader. A positional replacement cannot prove a state transition.
      if (now.reresolved !== true) { a.push(was); b.push(now); }
      continue;
    }
    const root = was.nodes.find(node => node.k === '');
    if ((now.gone === true && !now.frozen && !now.unsure) || now.reresolved === true) {
      const redrawn = now.reresolved === true && was.identity && now.identity
        && ['tag', 'role', 'name'].every(key => was.identity[key] === now.identity[key]);
      if (!redrawn && root && (root.n || root.tx)) removed.push({ region: was.kind, r: root.r, n: root.n, ...(root.tx ? { tx: root.tx } : {}) });
      continue;
    }
    // Legacy global re-resolution does not distinguish roots from targets.
    if (after.reresolved === true && !modern) continue;
    const currentRoot = now.nodes.find(node => node.k === '');
    // An empty visible inventory is not a lost Node: the reader still holds
    // the live root. Keep its observed announcement, but no descendant or
    // inferred prior state, only when the retained-root protocol proves it.
    if (was.kind === 'live' && now.kind === 'live' && was.nodes.length === 0 && currentRoot
      && was.identity?.tag && was.identity.tag === now.identity?.tag
      && !['gone', 'frozen', 'unsure', 'reresolved'].some(flag => was[flag] || now[flag])
      && !before.cut && !after.cut) {
      a.push(was);
      b.push({ ...now, nodes: [currentRoot] });
      continue;
    }
    if (root?.t === 1 && root.stand !== 1) continue; // already paired above
    pair(was, now, root, currentRoot, 'root');
  }
  return { before: { ...before, regions: a }, after: { ...after, regions: b }, targetGone, removed };
}
function receiptInventory(before, after, diff) {
  const result = { added: [], removed: [], counts: [] };
  if (!before?.ok || !after?.ok) return result;
  const keyOf = node => JSON.stringify([node.r, node.n || node.tx || '']);
  const bags = nodes => {
    const bag = new Map();
    for (const node of nodes) {
      const key = keyOf(node), entry = bag.get(key);
      if (entry) entry.count++; else bag.set(key, { node, count: 1 });
    }
    return bag;
  };
  for (let index = 0; index < Math.max(before.regions.length, after.regions.length); index++) {
    const was = before.regions[index], now = after.regions[index];
    const kind = was?.kind ?? now?.kind;
    if (kind === 'nearby' || now?.frozen || now?.gone || now?.reresolved || !was || !now) continue;
    const prior = was?.nodes ?? [], current = now?.nodes ?? [];
    const a = bags(prior), b = bags(current);
    const removed = [], added = [];
    const evidence = was?.path ?? now?.path ?? index;
    for (const key of new Set([...a.keys(), ...b.keys()])) {
      const from = a.get(key)?.count ?? 0, to = b.get(key)?.count ?? 0;
      const node = a.get(key)?.node ?? b.get(key).node;
      if (!(node.n || node.tx)) continue;
      const entry = { region: kind, r: node.r, n: node.n, ...(node.tx ? { tx: node.tx } : {}), evidence };
      for (let n = 0; n < Math.abs(from - to); n++) (from > to ? removed : added).push(entry);
    }
    for (const role of new Set([...removed, ...added].map(node => node.r))) {
      const from = prior.filter(node => node.r === role).length, to = current.filter(node => node.r === role).length;
      const gone = removed.filter(node => node.r === role), fresh = added.filter(node => node.r === role);
      const renames = [...diff.renamed, ...diff.textChanged].some(change => change.region === kind && change.r === role);
      const duplicate = [...a.values(), ...b.values()].some(entry => entry.node.r === role && entry.count > 1);
      const refoundControl = after.reresolved === true && role === before.target?.role
        && current.some(node => node.r === role && node.n === before.target?.name);
      const summarized = refoundControl || renames || duplicate || gone.length > 3 || fresh.length > 3;
      if (kind !== 'live' && from !== to && summarized) result.counts.push({ role, from, to, in: kind, evidence });
      // A net name count cannot distinguish removal from hiding, movement or
      // renaming. Only aggregate counts are supported by this inventory.
    }
  }
  return result;
}

// What the owner typed blindly must not come back cut short. The owner's scrub
// of a finished reply knows a typed value whole (by its digest; by its words
// too while the vault can name it). A quote clipped below is a prefix of the
// value, no longer the value, and would pass that scrub as ordinary words. So
// the owner hands its mask over once, and every page text the receipt quotes
// passes it BEFORE it is clipped. None handed over (a test, a tool reading
// snapshots): the texts are quoted as read. A mask that throws, or answers
// with anything but text, gives no receipt at all.
let receiptTextMask = null;
export function setReceiptTextMask(mask) { receiptTextMask = typeof mask === 'function' ? mask : null; }

const READING_ORDER = ['target_state', 'region_state', 'new_node', 'nothing', 'unreadable'];
export function ariaEffectOf(acts) {
  const readings = [];
  for (const act of acts) {
    if (!act?.before?.ok) continue;
    if (act.gone || !act.after) {
      readings.push({ reading: 'unreadable', why: [act.gone ? 'new_document' : act.targetGone === true && act.before.cut !== true ? 'target_gone' : 'unread', ...(act.before.cut === true ? ['the region was too large to compare fully'] : [])].join(', '), target: act.before.target,
        ...(!act.gone && act.targetGone === true && act.before.cut !== true ? { targetGone: true,
          removed: [{ r: act.before.target?.role, n: act.before.target?.name }] } : {}) });
      continue;
    }
    // Verdicts use exactly the original diff; identity gates affect receipt
    // evidence only, never ok, activated, reading or attribution.
    const rawDeclared = [];
    const raw = diffAriaRegions(act.before, act.after, { declaredStateChanges: rawDeclared });
    const verdict = classifyAriaEffect(raw);
    const observed = receiptSnapshots(act.before, act.after);
    const declaredStateChanges = [];
    const maskedChanges = new Map();
    const diff = diffAriaRegions(observed.before, observed.after, { declaredStateChanges, maskedChanges });
    const effect = { ...classifyAriaEffect(diff), reading: verdict.reading };
    delete effect.attributable;
    if (verdict.attributable === true) effect.attributable = true;
    // The classifier's own reason for its reading (a same-document address
    // change) belongs to the verdict as well: kept as it gave it unless the
    // receipt has its own reason below. A reading that rests on the address
    // alone is scoped as the quiet reading it replaces (addressOnly), so the
    // changed address part and what was seen near the control stay said.
    delete effect.why;
    if (verdict.why) effect.why = verdict.why;
    if (act.after.reresolved === true) effect.targetRenamed = [];
    if (observed.targetGone) {
      effect.targetState = [];
      if (['tag', 'role', 'name'].some(key => act.before.target?.[key] !== act.after.target?.[key])) effect.reresolved = false;
    }
    // Receipt evidence is netted independently of the frozen classifier.
    // Only retained references pair state observations. Counts describe the
    // complete region inventories, without identifying inserted/deleted Nodes.
    const incomplete = act.before.cut === true || act.after.cut === true;
    const inventory = receiptInventory(act.before, act.after, raw);
    const vanished = incomplete ? [] : (observed.removed ?? []);
    const counts = incomplete ? [] : inventory.counts;
    const additions = incomplete ? [] : (effect.added ?? []).filter(node => node.region === 'nearby');
    if (!incomplete && observed.targetGone
      && !vanished.some(node => node.r === act.before.target?.role && node.n === act.before.target?.name)) {
      vanished.push({ r: act.before.target?.role, n: act.before.target?.name });
    }
    const panelStates = [];
    const shown = (act.after.regions ?? []).flatMap((now, index) => {
      const was = act.before.regions[index];
      if (now.kind !== 'nearby' || !now.panel || now.reresolved === true) return [];
      const before = was?.panel ?? now.prior;
      if (!before) return [];
      const changes = PANEL_FACTS.filter(prop => (before[prop] ?? null) !== (now.panel[prop] ?? null))
        .map(prop => ({ region: 'nearby', r: was?.role ?? now.role, n: was?.name || now.name || '', prop,
          from: before[prop] ?? null, to: now.panel[prop] ?? null }));
      const opens = change => change.prop === 'hidden' || change.prop === 'aria-hidden' ? change.to === false : change.to === true;
      const known = changes.filter(change => change.from !== null && change.to !== null);
      if (now.closeOnly === true && now.panel.shown === true && known.some(opens) && known.every(opens)) return [{ role: was?.role ?? now.role, name: was?.name || now.name || '' }];
      // Include even a declared state becoming unknown, which is diagnostic
      // evidence only. Attribution continues to use panelTurn above.
      panelStates.push(...changes);
      return [];
    });
    // R4 piece 2 (CARDLADDER item 4): a row press that changed a select its page-drawn list mirrors. The change is the raw
    // diff's own (a combobox's value turned in the region, which the receipt's identity gate cannot pair); the field's name is
    // read after the act (src/browser-kernel-isolated-dom.mjs, MIRROR: the select whose list holds the pressed row). Said as
    // that field's value changed, never with a value: a card's month or year is a card part.
    const valueTurned = [...(raw.stateChanges ?? []), ...(raw.targetChanges ?? []), ...rawDeclared]
      .some(change => change?.prop === 'value' && change.r === 'combobox' && change.from !== change.to);
    const mirrorStates = valueTurned && typeof act.mirrorAfter?.name === 'string' && act.mirrorAfter.name !== ''
      ? [{ region: 'nearby', r: 'combobox', n: act.mirrorAfter.name, prop: 'value', from: '…', to: '…', redacted: true, changed: true }] : [];
    const disputed = ['targetChanges', 'stateChanges', 'renamed', 'textChanged', 'added', 'removed']
      .some(key => raw[key].length > diff[key].length) || rawDeclared.length > declaredStateChanges.length;
    readings.push({ ...effect, added: additions, removed: vanished, counts, shown, targetGone: observed.targetGone,
      ...(verdict.why === 'url_changed' ? { addressOnly: true } : {}),
      ...(incomplete ? { why: 'the region was too large to compare fully' } : disputed && !vanished.length && !counts.length ? { why: 'unread' } : {}),
      declaredStateChanges: [...declaredStateChanges, ...panelStates, ...mirrorStates], target: act.before.target,
      maskedChanges, maskTarget: (observed.after?.regions ?? []).flatMap(region => region.nodes ?? []).find(node => node.t === 1 && node.mask) });
  }
  if (readings.length === 0) return null;
  readings.sort((a, b) => READING_ORDER.indexOf(a.reading) - READING_ORDER.indexOf(b.reading));
  const best = readings[0];
  // A page text as the receipt may quote it: masked first, clipped after.
  const masked = new Map();
  const said = value => {
    const text = `${value ?? ''}`;
    if (receiptTextMask === null || text === '') return text;
    if (!masked.has(text)) {
      const answer = receiptTextMask(text);
      if (typeof answer !== 'string') throw new TypeError('the receipt text mask answered without text');
      masked.set(text, answer);
    }
    return masked.get(text);
  };
  const label = target => (target ? `${target.role ?? target.tag ?? ''}${target.name ? ` "${said(target.name).slice(0, 60)}"` : ''}`.trim() : null);
  // Only the acted field or a quoted change supplies mask evidence. Keep
  // retained-reference candidates, then select after the receipt's own limits;
  // an unrelated credential inventory must never enlarge an act reply.
  const masks = new Map();
  const keepMask = (effect, change = null) => {
    const node = change === null ? effect.maskTarget : effect.maskedChanges?.get(change);
    if (!node || (change !== null && node.mask.changed !== true)) return;
    const mask = { role: node.r, name: said(node.n).slice(0, 60), ...node.mask };
    const key = JSON.stringify(mask);
    if (masks.size < 4 && !masks.has(key)) masks.set(key, mask);
  };
  if (label(best.target)) keepMask(best);
  const flipped = readings.flatMap(effect => (effect.targetState ?? []).map(change => ({ effect, change }))).slice(0, 4)
    .map(({ effect, change }) => {
      if (change.prop === 'value') keepMask(effect);
      return { state: change.prop, from: change.from, to: change.to };
    });
  const region = readings.flatMap(effect => [...(effect.governed ?? []), ...(effect.targetRenamed ?? [])
    .map(change => ({ ...change, n: change.from }))].map(change => ({ effect, change }))).slice(0, 4)
    .map(({ effect, change }) => {
      if (change.prop === 'value') keepMask(effect, change);
      return { role: change.r, name: said(change.n).slice(0, 60), state: change.prop, from: change.from, to: change.to };
    });
  const added = mergeReceiptItems(readings.map(effect => effect.added ?? [])).slice(0, 3)
    .map(node => ({ role: node.r, name: said(node.n || node.tx).slice(0, 60), in: node.region }));
  const qualifiers = {};
  if (best.reading === 'nothing' || best.targetGone === true || readings.length > 1
    || readings.some(effect => effect.shown?.length || effect.declaredStateChanges?.length || effect.counts?.length || effect.removed?.length || effect.why === 'the region was too large to compare fully'
      || effect.addressOnly === true)) {
    qualifiers.scope = 'control';
    const quiet = readings.filter(effect => effect.reading === 'nothing' || effect.targetGone === true || effect.addressOnly === true);
    const clipped = (value, limit = 40) => {
      const points = [...String(value ?? '')];
      return points.slice(0, limit).join('') + (points.length > limit ? '…' : '');
    };
    // (A state's value inside a composed line: text is masked, the rest kept.)
    const saidState = value => (typeof value === 'string' ? said(value) : value);
    const changedWords = (was, now) => {
      const from = said(was), to = said(now);
      const a = [...from], b = [...to];
      const first = clipped(from), last = clipped(to);
      if (was === now || first !== last) return { from: first, to: last };
      let at = 0;
      while (at < a.length && at < b.length && a[at] === b[at]) at++;
      return { from: `…${clipped(a.slice(at).join(''), 39)}`, to: `…${clipped(b.slice(at).join(''), 39)}` };
    };
    const removed = mergeReceiptItems(readings.map(effect => (effect.removed ?? []).filter(node => node.region !== 'live'))).slice(0, 3)
      .map(node => ({ role: node.r, name: clipped(said(node.n || node.tx)) }));
    const text = readings.flatMap(effect => [...(effect.textChanged ?? []), ...(effect.renamed ?? []).filter(change => change.region !== 'live').map(change => ({ ...change, n: change.from }))]
      .map(change => ({ effect, change }))).slice(0, 3)
      .map(({ effect, change }) => {
        if (!change.prop) keepMask(effect, change);
        return { role: change.r, name: clipped(said(change.n)), ...changedWords(change.from, change.to) };
      });
    const announced = [...quiet.flatMap(effect => (effect.announced ?? []).map(change => ({ effect, change }))),
      ...readings.flatMap(effect => (effect.declaredStateChanges ?? []).filter(change => change.region === 'live').map(change => ({ effect, change })))]
      .map(({ effect, change }) => ({ effect, change,
        text: clipped(change.prop ? said(`${change.r ?? ''} ${said(change.n)} ${change.prop} ${saidState(change.from)}→${saidState(change.to)}`) : said(change.to ?? change.tx ?? change.n), 60) }))
      .filter(({ text }) => text.trim()).slice(0, 2)
      .map(({ effect, change, text }) => {
        if (!change.prop || change.prop === 'value') keepMask(effect, change);
        return text;
      });
    const shown = readings.flatMap(effect => effect.shown ?? []).slice(0, 3)
      .map(node => ({ role: node.role, name: clipped(said(node.name)) }));
    const state = readings.flatMap(effect => (effect.declaredStateChanges ?? []).filter(change => change.region !== 'live')
      .map(change => ({ effect, change }))).slice(0, 4)
      .map(({ effect, change }) => {
        if (change.prop === 'value') keepMask(effect, change);
        return { role: change.r, name: clipped(said(change.n)), prop: change.prop, from: change.from, to: change.to, ...(change.changed === true ? { changed: true, redacted: true } : {}) };
      });
    const count = mergeReceiptItems(readings.map(effect => effect.counts ?? [])).slice(0, 3)
      .map(({ role, from, to }) => ({ role, from, to }));
    const reresolved = readings.some(effect => effect.reresolved === true);
    if (removed.length || text.length || announced.length || shown.length || state.length || count.length || reresolved) qualifiers.near = {
      ...(count.length ? { count } : {}),
      ...(shown.length ? { shown } : {}), ...(state.length ? { state } : {}), ...(reresolved ? { reresolved: true } : {}),
      ...(removed.length ? { removed } : {}), ...(text.length ? { text } : {}), ...(announced.length ? { announced } : {}),
    };
    const elsewhere = {};
    for (const { before, after } of acts) {
      if (!before?.ok || !after?.ok) continue;
      if (!elsewhere.address && before.url !== after.url) {
        try {
          const a = new URL(before.url), b = new URL(after.url);
          for (const [key, part] of [['pathname', 'path'], ['search', 'query'], ['hash', 'hash']]) {
            if (a[key] !== b[key]) { elsewhere.address = part; break; }
          }
        } catch { /* An unreadable address gives no address claim. */ }
      }
      // Whole-body totals do not locate a change outside the observed region.
      // Do not project them as elsewhere evidence, including legacy snapshots.
      // The address is already in the primary reads; it needs no extra work.
    }
    if (Object.keys(elsewhere).length) qualifiers.elsewhere = elsewhere;
  }
  const reasons = readings.map(effect => effect.why
    ?? (readings.length > 1 && effect.reading === 'unreadable' ? 'unread' : null)).filter(Boolean);
  const effect = {
    reading: best.reading,
    ...qualifiers,
    ...(readings.some(effect => effect.attributable === true) ? { attributable: true } : {}),
    ...(label(best.target) ? { target: label(best.target) } : {}),
    ...(flipped.length ? { flipped } : {}),
    ...(masks.size ? { masks: [...masks.values()] } : {}),
    ...(region.length ? { region } : {}),
    ...(added.length ? { added } : {}),
    ...(reasons.length ? { why: [...new Set(reasons)].join(', ') } : {}),
    ...(readings.length > 1 ? { acts: readings.length } : {}),
  };
  // The target's computed role (an ARIA role, never the label's words) rides beside the
  // receipt for the act record, unserialized as `lineage` is: no agent field, no bytes.
  if (typeof best.target?.role === 'string' && best.target.role !== '') {
    Object.defineProperty(effect, 'targetRole', { value: best.target.role, enumerable: false, configurable: true });
  }
  // HINT29: the acted control's accessible name as the reader read it (bounded), the same way: the act record keys the control
  // as the surface shows it from this, never from the agent's words, when the effect was read.
  if (typeof best.target?.name === 'string' && best.target.name !== '') {
    Object.defineProperty(effect, 'targetName', { value: best.target.name, enumerable: false, configurable: true });
  }
  return effect;
}
