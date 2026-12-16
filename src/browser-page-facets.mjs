// Facets (2026-09-26): a results page's filtering machinery compiled into one
// typed call. `refine {filters, sort}` finds the page's facet groups (lists of
// checkboxes, radios, links or pills; min/max boxes; sliders; selects), its
// sort control, its applied-filter chips and its result count; maps each
// criterion to one group by the words of its title (with generic synonyms:
// price/cost, mileage/miles/odometer, make/brand/manufacturer…); applies it by
// the control's own kind with trusted input — a box checked by the pointer, a
// range typed, a slider moved by its keys to the nearest allowed value at or
// inside the bound, never past it, a sort chosen by its words — and verifies
// each criterion on the page as it stands after it settled: the control's
// state, an applied chip, a changed result count or address. Nothing is
// guessed: a criterion no group names is `unmapped`, one several groups name
// is `ambiguous` with the candidates.
//
// Every rule here is for a class of widget, never a site. The page side is one
// self-contained function (facetsInDocument), read unwatched through the
// kernel's isolated world only — never the page's own. An act finds its
// element again by the path a look gave it (checked in the isolated world
// to be the same element) and presses it through the driver's locator, whose
// engine runs in the driver's own world; nothing is ever clicked by script.
import { pageFunctionOfText } from './page-function-text.mjs';
import { rangeWordsPlan } from './facet-range-words.mjs';
import { currentOp } from './apc-op-bounds.mjs';
import { composeSecretPageFunction } from './browser-kernel-surface-model.mjs';
import { facetButtonName } from './browser-page-facet-button-name.mjs';
import { CLICK_DELIVERED, extractInDocument } from './browser-page-surface-actions.mjs';
import { rangeBound } from './pure/range-bound.mjs';
import { controlName, countlessKeys, countText, nameKeys, optionCount } from './pure/control-name.mjs';
import { amountsRead } from './pure/task-range-options.mjs';
import { createConsentRecovery } from './browser-page-consent-recovery.mjs';
import { admittedPointerClick, pointerCaptureIsLocal, closedPointerCaptureIsAbsent } from './browser-kernel-isolated-dom.mjs';
import {
  addressCarries, addressProtocol, addressText, changeOf, confirmRule, copyAddress, familyOf, keepRule, learnAddress, linkChange,
  linksCarryingInDocument, parseAddress, protocolRecord, readsStrongly, refuteRule, ruleFor, ruleWrites, sameAddress, seenOf, writeFacet, writeLink,
} from './browser-page-facet-address.mjs';
import { refineAbsenceUnchecked, refineContract, refineReadyCall } from './pure/refine-contract.mjs';
import { byHandNeeds, byHandRoutes } from './pure/by-hand-route.mjs';
// FILTERFIX36 begin
import { coverLayered, filterFixActs, filterFixOn, groupListingInDocument, groupListingSaid, keepHeldAfterClose, refineHeld, sortWordsInDocument, sortWordsSaid, unmappedSees } from './browser-page-filterfix.mjs';
import { addressWitness, linkAddressReached, linkAddressTaken } from './pure/address-witness.mjs';
import { chipFold, chipSpread, toggleChipMatch, toggleChipWords } from './pure/toggle-chip-match.mjs';
import { pressChoiceLabel, recoverRefineCoveredScroll } from './browser-page-surface-actions.mjs';
// FILTERFIX36 end
import { pickerOptions } from './browser-page-widgets.mjs'; // REL0105 H3 R3: the picker's opened-list finder, reused

export const FACETS_SCHEMA = 'apc-facets.v1';
export const REFINE_SCHEMA = 'apc-refine.v1';
// SCANCOST32: a scan left incomplete inside its time (its default budget, in
// the scanner) was cut by a count: more time cannot read past that.
const SCAN_BUDGET_MS = 700;
const cutByTime = facts => facts?.complete === false && !(Number.isFinite(facts.ms) && facts.ms < SCAN_BUDGET_MS);
// SCANCOST32 (FC-0275): how long a press that has answered is held, from the
// moment its input was delivered, on a page whose own calls keep its wait open. Nothing tells a page's
// calls from the press's, so the length of a wait on the network says only how
// busy the page is: a late call is seen if other traffic happens to keep the wait
// open, and an answer on a busy page costs seconds that prove nothing. This says
// how long instead. Why 3 s: the late undoings met in review came at +2.2 and
// +2.7 s, and of 95 live refines none fell late at all (the three that said
// dropped_after_apply were a slider's snapped stop). What falls after it is the
// stated limit, and a reply it cut says so (`heldFor`, the true time since the
// press). A press whose answer has not shown, or no longer shows, is never cut:
// it waits as it ever did. Nor is one with a call it began still out a short
// grace past the window (the runtime's pressCallsBack): results that move then
// are not its answer.
export const REFINE_HOLD_WINDOW_MS = 3_000;
// SORT-LATE-RELOAD-0104 begin
// The most a sort's verdict waits, once its act is done and its first look said only "selected", for the page's own
// navigation still on its way (a select whose change reloads the page): the network ceiling refine's own full settle
// already gives a main-frame navigation (the runtime's settle hook: networkCeilingMs 5 s). Asked only where one is
// pending; a page that does not navigate never waits for it.
export const SORT_RELOAD_WAIT_MS = 5_000;
// SORT-LATE-RELOAD-0104 end
// Shared by inventory exploration and direct facet/panel continuation.
export const DISCLOSURE_EXPANSION_LIMIT = 8;

const frozen = value => Object.freeze(value);

/**
 * The page side: one bounded look at the document (and its open shadow
 * roots) that answers the facet groups, the sort control, the applied chips,
 * the result count, the controls that open a filter panel and the ones that
 * commit it. With `{ paths: true }` it also answers, for every `at`, where the
 * element is (a path of tags a driver's selector engine finds, open shadow
 * roots crossed as their hosts' children) and a fingerprint of what it is,
 * so an act presses exactly what was read.
 * Runs in the page; closes over nothing but the secret display contract.
 */
function facetsInDocumentSource(options = {}) {
  const withPaths = options?.paths === true;
  const withFinishWitnesses = options?.finishWitnesses === true;
  // PROVENFILTER (0.10.4): asked (`formAttributes`), a form whose markup itself says method="get" is marked `formGet` (the
  // HTML default fills in GET for a bare <form>, which says nothing). Not asked, every read is as it was.
  const withFormAttributes = options?.formAttributes === true;
  const withHeld = options?.alreadyHeld === true || options?.internal === true;
  // (Refine's own read of rows a press swaps: `drawn`, `removers`, `beside`.)
  const withSwaps = options?.swaps === true;
  const heldMenus = [];
  const holdElements = options?.holdElements === true;
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  const fingerprintOf = __APC_FACET_FINGERPRINT__;
  const buttonName = __APC_FACET_BUTTON_NAME__;
  // R6 step 1 (journal only; refine's own looks ask it): when this read began, the
  // document's last change of any kind as the settle wait's change record in this
  // world has it (none: no record here), its open shadow roots, a digest of the
  // controls' states a script can set with no change to the document (a box's
  // checked, a select's choice, a number's value, a text's length), and whether
  // anything animates. Taken before the scan's own clock starts (its budget is the
  // scan's alone); nothing of it is read by the scan below.
  const lookStamp = options?.lookStamp === true ? (() => {
    try {
      const at = performance.now();
      const record = globalThis.__apcSurfaceSettleV4;
      let digest = 0x811c9dc5;
      let controls = 0;
      const mix = text => { for (let i = 0; i < text.length; i += 1) { digest ^= text.charCodeAt(i); digest = Math.imul(digest, 0x01000193) >>> 0; } };
      for (const element of document.querySelectorAll('input, select, textarea')) {
        if (controls >= 4000) break;
        controls += 1;
        const type = `${element.type ?? ''}`.toLowerCase();
        if (element.tagName === 'SELECT') mix(`s${element.selectedIndex};`);
        else if (type === 'checkbox' || type === 'radio') mix(`c${element.checked ? 1 : 0}${element.indeterminate ? 1 : 0};`);
        else if (['number', 'range', 'date', 'month', 'week', 'time', 'datetime-local'].includes(type)) mix(`n${element.value};`);
        else if (type === 'password' || type === 'hidden' || type === 'file') mix('-;');
        else mix(`t${`${element.value ?? ''}`.length};`);
      }
      let animating = false;
      try { animating = typeof document.getAnimations === 'function' && document.getAnimations().some(one => one.playState === 'running'); } catch { animating = true; }
      return { at, record: Boolean(record), lastAny: Number.isFinite(record?.lastAny) ? record.lastAny : null,
        shadow: Number.isFinite(record?.rootCount) ? record.rootCount : null, controls, digest: digest.toString(16), animating };
    } catch { return null; }
  })() : null;
  const started = performance.now();
  const budgetMs = Number.isFinite(options?.budgetMs) ? Math.min(Math.max(options.budgetMs, 50), 2_000) : 700;
  let complete = true;
  // What a look shows in full: a label, a list or an inventory it cut short
  // (read, just not all of it) is no complete inventory — never a look cut
  // short in time (complete), which is looked at again.
  let exhaustive = true;
  const late = () => {
    if (performance.now() - started > budgetMs) { complete = false; return true; }
    return false;
  };
  const elements = [];
  const indexes = new Map();
  const at = element => {
    if (!withPaths || !element) return null;
    let index = indexes.get(element);
    if (index === undefined) {
      index = elements.length;
      elements.push(element);
      indexes.set(element, index);
    }
    return index;
  };
  // (HIDDENMARKS01431, refine: the words this reader reads, tests against its own word lists and returns are in the one
  // TEXT form (src/pure/control-name.mjs: format characters are no part of what a label says). Two of them keep the
  // reading they always had here, a SPACE: a zero-width space, which pages also write between two things they draw
  // apart, and the byte-order mark (to JavaScript a space). The one exception: between two small letters or two digits
  // of one run of text it is a place a line may break, and nothing a person reads ("Pr[ZWSP]ice" is Price, "1[ZWSP]000"
  // is 1000; "New[ZWSP]York" stays two words).)
  const normText = text => `${text ?? ''}`.replace(/(?<=\p{Ll})[\u200b\ufeff]+(?=\p{Ll})|(?<=\p{N})[\u200b\ufeff]+(?=\p{N})/gu, '').replace(/[\u200b\ufeff]/gu, ' ')
    .normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/[\s\u00a0]+/gu, ' ').trim();
  // REFINEOPPOSITES01015 round 2 (the routing seat's ruling M2: the opposite reader reads a label's marks both ways): where
  // this form took a mark out from between two letters ("Without[ZWSP]breakfast" read "Withoutbreakfast"), the same words
  // with that mark read as a space are kept beside it (round 5: on the option itself, option.spellings), for the opposite reader alone.
  // (Round 3, the routing seat's ruling, measured on v0.10.14.31.10-sealed in real Chrome: the PC's page reader reads exactly
  //  ZWSP and BOM as a space between words and keeps every other mark (WJ, SHY, ZWNJ, ZWJ, LRM, RLM, the bidi isolates) as
  //  a character, which its opposite check then splits words on. So a spaced reading made only by a ZWSP or a BOM is a word
  //  break the page wrote (spellings.broken); one made by any mark is a reading the relational checks may weigh (spellings.spaced).)
  // (Round 4, the verify of 9d70cd802 MUST-FIX 1: the first 64 marked texts the reader met filled the table, filter titles,
  //  options and every other text alike, so past them a label lost its spaced reading and "Without[ZWSP]breakfast" was
  //  checked. Round 4 recorded to a bound of 4,096 and kept what the labels hold, capped at 256: round 5 below removes both.)
  // (Round 5, the verify of 23ba4b009 MUST-FIX 1, the same class one level up: SPELLINGS_KEPT (256) dropped a label's reading
  //  past 256 held labels, so a page with 300 or 1,000 soft-hyphened facet texts mapped "Withoutbreakfast". The routing seat's
  //  ruling: no table size decides a label's own reading. So no cap at all: every marked text's spellings are recorded while
  //  reading (one entry per distinct text; the reader's own time bound ends a read long before this grows), and at the
  //  return EACH OPTION carries its own (option.spellings: { spaced, broken }), found by its label alone: the label's own
  //  key exactly, else the runs of its words that are keys (a label assembled from several texts). No page-wide table is
  //  sent: the planner reads the option's own (spacedOf).)
  const gluedSpaced = new Map();
  const gluedBroken = new Map();
  const norm = text => {
    const out = normText(text);
    if (/\p{L}\p{Cf}+\p{L}/u.test(`${text ?? ''}`)) {
      const spaced = normText(`${text ?? ''}`.replace(/(?<=\p{L})\p{Cf}+(?=\p{L})/gu, ' '));
      if (spaced !== out && !gluedSpaced.has(out)) gluedSpaced.set(out, spaced);
      const broken = normText(`${text ?? ''}`.replace(/(?<=\p{L})[\u200b\ufeff]+(?=\p{L})/gu, ' '));
      if (broken !== out && !gluedBroken.has(out)) gluedBroken.set(out, broken);
    }
    return out;
  };
  // The keys one label holds: its own text exactly; else each run of its own words that is a glued text (a label joined from
  // several texts, each normalised on its own). Looked up from the label's words alone (at most 40 words, so at most 820
  // runs), so neither the table's order nor its size changes what a label holds, nor what it costs.
  const keysOf = (label, table) => {
    if (table.size === 0) return [];
    if (table.has(label)) return [label];
    const words = label.split(' ').slice(0, 40);
    const keys = [];
    for (let from = 0; from < words.length; from += 1) {
      for (let to = from + 1; to <= words.length; to += 1) {
        const run = words.slice(from, to).join(' ');
        if (table.has(run)) keys.push(run);
      }
    }
    return keys;
  };
  // A label read with each glued text it holds put back as the page wrote it (spaced, or broken), as spacedOf reads it.
  const readingsOf = (label, keys, table) => [...new Set(keys.map(glued => label.split(glued).join(table.get(glued))))].slice(0, 4);
  const spellingsOnto = facts => {
    for (const group of Array.isArray(facts.groups) ? facts.groups : []) {
      for (const option of Array.isArray(group?.options) ? group.options : []) {
        if (typeof option?.label !== 'string' || !option.label) continue;
        const spaced = readingsOf(option.label, keysOf(option.label, gluedSpaced), gluedSpaced);
        const broken = readingsOf(option.label, keysOf(option.label, gluedBroken), gluedBroken);
        if (spaced.length > 0 || broken.length > 0) option.spellings = { ...(spaced.length > 0 ? { spaced } : {}), ...(broken.length > 0 ? { broken } : {}) };
        else delete option.spellings;
      }
    }
    // (Round 5: the options carry their own; no page-wide index is sent: on a page of 3,000 marked options it doubled the
    //  facts for nothing the planner reads.)
    delete facts.spaced;
    delete facts.broken;
  };
  const up = node => node?.parentElement ?? (node?.parentNode instanceof ShadowRoot ? node.parentNode.host : null);
  const holds = (ancestor, node) => {
    for (let current = node; current; current = up(current)) if (current === ancestor) return true;
    return false;
  };
  const shownMemo = new Map();
  const shown = element => {
    if (!element || element.nodeType !== 1) return false;
    let value = shownMemo.get(element);
    if (value === undefined) {
      value = element.getClientRects().length > 0
        && (typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true }));
      shownMemo.set(element, value);
    }
    return value;
  };
  // One read an element, kept for this scan only (FACETSCAN: for pure reads; the scan writes nothing).
  const memoSort = read => {
    const memo = new Map();
    return element => {
      if (!memo.has(element)) memo.set(element, read(element));
      return memo.get(element);
    };
  };
  // Rendered but only for a screen reader (a one-pixel, clipped label) —
  // told by its box when it is drawn, by its style when its panel is closed.
  const tiny = memoSort(element => {
    if (shown(element)) {
      const box = element.getBoundingClientRect();
      return box.width <= 2 && box.height <= 2;
    }
    const style = getComputedStyle(element);
    return /^rect\(\s*0(?:px)?[\s,]+0/u.test(style.clip) || style.clipPath === 'inset(50%)'
      || (style.position === 'absolute' && Number.parseFloat(style.width) <= 2 && Number.parseFloat(style.height) <= 2);
  });
  const classOf = element => `${typeof element?.className === 'string' ? element.className
    : element?.getAttribute?.('class') ?? ''} ${element?.id ?? ''}`;
  const sensitive = element => {
    try { return `${element.type ?? ''}`.toLowerCase() === 'password' || secret.classify(element) !== null; } catch { return true; }
  };
  // How a control would write itself into an address: its own name, its
  // value, and its form's way of sending (a GET to this page is an address).
  const nameOfControl = element => {
    const name = element?.getAttribute?.('name');
    const token = nodeId(element);
    if (element && !fieldNodes.has(token)) {
      if (fieldNodes.size < 256) fieldNodes.set(token, new WeakRef(element));
      else nodeIds.fieldOverflow = true;
    }
    return { nodeId: token, ...(name ? { name: `${name}`.slice(0, 80) } : {}) };
  };
  // Weak keys retain no detached nodes; tokens are scoped to this document.
  const nodeIds = globalThis.__apcFacetNodeIds ??= { nodes: new WeakMap(), next: 0 };
  // A moved/hidden original is still present even when no facet emits it.
  // Weak references bound this detached-node check without retaining DOMs.
  const fieldNodes = nodeIds.fieldNodes ??= new Map();
  for (const [token, reference] of fieldNodes) {
    const element = reference.deref();
    if (!element || element.ownerDocument !== document || !(element.isConnected ?? document.contains(element))) fieldNodes.delete(token);
  }
  const nodeId = element => {
    if (!element) return null;
    if (!nodeIds.nodes.has(element)) nodeIds.nodes.set(element, ++nodeIds.next);
    return `${performance.timeOrigin}:${nodeIds.nodes.get(element)}`;
  };
  // REL0105 H3 R2: two controls of one form owner (or none), one type, one name and one value send one pair, one filter.
  // A named box's form owner is said (`form`, a token of this read only, with its own counter so no node's token moves;
  // 0 for none) only where its key is held by controls of more than one form owner: everywhere else every control of the
  // key has one owner, and the facts stay as they were. Found once a read, over the option candidates it already holds,
  // and only on a page with a form; and only in refine's own reads (`formOwners`), so every other read's facts are as before.
  const formTokens = new WeakMap();
  let formTokensNext = 0;
  const formToken = form => {
    if (!form) return 0;
    if (!formTokens.has(form)) formTokens.set(form, formTokensNext += 1);
    return formTokens.get(form);
  };
  const formKeyOf = element => `${element.getAttribute('name') ?? ''}\u0000${element.value ?? ''}\u0000${`${element.type ?? ''}`.toLowerCase()}`;
  let formSplit = null;
  const formSplitKeys = () => {
    if (formSplit !== null) return formSplit;
    formSplit = new Set();
    if (!(document.forms ? document.forms.length > 0 : document.querySelector('form') !== null)) return formSplit;
    const owners = new Map();
    for (const element of optionNodes) {
      if (element.tagName !== 'INPUT' || !element.getAttribute('name')) continue;
      const key = formKeyOf(element), owner = element.form ?? null;
      if (!owners.has(key)) owners.set(key, owner);
      else if (owners.get(key) !== owner) formSplit.add(key);
    }
    return formSplit;
  };
  const ownNameOf = option => ({ nodeId: nodeId(option.element), ...(typeof option.value === 'string' && option.value !== '' ? { value: option.value } : {}),
    ...(option.name ? { name: option.name } : {}),
    ...(options.formOwners === true && option.name && option.element?.tagName === 'INPUT' && formSplitKeys().has(formKeyOf(option.element)) ? { form: formToken(option.element.form) } : {}) });
  const formOf = form => {
    if (!form || form.nodeType !== 1) return {};
    const method = `${form.getAttribute('method') ?? ''}`.trim().toLowerCase();
    let here = false;
    try {
      const action = new URL(form.getAttribute('action') || location.href, location.href);
      here = action.origin === location.origin && action.pathname === location.pathname;
    } catch { here = false; }
    // R1 (forms, 0.10.4): any submitter of this form that would send other than a GET to this page (its own formmethod or
    // formaction over the form's): refine might press it, so the form's controls are no plain view of the results.
    let formRisk = null;
    try {
      const submitters = [...form.querySelectorAll('button, input')].filter(element => element.tagName === 'BUTTON'
        ? !['button', 'reset'].includes(`${element.getAttribute('type') ?? 'submit'}`.trim().toLowerCase())
        : ['submit', 'image'].includes(`${element.getAttribute('type') ?? ''}`.trim().toLowerCase()));
      for (const submitter of submitters.slice(0, 40)) {
        const sent = sendOf(submitter, form, 'send');
        if (sent.sendMethod) formRisk = { ...formRisk, method: sent.sendMethod };
        if (sent.sendElsewhere && here) formRisk = { ...formRisk, elsewhere: true };
      }
    } catch { formRisk = { unread: true }; }
    return { form: method === 'post' ? 'post' : method === 'dialog' ? 'dialog' : 'get', ...(here ? { formHere: true } : {}), ...(formRisk ? { formRisk } : {}),
      ...(withFormAttributes && method === 'get' ? { formGet: true } : {}) };
  };
  // R1 (forms, 0.10.4): what a press of this submitter would send: its own formmethod and formaction override its form's.
  // Said only where it differs from a GET to this page (`<prefix>Method`, `<prefix>Elsewhere`), so other shapes are unchanged.
  const sendOf = (button, form, prefix) => {
    if (!button || button.nodeType !== 1) return {};
    const owner = button.form ?? form ?? null;
    const raw = `${button.getAttribute('formmethod') ?? ''}`.trim().toLowerCase() || `${owner?.getAttribute?.('method') ?? ''}`.trim().toLowerCase();
    const method = raw === 'post' ? 'post' : raw === 'dialog' ? 'dialog' : 'get';
    let here = false;
    try {
      const action = new URL(button.getAttribute('formaction') || owner?.getAttribute?.('action') || location.href, location.href);
      here = action.origin === location.origin && action.pathname === location.pathname;
    } catch { here = false; }
    return { ...(method !== 'get' ? { [`${prefix}Method`]: method } : {}), ...(here ? {} : { [`${prefix}Elsewhere`]: true }) };
  };

  // The document and its open shadow roots, under one budget.
  const roots = [document];
  const finishControls = [];
  // FINISH PART 2: only the finish read inventories the page's controls no
  // facet, range or sort read classified. One of them may be a way to apply a
  // condition the facets projection has no group for (final-finish-witness.mjs).
  const finishAffordance = 'input,select,textarea,button,a[href],summary,iframe,object,embed,[contenteditable],[aria-haspopup],[aria-expanded],[onclick],[onchange],'
    + ['button', 'link', 'combobox', 'listbox', 'menu', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'option', 'tab', 'checkbox', 'radio',
      'switch', 'slider', 'spinbutton', 'textbox', 'searchbox'].map(role => `[role="${role}"]`).join(',');
  {
    let budget = 60_000;
    for (let index = 0; index < roots.length && budget > 0; index += 1) {
      const walker = document.createTreeWalker(roots[index], NodeFilter.SHOW_ELEMENT);
      for (let node = walker.nextNode(); node !== null && budget > 0; node = walker.nextNode()) {
        budget -= 1;
        // Remember pre-existing nodes during the existing bounded root walk;
        // a direction moved into a retained slot is not a fresh render.
        nodeId(node);
        if (withFinishWitnesses && (node.matches(finishAffordance) || node.localName?.includes('-'))) finishControls.push(node);
        if (node.shadowRoot && roots.length < 500) roots.push(node.shadowRoot);
      }
      if (budget <= 0) complete = false;
    }
  }
  const directionSeenThrough = nodeIds.next;
  const directionNodesComplete = complete && roots.length < 500;
  const all = (selector, limit) => {
    // A task look inspects ordinary large pages completely; its caller still
    // bounds elapsed time and the root walk. Small structural inventories
    // (dialogs, expanded panels, sliders, selects) retain their own limits.
    const candidateLimit = options?.looks === true && limit >= 600 ? 8_000 : limit;
    const out = [];
    for (const root of roots) {
      for (const element of root.querySelectorAll(selector)) {
        if (out.length >= candidateLimit) { complete = false; return out; }
        if ((out.length & 127) === 0 && late()) return out;
        out.push(element);
      }
    }
    return out;
  };
  const byId = (element, id) => element.getRootNode?.()?.getElementById?.(id) ?? document.getElementById(id);

  // Words as a person reads them, in chunks at element boundaries (a label's
  // words and its count's are two chunks). `controls: false` leaves nested
  // controls out; `quiet: true` leaves out what only a screen reader reads.
  const SKIP = new Set(['SCRIPT', 'STYLE', 'TEMPLATE', 'NOSCRIPT']);
  const CONTROL = 'input, select, textarea, button, a[href], [role="button"], [role="checkbox"], [role="radio"], [role="switch"], '
    + '[role="option"], [role="slider"], [role="combobox"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"]';
  const chunksOf = (root, { controls = false, quiet = false, rendered = true, ariaHidden = false, limit = 300 } = {}) => {
    const chunks = [];
    let size = 0;
    const walk = node => {
      for (const child of (node.shadowRoot ?? node).childNodes) {
        if (size > limit) return;
        if (child.nodeType === 3) {
          const text = norm(child.data);
          if (text) { chunks.push({ text, element: child.parentElement }); size += text.length; }
          continue;
        }
        if (child.nodeType !== 1 || SKIP.has(child.tagName)) continue;
        if (child.getAttribute('aria-hidden') === 'true' && !(ariaHidden && child.tagName !== 'svg' && child.tagName !== 'SVG')) continue;
        if (!controls && child.matches(CONTROL)) continue;
        if (rendered && !shown(child) && child.tagName !== 'SLOT') continue;
        if (quiet && tiny(child)) continue;
        if (child.tagName === 'SLOT') {
          for (const assigned of child.assignedNodes({ flatten: true })) {
            if (assigned.nodeType === 3) {
              const text = norm(assigned.data);
              if (text) chunks.push({ text, element: child });
            } else if (assigned.nodeType === 1) walk(assigned);
          }
          continue;
        }
        walk(child);
      }
    };
    walk(root);
    return chunks;
  };
  const wordsOf = (root, options = {}) => norm(chunksOf(root, options).map(chunk => chunk.text).join(' '));
  // A control's name: what labels it, else its own words (a screen reader's
  // too), else its title.
  const nameOf = memoSort(element => {
    const labelled = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 6)
      .map(id => byId(element, id)).filter(Boolean).map(node => wordsOf(node, { controls: true, rendered: false })).join(' ');
    return norm(labelled) || norm(element.getAttribute('aria-label'))
      || norm([...(element.labels ?? [])].map(label => wordsOf(label, { rendered: false })).join(' '))
      || wordsOf(element, { controls: false, rendered: shown(element) })
      || norm(element.getAttribute('title')) || norm(element.getAttribute('alt'))
      || norm(element.getAttribute('value') && ['submit', 'button'].includes(element.type) ? element.getAttribute('value') : '');
  });

  // A number as it is written ("1,234", "$25,000", "4.5"), else null.
  const numberOf = text => {
    const match = /-?\d[\d,]*(?:\.\d+)?/u.exec(`${text ?? ''}`.replace(/\s/gu, ''));
    if (!match) return null;
    const value = Number(match[0].replace(/,/gu, ''));
    return Number.isFinite(value) ? value : null;
  };
  // An option's words and its count: the count a chunk of its own (in
  // brackets, or named a count by its class, or a number before "items"),
  // or brackets at the end of its words.
  const COUNT_NOUN = /^(?:items?|products?|results?|listings?|matches|vehicles|cars|homes|properties|jobs|hotels|offers|deals|reviews?|articles?|posts?|titles?|styles?)$/iu;
  const COUNT_CLASS = /count|qty|quantity|badge|total|tally|amount|number|num\b/iu;
  const labelAndCount = chunks => {
    let parts = [...chunks];
    let count = null;
    const numeric = text => /^[([]?\s*\d[\d,.]*\s*[)\]]?$/u.test(text);
    if (parts.length >= 2 && COUNT_NOUN.test(parts.at(-1).text) && numeric(parts.at(-2).text)) {
      count = numberOf(parts.at(-2).text);
      parts = parts.slice(0, -2);
    } else if (parts.length >= 2 && numeric(parts.at(-1).text)
      && (/^[([]/u.test(parts.at(-1).text) || COUNT_CLASS.test(classOf(parts.at(-1).element)))) {
      count = numberOf(parts.at(-1).text);
      parts = parts.slice(0, -1);
    }
    let label = norm(parts.map(part => part.text).join(' '));
    if (count === null) {
      const match = /^(.*?\S)\s*[([]\s*(\d[\d,]*)\s*(?:items?|products?|results?|listings?)?\s*[)\]]$/iu.exec(label);
      if (match) { label = match[1]; count = numberOf(match[2]); }
    }
    // Never discard digits after Number has rounded a large count. Keeping
    // the original label lets string-based matching distinguish nearby values.
    if (Number.isInteger(count) && !Number.isSafeInteger(count)) {
      label = norm(chunks.map(part => part.text).join(' '));
      count = null;
    }
    if (label.length > 120) exhaustive = false;
    return { label: label.slice(0, 120), count };
  };

  // A title's words: never its count, "(1 selected)", a Clear beside it, the
  // arrow it shows, or "Filter by".
  const cleanTitle = text => norm(text)
    .replace(/^[\s+\-−–▸▾▼▲►◂◄›‹»«⌄⌃˅˄∨∧]+/u, '')
    .replace(/[\s+\-−–▸▾▼▲►◂◄›‹»«⌄⌃˅˄∨∧]+$/u, '')
    .replace(/\s*[([]\s*\d[\d,]*\s*(?:selected|applied|active)?\s*[)\]]\s*$/iu, '')
    .replace(/\s+\d[\d,]*\s+(?:selected|applied|active)\s*$/iu, '')
    .replace(/\s+(?:clear|reset|remove)(?:\s+all)?\s*$/iu, '')
    .replace(/\s*:\s*$/u, '')
    .trim();

  // Words that say an element is a title, when nothing semantic does.
  const TITLE_LEX = /(?:^|[-_\s])(?:title|heading|header|head|label|name|legend|caption|toggle|trigger|summary)(?:$|[-_\s])/iu;
  const NOT_TITLE = new Set(['INPUT', 'SELECT', 'TEXTAREA', 'IMG', 'SVG', 'svg', 'BR', 'HR', 'UL', 'OL', 'TABLE', 'FORM', 'SCRIPT',
    'STYLE', 'TEMPLATE', 'NOSCRIPT', 'OPTION', 'IFRAME', 'VIDEO', 'PICTURE', 'P']);
  const CURRENCY = /[$€£¥₹]\s?\d|\d\s?(?:usd|eur|gbp)\b/iu;
  const titleMemo = new Map();
  // Whether an element reads as the title of what follows it: a heading, a
  // legend, a summary, a tab, a toggle that expands something, a caption
  // label, or short bold (or so-named) words with no control of their own —
  // never a link (a product's title names a place), a sentence or a price.
  const titleInfo = element => {
    if (titleMemo.has(element)) return titleMemo.get(element);
    const info = (() => {
      if (!element || element.nodeType !== 1 || NOT_TITLE.has(element.tagName)) return null;
      if (element.matches('a[href]') || element.closest('a[href]')) return null;
      // A legacy disclosure's own toggle is often a link to nowhere (a bare
      // "#", "#panel-id" or "javascript:void(0)"): no ARIA wiring, but as
      // much a toggle as a button — its own page is never a real navigation.
      const goesNowhere = anchor => {
        const href = `${anchor.getAttribute('href') ?? ''}`.trim();
        return href === '' || href.startsWith('#') || /^javascript:/iu.test(href);
      };
      // A heading whose words are a link's (a product's title) names a
      // place — never one whose link goes nowhere, which names nothing.
      const link = element.querySelector('a[href]');
      if (link && !goesNowhere(link) && norm(link.textContent).length >= norm(element.textContent).length * 0.6) return null;
      const role = element.getAttribute('role');
      const tag = element.tagName;
      const toggleSelf = tag === 'BUTTON' || role === 'button' || tag === 'SUMMARY' || role === 'tab' ? element : null;
      // A control is no title of others (a checkbox drawn as a div with
      // words), nor is the name one control lends another (its label).
      if (toggleSelf === null && element.matches(CONTROL)) return null;
      if ((tag === 'LABEL' && element.control) || controlNames.has(element)) return null;
      const controls = [...element.querySelectorAll(CONTROL)].slice(0, 4);
      // A pressed choice inside a legend names its own value, not the
      // fieldset or a disclosure. Keep the legend's separate title words.
      const legendChoice = tag === 'LEGEND' && controls.length === 1
        && controls[0].matches('button[aria-pressed], [role="button"][aria-pressed]');
      const toggleInner = !legendChoice && toggleSelf === null && controls.length === 1
        && (controls[0].matches('button, [role="button"], summary') || (controls[0].matches('a[href]') && goesNowhere(controls[0])))
        ? controls[0] : null;
      const semantic = /^H[1-6]$/u.test(tag) || role === 'heading' || tag === 'LEGEND' || tag === 'SUMMARY' || role === 'tab'
        || (toggleSelf !== null && (element.hasAttribute('aria-expanded') || element.hasAttribute('aria-controls')))
        || (tag === 'LABEL' && !element.control);
      if (toggleSelf !== null && !semantic) return null;
      // A title holds no control but its own toggle (a heading may hold a
      // small Clear beside its words).
      if (controls.length > (semantic ? 2 : toggleInner ? 1 : 0)) return null;
      const source = toggleInner ?? element;
      // (A header whose toggle is an icon alone — "Brands" beside a collapse
      // button that shows a caret — is named by its own words.)
      let text = cleanTitle(wordsOf(source, { controls: !legendChoice, quiet: true }))
        || cleanTitle(wordsOf(source, { controls: !legendChoice, rendered: false }))
        || (toggleInner !== null ? cleanTitle(wordsOf(element, { controls: false, quiet: true })) : '');
      if (toggleSelf !== null || toggleInner !== null) {
        // A toggle that says its value ("Brand: Honda", "Sort by: Featured"):
        // its name is before the colon.
        const named = /^([^:]{2,40}):\s*\S/u.exec(text);
        if (named && named[1].split(' ').length <= 4) text = cleanTitle(named[1]);
      }
      if (!text || text.length > 60 || text.split(' ').length > 8 || !/\p{L}/u.test(text)) return null;
      if ((toggleSelf || toggleInner) && (SHOW_MORE.test(text) || SHOW_LESS.test(text))) return null;
      if (/[.!?]\s+\S/u.test(text) || CURRENCY.test(text) || /\b(?:is|are|was|were|has|have)\b/iu.test(text)) return null;
      if (!semantic) {
        const expands = toggleInner !== null && (toggleInner.hasAttribute('aria-expanded') || toggleInner.hasAttribute('aria-controls')
          || toggleInner.tagName === 'SUMMARY');
        if (!expands) {
          const style = getComputedStyle(element);
          const bold = Number.parseInt(style.fontWeight, 10) >= 600 || style.fontWeight === 'bold';
          if (!bold && !TITLE_LEX.test(classOf(element))) return null;
        }
      }
      return { text, element, expander: toggleSelf ?? toggleInner };
    })();
    titleMemo.set(element, info);
    return info;
  };

  // The toggle that controls a panel, by the panel's id (aria-controls, a
  // collapse's data target).
  const panelIds = element => [...`${element.getAttribute('aria-controls') ?? ''}`.split(/\s+/u),
    `${element.getAttribute('data-bs-target') ?? element.getAttribute('data-target') ?? element.getAttribute('data-collapsible') ?? ''}`.replace(/^#/u, '')]
    .filter(id => id && /^[\w:.-]+$/u.test(id)).slice(0, 4);
  const controllers = new Map();
  for (const element of all('[aria-controls], [data-bs-target], [data-target], [data-collapsible]', 1_500)) {
    const ids = panelIds(element);
    for (const id of ids) if (!controllers.has(id) || (!shown(controllers.get(id)) && shown(element))) controllers.set(id, element);
  }
  const holdsControls = element => element.matches?.(CONTROL) || element.querySelector?.(CONTROL) !== null;
  // A sibling expander may name its panel, but never the next peer control.
  // This check is only reached for a candidate sibling title, under levelMemo.
  const peerToggle = (info, child) => {
    const expander = info?.expander;
    if (!expander) return false;
    const panels = panelIds(expander).map(id => byId(expander, id)).filter(Boolean);
    // A results region holding both the bar and its results is not ownership.
    if (panels.some(panel => (holds(panel, child) || holds(child, panel)) && !holds(panel, expander))) return false;
    const expanded = expander.getAttribute('aria-expanded');
    const isOption = expander.matches(OPTION_SELECTOR);
    const needsPanel = isOption
      ? expanded !== null && (expanded === 'true') === shown(child)
      : expanded === 'false' && shown(child);
    let panel = false;
    if (needsPanel && !child.matches(CONTROL)) {
      // Walk the composed descendants lazily: open roots and assigned nodes
      // replace their light/fallback children. Every node, including text and
      // comments, consumes the same budget; a slotted control counts only once.
      const childrenOf = node => {
        if (node.tagName === 'SLOT') {
          const assigned = node.assignedNodes?.() ?? [];
          if (assigned.length) return assigned;
        }
        return (node.shadowRoot ?? node).childNodes ?? [];
      };
      const stack = [childrenOf(child)[Symbol.iterator]()];
      const seen = new Set();
      let visited = 0;
      let controls = 0;
      while (stack.length && visited < 400) {
        const next = stack[stack.length - 1].next();
        if (next.done) { stack.pop(); continue; }
        const node = next.value;
        visited += 1;
        if (seen.has(node)) continue;
        seen.add(node);
        if (node.nodeType === 1 && node.matches(CONTROL) && ++controls === 2) { panel = true; break; }
        stack.push(childrenOf(node)[Symbol.iterator]());
      }
    }
    if (panel && expanded !== null && (expanded === 'true') === shown(child)) return false;
    if (isOption) return true;
    return !panel && expanded === 'false' && shown(child);
  };
  // The elements that name one control (its aria-labelledby).
  const controlNames = new Set();
  for (const control of all('[aria-labelledby]', 1_500)) {
    if (!control.matches(CONTROL)) continue;
    for (const id of `${control.getAttribute('aria-labelledby')}`.split(/\s+/u).filter(Boolean).slice(0, 4)) {
      const named = byId(control, id);
      if (named && !named.matches('[role="group"], [role="radiogroup"], fieldset')) controlNames.add(named);
    }
  }
  // The title of the level at which `child` sits in `parent`: the parent's
  // own (a fieldset's legend, a details' summary, a group's name, the toggle
  // that controls it), else a title before `child` among its siblings —
  // passing over siblings that hold controls (the options before it) —
  // never the option's own label.
  const levelMemo = new Map();
  // A popup a control opened (a filter bar's "Price" button, a popover drawn
  // at the end of the page with no title of its own): a layer floated over
  // the page, just below or beside the one control that says it is expanded.
  const expandedOpeners = all('[aria-expanded="true"]', 60).filter(element => element.matches('button, [role="button"], [role="combobox"], summary, a')
    && shown(element));
  const floatMemo = new Map();
  const floating = element => {
    if (!element || element.nodeType !== 1 || element === document.body) return false;
    if (!floatMemo.has(element)) {
      const style = getComputedStyle(element);
      const box = element.getBoundingClientRect();
      floatMemo.set(element, ['absolute', 'fixed'].includes(style.position) && box.width >= 60 && box.height >= 24);
    }
    return floatMemo.get(element);
  };
  const openerOf = layer => {
    const box = layer.getBoundingClientRect();
    const near = expandedOpeners.filter(button => {
      if (holds(layer, button)) return false;
      const at2 = button.getBoundingClientRect();
      return box.top >= at2.top - 4 && box.top - at2.bottom <= 48 && box.left < at2.right + 24 && box.right > at2.left - 24;
    });
    return near.length === 1 ? near[0] : null;
  };
  const titleAtLevel = (parent, child, own) => {
    if (levelMemo.has(child)) return levelMemo.get(child);
    const found = (() => {
      const tag = parent.tagName;
      if (floating(parent) && !parent.matches('[role="dialog"], dialog, [aria-modal="true"]')) {
        const opener = openerOf(parent);
        const text = opener ? cleanTitle(norm(opener.getAttribute('aria-label')) || wordsOf(opener, { controls: true, quiet: true })) : '';
        if (opener && text && text.length <= 60) return { text, element: opener, expander: opener, root: parent };
      }
      if (tag === 'FIELDSET') {
        const legend = [...parent.children].find(node => node.tagName === 'LEGEND');
        // (RULING-REMOVAL-RETABLE-1115, correction to f8f73af67: a pressed
        // choice inside the legend stays an option of the fieldset's group,
        // which the legend's own words title.)
        const legendChoice = legend === child && [...legend.querySelectorAll(CONTROL)].slice(0, 2).length === 1
          && legend.querySelector('button[aria-pressed], [role="button"][aria-pressed]') !== null;
        const info = legend && (legend !== child || legendChoice) ? titleInfo(legend) : null;
        if (info) return { ...info, root: parent };
      }
      if (tag === 'DETAILS') {
        const summary = [...parent.children].find(node => node.tagName === 'SUMMARY');
        const info = summary && summary !== child ? titleInfo(summary) : null;
        if (info) return { ...info, root: parent, expander: summary };
      }
      const role = parent.getAttribute('role') ?? '';
      if (/^(?:group|radiogroup|listbox|menu|tabpanel|region|list|tree|toolbar|dialog|alertdialog)$/u.test(role)
        || ['UL', 'OL', 'DIV', 'SECTION', 'NAV', 'ASIDE', 'FORM'].includes(tag)) {
        const lent = `${parent.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)
          .map(id => byId(parent, id)).filter(node => node && !holds(child, node));
        if (lent.length > 0) {
          const info = titleInfo(lent[0]);
          const text = cleanTitle(lent.map(node => wordsOf(node, { controls: true, rendered: false })).join(' '));
          if (text && text.length <= 60) return { text, element: lent[0], expander: info?.expander ?? null, root: parent };
        }
        const label = cleanTitle(parent.getAttribute('aria-label'));
        if (label && label.length <= 60 && role !== '') return { text: label, element: parent, expander: null, root: parent };
      }
      if (parent.id && controllers.has(parent.id)) {
        const controller = controllers.get(parent.id);
        if (!holds(parent, controller) && !SHOW_MORE.test(nameOf(controller)) && !SHOW_LESS.test(nameOf(controller))) {
          const info = titleInfo(controller) ?? (() => {
            const text = cleanTitle(wordsOf(controller, { controls: true, quiet: true }));
            return text && text.length <= 60 ? { text, element: controller } : null;
          })();
          if (info) return { ...info, root: parent, expander: controller };
        }
      }
      let looked = 0;
      for (let before = child.previousElementSibling; before && looked < 40; before = before.previousElementSibling) {
        looked += 1;
        if (own.has(before)) continue;
        const info = titleInfo(before);
        if (info && !own.has(info.element) && !(own.words && norm(info.text).toLowerCase() === own.words) && !peerToggle(info, child)) {
          return { ...info, root: parent };
        }
        if (holdsControls(before)) continue;
      }
      return null;
    })();
    levelMemo.set(child, found);
    return found;
  };
  const LANDMARK_STOP = new Set(['BODY', 'HTML', 'MAIN']);
  // The group an element sits in: the nearest level with a title.
  const groupMemo = new Map();
  const titleOf = (element, ownWords = '') => {
    const own = new Set([element, ...(element.labels ?? []), element.closest?.('label')].filter(Boolean));
    own.words = norm(ownWords).toLowerCase();
    const visited = [];
    let found = null;
    let child = element;
    for (let depth = 0; depth < 14; depth += 1) {
      if (groupMemo.has(child) && own.size <= 1) { found = groupMemo.get(child); break; }
      const parent = up(child);
      if (!parent || LANDMARK_STOP.has(parent.tagName) || parent.getAttribute('role') === 'main') break;
      visited.push(child);
      found = titleAtLevel(parent, child, own);
      if (found) break;
      child = parent;
    }
    if (own.size <= 1) for (const node of visited) groupMemo.set(node, found);
    return found;
  };

  const LANDMARKS = 'header, footer, nav, [role="banner"], [role="contentinfo"], [role="navigation"]';
  const FILTERISH = /(?:^|[-_\s])(?:facets?|filters?|filtering|refine(?:ments?)?|refinements?|narrow|layered|faceted)(?:$|[-_\s])/iu;
  // Names as words: "facetedSearch" and "refine_bar" say what they are too.
  const nameWords = text => `${text ?? ''}`.replace(/([a-z0-9])([A-Z])/gu, '$1 $2').replace(/_/gu, ' ');
  // A page class cannot make its global menus filters. Ownership starts
  // inside a local region and cannot cross an unrelated landmark boundary.
  const filterRoots = new Set();
  const localFilterMemo = new Map();
  const localFilterRoot = node => {
    if (localFilterMemo.has(node)) return localFilterMemo.get(node);
    const named = FILTERISH.test(nameWords(classOf(node))) || FILTERISH.test(norm(node.getAttribute?.('aria-label')));
    // Unnamed sidebars/forms can own filters by structure: grouped choices
    // next to a results list/count, with no intervening global landmark.
    const groupedChoices = node.matches('aside, form, [role="complementary"], [role="region"]')
      && node.querySelector('fieldset, [role="group"], h2, h3, [role="heading"]')
      && node.querySelector('input[type="checkbox"], input[type="radio"], select, input[type="number"], input[type="range"], [role="checkbox"], [role="radio"]');
    let adjacentResults = false;
    if (groupedChoices) {
      for (let parent = up(node), depth = 0; parent && depth < 3 && !parent.matches('body, html'); parent = up(parent), depth += 1) {
        if (parent.matches(LANDMARKS)) break;
        adjacentResults = [...parent.children].some(sibling => sibling !== node && !holds(sibling, node)
          && !sibling.matches(LANDMARKS) && (sibling.querySelector('ul, ol, table, article, [role="list"], [role="listitem"], [role="row"]')
            || /\b\d[\d,]*\s+(?:results?|products?|listings?|properties|items?)\b/iu.test(norm(sibling.textContent))));
        if (adjacentResults) break;
      }
    }
    const local = (named || adjacentResults) && !node.matches('html, body, main, header, footer, [role="main"], [role="banner"], [role="contentinfo"]')
      && !node.querySelector('main, [role="main"], [role="banner"], [role="contentinfo"]')
      // A wrapper enclosing global chrome is no region of its own.
      && ![...node.querySelectorAll('header, footer, nav, [role="navigation"]')].some(edge =>
        !edge.parentElement?.closest('main, [role="main"], aside, form, [role="complementary"]'))
      && !!node.querySelector('input:not([type="hidden"]), select, [role="checkbox"], [role="radio"], [aria-expanded], summary, a[href]');
    localFilterMemo.set(node, local);
    if (local) filterRoots.add(node);
    return local;
  };
  const inFilterish = element => {
    for (let node = element, depth = 0; node && depth < 16; node = up(node), depth += 1) {
      if (localFilterRoot(node)) return true;
      if (node.matches?.(LANDMARKS) || node.matches?.('body, html, main, [role="main"]')) break;
    }
    return false;
  };
  // The page's own header, footer and navigation — a <header> or <footer>
  // inside the page's content (a results bar's header) is none of them.
  // (A navigation inside the page's main content that titles its own lists
  // — "Collections", "Sort by" beside the results — is that content's own
  // navigation, not the page's.)
  const pageEdge = element => {
    const edge = element.closest?.(LANDMARKS);
    if (!edge) return false;
    if (edge.matches('header, footer') && !edge.matches('[role]') && edge.parentElement?.closest('main, article, section, aside, [role="main"]')) {
      return pageEdge(edge.parentElement);
    }
    if (edge.matches('nav, [role="navigation"]') && edge.parentElement?.closest('main, [role="main"]')
      && edge.querySelector('h1, h2, h3, h4, h5, h6, [role="heading"], legend') !== null) {
      return pageEdge(edge.parentElement);
    }
    return true;
  };
  const inLandmark = element => pageEdge(element) && !inFilterish(element);
  // A region the page names a filter's own (class or aria-label says filters/facets/refine) within
  // eight levels, below any page landmark; unlike inFilterish it ignores a card header inside it.
  const namedFilterRegion = element => {
    for (let node = up(element), depth = 0; node && depth < 8; node = up(node), depth += 1) {
      if (node.matches?.(LANDMARKS) || node.matches?.('body, html, main, [role="main"], [role="search"]')) return false;
      if (FILTERISH.test(nameWords(classOf(node))) || FILTERISH.test(norm(node.getAttribute?.('aria-label')))) return true;
    }
    return false;
  };
  const REMOVE = /^(?:remove|clear|delete|deselect|unselect|dismiss)\b|\b(?:remove|clear)\s+(?:this\s+)?(?:filter|refinement|selection|item)\b|^[×✕✖✗xX]$/iu;
  const RESET = /^(?:reset|clear|undo)(?:\s+(?:all|filters?|selection|this))?$/iu;
  const REMOVE_ALL = /\b(?:all|everything|filters)\s*$|^(?:clear|reset|remove)\s+(?:all|filters|everything)\b/iu;
  const NOT_CHIP = /\b(?:cart|bag|basket|wish ?list|favou?rites?|saved|compare|history|recent(?:ly)?)\b/iu;
  const SHOW_MORE = /^(?:\+\s*)?(?:show|see|view|load|display)\s+(?:all|more|\d[\d,]*\s+more)\b|^\+\s*\d[\d,]*(?:\s+more)?$|^(?:\d[\d,]*\s+)?more(?:\s+\p{L}+){0,2}$|^all\s+\p{L}+$/iu;
  const SHOW_LESS = /^(?:show|see|view)\s+(?:less|fewer)\b/iu;
  const APPLY = /^(?:apply(?:\s+(?:filters?|changes?|price|range|selection))?|go|ok|update(?:\s+results?)?|filter|submit|search|done|set|refine|→|›|>|»|➔|⟶)$/iu;
  // (A commit may say how many it would show: "Show 24 results", "Apply (3)",
  // "See all 1,200+ homes", "View results (24)", "24 results".)
  const COMMIT = /^(?:apply(?:\s+[\d,]+)?(?:\s+(?:all\s+)?(?:filters?|changes|selections?))?|(?:(?:show|see|view)(?:\s+me)?(?:\s+all)?(?:\s+[\d,]+\+?)?\s+|[\d,]+\+?\s+)(?:results?|items?|products?|listings?|matches|cars|homes|vehicles|properties|jobs|hotels|stays|rentals|deals|offers|models|trucks)|done|ok|confirm|update(?:\s+results?)?)(?:\s*\(\s*[\d,]+\+?\s*\))?$/iu;
  const OPENER = /^(?:all\s+|more\s+|show\s+|open\s+)?filters?(?:\s*\(\d+\))?$|^filters?\s*(?:&|and|\/|\+)\s*sort(?:ing)?|^sort\s*(?:&|and|\/|\+)\s*filters?|^refine(?:\s+(?:results|search|by))?$/iu;
  const CHIPS_TITLE = /^(?:(?:applied|active|current|selected|chosen)\s+(?:filters?|refinements?|selections?|criteria)|(?:your\s+)?selections?|filtered\s+by|now\s+shopping\s+by|refine[ds]?\s+by|you(?:'ve|\s+have)\s+selected|(?:current\s+)?search\s+criteria)$/iu;
  const SORT_WORDS = /\bsort(?:ed|ing)?\b|\border(?:ed)?\s+by\b|\barrange\b/iu;
  const SORT_OPTION = /\b(?:low(?:est)?\s*(?:to|-|–)\s*high(?:est)?|high(?:est)?\s*(?:to|-|–)\s*low(?:est)?|newest|oldest|latest|relevan\w*|best\s*(?:selling|sellers?|match(?:es)?)|featured|popular\w*|a\s*(?:to|-|–)\s*z|z\s*(?:to|-|–)\s*a|asc(?:ending)?|desc(?:ending)?|top\s*rated|(?:highest|best)\s*rated|cheapest|most\s*recent)\b/iu;
  // (Words that are an order and nothing else: a picker's shown value.)
  const SORT_ORDER_WHOLE = new RegExp(`^\\s*(?:${SORT_OPTION.source})\\s*$`, SORT_OPTION.flags);
  // (A way and nothing else — "Descending", "Asc", "Low to high" — names no
  // order: a direction switch's words, never a sort's own; PEROP30 round 2.)
  const DIRECTION_ONLY = /^\s*(?:asc(?:ending)?|desc(?:ending)?|low(?:est)?\s*(?:to|-|–)\s*high(?:est)?|high(?:est)?\s*(?:to|-|–)\s*low(?:est)?)\s*$/iu;
  const orderingOptions = options => {
    const strict = options.filter(option => SORT_OPTION.test(option.label)).length;
    const topics = options.filter(option => /^(?:price|rating|date|distance|name|recommended)$/iu.test(option.label)).length;
    return strict >= 2 || (strict >= 1 && topics >= 1);
  };
  const SEARCHY = /\b(?:search|find|filter|type|look\s*up)\b/iu;
  const MIN_WORD = /(?:^|[\s_\-[.])(?:min|minimum|from|low|lowest|start|gte|gt|lower|least)(?:$|[\s_\-\].])/iu;
  const MAX_WORD = /(?:^|[\s_\-[.])(?:max|maximum|to|high|highest|end|lte|lt|upper|most|up\s+to)(?:$|[\s_\-\].])/iu;
  const STATE_CLASS = /(?:^|[-_])(?:selected|active|checked|chosen|current|applied)(?:$|[-_])/iu;
  const NOT_STATE_CLASS = /inactive|unselected|unchecked|deselected|nonactive|not-?selected|disabled/iu;

  const stateOf = memoSort(element => {
    if (element.tagName === 'INPUT') return element.checked === true;
    for (const name of ['aria-checked', 'aria-pressed', 'aria-selected']) {
      const value = element.getAttribute(name);
      if (value === 'true' || value === 'mixed') return true;
      if (value === 'false') return false;
    }
    const current = element.getAttribute('aria-current');
    if (current && current !== 'false') return true;
    if (element.querySelector('input:checked, [aria-checked="true"]') !== null) return true;
    // Its own classes, or its holder's when the holder holds this option
    // alone (an item's "chosen") — never a group's "is-active".
    for (let node = element, depth = 0; node && depth < 2; node = node.parentElement, depth += 1) {
      if (node !== element && node.querySelectorAll(`${OPTION_SELECTOR}, a[href], button`).length > 1) break;
      for (const token of node.classList ?? []) if (STATE_CLASS.test(token) && !NOT_STATE_CLASS.test(token)) return true;
    }
    return false;
  });
  // Whether the page draws the option's state at all: a box, an ARIA state,
  // a box inside it, or a state class it wears now. A link or a pill with
  // none of these says nothing of itself; only a chip naming it does.
  const statedOf = element => element.tagName === 'INPUT'
    || ['aria-checked', 'aria-pressed', 'aria-selected', 'aria-current'].some(name => element.hasAttribute(name))
    || element.querySelector('input[type="checkbox"], input[type="radio"], [aria-checked], [aria-pressed], [aria-selected]') !== null
    || stateOf(element) === true;
  // PEROP30 admits only a closed picker's rendered
  // words. No accessible-name or grouped-selection reader supplies a hold.
  const heldStyleVisible = element => {
    for (let node = element; node; node = up(node)) {
      const style = getComputedStyle(node);
      if (Number.parseFloat(style.opacity) <= 0 || ['hidden', 'collapse'].includes(style.visibility)) return false;
    }
    return true;
  };
  const heldVisible = element => {
    if (!shown(element)) return false;
    if (typeof element.checkVisibility === 'function') {
      return element.checkVisibility({ opacityProperty: true, visibilityProperty: true });
    }
    return heldStyleVisible(element);
  };
  // Any form or form= attribute is enough to decline; never infer whether
  // its current buttons commit a selection, or parse an association to admit it.
  const heldInForm = element => {
    if (element.hasAttribute('form') || element.form) return true;
    for (let node = element; node; node = up(node)) if (node.tagName === 'FORM') return true;
    return false;
  };
  // Check picker paint through every ancestor, including shadow hosts.
  const pickerRectInside = (rect, box) => rect && ['left', 'top', 'right', 'bottom', 'width', 'height'].every(key => Number.isFinite(rect[key]))
    && rect.width > 0 && rect.height > 0 && rect.right > rect.left && rect.bottom > rect.top
    && rect.left >= box.left && rect.right <= box.right && rect.top >= box.top && rect.bottom <= box.bottom;
  const paintNumber = value => typeof value === 'string' && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/iu.test(value)
    ? Number(value) : NaN;
  const paintPixels = value => typeof value === 'string' && value.endsWith('px') ? paintNumber(value.slice(0, -2)) : NaN;
  const paintColor = value => {
    // Computed sRGB is losslessly readable; unsupported color syntax uses base.
    const color = /^rgba?\(([^()]*)\)$/u.exec(value ?? '');
    const channels = color?.[1].split(',').map(value => paintNumber(value.trim()));
    return !!channels && [3, 4].includes(channels.length) && channels.every(Number.isFinite)
      && channels.slice(0, 3).every(value => value >= 0 && value <= 255)
      && (channels.length === 3 || channels[3] > 0 && channels[3] <= 1);
  };
  const heldControlBox = element => {
    const box = element.getBoundingClientRect();
    if (!pickerRectInside(box, { left: 0, top: 0, right: window.innerWidth, bottom: window.innerHeight })
      || !Number.isFinite(window.innerWidth) || !Number.isFinite(window.innerHeight)) return null;
    return box;
  };
  // Only the runtime's isolated reader can supply this continuation. It retains
  // the actual control and confirms its words across their line/word rectangles,
  // including pointer-events:none paint. Ordinary DOM hit tests cannot do so.
  const heldPaintProbe = (element, rects, contributors) => typeof options?.paintProbe === 'function'
    && rects.length > 1 && rects.length <= 128 && contributors.length === rects.length
    && options.paintProbe(element, rects.map(rect => Object.fromEntries(
      ['left', 'top', 'right', 'bottom', 'width', 'height'].map(key => [key, rect[key]]))), contributors) === true;
  const heldPaintVisible = (element, control, box, checked) => {
    for (let node = element; node; node = up(node)) {
      if (checked.has(node)) return true;
      if (late()) return false;
      // A distributed node has another paint ancestry through its slot;
      // this simple proof admits neither slots nor their distributed subtrees.
      if (node.assignedSlot) return false;
      const style = getComputedStyle(node);
      const opacity = paintNumber(style.opacity);
      if (!Number.isFinite(opacity) || opacity <= 0 || style.visibility !== 'visible' || style.contentVisibility !== 'visible'
        || !['filter', 'backdropFilter', 'mask', 'maskImage', 'clipPath'].every(key => style[key] === 'none')
        || typeof style.display !== 'string' || !style.display || ['none', 'contents'].includes(style.display)
        || style.clip !== 'auto') return false;
      if (style.transform !== 'none') {
        const matrix = /^matrix\(([^()]*)\)$/u.exec(style.transform ?? '');
        const values = matrix?.[1].split(',').map(value => paintNumber(value.trim()));
        if (!values || values.length !== 6 || values.some(value => !Number.isFinite(value))) return false;
        const determinant = values[0] * values[3] - values[1] * values[2];
        if (!Number.isFinite(determinant) || determinant === 0) return false;
      }
      const inside = holds(control, node);
      for (const [axis, start, end] of [['overflowX', 'left', 'right'], ['overflowY', 'top', 'bottom']]) {
        const overflow = style[axis];
        if (!['visible', 'hidden', 'clip', 'scroll', 'auto'].includes(overflow)) return false;
        if (overflow === 'visible') continue;
        // Descendant clipping cannot certify complete words. The control's
        // own clip encloses its own box;
        // picker glyph bounds below must still fit. Ancestors must enclose it.
        if (inside && node !== control) return false;
        const clip = node.getBoundingClientRect();
        if (!clip || !Number.isFinite(clip[start]) || !Number.isFinite(clip[end])
          || clip[end] <= clip[start] || box[start] < clip[start] || box[end] > clip[end]) return false;
      }
      if (inside) {
        const fontSize = paintPixels(style.fontSize), indent = paintPixels(style.textIndent);
        if (!Number.isFinite(fontSize) || fontSize <= 0 || !paintColor(style.color) || !paintColor(style.webkitTextFillColor)
          || style.webkitTextSecurity !== 'none'
          || !Number.isFinite(indent) || indent < 0 || indent >= box.width) return false;
        const rects = [...node.getClientRects()];
        if (!rects.length || rects.length > 512 || !rects.every(rect => pickerRectInside(rect, box))
          || rects.some(rect => indent >= rect.width)) return false;
      }
      checked.add(node);
    }
    return true;
  };
  const renderedPickerWords = element => {
    try {
      if (!heldVisible(element) || holdsSecret(element)) return null;
      const box = heldControlBox(element);
      if (!box) return null;
      const checked = new Set();
      if (!heldPaintVisible(element, element, box, checked)) return null;
      const paintRects = [box];
      const contributors = [null];
      const pending = [element]; let seen = 0;
      while (pending.length) {
        const one = pending.pop();
        if (++seen > 512 || late()) return null;
        // innerText includes unpainted words; check each contributor and its ancestors.
        if (one.nodeType === 3 && norm(one.textContent)) {
          if (!heldPaintVisible(one.parentElement, element, box, checked)) return null;
          // A contained element can still draw its glyphs outside its box.
          const range = element.ownerDocument.createRange();
          range.selectNodeContents(one);
          const rects = [...range.getClientRects()];
          if (!rects.length || rects.length > 512 || !rects.every(rect => pickerRectInside(rect, box))) return null;
          paintRects.push(...rects);
          contributors.push(...rects.map(() => one));
        }
        if (one.nodeType === 1 && (one.shadowRoot || one.tagName === 'SLOT'
          || (one !== element && one.matches(`${CONTROL}, summary, [role], [tabindex], [contenteditable], [aria-checked], [aria-selected], [aria-pressed]`)))) return null;
        pending.push(...one.childNodes);
      }
      // Never fall back to textContent or a title/ARIA/alt naming source.
      const words = element.innerText;
      return typeof words === 'string' && words.length <= 4_096 && norm(words).length <= 60
        && heldPaintProbe(element, paintRects, contributors) ? norm(words) : null;
    } catch { return null; } // Unreadable style/layout cannot discard the completed base facts.
  };
  const disabledOf = element => element.disabled === true || element.getAttribute('aria-disabled') === 'true'
    || [...(element.classList ?? [])].some(token => /(?:^|[-_])disabled(?:$|[-_])/iu.test(token));
  // R1 (availability, 0.10.4): ONE answer for every kind of control (select sorts and their options, filter checkboxes,
  // pills, radios, select filters, sort links and menus): unavailable where the page states it: its own disabled state
  // (disabledOf), the disabled attribute or :disabled (a disabled fieldset, select or optgroup included), aria-disabled on it
  // or an ancestor, or an inert ancestor. A menu's own list that is inert while the menu is merely CLOSED is the menu's
  // state, not its choices' (`closedList`); an inert option, or anything inert between the option and that list, still
  // counts. Where the read cannot tell, unavailable.
  const unavailableAt = (element, { closedList = null } = {}) => {
    if (!element || element.nodeType !== 1) return true;
    try {
      if (disabledOf(element) || element.hasAttribute('disabled') || element.matches(':disabled')) return true;
      if (element.closest('[aria-disabled="true"]') !== null) return true;
      const inert = element.closest('[inert]');
      if (inert !== null && !(closedList !== null && inert === closedList && (closedList.parentElement?.closest('[inert]') ?? null) === null)) return true;
      return false;
    } catch { return true; }
  };
  // R1 (closing commit): a link choice that LEAVES the page's origin, downloads, or opens another window: still an available
  // choice for the notice and final finish (as before), but marked `leaves`, which only the automatic call reads (it never
  // runs one). Unreadable: leaves.
  const leavesAt = element => {
    if (!element || element.nodeType !== 1) return false;
    try {
      const link = element.closest('a[href]');
      if (link === null) return false;
      if (link.hasAttribute('download')) return true;
      const target = `${link.getAttribute('target') ?? ''}`.trim().toLowerCase();
      if (!['', '_self', '_top', '_parent'].includes(target)) return true;
      const href = `${link.getAttribute('href') ?? ''}`.trim();
      return !/^javascript:/iu.test(href) && new URL(href, location.href).origin !== location.origin;
    } catch { return true; }
  };

  const groups = new Map();
  const groupFor = (title, element) => {
    if (!title) return null;
    let group = groups.get(title.element);
    if (!group) {
      group = { title: title.text, titleElement: title.element, root: title.root, expander: title.expander ?? null,
        options: [], inputs: [], selects: [], sliders: [], searchBoxes: [], firstSeen: element };
      groups.set(title.element, group);
    }
    return group;
  };

  // Options: boxes, radios, switches, ARIA choices and pressed buttons.
  // Its words as a person sees them (words hidden only from a screen reader
  // count: a label drawn twice, once for the eye and once for the ear, is
  // read once), else what a screen reader reads; its aria-label first.
  // Words that hold a private value (the secret display contract) are
  // nobody's option, chip, count or title.
  const holdsSecret = element => {
    try { return `${secret.redact(element, { rendered: false })}`.includes('[masked]'); } catch { return true; }
  };
  const heardOf = sources => {
    const seen = sources.flatMap(source => chunksOf(source, { quiet: true, ariaHidden: true, rendered: shown(source) }));
    return seen.length > 0 ? seen : sources.flatMap(source => chunksOf(source, { rendered: shown(source) }));
  };
  // REFINE-VERDICTS (0.10.3): a labelable control other than a box (a button
  // drawn as a checkbox) that draws no words of its own is named by its
  // <label for>, as for a box: never by its value ("on").
  // FILTER-FAMILY correction (R1): only where nothing else names it — no
  // words of its own, no aria-labelledby, aria-label or title, and no value
  // but the default "on" — and only a labelable element (a div's labels name
  // nothing). A control named otherwise keeps that name, and its group the
  // title it had; its labels may only say which of its name's words it shows.
  const LABELABLE = 'button, meter, output, progress, select, textarea';
  const otherwiseNamed = element => norm(element.getAttribute('aria-label')) !== ''
    || `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)
      .some(id => norm(byId(element, id)?.textContent) !== '')
    || norm(element.getAttribute('title')) !== '' || !['', 'on'].includes(norm(element.getAttribute('value')).toLowerCase());
  const drawsNoWords = element => element.tagName !== 'INPUT' && element.labels?.length > 0 && element.matches?.(LABELABLE) === true
    && norm(element.textContent) === '';
  const labelsOf = element => element.tagName === 'INPUT' ? [...(element.labels ?? [])]
    : drawsNoWords(element) && !otherwiseNamed(element) && labelAndCount(heardOf([element])).label === '' ? [...element.labels] : [element];
  const optionOf = (element, kind) => {
    const sources = labelsOf(element);
    if (sources.some(holdsSecret)) return null;
    let { label, count } = labelAndCount(heardOf(sources));
    // (What it draws, where only its accessible name is longer.)
    let drawn = label;
    // What names it for a screen reader (an ARIA widget with no words of its
    // own) is its name.
    const lent = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)
      .map(id => byId(element, id)).filter(Boolean).map(node => wordsOf(node, { controls: true, rendered: false })).join(' ');
    const named = norm(lent) || norm(element.getAttribute('aria-label'));
    if (named) {
      const own = labelAndCount([{ text: named, element }]);
      label = own.label;
      count = own.count ?? count;
    }
    if (!label) label = norm(element.getAttribute('title')) || norm(element.getAttribute('value') ?? '');
    // FILTER-FAMILY correction (R1): a control named otherwise that draws no
    // words: its labels' words are what it shows only where they are words of
    // that name ("Filter by Nimbus" labelled "Nimbus"); never its name.
    if (!drawn && label && sources[0] === element && drawsNoWords(element) && !sources.some(holdsSecret)) {
      const lent = labelAndCount(heardOf([...element.labels])).label;
      if (lent && ![...element.labels].some(holdsSecret) && ` ${label.toLowerCase()} `.includes(` ${lent.toLowerCase()} `)) drawn = lent;
    }
    if (label.length > 120) exhaustive = false;
    if (!label || label.length > 120) return null;
    // A box's own name and value: how a form writes it into an address.
    const own = element.tagName === 'INPUT' ? { value: `${element.value ?? ''}`.slice(0, 80), name: `${element.getAttribute('name') ?? ''}`.slice(0, 80) } : {};
    const indeterminate = element.indeterminate === true
      || ['aria-checked', 'aria-pressed', 'aria-selected'].some(name => element.getAttribute(name) === 'mixed');
    return { element, kind, label, count, checked: stateOf(element), stated: statedOf(element), disabled: disabledOf(element), indeterminate, ...own,
      ...(drawn && drawn !== label ? { drawn } : {}) };
  };
  const OPTION_SELECTOR = 'input[type="checkbox"], input[type="radio"], [role="checkbox"], [role="radio"], [role="switch"], '
    + '[role="menuitemcheckbox"], [role="menuitemradio"], [role="option"], button[aria-pressed], [role="button"][aria-pressed]';
  const lone = [];
  // FILTER-COMMAND large-options begin
  // Refine's requested words prioritize the expensive private/paint reads in
  // a large panel. Every bounded DOM candidate is matched cheaply first. A
  // hit still passes optionOf, titleOf and the normal exact-node admission.
  const optionNodes = all(OPTION_SELECTOR, 3_000);
  const wantedOptions = Array.isArray(options.optionWants) ? options.optionWants.filter(word => typeof word === 'string'
    && word.length > 0 && word.length <= 120).slice(0, 144).map(word => norm(word).toLowerCase()) : [];
  const prioritizedOptions = new Set();
  // (RULING-FILTERCMD-0102-1115, correction B6: the window keeps, read whole,
  // the groups of the refine's other criteria that ask no words, and the sort's.)
  const windowGroups = new Set((Array.isArray(options.windowGroups) ? options.windowGroups : []).filter(word => typeof word === 'string'
    && word.length > 0 && word.length <= 120).slice(0, 24).map(word => norm(word).toLowerCase()));
  const windowSort = options.windowSort === true;
  let optionWindow = optionNodes;
  if (wantedOptions.length > 0 && optionNodes.length > 150) {
    const cheapName = element => {
      const named = `${element.getAttribute('aria-label') ?? ''}`.slice(0, 512);
      const ids = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4);
      // (A box drawn as a button with no words: its <label for>, as optionOf reads it — only where nothing else
      // names it: no title, no value but "on", a labelable element.)
      const labels = (element.tagName === 'INPUT' || (element.labels?.length > 0 && norm(element.textContent) === ''
        && element.matches?.('button, meter, output, progress, select, textarea') === true
        && norm(element.getAttribute('title')) === '' && ['', 'on'].includes(norm(element.getAttribute('value')).toLowerCase()))
        ? [...(element.labels ?? [])] : [element]).slice(0, 4);
      return norm(named || (ids.length ? ids.map(id => byId(element, id)?.textContent ?? '').join(' ')
        : labels.map(label => `${label.textContent ?? ''}`.slice(0, 512)).join(' '))).toLowerCase()
        .replace(/\s*[([]\s*\d[\d,]*\s*(?:items?|products?|results?)?\s*[)\]]$/u, '');
    };
    // A choice's group words, cheaply: its fieldset's legend, its group's
    // name, or a heading its holder opens with (six levels up at most).
    const groupWordsMemo = new Map();
    const groupWords = element => {
      for (let node = element.parentElement, depth = 0; node && depth < 6; node = node.parentElement, depth += 1) {
        if (groupWordsMemo.has(node)) return groupWordsMemo.get(node);
        let words = '';
        const opening = [...node.children].find(child => /^(?:LEGEND|H[1-6])$/u.test(child.tagName) || child.getAttribute('role') === 'heading');
        if (node.tagName === 'FIELDSET' || !/^(?:group|radiogroup|region)$/u.test(node.getAttribute('role') ?? '')) words = norm(opening?.textContent);
        else words = norm(node.getAttribute('aria-label')) || norm(opening?.textContent);
        if (words) { groupWordsMemo.set(node, words.toLowerCase()); return words.toLowerCase(); }
      }
      return '';
    };
    const keptOptions = new Set();
    const sample = [];
    for (let index = 0; index < optionNodes.length; index += 1) {
      if ((index & 63) === 0 && late()) break;
      const element = optionNodes[index], name = cheapName(element);
      if (wantedOptions.some(wanted => name === wanted || name.startsWith(wanted)
        && /^\s*\d[\d,]*\s*$/u.test(name.slice(wanted.length)))) prioritizedOptions.add(element);
      else if (windowGroups.has(name) || ((windowGroups.size > 0 || windowSort) && (() => {
        const words = groupWords(element);
        return words !== '' && (windowGroups.has(words) || (windowSort && SORT_WORDS.test(words)));
      })())) keptOptions.add(element);
      // Preserve context and current selections, without pretending this
      // expensive projection is the whole inventory.
      if (sample.length < 8 || stateOf(element) === true) sample.push(element);
    }
    optionWindow = [...prioritizedOptions, ...keptOptions, ...sample.filter(element => !prioritizedOptions.has(element) && !keptOptions.has(element))];
    exhaustive = false;
  }
  // FILTER-COMMAND large-options end
  for (const element of optionWindow) {
    if (late()) break;
    if (sensitive(element) || element.closest('select')) continue;
    const role = element.getAttribute('role');
    // A search box's suggestions are no facet.
    if (role === 'option') {
      const list = element.closest('[role="listbox"]');
      if (list?.id && [...(list.getRootNode?.()?.querySelectorAll?.(`[aria-controls~="${CSS.escape(list.id)}"]`) ?? [])]
        .some(owner => owner.matches('input, [role="combobox"], [role="searchbox"]'))) continue;
    }
    if (inLandmark(element)) continue;
    const kind = element.tagName === 'INPUT' ? element.type
      : /checkbox/u.test(role ?? '') ? 'checkbox' : /radio/u.test(role ?? '') ? 'radio' : role === 'switch' ? 'switch'
        : role === 'option' ? 'option' : 'button';
    const option = optionOf(element, kind);
    if (option === null) continue;
    const title = titleOf(element, option.label);
    if (title === null) { lone.push(option); continue; }
    groupFor(title, element).options.push(option);
  }
  // Links that filter: to this page with other words in its address (or one
  // step down its path), with a count, marked nofollow, showing a state, or
  // inside a part of the page that says it filters — never the page's
  // header, footer or navigation, nor a Remove or Clear.
  const here = (() => { try { return new URL(location.href); } catch { return null; } })();
  const filterLink = element => {
    let url = null;
    try { url = new URL(element.href); } catch { return false; }
    if (here === null || url.origin !== here.origin) return false;
    const path = url.pathname.replace(/\/+$/u, '');
    const own = here.pathname.replace(/\/+$/u, '');
    if (path === own && url.search !== here.search) return true;
    return path.startsWith(`${own}/`) && !path.slice(own.length + 1).includes('/');
  };
  // A link one step beside this page (/search/bags beside /search/shirts):
  // another choice of the list this page is one of — counted as filtering
  // only where the list shows this page's own choice (below).
  const besideLink = element => {
    let url = null;
    try { url = new URL(element.href); } catch { return false; }
    if (here === null || url.origin !== here.origin) return false;
    const steps = url.pathname.replace(/\/+$/u, '').split('/');
    const own = here.pathname.replace(/\/+$/u, '').split('/');
    return steps.length === own.length && steps.length >= 3 && steps.slice(0, -1).join('/') === own.slice(0, -1).join('/')
      && steps.at(-1) !== own.at(-1);
  };
  for (const element of all('a[href]', 2_500)) {
    if (late()) break;
    if (inLandmark(element) || element.closest(OPTION_SELECTOR)) continue;
    const words = nameOf(element);
    if (!words || words.length > 80 || REMOVE.test(words) || RESET.test(words) || SHOW_MORE.test(words) || SHOW_LESS.test(words)) continue;
    const option = optionOf(element, 'link');
    if (option === null) continue;
    // A count drawn beside the link, in its own item ("Blue (3)").
    const beside = element.nextElementSibling;
    if (option.count === null && beside && !beside.matches(CONTROL) && /^[([]?\s*\d[\d,]*\s*[)\]]?$/u.test(norm(beside.textContent))) {
      option.count = numberOf(beside.textContent);
    }
    option.href = `${element.href}`.slice(0, 300);
    option.filters = filterLink(element) || option.count !== null || /\bnofollow\b/iu.test(element.getAttribute('rel') ?? '')
      || option.checked || element.querySelector('input, [role="checkbox"], [class*="checkbox" i], [class*="swatch" i]') !== null;
    if (!option.filters && besideLink(element)) option.beside = true;
    const title = titleOf(element, option.label);
    if (title === null) continue;
    groupFor(title, element).options.push(option);
  }
  // A list of links that shows its chosen one as its words alone (no link,
  // the page it is): that item is its current option — chosen, and said so.
  // Then the links beside this page are its other choices.
  // (Only where no link says it is the chosen one itself, and the item is no
  // disabled choice: "Coming soon" drawn without its link.)
  for (const group of groups.values()) {
    const links = group.options.filter(option => option.kind === 'link');
    if (links.length < 2 || links.some(option => option.checked)) continue;
    const holders = links.map(option => option.element.closest('li, [role="listitem"]'));
    const list = holders[0]?.parentElement;
    if (!list || holders.some(holder => !holder || holder.parentElement !== list)) continue;
    const plain = [...list.children].filter(item => !holders.includes(item) && item.matches('li, [role="listitem"]')
      && item.querySelector('a[href], button, input, select, [role="button"], [role="link"]') === null && shown(item));
    if (plain.length !== 1 || disabledOf(plain[0]) || plain[0].querySelector('[aria-disabled="true"], [disabled]') !== null) continue;
    const words = norm(plain[0].textContent);
    if (!words || words.length > 60 || holdsSecret(plain[0]) || links.some(option => norm(option.label).toLowerCase() === words.toLowerCase())) continue;
    group.options.push({ element: plain[0], kind: 'link', label: words, count: null, checked: true, stated: true, disabled: false, current: true });
    for (const option of links) if (option.beside) option.filters = true;
  }
  const COUNT_SAYS = [
    /\b(?:showing|displaying|viewing|results?|items?)\b.{0,24}?\d[\d,]*\s*(?:-|–|to)\s*\d[\d,]*\s*(?:of|out of|\/)\s*(\d[\d,]*)/iu,
    /\b\d[\d,]*\s*(?:-|–)\s*\d[\d,]*\s+(?:of|out of)\s+(\d[\d,]*)\b/iu,
    // "4 of 32 products": four shown by the filters, of all 32.
    /(?:^|[\s(])(\d[\d,]*)\s+(?:of|out of)\s+\d[\d,]*\s+(?:results?|items?|products?|matches|listings?|vehicles|cars|homes|properties)\b/iu,
    /(?:^|[\s(])(\d[\d,]*)\+?\s+(?:results?|items?|products?|matches|entries|records|listings?|hits|titles|vehicles|cars|homes|properties|rentals|jobs|hotels|stays|deals|offers|courses|events|models|styles|trucks|options)\b/iu,
    /\b(?:of|out of|total(?: of)?:?)\s+(\d[\d,]*)\s+(?:results?|items?|products?|matches|entries|records|listings?)\b/iu,
    /\b(?:results?|items?|products?|matches)\s*[:(]\s*(\d[\d,]*)\s*\)?/iu,
  ];
  // The page's own count of its results ("312 results", "Showing 1–24 of
  // 312"), outside the facets, the page's header and its list's items; `skip`
  // names the parts that are the facets' (an option's, a staged panel's own
  // count says what its choices would show, not what the page shows).
  const readPageCount = skip => {
    let best = null;
    const walker = document.createTreeWalker(document.body ?? document.documentElement, NodeFilter.SHOW_TEXT);
    const tried = new Set();
    let visited = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if ((visited += 1) > 8_000 || late()) break;
      if (!/\d/u.test(node.data)) continue;
      let holder = node.parentElement;
      for (let depth = 0; holder && depth < 3; depth += 1, holder = holder.parentElement) {
        if (tried.has(holder)) break;
        tried.add(holder);
        const raw = `${holder.textContent ?? ''}`;
        if (raw.length > 160) break;
        const text = norm(holder.innerText ?? raw);
        const pattern = COUNT_SAYS.find(candidate => candidate.test(text));
        if (!pattern || text.length > 120 || !shown(holder)) continue;
        // A cart's or an order's count ("Subtotal (3 items)") is no count of results.
        if (/\b(?:subtotal|cart|bag|basket|checkout|order|wish ?list)\b/iu.test(text) || holdsSecret(holder)) break;
        if (holder.closest('select, option, label, button, a[href]') || pageEdge(holder) || skip(holder)) break;
        // An item of a list (a card's "12 reviews") is no count of the page's.
        let itemOfList = false;
        for (let at2 = holder, depth2 = 0; at2 && depth2 < 5; at2 = at2.parentElement, depth2 += 1) {
          if (at2.matches?.('li, article, [role="listitem"], [role="row"]') && at2.parentElement
            && [...at2.parentElement.children].filter(child => child.tagName === at2.tagName).length >= 4) { itemOfList = true; break; }
        }
        if (itemOfList) break;
        const signal = (holder.closest('[role="status"], [aria-live]') ? 3 : 0)
          + (/count|result|total|stats|amount|showing|summary|toolbar/iu.test(classOf(holder) + classOf(holder.parentElement)) ? 2 : 0)
          + (/^H[1-6]$/u.test(holder.tagName) ? 1 : 0);
        const total = numberOf(pattern.exec(text)?.[1]);
        if (best === null || signal > best.signal) best = { says: text.slice(0, 120), number: total, signal };
        break;
      }
    }
    return best;
  };
  // A count-preview commit ("Show 6,701 courses"): a button whose word is the
  // noun of the page's own results-count line ("12,453 courses"). The noun is
  // read once, from a line outside every button, link, label, dialog, form,
  // aside and navigation part and outside a list's items; a pager ("Show 12
  // more"), a card's "View 3 offers"/"See 24 reviews" or a noun the count line
  // does not use is no commit. Which panel it sits in stays the commit
  // discovery's own holder rule.
  const NOUN_COMMIT = /^(?:show|see|view)(?:\s+me)?(?:\s+all)?\s+[\d,]+\+?\s+(\p{L}+)(?:\s*\(\s*[\d,]+\+?\s*\))?$/iu;
  const NOUN_COUNT = /^(?:(?:showing|displaying|viewing)\s+)?(?:[\d,]+\s*(?:-|–|to)\s*[\d,]+\s+of\s+)?[\d,]+\+?\s+(\p{L}+)(?:\s+(?:for|in|found|available|matching|match)\b.*)?$/iu;
  const NOT_RESULTS_NOUN = /^(?:more|less|fewer|reviews?|ratings?|questions?|answers?|comments?|photos?|images?|videos?|colou?rs?|sizes?|options?|brands?|partners?|vendors?|cookies?|filters?|pages?|others?)$/iu;
  // (Singular and plural alike: every plain stem a word can have.)
  const nounStems = word => { const low = word.toLowerCase(); return [low, low.replace(/ies$/u, 'y'), low.replace(/es$/u, ''), low.replace(/s$/u, '')]; };
  let countNouns = null;
  const pageCountNouns = () => {
    if (countNouns !== null) return countNouns;
    countNouns = new Set();
    // The noun comes only from the line the results reader itself takes as
    // the page's count, read as it reads it with the panels' parts left out.
    const best = readPageCount(holder => holder.closest('[role="dialog"], dialog, [aria-modal="true"], form, aside, [role="search"], search') !== null);
    const noun = best ? NOUN_COUNT.exec(best.says)?.[1] : null;
    if (noun && !NOT_RESULTS_NOUN.test(noun)) for (const stem of nounStems(noun)) countNouns.add(stem);
    return countNouns;
  };
  const nounCommit = words => {
    const noun = NOUN_COMMIT.exec(words)?.[1];
    if (!noun || SHOW_MORE.test(words) || NOT_RESULTS_NOUN.test(noun)) return false;
    const known = pageCountNouns();
    return nounStems(noun).some(stem => known.has(stem));
  };
  // Pills: plain buttons in a row under one title ("New", "Used"; "1+", "2+").
  for (const element of all('button, [role="button"]', 2_500)) {
    if (late()) break;
    if (element.hasAttribute('aria-pressed') || element.hasAttribute('aria-expanded') || element.hasAttribute('aria-haspopup')
      || element.type === 'submit' || inLandmark(element) || element.closest(OPTION_SELECTOR) || element.matches('summary')) continue;
    const words = nameOf(element);
    if (!words || words.length > 32 || REMOVE.test(words) || RESET.test(words) || SHOW_MORE.test(words) || SHOW_LESS.test(words) || APPLY.test(words)
      || COMMIT.test(words) || nounCommit(words) || OPENER.test(words) || /^(?:cancel|close|back|next|previous|prev|reset|clear|less)$/iu.test(words)) continue;
    const option = optionOf(element, 'button');
    if (option === null) continue;
    option.pill = true;
    const title = titleOf(element, option.label);
    if (title === null) continue;
    groupFor(title, element).options.push(option);
  }
  // Selects: a sort, a facet of its own, or one bound of a range.
  const sortCandidates = [];
  const orphanBounds = [];
  for (const element of all('select', 300)) {
    if (late()) break;
    if (sensitive(element) || inLandmark(element)) continue;
    const own = cleanTitle(nameOf(element));
    if (element.options.length > 200 || [...element.options].some(option => norm(option.textContent).length > 80)) exhaustive = false;
    const optionsOf = [...element.options].slice(0, 200).map(option => ({ nodeId: nodeId(option), label: norm(option.textContent).slice(0, 80),
      value: `${option.value ?? ''}`.slice(0, 80), selected: option.selected, disabled: option.disabled,
      // R1 (availability): an option a disabled optgroup holds is not its own `disabled`, and is never available.
      ...(!option.disabled && unavailableAt(option) ? { unavailable: true } : {}) }));
    const said = nameWords(`${own} ${element.getAttribute('name') ?? ''} ${classOf(element)} ${element.getAttribute('aria-label') ?? ''}`);
    const sortish = (SORT_WORDS.test(said) ? 3 : 0) + (orderingOptions(optionsOf) ? 2 : 0);
    if (sortish >= 2) {
      sortCandidates.push({ kind: 'select', element, label: own || 'Sort', options: optionsOf, score: sortish + (shown(element) ? 10 : 0) });
      continue;
    }
    const entry = { element, own, options: optionsOf, shown: shown(element),
      side: MIN_WORD.test(said) ? 'min' : MAX_WORD.test(said) ? 'max' : null };
    const title = titleOf(element, own);
    // A labelled select inside a filter region whose nearest title belongs to a group of
    // choices (here: a far heading plus its toggle) is a facet of its own: a group of kind
    // 'options' never reads its selects, so it would be lost. Not a language, currency,
    // theme or country picker, not a bound of a range, and only inside a filter region.
    const ownFacet = title && title.text.toLowerCase() !== own.toLowerCase() && own && entry.side === null
      && (element.labels?.length > 0 || element.hasAttribute('aria-label')) && element.options.length >= 2
      && !/\b(?:language|locale|currency|country|theme|region|time\s*zone|per\s*page|page\s*size|show|view|display|layout|items?|units?|density)\b/iu.test(own)
      && ![...groups.values()].some(group => group.title.toLowerCase() === own.toLowerCase())
      && groupFor(title, element).options.length > 0 && namedFilterRegion(element);
    if (ownFacet) {
      // The group the select was pulled out of keeps saying which form its select sat in (a posting form
      // stays a posting form for the no-model route's form guard): both halves carry it.
      const left = groupFor(title, element);
      left.pulledForms = [...(left.pulledForms ?? []), element];
      groupFor({ text: own, element, root: element.parentElement ?? element, expander: null }, element).selects.push(entry);
    }
    else if (title && title.text.toLowerCase() !== own.toLowerCase()) groupFor(title, element).selects.push(entry);
    else if (entry.side !== null) orphanBounds.push({ ...entry, kind: 'select' });
    else if (own) groupFor({ text: own, element, root: element.parentElement ?? element, expander: null }, element).selects.push(entry);
  }
  // Typed boxes: a range's bounds, or a facet's own search box.
  // Only plain inspection (optionally requesting source paths), or an
  // explicit observation. Never admission, action, capture or finish reads.
  const inspectCutoffs = Object.keys(options).every(key => ['paths', 'formAttributes', 'budgetMs'].includes(key));
  const readCutoffs = inspectCutoffs || (options.observeThresholds === true && !holdElements && !options.finalAdmission);
  const thresholds = [];
  for (const element of all('input:not([type]), input[type="number"], input[type="text"], input[type="tel"], input[type="search"]', 600)) {
    if (late()) break;
    if (sensitive(element) || inLandmark(element) || element.closest('[role="search"], search')) continue;
    const own = cleanTitle(nameOf(element));
    const placeholder = norm(element.getAttribute('placeholder'));
    const said = `${own} ${placeholder} ${element.getAttribute('name') ?? ''} ${classOf(element)} ${element.getAttribute('aria-label') ?? ''}`;
    const title = titleOf(element, own);
    const searchBox = element.type === 'search' || (SEARCHY.test(`${own} ${placeholder}`) && !/^(?:min|max|from|to)\b/iu.test(own));
    const entry = { element, own, placeholder, value: `${element.value ?? ''}`.slice(0, 40), shown: shown(element),
      min: numberOf(element.getAttribute('min')), max: numberOf(element.getAttribute('max')),
      side: MIN_WORD.test(said) ? 'min' : MAX_WORD.test(said) ? 'max' : null,
      numeric: element.type === 'number' || /^(?:numeric|decimal)$/iu.test(element.getAttribute('inputmode') ?? '')
        || /^\s*[$€£]?\s*\d/u.test(placeholder) };
    // Read the visible comparator independently of machine hints such as cost_lt.
    if (readCutoffs && !searchBox && element.type === 'number' && own.length <= 60 && entry.shown) {
      const match = /^([\p{L}][\p{L}\p{M}\p{N} -]*) (?:below|under|less than)$/iu.exec(own);
      if (match && !/\b(?:not|no|or|and|below|under|less|above|over|more|greater|enter|type|put)\b/iu.test(match[1])
        && element.form && element.name && !unavailableAt(element) && element.labels?.length === 1
        && element.id && element.labels[0].getAttribute('for') === element.id && element.labels[0].control === element
        && norm(element.labels[0].textContent) === own && !element.hasAttribute('readonly') && !element.closest('[aria-readonly="true"]'))
        thresholds.push({ element, title: match[1], own, standalone: title === null && entry.side !== 'min' });
    }
    if (title === null) {
      if (entry.side !== null && !searchBox) orphanBounds.push({ ...entry, kind: 'input' });
      continue;
    }
    const group = groupFor(title, element);
    if (searchBox) group.searchBoxes.push(entry);
    else group.inputs.push(entry);
  }
  // Sliders: ARIA slider handles and range inputs, one or two to a group.
  for (const element of all('[role="slider"], input[type="range"]', 200)) {
    if (late()) break;
    if (inLandmark(element)) continue;
    const aria = element.tagName !== 'INPUT';
    const value = numberOf(aria ? element.getAttribute('aria-valuenow') : element.value);
    const own = cleanTitle(nameOf(element));
    const said = `${own} ${classOf(element)} ${element.getAttribute('name') ?? ''}`;
    const entry = { element, own, value, shown: shown(element) || shown(element.parentElement),
      min: numberOf(aria ? element.getAttribute('aria-valuemin') : element.min),
      max: numberOf(aria ? element.getAttribute('aria-valuemax') : element.max),
      step: numberOf(element.getAttribute('step') ?? element.getAttribute('data-step')),
      text: norm(element.getAttribute('aria-valuetext')).slice(0, 40),
      side: /(?:^|[\s_-])(?:lower|min|minimum|from|start|low)(?:$|[\s_-])/iu.test(said) ? 'min'
        : /(?:^|[\s_-])(?:upper|max|maximum|to|end|high)(?:$|[\s_-])/iu.test(said) ? 'max' : null };
    const title = titleOf(element, own) ?? (own ? { text: own.replace(/\s*(?:minimum|maximum|min|max|lower|upper|from|to)\s*$/iu, '') || own,
      element: element.parentElement ?? element, root: element.parentElement ?? element, expander: null } : null);
    if (title === null) continue;
    groupFor(title, element).sliders.push(entry);
  }
  // Handles with no role (jQuery UI's, WooCommerce's classic price filter):
  // focusable and wordless, placed along a track whose class says slider or
  // range; their values live in the min/max inputs beside them (hidden or
  // not), their limits in those inputs' data-min/data-max or min/max.
  {
    const tracks = new Map();
    for (const element of all('[tabindex], a[href="#"]', 800)) {
      if (late()) break;
      if (element.matches('[role], input, select, textarea, button') || element.tabIndex < 0) continue;
      if (norm(element.textContent) || element.children.length > 2 || inLandmark(element)) continue;
      // A handle says so (its class) or is placed along the track (left: n%);
      // a carousel's arrows say where they go.
      const said = `${element.getAttribute('aria-label') ?? ''} ${element.getAttribute('title') ?? ''}`;
      if (/\b(?:prev|previous|next|arrow|close|play|pause|slide)\b/iu.test(said)) continue;
      if (!/(?:^|[-_\s])(?:handle|thumb|knob)(?:$|[-_\s])/iu.test(nameWords(classOf(element)))
        && !/(?:left|right)\s*:\s*-?[\d.]+%/iu.test(element.getAttribute('style') ?? '')) continue;
      const track = element.parentElement;
      if (!track || !/(?:^|[-_\s])(?:slider|range|track|rail)(?:$|[-_\s])/iu.test(nameWords(classOf(track)))) continue;
      if (!tracks.has(track)) tracks.set(track, []);
      tracks.get(track).push(element);
    }
    const BOUND_BOX = /(?:^|[_\-\s.[])(?:min|max|from|to|low|high|start|end|gte|lte)(?:$|[_\-\s.\]])/iu;
    for (const [track, handles] of tracks) {
      if (handles.length === 0 || handles.length > 2 || late()) continue;
      // Its value boxes: in the slider's own widget (its track's holder, two
      // levels up), bounds by their names — never a list's paging boxes
      // (start, end, offset, page) — and holding values inside the limits.
      let boxes = [];
      let holder = track;
      for (let depth = 0; depth < 2 && holder; depth += 1, holder = holder.parentElement) {
        boxes = [...holder.querySelectorAll('input:not([type="checkbox"]):not([type="radio"]):not([type="range"]):not([type="submit"])')]
          .filter(box => !sensitive(box) && BOUND_BOX.test(`${box.name} ${box.id} ${norm(box.getAttribute('placeholder'))}`)
            && !/(?:^|[_\-\s])(?:page|offset|paged|per)(?:$|[_\-\s])/iu.test(`${box.name} ${box.id}`)).slice(0, 2);
        if (boxes.length >= handles.length) break;
      }
      if (boxes.length < handles.length) continue;
      const said = box => `${box.name} ${box.id} ${box.getAttribute('placeholder') ?? ''}`;
      boxes.sort((a, b) => (MIN_WORD.test(said(a)) ? 0 : 1) - (MIN_WORD.test(said(b)) ? 0 : 1));
      const low = numberOf(boxes[0].dataset?.min ?? boxes[0].getAttribute('min'));
      const high = numberOf(boxes.at(-1).dataset?.max ?? boxes.at(-1).getAttribute('max'));
      if (!Number.isFinite(low) || !Number.isFinite(high) || low >= high
        || boxes.some(box => numberOf(box.value) === null || numberOf(box.value) < low - 1e-9 || numberOf(box.value) > high + 1e-9)) continue;
      const step = numberOf(track.closest('[data-step]')?.dataset.step ?? holder?.querySelector?.('[data-step]')?.dataset.step);
      const title = titleOf(handles[0]);
      if (title === null) continue;
      const group = groupFor(title, handles[0]);
      handles.forEach((handle, index) => {
        const box = boxes[handles.length === 2 ? index : 0];
        group.sliders.push({ element: handle, own: '', value: numberOf(box.value), shown: shown(handle), min: low, max: high, step,
          side: handles.length === 2 ? (index === 0 ? 'min' : 'max') : MIN_WORD.test(said(box)) ? 'min' : MAX_WORD.test(said(box)) ? 'max' : null,
          valueBox: box, roleless: true });
      });
    }
  }

  // Two bounds that say one name ("Min price", "Max price") with no title
  // over them: one range, named by what they share.
  {
    const stem = entry => cleanTitle(entry.own.replace(/\b(?:min(?:imum)?|max(?:imum)?|from|to|low(?:est)?|high(?:est)?|lower|upper)\b/giu, ' '));
    const byStem = new Map();
    for (const entry of orphanBounds) {
      const key = stem(entry).toLowerCase();
      if (!key) continue;
      if (!byStem.has(key)) byStem.set(key, []);
      byStem.get(key).push(entry);
    }
    for (const [, entries] of byStem) {
      const first = entries[0];
      const group = groupFor({ text: stem(first), element: first.element.parentElement ?? first.element,
        root: first.element.parentElement ?? first.element, expander: null }, first.element);
      for (const entry of entries) (entry.kind === 'select' ? group.selects : group.inputs).push(entry);
    }
  }

  // Each group as an agent can use it: its kind, its options (a list
  // repeating one label is a list's own controls, not a facet), what
  // expands it, shows more of it or searches it, and what applies it.
  const out = [];
  // (The groups the look answers: their controls are the facets'.)
  const emitted = new Set();
  const placeOf = new Map();
  const nativeSelect = new Map();
  const finishOptionCandidates = withFinishWitnesses ? new Map() : null;
  const submits = new Set();
  const sortGroups = [];
  const chips = [];
  const optionHolders = new Set();
  const seenAs = element => (element.tagName === 'INPUT' ? clickTargetOf(element) : element);
  const groupOptionsOf = group => {
    // Collapse representations of one checkbox, never equal labels alone.
    // A pressed wrapper must name exactly one nested or label-linked box in
    // this group, with agreeing state/name/count. Keep the native box's
    // identity, value and click target (its visible label when necessary).
    const seen = new Map(group.options.map(option => [option.element, option]));
    for (const option of group.options) {
      const wrapper = option.element;
      if (!wrapper.matches('label, button, [role="button"]')) continue;
      const targets = new Set(wrapper.querySelectorAll('input[type="checkbox"]'));
      for (const label of [wrapper, ...wrapper.querySelectorAll('label')]) {
        if (!label.matches('label')) continue;
        const target = label.control;
        if (target?.matches('input[type="checkbox"]')) targets.add(target);
      }
      if (targets.size !== 1) continue;
      const box = seen.get([...targets][0]);
      if (!box || !option.stated || !box.stated || option.indeterminate || box.indeterminate || option.checked !== box.checked
        || option.disabled !== box.disabled || option.label.toLowerCase() !== box.label.toLowerCase()
        || (option.count !== null && box.count !== null && option.count !== box.count)) continue;
      seen.set(box.element, { ...box, count: box.count ?? option.count });
      seen.delete(wrapper);
    }
    return [...seen.values()];
  };
  // The first control in `root` whose words pass `test` — a button, a link,
  // or short text a person reads as clickable — after `after` (in document
  // order) and before `before` when given. Bounded.
  const findIn = (root, test, { after = null, before = null } = {}) => {
    if (!root) return null;
    let looked = 0;
    for (const element of root.querySelectorAll('button, a[href], [role="button"], summary, span, div, li')) {
      if ((looked += 1) > 800) break;
      if (after && !(after.compareDocumentPosition(element) & Node.DOCUMENT_POSITION_FOLLOWING)) continue;
      if (before && !(before.compareDocumentPosition(element) & Node.DOCUMENT_POSITION_PRECEDING)) continue;
      const control = element.matches('button, a[href], [role="button"], summary');
      if (!control && element.children.length > 0) continue;
      const quick = norm(element.textContent);
      if (!control && (!quick || quick.length > 40 || !test(quick, element))) continue;
      if (!shown(element)) continue;
      const words = control ? nameOf(element) : quick;
      if (!words || words.length > 40 || !test(words, element)) continue;
      if (!control && getComputedStyle(element).cursor !== 'pointer') continue;
      return { element, words };
    }
    return null;
  };
  // Legacy sends and the additive fallback share the same safety admission.
  // Inspect associated controls too: form= may move the send or a private field
  // outside the form. Every path-bearing scan repeats these checks before input.
  const ownerForm = element => element?.hasAttribute?.('form') ? element.form : element?.form ?? element?.closest?.('form');
  const structuralSubmit = element => (element.tagName === 'BUTTON' && element.type === 'submit')
    || (element.tagName === 'INPUT' && ['submit', 'image'].includes(element.type));
  const formApplyTargets = [];
  const legacyFormTargets = [];
  const SEND_ICON = /^[→›>»➔⟶]+$/u;
  const GENERIC_SEND = /^(?:go|ok|update|submit|done|set|confirm|apply(?:\s+changes?)?)$/iu;
  const sendWords = text => SEND_ICON.test(norm(text)) ? norm(text) : cleanTitle(text);
  // Preserve inline text boundaries; hidden ligatures never supply a label.
  // Hidden text is read separately, only to screen for conflicting actions.
  const sendText = (root, rendered = true, includeHidden = false) => {
    let text = '', visited = 0, truncated = false;
    const walk = node => {
      if (++visited > 600 || text.length > 300) { truncated = true; return; }
      if (node.nodeType === 3) { text += node.data; return; }
      if (node.nodeType !== 1 || SKIP.has(node.tagName.toUpperCase())) return;
      if (rendered && node !== root && !shown(node) && node.tagName !== 'SLOT') return;
      if (!includeHidden && node.getAttribute('aria-hidden') === 'true') return;
      if (node.tagName === 'BR') { text += ' '; return; }
      const children = node.tagName === 'SLOT' ? node.assignedNodes({ flatten: true }) : (node.shadowRoot ?? node).childNodes;
      for (const child of children) {
        walk(child);
        if (truncated) break;
      }
    };
    walk(root);
    return truncated ? 'unreadable label' : text;
  };
  const labelWords = text => norm(`${text ?? ''}`.replace(/\p{Co}/gu, ''));
  // Actual naming channels must agree by intent. Button value is form payload;
  // only submit/image inputs use value as a label. Hidden images are decoration.
  const sendLabels = submit => [
    sendText(submit),
    submit.getAttribute('aria-label'),
    `${submit.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean)
      .map(id => byId(submit, id)).filter(Boolean).map(node => sendText(node, false)).join(' '),
    submit.getAttribute('title'),
    submit.tagName === 'INPUT' && ['submit', 'image'].includes(submit.type) ? submit.getAttribute('value') : '',
    submit.matches('img, input[type="image"]') ? submit.getAttribute('alt') : '',
    ...[...submit.querySelectorAll('img[alt], input[type="image"][alt]')]
      .filter(image => !image.closest('[aria-hidden="true"]')).map(image => image.getAttribute('alt')),
  ].map(labelWords).filter(Boolean);
  const NON_FILTER_SEND = /\b(?:add\s*to\s*(?:cart|basket)|cart|basket|checkout|buy|purchase|order|account|sign[\s-]*(?:in|out)|log[\s-]*(?:in|out)|(?:un)?subscribe|delete|remove|register|reset|clear|send|post|save)\b/iu;
  const actionWords = (value, separators = /[\p{P}\p{S}]+/gu) => norm(`${value ?? ''}`.replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .replace(/([A-Z])([A-Z][a-z])/gu, '$1 $2').replace(separators, ' '));
  const nonFilterAction = value => NON_FILTER_SEND.test(actionWords(value))
    || NON_FILTER_SEND.test(actionWords(`${value ?? ''}`.toLowerCase()));
  // Names describe payload semantics. Unknown names retain conservative action
  // screening; familiar filter/query names contain data, even action-like words.
  const DATA_PAYLOAD_NAME = /^(?:sort|order|type|post type|category|cat|q|s|filter|page|view|lang|language|format|query|search|sort by|order by|sort order|page size|per page|limit|offset|direction|facet|tag|taxonomy|locale)(?:\[[^\]]*\])?$/iu;
  const actionPayload = submit => submit.tagName === 'BUTTON'
    // Field-name syntax retains its existing separators and bracketed indexes.
    && !DATA_PAYLOAD_NAME.test(actionWords(submit.name, /[_\-.]+/gu))
    && nonFilterAction(submit.value);
  const hiddenAction = submit => {
    const roots = [submit, ...`${submit.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u)
      .filter(Boolean).map(id => byId(submit, id)).filter(Boolean)];
    return roots.some(root => [root, ...root.querySelectorAll('[aria-hidden="true"]')]
      .filter(node => node.getAttribute('aria-hidden') === 'true').some(node => {
        const text = sendText(node, false, true);
        return text === 'unreadable label' || nonFilterAction(text);
      }));
  };
  const filterLabel = label => {
    if (nonFilterAction(label) || label.length > 80) return false;
    return APPLY.test(label) || COMMIT.test(label) || SEND_ICON.test(label)
      || (label.split(/\s+/u).length <= 12 && /\b(?:search|filters?|refine|apply)\b/iu.test(label));
  };
  const POSTAL = /(?:^|\s)postal-code(?:\s|$)/iu;
  const postalField = element => POSTAL.test(element.getAttribute('autocomplete') ?? '')
    || /(?:^|[\s_-])(?:zip(?:code)?|postal(?:[\s_-]?code)?)(?:$|[\s_-])/iu.test(`${element.name ?? ''} ${nameOf(element)}`);
  const PERSONAL_PROFILE = /(?:^|\s)(?:name|given-name|additional-name|family-name|nickname|honorific-\S+|bday\S*|sex|organization(?:-title)?|username|email|tel\S*|street-address|address-line\S*|address-level\S*|cc-\S+|current-password|new-password|one-time-code|country(?:-name)?)(?:\s|$)/iu;
  const addressCompanion = element => PERSONAL_PROFILE.test(element.getAttribute('autocomplete') ?? '')
    || ['email', 'tel'].includes(element.type)
    || /(?:^|[\s_-])(?:name|first[\s_-]?name|last[\s_-]?name|full[\s_-]?name|email|e-mail|phone|telephone|address|street)(?:$|[\s_-])/iu.test(`${element.name ?? ''} ${nameOf(element)}`);
  const sendSensitive = element => {
    try {
      // Only the postal address classification is exempted; explicit secrets,
      // credentials and payment fields keep their stronger classification.
      if (postalField(element) && secret.classify(element)?.sensitiveKind === 'personal-address') return false;
      return sensitive(element);
    } catch { return true; }
  };
  const filterContext = (form, submit, controls) => {
    const members = [...groups.values()].flatMap(group =>
      [...group.options, ...group.inputs, ...group.selects, ...group.sliders, ...group.searchBoxes].map(item => item.element))
      .filter(element => ownerForm(element) === form && element !== submit);
    const section = submit.closest('fieldset, section, [role="group"], [role="region"]');
    if (section && members.some(element => holds(section, element))) return true;
    const fields = controls.filter(element => !structuralSubmit(element) && element.type !== 'hidden' && element.tagName !== 'BUTTON');
    // A field the page filled itself and nothing here changed (the query box a results page keeps
    // beside its filters, an empty custom-range input) is re-sent as the page would send it; a
    // sensitive or personal field never is.
    const unchangedByUs = element => {
      try {
        if (sendSensitive(element) || addressCompanion(element)) return false;
        if (element.tagName === 'SELECT') return [...element.options].every(option => option.selected === option.defaultSelected);
        if (element.type === 'checkbox' || element.type === 'radio') return element.checked === element.defaultChecked;
        if (element.tagName === 'TEXTAREA' || typeof element.defaultValue === 'string') return (element.value ?? '') === (element.defaultValue ?? '');
        return false;
      } catch { return false; }
    };
    return members.length > 0 && fields.every(element => members.includes(element) || element.type === 'search' || postalField(element) || unchangedByUs(element));
  };
  // A readable filter destination is necessary, not sufficient, for a send.
  const filterMetadata = (form, submit, own) => {
    if (!form || ownerForm(submit) !== form) return false;
    // Data values cannot contradict intent; action payloads and hidden actions can.
    if (actionPayload(submit) || hiddenAction(submit)) return false;
    const labels = sendLabels(submit);
    if (!labels.length || !labels.every(filterLabel)) return false;
    const sameOrigin = value => {
      try { const url = new URL(value || location.href, document.baseURI || location.href);
        return /^https?:$/u.test(url.protocol) && url.origin === location.origin; } catch { return false; }
    };
    const controls = own ?? [...form.getRootNode().querySelectorAll('input, button, select, textarea')]
      .filter(element => ownerForm(element) === form);
    if (controls.length > 4000 || late()) return false;
    if (controls.some(postalField) && controls.some(element => !postalField(element) && addressCompanion(element))) return false;
    if (!sameOrigin(form.getAttribute('action')) || !['', 'get', 'post'].includes((form.getAttribute('method') ?? '').toLowerCase())) return false;
    if (controls.some(element => sendSensitive(element) || ['password', 'file', 'email', 'tel'].includes(element.type)
      || PERSONAL_PROFILE.test(element.getAttribute('autocomplete') ?? '')
      || (element.tagName === 'TEXTAREA' && `${element.value ?? ''}`.length > 0)
      || (element.tagName === 'INPUT' && ['text', 'search', ''].includes(element.type) && `${element.value ?? ''}`.trim() !== ''
        && /email|e-mail|phone|telephone|address|street/iu.test(`${element.name ?? ''} ${nameOf(element)}`)))) return false;
    if (!sameOrigin(submit.getAttribute('formaction') ?? form.getAttribute('action'))
      || !['', 'get', 'post'].includes((submit.getAttribute('formmethod') ?? '').toLowerCase())) return false;
    return { labels, controls };
  };
  const formSendAllowed = (form, submit, own) => {
    const metadata = filterMetadata(form, submit, own);
    if (!metadata) return false;
    const { labels, controls } = metadata;
    if (labels.some(label => GENERIC_SEND.test(sendWords(label)) || SEND_ICON.test(label))) {
      if (!filterContext(form, submit, controls)) return false;
      // A cart destination contradicts an otherwise filter-shaped form.
      const action = submit.getAttribute('formaction') ?? form.getAttribute('action') ?? '';
      if (/(?:^|[\/_-])(?:cart|basket|checkout|purchase)(?:$|[\/_?&#-])/iu.test(new URL(action || location.href, document.baseURI || location.href).pathname)) return false;
    }
    return true;
  };
  const formApply = (members, capturedOwner = null) => {
    const form = capturedOwner ?? ownerForm(members[0]);
    if (!form || (!capturedOwner && !members.length) || !members.every(element => ownerForm(element) === form)) return {};
    const base = {}; // Missing admission is never permission to submit.
    const controls = [...form.getRootNode().querySelectorAll('input, button, select, textarea')];
    if (controls.length > 4000 || late()) return base;
    const own = controls.filter(element => ownerForm(element) === form);
    const submits = own.filter(element => structuralSubmit(element) && !members.includes(element));
    if (submits.length === 0) return {};
    const enabled = submits.filter(element => !disabledOf(element) && !element.matches(':disabled'));
    // A results page often keeps one form with a Search button beside an
    // Apply/Update button; the one visibly labelled for applying is the form's
    // own Apply when it is unique.
    // The one submit that applies the choices, by its whole label (Apply,
    // Apply filters, Update results, Refine, Show 24 results — never "Update
    // alert" or "Save search"), beside submits that only search; any other
    // submit beside it (one that saves, subscribes, orders) leaves all unpressed.
    const APPLY_LABEL = /^(?:apply(?:\s+(?:all\s+)?(?:filters?|changes?|selections?|price|range))?|update(?:\s+results?)?|refine(?:\s+results?)?|filter(?:\s+results?)?|(?:show|see|view)(?:\s+all)?(?:\s+[\d,]+\+?)?\s+results?|done)$/iu;
    const SEARCH_LABEL = /^(?:search(?:\s+\p{L}+)?|go|find|submit|ok)$/iu;
    const whole = label => `${label ?? ''}`.replace(/\s+/gu, ' ').trim();
    const applyFamily = element => sendLabels(element).some(label => APPLY_LABEL.test(whole(label)));
    const searchFamily = element => sendLabels(element).some(label => SEARCH_LABEL.test(whole(label)));
    const applies = enabled.filter(element => shown(element) && applyFamily(element));
    const othersOnlySearch = enabled.every(element => applies.includes(element) || searchFamily(element));
    const submit = enabled.length === 1 ? enabled[0] : applies.length === 1 && othersOnlySearch ? applies[0]
      : enabled.length === 0 && submits.length === 1 ? submits[0] : null;
    if (!submit || !formSendAllowed(form, submit, own)
      || (enabled.length > 0 && !shown(submit))) return base;
    const dialog = form.closest('[role="dialog"], dialog, [aria-modal="true"]')
      ?? submit.closest('[role="dialog"], dialog, [aria-modal="true"]');
    // (R1: the method and place this submitter would use, its formmethod/formaction over the form's, where not a GET here)
    const sent = sendOf(submit, form, 'send');
    return { id: nodeId(form), ...(dialog ? { dialog: nodeId(dialog) } : {}),
      ...(enabled.length === 0 ? { pending: true } : {}),
      ...(sent.sendMethod ? { method: sent.sendMethod } : {}), ...(sent.sendElsewhere ? { elsewhere: true } : {}),
      ...(enabled.length ? { at: at(submit) } : {}), words: cleanTitle(nameOf(submit)).slice(0, 40) || 'Submit' };
  };
  // Re-enter the complete shared admission with fresh DOM reads after input
  // preparation. The retained node may neither change owner nor move into a
  // different dialog, even while it stays connected and keeps the same path.
  if (options.finalSubmit || options.finalSubmitPath) {
    const submit = options.finalSubmit ?? document.querySelector(options.finalSubmitPath);
    const form = ownerForm(submit);
    const expected = options.finalAdmission;
    if (!submit?.isConnected || !structuralSubmit(submit) || !expected?.form
      || nodeId(form) !== expected.form
      || (options.finalSubmitSig && fingerprintOf(submit) !== options.finalSubmitSig)) return false;
    const dialog = form.closest('[role="dialog"], dialog, [aria-modal="true"]')
      ?? submit.closest('[role="dialog"], dialog, [aria-modal="true"]');
    if (nodeId(dialog) !== expected.dialog) return false;
    if (expected.controlIds?.length) {
      const controls = roots.flatMap(root => [...root.querySelectorAll('input, button, select, textarea')]);
      if (controls.length > 4000 || late()) return false;
      if (controls.some(control => expected.controlIds.includes(nodeId(control)) && ownerForm(control) !== form)) return false;
    }
    // Explicit legacy Apply routes retain their admission. Only the additive
    // fallback requires a sole submit, as it did at discovery.
    let allowed;
    if (!expected.unique) allowed = formSendAllowed(form, submit) && shown(submit)
      && !disabledOf(submit) && !submit.matches(':disabled') && complete && !late();
    else {
      const members = [...groups.values()].flatMap(group => group.options.map(option => option.element))
        .filter(element => element !== submit && ownerForm(element) === form);
      const admitted = formApply(members, form);
      allowed = complete && !late() && admitted.id === expected.form && !admitted.pending
        && elements[admitted.at] === submit;
    }
    if (!allowed || options.submissionSnapshot !== true) return allowed;
    // Admission metadata only, never field values. A safe-to-safe destination,
    // method or field-set change still differs from the one admitted press.
    const controls = [...form.getRootNode().querySelectorAll('input, button, select, textarea')]
      .filter(element => ownerForm(element) === form);
    if (controls.length > 4000 || late()) return false;
    try {
      const action = value => new URL(value || location.href, document.baseURI || location.href).href;
      const formAction = form.getAttribute('action');
      const formMethod = (form.getAttribute('method') || 'get').toLowerCase();
      return { form: expected.form, controlIds: controls.map(nodeId), state: JSON.stringify([
        location.origin, action(formAction), action(submit.getAttribute('formaction') ?? formAction),
        formMethod, (submit.getAttribute('formmethod') ?? formMethod).toLowerCase(),
        sendLabels(submit), actionPayload(submit), hiddenAction(submit),
        controls.map(element => [nodeId(element), element.tagName, element.type, element.name,
          element.getAttribute('autocomplete') ?? '', sendSensitive(element), postalField(element), addressCompanion(element),
          element.tagName === 'TEXTAREA' && `${element.value ?? ''}`.length > 0,
          element.tagName === 'INPUT' && ['text', 'search', ''].includes(element.type)
            && `${element.value ?? ''}`.trim() !== ''
            && /email|e-mail|phone|telephone|address|street/iu.test(`${element.name ?? ''} ${nameOf(element)}`)]).sort(),
      ]) };
    } catch { return false; }
  }
  // The titles of every group, in document order: what follows a group's
  // last option up to the next title is that group's own (its Show more,
  // its Apply).
  const titlesInOrder = [...groups.values()].map(group => group.titleElement)
    .sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
  const nextTitleAfter = element => titlesInOrder.find(title => title !== element
    && (element.compareDocumentPosition(title) & Node.DOCUMENT_POSITION_FOLLOWING) && !holds(title, element)) ?? null;
  const lastOf = list => list.reduce((last, element) => (last === null
    || (last.compareDocumentPosition(element) & Node.DOCUMENT_POSITION_FOLLOWING) ? element : last), null);
  // The same options under several titles are a list's rows (each cart
  // line's "Gift wrap", each card's sizes), not the page's facets.
  const optionSets = new Map();
  for (const group of groups.values()) {
    const key = groupOptionsOf(group).map(option => option.label.toLowerCase()).sort().join('\u0000');
    if (key) optionSets.set(key, (optionSets.get(key) ?? 0) + 1);
  }
  const repeated = group => {
    const options = groupOptionsOf(group);
    const times = optionSets.get(options.map(option => option.label.toLowerCase()).sort().join('\u0000')) ?? 0;
    return options.length > 0 && (options.length === 1 ? times >= 2 : times >= 3);
  };
  // An item of a repeated list (a card, a row) holds its own controls.
  const ITEM = 'li, article, tr, [role="listitem"], [role="row"], [role="article"]';
  const inRepeatedItem = element => {
    const item = element.closest?.(ITEM);
    const parent = item?.parentElement;
    if (!parent) return false;
    const peers = [...parent.children].filter(child => child.tagName === item.tagName).slice(0, 50);
    return peers.length >= 3 && peers.filter(peer => peer.querySelector(OPTION_SELECTOR) !== null).length >= 3;
  };
  // Share the existing sort grammar with record() without running the page's
  // sort pass ahead of its groups. Cache misses too; probing a candidate does
  // not emit a sort or change completeness before that pass reaches it.
  const INLINE_SORT = 'a[href], button, [role="button"]';
  const MENU_SORT = 'button, [role="button"], [role="combobox"], summary, a[href="#"], a[role="button"]';
  // Inline ordering links and pills are read independently of describe links.
  // Explicit sort links may be stateless; an implicit ordering row needs a
  // current marker as well as the select grammar, never global navigation.
  const inlineHolderOf = item => item.closest('tr, [role="row"], nav, [role="navigation"], [role="group"]') ?? up(item);
  // FACETSCAN: a holder's own reads and each candidate's option once a scan, not once per link; secret check per item.
  const inlineLocalNavOf = memoSort(holder => holder.matches('nav, [role="navigation"]') && holder.parentElement?.closest('main, [role="main"]')
    && SORT_WORDS.test(norm(holder.getAttribute('aria-label'))) && !pageEdge(holder.parentElement));
  const inlineCandidatesOf = memoSort(holder => [...holder.querySelectorAll('a[href], button, [role="button"]')]);
  // A control that opens a popup ("Sort by: Relevance", expanded or not) is
  // a menu's button, read as a menu: never a row's stateless sort link. A
  // choice that says its own state (a sort tab naming its panel, a pressed
  // pill) or a link that goes somewhere stays one of the row's.
  const stated = one => one.matches('[role="tab"], [role="option"], [role="radio"], [role="menuitemradio"], [role="switch"], '
    + '[aria-selected], [aria-pressed], [aria-current], [aria-checked]');
  const goes = one => one.matches('a[href]') && !/^\s*(?:#.*|javascript:.*)?$/iu.test(one.getAttribute('href') ?? '');
  const popup = one => (one.hasAttribute('aria-haspopup') || one.hasAttribute('aria-expanded')) && !stated(one) && !goes(one);
  const inlineOptionOf = memoSort(one => (disabledOf(one) || popup(one) ? null
    : { label: nameOf(one), element: one, selected: stateOf(one), stated: statedOf(one), href: one.getAttribute('href') }));
  const inlineSortOf = memoSort(item => {
    if (!item.matches(INLINE_SORT)) return null;
    if (!shown(item) || holdsSecret(item) || item.closest('article, [role="article"]')) return null;
    const words = nameOf(item);
    const explicit = /^(?:sort|order)\s+by\s+\S/iu.test(words);
    const holder = inlineHolderOf(item);
    if (!holder || holder.matches('body, html, main')) return null;
    const localNav = inlineLocalNavOf(holder);
    if (inLandmark(item) && !localNav) return null;
    const candidates = inlineCandidatesOf(holder);
    if (candidates.length < (explicit ? 1 : 2) || candidates.length > 40) return null;
    const options = candidates.filter(one => shown(one) && !holdsSecret(one)).map(inlineOptionOf)
      .filter(one => one && one.label && one.label.length <= 60).map(one => ({ ...one }));
    const named = options.length >= 1 && options.every(one => /^(?:sort|order)\s+by\s+\S/iu.test(one.label));
    if (!(explicit && named) && !(orderingOptions(options) && options.some(one => one.selected))) return null;
    return { kind: 'links', element: holder, label: 'Sort', options, score: 13 };
  });

  // FILTERFIX36 B1 begin
  // Two sort menus the reading below drops, admitted only for a look that asks (`filterFix`: refine with the lane's
  // switch on), and only when the menu's own list proves it: its next sibling block holds two or more choices that
  // pass the ordering test, hidden or shown. (1) A control with no popup markup that says sort itself, or stands
  // straight after a short text that does ("Sort:" then "Default"): its words are then the order chosen now. (2) A
  // marked menu button that says sort and sits in a header the page-edge test takes for the page's own. Anything
  // else answers undefined and is read as ever.
  const fixSortAdmits = options.filterFix === true;
  const fixSortMenuOf = element => {
    const words = nameOf(element);
    if (!words || words.length > 60 || holdsSecret(element) || !shown(element)) return undefined;
    const marked = element.hasAttribute('aria-haspopup') || element.hasAttribute('aria-expanded') || element.hasAttribute('aria-controls')
      || element.tagName === 'SUMMARY' || element.getAttribute('role') === 'combobox';
    const says = /^sort\b|\bsort\s*(?:by|order)\b|^order\s*by\b/iu.test(words);
    let beside = '';
    for (let node = element.previousSibling, steps = 0; node && steps < 4 && norm(beside) === ''; node = node.previousSibling, steps += 1) {
      if (node.nodeType === 3) beside = node.data.slice(-80);
      else if (node.nodeType === 1) {
        if (node.matches('a, button, input, select, textarea, [role="button"]') || node.querySelector('a, button, input, select, textarea, [role="button"]') !== null) break;
        beside = `${node.textContent ?? ''}`.slice(0, 80);
      }
    }
    const after = norm(beside).length <= 40 && SORT_WORDS.test(beside);
    const edge = inLandmark(element);
    if (!(marked && says && edge) && !(!marked && (says || after) && !edge)) return undefined;
    const list = element.nextElementSibling;
    if (!list || list.contains(element)) return undefined;
    const items = [...list.querySelectorAll('[role="option"], [role="menuitem"], [role="menuitemradio"], li > a, li > button, a, button')]
      .filter(item => item !== element).slice(0, 41);
    if (items.length < 2 || items.length > 40) return undefined;
    // The order chosen now, as the opener says it: after its colon ("Sort by : Featured"), or its whole words where
    // the text before it is what says sort. The option with those words is the selected one where none draws a state.
    const chosen = /:\s*(.+)$/u.exec(words)?.[1] ?? (says ? null : words);
    const choices = [];
    for (const item of items) {
      const label = nameOf(item) || wordsOf(item, { rendered: false });
      if (!label || label.length > 60 || holdsSecret(item) || sensitive(item)) return undefined;
      choices.push({ label, selected: stateOf(item), element: item });
    }
    if (chosen !== null && !choices.some(choice => choice.selected)) {
      for (const choice of choices) if (norm(choice.label).toLowerCase() === norm(chosen).toLowerCase()) choice.selected = true;
    }
    if (!orderingOptions(choices)) return undefined;
    return { kind: 'menu', element, list, label: says ? (words.includes(':') ? words.slice(0, words.indexOf(':')) : words) : norm(beside).replace(/[:\s]+$/u, '') || 'Sort',
      current: chosen, options: choices, identityComplete: true, score: 12 };
  };
  // FILTERFIX36 B1 end
  // REL0105 H3 R3: the list a sort button's own press opened, wherever the page draws it, as refine's sort found it with
  // the picker's opened-list finder (src/browser-page-widgets.mjs pickerOptionsSource) and passed here by place
  // (`openedSortList`: the button's and the list's paths). Taken as that button's list only while the list is shown and
  // outside it, and the button says it is expanded or says nothing of it; any other read never asks it.
  let openedSort = null;
  if (options.openedSortList && typeof options.openedSortList.button === 'string' && typeof options.openedSortList.list === 'string') {
    try {
      const button = document.querySelector(options.openedSortList.button), list = document.querySelector(options.openedSortList.list);
      if (button && list && button !== list && !list.contains(button)) openedSort = { button, list };
    } catch { openedSort = null; }
  }
  // The sort: a select, a menu behind a button that says Sort, or a group
  // titled Sort — the best shown one.
  const menuSortOf = memoSort(element => {
    if (!element.matches(MENU_SORT)) return null;
    // FILTERFIX36 B1 begin
    if (fixSortAdmits) { const admitted = fixSortMenuOf(element); if (admitted !== undefined) return admitted; }
    // FILTERFIX36 B1 end
    const words = nameOf(element);
    if (words.length > 60 || holdsSecret(element) || inLandmark(element)) return null;
    const currentSort = /^(?:best match|recommended|featured|newest|oldest|latest|most recent|top rated|highest rated|cheapest|relevance|most popular)$/iu.test(words);
    const namedSort = /^sort\b|\bsort\s*(?:by|order)\b|^order\s*by\b/iu.test(words);
    if (!(element.hasAttribute('aria-haspopup') || element.hasAttribute('aria-expanded') || element.hasAttribute('aria-controls')
      || element.tagName === 'SUMMARY' || element.getAttribute('role') === 'combobox')) return null;
    const listIds = `${element.getAttribute('aria-controls') ?? element.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
    let list = listIds.map(id => byId(element, id)).find(Boolean) ?? null;
    if (list === null && element.tagName === 'SUMMARY') list = element.parentElement;
    if (list === null) {
      const next = element.nextElementSibling;
      const radios = next ? [...next.querySelectorAll('[role="radio"], input[type="radio"]')] : [];
      // A sibling holding radios (bare or in list items, beside a Clear) is
      // the list only of a button that says it sorts, never a closed
      // button's shown neighbour, its radios in no group named otherwise: a
      // view, a condition, a plan beside a sort button are no menu of it.
      if (radios.length > 0) {
        const groupName = radio => {
          const group = radio.closest('fieldset, [role="radiogroup"]');
          if (!group || !next.contains(group)) return '';
          return norm(group.getAttribute('aria-label') ?? '') || norm(group.querySelector('legend')?.textContent ?? '');
        };
        const neighbour = element.getAttribute('aria-expanded') === 'false' && shown(next);
        if ((namedSort || currentSort) && !neighbour && radios.length >= 2
          && radios.every(radio => { const name = groupName(radio); return !name || SORT_WORDS.test(name); })) list = next;
      } else if (next && next.querySelector('[role="option"], [role="menuitem"], [role="menuitemradio"], li, a, button')) list = next;
    }
    if (list === null && openedSort !== null && openedSort.button === element && shown(openedSort.list)
      && (element.getAttribute('aria-expanded') === 'true' || !element.hasAttribute('aria-expanded'))) list = openedSort.list; // REL0105 H3 R3
    const ITEM_SELECTOR = '[role="option"], [role="menuitem"], [role="menuitemradio"], [role="radio"], input[type="radio"], li > a, li > button, a[href], button';
    // SORTOPT-SLOT begin: a list that is only a <slot> (a custom-element picker: the shadow list says where the page's own
    // role=option children go) is read through what the slot shows; sub-rule (i), removable alone.
    const slotted = [];
    if (list) {
      for (const slot of list.querySelectorAll('slot')) {
        for (const node of slot.assignedNodes?.({ flatten: true }) ?? []) {
          if (node.nodeType !== 1) continue;
          if (node.matches('[role="option"], [role="menuitem"], [role="menuitemradio"], [role="radio"]')) slotted.push(node);
          else slotted.push(...node.querySelectorAll('[role="option"], [role="menuitem"], [role="menuitemradio"], [role="radio"]'));
        }
      }
    }
    // SORTOPT-SLOT end
    const allItems = list ? [...list.querySelectorAll(ITEM_SELECTOR), ...slotted].filter(item => item !== element) : [];
    const items = allItems.slice(0, 40);
    // Beside typed choices (options, menu items, radios), a control with no
    // words of its own on the page (a note's "i" icon whose name is a long
    // hidden tip) is no choice: its name and its place say nothing of whether
    // every choice was read. Any control that shows words still counts (a
    // direction pair of radios beside the real choices as buttons).
    const typed = item => item.matches('[role="option"], [role="menuitem"], [role="menuitemradio"], [role="radio"], input[type="radio"]');
    const typedCount = allItems.filter(typed).length;
    const aside = item => typedCount >= 2 && !typed(item) && norm(item.textContent ?? '') === '';
    const counted = allItems.filter(item => !aside(item));
    let cutLabels = false;
    const options = [];
    for (const item of items) {
      const label = item.tagName === 'INPUT' ? norm([...(item.labels ?? [])].map(node => node.textContent).join(' ')) : nameOf(item)
        || wordsOf(item, { rendered: false });
      if (label.length > 60 && !aside(item)) cutLabels = true;
      if (!label || label.length > 60 || holdsSecret(item) || sensitive(item)) continue;
      options.push({ label, selected: stateOf(item), element: item });
    }
    // A radio choice's own value ("listed_desc"), where each radio states one
    // of its own: the address its choice loads carries it, the standing proof
    // of an order already so. A radio without one, or values repeated, give
    // none (an "on" or a shared value names no one choice).
    const radios = options.filter(option => option.element.matches('input[type="radio"]'));
    const radioValues = radios.map(option => option.element.hasAttribute('value') ? `${option.element.value}`.trim() : '');
    if (radios.length > 0 && radioValues.every(Boolean) && new Set(radioValues).size === radioValues.length) {
      radios.forEach((option, index) => { option.value = radioValues[index]; });
    }
    // Two ordering options identify an unlabeled sort menu; a lone price
    // option in a facet does not. Hidden DOM options count as evidence.
    if (!namedSort && !currentSort && !orderingOptions(options)) return null;
    // Read whole: every counted control among those read, none cut.
    const readWhole = counted.every(item => items.includes(item)) && !cutLabels;
    // "Sort by: Featured" names the control and says its current option.
    const current = /:\s*(.+)$/u.exec(words)?.[1] ?? (currentSort ? words : null);
    return { kind: 'menu', element, list, label: words.includes(':') ? words.slice(0, words.indexOf(':')) : words || 'Sort', current, options, identityComplete: readWhole,
      score: 2 + (shown(element) ? 10 : 0) };
  });

  // FC-0199 (FACETS28): a choice belongs to a result only when it sits in a
  // card of the page's result list — found first, top-down, by count and
  // dominance — never by a container's look-alike neighbours, addresses,
  // words or classes. These facts never leave the isolated read; no second
  // page scan or clock read is involved. Exhausting any bound leaves today's
  // reading intact.
  const itemGroups = new Map();
  const itemOptions = new Set(lone.map(option => option.element));
  // Filter evidence among the untitled choices: a switch or checkbox that is
  // no list's control by main's own test below (one label on three or more
  // boxes, or a choice in each item of a repeated list — every card's
  // favourites toggle or Compare box). A lone pressed button is a card's.
  const loneLabelTimes = new Map();
  for (const option of lone) loneLabelTimes.set(option.label.toLowerCase(), (loneLabelTimes.get(option.label.toLowerCase()) ?? 0) + 1);
  const itemLone = new Set(lone.filter(option => (option.kind === 'checkbox' || option.kind === 'switch')
    && (loneLabelTimes.get(option.label.toLowerCase()) ?? 0) < 3 && !inRepeatedItem(option.element)).map(option => option.element));
  const itemBoxes = new Set();
  const itemChecks = new Set();
  for (const group of groups.values()) {
    for (const element of [group.titleElement, ...[group.options, group.inputs, group.selects, group.sliders]
      .flatMap(list => list.map(item => item.element))]) {
      if (!element) continue;
      if (!itemGroups.has(element)) itemGroups.set(element, new Set());
      itemGroups.get(element).add(group);
    }
    for (const option of group.options) {
      itemOptions.add(option.element);
      if (option.kind === 'checkbox' || option.kind === 'radio') itemBoxes.add(option.element);
      if (option.kind === 'checkbox') itemChecks.add(option.element);
    }
  }
  const itemSorts = new Set(sortCandidates.map(candidate => candidate.element));
  const resultItemWork = { steps: 0, recordNodes: 0, records: 0, peerStats: 0,
    maxRecordNodes: 0, maxLinks: 0, maxPictures: 0, peerNodes: 0, maxPeerNodes: 0, capped: 0,
    seeds: 0, holders: 0, lists: 0, resultLists: 0 };
  const itemChildren = node => {
    if (node.tagName === 'SLOT') {
      const assigned = node.assignedNodes?.() ?? [];
      if (assigned.length) return assigned;
    }
    return (node.shadowRoot ?? node).childNodes ?? [];
  };
  const recordMemo = new Map();
  const record = node => {
    if (recordMemo.has(node)) return recordMemo.get(node);
    resultItemWork.records += 1;
    const facts = { decided: true, record: false, destinations: new Set(), groups: new Set(), sort: false,
      pageFilters: false, resultCount: false, region: false, lone: false };
    recordMemo.set(node, facts);
    const links = [];
    const namedControls = [];
    const entries = new Map();
    // Per group held: the candidate's own parts it spans, whether a heading
    // or legend titles it here, and how many of its choices (boxes, and
    // checkboxes) sit here. An untitled switch or checkbox that is no list's
    // control makes one more group.
    const spans = new Map();
    let loneHeld = false;
    let pictures = 0;
    let pictured = false;
    let visited = 0;
    const seen = new Set();
    // Text, option ancestry and headings are folded during this same walk;
    // no querySelectorAll, textContent or per-link descendant re-scan.
    const frame = (element, parent = null) => {
      const choice = element.nodeType === 1 && (element.matches(OPTION_SELECTOR)
        || (element.tagName === 'LABEL' && element.control?.matches(OPTION_SELECTOR)));
      return { element, parent, top: parent === null ? null : parent.parent === null ? element : parent.top,
        children: itemChildren(element)[Symbol.iterator](),
        blocked: parent?.blocked || choice, choice, heading: false,
        insideHeading: parent?.insideHeading || (element.nodeType === 1
          && (/^H[1-6]$/u.test(element.tagName) || element.getAttribute('role') === 'heading')), words: '' };
    };
    const stack = [frame(node)];
    const enter = entry => {
      const element = entry.element;
      if (element.nodeType !== 1) return true;
      entries.set(element, entry);
      if (itemOptions.has(element) || element.matches('select, button, summary, a[href], [role="button"], [role="combobox"]')) namedControls.push(entry);
      for (const group of itemGroups.get(element) ?? []) {
        facts.groups.add(group);
        if (SORT_WORDS.test(group.title)) facts.sort = true;
        let span = spans.get(group);
        if (!span) spans.set(group, span = { parts: new Set(), headed: false, choices: 0, boxes: 0, checks: 0 });
        span.parts.add(entry.top ?? element);
        if (element === group.titleElement) span.headed = element.matches('h1, h2, h3, h4, h5, h6, [role="heading"], legend');
        else if (itemOptions.has(element)) {
          span.choices += 1;
          if (itemBoxes.has(element)) span.boxes += 1;
          if (itemChecks.has(element)) span.checks += 1;
        }
      }
      if (itemLone.has(element)) loneHeld = true;
      if (itemSorts.has(element)) facts.sort = true;
      entry.heading = /^H[1-6]$/u.test(element.tagName) || element.getAttribute('role') === 'heading';
      if (element.matches('img, picture, svg[role="img"]')) {
        if (pictures === 24) return false;
        pictures += 1;
        if (!entry.blocked) pictured = true;
      }
      if (element.matches('a[href]')) {
        if (links.length === 24) return false;
        links.push(entry);
      }
      return true;
    };
    enter(stack[0]);
    while (stack.length) {
      if (visited === 400) { facts.decided = false; break; }
      const current = stack[stack.length - 1];
      const next = current.children.next();
      if (next.done) {
        stack.pop();
        // A result-count beside choices describes the collection, not one
        // record. Reuse this bounded walk's words, excluding option counts.
        if (!current.blocked && !current.choice
          && /^\s*\d[\d,]*\+?\s+(?:results?|matches|listings?)\s*$/iu.test(current.words)) facts.resultCount = true;
        if (current.parent) {
          current.parent.choice ||= current.choice;
          current.parent.heading ||= current.heading;
          current.parent.words = `${current.parent.words} ${current.words}`.slice(0, 160);
        }
        continue;
      }
      visited += 1;
      const child = next.value;
      if (seen.has(child)) continue;
      seen.add(child);
      if (child.nodeType === 3) { current.words = `${current.words} ${child.data}`.slice(0, 160); continue; }
      if (child.nodeType !== 1 || SKIP.has(child.tagName)) continue;
      const entry = frame(child, current);
      if (!enter(entry)) { facts.decided = false; break; }
      stack.push(entry);
    }
    resultItemWork.recordNodes += visited;
    resultItemWork.maxRecordNodes = Math.max(resultItemWork.maxRecordNodes, visited);
    resultItemWork.maxLinks = Math.max(resultItemWork.maxLinks, links.length);
    resultItemWork.maxPictures = Math.max(resultItemWork.maxPictures, pictures);
    if (!facts.decided) { resultItemWork.capped += 1; return facts; }
    const recordName = entry => {
      const element = entry.element;
      const ids = `${element.getAttribute('aria-labelledby') ?? ''}`.trim().split(/\s+/u).filter(Boolean);
      if (ids.length) {
        // Only names already covered by this walk are proved. An external
        // label must not hide a sort or disguise a Show more link as a record.
        if (ids.length > 6) { facts.decided = false; return ''; }
        const sources = ids.map(id => entries.get(byId(element, id)));
        if (sources.some(source => !source)) { facts.decided = false; return ''; }
        const labelled = norm(sources.map(source => source.words).join(' '));
        if (labelled) return labelled;
      }
      return norm(element.getAttribute('aria-label') || entry.words || element.getAttribute('title'));
    };
    for (const entry of namedControls) {
      entry.name = recordName(entry);
      const element = entry.element;
      // An explicitly named page filter stays one even in a pictured bar
      // whose utility class happens to be shared by neighbouring records.
      if (itemOptions.has(element) && /^filter\s+by\b/iu.test(entry.name)) facts.pageFilters = true;
      const currentSort = /^(?:best match|recommended|featured|newest|oldest|latest|most recent|top rated|highest rated|cheapest|relevance|most popular)$/iu.test(entry.name);
      if (/^sort\b|\bsort\s*(?:by|order)\b|^order\s*by\b/iu.test(entry.name)
        || (currentSort && (element.hasAttribute('aria-haspopup') || element.hasAttribute('aria-expanded')
          || element.hasAttribute('aria-controls') || element.tagName === 'SUMMARY' || element.getAttribute('role') === 'combobox'))) facts.sort = true;
    }
    if (!facts.decided) return facts;
    for (const link of links) {
      const element = link.element;
      const href = element.getAttribute('href') ?? '';
      if (!href.trim() || /^\s*(?:#|javascript:)/iu.test(href) || link.blocked || link.choice
        || itemOptions.has(element) || filterLink(element) || besideLink(element)) continue;
      const words = link.name;
      if (SHOW_MORE.test(words) || SHOW_LESS.test(words) || REMOVE.test(words) || RESET.test(words)) continue;
      // A heading enclosing the link is as good as one inside it. Its state
      // is available on the bounded traversal's frames, without another walk.
      const heading = link.heading || link.insideHeading;
      if (!pictured && !heading) continue;
      try { facts.destinations.add(new URL(href, location.href).href); } catch { /* no destination */ }
    }
    facts.record = facts.destinations.size === 1;
    // A product's own choices are one part of its card: toggles, swatches,
    // one select. A candidate is a filter region beside the cards, not a
    // card, when it holds a titled multi-select facet (two or more of one
    // titled group's checkboxes, in any layout: flat, in its own div, a
    // fieldset, a list), lays out a titled checkbox or radio facet itself
    // (its heading and at least two boxes among its own parts), or holds two
    // option groups — an untitled switch or checkbox that is no list's
    // control counting as one. Words, classes and addresses play no part.
    const held = [...spans.values()];
    facts.lone = loneHeld;
    facts.region = held.some(span => span.checks >= 2 || (span.headed && span.boxes >= 2 && span.parts.size >= 2))
      || held.filter(span => span.choices > 0).length + (loneHeld ? 1 : 0) >= 2;
    if (facts.record && !facts.sort && !facts.pageFilters && !facts.resultCount) {
      for (const { element } of namedControls) {
        // An inline sort belongs to its holder. Ask only about holders in
        // this bounded candidate, never a neighbouring row or outer layout.
        // A menu still reads its own associated list, including external IDs.
        if ((entries.has(inlineHolderOf(element)) && inlineSortOf(element)) || menuSortOf(element)) {
          facts.sort = true;
          break;
        }
      }
    }
    return facts;
  };
  // A step is a node's first visit by any of the three walks (a seed's
  // climb, a filter-boundary walk, a choice's item climb): an ancestor one
  // walk already paid for costs the next none, as a memo hit costs none.
  // Holder sampling pays per child read.
  const itemPaid = new Set();
  const itemSpend = (node = null) => {
    if (node !== null && itemPaid.has(node)) return true;
    if (resultItemWork.steps >= 4_000) { resultItemWork.capped += 1; return false; }
    resultItemWork.steps += 1;
    if (node !== null) itemPaid.add(node);
    return true;
  };
  const itemFilterMemo = new Map();
  const itemFilterBoundary = element => {
    const visited = [];
    let clear = false;
    // Filter protection is independent of the ten-step choice-to-record
    // search. Resolve the outer boundary once per ancestor, within both a
    // 400-node walk bound and the shared 4,000-step budget; never infer that
    // an unseen enclosing region is clear merely because it is farther away.
    for (let node = up(element); node; node = up(node)) {
      if (itemFilterMemo.has(node)) {
        clear = itemFilterMemo.get(node);
        break;
      }
      if (visited.length === 400) { resultItemWork.capped += 1; return false; }
      if (!itemSpend(node)) return false;
      visited.push(node);
      if (node.matches('body, html, main, [role="main"]')) { clear = true; break; }
      if (localFilterMemo.get(node) || (!localFilterMemo.has(node)
        && (FILTERISH.test(nameWords(classOf(node))) || FILTERISH.test(norm(node.getAttribute('aria-label')))
          || node.matches('aside, form, [role="complementary"], [role="region"]')))) break;
      if (node.matches(LANDMARKS)) { clear = true; break; }
    }
    for (const node of visited) itemFilterMemo.set(node, clear);
    return clear;
  };
  // A filter region as itemFilterBoundary reads one: lists never live there.
  const itemFilterRegion = node => localFilterMemo.get(node) || (!localFilterMemo.has(node)
    && (FILTERISH.test(nameWords(classOf(node))) || FILTERISH.test(norm(node.getAttribute('aria-label')))
      || node.matches('aside, form, [role="complementary"], [role="region"]')));
  // The page's result lists, found once, lazily, the first time a choice
  // passes the prefilters — lists first, then each choice by its place.
  // A card is a pictured or headed record with one destination and no sort,
  // page filter or result count of its own, a child of a container holding
  // at least four children of its tag (the highest such record of a climb
  // from a shown picture or heading). A list is a container whose shown
  // same-tag children are mostly cards, four at least. The page's results
  // are its biggest lists and the lists nested in or around them; a smaller
  // list beside them (style tiles, a recently viewed strip) is not.
  // Addresses, words and classes play no part. Every bound that runs out
  // leaves today's reading: an undecided seed is no card, an undecided
  // holder is no list, an incomplete seed pass makes no list at all.
  const ITEM_SEEDS = 'img, picture, svg[role="img"], h1, h2, h3, h4, h5, h6, [role="heading"]';
  let itemMembers = null;
  const resultMembers = () => {
    if (itemMembers) return itemMembers;
    itemMembers = new Map();
    const holderMemo = new Map();
    const possibleHolder = (parent, tag) => {
      let byTag = holderMemo.get(parent);
      if (!byTag) { byTag = new Map(); holderMemo.set(parent, byTag); }
      if (!byTag.has(tag)) {
        const children = parent.children;
        let same = 0;
        for (let index = 0; index < children.length && index < 64 && same < 4; index += 1) {
          if (children[index].tagName === tag) same += 1;
        }
        byTag.set(tag, same >= 4);
      }
      return byTag.get(tag);
    };
    const candidateCard = node => {
      const parent = node.parentNode;
      if (!parent?.children || !possibleHolder(parent, node.tagName)) return false;
      const facts = record(node);
      return facts.decided && facts.record && !facts.sort && !facts.pageFilters && !facts.resultCount && !facts.region;
    };
    // A climb already taken from a node, when it ended at a stop (not at a
    // bound), answers again for any later climb with as many steps left.
    const climbMemo = new Map();
    const holders = new Map();
    const climb = seed => {
      const path = [];
      let best = null;
      let bestIndex = -1;
      let tail = null;
      let end = null;
      for (let node = seed; ; ) {
        if (path.length === 8) { end = 'bound'; break; }
        const known = climbMemo.get(node);
        if (known && known.used <= 8 - path.length) { tail = known; end = 'memo'; break; }
        if (node.matches('body, html, main, [role="main"]')) { end = 'stop'; break; }
        // Lists never live in filter regions or the page's edges.
        if (node.matches(LANDMARKS) || itemFilterRegion(node)) { end = 'discard'; break; }
        if (!itemSpend(node)) { end = 'undecided'; break; }
        path.push(node);
        if (candidateCard(node)) { best = node; bestIndex = path.length - 1; }
        const next = up(node);
        if (!next) { end = 'stop'; break; }
        node = next;
      }
      const discard = end === 'discard' || end === 'undecided' || (end === 'memo' && tail.discard);
      if (end === 'stop' || end === 'discard' || end === 'memo') {
        for (let index = 0; index < path.length; index += 1) {
          if (climbMemo.has(path[index])) continue;
          climbMemo.set(path[index], { discard, used: path.length - index + (tail?.used ?? 0),
            best: tail?.best ?? (bestIndex >= index ? best : null) });
        }
      }
      if (discard) return null;
      return tail?.best ?? best;
    };
    // The seeds are counted before any climb: when the bounds already say no
    // list can form (a 481st seed, a 4,001st picture or heading looked at),
    // no climb is paid for (a long feed reads as main reads it).
    const seeds = [];
    let looked = 0;
    let complete = true;
    seeding: for (const root of roots) {
      for (const seed of root.querySelectorAll(ITEM_SEEDS)) {
        if ((looked += 1) > 4_000) { complete = false; break seeding; }
        if (!shown(seed)) continue;
        // A picture or heading that holds, sits in or sits over a link.
        if (!seed.closest('a[href]') && !seed.querySelector('a[href]') && !up(seed)?.querySelector?.('a[href]')) continue;
        if (seeds.length === 480) { complete = false; break seeding; }
        seeds.push(seed);
      }
    }
    resultItemWork.seeds = seeds.length;
    if (!complete) { resultItemWork.capped += 1; return itemMembers; }
    for (const seed of seeds) {
      const card = climb(seed);
      if (!card) continue;
      const parent = card.parentNode;
      if (!holders.has(parent)) holders.set(parent, new Map());
      const byTag = holders.get(parent);
      if (!byTag.has(card.tagName)) byTag.set(card.tagName, new Set());
      byTag.get(card.tagName).add(card);
    }
    // A list: its shown same-tag children, sampled as far as sixty shown or
    // four hundred visited, are mostly cards. Other-tag children (a
    // pagination nav, a heading, a shelf of another tag) do not dilute it.
    const lists = [];
    for (const [parent, byTag] of holders) {
      for (const [tag, cards] of byTag) {
        if (cards.size < 4) continue;
        resultItemWork.peerStats += 1;
        const children = parent.children;
        let visited = 0;
        let visible = 0;
        let members = 0;
        let bounded = false;
        for (; visited < children.length && visited < 400 && visible < 60; visited += 1) {
          if (!itemSpend()) { bounded = true; break; }
          const child = children[visited];
          if (child.tagName !== tag || !shown(child)) continue;
          visible += 1;
          if (cards.has(child)) members += 1;
        }
        resultItemWork.peerNodes += visited;
        resultItemWork.maxPeerNodes = Math.max(resultItemWork.maxPeerNodes, visited);
        // A sample the shared step cap cut short leaves the page's lists
        // unknown: no lists at all, today's reading.
        if (bounded) { resultItemWork.holders = holders.size; return itemMembers; }
        const decided = visited === children.length || visible === 60;
        if (!decided) { resultItemWork.capped += 1; continue; }
        if (members >= 4 && members * 2 > visible) lists.push({ container: parent instanceof ShadowRoot ? parent.host : parent, cards });
      }
    }
    resultItemWork.holders = holders.size;
    resultItemWork.lists = lists.length;
    if (!lists.length) return itemMembers;
    // The page's results: its biggest lists, and every list nested in or
    // around one of them (a sponsored shelf among the result cards). A
    // nested strip whose cards hold an untitled switch or checkbox that is
    // no list's control is the page's filter strip, not results.
    const biggest = Math.max(...lists.map(list => list.cards.size));
    const largest = lists.filter(list => list.cards.size === biggest);
    const results = lists.length > 16 ? largest : lists.filter(list => list.cards.size === biggest
      || largest.some(other => (holds(other.container, list.container) && ![...list.cards].some(card => recordMemo.get(card)?.lone))
        || holds(list.container, other.container)));
    resultItemWork.resultLists = results.length;
    for (const list of results) for (const card of list.cards) itemMembers.set(card, list.container);
    return itemMembers;
  };
  const itemMemo = new Map();
  const resultItemOf = element => {
    // Check the enclosing region before accepting a card within it. A
    // pictured card in a named Filters region is still a page facet.
    if (!itemFilterBoundary(element)) return null;
    const members = resultMembers();
    if (!members.size) return null;
    // A choice is a card's own when a card of the page's results is one of
    // its ten nearest ancestors. A remembered ancestor answers with its
    // distance, so a shallow choice never lets a deeper one cross the cap.
    const visited = [];
    let found = null;
    let distance = 0;
    let stopped = false;
    for (let node = up(element), depth = 0; node && depth < 10; node = up(node), depth += 1) {
      const known = itemMemo.get(node);
      if (known !== undefined) {
        if (known === null) stopped = true;
        else if (depth + known.distance < 10) { found = known.item; distance = depth + known.distance; }
        break;
      }
      if (node.matches('body, html, main, [role="main"]') || node.matches(LANDMARKS) || itemFilterRegion(node)) {
        stopped = true;
        break;
      }
      if (!itemSpend(node)) break;
      visited.push(node);
      if (members.has(node)) { found = node; distance = depth; break; }
    }
    if (found) visited.forEach((node, depth) => itemMemo.set(node, { item: found, distance: distance - depth }));
    else if (stopped) for (const node of visited) itemMemo.set(node, null);
    return found;
  };
  // FACETS29 (FC-0199): a group whose every control sits in a card of the
  // page's result lists is that item's own. It is marked (`item: true`) and
  // read exactly as main reads it — never dropped, never pressed to find out.
  const itemGroupOf = group => {
    if (!group.options.every(option => option.kind !== 'link') || !itemFilterBoundary(group.titleElement)) return false;
    const controls = [group.options, group.inputs, group.selects, group.sliders].flatMap(list => list.map(item => item.element));
    return controls.length > 0 && controls.every(control => resultItemOf(control) !== null);
  };
  // Main's 48 places, in main's budget order (titled groups, then untitled
  // toggles), hold main's groups exactly, marked or not: `out` is main's
  // reply, and every later pass reads only it. The page's own (unmarked)
  // groups main's cap cut are read only at the very end (`past`), into
  // nothing main reads, and take back the places marked groups held among
  // main's 48, at most twelve (`beyond: true`, after main's): the reply never
  // exceeds main's 48 + 12, and the cap drops only marked groups past main's
  // 48 (main drops them too). Past main's 48 no chips or sort group is read
  // (main never reached one), and only option and toggle groups are.
  let mainOut = 0;
  let markedIn = 0;
  let titledRest = [];
  const loneRest = [];
  const pastHolders = new Set();
  const readTitled = (list, past, room = 0) => {
    const made = [];
    for (let index = 0; index < list.length; index += 1) {
    const group = list[index];
    if (late()) break;
    if (repeated(group) && !inFilterish(group.titleElement)) continue;
    // The item boundary check is read-only: probing a title must not register
    // a new filter region and change ordinary refine's discovery scope.
    const marked = itemGroupOf(group);
    if (past && (marked || CHIPS_TITLE.test(group.title) || SORT_WORDS.test(group.title))) continue;
    const options = groupOptionsOf(group);
    const labels = options.map(option => option.label.toLowerCase());
    const distinct = new Set(labels).size;
    if (CHIPS_TITLE.test(group.title)) {
      for (const option of options) chips.push({ text: option.label, element: option.element });
      continue;
    }
    if (SORT_WORDS.test(group.title) && options.length >= 2) {
      sortGroups.push({ kind: 'options', element: group.titleElement, label: group.title, options, score: 2 });
      continue;
    }
    // Links count only where most of them filter.
    const links = options.filter(option => option.kind === 'link');
    const filtering = links.filter(option => option.filters).length;
    const keptOptions = links.length > 0 && filtering * 2 < links.length && !inFilterish(group.titleElement)
      ? options.filter(option => option.kind !== 'link') : options;
    // Pills count only as a row of two or more.
    const pills = keptOptions.filter(option => option.pill);
    const usable = pills.length === 1 ? keptOptions.filter(option => !option.pill) : keptOptions;
    let kind = null;
    const minInputs = group.inputs.filter(entry => entry.side === 'min');
    const maxInputs = group.inputs.filter(entry => entry.side === 'max');
    const numericInputs = group.inputs.filter(entry => entry.numeric || entry.side !== null);
    // Boxes a person can type in are the exact way to a bound: a group that
    // offers them beside its slider is typed (one change, not a key per step);
    // boxes a slider keeps hidden are its values, not a way in.
    const typeable = (numericInputs.length === 2 || (minInputs.length === 1 && maxInputs.length === 1)
      || (numericInputs.length === 1 && numericInputs[0].side !== null))
      && (group.sliders.length === 0 || numericInputs.some(entry => entry.shown));
    if (typeable) kind = 'range';
    else if (group.sliders.length > 0) kind = 'slider';
    else if (group.selects.length === 2 && group.selects.some(entry => entry.side !== null)) kind = 'range';
    else if (usable.length > 0) kind = usable.length === 1 && group.selects.length === 0 && !usable[0].pill ? 'toggle' : 'options';
    else if (group.selects.length === 1) kind = 'select';
    if (kind === null || (past && kind !== 'options' && kind !== 'toggle')) continue;
    // An option is seen as what a person presses (a label over a hidden box).
    // A range's members are its bound boxes: a hidden box beside them that
    // bounds nothing (a region's dropdown value) never makes it closed nor
    // takes a side; a shown plain box ("Until") stays one of its sides.
    const boundBoxes = numericInputs.length >= 2 ? numericInputs
      : group.inputs.filter(entry => entry.numeric || entry.side !== null || entry.shown);
    const rangeBoxes = boundBoxes.length > 0 ? boundBoxes : group.inputs;
    const members = kind === 'slider' ? group.sliders.map(entry => entry.element)
      : kind === 'range' ? (group.inputs.length > 0 ? rangeBoxes : group.selects).map(entry => entry.element)
        : kind === 'select' ? group.selects.map(entry => entry.element) : usable.map(option => seenAs(option.element));
    const shownAny = members.some(element => shown(element) || (kind === 'slider' && shown(element.parentElement)));
    // What expands it: its own toggle, a closed details around it, the
    // control that names its panel.
    let expander = group.expander;
    let collapsed = false;
    const firstInside = members[0];
    if (firstInside && !shown(firstInside)) {
      collapsed = true;
      for (let node = up(firstInside), depth = 0; node && depth < 12; node = up(node), depth += 1) {
        if (node.tagName === 'DETAILS' && !node.open) {
          expander = [...node.children].find(child => child.tagName === 'SUMMARY') ?? expander;
          break;
        }
        if (node.id && controllers.has(node.id) && !holds(node, controllers.get(node.id))) { expander = controllers.get(node.id); break; }
        if (expander !== null && shown(expander)) break;
      }
    }
    // A group no one sees (a copy for another screen, a closed panel's
    // with nothing that opens it) is none of this page's.
    if (!shownAny && !shown(group.titleElement) && !expander && !inFilterish(group.titleElement)) continue;
    if (!past) group.opens = expander;
    if (usable.length >= 3 && distinct < usable.length * 0.6) continue;
    const holders = past ? pastHolders : optionHolders;
    for (const option of usable) {
      holders.add(option.element);
      const holder = option.element.closest('li, label, [role="listitem"]');
      if (holder) holders.add(holder);
    }
    const panelRoot = group.root ?? group.titleElement;
    const everyMember = [...usable.map(option => option.element), ...group.inputs.map(item => item.element),
      ...group.selects.map(item => item.element), ...group.sliders.map(item => item.element)];
    const last = lastOf(everyMember);
    const bounds = { after: group.titleElement, before: last ? nextTitleAfter(last) : null };
    const listed = kind === 'options' || kind === 'toggle';
    const more = listed ? findIn(panelRoot, (words, element) => SHOW_MORE.test(words)
      && !usable.some(option => option.element === element || holds(option.element, element)), bounds) : null;
    const less = listed ? findIn(panelRoot, words => SHOW_LESS.test(words), bounds) : null;
    // One option shown and the rest behind "Show more" is a list, not a
    // toggle.
    if (kind === 'toggle' && (more || less)) kind = 'options';
    // Its own submit: in the part of the page that holds its title and its
    // members, or in its members' form — never another form's (a
    // newsletter's Subscribe), never a site search's.
    const memberForm = [...everyMember, ...(group.pulledForms ?? [])].map(ownerForm).find(Boolean) ?? null;
    let ownRoot = group.titleElement;
    while (ownRoot && !everyMember.every(element => holds(ownRoot, element))) ownRoot = up(ownRoot);
    const ownSubmit = element => {
      if (element.closest('[role="search"], search')) return false;
      const itsForm = element.form ?? element.closest('form');
      if (itsForm && itsForm !== memberForm) return false;
      return (ownRoot !== null && holds(ownRoot, element)) || (memberForm !== null && itsForm === memberForm);
    };
    const submit = findIn(panelRoot, (words, element) => (APPLY.test(words) || COMMIT.test(words)
      || (element.tagName === 'BUTTON' && element.type === 'submit' && words.length <= 12))
      && !usable.some(option => option.element === element) && ownSubmit(element), bounds);
    // The form's own send (its one submit), for choices that show only in
    // their boxes until it is pressed.
    const formSends = submit === null && memberForm !== null ? [...memberForm.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])')]
      .filter(element => shown(element) && !element.closest('[role="search"], search') && !usable.some(option => option.element === element)) : [];
    // A send beside it that neither searches nor applies (one that saves an alert, subscribes, orders) leaves the
    // form unpressed, as the commit pass decides (review of 12 Oct); the legacy send shares that admission.
    const rivalSend = formSends.some(element => {
      if (element.matches(':disabled') || disabledOf(element)) return false;
      const name = nameOf(element);
      return Boolean(name) && !APPLY.test(name) && !COMMIT.test(name) && !/^(?:search(?:\s+\p{L}+)?|go|find|submit|ok)$/iu.test(name);
    });
    const formSubmit = rivalSend ? null : formSends[0] ?? null;
    const entry = {
      title: group.title.slice(0, 80),
      kind,
      titleAt: at(group.titleElement),
      ...(expander ? { expanderAt: at(expander), expanded: expander.getAttribute('aria-expanded') === 'true'
        || (expander.tagName === 'SUMMARY' && expander.parentElement?.open === true), ...(shown(expander) ? {} : { expanderHidden: true }) } : {}),
      ...(collapsed ? { collapsed: true } : {}),
      shown: shownAny,
      ...(group.titleElement.closest?.('[role="dialog"], dialog, [aria-modal="true"]') ? { inDialog: true } : {}),
      ...formOf(memberForm),
    };
    if (kind === 'options' || kind === 'toggle') {
      entry.multi = usable.some(option => ['checkbox', 'switch', 'option', 'button'].includes(option.kind));
      const projectedOptions = prioritizedOptions.size > 0
        ? [...usable.filter(option => prioritizedOptions.has(option.element)), ...usable.filter(option => !prioritizedOptions.has(option.element))] : usable;
      entry.options = projectedOptions.slice(0, 150).map(option => ({ label: option.label, kind: option.kind, ...(withSwaps && option.drawn ? { drawn: option.drawn } : {}),
        ...(prioritizedOptions.has(option.element) ? { requested: true } : {}),
        ...(option.count !== null ? { count: option.count } : {}), ...(option.checked ? { checked: true } : {}),
        ...(option.indeterminate ? { indeterminate: true } : {}),
        ...(option.stated ? {} : { stateless: true }),
        ...(option.kind === 'button' && option.element.hasAttribute('aria-pressed') ? { toggle: true } : {}), ...ownNameOf(option),
        ...(option.disabled || (withFinishWitnesses && unavailableAt(option.element)) ? { disabled: true } : unavailableAt(option.element) ? { unavailable: true } : {}), ...(leavesAt(option.element) ? { leaves: true } : {}), ...(shown(seenAs(option.element)) ? {} : { hidden: true }),
        ...(option.href ? { href: option.href } : {}),
        at: at(option.element), ...(option.element.tagName === 'INPUT' ? { targetAt: at(clickTargetOf(option.element)) } : {}) }));
      if (usable.length > 150) { entry.more = usable.length - 150; if (!past) exhaustive = false; }
      if (more) entry.moreAt = at(more.element), entry.moreWords = more.words;
      if (less) entry.expandedMore = true;
      const searchBox = group.searchBoxes.find(box => box.shown);
      if (searchBox) entry.searchAt = at(searchBox.element), entry.searchWords = searchBox.own || searchBox.placeholder;
      // FILTER-COMMAND panel-scan begin
      // A panel search / advertised set size may represent virtual options
      // beyond the DOM. A bounded window cannot establish their absence.
      if (wantedOptions.length > 0) {
        let domOptions = null, advertised = null, scrolls = false;
        const root = group.root;
        if (root?.querySelectorAll) {
          domOptions = root.querySelectorAll(OPTION_SELECTOR).length;
          const size = [root, ...root.querySelectorAll('[aria-setsize]')].map(node => Number(node.getAttribute?.('aria-setsize')))
            .filter(value => Number.isSafeInteger(value) && value > 0);
          advertised = size.length ? Math.max(...size) : null;
          const candidates = [root, ...root.querySelectorAll('div, ul, ol, [role="listbox"]')].slice(0, 1_000);
          scrolls = candidates.some(node => node.scrollHeight > node.clientHeight + 1
            && /auto|scroll/u.test(getComputedStyle(node).overflowY));
        }
        const partial = optionWindow !== optionNodes || usable.length > 150 || searchBox != null
          || advertised !== null && advertised > (domOptions ?? 0);
        if (partial) entry.optionScan = { read: entry.options.length, total: Math.max(domOptions ?? 0, advertised ?? 0, entry.options.length),
          exhaustive: false, scrolls, ...(searchBox ? { search: { label: entry.searchWords, kind: 'search', current: secret.shownSecret(searchBox.element, searchBox.own, searchBox.value)
            ? '[masked]' : norm(secret.redactLabelled(searchBox.value)) } } : {}) };
      }
      // FILTER-COMMAND panel-scan end
    }
    if (kind === 'range') {
      // (Its bound boxes, as for whether it is closed.)
      const bounds = group.inputs.length > 0 ? rangeBoxes : group.selects;
      const sideOf = (item, index) => item.side ?? (index === 0 ? 'min' : 'max');
      entry.range = {};
      bounds.slice(0, 2).forEach((item, index) => {
        const side = bounds.length === 1 ? item.side ?? 'max' : sideOf(item, index);
        if (item.options?.length > 60) exhaustive = false;
        entry.range[side] = { at: at(item.element), label: item.own.slice(0, 60), ...nameOfControl(item.element),
          ...(item.placeholder ? { placeholder: item.placeholder.slice(0, 40) } : {}),
          ...(item.options ? { options: item.options.slice(0, 60), select: true } : { value: item.value }),
          ...(Number.isFinite(item.min) ? { min: item.min } : {}), ...(Number.isFinite(item.max) ? { max: item.max } : {}) };
      });
      if (withFinishWitnesses && group.selects.length === 0 && group.sliders.length === 0
        && group.inputs.length === bounds.length && bounds.length >= 1 && bounds.length <= 2
        && new Set(bounds.map((item, index) => bounds.length === 1 ? item.side ?? 'max' : sideOf(item, index))).size === bounds.length) {
        const fields = bounds.map((item, index) => {
          const element = item.element, side = bounds.length === 1 ? item.side ?? 'max' : sideOf(item, index);
          const stepText = element.getAttribute('step'), minText = element.getAttribute('min'), defaultText = element.getAttribute('value');
          const number = text => typeof text === 'string' && text.trim() !== '' && Number.isFinite(Number(text)) ? Number(text) : null;
          const step = stepText === 'any' ? 'any' : number(stepText) > 0 ? number(stepText) : 1;
          let reachable = shown(element), enabled = !disabledOf(element) && !element.matches(':disabled'), editable = element.readOnly === false;
          for (let ancestor = element; ancestor; ancestor = up(ancestor)) {
            const style = getComputedStyle(ancestor);
            if (ancestor.matches('[hidden],[inert],[aria-hidden="true"]') || style.display === 'none' || style.visibility !== 'visible'
              || style.contentVisibility === 'hidden' || Number(style.opacity) === 0) reachable = false;
            if (ancestor.getAttribute('aria-disabled') === 'true') enabled = false;
            if (ancestor.getAttribute('aria-readonly') === 'true') editable = false;
          }
          return { side, nodeId: nodeId(element), ...(entry.range[side]?.name ? { name: entry.range[side].name } : {}),
            value: item.value, type: element.type, step, stepBase: number(minText) ?? number(defaultText) ?? 0,
            valid: element.validity?.valid === true, enabled, shown: reachable, editable };
        });
        entry.finishRangeWitness = { schema: 'apc-range-control-witness.v1', complete: true, fields };
      }
    }
    if (kind === 'slider') {
      const handles = [...group.sliders].slice(0, 2);
      handles.sort((a, b) => (a.value ?? 0) - (b.value ?? 0));
      entry.slider = handles.map((handle, index) => ({ at: at(handle.element), label: handle.own.slice(0, 60),
        value: handle.value, min: handle.min, max: handle.max, step: handle.step, ...(handle.text ? { text: handle.text } : {}),
        side: handles.length === 2 ? (index === 0 ? 'min' : 'max') : handle.side, ...nameOfControl(handle.valueBox ?? handle.element),
        ...(handle.valueBox ? { valueAt: at(handle.valueBox), roleless: true } : {}) }));
    }
    if (kind === 'select') {
      const select = group.selects[0];
      if (thresholds.length) nativeSelect.set(entry, select.element);
      if (select.options.length > 120) exhaustive = false;
      entry.select = { at: at(select.element), label: select.own.slice(0, 60), options: select.options.slice(0, 120), ...nameOfControl(select.element),
        // R1 (availability): a select disabled itself or by a disabled fieldset offers none of its options.
        ...(unavailableAt(select.element) ? { unavailable: true } : {}) };
    }
    // (A group read past main's 48 keeps no send of its own: the form-send
    // guard below ran before it was read.)
    if (submit && !past) {
      entry.submitAt = at(submit.element);
      entry.submitWords = submit.words;
      Object.assign(entry, sendOf(submit.element, memberForm ?? ownerForm(submit.element), 'submit'));
      submits.add(submit.element);
      if (structuralSubmit(submit.element) && (memberForm || ownerForm(submit.element) || submit.element.hasAttribute('form'))) legacyFormTargets.push([entry, submit.element, 'submit', memberForm]);
    } else if (formSubmit && !past) {
      entry.formSubmitAt = at(formSubmit);
      Object.assign(entry, sendOf(formSubmit, memberForm, 'formSubmit'));
      legacyFormTargets.push([entry, formSubmit, 'formSubmit', memberForm]);
      entry.formSubmitWords = cleanTitle(nameOf(formSubmit)).slice(0, 40) || 'Submit';
      if (disabledOf(formSubmit) || formSubmit.matches(':disabled')) entry.formSubmitDisabled = true;
    }
    placeOf.set(entry, group.titleElement);
    if (withFinishWitnesses && listed) finishOptionCandidates.set(entry, { group, usable, expander, ownRoot, memberForm, submit, formSubmit });
    if (past) {
      made.push(entry);
      if (made.length >= room) break;
      continue;
    }
    if (listed) formApplyTargets.push([entry, usable.map(option => option.element)]);
    if (marked) entry.item = true;
    emitted.add(group);
    out.push(entry);
    mainOut += 1;
    if (marked) markedIn += 1;
    if (mainOut >= 48) {
      complete = false;
      titledRest = list.slice(index + 1);
      break;
    }
    }
    return made;
  };
  readTitled([...groups.values()], false);
  // In the order the page shows them.
  const inPageOrder = (a, b) => {
    const [x, y] = [placeOf.get(a), placeOf.get(b)];
    return x && y && x !== y ? (x.compareDocumentPosition(y) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1) : 0;
  };
  out.sort(inPageOrder);
  // Toggles with no title of their own group ("Free shipping", "In stock
  // only"): each a group named by its words.
  const loneCounts = new Map();
  for (const option of lone) loneCounts.set(option.label.toLowerCase(), (loneCounts.get(option.label.toLowerCase()) ?? 0) + 1);
  const loneEntryOf = (option, marked) => {
    const lonely = { title: option.label, kind: 'toggle', shown: true, multi: true, titleAt: at(option.element),
      ...formOf(option.element.form ?? option.element.closest?.('form') ?? null),
      options: [{ label: option.label, kind: option.kind, ...(option.count !== null ? { count: option.count } : {}),
        ...(option.checked ? { checked: true } : {}),
        ...(option.indeterminate ? { indeterminate: true } : {}),
        ...(option.stated ? {} : { stateless: true }),
        ...(option.kind === 'button' && option.element.hasAttribute('aria-pressed') ? { toggle: true } : {}), ...ownNameOf(option),
        ...(option.disabled || (withFinishWitnesses && unavailableAt(option.element)) ? { disabled: true } : unavailableAt(option.element) ? { unavailable: true } : {}), ...(leavesAt(option.element) ? { leaves: true } : {}), at: at(option.element),
        ...(option.element.tagName === 'INPUT' ? { targetAt: at(clickTargetOf(option.element)) } : {}) }],
      ...(marked ? { item: true } : {}) };
    placeOf.set(lonely, option.element);
    return lonely;
  };
  for (const option of lone) {
    if (optionHolders.has(option.element)) continue;
    // (Past main's 48: kept to read at the very end, with nothing read now.)
    if (mainOut >= 48) { loneRest.push(option); continue; }
    // One label on many boxes (every card's Compare) is a list's control;
    // so is a box in each item of a repeated list, whatever it says.
    if ((loneCounts.get(option.label.toLowerCase()) ?? 0) >= 3 || inRepeatedItem(option.element)) continue;
    if (!shown(seenAs(option.element))) continue;
    if (!['checkbox', 'switch', 'button'].includes(option.kind) || option.label.length > 60) continue;
    const marked = resultItemOf(option.element) !== null;
    const lonely = loneEntryOf(option, marked);
    formApplyTargets.push([lonely, [option.element]]);
    out.push(lonely);
    mainOut += 1;
    if (marked) markedIn += 1;
    optionHolders.add(option.element);
  }

  // Preserve main's budget order: titled groups, untitled toggles, then
  // inline ordering controls and menus. Only this pass emits their facts.
  const inlineHolders = new Set();
  for (const item of all(INLINE_SORT, 2_000)) {
    if (late()) break;
    if (inlineHolders.has(inlineHolderOf(item))) continue;
    const candidate = inlineSortOf(item);
    if (!candidate) continue;
    inlineHolders.add(candidate.element);
    sortCandidates.push(candidate);
  }
  for (const element of all(MENU_SORT, 1_500)) {
    if (late()) break;
    const candidate = menuSortOf(element);
    if (withHeld) heldMenus.push({ element, candidate });
    if (!candidate) continue;
    if (!candidate.identityComplete) exhaustive = false;
    sortCandidates.push(candidate);
  }

  for (const group of sortGroups) sortCandidates.push({ ...group, score: group.score + (shown(group.element) ? 10 : 0) });
  sortCandidates.sort((a, b) => b.score - a.score);
  const sortPick = sortCandidates[0] ?? null;
  // FINALFINISH menu/link witness: a separate read-only proof record. Never
  // change the existing candidate ranking, option projection or act verdicts.
  // A witness-local structural collection and sole sorter must share their
  // nearest semantic scope. Ambiguous or bounded reads give no authority.
  const finishSortWitness = pick => {
    if (!['menu', 'links'].includes(pick.kind) || late()) return null;
    try {
      const scopeOf = node => node?.closest?.('main, [role="main"], section, [role="region"], aside, article, [role="article"], form, dialog, [role="dialog"]');
      const scope = scopeOf(pick.element);
      if (!scope || scope.matches('aside, article, [role="article"], form, dialog, [role="dialog"]')) return null;
      // This is deliberately independent of resultMembers: that action reader
      // can classify an ordinary headed card link as a facet option. Inspect
      // only complete, simple lists and never change the shared classification.
      const listSelector = 'ul, ol, [role="list"]';
      const lists = [...scope.querySelectorAll(listSelector)].filter(list => scopeOf(list) === scope && shown(list)
        && !list.closest('nav, header, footer, aside, form, dialog, [role="navigation"], [role="dialog"], [inert]'));
      if (lists.length > 16) return null;
      let examined = 0;
      const collections = [];
      for (const candidate of lists) {
        if (late() || candidate.children.length > 60) return null;
        const rows = [...candidate.children].filter(shown);
        if (rows.length < 4) continue;
        if (rows.length !== candidate.children.length || rows.some(row => row.tagName !== rows[0].tagName)) return null;
        const destinations = new Set();
        let valid = true;
        for (const row of rows) {
          const nodes = row.querySelectorAll('*');
          examined += nodes.length;
          if (nodes.length > 400 || examined > 4000 || late()) return null;
          if (row.matches('form, dialog, nav, header, footer, aside, [role="dialog"], [role="navigation"], [inert]')
            || row.querySelector(`${listSelector}, form, dialog, nav, header, footer, aside, [role="dialog"], [role="navigation"], [inert], input, select, textarea, button, [role="button"], [role="checkbox"], [role="radio"], [role="switch"], [role="option"], [role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"]`)) { valid = false; break; }
          const links = [...row.querySelectorAll('a[href]')];
          const headings = row.querySelectorAll('h1, h2, h3, h4, h5, h6, [role="heading"]');
          if (links.length !== 1 || headings.length !== 1) { valid = false; break; }
          const link = links[0], heading = link.closest('h1, h2, h3, h4, h5, h6, [role="heading"]')
            ?? link.querySelector('h1, h2, h3, h4, h5, h6, [role="heading"]');
          const href = link.getAttribute('href') ?? '';
          if (!heading || !shown(heading) || !shown(link) || !norm(nameOf(link)) || holdsSecret(link)
            || !href.trim() || /^\s*(?:#|javascript:)/iu.test(href) || filterLink(link) || besideLink(link)
            || link.closest('[aria-current], [aria-selected], [aria-checked], [aria-pressed], [aria-disabled], [disabled]')) { valid = false; break; }
          const destination = new URL(href, location.href);
          if (!['http:', 'https:'].includes(destination.protocol) || destinations.has(destination.href)) { valid = false; break; }
          destinations.add(destination.href);
        }
        if (!valid || destinations.size !== rows.length) return null;
        collections.push(candidate);
      }
      if (collections.length !== 1 || late()) return null;
      const collection = collections[0];
      if (scopeOf(collection) !== scope || holds(collection, pick.element) || !shown(collection)) return null;
      // Broad title grouping can attach the result-card links to the sort's
      // preceding label. A group containing only independently proved records
      // is not another sorter. Any option outside that collection still counts.
      const resultOnlyGroup = one => one.kind === 'options' && one.options.length > 0
        && one.options.every(option => holds(collection, option.element));
      const owners = new Set(sortCandidates.filter(one => scopeOf(one.element) === scope
        && !holds(collection, one.element) && !resultOnlyGroup(one)).map(one => one.element));
      const enabled = element => Boolean(element?.isConnected) && !disabledOf(element)
        && !element.matches(':disabled') && !element.closest('[aria-disabled="true"], [inert]');
      const directState = element => {
        if (element.matches('input[type="radio"], input[type="checkbox"]')) return element.indeterminate ? null : element.checked === true;
        const states = [];
        for (const key of ['aria-checked', 'aria-pressed', 'aria-selected', 'aria-current']) {
          if (!element.hasAttribute(key)) continue;
          const value = element.getAttribute(key);
          if (value === 'false') states.push(false);
          else if (value === 'true' || (key === 'aria-current' && ['page', 'step', 'location', 'date', 'time'].includes(value))) states.push(true);
          else return null;
        }
        return states.length > 0 && states.every(value => value === states[0]) ? states[0] : null;
      };
      const selector = pick.kind === 'links' ? 'a[href], button, [role="button"]'
        : '[role="option"], [role="menuitem"], [role="menuitemradio"], [role="radio"], input[type="radio"], li > a, li > button, a[href], button';
      const list = pick.kind === 'menu' ? pick.list : pick.element;
      if (!list || holds(collection, list)) return null;
      const raw = [...list.querySelectorAll(selector)].filter(one => one !== pick.element);
      if (raw.length < 2 || raw.length > 40 || raw.length !== pick.options.length
        || !raw.every(one => pick.options.some(option => option.element === one))) return null;
      if (new Set(pick.options.map(one => norm(one.label).toLowerCase())).size !== pick.options.length) return null;
      // Only a retained, explicitly associated closed popup may have hidden
      // options. Lazy/unmounted choices, hidden individual options and an
      // invisible ancestor outside that popup remain unavailable.
      const ids = `${pick.element.getAttribute('aria-controls') ?? ''}`.trim().split(/\s+/u).filter(Boolean);
      const closed = pick.kind === 'menu' && pick.element.getAttribute('aria-expanded') === 'false'
        && ids.length === 1 && byId(pick.element, ids[0]) === list && !shown(list) && shown(list.parentElement);
      if (pick.kind === 'menu' && !(ids.length === 1 && byId(pick.element, ids[0]) === list)) return null;
      const visibleBelowPopup = element => {
        for (let node = element, steps = 0; node && node !== list; node = up(node)) {
          if (++steps > 40 || node.hasAttribute('hidden') || node.hasAttribute('inert')) return false;
          const style = getComputedStyle(node);
          if (style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility) || Number(style.opacity) === 0) return false;
        }
        return true;
      };
      const choices = pick.options.map(option => {
        const element = option.element;
        let reachable = shown(element) || (closed && visibleBelowPopup(element));
        if (element.matches('a[href]')) {
          const destination = new URL(element.getAttribute('href'), document.baseURI || location.href);
          reachable &&= destination.origin === location.origin && destination.pathname === location.pathname
            && (destination.search !== new URL(location.href).search || directState(element) === true) && destination.hash === '';
        }
        return { nodeId: nodeId(element), enabled: enabled(element), selected: directState(element), reachable };
      });
      const formOwned = [pick.element, ...pick.options.map(one => one.element)]
        .some(element => element.hasAttribute('form') || ownerForm(element) != null);
      return { schema: 'apc-sort-control-witness.v1', complete: !late() && choices.every(one => typeof one.selected === 'boolean'),
        ownerNodeId: nodeId(pick.element), menuNodeId: pick.kind === 'menu' ? nodeId(list) : null,
        ownerEnabled: shown(pick.element) && enabled(pick.element), ownerCount: owners.size,
        scopeNodeId: nodeId(scope), resultsNodeId: nodeId(collection), formOwned, options: choices };
    } catch { return null; }
  };
  // R1 (availability): a sort control or choice, by the one answer (unavailableAt). A menu's list is excused only while the
  // menu is merely closed (its button not expanded, or the list not shown).
  const sortOff = pick => {
    let closedList = null;
    try { if (pick.kind === 'menu' && pick.list && (pick.element.getAttribute('aria-expanded') !== 'true' || !shown(pick.list))) closedList = pick.list; }
    catch { closedList = null; }
    return element => unavailableAt(element, { closedList });
  };
  let sort = null;
  if (sortPick) {
    if (sortPick.options.length > 40) exhaustive = false;
    sort = { nodeId: nodeId(sortPick.element), ...(sortPick.list ? { listNodeId: nodeId(sortPick.list) } : {}),
      identityComplete: sortPick.identityComplete !== false && sortPick.options.length <= 40,
      // Rebinding an owner must not borrow a second same-named sorter.
      ownerCount: new Set(sortCandidates.filter(candidate => candidate.kind === sortPick.kind
        && nameOfControl(candidate.element).name === nameOfControl(sortPick.element).name)
        .map(candidate => candidate.element)).size,
      kind: sortPick.kind, label: cleanTitle(sortPick.label).slice(0, 60) || 'Sort', at: at(sortPick.element),
      shown: shown(sortPick.element),
      ...(sortPick.element.closest?.('[role="dialog"], dialog, [aria-modal="true"]') ? { inDialog: true } : {}) };
    if (sortPick.kind === 'select') {
      // FINALFINISH: retain native disabled state for the finish witnesses only.
      // refine's readers act on `disabled` (a pending option fails at once, the
      // column fallback closes), so the default read keeps 0.10.2's shape.
      // R1 (availability): the default read says the same as `unavailable`, which refine's readers do not act on; the
      // conditions-first reader (src/pure/task-page-conditions.mjs) offers no unavailable sort, so no consumer runs it.
      if (unavailableAt(sortPick.element)) sort[withFinishWitnesses ? 'disabled' : 'unavailable'] = true;
      sort.options = sortPick.options.slice(0, 40).map((option, index) => ({ nodeId: option.nodeId, label: option.label, ...(option.selected ? { selected: true } : {}),
        ...(option.disabled || unavailableAt(sortPick.element.options[index]) ? { [withFinishWitnesses ? 'disabled' : 'unavailable']: true } : {}),
        value: option.value }));
      sort.current = sortPick.options.find(option => option.selected)?.label ?? null;
      Object.assign(sort, nameOfControl(sortPick.element), formOf(sortPick.element.form ?? sortPick.element.closest('form')));
    } else {
      // R1 (availability): a sort link, pill, radio or menu the page states unavailable, by the one answer above.
      const off = sortOff(sortPick);
      if (off(sortPick.element)) sort[withFinishWitnesses ? 'disabled' : 'unavailable'] = true;
      // (A Sort group's links or pills that draw no state of their own: the
      // chosen one says nothing of itself.)
      sort.options = sortPick.options.slice(0, 40).map(option => ({ nodeId: nodeId(option.element), label: option.label, at: at(option.element),
        ...(off(option.element) ? { [withFinishWitnesses ? 'disabled' : 'unavailable']: true } : {}), ...(leavesAt(option.element) ? { leaves: true } : {}),
        ...(option.checked || option.selected ? { selected: true } : {}), ...(shown(option.element) ? {} : { hidden: true }),
        ...(option.stated === false ? { stateless: true } : {}),
        ...(option.href ? { href: option.href } : {}),
        ...(sortPick.kind === 'menu' && typeof option.value === 'string' ? { value: option.value } : {}) }));
      sort.current = sortPick.current ?? sortPick.options.find(option => option.checked || option.selected)?.label ?? null;
      const proof = withFinishWitnesses ? finishSortWitness(sortPick) : null;
      if (proof) sort.finishWitness = proof;
    }
    // A sort select whose form sends it ("Sort by … Go").
    if (sortPick.kind === 'select') {
      const form = sortPick.element.form ?? sortPick.element.closest('form');
      const send = form ? [...form.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])')]
        .find(element => shown(element) && !element.closest('[role="search"], search')) : null;
      if (send) {
        sort.formSubmitAt = at(send); sort.formSubmitWords = cleanTitle(nameOf(send)).slice(0, 40) || 'Submit';
        Object.assign(sort, sendOf(send, form, 'formSubmit'));
        legacyFormTargets.push([sort, send, 'formSubmit', form]);
      }
    }
    // A direction switch beside it ("Set Descending Direction").
    let holder = sortPick.element;
    for (let depth = 0; depth < 3 && holder?.parentElement; depth += 1) holder = holder.parentElement;
    const directionNodes = nodeIds.directionNodes ??= new Map();
    // Keep weak references so a moved original cannot masquerade as a removed
    // one. Detached controls are never retained by the scanner.
    for (const [token, ref] of directionNodes) {
      const element = ref.deref();
      if (!element || element.getRootNode({ composed: true }) !== document
        || !(element.isConnected ?? document.contains(element))) directionNodes.delete(token);
    }
    const candidates = holder ? [...holder.querySelectorAll('button, a[href], [role="button"], [role="switch"], [aria-sort], summary, span, div, li')] : [];
    sort.directions = [];
    sort.directionComplete = directionNodesComplete && candidates.length <= 800 && directionNodes.size <= 160;
    sort.directionSeenThrough = directionSeenThrough;
    for (const element of candidates.slice(0, 800)) {
      const control = element.matches('button, a[href], [role="button"], [role="switch"], [aria-sort], summary');
      const words = control ? nameOf(element) : norm(element.textContent);
      const state = element.getAttribute('aria-sort');
      if (!/\b(?:ascending|descending)\b|\bsort\s+direction\b|^(?:asc|desc)$/iu.test(words) && !['ascending', 'descending'].includes(state)) continue;
      if (!control && (element.children.length || getComputedStyle(element).cursor !== 'pointer')) continue;
      if (!words || words.length > 80 || holdsSecret(element)) continue;
      const parent = element.parentElement;
      const peers = [...(parent?.children ?? [])];
      const token = nodeId(element);
      if (directionNodes.size < 160) directionNodes.set(token, new WeakRef(element));
      else sort.directionComplete = false;
      sort.directions.push({ nodeId: token, parentNodeId: nodeId(parent), listNodeId: nodeId(holder),
        position: `${peers.indexOf(element)}`, siblings: JSON.stringify(peers.map(nodeId)),
        shape: JSON.stringify([element.tagName, element.getAttribute('role'), element.getAttribute('type'),
          element.id, element.getAttribute('name'), element.getAttribute('href')]),
        words, state, shown: shown(element), at: at(element) });
    }
    sort.directionPresent = [...directionNodes.keys()];
    const direction = sort.directions.find(one => one.shown);
    if (direction) sort.directionAt = direction.at, sort.directionWords = direction.words;
  }

  // What opens a filter panel ("Filters", "All filters", "Filter & sort"),
  // and what commits one ("Apply", "Show 24 results", "Done"): a panel's own
  // — in a dialog, a form or a part of the page that holds a facet's title —
  // never a cookie or consent banner's "Done". The part a commit closes is
  // its panel when it is the facets' alone (the nearest part that holds a
  // facet's title, whose headings are the facets' own — one of its own at
  // most — with no article of a list and few words): its facets apply only
  // when it is pressed (staged), a count inside it is its preview of what
  // would show, never the results', and a chip inside it is its choice, not
  // the page's.
  const openers = [];
  const commits = [];
  const panels = [];
  // (The parts of the page a commit applies that are no tight panel: a form,
  // a region or a section that holds facets.)
  const commitHolders = [];
  const titleElements = out.map(entry => placeOf.get(entry)).filter(Boolean);
  const holdsTitle = node => titleElements.some(title => holds(node, title));
  // (The sort's own words are the panel's too: "Filter & sort".)
  const ownTitles = [...titleElements, ...(sortPick ? [sortPick.element] : [])];
  const facetsOnly = node => {
    const headings = [...node.querySelectorAll('h1, h2, h3, h4, h5, h6, [role="heading"]')].slice(0, 40)
      .filter(heading => !ownTitles.some(title => holds(heading, title) || holds(title, heading)));
    return headings.length <= 1 && node.querySelector('article, [role="article"]') === null
      && norm(node.textContent).length <= 4_000;
  };
  const panelOf = element => {
    for (let node = up(element), depth = 0; node && depth < 6; node = up(node), depth += 1) {
      if (LANDMARK_STOP.has(node.tagName) || node.getAttribute?.('role') === 'main') return null;
      if (holdsTitle(node)) return facetsOnly(node) ? node : null;
    }
    return null;
  };
  const BANNER = '[class*="cookie" i], [class*="consent" i], [id*="cookie" i], [id*="consent" i], [aria-label*="cookie" i], [aria-label*="consent" i], [class*="gdpr" i]';
  for (const element of all('button, [role="button"], a[href], summary, input[type="submit"]', 2_000)) {
    if (late() || (openers.length >= 4 && commits.length >= 4)) break;
    if (!shown(element) || optionHolders.has(element) || submits.has(element) || inLandmark(element)) continue;
    const words = nameOf(element);
    if (!words || words.length > 40) continue;
    if (OPENER.test(words) && openers.length < 4) {
      openers.push({ words, at: at(element), ...(element.getAttribute('aria-expanded') === 'true' ? { expanded: true } : {}) });
    } else if ((APPLY.test(words) || COMMIT.test(words) || nounCommit(words)) && commits.length < 4 && element.closest(BANNER) === null
      && !element.closest('[role="search"], search')) {
      // A submit beside it in its own form that neither searches nor applies
      // (one that saves an alert, subscribes, orders) makes the form's send
      // uncertain: no commit from that form (review of 12 Oct).
      const sendForm = structuralSubmit(element) ? ownerForm(element) : null;
      const rival = sendForm != null && [...sendForm.querySelectorAll('button, input[type="submit"]')].some(other => {
        if (other === element || !structuralSubmit(other) || !shown(other) || other.matches(':disabled') || disabledOf(other)) return false;
        const name = nameOf(other);
        return Boolean(name) && !APPLY.test(name) && !COMMIT.test(name) && !nounCommit(name) && !/^(?:search(?:\s+\p{L}+)?|go|find|submit|ok)$/iu.test(name);
      });
      if (rival) continue;
      const holder = element.closest('[role="dialog"], dialog, [aria-modal="true"], form, aside, section, nav, [role="region"], [role="complementary"]');
      const panel = panelOf(element);
      // A plainer word (Search, Go, Filter) commits only for a holder of more
      // than one facet — the form's own send; inside one facet's own section it
      // is that facet's (its list's own search box), never the panel's.
      const wide = node => node !== null && titleElements.filter(title => holds(node, title)).length >= 2;
      const byNoun = !COMMIT.test(words) && !APPLY.test(words) && nounCommit(words);
      if (COMMIT.test(words) || byNoun ? ((holder !== null && holdsTitle(holder)) || panel !== null) : (wide(holder) || wide(panel))) {
        commits.push({ words, at: at(element), ...(byNoun ? { noun: true } : {}),
          ...(structuralSubmit(element) && ownerForm(element) ? { formId: nodeId(ownerForm(element)),
            ...(disabledOf(element) || element.matches(':disabled') ? { disabled: true } : {}) } : {}), ...(element.closest('[role="dialog"], dialog, [aria-modal="true"]') ? { inDialog: true } : {}),
          ...(panel !== null ? { panel: true, ...(byNoun ? { panelAt: at(panel) } : {}) } : {}) });
        if (structuralSubmit(element) && (ownerForm(element) || element.hasAttribute('form'))) legacyFormTargets.push([commits.at(-1), element, 'commit', ownerForm(element)]);
        if (panel !== null && !panels.includes(panel)) panels.push(panel);
        if (panel === null && holder !== null && !commitHolders.includes(holder)) commitHolders.push(holder);
      }
    }
  }
  const inPanel = element => panels.some(panel => holds(panel, element));
  for (const entry of out) {
    if (inPanel(placeOf.get(entry))) { entry.staged = true; entry.panelAt = at(panels.find(panel => holds(panel, placeOf.get(entry)))); }
    else if (commitHolders.some(holder => holds(holder, placeOf.get(entry)))) entry.commitHeld = true;
  }
  if (sort && sortPick) {
    if (inPanel(sortPick.element)) sort.staged = true;
    else if (commitHolders.some(holder => holds(holder, sortPick.element))) sort.commitHeld = true;
  }

  // Applied chips: a control that removes one filter ("Remove filter:
  // Honda", "✕" beside "Brand: Apple", Remove This Item), said by the words
  // of its own small item; else the items under a title that says so.
  // (Refine also asks for every control whose name takes one value back off,
  // drawn or not: what it draws, what its name says beside the removal, the
  // title it stands under. A row a press turned into its own remove link is
  // nobody's option and often no chip — `removedBy` below reads these, and
  // `beside`, after them. Nothing else reads them, nor sees them.
  // `removersWhole`: none was left out, so one not listed was not there.)
  const removers = [];
  let removersWhole = withSwaps;
  const noteControl = (element, words) => {
    if (!removersWhole || !REMOVE.test(words) || REMOVE_ALL.test(words) || NOT_CHIP.test(words) || words.length > 120
      || optionHolders.has(element) || inLandmark(element) || holdsSecret(element)) return;
    const title = titleOf(element, words);
    if (removers.length === 48) removersWhole = false;
    else removers.push({ words, names: chipWords(words), drawn: labelAndCount(heardOf([element])).label, ...(title ? { title: title.text.slice(0, 80) } : {}) });
  };
  const chipWords = text => norm(`${text}`
    .replace(/\b(?:remove|clear|delete|deselect|unselect|dismiss)(?:\s+(?:this\s+)?(?:filter|refinement|selection|item))?\b\s*:?/giu, ' ')
    .replace(/[×✕✖✗]/gu, ' '));
  for (const element of all('button, a[href], [role="button"], a', 1_500)) {
    if (late() || (chips.length >= 24 && !removersWhole)) break;
    const words = nameOf(element);
    const glyph = norm(element.textContent);
    noteControl(element, words);
    if (!(REMOVE.test(words) || REMOVE.test(glyph)) || REMOVE_ALL.test(words) || NOT_CHIP.test(words)) continue;
    // Never a filter (live: Kohl's "Close dialog", Coursera "Clear search"; the review's correction round): a control
    // whose name says it closes a container (a dialog, a panel, a bar…) or clears the search input or a field, and a
    // bare close / dismiss / cancel / clear / reset that STANDS ALONE (its own small item holds no other words) or
    // stands beside a search box. A remove control of a NAMED chip or option ("Black ×" whatever the × is called) is
    // that chip's state; "Clear all" / "Reset all" are never chips already (REMOVE_ALL).
    const job = norm(words);
    const containerClose = /^(?:close|dismiss|cancel|hide)\s+(?:the\s+|this\s+)?(?:dialog|modal|popup|pop-up|overlay|window|panel|menu|drawer|banner|bar|notification|message|promo(?:tion)?)$/iu.test(job);
    const searchClear = /^(?:clear|reset|delete|remove)\s+(?:the\s+)?(?:search(?:\s+(?:box|field|text|input|terms?|query|bar))?|text|input|field|query|keywords?|entry)$/iu.test(job);
    const bareJob = /^(?:close|dismiss|cancel|clear|reset)(?:\s+(?:filters?|selection))?$/iu.test(job);
    if (containerClose || searchClear) continue;
    const besideSearch = bareJob && Boolean(element.parentElement?.querySelector('input[type="search"], input[name="q"], input[name="query"], input[name*="search" i]'));
    if (besideSearch) continue;
    if (chips.length >= 24) continue;
    if (!shown(element) || optionHolders.has(element) || element.closest('li, label')?.querySelector(OPTION_SELECTOR)) continue;
    // Its own small item: up to a list item, never into what holds a title
    // ("Now Shopping by") or another remove control.
    let item = element;
    for (let depth = 0; depth < 3; depth += 1) {
      if (item !== element && item.matches?.('li, [role="listitem"], [role="option"], [role="row"]')) break;
      const parent = up(item);
      if (!parent || norm(parent.innerText).length > 90 || parent.querySelectorAll('button, a[href], [role="button"]').length > 1
        || parent.querySelector('h1, h2, h3, h4, h5, h6, [role="heading"], legend')) break;
      item = parent;
    }
    if (holdsSecret(item)) continue;
    const itemWords = item === element ? words : wordsOf(item, { controls: true, quiet: false });
    const text = chipWords(itemWords);
    if (!text || text.length > 80 || /^x$/iu.test(text)) continue;
    // (A bare close / clear / reset standing alone: its item says nothing but its own words.)
    if (bareJob && (item === element || norm(text).toLowerCase() === job.toLowerCase()
      || norm(chipWords(norm(itemWords).replace(words, ' '))).replace(/[×✕✖✗]/gu, '').trim() === '')) continue;
    chips.push({ text, element });
  }
  // (Every other control of a facet's part of the page, by all its wordings, for
  // what a press could reword: found by where it stands, so by no title search
  // and none of its limits, each given to the title before it there. `swept`: a
  // facet whose part of the page could be read. A wording past the cap, a
  // control that holds a secret or the time running out leaves nothing vouched
  // for; so does one wide enough to be the page.)
  const beside = [];
  if (withSwaps) {
    const parts = new Map();
    const optionAt = new Map();
    for (const entry of out) {
      const group = groups.get(placeOf.get(entry));
      if (!group || entry.item || !['options', 'toggle'].includes(entry.kind)) continue;
      const own = group.options.filter(option => optionHolders.has(option.element));
      for (const option of own) optionAt.set(option.element, option);
      let part = up(group.titleElement);
      while (part && !own.every(option => holds(part, option.element))) part = up(part);
      if (!part || part.matches('html, body, main, [role="main"]') || part.querySelector('main, [role="main"]')) continue;
      entry.swept = true;
      parts.set(part, [...(parts.get(part) ?? []), { text: entry.title, element: group.titleElement }]);
    }
    const SWEPT = `${CONTROL}, a, option, summary, [role="link"], [role="tab"], [role="treeitem"]`;
    for (const element of parts.size > 0 ? roots.flatMap(root => [...root.querySelectorAll(SWEPT)]) : []) {
      if (!removersWhole) break;
      if (performance.now() - started > budgetMs) { removersWhole = false; break; }
      let part = null;
      let inside = null;
      for (let node = element; node && part === null; node = up(node)) {
        inside ??= optionAt.get(node) ?? null;
        if (node !== element && parts.has(node)) part = node;
      }
      if (part === null || parts.has(element) || sensitive(element)) continue;
      if (optionAt.has(element)) {
        if ((inside.drawn ?? '').length >= 120) removersWhole = false;
        continue;
      }
      const said = [nameOf(element), element.tagName === 'SELECT' ? '' : element.textContent,
        ...['aria-label', 'title', 'alt', 'placeholder', ...(['button', 'submit', 'reset', 'image'].includes(element.type) ? ['value'] : [])].map(name => element.getAttribute(name)),
        ...[...element.querySelectorAll('img[alt]')].map(image => image.getAttribute('alt'))].map(norm).filter(Boolean);
      if (said.length === 0 || (inside && said.every(text => [inside.label, inside.drawn].includes(text)))) continue;
      if (said.some(text => text.length > 200) || holdsSecret(element)) { removersWhole = false; break; }
      const titles = parts.get(part);
      const before = titles.filter(one => (one.element.compareDocumentPosition(element) & 5) === 4);
      const named = titleOf(element, said[0]);
      const owners = new Set([...(before.length > 0 ? [before.at(-1)] : titles).map(one => one.text), ...(titles.some(one => one.element === named?.element) ? [named.text] : [])]);
      const [words, ...drawn] = new Set(said);
      for (const title of owners) {
        if (beside.length === 96) removersWhole = false;
        else beside.push({ words, drawn: drawn.join(' | '), title, ...(inside ? { of: inside.label } : {}) });
      }
    }
  }
  const chipsOut = [];
  for (const chip of chips) {
    const text = norm(chip.text).slice(0, 80);
    if (!text || chipsOut.some(had => had.text.toLowerCase() === text.toLowerCase())) continue;
    chipsOut.push({ text, at: at(chip.element), ...(inPanel(chip.element) ? { inPanel: true } : {}) });
    if (chipsOut.length >= 16) break;
  }

  // The page's own count of its results ("312 results", "Showing 1–24 of
  // 312"), outside the facets, the page's header and its list's items.
  let count = null;
  {
    const best = readPageCount(holder => optionHolders.has(holder) || [...optionHolders].some(option => option.contains?.(holder)) || inPanel(holder));
    if (best) count = { says: best.says, ...(Number.isFinite(best.number) ? { number: best.number } : {}) };
  }

  // A filter bar's buttons: controls that open a popup ("Price ▾", "Home
  // type") and are none of the above — what refine opens for a facet the
  // page does not show yet; their words say a value once one is chosen.
  const facetButtons = [];
  const facetButtonElements = new Set();
  const facetButtonOwners = new Map();
  const facetButtonNames = new Map();
  {
    const known = new Set([...groups.values()].flatMap(group => [group.expander, group.opens, group.titleElement]).filter(Boolean));
    const sortElement = sortPick?.element ?? null;
    const candidates = [];
    for (const element of all('button, [role="button"], [role="combobox"]', 1_500)) {
      if (late() || candidates.length >= 24) break;
      const pops = element.hasAttribute('aria-expanded') || !['', 'false'].includes(`${element.getAttribute('aria-haspopup') ?? ''}`.toLowerCase());
      if (!pops || !shown(element) || known.has(element) || element === sortElement || inLandmark(element)) continue;
      // A dialog may itself contain the next level of facet expanders.
      if (element.closest('[role="dialog"], dialog, [aria-modal="true"]')
        && !inFilterish(element) && !holdsTitle(element.closest('[role="dialog"], dialog, [aria-modal="true"]'))) continue;
      const name = nameOf(element);
      const words = cleanTitle(name);
      if (!words || words.length > 40 || REMOVE.test(words) || RESET.test(words) || SHOW_MORE.test(words) || APPLY.test(words)
        || COMMIT.test(words) || nounCommit(words) || OPENER.test(words) || SORT_WORDS.test(words)) continue;
      candidates.push({ element, words, name });
    }
    // A bar: two or more such buttons side by side (three levels up at
    // most), or a part of the page that says it filters — never a lone
    // "Share ▾" or "Size guide".
    const inBar = candidate => {
      for (let node = candidate.element.parentElement, depth = 0; node && depth < 3; node = node.parentElement, depth += 1) {
        if (candidates.filter(other => other !== candidate && node.contains(other.element)).length >= 1) return true;
      }
      return inFilterish(candidate.element);
    };
    for (const candidate of candidates) {
      if (facetButtons.length >= 16) break;
      if (!inBar(candidate)) continue;
      const element = candidate.element;
      // Keep bar detection structural, then apply the display contract to
      // the emitted name, including borrowed/private naming provenance.
      if (sensitive(element)) continue;
      const holdsUsableOption = holder => {
        let count = 0;
        for (const option of holder.querySelectorAll(OPTION_SELECTOR)) {
          if (++count > 64) return true;
          // Disabled by its own state or natively through a disabled fieldset (INTEG29 fix 4f).
          let inherited = false;
          try { inherited = option.matches(':disabled') === true; } catch { inherited = false; }
          if (!inherited) inherited = option.closest?.('fieldset[disabled]') != null;
          if (shown(option) && !disabledOf(option) && !inherited) return true;
        }
        return false;
      };
      const projected = buttonName(element, secret);
      const words = projected.complete ? cleanTitle(projected.name) : '';
      facetButtonNames.set(element, words === '[masked]' ? '' : words);
      if (words === '[masked]') continue;
      facetButtonElements.add(element);
      // An option control, or a wrapper holding a shown, enabled one, is a
      // toggle whatever the lone-toggle reader emitted (list-item chips,
      // switches, radios): the fuzzy popup route never presses it. A hidden or
      // disabled checkbox inside an ordinary popup opener does not make it one
      // (INTEG29 fix 4e); a wrapper holding more than 64 options stays one.
      const button = { words: words || 'a filter button', ...(!words ? { unnamed: true } : {}), at: at(element),
        ...(optionHolders.has(element) || element.matches(OPTION_SELECTOR) || holdsUsableOption(element) ? { optionOnly: true } : {}),
        ...(element.getAttribute('aria-expanded') === 'true' ? { expanded: true } : {}) };
      facetButtons.push(button);
      facetButtonOwners.set(button, element);
    }
  }
  // Container inventory is read-only. A hidden child's expander stays in
  // the inventory so a caller can follow its visible ancestor first. No
  // text inputs or arbitrary hidden prose become inventory words.
  const containerRows = [];
  const containerControls = new Set();
  const DIALOG = '[role="dialog"], dialog, [aria-modal="true"]';
  const STRUCTURED_FACET = `${OPTION_SELECTOR}, select, input[type="number"], input[type="range"], [role="slider"]`;
  const structuralKey = element => {
    const steps = [];
    for (let node = element, depth = 0; node?.nodeType === 1 && depth < 40; node = up(node), depth += 1) {
      let ordinal = 1;
      for (let peer = node.previousElementSibling; peer; peer = peer.previousElementSibling) {
        if (peer.localName === node.localName) ordinal += 1;
      }
      steps.push(`${node.localName}:${ordinal}`);
    }
    return steps.reverse().join('/');
  };
  const targetFor = control => {
    if (control.tagName === 'SUMMARY') return control.parentElement;
    const ids = `${control.getAttribute('aria-controls') ?? control.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).filter(Boolean);
    // Only local ID references bind disclosures; URLs and arbitrary selectors do not.
    for (const attr of ['data-collapsible', 'data-bs-target', 'data-target', 'href']) {
      const value = control.getAttribute(attr) ?? '';
      if (/^#[\w:.-]+$/u.test(value)) ids.push(value.slice(1));
    }
    return ids.map(id => byId(control, id)).find(Boolean) ?? null;
  };
  const allGroups = [...groups.values()];
  const relatedGroup = (control, target) => allGroups.some(group => group.expander === control || group.opens === control
    || (target && holds(target, group.titleElement)));
  const safeWords = element => !element || sensitive(element) || holdsSecret(element) ? ''
    : facetButtonNames.has(element) ? facetButtonNames.get(element) : cleanTitle(nameOf(element)).slice(0, 80);
  const inventoryWords = target => {
    if (!target) return [];
    const words = [];
    const add = value => {
      const text = norm(value).slice(0, 120);
      if (text && !words.includes(text)) words.push(text);
    };
    for (const group of allGroups) {
      if (holds(target, group.titleElement) && !holdsSecret(group.titleElement)) add(group.title);
      for (const option of groupOptionsOf(group)) if (holds(target, option.element)) add(option.label);
      for (const select of group.selects) if (holds(target, select.element)) {
        for (const option of select.options) add(option.label);
      }
      if (words.length >= 200) { exhaustive = false; return words.slice(0, 200); }
    }
    return words;
  };
  const registerContainer = (control, target, kind, words, { closed, close = null } = {}) => {
    if (containerControls.has(control) || !words || holdsSecret(control)) return;
    if (containerRows.length >= 64) { exhaustive = false; return; }
    containerControls.add(control);
    const hiddenWords = inventoryWords(target);
    // Refine-only provenance for lists of known facet choices. Result-card
    // control groups are excluded; these labels cannot become product counts.
    const optionLabels = options?.filterFix === true && wantedOptions.length > 0 && target
      ? [...new Set(allGroups.filter(group => !itemGroupOf(group)).flatMap(group => groupOptionsOf(group)
        .filter(option => holds(target, option.element)).map(option => option.label)))].slice(0, 200) : [];
    const sameTarget = target && kind !== 'more' ? containerRows.find(entry => entry.target === target && entry.row.kind === kind
      && entry.row.words.toLowerCase() === words.toLowerCase() && (!shown(entry.control) || !shown(control))) : null;
    if (sameTarget) {
      if (shown(sameTarget.control) || !shown(control)) return;
      containerRows.splice(containerRows.indexOf(sameTarget), 1);
    }
    const responsive = !!target && (!!sameTarget || inventoryCandidates.some(other => other !== control
      && safeWords(other).toLowerCase() === words.toLowerCase() && !shown(other) && targetFor(other) === target));
    // A mobile opener's stale expanded=false says nothing about a visible
    // desktop target. Nested closed disclosures still invalidate its read.
    const visibleTarget = !!target && shown(target);
    const isClosed = closed ?? (!shown(control) && visibleTarget ? false : control.tagName === 'SUMMARY' ? control.parentElement?.open !== true
      : control.getAttribute('aria-expanded') === 'false' || !target || !shown(target));
    const reversible = control.tagName === 'SUMMARY' || control.hasAttribute('aria-expanded') || control.hasAttribute('data-collapsible');
    const closer = close ?? (kind !== 'more' && reversible
      && (kind !== 'panel' || (target && !target.matches(DIALOG))) ? control : null);
    const row = { key: kind === 'more' && target ? `${structuralKey(target)}/more` : structuralKey(control), words, kind, at: disabledOf(control) ? null : at(control), shown: shown(control) && !disabledOf(control), closed: isClosed,
      // A closed region may append lazy choices on first open. Its static
      // words guide exploration but cannot prove exhaustive absence.
      read: !isClosed && !!target && (hiddenWords.length > 0 || target.querySelector(STRUCTURED_FACET) !== null)
        && !target.querySelector('details:not([open]), [aria-expanded="false"]'),
      targetBound: !!target, targetNodeId: nodeId(target), targetShown: visibleTarget, ...(responsive ? { responsive: true } : {}),
      hiddenWords: hiddenWords.join(' '), ...(optionLabels.length ? { optionLabels } : {}), depth: 0, ...(closer ? { closeAt: at(closer) } : {}) };
    containerRows.push({ row, control, target });
  };
  // A panel drawn already that holds only prose — sentences (a help or FAQ
  // answer), no control of any kind — is no filter's, wherever it stands.
  // (A details' own summary aside; an empty panel is a lazy one, and short
  // words without a sentence may be choices drawn without roles.)
  const PANEL_CONTROL = 'input:not([type="hidden"]), select, textarea, button, a[href], [role="option"], [role="menuitem"], '
    + '[role="menuitemradio"], [role="checkbox"], [role="radio"], [role="slider"], [role="switch"], [tabindex]';
  const proseOnly = (control, target) => {
    if (!target) return false;
    const parts = holds(target, control) ? [...target.children].filter(child => child !== control && !holds(child, control)) : [target];
    const text = parts.map(part => norm(part.textContent)).join(' ').trim();
    return text.split(' ').length >= 5 && /\p{L}{2,}[.!?](?:\s|$)/u.test(text)
      && !parts.some(part => part.matches?.(PANEL_CONTROL) || part.querySelector(PANEL_CONTROL) !== null);
  };
  const inventoryCandidates = all('button, [role="button"], [role="combobox"], summary, a[aria-controls], a[href^="#"], [data-collapsible], [data-bs-target], [data-target], h1, h2, h3, h4, h5, h6, [role="heading"]', 2_000);
  const filterDialogs = all(DIALOG, 40).filter(dialog => inFilterish(dialog) || holdsTitle(dialog));
  for (const control of inventoryCandidates) {
    if (late()) break;
    if (sensitive(control) || holdsSecret(control) || control.closest(BANNER) || inLandmark(control)) continue;
    const words = safeWords(control) || (sortPick?.kind === 'menu' && sortPick.element === control ? 'Sort' : '');
    if (!words || /^(?:close|cancel|dismiss)(?:\s+(?:filters?|dialog|panel))?$|^[×✕✖]$/iu.test(words)) continue;
    // Navigating links cannot become disclosure clicks through sibling fallback.
    if (control.tagName === 'A' && control.getAttribute('href') && !control.getAttribute('href').startsWith('#')) continue;
    const isHeading = /^H[1-6]$/u.test(control.tagName) || control.getAttribute('role') === 'heading';
    if (isHeading && control.querySelector('button, [role="button"], summary')) continue;
    let target = targetFor(control);
    const explicitTarget = ['aria-controls', 'aria-owns', 'data-collapsible', 'data-bs-target', 'data-target', 'href']
      .some(attr => !!control.getAttribute(attr));
    const isPanel = !isHeading && OPENER.test(words);
    const isMore = !isPanel && (SHOW_MORE.test(words) || SHOW_LESS.test(words));
    if (control.tagName === 'SUMMARY') target = control.parentElement;
    if (!target && !explicitTarget && isPanel) {
      const matching = filterDialogs.filter(dialog => shown(dialog));
      if (matching.length === 1) target = matching[0];
      else if (filterDialogs.length === 1) target = filterDialogs[0];
      // A single local drawer may have no ARIA ID reference before it opens.
      if (!target) {
        const local = [...filterRoots].filter(root => !holds(root, control) && holdsTitle(root));
        const outer = local.filter(root => !local.some(other => other !== root && holds(other, root)));
        if (outer.length === 1) target = outer[0];
      }
    }
    if (!target && !explicitTarget && !isPanel) {
      const next = control.nextElementSibling ?? (control.parentElement?.matches('h1, h2, h3, h4, h5, h6, [role="heading"]')
        ? control.parentElement.nextElementSibling : null);
      if (next && (next.matches('[role="region"], [role="group"], [hidden]') || next.querySelector(STRUCTURED_FACET))) target = next;
    }
    if (isMore) {
      const ownGroup = allGroups.find(group => group.root && holds(group.root, control)
        && groupOptionsOf(group).length > 0);
      if (!ownGroup) continue;
      if (!explicitTarget) target ??= ownGroup.root;
      // Some widgets replace Show more with a separate Show less node.
      // Inventory only the active control, keeping the group's stable key.
      const visibleLess = [...(target?.querySelectorAll('button, [role="button"], a[href]') ?? [])]
        .find(button => shown(button) && SHOW_LESS.test(safeWords(button)));
      if ((visibleLess && visibleLess !== control) || (SHOW_LESS.test(words) && !shown(control))) continue;
    }
    const isSort = sortPick?.kind === 'menu' && sortPick.element === control;
    if (isSort) target = sortPick.list ?? target;
    if (!isPanel && !isSort && !isMore && !isHeading && proseOnly(control, target)) continue;
    const facetButton = facetButtonElements.has(control);
    const related = relatedGroup(control, target);
    const hasChoices = target?.querySelector(STRUCTURED_FACET) !== null && !!target;
    const nestedToggle = target?.querySelector('[aria-expanded], summary');
    const lazyInFilter = inFilterish(control) && (control.tagName === 'SUMMARY' || control.hasAttribute('aria-expanded'))
      && (!target || !norm(target.textContent) || nestedToggle);
    // Side-by-side popup buttons alone do not establish a filter region.
    // Empty Share/Help/Export targets must never enter discovery.
    if (facetButton && !isPanel && !isSort && !inFilterish(control) && !related && !hasChoices) continue;
    // Filter words alone admit All filters. Other accordions need a
    // recognized facet or structured choice within the filter region;
    // nearby FAQ/help prose is never a reason to open it.
    if (!isPanel && !isSort && !isMore && !facetButton && !related && !lazyInFilter && !(inFilterish(control) && hasChoices)) continue;
    if (!isPanel && !isSort && !isMore && !facetButton && control.tagName !== 'SUMMARY'
      && !control.hasAttribute('aria-expanded') && !control.hasAttribute('aria-controls') && !control.hasAttribute('data-collapsible')
      && !control.hasAttribute('data-bs-target') && !control.hasAttribute('data-target') && !(target && (!shown(target) || control.getAttribute('href')?.startsWith('#')))) continue;
    if (isHeading) {
      // An inert header proves a hidden region exists, but grants no click.
      if (!target || shown(target)) continue;
      registerContainer(control, target, 'accordion', words, { closed: true });
      const last = containerRows.at(-1);
      if (last?.control === control) last.row.at = null, last.row.shown = false;
      continue;
    }
    const kind = isPanel ? 'panel' : isSort ? 'sort' : isMore ? 'more' : control.tagName === 'SUMMARY' ? 'details' : 'accordion';
    const dialog = target?.matches(DIALOG) ? target : null;
    const close = target && (dialog || isPanel) ? [...target.querySelectorAll('button, [role="button"]')].find(button =>
      /^(?:close|cancel|dismiss)(?:\s+(?:filters?|dialog|panel))?$|^[×✕✖]$/iu.test(safeWords(button))) : null;
    const less = isMore && (SHOW_LESS.test(words) || control.getAttribute('aria-expanded') === 'true');
    registerContainer(control, target, kind, words, {
      ...(isMore ? { closed: !less } : {}),
      ...(close ? { close } : less ? { close: control } : {}),
    });
  }
  for (const entry of containerRows) {
    const ancestors = containerRows.filter(other => other !== entry && other.row.kind !== 'more'
      && other.target && holds(other.target, entry.control));
    ancestors.sort((a, b) => holds(a.target, b.control) ? -1 : holds(b.target, a.control) ? 1 : 0);
    entry.row.depth = ancestors.length;
    if (ancestors.length > 0) {
      entry.row.chain = ancestors.map(other => other.row.key);
      entry.row.parentKey = ancestors.at(-1).row.key;
    }
    if (containerRows.some(other => other !== entry && entry.target && holds(entry.target, other.control) && other.row.closed)) {
      entry.row.read = false;
    }
  }
  // Binding context survives nested expansion: a Brand under Vehicle is
  // distinct from a Brand under Accessories, even when both start hidden.
  for (const group of out) {
    const title = placeOf.get(group);
    const ancestors = containerRows.filter(entry => entry.target && entry.row.kind !== 'more'
      && entry.row.kind !== 'sort' && holds(entry.target, title));
    ancestors.sort((a, b) => a.row.depth - b.row.depth);
    const path = [];
    for (const words of [...ancestors.map(entry => entry.row.words), group.title]) {
      if (path.at(-1)?.toLowerCase() !== words.toLowerCase()) path.push(words);
    }
    group.path = path;
  }
  // Responsive copies share a group only when their entire offered choices
  // agree and at least one copy is hidden. Distinct visible groups stay
  // ambiguous. Keep the visible copy's targets and its own panel lineage.
  const duplicateSignature = entry => {
    const labels = entry.options?.map(option => option.label.toLowerCase()).sort()
      ?? entry.select?.options?.map(option => option.label.toLowerCase()).sort();
    const offerings = labels?.length ? labels : entry.kind === 'range' && entry.range
      ? Object.entries(entry.range).sort(([a], [b]) => a.localeCompare(b)).map(([side, bound]) => ({
        side, select: bound.select === true, min: bound.min ?? null, max: bound.max ?? null,
        ...(bound.options ? { options: bound.options.map(option => option.label.toLowerCase()).sort() } : {}),
      })) : entry.kind === 'slider' && entry.slider?.length
        ? entry.slider.map(handle => ({ side: handle.side ?? null, min: handle.min, max: handle.max, step: handle.step })) : null;
    return offerings ? JSON.stringify([entry.path?.filter(words => !OPENER.test(words)).map(words => words.toLowerCase()),
      entry.title.toLowerCase(), entry.kind, entry.multi ?? null, offerings]) : null;
  };
  const originalGroups = out.slice();
  const duplicateGroups = new Map();
  for (let index = 0; index < out.length; index += 1) {
    const entry = out[index];
    const key = duplicateSignature(entry);
    if (key === null) continue;
    const prior = duplicateGroups.get(key);
    // (The copy kept is the one a person reaches: shown, else opened by a
    // control that shows.)
    const reach = one => (one.shown ? 2 : one.expanderAt !== undefined && one.expanderHidden !== true ? 1 : 0);
    if (prior !== undefined && (!out[prior].shown || !entry.shown)) {
      if (reach(entry) > reach(out[prior])) out[prior] = entry;
      out.splice(index, 1);
      index -= 1;
    } else duplicateGroups.set(key, index);
  }

  // Hidden static copies count once only when every offered group has an
  // identical visible peer and no disclosure can still append choices.
  for (const entry of containerRows) {
    if (entry.row.shown || !entry.target || shown(entry.target)
      || entry.target.querySelector('[aria-expanded], summary')) continue;
    const members = originalGroups.filter(group => holds(entry.target, placeOf.get(group)));
    const memberTitles = new Set(members.map(group => placeOf.get(group)));
    const covered = new Set(allGroups.filter(group => memberTitles.has(group.titleElement)).flatMap(group =>
      [...group.options, ...group.inputs, ...group.selects, ...group.sliders].map(control => control.element)));
    if (members.length && [...entry.target.querySelectorAll(STRUCTURED_FACET)].every(control => covered.has(control)) && members.every(group => {
      const signature = duplicateSignature(group);
      return signature !== null && out.some(peer => peer.shown && duplicateSignature(peer) === signature);
    })) entry.row.read = true, entry.row.disposition = 'static_duplicate';
  }

  // A bar's buttons keep their own admission (side by side, or in a part of
  // the page that filters): a filter bar's popover is often drawn only when
  // it opens, at the end of the page, tied to its button by nothing but
  // where it opens — nothing the inventory can see. One whose own panel is
  // drawn already and holds only prose is no filter's (see proseOnly).
  for (let index = facetButtons.length - 1; index >= 0; index -= 1) {
    if (proseOnly(facetButtonOwners.get(facetButtons[index]), targetFor(facetButtonOwners.get(facetButtons[index])))) facetButtons.splice(index, 1);
  }
  const inventory = { containers: containerRows.map(entry => entry.row), complete: complete && exhaustive };

  // What a person typed and has not sent outside the facets (a message box,
  // a form's fields, a file chosen), and a form that signs in, pays, holds a
  // person's details or posts, with something in it: counts only, never what
  // they hold. A navigation would lose the first and is never made beside
  // the second: refine then goes by the page's controls. (A box whose words
  // the address already holds — a search box showing its query — is the
  // page's state, not unsent; a list's own controls, a card's quantity, are
  // the list's.)
  let unsent = 0;
  let guarded = 0;
  {
    // The facets' own controls — the groups this look answers, a toggle of
    // its own, a bound, the sort — never a control the look set aside (a
    // box under a card's heading is a person's to type in).
    const facetControls = new Set();
    for (const group of emitted) {
      for (const list of [group.options, group.inputs, group.selects, group.sliders, group.searchBoxes]) {
        for (const item of list ?? []) {
          if (item?.element) facetControls.add(item.element);
          if (item?.valueBox) facetControls.add(item.valueBox);
        }
      }
    }
    for (const item of [...lone, ...orphanBounds]) if (item?.element) facetControls.add(item.element);
    if (sortPick?.element) facetControls.add(sortPick.element);
    const formOfControl = element => element.form ?? element.closest?.('form') ?? null;
    const facetForms = new Set([...facetControls].map(formOfControl).filter(Boolean));
    // (Words as an address and a box both say them: "red-shoes", "Red shoes".)
    const canon = text => (norm(text).toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? []).join(' ');
    const said = new Set();
    try {
      const here = new URL(location.href);
      const add = text => { const words = canon(text); if (words) said.add(words); };
      for (const [, value] of here.searchParams) add(value);
      for (const step of here.pathname.split('/')) { try { add(decodeURIComponent(step)); } catch { add(step); } }
      for (const [, value] of new URLSearchParams(here.hash.replace(/^#[!/?]*/u, ''))) add(value);
    } catch { /* an address that does not parse says nothing */ }
    const WORDS = /^(?:text|search|email|tel|url|number|date|datetime-local|month|week|time|password|)$/u;
    const typed = element => {
      const value = `${element.value ?? ''}`;
      return value !== `${element.defaultValue ?? ''}` && value.trim() !== '' && !said.has(canon(value));
    };
    // A list's own controls: in an item that has two peers or more, each
    // with a control of its own (a card's quantity, a row's note).
    const inList = element => {
      const item = element.closest?.('li, article, tr, [role="listitem"], [role="row"]');
      const parent = item?.parentElement;
      if (!parent) return false;
      const peers = [...parent.children].filter(child => child.tagName === item.tagName).slice(0, 50);
      return peers.length >= 3 && peers.filter(peer => peer.querySelector('input, select, textarea') !== null).length >= 3;
    };
    const dirty = element => {
      if (element.isContentEditable && element.tagName !== 'INPUT' && element.tagName !== 'TEXTAREA') {
        return !element.parentElement?.isContentEditable && norm(element.textContent) !== '';
      }
      if (element.disabled || element.readOnly) return false;
      if (element.tagName === 'TEXTAREA') return typed(element);
      const inForm = formOfControl(element) !== null;
      if (element.tagName === 'SELECT') {
        if (!inForm || element.multiple) return false;
        const options = [...element.options];
        const first = options.findLastIndex(option => option.defaultSelected);
        return element.selectedIndex !== (first >= 0 ? first : 0);
      }
      const type = `${element.type ?? ''}`.toLowerCase();
      if (type === 'checkbox' || type === 'radio') return inForm && element.checked !== element.defaultChecked;
      if (type === 'file') return (element.files?.length ?? 0) > 0;
      return WORDS.test(type) && typed(element);
    };
    // (A list's own number, choice or box — a card's quantity — is the
    // list's; words typed in a row's note are a person's all the same.)
    const choice = element => element.tagName === 'SELECT' || /^(?:number|checkbox|radio)$/u.test(`${element.type ?? ''}`.toLowerCase());
    let looked = 0;
    for (const root of roots) {
      for (const element of root.querySelectorAll('input, textarea, select, [contenteditable]:not([contenteditable="false"])')) {
        if ((looked += 1) > 800 || unsent >= 3) break;
        if (facetControls.has(element) || !shown(element) || (choice(element) && (inRepeatedItem(element) || inList(element)))) continue;
        if (facetForms.has(formOfControl(element)) && element.tagName !== 'TEXTAREA' && !element.isContentEditable) continue;
        try { if (dirty(element)) unsent += 1; } catch { /* a control that cannot say is none */ }
      }
    }
    // Forms that post, sign in, pay or hold a person's details, with
    // something in them — a field typed in, a secret or a person's detail
    // filled — never the facets' own form, never a list's own (a card's "Add
    // to cart" with its quantity); a secret typed outside any form.
    // (Bounded apart from the look's own: a page with many forms is no less
    // complete a look.)
    const some = (selector, limit) => roots.flatMap(root => [...root.querySelectorAll(selector)]).slice(0, limit);
    for (const form of some('form', 120)) {
      if (guarded >= 3) break;
      if (facetForms.has(form) || inRepeatedItem(form) || inList(form)) continue;
      const fields = [...form.elements].filter(field => field.tagName !== 'BUTTON' && field.type !== 'hidden' && !field.disabled && shown(field));
      const posts = `${form.getAttribute('method') ?? ''}`.trim().toLowerCase() === 'post';
      if (!posts && !fields.some(sensitive)) continue;
      const holds = field => (field.type === 'file' ? (field.files?.length ?? 0) > 0
        : (field.tagName === 'TEXTAREA' || (field.tagName === 'INPUT' && WORDS.test(`${field.type ?? ''}`.toLowerCase())))
          && `${field.value ?? ''}`.trim() !== '' && (field.value !== field.defaultValue || sensitive(field)));
      if (fields.some(field => { try { return holds(field); } catch { return false; } })) guarded += 1;
    }
    for (const field of some('input', 400)) {
      if (guarded >= 3) break;
      if (!formOfControl(field) && shown(field) && `${field.value ?? ''}` !== '' && sensitive(field)) guarded += 1;
    }
  }
  // A finish-only witness is independent of checkbox state and never opens a
  // disclosure. Its deliberately narrow sources are a group's own zero header
  // or one complete, counted applied-filter list. Any incomplete read refuses it.
  const finishCandidates = withFinishWitnesses ? out.filter(entry => finishOptionCandidates.has(entry)
    && entry.options?.some(option => option.hidden === true)) : [];
  if (finishCandidates.length && complete && exhaustive && optionWindow === optionNodes && roots.length < 500 && !late()) {
    const pendingFinishWitnesses = [];
    const regions = all('[aria-label]', 2000).filter(node =>
      /^(?:applied|active) filters$/iu.test(norm(node.getAttribute('aria-label'))) && shown(node));
    let chipState = null, chipScope = null, chipsAmbiguous = regions.length > 1;
    if (regions.length === 1) {
      const region = regions[0];
      const headings = [...region.querySelectorAll('h1,h2,h3,h4,h5,h6,[role="heading"]')];
      const lists = [...region.querySelectorAll('ul,ol,[role="list"]')];
      const match = headings.length === 1 && shown(headings[0])
        ? norm(headings[0].textContent).match(/^(?:applied|active) filters\s*\((\d+)\)$/iu) : null;
      const items = lists.length === 1 ? [...lists[0].children] : [];
      const blockers = region.querySelectorAll('input,select,textarea,details,[aria-expanded],ul ul,ol ol,[role="list"] [role="list"]');
      const extraButtons = [...region.querySelectorAll('button,[role="button"],a[href]')]
        .filter(node => !node.closest('li,[role="listitem"]'));
      const parsed = [];
      // An empty list can have no measurable height. Its own and ancestors'
      // rendered styles still must establish that it is not a hidden list.
      const listRendered = lists.length === 1 && (() => {
        for (let node = lists[0]; node && node !== region; node = up(node)) {
          if (node.matches('[hidden],[inert],[aria-hidden="true"]')) return false;
          const style = getComputedStyle(node);
          if (style.display === 'none' || style.visibility !== 'visible' || style.contentVisibility === 'hidden'
            || Number(style.opacity) === 0) return false;
        }
        return lists[0].getClientRects().length > 0;
      })();
      let valid = !!match && lists.length === 1 && listRendered && items.length <= 100
        && Number(match[1]) === items.length && blockers.length === 0 && extraButtons.length === 0
        && [...region.children].every(node => node === headings[0] || node === lists[0])
        && !region.closest('form,dialog,[role="dialog"],[aria-modal="true"],[hidden],[inert],[aria-hidden="true"],article,li,[role="listitem"]')
        && !inRepeatedItem(region);
      for (const item of items) {
        if (late()) { valid = false; break; }
        const remove = [...item.querySelectorAll('button,[role="button"]')];
        const textNodes = [...item.children].filter(node => !node.matches('button,[role="button"]'));
        const text = textNodes.length === 1 ? norm(textNodes[0].textContent) : '';
        const parts = text.match(/^([^:]{1,80}):\s*([^:]{1,80})$/u);
        if (!item.matches('li,[role="listitem"]') || !shown(item) || !parts || remove.length !== 1
          || !shown(remove[0]) || disabledOf(remove[0]) || remove[0].matches(':disabled')
          || !shown(textNodes[0]) || norm(remove[0].getAttribute('aria-label')).toLowerCase() !== `remove ${text}`.toLowerCase()
          || item.querySelector('[hidden],[aria-hidden="true"]')) valid = false;
        if (parts) parsed.push({ facet: norm(parts[1]), label: norm(parts[2]) });
      }
      if (valid) { chipState = parsed; chipScope = region.closest('main,[role="main"]') ?? document.body; }
      else chipsAmbiguous = true;
    }
    const eq = (a, b) => norm(a).toLowerCase() === norm(b).toLowerCase();
    for (const entry of finishCandidates) {
      if (late()) break;
      const candidate = finishOptionCandidates.get(entry);
      if (!candidate || chipsAmbiguous || entry.item || entry.inDialog || entry.staged || entry.commitHeld
        || entry.more || entry.optionScan?.exhaustive === false || candidate.memberForm || candidate.submit || candidate.formSubmit
        || originalGroups.filter(other => eq(other.title, entry.title)).length !== 1) continue;
      const { group, usable, ownRoot } = candidate;
      if (chipState !== null && (ownRoot?.closest('main,[role="main"]') ?? document.body) !== chipScope) continue;
      // Absence of the legacy item marker is not positive page-filter scope.
      // A header/chip cannot promote controls inside an item to page state.
      if (!ownRoot || ownRoot.closest(ITEM) || group.titleElement.closest(ITEM)
        || usable.some(option => option.element.closest(ITEM))
        || ownRoot.closest('form,dialog,[role="dialog"],[aria-modal="true"],[hidden],[inert],[aria-hidden="true"]')
        || usable.length !== entry.options?.length || usable.length === 0 || usable.length > 150
        || group.searchBoxes.some(box => box.shown)) continue;
      let disclosure = candidate.expander, owner = null, panel = null;
      const details = usable[0].element.closest('details:not([open])');
      if (details && usable.every(option => holds(details, option.element))) {
        owner = details;
        disclosure = [...details.children].find(node => node.tagName === 'SUMMARY') ?? null;
        panel = details;
      } else {
        const buttons = [...ownRoot.querySelectorAll('button[aria-controls],[role="button"][aria-controls]')]
          .filter(node => /^show more(?:\s+.*)?$/iu.test(norm(node.textContent)) && node.getAttribute('aria-expanded') === 'false');
        if (buttons.length === 1) {
          disclosure = buttons[0];
          const id = disclosure.getAttribute('aria-controls');
          panel = id && !/\s/u.test(id) ? byId(disclosure, id) : null;
          owner = ownRoot;
          if (!panel || !holds(owner, panel) || !usable.every(option => holds(panel, option.element))) panel = null;
        }
      }
      if (!panel || !disclosure || !shown(disclosure) || disabledOf(disclosure) || disclosure.matches(':disabled')
        || disclosure.closest('[hidden],[inert],[aria-hidden="true"],form,dialog,[role="dialog"],[aria-modal="true"]')
        || !usable.some(option => !shown(seenAs(option.element)))) continue;
      // A hidden copy inside a closed details is not hidden by that details.
      // For a controlled partial list, admit only the direct hidden label
      // wrapping the retained control, with no independently hidden ancestor.
      if (usable.some(option => {
        if (late()) return true;
        const element = option.element;
        if (!(element.tagName === 'INPUT' && /^(?:checkbox|radio)$/u.test(element.type)
          || element.tagName === 'BUTTON' && /^(?:true|false)$/u.test(element.getAttribute('aria-pressed') ?? ''))) return true;
        for (let node = element; node && node !== panel; node = up(node)) {
          if (late()) return true;
          if (node.matches('[inert],[aria-hidden="true"]')) return true;
          if (node.hasAttribute('hidden') && (details || node.tagName !== 'LABEL' || !holds(node, option.element))) return true;
          const style = getComputedStyle(node);
          if (style.visibility !== 'visible' || style.contentVisibility === 'hidden' || Number(style.opacity) === 0
            || style.display === 'none' && !(node.hasAttribute('hidden') && !details && node.tagName === 'LABEL')) return true;
        }
        return false;
      })) continue;
      const proofOptions = usable.map(option => ({ nodeId: nodeId(option.element), label: option.label,
        enabled: !option.disabled && !disabledOf(option.element) && !option.element.matches(':disabled'), reachable: true }));
      if (proofOptions.some(option => !option.enabled) || new Set(proofOptions.map(option => option.label.toLowerCase())).size !== proofOptions.length
        || usable.some(option => sensitive(option.element))) continue;
      const headerText = norm(group.titleElement.textContent);
      const header = shown(group.titleElement) && (details ? group.titleElement === disclosure : holds(owner, group.titleElement))
        && (eq(headerText, `${entry.title} (0 selected)`) || eq(headerText, `${entry.title} (0 applied)`));
      const selectedLabels = chipState?.filter(chip => eq(chip.facet, entry.title)).map(chip =>
        proofOptions.find(option => eq(option.label, chip.label))?.label ?? chip.label) ?? [];
      if (!header && chipState === null) continue;
      if (new Set(selectedLabels.map(label => label.toLowerCase())).size !== selectedLabels.length
        || selectedLabels.some(label => !proofOptions.some(option => eq(option.label, label)))
        || header && selectedLabels.length > 0
        || usable.some(option => option.checked && (header || !selectedLabels.some(label => eq(label, option.label))))) continue;
      pendingFinishWitnesses.push([entry, { schema: 'apc-option-state-witness.v1', complete: true, groupTitle: entry.title,
        source: header ? 'header' : 'chips', ownerNodeId: nodeId(owner), disclosureNodeId: nodeId(disclosure),
        disclosureEnabled: true, formOwned: false, selectedLabels, options: proofOptions }]);
    }
    if (complete && !late()) for (const [entry, proof] of pendingFinishWitnesses) entry.finishOptionWitness = proof;
  }
  // The document's own start (a new document has a new one): whether an act
  // loaded a page or only rewrote this one.
  // Asked by refine at its end only (live, Coursera 16 Nov): each shown dialog named as asked, with its one close
  // button of its own (shown, enabled, sending no form, named close/dismiss); none lent by a nested dialog or the page.
  let namedDialogs;
  // (`true`: every shown dialog, named or not: what the call's first look saw, never to be closed by it.)
  if (options.namedDialogs === true || (Array.isArray(options.namedDialogs) && options.namedDialogs.length > 0)) {
    const every = options.namedDialogs === true;
    const asked = every ? [] : options.namedDialogs.filter(word => typeof word === 'string' && norm(word)).slice(0, 8).map(word => norm(word).toLowerCase());
    const DIALOGS = 'dialog, [role="dialog"], [role="alertdialog"], [aria-modal="true"]';
    namedDialogs = [];
    for (const dialog of all(DIALOGS, 100)) {
      if (late() || !shown(dialog)) continue;
      const words = norm(nameOf(dialog));
      if (every) { namedDialogs.push({ words: words.slice(0, 80), nodeId: nodeId(dialog) }); continue; }
      if (!words || !asked.includes(words.toLowerCase()) || sensitive(dialog) || holdsSecret(dialog)) continue;
      const closes = all('button, [role="button"]', 1_500).filter(button => button.closest(DIALOGS) === dialog
        && shown(button) && !button.closest('[hidden], [inert], [aria-hidden="true"]') && !disabledOf(button) && !button.matches(':disabled')
        && !ownerForm(button) && !button.hasAttribute('form')
        // (A link that goes somewhere is no close: it would navigate away.)
        && !(button.tagName === 'A' && button.hasAttribute('href') && !/^\s*(?:#|javascript:)/iu.test(button.getAttribute('href')))
        && /^(?:close|dismiss)(?:\s+(?:dialog|modal|panel|menu|filters?))?$/iu.test(norm(nameOf(button))));
      namedDialogs.push({ words, nodeId: nodeId(dialog), modal: dialog.getAttribute('aria-modal') === 'true' || dialog.tagName === 'DIALOG',
        ...(closes.length === 1 ? { closeAt: withPaths ? at(closes[0]) : null } : {}) });
    }
  }
  const facts = { schema: 'apc-facets-page.v1', url: location.href, docAt: Math.round(performance.timeOrigin),
    fieldPresence: { complete: nodeIds.fieldOverflow !== true, ids: [...fieldNodes.keys()] }, groups: out, ...(sort ? { sort } : {}),
    ...(namedDialogs ? { namedDialogs } : {}),
    chips: chipsOut, ...(withSwaps ? { removers, beside, removersWhole } : {}), ...(count ? { count } : {}), openers, commits, inventory, ...(facetButtons.length > 0 ? { facetButtons } : {}), complete,
    ...(unsent > 0 ? { unsent } : {}), ...(guarded > 0 ? { guarded } : {}), ms: Math.round(performance.now() - started) };
  inventory.complete = complete && exhaustive;
  spellingsOnto(facts); // (round 2, M2: every return carries them; round 3: the word breaks the page wrote; round 5: on each option)
  inventory.scan = { complete, exhaustive, scope: filterRoots.size ? 'local_regions' : 'page', regions: filterRoots.size };
  // STATED OPTION (finish reads only): the page's trail, for the finish's check that a stated condition is already shown by
  // the page's own name for itself ("Home > Shoes > Nike"). The breadcrumb's OWN list (its items' words, joined), never a
  // separator or a wrapper with no items; across the document and its open shadow roots. (Its main heading is the final-
  // finish census's one walk: finishControlInventory.heading.)
  if (withFinishWitnesses) {
    let trail = '';
    const TRAIL = 'nav[aria-label*="bread" i], [class*="breadcrumb" i], [itemtype*="BreadcrumbList" i]';
    for (const root of roots) {
      for (const element of root.querySelectorAll(TRAIL)) {
        if (trail || !shown(element)) continue;
        const items = [...element.querySelectorAll('li, a, [itemprop="itemListElement"]')].filter(item => shown(item))
          .filter(item => !item.querySelector('li, a, [itemprop="itemListElement"]')).map(item => norm(item.textContent)).filter(Boolean);
        if (items.length >= 2) trail = items.join(' > ').slice(0, 300);
      }
      if (trail) break;
    }
    facts.pageNames = { trail };
  }
  // Complete discovery first, then guard every structural form-send route.
  // Preserve the legacy route and evidence for admitted sends (including dialogs
  // and shared forms); fallback-only ownership/dialog/uniqueness rules stay below.
  for (const [entry, submit, prefix, form] of legacyFormTargets) {
    if (formSendAllowed(form, submit)) continue;
    if (prefix === 'commit') commits.splice(commits.indexOf(entry), 1);
    else {
      delete entry[`${prefix}At`];
      delete entry[`${prefix}Words`];
      delete entry[`${prefix}Disabled`];
      delete entry[`${prefix}Method`];
      delete entry[`${prefix}Elsewhere`];
    }
  }
  for (const [entry, members] of formApplyTargets) {
    const form = formApply(members);
    if (form.id) entry.formSubmitFallback = form;
  }
  // FACETS29: the page's own groups main's 48-group cap cut, read only now —
  // after every pass main makes over its own groups (titles, panels, staged
  // and commit flags, sends, chips, the inventory, node indexes) — so none of
  // them changes a field main computes. As many as the marked groups among
  // main's 48 (twelve at most), titled ones in page order, then untitled.
  const room = Math.min(12, markedIn);
  if (room > 0 && (titledRest.length > 0 || loneRest.length > 0) && !late()) {
    const made = readTitled(titledRest, true, room).sort(inPageOrder);
    for (const option of loneRest) {
      if (made.length >= room) break;
      if (pastHolders.has(option.element) || (loneCounts.get(option.label.toLowerCase()) ?? 0) >= 3 || inRepeatedItem(option.element)) continue;
      if (!shown(seenAs(option.element)) || !['checkbox', 'switch', 'button'].includes(option.kind) || option.label.length > 60) continue;
      if (resultItemOf(option.element) !== null) continue;
      made.push(loneEntryOf(option, false));
    }
    const said = new Set(out.map(duplicateSignature).filter(Boolean));
    for (const entry of made) {
      entry.path = [entry.title];
      const key = duplicateSignature(entry);
      if (key !== null && said.has(key)) continue;
      if (key !== null) said.add(key);
      entry.beyond = true;
      out.push(entry);
    }
  }
  if (withFinishWitnesses) {
    // FINISH PART 2: the controls of the page that no group, range or sort
    // above is made of, each with its kind and its words, for the finish
    // witness to decide whether ANY of them could be a way to apply a
    // condition (it never says "no way" past one). Its own clock: running out
    // makes this census incomplete, never the read itself.
    const known = new Set();
    for (const entry of out) {
      for (const option of entry.options ?? []) if (option.nodeId) known.add(option.nodeId);
      for (const field of Object.values(entry.range ?? {})) if (field.nodeId) known.add(field.nodeId);
      if (entry.select?.nodeId) known.add(entry.select.nodeId);
    }
    if (sort?.nodeId) known.add(sort.nodeId);
    for (const option of sort?.options ?? []) if (option.nodeId) known.add(option.nodeId);
    const emitted = new Set(out.map(entry => placeOf.get(entry)).filter(Boolean));
    // (A group's own part only: a root that holds the page, or a form around everything, is no group's own.)
    const ownRoots = [...groups.values()].filter(group => emitted.has(group.titleElement)).map(group => group.root)
      .filter(root => root && root.nodeType === 1 && !root.matches('html, body, main, form, [role="main"]') && root.querySelectorAll('*').length <= 400);
    if (sortPick?.element) ownRoots.push(sortPick.element);
    const ownParts = new Set([...groups.values()].filter(group => emitted.has(group.titleElement))
      .flatMap(group => [group.expander, group.opens, group.titleElement]).filter(Boolean));
    const censusLate = () => performance.now() - started > budgetMs;
    const ENTRY = 'input:not([type]),input[type="text"],input[type="search"],input[type="email"],input[type="tel"],input[type="url"],textarea,[contenteditable=""],[contenteditable="true"],[role="textbox"],[role="searchbox"]';
    // (task-place.mjs's own words for a place field, and for a field that is none.)
    const PLACE_BOX = /(?<![\p{L}])(?:where|location|locations|city|town|zip|zipcode|postal|postcode|near|nearby|neighbou?rhood|area|address|destination|geo|place|region|locality|suburb)(?![\p{L}])/iu;
    const NOT_PLACE_BOX = /(?<![\p{L}])(?:e-?mail|phone|password|username|user name|first name|last name|full name|coupon|promo|card|keywords?|what)(?![\p{L}])/iu;
    const CHOICE = 'input[type="checkbox"],input[type="radio"],[role="checkbox"],[role="radio"],[role="switch"],[role="option"],[role="menuitemcheckbox"],[role="menuitemradio"],[role="tab"]';
    const seen = new Set(), controls = [];
    let censusComplete = true;
    for (const element of finishControls) {
      if (censusLate()) { censusComplete = false; break; }
      if (element.nodeType !== 1 || element.matches('input[type="hidden"]') || known.has(nodeId(element)) || ownParts.has(element)
        || optionHolders.has(element) || ownRoots.some(root => holds(root, element))) continue;
      const tag = element.localName;
      // A result's own controls (its link, its "add", its size) are the result's, never a way to filter the page.
      const card = element.closest('li, article, [role="listitem"], [role="article"]');
      if (card?.parentElement && [...card.parentElement.children].filter(peer => peer.tagName === card.tagName).length >= 3
        && (card.querySelector('img, picture, h2, h3, h4, [role="heading"]') !== null || norm(card.textContent).length > 120)) continue;
      const box = element.getBoundingClientRect();
      let kind;
      if (['iframe', 'object', 'embed'].includes(tag)) {
        if (!shown(element) || box.width < 120 || box.height < 60) continue;
        kind = 'frame';
      } else if (tag.includes('-') && !element.shadowRoot && element.firstElementChild === null) {
        // A custom element with no open root and nothing inside: what it draws is not readable here.
        if (!shown(element) || box.width < 40 || box.height < 20) continue;
        kind = 'opaque';
      } else if (tag.includes('-') && !element.matches(finishAffordance)) continue;
      else {
        if (!shown(element)) continue;
        const popup = !['', 'false'].includes(`${element.getAttribute('aria-haspopup') ?? ''}`.toLowerCase())
          || element.getAttribute('aria-expanded') === 'false' || element.matches('[role="combobox"]')
          || (tag === 'summary' && element.parentElement?.localName === 'details' && !element.parentElement.open);
        // (A typed box that suggests as it is typed in, a combobox input, is a box: what it holds is read below.)
        const typed = element.matches(ENTRY) || element.matches('input[role="combobox"]:not([type]),input[role="combobox"][type="text"],input[role="combobox"][type="search"]');
        kind = tag === 'select' ? 'select' : typed ? (element.matches('input[type="search"],[role="searchbox"]') || element.closest('[role="search"], search') !== null
          || /search/iu.test(`${element.getAttribute('name') ?? ''} ${norm(element.getAttribute('placeholder'))} ${norm(element.getAttribute('aria-label'))}`) ? 'search' : 'entry')
          : popup ? 'popup'
            : element.matches('input[type="number"],input[type="range"],[role="spinbutton"],[role="slider"]') ? 'number'
              : element.matches('input[type="date"],input[type="datetime-local"],input[type="month"],input[type="week"],input[type="time"]') ? 'date'
                : element.matches(CHOICE) ? 'choice' : 'plain';
      }
      let words = norm(`${nameOf(element)} ${element.getAttribute('placeholder') ?? ''}`);
      // D2 (ii): a box that takes a place (its name, label or hint says so), and what it and a search box hold now.
      let held = null;
      if ((kind === 'entry' || kind === 'search') && ['input', 'textarea'].includes(tag) && element.type !== 'password' && !sensitive(element)) {
        const own = `${words} ${element.getAttribute('name') ?? ''} ${element.id ?? ''}`.replace(/([\p{Ll}])(\p{Lu})/gu, '$1 $2').replace(/[_\-[\].]+/gu, ' ');
        const place = PLACE_BOX.test(own) && !NOT_PLACE_BOX.test(own);
        if (place || kind === 'search') held = { ...(place ? { place: true } : {}), label: norm(nameOf(element) || element.getAttribute('placeholder') || '').slice(0, 80),
          value: norm(element.value).slice(0, 120) };
      }
      if (kind === 'select') words = norm(`${words} ${[...element.options].slice(0, 40).map(option => option.textContent).join(' ')}`);
      if (tag === 'a') {
        try { const href = new URL(element.href, location.href); words = norm(`${words} ${decodeURIComponent(`${href.pathname} ${href.search}`).replace(/[^\p{L}\p{N}]+/gu, ' ')}`); }
        catch { /* the words alone */ }
      }
      const item = { kind, words: words.toLowerCase().slice(0, 160), ...(inLandmark(element) ? { edge: true } : {}), ...(held ?? {}) };
      const key = `${item.kind}|${item.edge === true}|${item.words}|${item.value ?? ''}`;
      if (seen.has(key)) continue;
      if (controls.length >= 600) { censusComplete = false; break; }
      seen.add(key); controls.push(item);
    }
    // What the page says it is showing (its title, its main headings, its current
    // items, its trail): a condition named there may be shown applied already.
    const said = [document.title];
    for (const root of roots) {
      // (Not `all`: its caps mark the read itself incomplete.)
      for (const element of root.querySelectorAll('h1, [aria-current]:not([aria-current="false"]), nav[aria-label*="bread" i], [class*="breadcrumb" i]')) {
        if (said.length > 40) break;
        if (censusLate()) { censusComplete = false; break; }
        if (shown(element)) said.push(element.textContent);
      }
    }
    // B: whether the page shows a sort control at all, also one no group or sort above is made of: a short "Sort" /
    // "Sort by" / "Order by" label, or a link (shown or in a closed menu) whose address sets a sort parameter.
    let sortSeen = false;
    const SORT_LABEL = /^\s*(?:sort(?:ed)?(?:\s+by)?|order\s+by)\s*:?\s*$|^\s*sort(?:\s+by)?\s*:/iu;
    const SORT_KEY = /^(?:sort|sortby|sort_by|sort-by|sortorder|sort_order|orderby|order_by|order|srule|s)$/iu;
    for (const root of roots) {
      if (sortSeen) break;
      for (const element of root.querySelectorAll('a[href], label, span, div, li, dt, p, button, h2, h3, h4, strong, b')) {
        if (censusLate()) { censusComplete = false; break; }
        if (element.localName === 'a') {
          try { if ([...new URL(element.href, location.href).searchParams.keys()].some(key => SORT_KEY.test(key))) { sortSeen = true; break; } } catch { /* no address */ }
        }
        const own = [...element.childNodes].filter(node => node.nodeType === 3).map(node => node.textContent).join(' ');
        if (own.length <= 40 && SORT_LABEL.test(own) && shown(element)) { sortSeen = true; break; }
      }
    }
    // A: the document's own title and its first shown main heading, for the witness's error-page test.
    let heading = '';
    for (const root of roots) {
      for (const element of root.querySelectorAll('h1')) if (!heading && shown(element)) heading = norm(element.textContent).slice(0, 200);
      if (heading) break;
    }
    facts.finishControlInventory = { schema: 'apc-finish-control-inventory.v2',
      complete: censusComplete && complete && exhaustive && directionNodesComplete, controls, ...(sortSeen ? { sortSeen: true } : {}),
      title: norm(document.title).slice(0, 200), heading,
      shownWords: norm(said.join(' ')).toLowerCase().slice(0, 2_000) };
  }
  // After send/commit discovery. The observation can name an exclusive
  // bound but never adds to filterContext or changes an act's group set.
  if (thresholds.length) try {
    const observed = out.slice();
    const fields = document.querySelectorAll('input, select, textarea, button, object');
    const selected = out.filter(g => g.kind === 'select');
    // Restrict new evidence to plain visible labels. Layout alone does
    // not exclude transparent words or a transparent containing element.
    const visible = node => {
      if (!shown(node) || tiny(node)) return false;
      for (let part = node; part; part = up(part)) {
        const style = getComputedStyle(part);
        if (Number(style.opacity) === 0 || part.getAttribute('aria-hidden') === 'true' || style.contentVisibility === 'hidden'
          || [style.filter, style.maskImage, style.clipPath].some(value => value && value !== 'none')
          || (style.clip && style.clip !== 'auto') || style.fontSize === '0px'
          || /^(?:transparent|rgba\([^)]*,\s*0\))$/iu.test(style.color)) return false;
      }
      return true;
    };
    const labelled = (field, text) => {
      const label = field.labels?.length === 1 ? field.labels[0] : null;
      return field.id && field.name.trim() && field.name.length <= 80 && label?.getAttribute('for') === field.id
        && label.control === field && !label.firstElementChild && visible(label) && visible(field)
        && !holdsSecret(label) && norm(label.textContent) === text && wordsOf(label, { rendered: true }) === text;
    };
    for (const { element, title, own, standalone } of thresholds) {
      const form = element.form;
      // The group's title may be a heading. Only the control owns a form.
      const companions = selected.filter(g => nativeSelect.get(g)?.form === form);
      if (!standalone || companions.length !== 1 || !form.elements || form.elements.length > 128) continue;
      const [companion] = companions, select = nativeSelect.get(companion);
      if (select.multiple) continue;
      const duplicate = thresholds.some(other => other.element !== element && other.title.toLowerCase() === title.toLowerCase());
      // Reuse an existing max slot without registering any new actuator
      // identity. In particular an ambiguous or hidden label leaves it alone.
      const id = nodeIds.nodes.has(element) ? nodeId(element) : null;
      const prior = id && out.find(g => g.range?.min?.nodeId === id || g.range?.max?.nodeId === id);
      if (!labelled(element, own) || prior?.range.min || element.getRootNode() !== document || !complete || !exhaustive
        || fields.length > 4000 || (!prior && observed.length >= 48)
        || performance.now() - started >= budgetMs || form !== element.closest('form')
        || form.getAttribute('method')?.toLowerCase() !== 'get' || form.hasAttribute('target') || document.querySelector('base[target]')
        || nonFilterAction(title) || duplicate
        || observed.some(g => g.title.toLowerCase() === title.toLowerCase())) continue;
      // With wrappers around the fields, panelOf can identify the GET form
      // itself as a staged panel. Its state alone is still not evidence.
      if (select.tagName !== 'SELECT' || select.options.length < 2 || select.options.length > 120
        || panels.some(panel => panel !== form && holds(panel, select)) || companion.inDialog || companion.collapsed || companion.formRisk || companion.item
        || select.name === element.name) continue;
      const controls = [...fields].filter(c => c.form === form);
      const submit = controls.find(structuralSubmit);
      // Other data fields may prevent attribution of one key without
      // contradicting the other. Never ignore an extra bound or submitter.
      const pair = [element, select, submit];
      if (!submit || submit.type !== 'submit' || form.elements.length !== controls.length
        || pair.some(c => !controls.includes(c) || !form.contains(c) || !shown(c) || unavailableAt(c))
        || controls.some(c => !pair.includes(c) && (c.tagName !== 'INPUT' || !['text', 'hidden'].includes(c.type)
          || nonFilterAction(c.name) || nonFilterAction(c.value)))
        || submit.name || ['formaction', 'formmethod', 'formtarget', 'formenctype', 'formnovalidate'].some(key => submit.hasAttribute(key))
        || !/^(?:apply(?: filters?)?|filter(?: results)?|refine)$/iu.test(nameOf(submit))
        || controls.some(c => secret.protectedField(c)
          || /(?:^|[^\p{L}])(?:pin|otp|totp|password|passcode|pwd|token|secret|cvv|cvc|ssn|card|iban)(?:$|[^\p{L}])/iu
            .test(actionWords(`${c.name} ${c.id} ${nameOf(c)} ${c.getAttribute('placeholder') ?? ''}`)))) continue;
      if (!labelled(select, companion.title) || !filterMetadata(form, submit, controls)) continue;
      let action;
      try {
        action = new URL(form.getAttribute('action') || location.href, document.baseURI || location.href);
        const path = decodeURIComponent(action.pathname);
        if (action.username || action.password || action.search || action.hash || /[%\\]/u.test(path) || nonFilterAction(path)) continue;
      } catch { continue; }
      // The current query must be attributable to this control alone. An
      // external or hidden sender (including a direction key) also competes.
      const queryMatches = (field, value) => {
        if (!here || action.pathname !== here.pathname || !value || !companion.formHere || here.username || here.password) return false;
        const values = here.searchParams.getAll(field.name);
        return values.length === 1 && values[0] === value && ![...fields].some(c => c !== field
          && (c.name === field.name || c.getAttribute('dirname') === field.name));
      };
      const choices = [...select.options], chosen = choices.filter(o => o.selected);
      // Native option labels override textContent. Do not attest a clipped,
      // hidden or alternate spelling using the legacy planner's text alone.
      const readable = chosen.length === 1 && !unavailableAt(chosen[0])
        && !chosen[0].hasAttribute('label') && !chosen[0].firstElementChild && !chosen[0].hidden
        && !/\p{Cf}/u.test(chosen[0].textContent) && norm(chosen[0].textContent).length <= 80;
      const queryObserved = readable && chosen[0].value.length <= 80
        && choices.filter(o => o.value === chosen[0].value).length === 1 && queryMatches(select, chosen[0].value);
      observed[out.indexOf(companion)] = { ...companion, thresholdForm: true, ...(readable ? {} : { unreadableChoice: true }),
        ...(queryObserved ? { queryObserved: true } : here?.searchParams.has(select.name) ? { disputedQuery: true } : {}) };
      const value = element.value.length <= 40 && /^-?\d+(?:\.\d+)?$/u.test(element.value) ? element.value : '';
      const observation = { title, kind: 'range', shown: true, ...formOf(form), thresholdForm: true,
        range: { max: { at: inspectCutoffs && withPaths ? at(element) : null, label: own, exclusive: true, value, name: element.name } },
        ...(queryMatches(element, value) ? { queryObserved: true } : {}) };
      if (prior) observed[out.indexOf(prior)] = observation;
      else observed.push(observation);
    }
    // Send just the changed slots beside refine's untouched base groups.
    // A public facet read, in contrast, shows the observed groups directly.
    if (options.observeThresholds) {
      const changes = observed.flatMap((group, i) => group === out[i] ? [] : [[i, group]]);
      if (changes.length) facts.thresholds = changes;
    } else facts.groups = observed;
  } catch { /* Optional DOM metadata (including shadowed form properties) cannot invalidate a base scan. */ }
  // Build the control-only projection after base's facts are complete. The
  // initial refine read carries both; a miss reuses the untouched base facts.
  // No second scanner/document read or private metadata enters its verification.
  if (withHeld && !withPaths) {
    let heldSort = sort;
    if (sortPick?.kind !== 'select') {
      const pickers = [];
      for (const { element, candidate } of heldMenus) {
        if (late()) break;
        const role = element.getAttribute('role');
        if (element.matches('input, select, textarea, [contenteditable], [aria-checked], [aria-selected], [aria-pressed]')
          || !(element.tagName === 'BUTTON' && (!role || role === 'button') || role === 'button' || role === 'combobox')
          || !(element.getAttribute('aria-haspopup') === 'listbox' || role === 'combobox' && !element.hasAttribute('aria-haspopup'))
          || element.getAttribute('aria-expanded') !== 'false' || heldInForm(element)
          || element.hasAttribute('aria-controls') || element.hasAttribute('aria-owns')
          || inLandmark(element)) continue;
        const words = renderedPickerWords(element);
        if (!words || !SORT_ORDER_WHOLE.test(words) || DIRECTION_ONLY.test(words)) continue;
        // A populated or unread sibling menu is never certified by button words.
        const list = candidate?.list ?? element.nextElementSibling;
        if ((candidate?.options.length ?? 0) > 0 || list && (list.children.length > 0 || norm(list.textContent))) continue;
        // When base has no sorter (e.g. a closed picker with only its current
        // value), conservatively reject any nearby direction cue; do not parse it.
        let holder = element;
        for (let depth = 0; depth < 3 && holder?.parentElement; depth += 1) holder = holder.parentElement;
        const directions = [...holder.querySelectorAll('button, a[href], [role="button"], [role="switch"], [aria-sort], summary, span, div, li')];
        if (directions.length > 800 || directions.some(node => node.hasAttribute('aria-sort')
          || /\b(?:ascending|descending)\b|\bsort\s+direction\b|^(?:asc|desc)$/iu.test(nameOf(node)))) continue;
        pickers.push({ element, words });
      }
      // Any competing base sorter or picker makes ownership uncertain.
      if (pickers.length === 1 && sortCandidates.every(candidate => candidate.element === pickers[0].element)) {
        const { element, words } = pickers[0];
        options?.paintTarget?.(element, -1);
        heldSort = { ...(sort ?? {}), kind: 'menu', label: words, current: words, options: [],
          shown: true, picker: true, expanded: false, identityComplete: true, currentComplete: true,
          disabled: disabledOf(element), staged: inPanel(element),
          commitHeld: commitHolders.some(holder => holds(holder, element)),
          inDialog: Boolean(element.closest('[role="dialog"], dialog, [aria-modal="true"]')) };
      }
    }
    const heldFacts = { ...facts, groups: out, ...(heldSort ? { sort: heldSort } : {}),
      complete: facts.complete && complete, ms: Math.round(performance.now() - started) };
    if (options?.internal === true) return heldFacts;
    facts.alreadyHeld = heldFacts;
  }
  if (lookStamp) facts.lookStamp = lookStamp;
  if (!withPaths) return facts;
  // Invocation-local captures travel back through the isolated scan, never the
  // page world or DOM attributes. Node tokens distinguish a connected owner
  // from a replacement; structural recovery requires one exact field set.
  const formShape = form => {
    const fields = [...form.getRootNode().querySelectorAll('input, button, select, textarea')]
      .filter(element => ownerForm(element) === form);
    if (fields.length > 4000 || late()) return null;
    try { return JSON.stringify([new URL(form.getAttribute('action') || location.href, document.baseURI || location.href).href,
      (form.getAttribute('method') || 'get').toLowerCase(),
      fields.map(element => [element.tagName, element.type, element.name]).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))]); }
    catch { return null; }
  };
  const captureForms = roots.flatMap(root => [...root.querySelectorAll('form')]);
  const knownForms = captureForms.length <= 120 ? captureForms.map(nodeId) : null;
  const captures = {};
  for (const group of out) for (const option of group.options ?? []) {
    const index = option.targetAt ?? option.at;
    const element = elements[index];
    const control = element?.tagName === 'LABEL' ? element.control : element;
    const owner = ownerForm(control);
    if (!owner || !knownForms) continue;
    const admitted = formApply([control]);
    const submit = elements[admitted.at];
    if (!admitted.id || !submit) continue;
    const shape = formShape(owner);
    if (shape) captures[index] = { ...admitted, submitId: nodeId(submit), controlId: nodeId(control), shape, knownForms, docAt: facts.docAt };
  }
  let recoveredForm = null;
  const captured = options?.capturedForm;
  if (captured?.id && captured.docAt === facts.docAt) {
    const forms = roots.flatMap(root => [...root.querySelectorAll('form')]);
    if (forms.length <= 120 && !late()) {
      const original = forms.find(form => nodeId(form) === captured.id);
      const controls = roots.flatMap(root => [...root.querySelectorAll('input, button')]);
      const liveSubmit = controls.find(element => nodeId(element) === captured.submitId);
      const controlIds = captured.controlIds ?? [captured.controlId];
      const liveControls = controls.filter(element => controlIds.includes(nodeId(element)));
      // A still-connected send may never migrate to another owner. If either
      // node is gone, only an unambiguous structural replacement is admissible.
      const matches = original && liveSubmit ? [original] : forms.filter(form => formShape(form) === captured.shape
        && (form === original || !captured.knownForms?.includes(nodeId(form))));
      const owner = matches.length === 1 ? matches[0] : null;
      if (owner && (!liveSubmit || ownerForm(liveSubmit) === owner) && liveControls.every(control => ownerForm(control) === owner)) {
        const admitted = formApply([], owner);
        if (admitted.id && (!liveSubmit || elements[admitted.at] === liveSubmit)) recoveredForm = admitted;
      }
    }
  }

  // Where each element a look named is: its tag and its place among its
  // parent's children of that tag, from the document's root down (a child
  // of an open shadow root is its host's child, as a driver's selector
  // engine reads it); and what it is (a fingerprint an act checks it by).
  const pathMemo = new Map();
  const placeMemo = new Map();
  const placeIn = element => {
    const container = element.parentNode;
    let table = placeMemo.get(container);
    if (!table) {
      table = new Map();
      const counts = new Map();
      for (const child of container.children) {
        const n = (counts.get(child.localName) ?? 0) + 1;
        counts.set(child.localName, n);
        table.set(child, n);
      }
      placeMemo.set(container, table);
    }
    return table.get(element) ?? 1;
  };
  const pathOf = element => {
    const known = pathMemo.get(element);
    if (known !== undefined) return known;
    const container = element.parentNode;
    const tag = CSS.escape(element.localName);
    const path = !container || container.nodeType === Node.DOCUMENT_NODE ? tag
      : `${pathOf(container instanceof ShadowRoot ? container.host : container)} > ${tag}:nth-of-type(${placeIn(element)})`;
    pathMemo.set(element, path);
    return path;
  };
  // A retained node can be recovered only through the semantic criterion
  // that selected it.  This compact identity is public control metadata,
  // never a page-world object or a structural ordinal.
  const roleOf = element => {
    try {
      const ariaRole = globalThis.__apcAriaEngine?.roleUtils?.getAriaRole?.(element);
      if (typeof ariaRole === 'string' && ariaRole) return ariaRole;
    } catch { /* the DOM fallback below is bounded and sufficient */ }
    const explicit = norm(element.getAttribute?.('role'));
    if (explicit) return explicit;
    if (element.tagName === 'A' && element.hasAttribute('href')) return 'link';
    if (element.tagName === 'BUTTON') return 'button';
    if (element.tagName === 'SELECT') return 'combobox';
    if (element.tagName === 'TEXTAREA') return 'textbox';
    if (element.tagName === 'INPUT') {
      const type = `${element.type ?? 'text'}`.toLowerCase();
      if (type === 'checkbox' || type === 'radio' || type === 'range') return type;
      return 'textbox';
    }
    return element.localName;
  };
  const accessibleNameOf = element => {
    try {
      const value = globalThis.__apcAriaEngine?.roleUtils?.getElementAccessibleName?.(element, false);
      const name = typeof value === 'string' ? value : value?.text;
      if (typeof name === 'string' && name.trim()) return norm(name);
    } catch { /* use the scan's existing, scrubbed label reader */ }
    return nameOf(element);
  };
  const scopes = new Map();
  const mark = (index, scope) => { if (Number.isSafeInteger(index) && !scopes.has(index)) scopes.set(index, scope); };
  for (const group of facts.groups) {
    const title = norm(group.title);
    for (const option of group.options ?? []) {
      const scope = `${title}\u0000${norm(option.label)}`;
      mark(option.at, scope);
      mark(option.targetAt, scope);
    }
    for (const side of Object.values(group.range ?? {})) mark(side?.at, `${title}\u0000range`);
    for (const handle of group.slider ?? []) { mark(handle.at, `${title}\u0000slider`); mark(handle.valueAt, `${title}\u0000slider`); }
    mark(group.select?.at, `${title}\u0000select`);
    mark(group.expanderAt, `${title}\u0000expander`);
    mark(group.moreAt, `${title}\u0000more`);
    mark(group.searchAt, `${title}\u0000search`);
    mark(group.submitAt, `${title}\u0000submit`);
  }
  mark(facts.sort?.at, 'sort\u0000control');
  for (const option of facts.sort?.options ?? []) mark(option.at, `sort\u0000${norm(option.label)}`);
  for (const commit of facts.commits ?? []) mark(commit.at, `commit\u0000${norm(commit.words)}`);
  const sends = Object.fromEntries(elements.map((element, index) => [index,
    structuralSubmit(element) ? nodeId(ownerForm(element)) : null]).filter(([, id]) => id));
  const sendDialogs = Object.fromEntries(Object.keys(sends).map(index => [index, nodeId(
    ownerForm(elements[index])?.closest('[role="dialog"], dialog, [aria-modal="true"]')
      ?? elements[index].closest('[role="dialog"], dialog, [aria-modal="true"]'))]));
  spellingsOnto(facts); // (and any the later reads added)
  return { facts, captures, recoveredForm, sends, sendDialogs, paths: elements.map(element => { try { return pathOf(element); } catch { return null; } }),
    sigs: elements.map(element => fingerprintOf(element)),
    ...(holdElements ? { elements, identities: elements.map((element, index) => ({ name: accessibleNameOf(element), role: roleOf(element),
      scope: scopes.get(index) ?? null })) } : {}) };

  // The element a click on an option lands on: the box itself when a person
  // can press it, else its label (a styled box laid over a hidden input).
  // Where a person presses an option: the box itself when it is on top at
  // its own centre (not under the label's drawn box, as themes lay an
  // svg over a native input), else its label, else its row.
  function clickTargetOf(input) {
    const label = [...(input.labels ?? [])].find(node => shown(node)) ?? input.closest('label');
    if (shown(input) && !tiny(input)) {
      const box = input.getBoundingClientRect();
      const top = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      if (top === input || top === null) return input;
    }
    if (label && shown(label)) return label;
    // Its own row: an item that holds this control alone — never a block
    // that holds others (a hidden option has no visible stand-in).
    const row = input.closest('li, [role="listitem"]') ?? input.parentElement;
    return row && shown(row) && row.querySelectorAll('input, select, textarea, button, a[href]').length <= 1 ? row : input;
  }
}

// What an element is, as an act checks it before pressing it: its tag, its
// type, name, id, value and href attributes, its ARIA name and its first
// words — hashed, so no words travel with it. Shared by the look and the
// check (both page functions carry this one source).
function facetFingerprint(element) {
  const text = [element.localName, element.getAttribute('type') ?? '', element.getAttribute('name') ?? '', element.id ?? '',
    element.getAttribute('value') ?? '', element.getAttribute('aria-label') ?? '', element.getAttribute('href') ?? '',
    `${element.textContent ?? ''}`.replace(/\s+/gu, ' ').trim().slice(0, 80)].join('\u0001');
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16);
}
const withFingerprint = fn => new Function(`return (${`${fn}`.replace(/function ([A-Za-z0-9_]+)Source\(/u, 'function $1(')
  .replace('__APC_FACET_FINGERPRINT__', () => `(${facetFingerprint})`)});`)();

export const facetsInDocument = withFingerprint(pageFunctionOfText(`${composeSecretPageFunction(facetsInDocumentSource).toString()
  .replace('__APC_FACET_BUTTON_NAME__', () => `(${facetButtonName})`)}`));
const submitAdmissionInDocument = new Function(`return (node, admission) => (${facetsInDocument.toString()})({
  paths: true, finalSubmit: node, finalAdmission: admission
});`)();

// One isolated-world listener belongs to one admitted pointer press. The
// event re-enters the serialized scanner, so every admission read (including
// visibility, labels and sensitive fields) is fresh rather than scan-cached.
const submissionGuardInDocument = new Function(`return options => {
  const guards = globalThis.__apcFacetSubmissionGuards ??= { next: 0, entries: new Map() };
  if (options.checkSubmission) {
    const entry = guards.entries.get(options.checkSubmission);
    return Boolean(entry && !entry.observed);
  }
  if (options.finishSubmission) {
    const entry = guards.entries.get(options.finishSubmission);
    if (!entry) return { blocked: true, expired: true };
    entry.cleanup();
    return { blocked: entry.blocked, observed: entry.observed };
  }
  const scan = (${facetsInDocument.toString()});
  const snapshot = scan({ ...options, submissionSnapshot: true });
  if (!snapshot || typeof snapshot.state !== 'string') return null;
  const submit = options.finalSubmit ?? document.querySelector(options.finalSubmitPath);
  const form = submit?.form;
  const boundary = form?.getRootNode();
  if (!form || typeof boundary?.addEventListener !== 'function') return null;
  const id = String(++guards.next);
  let timer;
  const entry = { blocked: false, observed: false, cleanup: () => {
    boundary.removeEventListener('submit', onSubmit, true);
    clearTimeout(timer);
    guards.entries.delete(id);
  } };
  const onSubmit = event => {
    // Synthetic dispatch cannot submit a form or consume this native guard.
    // Scope the root listener to this form or its held submitter, including
    // a submitter a release handler has reassigned to another form.
    if (!event.isTrusted || (event.target !== form && event.submitter !== submit)) return;
    entry.observed = true;
    try {
      const actual = event.submitter === submit && scan({ ...options,
        finalSubmit: event.submitter, submissionSnapshot: true });
      entry.blocked = !actual || actual.state !== snapshot.state;
    } catch { entry.blocked = true; }
    finally {
      if (entry.blocked) event.preventDefault();
      boundary.removeEventListener('submit', onSubmit, true);
      // Keep only the one-event receipt until the host finishes the press;
      // a slow page submit handler must not erase an observed decision.
      clearTimeout(timer);
      timer = setTimeout(entry.cleanup, 30000);
    }
  };
  guards.entries.set(id, entry);
  boundary.addEventListener('submit', onSubmit, { capture: true });
  timer = setTimeout(entry.cleanup, 2000);
  return { id, form: snapshot.form, controlIds: snapshot.controlIds, document: performance.timeOrigin };
};`)();
const submissionGuardForNode = new Function(`return (node, options) => (${submissionGuardInDocument.toString()})({ ...options, finalSubmit: node });`)();

/**
 * The page side of an act's check: the element at a look's path (open
 * shadow roots crossed as their hosts' children, as the driver's selector
 * engine reads it) — found once and only once, still the element the look
 * named (its fingerprint), whether a person sees it, whether it holds the
 * focus, whether it is in a dialog; with `what: 'value'` its value and
 * limits (a box's, or an ARIA slider's). Read in the isolated world.
 */
function targetInDocumentSource({ path = null, sig = null, what = null } = {}) {
  const fingerprintOf = __APC_FACET_FINGERPRINT__;
  const steps = typeof path === 'string' && path.length > 0 && path.length < 16_000 ? path.split(' > ') : [];
  if (steps.length === 0) return { found: false, count: 0 };
  const parse = step => {
    const match = /^(.*?)(?::nth-of-type\((\d+)\))?$/u.exec(step);
    return { tag: match[1], n: match[2] ? Number(match[2]) : 1 };
  };
  const nth = (list, tag, n) => {
    let seen = 0;
    for (const child of list) if (CSS.escape(child.localName) === tag && (seen += 1) === n) return child;
    return null;
  };
  const root = document.documentElement;
  let matches = root && CSS.escape(root.localName) === parse(steps[0]).tag ? [root] : [];
  for (const step of steps.slice(1)) {
    const { tag, n } = parse(step);
    const next = [];
    for (const parent of matches) {
      const light = nth(parent.children, tag, n);
      if (light) next.push(light);
      const inner = parent.shadowRoot ? nth(parent.shadowRoot.children, tag, n) : null;
      if (inner) next.push(inner);
    }
    matches = next;
    if (matches.length === 0) break;
  }
  if (matches.length !== 1) return { found: matches.length > 0, count: matches.length };
  const element = matches[0];
  const rect = element.getBoundingClientRect();
  const style = getComputedStyle(element);
  const shown = rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none'
    && (typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true }));
  let active = document.activeElement;
  for (let depth = 0; active?.shadowRoot?.activeElement && depth < 20; depth += 1) active = active.shadowRoot.activeElement;
  const out = { found: true, count: 1, same: sig === null || fingerprintOf(element) === sig, shown, focused: active === element,
    inDialog: element.closest('[role="dialog"], dialog, [aria-modal="true"]') !== null };
  if (what === 'value') {
    const number = value => Number.parseFloat(`${value ?? ''}`.replace(/,/gu, ''));
    const field = ['INPUT', 'SELECT', 'TEXTAREA'].includes(element.tagName);
    const value = field ? (element.type === 'password' ? null : `${element.value ?? ''}`) : element.getAttribute('aria-valuenow');
    out.value = value === null ? null : `${value}`.slice(0, 80);
    out.number = number(value);
    out.min = number(field ? element.getAttribute('min') : element.getAttribute('aria-valuemin'));
    out.max = number(field ? element.getAttribute('max') : element.getAttribute('aria-valuemax'));
  }
  return out;
}

export const targetInDocument = withFingerprint(targetInDocumentSource);

// ---------------------------------------------------------------------------
// Mapping: pure functions, no page. What a criterion names, which group it
// is, which option or bound it asks for. Unit-tested on their own.

const STOP_WORDS = new Set(['by', 'the', 'a', 'an', 'of', 'for', 'filter', 'filters', 'shop', 'refine', 'narrow', 'select', 'choose',
  'your', 'any', 'all', 'show', 'only', 'with', 'in', 'on', 'and', 'or']);
// A word as matching reads it: plurals folded ("features" is "feature",
// "categories" is "category"), never a word that ends so by nature.
const singular = word => (word.length > 4 && word.endsWith('ies') ? `${word.slice(0, -3)}y`
  : word.length > 4 && /(?:sses|shes|ches|xes)$/u.test(word) ? word.slice(0, -2)
    : word.length > 3 && word.endsWith('s') && !/(?:ss|us|is|os)$/u.test(word) ? word.slice(0, -1) : word);

/** The words of a name or a label as matching reads them. */
export function facetWords(text, { keepStop = false } = {}) {
  // A number is one word, its decimals and groups with it ("10.5", "1,200"):
  // "10" is no word of "10.5". ONE NAME FORM (0.10.5, main 19 Nov point 3): read in the one text form (format
  // characters out, every space a space; no hint split off) after NFKC, whichever side it is.
  return (controlName(`${text ?? ''}`.normalize('NFKC')).text.toLowerCase().replace(/&/gu, ' and ').replace(/['’]/gu, '')
    .match(/\d+(?:[.,]\d+)*|\p{L}+|\p{N}+/gu) ?? []).filter(word => keepStop || !STOP_WORDS.has(word)).map(singular);
}

// Names a person uses for one facet, whatever the page calls it. Generic —
// the words of a class of filter, never a site's.
const FACET_SYNONYMS = [
  ['price', 'cost', 'amount', 'budget', 'msrp', 'pricing', 'fare', 'rent'],
  ['mileage', 'mile', 'odometer', 'km', 'kilometer', 'kilometre'],
  ['make', 'brand', 'manufacturer', 'maker', 'vendor', 'designer'],
  ['model'],
  ['year', 'model year'],
  ['rating', 'star', 'review', 'customer review', 'customer rating', 'score'],
  ['color', 'colour', 'shade'],
  ['size'],
  ['condition', 'stock type', 'new or used'],
  ['category', 'department', 'product type', 'genre', 'collection'],
  ['location', 'distance', 'radius', 'zip', 'zip code', 'postal code', 'near', 'area'],
  ['date', 'date posted', 'date listed', 'posted', 'listed', 'added'],
  ['feature', 'amenity', 'equipment', 'facility', 'spec'],
  ['availability', 'in stock', 'stock', 'available'],
  ['body style', 'body type', 'body'],
  ['fuel', 'fuel type'],
  ['transmission', 'gearbox'],
  ['drivetrain', 'drive type'],
  ['bedroom', 'bed', 'beds'],
  ['bathroom', 'bath', 'baths'],
  ['shipping', 'delivery'],
  ['discount', 'deal', 'sale', 'on sale'],
  ['material', 'fabric'],
  ['seller', 'sold by', 'merchant'],
  ['language'],
].map(names => names.map(name => facetWords(name, { keepStop: true })));

const classesOf = words => {
  const found = new Set();
  FACET_SYNONYMS.forEach((names, index) => {
    if (names.some(name => name.length > 0 && name.every(word => words.includes(word)))) found.add(index);
  });
  return found;
};

/**
 * How well a criterion's name names a group's title (0–100): the same
 * words (100); every word of the name in the title ("price" in "Price
 * range"); every word of the title in the name ("max price" and "Price");
 * one class of synonyms ("colour" and "Color", "brand" and "Make"); shared
 * words; else 0.
 */
export function facetNameScore(name, title) {
  const pair = mappingLabels(name, title);
  if (!pair || conflictingNumbers(...pair)) return 0;
  const wanted = facetWords(pair[0]);
  const titled = facetWords(pair[1]);
  if (wanted.length === 0 || titled.length === 0) return 0;
  if (wanted.join(' ') === titled.join(' ')) return 100;
  if (wanted.every(word => titled.includes(word))) return Math.max(70, 85 - 5 * (titled.length - wanted.length));
  if (titled.every(word => wanted.includes(word))) return 70;
  const theirs = classesOf(titled);
  if ([...classesOf(wanted)].some(index => theirs.has(index))) return 65;
  const shared = wanted.filter(word => titled.includes(word)).length;
  return shared > 0 ? 40 + 5 * shared : 0;
}

/**
 * False only when facetNameScore(name, label) is 0 for EVERY label (PIECES3): no label shares a word of the name, nor a
 * class of its synonyms. A score above 0 needs one of the two in the words it reads, and the words it reads (after its
 * count handling, which only drops words) are a subset of the words read here from the whole label, so this one pass
 * never says false where a score would not be 0. A non-ASCII digit, which the score reads mapped, counts as a match.
 * Lets a caller skip the mapper's search for a name the page offers nowhere.
 */
export function facetNameMayScore(name, labels) {
  const foreignDigit = /(?![0-9])\p{Nd}/u;
  if (foreignDigit.test(`${name ?? ''}`)) return true;
  const wanted = new Set(facetWords(name));
  if (wanted.size === 0) return false;
  const classes = [...classesOf([...wanted])].map(index => FACET_SYNONYMS[index]);
  for (const label of Array.isArray(labels) ? labels : []) {
    const text = `${label ?? ''}`;
    if (foreignDigit.test(text)) return true;
    const words = facetWords(text);
    if (words.some(word => wanted.has(word))) return true;
    if (classes.some(names => names.some(one => one.length > 0 && one.every(word => words.includes(word))))) return true;
  }
  return false;
}

const facetCurrency = String.raw`(?:[$€£¥]|USD|EUR|GBP|JPY)`;

/** A complete quantity in the caller grammar, or null when unverifiable. */
export function facetNumber(text) {
  return rangeInputNumber(text);
}

// Select labels and chips may append a result count. Remove only that established
// decoration, then validate the entire remaining quantity (never its value ID).
const withoutFacetCount = label => `${label ?? ''}`.replace(/\s*(?:\(\s*\d[\d,]*\s*\)|\[\s*\d[\d,]*\s*\])\s*$/u, '');
const facetOptionNumber = label => facetNumber(withoutFacetCount(label));
const emptyRangeLabel = text => /^(?:any|all|no (?:min(?:imum)?|max(?:imum)?|limit))?$/iu.test(`${text ?? ''}`.trim());

// Compare decimal values without rounding the input first. Scaling the decimal
// before Number conversion also avoids a second rounding from multiplication.
function rangeDecimalKey(text) {
  const [mantissa, exponent = '0'] = text.toLowerCase().split('e');
  const [whole, fraction = ''] = mantissa.replace(/^[+-]/u, '').split('.');
  const digits = (whole + fraction).replace(/^0+/u, '');
  const significant = digits.replace(/0+$/u, '');
  if (!significant) return '0';
  return `${mantissa.startsWith('-') ? '-' : ''}${significant}e${Number(exponent) - fraction.length + digits.length - significant.length}`;
}

// Accepted string quantities round-trip losslessly through their canonical
// decimal spelling below. Compare integers at the finer decimal precision;
// subtraction and an epsilon would admit values outside the requested bound.
function compareRangeNumbers(left, right) {
  if (!Number.isFinite(left) || !Number.isFinite(right)) return null;
  const [a, ae = '0'] = rangeDecimalKey(String(left)).split('e');
  const [b, be = '0'] = rangeDecimalKey(String(right)).split('e');
  const precision = Math.min(Number(ae), Number(be));
  const first = BigInt(a) * 10n ** BigInt(Number(ae) - precision);
  const second = BigInt(b) * 10n ** BigInt(Number(be) - precision);
  return first < second ? -1 : first > second ? 1 : 0;
}
const rangeSatisfies = (value, bound, side) => {
  const order = compareRangeNumbers(value, bound);
  return order !== null && (side === 'max' ? order <= 0 : side === 'min' ? order >= 0 : order === 0);
};

// One anchored grammar for caller bounds and page readback. Never restart
// inside an unsupported token or discard punctuation to manufacture a value.
function rangeInputNumber(value) {
  return rangeQuantity(value)?.value ?? null;
}

function rangeQuantity(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? { value } : null;
  if (typeof value !== 'string') return null;
  // Bounded and single-spaced before any pattern runs: no input can make the match backtrack for long.
  const text = value.trim().replace(/\s+/gu, ' ');
  if (text.length > 64) return null;
  const currency = facetCurrency;
  const quantity = String.raw`(?:\d{1,3}(?:,\d{3})+|\d{1,3}(?:\s+\d{3})+|\d+)(?:\.\d+)?|\.\d+`;
  const minimum = String.raw`(?:&\s*up|and\s+up|\+|or\s+more|or\s+above)`;
  // Unit words, never time words. Bare m is handled as an ambiguous multiplier.
  const words = String.raw`k|miles?|kilomet(?:er|re)s?|met(?:er|re)s?|feet|foot|inch(?:es)?|pounds?|(?:kilo)?grams?|lit(?:er|re)s?|gal(?:lons?)?|acres?|hp|cc|mpg|sqm|sq\s+m|(?:bed|bath)(?:room)?s?|rooms?|seats?|doors?|guests?|people|persons?|adults?|reviews?`;
  const qualifier = String.raw`(?:%|kg|g|lb|lbs|oz|km|mi|cm|mm|in|ft|sqft|sq\s+ft|gb|mb|tb|mph|kmh|km/h|w|kw|v|mah|l|ml|${words}|stars?(?:\s*${minimum})?|${minimum})`;
  const bounding = String.raw`(?:under|below|up\s+to|less\s+than|at\s+most|over|above|more\s+than|at\s+least|from|to|max(?:imum)?|min(?:imum)?|[<>]=?|[≤≥~])`;
  const multiplier = String.raw`(?:million|mil|mn|m)(?:(?![a-z])|(?=${currency}))`;
  const match = new RegExp(String.raw`^(?:${bounding}\s*)?([+-]?)\s*(${currency})?\s*([+-]?)\s*(${quantity})\s*(?:(${multiplier})\s*(${currency})?|(${currency})\s*(${multiplier})?)?\s*(${qualifier})?$`, 'i').exec(text);
  if (!match || (match[1] && match[3]) || (match[2] && (match[6] || match[7]))) return null;
  if ((match[5] || match[8]) && match[9]) return null;
  // Deliberate ambiguity rule: reject MM.YYYY (months 1-12, years 19xx/20xx).
  // YYYY.MM remains accepted as a decimal; date intent cannot be distinguished.
  const monthYear = /^(\d+)\.(?:19|20)\d{2}$/u.exec(match[4].replace(/[,\s]/gu, ''));
  if (monthYear && Number(monthYear[1]) >= 1 && Number(monthYear[1]) <= 12) return null;
  const scale = match[5] || match[8];
  if (/^m$/iu.test(scale ?? '') && !(match[2] || match[6] || match[7])) return null;
  // Use the anchored grammar's captures: scanning the original label can lose
  // a leading dot or a sign separated from the digits by whitespace/currency.
  const quantityText = `${match[1] || match[3]}${match[4].replace(/[,\s]/gu, '')}`;
  const scaled = `${quantityText}e${scale ? 6 : /^k$/iu.test(match[9] ?? '') ? 3 : 0}`;
  const number = Number(scaled);
  if (!Number.isFinite(number) || Math.abs(number) > Number.MAX_SAFE_INTEGER
    || rangeDecimalKey(scaled) !== rangeDecimalKey(String(number))) return null;
  const prefix = new RegExp(`^${bounding}`, 'i').exec(text)?.[0] ?? '';
  const lower = /^(?:over|above|more|at least|from|min|[>≥])/iu.test(prefix)
    || new RegExp(`${minimum}$`, 'i').test(match[9] ?? '');
  const upper = /^(?:under|below|up to|less|at most|to|max|[<≤])/iu.test(prefix);
  if (lower && upper) return null;
  return { value: number, side: lower ? 'min' : upper ? 'max' : null,
    scale: scale || (/^k$/iu.test(match[9] ?? '') ? match[9] : null),
    currency: match[2] || match[6] || match[7] || null, qualifier: match[9] || null };
}
const rangeBoundError = name => `${name}: enter a plain number for this field; a range is {"min": number, "max": number}; optional listed currency or qualifier, no dates or multiple numbers`;

const numbersIn = text => [...`${text ?? ''}`.replace(/(\d),(?=\d{3}\b)/gu, '$1')
  .matchAll(/(-?\d+(?:\.\d+)?)\s*([kK])?(?![\p{L}\d])/gu)]
  .map(match => Number(match[1]) * (match[2] ? 1_000 : 1)).filter(Number.isFinite);

/**
 * The span of values an option's words name, or null: two numbers joined
 * ("$0.00 - $99.99", "$25 to $50": a .99 upper end is the next whole number,
 * not included), one bound ("Under $25", "10,000 miles or less", "$100 &
 * above", "4 stars & up", "2019 or newer", "100+"), or one number alone
 * ("2019": that value).
 */
export function facetRange(label) {
  const text = `${label ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().replace(/\s+/gu, ' ').trim();
  const numbers = numbersIn(text);
  if (numbers.length === 0) return null;
  const upper = value => (Math.abs(value * 100 % 100 - 99) < 1e-6 ? Math.round(value + 0.01) : value);
  if (numbers.length >= 2 && /\d[^\d]{0,6}(?:-|–|—|to|and)\s?[^\d]{0,3}\d/u.test(text) && !/\b(?:under|below|over|above)\b/u.test(text)) {
    const [low, high] = numbers;
    return low <= high ? { low, high: upper(high), ...(upper(high) !== high ? { upperOpen: true } : {}) } : null;
  }
  const value = numbers[0];
  const UNDER = /\b(?:under|below|less than|up to|at most|max(?:imum)?|or less|or fewer|or lower|or older)\b|(?:&|\band)\s*(?:under|below)\b|≤|<=|</u;
  const OVER = /\b(?:over|above|more than|at least|min(?:imum)?|or more|or higher|or newer|or later|plus)\b|(?:&|\band)\s*(?:up|above|over|higher)\b|\+\s*$|\d\s*\+|≥|>=|>/u;
  if (UNDER.test(text)) {
    return { low: null, high: value, ...(/\b(?:under|below|less than)\b|<(?!=)/u.test(text) && !/\bor less\b/u.test(text) ? { upperOpen: true } : {}) };
  }
  if (OVER.test(text)) return { low: value, high: null };
  return numbers.length === 1 && /^[^\p{L}]*\d[\d,.]*[^\p{L}]*$|^\d{4}$/u.test(text.replace(/[$€£¥%]/gu, '')) ? { low: value, high: value } : null;
}

// Unicode decimal blocks consist of consecutive groups of ten. NFKC handles
// compatibility digits; this also handles decimal scripts it leaves intact.
// (H10 round 4: THE ONE COUNT NORMALISER, countText in src/pure/control-name.mjs, the same rule; the twin check reads
// counts through it too, so the two cannot drift.)
function mappingText(label) {
  return countText(label);
}

// Parse only a separated trailing count. Meaningful bare quantities and
// numbered identifiers keep their number; comparison decides whether a count
// can be omitted, so Top 100 can never collapse together with Top 200.
function mappingCount(label) {
  const text = mappingText(label);
  const decorated = /^(.*?\S)\s*(?:\(\s*(\d[\d,]*)\s*\)|\[\s*(\d[\d,]*)\s*\])$/u.exec(text)
    ?? /^(.*?\S)\s+·\s*(\d[\d,]*)$/u.exec(text);
  if (decorated) return { text, base: decorated[1], count: (decorated[2] ?? decorated[3]).replace(/,/gu, '') };
  const suffix = /^(.*?\p{L})\s+(\d[\d,]*)$/u.exec(text);
  if (suffix && facetNumber(text) === null && facetNumber(`${suffix[2]} ${suffix[1]}`) === null
    && !/\b(?:model|version|series|generation|gen|type|grade|level|zone|chapter|code|id|year|size|channel)\s*$/iu.test(suffix[1])) {
    return { text, base: suffix[1], count: suffix[2].replace(/,/gu, '') };
  }
  return { text, base: text, count: null };
}
const mappingLabel = label => mappingCount(label).base;
const mappingWords = label => facetWords(label, { keepStop: true }).join(' ');
function mappingLabels(left, right) {
  const a = mappingCount(left), b = mappingCount(right);
  if (mappingWords(a.text) === mappingWords(b.text)) return [a.text, b.text];
  // Remove one appended count before treating an earlier bare number as a
  // count: Size 10 / Size 10 (3), also Top 100 / Top 100 (3).
  if (a.count !== null && mappingWords(a.base) === mappingWords(b.text)) return [a.base, b.text];
  if (b.count !== null && mappingWords(b.base) === mappingWords(a.text)) return [a.text, b.base];
  if (a.count !== null && b.count !== null && a.count !== b.count) return null;
  // With numbers on both sides, dropping a suffix must leave the same
  // numeric identities. Otherwise a moved number (100 Top / Top 200) could
  // disappear into a partial-word match after its count was stripped.
  if ((a.count !== null || b.count !== null) && mappingNumbers(a.text).length > 0 && mappingNumbers(b.text).length > 0
    && mappingNumbers(a.base).join(' ') !== mappingNumbers(b.base).join(' ')) return null;
  return [a.base, b.base];
}
const mappingNumbers = text => text.match(/\d+(?:[.,]\d+)*/gu) ?? [];
function conflictingNumbers(left, right) {
  const a = mappingNumbers(left), b = mappingNumbers(right);
  return a.length > 0 && b.length > 0 && a.join(' ') !== b.join(' ');
}
// The reader keeps count metadata separate from the action label.
const optionMappingLabel = option => Number.isFinite(option.count) ? `${option.label} (${option.count})` : option.label;

// H10 (0.10.5, ADDITIVE ONLY; the coordinator's rule on the reader's review, 21 Nov). An option's count written in words
// after its name ("Free cancellation: 2036 properties": optionCount, src/pure/control-name.mjs) is a SECOND way to name
// it, below its own label, never in place of it: refine plans over the page's own labels exactly as before, and only
// where that plan has nothing (unmapped, or a value none of the group's options names, or a toggle or a select with no
// option) does it plan again over the options' NAMES before their counts, each written as the established count form
// ("Free cancellation (2036)"), and then only for a name that is UNIQUE among its list's options (no other option's own
// label, nor another's name, reads the same). A second plan that chooses is answered with the page's own labels; one
// that does not changes nothing.
// (Read once per label, through a bounded memo, cleared whole when full: refine plans each criterion again and again over
// the same labels. Module-level and keyed by the exact label, so it only holds page labels already read.)
const optionCounts = new Map();
const optionCountOf = label => {
  const key = `${label ?? ''}`;
  if (optionCounts.has(key)) return optionCounts.get(key);
  if (optionCounts.size >= 4_096) optionCounts.clear();
  const counted = optionCount(key);
  optionCounts.set(key, counted);
  return counted;
};
// (The words of a counted option's name, read once per label too, through a second such memo.)
const optionNameWords = new Map();
const optionNameWordsOf = label => {
  const key = `${label ?? ''}`;
  if (optionNameWords.has(key)) return optionNameWords.get(key);
  if (optionNameWords.size >= 4_096) optionNameWords.clear();
  const counted = optionCountOf(key);
  const words = counted === null ? null : new Set(facetWords(counted.name));
  optionNameWords.set(key, words);
  return words;
};
// Whether a second plan can answer at all: it differs from the first only through a renamed option, and every way an
// option is matched (a toggle's score, a value's words, a number's range, a chip) needs a word of the criterion's name or
// values, or of one of their synonyms, among that option's words (as facetNameMayScore reads it). So the whole plan is
// made again only where some counted name holds such a word.
function countedMayAnswer(facts, criterion) {
  const want = criterion?.want ?? {};
  const asked = new Set(facetWords([criterion?.name ?? '', ...(want.kind === 'words' ? want.values ?? [] : want.kind === 'number' ? [want.value] : [])]
    .map(one => `${one ?? ''}`).join(' ')));
  if (asked.size === 0) return false;
  const classes = [...classesOf([...asked])].map(index => FACET_SYNONYMS[index]);
  for (const group of facts?.groups ?? []) {
    for (const option of [...(group.options ?? []), ...(group.select?.options ?? [])]) {
      const words = optionNameWordsOf(option?.label);
      if (words === null) continue;
      if ([...asked].some(word => words.has(word))) return true;
      if (classes.some(names => names.some(one => one.length > 0 && one.every(word => words.has(word))))) return true;
    }
  }
  return false;
}
// One option list with its counted names: each option whose label ends in a count in words, and whose name no other
// option of the list reads as, renamed to that name with that count; null when none is. An option reads as its own label
// and as that label with ANY count form removed ("Lisbon (12)", "Lisbon · 12", "Lisbon 12", or a count in words:
// countlessKeys, src/pure/control-name.mjs, the same twins as the second tier's), case, spaces and punctuation aside: a
// name another option reads as is a twin's, and neither is renamed (the reader's R2-D1).
const looseKey = key => `${key}`.replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
const optionForms = new Map();
const optionFormsOf = label => {
  const key = `${label ?? ''}`;
  if (optionForms.has(key)) return optionForms.get(key);
  if (optionForms.size >= 4_096) optionForms.clear();
  const forms = new Set([...nameKeys(key), ...countlessKeys(key)].map(looseKey));
  optionForms.set(key, forms);
  return forms;
};
function countedList(options) {
  if (!Array.isArray(options)) return null;
  const counted = options.map(option => optionCountOf(option?.label));
  if (counted.every(one => one === null)) return null;
  const forms = options.map(option => optionFormsOf(option?.label));
  // (Every key of a name, bare and hinted: "Archive (⌘E)" is "archive" too. A pair of which either reads as the other's
  // name is twins both ways: neither is renamed (the reader's R3-D2).)
  const names = counted.map(one => (one === null ? null : nameKeys(one.name).map(looseKey)));
  const twins = new Set();
  names.forEach((keys, at) => {
    if (keys === null) return;
    forms.forEach((form, other) => { if (other !== at && keys.some(key => form.has(key))) { twins.add(at); twins.add(other); } });
  });
  const back = new Map();
  const renamed = options.map((option, at) => {
    if (names[at] === null || twins.has(at)) return option;
    back.set(counted[at].name, option.label);
    return { ...option, label: counted[at].name, count: Number.isFinite(option.count) ? option.count : Number(counted[at].count) };
  });
  return back.size > 0 ? { options: renamed, back } : null;
}
// The page's facts with every list's counted names (countedList), and per group (by its place among the groups) the
// way back from a name to the page's own label; null when no list has one.
function countedFacts(facts) {
  const back = new Map();
  const groups = (facts?.groups ?? []).map((group, at) => {
    const own = countedList(group.options), chosen = countedList(group.select?.options);
    if (own === null && chosen === null) return group;
    back.set(at, new Map([...(own?.back ?? []), ...(chosen?.back ?? [])]));
    return { ...group, ...(own ? { options: own.options } : {}), ...(chosen ? { select: { ...group.select, options: chosen.options } } : {}) };
  });
  return back.size > 0 ? { facts: { ...facts, groups }, back } : null;
}
// What a plan left with nothing: all of it ('all': unmapped, a toggle or a select with no option), or the words values no
// option of its group named (a words plan's `missing`, where it says nothing else of them); null when it has an answer.
function countedNothing(criterion, result) {
  if (result?.status === 'unmapped') return 'all';
  if (result?.status !== 'mapped' || !result.plan) return null;
  const plan = result.plan;
  if (['toggle', 'select'].includes(plan.kind) && plan.missing === true) return 'all';
  if (plan.kind === 'options' && criterion?.want?.kind === 'words' && stringToggle(criterion.want) === null && Array.isArray(plan.missing)
    && plan.missing.length > 0 && plan.note === undefined) return plan.missing;
  return null;
}
// A second plan that chooses: one option (a toggle's, a select's) or options for every value, nothing left to ask.
const countedChose = result => result?.status === 'mapped' && (
  (['toggle', 'select'].includes(result.plan?.kind) && typeof result.plan.option === 'string' && result.plan.missing === undefined
    && result.plan.ambiguous === undefined)
  || (result.plan?.kind === 'options' && result.plan.choose?.length > 0 && result.plan.missing === undefined
    && result.plan.ambiguous === undefined && result.plan.loose === undefined && result.plan.note === undefined));
function countedPlan(facts, criterion, result) {
  const nothing = countedNothing(criterion, result);
  if (nothing === null) return result;
  if (nothing !== 'all') {
    // A words plan whose group mapped (an options group: the base's own choice of it stands): each value no option's own
    // label named, alone, by the group's counted names, literally (literalPlanFor: the words of a name, never a range
    // read from it). No option the first plan read matched the value, so only a renamed option can, and only one whose
    // name holds a word of the value: the second plan reads those alone.
    const renamed = result.group?.kind === 'options' ? countedList(result.group.options) : null;
    if (renamed === null) return result;
    const chosen = [], left = [];
    for (const value of nothing) {
      const words = facetWords(value);
      const near = renamed.options.filter(option => renamed.back.has(option.label)
        && words.some(word => optionNameWordsOf(renamed.back.get(option.label))?.has(word)));
      const second = near.length > 0 ? literalPlanFor({ ...result.group, options: near }, { ...criterion.want, values: [value] }) : null;
      if (second !== null && countedChose({ status: 'mapped', plan: second }) && second.kind === 'options' && second.choose.length === 1) {
        chosen.push(renamed.back.get(second.choose[0]) ?? second.choose[0]);
      } else left.push(value);
    }
    if (chosen.length === 0) return result;
    const { missing: _missing, need: _need, ...rest } = result.plan;
    return { ...result, plan: { ...rest, choose: [...result.plan.choose, ...chosen], ...(left.length > 0 ? { missing: left, need: result.plan.need } : {}) } };
  }
  // Nothing at all: the whole plan again over the page's counted names, answered with the page's own labels and group.
  if (!countedMayAnswer(facts, criterion)) return result;
  const counted = countedFacts(facts);
  if (counted === null) return result;
  const second = sidedAnswer(counted.facts, criterion, planCriterionAsRead(counted.facts, criterion));
  if (!countedChose(second)) return result;
  const shown = (facts?.groups ?? []).filter(group => group.beyond !== true);
  const back = counted.back.get((facts?.groups ?? []).indexOf(shown[second.group.index]));
  const label = name => back?.get(name) ?? name;
  // (The group as refine answers it, from the page's own facts: the same place, the same copy planCriterionAsRead makes.)
  const { item: _item, ...group } = shown[second.group.index];
  const plan = { ...second.plan, ...(typeof second.plan.option === 'string' ? { option: label(second.plan.option) } : {}),
    ...(Array.isArray(second.plan.choose) ? { choose: second.plan.choose.map(label) } : {}),
    ...(second.plan.chip ? { chip: { ...second.plan.chip, label: label(second.plan.chip.label) } } : {}) };
  return { ...second, group: { ...group, index: second.group.index }, plan };
}

// WRONGPICK (0.10.4): an option that states a number as a bound which leaves that number out: "Under 21" and "Below 21"
// for 21 (the top, not reached), "Over 5 miles", "Above 5", "More than 5" for 5 (the bottom, not reached). "21 and over",
// "4 & up", "20% or more", "Up to 5 miles", "50,000 miles or less" hold their number and are not this.
function boundLeavesOut(text, range, number) {
  const words = `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().replace(/\s+/gu, ' ');
  if (range.low === null && range.high === number) {
    return /\b(?:under|below|less than|fewer than)\b|<(?!=)/u.test(words)
      && !/(?:&|\band|\bor)\s*(?:under|below|less|fewer|lower)\b|\bup to\b|\bat most\b|≤|<=/u.test(words);
  }
  if (range.low !== number || range.high !== null) return false;
  return /\b(?:over|above|more than|greater than)\b|>(?!=)/u.test(words)
    && !/(?:&|\band|\bor)\s*(?:more|higher|above|over|up|greater)\b|\bat least\b|≥|>=|\+/u.test(words);
}

/**
 * How an option's words answer a wanted value: `exact` (the same words, its
 * count aside), `partial` (every wanted word in it), `number` (its number is
 * the value: "4 & up" for 4), `bound` (it states the number as a bound that
 * leaves the number out: "Under 21" for 21, "Over 5 miles" for 5; never taken
 * for the number, only offered back as a question), else null.
 */
export function optionMatch(label, wanted) {
  const number = typeof wanted === 'number' ? wanted : /^\s*[$€£]?\s*\d[\d,.]*\s*$/u.test(`${wanted}`) ? facetNumber(wanted) : null;
  // Numeric requests retain the established range-endpoint path. An extra
  // endpoint in a count-decorated range is not a conflicting word label.
  const pair = mappingLabels(label, wanted)
    ?? (number !== null ? [mappingLabel(label), mappingText(wanted)] : null);
  if (!pair) return null;
  const [plain, requested] = pair;
  const have = mappingWords(plain);
  const want = mappingWords(requested);
  if (!want) return null;
  if (have === want) return 'exact';
  if (number !== null) {
    const range = facetRange(plain);
    if (range && (range.low === number || (range.low === null && range.high === number))) return boundLeavesOut(plain, range, number) ? 'bound' : 'number';
  }
  if (conflictingNumbers(plain, requested)) return null;
  const haveWords = have.split(' ');
  if (want.split(' ').every(word => haveWords.includes(word))) return 'partial';
  return null;
}

/**
 * The options that span a wanted range at or inside its bounds, never
 * past them. `multi`: every option inside is chosen; else the one that
 * covers most of it. `exact` when what is chosen covers the range whole
 * (a lower end at or under zero, or none, covers "no minimum").
 */
export function bucketsFor(options, { min = null, max = null }, { multi = true } = {}) {
  const inside = [];
  for (const option of options) {
    const range = facetRange(option.label);
    if (range === null || (range.low === null && range.high === null)) continue;
    const low = range.low ?? -Infinity;
    const high = range.high ?? Infinity;
    if (min !== null && low < min - 1e-9) continue;
    if (max !== null && high > max + 0.011) continue;
    if (range.low !== null && range.high !== null && range.low === range.high && (min === null || max === null)
      && !(min === null && max === null)) {
      // One value ("2019"): inside a one-sided range only when it is at or past its bound.
    }
    inside.push({ option, low, high });
  }
  if (inside.length === 0) return { chosen: [], exact: false };
  // How much of the wanted range a bucket covers ("Under $25" from zero).
  const span = entry => Math.min(entry.high, max ?? Infinity) - Math.max(entry.low === -Infinity ? 0 : entry.low, min ?? -Infinity);
  // Nested buckets ("3+" holds "4+"): the one that holds the other, once.
  const outer = inside.filter(entry => !inside.some(other => other !== entry && other.low <= entry.low && other.high >= entry.high
    && (other.low < entry.low || other.high > entry.high)));
  let chosen = outer;
  if (!multi) {
    const best = [...outer].sort((a, b) => span(b) - span(a) || b.high - a.high)[0];
    chosen = [best];
  }
  // Covered whole: from the wanted minimum (or the lowest value) to the
  // wanted maximum without a gap.
  const sorted = [...chosen].sort((a, b) => a.low - b.low);
  const startsOk = min === null ? sorted[0].low <= 0 || sorted[0].low === -Infinity : Math.abs(sorted[0].low - min) < 0.011;
  let reach = sorted[0].high;
  let gapless = true;
  for (const entry of sorted.slice(1)) {
    if (entry.low > reach + 0.011) gapless = false;
    reach = Math.max(reach, entry.high);
  }
  const endsOk = max === null ? reach === Infinity : Math.abs(reach - max) < 0.011;
  return { chosen: chosen.map(entry => entry.option), exact: startsOk && endsOk && gapless };
}

/**
 * Where a slider's handle may stop for a bound: the nearest allowed value
 * at or inside it — never past it — on the handle's steps (from its
 * minimum), within its own limits. Null when no allowed value is at or
 * inside the bound (a maximum under the handle's lowest value, a minimum
 * over its highest, or no step between): the bound is refused, never
 * clamped to the handle's end.
 */
export function sliderStop({ bound, side, min = null, max = null, step = null }) {
  if (!Number.isFinite(bound)) return null;
  const low = Number.isFinite(min) ? min : null;
  const high = Number.isFinite(max) ? max : null;
  if (side === 'max' && low !== null && bound < low - 1e-9) return null;
  if (side === 'min' && high !== null && bound > high + 1e-9) return null;
  let target = bound;
  if (low !== null) target = Math.max(low, target);
  if (high !== null) target = Math.min(high, target);
  if (Number.isFinite(step) && step > 0) {
    const base = low ?? 0;
    const steps = (target - base) / step;
    const whole = side === 'min' ? Math.ceil(steps - 1e-9) : Math.floor(steps + 1e-9);
    target = Number((base + whole * step).toFixed(10));
    if (high !== null && target > high) target = Number((base + Math.floor((high - base) / step + 1e-9) * step).toFixed(10));
    if (low !== null && target < low) target = low;
  }
  // Past the bound after all (no step between the bound and the end).
  if (side === 'max' ? target > bound + 1e-9 : target < bound - 1e-9) return null;
  return target;
}

// A settled bound is the nearest inward stop only when the widget says so:
// its current step grid, or two adjacent arrow-key readbacks bracketing the
// bound. A delta elsewhere on a nonlinear slider is not a step grid.
export function sliderAtNearestStop(handle, movedTo, bound, side) {
  if (!handle || !movedTo || movedTo.none || !Number.isFinite(handle.value) || !Number.isFinite(bound)) return false;
  if (Number.isFinite(handle.min) && handle.value < handle.min - 1e-9
    || Number.isFinite(handle.max) && handle.value > handle.max + 1e-9) return false;
  if (Math.abs(handle.value - bound) < 1e-9) return true;
  if (Number.isFinite(handle.step) && handle.step > 0 && Number.isFinite(handle.min)) {
    const stop = sliderStop({ bound, side, min: handle.min, max: handle.max, step: handle.step });
    return stop !== null && Math.abs(handle.value - stop) < 1e-9;
  }
  const pair = movedTo.adjacent;
  if (!Array.isArray(pair) || pair.length !== 2 || !pair.every(Number.isFinite)) return false;
  const [low, high] = [...pair].sort((a, b) => a - b);
  return low < bound && bound < high
    && Math.abs(handle.value - (side === 'min' ? high : low)) < 1e-9;
}

// Sort options by what they sort by and which way.
// [field, the words that name it]. A way word never names a field ("added", "date" name; "newest", "cheapest" do not);
// a way word of one family (below) implies that family's field only where no field word is said ("Newest", "A - Z").
const SORT_FIELDS = [
  ['price', /\b(?:price|pricing|cost|fare|budget)\b|\$/u],
  ['mileage', /\b(?:mileage|miles?|odometer|km)\b/u],
  ['distance', /\b(?:distance|nearby)\b/u],
  ['year', /\byear\b/u],
  ['rating', /\b(?:rating|rated|reviews?|stars?|score)\b/u],
  ['popularity', /\b(?:popular\w*|best ?sell\w*|bestsell\w*|top ?sell\w*|most viewed|trending|sales)\b/u],
  ['date', /\b(?:date|age|added|listed|posted|arrivals?|just in|published|release)\b/u],
  ['name', /\b(?:name|title|alphabetic\w*)\b/u],
  ['discount', /\b(?:discount|savings?|% off|biggest deal)\b/u],
  ['relevance', /\b(?:relevan\w*|best match(?:es)?|featured|recommended|default|position|suggested|our picks?)\b/u],
];
// SORT-OPTION-DIRECTION (0.10.4): a sort's way, read by rule from SCALES. A scale has a low end and a high end and a
// family: the fields its words speak of (null: any field). Its words say a way
// - as a "this to that" pair of one scale, in the order they come ("Low > High", "Z to A", "Oldest → Newest"; one
//   field word may stand inside it, "Lowest price to highest");
// - as a superlative or an end followed by "first" ("Farthest", "Newest first", "low first");
// - after "most" (that end) or "least" (the other end): "Most expensive", "Least recent";
// - a rank word alone ("Top rated", "Most popular", "Least popular") is weak: it counts only where nothing else says a way.
// The order words (ascending, desc, ↑, ▼ ...) belong to no family. Pairs decide; then plain words; then weak ones; words
// that disagree say no way. A way word of one family gives a way only to a field of that family: a label whose field
// word and way word belong to different families says NO way ("Name (Newest first)", "Price (Newest)", "Most Added").
const SORT_SCALES = [
  { family: null, low: /^(?:low|lower|lowest|small|smaller|smallest|short|shorter|shortest|few|fewer|fewest|min|minimum)$/u,
    high: /^(?:high|higher|highest|big|bigger|biggest|large|larger|largest|long|longer|longest|many|more|max|maximum)$/u },
  { family: 'price', low: /^(?:cheap|cheaper|cheapest|inexpensive)$/u, high: /^(?:expensive|pricey|pricier|priciest)$/u },
  { family: 'date', low: /^(?:old|older|oldest|earliest)$/u, high: /^(?:new|newer|newest|latest|recent)$/u },
  { family: 'distance', low: /^(?:near|nearer|nearest|close|closer|closest)$/u, high: /^(?:far|farther|farthest|further|furthest)$/u },
  { family: 'name', low: /^a$/u, high: /^z$/u },
  { family: 'rank', low: /^least$/u, high: /^(?:most|top|best)$/u },
];
const SORT_FAMILY_FIELDS = { price: ['price'], date: ['date', 'year'], distance: ['distance'], name: ['name'],
  rank: ['rating', 'popularity', 'discount'] };
const SORT_ORDER_WORDS = [[/^(?:ascending|asc|increasing|↑|▲|⬆)$/u, 'asc'], [/^(?:descending|desc|decreasing|↓|▼|⬇)$/u, 'desc']];
const SORT_JOIN = /^(?:to|[-–—>→⟶➔➜⇒»›=])$/u;
const SORT_TOKENS = /\p{L}+|\p{N}+|[-–—>→⟶➔➜⇒»›=↑↓▲▼⬆⬇]/gu;
// Words of a label that are neither a field nor a way: a field implied by a way beside one of them ("Model (A - Z)") is
// another field the reader does not know.
const SORT_FILLER = /^(?:to|by|sort|sorted|order|ordered|from|then|items?|products?|results?|listings?|average|avg|overall|customers?|users?|guests?)$/u;
// A position word ("first", "last") is neutral only right after a way word ("Newest first"); elsewhere it may say a way
// the reader does not read ("First added" is the oldest first).
const sortNeutralAt = (tokens, at) => SORT_FILLER.test(tokens[at])
  || (/^(?:first|last)$/u.test(tokens[at]) && at > 0 && Boolean(scaleOf(tokens[at - 1]) || orderOf(tokens[at - 1])));
const SORT_DEFAULT_DIRECTION = { price: 'asc', mileage: 'asc', distance: 'asc', name: 'asc', date: 'desc', year: 'desc',
  rating: 'desc', popularity: 'desc', discount: 'desc', relevance: null };

const sortText = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().replace(/\s+/gu, ' ').trim();
const scaleOf = word => {
  for (const scale of SORT_SCALES) {
    if (scale.low.test(word)) return { scale, way: 'asc' };
    if (scale.high.test(word)) return { scale, way: 'desc' };
  }
  return null;
};
const orderOf = word => SORT_ORDER_WORDS.find(([pattern]) => pattern.test(word))?.[1] ?? null;
const fieldWordOf = word => SORT_FIELDS.some(([field, named]) => field !== 'relevance' && named.test(word));
// Every way the words say: { dir, family, kind: 'pair' | 'plain' | 'weak' }.
function sortCues(tokens) {
  const cues = [], used = new Set();
  for (let i = 0; i < tokens.length; i++) {
    const first = scaleOf(tokens[i]);
    if (!first) continue;
    const join = i + 1 < tokens.length && !SORT_JOIN.test(tokens[i + 1]) && fieldWordOf(tokens[i + 1]) ? i + 2 : i + 1;
    let next = join;
    while (next < tokens.length && SORT_JOIN.test(tokens[next])) next++;
    if (next === join || next >= tokens.length) continue;
    const second = scaleOf(tokens[next]);
    if (second?.scale !== first.scale || second.way === first.way) continue;
    cues.push({ dir: first.way, family: first.scale.family, kind: 'pair' });
    used.add(i).add(next);
  }
  for (let i = 0; i < tokens.length; i++) {
    if (used.has(i)) continue;
    const order = orderOf(tokens[i]);
    if (order) { cues.push({ dir: order, family: null, kind: 'plain' }); continue; }
    const here = scaleOf(tokens[i]);
    if (!here) continue;
    const after = i + 1 < tokens.length && !used.has(i + 1) ? scaleOf(tokens[i + 1]) : null;
    if (here.scale.family === 'rank' && after && after.scale.family !== 'rank') {
      // "Most expensive", "Least recent": the next word's end, or its other end.
      cues.push({ dir: here.way === 'desc' ? after.way : after.way === 'asc' ? 'desc' : 'asc', family: after.scale.family, kind: 'plain' });
      used.add(i + 1);
    } else if (here.scale.family === 'rank') cues.push({ dir: here.way, family: 'rank', kind: 'weak' });
    else if (/est$/u.test(tokens[i]) || tokens[i + 1] === 'first') cues.push({ dir: here.way, family: here.scale.family, kind: 'plain' });
  }
  return cues;
}
// The field and way, whether the field is named by its own word (`named`), and whether a field only a way implies
// stands beside another word (`foreign`).
function sortReading(text) {
  const words = sortText(text);
  const tokens = words.match(SORT_TOKENS) ?? [];
  const cues = sortCues(tokens);
  // The fields a label names, in the order it names them: its field is the first ("Distance (km)" sorts by distance).
  const naming = SORT_FIELDS.filter(([field]) => field !== 'relevance')
    .map(([field, pattern]) => ({ field, at: words.search(pattern) })).filter(one => one.at >= 0)
    .sort((a, b) => a.at - b.at).map(one => one.field);
  const named = naming[0] ?? null;
  const impliedBy = [...new Set(cues.map(cue => SORT_FAMILY_FIELDS[cue.family]?.[0]).filter(field => field && cues.every(cue => cue.family !== 'rank')))];
  const implied = named === null && impliedBy.length === 1 ? impliedBy[0] : null;
  const field = named ?? implied ?? (SORT_FIELDS.at(-1)[1].test(words) ? 'relevance' : null);
  const deciding = ['pair', 'plain', 'weak'].map(kind => cues.filter(cue => cue.kind === kind)).find(some => some.length) ?? [];
  let dir = deciding.length && deciding.every(cue => cue.dir === deciding[0].dir) ? deciding[0].dir : null;
  // A way word of another family than the field's: no way at all.
  if (field !== null && cues.some(cue => cue.family !== null && !SORT_FAMILY_FIELDS[cue.family].includes(field))) dir = null;
  if (field === 'relevance') dir = null;
  // A label that names two fields says no way: which field its way words speak of is not read.
  if (naming.length > 1) dir = null;
  const foreign = implied !== null && tokens.some((word, at) => /\p{L}/u.test(word) && !scaleOf(word) && !orderOf(word)
    && !SORT_JOIN.test(word) && !sortNeutralAt(tokens, at));
  // The bare field word ("Price", "Sort by date", "Average rating"): its field's words and filler only.
  const own = SORT_FIELDS.find(([one]) => one === field)?.[1];
  const bare = own !== undefined && tokens.some(word => own.test(word))
    && tokens.every((word, at) => !/\p{L}/u.test(word) || own.test(word) || sortNeutralAt(tokens, at));
  return { field, dir, said: dir !== null, named: named !== null, foreign, bare };
}

/** What a sort option's words (or a caller's) sort by and which way. */
export function sortSense(text) {
  const { field, dir, said } = sortReading(text);
  return { field, dir, said };
}

/**
 * SORT-OPTION-DIRECTION (0.10.4): does a sort label the control shows already sort the way a caller's sort asks? Only
 * where the label's own words say its field and its way, and both are the asked ones. A label that says no way is never
 * held, whatever its field's own way; nor is one whose field is unknown.
 */
export function sortOptionHolds(label, request) {
  const sense = sortSense(label), wanted = sortWanted(request);
  return sense.field !== null && sense.said && sense.field === wanted.field && sense.dir === wanted.dir;
}

// FILTER-COMMAND sort-query begin
export function sortQueryWitness(beforeHref, afterHref, wanted) {
  if (!wanted?.field) return false;
  try {
    const after = new URL(afterHref), before = beforeHref == null ? null : new URL(beforeHref);
    if (before && (before.origin !== after.origin || before.pathname !== after.pathname)) return false;
    const keyWords = key => key.normalize('NFKC').replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().replace(/[_-]+/gu, ' ').trim();
    const named = key => /^(?:sort|order)(?:\s+(?:by|field|key|order|direction|dir))?$/u.test(keyWords(key));
    const parts = [...after.searchParams].filter(([key]) => named(key));
    if (!parts.length || parts.some(([key]) => after.searchParams.getAll(key).length !== 1)) return false;
    const senses = parts.map(([,value]) => sortSense(value.replace(/[_-]+/gu, ' ')));
    if (before && !parts.some(([key,value],index) => before.searchParams.get(key) !== value
      && (senses[index].field === wanted.field || (wanted.dir != null && senses[index].dir === wanted.dir)))) return false;
    const fields = new Set(senses.map(one => one.field).filter(Boolean));
    const directions = new Set(senses.map(one => one.dir).filter(Boolean));
    return fields.size === 1 && fields.has(wanted.field) && (wanted.dir == null
      ? directions.size === 0 : directions.size === 1 && directions.has(wanted.dir));
  } catch { return false; }
}
export function sortOrderChanged(before, after) {
  if (!before || !after || (before.source && after.source && before.source !== after.source)) return false;
  // LIST-BINDING-0103 untitled begin
  // Cards whose names are drawn only in a link's label read with no title: where every card of both looks has none,
  // each card's own words name it (never a partial title set completed from words).
  const untitled = side => Array.isArray(side.titles) && side.titles.length > 0 && side.titles.every(one => one === '')
    && Array.isArray(side.texts) && side.texts.length === side.titles.length;
  if (untitled(before) && untitled(after)) return sortOrderChanged({ titles: before.texts }, { titles: after.texts });
  // LIST-BINDING-0103 untitled end
  const a = before.titles, b = after.titles;
  if (!Array.isArray(a) || !Array.isArray(b) || a.length < 2 || a.length !== b.length
    || a.some(one => typeof one !== 'string' || !one) || b.some(one => typeof one !== 'string' || !one)) return false;
  return JSON.stringify([...a].sort()) === JSON.stringify([...b].sort()) && a.some((one,index) => one !== b[index]);
}
// LIST-BINDING-0103 one-result begin
// A list of one result or none has no order to show. There, the address this act changed to carry exactly the asked
// sort (one field and its way, sortQueryWitness against the look before) is the results' answer; never where either
// look read more than one result, read no list, or the page's own count says more than one.
export function sortHeldWithoutOrder(before, now, wanted) {
  if (!before || !now || !wanted?.field || typeof before.url !== 'string' || typeof now.url !== 'string') return false;
  const small = results => Number.isSafeInteger(results?.shown) && results.shown <= 1
    && (results.number === null || results.number === undefined || results.number <= 1);
  return small(before.results) && small(now.results) && sortQueryWitness(before.url, now.url, wanted);
}
// LIST-BINDING-0103 one-result end
// FILTER-COMMAND sort-query end

/**
 * A caller's sort ("price", "-price", "lowest price", "newest",
 * "rating") as what it sorts by and which way: a field alone goes the way a
 * person means it (price, mileage, distance and names up; dates, years,
 * ratings, popularity down); a leading minus reverses it.
 */
export function sortWanted(request) {
  const raw = `${request ?? ''}`.trim();
  // (A format character before the leading minus is nothing: the minus is still the first thing given. Only the minus sign
  // itself, as before; the words handed back stay as given.)
  const reversed = /^\p{Cf}*-/u.test(raw);
  const sense = sortSense(reversed ? raw.slice(raw.indexOf('-') + 1) : raw);
  if (sense.field === null) return { field: null, dir: null, words: raw };
  let dir = sense.dir ?? SORT_DEFAULT_DIRECTION[sense.field] ?? null;
  if (reversed && dir !== null) dir = dir === 'asc' ? 'desc' : 'asc';
  if (reversed && sense.dir === null && dir === null) dir = 'desc';
  return { field: sense.field, dir, words: raw };
}

/**
 * The sort option a caller's sort names: the one that sorts by that field
 * that way; one that sorts by the field and says no way (a separate
 * direction switch sets it); a date's for a year's ("Newest" names both);
 * or ambiguous (several) or none.
 */
export function chooseSort(options, request) {
  const chosen = chooseSortAsRead(options, request);
  if (chosen.status !== 'none') return chosen;
  // H10 (additive only): where the sort's own labels named none, its options' names before their counts in words, each
  // unique among them (countedList), name it; the answer is the page's own label. Otherwise the answer stays none.
  const labels = options.map(option => (typeof option === 'string' ? option : option?.label));
  const counted = countedList(labels.map(label => ({ label })));
  if (counted === null) return chosen;
  const names = counted.options.map(option => option.label);
  const second = chooseSortAsRead(names, request);
  if (!['exact', 'field'].includes(second.status)) return chosen;
  return { ...second, option: labels[names.indexOf(second.option)] };
}
function chooseSortAsRead(options, request) {
  const wanted = sortWanted(request);
  const labels = options.map(option => (typeof option === 'string' ? option : option.label));
  // SORT-OPTION-DIRECTION (0.10.4): the same words are the same option only in the same way. A label whose words say
  // the other way is never the asked one ("Name (Z - A)" for "Name (A - Z)": matching drops "a" and the order); where
  // several share the words, the one in the asked order is ("Name (Z - A)" itself).
  const opposes = label => { const sense = sortSense(label); return sense.said && wanted.dir !== null && sense.dir !== wanted.dir; };
  const inOrder = text => facetWords(text, { keepStop: true }).join(' ');
  let exactWords = labels.filter(label => facetWords(label).join(' ') === facetWords(wanted.words).join(' ') && !opposes(label));
  if (exactWords.length > 1) {
    const ordered = exactWords.filter(label => inOrder(label) === inOrder(wanted.words));
    if (ordered.length === 1) exactWords = ordered;
  }
  if (exactWords.length > 1) return { status: 'ambiguous', candidates: exactWords, wanted };
  if (exactWords.length === 1) {
    const sense = sortSense(exactWords[0]);
    return { status: 'exact', option: exactWords[0], wanted,
      ...(!sense.said && sense.field !== null && SORT_DEFAULT_DIRECTION[sense.field] !== null ? { directionUnsaid: true } : {}) };
  }
  if (wanted.field === null) return { status: 'none', wanted };
  const senses = labels.map(label => ({ label, ...sortReading(label) }));
  // SORT-OPTION-DIRECTION (0.10.4): an option of a field the reader does not know ("Model (A - Z)") is never the sort of
  // one that names its field, nor of one that does not where an option of the field itself is offered.
  const wantedNamed = sortReading(wanted.words.replace(/^\s*-/u, '')).named;
  const fieldOnes = senses.filter(sense => sense.field === wanted.field), known = fieldOnes.filter(sense => !sense.foreign);
  const same = wantedNamed || known.length > 0 ? known : fieldOnes;
  const way = same.filter(sense => (sense.dir ?? SORT_DEFAULT_DIRECTION[sense.field]) === wanted.dir);
  const said = way.filter(sense => sense.said);
  // SORT-OPTION-DIRECTION (0.10.4): an option that says no way goes the field's own way only as the bare field word
  // ("Price", "Sort by date"); other words beside it ("Most Added", "Just in") may say a way the reader cannot read, so
  // such a lone option is no answer. (A veto only: several options that say no way stay ambiguous.)
  const pick = said.length > 0 ? said : way.length === 1 && !way[0].bare ? [] : way;
  if (pick.length === 1) return { status: pick[0].said || wanted.dir === null ? 'exact' : 'field', option: pick[0].label, wanted,
    ...(pick[0].said ? {} : { directionUnsaid: true }) };
  if (pick.length > 1) {
    const worded = pick.filter(sense => facetWords(wanted.words).every(word => facetWords(sense.label).includes(word)));
    // SORT-OPTION-DIRECTION (0.10.4): an option that says no way is never 'exact' for a way (as for one pick above).
    if (worded.length === 1) return { status: worded[0].said || wanted.dir === null ? 'exact' : 'field', option: worded[0].label, wanted,
      ...(worded[0].said ? {} : { directionUnsaid: true }) };
    // SORT-OPTION-DIRECTION (0.10.4): a sort that names its field ("name Z to A") is the option that names it too, not
    // one whose field only its way implies ("Model (Z - A)").
    const named = wantedNamed ? pick.filter(sense => sense.named) : [];
    if (named.length === 1) return { status: named[0].said || wanted.dir === null ? 'exact' : 'field', option: named[0].label, wanted,
      ...(named[0].said ? {} : { directionUnsaid: true }) };
    return { status: 'ambiguous', candidates: pick.map(sense => sense.label), wanted };
  }
  // One option by the field that says no direction (a sorter's "Price"
  // beside its direction switch). SORT-OPTION-DIRECTION (0.10.4): only the bare field word stands for that switch
  // (as above): "Bestsellers", "Release date" do; "First added", "Last added", "Just in" do not. The offer asks for the
  // switch and claims no way: without a switch refine refuses it (no_direction_control).
  const unsaid = same.filter(sense => !sense.said);
  if (unsaid.length === 1 && unsaid[0].bare) return { status: 'field', option: unsaid[0].label, wanted, directionUnsaid: true };
  // "Newest" of years: a date's sort asked where the page sorts by year.
  if (wanted.field === 'date') {
    const years = senses.filter(sense => sense.field === 'year' && (sense.dir ?? 'desc') === wanted.dir);
    if (years.length === 1) return { status: 'exact', option: years[0].label, wanted };
  }
  return { status: 'none', wanted };
}

const BOUND_WORDS = [[/^(?:max(?:imum)?|under|below|up to|at most|less than)\s+/iu, 'max'], [/\s+(?:max(?:imum)?|or less|and under|under)$/iu, 'max'],
  [/^(?:min(?:imum)?|over|above|at least|more than|from)\s+/iu, 'min'], [/\s+(?:min(?:imum)?|or more|and up|and above)$/iu, 'min']];

/**
 * A refine request as criteria: each filter's name and what it asks — words
 * (one or several), a number, yes/no, or a range {min, max} ("max price":
 * 25000 is price at most 25,000) — and the sort, when asked. Bounded.
 */
export function refineCriteria(input = {}) {
  const errors = [];
  const criteria = [];
  const filters = input.filters ?? {};
  if (filters === null || typeof filters !== 'object' || Array.isArray(filters)) {
    return { criteria, sort: null, errors: ['filters is an object: {"name": words | [words] | number | true | {"min":n,"max":n}}'] };
  }
  if (Object.keys(filters).length > 12) {
    return { criteria, sort: null, errors: [`at most 12 filters (${Object.keys(filters).length} asked): refine again with the rest`] };
  }
  for (const [rawName, value] of Object.entries(filters)) {
    let name = `${rawName}`.trim().slice(0, 80);
    let bound = null;
    for (const [pattern, side] of BOUND_WORDS) {
      if (pattern.test(name)) { name = name.replace(pattern, '').trim(); bound = side; break; }
    }
    if (!name) { errors.push(`a filter needs a name: ${JSON.stringify(rawName)}`); continue; }
    let want = null;
    if (typeof value === 'boolean') want = { kind: 'toggle', on: value };
    else if (typeof value === 'number' && Number.isFinite(value)) want = bound ? { kind: 'range', [bound]: value } : { kind: 'number', value };
    else if (typeof value === 'string' && value.trim()) {
      const number = bound ? rangeInputNumber(value) : null;
      // A bound that is a day or a year ("after 2022-01-01", "max year 2022"):
      // a range by its year, the day kept for a date box (range-bound.mjs).
      const dated = bound && number === null ? rangeBound({ op: 'read', bound: value }) : { kind: 'unread' };
      if (bound && number === null && dated.kind === 'unread') { errors.push(rangeBoundError(name)); continue; }
      want = number !== null ? { kind: 'range', [bound]: number }
        : dated.kind !== 'unread' ? { kind: 'range', [bound]: dated.year, ...(dated.kind === 'day' ? { days: { [bound]: dated.day } } : {}) }
          : { kind: 'words', values: [value.trim().slice(0, 80)] };
    } else if (Array.isArray(value) && value.length > 0 && value.length <= 12 && value.every(item => (typeof item === 'string' && item.trim())
      || (typeof item === 'number' && Number.isFinite(item)))) {
      want = { kind: 'words', values: value.map(item => `${item}`.trim().slice(0, 80)) };
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      const min = value.min ?? value.from ?? value.gte ?? null;
      const max = value.max ?? value.to ?? value.lte ?? null;
      // Each bound a number, else a day or a year (its year the number; the
      // day kept for a date box: {"min":"2022-01-01","max":"2022-12-31"}).
      const dated = { min: min === null ? null : rangeBound({ op: 'read', bound: min }), max: max === null ? null : rangeBound({ op: 'read', bound: max }) };
      const low = min === null ? null : rangeInputNumber(min) ?? (dated.min.kind === 'unread' ? null : dated.min.year);
      const high = max === null ? null : rangeInputNumber(max) ?? (dated.max.kind === 'unread' ? null : dated.max.year);
      if ((min !== null && low === null) || (max !== null && high === null) || (low === null && high === null)) {
        errors.push(rangeBoundError(name));
        continue;
      }
      if (low !== null && high !== null && low > high) { errors.push(`${name}: min is above max`); continue; }
      const days = Object.fromEntries(['min', 'max'].filter(side => dated[side]?.kind === 'day' && rangeInputNumber(side === 'min' ? min : max) === null).map(side => [side, dated[side].day]));
      if (days.min && days.max && days.min > days.max) { errors.push(`${name}: min is above max`); continue; }
      want = { kind: 'range', ...(low !== null ? { min: low } : {}), ...(high !== null ? { max: high } : {}), ...(Object.keys(days).length > 0 ? { days } : {}) };
    }
    if (want === null) { errors.push(`${name}: a value is words, [words], a number, true or false, or {"min","max"}`); continue; }
    criteria.push({ name, want });
  }
  const sort = typeof input.sort === 'string' && input.sort.trim() ? input.sort.trim().slice(0, 60) : null;
  if (input.sort !== undefined && input.sort !== null && sort === null) errors.push('sort is words: "price", "-price", "newest", "lowest mileage"');
  return { criteria, sort, errors };
}

// A discovery target must come from the reader's filter-region inventory.
// Name matches precede hidden value words, then the all-filters panel and
// breadth-first exploration. Hidden children wait for their visible parent.
export function facetInventoryCandidates(facts, criteria = [], sort = null) {
  const unresolved = criteria.filter(criterion => {
    const planned = planCriterion(facts, criterion);
    if (planned.status === 'unmapped') return chipApplied(facts, criterion) === null;
    if (planned.status !== 'mapped') return false;
    return planned.group.shown === false || planned.group.collapsed === true
      || Boolean(planned.plan.missing) || Boolean(planned.plan.loose?.length)
      || (planned.group.options ?? []).some(option => option.hidden &&
        (planned.plan.choose ?? [planned.plan.option]).includes(option.label));
  });
  const sortMissing = sort !== null && (!facts?.sort || facts.sort.shown === false);
  if (unresolved.length === 0 && !sortMissing) return [];
  // A sort with no visible control and no filter left to find: it sits in a
  // sort control's own container, an All filters panel or a "more" reveal,
  // never in a plain accordion of the page's filters (15 Oct 2026: collider's
  // sort spent 15 s opening eight of them, breadth first, for nothing).
  const sortOnly = unresolved.length === 0 && sortMissing;
  // A container that names the sort itself ("Sort by", "Order"), or the order
  // asked for, or hides that order's words: the sort's own, whatever its kind
  // (menshealth's "Newest" sits in a menu the scanner calls an accordion).
  const sortWords = sort !== null ? facetWords(`${sort}`, { keepStop: true }) : [];
  const sortNamed = container => sort !== null && (facetNameScore('sort', container.words) >= 60
    || facetNameScore('order', container.words) >= 60 || facetNameScore(`${sort}`, container.words) >= 60
    || (sortWords.length > 0 && sortWords.every(word => facetWords(container.hiddenWords ?? '', { keepStop: true }).includes(word))));
  const rank = container => {
    if (unresolved.some(criterion => facetNameScore(criterion.name, container.words) >= 60)) return 0;
    const words = facetWords(container.hiddenWords ?? '', { keepStop: true });
    if (unresolved.some(criterion => (criterion.want.values ?? [criterion.want.value]).filter(value => value !== undefined)
      .some(value => facetWords(value, { keepStop: true }).every(word => words.includes(word))))) return 1;
    if (sortMissing && (container.kind === 'sort' || sortNamed(container))) return 0;
    // A "more filters"/"show more filters" reveal, like an explicit "All
    // filters" panel, is never one accordion's — it is where a whole rest of
    // the page's facets wait unread. Tried before spending acts opening
    // plain accordions it has no name-or-word match with, never after.
    return container.kind === 'panel' || container.kind === 'more' ? 2 : 3;
  };
  const requestedDiscovery = (facts?.groups ?? []).some(group => group.optionScan?.exhaustive === false);
  // A requested read can know this More's choices even when no requested
  // facet button was admitted. Its provenance cannot classify a DIFFERENT
  // lazy/unmarked container, whose undiscovered contents are still unknown.
  const requestedContainer = container => requestedDiscovery
    || (Array.isArray(container.optionLabels) && container.optionLabels.length > 0);
  return (facts?.inventory?.containers ?? []).filter(container => container.closed && container.read !== true && container.shown !== false
    && (!sortOnly || ['sort', 'panel', 'more'].includes(container.kind) || sortNamed(container)))
    // (Within a rank, the container whose words are nearest an asked name first: "Ratings" before "Reviews" for Rating.)
    .map((container, index) => ({ container, index, rank: rank(container),
      near: Math.max(0, ...unresolved.map(criterion => facetNameScore(criterion.name, container.words))) }))
    .filter(entry => !requestedContainer(entry.container) || entry.container.kind !== 'more' || entry.rank <= 1
      || /\b(?:filters?|refinements?)\b/iu.test(entry.container.words))
    .sort((a, b) => a.rank - b.rank || b.near - a.near || (a.container.depth ?? 0) - (b.container.depth ?? 0) || a.index - b.index)
    .map(entry => entry.container);
}

// An approximation holds only inside every requested bound. This also
// classifies legacy nearest records conservatively when no bounds are given.
export function facetApproximation(bounds, used) {
  const sides = ['min', 'max'].filter(side => Number.isFinite(bounds?.[side]));
  return sides.length > 0 && sides.every(side => Number.isFinite(used?.[side])
    && (side === 'min' ? used[side] >= bounds[side] : used[side] <= bounds[side])) ? 'inside' : 'other';
}

const KIND_FITS = {
  words: ['options', 'toggle', 'select'],
  toggle: ['toggle', 'options'],
  number: ['options', 'select', 'range', 'slider', 'toggle'],
  range: ['range', 'slider', 'options', 'select'],
};
const numericOptions = group => (group.options ?? group.select?.options ?? []).filter(option => facetRange(option.label) !== null).length;

/**
 * Which group a criterion names, and what to do there — or why not. Groups
 * are named by their titles (with synonyms); a tie is broken only by the
 * page's own evidence (the group that offers the wanted words); a
 * criterion no title names is placed by its words when exactly one group
 * offers them. Answers { status: 'mapped', group, by, plan } or
 * { status: 'unmapped' | 'ambiguous' | 'failed', … }.
 */
// A group a person reaches from what shows: shown, or opened by a control
// that shows. (A look also reads hidden groups — a closed panel's, a nested
// group's, a responsive copy's — so the inventory knows what its containers
// hold; those are reached only through it.)
export function groupReachable(group) {
  return Boolean(group) && (group.shown !== false || (group.expanderAt !== undefined && group.expanderHidden !== true));
}

// Interpret scalar strings only after a boolean control has been identified.
// The reader marks non-stateful buttons `stateless`; radios/select choices
// retain their literal option semantics, including a choice called "On".
function stringToggle(want) {
  if (want.kind !== 'words' || want.values.length !== 1) return null;
  const value = want.values[0].toLowerCase();
  return /^(?:on|true|yes|1)$/u.test(value) ? true : /^(?:off|false|no|0)$/u.test(value) ? false : null;
}
function booleanOption(group, option) {
  if (!['options', 'toggle'].includes(group.kind) || !option) return false;
  if (['checkbox', 'switch'].includes(option.kind)) return true;
  if (option.kind === 'button') return option.toggle === true
    || (group.kind === 'toggle' && group.options?.length === 1 && option.stateless !== true);
  return group.kind === 'toggle' && group.options?.length === 1
    && !['radio', 'option', 'link'].includes(option.kind);
}

function thresholdView(facts) {
  const { thresholds, ...base } = facts;
  const groups = base.groups.slice();
  for (const [index, group] of thresholds) groups[index] = group;
  return { ...base, groups };
}
export function planCriterion(facts, criterion) {
  if (facts?.thresholds) facts = thresholdView(facts);
  // WRONGPICK: every caller gets the same sided answer (sidedAnswer, after literalPlanFor).
  // H10: where it has nothing, the second plan over the options' counted names (countedPlan), never in place of an answer.
  return countedPlan(facts, criterion, sidedAnswer(facts, criterion, planCriterionAsRead(facts, criterion)));
}
function planCriterionAsRead(facts, criterion) {
  // FACETS29: refine plans exactly as main, over main's own groups as main
  // reads them: never a group read past main's 48 (`beyond: true`, after
  // main's, so every index is main's), never a result item's mark.
  const groups = (facts?.groups ?? []).filter(group => group.beyond !== true)
    .map(({ item: _item, ...group }, index) => ({ ...group, index }));
  const { name, want } = criterion;
  // A year said as words ("Year": "2022") also fits a range of years (planned as that year, both sides).
  const yearWords = want.kind === 'words' && want.values.length === 1 && rangeBound({ op: 'read', bound: want.values[0] }).kind === 'year';
  const fits = group => group.kind === 'range' && group.thresholdForm
    ? group.range?.max?.exclusive === true && want.kind === 'range' && want.min === undefined && !want.days && Number.isFinite(want.max)
      && name.toLowerCase() === group.title.toLowerCase()
    : (KIND_FITS[want.kind].includes(group.kind) || (yearWords && ['range', 'slider'].includes(group.kind)))
    && !(want.kind === 'range' && ['options', 'select'].includes(group.kind) && numericOptions(group) === 0);
  // A group offers the wanted words when each is one of its options (the
  // same words, or its number); `loosely`, when longer words hold them.
  const offers = (group, loosely = false) => {
    const values = want.kind === 'words' ? want.values : want.kind === 'number' ? [want.value] : [];
    const options = group.options ?? group.select?.options ?? [];
    return values.length > 0 && values.every(value => options.some(option => {
      const match = optionMatch(optionMappingLabel(option), value);
      // (A bound that leaves the number out still offers it here, as before; the plan never chooses it alone.)
      return loosely ? match !== null : match === 'exact' || match === 'number' || match === 'bound';
    }));
  };
  // A look also reads groups no one reaches yet (a closed panel's, another
  // screen's copy): among candidates, those are weighed only where none a
  // person reaches is one — as main, which never read them, saw the page.
  const preferReached = (entries, of = entry => entry.group) => {
    const reached = entries.filter(entry => groupReachable(of(entry)));
    return reached.length > 0 ? reached : entries;
  };
  // TOGGLECHIP (0.10.4): a lone chip whose one label holds both what it
  // filters by and the value ("BBB Rated A+/A" for "BBB Rating": "A+"): the
  // label holds every word of the value and a distinctive word of the name
  // (pure/toggle-chip-match.mjs), and no other label or title on the page
  // does. Its plan is the one asking it by its own label would get ({"<label>":
  // true}), with what it was taken for and what else it lets through.
  const chipFor = () => {
    if (want.kind !== 'words') return null;
    const fit = [];
    for (const group of groups) {
      const lone = group.kind === 'toggle' && (group.options ?? []).length === 1;
      // Every label that merely holds the pair is a rival; the one taken must also meet the whole rule.
      for (const option of [...(group.options ?? []), ...(group.select?.options ?? [])]) {
        const label = withoutFacetCount(option.label);
        if (toggleChipMatch({ name, values: want.values, label, contains: true })) {
          fit.push({ group, option, match: toggleChipMatch({ name, values: want.values, label }), lone });
        }
      }
      if (!lone && toggleChipMatch({ name, values: want.values, label: group.title ?? '', contains: true })) fit.push({ group, option: null, lone: false });
      if (fit.length > 1) return null;
    }
    if (fit.length !== 1 || !fit[0].lone || !fit[0].match || !groupReachable(fit[0].group)) return null;
    const [{ group, option, match }] = fit;
    const own = planCriterion(facts, { name: option.label, want: { kind: 'toggle', on: true } });
    if (own.status !== 'mapped' || own.group.index !== group.index || own.plan.kind !== 'toggle' || own.plan.option !== option.label) return null;
    return { status: 'mapped', group: own.group, by: 'chip', plan: { ...own.plan, chip: { label: option.label, ...match } } };
  };
  // A yes/no names an option itself ("free shipping": true): the one option
  // whose words are the name.
  const stringOn = stringToggle(want);
  if (want.kind === 'toggle' || stringOn !== null) {
    const named = preferReached(groups.flatMap(group => (group.options ?? []).map(option => ({ group, option,
      score: facetNameScore(name, optionMappingLabel(option)) }))).filter(entry => entry.score >= 80 && ['options', 'toggle'].includes(entry.group.kind)));
    const tied = named.filter(entry => entry.score === Math.max(...named.map(one => one.score), 0));
    // REL0105 H3 R2: true copies of one control (one form owner or none, one type, one name, one value, the same words,
    // each the one of its key in its own group) are one filter, never an ambiguity: planned as the first one shown
    // (verificationBinding binds that copy and holds it only where every copy reads the asked state).
    const keyFor = option => `${option.name}\u0000${option.value}\u0000${option.kind}`;
    const copied = tied.length > 1 && tied.every(entry => entry.option.name && entry.option.value !== undefined
      && keyFor(entry.option) === keyFor(tied[0].option) && entry.option.form === tied[0].option.form
      && same(entry.option.label, tied[0].option.label)
      && (entry.group.options ?? []).filter(option => option.name && option.value !== undefined && keyFor(option) === keyFor(entry.option)).length === 1)
      && new Set(tied.map(entry => entry.group)).size === tied.length;
    const best = copied ? [tied.find(entry => entry.option.hidden !== true && entry.group.shown !== false) ?? tied[0]] : tied;
    if (best.length > 1 && (want.kind === 'toggle' || best.some(entry => booleanOption(entry.group, entry.option)))) {
      return { status: 'ambiguous', candidates: best.slice(0, 6).map(entry => ({ facet: entry.group.title, option: entry.option.label })) };
    }
    if (best.length === 1 && (want.kind === 'toggle' || booleanOption(best[0].group, best[0].option))) {
      const hit = best[0];
      // Plans address an action label. A count that distinguishes metadata
      // cannot make that label identify one of two different controls.
      const sameLabel = hit.group.options.filter(option => option.label === hit.option.label);
      if (sameLabel.length > 1) return { status: 'ambiguous', candidates: sameLabel.slice(0, 6)
        .map(option => ({ facet: hit.group.title, option: option.label })) };
      const rivals = preferReached([hit.group, ...groups.filter(group => group !== hit.group && fits(group)
        && facetNameScore(name, group.title) >= hit.score)], group => group).filter(group => group !== hit.group);
      if (rivals.length > 0) return { status: 'ambiguous', candidates: [hit.group, ...rivals].slice(0, 6)
        .map(group => ({ facet: group.title, kind: group.kind })) };
      return { status: 'mapped', group: hit.group, by: 'option', plan: { kind: 'toggle', option: hit.option.label,
        on: want.kind === 'toggle' ? want.on : stringOn } };
    }
  }
  const scored = preferReached(groups.map(group => ({ group, score: facetNameScore(name, group.title) }))
    .filter(entry => entry.score >= 60 && fits(entry.group))).sort((a, b) => b.score - a.score);
  let chosen = null;
  let by = 'name';
  if (scored.length > 0) {
    const top = scored.filter(entry => entry.score === scored[0].score);
    if (top.length === 1) chosen = top[0].group;
    else {
      // Distinct count-decorated titles collapsing to one name cannot be
      // distinguished by their counts, even if one offers the wanted value.
      if (new Set(top.map(entry => entry.group.title.toLowerCase())).size > 1
        && new Set(top.map(entry => mappingLabel(entry.group.title).toLowerCase())).size === 1) {
        return { status: 'ambiguous', candidates: top.slice(0, 6).map(entry => ({ facet: entry.group.title, kind: entry.group.kind })) };
      }
      const offering = top.filter(entry => offers(entry.group));
      const shownOnes = top.filter(entry => entry.group.shown !== false);
      if (offering.length === 1) { chosen = offering[0].group; by = 'name and option'; }
      else if (offering.length === 0 && shownOnes.length === 1 && top.length === 2
        && top.every(entry => entry.group.title.toLowerCase() === top[0].group.title.toLowerCase())) chosen = shownOnes[0].group;
      else {
        return { status: 'ambiguous', candidates: (offering.length > 1 ? offering : top).slice(0, 6)
          .map(entry => ({ facet: entry.group.title, kind: entry.group.kind })) };
      }
    }
  } else if (['words', 'number'].includes(want.kind)) {
    const exactly = preferReached(groups.filter(group => fits(group) && offers(group)), group => group);
    // TOGGLECHIP: no facet has the name and no option is the value: a lone chip whose label holds both.
    const chip = exactly.length === 0 ? chipFor() : null;
    if (chip !== null) return chip;
    const offering = exactly.length > 0 ? exactly : preferReached(groups.filter(group => fits(group) && offers(group, true)), group => group);
    if (offering.length === 1) { chosen = offering[0]; by = 'option'; }
    else if (offering.length > 1) {
      return { status: 'ambiguous', candidates: offering.slice(0, 6).map(group => ({ facet: group.title, kind: group.kind })) };
    }
  }
  if (chosen === null) {
    return { status: 'unmapped', available: groups.filter(groupReachable)
      .map(group => group.title).slice(0, 16) };
  }
  // A group-title synonym must not bypass a conflicting count on the one
  // boolean option the caller named (including a lone toggle's stripped title).
  const sole = chosen.options?.length === 1 ? chosen.options[0] : null;
  if ((want.kind === 'toggle' || stringOn !== null) && booleanOption(chosen, sole)
    && mappingLabels(name, optionMappingLabel(sole)) === null
    && facetNameScore(mappingLabel(name), mappingLabel(sole.label)) >= 80) {
    return { status: 'unmapped', available: groups.filter(groupReachable).map(group => group.title).slice(0, 16) };
  }
  // FILTER-COMMAND value-not-title begin
  // A lone disclosure named Brand/Size/etc names a container, not a value.
  // Literal words may only select an offered option; boolean requests retain
  // their explicit toggle semantics. Let ordinary popup discovery open it.
  // (RULING-FILTERCMD-0102-1115, correction B8: only where the option's words
  // ARE the title; a lone "Pickup today" under "Pickup" stays a value.)
  if (want.kind === 'words' && stringOn === null && chosen.kind === 'toggle' && chosen.options?.length === 1
    && optionMatch(optionMappingLabel(chosen.options[0]), chosen.title) === 'exact' && !offers(chosen)) {
    // TOGGLECHIP: the chip named by its own title words holds the value too ("Shipping": "Free" on "Free Shipping").
    const chip = chipFor();
    if (chip !== null && chip.group.index === chosen.index) return chip;
    return { status: 'unmapped', available: groups.filter(groupReachable).map(group => group.title).slice(0, 16) };
  }
  // FILTER-COMMAND value-not-title end
  return { status: 'mapped', group: chosen, by, plan: planFor(chosen, want) };
}

// What to do in a group for a wanted value, as far as the group's current
// look shows it; `need: 'more'` when the wanted words are not among the
// options shown yet.
function planFor(group, want) {
  const literal = literalPlanFor(group, want);
  const options = group.kind === 'select' ? group.select?.options ?? [] : group.options ?? [];
  const namedExactly = want.kind === 'words' && want.values.every(value => options.some(option =>
    ['exact', 'number', 'bound'].includes(optionMatch(optionMappingLabel(option), value))));
  if (namedExactly) return literal;
  // Wrapped labels already offered as literal candidates retain that answer:
  // loose/ambiguous is never promoted to a choice by range inference.
  const literalCandidate = group.kind === 'options'
    ? literal.loose?.length > 0 || literal.ambiguous?.length > 0
    : group.kind === 'select' && literal.ambiguous?.length > 0;
  if (literalCandidate) return literal;
  return rangeWordsPlan(group, want) ?? literal;
}
function literalPlanFor(group, want) {
  const options = group.options ?? [];
  const stringOn = stringToggle(want);
  if (stringOn !== null && options.length === 1 && booleanOption(group, options[0])) {
    return { kind: 'toggle', option: options[0].label, on: stringOn };
  }
  if (group.kind === 'range' || group.kind === 'slider') {
    // A year said as words ("Year": "2022") on a range of years is that year, both sides.
    if (want.kind === 'words' && want.values.length === 1 && rangeBound({ op: 'read', bound: want.values[0] }).kind === 'year') {
      const year = rangeBound({ op: 'read', bound: want.values[0] }).year;
      return { kind: group.kind, min: year, max: year };
    }
    if (want.kind === 'range') {
      return { kind: group.kind, ...(want.min !== undefined ? { min: want.min } : {}), ...(want.max !== undefined ? { max: want.max } : {}),
        ...(want.days ? { days: want.days } : {}) };
    }
    if (want.kind === 'number') {
      return group.kind === 'slider' && (group.slider?.length ?? 0) === 1
        ? { kind: 'slider', [group.slider[0].side ?? 'max']: want.value } : { kind: group.kind, min: want.value, max: want.value };
    }
  }
  if (group.kind === 'select') {
    const labels = group.select?.options ?? [];
    if (want.kind === 'range') {
      const { chosen, exact } = bucketsFor(labels, want, { multi: false });
      return chosen.length === 0 ? { kind: 'select', missing: true, options: labels.map(option => option.label) }
        : { kind: 'select', option: chosen[0].label, nearest: !exact };
    }
    const value = want.kind === 'words' ? want.values[0] : want.value;
    const matched = labels.filter(option => optionMatch(optionMappingLabel(option), value) !== null);
    // (A bound that leaves the number out still counts here, as before: beside another, the answer stays ambiguous.)
    const exact = matched.filter(option => ['exact', 'number', 'bound'].includes(optionMatch(optionMappingLabel(option), value)));
    const sameLabel = exact.length === 1 ? labels.filter(option => option.label === exact[0].label) : [];
    if (sameLabel.length > 1) return { kind: 'select', ambiguous: sameLabel.map(option => option.label) };
    // WRONGPICK: the one option a bare number names only as a bound leaving it out ("Under 21" for 21): asked, never chosen.
    if (exact.length === 1 && optionMatch(optionMappingLabel(exact[0]), value) === 'bound') {
      return { kind: 'select', ambiguous: matched.map(option => option.label), note: boundNote(value, matched.map(option => option.label)) };
    }
    if (exact.length === 1) return { kind: 'select', option: exact[0].label };
    // Several, or only longer words that hold it: asked, never chosen.
    if (exact.length > 1 || matched.length > 0) return { kind: 'select', ambiguous: (exact.length > 1 ? exact : matched).map(option => option.label) };
    return { kind: 'select', missing: true, options: labels.map(option => option.label) };
  }
  if (want.kind === 'range') {
    const { chosen, exact } = bucketsFor(options, want, { multi: group.multi === true });
    return chosen.length === 0 ? { kind: 'options', missing: [JSON.stringify(want)], need: 'more' }
      : { kind: 'options', choose: chosen.map(option => option.label), nearest: !exact };
  }
  if (want.kind === 'toggle') {
    const option = options.length === 1 ? options[0] : options.find(one => optionMatch(one.label, group.title) !== null) ?? null;
    return option ? { kind: 'toggle', option: option.label, on: want.on } : { kind: 'toggle', missing: true, options: options.map(one => one.label) };
  }
  const values = want.kind === 'words' ? want.values : [want.value];
  const choose = [];
  const missing = [];
  const ambiguous = [];
  const loose = [];
  let cutSaid = null;
  for (const value of values) {
    const matched = options.filter(option => optionMatch(optionMappingLabel(option), value) !== null);
    // (A bound that leaves the number out still counts here, as before: beside another, the answer stays ambiguous.)
    const exact = matched.filter(option => ['exact', 'number', 'bound'].includes(optionMatch(optionMappingLabel(option), value)));
    // Only longer words that hold the wanted ones ("Apple" in "Apple
    // CarPlay"): looked for further first (Show more, the facet's search),
    // then asked — never chosen, never the nearest.
    const sameLabel = exact.length === 1 ? options.filter(option => option.label === exact[0].label) : [];
    if (sameLabel.length > 1) ambiguous.push({ value, candidates: sameLabel.map(option => option.label).slice(0, 8) });
    // WRONGPICK: the one option a bare number names only as a bound leaving it out ("Under 21" for 21): asked, never chosen.
    else if (exact.length === 1 && optionMatch(optionMappingLabel(exact[0]), value) === 'bound') {
      cutSaid = boundNote(value, matched.map(option => option.label));
      loose.push({ value, candidates: matched.map(option => option.label).slice(0, 8) });
    } else if (exact.length === 1) choose.push(exact[0].label);
    else if (exact.length > 1) ambiguous.push({ value, candidates: exact.map(option => option.label).slice(0, 8) });
    else if (matched.length > 0) loose.push({ value, candidates: matched.map(option => option.label).slice(0, 8) });
    else missing.push(value);
  }
  return { kind: 'options', choose, ...(missing.length > 0 ? { missing, need: 'more' } : {}), ...(ambiguous.length > 0 ? { ambiguous } : {}),
    ...(loose.length > 0 ? { loose } : {}), ...(cutSaid && choose.length === 0 ? { note: cutSaid } : {}) };
}
// WRONGPICK (0.10.4) replies. Every note this item adds begins "the page offers " (the client renderer prints refine notes
// only of this item's and the chip's own forms); each names the options read and suggests their own words, nothing else.
const quoted = labels => [...new Set(labels)].slice(0, 6).map(label => JSON.stringify(label)).join(', ');
const boundNote = (value, labels) => `the page offers ${quoted(labels)}; ${JSON.stringify(`${value}`)} is a bound there that `
  + 'leaves the number out, so it was not taken; refine again with the option\'s own words; nothing was switched on';

// WRONGPICK (0.10.4, narrowed in the one correction round, 16 Nov). A yes is never taken for an option that is the asked
// name's OPPOSITE, and the opposite has one shape only: a negating word or prefix directly attached to the WHOLE asked name
// and nothing else of substance ("Non-smoking", "Nonsmoking", "No smoking", "Not smoking", "Without smoking", "Excluding
// shipping", "Unfurnished" or "Un-furnished" for "Furnished"; a count decoration aside, "(1K+)" included). A negator that belongs to another
// word ("No-contact delivery" for "Delivery", "No minimum free shipping", "No Cost EMI") is no opposite: those answer as
// they always did. A no is answered exactly as it always was (no switch is ever turned on for a no).
const NEGATING_WORDS = new Set(['no', 'not', 'non', 'without', 'excluding', 'un']);
const sideWords = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean).map(chipFold);
// REFINEOPPOSITES01015 (the routing seat, 7 Dec 2026: ONE opposite reader for every refine choice). Relational: an option
// opposes the asked value when the two say the same thing (the same words, each to its stem: "Availability" and
// "available", "Smoking" and "smoking") and exactly one of them is negated at its start: a negating word ("No smoking",
// "Not refundable", "Without pets") or a negating prefix on the first word, separated by a space, a hyphen, a soft hyphen,
// a format mark, or glued ("Non-smoking", "Nonsmoking", "No​smoking", "Unavailable", "Unlimited" against "Limited").
// A word asked as itself stays itself: "Unisex" against "Unisex", "Unlimited" against "Unlimited" (both negated, or both
// not, in every reading). A format mark between two letters may be a space or nothing: BOTH readings are made, and either
// one that opposes decides (the two-readings pattern of the secret classifier): never less than before. A negator that
// belongs to another word ("No-contact delivery" for "Delivery", "No minimum free shipping") says something else: no opposite.
const OPPOSITE_SUFFIXES = ['abilities', 'ibilities', 'ability', 'ibility', 'ations', 'ation', 'ables', 'ibles', 'able', 'ible',
  'ings', 'ing', 'ities', 'ity', 'ness', 'ments', 'ment', 'ers', 'er', 'ed', 'es', 's', 'e'];
const oppositeStem = word => {
  for (const suffix of OPPOSITE_SUFFIXES) if (word.endsWith(suffix) && word.length - suffix.length >= 3) return word.slice(0, -suffix.length);
  return word;
};
const GLUED_NEGATORS = ['non', 'not', 'no', 'un'];
// The readings of one text: a format mark read as nothing and as a space; then each read plain, and with a negating word
// or a glued negating prefix taken off its start. Each reading: { negated, core } (the stems of the words left).
function oppositeReadings(text, { also = [], stem = oppositeStem } = {}) {
  // (the one rule, and its second reading for this reader: a mark read as a space; reviewed in the guard's tables)
  const glued = `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '');
  const spaced = `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, ' ');
  // (round 2, M2: the page reader's own spaced reading of a label it glued, facts.spaced, joins the readings)
  const spellings = [...new Set([glued, spaced, ...also.filter(one => typeof one === 'string')])];
  const readings = [];
  for (const spelling of spellings) {
    const words = spelling.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean).map(chipFold);
    if (words.length === 0) continue;
    readings.push({ negated: false, core: words.map(stem) });
    if (NEGATING_WORDS.has(words[0]) && words.length > 1) readings.push({ negated: true, core: words.slice(1).map(stem) });
    for (const prefix of GLUED_NEGATORS) {
      if (words[0].startsWith(prefix) && words[0].length - prefix.length >= 3) {
        readings.push({ negated: true, core: [words[0].slice(prefix.length), ...words.slice(1)].map(stem) });
      }
    }
  }
  return readings;
}
const sameCore = (a, b) => a.length === b.length && a.every((word, at) => word === b[at]);
const oppositeLabel = label => mappingCount(label).base.replace(COUNT_DECORATION, '');
export function optionOpposes(name, label, { also = [] } = {}) {
  // (Counts stripped exactly as the grade check strips them: "(12)", "· 12", "(1K+)", "(10,000+)", "(2.3k)".)
  const asked = oppositeReadings(name), said = oppositeReadings(oppositeLabel(label), { also: also.map(oppositeLabel) });
  if (asked.length === 0 || said.length === 0) return false;
  // The same words in one reading each, plainly: the option IS the asked value ("Unisex" for "Unisex"), never its opposite.
  if (asked.some(one => !one.negated && said.some(other => !other.negated && sameCore(one.core, other.core)))) return false;
  if (asked.some(one => said.some(other => one.negated !== other.negated && sameCore(one.core, other.core)))) return true;
  // (Adjacency, the mythos seat's design input of 7 Dec: a negator applies to the word right after it.) A label that holds
  // the asked words with a negator directly on the first of them, and more words beside ("No pets allowed" for Pets,
  // "Non-smoking rooms" for Smoking), says the opposite too; a negator on another word ("No-contact delivery" for Delivery,
  // "No minimum free shipping" for Free shipping) does not, as before.
  return asked.some(one => !one.negated && said.some(other => !other.negated && negatedRun(other.core, one.core)));
}
// Whether `words` (stems) hold `run` with a negating word, or a glued negating prefix, directly on its first word, or
// "not" directly after its last.
const negatedRun = (words, run) => {
  if (run.length === 0) return false;
  for (let at = 0; at + run.length <= words.length; at += 1) {
    if (!run.every((word, index) => index === 0 || words[at + index] === word)) continue;
    const first = words[at];
    if (first === run[0] && at > 0 && NEGATING_WORDS.has(words[at - 1])) return true;
    // (a "not" directly AFTER the asked words takes them back too: "Smoking not allowed", "Breakfast not included")
    if (first === run[0] && words[at + run.length] === 'not') return true;
    if (first !== run[0] && GLUED_NEGATORS.some(prefix => first.startsWith(prefix) && oppositeStem(first.slice(prefix.length)) === run[0])) return true;
  }
  return false;
};
// The option that says what was asked, in another spelling ("Nonsmoking" for "Non-smoking"): the same core, negated alike.
// (Round 2, M1: compared UNSTEMMED, a negator's spelling aside: "Nonsmoking", "Non-smoking", "No smoking" say "Non-smoking";
//  "Smoke", "Smoked", "Park" share only a stem and never do.)
const optionSays = (name, label, { also = [] } = {}) => {
  const same = word => word;
  const asked = oppositeReadings(name, { stem: same }), said = oppositeReadings(oppositeLabel(label), { also: also.map(oppositeLabel), stem: same });
  return asked.some(one => said.some(other => one.negated === other.negated && sameCore(one.core, other.core)));
};
// A yes taken for a NEGATED option that holds none of the asked words ("Not refundable" for "Cancellation", the one switch of
// that facet): it would switch on a "not". Only a negating WORD counts here (a glued prefix is read only against the asked
// words, above): "Unisex" for "Gender" stays as it was.
// (A label the page reader read with a mark between its negator and the next word arrives glued, "Notrefundable": a glued
// "non" is read as the negating word it always is in English ("Nonrefundable"); a glued "not" only where what follows reads
// as a long adjective (-able, -ible, -ed, -ful, -ive, six letters at least), so "Notebook", "Notable", "Nothing", "Notice"
// are words of their own, as before.)
const gluedNegation = word => (word.startsWith('non') && word.length - 3 >= 4 ? word.slice(3)
  : word.startsWith('not') && /^.{2,}(?:able|ible|ed|ful|ive)$/u.test(word.slice(3)) && word.length - 3 >= 6 ? word.slice(3) : null);
const negatedElsewhere = (name, label, { also = [] } = {}) => {
  // (Round 3: the own-words guard over EVERY spelling: an asked value that any spelling of the label says plainly is never refused.)
  const askedCore = sideWords(name).map(oppositeStem);
  if ([label, ...also].some(spelling => sameCore(sideWords(oppositeLabel(spelling)).map(oppositeStem), askedCore))) return false;
  return [label, ...also].some(spelling => negatedElsewhereOne(name, spelling));
};
const negatedElsewhereOne = (name, label) => {
  let words = sideWords(oppositeLabel(label));
  const askedWords = sideWords(name);
  const asked = new Set(askedWords.map(oppositeStem));
  // (an asked value that is itself negated, or the option's own words: never this rule's)
  if (words.length === 0 || askedWords.length === 0 || NEGATING_WORDS.has(askedWords[0]) || gluedNegation(askedWords[0]) !== null
    || (askedWords.length === words.length && askedWords.every((word, at) => oppositeStem(word) === oppositeStem(words[at])))) return false;
  if (!NEGATING_WORDS.has(words[0])) {
    const rest = gluedNegation(words[0]);
    if (rest === null) return false;
    words = ['not', rest, ...words.slice(1)];
  }
  if (words.length < 2) return false;
  return !words.slice(1).some(word => asked.has(oppositeStem(word)));
};

// A plain yes is ambiguous for GRADES only: two or more of the page's switches (or of the facet the name names) that carry
// the asked name and differ by a number or a percent ("Discount 20% or more", "Discount 30% or more"). One switch whose
// label merely holds a number ("Free 2-day shipping", "Bluetooth 5.0", "Pets allowed (2 max)", a count such as "(1K+)")
// is matched for yes as it always was.
const COUNT_DECORATION = /\s*[([]\s*[\d.,]+\s*[kKmM]?\+?\s*[)\]]\s*$/u;
function gradeOf(name, label) {
  const own = mappingNumbers(mappingText(name));
  const numbers = mappingNumbers(mappingCount(label).base.replace(COUNT_DECORATION, '')).filter(number => !own.includes(number));
  return numbers.length > 0 ? numbers.join(' ') : null;
}
function gradesOffered(name, labels) {
  const graded = [...new Set(labels)].filter(label => gradeOf(name, label) !== null);
  return new Set(graded.map(label => gradeOf(name, label))).size >= 2 ? graded.slice(0, 6) : null;
}
const gradedNote = (name, candidates) => `the page offers ${quoted(candidates)}, grades of ${JSON.stringify(name)}: a plain yes `
  + 'names none of them, so none was taken; refine again with one grade\'s own words; nothing was switched on';
// The page reader's spaced reading of a label it glued (round 2, M2), whole or inside a longer label.
// (Round 5: the option's OWN spellings first (option.spellings, made by the reader for that label alone); the facts' index
//  only where no option of that label carries any, as for facts a caller built without them.)
const spacedOf = (facts, label, key = 'spaced') => {
  if (typeof label !== 'string') return [];
  const own = [];
  for (const group of Array.isArray(facts?.groups) ? facts.groups : []) {
    for (const option of Array.isArray(group?.options) ? group.options : []) {
      if (option?.label === label && Array.isArray(option.spellings?.[key])) own.push(...option.spellings[key].filter(one => typeof one === 'string'));
    }
  }
  if (own.length > 0) return [...new Set(own)].slice(0, 4);
  const table = facts?.[key] && typeof facts[key] === 'object' ? facts[key] : null;
  if (!table) return [];
  return Object.entries(table).filter(([glued]) => glued && label.includes(glued)).map(([glued, spaced]) => label.split(glued).join(spaced)).slice(0, 4);
};
function sidedAnswer(facts, criterion, result) {
  const { name, want } = criterion ?? {};
  const on = want?.kind === 'toggle' ? want.on === true : want?.kind === 'words' ? stringToggle(want) : null;
  if (on !== true || result?.status !== 'mapped') return result;
  const plan = result.plan ?? {};
  const groups = (facts?.groups ?? []).filter(group => group.beyond !== true && groupReachable(group));
  if (plan.kind === 'toggle' && typeof plan.option === 'string') {
    const also = spacedOf(facts, plan.option);
    if (optionOpposes(name, plan.option, { also })) {
      // REFINEOPPOSITES01015: the one option that says the asked value in another spelling is the one meant. (Round 2, M1:
      // only within the planned group, or among untitled sibling toggles (a lone switch's group is titled by its own label);
      // never in another titled facet.)
      const untitled = group => group?.kind === 'toggle' && (group.options ?? []).length === 1 && same(group.title, group.options[0]?.label);
      // (Round 4, the verify's N2: the planner hands back a COPY of its group, indexed among main's groups (never `beyond`),
      //  so the planned group is found by that index, never by identity; and the group a swap answers with is planned the
      //  same way: the planner's own copy when it is the planned group, else a copy with main's index.)
      const mainGroups = (facts?.groups ?? []).filter(group => group.beyond !== true);
      const planned = group => Number.isInteger(result.group?.index) && mainGroups.indexOf(group) === result.group.index;
      const sameFacet = group => planned(group) || (untitled(group) && untitled(result.group));
      const says = groups.filter(group => ['options', 'toggle'].includes(group.kind) && sameFacet(group)).flatMap(group => (group.options ?? [])
        .filter(option => typeof option.label === 'string' && !optionOpposes(name, option.label, { also: spacedOf(facts, option.label) })
          && optionSays(name, option.label, { also: spacedOf(facts, option.label) }))
        .map(option => ({ group, option })));
      if (says.length === 1 && says[0].option.label !== plan.option) {
        const { item: _item, ...copy } = says[0].group;
        const group = planned(says[0].group) ? result.group : { ...copy, index: mainGroups.indexOf(says[0].group) };
        return { ...result, group, plan: { ...plan, option: says[0].option.label } };
      }
      return { status: 'unmapped', available: groups.map(group => group.title).slice(0, 16), opposite: [plan.option],
        note: `the page offers ${JSON.stringify(plan.option)}, the opposite of ${JSON.stringify(name)}: yes; nothing was switched on` };
    }
    // (Round 3: the title rule relates the label to nothing, so it reads only the word breaks the page wrote (ZWSP, BOM): a
    //  soft hyphen or a joiner inside "Un(SHY)isex" under Fit is one word, as on the PC.)
    if (negatedElsewhere(name, plan.option, { also: spacedOf(facts, plan.option, 'broken') })) {
      return { status: 'unmapped', available: groups.map(group => group.title).slice(0, 16), opposite: [plan.option],
        note: `the page offers ${JSON.stringify(plan.option)}, which says "not": a yes for ${JSON.stringify(name)} is not it; nothing was switched on` };
    }
    if (gradeOf(name, plan.option) === null) return result;
    const grades = gradesOffered(name, [plan.option, ...groups.filter(group => ['options', 'toggle'].includes(group.kind))
      .flatMap(group => (group.options ?? []).map(option => option.label))
      .filter(label => facetNameScore(name, mappingLabel(label)) >= 60)]);
    return grades ? { status: 'ambiguous', candidates: grades, note: gradedNote(name, grades) } : result;
  }
  // A facet named by the name whose options are its grades ("Discount": "20% or more", "30% or more"): a yes is none of them.
  if (plan.kind === 'options' && (plan.choose ?? []).length === 0 && (plan.missing ?? []).length > 0) {
    const grades = gradesOffered(name, (result.group?.options ?? []).map(option => option.label));
    if (grades) return { status: 'ambiguous', candidates: grades, note: gradedNote(name, grades) };
  }
  return result;
}

// ---------------------------------------------------------------------------
// Acting on the page: the elements a look named, pressed with trusted input
// (the driver's pointer and keyboard), the page settled and looked at again
// after every act — a page that redraws its panel leaves no stale handle.

function within(promise, ms, fallback = null) {
  let timer = null;
  const settled = Promise.resolve(promise).catch(() => fallback);
  return Promise.race([settled, new Promise(resolve => {
    timer = setTimeout(() => resolve(fallback), Math.max(1, ms));
    timer.unref?.();
  })]).finally(() => clearTimeout(timer));
}
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
// SORTREAD0104: what `within` answers when a page read's own time bound ran out (never a read's own value).
const READ_CUT = Symbol('read cut');
const keyOf = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim().toLowerCase();
const same = (a, b) => keyOf(a) === keyOf(b);

// What a look named, to act on: the retained isolated-world scan yields that
// exact element when available; the unit-model fallback is checked by path.
// Input remains the driver's trusted locator/handle action, never a click by
// script and never a handle from the page's own world.
async function targetOf(page, check, path, sig, semantic = null, pinned = null, retainRequested = false) {
  // The isolated semantic scan may retain the exact node.  The fallback is
  // for unit-model callers only; it rechecks the path before trusted input.
  // Once a retained scan was requested, failure to recover its exact node is
  // terminal for this act.  Falling back to a locator would reintroduce the
  // ordinal-rebinding race this path exists to prevent.
  const locator = retainRequested ? null : page.locator(path);
  const handle = retainRequested ? pinned : (pinned ?? (typeof locator?.elementHandle === 'function' ? await locator.elementHandle() : locator));
  return {
    path,
    semantic,
    pinned: retainRequested || pinned !== null,
    check: async (what = null) => {
      if (!retainRequested || typeof handle?.evaluate !== 'function') return check({ path, sig, what });
      return handle.evaluate((node, mode) => {
        if (!node.isConnected) return { found: false, count: 0, same: false };
        const rect = node.getBoundingClientRect();
        const style = node.ownerDocument.defaultView?.getComputedStyle?.(node) ?? getComputedStyle(node);
        const shown = rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none'
          && (typeof node.checkVisibility !== 'function' || node.checkVisibility({ visibilityProperty: true }));
        let active = node.ownerDocument.activeElement;
        for (let depth = 0; active?.shadowRoot?.activeElement && depth < 20; depth += 1) active = active.shadowRoot.activeElement;
        const out = { found: true, count: 1, same: true, shown, focused: active === node,
          inDialog: Boolean(node.closest('[role="dialog"], dialog, [aria-modal="true"]')),
        };
        if (mode === 'value') {
          const number = value => Number.parseFloat(`${value ?? ''}`.replace(/,/gu, ''));
          const field = ['INPUT', 'SELECT', 'TEXTAREA'].includes(node.tagName);
          const value = field ? (node.type === 'password' ? null : `${node.value ?? ''}`) : node.getAttribute('aria-valuenow');
          out.value = value === null ? null : `${value}`.slice(0, 80);
          out.number = number(value);
          out.min = number(field ? node.getAttribute('min') : node.getAttribute('aria-valuemin'));
          out.max = number(field ? node.getAttribute('max') : node.getAttribute('aria-valuemax'));
        }
        return out;
      }, what).catch(() => ({ found: false, count: 0, same: false }));
    },
    locator: () => handle,
    dispose: async () => { await handle?.dispose?.().catch?.(() => {}); },
    attached: async () => {
      if (typeof handle?.evaluate !== 'function') return handle !== null;
      return handle.evaluate(node => node.isConnected === true).catch(() => false);
    },
  };
}
// Still the element the look named: found once, the same.
const sameElement = async (target, coveredControl = null) => {
  if (await target.attached() !== true) return false;
  await assertUncovered(target, coveredControl);
  if (target.pinned) return true;
  const seen = await target.check();
  return Boolean(seen?.found) && seen.count === 1 && seen.same === true;
};
// C10 (0.10.4): a native <select> is set through the driver (selectOption),
// which needs no pointer, so a cover over its box that is neither modal nor a
// consent tool (a sticky search bar) does not stop it. A consent or cookie
// tool, a modal dialog, or a cover not read as either still refuses as before.
const driverSetsUnder = cover => cover?.reason === 'control_covered'
  && cover.coveredBy?.modal === false && cover.coveredBy?.consent === false
  && cover.blocking?.modal !== true && cover.blocking?.kind !== 'consent';
const sameSelect = (target, coveredControl = null) => sameElement(target, typeof coveredControl !== 'function' ? coveredControl
  : async locator => { const cover = await coveredControl(locator); return driverSetsUnder(cover) ? null : cover; });

// A click a person makes. A layer over the page that takes the pointer (an
// open popup's backdrop) is closed with Escape, as a person would, and the
// click made again — never inside a dialog, where Escape would close it
// and what was chosen in it; a click the driver delivered before it went on
// to wait for a navigation happened. A control no pointer reaches is not
// pressed at all: the answer says so (`blocked`).
// No time left in refine (its op ended, or its deadline is at hand): no input.
const outOfTime = remaining => remaining() <= 250;
async function pressControl(page, target, remaining, coveredControl = null, once = false) {
  if (outOfTime(remaining)) return { missed: true, late: true };
  if (await target.attached() !== true) return { missed: true, replaced: true, preInputReplacement: true, reason: 'target_replaced' };
  const seen = await target.check();
  // Gone, redrawn into another element, or found twice (a shadow root's
  // child and its host's): nothing pressed; the next look finds it again.
  if (!seen?.found || seen.count !== 1 || seen.same !== true) return { missed: true, replaced: true, preInputReplacement: true, reason: 'target_replaced' };
  if (seen.shown === false) return { missed: true, hidden: true };
  // Before any input (including Escape), use the retained target's hit test.
  // Only this private sentinel unwinds refine; uncertain delivered acts never
  // enter the consent retry path.
  // FILTERFIX36 B2 begin
  // A native checkbox or radio whose own box cannot be pressed (parked outside the viewport, hidden, or under another
  // element) while its label is shown: the label is what a person presses, so it is pressed, once, in place of the
  // box (also where the press was aimed at that label, or at the row that is nothing but the box and its label).
  // The cover check is asked first, as for every refine press: where it says a modal dialog or a consent tool is in
  // the way (or cannot say what is), nothing is done here, and main's refusal and its consent recovery follow below.
  // Answers nothing for any other control, and never for a form's guarded send. The caller reads the input's state
  // as after any press.
  if (typeof filterFixActs === 'function' && filterFixActs() && typeof pressChoiceLabel === 'function' && typeof coverLayered === 'function'
    && !target.admitSubmit && !outOfTime(remaining)) {
    let coverUnread = false;
    const cover = await Promise.resolve().then(() => coveredControl?.(target.locator())).catch(() => { coverUnread = true; return { reason: 'control_covered' }; });
    // A layer the check names (a consent tool, a modal dialog, one it does not describe) is final for this rule: no
    // label press, and main's own check just below is handed this same answer instead of being asked again, so main
    // meets the layer once, as without the lane (the planner's ruling 6, round 5).
    if (coverLayered(cover) && !coverUnread && typeof coveredControl === 'function') {
      const ask = coveredControl;
      let handed = false;
      coveredControl = async locator => { if (!handed) { handed = true; return cover; } return ask(locator); };
    }
    const viaLabel = coverLayered(cover) || outOfTime(remaining) ? null
      : await pressChoiceLabel(target.locator(), { timeoutMs: Math.max(300, Math.min(2_000, remaining())), signal: target.fixSignal ?? null }).catch(() => null);
    // (A label press that may have gone is refine's uncertain press, reported exactly as main reports its own after
    // pointer delivery began: never replayed. R4-2.)
    if (viaLabel?.unconfirmed === true) return { missed: true, blocked: true, uncertain: true };
    if (viaLabel) { target.noteInput?.(); return { viaLabel: true }; }
  }
  // FILTERFIX36 B2 end
  let aim = await assertUncovered(target, coveredControl, remaining);
  // A first try short enough that a layer in the way costs little.
  const attempt = async ms => {
    if (outOfTime(remaining)) throw new Error('refine has no time left: nothing pressed (timeout)');
    const handle = target.locator();
    // (The free point holds for a guarded form send too: its admission checks
    // the form, the press's own hit test checks the point.)
    const options = { timeout: Math.max(300, Math.min(ms, remaining())), ...(aim ? { position: aim } : {}) };
    if (target.admitSubmit) {
      const admit = async () => !outOfTime(remaining) && await target.admitSubmit() === true
        && (!target.armSubmit || await target.armSubmit() === true) && !outOfTime(remaining);
      // The isolated actuator invokes this after scroll, stability and hit
      // preparation, immediately before its trusted pointer delivery.
      if (typeof handle.clickWithAdmission === 'function') return handle.clickWithAdmission(admit, options);
      if (await admit() !== true) throw Object.assign(new Error('form admission changed before input'), { code: 'isolated_dom_admission_refused' });
      // Direct driver callers also need phase admission. Model-only handles
      // lack pointer devices; the production isolated handle uses the branch
      // above, including frame-aware exact-node hit checks.
      if (page.mouse?.move && page.context && handle.scrollIntoViewIfNeeded && handle.boundingBox && handle.evaluate) {
        let session;
        try {
          await handle.scrollIntoViewIfNeeded(options);
          session = await page.context().newCDPSession(page);
          const box = await handle.boundingBox();
          if (!box) throw new Error('submit no longer has a pointer target');
          // Its centre, or the free point of its own box (from its padding box).
          const offset = await handle.evaluate((node, aim) => {
            const r = node.getBoundingClientRect();
            return aim ? { x: node.clientLeft + aim.x, y: node.clientTop + aim.y } : { x: r.width / 2, y: r.height / 2 };
          }, aim);
          const point = { x: box.x + offset.x, y: box.y + offset.y };
          const local = await handle.evaluate((node, offset) => { const r = node.getBoundingClientRect(); return { x: r.x + offset.x, y: r.y + offset.y }; }, offset);
          return await admittedPointerClick(page.mouse, point, async () => {
            const current = await handle.boundingBox();
            if (!current || ['x', 'y', 'width', 'height'].some(key => Math.abs(current[key] - box[key]) > 0.5)) return false;
            const hit = await handle.evaluate((node, point) => {
              if (!node.isConnected || node.disabled) return false;
              let root = node.getRootNode(), hit = root.elementFromPoint(point.x, point.y);
              while (hit?.shadowRoot) { const child = hit.shadowRoot.elementFromPoint(point.x, point.y); if (!child || child === hit) break; hit = child; }
              return hit === node || node.contains(hit);
            }, local);
            return hit === true && await handle.evaluate(pointerCaptureIsLocal) === true
              && await closedPointerCaptureIsAbsent(session) === true && await admit() === true;
          }, params => session.send('Input.dispatchMouseEvent', params), options);
        } catch (error) {
          throw Object.assign(new Error(`guarded form input stopped: ${String(error?.message ?? error)}`), { code: 'isolated_dom_admission_refused' });
        } finally {
          await session?.detach().catch(() => {});
        }
      }
    }
    return handle.click(options);
  };
  const guardedAttempt = async ms => {
    try { const result = await attempt(ms); target.noteInput?.(); return result; }
    finally {
      const submission = await target.finishSubmit?.();
      if (submission?.blocked) throw Object.assign(new Error('form changed during the press'),
        { code: 'form_changed_during_press' });
    }
  };
  // Delivered: the driver clicked and then waited for the navigation the
  // click began, or the document the element was in is gone. An element
  // the page replaced (a panel redrawn), or a path that found nothing in
  // time, was never clicked: the act is made again on a fresh look.
  const delivered = why => CLICK_DELIVERED.test(why) || /execution context was destroyed|target page, context or browser has been closed/iu.test(why);
  const replaced = why => /not attached to the dom|element is detached|node is detached/iu.test(why.split('\n')[0])
    // Locator retries log their resolution; an exact retained handle does
    // not. Its ordinary overlay/actionability timeout must still take the
    // Escape/blocked path, never be mistaken for a replacement.
    || (!target.pinned && /timeout/iu.test(why.split('\n')[0]) && !/locator resolved to/iu.test(why));
  // Once the retained handle entered pointer delivery, its effect is
  // uncertain: never replayed, and still named by a caller that discloses
  // its presses (`uncertain`).
  const uncertain = why => target.pinned && /performing click action/iu.test(why) && !/click action done/iu.test(why);
  try {
    await guardedAttempt(900);
    return { ...(target.coverRecovered ? { recovered: target.coverRecovered } : {}) };
  } catch (error) {
    let why = String(error?.message ?? error);
    if (error?.code === 'form_changed_during_press') return { missed: true, blocked: true, reason: 'form_changed_during_press' };
    if (error?.code === 'isolated_dom_admission_refused') return { missed: true, blocked: true, reason: 'form_admission_changed' };
    if (delivered(why)) { target.noteInput?.(); return { navigating: true }; }
    if (once) return { missed: true, blocked: true, ...(uncertain(why) ? { uncertain: true } : {}) };
    // IsolatedHandle.pointerAction reports this only before it calls the
    // mouse: its state/scroll/hit preparation found the held node gone.
    // One scoped semantic recovery is therefore safe; string-only detach
    // reports remain uncertain and are never replayed.
    if (error?.code === 'isolated_dom_not_attached') return { missed: true, replaced: true, preInputReplacement: true, reason: 'target_replaced' };
    // Once the retained handle entered pointer delivery, its effect is
    // uncertain. Do not replay that click; preprocessing/interception errors
    // have no such marker and may take the ordinary bounded retry below.
    // A detach after pointer delivery is still an uncertain press.
    if (uncertain(why)) return { missed: true, blocked: true, uncertain: true };
    if (replaced(why)) return { missed: true, replaced: true, reason: 'target_replaced' };
    // Hidden from a person: nothing to press.
    if (/not visible/iu.test(why.split('\n').slice(0, 12).join(' ')) && !/intercepts pointer events/iu.test(why)) {
      return { missed: true, hidden: true };
    }
    if (!/intercepts pointer events|timeout|not stable|unstable|outside of the viewport/iu.test(why)) throw error;
    // The driver's preparation may have scrolled an off-screen target under
    // a consent layer. Recheck after a proven pre-input interception, before
    // Escape can dismiss anything. Uncertain delivery returned above.
    // (Looked at anew: a centre come free is pressed at its centre.)
    if (/intercepts pointer events/iu.test(why)) aim = await assertUncovered(target, coveredControl, remaining);
    const escape = /intercepts pointer events/iu.test(why) && seen.inDialog !== true;
    if (escape && !outOfTime(remaining)) {
      await within(page.keyboard.press('Escape').then(() => target.noteInput?.()), 1_500);
      await pause(150);
    }
    try {
      await guardedAttempt(seen.inDialog === true ? 3_000 : 2_000);
      return escape ? { escaped: true } : {};
    } catch (again) {
      why = String(again?.message ?? again);
      if (delivered(why)) { target.noteInput?.(); return { navigating: true }; }
      if (again?.code === 'isolated_dom_not_attached') return { missed: true, replaced: true, preInputReplacement: true, reason: 'target_replaced' };
      if (uncertain(why)) return { missed: true, blocked: true, uncertain: true };
      if (replaced(why)) return { missed: true, replaced: true, reason: 'target_replaced' };
    }
    return { missed: true, blocked: true };
  }
}

/**
 * How many results a count sentence says: the total after a shown range
 * ("Showing 1–24 of 312" is 312), the first of "4 of 32 products" (four
 * match), else its first number ("312 results").
 */
export function resultCount(says) {
  const text = `${says ?? ''}`;
  const range = /\d[\d,]*\s*(?:-|–|to)\s*\d[\d,]*\s*(?:of|out of|\/)\s*(\d[\d,]*)/iu.exec(text);
  if (range) return facetNumber(range[1]);
  const part = /(\d[\d,]*)\s+(?:of|out of)\s+\d[\d,]*/iu.exec(text);
  if (part) return facetNumber(part[1]);
  // Count sentences have prose around their number; range values do not.
  // Extract a whole count token here instead of making the quantity reader
  // scan arbitrary text (which could restart inside an exponent or decimal).
  const count = /(?:^|[^\p{L}\p{N}.,+-])(\d[\d,]*(?:\.\d+)?(?:\s?k)?)(?![\p{L}\p{N}.,])/iu.exec(text);
  return facetNumber(count?.[1]);
}

// A list's first records as refine compares them: a card's title, price and
// words; a table's row by its cells (its title the column that names it, else
// its first cell; its price the column that says price).
const PRICE_WORDS = /[$€£¥₹]\s?\d|\d\s?(?:usd|eur|gbp)\b/iu;
function listRecords(list) {
  if (Array.isArray(list?.items)) {
    return list.items.slice(0, 6).map(item => ({ title: `${item.title ?? ''}`, price: `${item.price ?? ''}`, text: `${item.text ?? ''}` }));
  }
  if (Array.isArray(list?.rows)) {
    const columns = (list.columns ?? []).map(column => `${column ?? ''}`);
    const named = pattern => columns.findIndex(column => pattern.test(column));
    const titleAt = named(/\b(?:name|title|product|model|item)\b/iu);
    const priceAt = named(/\b(?:price|cost|amount|fee)\b/iu);
    return list.rows.slice(0, 6).map(row => {
      const cells = (Array.isArray(row) ? row : []).map(cell => `${cell ?? ''}`);
      const price = priceAt >= 0 ? cells[priceAt] ?? '' : cells.find(cell => PRICE_WORDS.test(cell)) ?? '';
      return { title: cells[titleAt >= 0 ? titleAt : 0] ?? '', price, text: cells.join(' · '), cells };
    });
  }
  return [];
}

/**
 * What a look says of the results: the page's own count, else the list's;
 * the list's first records (their identity: title and price, and the words a
 * sort's values are read from). A list whose items are the facets' own
 * options or chips (a panel read as the page's biggest list) says nothing of
 * the results.
 */
// Whether a list read as the page's is the facets' own: most of its items
// are the facets' options, their titles, the sort's or its options, or the
// chips (a panel of facets read as the page's biggest list).
export function facetsOwnList(facts, list) {
  const records = listRecords(list);
  const own = new Set([...(facts?.groups ?? []).flatMap(group => [group.title, ...(group.options ?? []).map(option => option.label)]),
    ...(facts?.sort ? [facts.sort.label, ...(facts.sort.options ?? []).map(option => option.label)] : []),
    ...(facts?.chips ?? []).map(chip => chip.text),
    ...(facts?.inventory?.containers ?? []).flatMap(container => container.optionLabels ?? [])].map(keyOf).filter(Boolean));
  return records.length > 0 && records.filter(record => own.has(keyOf(record.title))).length * 2 >= records.length;
}

// Standing URL evidence for a literal option needs its OWN named field,
// every requested value, and whole values. This is not a made-up "before"
// passed to the delta-only addressWitness contract. State is still checked
// independently by verifyCriterion; a URL alone never supplies that state.
export function namedFacetURLCarries(beforeHref, afterHref, target) {
  if (!['options', 'toggle'].includes(target?.kind) || target.on === false || !Array.isArray(target.labels)
    || target.labels.length === 0 || target.labels.length > 24) return false;
  const words = value => `${value ?? ''}`.normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}]+/gu)?.join(' ') ?? '';
  const fold = value => value.length > 3 && value.endsWith('s') ? value.slice(0, -1) : value;
  const title = words(target.title).split(' ').filter(Boolean).map(fold);
  if (!title.length) return false;
  const banned = /(?:^|[_-])(?:utm|q|query|search|keyword|token|session|ref|source|campaign|page|limit|offset)(?:$|[_-])/iu;
  const names = key => !banned.test(key) && words(key).split(' ').some(word => title.includes(fold(word)));
  const matches = value => value.split(/[,|;]/u).map(words);
  const carried = href => {
    if (typeof href !== 'string' || href.length > 4096) return false;
    let url; try { url = new URL(href); } catch { return false; }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return false;
    const fields = [];
    for (const [key, value] of [...url.searchParams].slice(0, 100)) {
      if (banned.test(key)) continue;
      if (names(key)) fields.push([key, value]);
      // Some generic catalogues put named facets inside one query value.
      for (const part of value.split(/[|;,]|\s+(?=[\p{L}][\p{L}\p{N}_-]{0,40}:)/u)) {
        const at = part.indexOf(':');
        if (at > 0 && at < part.length - 1 && names(part.slice(0, at))) fields.push([part.slice(0, at), part.slice(at + 1)]);
      }
    }
    const steps = url.pathname.split('/').filter(Boolean).map(step => { try { return decodeURIComponent(step); } catch { return ''; } });
    for (let i = 0; i < steps.length - 1; i += 1) if (!steps.slice(0,i).some(step => /^(?:search|query|keywords?)$/u.test(words(step)))
      && names(steps[i]) && words(steps[i]).split(' ').length === 1) fields.push([steps[i], steps[i+1]]);
    // Duplicated named fields are ambiguous, not permission to pick one.
    if (new Set(fields.map(([key]) => words(key))).size !== fields.length) return false;
    const offered = fields.flatMap(([,value]) => matches(value));
    return target.labels.every(label => words(label) && offered.includes(words(label)));
  };
  if (beforeHref != null) {
    try {
      const before = new URL(beforeHref), after = new URL(afterHref);
      if (!['http:', 'https:'].includes(before.protocol) || before.username || before.password || before.origin !== after.origin) return false;
    } catch { return false; }
  }
  return carried(afterHref) && (beforeHref == null || !carried(beforeHref));
}

export function resultsOf(facts, list) {
  const records = listRecords(list);
  const facets = facetsOwnList(facts, list);
  const kept = facets ? [] : records;
  // (Of a list that is the facets' own, nothing: not its items, not its size,
  // not its words — only the page's own count.)
  const says = facts?.count?.says ?? (facets ? null : list?.says) ?? null;
  const number = Number.isFinite(facts?.count?.number) ? facts.count.number : says ? resultCount(says) : null;
  const sample = kept.map(record => `${record.title}|${record.price}`).join('\n');
  return { says, number: Number.isFinite(number) ? number : null, shown: !facets && Number.isSafeInteger(list?.count) ? list.count : null, sample,
    titles: kept.map(record => keyOf(record.title)), texts: kept.map(record => keyOf(record.text)),
    records: kept, ...(Array.isArray(list?.columns) ? { columns: list.columns.map(column => `${column ?? ''}`) } : {}) };
}

// The values a sort orders the results by, read from each record's own
// words where it shows them (a price, a year, a mileage, a rating, a
// distance, a discount, a date; a name is its title): one per record, null
// where it shows none.
const SORT_COLUMNS = {
  price: /\b(?:price|cost|amount|fee)\b/iu, name: /\b(?:name|title|product|model)\b/iu, year: /\byear\b/iu,
  mileage: /\b(?:mileage|miles|odometer|km)\b/iu, rating: /\b(?:rating|stars?|score|reviews?)\b/iu, distance: /\bdistance\b/iu,
  discount: /\b(?:discount|off|saving)\b/iu, date: /\b(?:date|posted|listed|added|published|updated)\b/iu,
};
const MONTHS = 'jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec';
function valueIn(text, field) {
  const words = `${text ?? ''}`;
  const number = pattern => {
    const match = pattern.exec(words);
    if (!match) return null;
    const value = Number(`${match[1]}`.replace(/,/gu, ''));
    return Number.isFinite(value) ? value * (match[2] && /k/iu.test(match[2]) ? 1_000 : 1) : null;
  };
  switch (field) {
    case 'price': return PRICE_WORDS.test(words) ? facetNumber(/[$€£¥₹]\s?\d[\d,]*(?:\.\d+)?|\d[\d,]*(?:\.\d+)?\s?(?:usd|eur|gbp)\b/iu.exec(words)?.[0]) : null;
    case 'year': return number(/\b((?:19[5-9]|20[0-4])\d)\b/u);
    case 'mileage': return number(/(\d[\d,]*(?:\.\d+)?)\s*(k)?\s*(?:mi\b|miles\b|km\b|kilomet\w*)(?!\s+(?:away|from)\b)/iu);
    case 'distance': return number(/(\d[\d,]*(?:\.\d+)?)\s*(k)?\s*(?:mi|miles|km)\s+(?:away|from)\b/iu);
    case 'rating': return number(/(\d(?:\.\d+)?)\s*(?:\/\s*5\b|out of 5\b|stars?\b|★)/iu) ?? number(/\brated\s+(\d(?:\.\d+)?)/iu);
    case 'discount': return number(/(\d{1,2})\s*%\s*off\b/iu);
    case 'date': {
      const iso = /\b(\d{4}-\d{2}-\d{2})\b/u.exec(words)?.[1];
      const said = iso ?? new RegExp(`\\b(?:(?:${MONTHS})[a-z]*\\.?\\s+\\d{1,2},?\\s+\\d{4}|\\d{1,2}\\s+(?:${MONTHS})[a-z]*\\.?\\s+\\d{4})\\b`, 'iu').exec(words)?.[0];
      const time = said ? Date.parse(said) : Number.NaN;
      return Number.isFinite(time) ? time : null;
    }
    default: return null;
  }
}
export function sortValues(results, field) {
  const records = results?.records ?? [];
  const columns = results?.columns ?? null;
  const column = columns && SORT_COLUMNS[field] ? columns.findIndex(name => SORT_COLUMNS[field].test(name)) : -1;
  const values = records.map(record => {
    if (column >= 0 && Array.isArray(record.cells)) {
      const cell = record.cells[column] ?? '';
      return field === 'name' ? (keyOf(cell) || null) : valueIn(cell, field) ?? facetNumber(cell);
    }
    if (field === 'name') return keyOf(record.title) || null;
    // (A was/now pair sells at its NOW amount: VALUEREAD, pricePair.)
    if (field === 'price') return pricePair(record) ?? facetNumber(record.price) ?? valueIn(record.text, 'price');
    return valueIn(record.title, field) ?? valueIn(record.text, field);
  });
  // VALUEREAD (0.10.4): a card's value in a form valueIn does not read (cardValues); a table's column stays as it was.
  return column >= 0 ? values : cardValues(records, field, values);
}
/**
 * The way a list's values go: 'asc' or 'desc' (equal neighbours allowed; up
 * to two leading records set apart — a list's sponsored or pinned first
 * items), 'mixed' where they go neither way, null where too few say a value
 * (fewer than three, or all equal) to tell.
 */
export function valuesOrder(values) {
  return valuesRun(values).order;
}
// The same, with how many leading values it set apart and how many values
// its way rests on.
export function valuesRun(values) {
  const said = (values ?? []).filter(value => value !== null && value !== undefined && value !== '');
  if (said.length < 3) return { order: null, skipped: 0, said: said.length };
  const compare = (a, b) => (typeof a === 'number' && typeof b === 'number' ? a - b : `${a}`.localeCompare(`${b}`, undefined, { numeric: true }));
  if (said.every(value => compare(value, said[0]) === 0)) return { order: null, skipped: 0, said: said.length };
  for (let skip = 0; skip <= 2 && said.length - skip >= 3; skip += 1) {
    const rest = said.slice(skip);
    if (rest.every(value => compare(value, rest[0]) === 0)) continue;
    if (rest.every((value, index) => index === 0 || compare(value, rest[index - 1]) >= 0)) return { order: 'asc', skipped: skip, said: rest.length };
    if (rest.every((value, index) => index === 0 || compare(value, rest[index - 1]) <= 0)) return { order: 'desc', skipped: skip, said: rest.length };
  }
  return { order: 'mixed', skipped: 0, said: said.length };
}
// Whether a list's prices can be read as one each: a card that shows two
// (a price struck through beside the one it sells at) cannot be, unless its
// own words say which it sells at now (a was/now pair: pricePair). Counted as
// amounts: the price a card's record holds is also in its words, and the
// same amount said twice ("$44.00", "$44.00 USD") is one price.
const MONEY = /[$€£¥₹]\s?\d[\d,]*(?:\.\d+)?|\d[\d,]*(?:\.\d+)?\s?(?:usd|eur|gbp)\b/giu;
export const pricesPlain = results => (results?.records ?? []).every(record => new Set((`${record.price ?? ''} ${record.text ?? ''}`.match(MONEY) ?? [])
  .map(amount => Number(amount.replace(/[^\d.]/gu, '')))).size <= 1 || pricePair(record) !== null);
// VALUEREAD (0.10.4, main's ruling 17 Nov 12:05Z). A card's was/now pair: exactly two amounts in its words, one said
// after "was" and the other after "now" (the form's own words, 'Was $X Now $Y', either first): it sells at the NOW
// amount. Any other card with two amounts (a struck price beside the price, a member's price, a saving) is no pair.
const SAID_WAS = /(?:^|[^\p{L}])was[\s:·]*$/iu;
const SAID_NOW = /(?:^|[^\p{L}])now[\s:·]*$/iu;
function pricePair(record) {
  const words = `${record?.price ?? ''} ${record?.text ?? ''}`;
  if (!/now/iu.test(words) || !/was/iu.test(words)) return null;
  const said = [...words.matchAll(MONEY)];
  const amount = match => Number(match[0].replace(/[^\d.]/gu, ''));
  if (said.length < 2 || new Set(said.map(amount)).size !== 2) return null;
  const after = pattern => new Set(said.filter(match => pattern.test(words.slice(Math.max(0, match.index - 16), match.index))).map(amount));
  const was = [...after(SAID_WAS)], now = [...after(SAID_NOW)];
  if (was.length !== 1 || now.length !== 1 || was[0] === now[0]) return null;
  const sells = said.find(match => amount(match) === now[0]);
  return facetNumber(sells[0].trim()) ?? now[0];
}
// The values of the cards valueIn and a card's own price leave unread, read by the range module's own figures and
// units (amountsRead): a score on a stated scale ("IMDb 8.1/10", "7 out of 10": its share of five); a time ago ("3
// days ago", "an hour ago": that long before now, a month or a year back by the calendar); and, where a rating or a
// price is asked, a bare decimal ("4.50") in a card's words besides its title, touching no letter, figure, slash or
// percent. One reading of a form per card (two say none); a list's scores on one scale, of 5 or more, and its bare
// ratings each at most 5 (the range module's rule for a rating said without stars), or none of them read. A value
// read before reads the same; a card none of these reads stays unread.
const SCALE_BETWEEN = /^\s*(?:\/|out of)\s*$/u;
const AGO_AFTER = /^\s*ago(?![\p{L}])/u;
// (Reader's remedy, 17 Nov: a word set against a figure, at most a space away, says what the figure counts: after it a
// unit the range module does not know or another word ("1.2 GHz", "8.7 Excellent", "3/10 left", "1.5 % off"), before a
// bare one its label ("Version 1.2"). Such a figure is no value of the field asked, and the card that shows it says none
// (it still counts as the card's one reading of that form): unread, as on the base.)
const WORD_AFTER = /^\s?[\p{L}%]/u;
const WORD_BEFORE = /[\p{L}]\s?$/u;
const plainly = one => (one && !one.worded ? one : null);
// (A first look for a form's own marks: a card without them can say none, and is not spelled.)
const FORM_MARKS = { rating: /\d\s*(?:\/|out of)\s*\d|\d[.,]\d/iu, date: /ago/iu, price: /\d[.,]\d/u };
function cardValues(records, field, values) {
  const out = cardValuesRead(records, field, values);
  // (A new reading that cannot show an order by itself, one value for every card it read, is not taken: it would only
  // silence what the page says of its sort. Reader's remedy, 17 Nov.)
  return new Set(out.filter((value, index) => value !== values[index])).size >= 2 ? out : values;
}
function cardValuesRead(records, field, values) {
  if (field !== 'rating' && field !== 'date' && field !== 'price') return values;
  const unread = values.flatMap((value, index) => (value !== null && value !== undefined) || !FORM_MARKS[field].test(`${records[index]?.title ?? ''} ${records[index]?.text ?? ''}`) ? [] : [index]);
  if (unread.length === 0) return values;
  // The words read: a card's title, then its other words (as valueIn reads them); a bare decimal from its words less
  // its title (a title holds model numbers).
  const rest = record => {
    const name = `${record.title ?? ''}`.trim(), text = `${record.text ?? ''}`;
    return name && text.includes(name) ? text.replace(name, ' ') : text;
  };
  const stride = field === 'rating' ? 3 : field === 'date' ? 2 : 1;
  const parts = record => [`${record.title ?? ''}`, `${record.text ?? ''}`, rest(record)].slice(field === 'price' ? 2 : 0, field === 'date' ? 2 : 3);
  const { style, texts } = amountsRead(unread.flatMap(index => parts(records[index])));
  const first = lists => { for (const list of lists) if (list.length) return list.length === 1 ? list[0] : null; return null; };
  const scales = ({ text, amounts }) => amounts.flatMap((a, at) => {
    const b = amounts[at + 1];
    if (!b || [a, b].some(one => one.unit !== null || one.kilo || one.plus || one.value === null) || !/^\d+$/u.test(b.raw) || b.value < 5 || a.value > b.value) return [];
    return SCALE_BETWEEN.test(text.slice(a.end, b.at)) && !/[\p{N}/.,]/u.test(text[a.at - 1] ?? '') && !/^\s*\//u.test(text.slice(b.end))
      ? [{ score: a.value, scale: b.value, worded: WORD_AFTER.test(text.slice(b.end)) }] : [];
  });
  const agos = ({ text, amounts }) => amounts.filter(one => (one.family === 'time' || one.family === 'months') && one.value !== null && !one.plus
    && AGO_AFTER.test(text.slice(one.end)));
  const bares = ({ text, amounts }) => amounts.filter(one => one.unit === null && !one.kilo && !one.plus && one.value !== null
    && one.raw.includes(style === 'europe' ? ',' : '.') && !/[\p{L}\p{N}/.,#]/u.test(text[one.at - 1] ?? '') && !/^[\p{L}\p{N}/%]/u.test(text.slice(one.end)))
    .map(one => ({ ...one, worded: WORD_AFTER.test(text.slice(one.end)) || WORD_BEFORE.test(text.slice(0, one.at)) }));
  const of = place => texts.slice(place * stride, place * stride + stride);
  const out = [...values];
  if (field === 'date') {
    const now = Date.now();
    const before = one => {
      if (one.family === 'time') return now - one.value * one.factor * 60_000;
      const back = new Date(now);
      back.setUTCMonth(back.getUTCMonth() - one.value * one.factor);
      return back.getTime();
    };
    unread.forEach((index, place) => { const one = first(of(place).map(agos)); if (one) out[index] = before(one); });
    return out;
  }
  if (field === 'rating') {
    const said = unread.map((index, place) => of(place).slice(0, 2).map(scales));
    const scored = said.map(lists => plainly(first(lists)));
    const scaled = new Set(scored.filter(Boolean).map(one => one.scale));
    const bare = unread.map((index, place) => (said[place].some(list => list.length) ? null : plainly(first([bares(of(place)[2])]))));
    const fiveStar = bare.every(one => one === null || one.value <= 5);
    unread.forEach((index, place) => {
      if (scored[place] && scaled.size === 1) out[index] = (scored[place].score / scored[place].scale) * 5;
      else if (bare[place] && fiveStar) out[index] = bare[place].value;
    });
    return out;
  }
  unread.forEach((index, place) => { const one = plainly(first([bares(of(place)[0])])); if (one) out[index] = one.value; });
  return out;
}
// The list's first items, compared where both looks read them: by their
// titles, on the records both hold (a read its bound cut to fewer records is
// no other list), past the first two where four or more were read (a list's
// sponsored or rotating first places); or by how many the list holds.
const itemsDiffer = (before, after) => {
  if (!before || !after) return null;
  // (Two looks that read two lists — a list drawn late in place of another —
  // say nothing of each other.)
  if (before.source && after.source && before.source !== after.source) return null;
  const shown = Number.isSafeInteger(before.shown) && Number.isSafeInteger(after.shown) && before.shown !== after.shown;
  const x = before.titles ?? [];
  const y = after.titles ?? [];
  const n = Math.min(x.length, y.length);
  if (n < 2) return shown ? true : null;
  const from = n >= 4 ? 2 : 0;
  const pairs = x.slice(from, n).map((title, index) => [title, y[from + index]]).filter(([a, b]) => a && b);
  if (pairs.length === 0) return shown ? true : null;
  return shown || pairs.some(([a, b]) => a !== b);
};
// The results changed: the page's own count when both looks have one (its
// words may say more that changes on every search — "found in 3ms" — the
// number is the count); else its words where both say them, or the list's
// first items. A look that read no list says nothing either way.
const resultsChanged = (before, after) => {
  if (!before || !after) return false;
  if (before.number !== null && after.number !== null) return before.number !== after.number;
  if (before.says && after.says && before.says !== after.says) return true;
  return itemsDiffer(before, after) === true;
};
// The results reordered (a sort), or another list shown (a filter): the
// first items — a list whose count stays (a page of 24 whatever the
// filters) or that says none shows it this way.
const resultsReordered = (before, after) => itemsDiffer(before, after) === true;
const listChanged = resultsReordered;
// The results as they were: the same count and the same first items, where
// both looks say them (a look that read no list says nothing).
const sameResults = (a, b) => {
  if (!a || !b) return false;
  const counted = a.number !== null && b.number !== null;
  const items = itemsDiffer(a, b);
  if (!counted && items === null) return false;
  return (!counted || a.number === b.number) && items !== true;
};

// Whether a text says the words: whole words, in their order ("Brand:
// Apple" says Apple; "Reduced price" does not say Red).
export function saysWholeWords(text, words) {
  const have = facetWords(text, { keepStop: true });
  const want = facetWords(words, { keepStop: true });
  if (want.length === 0) return false;
  for (let start = 0; start + want.length <= have.length; start += 1) {
    if (want.every((word, index) => have[start + index] === word)) return true;
  }
  return false;
}
// A chip is a facet's own unless the words beside its value ("Exterior:
// Black", "Up to 30,000 miles") name another facet of the page better:
// such a chip is no evidence for this one, however it says the words.
function chipOf(facts, title, chip, valueWords) {
  const text = `${chip.text ?? ''}`;
  const want = new Set(facetWords(valueWords, { keepStop: true }));
  const label = text.includes(':') ? text.slice(0, text.indexOf(':'))
    : facetWords(text.replace(/[$€£¥]?\s?\d[\d,.]*\s?[kK]?/gu, ' ')).filter(word => !want.has(word)).join(' ');
  if (facetWords(label).length === 0) return true;
  const own = facetNameScore(label, title);
  return !(facts?.groups ?? []).some(group => !same(group.title, title) && facetNameScore(label, group.title) >= 60
    && facetNameScore(label, group.title) > own);
}
// The page's chips, and a filter bar's buttons (a chosen value is said on
// its button: "House, Condo", "3+ bd", "Any – $500k").
// (A chip inside a staged panel is its choice before it is committed, never
// the page's.)
const pageChips = facts => (facts?.chips ?? []).filter(chip => chip.inPanel !== true);
// What a reply says is applied on the page: its chips as the reader read them (never filtered by a value's NAME:
// the reader is what keeps a close or clear control out of the chips).
const appliedChips = facts => pageChips(facts).map(chip => chip.text);
const chipsOf = facts => [...pageChips(facts),
  ...(facts?.facetButtons ?? []).filter(button => !button.unnamed).map(button => ({ text: button.words }))];
// The chips a look shows that the look `since` did not: what an act made
// appear (a chip there before the act proves nothing of it).
const newChips = (facts, since) => {
  const had = new Set(since ? chipsOf(since).map(chip => `${chip.text}`.toLowerCase()) : []);
  return chipsOf(facts).filter(chip => !had.has(`${chip.text}`.toLowerCase()));
};
/**
 * Whether one of the page's chips says a facet's words (and is that
 * facet's); with `since`, only a chip that appeared after that look.
 */
export function chipSays(facts, title, words, since = null) {
  return newChips(facts, since).some(chip => saysWholeWords(chip.text, words) && chipOf(facts, title, chip, words));
}
// The control's own record of a choice a press took off the list: the option
// gone from its group, and a control in that same group that names that very
// value with a removal sense, where nothing could have said so before ("Apply 10
// filter to narrow results", drawn "10", gave way to "Remove 10 filter to expand
// results", drawn "10"). Before is a complete look that read every such control.
// It names the value by what it draws, its name saying it too, or by what its
// name leaves beside the removal (its facet may lead: "Remove Color: Red"), the
// whole of it: "Remove 100", "Remove 10 Piece" or a facet-wide "Clear" says
// nothing of 10. The veto reaches further than that on purpose: any control of
// the group but the pressed option that held the value or the words asked, as
// whole words, in any wording ("Remove Red filter to expand results" reworded
// "Clear Red"), leaves nothing fresh; and a look that could not vouch for every
// control of the group (not `swept`, or options past its read) proves no
// absence. Control evidence only: the results still answer.
export function removedBy(facts, title, label, since, asked = null) {
  if (since?.complete !== true || since.removersWhole !== true) return false;
  const offers = group => same(group.title, title) && (group.options ?? []).some(option => same(option.label, label));
  if ((facts?.groups ?? []).some(offers)) return false;
  const own = (since.groups ?? []).filter(group => same(group.title, title));
  if (own.length === 0 || own.some(group => group.swept !== true || group.more)) return false;
  const option = own.flatMap(group => group.options ?? []).find(one => same(one.label, label));
  const shows = option?.drawn ?? withoutFacetCount(label);
  const value = mappingWords(shows);
  if (!value) return false;
  const words = [shows, ...[asked].flat().filter(one => ['string', 'number'].includes(typeof one) && saysWholeWords(label, one))];
  const earlier = [...own.flatMap(group => group.options ?? []).filter(one => !same(one.label, label)).flatMap(one => [one.label, one.drawn]),
    ...[...(since.removers ?? []), ...(since.beside ?? [])].filter(one => same(one.title, title)
      && !(same(one.of, label) && (same(one.words, label) || mappingWords(one.words) === value))).flatMap(one => [one.words, one.drawn])];
  if (earlier.some(text => words.some(word => saysWholeWords(text, word)))) return false;
  const names = one => (mappingWords(one.drawn) === value && saysWholeWords(one.words, shows))
    || [value, `${mappingWords(title)} ${value}`].includes(mappingWords(one.names));
  return !(since.removers ?? []).some(names) && (facts?.removers ?? []).some(one => same(one.title, title) && names(one));
}
// Keep endpoints and their shared scale together. An absent endpoint or a
// directionless singleton cannot certify the other side of a range request.
function chipBounds(text, title) {
  let phrase = `${text ?? ''}`.trim();
  if (phrase.length > 256) return {};
  const colon = phrase.indexOf(':');
  if (colon >= 0) {
    if (facetNameScore(phrase.slice(0, colon), title) < 60) return {};
    phrase = phrase.slice(colon + 1).trim();
  } else if (phrase.toLowerCase().startsWith(`${title.toLowerCase()} `)) phrase = phrase.slice(title.length).trim();
  phrase = withoutFacetCount(phrase).trim().replace(/\s+/gu, ' ');
  const single = rangeQuantity(phrase);
  if (single !== null) return { [single.side ?? 'at']: single.value };
  // Keep "Up to" inside its endpoint, and keep a signed endpoint's minus.
  // Compact hyphens remain supported (1-5, -500--100); complete endpoint
  // parsing below rejects malformed signs and additional separators.
  const parts = phrase.split(/\s*[–—]\s*|\s+-\s+|(?<!\bup)\s+to\s+|(?<=[\d\p{L}])-\s*(?=[+-]?[$€£¥.\d])/iu);
  if (parts.length !== 2) return {};
  let [low, high] = parts.map(rangeQuantity);
  // A currency on either end can disambiguate m on the other, but a bare
  // m range still has no known scale. Every reconstructed endpoint must
  // pass the same complete-token grammar as an individual quantity.
  if (!low && high?.currency) low = rangeQuantity(`${parts[0]} ${high.currency}`);
  if (!high && low?.currency) high = rangeQuantity(`${parts[1]} ${low.currency}`);
  const inheritScale = (own, other, text) => {
    if (!own || own.scale || (own.qualifier && own.qualifier !== '+') || !other?.scale) return own;
    // A trailing + carries direction, not a unit. Reparse the quantity with
    // its shared scale, then restore that already-validated direction.
    const quantity = own.qualifier === '+' ? text.trim().slice(0, -1) : text;
    const scaled = rangeQuantity(`${quantity}${!own.currency && other.currency ? ` ${other.currency}` : ''} ${other.scale}`);
    return scaled ? { ...scaled, side: own.side, qualifier: own.qualifier } : null;
  };
  low = inheritScale(low, high, parts[0]);
  high = inheritScale(high, low, parts[1]);
  if ((!low && !emptyRangeLabel(parts[0])) || (!high && !emptyRangeLabel(parts[1]))
    || low?.side === 'max' || high?.side === 'min'
    || (low && high && compareRangeNumbers(low.value, high.value) > 0)) return {};
  return { ...(low ? { min: low.value } : {}), ...(high ? { max: high.value } : {}) };
}

function chipBoundValue(facts, title, value, since, side) {
  for (const chip of newChips(facts, since)) {
    if (!chipOf(facts, title, chip, '')) continue;
    const bounds = chipBounds(chip.text, title);
    const numbers = side ? [bounds[side]] : Object.values(bounds);
    const found = numbers.find(number => rangeSatisfies(number, value, side));
    if (found !== undefined) return found;
  }
  return null;
}

/** With a side, certify only its endpoint; otherwise match an exact quantity. */
export function chipNumber(facts, title, value, since = null, side = null) {
  return chipBoundValue(facts, title, value, since, side) !== null;
}

// Where a slider's handles stand, by side (a lone handle's side unsaid: `at`).
function sliderAt(group) {
  const handles = group?.slider ?? [];
  const out = {};
  handles.forEach((handle, index) => {
    const side = handle.side ?? (handles.length === 2 ? (index === 0 ? 'min' : 'max') : 'at');
    if (Number.isFinite(handle.value)) out[side] = handle.value;
  });
  return out;
}

/**
 * A facet the page no longer offers because it is applied (a layered
 * navigation drops the facet it filtered by): applied only where a chip
 * names both the facet (its words beside the value: "Color: Black", "Color
 * Black") and each value asked. Answers { facet, chips } or null.
 */
export function chipApplied(facts, criterion) {
  if (criterion?.want?.kind !== 'words') return null;
  const chips = pageChips(facts);
  let facet = null;
  const found = criterion.want.values.map(value => chips.find(chip => {
    const text = `${chip.text ?? ''}`;
    if (!saysWholeWords(text, value)) return false;
    const valueWords = new Set(facetWords(value, { keepStop: true }));
    const label = text.includes(':') ? text.slice(0, text.indexOf(':'))
      : text.split(/\s+/u).filter(token => !facetWords(token, { keepStop: true }).every(word => valueWords.has(word))).join(' ');
    if (facetWords(label).length === 0 || facetNameScore(criterion.name, label) < 60) return false;
    facet = facet ?? cleanChipLabel(label);
    return true;
  }) ?? null);
  return found.every(Boolean) ? { facet, chips: found.map(chip => chip.text) } : null;
}
const cleanChipLabel = label => `${label}`.replace(/\s+/gu, ' ').trim().slice(0, 60);

// The group a look shows under a title (a redrawn panel's copy of it). Of
// several under one title (a tree of categories, each level "Categories"),
// the one holding the most of `labels` (its options, or the ones chosen).
function groupNamed(facts, title, kinds = null, labels = null) {
  const groups = (facts?.groups ?? []).filter(group => same(group.title, title) && (kinds === null || kinds.includes(group.kind)));
  let pool = groups;
  if (groups.length > 1 && Array.isArray(labels) && labels.length > 0) {
    const shared = group => (group.options ?? []).filter(option => labels.some(label => same(option.label, label))).length;
    const best = Math.max(...groups.map(shared));
    if (best > 0) pool = groups.filter(group => shared(group) === best);
  }
  return pool.find(group => group.shown !== false) ?? pool[0] ?? null;
}

// Labels map a request once. Subsequent looks resolve the saved identity.
const uniqueLabel = (options, label) => {
  const matches = (options ?? []).filter(option => same(option.label, label));
  return matches.length === 1 ? matches[0] : null;
};
const controlIdentity = (option, group) => option ? {
  name: option.name, value: option.value, kind: option.kind, nodeId: option.nodeId,
  href: option.href, group: group?.title, label: option.label,
  // FILTER-COMMAND native-key begin
  ...((option.requested === true || group?.optionScan?.exhaustive === false) && option.name && option.value !== undefined
    && (group?.options ?? []).some(other => other !== option
    && other.name === option.name && other.value === option.value && other.kind === option.kind
    && !same(other.label, option.label)) ? { nativeKeyAmbiguous: true } : {}),
  // FILTER-COMMAND native-key end
} : null;
const sameControl = (option, identity) => Boolean(option && identity
  && option.name === identity.name && option.value === identity.value && option.kind === identity.kind
  && (identity.name && identity.value !== undefined ? identity.nativeKeyAmbiguous !== true || option.nodeId === identity.nodeId
    : identity.nodeId != null ? option.nodeId === identity.nodeId
      : identity.href ? option.href === identity.href : false));
function bindControls(group, labels) {
  return labels.map(label => controlIdentity(uniqueLabel(group?.options, label), group));
}
const fieldsOf = group => group?.kind === 'range' ? Object.entries(group.range ?? {})
  : group?.kind === 'slider' ? (group.slider ?? []).map((field, index) => [field.side ?? index, field])
    : group?.kind === 'select' ? [['select', group.select]] : [];
const fieldIdentities = group => fieldsOf(group).map(([side, field]) => ({ side, name: field?.name, nodeId: field?.nodeId,
  label: field?.label, select: field?.select === true }));
function boundGroup(facts, target) {
  const newDocument = target.boundDocAt != null && facts?.docAt != null && facts.docAt !== target.boundDocAt;
  const present = new Set([...(facts?.fieldPresence?.ids ?? []),
    ...(facts?.groups ?? []).flatMap(group => fieldsOf(group).map(([, field]) => field?.nodeId))]);
  const matches = (field, identity) => {
    if (!field || field.name !== identity.name) return false;
    // Native names bind as on the original document, even after relabeling
    // or when a responsive copy leaves the original connected elsewhere —
    // selects too (Sol r4: refusing a replacement select let an optimistic
    // chip outvote the replacement's own "Any").
    if (identity.name) return true;
    if (identity.nodeId != null && field.nodeId === identity.nodeId) return true;
    if (!newDocument && present.has(identity.nodeId)) return false;
    if (!newDocument && facts?.fieldPresence?.complete === false) return false;
    if ((field.select === true) !== identity.select) return false;
    // Unnamed replacements need a complete detached-node read and their
    // own display label and control shape.
    return identity.nodeId != null && (newDocument || facts?.fieldPresence?.complete === true)
      && typeof identity.label === 'string' && identity.label.trim() !== '' && same(field.label, identity.label);
  };
  const candidates = (facts?.groups ?? []).filter(group => group.kind === target.kind && same(group.title, target.title)
    && target.fieldIdentities.every(identity => fieldsOf(group).some(([side, field]) => side === identity.side
      && matches(field, identity))));
  return candidates.length === 1 ? candidates[0] : null;
}
// REL0105 H3 R1: why a criterion's control was not pressed by this call, by name, from its binding diagnostic: copies of
// it that disagree, a form key it shares with others, a control not found again, or another binding that did not hold.
function unactedOf(binding) {
  const found = Array.isArray(binding?.found) ? binding.found : [];
  if (binding?.agree === false) return { why: 'copies_disagree' };
  const shared = found.find(count => count > 1);
  if (shared !== undefined) return { why: 'shared_key', others: shared - 1 };
  if (found.some(count => count === 0)) return { why: 'not_found_again' };
  return { why: 'not_bound' };
}
// REL0105 H3 R2 (see verificationBinding): the hits of one native key that are true copies of the planned control, its
// own first, and whether every copy reads the same state; else null. Pure over one read.
function trueCopies(hits, identity, target, newDocument) {
  if (!identity || !Array.isArray(hits) || hits.length < 2 || !identity.name || identity.value === undefined
    || identity.nativeKeyAmbiguous === true) return null;
  const title = identity.group ?? target.title;
  const own = newDocument
    ? hits.filter(({ group, option }) => same(group.title, title) && same(option.label, identity.label) && option.kind === identity.kind)
    : hits.filter(({ option }) => identity.nodeId != null && option.nodeId === identity.nodeId);
  if (own.length !== 1 || !same(own[0].group.title, title)) return null;
  // (DECISIONS, H3 reader sealed, Q1/Q2: a form key is an identity only where it distinguishes. Each copy is the one of
  // its key in its own group — a key every option of a facet shares identifies nothing — and every copy carries the
  // planned control's words and form owner.)
  if (hits.some(hit => hits.filter(({ group }) => group === hit.group).length !== 1)) return null;
  if (!hits.every(({ option }) => option.form === own[0].option.form && same(option.label, own[0].option.label))) return null;
  // (Q3: every copy must read the asked state for a hold; copies that read differently bind nothing.)
  const agree = hits.every(({ option }) => option.stateless !== true && option.indeterminate !== true
    && (option.checked === true) === (own[0].option.checked === true));
  return { hits: [own[0], ...hits.filter(hit => hit !== own[0])], agree };
}
function verificationBinding(facts, target) {
  const identities = target.controlIdentities;
  if (!identities) {
    // Range/slider callers can bind their fields; an unbound option target
    // supplies no control state, even when a display label is unique.
    const group = target.fieldIdentities?.length ? boundGroup(facts, target) : groupNamed(facts, target.title, null, target.labels);
    return { group, controls: [] };
  }
  const newDocument = facts?.docAt !== target.boundDocAt;
  const entries = (facts?.groups ?? []).flatMap(group => (group.options ?? []).map(option => ({ group, option })));
  const keys = [];
  const found = identities.map(identity => {
    if (!identity) { keys.push(null); return []; }
    let key = 'identity';
    // A document replacement invalidates every old node token. Stable native
    // identity wins; only its absence permits href, then scoped label lookup.
    let hits = identity.name && identity.value !== undefined
      ? entries.filter(({ option }) => option.name === identity.name && option.value === identity.value && option.kind === identity.kind)
      : newDocument ? [] : entries.filter(({ option }) => sameControl(option, identity));
    // FILTER-COMMAND native-key-binding begin
    // name=checked/value=on is a shared form key, not one option's identity.
    // Resolve its already-bound node on this document; on a NEW document
    // only a unique exact label in its one named facet can disambiguate it.
    // Never substitute another option merely because it shares the key.
    if (identity.nativeKeyAmbiguous === true) {
      const scoped = hits.filter(({ group,option }) => same(group.title, identity.group ?? target.title)
        && same(option.label, identity.label) && option.kind === identity.kind && !option.hidden && group.shown !== false);
      const owners = (facts?.groups ?? []).filter(group => same(group.title, identity.group ?? target.title));
      hits = owners.length === 1 && scoped.length === 1 && (newDocument
        || (identity.nodeId != null && scoped[0].option.nodeId === identity.nodeId)) ? scoped : [];
      key = newDocument ? 'label' : 'identity';
      // An ambiguous native key cannot fall through to a broader fallback.
      keys.push(hits.length ? key : null);
      return hits;
    }
    // FILTER-COMMAND native-key-binding end
    if (!hits.length && newDocument && identity.href) {
      key = 'href';
      hits = entries.filter(({ option }) => option.href === identity.href && option.kind === identity.kind);
    }
    if (!hits.length && (newDocument || !identity.name)) {
      key = 'label';
      const groups = (facts?.groups ?? []).filter(group => same(group.title, identity.group ?? target.title));
      if (groups.length === 1) hits = entries.filter(({ group, option }) => group === groups[0]
        && same(option.label, identity.label) && option.kind === identity.kind);
    }
    keys.push(hits.length ? key : null);
    return hits;
  });
  // REL0105 H3 R2: true copies are one filter. Controls of one form owner (or none), one type, one name and one value
  // send one pair; where that key distinguishes (each copy the one of its key in its own group, every copy with the
  // planned control's words: trueCopies) they are that one filter, never an ambiguity. Bound to the planned group's own
  // copy (the bound node; on a new document the one of its title, words and kind), pressed once, held only where every
  // copy reads the asked state, else none binds. A key every option of a facet shares identifies nothing: not this shape.
  const copies = found.map((hits, index) => trueCopies(hits, identities[index], target, newDocument));
  copies.forEach((one, index) => { if (one) found[index] = one.hits; });
  const diagnostic = { found: found.map(hits => hits.length), document: newDocument ? 'new' : 'same',
    regrouped: found.some((hits, i) => hits.some(({ group }) => !same(group.title, identities[i]?.group ?? target.title))),
    key: keys.every(key => key === keys[0]) ? keys[0] ?? null : 'mixed',
    ...(copies.some(Boolean) ? { copies: copies.map(one => (one ? one.hits.length - 1 : 0)),
      ...(copies.some(one => one && !one.agree) ? { agree: false } : {}) } : {}) };
  const failed = () => ({ group: null, controls: [], binding: diagnostic });
  // Responsive copies count once only when every copy explicitly agrees.
  const agrees = (hits, index) => (copies[index] ? copies[index].agree : hits.length === 1 || (hits.length > 1
    && (newDocument || !hits.some(({ option }) => option.nodeId === identities[index]?.nodeId))
    && hits.every(({ option }) =>
    !option.stateless && !option.indeterminate && (option.checked === true) === target.on)));
  if (!found.length || found.some((hits, index) => !hits.length || !agrees(hits, index))) return failed();
  const group = found[0][0].group;
  if (!found.every((hits, i) => hits[0].group === group && (same(group.title, identities[i].group ?? target.title)
    || (identities[i].name && identities[i].value !== undefined && hits.length === 1)
    || (!newDocument && identities[i].nodeId != null && hits[0].option.nodeId === identities[i].nodeId)))) return failed();
  const refoundUnnamed = found.some((hits, i) => keys[i] !== 'identity'
    || (!(identities[i].name && identities[i].value !== undefined)
      && (newDocument || hits[0].option.nodeId !== identities[i].nodeId)));
  return { group, controls: found.map(hits => hits[0].option), binding: diagnostic, refoundUnnamed };

}
const boundOption = (facts, target, label) => verificationBinding(facts, target).controls[(target.labels ?? []).indexOf(label)] ?? null;

// A direction is evidence only at its bound parent/slot. The retained-slot
// exception permits one newly rendered control, never an existing sibling,
// a moved original, a duplicate, or an independently replaced parent/list.
const directionIdentity = one => one ? Object.fromEntries(
  ['nodeId', 'parentNodeId', 'listNodeId', 'position', 'siblings', 'shape'].map(key => [key, one[key]])) : null;
function boundDirection(control, identity, known = [], through = null, { newDocument = false, words = null } = {}) {
  if (!identity?.nodeId || control?.directionComplete !== true) return null;
  const candidates = control.directions ?? [];
  if (newDocument) {
    // The rebound owner supplies locality; no old-document tokens or counter.
    const matches = candidates.filter(one => one.shown
      && typeof identity.position === 'string' && one.position === identity.position
      && typeof identity.shape === 'string' && one.shape === identity.shape);
    return matches.length === 1 && typeof words === 'string' && same(matches[0].words, words) ? matches[0] : null;
  }
  const exact = candidates.filter(one => one.nodeId === identity.nodeId);
  const sameSlot = one => one.shown && ['parentNodeId', 'listNodeId', 'position', 'shape'].every(key =>
    typeof identity[key] === 'string' && one[key] === identity[key]);
  if (exact.length) return exact.length === 1 && sameSlot(exact[0]) && exact[0].siblings === identity.siblings ? exact[0] : null;
  if ((control.directionPresent ?? []).includes(identity.nodeId)) return null;
  const replacements = candidates.filter(one => sameSlot(one) && !known.includes(one.nodeId)
    && Number.isSafeInteger(through) && Number(one.nodeId?.split(':').at(-1)) > through);
  if (replacements.length !== 1) return null;
  const one = replacements[0];
  try {
    const before = JSON.parse(identity.siblings), after = JSON.parse(one.siblings), slot = Number(identity.position);
    return Array.isArray(before) && Array.isArray(after) && before.length === after.length && before[slot] === identity.nodeId
      && after[slot] === one.nodeId && before.every((id, index) => index === slot || id === after[index]) ? one : null;
  } catch { return null; }
}
function directionWay(one) {
  if (!one || (one.state != null && !['ascending', 'descending'].includes(one.state))) return null;
  const text = `${one.words ?? ''}`.toLowerCase();
  const words = /descending|\bdesc\b/u.test(text) ? (/\b(?:set|switch|change|to)\b/u.test(text) ? 'asc' : 'desc')
    : /ascending|\basc\b/u.test(text) ? (/\b(?:set|switch|change|to)\b/u.test(text) ? 'desc' : 'asc') : null;
  const state = one.state === 'ascending' ? 'asc' : one.state === 'descending' ? 'desc' : null;
  return state && words && state !== words ? null : state ?? words;
}

// Persist only the current owner/option identity. Invocation-local rebinding
// may find a replacement; historical memory uses the strict path by default.
const selectionIdentity = (control, option) => option ? {
  parentNodeId: control?.nodeId, listNodeId: control?.listNodeId,
  name: control?.name, kind: control?.kind, value: option.value, nodeId: option.nodeId, href: option.href,
} : null;
const selectionOwner = (control, identity) => Boolean(control && identity
  && identity.parentNodeId != null && control.nodeId === identity.parentNodeId
  && control.listNodeId === identity.listNodeId && control.name === identity.name && control.kind === identity.kind
  && control.identityComplete !== false);
function selectedOption(control, identity, { rebind = false, newDocument = false, label = null } = {}) {
  if (rebind && control && identity && control.identityComplete !== false && (control.ownerCount ?? 1) === 1
    && control.name === identity.name && control.kind === identity.kind) {
    const ownerReplaced = newDocument || control.nodeId !== identity.parentNodeId;
    const nodeMissing = !(control.options ?? []).some(one => one.nodeId === identity.nodeId);
    if (ownerReplaced || (nodeMissing && selectionOwner(control, identity))) {
      // Same-document stateless owner substitution is not a selected remount.
      const options = control.options ?? [];
      let matches = identity.value !== undefined ? options.filter(one => one.value === identity.value)
        : identity.href ? options.filter(one => one.href === identity.href) : options.filter(one => same(one.label, label));
      if (!matches.length && newDocument) matches = options.filter(one => same(one.label, label));
      if (matches.length !== 1 || !same(matches[0].label, label)) return null;
      if (!newDocument && ownerReplaced && matches[0].stateless) return null;
      return matches[0];
    }
  }
  if (!selectionOwner(control, identity) || identity.nodeId == null) return null;
  const options = control.options ?? [];
  const nodes = options.filter(option => option.nodeId === identity.nodeId);
  if (nodes.length !== 1) return null;
  const option = nodes[0];
  if (option.value !== identity.value || option.href !== identity.href) return null;
  // Repeated native values are ambiguous even when their labels differ.
  if (identity.value !== undefined && options.filter(one => one.value === identity.value).length !== 1) return null;
  return option;
}

/**
 * Read the control/chip half of refine's verification without acting or
 * declaring application. The target is refine's planned target; `group`
 * can bind the exact group already selected by a caller; `controls` binds
 * its identity-matched options in target-label order. The page verdict
 * must add its stricter identity, revision, record and veto rules itself.
 * Commit snapshots and chip fallback retain refine's existing semantics.
 */
// LINKFACET0104: the page went from `was` to the address of the option's own link, or to one that carries all that link
// would add to `was` (src/pure/address-witness.mjs). The link's address as bound before the press; one cut short by the
// reader's own limit is no address to compare.
const ownLinkReached = (identity, was, now) => identity?.kind === 'link' && typeof identity.href === 'string'
  && identity.href !== '' && identity.href.length < 300 && typeof was === 'string' && typeof now === 'string' && was !== now
  && linkAddressTaken(identity.href, was, now); // REVIEW remedy A: the link must ADD to `was`
export function controlState(facts, target, { group = verificationBinding(facts, target).group,
  controls = null, since = null, commit = null, fresh = false, asked = null, moved = false } = {}) {
  if (target.fieldIdentities?.length) group = verificationBinding(facts, target).group;
  if (target.kind === 'options' || target.kind === 'toggle') {
    ({ group, controls } = verificationBinding(facts, target));
    const labels = target.labels ?? [];
    const evidence = new Set();
    const held = [];
    let stated = false, reached = false;
    for (const [index, label] of labels.entries()) {
      const option = controls[index] ?? null;
      // Once the bound facet is gone, an explicitly named foreign chip
      // cannot borrow its words merely because the rival facet is gone too.
      const ownPrefix = text => !`${text}`.includes(':') || same(`${text}`.split(':')[0], target.title);
      const chipFacts = option === null && target.controlIdentities ? { ...facts,
        chips: pageChips(facts).filter(chip => ownPrefix(chip.text)),
        facetButtons: (facts?.facetButtons ?? []).filter(button => ownPrefix(button.words)) } : facts;
      let chipOk = target.on && chipSays(chipFacts, target.title, label, since);
      let holds;
      if (option !== null && option.stateless !== true) {
        holds = (option.checked === true) === target.on;
        stated = true;
        if (holds) evidence.add('state');
      } else if (option === null && commit !== null && target.controlIdentities?.[index]
        && sameControl(target.heldControlsAtCommit?.[index], target.controlIdentities[index])
        && target.heldControlsAtCommit[index].held === true) {
        // Its panel closed on the commit that applied it: its state as it
        // stood when the commit was pressed.
        holds = true;
        stated = true;
        evidence.add('state');
      } else if (option === null && fresh && commit === null && target.on === true && removedBy(facts, target.title, label, since, asked)) {
        // Pressed by this call, and the page now offers to take it off: the
        // control reads chosen, a state like a box's, so the results must
        // answer too. (A chip may be that same link: it is no second witness.)
        holds = true;
        stated = true;
        chipOk = false;
        evidence.add('removal');
      } else if ((option === null || option.stateless === true) && fresh && commit === null && target.on === true && moved === true
        && ownLinkReached(target.controlIdentities?.[index], since?.url, facts?.url)) {
        // LINKFACET0104: the option is the site's own link (a category list, a layered navigation). Pressed by this
        // call, and the page now stands at that link's own address, which it did not before: the whole of what that
        // control does, whether or not the page still lists the link (a list that turns into the choice's own
        // sub-list drops it). Only with the results' own answer (`moved`: their count or their list changed since
        // the press, said by the caller): an address that moved alone holds nothing. No word of the address is weighed.
        holds = true;
        stated = true;
        reached = true;
        evidence.add('url');
      } else {
        holds = (target.kind === 'toggle' || target.plan?.kind === 'toggle' || (target.controlIdentities && commit !== null)) ? false
          : target.on ? chipOk : !chipSays(facts, target.title, label);
      }
      if (holds && chipOk) evidence.add('chip');
      if (holds) held.push(label);
    }
    const all = labels.length > 0 && held.length === labels.length;
    return { labels, evidence: [...evidence], held, stated, all, ...(reached ? { reached: true } : {}) };
  }
  if (target.kind === 'range') {
    const typed = target.typedValues ?? {};
    const range = group?.range ?? {};
    const sides = Object.keys(target.bounds ?? {});
    const refused = sides.find(side => !typed[side] || typed[side].none);
    if (refused) return { typed, sides, refused };
    // Each bound on its own. Its box as it shows now — a select by its
    // option's number (a form sent back with "Any" is undone), a box by its
    // value — is its record: a box outside the bound contradicts it,
    // whatever a chip says. A box that shows none (a page that
    // empties its boxes once applied), or a facet gone from the page, needs
    // a chip that names that bound — one bound's chip never speaks for the
    // other.
    const daysShown = {};
    const showing = side => {
      const box = range[side];
      // (Its panel closed on the commit that applied it: its box as it
      // stood when the commit was pressed.)
      if (!box && !group && commit !== null && (target.heldAtCommit ?? []).includes(side)) return typed[side].value;
      if (!box) return null;
      // A day bound's box reads back as a day (range-bound.mjs): at or inside
      // the bound, it shows the bound's year; a day outside it, a number the
      // bound refuses; words that are no day, nothing (as a number box's).
      if (target.days?.[side] && !box.select) {
        const read = rangeBound({ op: 'holds', value: box.value, bound: target.days[side], side, as: 'day', box: { ...box, alike: range[side === 'min' ? 'max' : 'min'] ?? null } });
        if (read.read) daysShown[side] = read.read;
        if (read.holds === true) return target.bounds[side];
        if (read.read) return side === 'min' ? target.bounds[side] - 1 : target.bounds[side] + 1;
      }
      const number = box.select ? facetOptionNumber((box.options ?? []).find(option => option.selected)?.label) : facetNumber(box.value);
      return Number.isFinite(number) ? number : null;
    };
    const shows = Object.fromEntries(sides.map(side => [side, showing(side)]));
    // An empty/removed box can rely on an applied chip. A nonempty value
    // outside the quantity grammar cannot: null is not proof it was cleared.
    const unverifiable = sides.filter(side => {
      const box = range[side];
      if (!box || shows[side] !== null) return false;
      return box.select ? !emptyRangeLabel((box.options ?? []).find(option => option.selected)?.label)
        : `${box.value ?? ''}`.trim() !== '';
    });
    const boxHolds = side => rangeSatisfies(shows[side], target.bounds[side], side);
    const chipValues = Object.fromEntries(sides.map(side => [side, chipBoundValue(facts, target.title, target.bounds[side], since, side)]));
    const chipFor = side => chipValues[side] !== null;
    const contradicted = sides.filter(side => shows[side] !== null && !boxHolds(side));
    const evidenced = side => boxHolds(side) || (shows[side] === null && chipFor(side));
    const holds = sides.length > 0 && sides.every(boxHolds);
    const chip = sides.some(chipFor);
    const every = sides.length > 0 && unverifiable.length === 0 && contradicted.length === 0 && sides.every(evidenced);
    // A day side's record is the day the box shows (never the bound echoed); a day inside the bound but not the
    // bound's own (a clamp) is nearest, not exact.
    const used = Object.fromEntries(sides.map(side => [side, daysShown[side] !== undefined ? Number(daysShown[side].slice(0, 4)) : shows[side] ?? chipValues[side] ?? typed[side].value]));
    const nearest = sides.some(side => (daysShown[side] !== undefined ? daysShown[side] !== target.days[side] : compareRangeNumbers(used[side], target.bounds[side]) !== 0));
    return { typed, sides, refused, shows, unverifiable, contradicted, holds, chip, every, used, nearest, ...(Object.keys(daysShown).length > 0 ? { days: daysShown } : {}) };
  }
  if (target.kind === 'slider') {
    const handles = group?.slider ?? [];
    const sides = Object.keys(target.bounds ?? {});
    const handleFor = side => handles.find(one => one.side === side) ?? (handles.length === 1 && handles[0].side == null && sides.length === 1 ? handles[0] : null);
    const used = {};
    let holds = sides.length > 0;
    let past = false;
    let whole = !fresh && sides.length > 0;
    for (const side of sides) {
      const movedTo = target.used?.[side];
      const handle = handleFor(side);
      const value = handle?.value;
      if (!movedTo || movedTo.none || !Number.isFinite(value)) { holds = false; whole = false; continue; }
      used[side] = value;
      if (side === 'max' && value > target.bounds.max + 1e-9) past = true;
      if (side === 'min' && value < target.bounds.min - 1e-9) past = true;
      if (Number.isFinite(movedTo.value) && Math.abs(movedTo.value - value) > 1e-9) holds = false;
      // At its own end (a maximum at the slider's highest value): the whole
      // range on that side, which filters nothing.
      if (!(side === 'max' ? Number.isFinite(handle.max) && Math.abs(value - handle.max) < 1e-9
        : Number.isFinite(handle.min) && Math.abs(value - handle.min) < 1e-9)) whole = false;
    }
    const chip = Object.entries(used).some(([side, value]) => chipNumber(facts, target.title, value, since, side));
    const nearest = Object.entries(used).some(([side, value]) => Math.abs(value - target.bounds[side]) > 1e-9);
    const atNearest = sides.length > 0 && sides.every(side => sliderAtNearestStop(handleFor(side), target.used?.[side], target.bounds[side], side));
    const left = sliderAt(group);
    return { sides, holds, past, whole, used, chip, nearest, atNearest, left };
  }
  if (target.kind === 'select') {
    const option = target.option ?? target.plan?.option;
    const selected = (group?.select?.options ?? []).find(one => one.selected);
    // Rebinding a replacement's option by its label is safe only once the original select is gone: while it is still in
    // this document (moved or retained) — or presence cannot be read completely — main's strict identity decides.
    const parentId = target.selectionIdentity?.parentNodeId;
    const sameDocument = target.boundDocAt == null || facts?.docAt == null || facts.docAt === target.boundDocAt;
    const originalElsewhere = sameDocument && parentId != null && group?.select?.nodeId !== parentId
      && (facts?.fieldPresence?.complete !== true || (facts.fieldPresence.ids ?? []).includes(parentId));
    const matched = selectedOption(group?.select, target.selectionIdentity, { rebind: !originalElsewhere, label: option });
    const stateOk = Boolean(selected && selected === matched);
    const chipOk = chipSays(facts, target.title, option, since) || numbersIn(option).some(value => chipNumber(facts, target.title, value, since));
    const initial = !fresh && stateOk && (group?.select?.options ?? [])[0] === matched;
    return { option, selected, stateOk, chipOk, initial };
  }
  return null;
}

/**
 * Refine the page: every filter and the sort, each mapped, applied and
 * verified; the answer says each one's status and the results before and
 * after. `hooks`: readDocument (the kernel's unwatched reader), settle
 * (its readiness wait from an act), address (the page's address), recover
 * (ask the kernel to confirm a page it marked unresponsive).
 */
async function assertUncovered(target, coveredControl, remaining = null) {
  let covered = await coveredControl?.(target.locator());
  // FILTER-COMMAND cover-recovery begin
  if (covered?.reason === 'control_covered' && covered.coveredBy?.modal === false && covered.coveredBy?.consent === false
    && typeof remaining === 'function' && !target.coverScrollTried && typeof recoverRefineCoveredScroll === 'function') {
    target.coverScrollTried = true;
    if (await recoverRefineCoveredScroll(target.locator(), remaining)) {
      covered = await coveredControl?.(target.locator());
      if (covered?.reason !== 'control_covered') target.coverRecovered = 'scrolled';
    }
  }
  // FILTER-COMMAND cover-recovery end
  if (covered?.reason === 'control_covered') throw new RefineCovered(covered);
  // Something ordinary over its centre: the point of its own box to press.
  return covered?.reason === 'press_at' && covered.position ? covered.position : null;
}

class RefineCovered extends Error {
  constructor(reply) { super('refine control covered'); this.reply = reply; }
}

// FACETS29: refine reads the page as main reads it — main's own groups
// only (those read past main's 48, `beyond: true`, come after them), with no
// result item's mark — so every plan, act and answer is main's.
function mainFactsOf(facts) {
  if (!facts || typeof facts !== 'object' || !Array.isArray(facts.groups)) return facts;
  if (!facts.groups.some(group => group?.beyond === true || group?.item !== undefined)) return facts;
  return { ...facts, groups: facts.groups.filter(group => group?.beyond !== true).map(({ item: _item, ...group }) => group) };
}

// PEROP30 (FC-0246): a control-only observation, never a list verdict.
// Every miss continues base from the same initial scan.
const heldText = text => `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim().toLowerCase();
const heldWords = (label, asked) => typeof asked === 'string' && heldText(label) !== ''
  && heldText(label) === heldText(asked);
const heldControl = control => Boolean(control) && control.shown === true && control.staged !== true
  && control.inDialog !== true && control.disabled !== true && control.commitHeld !== true
  && control.submitAt === undefined && control.formSubmitAt === undefined && !control.formSubmitFallback
  && control.inSendForm !== true && control.identityComplete !== false && control.currentComplete !== false && control.collapsed !== true
  && control.more === undefined && (control.ownerCount ?? 1) === 1;
const heldStatus = { status: 'held', held: 'control', listChecked: false, already: true, by: ['state'] };

function refineAlreadyHeld(page, input, hooks, observed) {
  const { criteria, sort, errors } = refineCriteria(input);
  if (errors.length || criteria.length || sort === null || typeof hooks.readDocument !== 'function'
    || input.signal?.aborted || (input.proven?.length ?? 0) > 0) return null;
  // The request parser bounds strings for base's mapper. A shortened request
  // cannot establish equality with a control's complete words.
  if (sort !== null && sort !== input.sort.trim()) return null;
  const until = input.deadlineAtMs;
  const facts = mainFactsOf(observed);
  if (!facts || facts.complete === false) return null;
  const outcomes = [];
  if (sort !== null) {
    const control = facts.sort;
    if (!heldControl(control) || control.directionWords || control.directionComplete === false
      || (control.directions?.length ?? 0) > 0 || sort.startsWith('-')) return null;
    const options = control.options ?? [];
    let option = null;
    if (control.kind === 'menu' && control.picker === true && options.length === 0
      && control.identityComplete === true && control.expanded === false
      && control.currentComplete === true && heldWords(control.current, sort)) option = control.current;
    if (option === null) return null;
    // SORT-OPTION-DIRECTION (0.10.4): held where the shown label says the asked field and way (sortOptionHolds); or
    // where it IS the asked words (heldWords above) and neither says any way: the control shows the very option asked,
    // and no way is claimed. A label that says a way the asked words do not, or the other way, is never held.
    const literal = !sortSense(option).said && !sortSense(sort).said;
    if (!sortOptionHolds(option, sort) && !literal) return null;
    outcomes.push({ name: 'sort', asked: sort, option, control: control.label, ...heldStatus });
  }
  const containers = facts.inventory?.containers ?? [];
  const unopened = containers.filter(one => one.read !== true && one.closed !== false)
    .map(({ key, words, kind, shown, targetBound }) => ({ key, words, kind, shown: shown !== false, targetBound: targetBound === true }));
  const inventory = { opened: [], unopened, complete: facts.complete === true && facts.inventory?.complete === true && unopened.length === 0,
    discovery: { scan: facts.inventory?.scan ?? { complete: facts.complete === true, exhaustive: facts.inventory?.complete === true, scope: 'unknown' },
      openAttempts: 0, stop: 'not_needed', limit: DISCLOSURE_EXPANSION_LIMIT, relevant: containers.length, unresolved: unopened.length, transitions: [] }, retained: [] };
  let url; try { url = facts.snapshotCertified === true ? facts.url : hooks.address?.() ?? page.url(); } catch { return null; }
  if (input.signal?.aborted || Date.now() >= until) return null;
  return frozen({ schema: REFINE_SCHEMA, ok: true, criteria: outcomes, inventory,
    ...(url ? { page: { url } } : {}), acts: 0 });
}

// R6 step 1 (0.10.4, journal only): why a rule "a look at a document unchanged since the last look began is that
// look" would NOT have reused this look, as the first guard that fails (a closed word, src/apc-op-bounds.mjs
// LOOK_REUSE_WHY), or null where it would have. `prev`, `now`: a look's mark — whether it read (`read`), the acts made
// before it began (`acts`), whether its facets were complete and not cut by time (`complete`, `cut`), what it asked
// (`args`), its document (`docAt`), its address (`url`), and its stamp from the facets read it rode on (`stamp`: when
// that read began `at`, the change record's last change of any kind `lastAny` and whether there was one `record`,
// open shadow roots `shadow`, the controls' state digest `digest` over `controls` of them, `animating`). Pure.
export function lookReuseWhy(prev, now) {
  if (!prev) return 'no_previous';
  if (!now?.read || !prev.read) return 'unread';
  if (now.acts !== prev.acts) return 'acted';
  if (prev.complete !== true || now.complete !== true || prev.cut === true || now.cut === true) return 'cut';
  if (typeof now.args !== 'string' || now.args !== prev.args) return 'args';
  // (A look that asks the reader for more than the last one did — the own-dialog check's `namedDialogs` — is no reuse of
  // it; a plain look after such a look is: the extra is the step's own, never part of what is compared.)
  if (now.extra != null && now.extra !== prev.extra) return 'args';
  if (now.docAt !== prev.docAt) return 'document';
  if (typeof now.url !== 'string' || now.url !== prev.url) return 'address';
  const before = prev.stamp, after = now.stamp;
  if (!before || !after) return 'no_stamp';
  if (before.record !== true || after.record !== true || !Number.isFinite(after.lastAny) || !Number.isFinite(before.at)) return 'no_change_record';
  if (!(after.lastAny < before.at)) return 'changed';
  if (before.digest !== after.digest || before.controls !== after.controls) return 'controls';
  if (before.animating !== false || after.animating !== false) return 'animating';
  if (after.shadow !== 0) return 'shadow';
  return null;
}

export async function refineOnPage(page, input = {}, hooks = {}) {
  const deadlineAtMs = Number.isSafeInteger(input.deadlineAtMs) ? input.deadlineAtMs : Date.now() + 45_000;
  const bounded = { ...input, deadlineAtMs };
  let transition = null;
  const recover = createConsentRecovery({ page, readDocument: hooks.readDocument,
    allowed: hooks.consentAllowed, journal: async (op, row) => {
      if (row.sequence) transition = row.sequence.map(step => ({ ...step }));
      await hooks.overlayJournal?.(op, row);
    },
    settle: () => hooks.settle?.(Date.now(), deadlineAtMs),
    documentStamp: hooks.documentStamp, deadlineAtMs, signal: input.signal });
  // (`rereads`: the containers this call opened, then saw the page close again, that it has opened once more: each once.)
  const disclosureBudget = { attempts: new Set(), count: 0, until: null, responsiveSpent: false, rereads: new Set() };
  const aliasBindings = [];
  const scopedHooks = typeof hooks.resolveColumnAlias === 'function' ? { ...hooks,
    resolveColumnAlias: async request => {
      const binding = await hooks.resolveColumnAlias(request);
      if (binding) aliasBindings.push(binding);
      return binding;
    } } : hooks;
  let reply;
  try { reply = await refineOnPageOnce(page, bounded, scopedHooks, disclosureBudget, recover); }
  finally { for (const binding of aliasBindings) await hooks.releaseColumnAlias?.(binding); }
  if (recover.blocked) reply = frozen({ ...reply, ...recover.blocked,
    activated: reply.activated === true || recover.blocked.activated, ok: false });
  if (!reply.coverage?.blocking) return reply;
  const { schema, ok, criteria, inventory, ...rest } = reply;
  return frozen({ schema, ok, criteria, blocking: { ...reply.coverage.blocking, ...(transition ? { transition } : {}) }, inventory, ...rest });
}

async function refineOnPageOnce(page, input = {}, hooks = {}, disclosureBudget, recoverConsent) {
  // SCANCOST32: where the op's time goes (the owner's journal; never the reply).
  const inSub = async (name, work) => {
    const back = currentOp()?.sub?.(name);
    try { return await work(); } finally { back?.(); }
  };
  // (A look for the hold is named for that rather than for what it reads; so is
  // a press that only opens.)
  let readStage = null;
  let pressStage = 'press';
  let deadlineAtMs = Number.isSafeInteger(input.deadlineAtMs) ? input.deadlineAtMs : Date.now() + 45_000;
  // The caller's op ended (its deadline, its client gone): refine's deadline
  // is now, so every wait and act it would begin next is not begun — nor any
  // look (`ended`: its answer is no one's; the looks that verify, hold and
  // wait for the results are refine's longest waits).
  let ended = false;
  if (typeof input.signal?.addEventListener === 'function') {
    const stop = () => { deadlineAtMs = Math.min(deadlineAtMs, Date.now()); ended = true; };
    if (input.signal.aborted) stop();
    else input.signal.addEventListener('abort', stop, { once: true });
  }
  let expansionUntil = disclosureBudget.until;
  let expanding = false;
  const remaining = () => Math.max(1, Math.min(deadlineAtMs, expanding ? expansionUntil ?? Infinity : Infinity) - Date.now());
  const inventorySeen = new Map();
  const inventoryAttempts = disclosureBudget.attempts;
  let inventoryOpenAttempts = disclosureBudget.count;
  let expansionStop = 'not_needed';
  let responsiveSpent = disclosureBudget.responsiveSpent;
  let pendingDisclosure = null;
  const discoveryTransitions = [];
  let inventoryScan = null;
  const inventoryOpened = new Map();
  const cleanup = [];
  let inventoryScope = null;
  let inventoryScanned = false;
  const recordInventory = facts => {
    const scope = facts ? `${facts.docAt ?? ''}:${(facts.url ?? address() ?? '').split(/[?#]/u)[0]}` : inventoryScope;
    if (scope !== inventoryScope) { inventorySeen.clear(); inventoryScope = scope; }
    inventoryScan = facts?.inventory?.scan ?? { complete: facts?.complete === true, exhaustive: facts?.inventory?.complete === true, scope: 'unknown' };
    inventoryScanned = facts?.complete === true && facts?.inventory?.complete === true;
    if (inventoryScanned) {
      const liveKeys = new Set((facts.inventory.containers ?? []).map(one => `${scope}\u0000${one.key}`));
      for (const key of inventorySeen.keys()) if (!liveKeys.has(key)) inventorySeen.delete(key);
    }
    for (const container of facts?.inventory?.containers ?? []) {
      const key = `${scope}\u0000${container.key}`;
      const before = inventorySeen.get(key);
      const inspected = before?.inspected === true || container.read === true || (!facts?.inventory?.scan && container.closed === false);
      inventorySeen.set(key, { ...container, inspected });
      if (inventoryAttempts.has(key) && container.closed === false && before?.closed !== false) {
        const entry = { ...container, scope, key: container.key };
        inventoryOpened.set(key, entry);
        const prior = cleanup.findIndex(one => one.scope === scope && one.key === entry.key);
        if (prior >= 0) cleanup.splice(prior, 1);
        cleanup.push(entry);
      }
    }
  };
  // A container this call itself opened that the page has closed again since — its own navigation to a new document,
  // or its redraw after a choice — and that no read on the page now has covered: opening it once more is the same
  // look read again, not a new container, and spends none of the eight opens. Found by what it is (key, kind and
  // words), each once a call, so the re-reads never exceed the opens that came before them.
  const rereads = disclosureBudget.rereads;
  const reopenable = container => Boolean(container) && container.closed === true && container.read !== true
    && !rereads.has(`${container.kind}\u0000${container.key}`)
    && inventorySeen.get(`${inventoryScope}\u0000${container.key}`)?.inspected !== true
    && [...inventoryOpened.values()].some(entry => entry.key === container.key && entry.kind === container.kind
      && (container.kind === 'more' || same(entry.words, container.words)));
  const { criteria, sort, errors } = refineCriteria(input);
  // FILTER-COMMAND wanted begin
  const optionWants = criteria.flatMap(criterion => criterion.want?.kind === 'words' ? criterion.want.values : []);
  // (Correction B6: the groups the large-panel window keeps whole: those of the criteria that ask no words of
  // their own, a toggle, a boolean or a bound; a criterion that asks words keeps the window's own reading.)
  const windowGroups = criteria.filter(criterion => criterion.want?.kind !== 'words' || stringToggle(criterion.want) !== null)
    .map(criterion => criterion.name).filter(name => typeof name === 'string');
  // FILTER-COMMAND wanted end
  if (errors.length > 0) return frozen({ schema: REFINE_SCHEMA, ok: false, error: errors.join('; ') });
  if (criteria.length === 0 && sort === null) {
    return frozen({ schema: REFINE_SCHEMA, ok: false, error: 'refine needs filters or a sort: {"filters":{"price":{"max":500},"brand":"Acme"},"sort":"price"}' });
  }
  const address = () => { try { return hooks.address?.() ?? page.url(); } catch { return null; } };
  // A look waits `ms` for its answer; the kernel's own bound on the read is
  // wider and never the call's (a read past the kernel's bound marks the
  // page unresponsive: only a page truly stuck should be). A look that found
  // the page marked (a busy moment) asks the kernel to confirm it answers,
  // once, and looks again.
  // Reads go through the kernel's isolated world only: with no such reader
  // nothing is read (never the page's own world).
  // SORTREAD0104: a read its own time bound cut short is no observation; counted (`readsCut`) so a look can say so.
  let readsCut = 0;
  const plainRead = (fn, argument, ms, admit) => within(Promise.resolve().then(() => hooks.readDocument(fn, argument, Date.now() + Math.max(ms, 8_000), admit)).catch(() => null),
    Math.min(ms, remaining()), READ_CUT).then(value => { if (value !== READ_CUT) return value; readsCut += 1; return null; }).catch(() => null);
  const readOnce = (fn, argument, ms, admit) => (typeof hooks.readDocument !== 'function' || ended || remaining() <= 1 ? Promise.resolve(null)
    : inSub(readStage ?? (fn === facetsInDocument ? 'scan' : fn === extractInDocument ? 'list' : 'read'), () => plainRead(fn, argument, ms, admit)));
  const read = async (fn, argument, ms, admit) => {
    const first = await readOnce(fn, argument, ms, admit);
    if (first !== null || typeof hooks.recover !== 'function' || remaining() < 1_500) return first;
    if (await hooks.recover().catch(() => false) !== true) return null;
    return readOnce(fn, argument, ms, admit);
  };
  // Where refine was asked (its origin, once the first look has it), and
  // whether the tab has left it: nothing on another site is read or pressed
  // — a way back that did not come back, a script's or a refresh's redirect
  // after a navigation.
  let homeOrigin = null;
  let away = false;
  const offSite = () => {
    if (homeOrigin === null) return false;
    let now = null;
    try { now = new URL(address() ?? '').origin; } catch { now = null; }
    away = now !== homeOrigin;
    return away;
  };
  // (The shape of the list read as the results where the page's biggest is
  // its facets' own; see look.)
  // FILTERFIX36 begin
  // The lane's one switch (APC_FILTERFIX: off | replies | on), read once for the call; off, nothing below it runs.
  // `filterFix`: the replies-only rules; `fixActs`: the rules that change what refine does or concludes. One
  // read for the call at most: the shown controls that say sort (a sort no control was recognised for; a page with no
  // filter read).
  // (Asked with typeof: a test that runs a slice of this module without its imports reads the switch as off.)
  const filterFix = typeof filterFixOn === 'function' && filterFixOn();
  const fixActs = typeof filterFixActs === 'function' && filterFixActs();
  let sortWordsOnce;
  const sortWordsRead = () => (sortWordsOnce ??= (ended || remaining() < 1_500 || offSite() ? Promise.resolve(null)
    : readOnce(sortWordsInDocument, {}, 1_000)));
  // FILTERFIX36 end
  let resultsShape = null;
  // R6 step 1 (journal only): the last look's mark (lookReuseWhy), and its stamp taken off the facts it rode on.
  let lastLookMark = null;
  const takeStamp = facts => {
    if (!facts || typeof facts !== 'object' || !Object.hasOwn(facts, 'lookStamp')) return null;
    const stamp = facts.lookStamp;
    delete facts.lookStamp;
    return stamp && typeof stamp === 'object' ? stamp : null;
  };
  // (Extra reader options for one step: the end's own-dialog check.)
  let extraScan = null;
  // REL0105 H3 R3: where the sort button's own press opened its list (paths, with the document it was found on), once
  // the picker's opened-list finder found it; every read of that document passes it, no other read has it.
  let openedSortList = null;
  const openedSortAsked = () => (openedSortList && (current?.facts?.docAt ?? null) === openedSortList.docAt
    ? { button: openedSortList.button, list: openedSortList.list } : null);
  let thresholdFacts = null;
  const look = async (initial = false, site = 'other') => {
    if (recoverConsent.blocked) return current;
    if (offSite()) return { facts: null, url: address(), results: resultsOf(null, null) };
    const scanOptions = initial ? { alreadyHeld: true } : {};
    if (initial && criteria.length) scanOptions.observeThresholds = true;
    // FILTER-COMMAND wanted begin
    if (optionWants.length) scanOptions.optionWants = optionWants;
    if (optionWants.length && windowGroups.length) scanOptions.windowGroups = windowGroups;
    if (optionWants.length && sort !== null) scanOptions.windowSort = true;
    // FILTER-COMMAND wanted end
    scanOptions.swaps = true; // (refine's own: removedBy.)
    scanOptions.formOwners = true; // REL0105 H3 R2: a box's form owner where its key spans several (refine's own)
    if (openedSortAsked()) scanOptions.openedSortList = openedSortAsked(); // REL0105 H3 R3
    if (extraScan) Object.assign(scanOptions, extraScan);
    // FILTERFIX36 B1 begin
    if (fixActs) scanOptions.filterFix = true;
    // FILTERFIX36 B1 end
    // R6 step 1 (journal only): what this look asked, as a reuse would compare it — like with like: a step's extra reader
    // options (extraScan) and the facts they add are kept apart (`extra`; lookTruth drops them) — then the stamp asked
    // beside it.
    const extraKeys = extraScan ? Object.keys(extraScan) : [];
    const lookArgs = (() => { try { return JSON.stringify(scanOptions, (key, value) => (extraKeys.includes(key) ? undefined : value)); } catch { return null; } })();
    const lookExtra = (() => { try { return extraScan ? JSON.stringify(extraScan) : null; } catch { return 'unreadable'; } })();
    const lookActs = acts;
    const lookBegan = Date.now();
    if (!initial) scanOptions.lookStamp = true;
    // The runtime returns the initial facts in its first read. Decide ALL
    // request eligibility synchronously before it starts privileged paint work.
    // A miss incurs no snapshot, hit test, or awaited release on base's path.
    const admit = initial ? facts => Boolean(refineAlreadyHeld(page, input, hooks, facts?.alreadyHeld ?? facts)) : undefined;
    let facts = await read(facetsInDocument, scanOptions, 3_000, admit);
    const lookStamp = takeStamp(facts);
    let lookCut = false;
    // A look its own time bound cut short is no observation: looked at again
    // with more time. (Only time: a look a count limit cut reads the same cut
    // again, and every look of a heavy page was being read twice.)
    if (cutByTime(facts) && remaining() > 4_000) {
      lookCut = true;
      facts = await read(facetsInDocument, { ...scanOptions, budgetMs: 1_600 }, 4_000, admit) ?? facts;
      takeStamp(facts);
    }
    const heldFacts = facts?.alreadyHeld ?? facts;
    if (facts?.alreadyHeld) { const { alreadyHeld: _held, ...baseFacts } = facts; facts = baseFacts; }
    // Separate the reading before inventory, list choice, planning, address
    // learning or verification. No action can inherit an observed range.
    if (initial && facts?.thresholds) {
      thresholdFacts = mainFactsOf(thresholdView(facts));
      const { thresholds: _read, ...baseFacts } = facts;
      facts = baseFacts;
    }
    if (initial) {
      const held = refineAlreadyHeld(page, input, hooks, heldFacts);
      if (held) return { held };
    }
    facts = mainFactsOf(facts);
    recordInventory(facts);
    // (Whole records: a sort's values are read from their words.)
    const reading = { what: null, limit: 6, budget: 3_000, links: false, hrefsOf: false, keys: true };
    // The page's biggest list is its facets' own (its panels, its options):
    // the biggest other list it shows outside its navigation is read, by its
    // first item's words, and from then on by its shape (its items' tag and
    // class) — the same list look after look. What it shows is said as
    // another list's (`alternate`): beside a count that stayed, its change is
    // no evidence.
    // (Each list read says its shape: two looks compare their items only
    // where they read the same list.)
    const shapeAsked = resultsShape;
    const cutBefore = readsCut; // SORTREAD0104
    let list = await read(extractInDocument, { ...reading, ...(resultsShape ? { like: resultsShape } : {}) }, 2_000);
    // SORTREAD0104: the list read its 2,000 ms bound cut short (it found no list in time): said in the journal.
    const listCut = list === null && readsCut > cutBefore;
    if (listCut) currentOp()?.noteListCut?.();
    if (resultsShape && (list?.listShape?.tag !== resultsShape.tag || (list?.listShape?.cls ?? null) !== resultsShape.cls)) list = null;
    let alternate = false;
    // (Those further reads take their time from refine's own: none begun
    // with too little of it left, none waited on past it.)
    const spare = () => Math.min(2_000, remaining() - 250);
    if (facts && list && facetsOwnList(facts, list) && spare() >= 500) {
      const shaped = resultsShape !== null ? await read(extractInDocument, { ...reading, like: resultsShape }, spare()) : null;
      if (shaped && listRecords(shaped).length > 0 && !facetsOwnList(facts, shaped)) {
        list = shaped;
        alternate = true;
      } else {
        // (RAILS-WORDS-0104: a recommendations rail, a list its own heading names so, goes behind every other list: read
        // only where it is the only one. No other mark moves it.)
        const recs = entry => entry?.rail === 'recommendations';
        const next = (list.also ?? []).filter(entry => entry?.region !== 'nav' && Number(entry?.count) >= 2 && typeof entry.sample === 'string'
          && entry.sample.trim() !== '').sort((a, b) => recs(a) - recs(b) || Number(b.count) - Number(a.count))[0];
        const other = next && spare() >= 500 ? await read(extractInDocument, { ...reading, what: next.sample.trim().slice(0, 80) }, spare()) : null;
        if (other && !facetsOwnList(facts, other)) {
          list = other;
          alternate = true;
          if (other.listShape?.tag) resultsShape = { tag: other.listShape.tag, cls: other.listShape.cls ?? null };
        }
      }
    }
    if (!resultsShape && list?.listShape?.tag && list.region !== 'nav' && listRecords(list).length >= 2 && !facetsOwnList(facts, list)) resultsShape = { tag: list.listShape.tag, cls: list.listShape.cls ?? null };
    const results = resultsOf(facts, list);
    const source = list?.listShape?.tag ? `${list.listShape.tag}.${list.listShape.cls ?? ''}` : null;
    const seen = { facts, url: address(), results: { ...results, ...(source ? { source } : {}), ...(alternate ? { alternate: true } : {}) } };
    // R6 step 1 (journal only): whether a reuse of the last look would have spared this one, and whether this one in
    // fact read the same. Synchronous; nothing of it reaches the look or what follows it.
    try {
      const mark = { read: Boolean(facts), acts: lookActs, complete: facts?.complete === true, cut: lookCut || listCut,
        args: `${lookArgs}\u0000${JSON.stringify(shapeAsked)}`, extra: lookExtra, docAt: facts?.docAt ?? null, url: seen.url, stamp: lookStamp,
        truth: lookTruth(seen, extraKeys) };
      if (!initial) {
        currentOp()?.noteLook?.({ site, why: lookReuseWhy(lastLookMark, mark),
          same: lastLookMark?.truth != null && mark.truth != null ? lastLookMark.truth === mark.truth : null, ms: Date.now() - lookBegan });
      }
      lastLookMark = mark;
    } catch { lastLookMark = null; }
    return seen;
  };
  // A look with where its elements are (for an act), read again with more
  // time when its own bound cut it short.
  const actLook = async (scanOptions = {}) => {
    if (offSite()) return null;
    // FILTER-COMMAND wanted begin
    if (optionWants.length) scanOptions = { ...scanOptions, optionWants };
    if (optionWants.length && windowGroups.length) scanOptions = { ...scanOptions, windowGroups };
    if (optionWants.length && sort !== null) scanOptions = { ...scanOptions, windowSort: true };
    // FILTER-COMMAND wanted end
    // FILTERFIX36 B1 begin
    if (fixActs) scanOptions = { ...scanOptions, filterFix: true };
    scanOptions = { ...scanOptions, formOwners: true }; // REL0105 H3 R2 (as look's)
    if (extraScan) scanOptions = { ...scanOptions, ...extraScan };
    // FILTERFIX36 B1 end
    if (openedSortAsked()) scanOptions = { ...scanOptions, openedSortList: openedSortAsked() }; // REL0105 H3 R3
    const scanned = (budgetMs, waitMs) => inSub('target', async () => {
      // `#view()` is the isolated DOM.  Retain the scan object there, so an
      // act derives its node from the exact semantic scan rather than asking
      // a structural path to resolve again after a scroll.
      if (hooks.retainFacetScan === true) {
        if (typeof page.evaluateHandle !== 'function') return null;
        // A timed-out evaluateHandle can still resolve with an isolated-world
        // object.  Dispose that late object rather than leaving it retained;
        // and, crucially, do not replace it with a structural locator scan.
        const pending = Promise.resolve().then(() => page.evaluateHandle(facetsInDocument,
          { ...scanOptions, paths: true, holdElements: true, ...(budgetMs ? { budgetMs } : {}) }));
        const scan = await within(pending, waitMs, null);
        if (scan === null) {
          pending.then(late => late?.dispose?.().catch?.(() => {})).catch(() => {});
          return null;
        }
        const result = await within(scan.evaluate(value => ({ facts: value.facts, paths: value.paths, sigs: value.sigs, identities: value.identities, captures: value.captures, recoveredForm: value.recoveredForm, sends: value.sends, sendDialogs: value.sendDialogs })), waitMs, null);
        if (result !== null) return { ...result, scan };
        await scan.dispose?.().catch(() => {});
        return null;
      }
      return read(facetsInDocument, { ...scanOptions, paths: true, ...(budgetMs ? { budgetMs } : {}) }, waitMs);
    });
    let result = await scanned(null, 3_000);
    if (cutByTime(result?.facts) && remaining() > 4_000) {
      await result?.scan?.dispose?.().catch(() => {});
      // The first scan has been disposed.  Its facts must not be used as a
      // fallback: doing so would request a locator for a no-longer-held node.
      result = await scanned(1_600, 4_000);
    }
    return result?.facts ? { ...result, facts: mainFactsOf(result.facts) } : result;
  };
  const checkTarget = argument => readOnce(targetInDocument, argument, 2_000);
  // One look for one act: `use` gets its facts and, for an index they name,
  // the element to act on (see targetOf).
  const changedSubmitCriteria = new Map();
  const withFacets = async (use, scanOptions = {}) => {
    const result = await actLook(scanOptions);
    const facts = result?.facts ?? null;
    const held = [];
    const element = async index => {
      if (!facts || !Number.isSafeInteger(index) || typeof result.paths?.[index] !== 'string') return null;
      let node = null;
      if (result.scan) {
        const found = await result.scan.evaluateHandle((scan, at) => scan.elements?.[at] ?? null, index).catch(() => null);
        node = found?.asElement?.() ?? null;
        if (node === null) await found?.dispose?.().catch(() => {});
      }
      const target = await inSub('bind', () => targetOf(page, checkTarget, result.paths[index], result.sigs?.[index] ?? null,
        result.identities?.[index] ?? null, node, Boolean(result.scan)));
      target.noteInput = () => { activated = true; };
      // FILTERFIX36 B2 begin
      // (The op's stop signal, for the label press refine may make on this target.)
      if (fixActs) target.fixSignal = input.signal;
      // FILTERFIX36 B2 end
      if (result.sends?.[index]) {
        const admission = { form: result.sends[index], dialog: result.sendDialogs?.[index] ?? null,
          ...(scanOptions.capturedForm ? { controlIds: scanOptions.capturedForm.controlIds ?? [scanOptions.capturedForm.controlId] } : {}) };
        const finalAdmission = () => ({ ...admission, unique: target.uniqueSubmit === true,
          controlIds: [...(admission.controlIds ?? []), ...(target.submitControlIds ?? [])] });
        target.admitSubmit = () => result.scan
          ? node?.evaluate(submitAdmissionInDocument, finalAdmission()).catch(() => false) ?? false
          : readOnce(facetsInDocument, { paths: true, finalSubmitPath: result.paths[index],
            finalSubmitSig: result.sigs?.[index], finalAdmission: finalAdmission() }, 2_000);
        // Unit-model locators have no DOM event target. Every real isolated
        // or direct-driver handle arms through the isolated reader, never the
        // direct driver's page-world element evaluation.
        if (typeof target.locator()?.evaluate === 'function' || typeof target.locator()?.clickWithAdmission === 'function') {
          let guard = null;
          target.armSubmit = async () => {
            if (guard) {
              const options = { checkSubmission: guard.id };
              return result.scan
                ? await node.evaluate(submissionGuardForNode, options).catch(() => false) === true
                : await readOnce(submissionGuardInDocument, options, 2_000) === true;
            }
            const options = { paths: true, finalAdmission: finalAdmission() };
            guard = result.scan
              ? await node.evaluate(submissionGuardForNode, options).catch(() => null)
              : await readOnce(submissionGuardInDocument, { ...options,
                finalSubmitPath: result.paths[index], finalSubmitSig: result.sigs?.[index] }, 2_000);
            return Boolean(guard?.id);
          };
          target.finishSubmit = async () => {
            if (!guard) return null;
            const armed = guard;
            guard = null;
            // Cleanup also runs when the op has expired; the short isolated
            // timer is a backstop for a lost transport or destroyed document.
            const options = { finishSubmission: armed.id };
            let outcome = result.scan
              ? await node.evaluate(submissionGuardForNode, options).catch(() => null)
              : await within(Promise.resolve().then(() => hooks.readDocument(submissionGuardInDocument, options, Date.now() + 2000)), 2000, null);
            if (outcome === null) {
              const document = await within(Promise.resolve().then(() => hooks.readDocument(
                () => performance.timeOrigin, {}, Date.now() + 1000)), 1000, null);
              // A new document disposes the listener with its old world. A
              // lost receipt in the same (or unreadable) document is uncertain.
              if (document === null || document === armed.document) outcome = { blocked: true, unconfirmed: true };
            }
            if (outcome?.blocked) {
              const refusal = outcome.expired || outcome.unconfirmed
                ? { why: 'form_submission_unconfirmed', reason: 'form submission admission could not be confirmed' }
                : { why: 'form_changed_during_press', reason: 'form changed during the press' };
              const owns = value => value && typeof value === 'object' && (armed.controlIds.includes(value.nodeId)
                || Object.values(value).some(child => child && typeof child === 'object' && owns(child)));
              for (let i = 0; i < criteria.length; i += 1) {
                const group = planCriterion(facts, criteria[i]).group;
                if (group?.formSubmitFallback?.id === armed.form || owns(group)
                  || [...(traces[i]?.target?.formCaptures?.values() ?? [])].some(capture => capture.id === armed.form)) changedSubmitCriteria.set(i, refusal);
              }
            }
            return outcome;
          };
        }
      }
      held.push(target);
      return target;
    };
    try {
      return await use({ facts, element, identities: result?.identities ?? [], captures: result?.captures ?? {}, recoveredForm: result?.recoveredForm ?? null, sends: result?.sends ?? {},
        paths: result?.paths ?? [] });
    } finally {
      await Promise.all(held.map(target => target.dispose()));
      await result?.scan?.dispose?.().catch(() => {});
    }
  };
  let acts = 0;
  // Completed input, including a bound typed before another bound is covered.
  let activated = false;
  let activeCriterion = null;
  // Acts in a row that changed nothing: not the address, the results, the
  // list, nor what the facets show (a group opened, a box checked, a chip).
  // Two such acts end the criterion (and the inventory's exploration): a
  // page that took nothing from two presses takes nothing from a third, and
  // the answer after 3 s says what the answer after 23 s said (15 Oct 2026:
  // refine's not_applied cost 4–5 s median and up to 23 s of acts, nearly all
  // in the act phase; one dev trace made 8 acts for no change).
  let stalledActs = 0;
  const STALLED_ACTS = 2;
  // The whole of what the look saw, less what differs between two looks at one
  // unchanged page (the document's stamp, the scan's own accounting): a value
  // typed, a box checked, a group opened, a button enabled, a dialog shown
  // all count as change. A digest that cannot be made counts as change.
  const VOLATILE = new Set(['docAt', 'scan', 'budget', 'elapsedMs', 'scanMs', 'truncated']);
  // R6 step 1 (journal only): what a look read, less what differs between two reads of one unchanged page (VOLATILE,
  // and the scan's own time `ms`), for "did this look read the same as the last".
  // (`drop`: the top-level facts a step's extra reader options added, which a plain look never reads.)
  const lookTruth = (look, drop = []) => {
    try {
      const facts = look?.facts && typeof look.facts === 'object' && drop.length > 0
        ? Object.fromEntries(Object.entries(look.facts).filter(([key]) => !drop.includes(key))) : look?.facts ?? null;
      return JSON.stringify([look?.url ?? null, look?.results ?? null, facts], (key, value) => (VOLATILE.has(key) || key === 'ms' ? undefined : value));
    } catch { return null; }
  };
  const stateDigest = look => {
    try {
      return JSON.stringify([look?.url ?? null, look?.results ?? null, look?.facts ?? null], (key, value) => (VOLATILE.has(key) ? undefined : value));
    } catch { return null; }
  };
  let unsettled = false;
  let lastActAt = 0;
  // Once a settle wait ended unsettled at its limit (here, or earlier in the
  // caller's op: quickSettle), the rest are quick: a page that never goes
  // quiet will not go quiet on the next act either (measured: refine's median
  // on such pages 10.9 s against 4.4 s). The answer still says settled: false.
  let settleQuick = input.quickSettle === true;
  // When the last act's input began and when it had been delivered; the act
  // whose answer stands; the act a hold window closed on (its wait has been
  // had); and the true time since the press where one did.
  let inputBegan = null;
  let pressedAt = null;
  let answeredAct = null;
  let heldWindow = null;
  let heldForMs = null;
  const closeWindow = actedAt => { heldWindow = actedAt; heldForMs = Date.now() - pressedAt; };
  const settle = async (actedAt, { quick = false, stop = null } = {}) => {
    if (heldWindow !== null && heldWindow === lastActAt) return;
    if (recoverConsent.blocked) return;
    if (typeof hooks.settle === 'function') {
      if (Date.now() >= deadlineAtMs - 500) return;
      // (Every later wait on an answered press ends with its window: past it,
      // only long enough to find a page already quiet.)
      const closes = answeredAct !== null && answeredAct === lastActAt ? Math.max(pressedAt + REFINE_HOLD_WINDOW_MS, Date.now() + 500) : Infinity;
      const mainUntil = Math.min(deadlineAtMs - 500, Date.now() + remaining(), Date.now() + (quick || settleQuick ? 1_500 : 5_000));
      const settleUntil = Math.min(mainUntil, closes);
      const waitTo = until => inSub('settle', () => within(Promise.resolve().then(() => hooks.settle(actedAt, until, ...(stop ? [stop.signal] : []))),
        Math.max(1, until - Date.now()), null));
      let verdict = await waitTo(settleUntil);
      if (stop?.signal.aborted) return;
      if (settleUntil === closes && verdict?.settled !== true) {
        // (The runtime answers a little inside its deadline: the window runs its length.)
        while (Date.now() < pressedAt + REFINE_HOLD_WINDOW_MS) await pause(pressedAt + REFINE_HOLD_WINDOW_MS - Date.now());
        // Every call the press began must be back for the window to end its wait:
        // one still out (a later call it set off), and the wait is main's again.
        if (await callsBack()) {
          closeWindow(lastActAt);
          return;
        }
        answeredAct = null;
        if (mainUntil - Date.now() >= 1) verdict = await waitTo(mainUntil);
        if (stop?.signal.aborted) return;
      }
      if (verdict && verdict.settled === false && !quick) unsettled = true;
      if (verdict && verdict.settled === false && /^ceiling/u.test(`${verdict.reason ?? ''}`)) settleQuick = true;
    } else await pause(quick ? 200 : 600);
  };
  // The wait after a press, as ever. A page that goes quiet ends it as it ever
  // did, and nothing is read beside it: no look before the window's end, so the
  // page is read when main reads it (a look beside the wait took the page's time
  // on a slow machine and moved what main saw). One still at work at the window's
  // end, its calls back, showing the answer then, ends it there: that one look is
  // the act's. No answer then, and the wait goes on as it would have.
  // (At the window's end: the calls the press began that are out then, waited
  // for a moment; one not back, or not to be followed, and no cut.)
  const callsBack = () => within(Promise.resolve().then(() => hooks.pressCall(inputBegan)), Math.max(1, Math.min(1_500, remaining() - 250)), 'unknown')
    .then(state => state === 'none' || state === 'back', () => false);
  const holdWindow = async (actedAt, shows) => {
    const stop = new AbortController();
    let done = false;
    const settled = settle(actedAt, { stop }).finally(() => { done = true; });
    while (!done && Date.now() < pressedAt + REFINE_HOLD_WINDOW_MS) await Promise.race([settled, pause(pressedAt + REFINE_HOLD_WINDOW_MS - Date.now())]);
    if (!done && !ended && await callsBack() && !done) {
      const last = await look();
      if (!done && last.facts && shows(last)) {
        stop.abort();
        settled.catch(() => {});
        closeWindow(actedAt);
        return last;
      }
    }
    await settled;
    return null;
  };
  // An act, then the page as it settles; `until` waits (bounded) for what
  // the act should show (a changed list, a checked box), as a person waits.
  // What the last act's press came to: a press that missed (the element
  // redrawn under it) is made again on the next look.
  let lastPress = null;
  let coverage = null;
  let consentRechecked = false;
  let interrupted = false;
  const act = async (fn, { quick = false, until = null, waitMs = 2_500, canRetry = () => true } = {}) => {
    if (recoverConsent.blocked) return current;
    const actedAt = Date.now();
    acts += 1;
    lastActAt = actedAt;
    inputBegan = null;
    answeredAct = null;
    const was = current;
    let pressed;
    try { pressed = await fn(); }
    catch (error) {
      if (!(error instanceof RefineCovered)) { interrupted = true; throw error; }
      coverage = error.reply;
      // Coverage is an action-local refusal, never a replacement for the
      // named results and inventory of the surrounding refine operation.
      // The sentinel precedes this target's input. Dispose its scan (fn's
      // withFacets finally), recover once, then reacquire and hit-test anew.
      // Compound callbacks may have delivered an earlier bound already;
      // their completed-input ledger must authorize replay explicitly.
      // An unsettled close may already have removed the cover: its unknown
      // journal outcome is not proof that the fresh target is still blocked.
      if (!consentRechecked) {
        consentRechecked = true;
        const beforeURL = page.url();
        const beforeStamp = hooks.documentStamp?.();
        await recoverConsent(error.reply);
        if (recoverConsent.blocked) {
          // A move abandoned before mouse-down is terminal for this refine.
          // Keep the last criteria evidence; neither replay nor refresh it.
          ended = interrupted = true;
          deadlineAtMs = Math.min(deadlineAtMs, Date.now());
          coverage = { ...coverage, ...recoverConsent.blocked, ...(activeCriterion ? { criterion: activeCriterion } : {}) };
          lastPress = { missed: true, blocked: true, covered: true };
          return current;
        }
        try {
          if (canRetry() && remaining() > 250 && !ended && page.url() === beforeURL
            && hooks.documentStamp?.() === beforeStamp) {
            pressed = await fn();
            coverage = null;
          }
        } catch (again) {
          if (!(again instanceof RefineCovered)) throw again;
          coverage = again.reply;
        } finally { await recoverConsent.finish?.(coverage); }
      }
      if (coverage) pressed = { missed: true, blocked: true, covered: true };
    }
    if (!pressed?.covered && (pressed?.blocked || pressed?.replaced)) interrupted = true;
    lastPress = pressed ?? null;
    pressedAt = Date.now();
    // (What says it answered: its own named effect beside the results moving,
    // with the calls it began back. An address alone may be a page still
    // arriving; a quick wait is under the window already. Only a press has a
    // start to name its call by: what is typed, moved or chosen waits as ever.)
    const windowed = !quick && !settleQuick && until !== null && inputBegan !== null
      && typeof hooks.settle === 'function' && typeof hooks.pressCall === 'function'
      && pressed && !pressed.missed && !pressed.covered && !pressed.late;
    const answers = seen => until(seen) && (resultsChanged(was?.results, seen.results)
      || (listChanged(was?.results, seen.results) && !((was?.results?.alternate || seen.results?.alternate) && countStayed(was?.results, seen.results))));
    const closing = windowed ? await holdWindow(actedAt, answers) : null;
    if (!windowed) await settle(actedAt, { quick });
    // Answered, inside the window (one answering after it has had no hold): its
    // later waits end with the window, its calls asked there.
    const answerStands = seen => {
      if (windowed && seen.facts && Date.now() < pressedAt + REFINE_HOLD_WINDOW_MS && answers(seen)) answeredAct = actedAt;
    };
    let now = closing ?? await look();
    if (closing === null) answerStands(now);
    if (until !== null && !pressed?.covered) {
      // Looked at again every quarter second (a look is a read, no wait of
      // the kernel's), then once more after the page settles.
      const stop = Math.min(deadlineAtMs - 1_000, Date.now() + waitMs);
      let waited = false;
      while (Date.now() < stop && !until(now)) {
        await inSub('wait', () => pause(250));
        waited = true;
        now = await look();
      }
      if (waited && until(now)) {
        answerStands(now);
        await settle(Date.now(), { quick: true });
        now = await look();
      }
    }
    // An act that landed (not missed, covered or late) and changed nothing
    // counts towards the stall: nothing of what the look sees differs, and
    // the act's own named effect (`until`), if it has one, did not show. An
    // act that changed anything, or whose effect shows (a staged panel's box
    // checked, applied later on its own button), resets it.
    if (pressed && !pressed.missed && !pressed.covered && !pressed.late && was && now) {
      const before = stateDigest(was), after = stateDigest(now);
      const same = !changedSince(was, now) && before !== null && before === after;
      const effectShown = until !== null ? Boolean(until(now)) : null;
      stalledActs = same && effectShown !== true ? stalledActs + 1 : 0;
    }
    return now;
  };
  // A click on what `pick` names in a fresh look with its elements: never
  // an index from an earlier look (a redrawn page numbers its elements
  // anew) — the element found again by what it is.
  // (While the inventory is explored, remaining() is also bounded by its
  // twelve seconds: a press it makes never outlasts them.)
  const attemptedFormSends = new Set();
  const sameSemantic = (left, right) => Boolean(left && right && left.scope === right.scope && left.name === right.name && left.role === right.role);
  // (REL0105 H3 R3, `how`: `beforePress(path)` is awaited with the element's path between the look that found it and its
  // press; `closing` marks a press that closes what this call opened, never a discovery open.)
  const pressWhereOnce = (pick, expected = null, once = false, submitControlIds = [], how = {}) => withFacets(async ({ facts, element, identities, captures, sends, paths }) => {
    // Past refine's deadline (its op ended) nothing is pressed.
    if (Date.now() >= deadlineAtMs - 250) return { missed: true, late: true };
    const index = facts ? pick(facts) : null;
    const target = Number.isSafeInteger(index) ? await element(index) : null;
    if (remaining() <= 1) return { missed: true, late: true };
    if (!target) return { missed: true };
    // The fresh facet/option picker is the disambiguating scope; name+role
    // must also agree before any trusted input reaches a replacement node.
    if (expected !== null && (!expected.scope || !sameSemantic(expected, target.semantic)
      || identities.filter(identity => sameSemantic(expected, identity)).length !== 1)) {
      return { missed: true, replaced: true, reason: 'target_replaced', semantic: target.semantic ?? null };
    }
    const disclosure = facts?.inventory?.containers?.find(one => one.at === index && one.closed && !one.read);
    if (disclosure && expected === null && how.closing !== true) {
      const key = `${inventoryScope}\u0000${disclosure.key}`;
      // (One this call opened and the page closed again: read again outside the count of opens.)
      const reread = reopenable(disclosure);
      if ((!reread && (inventoryAttempts.has(key) || inventoryOpenAttempts >= DISCLOSURE_EXPANSION_LIMIT))
        || (expanding && expansionUntil !== null && Date.now() >= expansionUntil)) return { missed: true, reason: 'disclosure_limit' };
      if (disclosure.responsive && responsiveSpent) return { missed: true, reason: 'responsive_limit' };
      if (disclosure.responsive) responsiveSpent = disclosureBudget.responsiveSpent = true;
      // A named criterion's own opener is already mapped. Time spent applying
      // earlier criteria must not consume the separate discovery search bound.
      if (expanding) {
        expansionUntil ??= Math.min(deadlineAtMs - 500, Date.now() + 12_000);
        disclosureBudget.until = expansionUntil;
      }
      pendingDisclosure = { key: disclosure.key, words: disclosure.words, kind: disclosure.kind, responsive: disclosure.responsive, ...(reread ? { reread } : {}) };
      inventoryAttempts.add(key);
      if (reread) rereads.add(`${disclosure.kind}\u0000${disclosure.key}`);
      else disclosureBudget.count = ++inventoryOpenAttempts;
    }
    try {
      if (sends[index]) {
        if (attemptedFormSends.has(sends[index])) return { missed: true };
        attemptedFormSends.add(sends[index]);
      }
      // FILTER-COMMAND option-scroll begin
      const requested = (facts.groups ?? []).some(group => (group.options ?? []).some(option => option.requested === true
        && (option.at === index || option.targetAt === index)));
      if (requested && typeof target.locator()?.scrollIntoViewIfNeeded === 'function') {
        await target.locator().scrollIntoViewIfNeeded({ timeout: Math.min(1_000, remaining()) }).catch(() => {});
        if (remaining() <= 250) return { missed: true, late: true };
      }
      // FILTER-COMMAND option-scroll end
      if (typeof how.beforePress === 'function') {
        await how.beforePress(typeof paths?.[index] === 'string' ? paths[index] : null);
        if (remaining() <= 250) return { missed: true, late: true };
      }
      target.uniqueSubmit = once;
      target.submitControlIds = submitControlIds;
      inputBegan = Date.now();
      const pressed = await inSub(pressStage, () => pressControl(page, target, remaining, hooks.coveredControl, once || Boolean(sends[index])));
      return { ...pressed, semantic: target.semantic ?? null, ...(captures[index] && pressed?.missed !== true ? { formCapture: captures[index] } : {}) };
    } catch (error) {
      // The consent sentinel guarantees no input was delivered. Release only
      // that reservation so the authorized one-shot recovery can continue.
      if (error instanceof RefineCovered && disclosure && pendingDisclosure?.key === disclosure.key) {
        inventoryAttempts.delete(`${inventoryScope}\u0000${disclosure.key}`);
        if (pendingDisclosure.reread) rereads.delete(`${disclosure.kind}\u0000${disclosure.key}`);
        else disclosureBudget.count = --inventoryOpenAttempts;
        if (disclosure.responsive) responsiveSpent = disclosureBudget.responsiveSpent = false;
        pendingDisclosure = null;
      }
      throw error;
    }
  });
  const pressWhere = async (pick, how = {}) => {
    const first = await pressWhereOnce(pick, null, false, [], how);
    // Detachment before input is the one safe replay: take one fresh
    // isolated semantic scan, apply the same facet/option picker, and only
    // use its sole selected control when its accessible name and role agree.
    // A post-input detachment never replays an uncertain click.
    if (first?.preInputReplacement !== true || !first.semantic || remaining() <= 250) return first;
    return pressWhereOnce(pick, first.semantic, false, [], how);
  };
  const click = async (pick, options = { quick: true }) => {
    let result = null;
    try {
      pressStage = 'open';
      result = await act(() => pressWhere(pick, options.how ?? {}), options);
      return result;
    } finally {
      pressStage = 'press';
      if (pendingDisclosure) {
        const pending = pendingDisclosure;
        pendingDisclosure = null;
        const live = result?.facts?.inventory?.containers?.find(one => one.key === pending.key);
        const transition = { action: pending.responsive ? 'open_responsive_filter' : 'open_disclosure', words: pending.words, kind: pending.kind,
          outcome: !result ? 'unconfirmed' : lastPress?.missed ? 'not_clicked' : live?.read === true ? 'read' : live?.closed === false ? 'opened_unread' : 'unconfirmed',
          ...(pending.reread ? { reread: true } : {}) };
        discoveryTransitions.push(transition);
        try { await hooks.overlayJournal?.('filter_discovery', transition); } catch { /* journals do not authorize another input */ }
      }
    }
  };
  const changedSince = (was, now) => now.url !== was.url || resultsChanged(was.results, now.results) || listChanged(was.results, now.results);
  const sortIdentities = new Map();
  let sortOwner = null;
  // REL0105 H3 R3: what this call's own sort-menu press opened (see openSortMenu), and the bound sort button's place.
  let sortOpened = null;
  const sortButton = facts => (selectionOwner(facts.sort, sortOwner) ? facts.sort.at : null);
  const sortTarget = {}; // Invocation-only document/words, never a proven identity.
  let sortDirection = null;
  let directionKnown = [];
  let directionThrough = null;
  let directionRequired = false;
  let directionWanted = null;
  const bindSort = facts => {
    const control = facts?.sort;
    if (!control) return;
    if (sortOwner && !selectionOwner(control, { ...sortOwner,
      ...(sortOwner.listNodeId == null && sortIdentities.size === 0 ? { listNodeId: control.listNodeId } : {}) })) return;
    if (!sortOwner) { sortTarget.boundDocAt = facts.docAt; sortTarget.boundLabel = control.label; }
    sortOwner ??= { parentNodeId: control.nodeId, listNodeId: control.listNodeId, name: control.name, kind: control.kind };
    if (!sortDirection && control.directionComplete === true) {
      const initialDirection = (control.directions ?? []).find(one => one.shown);
      if (initialDirection) {
        sortDirection = directionIdentity(initialDirection);
        sortTarget.directionWords = initialDirection.words;
        directionKnown = [...(control.directionPresent ?? [])];
        directionThrough = control.directionSeenThrough;
      }
    }
    // A lazily mounted menu may acquire its list only when opened.
    if (sortOwner.listNodeId == null && control.listNodeId != null) sortOwner.listNodeId = control.listNodeId;
    for (const option of control?.options ?? []) {
      if (!sortIdentities.has(option.label) && uniqueLabel(control.options, option.label)) {
        sortIdentities.set(option.label, selectionIdentity(control, option));
      }
    }
  };
  const sortOption = (facts, label) => {
    const control = facts?.sort;
    const matched = selectedOption(control, sortIdentities.get(label), { rebind: true,
      newDocument: facts?.docAt !== sortTarget.boundDocAt, label });
    return matched && uniqueLabel(control.options, label) === matched ? matched : null;
  };
  const sortControl = (facts, label) => sortOption(facts, label) ? facts.sort : null;
  // Menus and native selects require an explicit selected marker. Only
  // inherently stateless pills/links may instead use independent results.
  const sortStateless = (facts, label) => ['options', 'links'].includes(facts?.sort?.kind)
    && sortOption(facts, label)?.stateless === true && !(facts.sort.options ?? []).some(one => one.selected);
  // A menu whose own button names its current order ("Sort by: Newest")
  // states it even closed, its options not drawn (a page drawn anew after
  // the choice): held where that button is the bound control (the same node
  // in the same document; else, the page drawn anew, the one menu on it,
  // labelled as the bound one was, its label naming a sort: "Sort by") and
  // names exactly this option. Where any option is drawn, the options
  // decide: a button's words never outvote an unselected, doubled or foreign
  // option. (A menu's words name no field: a lone "Featured" disclosure on
  // the new page is no sort's button.)
  const sortSaysCurrent = (facts, option) => {
    const now = facts?.sort;
    if (!now || !option || !sortOwner || now.kind !== 'menu' || typeof now.current !== 'string' || !same(now.current, option)) return false;
    if ((now.options ?? []).length > 0) return false;
    if ((now.ownerCount ?? 1) !== 1 || now.kind !== sortOwner.kind || (now.name ?? null) !== (sortOwner.name ?? null)) return false;
    if (facts.docAt === sortTarget.boundDocAt) return now.nodeId === sortOwner.parentNodeId;
    return typeof now.label === 'string' && same(now.label, sortTarget.boundLabel ?? '') && /\bsort\b|\border(?:ed)?\s+by\b/iu.test(now.label);
  };
  // The sort option as bound in this look, or, its menu closed, the bound
  // button that names it.
  const sortHeldOption = (facts, option) => sortOption(facts, option)
    ?? (sortSaysCurrent(facts, option) ? { label: option, selected: true } : null);
  // Whether the exact sort option shows its current state.
  const sortShows = (facts, option) => {
    const now = facts?.sort;
    if (!now || !option) return false;
    const matched = sortOption(facts, option);
    return matched?.selected === true || sortSaysCurrent(facts, option);
  };
  const sortDirectionNow = (facts, option) => sortControl(facts, option)
    ? boundDirection(facts.sort, sortDirection, directionKnown, directionThrough,
      { newDocument: facts?.docAt !== sortTarget.boundDocAt, words: sortTarget.directionWords }) : null;
  const directionHolds = (facts, option) => !directionRequired
    || directionWay(sortDirectionNow(facts, option)) === directionWanted;
  const directionAllowsOrder = (facts, option) => {
    const bound = sortDirectionNow(facts, option);
    if (bound?.state != null && directionWay(bound) === null) return false;
    if (facts?.docAt === sortTarget.boundDocAt || !sortDirection) return true;
    const local = (sortControl(facts, option)?.directions ?? []).filter(one => one.shown
      && one.position === sortDirection.position && one.shape === sortDirection.shape);
    // Missing direction can use values. Conflicting/duplicate visible state
    // at the rebound position cannot masquerade as missing direction.
    return local.length <= 1 && local.every(one => (one.state == null || ['ascending', 'descending'].includes(one.state))
      && (directionWay(one) === null ? one.state == null : directionWay(one) === directionWanted));
  };
  // What a criterion asked, as its answer says it.
  const baseOf = criterion => ({ name: criterion.name, asked: criterion.want.kind === 'range' ? { ...(criterion.want.min !== undefined ? { min: criterion.want.min } : {}),
    ...(criterion.want.max !== undefined ? { max: criterion.want.max } : {}) } : criterion.want.kind === 'toggle' ? criterion.want.on
    : criterion.want.kind === 'number' ? criterion.want.value : criterion.want.values });

  // How the address would carry a criterion (addressCarries): its chosen
  // options' words and own values, its bounds' numbers, a select's option —
  // a short one only under a key that names the facet (its title, its
  // controls' own names).
  const YES_VALUE = /^(?:on|true|yes|checked|1)$/iu;
  const spellingOf = (target, group, used = null) => {
    const names = [target.title, ...Object.values(namesOf(group)).filter(name => typeof name === 'string')];
    if (target.kind === 'options' || target.kind === 'toggle') {
      const options = (target.controlIdentities ?? []).filter(Boolean);
      return { words: options.flatMap(option => [option.label, ...(typeof option.value === 'string' && option.value && !YES_VALUE.test(option.value)
        ? [option.value] : [])]), names: [...names, ...options.map(option => option.name).filter(Boolean)],
      keys: target.kind === 'toggle' || target.plan?.kind === 'toggle' };
    }
    if (target.kind === 'range' || target.kind === 'slider') {
      const values = Object.values(used ?? (target.kind === 'range' ? target.typedValues : target.used) ?? {})
        .map(entry => (typeof entry === 'number' ? entry : entry?.value)).filter(Number.isFinite);
      return { numbers: values, names };
    }
    if (target.kind === 'select') {
      const option = selectedOption(group?.select, target.selectionIdentity);
      return { words: [target.option ?? target.plan?.option, option?.value].filter(Boolean), names };
    }
    return {};
  };
  // Evidence the results took a criterion, from one look to another: the
  // address carries it, the page's count changed, the list's first items
  // changed. (A chip of its own facet is the criterion's kind's to say.)
  // (Another list than the page's biggest — read beside facets that are its
  // biggest — says nothing beside a count of the page's own that stayed.)
  const countStayed = (was, now) => Number.isFinite(was?.number) && Number.isFinite(now?.number) && was.number === now.number;
  const resultsEvidence = (was, now, target, group, used = null) => [
    ...(was.url && now.url && was.url !== now.url && (addressCarries(was.url, now.url, spellingOf(target, group, used))
      || (fixActs && namedFacetURLCarries(was.url, now.url, target))) ? ['url'] : []),
    ...(resultsChanged(was.results, now.results) ? ['count'] : []),
    ...(listChanged(was.results, now.results) && !((was.results?.alternate || now.results?.alternate) && countStayed(was.results, now.results))
      ? ['list'] : []),
  ];
  // What an earlier refine in this session saw take on this page (the
  // owner's memory: `input.proven`), and what this one proves or finds only
  // shown selected — each as its facet and value.
  const provenRecords = new Map((Array.isArray(input.proven) ? input.proven : []).slice(0, 200)
    .map(record => [typeof record === 'string' ? record : record?.key, record]).filter(([key]) => typeof key === 'string'));
  // Memory is a record of a particular results page, not a second copy of
  // the control's checked state. Missing or legacy stamps never prove it.
  const proofStamp = look => {
    const results = look?.results;
    const says = typeof results?.says === 'string' && results.says ? results.says : null;
    const count = Number.isFinite(results?.number) ? results.number : !says && Number.isSafeInteger(results?.shown) ? results.shown : null;
    if (!look?.url || (count === null && says === null)) return null;
    return { url: look.url, results: { ...(count !== null ? { count } : { says }), titles: (results.titles ?? []).slice(0, 3) } };
  };
  const proofMatches = (key, look) => {
    const record = provenRecords.get(key);
    const stamp = proofStamp(look);
    const sortProof = !key.startsWith('sort\u0000') || (record?.sortIdentity
      && selectedOption(look.facts?.sort, record.sortIdentity)
      && [...sortIdentities.entries()].some(([label, identity]) => key === `sort\u0000${keyOf(label)}`
        && JSON.stringify(identity) === JSON.stringify(record.sortIdentity) && sortShows(look.facts, label)
        && (!(directionRequired || record.directionIdentity) || (record.directionWanted === directionWanted
          && JSON.stringify(record.directionIdentity) === JSON.stringify(directionIdentity(sortDirectionNow(look.facts, label)))
          && directionHolds(look.facts, label)))));
    return Boolean(sortProof && stamp && record && typeof record === 'object' && record.url === stamp.url
      && record.results?.count === stamp.results.count && record.results?.says === stamp.results.says
      && JSON.stringify(record.results?.titles) === JSON.stringify(stamp.results.titles));
  };
  const valuesOfTarget = (target, used = null) => {
    if (target.kind === 'options' || target.kind === 'toggle') return (target.labels ?? []).map(label => `${target.on === false ? 'off' : 'on'}:${keyOf(label)}`);
    if (target.kind === 'select') return [`option:${keyOf(target.option ?? target.plan?.option)}`];
    const bounds = used ?? (target.kind === 'range' ? target.typedValues : target.used) ?? {};
    return Object.entries(bounds).map(([side, entry]) => `${side}:${typeof entry === 'number' ? entry : entry?.value}`);
  };
  const provenKeys = (target, used = null) => valuesOfTarget(target, used).map(value => `${keyOf(target.title)}\u0000${value}`);
  // A remembered result proof is tested against this invocation's first
  // look. A later choice in this invocation can intentionally change the
  // list, but cannot make a stale proof valid at the start of the call.
  const provenBefore = (target, used = null) => {
    const keys = provenKeys(target, used);
    return keys.length > 0 && keys.every(key => proofMatches(key, first));
  };
  // Evidence of results: kinds that say the results took it.
  const RESULT_EVIDENCE = new Set(['url', 'count', 'list', 'chip', 'order', 'commit', 'earlier']);
  const resultsTook = kinds => (kinds ?? []).some(kind => RESULT_EVIDENCE.has(kind));
  const heldStatus = outcome => Boolean(outcome) && ['applied', 'inside', 'already_applied'].includes(outcome.status);
  // Shown chosen while the results never answered (set by this call, not
  // before it): waiting for a commit, a form's send or a late answer.
  // (One found so before refine was asked waits too where its group sits in
  // a staged panel or a dialog: a draft its commit has not applied.)
  const waiting = (outcome, index = -1) => Boolean(outcome) && outcome.status === 'failed'
    && (['selected_not_applied', 'not_committed'].includes(outcome.why) || outcome.reason === 'selected_not_applied')
    && (outcome.already !== true || stagedAt(index));
  const stagedAt = index => {
    const target = traces[index]?.target;
    const group = target ? verificationBinding(current.facts, target).group : null;
    return group?.staged === true || group?.inDialog === true;
  };

  // A read-only result belongs to the document in which the scan began.
  const generation = () => { try { return hooks.documentStamp?.(); } catch { return null; } };
  const atStart = criteria.length ? generation() : null;
  // The dialogs the page shows at the call's first look: never closed by this call (its own-panel close below).
  extraScan = { namedDialogs: true };
  let current;
  try { current = await look(true); } finally { extraScan = null; }
  const dialogsAtStart = new Set((current.facts?.namedDialogs ?? []).map(one => one.nodeId).filter(Boolean));
  if (current.facts && Object.hasOwn(current.facts, 'namedDialogs')) {
    const { namedDialogs: _seen, ...facts } = current.facts;
    current = { ...current, facts };
  }
  // FILTERFIX36 A3 begin
  // (Asked for what the page already holds: answered at the first look, and it says what held as every refine does.)
  if (filterFix && current.held) return frozen({ ...current.held, held: refineHeld(current.held.criteria) });
  // FILTERFIX36 A3 end
  if (current.held) return current.held;
  // Only a complete positive read can finish here. A missing, uncertain or
  // differing value leaves the entire request to the ordinary controller.
  const scanCurrent = () => !ended && remaining() > 1 && thresholdFacts?.complete && inventoryScan?.exhaustive
    && current.url && thresholdFacts.url === current.url && address() === current.url && proofStamp(current)
    && Number.isSafeInteger(atStart) && atStart >= 0 && generation() === atStart;
  const observation = (rows, inventory) => frozen({ schema: REFINE_SCHEMA,
    ...refineContract({ criteria: rows, inventory }), criteria: rows, inventory, acts: 0, observationOnly: true,
    [Symbol.for('apc.thresholdScan')]: { url: thresholdFacts.url, documentGeneration: atStart },
    ...(filterFix ? { held: refineHeld(rows) } : {}), page: { url: thresholdFacts.url } });
  const readStanding = facts => {
    const plans = criteria.map(criterion => planCriterion(facts, criterion));
    const requests = Object.entries(input.filters);
    return criteria.map((criterion, i) => {
      const { group, plan, status } = plans[i];
      const [rawName, raw] = requests[i];
      if (status !== 'mapped' || !group?.thresholdForm || !plan || !heldWords(group.title, criterion.name)
        || rawName.trim() !== criterion.name || plans.some((other, j) => i !== j && other.group?.index === group.index)
        || facts.groups.filter(g => heldWords(g.title, group.title)).length !== 1) return null;
      const row = { ...baseOf(criterion), kind: group.kind, facet: group.title, already: true,
        ...(group.queryObserved ? { status: 'already_applied', by: ['state', 'url'] }
          : { status: 'failed', why: 'selected_not_applied', reason: 'selected_not_applied', by: ['state'] }) };
      if (group.range?.max?.exclusive && plan.kind === 'range' && raw?.max === plan.max && Object.keys(raw).length === 1) {
        // A visible but different cutoff is not an absent facet. Reporting
        // it absent would let a corroborated sibling turn the whole call ok.
        // Compare exact decimals; query attribution still uses the wire text.
        const value = group.range.max.value;
        if (!value || rangeDecimalKey(value) !== rangeDecimalKey(String(plan.max))) return { ...baseOf(criterion), kind: 'range', facet: group.title,
          exclusiveMax: true, status: 'failed', why: 'not_applied', reason: 'not_applied', by: [] };
        return { ...row, exclusiveMax: true, used: { max: plan.max } };
      }
      if (group.unreadableChoice) return { ...baseOf(criterion), kind: 'select', facet: group.title,
        status: 'failed', why: 'not_applied', reason: 'not_applied', by: [] };
      // refineCriteria bounds display strings. Never prove a clipped ask.
      const option = group.select?.options.filter(o => o.selected);
      const requested = Array.isArray(raw) && raw.length === 1 ? raw[0] : raw;
      if (option?.length === 1 && typeof requested === 'string' && requested.trim().length <= 80
        && heldWords(option[0].label, requested) && plan.option === option[0].label
        && !plan.nearest && !plan.missing && !plan.ambiguous) return { ...row, chosen: plan.option };
      return null;
    });
  };
  // The list read and normal controller can outlive the first scan even
  // without a navigation. Never promote cached rows on the strength of a
  // generation alone. A redraw or a failed read is an observation miss.
  const latestThresholds = async () => {
    if (!scanCurrent() || remaining() < 600) return null;
    const scan = await readOnce(facetsInDocument, { formOwners: true, observeThresholds: true, budgetMs: 250 }, 500);
    if (!scan?.thresholds || !scan.complete || !scan.inventory?.scan?.exhaustive || scan.url !== current.url
      || scan.docAt !== thresholdFacts.docAt || !scanCurrent()) return null;
    return mainFactsOf(thresholdView(scan));
  };
  if (thresholdFacts && sort === null && scanCurrent()
    && readStanding(thresholdFacts).every(row => row?.status === 'already_applied')) {
    const latest = await latestThresholds();
    const rows = latest && readStanding(latest);
    if (rows?.every(row => row?.status === 'already_applied')) {
      const unopened = [...inventorySeen.values()].filter(one => !one.inspected).map(({ key, words, kind }) => ({ key, words, kind }));
      const inventory = { opened: [], unopened, complete: inventoryScanned && !unopened.length,
        discovery: { scan: inventoryScan, openAttempts: 0, stop: 'not_needed', limit: DISCLOSURE_EXPANSION_LIMIT,
          relevant: inventorySeen.size, unresolved: unopened.length, transitions: [] }, retained: [] };
      return observation(rows, inventory);
    }
  }
  bindSort(current.facts);
  // A page still drawing its facets (an application's panel drawn from its
  // own data a moment after it loads): looked at again, up to four seconds,
  // while there are filters to place and no facet to place them in — or a
  // sort asked for and none shown.
  const drawing = look => (criteria.length > 0 && (look.facts?.groups ?? []).filter(groupReachable).length === 0 && (look.facts?.facetButtons?.length ?? 0) === 0)
    || (sort !== null && !look.facts?.sort);
  // A facet no group, chip or bar button names yet: on a page that has just
  // loaded, its panel may still be drawing from the page's own data (some
  // facets drawn, the rest a moment later) — looked for a while longer, as
  // on a page drawing its first; on an older page, briefly. Only then is it
  // said not offered.
  // (A facet only a hidden copy holds — a closed panel's, another screen's —
  // is not placed yet either: as main, which read no such copy, saw it.)
  const placed = (facts, criterion) => {
    const planned = planCriterion(facts, criterion);
    return planned.status === 'mapped' && !groupReachable(planned.group) ? 'unreached' : planned.status;
  };
  const unplaced = look => criteria.some(criterion => ['unmapped', 'unreached'].includes(placed(look.facts, criterion))
    && chipApplied(look.facts, criterion) === null
    && !(look.facts?.facetButtons ?? []).some(button => facetNameScore(criterion.name, button.words) >= 60));
  const young = Number.isFinite(current.facts?.docAt) && Date.now() - current.facts.docAt < 15_000;
  // What a look shows of the facets and the list: two looks with the same
  // shape saw nothing drawn between them.
  const shapeOf = one => JSON.stringify([one.url, (one.facts?.groups ?? []).map(group => [group.title, (group.options ?? []).length,
    group.collapsed === true]), (one.facts?.facetButtons ?? []).map(button => button.words), (one.facts?.sort?.options ?? []).length,
    one.results?.number ?? null, one.results?.says ?? null, (one.results?.titles ?? []).length]);
  // What refine's own paths reach (main's; the inventory is never explored
  // for these): a group that shows, or opens by a control that shows, with
  // the wanted option shown or behind its own Show more, search or
  // expander; a chip that says it; a filter bar's button named for it.
  const reachable = (facts, criterion) => {
    if (chipApplied(facts, criterion) !== null) return true;
    const planned = planCriterion(facts, criterion);
    if (planned.status === 'unmapped') return (facts?.facetButtons ?? []).some(button => facetNameScore(criterion.name, button.words) >= 60);
    if (planned.status !== 'mapped') return true;
    const { group, plan } = planned;
    if (!groupReachable(group)) return false;
    const wanted = plan.choose ?? (plan.option ? [plan.option] : []);
    const behind = Boolean(plan.missing) || (group.options ?? []).some(option => option.hidden && wanted.includes(option.label));
    return !behind || group.moreAt !== undefined || group.searchAt !== undefined || group.collapsed === true;
  };
  // The page's closed containers are opened only for what nothing else
  // reaches — a facet or option behind a closed panel, an All filters beside
  // quick ones, a nested group — or a sort the page shows none of (or only
  // hidden, where no press reaches it).
  const explorable = facts => facetInventoryCandidates(facts, criteria.filter(criterion => !reachable(facts, criterion)),
    sort !== null && (!facts?.sort || facts.sort.shown === false) ? sort : null);
  // A closed container named for such a criterion, or holding its words:
  // opened now, not waited on.
  const namedBehind = facts => explorable(facts).some(container => criteria.some(criterion => {
    if (reachable(facts, criterion)) return false;
    if (facetNameScore(criterion.name, container.words) >= 60) return true;
    const hidden = facetWords(container.hiddenWords ?? '', { keepStop: true });
    return (criterion.want.values ?? [criterion.want.value]).filter(value => typeof value === 'string' && value)
      .some(value => facetWords(value, { keepStop: true }).every(word => hidden.includes(word)));
  }));
  // A page gone quiet — its DOM still for 400 ms and the requests it made
  // answered (the runtime's settle) — whose next look shows nothing new draws
  // nothing more: the wait ends there, not at its bound (measured: a refine on
  // a page with no facets spent 3.9 s of its 4.3 s in this wait). A page still
  // at work, or one that drew something, is looked at again as before.
  const quietLook = async until => {
    const before = shapeOf(current);
    if (typeof hooks.settle !== 'function') {
      await pause(300);
      current = await look();
      return false;
    }
    const begun = Date.now();
    const verdict = await inSub('draw', () => within(Promise.resolve().then(() => hooks.settle(begun, until)), Math.max(1, until - begun), null));
    const quiet = verdict?.settled === true;
    // (A settle that answers at once, unsettled, still leaves a look's 300 ms.)
    if (!quiet && Date.now() - begun < 300) await inSub('draw', () => pause(300 - (Date.now() - begun)));
    current = await look();
    return quiet && shapeOf(current) === before;
  };
  for (const started = Date.now(); remaining() > 5_000;) {
    // (Its words already in the page, behind a closed container: nothing is
    // still being drawn for it.)
    if (namedBehind(current.facts)) break;
    const bound = drawing(current) ? 4_000 : unplaced(current) ? (young ? 4_000 : 1_200) : 0;
    if (Date.now() - started >= bound) break;
    if (await quietLook(Math.min(deadlineAtMs - 500, started + bound))) break;
  }
  // A list still being drawn (its count not said yet, fewer than three of
  // its items read — a page that fetches its results after it loads; on a
  // page that has just loaded, its biggest list still its facets' own) is
  // waited for a moment, longer on a page that has just loaded: the results
  // before are the page's own.
  const drawingList = look => look.results.number === null
    && ((look.results.titles?.length ?? 0) < 3 || (young && look.results.alternate === true));
  for (const until = Date.now() + (young ? 3_000 : 1_500); drawingList(current) && Date.now() < until && remaining() > 5_000;) {
    if (await quietLook(Math.min(deadlineAtMs - 500, until))) break;
  }
  const first = current;
  let opened = null;
  // No facet shows: the control that opens the page's filter panel — never
  // one that says it is open already. (Again after a navigation, which
  // closes it.)
  const openPanel = async () => {
    const opener = (current.facts?.openers ?? []).find(one => one.expanded !== true
      && !current.facts?.inventory?.containers?.some(container => container.at === one.at && container.responsive));
    if ((current.facts?.groups ?? []).every(group => !groupReachable(group))
      && (current.facts?.facetButtons?.length ?? 0) === 0 && opener) {
      opened = opener.words;
      current = await click(facts => facts.openers?.find(one => same(one.words, opener.words) && one.expanded !== true)?.at);
    }
  };
  // The inventory, for what refine's own paths do not reach: its closed
  // containers opened by what names the criterion, then by the words they
  // hide, then All filters, then breadth first — at most eight opens and
  // twelve seconds a call, each press re-reading its container by what it
  // is. Explored only once the criteria refine's own paths reach are set
  // (just before the first that needs it, and before a sort it must find);
  // what these opens opened is closed again at the end.
  const explore = async () => {
    const triedHere = new Set();
    let consecutiveMisses = 0;
    for (;;) {
      const candidates = explorable(current.facts).filter(one => !triedHere.has(one.key) && !(one.responsive && responsiveSpent)
        && (!inventoryAttempts.has(`${inventoryScope}\u0000${one.key}`) || reopenable(one)));
      // With the opens spent, only what this call opened before and the page closed again is opened, and only while
      // nothing new is left beside it: re-reads that cannot make the look whole would be spent for nothing.
      const next = inventoryOpenAttempts < DISCLOSURE_EXPANSION_LIMIT || candidates.every(reopenable) ? candidates[0] : undefined;
      if (!next || remaining() < 750
        || (expansionUntil !== null && Date.now() >= expansionUntil) || stalledActs >= STALLED_ACTS) {
        expansionStop = ended ? 'aborted' : stalledActs >= STALLED_ACTS ? 'no_change' : !next && inventoryOpenAttempts >= DISCLOSURE_EXPANSION_LIMIT ? 'open_limit'
          : remaining() < 750 ? 'deadline' : expansionUntil !== null && Date.now() >= expansionUntil ? 'time_limit'
            : responsiveSpent && explorable(current.facts).some(one => one.responsive) ? 'responsive_limit' : 'no_actionable_container';
        break;
      }
      expansionUntil ??= Math.min(deadlineAtMs - 500, Date.now() + 12_000);
      triedHere.add(next.key);
      expanding = true;
      try {
        // Found again by what it is, and still one to open: a criterion the
        // page has since drawn within reach sends nothing more into it.
        current = await click(facts => explorable(facts).find(one => one.key === next.key && one.kind === next.kind && same(one.words, next.words))?.at);
        if (!current.facts && remaining() > 750) current = await look();
      } finally { expanding = false; }
      if (next.kind === 'panel' && opened === null && inventoryOpened.has(`${inventoryScope}\u0000${next.key}`)) opened = next.words;
      if (lastPress?.missed) {
        consecutiveMisses += 1;
        if (lastPress.covered || consecutiveMisses >= 2) { expansionStop = 'press_missed'; break; }
        continue;
      }
      consecutiveMisses = 0;
    }
  };
  await openPanel();

  const outcomes = criteria.map(() => null);
  // Per criterion: what it acted on and the look before it, for the last
  // verification.
  const traces = criteria.map(() => null);
  // Per criterion: the acts made when its answer was given (with none since,
  // what became of it is its own and the page's — no later criterion's), and
  // whether a look since saw it gone.
  const meta = criteria.map(() => ({ actsAt: 0, dropped: false }));
  const submittedForms = new Set();
  const submitJournal = [];
  const formDialogAllowed = form => !form.dialog || [...inventoryOpened.values()]
    .some(opened => opened.scope === inventoryScope && opened.targetNodeId === form.dialog);
  const expandedOnce = new Map();
  const barOnce = new Set();
  // Keep popup attempts through late verification and criterion reapplication.
  // An outcome may be rebuilt, but its action history cannot be discarded.
  const popupActions = new Map();
  const moreOnce = new Set();
  const searchedOnce = new Set();
  // FILTER-COMMAND option-miss begin
  const missingOption = (group, wanted = null) => {
    const partial = group?.optionScan?.exhaustive === false || group?.more > 0
      || current.facts?.inventory?.scan?.complete === false || current.facts?.inventory?.scan?.exhaustive === false;
    if (!partial) return { why: 'no_such_option' };
    const scan = group?.optionScan ?? { read: group?.options?.length ?? 0, total: null, exhaustive: false };
    const search = scan.search;
    const searchCommand = search?.label && typeof wanted === 'string' && wanted.length <= 120
      && !same(search.current ?? '', wanted) ? { op: 'fill', label: search.label, value: wanted, typeOnly: true } : null;
    return { why: 'options_unread', reason: 'not_found', optionScan: scan,
      next: searchCommand ?? { op: 'describe', query: group?.title ?? '' } };
  };
  // FILTER-COMMAND option-miss end
  let committable = false;
  // The page's address (browser-page-facet-address): what an act applied
  // through the page showed of how the address says a facet is learned; the
  // criteria a learned rule covers are set in one navigation and verified as
  // every criterion is; what the page does not show falls back to its
  // controls. Off with `address: false`, and where no navigation is given.
  const learning = input.address !== false;
  const navigating = learning && typeof hooks.navigate === 'function';
  const protocol = addressProtocol(learning ? input.protocol ?? null : null);
  const byAddress = { criteria: 0, navigations: 0, saved: 0 };
  // Criteria a navigation undid (the page did not keep them in its address):
  // taken again through the page, and said so.
  const lostToAddress = new Set();
  // Options shown ("Show more") for the address's sake, and whether the
  // address is left alone for the rest of the call.
  const revealed = new Set();
  let addressOff = false;
  let linksLooked = false;
  // One planned navigation a call, and at most one way back (see recover):
  // what the address has not set by then goes by the page's controls.
  let navigatedOnce = false;
  let recovered = false;
  // What was set before refine was asked that a way back did not bring again
  // (the answer's `lost`; never ok with one).
  let lostHeld = [];
  // Where refine was asked (a navigation goes back there, never elsewhere),
  // and what the page showed set before it was asked — read once its filter
  // panel is open: a navigation may not lose that, so the address is used
  // only where it already says it, and what no criterion of this call
  // changes must still hold after one.
  const home = (() => { try { return new URL(first.url).origin; } catch { return null; } })();
  homeOrigin = home;
  const opening = current;
  const setBefore = learning ? setStateOf(opening.facts) : [];
  const heldBefore = learning ? heldOf(opening.facts) : [];
  let sortOutcome = null;
  // SORT-OWN-NAVIGATION-0104 begin
  // A sort select whose OWN change loaded a new document carrying exactly the sort (the storefront's `location =
  // this.value`): its page applied it; no commit or panel around the select waits for anything (sortLoadedItself).
  // (Declared before the criteria loop: the address route's verdicts run inside it.)
  let sortSelfLoaded = false;
  // applySort's own act on a sort SELECT, where its choice was the only act it made: the act's number and the
  // document it acted in. Only a new document after THAT act is the select's own change (never the address route's
  // navigation, never a commit's).
  let sortSelectAct = null;
  // SORT-OWN-NAVIGATION-0104 end
  let columnAliasBinding = null;
  let sortChoice = null;
  let sortTried = false;
  // The sort's field and the way asked (its values are read by them), and
  // the acts made when its answer was given.
  let sortField = null;
  let sortWay = null;
  let sortActsAt = 0;
  // Refine's own paths first: a criterion only the page's closed containers
  // reach comes after those that need none opened (a panel opened first can
  // cover, or repeat, the controls they are set by). Stable: asked order
  // otherwise.
  const queue = criteria.map((_, index) => index)
    .sort((a, b) => Number(!reachable(current.facts, criteria[a])) - Number(!reachable(current.facts, criteria[b])));
  let learnAt = null;
  let quietAfter = null;
  for (;;) {
    // Left on another site: nothing more is read or pressed (said at the end).
    if (away) break;
    // The page quiet first: what an earlier criterion's act set off (a
    // debounced request) is never this one's evidence.
    if (acts > 0) {
      await settle(lastActAt);
      current = await look(false, 'loopTop');
      quietAfter = lastActAt;
      watchHeld();
    }
    // What the last criterion's act wrote into the address, now it is quiet.
    if (learnAt !== null) {
      await learnFrom(learnAt).catch(() => {});
      learnAt = null;
    }
    // The rest by the address, where a rule covers them (a failure of this
    // step leaves every criterion to the page's controls).
    if (navigating) await addressPass().catch(() => { addressOff = true; });
    if (queue.length === 0) break;
    const index = queue.shift();
    const criterion = criteria[index];
    if (remaining() < 2_000) { outcomes[index] = { name: criterion.name, status: 'failed', why: 'time' }; traces[index] = null; continue; }
    if (away) { outcomes[index] = { name: criterion.name, status: 'failed', why: 'left_site' }; traces[index] = null; continue; }
    if (!reachable(current.facts, criterion)) {
      await explore();
      if (remaining() < 2_000) { outcomes[index] = { name: criterion.name, status: 'failed', why: 'time' }; traces[index] = null; continue; }
    }
    const trace = { before: current, target: null };
    traces[index] = trace;
    activeCriterion = criterion.name;
    try {
      const outcome = await applyCriterion(criterion, trace);
      outcomes[index] = lostToAddress.has(index) && ['applied', 'inside', 'already_applied'].includes(outcome.status) ? { ...outcome, reapplied: true } : outcome;
    } catch (error) {
      if (error instanceof RefineCovered) throw error;
      // One criterion's failure is said as its own; the others go on.
      outcomes[index] = { name: criterion.name, status: 'failed', why: 'error', error: `${String(error?.message ?? error).split('\n')[0]}`.slice(0, 160), ...trace.notes };
      current = await look();
    }
    activeCriterion = null;
    meta[index] = { actsAt: acts, dropped: false };
    trace.after = current;
    learnAt = index;
  }

  // On a quiet look, with no act since a criterion's answer: one that held and
  // no longer shows so — its control, its chip, or results gone back to what
  // they were before it — fell on its own (a re-render dropped it: marked,
  // said at the end); one only shown selected whose results answered late (a
  // debounce longer than the wait for it) takes that answer, its own.
  function watchHeld() {
    outcomes.forEach((outcome, index) => {
      const trace = traces[index];
      if (!outcome || !trace?.target || meta[index].actsAt !== acts) return;
      const base = { name: outcome.name, asked: outcome.asked };
      if (['applied', 'inside', 'already_applied'].includes(outcome.status)) {
        const again = verifyCriterion(base, trace.target, trace.before, outcome.already ? 0 : outcome.steps ?? 1, {},
          { final: true, earlier: outcome.by ?? [] });
        const was = trace.before.results;
        const took = trace.after?.results;
        const back = !outcome.already && Boolean(took) && (resultsChanged(was, took) || listChanged(was, took))
          && sameResults(was, current.results);
        if (!['applied', 'inside', 'already_applied'].includes(again.status) || back) meta[index].dropped = true;
        else if (!meta[index].dropped) {
          // A quiet observation before another act can add evidence that
          // arrived after the first result, still belonging to this act.
          // Later criteria never lend their results to an earlier one.
          const late = verifyCriterion(base, trace.target, trace.before, outcome.already ? 0 : outcome.steps ?? 1, {});
          if (['applied', 'inside', 'already_applied'].includes(late.status)) {
            outcomes[index] = { ...outcome, by: [...new Set([...(outcome.by ?? []), ...(late.by ?? [])])] };
          }
        }
      } else if (waiting(outcome, index) && trace.notes) {
        const late = verifyCriterion(base, trace.target, trace.before, outcome.steps ?? 1, trace.notes);
        if (['applied', 'inside', 'already_applied'].includes(late.status)) outcomes[index] = late;
      }
    });
  }

  async function applyCriterion(criterion, trace) {
    const before = trace.before;
    const base = baseOf(criterion);
    let steps = 0;
    let target = null;
    const popup = popupActions.get(criterion) ?? { attempted: false, notes: {} };
    popupActions.set(criterion, popup);
    const notes = trace.notes = { ...popup.notes };
    // Admission remains the reader's decision. An admitted bar control that
    // is already a known option must go through normal criterion mapping;
    // expanded=false does not authorize changing that option as exploration.
    const popupEligible = (facts, button) => !button.unnamed && !button.optionOnly && !(facts?.groups ?? []).some(group =>
      (group.options ?? []).some(option => option.at != null && option.at === button.at));
    // What this criterion has done so far (a range typed once, a slider moved
    // once, the options a press made the page show), kept across the looks
    // between its acts.
    // (`acted`: an act that sets its value — a choice pressed, a bound typed,
    // a handle moved, an option selected, its own Apply — as against acts
    // that only show its control: opening its group, "Show more".)
    const done = { effective: new Set(), presses: new Map(), acted: false };
    const settleTarget = () => { target = { ...target, ...done }; trace.target = target; };
    stalledActs = 0;
    for (let round = 0; round < 8 && remaining() > 1_500; round += 1) {
      if (done.selected) break;
      if (stalledActs >= STALLED_ACTS) {
        settleTarget();
        return { ...base, status: 'failed', ...(target?.facet ? { facet: target.facet } : {}), why: 'no_change', acts: stalledActs, ...notes };
      }
      if (done.acted && done.controlIdentities) {
        const rebound = { ...target, ...done };
        // Mapping was already done before input. Agreed responsive copies
        // must not turn that binding back into a fresh label ambiguity.
        const bound = verificationBinding(current.facts, rebound).group;
        // A popup's local Apply still needs its press. Native forms keep
        // their existing structural submit admission and journal below.
        const ownSubmitPending = popup.attempted && bound?.submitAt !== undefined
          && !bound.form && !bound.formSubmitFallback && !done.submitted;
        if (bound && !ownSubmitPending && controlState(current.facts, rebound).all) {
          settleTarget(); break;
        }
      }
      const planned = planCriterion(current.facts, criterion);
      if (planned.status === 'unmapped' && target !== null) break;
      // No facet shows it, and a filter bar's button names it: its popup
      // opened (once), the page looked at again.
      if (planned.status === 'unmapped' && target === null) {
        const named = (current.facts?.facetButtons ?? []).filter(button => popupEligible(current.facts, button))
          .map(button => ({ words: button.words, score: facetNameScore(criterion.name, button.words) }))
          .filter(entry => entry.score >= 60 && !barOnce.has(entry.words));
        const top = named.filter(entry => entry.score === Math.max(...named.map(one => one.score)));
        if (top.length > 1) {
          return { ...base, status: 'ambiguous', candidates: top.slice(0, 6).map(entry => ({ facet: entry.words, kind: 'popup' })), ...notes };
        }
        if (top.length === 1 && !popup.attempted) {
          const words = top[0].words;
          popup.attempted = true;
          barOnce.add(words);
          const prior = current.facts;
          steps += 1;
          current = await click(facts => {
            const matches = (facts.facetButtons ?? []).filter(button => popupEligible(facts, button) && same(button.words, words));
            if (matches.length !== 1) return null;
            // Retain the attempted name even if input or the post-input read
            // throws. It can never be overwritten by a second popup attempt.
            popup.notes.pressed = notes.pressed = words;
            return matches[0].at;
          },
            { quick: true, until: now => planCriterion(now.facts, criterion).status === 'mapped' });
          // A press whose pointer delivery began may have landed: it stays named.
          if (lastPress?.missed === true && lastPress?.uncertain !== true) { delete popup.notes.pressed; delete notes.pressed; }
          if (notes.pressed && (
            (current.facts?.facetButtons ?? []).some(button => same(button.words, words) && button.expanded)
            || (current.facts?.groups ?? []).some(group => !(prior?.groups ?? []).some(old => old.title === group.title && old.kind === group.kind))
            || (current.facts?.facetButtons ?? []).some(button => !(prior?.facetButtons ?? []).some(old => old.words === button.words)))) {
            popup.notes.opened = notes.opened = words;
            delete popup.notes.pressed;
            delete notes.pressed;
          }
          continue;
        }
      }
      if (done.acted && done.controlIdentities && !verificationBinding(current.facts, { ...target, ...done }).group) { settleTarget(); break; }
      if (planned.status !== 'mapped') {
        // Placed before: the group may be gone once applied (a layered
        // navigation drops the facet it filtered by).
        if (target !== null) break;
        // Applied before refine was asked, its facet gone from the page for
        // it: a chip that names the facet and every value says so.
        const held = planned.status === 'unmapped' ? chipApplied(current.facts, criterion) : null;
        if (held) return { ...base, status: 'applied', already: true, facet: held.facet, kind: 'options', chosen: criterion.want.values, by: ['chip'], ...notes };
        // FILTERFIX36 A5 begin
        // No facet maps and no reachable group could be listed: what the look did show, never an empty list.
        if (filterFix && planned.status === 'unmapped' && Array.isArray(planned.available) && planned.available.length === 0) {
          return { ...base, status: planned.status, ...(planned.candidates ? { candidates: planned.candidates } : {}),
            ...(planned.opposite ? { opposite: planned.opposite } : {}), ...(planned.note ? { note: planned.note } : {}),
            sees: unmappedSees(current.facts, { reachable: groupReachable, results: current.results }), ...notes };
        }
        // FILTERFIX36 A5 end
        return { ...base, status: planned.status, ...(planned.candidates ? { candidates: planned.candidates } : {}),
          ...(planned.available ? { available: planned.available } : {}), ...(planned.opposite ? { opposite: planned.opposite } : {}),
          ...(planned.note ? { note: planned.note } : {}), ...notes };
      }
      const { group, plan } = planned;
      if (!done.fieldIdentities && fieldsOf(group).length) {
        done.fieldIdentities = fieldIdentities(group);
        done.boundDocAt = current.facts?.docAt;
      }
      const title = group.title;
      target = { ...done, title, kind: group.kind, by: planned.by, plan, path: group.path, inDialog: group.inDialog === true,
        bounds: { ...(plan.min !== undefined ? { min: plan.min } : {}), ...(plan.max !== undefined ? { max: plan.max } : {}) },
        ...(plan.days ? { days: plan.days } : {}) };
      trace.target = target;
      if (group.inDialog) committable = true;
      // (Found again by its title and its options: several groups may share
      // a title.)
      const ownLabels = (group.options ?? []).map(option => option.label);
      const again = kinds => facts => (target.controlIdentities || target.fieldIdentities?.length)
        ? verificationBinding(facts, target).group : groupNamed(facts, title, kinds, ownLabels);
      // Closed: opened first (a press the page's redraw took from under the
      // pointer is made once more).
      if (group.collapsed && group.expanderAt !== undefined && (expandedOnce.get(title) ?? 0) < 2) {
        expandedOnce.set(title, (expandedOnce.get(title) ?? 0) + 1);
        notes.expanded = true;
        steps += 1;
        current = await click(facts => again()(facts)?.expanderAt, { quick: true, until: now => again()(now.facts)?.collapsed !== true });
        if (lastPress?.missed !== true) expandedOnce.set(title, 2);
        continue;
      }
      if (group.collapsed && ['range', 'slider', 'select'].includes(group.kind)) {
        return { ...base, status: 'failed', facet: title, kind: group.kind, why: 'closed', ...notes };
      }
      if (plan.rangeRefusal) {
        return { ...base, status: 'failed', facet: title, kind: group.kind,
          why: ['narrower', 'looser'].includes(plan.rangeRefusal.reason) ? plan.rangeRefusal.reason : 'range_options_not_exact',
          rangeWords: plan.rangeRefusal, options: plan.rangeRefusal.options, ...notes };
      }
      if (plan.ambiguous) {
        return { ...base, status: 'ambiguous', facet: title, kind: group.kind,
          candidates: Array.isArray(plan.ambiguous) ? plan.ambiguous.slice(0, 8) : plan.ambiguous, ...(plan.note ? { note: plan.note } : {}), ...notes };
      }
      if (group.kind === 'options' || group.kind === 'toggle') {
        const missing = plan.missing ?? [];
        const loose = plan.loose ?? [];
        // Words not shown, or shown only inside longer words: looked for
        // behind "Show more", then in the facet's own search box.
        if ((missing.length > 0 || loose.length > 0) && plan.kind !== 'toggle') {
          if (group.moreAt !== undefined && !moreOnce.has(title)) {
            moreOnce.add(title);
            notes.more = true;
            steps += 1;
            current = await click(facts => again(['options', 'toggle'])(facts)?.moreAt);
            continue;
          }
          const sought = missing[0] ?? loose[0]?.value;
          if (group.searchAt !== undefined && !searchedOnce.has(title) && criterion.want.kind === 'words') {
            searchedOnce.add(title);
            notes.searched = sought;
            steps += 1;
            current = await act(() => withFacets(async ({ facts, element }) => {
              const box = await element(groupNamed(facts, title, ['options', 'toggle'], ownLabels)?.searchAt);
              if (box === null) return { missed: true };
              return (await typeInto(page, box, `${sought}`, remaining)) ? {} : { missed: true };
            }));
            continue;
          }
        }
        // Only longer words hold what was asked ("Apple" in "Apple CarPlay"):
        // a question, never a choice — nothing is pressed.
        if (loose.length > 0) {
          return { ...base, status: 'ambiguous', facet: title, kind: group.kind,
            candidates: [...new Set(loose.flatMap(entry => entry.candidates))].slice(0, 8), ...(plan.note ? { note: plan.note } : {}), ...notes };
        }
        const labels = plan.kind === 'toggle' ? (plan.option ? [plan.option] : []) : plan.choose ?? [];
        if (labels.length === 0) {
          return { ...base, status: 'failed', facet: title, kind: group.kind, ...missingOption(group, missing[0] ?? criterion.want.values?.[0]),
            options: (group.options ?? []).map(option => option.label).slice(0, 24), ...notes };
        }
        const on = plan.kind === 'toggle' ? plan.on !== false : true;
        // What is chosen is kept: a list that drops the facet it filtered by
        // (a layered navigation's) has no options left to read it from.
        done.labels = [...new Set([...(done.labels ?? []), ...labels])];
        done.on = on;
        done.missing = missing;
        done.nearest = plan.nearest === true;
        if (group.staged || group.inDialog || group.commitHeld || group.submitAt !== undefined || group.formSubmitAt !== undefined) {
          done.readbackBlocked = true;
        }
        if (!done.controlIdentities) {
          done.controlIdentities = bindControls(group, done.labels);
          done.boundDocAt = current.facts?.docAt;
        }
        target = { ...target, ...done };
        trace.target = target;
        const optionNamed = label => boundOption(current.facts, target, label);
        // An option the page draws no state for (a link, a plain pill) that
        // its own facet's chip names is on: never pressed again.
        if (on) {
          for (const label of labels) {
            const option = optionNamed(label);
            if ((option === null || option.stateless === true) && chipSays(current.facts, title, label)) done.effective.add(label);
          }
        }
        // Still to press: one whose drawn state is not what was asked, or a
        // stateless one not pressed yet (its press answered: never again —
        // a second press would take it back).
        const pendingOption = labels.map(optionNamed).find(option => option
          && !done.effective.has(option.label) && (option.stateless === true ? !done.presses.has(option.label) : (option.checked === true) !== on));
        if (!pendingOption) {
          // Chosen in their boxes, and the page shows nothing else of it: the
          // group's own Apply (a popover's), pressed once.
          const shows = changedSince(before, current) || labels.every(label => chipSays(current.facts, title, label, before.facts));
          if (group.submitAt !== undefined && steps > 0 && !shows && !done.submitted) {
            done.submitted = true;
            done.acted = true;
            steps += 1;
            const was = current;
            current = await act(() => pressWhere(facts => again(['options', 'toggle'])(facts)?.submitAt),
              { until: now => changedSince(was, now) });
            continue;
          }
          // REL0105 H3 R1: nothing of it pressed by this call because its control could not be bound: why, by name, from
          // the binding as it stands now (the reply says this, never "already so").
          if (!done.acted && labels.some(label => optionNamed(label) === null && !done.effective.has(label))) {
            done.unacted = unactedOf(verificationBinding(current.facts, target).binding);
          }
          settleTarget();
          break;
        }
        if (pendingOption.disabled) {
          return { ...base, status: 'failed', facet: title, kind: group.kind, why: 'disabled', option: pendingOption.label, ...notes };
        }
        if (pendingOption.hidden) {
          if (group.moreAt !== undefined && !moreOnce.has(title)) {
            moreOnce.add(title);
            notes.more = true;
            steps += 1;
            current = await click(facts => again(['options', 'toggle'])(facts)?.moreAt);
            continue;
          }
          if (group.expanderAt !== undefined && (expandedOnce.get(`${title}#again`) ?? 0) < 1) {
            expandedOnce.set(`${title}#again`, 1);
            steps += 1;
            current = await click(facts => again()(facts)?.expanderAt);
            continue;
          }
          // Hidden, and nothing on the page shows it: never pressed.
          return { ...base, status: 'failed', facet: title, kind: group.kind, why: 'hidden', option: pendingOption.label, ...notes };
        }
        // A choice pressed twice that the page did not take is not pressed a
        // third time (a widget that ignores it; pressing on would toggle it
        // back and forth): the page is the answer.
        const label = pendingOption.label;
        const tries = done.presses.get(label) ?? 0;
        if (tries >= 2) { settleTarget(); break; }
        steps += 1;
        const was = current;
        let pressed = null;
        current = await act(() => pressWhere(facts => {
          const option = boundOption(facts, target, label);
          return option ? option.targetAt ?? option.at : null;
        }).then(result => { pressed = result; return result; }), { until: now => {
          // The page's answer to the choice, not only the box's: a list that
          // redraws half a second later (a debounced form) is waited for.
          const option = boundOption(now.facts, target, label);
          const shows = (option && option.stateless !== true ? (option.checked === true) === on : false)
            || (on && chipSays(now.facts, title, label, was.facts));
          // A group that applies on its own button (a dialog's, a popover's
          // Apply, a staged panel's commit) shows nothing more until it is
          // pressed.
          return (shows && (changedSince(was, now) || group.inDialog === true || group.submitAt !== undefined || group.staged === true))
            || ((!option || option.stateless === true) && changedSince(was, now));
        } });
        // A control no pointer reaches: not pressed, and said.
        pressed = lastPress;
        if (pressed?.blocked === true) {
          return { ...base, status: 'failed', facet: title, kind: group.kind, why: 'blocked', option: label, ...notes };
        }
        // A path can name a different node after a framework redraw. The
        // held handle is never exchanged for that replacement. This refine
        // pass has no fresh unique semantic choice, so stop and say why.
        if (pressed?.replaced === true) {
          return { ...base, status: 'failed', facet: title, kind: group.kind, why: 'target_replaced', option: label, ...notes };
        }
        // A press that landed counts; one the page's redraw took from under
        // the pointer does not. A stateless option's press the page answered
        // (a chip of its facet, a new address, new results) is never made
        // again — whether it holds is its chip's to say.
        if (pressed?.missed !== true) {
          done.presses.set(label, tries + 1);
          done.acted = true;
          if (pressed?.formCapture) {
            done.formCaptures ??= new Map();
            done.formCaptures.set(label, pressed.formCapture);
            target.formCaptures = done.formCaptures;
          }
        } else if (!done.acted) done.unacted = { why: 'press_missed' }; // REL0105 H3 R1
        if (pressed?.hidden === true) done.hidden = label;
        const now = boundOption(current.facts, target, label);
        if (pressed?.missed !== true && on && (!now || now.stateless === true)
          && (chipSays(current.facts, title, label, was.facts) || changedSince(was, current))) {
          done.effective.add(label);
        }
        continue;
      }
      if (group.kind === 'range') {
        const range = group.range ?? {};
        // Every side asked has its box, or the criterion is refused whole:
        // never one side applied and the other dropped.
        for (const side of ['min', 'max']) {
          if (plan[side] !== undefined && !range[side]) {
            return { ...base, status: 'failed', facet: title, kind: 'range', why: side === 'min' ? 'no_minimum_box' : 'no_maximum_box', ...notes };
          }
        }
        const wanted = { ...(plan.min !== undefined ? { min: plan.min } : {}), ...(plan.max !== undefined ? { max: plan.max } : {}) };
        // A day bound goes only into a date box or a year box: a plain number
        // box would hold its year as if it were the day (range-bound.mjs).
        for (const side of Object.keys(wanted)) {
          const refusal = target.days?.[side] && !range[side].select ? rangeBound({ op: 'text', bound: target.days[side], box: { ...range[side], alike: range[side === 'min' ? 'max' : 'min'] ?? null } }).error : null;
          if (refusal) {
            return { ...base, status: 'failed', facet: title, kind: 'range', why: refusal === 'date_format_ambiguous' ? 'date_format_ambiguous' : 'day_in_number_box', ...notes };
          }
        }
        if (done.typed) break;
        // Already so: boxes that hold the values beside a chip that says
        // them (typed alone is not applied), a bound's select that shows its
        // option — nothing is typed again.
        const holding = {};
        const holdsAll = Object.keys(wanted).every(side => {
          const box = range[side];
          if (box.select) {
            const pick = pickBound(box.options ?? [], wanted[side], side);
            const shows = pick !== null && box.options?.[pick.index]?.selected === true;
            if (shows) holding[side] = { value: pick.value, label: pick.label };
            return shows;
          }
          const value = facetNumber(box.value);
          const shows = rangeSatisfies(value, wanted[side], side) && chipNumber(current.facts, title, wanted[side], null, side);
          if (shows) holding[side] = { value };
          return shows;
        });
        if (holdsAll && Object.keys(holding).length > 0) {
          done.typed = true;
          done.typedValues = holding;
          settleTarget();
          break;
        }
        done.typed = true;
        done.acted = true;
        const typed = {};
        steps += 1;
        // The sides still to type: all of them, then — when a box was gone
        // after the other side was typed (a page that redraws its second box
        // on the first's blur) — that side alone, from a fresh look, once.
        const untyped = () => Object.keys(wanted).filter(side => !typed[side] || typed[side].gone === true);
        const typeSides = () => act(() => withFacets(async ({ facts, element }) => {
          const now = verificationBinding(facts, target).group;
          if (!now?.range) return { missed: true };
          let last = null;
          for (const side of untyped()) {
            const box = now.range[side] ? await element(now.range[side].at) : null;
            if (box === null) { typed[side] = { none: true, why: 'not_typed', gone: true }; continue; }
            if (now.range[side].select) {
              const pick = pickBound(now.range[side].options ?? [], wanted[side], side);
              if (pick === null) { typed[side] = { none: true, why: 'no_option_inside' }; continue; }
              if (!(await sameSelect(box, hooks.coveredControl))) { typed[side] = { none: true, why: 'not_typed' }; continue; }
              const chosen = outOfTime(remaining) ? false : await within(box.locator().selectOption({ index: pick.index }, { timeout: Math.min(3_000, remaining()) }).then(() => { box.noteInput?.(); return true; }), 4_000, false)
                .catch(() => false);
              typed[side] = chosen ? { value: pick.value, label: pick.label } : { none: true, why: 'not_typed' };
            } else {
              // A day bound: what this box takes (the day in the box's own
              // format, or its year into a year box), read back the same way.
              const dayBound = target.days?.[side] ?? null;
              const boxFacts = { ...now.range[side], alike: now.range[side === 'min' ? 'max' : 'min'] ?? null };
              const typing = dayBound ? rangeBound({ op: 'text', bound: dayBound, box: boxFacts }) : null;
              const text = typing && !typing.error ? typing.text : `${wanted[side]}`;
              const reads = typing && !typing.error && typing.as === 'day'
                ? value => rangeBound({ op: 'holds', value, bound: dayBound, side, as: 'day', box: boxFacts }).holds === true : null;
              const ok = await typeInto(page, box, text, remaining, side, hooks.coveredControl, reads);
              typed[side] = ok ? { value: reads ? text : wanted[side] } : { none: true, why: 'not_typed' };
              if (ok) {
                last = box;
                // A box that only takes its value on blur (some ranges
                // validate or commit there, never on each keystroke): moved
                // off, as a person tabbing to the next box would, before the
                // other side is typed or the group's own commit is sought —
                // never left for only the last box's Enter to discover.
                if (!outOfTime(remaining)) await within(box.locator().press('Tab', { timeout: Math.min(1_500, remaining()) }).then(() => box.noteInput?.()), 2_500).catch(() => {});
              }
            }
          }
          if (Object.values(typed).some(entry => entry.none)) return {};
          const submit = Number.isSafeInteger(now.submitAt) ? await element(now.submitAt) : null;
          if (submit !== null) return pressControl(page, submit, remaining, hooks.coveredControl);
          if (last !== null && !outOfTime(remaining)) {
            await within(last.locator().press('Enter', { timeout: Math.min(2_000, remaining()) }).then(() => last.noteInput?.()), 3_000).catch(() => {});
            done.byEnter = true;
          }
          return {};
        }), { until: now => changedSince(current, now), canRetry: () => Object.keys(typed).length === 0 });
        current = await typeSides();
        if (untyped().length > 0 && untyped().length < Object.keys(wanted).length && !outOfTime(remaining)) {
          steps += 1;
          for (const side of untyped()) delete typed[side];
          current = await typeSides();
        }
        for (const side of Object.keys(wanted)) if (!typed[side]) typed[side] = { none: true, why: 'not_typed' };
        done.typedValues = typed;
        continue;
      }
      if (group.kind === 'slider') {
        // Each side asked has a handle that bounds it (a lone handle whose
        // side is unsaid bounds the one side asked); a side no handle bounds
        // is refused, and nothing is moved.
        const handleFor = (handles, side) => handles.find(one => one.side === side)
          ?? (handles.length === 1 && handles[0].side == null && Object.keys(target.bounds).length === 1 ? handles[0] : null);
        for (const side of Object.keys(target.bounds)) {
          if (!handleFor(group.slider ?? [], side)) {
            return { ...base, status: 'failed', facet: title, kind: 'slider', why: side === 'min' ? 'no_minimum_handle' : 'no_maximum_handle',
              left: sliderAt(group), ...notes };
          }
        }
        if (done.moved) break;
        // A bound no allowed value meets (a maximum under the handle's lowest
        // value, a minimum over its highest): refused before any key.
        const impossible = Object.keys(target.bounds).find(side => {
          const handle = handleFor(group.slider ?? [], side);
          return sliderStop({ bound: target.bounds[side], side, min: Number.isFinite(handle.min) ? handle.min : null,
            max: Number.isFinite(handle.max) ? handle.max : null, step: Number.isFinite(handle.step) ? handle.step : null }) === null;
        });
        if (impossible) return { ...base, status: 'failed', facet: title, kind: 'slider', why: 'no_value_inside', left: sliderAt(group), ...notes };
        // Already so: every handle at its stop for the bound.
        const stops = {};
        const atStops = Object.keys(target.bounds).every(side => {
          const handle = handleFor(group.slider ?? [], side);
          if (!handle || !Number.isFinite(handle.value) || !Number.isFinite(handle.step)) return false;
          const stop = sliderStop({ bound: target.bounds[side], side, min: handle.min, max: handle.max, step: handle.step });
          stops[side] = { value: handle.value, target: stop };
          return Math.abs(handle.value - stop) < 1e-9;
        });
        if (atStops && Object.keys(stops).length > 0) {
          done.moved = true;
          done.used = stops;
          settleTarget();
          break;
        }
        done.moved = true;
        done.acted = true;
        steps += 1;
        const used = {};
        current = await act(async () => {
          for (const side of Object.keys(target.bounds)) {
            used[side] = await withFacets(async ({ facts, element }) => {
              const handle = handleFor(verificationBinding(facts, target).group?.slider ?? [], side);
              if (!handle) return { none: true };
              const node = await element(handle.at);
              // A handle with no role says its value in the box beside it.
              const valueNode = Number.isSafeInteger(handle.valueAt) ? await element(handle.valueAt) : null;
              return node ? moveSlider(page, node, handle, target.bounds[side], side, remaining, valueNode, hooks.coveredControl) : { none: true };
            });
          }
          if (Object.values(used).some(result => result?.none)) return {};
          return withFacets(async ({ facts, element }) => {
            const submit = await element(verificationBinding(facts, target).group?.submitAt);
            return submit ? pressControl(page, submit, remaining, hooks.coveredControl) : {};
          });
        }, { until: now => changedSince(current, now), canRetry: () => Object.keys(used).length === 0 });
        done.used = used;
        continue;
      }
      if (group.kind === 'select') {
        if (plan.missing) {
          return { ...base, status: 'failed', facet: title, kind: 'select', ...missingOption(group, criterion.want.values?.[0]), options: (plan.options ?? []).slice(0, 24), ...notes };
        }
        done.option ??= plan.option;
        done.selectionIdentity ??= selectionIdentity(group.select, uniqueLabel(group.select?.options, plan.option));
        done.nearest = plan.nearest === true;
        const selected = (group.select?.options ?? []).find(option => option.selected);
        if ((selected && selected === selectedOption(group.select, done.selectionIdentity)) || done.selected) {
          settleTarget();
          break;
        }
        done.selected = true;
        done.acted = true;
        steps += 1;
        const option = plan.option;
        current = await act(() => withFacets(async ({ facts, element }) => {
          const now = verificationBinding(facts, target).group;
          const box = now ? await element(now.select.at) : null;
          const matched = selectedOption(now?.select, done.selectionIdentity);
          const index = matched ? now.select.options.indexOf(matched) : -1;
          if (box === null || index < 0 || !(await sameSelect(box, hooks.coveredControl))) return { missed: true };
          const chosen = outOfTime(remaining) ? false : await within(box.locator().selectOption({ index }, { timeout: Math.min(3_000, remaining()) }).then(() => { box.noteInput?.(); return true; }), 4_000, false)
            .catch(() => false);
          return chosen ? {} : { missed: true };
        }), { until: now => changedSince(current, now) });
        continue;
      }
      break;
    }
    if (target === null) return { ...base, status: 'failed', why: 'time', ...notes };
    target = { ...target, ...done };
    trace.target = target;
    trace.notes = notes;
    const verdict = verifyCriterion(base, target, before, steps, notes);
    return done.hidden && verdict.status === 'failed' ? { ...verdict, why: 'hidden', option: done.hidden } : verdict;
  }

  // ---------------------------------------------------------------------------
  // The address. What an act applied through the page wrote into the address
  // is learned (learnFrom); the criteria a rule covers are written into one
  // address, navigated to once and verified as every criterion is
  // (addressPass); what the page does not show goes by its controls.

  // The name a facet's controls share, their value, and each bound's name:
  // how a form writes them into an address.
  function namesOf(group) {
    const options = group?.options ?? [];
    const named = options.map(option => option.name).filter(Boolean);
    const shared = named.length > 0 && named.length === options.length && named.every(name => name === named[0]) ? named[0] : null;
    const handles = group?.slider ?? [];
    const side = which => group?.range?.[which]?.name ?? handles.find(handle => handle.side === which)?.name
      ?? (handles.length === 1 && handles[0].side == null ? handles[0].name : undefined);
    return { ...(shared ? { option: shared, ...(options.length === 1 && options[0].value ? { value: options[0].value } : {}) } : {}),
      ...(side('min') ? { min: side('min') } : {}), ...(side('max') ? { max: side('max') } : {}),
      ...(group?.select?.name ? { select: group.select.name } : {}) };
  }
  // The page's named controls as they stand (a form writes each of them into
  // the address it sends: a box, a select, a checked box).
  function standingOf(facts) {
    const words = [];
    const selected = options => (options ?? []).find(option => option.selected)?.value;
    for (const group of facts?.groups ?? []) {
      for (const option of group.options ?? []) if (option.name && option.checked && typeof option.value === 'string') words.push([option.name, option.value]);
      for (const box of Object.values(group.range ?? {})) {
        const value = box.select ? selected(box.options) : box.value;
        if (box.name && typeof value === 'string') words.push([box.name, value]);
      }
      if (group.select?.name && typeof selected(group.select.options) === 'string') words.push([group.select.name, selected(group.select.options)]);
      for (const handle of group.slider ?? []) if (handle.name && Number.isFinite(handle.value)) words.push([handle.name, `${handle.value}`]);
    }
    if (facts?.sort?.name && typeof selected(facts.sort.options) === 'string') words.push([facts.sort.name, selected(facts.sort.options)]);
    return words.slice(0, 200);
  }
  // A value attribute says an option only where no two options share one.
  function distinctValues(group) {
    const values = (group?.options ?? []).map(option => option.value);
    return values.length > 0 && values.every(value => typeof value === 'string' && value !== '') && new Set(values).size === values.length;
  }
  function optionFacts(group, label) {
    return uniqueLabel(group?.options, label);
  }
  // Where a slider's handle for a side is (a lone handle whose side is
  // unsaid bounds the one side asked).
  function handleOf(group, side, asked) {
    return (group?.slider ?? []).find(one => one.side === side)
      ?? ((group?.slider ?? []).length === 1 && group.slider[0].side == null && asked === 1 ? group.slider[0] : null);
  }
  function finite(value) {
    return Number.isFinite(value) ? value : null;
  }

  // Whether a criterion already holds as the page stands (the controls would
  // do nothing for it: nor does the address).
  function holdsNow(group, plan, facts) {
    const title = group.title;
    if (group.kind === 'options' || group.kind === 'toggle') {
      const labels = plan.kind === 'toggle' ? (plan.option ? [plan.option] : []) : plan.choose ?? [];
      const on = plan.kind === 'toggle' ? plan.on !== false : true;
      return labels.length > 0 && labels.every(label => {
        const option = optionFacts(group, label);
        if (option && option.stateless !== true) return (option.checked === true) === on;
        return on ? chipSays(facts, title, label) : !chipSays(facts, title, label);
      });
    }
    if (group.kind === 'range') {
      const sides = ['min', 'max'].filter(side => plan[side] !== undefined);
      return sides.length > 0 && sides.every(side => {
        const box = group.range?.[side];
        if (!box) return false;
        if (box.select) {
          const pick = pickBound(box.options ?? [], plan[side], side);
          return pick !== null && box.options?.[pick.index]?.selected === true;
        }
        return rangeSatisfies(facetNumber(box.value), plan[side], side) && chipNumber(facts, title, plan[side], null, side);
      });
    }
    if (group.kind === 'slider') {
      const sides = ['min', 'max'].filter(side => plan[side] !== undefined);
      return sides.length > 0 && sides.every(side => {
        const handle = handleOf(group, side, sides.length);
        if (!handle || !Number.isFinite(handle.value) || !Number.isFinite(handle.step)) return false;
        return Math.abs(handle.value - sliderStop({ bound: plan[side], side, min: finite(handle.min), max: finite(handle.max), step: handle.step })) < 1e-9;
      });
    }
    if (group.kind === 'select') return uniqueLabel(group.select?.options, plan.option)?.selected === true;
    return false;
  }

  // The acts a criterion would take through the page's controls, as its
  // look shows it: the group opened, "Show more", a press for each option not
  // yet as asked, its own Apply; one for a range, a slider or a select.
  function uiActsOf(group, plan) {
    let count = group.collapsed && group.expanderAt !== undefined ? 1 : 0;
    if (group.kind === 'options' || group.kind === 'toggle') {
      const labels = plan.kind === 'toggle' ? (plan.option ? [plan.option] : []) : plan.choose ?? [];
      const on = plan.kind === 'toggle' ? plan.on !== false : true;
      const presses = labels.filter(label => {
        const option = optionFacts(group, label);
        return !option || option.stateless === true || (option.checked === true) !== on;
      }).length + (plan.missing ?? []).length;
      count += Math.max(1, presses);
      if ((plan.missing ?? []).length > 0 && group.moreAt !== undefined) count += 1;
      if (group.submitAt !== undefined) count += 1;
    } else count += 1;
    return count;
  }

  // Nothing set on the page (no chip, no box checked, no bound typed, every
  // handle at its end): a navigation that the page ignored loses nothing.
  function pageClean(facts) {
    if ((facts?.chips?.length ?? 0) > 0 || sortSet(facts)) return false;
    return (facts?.groups ?? []).every(group => (group.options ?? []).every((option, index) => !option.checked || (option.kind === 'radio' && index === 0))
      && !(group.select?.options ?? []).some((option, index) => option.selected && index > 0)
      && Object.values(group.range ?? {}).every(box => (box.select ? !(box.options ?? []).some((option, index) => option.selected && index > 0)
        : `${box.value ?? ''}`.trim() === ''))
      && (group.slider ?? []).every(handle => !Number.isFinite(handle.value)
        || (handle.side === 'min' ? handle.value === handle.min : handle.side === 'max' ? handle.value === handle.max
          : handle.value === handle.min || handle.value === handle.max)));
  }
  function appliedSoFar() {
    return outcomes.some(outcome => outcome && ['applied', 'inside', 'already_applied'].includes(outcome.status) && outcome.already !== true);
  }

  // What the address can carry now: for each criterion waiting, the rule that
  // writes it (its own, the page's names, a title in a key) or its option's
  // own link, all written into one address — no word written twice.
  function addressPlan({ rules = true } = {}) {
    const facts = current.facts;
    const start = parseAddress(current.url);
    if (!facts || !start) return null;
    let where = copyAddress(start);
    // What each key is written as so far: a facet's own word, dropped, or set
    // back to a number (a list's page, as the page was seen doing with that
    // facet) — two facets may drop or set back one key alike, never write one
    // two ways.
    const touched = new Map();
    const covered = [];
    const behindMore = [];
    // What was set before refine was asked, as its rule says it: every write
    // keeps saying it (a word another facet's rule drops may be one).
    const keeps = heldBefore.map(sayerOf).filter(Boolean);
    const write = (entry, writer, { link = false } = {}) => {
      const trial = copyAddress(where);
      const keys = writer(trial);
      if (!keys) return false;
      const writes = [...keys.map(key => [key, 'own']), ...(link ? [] : [...(entry.rule?.drops ?? []).map(key => [key, 'drop']),
        ...(entry.rule?.resets ?? []).map(([key, value]) => [key, `reset:${value}`])])];
      if (!link && writes.some(([key, as]) => touched.has(key) && (as === 'own' || touched.get(key) !== as))) return false;
      if (!keeps.every(says => says(trial))) return false;
      where = trial;
      for (const [key, as] of writes) touched.set(key, as);
      covered.push(entry);
      return true;
    };
    for (const index of queue) {
      const criterion = criteria[index];
      const planned = planCriterion(facts, criterion);
      if (planned.status !== 'mapped') continue;
      const { group, plan } = planned;
      if (group.inDialog || ['post', 'dialog'].includes(group.form) || plan.ambiguous || (plan.loose ?? []).length > 0) continue;
      const family = group.kind === 'options' || group.kind === 'toggle' ? (plan.kind === 'toggle' ? 'toggle' : 'options') : familyOf(group.kind);
      const entry = { index, criterion, group, plan, family, uiActs: uiActsOf(group, plan) };
      const target = { title: group.title, kind: group.kind, by: planned.by, plan, path: group.path, inDialog: false, bounds: {},
        boundDocAt: facts.docAt, fieldIdentities: fieldIdentities(group) };
      if (family === 'options' || family === 'toggle') {
        const labels = family === 'toggle' ? (plan.option ? [plan.option] : []) : plan.choose ?? [];
        const on = family === 'toggle' ? plan.on !== false : true;
        // Options not on the page yet (behind "Show more"): never written
        // unseen — shown first, where a rule would carry them.
        if ((plan.missing ?? []).length > 0) {
          const rule = rules && group.moreAt !== undefined && !moreOnce.has(group.title)
            ? ruleFor(protocol, { title: group.title, family, names: namesOf(group), single: group.multi !== true }) : null;
          if (rule) behindMore.push({ ...entry, rule });
          continue;
        }
        const options = labels.map(label => optionFacts(group, label));
        if (labels.length === 0 || options.some(option => option === null || option.disabled) || holdsNow(group, plan, facts)) continue;
        const option = family === 'toggle' ? options[0] : null;
        entry.target = { ...target, labels, controlIdentities: bindControls(group, labels), boundDocAt: current.facts?.docAt, on, missing: [], nearest: plan.nearest === true, effective: new Set(), presses: new Map() };
        // An option's own link is the address that applies it (a layered
        // navigation's): one link a facet, its change written beside the rest.
        if (on && options.every(option => option.kind === 'link' && option.href)) {
          const change = options.length === 1 ? linkChange(current.url, options[0].href) : null;
          if (change) write({ ...entry, link: options[0] }, trial => writeLink(trial, change, touched), { link: true });
          continue;
        }
        if (!rules) continue;
        const rule = ruleFor(protocol, { title: group.title, family, names: namesOf(group), single: group.multi !== true, option });
        const add = options.filter(one => one.stateless === true || (one.checked === true) !== on);
        if (rule) write({ ...entry, rule }, trial => writeFacet(trial, rule, { add, on, single: group.multi !== true, distinct: distinctValues(group), option }));
        continue;
      }
      if (!rules || holdsNow(group, plan, facts)) continue;
      const wanted = { ...(plan.min !== undefined ? { min: plan.min } : {}), ...(plan.max !== undefined ? { max: plan.max } : {}) };
      if (group.kind === 'range') {
        // Every side asked has its box (else the controls say which is missing).
        const range = group.range ?? {};
        const sides = Object.keys(wanted);
        if (sides.length === 0 || sides.some(side => !range[side])) continue;
        const used = {};
        const typedValues = {};
        for (const side of sides) {
          if (range[side].select) {
            // Only where the option's own value is that number ("Under $500"
            // may send "3"): a number the page does not offer is never sent.
            const pick = pickBound(range[side].options ?? [], wanted[side], side);
            const own = pick === null ? null : facetNumber((range[side].options ?? [])[pick.index]?.value);
            if (pick !== null && own === pick.value) { used[side] = pick.value; typedValues[side] = { value: pick.value, label: pick.label }; }
          } else { used[side] = wanted[side]; typedValues[side] = { value: wanted[side] }; }
        }
        if (Object.keys(used).length !== sides.length) continue;
        const stand = side => (range[side]?.select ? facetOptionNumber((range[side].options ?? []).find(option => option.selected)?.label)
          : facetNumber(range[side]?.value));
        const rule = ruleFor(protocol, { title: group.title, family: 'range', names: namesOf(group) });
        entry.target = { ...target, bounds: wanted, typed: true, typedValues };
        if (rule) write({ ...entry, rule }, trial => writeFacet(trial, rule, { used, stands: { min: finite(stand('min')), max: finite(stand('max')) } }));
        continue;
      }
      if (group.kind === 'slider') {
        // The stop the keys would reach: the nearest allowed value at or
        // inside the bound — never one the slider does not offer, so a
        // handle whose step it does not say goes by its keys.
        const sides = Object.keys(wanted);
        const used = {};
        for (const side of sides) {
          const handle = handleOf(group, side, sides.length);
          if (!handle || !Number.isFinite(handle.step) || handle.step <= 0) break;
          const stop = sliderStop({ bound: wanted[side], side, min: finite(handle.min), max: finite(handle.max), step: handle.step });
          if (stop === null) break;
          used[side] = stop;
        }
        if (sides.length === 0 || Object.keys(used).length !== sides.length) continue;
        const stands = {};
        for (const side of ['min', 'max']) if (!sides.includes(side)) stands[side] = finite(handleOf(group, side, 2)?.value);
        const rule = ruleFor(protocol, { title: group.title, family: 'range', names: namesOf(group) });
        entry.target = { ...target, bounds: wanted, moved: true, used: Object.fromEntries(Object.entries(used).map(([side, value]) => [side, { value, target: value }])) };
        if (rule) write({ ...entry, rule }, trial => writeFacet(trial, rule, { used, stands }));
        continue;
      }
      if (group.kind === 'select' && !plan.missing && plan.option) {
        const option = uniqueLabel(group.select?.options, plan.option);
        if (!option || option.disabled) continue;
        const rule = ruleFor(protocol, { title: group.title, family: 'select', names: namesOf(group) });
        entry.target = { ...target, option: plan.option, selectionIdentity: selectionIdentity(group.select, option), nearest: plan.nearest === true, selected: true };
        if (rule) write({ ...entry, rule }, trial => writeFacet(trial, rule, { option }));
      }
    }
    // The sort, where a rule says how the address writes it: a select's
    // option that says its own way (one that says none goes by its controls).
    const control = facts.sort;
    if (rules && sort !== null && sortOutcome === null && !sortTried && control?.kind === 'select' && !control.inDialog && control.form !== 'post') {
      const choice = chooseSort(control.options ?? [], sort);
      const option = ['exact', 'field'].includes(choice.status) && !choice.directionUnsaid
        ? sortOption(facts, choice.option) : null;
      const rule = option && !sortShows(facts, option.label) ? ruleFor(protocol, { title: 'sort', family: 'sort', names: control.name ? { select: control.name } : {} }) : null;
      if (rule) write({ sort: true, option: option.label, control: control.label, uiActs: 1, rule }, trial => writeFacet(trial, rule, { option }));
    }
    // (A list's page is set back only as the page was seen setting it back
    // with a facet — each rule's own resets and drops — never by the look of
    // a key: "p=500" may be a price, "start=20260926" a date.)
    return { url: addressText(where), same: sameAddress(where, start), covered, behindMore,
      gain: covered.reduce((sum, entry) => sum + entry.uiActs, 0) - 1 };
  }

  // A criterion the address set, as the page shows it (the sort: its
  // control's option).
  function addressVerdict(entry, before, seen = null) {
    const now = seen ?? current;
    if (entry.sort) {
      if (!sortShows(now.facts, entry.option)) return null;
      const wanted = sortWanted(sort);
      sortField = sortSense(entry.option).field ?? wanted.field;
      sortWay = wanted.dir ?? sortSense(entry.option).dir ?? SORT_DEFAULT_DIRECTION[sortField] ?? null;
      const verdict = additiveSortVerdict({ name: 'sort', asked: sort, option: entry.option, control: entry.control, steps: 1 }, before, now, entry.option, 1);
      return { ...verdict, by: ['url', ...(verdict.by ?? []).filter(kind => kind !== 'url')] };
    }
    const verdict = verifyCriterion(baseOf(entry.criterion), entry.target, before, 1, revealed.has(entry.index) ? { more: true } : {}, { seen: now });
    return verdict;
  }
  function verdictHolds(verdict) {
    return Boolean(verdict) && (verdict.name === 'sort' ? verdict.status === 'applied' : ['applied', 'inside', 'already_applied'].includes(verdict.status));
  }

  // One navigation to an address the site's own links and forms load (`back`:
  // to where refine was, from wherever the last one landed): the page settled,
  // then looked at until what it should show is shown (bounded). Null when the
  // navigation was refused before anything moved. One that landed on another
  // site (a sign-in, a redirect elsewhere) is never looked at: said `away`.
  async function navigateTo(url, until, { back = false } = {}) {
    const at = Date.now();
    const went = await hooks.navigate(url, Math.min(deadlineAtMs - 2_000, Date.now() + 15_000), { home, back });
    if (!went || (went.ok !== true && went.navigated !== true)) return null;
    acts += 1;
    lastActAt = at;
    byAddress.navigations += 1;
    // A new page: what was opened or shown on the old one is gone.
    expandedOnce.clear(); barOnce.clear(); moreOnce.clear(); searchedOnce.clear();
    const landed = (() => { try { return new URL(went.url ?? address() ?? '').origin; } catch { return null; } })();
    if (home !== null && landed !== home) return { ...went, away: true };
    await settle(at);
    current = await look();
    for (const stop = Math.min(deadlineAtMs - 1_000, Date.now() + 3_000); Date.now() < stop && !until(current);) {
      await pause(250);
      current = await look();
    }
    return went;
  }

  // Back where refine was, once a call: as a person goes back (the runtime
  // steps back in the tab's history where the entry before is that page, so
  // it keeps its place — its scroll, where the page allows), then its filter
  // panel opened again for what goes by its controls. Still on another site
  // after it: nothing more is read or pressed there. What was set before
  // refine was asked and the way back did not bring again is said lost (what
  // the page's own controls change after it is theirs, as without the address).
  async function recover(from) {
    if (recovered || !from) return;
    recovered = true;
    const went = await navigateTo(from, () => true, { back: true });
    if (went?.away || offSite()) { away = true; return; }
    if (went && queue.length > 0) await openPanel();
    lostHeld = heldBefore.filter(item => !stillHeld(item, current.facts));
  }

  async function addressPass() {
    if (addressOff || navigatedOnce || remaining() < 8_000) return;
    // Never away from what the page holds and its address does not:
    // something typed and not sent outside the facets, or a form that signs
    // in, pays or posts with something in it — a navigation would lose it.
    // The page's controls take every criterion.
    if ((current.facts?.unsent ?? 0) > 0 || (current.facts?.guarded ?? 0) > 0) { addressOff = true; return; }
    let plan = addressPlan();
    if (!plan) return;
    // Rules are tried where the page showed it reads its address — a new
    // document, its own links or a GET form to itself carried the change, or
    // a rule held before — and on a page nothing is set on yet, where a
    // navigation the page ignores loses nothing. (A page that only rewrote
    // its address may never read it: a navigation there would lose what the
    // controls set.) Never where the page showed something set before refine
    // was asked that the address does not already say: a navigation could
    // lose it unsaid. An option's own link is the page's own address: always.
    const fresh = !appliedSoFar() && pageClean(current.facts);
    const rulesMay = (readsStrongly(protocol.reads) || fresh) && !unsaidBefore(current.url);
    const allowed = candidate => candidate.covered.every(entry => entry.link) || rulesMay;
    // Options behind "Show more" a rule would carry: shown first, as the
    // controls would show them, then planned again.
    const hidden = plan.behindMore;
    if (hidden.length > 0 && rulesMay && plan.gain + hidden.reduce((sum, entry) => sum + entry.uiActs - 1, 0) >= 1) {
      for (const entry of hidden) {
        if (remaining() < 8_000) break;
        moreOnce.add(entry.group.title);
        revealed.add(entry.index);
        current = await click(facts => groupNamed(facts, entry.group.title, ['options', 'toggle'])?.moreAt);
      }
      plan = addressPlan() ?? plan;
    }
    if (!allowed(plan)) plan = addressPlan({ rules: false });
    // A number in the address that nothing learned explains — a list's page,
    // an offset, an id the page may set back itself: a navigation could keep
    // what the page's controls would change. The rules stand aside (the
    // page's own links may still go).
    if (plan && plan.covered.some(entry => entry.rule) && numberUnexplained(plan)) plan = addressPlan({ rules: false });
    if (!plan || plan.covered.length === 0 || plan.same || plan.gain < 1) return;
    // One option's own link alone is pressed, as a person presses it (with
    // its page as the referrer, a user's activation): a navigation to it
    // adds nothing but a changed posture.
    if (plan.covered.length === 1 && plan.covered[0].link) return;
    const before = current;
    const from = current.url;
    const holdsAll = now => plan.covered.every(entry => verdictHolds(addressVerdict(entry, before, now)));
    // (A filter panel the load closed shows no facet until it is opened.)
    const panelClosed = now => (now.facts?.groups ?? []).every(group => !groupReachable(group))
      && (now.facts?.facetButtons?.length ?? 0) === 0 && (now.facts?.openers ?? []).some(one => one.expanded !== true);
    const went = await navigateTo(plan.url, now => panelClosed(now) || holdsAll(now));
    if (!went) { addressOff = true; return; }
    navigatedOnce = true;
    // Another site: a failure, left at once — never read there.
    if (went.away) {
      addressOff = true;
      await recover(from);
      return;
    }
    // The page loaded anew with its filter panel closed: opened again before
    // anything on it is read, then waited for as after any act.
    if (panelClosed(current)) {
      await openPanel();
      for (const stop = Math.min(deadlineAtMs - 1_000, Date.now() + 3_000); Date.now() < stop && !holdsAll(current);) {
        await pause(250);
        current = await look();
      }
    }
    // Not the results page the address named — a load that failed, a
    // redirect elsewhere on the site (a sign-in, another page), an error
    // status, a page with no facets where there were some: back where refine
    // was, and nothing more by the address in this call. An address the site
    // says is not there (404, 410), or that shows no results page, drops the
    // rules that had not held before (those that had, only on a 404 where no
    // other rule could be to blame); a failed load or a refusal (403, 429,
    // 5xx) is the network's or a wall's, not theirs.
    const landed = parseAddress(current.url);
    const meant = parseAddress(plan.url);
    const place = address => (address ? `${address.origin}/${address.steps.map(step => step.text).filter(Boolean).join('/')}` : null);
    const status = Number.isFinite(went.status) ? went.status : null;
    const facetsBefore = (before.facts?.groups ?? []).filter(groupReachable).length + (before.facts?.facetButtons?.length ?? 0);
    const facetsNow = (current.facts?.groups ?? []).filter(groupReachable).length + (current.facts?.facetButtons?.length ?? 0);
    const samePlace = Boolean(landed) && place(landed) === place(meant);
    if (went.ok !== true || !samePlace || (status !== null && status >= 400) || (facetsBefore > 0 && facetsNow === 0)) {
      addressOff = true;
      if (went.ok === true && samePlace) {
        const gone = status === 404 || status === 410;
        const blank = (status === null || status < 400) && facetsNow === 0;
        const ruled = plan.covered.filter(entry => entry.rule);
        const untried = ruled.filter(entry => entry.rule.confirmed !== true);
        const blamed = gone || blank ? (untried.length > 0 ? untried : gone ? ruled : []) : [];
        for (const entry of blamed) refuteRule(protocol, entry.rule);
      }
      if (from && !sameAddress(current.url ?? '', from)) await recover(from);
      return;
    }
    // What was set before refine was asked, and no criterion of this call
    // changes, still holds on the page — its controls, its chips — or the
    // navigation lost it (a redirect that dropped it, a word the page does not
    // keep): back where refine was, which brings it again where the page
    // can, and the criteria by the controls. The page is no longer taken to
    // read its address; what going back does not bring again is said lost at
    // the end, and the answer is not ok.
    if (heldBefore.some(item => !stillHeld(item, current.facts))) {
      addressOff = true;
      protocol.reads = null;
      protocol.changed = true;
      await recover(from);
      return;
    }
    const settledNow = new Set();
    for (const entry of plan.covered) {
      const verdict = addressVerdict(entry, before);
      if (verdictHolds(verdict)) {
        byAddress.criteria += 1;
        byAddress.saved += entry.uiActs;
        if (entry.sort) sortOutcome = verdict;
        else {
          outcomes[entry.index] = { ...verdict, by: ['url', ...(verdict.by ?? []).filter(one => one !== 'url')] };
          traces[entry.index] = { before, target: entry.target, after: current };
          meta[entry.index] = { actsAt: acts, dropped: false };
          settledNow.add(entry.index);
        }
        // (With the words its facet's options hold, and a toggle's option:
        // what the store keeps out of a rule.)
        const option = entry.family === 'toggle' ? optionFacts(entry.group, entry.target?.labels?.[0]) : null;
        const known = { seen: seenOf(entry.sort ? before.facts?.sort?.options : entry.group?.options),
          ...(option ? { option: { label: option.label, ...(typeof option.value === 'string' ? { value: option.value } : {}) } } : {}) };
        if (entry.rule) confirmRule(protocol, { ...entry.rule, ...known });
        else if (entry.link) {
          // What the link's own address says of its facet, kept as a rule.
          const learned = learnAddress({ before: before.url, after: entry.link.href, family: 'options', title: entry.group.title,
            chosen: [entry.link], held: [entry.link], distinct: distinctValues(entry.group), names: namesOf(entry.group), options: entry.group.options });
          if (learned?.rule) confirmRule(protocol, { ...learned.rule });
        }
        continue;
      }
      if (entry.rule) refuteRule(protocol, entry.rule);
      if (entry.sort) sortTried = true;
    }
    for (const index of settledNow) queue.splice(queue.indexOf(index), 1);
    // Criteria set before it that the new page no longer shows: the address
    // did not keep them — it is not (all of) the page's state. They are taken
    // again through the controls, and nothing more goes by the address in
    // this call (the rules that held keep their word).
    const lost = [];
    outcomes.forEach((outcome, index) => {
      if (!outcome || settledNow.has(index) || !['applied', 'inside', 'already_applied'].includes(outcome.status) || !traces[index]?.target) return;
      const again = verifyCriterion({ name: outcome.name, asked: outcome.asked }, traces[index].target, traces[index].before,
        outcome.already ? 0 : outcome.steps ?? 1, {}, { final: true, earlier: outcome.by ?? [] });
      if (!['applied', 'inside', 'already_applied'].includes(again.status)) lost.push(index);
    });
    if (lost.length > 0) {
      protocol.reads = null;
      protocol.changed = true;
      addressOff = true;
      for (const index of lost) {
        outcomes[index] = null;
        traces[index] = null;
        lostToAddress.add(index);
        queue.push(index);
      }
      queue.sort((a, b) => a - b);
    }
    // The page loaded anew: a filter panel it keeps closed is opened again for
    // what goes by its controls (once more, when the load closed it again).
    if (queue.length > 0) await openPanel();
  }

  // What the page shows set (checked options, a select's option, typed or
  // moved bounds, a sort other than its first): each by its facet.
  function setStateOf(facts) {
    const items = [];
    for (const group of facts?.groups ?? []) {
      if (group.inDialog) continue;
      if (group.kind === 'options' || group.kind === 'toggle') {
        const options = (group.options ?? []).filter((option, index) => option.checked && !(option.kind === 'radio' && index === 0));
        if (options.length > 0) items.push({ title: group.title, kind: group.kind, on: true, boundDocAt: facts.docAt, labels: options.map(option => option.label), controlIdentities: options.map(option => controlIdentity(option, group)) });
      } else if (group.kind === 'select') {
        const option = (group.select?.options ?? []).find((one, index) => one.selected && index > 0);
        if (option) items.push({ title: group.title, kind: 'select', fieldIdentities: fieldIdentities(group), option: option.label, selectionIdentity: selectionIdentity(group.select, option) });
      } else if (group.kind === 'range') {
        const used = {};
        for (const side of ['min', 'max']) {
          const box = group.range?.[side];
          const value = box?.select ? facetOptionNumber((box.options ?? []).find((one, index) => one.selected && index > 0)?.label) : facetNumber(box?.value);
          if (Number.isFinite(value)) used[side] = value;
        }
        if (Object.keys(used).length > 0) items.push({ title: group.title, kind: 'range', used, fieldIdentities: fieldIdentities(group) });
      } else if (group.kind === 'slider') {
        const used = {};
        for (const handle of group.slider ?? []) {
          const side = handle.side ?? 'max';
          if (Number.isFinite(handle.value) && handle.value !== (side === 'min' ? handle.min : handle.max)) used[side] = handle.value;
        }
        if (Object.keys(used).length > 0) items.push({ title: group.title, kind: 'slider', used, fieldIdentities: fieldIdentities(group) });
      }
    }
    if (sortSet(facts)) items.push({ sort: true, option: facts.sort.current ?? (facts.sort.options ?? []).find(one => one.selected)?.label ?? null });
    return items;
  }
  function sortSet(facts) {
    const control = facts?.sort;
    if (!control) return false;
    if (control.kind === 'select') return (control.options ?? []).some((option, index) => option.selected && index > 0);
    return Boolean(control.current) && (control.options ?? []).length > 0 && !same(control.current, control.options[0].label);
  }
  // Whether the address holds a number nothing learned explains: not a word
  // a facet's rule on the page writes (its own value: a bound, an option's
  // number), nor one the navigation's rules drop or set back, nor one the
  // page was seen keeping as it was while a facet changed (the number itself
  // where it was a 0 or a 1, else any number there).
  function numberUnexplained(plan) {
    const start = parseAddress(current.url);
    if (!start) return true;
    const facts = current.facts;
    const families = group => (group.kind === 'options' || group.kind === 'toggle' ? ['options', 'toggle'] : [familyOf(group.kind)]);
    const onPage = (facts?.groups ?? []).flatMap(group => families(group).map(family => ruleFor(protocol, { title: group.title, family,
      names: namesOf(group), single: group.multi !== true, option: family === 'toggle' ? group.options?.[0] ?? null : null })));
    const sorting = facts?.sort ? ruleFor(protocol, { title: 'sort', family: 'sort', names: facts.sort.name ? { select: facts.sort.name } : {} }) : null;
    const writes = [...onPage, sorting, ...heldBefore.map(sayerOf).map(says => says?.rule)].filter(Boolean);
    const moves = plan.covered.map(entry => entry.rule).filter(Boolean);
    const kept = protocol.rules.flatMap(rule => rule.keeps ?? []);
    const explained = word => [...writes, ...moves].some(rule => ruleWrites(rule, word.key))
      || moves.some(rule => (rule.drops ?? []).includes(word.key) || (rule.resets ?? []).some(([key]) => key === word.key))
      || kept.some(([key, value]) => key === word.key && (value === '*' || value === word.value));
    const words = [...start.words, ...(start.fragment.kind === 'words' ? start.fragment.words : [])];
    return words.some(word => /^\d+$/u.test(word.value) && !explained(word));
  }

  // What was set before refine was asked that no criterion of this call
  // changes: a facet not asked; a list's options other than those asked (a
  // brand kept beside the one asked); the sort, where none is asked; and the
  // page's chips that say nothing asked (a facet gone once applied is said
  // only by its chip).
  function heldOf(facts) {
    const whole = new Set();
    const others = new Map();
    const words = [];
    let numbers = false;
    for (const criterion of criteria) {
      stalledActs = 0; // each criterion's exploration counts its own stalls
      words.push(criterion.name, ...(criterion.want.kind === 'words' ? criterion.want.values : []));
      if (criterion.want.kind === 'range' || criterion.want.kind === 'number') numbers = true;
      const planned = planCriterion(facts, criterion);
      if (planned.status !== 'mapped') continue;
      const title = `${planned.group.title}`.toLowerCase();
      const labels = planned.plan.kind === 'toggle' ? (planned.plan.option ? [planned.plan.option] : []) : planned.plan.choose ?? [];
      words.push(planned.group.title, ...labels);
      if ((planned.group.kind === 'options' || planned.group.kind === 'toggle') && planned.group.multi === true && planned.plan.kind !== 'toggle') {
        others.set(title, new Set([...(others.get(title) ?? []), ...labels.map(label => `${label}`.toLowerCase())]));
      } else whole.add(title);
    }
    const items = [];
    for (const item of setStateOf(facts)) {
      if (item.sort) { if (sort === null) items.push(item); continue; }
      const title = `${item.title}`.toLowerCase();
      if (whole.has(title)) continue;
      if (item.labels && others.has(title)) {
        const labels = item.labels.filter(label => !others.get(title).has(`${label}`.toLowerCase()));
        if (labels.length > 0) items.push({ ...item, labels, controlIdentities: item.controlIdentities.filter((_, index) => labels.includes(item.labels[index])) });
        continue;
      }
      items.push(item);
    }
    for (const chip of facts?.chips ?? []) {
      const text = `${chip.text ?? ''}`.trim();
      if (!text || words.some(said => saysWholeWords(text, said)) || (numbers && /\d/u.test(text))) continue;
      items.push({ chip: text.slice(0, 80) });
    }
    return items;
  }

  // What says, in an address, one thing the page showed set before refine was
  // asked (see setStateOf): a test of an address — whether its rule (said as
  // `rule`) would leave it as it is — or null where no rule says how an
  // address holds it.
  function sayerOf(item) {
    const says = (rule, want) => (rule ? Object.assign(address => {
      const trial = copyAddress(address);
      return writeFacet(trial, rule, want) !== null && sameAddress(trial, address);
    }, { rule }) : null);
    if (item.chip) return null;
    if (item.sort) {
      const control = current.facts?.sort;
      const option = sortOption(current.facts, item.option);
      return option ? says(ruleFor(protocol, { title: 'sort', family: 'sort', names: control.name ? { select: control.name } : {} }), { option }) : null;
    }
    const group = verificationBinding(current.facts, item).group;
    if (!group) return null;
    const names = namesOf(group);
    if (item.labels) {
      const options = verificationBinding(current.facts, item).controls.filter(Boolean);
      if (options.length === 0) return null;
      const toggle = options.length === 1 && group.kind === 'toggle';
      const rule = (toggle ? ruleFor(protocol, { title: group.title, family: 'toggle', names, option: options[0] }) : null)
        ?? ruleFor(protocol, { title: group.title, family: 'options', names, single: group.multi !== true });
      return says(rule, rule?.family === 'toggle' ? { on: true, option: options[0] }
        : { add: options, on: true, single: group.multi !== true, distinct: distinctValues(group) });
    }
    if (item.option) {
      const option = selectedOption(group.select, item.selectionIdentity);
      return option ? says(ruleFor(protocol, { title: group.title, family: 'select', names }), { option }) : null;
    }
    if (item.used) {
      return says(ruleFor(protocol, { title: group.title, family: 'range', names }), { used: item.used,
        stands: { min: finite(item.used.min), max: finite(item.used.max) } });
    }
    return null;
  }
  // Whether the page showed set, before refine was asked, something the
  // address does not already say (no rule for it, or its rule would change
  // the address): true where a navigation could lose it. (A facet gone from
  // the page once applied, a layered navigation's, is its chip's: its own
  // links carried it.)
  function unsaidBefore(href) {
    if (setBefore.length === 0) return false;
    const start = parseAddress(href);
    if (!start) return true;
    return setBefore.some(item => {
      if (!item.sort && !groupNamed(current.facts, item.title)) return false;
      const says = sayerOf(item);
      return !says || !says(start);
    });
  }
  // Whether one thing set before refine was asked still shows set on the
  // page: an option by its own drawn state (a chip, for one that draws none
  // or is gone from the page), a select's option, a bound's box or handle, a
  // sort's option.
  function stillHeld(item, facts) {
    if (item.chip) return (facts?.chips ?? []).some(chip => same(chip.text, item.chip));
    if (item.sort) return sortShows(facts, item.option);
    const group = verificationBinding(facts, item).group;
    if (item.labels) {
      return item.labels.every(label => {
        const option = boundOption(facts, item, label);
        return option && option.stateless !== true ? option.checked === true : chipSays(facts, item.title, label);
      });
    }
    const mine = group ? setStateOf({ groups: [group] })[0] : null;
    if (item.option) return selectedOption(group?.select, item.selectionIdentity)?.selected === true
      || (!group && chipSays(facts, item.title, item.option));
    if (item.used) {
      return Object.entries(item.used).every(([side, value]) => (Number.isFinite(mine?.used?.[side]) ? compareRangeNumbers(mine.used[side], value) === 0
        : !group && chipNumber(facts, item.title, value, null, side)));
    }
    return true;
  }
  // What was set before and is no longer, as an answer names it.
  function heldSaid(item) {
    if (item.chip) return { chip: item.chip };
    return item.sort ? { sort: item.option } : { facet: item.title, ...(item.labels ? { chosen: item.labels } : {}),
      ...(item.option ? { chosen: item.option } : {}), ...(item.used ? { used: item.used } : {}) };
  }

  // What the address said of a criterion just applied through the page:
  // learned, with what the page showed of reading its address.
  async function learnFrom(index) {
    const outcome = outcomes[index];
    const trace = traces[index];
    const target = trace?.target;
    if (!learning || !outcome || !['applied', 'inside', 'already_applied'].includes(outcome.status) || outcome.already || !target || target.inDialog) return;
    const before = trace.before;
    if (!current.url || !before?.url || sameAddress(before.url, current.url)) return;
    const group = verificationBinding(before.facts, target).group ?? verificationBinding(current.facts, target).group;
    if (!group || ['post', 'dialog'].includes(group.form)) return;
    const rebound = verificationBinding(current.facts, target);
    const after = rebound.group;
    const input = { before: before.url, after: current.url, title: target.title, names: namesOf(group), distinct: distinctValues(group),
      standing: standingOf(before.facts), options: group.options ?? [] };
    if (target.kind === 'options' || target.kind === 'toggle') {
      const family = target.plan?.kind === 'toggle' ? 'toggle' : 'options';
      const chosen = target.controlIdentities ?? [];
      if (chosen.some(option => !option)) return;
      // The verified replacement is the chosen control, not an additional
      // checked option beside its old-document token.
      const held = [...(after?.options ?? []).filter(option => option.checked && !rebound.controls.includes(option)), ...chosen];
      Object.assign(input, { family, chosen, held, on: target.on !== false });
    } else if (target.kind === 'range' || target.kind === 'slider') {
      const used = outcome.used ?? {};
      const stands = {};
      for (const side of ['min', 'max']) {
        if (used[side] !== undefined) continue;
        stands[side] = target.kind === 'slider' ? finite(handleOf(after, side, 2)?.value) : finite(facetNumber(after?.range?.[side]?.value));
      }
      Object.assign(input, { family: 'range', used, current: stands });
    } else if (target.kind === 'select') {
      const option = selectedOption(group.select, target.selectionIdentity);
      if (!option) return;
      Object.assign(input, { family: 'select', chosen: [option] });
    } else return;
    const learned = learnAddress(input);
    if (!learned?.rule) return;
    keepRule(protocol, learned.rule);
    await noteReading(before, learned.rule, group);
  }

  // The sort just chosen through its control: learned the same way — only a
  // select's option that says its own way — from the look its act waited for
  // (the list drawn again in its order; a wait more would cost its quiet).
  async function learnSort(before) {
    if (!learning || sortOutcome?.status !== 'applied' || sortOutcome.already || sortChoice?.directionUnsaid || sortOutcome.restored) return;
    const control = before.facts?.sort;
    if (control?.kind !== 'select' || control.form === 'post' || !current.url || sameAddress(before.url, current.url)) return;
    const option = sortOption(before.facts, sortOutcome.option);
    if (!option) return;
    const learned = learnAddress({ before: before.url, after: current.url, family: 'sort', title: 'sort', chosen: [option],
      names: control.name ? { select: control.name } : {}, standing: standingOf(before.facts), options: control.options ?? [] });
    if (!learned?.rule) return;
    keepRule(protocol, learned.rule);
    await noteReading(before, learned.rule, control);
  }

  // What says the page reads its address: a new document after the act, a
  // GET form to this page whose own controls' names are the words it wrote
  // (a form sent as the browser sends one would load that address; one whose
  // controls have no names, or other names, says nothing of it), the page's
  // own links carrying the change.
  async function noteReading(before, rule, holder) {
    if (readsStrongly(protocol.reads)) return;
    let reads = null;
    if (Number.isFinite(before.facts?.docAt) && Number.isFinite(current.facts?.docAt) && before.facts.docAt !== current.facts.docAt) reads = 'load';
    else if (holder?.form === 'get' && holder.formHere === true && rule.names === true) reads = 'form';
    if (reads === null && !linksLooked && (rule.at === 'query' || rule.at === 'path')) {
      // (Once a call: a page whose links carried none of one change's words
      // is not asked again for the next.)
      linksLooked = true;
      const change = changeOf(before.url, current.url);
      const argument = rule.at === 'query' ? { words: change?.words.added ?? [] } : { steps: change?.steps.added ?? [] };
      if ((argument.words?.length ?? 0) + (argument.steps?.length ?? 0) > 0) {
        const carried = await read(linksCarryingInDocument, argument, 1_500);
        if (carried?.count > 0) reads = 'links';
      }
    }
    if (reads !== null && protocol.reads !== 'confirmed') {
      protocol.reads = reads;
      protocol.changed = true;
    }
  }

  // Whether a criterion holds on the page as it is now (2026-09-27: held only
  // where the results show it too). Two things must say it:
  //   - its control: an option's own drawn state (a box, an ARIA state, a
  //     state class), which wins over anything else the page says; for one
  //     the page draws no state for, or one gone from the page, a chip of its
  //     own facet that names it; for one this call pressed and the page took
  //     off the list, a new control in its place that offers to remove that
  //     very value (`removal`, as strict as a state: never held alone, and in
  //     a group still to be committed, its commit's to apply); a box's or a
  //     handle's value; a select's option;
  //   - the results: the address carries it (its words, its value, its
  //     number — not only a changed address), the page's count changed, the
  //     list's first items changed, or a chip of its own facet appeared —
  //     since the look before the criterion. Set before refine was asked
  //     (`already`): a chip of its facet, the address, or an earlier refine
  //     in this session that saw it take.
  // A control that shows the choice while the results never moved is
  // `selected_not_applied` (or `not_committed` in a pending dialog), never
  // held; the exception is a boolean already-state request with visible
  // readback. `final`: read again at the end, on the page
  // as it is then — the control must still say it; the results' evidence is
  // what was recorded when it applied (what changed since is no longer its
  // own). `commit`: the look before a panel's commit or a form's send, whose
  // answer is the evidence of the choices it applied (`by` names it).
  function verifyCriterion(base, target, before, steps, notes, { final = false, earlier = null, seen = null, commit = null } = {}) {
    // (`seen`: a look other than the current one, read while waiting for it.)
    const now = seen ?? current;
    const facts = now.facts;
    // Set by an act of this call (a choice pressed, a bound typed…), or found
    // so — its group only opened or shown more: what the page's own record
    // says of it then is its evidence, as for one found so at once.
    const fresh = steps > 0 && target.acted !== false;
    const since = commit !== null ? commit.facts : fresh ? before.facts : null;
    const { group, controls, binding, refoundUnnamed } = verificationBinding(facts, target);
    const known = group ?? verificationBinding(before.facts, target).group;
    // A staged panel's choices may be written into the address as a draft
    // before its commit applies them: there the address is no evidence.
    const draft = known?.staged === true && commit === null;
    // What the control shows is no record while something is still to apply it.
    const uncommitted = target.readbackBlocked || draft || target.inDialog || known?.inDialog || known?.commitHeld
      || known?.submitAt !== undefined || known?.formSubmitAt !== undefined;
    // The results' evidence: since the look before it (or before the commit
    // that applied it); at the end, what it had when it applied.
    const resultsSince = (used = null) => (commit !== null ? resultsEvidence(commit, now, target, known, used)
      : final ? (earlier ?? []).filter(kind => RESULT_EVIDENCE.has(kind) && kind !== 'chip' && (kind !== 'earlier' || provenBefore(target, used)))
        : fresh ? resultsEvidence(before, now, target, known, used).filter(kind => !(draft && kind === 'url')) : []);
    // Set before refine was asked: what the page's own record says of it.
    const standing = (used = null) => (!fresh && commit === null ? [
      ...(!draft && now.url && (addressCarries(null, now.url, spellingOf(target, known, used))
        || (fixActs && namedFacetURLCarries(null, now.url, target))) ? ['url'] : []),
      ...(provenBefore(target, used) ? ['earlier'] : [])] : []);
    const described = { ...base, ...(binding ? { binding } : {}), facet: target.title, kind: target.kind, ...(target.path?.length ? { path: target.path } : {}), ...(target.by !== 'name' ? { mappedBy: target.by } : {}),
      ...(target.plan?.chip ? { chip: target.plan.chip } : {}),
      ...(steps > 0 ? { steps } : {}), ...(!fresh ? { already: true } : {}), ...(target.inDialog ? { inDialog: true } : {}), ...notes };
    // Range-word selection adds choices as ordinary refine always did. An
    // outside choice still on means the requested range is not held.
    if (target.plan?.rangeWords && group) {
      const outside = (group.options ?? group.select?.options ?? [])
        .filter(option => (option.checked === true || option.selected === true) && !(target.labels ?? [target.option]).includes(option.label))
        .map(option => option.label);
      if (outside.length) return { ...described, status: 'failed', why: 'outside range still applied',
        stillApplied: outside, options: outside };
    }
    // Shown selected, the results silent: never held.
    const unapplied = extra => ({ ...described, status: 'failed', ...extra,
      why: target.inDialog && !target.committed && fresh && commit === null ? 'not_committed' : 'selected_not_applied' });
    if (target.kind === 'options' || target.kind === 'toggle') {
      const { labels, evidence, held, stated, all, reached } = controlState(facts, target, { group, controls, since, commit, fresh, asked: base.asked,
        moved: resultsSince().includes('count') && resultsSince().includes('list') }); // REVIEW remedy D: count AND list
      let by = [...new Set([...evidence, ...resultsSince(), ...standing()])];
      if (refoundUnnamed && !resultsTook(by)) by = by.filter(kind => kind !== 'state');
      // Missing or ambiguous identity is not an unchecked-state readback.
      // In particular, absence of an OFF chip cannot prove a native toggle.
      // A row turned into its remove link before its commit is a draft: no
      // evidence of anything, and what its commit waits for.
      if ((evidence.includes('removal') || reached === true) && uncommitted) return unapplied({ chosen: labels, by: [] }); // REVIEW remedy C
      if (!group && target.controlIdentities?.length && commit === null && !evidence.includes('removal') && reached !== true) {
        return { ...described, status: 'failed', why: 'not_applied', chosen: labels, by: by.filter(kind => kind !== 'state') };
      }
      if (!all) {
        return { ...described, status: 'failed', why: 'not_applied', chosen: labels,
          ...(held.length > 0 && held.length < labels.length ? { held } : {}), by };
      }
      const missing = target.missing ?? [];
      if (missing.length > 0) {
        return { ...described, status: 'failed', ...missingOption(group, missing[0]), missing, chosen: labels, by,
          options: (group?.options ?? []).map(option => option.label).slice(0, 24) };
      }
      // A boolean state request can be answered by its current readback,
      // including a successfully toggled control whose result count is stable.
      // This proves the requested state, not a server-side filtering effect.
      // Native/ARIA unchecked is encoded by
      // checked being absent and stateless being absent; a stateless option,
      // hidden copy or staged draft cannot supply that evidence.
      if ((!fresh || (target.controlIdentities?.length > 0 && target.controlIdentities.every(identity => identity?.name
        && identity.value !== undefined && ['checkbox', 'switch'].includes(identity.kind)))) && target.plan?.kind === 'toggle'
        && !refoundUnnamed && !uncommitted && known?.shown !== false) {
        if (controls.length > 0 && controls.every(option => option && option.stateless !== true && !option.hidden && !option.indeterminate
          && (option.checked === true) === target.on)) {
          return { ...described, status: fresh ? 'applied' : 'already_applied', chosen: labels, by,
            readback: { on: target.on, controls: controls.map(option => ({ label: option.label, kind: option.kind,
              checked: option.checked === true })) } };
        }
      }
      if (target.plan?.kind === 'toggle' && controls.some(option => option?.indeterminate)) {
        return unapplied({ chosen: labels, by: by.filter(kind => kind !== 'state') });
      }
      // A choice turned off that was off already filters nothing, nor does a
      // list's first radio chosen before refine was asked (its "All", "Any"):
      // their state is the whole of it.
      const first = (group?.options ?? [])[0];
      const trivially = !fresh && (target.on === false
        || (labels.length === 1 && first?.kind === 'radio' && first.checked === true && first === controls[0]));
      if ((refoundUnnamed || (stated && !trivially)) && !resultsTook(by)) return unapplied({ chosen: labels, by });
      return { ...described, status: target.nearest ? 'inside' : 'applied', chosen: labels, by };
    }
    if (target.kind === 'range') {
      const { typed, refused, shows, contradicted, holds, chip, every, used, nearest, days } = controlState(facts, target, { group, since, commit, fresh });
      if (refused) return { ...described, status: 'failed', why: typed[refused]?.why ?? 'not_typed', by: [...resultsSince()] };
      const evidence = [...new Set([...(holds ? ['state'] : []), ...(chip ? ['chip'] : []), ...resultsSince(used), ...standing(used)])];
      // Typed, its value is no proof it applied: the results must show it.
      // (A day bound: `days` says the days the boxes show; a day inside the bound but not its own is `inside`, not applied.)
      if (every && resultsTook(evidence)) {
        return { ...described, status: nearest ? facetApproximation(target.bounds, used) : 'applied', used, ...(days ? { days } : {}), by: evidence };
      }
      const showsOther = Object.fromEntries(contradicted.map(side => [side, shows[side]]));
      return { ...described, status: 'failed', why: every ? (!fresh ? 'selected_not_applied' : 'no_change') : 'not_applied', used, by: evidence,
        ...(every ? { reason: 'selected_not_applied' } : {}), ...(contradicted.length > 0 ? { shows: showsOther } : {}) };
    }
    if (target.kind === 'slider') {
      const { sides, holds, past, whole, used, chip, nearest, atNearest, left } = controlState(facts, target, { group, since, commit, fresh });
      const evidence = [...new Set([...(holds ? ['state'] : []), ...(chip ? ['chip'] : []), ...resultsSince(used), ...standing(used)])];
      if (past) return { ...described, status: 'other', why: 'past_bound', left, by: evidence };
      // A changed address/chip alone cannot forgive a value that snapped.
      // Final revalidation still checks for results returning to the start.
      if (fresh && nearest && atNearest && evidence.some(kind => kind === 'count' || kind === 'list')) {
        return { ...described, status: 'applied', held: used, used, by: [...new Set(['state', ...evidence])] };
      }
      if (holds && Object.keys(used).length > 0 && (resultsTook(evidence) || whole)) {
        return { ...described, status: nearest ? facetApproximation(target.bounds, used) : 'applied', used, by: evidence, ...(whole && !resultsTook(evidence) ? { whole: true } : {}) };
      }
      const why = sides.map(side => target.used?.[side]?.why).find(Boolean) ?? (holds ? (!fresh ? 'selected_not_applied' : 'no_change') : 'not_moved');
      return { ...described, status: 'failed', why, left, by: evidence, ...(holds ? { reason: 'selected_not_applied' } : {}) };
    }
    if (target.kind === 'select') {
      const { option, selected, stateOk, chipOk, initial } = controlState(facts, target, { group, since, commit, fresh });
      const evidence = [...new Set([...(stateOk ? ['state'] : []), ...(chipOk ? ['chip'] : []), ...resultsSince(), ...standing()])];
      // Its own drawn state wins: a select showing another option is not
      // applied, whatever a chip says; showing it with the results silent is
      // only selected.
      // (A select's first option, shown before refine was asked, is the page's
      // own default: it filters nothing.)
      if ((stateOk && (resultsTook(evidence) || initial)) || (chipOk && selected === undefined)) {
        return { ...described, status: target.nearest ? 'inside' : 'applied', chosen: option, by: evidence };
      }
      if (stateOk) return unapplied({ chosen: option, by: evidence });
      return { ...described, status: 'failed', why: 'not_applied', chosen: option, by: evidence };
    }
    return { ...described, status: 'failed', why: 'unknown_kind' };
  }

  // A panel that applies only when its own control is pressed ("Show 24
  // results", "Apply", "Done"): pressed once, after everything in it was set
  // — and before anything outside a dialog is touched (a press outside a
  // dialog would close it, and what it held with it). Also pressed where
  // choices so far show only in their controls (`selected_not_applied`): a
  // person applies them. Said committed only when the page answered the
  // press; what it applied is verified against the look before it, and `by`
  // names the commit.
  let committed = null;
  let commitTried = false;
  let commitBefore = null;
  // Criteria that show chosen while the results never answered (set by this
  // call, not before it): a commit's or a form's send's to apply.
  const pendingIndexes = () => outcomes.map((outcome, index) => (waiting(outcome, index) && traces[index]?.target ? index : -1)).filter(index => index >= 0);
  // (The sort waits for a commit only where it sits in the panel or dialog
  // that commit applies.)
  // (A select whose own change loaded the sorted page waits for no panel's or commit's press; a dialog still waits, R2-3.)
  const sortPending = () => sortOutcome?.why === 'selected_not_applied' && sortOutcome.already !== true
    && (current.facts?.sort?.inDialog === true || (!sortSelfLoaded && (current.facts?.sort?.staged === true || current.facts?.sort?.commitHeld === true)));
  // A choice waiting on a commit that its press turned into a remove link has
  // left its group: the group it was pressed in is the one that waits.
  const swappedTo = (index, label) => {
    const { target, before } = traces[index];
    return target.acted === true && target.on === true && removedBy(current.facts, target.title, label, before.facts, outcomes[index]?.asked);
  };
  const waitingGroup = (index, facts = current.facts) => {
    const { target, before } = traces[index];
    return verificationBinding(facts, target).group ?? ((target.labels ?? []).some(label => swappedTo(index, label))
      ? verificationBinding(before.facts, target).group : null);
  };
  // What each waiting choice's control shows just before the press that
  // applies it (a panel the press closes shows nothing after it).
  const noteHeld = (facts = current.facts) => {
    for (const index of pendingIndexes()) {
      const target = traces[index].target;
      const { controls } = verificationBinding(facts, target);
      const group = waitingGroup(index, facts);
      // (What the press applies: its group waits in the panel or dialog it
      // closes, or in the form it sends.)
      target.waitsFor = { staged: group?.staged === true, inDialog: group?.inDialog === true, commitHeld: group?.commitHeld === true,
        form: group?.formSubmitWords ?? null };
      if (target.kind === 'options' || target.kind === 'toggle') {
        target.heldControlsAtCommit = (target.controlIdentities ?? []).map((identity, at) => {
          const option = controls[at];
          return option && sameControl(option, identity) ? { ...identity,
            held: option.stateless !== true && !option.hidden && !option.indeterminate
              && (option.checked === true) === target.on }
            : !option && identity && swappedTo(index, target.labels?.[at]) ? { ...identity, held: true } : null;
        });
      } else if (target.kind === 'range') {
        target.heldAtCommit = Object.keys(target.bounds ?? {}).filter(side => {
          const box = group?.range?.[side];
          const shown = box?.select ? facetOptionNumber((box.options ?? []).find(option => option.selected)?.label) : facetNumber(box?.value);
          const holds = rangeSatisfies(shown, target.bounds[side], side);
          if (holds) target.typedValues[side].value = shown;
          return holds;
        });
      }
    }
  };
  const formFallbackReady = (target, group = verificationBinding(current.facts, target).group) => {
    const form = group?.formSubmitFallback;
    return Boolean(target?.acted && form?.id && formDialogAllowed(form) && !interrupted && !consentRechecked && !coverage
      && controlState(current.facts, target).all);
  };
  // A radio form's structural send belongs to the guarded submit route.
  // A broad panel scan can also name it as a commit; consuming it there
  // bypasses the submit journal and leaves an unchanged answer as a draft.
  const radioFormReady = (target, group = verificationBinding(current.facts, target).group) =>
    group?.options?.length > 0 && group.options.every(option => option.kind === 'radio') && formFallbackReady(target, group);
  const commitPanel = async ({ dialogOnly }) => {
    if (committed !== null || commitTried || remaining() < 2_000) return;
    // A disabled structural commit cannot deliver input. Where the same
    // form has an admitted fallback, leave it for that guarded route, as
    // for radio forms; other legacy commits keep their existing behavior.
    // A count-preview commit named by the page's count noun ("Show 6,701
    // courses") is pressed only from the staged panel or sidebar that holds an
    // option THIS refine ticked (open on arrival or opened by refine), and,
    // where both say a number (the ticked option's count, the button's), only
    // when the two are equal.
    const nounOk = one => {
      if (one.noun !== true) return true;
      if (!(one.panel === true || one.inDialog === true)) return false;
      const wait = pendingIndexes().map(index => waitingGroup(index)).filter(group => (group?.staged === true || group?.inDialog === true)
        && (one.panelAt === undefined || group.panelAt === undefined || group.panelAt === one.panelAt));
      if (wait.length === 0) return false;
      const shown = Number((/[\d,]+/u.exec(one.words) ?? [''])[0].replace(/,/gu, ''));
      const ticked = wait.flatMap(group => (group.options ?? []).filter(option => option.checked === true && Number.isFinite(option.count)));
      return !(ticked.length === 1 && Number.isFinite(shown) && ticked[0].count !== shown);
    };
    const commits = (current.facts?.commits ?? []).filter(one => nounOk(one) && !(one.formId
      && pendingIndexes().some(index => (one.disabled ? formFallbackReady(traces[index].target) : radioFormReady(traces[index].target))
        && verificationBinding(current.facts, traces[index].target).group?.formSubmitFallback?.id === one.formId)));
    // A staged panel's own commit first, where its choices wait.
    const staged = pendingIndexes().some(index => waitingGroup(index)?.staged === true);
    const commit = commits.find(one => one.inDialog) ?? (dialogOnly ? null : (staged ? commits.find(one => one.panel) : null) ?? commits[0] ?? null);
    if (!commit) return;
    commitTried = true;
    noteHeld();
    const was = current;
    let pressed = null;
    current = await act(() => pressWhere(facts => {
      noteHeld(facts);
      return ((facts.commits ?? []).find(one => same(one.words, commit.words))
        ?? (facts.commits ?? []).find(one => one.inDialog === commit.inDialog))?.at;
    }).then(result => { pressed = result; return result; }),
    { until: now => changedSince(was, now) || newChips(now.facts, was.facts).length > 0 });
    pressed = lastPress;
    if (pressed?.missed !== true && (changedSince(was, current) || newChips(current.facts, was.facts).length > 0)) {
      committed = commit.words;
      commitBefore = was;
    }
  };
  // Left on another site (a way back that did not come back): nothing more
  // is read or pressed there, and nothing set is claimed.
  if (away) {
    return frozen({ schema: REFINE_SCHEMA, ok: false, why: 'left_site',
      criteria: [...criteria.map(criterion => ({ name: criterion.name, status: 'failed', why: 'left_site', reason: 'no_change', ...popupActions.get(criterion)?.notes })),
        ...(sort !== null ? [{ name: 'sort', asked: sort, status: 'failed', why: 'left_site', reason: 'no_change' }] : [])],
      ...(address() ? { page: { url: address() } } : {}), acts,
      address: { criteria: 0, navigations: byAddress.navigations, actsSaved: 0 },
      ...(learning && protocol.changed ? { protocol: protocolRecord(protocol) } : {}) });
  }
  try {
    if (committable && !current.facts?.sort?.inDialog) await commitPanel({ dialogOnly: true });
  } catch (error) { if (error instanceof RefineCovered) throw error; /* said by the last verification */ }

  // Choose a sort option by its words: a select's by the driver, a menu's
  // item pressed (the menu opened first when its items are out of sight).
  const chooseSortOption = async (option, before) => {
    const control = current.facts?.sort;
    if (!control) return;
    if (control.kind === 'select') {
      current = await act(() => withFacets(async ({ facts, element }) => {
        const now = facts?.sort;
        const box = now?.kind === 'select' ? await element(now.at) : null;
        const matched = sortOption(facts, option);
        const index = matched ? now.options.indexOf(matched) : -1;
        if (box === null || index < 0 || !(await sameSelect(box, hooks.coveredControl))) return { missed: true };
        const chosen = outOfTime(remaining) ? false : await within(box.locator().selectOption({ index }, { timeout: Math.min(3_000, remaining()) }).then(() => { box.noteInput?.(); return true; }), 4_000, false)
          .catch(() => false);
        return chosen ? {} : { missed: true };
      }), { until: now => sortShows(now.facts, option) && (changedSince(before, now) || resultsReordered(before.results, now.results)) });
      // A sort select its form sends ("Sort by … Go"): sent once, when the
      // page showed nothing of the choice.
      const now = current.facts?.sort;
      if (sortShows(current.facts, option) && now?.formSubmitAt !== undefined
        && !changedSince(before, current) && !resultsReordered(before.results, current.results)) {
        const was = current;
        current = await act(() => pressWhere(facts => sortControl(facts, option)?.formSubmitAt), { until: later => changedSince(was, later) });
      }
      return;
    }
    const hiddenOption = sortOption(current.facts, option)?.hidden === true;
    const stateless = sortStateless(current.facts, option);
    if (control.kind === 'menu' && hiddenOption) current = await click(facts => sortControl(facts, option)?.at);
    current = await act(() => pressWhere(facts => sortOption(facts, option)?.at),
      { until: now => (sortShows(now.facts, option) || stateless) && (changedSince(before, now) || resultsReordered(before.results, now.results)) });
  };

  // What the results say of a sort: the way their own values go where the
  // list shows them (a price, a year, a rating, a mileage, a name…), whether
  // the first items changed, whether the address carries the option.
  function sortSpelling(option, facts) {
    const control = sortControl(facts, option);
    const own = sortOption(facts, option);
    // (A menu radio's own value counts only under a key that names the sort.)
    const menuValue = control?.kind === 'menu' && typeof own?.value === 'string';
    return { words: [option, typeof own?.value === 'string' && !menuValue ? own.value : null].filter(Boolean),
      names: ['sort', 'sortby', 'order', 'orderby', control?.name].filter(Boolean), ...(menuValue ? { value: own.value } : {}) };
  }
  // Whether an address carries the sort option: its words, or a menu radio's
  // value under a key that names the sort.
  function sortCarried(was, now, spelling) {
    return addressCarries(was, now, spelling)
      || (spelling.value !== undefined && addressCarries(was, now, { words: [spelling.value], names: spelling.names, named: true }));
  }
  function sortEvidence(before, now, option, steps, { committing = false } = {}) {
    // A list whose prices each card shows twice (one struck through) has no
    // one price a card is sorted by: its order says nothing.
    const readable = sortField !== 'price' || pricesPlain(now.results);
    const values = readable ? sortValues(now.results, sortField) : [];
    const run = readable ? valuesRun(values) : { order: null, skipped: 0, said: 0 };
    const order = run.order;
    const reordered = steps > 0 && resultsReordered(before.results, now.results);
    // (A staged panel's sort may be written into the address as a draft
    // before its commit: there the address is no evidence until it is.)
    const draft = (now.facts?.sort ?? before.facts?.sort)?.staged === true && !committing;
    const url = draft ? false : steps > 0 ? now.url !== before.url && sortCarried(before.url, now.url, sortSpelling(option, now.facts ?? before.facts))
      : sortCarried(null, now.url, sortSpelling(option, now.facts));
    let offeredURL = false;
    const href = sortOption(before.facts, option)?.href;
    if (!draft && steps > 0 && href && now.url !== before.url) {
      try {
        const from = new URL(before.url), target = new URL(href, before.url), actual = new URL(now.url);
        const changed = [...target.searchParams.keys()].filter(key => target.searchParams.get(key) !== from.searchParams.get(key));
        offeredURL = target.origin === from.origin && target.pathname === from.pathname
          && actual.origin === target.origin && actual.pathname === target.pathname && changed.length > 0
          && changed.every(key => JSON.stringify(actual.searchParams.getAll(key)) === JSON.stringify(target.searchParams.getAll(key)))
          && [...from.searchParams.keys()].every(key => target.searchParams.has(key));
      } catch { /* A malformed/foreign offered URL is no application evidence. */ }
    }
    const count = steps > 0 && resultsChanged(before.results, now.results);
    // A standalone order proof needs three readable values and no omitted
    // or set-aside member. A URL or default control option proves no order.
    const complete = values.length >= 3 && values.every(value => value !== null && value !== undefined && value !== '');
    return { order, url: url || offeredURL, offeredURL: offeredURL && values.filter(value => value !== null && value !== undefined && value !== '').length < 3, count, reordered, orderOk: sortWay !== null && order === sortWay,
      strong: complete && run.said >= 3 && run.skipped === 0,
      against: sortWay !== null && ['asc', 'desc'].includes(order) && order !== sortWay };
  }
  // A sort held: its control shows the option and the results go its way —
  // by their own values where they show them; else its first items changed
  // or its count changed. The list staying as it was beside the option
  // is only selected; its values going the other way is not the sort asked.
  function sortVerdict(described, before, now, option, steps, { committing = false } = {}) {
    const matched = sortHeldOption(now.facts, option);
    const drawn = sortShows(now.facts, option);
    const stateless = sortStateless(now.facts, option);
    const seen = sortEvidence(before, now, option, steps, { committing });
    const way = directionWay(sortDirectionNow(now.facts, option));
    const directionOk = directionHolds(now.facts, option) || (way === null && directionAllowsOrder(now.facts, option) && seen.orderOk && seen.strong);
    if (!matched || !directionOk || (!drawn && !stateless)) return { ...described, status: 'failed', why: 'not_applied', by: [] };
    if (!drawn && !(seen.offeredURL || (seen.orderOk && (seen.reordered || seen.url)))) {
      return { ...described, status: 'failed', why: 'selected_not_applied', by: [] };
    }
    const earlier = steps === 0 && proofMatches(`sort\u0000${keyOf(option)}`, first);
    const by = [...new Set([...(drawn ? ['state'] : []), ...(seen.url ? ['url'] : []), ...(seen.count ? ['count'] : []), ...(seen.reordered ? ['list'] : []),
      ...(seen.orderOk ? ['order'] : []), ...(earlier ? ['earlier'] : [])])];
    if (seen.against) return { ...described, status: 'failed', why: seen.reordered ? 'wrong_direction' : 'selected_not_applied', order: seen.order, by };
    // Already so (steps 0: nothing pressed this call), with no act to prove
    // it by the results changing or reordering: the address carrying the
    // option's own words is standing evidence too — the same proof a
    // filter's already-so case takes from the address (see `standing`).
    const held = seen.offeredURL || seen.reordered || seen.count || (seen.orderOk && seen.strong) || earlier || (steps === 0 && seen.url);
    if (held) return { ...described, status: 'applied', by };
    return { ...described, status: 'failed', why: 'selected_not_applied', by };
  }

  // SORT-OWN-NAVIGATION-0104 begin
  // Whether this call's own choice on a sort SELECT loaded a new document (its docAt changed, its address changed past
  // the hash) whose address carries exactly the sort (one field and its way) where the address before it did not.
  function sortLoadedItself(before, now, steps) {
    if (!(steps > 0) || (before?.facts?.sort?.kind ?? now?.facts?.sort?.kind) !== 'select') return false;
    // (R2-1b: the new document follows applySort's own select act, no act since, from the document it acted in.)
    if (sortSelectAct === null || sortSelectAct.acts !== acts || before?.facts?.docAt !== sortSelectAct.docAt) return false;
    if (!Number.isFinite(before.facts?.docAt) || !Number.isFinite(now.facts?.docAt) || before.facts.docAt === now.facts.docAt) return false;
    if (typeof before.url !== 'string' || typeof now.url !== 'string' || before.url.split('#')[0] === now.url.split('#')[0]) return false;
    const wanted = { field: sortField, dir: sortWay };
    return sortQueryWitness(null, now.url, wanted) && !sortQueryWitness(null, before.url, wanted);
  }
  // SORT-OWN-NAVIGATION-0104 end

  // FILTER-COMMAND additive-sort begin
  function additiveSortVerdict(described, before, now, option, steps, settings = {}) {
    const landed = sortVerdict(described, before, now, option, steps, settings);
    if (landed.status !== 'failed' || landed.why !== 'selected_not_applied') return landed;
    if (!sortHeldOption(now.facts, option) || !sortShows(now.facts, option) || !directionHolds(now.facts, option)) return landed;
    const seen = sortEvidence(before, now, option, steps, settings);
    // SORT-OWN-NAVIGATION-0104 begin
    // The select's own change loaded a new document whose address carries exactly the sort, where the address before
    // the act did not: the page itself applied it. A panel or a commit the reader finds around the select (a search
    // block's "Search" beside it) holds back nothing then: neither the draft clause nor the commit's wait applies, and
    // that commit is never pressed after it (sortPending). A dialog still waits.
    const ownLoad = sortLoadedItself(before, now, steps);
    if (ownLoad) sortSelfLoaded = true;
    // SORT-OWN-NAVIGATION-0104 end
    const draft = (now.facts?.sort ?? before.facts?.sort)?.staged === true && settings.committing !== true && !ownLoad;
    // SORT-VERDICT-0104 (the address witness is asked below, beside the one-result case)
    if (draft || seen.against) return landed;
    const witness = sortQueryWitness(null, now.url, { field: sortField, dir: sortWay });
    const performed = witness && steps > 0 && sortOrderChanged(before.results, now.results);
    const earlier = witness && steps === 0 && proofMatches(`sort\u0000${keyOf(option)}`, first);
    // SORT-VERDICT-0104 begin
    // Two of the page's own statements, independent of each other: its sort control shows the asked option as its
    // current choice, and its address carries exactly that sort (one field and its way, under keys that name the sort).
    // They hold the sort, chosen now or already so, only where the results cannot speak of order at all: no single
    // readable value per card for the field (each card shows two prices), or fewer than three readable values. Where
    // the list offers three or more, the landed strictness stands (its values, a reorder, an earlier proof).
    // Never where the control waits for a commit or a dialog, nor where the address carried the sort before this
    // call while the control did not show it (a stale parameter).
    // The control's showing counts only as the PAGE's statement, never the echo of the engine's own act: found so
    // before any act of this call (already so); read on a new document after the act (a navigation or reload: the
    // page set whatever it shows); or a custom control (a menu button) whose own shown words the page re-rendered to
    // the option. A native select in the same document shows what the engine's own selection set: not the page's.
    const newDocument = Number.isFinite(before.facts?.docAt) && Number.isFinite(now.facts?.docAt) && before.facts.docAt !== now.facts.docAt;
    const words = facts => `${facts?.sort?.label ?? ''}\u0000${facts?.sort?.current ?? ''}`;
    const rerendered = now.facts?.sort?.kind === 'menu' && typeof now.facts.sort.current === 'string' && now.facts.sort.current !== ''
      && words(now.facts) !== words(before.facts);
    const pageSays = steps === 0 || newDocument || rerendered;
    const readable = sortField !== 'price' || pricesPlain(now.results);
    const mute = (readable ? sortValues(now.results, sortField) : [])
      .filter(value => value !== null && value !== undefined && value !== '').length < 3;
    const waits = settings.committing !== true && [now.facts?.sort, before.facts?.sort]
      .some(control => control?.inDialog === true || (control?.commitHeld === true && !ownLoad));
    const stale = steps > 0 && !sortShows(before.facts, option) && sortQueryWitness(null, before.url, { field: sortField, dir: sortWay });
    const stated = witness && mute && pageSays && !waits && !stale;
    // One result or none before this sort's own act (the look after any filter of the same call) and after it: a list
    // with no order to show, whatever the key. There the control showing the option and the address's query (never
    // its hash) changed by this act to carry the option's own words (the landed `url` evidence) hold the sort, where
    // the page's own count says so when no list was read. Never where either look says more than one.
    const one = results => (results?.shown != null || results?.number != null)
      && (results?.shown == null || (Number.isSafeInteger(results.shown) && results.shown <= 1))
      && (results?.number == null || results.number <= 1);
    const bare = href => typeof href === 'string' ? href.split('#')[0] : '';
    const single = steps > 0 && pageSays && !waits && one(before.results) && one(now.results) && bare(now.url) !== bare(before.url)
      && sortCarried(bare(before.url), bare(now.url), sortSpelling(option, now.facts ?? before.facts));
    if (!witness && !single) return landed;
    // SORT-VERDICT-0104 end
    // LIST-BINDING-0103 one-result begin
    if (!performed && !earlier && !stated && !single && !(steps > 0 && sortHeldWithoutOrder(before, now, { field: sortField, dir: sortWay }))) return landed;
    // LIST-BINDING-0103 one-result end
    const { why: _selected, ...applied } = landed;
    return { ...applied, status: 'applied', by: [...new Set([...(landed.by ?? []).filter(kind => kind !== 'order'),
      'state', 'url', ...(performed ? ['list'] : []), ...(earlier ? ['earlier'] : [])])] };
  }
  // FILTER-COMMAND additive-sort end

  stalledActs = 0; // the sort's exploration counts its own stalls
  // SORT-LATE-RELOAD-0104 begin
  // Where the main frame's navigation on its way goes, or null (the runtime's in-memory record: no page round trip).
  const sortPendingAddress = () => {
    try { const going = typeof hooks.pendingAddress === 'function' ? hooks.pendingAddress() : null; return typeof going === 'string' ? going : null; }
    catch { return null; }
  };
  // The navigation already on its way just before the sort's own press (read then): never the sort's.
  let sortNavigationBefore = null;
  // Whether a navigation the sort's own act began is on its way: one pending now that was not pending before the press.
  const sortNavigationPending = () => {
    const going = sortPendingAddress();
    return going !== null && going !== sortNavigationBefore;
  };
  // SORT-LATE-RELOAD-0104 end
  // SORT-REREAD-M2-0104 begin
  // Whether the bound sort control's own words (a menu's button, its current choice) now name the option where they
  // did not before the act, nothing drawn on it marking another option chosen, the option's words naming one of its
  // options at most. (The bound option's own marker is `sortShows`; this is the control's words alone.)
  const sortNamed = (facts, option, beforeFacts) => {
    const now = facts?.sort;
    if (!now || !sortOwner || now.kind !== sortOwner.kind || (now.name ?? null) !== (sortOwner.name ?? null)) return false;
    if (typeof now.current !== 'string' || !same(now.current, option) || (now.ownerCount ?? 1) !== 1) return false;
    const options = now.options ?? [];
    if (options.filter(one => same(one.label, option)).length > 1 || options.some(one => one.selected && !same(one.label, option))) return false;
    const was = beforeFacts?.sort;
    return !(typeof was?.current === 'string' && same(was.current, option));
  };
  // (Held by the control's words and the list's order, not by the bound option's marker: read the same way at the end.)
  let sortByWords = false;
  // Whether the address changed under a key carrying the option (its words or its own value), or to exactly its sort.
  const sortAddressed = (before, now, option) => typeof before?.url === 'string' && typeof now?.url === 'string' && now.url !== before.url
    && (sortCarried(before.url, now.url, sortSpelling(option, now.facts ?? before.facts))
      || sortQueryWitness(before.url, now.url, { field: sortField, dir: sortWay }));
  // SORT-REREAD-M2-0104 end
  // The sort, last (unless the address set it with the filters): chosen by
  // its words, verified by what the control shows and the way the results go.
  let sortBefore = null;
  if (sort !== null && sortOutcome === null) {
    // (Quiet already, when nothing acted since the page was last let settle.)
    if (acts > 0 && quietAfter !== lastActAt) {
      await settle(lastActAt);
      current = await look();
      watchHeld();
    }
    // A sort the page shows none of, or only hidden: the inventory first.
    if (!current.facts?.sort || current.facts.sort.shown === false) await explore();
    sortBefore = current;
    try {
      sortOutcome = remaining() > 2_000 ? await applySort(sort) : { name: 'sort', asked: sort, status: 'failed', why: 'time' };
    } catch (error) {
      if (error instanceof RefineCovered) throw error;
      sortOutcome = { name: 'sort', asked: sort, status: 'failed', why: 'error', error: `${String(error?.message ?? error).split('\n')[0]}`.slice(0, 160) };
      current = await look();
    }
    // The list redrawn later than the wait for it (a slow answer): its order
    // read again once the page is quiet, before any commit is pressed.
    if (sortOutcome?.why === 'selected_not_applied' && sortOutcome.already !== true && remaining() > 3_000) {
      // SORT-LATE-RELOAD-0104 begin
      // The page's own navigation still on its way (a select whose change reloads the page, the server slow to
      // answer): the look above read the document it is leaving, where the address and the document are the old
      // ones and a native select shows only the engine's own choice. It is waited for before the sort is judged
      // again, bounded. Asked of the runtime's in-memory record of the main frame's pending navigation (no page
      // round trip): a page with none pending costs nothing here, never a fixed wait.
      if (sortNavigationPending()) {
        // (Bounded by refine's own time as every wait of its is, remaining(): 2 s kept for the look and the verdict.)
        const until = Date.now() + Math.min(SORT_RELOAD_WAIT_MS, remaining() - 2_000);
        while (sortNavigationPending() && Date.now() < until && !ended) await inSub('wait', () => pause(100));
      }
      // SORT-LATE-RELOAD-0104 end
      await settle(lastActAt);
      current = await look();
      const late = additiveSortVerdict({ ...sortOutcome, why: undefined }, sortBefore, current, sortOutcome.option, sortOutcome.already ? 0 : sortOutcome.steps ?? 1);
      if (heldStatus(late)) sortOutcome = late;
    } else if (sortOutcome?.why === 'not_applied' && sortOutcome.already !== true && typeof sortOutcome.option === 'string'
      && sortBefore !== null && remaining() > 3_000
      && (sortNamed(current.facts, sortOutcome.option, sortBefore.facts) || sortAddressed(sortBefore, current, sortOutcome.option))) {
      // SORT-REREAD-M2-0104 begin
      // Said "not applied" at the one look after the press (the bound option not marked chosen there), while the act's
      // own effect shows the control's own words now naming the asked option, or the address gained it: the page is let
      // settle and looked at once more (bounded as the re-read above), then judged. The bound option now shown chosen:
      // the sort's own verdict. Only the control's words naming it: held where three or more plain values run the asked
      // way; else said truthfully, the control showing it and the list not in that order (`order`), never applied. An
      // address alone, or a list's order alone, holds nothing. A sort whose control and address say nothing of the
      // option is not looked at again (no extra settle or look).
      await settle(lastActAt);
      current = await look();
      const option = sortOutcome.option, steps = sortOutcome.steps ?? 1;
      if (sortShows(current.facts, option)) {
        sortOutcome = additiveSortVerdict({ ...sortOutcome, why: undefined }, sortBefore, current, option, steps);
      } else if (sortNamed(current.facts, option, sortBefore.facts) && directionHolds(current.facts, option)) {
        const seen = sortEvidence(sortBefore, current, option, steps);
        const { why: _not, by: _by, ...rest } = sortOutcome;
        sortByWords = seen.orderOk && seen.strong && !seen.against;
        sortOutcome = sortByWords
          ? { ...rest, status: 'applied', by: [...new Set(['state', 'order', ...(seen.reordered ? ['list'] : []), ...(seen.url ? ['url'] : [])])] }
          : { ...rest, status: 'failed', why: 'selected_not_applied', order: seen.order, by: [...new Set(['state', ...(sortOutcome.by ?? [])])] };
      }
    }
    // SORT-REREAD-M2-0104 end
    sortActsAt = acts;
    if (sortBefore !== null && !columnAliasBinding) await learnSort(sortBefore).catch(() => {});
  } else if (sortOutcome !== null) {
    // (Set by the address with the filters.)
    sortActsAt = acts;
  }
  try {
    if (committable || pendingIndexes().length > 0 || sortPending()) {
      await commitPanel({ dialogOnly: !(pendingIndexes().length > 0 || sortPending()) });
    }
  } catch (error) { if (error instanceof RefineCovered) throw error; /* said by the last verification */ }

  // REL0105 H3 R3: a sort menu opened by its own press, its list read wherever the page draws it. An ordinary menu (its
  // list named by it, its details, or beside it) is pressed and read exactly as before: nothing more runs for it. A menu
  // with no list linked to it, none read: the lists the page shows are read between the look that finds the button and
  // its press (the picker finder's own `before`); after the press, the list it opened is found by REUSING the picker's
  // opened-list finder (pickerOptionsSource: named, else newly shown beside it or floated over the page, never one shown
  // before), attributed while the button says it is expanded (a button that says nothing of it: by the finder's rule alone),
  // and passed to every read by place. A list so found and read whole is a panel read (DECISIONS H3 Q6: lacking the
  // order, the sort is not offered, never "a panel left unopened"). `sortOpened` (declared with sortOwner): what this
  // call's own menu press opened — where (`at`, `before`: the finder's), why it is unread (`cause`), whether an option was
  // chosen from it (`chosen`), and how it was closed (`closing`).
  async function openSortMenu(control) {
    const drawn = now => (now?.facts?.sort?.options ?? []).some(one => !one.hidden);
    const unlinked = control.listNodeId == null && (control.options ?? []).length === 0 && typeof hooks.readDocument === 'function';
    if (!unlinked) {
      current = await click(sortButton, { quick: true, until: drawn });
      sortOpened = { at: null, before: null, cause: lastPress?.missed === true ? 'press_missed' : drawn(current) ? null : 'no_options' };
      return;
    }
    let at = null, before = null;
    current = await click(sortButton, { quick: true, until: now => at !== null || drawn(now), how: { beforePress: async path => {
      if (path === null) return;
      const seen = await readOnce(pickerOptions(), { path, value: '', before: [], lists: true }, 800);
      // (A button that already says it is expanded opens nothing to attribute. Every list shown now is the finder's
      // `before`: never taken as what the press opened.)
      if (seen?.found === true && seen.expanded !== true && Array.isArray(seen.shownLists)) {
        at = path;
        before = seen.shownLists;
      }
    } } });
    sortOpened = { at, before, cause: null };
    if (drawn(current)) return;
    if (lastPress?.missed === true) { sortOpened.cause = 'press_missed'; return; }
    if (at === null) { sortOpened.cause = 'not_attributed'; return; }
    // (Its own: the finder's list, while the button says it is expanded; a button that says nothing of it has only the finder's
    // rule. One that still says it is collapsed opened nothing, as the press's own effects read it.)
    const says = seen => seen?.expanded === true || seen?.states === false;
    const opened = seen => seen?.list === true && seen.count > 0 && says(seen) && typeof seen.at?.[0] === 'string';
    let seen = null;
    for (const until = Date.now() + Math.max(0, Math.min(2_500, remaining() - 2_000)); ;) {
      const now = await readOnce(pickerOptions(), { path: at, value: '', before, lists: true }, 800);
      if (now !== null) seen = now;
      if (now?.found === false || opened(now) || Date.now() >= until || ended) break;
      await inSub('wait', () => pause(100));
    }
    if (opened(seen)) {
      openedSortList = { button: at, list: seen.at[0], docAt: current.facts?.docAt ?? null };
      current = await look();
      if (drawn(current)) {
        if (current.facts?.sort?.identityComplete !== false) {
          for (const container of current.facts?.inventory?.containers ?? []) {
            if (container.kind !== 'sort') continue;
            const key = `${inventoryScope}\u0000${container.key}`;
            inventorySeen.set(key, { ...(inventorySeen.get(key) ?? container), inspected: true });
          }
        }
        return;
      }
    }
    sortOpened.cause = !says(seen) ? 'not_attributed' : seen?.list === true ? 'no_options' : 'no_list';
  }
  // REL0105 H3 R3 (DECISIONS H3 Q5): a list this call's own press opened and chose nothing from — unread, or read and
  // lacking the order — is closed: its button pressed once more (never a discovery open), then, outside a dialog, Escape;
  // each read again. Answers (and keeps) { closed } or { leftOpen }, or {} when nothing it opened is open.
  async function closeSortMenu() {
    const opening = sortOpened;
    if (!opening || opening.closing) return opening?.closing ?? {};
    opening.closing = {};
    const isOpen = async () => {
      if (opening.at !== null) {
        const seen = await readOnce(pickerOptions(), { path: opening.at, value: '', before: opening.before ?? [], lists: true }, 800);
        return seen === null ? null : seen.found === true && (seen.expanded === true || (seen.states === false && seen.list === true));
      }
      return (current.facts?.inventory?.containers ?? []).some(one => one.kind === 'sort' && one.closed === false);
    };
    if (await isOpen() !== true) return opening.closing;
    for (const step of current.facts?.sort?.inDialog === true ? ['again'] : ['again', 'escape']) {
      if (ended || remaining() < 750) break;
      if (step === 'again') current = await click(sortButton, { quick: true, how: { closing: true } });
      else {
        current = await act(async () => {
          await within(Promise.resolve().then(() => page.keyboard.press('Escape')), 1_500, null).catch(() => null);
          return {};
        }, { quick: true });
      }
      if (await isOpen() === false) return (opening.closing = { closed: true });
    }
    return (opening.closing = { leftOpen: true });
  }

  async function applySort(request) {
    sortOpened = null;
    const outcome = await applySortOnce(request);
    if (sortOpened !== null && sortOpened.chosen !== true) await closeSortMenu();
    return outcome;
  }

  async function applySortOnce(request) {
    const before = current;
    let control = current.facts?.sort ?? null;
    const base = { name: 'sort', asked: request };
    if (control === null) return { ...base, status: 'unmapped', why: 'no sort control' };
    bindSort(current.facts);
    let choice = chooseSort(control.options ?? [], request);
    sortChoice = choice;
    let steps = 0;
    // A menu that draws its options only when it opens: opened, read again.
    if (control.kind === 'menu' && (choice.status === 'none' || (control.options ?? []).length === 0)) {
      steps += 1;
      await openSortMenu(control); // REL0105 H3 R3
      control = current.facts?.sort ?? control;
      bindSort(current.facts);
      choice = chooseSort(control.options ?? [], request);
    }
    if (choice.status === 'ambiguous') return { ...base, status: 'ambiguous', candidates: choice.candidates, control: control.label };
    if (choice.status === 'none') {
      // REL0105 H3 R3 (Q5): the menu its press opened, nothing in it to choose, is closed before anything else is pressed.
      if (sortOpened !== null) await closeSortMenu();
      // FC-0083: ordinary discovery is finished. Only this sort criterion
      // may try the retained same-table column; earlier filters never repeat.
      // A failed discovery press is not a complete miss. Retain its refusal
      // even if the next look still shows a complete, enabled sort control.
      if (typeof hooks.resolveColumnAlias === 'function' && control.identityComplete !== false
        && current.facts?.complete !== false && control.disabled !== true
        && !interrupted && !coverage && lastPress?.missed !== true && lastPress?.unconfirmed !== true
        && remaining() > 1_000 && !ended && !input.signal?.aborted) {
        const binding = await hooks.resolveColumnAlias({ phrase: request, operation: 'sort', deadlineAtMs, signal: input.signal });
        if (binding) {
          columnAliasBinding = binding;
          const offered = binding.candidates ?? [];
          if (offered.length > 1) return { ...base, status: 'ambiguous', candidates: offered.map(one => one.name), control: control.label };
          if (offered.length === 1 && typeof hooks.activateColumnAlias === 'function' && typeof hooks.verifyColumnAliasSort === 'function') {
            let activation = null;
            current = await act(async () => {
              activation = await hooks.activateColumnAlias(binding, { deadlineAtMs, signal: input.signal });
              return activation;
            }, { canRetry: () => false });
            if (activation === null) {
              columnAliasBinding = null;
              return { ...base, status: 'failed', why: 'no_such_order', control: control.label,
                options: (control.options ?? []).map(option => option.label) };
            }
            const described = { ...base, option: offered[0].name, control: control.label, steps: steps + 1 };
            if (activation?.activated !== true || activation.unconfirmed === true) return { ...described, status: 'failed', why: 'not_applied', by: [] };
            const proof = await hooks.verifyColumnAliasSort(binding, { deadlineAtMs, signal: input.signal });
            return proof?.held === true ? { ...described, status: 'applied', by: ['order', ...(proof.changed ? ['list'] : [])] }
              : { ...described, status: 'failed', why: 'selected_not_applied', by: [] };
          }
        }
      }
      // REL0105 H3 R3 (and R1): a menu its own press opened that showed no option is unread, never "no such order" nor
      // "not offered": nothing was chosen, and the reply says why (its menu's options were not read; closed again).
      // (Q4: its line names the control and the cause; no empty "it offers", never "not offered".)
      if (control.kind === 'menu' && (control.options ?? []).length === 0) {
        return { ...base, status: 'failed', why: 'options_unread', control: control.label,
          unacted: { why: 'menu_unread', cause: sortOpened?.cause ?? 'no_options', ...(sortOpened?.closing ?? {}) } };
      }
      // (A menu not read whole, a choice cut or past those read, may hold it:
      // not found, never "not offered".)
      return { ...base, status: 'failed', why: 'no_such_order', control: control.label, options: (control.options ?? []).map(option => option.label),
        ...(control.identityComplete === false ? { reason: 'not_found' } : {}) };
    }
    const option = choice.option;
    if (!sortOption(current.facts, option)) return { ...base, status: 'failed', why: 'sort_identity', option, control: control.label };
    const wantDir = choice.wanted.dir;
    directionWanted = wantDir;
    // Once a separate direction control was observed, losing it must never
    // fall through to the default-direction assumption or a count-only proof.
    directionRequired = choice.directionUnsaid === true && Boolean(wantDir) && Boolean(sortDirection || control.directionWords);
    sortField = sortSense(option).field ?? choice.wanted.field;
    // An option that says no way and no switch beside it goes the field's
    // own way (price, mileage up; dates, ratings down): asked the other way,
    // it is refused before it is chosen — a sort is never left going the
    // wrong way.
    const ownDir = SORT_DEFAULT_DIRECTION[sortField] ?? null;
    sortWay = wantDir ?? sortSense(option).dir ?? ownDir;
    if (choice.directionUnsaid && wantDir && !current.facts?.sort?.directionWords && ownDir !== null && ownDir !== wantDir) {
      return { ...base, status: 'failed', why: 'no_direction_control', option, control: control.label, ...(steps > 0 ? { steps } : {}) };
    }
    const previous = current.facts?.sort?.current ?? (current.facts?.sort?.options ?? []).find(one => one.selected)?.label ?? null;
    // (Chosen by this call, or found so — its menu only opened to read it.)
    let chose = false;
    if (!sortShows(current.facts, option)) {
      steps += 1;
      chose = true;
      sortNavigationBefore = sortPendingAddress(); // SORT-LATE-RELOAD-0104 (review finding 2)
      const selectAct = acts + 1; // SORT-OWN-NAVIGATION-0104 R2-1b
      if (sortOpened !== null) sortOpened.chosen = true; // REL0105 H3 R3: chosen from the list its press opened
      await chooseSortOption(option, before);
      sortSelectAct = control.kind === 'select' && acts === selectAct ? { acts, docAt: before.facts?.docAt ?? null } : null;
    }
    // The way it sorts, where the option says no way: its switch ("Set
    // Descending Direction" is shown while it sorts up), set and read again;
    // else the way the list's own values go; else the field's own way only.
    let direction = null;
    if (choice.directionUnsaid && wantDir) {
      // A newly surfaced, unbound switch cannot authorize assumed direction.
      if (sortControl(current.facts, option)?.directionWords) directionRequired = true;
      if (directionRequired) {
        if (directionWay(sortDirectionNow(current.facts, option)) !== null && directionWay(sortDirectionNow(current.facts, option)) !== wantDir) {
          steps += 1;
          chose = true;
          const was = current;
          current = await click(facts => sortDirectionNow(facts, option)?.at, { until: now => now.url !== was.url || directionHolds(now.facts, option) });
        }
        direction = directionHolds(current.facts, option) ? 'switch'
          : directionWay(sortDirectionNow(current.facts, option)) === null
            ? (directionAllowsOrder(current.facts, option) && valuesOrder(sortValues(current.results, sortField)) === wantDir ? 'order' : 'unknown') : 'wrong';
      } else {
        const order = valuesOrder(sortValues(current.results, sortField));
        direction = ['asc', 'desc'].includes(order) ? (order === wantDir ? 'order' : 'wrong')
          : wantDir === ownDir ? 'assumed' : 'unknown';
      }
    }
    // Chosen, and found going the wrong way (or no way can be told): the
    // option it had is chosen again — never left behind.
    let restored = null;
    if ((direction === 'wrong' || direction === 'unknown') && previous && !same(previous, option) && remaining() > 2_000) {
      steps += 1;
      await chooseSortOption(previous, current);
      if (sortShows(current.facts, previous)) restored = previous;
    }
    // A sort whose options draw no state of their own (a Sort group's links):
    // chosen, it shows only in the results — held where their own values go
    // its way and the list or the address changed with it.
    const stateless = !sortShows(current.facts, option) && sortStateless(current.facts, option);
    const quiet = stateless ? sortEvidence(before, current, option, Math.max(1, steps)) : null;
    const holds = sortShows(current.facts, option) || Boolean(quiet && !quiet.against && (quiet.offeredURL || (quiet.orderOk && (quiet.reordered || quiet.url))));
    const described = { ...base, option, control: control.label, ...(steps > 0 ? { steps } : {}), ...(!chose ? { already: true } : {}),
      ...(direction === 'assumed' ? { direction: 'assumed' } : {}), ...(restored ? { restored } : {}) };
    const changed = [...(current.url !== before.url ? ['url'] : []),
      ...(resultsChanged(before.results, current.results) || resultsReordered(before.results, current.results) ? ['count'] : [])];
    if (direction === 'wrong') return { ...described, status: 'failed', why: 'wrong_direction', by: changed };
    if (direction === 'unknown') return { ...described, status: 'failed', why: 'no_direction_control', by: changed };
    if (!holds) return { ...described, status: 'failed', why: 'not_applied', by: changed };
    const judged = additiveSortVerdict(described, before, current, option, chose ? steps : 0);
    // (A stateless option shows nothing of itself: no `state` to say.)
    const verdict = quiet && !sortShows(current.facts, option) ? { ...judged, by: judged.by.filter(kind => kind !== 'state') } : judged;
    return direction === 'switch' && verdict.status === 'applied' ? { ...verdict, by: [...new Set([...verdict.by, 'switch'])] } : verdict;
  }

  // Choices that show only in their boxes, in a form with its own send (a
  // form's one "Apply filters", "Search"): the form sent once, as a person
  // sends it — never another form's.
  let sent = null;
  let sendBefore = null;
  try {
    // (A plain look names no element: its indexes are null; the press finds
    // the element again in a look that holds them.)
    const group = pendingIndexes().filter(index => {
      const target = traces[index].target, group = verificationBinding(current.facts, target).group;
      return !(group?.formSubmitDisabled && formFallbackReady(target, group)) && !radioFormReady(target, group);
    }).map(index => verificationBinding(current.facts, traces[index].target).group)
      .find(one => one?.formSubmitAt !== undefined) ?? null;
    if (group && committed === null && remaining() > 2_000) {
      noteHeld();
      const was = current;
      let pressed = null;
      const submitTarget = pendingIndexes().map(index => traces[index].target)
        .find(target => verificationBinding(current.facts, target).group === group);
      current = await act(() => pressWhere(facts => { noteHeld(facts); return submitTarget ? verificationBinding(facts, submitTarget).group?.formSubmitAt : null; }).then(result => { pressed = result; return result; }),
        { until: now => changedSince(was, now) });
      pressed = lastPress;
      if (pressed?.missed !== true) {
        sent = group.formSubmitWords ?? 'Submit';
        // (Its answer is evidence only where the page answered it.)
        if (changedSince(was, current) || newChips(current.facts, was.facts).length > 0) sendBefore = was;
      }
    }
  } catch (error) { if (error instanceof RefineCovered) throw error; /* said by the last verification */ }

  // The page as it stands at the end, held a moment longer: a page that drops
  // a filter once it settles (a late re-render, an older answer drawn over
  // the new one) is seen doing so. Two looks after it that say the same, near
  // half a second apart, end it (bounded).
  const lookSays = look => JSON.stringify([look.url, look.results?.number, look.results?.shown, (look.results?.titles ?? []).slice(0, 3),
    pageChips(look.facts).map(chip => chip.text),
    (look.facts?.groups ?? []).map(group => [group.title, (group.options ?? []).map(option => [controlIdentity(option, group), option.checked === true]),
      fieldIdentities(group), Object.values(group.range ?? {}).map(box => (box.select ? (box.options ?? []).find(option => option.selected)?.value : box.value)),
      (group.slider ?? []).map(handle => handle.value), (group.select?.options ?? []).map(option => [selectionIdentity(group.select, option), option.selected === true])]),
    (look.facts?.sort?.options ?? []).map(option => [selectionIdentity(look.facts.sort, option), option.selected === true]), look.facts?.sort?.current ?? null, look.facts?.sort?.directions ?? [], look.facts?.sort?.directionPresent ?? []]);
  const holdStill = async () => {
    // (Nothing held, nothing to drop: the page's quiet is enough.)
    if (acts === 0) return;
    // (The window was its hold.)
    if (heldWindow === lastActAt) return;
    readStage = 'verify';
    try {
      if (!outcomes.some(heldStatus) && !heldStatus(sortOutcome)) {
        await settle(lastActAt);
        current = await look(false, 'holdFirst');
        return;
      }
      await settle(lastActAt);
      current = await look(false, 'holdFirst');
      for (let looked = 0, still = 0; looked < 4 && still < 2 && remaining() > 2_500; looked += 1) {
        await inSub('hold', () => pause(450));
        const later = await look(false, 'hold');
        if (lookSays(later) === lookSays(current)) {
          still += 1;
          current = later;
        } else {
          still = 0;
          await settle(Date.now(), { quick: true });
          current = await look(false, 'hold');
        }
      }
    } finally { readStage = null; }
  };

  // Every criterion again on the page as it is at the end: its control's
  // state (or its chip) read now. One that no longer holds with no act since
  // its answer fell on its own (`dropped_after_apply`: a re-render dropped
  // it, or the results went back to what they were); one a later act undid is
  // `undone`. Either is applied once more (a page that clears one facet when
  // another changes takes both one after the other), then everything is read
  // again; what still does not hold is said so. A choice that waited for a
  // commit or a form's send is verified against the look before that press.
  const verifyAll = () => outcomes.map((outcome, index) => {
    const trace = traces[index];
    if (!outcome || !trace?.target) return outcome;
    const base = { name: outcome.name, asked: outcome.asked };
    if (changedSubmitCriteria.has(index)) return { ...outcome, status: 'failed',
      ...changedSubmitCriteria.get(index), by: [] };
    if (trace.formAttempt) return verifyFormSubmit(index);
    if (waiting(outcome, index)) {
      // Only a press that applies its group: the commit of the panel or the
      // dialog it waits in, the send of its own form.
      const waits = trace.target.waitsFor ?? {};
      const applier = committed !== null && (waits.staged || waits.inDialog || waits.commitHeld) ? commitBefore
        : sendBefore !== null && waits.form !== null && waits.form === sent ? sendBefore : null;
      if (applier) {
        const again = verifyCriterion(base, { ...trace.target, committed: true }, trace.before, outcome.steps ?? 1, trace.notes ?? {}, { commit: applier });
        return heldStatus(again) ? { ...again, by: [...new Set(['commit', ...(again.by ?? [])])] }
          : again;
      }
      // An answer that came late, with no act since: its own.
      if (meta[index].actsAt === acts && trace.notes) {
        const late = verifyCriterion(base, trace.target, trace.before, outcome.steps ?? 1, trace.notes);
        if (heldStatus(late)) return late;
      // SORT-REREAD-M2-0104 begin (2b)
      // A later act since its answer (a sort pressed after it): its results are no longer its own, but the page's two
      // statements of it are: its control showing the choice AND the address having gained its own spelling since the
      // look before it (a word only this choice names). Read on the page as it is at the end (settled, held), those
      // two together hold it; a count or a list moved by the later act never does.
      } else if (trace.notes && outcome.already !== true) {
        const late = verifyCriterion(base, trace.target, trace.before, outcome.steps ?? 1, trace.notes);
        if (heldStatus(late) && (late.by ?? []).includes('state') && (late.by ?? []).includes('url')) return { ...late, by: ['state', 'url'] };
      }
      // SORT-REREAD-M2-0104 end
      return outcome;
    }
    if (!heldStatus(outcome)) return outcome;
    const again = verifyCriterion(base, { ...trace.target, committed: committed !== null }, trace.before, outcome.steps ?? 0, {},
      { final: true, earlier: outcome.by ?? [] });
    const was = trace.before.results;
    const took = trace.after?.results;
    const back = meta[index].actsAt === acts && outcome.already !== true && Boolean(took) && (resultsChanged(was, took) || listChanged(was, took))
      && sameResults(was, current.results);
    // An already-state answer must retain its own final readback; a
    // different application verdict cannot preserve stale control evidence.
    const lostReadback = outcome.status === 'already_applied' && again.status !== 'already_applied';
    if (!heldStatus(again) || lostReadback || back) {
      const fell = meta[index].dropped || meta[index].actsAt === acts;
      return { ...outcome, status: 'failed', readback: undefined, why: fell ? 'dropped_after_apply' : 'undone', by: again.by, ...(again.held ? { held: again.held } : {}),
        ...(trace.target.kind === 'slider' && outcome.held ? { held: undefined, used: undefined } : {}),
        ...(again.left ? { left: again.left } : {}) };
    }
    return { ...outcome, ...(trace.target.kind === 'slider' && (again.held || outcome.held) ? { status: again.status, held: again.held, used: again.used } : {}),
      ...(again.readback ? { readback: again.readback } : {}), by: [...new Set([...(outcome.by ?? []), ...(again.by ?? [])])] };
  });
  const sortAgain = () => {
    if (!sortOutcome || columnAliasBinding) return sortOutcome;
    const fell = sortActsAt === acts;
    if (sortPending() && committed !== null && sortBefore !== null) {
      // (The commit changed the list for its filters too: the sort is held
      // only by its own values' way, with results evidence.)
      const seen = sortEvidence(sortBefore, current, sortOutcome.option, 1, { committing: true });
      const again = additiveSortVerdict({ ...sortOutcome, why: undefined }, sortBefore, current, sortOutcome.option, sortOutcome.already ? 0 : sortOutcome.steps ?? 1,
        { committing: true });
      return heldStatus(again) && (seen.orderOk || seen.url) ? { ...again, by: [...new Set(['commit', ...again.by])] } : sortOutcome;
    }
    if (sortOutcome.status !== 'applied') return sortOutcome;
    if (!sortHeldOption(current.facts, sortOutcome.option) || (!directionHolds(current.facts, sortOutcome.option)
      && !(directionWay(sortDirectionNow(current.facts, sortOutcome.option)) === null
        && directionAllowsOrder(current.facts, sortOutcome.option)
        && sortEvidence(sortBefore, current, sortOutcome.option, 1).orderOk && sortEvidence(sortBefore, current, sortOutcome.option, 1).strong))) return { ...sortOutcome, status: 'failed', why: fell ? 'dropped_after_apply' : 'undone' };
    if ((sortOutcome.by ?? []).includes('earlier') && !proofMatches(`sort\u0000${keyOf(sortOutcome.option)}`, first)) {
      return { ...sortOutcome, status: 'failed', why: fell ? 'dropped_after_apply' : 'undone',
        by: (sortOutcome.by ?? []).filter(kind => kind !== 'earlier') };
    }
    // (One held with no state of its own is read by its order alone.)
    const drawn = (sortOutcome.by ?? []).includes('state');
    if (!drawn && !sortStateless(current.facts, sortOutcome.option)) return { ...sortOutcome, status: 'failed', why: fell ? 'dropped_after_apply' : 'undone' };
    const finalEvidence = sortBefore ? sortEvidence(sortBefore, current, sortOutcome.option, 1) : null;
    if (finalEvidence?.against || (!drawn && finalEvidence && !finalEvidence.offeredURL && !finalEvidence.orderOk)) {
      return { ...sortOutcome, status: 'failed', why: fell ? 'dropped_after_apply' : 'undone', order: finalEvidence.order };
    }
    if (drawn && !sortShows(current.facts, sortOutcome.option)
      && !(sortByWords && sortBefore !== null && sortNamed(current.facts, sortOutcome.option, sortBefore.facts))) return { ...sortOutcome, status: 'failed', why: fell ? 'dropped_after_apply' : 'undone' };
    // Held by its order: the list's values still go its way (a list drawn
    // again in another order, or in none, no longer does).
    const order = sortField !== 'price' || pricesPlain(current.results) ? valuesOrder(sortValues(current.results, sortField)) : null;
    if ((sortOutcome.by ?? []).includes('order') && sortWay !== null && order !== null && order !== sortWay) {
      return { ...sortOutcome, status: 'failed', why: fell ? 'dropped_after_apply' : 'undone', order };
    }
    return sortOutcome;
  };
  // The r9 verdict is complete before this additive route runs. Admitted
  // legacy Apply, panel commits and form sends retain their evidence.
  const formEvidence = (was, now, target) => {
    const group = verificationBinding(was.facts, target).group;
    const by = resultsEvidence(was, now, target, group).filter(kind => kind === 'url');
    // resultsChanged intentionally accepts list-only evidence for r9. This
    // route requires an actual numeric result count, never that fallback.
    if (Number.isFinite(was.results?.number) && Number.isFinite(now.results?.number)
      && was.results.number !== now.results.number) by.push('count');
    if (target.labels?.every(label => chipSays(now.facts, target.title, label, was.facts))) by.push('chip');
    const prior = verificationBinding(was.facts, target);
    const next = verificationBinding(now.facts, target);
    if (controlState(now.facts, target).all && next.controls.length > 0
      && next.controls.every((option, i) => option && prior.controls[i]
        && (now.facts?.docAt !== was.facts?.docAt || option.nodeId !== prior.controls[i].nodeId))) by.push('state');
    return by;
  };
  function verifyFormSubmit(index) {
    const trace = traces[index], attempt = trace.formAttempt, outcome = outcomes[index];
    if (changedSubmitCriteria.has(index)) return { ...outcome, status: 'failed',
      ...changedSubmitCriteria.get(index), by: [] };
    if (!attempt.pressed && attempt.pending) {
      const evidence = formEvidence(trace.before, current, trace.target);
      const judged = verifyCriterion({ name: outcome.name, asked: outcome.asked }, trace.target, trace.before,
        outcome.steps ?? 1, trace.notes ?? {});
      if (evidence.length && (heldStatus(judged) || (controlState(current.facts, trace.target).all && !trace.target.missing?.length))) {
        const { why, ...applied } = judged;
        return { ...applied, status: 'applied', by: [...new Set([...(judged.by ?? []), ...evidence])] };
      }
    }
    if (!attempt.pressed) return { ...outcome, status: 'failed', why: attempt.pending ? 'pending_submit' : 'submit_no_change',
      submit: attempt.words, by: [] };
    const evidence = formEvidence(attempt.before, current, trace.target);
    const judged = verifyCriterion({ name: outcome.name, asked: outcome.asked }, trace.target, trace.before,
      (attempt.steps ?? outcome.steps ?? 1) + 1, { submit: attempt.words }, { commit: attempt.before });
    if (!evidence.length || (!heldStatus(judged) && !(attempt.captured && capturedStateReady(current.facts, trace.target)) && !(evidence.includes('state')
      && controlState(current.facts, trace.target).all && !trace.target.missing?.length))) return { ...judged, status: 'failed', why: 'submit_no_change', by: evidence };
    const { why, ...applied } = judged;
    return { ...applied, status: 'applied', by: [...new Set([...(judged.by ?? []).filter(kind => kind !== 'list'), ...evidence, 'submit'])] };
  }
  const capturedFor = target => {
    const captures = target?.labels?.map(label => target.formCaptures?.get(label)) ?? [];
    return captures.length && captures.every(one => one?.id && one.id === captures[0]?.id)
      ? { ...captures[0], controlIds: captures.map(one => one.controlId).filter(Boolean) } : null;
  };
  const capturedStateReady = (facts, target) => {
    if (!capturedFor(target) || target.missing?.length) return false;
    const { controls } = verificationBinding(facts, target);
    return controls.every(option => !option || (!option.indeterminate && (option.checked === true) === target.on));
  };
  async function submitPendingForms(verdicts) {
    if (sent !== null || committed !== null) return;
    for (let index = 0; index < verdicts.length; index += 1) {
      const outcome = verdicts[index], trace = traces[index], target = trace?.target;
      if (!target || !['options', 'toggle'].includes(target.kind) || heldStatus(outcome)
        || !['not_applied', 'no_change', 'selected_not_applied', 'not_committed', 'submit_no_change'].includes(outcome?.why)
        || !target.acted || remaining() < 2_000) continue;
      const group = verificationBinding(current.facts, target).group;
      const capture = capturedFor(target);
      const useCapture = capture && group?.formSubmitFallback?.id !== capture.id;
      if (!(useCapture ? capturedStateReady(current.facts, target) : controlState(current.facts, target).all)) continue;
      const form = useCapture ? await withFacets(({ recoveredForm }) => recoveredForm, { capturedForm: capture }) : group?.formSubmitFallback;
      if (!form?.id || !formDialogAllowed(form) || interrupted) continue;
      if (submittedForms.has(form.id) || attemptedFormSends.has(form.id)
        || (capture && (submittedForms.has(capture.id) || attemptedFormSends.has(capture.id)))) continue;
      // A requested sibling lost before it could be set still blocks this
      // form, even when it no longer contributes a trace in the final look.
      if (useCapture && criteria.some((criterion, i) => {
        const own = planCriterion(trace.before.facts, criterion).group?.formSubmitFallback?.id;
        return own === capture.id && (!traces[i]?.target || !(controlState(current.facts, traces[i].target).all
          || capturedStateReady(current.facts, traces[i].target)));
      })) continue;
      const members = traces.map((one, i) => ({ one, i }))
        .filter(({ one }) => one?.target && (verificationBinding(current.facts, one.target).group?.formSubmitFallback?.id === form.id
          || (capture && capturedFor(one.target)?.id === capture.id)));
      if (!members.every(({ one }) => controlState(current.facts, one.target).all
        || (useCapture && capturedStateReady(current.facts, one.target)))) continue;
      const was = current;
      const attempt = { before: was, words: form.words, steps: outcome.steps, pending: form.pending === true, pressed: false, captured: Boolean(useCapture) };
      if (form.pending) {
        // A disabled send cannot apply anything, but change handlers may still
        // be working. Spend only the remainder of the last act's settle window.
        const pendingUntil = Math.min(deadlineAtMs - 500, Date.now() + remaining(), lastActAt + 5_000);
        trace.formAttempt = attempt;
        while (Date.now() < pendingUntil && !heldStatus(verifyFormSubmit(index))) {
          await pause(Math.min(200, pendingUntil - Date.now()));
          current = await look();
        }
        continue;
      }
      submittedForms.add(form.id);
      if (capture) submittedForms.add(capture.id);
      for (const { one } of members) {
        const bound = verificationBinding(was.facts, one.target);
        one.target.heldControlsAtCommit = bound.controls.map(option => option
          ? { ...controlIdentity(option, bound.group), held: (option.checked === true) === one.target.on } : null);
      }
      const row = { facet: target.title, submit: form.words, outcome: 'not_pressed' };
      submitJournal.push(row);
      const submitControlIds = [...new Set(members.flatMap(({ one }) => [
        ...(capturedFor(one.target)?.controlIds ?? []),
        ...verificationBinding(was.facts, one.target).controls.map(option => option?.nodeId).filter(Boolean),
      ]))];
      const capturedPress = () => withFacets(async ({ facts, element, recoveredForm: fresh }) => {
        if (interrupted || consentRechecked || coverage || fresh?.id !== form.id || fresh.pending || !formDialogAllowed(fresh)
          || !members.every(({ one }) => capturedStateReady(facts, one.target))
          || formEvidence(was, { facts, url: address(), results: resultsOf(facts, null) }, target).length) return { missed: true };
        const send = await element(fresh.at);
        if (send) { send.uniqueSubmit = true; send.submitControlIds = submitControlIds; }
        if (attemptedFormSends.has(fresh.id) || attemptedFormSends.has(capture.id)) return { missed: true };
        attemptedFormSends.add(fresh.id); attemptedFormSends.add(capture.id);
        return send ? pressControl(page, send, remaining, hooks.coveredControl, true) : { missed: true };
      }, { capturedForm: { ...capture, controlIds: submitControlIds } });
      current = await act(() => useCapture ? capturedPress() : pressWhereOnce(facts => {
        const fresh = verificationBinding(facts, target).group?.formSubmitFallback;
        // Admission can change during the last scan. Recheck interruptions,
        // ownership, every requested state, and application before any input.
        return !consentRechecked && !coverage && fresh?.id === form.id
          && !fresh.pending && formDialogAllowed(fresh)
          && members.every(({ one }) => verificationBinding(facts, one.target).group?.formSubmitFallback?.id === form.id
            && controlState(facts, one.target).all)
          && !formEvidence(was, { facts, url: address(), results: resultsOf(facts, null) }, target).length ? fresh.at : null;
      }, null, true, submitControlIds), { until: now => formEvidence(was, now, target).length > 0, canRetry: () => false });
      attempt.pressed = lastPress?.missed !== true;
      for (const { one, i } of members) {
        if (heldStatus(verdicts[i])) continue;
        one.formAttempt = attempt;
        outcomes[i] = verifyFormSubmit(i);
        one.after = current;
        meta[i] = { actsAt: acts, dropped: false };
      }
      row.outcome = attempt.pressed ? (formEvidence(was, current, target).length ? 'changed' : 'submit_no_change') : 'not_pressed';
      try { await hooks.overlayJournal?.('filter_submit', { ...row }); } catch { /* journal failure never replays input */ }
    }
  }
  const fallen = outcome => ['undone', 'dropped_after_apply'].includes(outcome?.why);
  await holdStill();
  let finals = verifyAll();
  let sortFinal = sortAgain();
  const againAt = finals.map((outcome, index) => (fallen(outcome) ? index : -1)).filter(index => index >= 0);
  if ((againAt.length > 0 || fallen(sortFinal)) && remaining() > 6_000) {
    // Once each: the "once" marks of the first pass are for loops within it.
    expandedOnce.clear(); barOnce.clear(); moreOnce.clear(); searchedOnce.clear();
    for (const index of againAt) {
      if (remaining() < 4_000) break;
      const trace = { before: current, target: null };
      let redone = null;
      try { redone = await applyCriterion(criteria[index], trace); } catch (error) { if (error instanceof RefineCovered) throw error; redone = null; }
      // (Found "already so" on the way back is no retry: the drop said the
      // page does not keep what it shows — a box left checked over results
      // gone back.)
      if (redone && heldStatus(redone) && redone.already !== true) {
        outcomes[index] = { ...redone, reapplied: true };
        traces[index] = trace;
        meta[index] = { actsAt: acts, dropped: false };
        trace.after = current;
      } else if (finals[index]?.why === 'dropped_after_apply') meta[index].dropped = true;
      await settle(lastActAt);
      current = await look();
    }
    // The sort, when a filter taken again (or the page) undid it.
    if (sortOutcome?.status === 'applied' && fallen(sortFinal) && remaining() > 3_000) {
      const was = current;
      if (!sortShows(current.facts, sortOutcome.option)) await chooseSortOption(sortOutcome.option, current);
      const again = sortShows(current.facts, sortOutcome.option)
        ? additiveSortVerdict({ ...sortOutcome, steps: (sortOutcome.steps ?? 0) + 1 }, was, current, sortOutcome.option, 1) : null;
      if (again && heldStatus(again)) {
        sortOutcome = { ...again, reapplied: true };
        sortActsAt = acts;
      }
    }
    await holdStill();
    finals = verifyAll();
    sortFinal = sortAgain();
  }
  await submitPendingForms(finals);
  if (submitJournal.length) { await holdStill(); finals = verifyAll(); }
  else finals = verifyAll();
  await submitPendingForms(finals); // A second reconciliation must obey the call-wide ledger.
  finals = verifyAll();
  sortFinal = sortAgain();
  // FILTERFIX36 B3 begin
  // What held with the panels refine opened still open, and the look it held on: a verdict that refine's own closing
  // of those panels may not take away (see after the closing).
  const heldBeforeClose = fixActs ? { finals: finals.slice(), look: current, acts } : null;
  // FILTERFIX36 B3 end
  // Restore only containers this call opened, deepest first. Keep a staged
  // panel open while its draft still needs a commit; never dismiss that draft.
  for (const entry of [...cleanup].reverse()) {
    if (entry.scope !== inventoryScope || ended || remaining() < 750) continue;
    const matches = one => one.key === entry.key && one.kind === entry.kind && (one.kind === 'more' || same(one.words, entry.words));
    const live = current.facts?.inventory?.containers?.find(matches);
    if (!live || live.closed || live.closeAt === undefined) continue;
    const draft = traces.some((trace, index) => {
      const target = trace?.target;
      const group = target ? verificationBinding(current.facts, target).group : null;
      return (target?.inDialog || group?.staged || group?.inDialog)
        && (target?.acted || (outcomes[index]?.steps ?? 0) > 0)
        && !heldStatus(finals[index]);
    });
    if (draft || sortPending()) continue;
    current = await click(facts => {
      const one = facts.inventory?.containers?.find(matches);
      return one && !one.closed ? one.closeAt : null;
    });
  }
  // A panel this call opened that drew a dialog of its own name (a portal: its opener reads closed and has no close)
  // and that dialog still shown: closed by that dialog's one close button. Never a dialog the call did not open, one
  // named otherwise, one with no single close of its own, nor while a choice waits there as a draft (live, Coursera).
  const ownPanels = [...cleanup].reverse().filter(entry => entry.scope === inventoryScope && entry.kind === 'panel');
  const draftWaits = traces.some((trace, index) => {
    const target = trace?.target;
    const group = target ? verificationBinding(current.facts, target).group : null;
    return (target?.inDialog || group?.staged || group?.inDialog) && (target?.acted || (outcomes[index]?.steps ?? 0) > 0) && !heldStatus(finals[index]);
  });
  if (ownPanels.length > 0 && !ended && !draftWaits && !sortPending() && remaining() >= 750) {
    extraScan = { namedDialogs: ownPanels.map(entry => entry.words).filter(words => typeof words === 'string') };
    try {
      current = await look();
      for (const entry of ownPanels) {
        if (ended || remaining() < 750) break;
        // (A plain look names no element: the close is found again, by its dialog, in the look that presses.)
        const own = facts => {
          const named = (facts?.namedDialogs ?? []).filter(one => same(one.words, entry.words));
          return named.length === 1 ? named[0] : null;
        };
        const seen = own(current.facts);
        if (!seen || !Object.hasOwn(seen, 'closeAt') || dialogsAtStart.has(seen.nodeId)) continue;
        current = await click(facts => (own(facts)?.nodeId === seen.nodeId ? own(facts).closeAt ?? null : null));
        cleanup.push({ ...entry, closedDialog: true });
      }
    } finally { extraScan = null; }
  }

  if (cleanup.length > 0) { finals = verifyAll(); sortFinal = sortAgain(); }
  // FILTERFIX36 B3 begin
  // A criterion that held until refine closed the panels it had opened, and reads as fallen only because its control
  // can no longer be read there, stays held while the address still carries what it gained for it (or a chip names
  // it) and the results have not gone back to what they were. A page that truly drops a filter loses both. The
  // decision itself is one pure function (keepHeldAfterClose).
  // (The 0.10.0 review, F1, 12 Nov 2026: the address must carry the WHOLE criterion — every requested option, each
  // bound side asked, a toggle's asked state; a control still read that says the opposite vetoes; results that cannot
  // be compared are unknown, never "not gone back". Each leaves the fallen verdict as it is.)
  if (heldBeforeClose !== null && acts > heldBeforeClose.acts && typeof keepHeldAfterClose === 'function') {
    // The criterion as the address must carry it (addressWitness `parts`), or null: no witness.
    const wholeOf = (target, group, used) => {
      const names = [target.title, ...Object.values(namesOf(group)).filter(name => typeof name === 'string')];
      if (target.kind === 'options' || target.kind === 'toggle') {
        const toggle = target.kind === 'toggle' || target.plan?.kind === 'toggle';
        const labels = target.labels ?? [], identities = target.controlIdentities ?? [];
        // (An option asked off is no value an address carries.)
        if (labels.length === 0 || (!toggle && target.on === false)) return null;
        return { names: [...names, ...identities.filter(Boolean).map(option => option.name).filter(Boolean)], ...(toggle ? { keys: true, on: target.on !== false } : {}),
          parts: labels.map((label, at) => ({ words: [label, ...(typeof identities[at]?.value === 'string' && identities[at].value && !YES_VALUE.test(identities[at].value)
            ? [identities[at].value] : [])] })) };
      }
      if (target.kind === 'range' || target.kind === 'slider') {
        const values = used ?? (target.kind === 'range' ? target.typedValues : target.used) ?? {};
        const sides = Object.keys(target.bounds ?? {});
        const number = side => (typeof values[side] === 'number' ? values[side] : values[side]?.value);
        if (sides.length === 0 || !sides.every(side => Number.isFinite(number(side)))) return null;
        return { names, parts: sides.map(side => ({ numbers: [number(side)], side })) };
      }
      return target.kind === 'select' ? spellingOf(target, group, used) : null;
    };
    // A control read now that says the opposite of what held: one of the criterion's own options (by its identity, or
    // its label in its facet) shown with the other state, a box outside its bound or holding no number, a handle
    // elsewhere than it held, a select showing another option. A control that cannot be read says nothing.
    const saysOpposite = (facts, target, was) => {
      if (target.kind === 'options' || target.kind === 'toggle') {
        const entries = (facts?.groups ?? []).flatMap(group => (group.options ?? []).map(option => ({ group, option })));
        return (target.controlIdentities ?? []).some(identity => identity && entries.some(({ group, option }) => option.kind === identity.kind
          && (identity.name && identity.value !== undefined ? option.name === identity.name && option.value === identity.value
            : (facts.docAt === target.boundDocAt && identity.nodeId != null && option.nodeId === identity.nodeId)
              || (same(group.title, identity.group ?? target.title) && same(option.label, identity.label)))
          && option.stateless !== true && option.indeterminate !== true && (option.checked === true) !== (target.on !== false)));
      }
      const state = ['range', 'slider', 'select'].includes(target.kind) ? controlState(facts, target) : null;
      if (target.kind === 'range') return (state?.contradicted?.length ?? 0) > 0 || (state?.unverifiable?.length ?? 0) > 0;
      if (target.kind === 'slider') return Object.entries(state?.used ?? {}).some(([side, value]) => Number.isFinite(was.used?.[side]) && Math.abs(value - was.used[side]) > 1e-9);
      if (target.kind === 'select') return Boolean(state?.selected) && state.stateOk !== true;
      return false;
    };
    // Two reads of the results that can be compared (both counts, or the same list's first items).
    const comparable = (a, b) => Boolean(a && b) && ((Number.isFinite(a.number) && Number.isFinite(b.number)) || itemsDiffer(a, b) !== null);
    finals = finals.map((outcome, index) => {
      const was = heldBeforeClose.finals[index], trace = traces[index], target = trace?.target;
      if (!outcome || !was || !target) return outcome;
      const before = trace.before, took = trace.after?.results;
      const used = target.kind === 'slider' || target.kind === 'range' ? was.used ?? null : null;
      const kept = keepHeldAfterClose({ wasHeld: heldStatus(was), nowHeld: heldStatus(outcome), why: outcome.why,
        resultsWentBack: comparable(before?.results, took) && comparable(before?.results, current.results)
          ? (resultsChanged(before.results, took) || listChanged(before.results, took)) && sameResults(before.results, current.results) : undefined,
        contrary: () => saysOpposite(current.facts, target, was),
        witnessHeld: () => {
          const whole = before?.url && current.url ? wholeOf(target, verificationBinding(heldBeforeClose.look.facts, target).group, used) : null;
          return whole !== null && addressWitness(whole, current.url, { before: before.url }).held;
        },
        chipNames: () => Boolean(chipApplied(current.facts, criteria[index])) });
      return kept === null ? outcome : { ...was, by: [...new Set([...(was.by ?? []), kept])], panelClosed: true };
    });
  }
  // FILTERFIX36 B3 end
  // What each criterion that does not hold comes to, in a few words: the
  // site does not offer it (`not_offered` — never a failure of refine's),
  // it shows chosen while the results never took it (`selected_not_applied`),
  // it took and then fell (`dropped_after_apply`), nothing changed for it
  // (`no_change`), the results moved while its control never said so
  // (`results_moved`), or it names several things (`ambiguous`).
  const inventory = {
    opened: [...inventoryOpened.values()].map(({ key, words, kind }) => ({ key, words, kind })),
    unopened: [...inventorySeen.values()].filter(one => !one.inspected).map(({ key, words, kind, shown, targetBound }) => ({ key, words, kind, shown: shown !== false, targetBound: targetBound === true })),
    complete: inventoryScanned && [...inventorySeen.values()].every(one => one.inspected),
    discovery: { scan: inventoryScan, openAttempts: inventoryOpenAttempts, stop: expansionStop,
      limit: DISCLOSURE_EXPANSION_LIMIT, relevant: inventorySeen.size, unresolved: [...inventorySeen.values()].filter(one => !one.inspected).length,
      transitions: discoveryTransitions },
    retained: cleanup.filter(entry => entry.scope === inventoryScope && current.facts?.inventory?.containers?.some(one => one.key === entry.key && !one.closed))
      .map(({ key, words, kind }) => ({ key, words, kind })),
  };
  const reasonOf = outcome => {
    if (heldStatus(outcome)) return undefined;
    // FILTERFIX36 A1 A5 begin
    // A sort the reader recognised no control for, and a facet asked of a page the look read nothing of, are
    // "not found": that the site does not offer them is a claim the look cannot back.
    if (filterFix && ((outcome.status === 'unmapped' && outcome.why === 'no sort control') || outcome.sees?.drawn === false)) return 'not_found';
    // FILTERFIX36 A1 A5 end
    if (outcome.reason) return outcome.reason === 'not_offered' && !inventory.complete ? 'not_found' : outcome.reason;
    if (outcome.status === 'ambiguous') return 'ambiguous';
    if (outcome.status === 'other') return 'outside_request';
    if (outcome.status === 'unmapped') return inventory.complete ? 'not_offered' : 'not_found';
    const reason = REASONS[outcome.why] ?? 'no_change';
    if (reason !== 'no_change') return reason === 'not_offered' && !inventory.complete ? 'not_found' : reason;
    // Said by what the reply shows: the count or the list moved for this
    // criterion, or with no held one to explain it: said moved. Any other
    // evidence (an address alone), or a move a held one explains: not applied,
    // never "no change", never "moved".
    const moved = resultsChanged(first.results, current.results) || listChanged(first.results, current.results);
    const own = (outcome.by ?? []).some(kind => kind === 'count' || kind === 'list');
    if (moved && (own || ![...finals, sortFinal].some(other => heldStatus(other) && resultsTook(other.by)))) return 'results_moved';
    return moved || resultsTook(outcome.by) ? 'not_applied' : reason;
  };
  // Recheck after every filter commit and disclosure cleanup. A click
  // receipt or an aria-selected marker alone never proves this column sort.
  if (!recoverConsent.blocked && columnAliasBinding && sortFinal?.status === 'applied') {
    const proof = await hooks.verifyColumnAliasSort(columnAliasBinding, { deadlineAtMs, signal: input.signal });
    if (proof?.held !== true) sortFinal = { ...sortFinal, status: 'failed', why: 'not_applied', by: [] };
  }
  // FILTERFIX36 A1 A5 begin
  // (After the reapply and the closing of panels above, so that these reads can never cost either of them.)
  // A1. No sort control was recognised: the shown controls that say sort, for the reply to name.
  if (filterFix && sortFinal?.status === 'unmapped' && sortFinal.why === 'no sort control') {
    const said = sortWordsSaid(await sortWordsRead());
    if (said !== null) sortFinal = { ...sortFinal, sortWords: said };
  }
  // A5. A page with no filter read at all, and no sort asked or recognised: its controls that say sort are what it offers.
  const bare = outcome => Boolean(outcome?.sees) && !outcome.sees.closed && !outcome.sees.panels && !outcome.sees.bar && !outcome.sees.sort;
  if (filterFix && sort === null && finals.some(bare)) {
    const said = sortWordsSaid(await sortWordsRead());
    if (said !== null && said.length > 0) finals = finals.map(outcome => (bare(outcome) ? { ...outcome, sees: { ...outcome.sees, sortWords: said } } : outcome));
  }
  // FILTERFIX36 A1 A5 end
  // TOGGLECHIP: a criterion taken by a chip says which chip it was taken for;
  // a chip that lets more through than asked ("A+/A" for "A+") is held as
  // `wider`, never `applied`: the condition still has to be checked on the results.
  const chipSaid = outcome => {
    const chip = outcome?.chip;
    // A chip asked by its own label ({"<label>": true}, the conditions line's call for an exact chip) whose label
    // joins several grade-like values says so too: the same caveat, its status the agent's own request.
    const picked = Array.isArray(outcome?.chosen) && outcome.chosen.length === 1 ? outcome.chosen[0] : null;
    const spread = !chip && outcome?.kind === 'toggle' && typeof picked === 'string' && heldStatus(outcome) ? chipSpread(picked) : null;
    if (spread) {
      const lets = spread.range ? `what lies between ${JSON.stringify(spread.lets[0])} and ${JSON.stringify(spread.lets.at(-1))}`
        : spread.lets.map(word => JSON.stringify(word)).join(', ');
      return { note: `the chip ${JSON.stringify(picked)} lets ${lets} through, so check the condition on the results` };
    }
    if (!chip || typeof chip.label !== 'string') return {};
    const asked = (Array.isArray(outcome.asked) ? outcome.asked : [outcome.asked]).map(value => JSON.stringify(`${value}`)).join(', ');
    const wider = toggleChipWords(chip);
    return { ...(wider && heldStatus(outcome) ? { status: 'wider' } : {}),
      note: `the chip ${JSON.stringify(chip.label)} was taken for ${JSON.stringify(outcome.name)} ${asked}${wider ? `; ${wider}` : ''}` };
  };
  // REL0105 H3 R1: "already so" is said only of a criterion whose state the page was READ to hold as asked (held; or
  // shown chosen with the results silent). One that this call made no value-setting act for, for any other reason,
  // carries no `already` (refine's own flag means only "no value-setting act by this call") and says why by name
  // (`unacted`: its control could not be bound, its press did not land), where its own `why` does not already.
  const unactedSaid = (outcome, target) => {
    if (outcome?.already !== true || heldStatus(outcome) || ['selected_not_applied', 'not_committed'].includes(outcome.why)
      || outcome.reason === 'selected_not_applied') return {};
    const why = target?.unacted ?? (['options', 'toggle'].includes(outcome.kind) && outcome.why === 'not_applied' ? { why: 'not_pressed' } : null);
    return { already: undefined, ...(why ? { unacted: why } : {}) };
  };
  // A silent first option is not evidence of a filter. Correct the report
  // only AFTER reapplication, commit, submit and cleanup. Do not feed a
  // negative reading back into retries or revoke an independent prior proof.
  const latest = thresholdFacts && !unsettled && !recoverConsent.blocked
    && finals.some(row => row?.already || row?.status === 'unmapped') ? await latestThresholds() : null;
  const standing = latest && readStanding(latest);
  if (standing?.every(Boolean) && sort === null && acts === 0 && !sent && !committed && !opened && !activated
    && !lostHeld.length && !protocol.changed && !finals.some(row => row?.by?.some(kind =>
      !['state', 'url'].includes(kind) && !(kind === 'earlier' && latest.groups.some(g => g.disputedQuery && g.title === row.facet)))))
    return observation(standing, inventory);
  const reported = latest ? finals.map((outcome, i) => {
    // An acted request's standing sibling is only an observation, not
    // another applied-refine event for final finish or a learned binding.
    if (outcome?.status === 'unmapped' && standing?.[i]?.exclusiveMax) {
      const { facet, used, by } = standing[i];
      return { ...outcome, reason: 'not_applied', observed: { facet, exclusiveMax: true, ...(used ? { used, by } : {}) } };
    }
    if (outcome?.kind !== 'select' || !outcome.already || !heldStatus(outcome) || !traces[i]?.target
      || current.facts?.docAt !== thresholdFacts.docAt || outcome.by?.some(kind => !['state', 'url'].includes(kind))) return outcome;
    const group = verificationBinding(current.facts, traces[i].target).group;
    const read = group?.select?.nodeId && latest.groups.find(g => g.thresholdForm && g.select?.nodeId === group.select.nodeId);
    if (!read) {
      // A replacement can have the same name and URL yet show a different
      // value. Invalidate only a claim about the original, identified pair.
      const replaced = group?.select?.nodeId && thresholdFacts.groups.some(g => g.thresholdForm && g.select?.nodeId === group.select.nodeId)
        && latest.groups.some(g => g.thresholdForm && g.title === group.title && g.select?.name === group.select.name);
      return replaced ? { ...outcome, status: 'failed', why: 'not_applied', by: [], chosen: undefined } : outcome;
    }
    // A matching value under an unrelated query key is not this field's
    // answer. Nor is an earlier selection authoritative after a redraw.
    const row = standing[i];
    if (row?.kind !== 'select' || row.facet !== read.title || !row.chosen || row.chosen !== outcome.chosen)
      return { ...outcome, status: 'failed', why: 'not_applied', by: [], chosen: undefined };
    if (read.queryObserved && row.status === 'already_applied')
      return outcome.by?.includes('url') ? outcome : { ...outcome, by: row.by };
    return { ...outcome, status: 'failed', why: 'selected_not_applied', by: ['state'] };
  }) : finals;
  const all = [...reported, ...(sortFinal ? [sortFinal] : [])].map((outcome, index) => Object.fromEntries(Object.entries({ ...outcome,
    ...(index < finals.length ? popupActions.get(criteria[index])?.notes : {}),
    ...(index < finals.length && traces[index]?.target?.controlIdentities ? { binding: verificationBinding(current.facts, traces[index].target).binding } : {}),
    ...(index === finals.length && sortFinal ? { binding: {
      found: [sortOption(current.facts, outcome.option) ? 1 : 0],
      document: current.facts?.docAt !== sortTarget.boundDocAt ? 'new' : 'same', regrouped: false,
      key: sortOption(current.facts, outcome.option) ? 'identity' : null,
    } } : {}), reason: reasonOf(outcome),
    ...(recoverConsent.blocked && coverage?.criterion === outcome.name
      ? { reason: 'input_blocked', blocking: recoverConsent.blocked.blocking } : {}),
    ...(index < finals.length ? chipSaid(outcome) : {}),
    ...(index < finals.length ? unactedSaid(outcome, traces[index]?.target) : {}) })
    .filter(([, value]) => value !== undefined)));
  // What was set before refine was asked (and no criterion changed) that a
  // navigation lost and going back did not bring again: said lost, and the
  // answer is not ok — never ok with it gone.
  const lostBefore = lostHeld;
  const { ok, ...contract } = refineContract({ criteria: all, inventory, lost: lostBefore });
  // (A criterion whose absence the look cannot back says so on its own line too, with why: `unchecked: <why>` beside
  // its reason, which keeps the engine's word for that case, not_found. Judged criterion by criterion, by its own place:
  // two asked filters can read as one name.)
  const said = all.map(outcome => {
    const why = refineAbsenceUnchecked(outcome, inventory);
    return why !== null ? { ...outcome, unchecked: why } : outcome;
  });
  // What the look could not check, as the one call that redoes exactly it (refineCriteria reads the filters in order,
  // one criterion each, the sort after them: each unchecked criterion is the asked filter at its own place).
  const readyCall = ok ? null : refineReadyCall({ criteria: said, sort: input.sort,
    asked: Object.entries(input.filters ?? {}).map(([key, value]) => ({ key, value })) });
  const describe = results => (results ? { ...(results.number !== null ? { count: results.number } : {}),
    ...(results.says ? { says: results.says } : {}), ...(results.number === null && results.shown !== null ? { shown: results.shown } : {}) } : {});
  // What went by the address: how many criteria, in how many navigations, and
  // the acts the page's controls would have taken for them less those
  // navigations (counted from each criterion's look, never timed).
  const kept = byAddress.criteria > 0 || byAddress.navigations > 0 || protocol.learned > 0 || protocol.dropped > 0;
  const addressSaid = kept ? { address: {
    ...(byAddress.criteria > 0 || byAddress.navigations > 0 ? { criteria: byAddress.criteria, navigations: byAddress.navigations,
      actsSaved: Math.max(0, byAddress.saved - byAddress.navigations) } : {}),
    ...(protocol.learned > 0 ? { learned: protocol.learned } : {}), ...(protocol.dropped > 0 ? { dropped: protocol.dropped } : {}) } } : {};
  // For the owner's memory of this page (never shown to the agent): what this
  // call saw take, and what it found only shown chosen — each by its facet's
  // and its value's words.
  const proven = [];
  const unproven = [];
  finals.forEach((outcome, index) => {
    const target = traces[index]?.target;
    if (!outcome || !target || reported[index] !== outcome) return;
    const used = target.kind === 'slider' || target.kind === 'range' ? outcome.used ?? null : null;
    const keys = provenKeys(target, used);
    if (heldStatus(outcome) && resultsTook(outcome.by)) proven.push(...keys);
    else if (['selected_not_applied', 'not_committed', 'pending_submit', 'submit_no_change', 'dropped_after_apply'].includes(outcome.why)) unproven.push(...keys);
  });
  if (sortFinal?.option && !columnAliasBinding) (heldStatus(sortFinal) && directionHolds(current.facts, sortFinal.option) ? proven : sortFinal.why === 'selected_not_applied' ? unproven : []).push(`sort\u0000${keyOf(sortFinal.option)}`);
  // C22 (the by-hand route): a not-ok reply carries, for each criterion that failed on a control the look saw, the
  // plain act on that control as ready calls. No control found, or none of the option: the ENGINE lists that group itself,
  // one bounded read-only read inside this op (never a model's eval). Only for a caller the owner offers it (byHandScope).
  let byHand = null;
  if (!ok && currentOp()?.[Symbol.for('apc.byHand')] === true) {
    const need = byHandNeeds({ criteria: said, facts: current.facts, absent: true });
    let listing;
    if (need.length > 0 && !ended && remaining() > 1_200 && !offSite()) {
      // (undefined = the read did not run or did not answer: no empty block is made of it; [] = it ran and found nothing.)
      listing = groupListingSaid(await readOnce(groupListingInDocument, { words: need }, 1_000).catch(() => null)) ?? undefined;
    }
    byHand = byHandRoutes({ criteria: said, facts: current.facts, absent: true, inventory, ...(listing !== undefined ? { listing } : {}) });
  }
  return frozen({
    schema: REFINE_SCHEMA, ok, criteria: said, inventory,
    ...(byHand ? { byHand } : {}),
    // FILTERFIX36 A3 begin
    ...(filterFix ? { held: refineHeld(all) } : {}),
    // FILTERFIX36 A3 end
    ...contract,
    ...(readyCall ? { next: readyCall } : {}),
    ...(columnAliasBinding ? { alias: columnAliasBinding.alias } : {}),
    ...(coverage ? { coverage } : {}),
    ...(recoverConsent.blocked ? { activated: activated || recoverConsent.blocked.activated } : {}),
    results: { before: describe(first.results), after: describe(current.results) },
    ...(current.url ? { page: { url: current.url } } : {}),
    ...(appliedChips(current.facts).length > 0 ? { applied: appliedChips(current.facts).slice(0, 12) } : {}),
    acts, ...(submitJournal.length ? { submissions: submitJournal } : {}), ...(opened ? { opened } : {}), ...(committed ? { committed } : {}), ...(sent ? { sent } : {}),
    ...(unsettled ? { settled: false } : {}), ...(heldForMs !== null ? { heldFor: heldForMs } : {}), ...addressSaid, ...(lostBefore.length > 0 ? { lost: lostBefore.map(heldSaid) } : {}),
    // For the owner's store (never shown to the agent): what this page's
    // address was learned to say, bounded and without values.
    ...(learning && protocol.changed ? { protocol: protocolRecord(protocol) } : {}),
    ...(proven.length > 0 || unproven.length > 0 ? { memory: { proven: proofStamp(current) ? proven.slice(0, 60).map(key => ({ key, ...proofStamp(current),
      ...(key.startsWith('sort\u0000') ? { sortIdentity: selectionIdentity(current.facts?.sort, sortOption(current.facts, sortFinal?.option)), ...(directionRequired ? { directionIdentity: directionIdentity(sortDirectionNow(current.facts, sortFinal.option)), directionWanted } : {}) } : {}) })) : [], unproven: unproven.slice(0, 60) } } : {}),
  });
}

// A reason for each way a criterion does not hold (see refineOnPage's
// reasonOf): the site does not offer it, it shows chosen while the results
// never took it, it took and then fell, nothing changed for it.
const REASONS = Object.freeze({
  sort_identity: 'not_applied', pending_submit: 'not_applied', submit_no_change: 'not_applied',
  no_such_option: 'not_offered', no_such_order: 'not_offered', no_option_inside: 'not_offered', no_value_inside: 'not_offered',
  no_minimum_box: 'not_offered', no_maximum_box: 'not_offered', no_minimum_handle: 'not_offered', no_maximum_handle: 'not_offered',
  no_direction_control: 'not_offered', disabled: 'not_offered', 'no sort control': 'not_offered',
  selected_not_applied: 'selected_not_applied', not_committed: 'selected_not_applied',
  undone: 'dropped_after_apply', dropped_after_apply: 'dropped_after_apply',
});

// The option of a bound's select at or inside the bound: for a maximum the
// largest at or under it, for a minimum the smallest at or over it.
function pickBound(options, bound, side) {
  let best = null;
  options.forEach((option, index) => {
    const value = facetOptionNumber(option.label) ?? (/\p{N}/u.test(`${option.label ?? ''}`) ? null : facetNumber(option.value));
    if (value === null) return;
    if (!rangeSatisfies(value, bound, side)) return;
    if (best === null || (side === 'max' ? value > best.value : value < best.value)) best = { index, value, label: option.label };
  });
  return best;
}

// Type a value as a person does: into a box a person can see (the same box
// the look named), by the box's own fill, else — the box holding the focus —
// select what it holds and type over it. Never into whatever else holds the
// focus. Answers whether the box holds the value. Every read of the box is
// the isolated world's.
async function typeInto(page, box, text, remaining, side = null, coveredControl = null, reads = null) {
  if (outOfTime(remaining)) return false;
  const seen = await box.check('value');
  if (!seen?.found || seen.count !== 1 || seen.same !== true || seen.shown !== true) return false;
  // A box that already holds the focus (the person tabbed into it from the
  // other bound) is typed by the keyboard: a label or hint drawn over its
  // centre covers a pointer, not the keys (Springer's End year box, 15 Oct).
  if (seen.focused !== true) await assertUncovered(box, coveredControl);
  const holds = async () => {
    const now = await box.check('value');
    const expected = facetNumber(text);
    // A day typed into a date box: read back as a day (`reads`), never as a number.
    if (reads !== null) return Boolean(now?.found) && now.count === 1 && reads(now.value);
    return Boolean(now?.found) && now.count === 1 && (side
      ? rangeSatisfies(facetNumber(now.value), expected, side)
      : (compareRangeNumbers(facetNumber(now.value), expected) === 0 || same(now.value, text)));
  };
  try {
    await box.locator().fill(text, { timeout: Math.min(3_000, remaining()) });
    box.noteInput?.();
  } catch { /* typed below */ }
  if (await holds()) return true;
  if (outOfTime(remaining)) return false;
  if (seen.focused !== true) await within(box.locator().click({ timeout: Math.min(2_000, remaining()) }).then(() => box.noteInput?.()), 3_000).catch(() => {});
  const focused = await box.check();
  if (focused?.focused !== true || outOfTime(remaining)) return false;
  await within(box.locator().selectText({ timeout: Math.min(1_500, remaining()) }), 2_500).catch(() => {});
  if (outOfTime(remaining)) return false;
  await within(page.keyboard.insertText(text).then(() => box.noteInput?.()), 2_000).catch(() => {});
  return holds();
}

/**
 * Move a slider's handle by its keys, as a person does from the keyboard,
 * to the nearest allowed value at or inside the bound — never past it. The
 * handle must hold the focus (keys go nowhere else). Each press is watched
 * until the value it moved to is drawn (a page may draw it a moment later).
 * A bound no allowed value meets (a maximum under the handle's lowest value,
 * a minimum over its highest) is refused before any key is pressed; one
 * found so only after moving (a handle that says no limits) sends the
 * handle back where it was. The first press is one the bound allows (down
 * for a maximum, up for a minimum; at the handle's inner end, the other
 * way): it tells which arrow raises the value (a slider drawn right to left
 * reverses them) and, when the handle says none, its step; page keys go
 * only that way, and only as far as the target; the last steps toward the
 * bound are pressed one at a time. Every read of the handle is the isolated
 * world's. Answers { value, target, presses } or { none, why, value }.
 */
async function moveSlider(page, node, handle, bound, side, remaining, valueNode = null, coveredControl = null) {
  const read = async () => {
    const seen = await (valueNode ?? node).check('value');
    return seen?.found && seen.count === 1 ? { value: seen.number, min: seen.min, max: seen.max } : null;
  };
  // Until the value moves from `was` (a key that moves nothing is known in
  // 0.6 s), then until it holds still.
  const watched = async was => {
    let now = await read();
    for (const until = Date.now() + 600; now !== null && now.value === was && Date.now() < until && remaining() > 400;) {
      await pause(40);
      now = await read();
    }
    for (let still = 0, looks = 0; now !== null && still < 2 && looks < 20 && remaining() > 400; looks += 1) {
      await pause(40);
      const again = await read();
      if (again?.value === now.value) still += 1;
      else { still = 0; now = again ?? now; }
    }
    return now;
  };
  let presses = 0;
  const press = async (key, times = 1) => {
    for (let pressed = 0; pressed < times && remaining() > 500 && presses < 600; pressed += 1) {
      presses += 1;
      await within(page.keyboard.press(key).then(() => node.noteInput?.()), 1_500);
    }
  };
  const seen = await node.check();
  if (!seen?.found || seen.count !== 1 || seen.same !== true) return { none: true, why: 'not_moved' };
  let state = await read();
  if (state === null || !Number.isFinite(state.value)) return { none: true, why: 'no_value' };
  const origin = state.value;
  const limit = key => (Number.isFinite(handle[key]) ? handle[key] : Number.isFinite(state[key]) ? state[key] : null);
  const known = { min: limit('min'), max: limit('max') };
  let step = Number.isFinite(handle.step) && handle.step > 0 ? handle.step : null;
  if (sliderStop({ bound, side, ...known, step }) === null) return { value: origin, none: true, why: 'no_value_inside', presses };
  await assertUncovered(node, coveredControl);
  await within(node.locator().focus({ timeout: Math.min(1_500, remaining()) }), 2_000).catch(() => {});
  if ((await node.check())?.focused !== true) return { value: origin, none: true, why: 'not_focusable', presses };
  const keys = { up: 'ArrowRight', down: 'ArrowLeft' };
  const inward = side === 'max' ? 'down' : 'up';
  const outward = inward === 'up' ? 'down' : 'up';
  const past = value => (side === 'max' ? value > bound + 1e-9 : value < bound - 1e-9);
  let adjacent;
  const rememberArrow = (was, value) => {
    if (Number.isFinite(was) && Number.isFinite(value) && Math.min(was, value) < bound && Math.max(was, value) > bound) adjacent = [was, value];
  };
  const learn = async way => {
    const was = state.value;
    await press(keys[way]);
    state = await watched(was) ?? state;
    rememberArrow(was, state.value);
    const moved = state.value - was;
    if (moved === 0) return false;
    if ((moved > 0) !== (way === 'up')) [keys.up, keys.down] = [keys.down, keys.up];
    step = step ?? Math.abs(moved);
    return true;
  };
  // Back where it was, as far as its keys take it.
  const back = async () => {
    for (let round = 0; round < 40 && remaining() > 600 && Math.abs(state.value - origin) > 1e-9; round += 1) {
      const way = origin > state.value ? 'up' : 'down';
      const count = Math.round(Math.abs(origin - state.value) / step);
      if (count === 0) break;
      const was = state.value;
      await press(keys[way], count > 3 ? count - 2 : 1);
      state = await watched(was) ?? state;
      if (state.value === was) break;
    }
    return Math.abs(state.value - origin) < 1e-9;
  };
  if (!(await learn(inward)) && !(await learn(outward))) return { value: state.value, none: true, why: 'not_moved', presses };
  const target = sliderStop({ bound, side, ...known, step });
  if (target === null) return { value: state.value, none: true, why: 'no_value_inside', restored: await back(), presses };
  // Far, and the way that stays inside: page keys, as many as fit short of
  // the target.
  const inwardSign = inward === 'up' ? 1 : -1;
  if (Math.sign(target - state.value) === inwardSign && Math.abs(target - state.value) / step > 20) {
    const was = state.value;
    const pageKey = inward === 'up' ? 'PageUp' : 'PageDown';
    await press(pageKey);
    state = await watched(was) ?? state;
    const size = Math.abs(state.value - was);
    if (size > step && Math.sign(target - state.value) === inwardSign) {
      const pages = Math.floor(Math.abs(target - state.value) / size);
      if (pages > 0) {
        const beforePages = state.value;
        await press(pageKey, Math.min(pages, 100));
        state = await watched(beforePages) ?? state;
      }
    }
  }
  // Near: arrows, a batch while more than a few steps remain, then one at a
  // time; toward the bound, never a press that would pass it.
  for (let round = 0; round < 40 && remaining() > 600 && Math.abs(target - state.value) > 1e-9; round += 1) {
    const way = target > state.value ? 'up' : 'down';
    const count = Math.round(Math.abs(target - state.value) / step);
    if (count === 0) break;
    if (way === outward && past(state.value + (way === 'up' ? step : -step))) break;
    const batch = count > 3 ? count - 2 : 1;
    const was = state.value;
    await press(keys[way], batch);
    state = await watched(was) ?? state;
    if (batch === 1) rememberArrow(was, state.value);
    if (state.value === was) break;
  }
  // Past the bound after all (a slider whose steps are not even): back.
  for (let again = 0; again < 6 && remaining() > 400 && past(state.value); again += 1) {
    const was = state.value;
    await press(keys[inward]);
    state = await watched(was) ?? state;
    rememberArrow(was, state.value);
    if (state.value === was) break;
  }
  // Still past it: no allowed value inside the bound (limits the handle did
  // not say) — sent back where it was.
  if (past(state.value)) return { value: state.value, none: true, why: 'no_value_inside', restored: await back(), presses };
  return { value: state.value, target, presses, ...(adjacent ? { adjacent } : {}) };
}

/**
 * The page's facets as describe says them: each group's title, kind and
 * options (a few, with counts and what is chosen) or bounds; the sort and
 * its options; the chips; the count. Null when the page shows none.
 */
export function facetSummary(facts, { optionLimit = 6, groupLimit = 12 } = {}) {
  if (!facts || typeof facts !== 'object') return null;
  // Main's window first, exactly as main renders it: main's own groups (not
  // those read past main's 48, `beyond: true`) and its popups, so no slot it
  // shows is lost or moved. Each result item's group (`item: true`) in it
  // gives back one place, up to six: after it, the page's own groups it cut
  // (main's, then those past main's 48), in their order. `groupsHeld` counts
  // what is still not shown wherever a result item's group was read; a page
  // with none is summarised as main.
  const reachable = (facts.groups ?? []).filter(groupReachable);
  const mains = reachable.filter(group => group.beyond !== true);
  const head = mains.slice(0, groupLimit);
  const giveBack = Math.min(6, head.filter(group => group.item === true).length);
  const added = giveBack > 0 ? [...mains.slice(groupLimit), ...reachable.filter(group => group.beyond === true)]
    .filter(group => group.item !== true).slice(0, giveBack) : [];
  const summarised = group => {
      const out = { facet: group.title, kind: group.kind, ...(group.collapsed ? { collapsed: true } : {}), ...(group.item === true ? { item: true } : {}) };
      if (group.options) {
        out.options = group.options.slice(0, optionLimit).map(option => `${option.label}${Number.isFinite(option.count) ? ` (${option.count})` : ''}${option.checked ? ' [x]' : ''}`);
        const more = group.options.length - optionLimit + (group.more ?? 0);
        if (more > 0 || group.moreAt !== undefined) out.more = more > 0 ? more : true;
      }
      if (group.range) {
        const bound = side => group.range[side] && (group.range[side].select
          ? (group.range[side].options ?? []).map(option => option.label).filter(label => facetOptionNumber(label) !== null).slice(0, 1).concat(
            (group.range[side].options ?? []).map(option => option.label).filter(label => facetOptionNumber(label) !== null).slice(-1)).join('…')
          : group.range[side].value || group.range[side].placeholder || '');
        out.range = { ...(group.range.min ? { min: bound('min') } : {}), ...(group.range.max ? { max: bound('max') } : {}),
          ...(group.range.max?.exclusive ? { exclusiveMax: true, observationOnly: true } : {}),
          ...(group.range.min?.select || group.range.max?.select ? { selects: true } : {}) };
      }
      if (group.slider) {
        const [first] = group.slider;
        out.slider = { from: first?.min ?? null, to: first?.max ?? group.slider.at(-1)?.max ?? null, ...(Number.isFinite(first?.step) ? { step: first.step } : {}),
          at: group.slider.map(handle => handle.value), handles: group.slider.length };
      }
      if (group.select) {
        out.options = group.select.options.slice(0, optionLimit).map(option => `${option.label}${option.selected ? ' [x]' : ''}`);
        if (group.select.options.length > optionLimit) out.more = group.select.options.length - optionLimit;
      }
      return out;
    };
  const groups = head.map(summarised);
  // A filter bar's buttons: facets refine opens.
  for (const button of facts.facetButtons ?? []) {
    if (groups.length >= groupLimit + 4 || groups.some(group => same(group.facet, button.words))) continue;
    groups.push({ facet: button.words, kind: 'popup' });
  }
  const back = added.filter(group => !groups.some(shown => same(shown.facet, group.title)));
  groups.push(...back.map(summarised));
  // (A cut group dropped because a popup already says its title is said.)
  const groupsHeld = reachable.some(group => group.item === true) ? reachable.length - head.length - added.length : 0;
  const sort = facts.sort ? { label: facts.sort.label, current: facts.sort.current ?? null,
    options: (facts.sort.options ?? []).map(option => option.label).slice(0, 10) } : null;
  if (groups.length === 0 && sort === null) return null;
  return frozen({ groups, ...(groupsHeld > 0 ? { groupsHeld } : {}), ...(sort ? { sort } : {}),
    ...(appliedChips(facts).length > 0 ? { applied: appliedChips(facts).slice(0, 10) } : {}),
    ...(facts.count?.says ? { results: facts.count.says } : {}) });
}

/**
 * The page's facets, read unwatched (for describe): waited for until
 * `deadlineAtMs`, while the kernel's own bound on the read is wider — a
 * look describe gives up on is no reason to call the page unresponsive.
 */
export async function facetsOnPage(page, input = {}, hooks = {}) {
  const deadlineAtMs = Number.isSafeInteger(input.deadlineAtMs) ? input.deadlineAtMs : Date.now() + 1_500;
  // The isolated world only: with no such reader, no facets.
  if (typeof hooks.readDocument !== 'function') return null;
  return within(Promise.resolve().then(() => hooks.readDocument(facetsInDocument,
    { ...(input.finishWitnesses === true ? { finishWitnesses: true } : {}), ...(input.formAttributes === true ? { formAttributes: true } : {}) },
    Math.max(deadlineAtMs, Date.now() + 8_000))),
    Math.max(1, deadlineAtMs - Date.now()), null).catch(() => null);
}
