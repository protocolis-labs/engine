import { composeTaskLinksFactsReader } from './browser-page-task-links.mjs';
import { retainTaskLinksModel } from './task-links-output.mjs';
import { imageMapReader } from './browser-page-image-map.mjs';
import { segmentedFieldInPage } from './browser-page-segment-state.mjs';
import { codeBoxInPage } from './browser-page-code-box.mjs';
import { pageElementVisible, helperField, pageDialogGone, pageWallReading } from './browser-page-visibility.mjs';
import { frontDialogsSource } from './pure/dialogs-in-front.mjs';
import { menuOpenersSource } from './pure/menu-opener.mjs';
import { wallProbeArgs } from './browser-kernel-wall-vocabulary.mjs';
import { generatedId } from './pure/generated-id.mjs';
import { controlNameMatch } from './pure/control-name-match.mjs';
import { controlName, countedChoice, nameKey, nameKeys, optionCount } from './pure/control-name.mjs';
import { matchSelectOption } from './pure/select-option-match.mjs';
import { extractCondition } from './extract-condition.mjs';
import { tokenFieldState } from './browser-page-token-fields.mjs';
import { compactChoice } from './browser-page-compact-choice.mjs';
import { textSteppersInPage } from './browser-page-steppers.mjs';
import { tokenOptionIndex, TOKEN_OPTION_RULES } from './pure/token-option.mjs';
import { fileInputName, projectedFileDropzones } from './browser-page-file-name.mjs';
import { openShadowQuery, shadowDocumentPosition } from './browser-page-open-roots.mjs';
import { NAMED_REGION_SELECTOR, regionNameInPage, namedRegionsInPage, withinRegionsInPage, frameNamedInPage } from './browser-page-region-name.mjs'; // REL0105-WINDOWS
import { withinRegionInPage, withinRegionInPageSharing, withinRegionPresentInDocument, WITHIN_REGION_SELECTORS } from './browser-page-within-scope.mjs'; // REL0105-WINDOWS: clickPhrase's own region-word functions
import { listRowsSaying } from './browser-page-list-rows.mjs';
import { listRowSays } from './list-row-words.mjs';
// Surface Model — structured page projection (the snappy-engine keystone).
// Turns one bounded DOM fact-gathering pass into a frozen, versioned,
// digested model of the current page: fields grouped by their real
// containers (label, type, required, options, value, invalid-state),
// activation controls with structural binding, links, headings, step/tab
// state, dialogs, and validation messages. Facts only — no layout inference,
// Values are bounded. Passwords and a small set of explicitly named API
// credential controls are never emitted; ordinary page text stays intact.
//
// v2 (2026-09-24): a label is the control's accessible name — the phrase an
// agent passes back to APC's own phrase ops unchanged — and the `name`
// attribute is reported beside it, never fused into it. Choice widgets (radio,
// checkbox, switch; native or ARIA) always carry `checked`. A button's type is
// its effective type (a button with no type inside a form submits it). Open
// shadow roots are read; file controls are reported even when styled out of
// sight. The page side is ONE self-contained function (gatherSurfaceFacts), so
// every kernel — Chromium or Firefox — projects the same model.
import { createHash } from 'node:crypto';
import { neutralSurfaceLabelPageSource } from './surface-label-vocabulary.mjs';

import { canonicalJson } from './canonical-json.mjs';
import { freshnessEvidenceInDocument } from './page-freshness-evidence.mjs';
import { lazyPageFunction, pageFunctionOfText } from './page-function-text.mjs';
// POSITION (0.10.5 row 5): the one surfaces reader describe, image and the positional act share.
import { pageSurfaces } from './browser-page-surfaces.mjs';
import { fieldRequiredReader } from './browser-page-required-mark.mjs';
import { fieldCaptionReader } from './browser-page-field-caption.mjs';

export const SURFACE_MODEL_SCHEMA = 'apc-surface-model.v2';

// GRID23 (FC-0104): the labelled-grid reader describe's facts carry (one self-contained text, its pure kernel inside).
import { PAGE_GRIDS_TEXT } from './browser-page-grid-reader.mjs';
import { axisGridKernel } from './pure/axis-grid.mjs';

// Private projection evidence follows the retained fields array through describePage's shallow copy.
// No array decoration: canonicalJson deliberately rejects decorated arrays.
const exploreInventoryCuts = new WeakMap();
// Owner-only structural sidecar. Never decorate the public model or its arrays.
const freshnessSidecars = new WeakMap();
const freshnessRawSidecars = new WeakMap();
export function retainFreshnessFacts(facts) {
  try {
    if (!facts || typeof facts !== 'object') return facts;
    const field = Object.getOwnPropertyDescriptor(facts, '_freshness');
    if (field && 'value' in field && field.configurable === true) {
      freshnessRawSidecars.set(facts, field.value);
      delete facts._freshness;
    }
  } catch { /* a missing sidecar never changes the existing observation */ }
  return facts;
}
const freshnessControlTokens = new Map();
function freshnessControlToken(document, control) {
  const key = `${document}:${control}`;
  let token = freshnessControlTokens.get(key);
  if (!token) {
    token = Object.freeze({});
    freshnessControlTokens.set(key, token);
    if (freshnessControlTokens.size > 128) freshnessControlTokens.delete(freshnessControlTokens.keys().next().value);
  }
  return token;
}
export const freshnessFactsOf = model => freshnessSidecars.get(model?.fields) ?? null;
function parseFreshness(facts, inventoryCut = false) {
  try {
  const fresh = freshnessRawSidecars.get(facts) ?? facts?._freshness;
  if (inventoryCut || facts?.fieldsCapped === true || !fresh || typeof fresh !== 'object'
      || typeof fresh.document !== 'string' || !/^[0-9a-f-]{36}$/u.test(fresh.document)
      || typeof fresh.control !== 'string' || !/^[1-9][0-9]*$/u.test(fresh.control)
      || !Number.isSafeInteger(Number(fresh.control))
      || !Number.isSafeInteger(fresh.fieldIndex) || fresh.fieldIndex < 0
      || !Array.isArray(facts.fields) || fresh.fieldIndex >= facts.fields.length
      || fresh.facts?.complete !== true || typeof fresh.facts.ambiguous !== 'boolean'
      || fresh.facts.codeFieldCount !== 1 || !Number.isSafeInteger(fresh.facts.passwordFieldCount)
      || fresh.facts.passwordFieldCount < 0 || fresh.facts.signInForm !== false
      || typeof fresh.facts.cardContext !== 'boolean') return null;
  return Object.freeze({ facts: Object.freeze({ complete: true, ambiguous: fresh.facts.ambiguous,
    codeFieldCount: 1, passwordFieldCount: fresh.facts.passwordFieldCount, signInForm: false,
    cardContext: fresh.facts.cardContext }), control: freshnessControlToken(fresh.document, fresh.control),
    document: fresh.document });
  } catch { return null; }
}
export function freshnessFieldOf(rawFacts, index) {
  try {
  if (!Number.isSafeInteger(index) || (freshnessRawSidecars.get(rawFacts) ?? rawFacts?._freshness)?.fieldIndex !== index) return null;
  const result = parseFreshness(rawFacts);
  return result && !result.facts.ambiguous && !result.facts.cardContext
    && result.facts.passwordFieldCount === 0 ? result : null;
  } catch { return null; }
}
export const exploreInventoryCutOf = model => model?.[Symbol.for('apc.exploreInventoryCut')] === true
  || exploreInventoryCuts.get(model?.fields) === true;

export class BrowserKernelSurfaceModelError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BrowserKernelSurfaceModelError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new BrowserKernelSurfaceModelError(code, message);
}

const LIMITS = Object.freeze({
  fields: 64, optionsPerField: 32, activations: 48, steps: 16,
  dialogs: 4, dialogButtons: 8, alerts: 8, invalidIds: 16, links: 24, headings: 12,
  labelLength: 128, phraseLength: 96, textLength: 160, valueLength: 64, hrefLength: 300,
});
const CHOICE_TYPES = new Set(['checkbox', 'radio', 'switch']);
// What said a widget's state (aria, a class token, its look, its panel shown)
// and how a control with no words was named.
const STATE_SOURCES = new Set(['aria', 'class', 'style', 'panel']);
const NAME_SOURCES = new Set(['describedby', 'tooltip', 'sprite', 'icon', 'data-icon', 'testid', 'name', 'id', 'file', 'hidden-label',
  // A wordless control nothing else names: its component's part (data-part), its place in a carousel (previous, next).
  'part', 'place', 'context', 'type']);
// EXPLORE29 fix r1 (30 Oct 2026): what aria-haspopup may name (projected as `opens`), and the explicit roles whose press
// means something other than a plain button's (a command, a selection, a tab, a link): the only roles projected.
const POPUP_KINDS = new Set(['true', 'menu', 'listbox', 'tree', 'grid']);
const PRESS_ROLES = new Set(['menuitem', 'menuitemcheckbox', 'menuitemradio', 'treeitem', 'tab', 'link']);
const stateView = raw => ({
  ...(raw.selected === true ? { selected: true } : {}),
  ...(typeof raw.pressed === 'boolean' ? { pressed: raw.pressed } : {}),
  ...(typeof raw.checked === 'boolean' && raw.kind !== 'field' ? { checked: raw.checked } : {}),
  ...(STATE_SOURCES.has(raw.stateFrom) && (raw.selected === true || typeof raw.pressed === 'boolean' || typeof raw.checked === 'boolean'
    || raw.current === true) ? { stateFrom: raw.stateFrom } : {}),
});
const SENSITIVE_KINDS = new Set(['password', 'api-key', 'access-token', 'refresh-token', 'client-secret', 'private-key',
  'secret', 'credential', 'payment-card', 'personal-address', 'bank-account', 'one-time-code']);

// TABLESECRET01431 (the owner's report, item 4; rulings 1-9 of, inside the contract below. Its notes
// sit here, outside the page function, so that every held page text which composes the contract does not carry them:
//   TABLESECRET01431 rulings 7-9: a header or a row's label names a secret in the vocabulary's plural as well ("API keys",
//   "Passwords"); under a bare Key or Token header the decision is per cell, by the token shape: at least 20 characters, no
//   whitespace and no '/', letters and digits both (a storage path or a translation key is no token). Every other name
//   reads as labelKind reads it, every value cell under it masked.
//   TABLESECRET01431 (the owner's report, item 4; rulings 1-6 of 4 Dec 23:00Z): a value is named by the cell that names it,
//   whatever the table's shape. The shapes the native header and the role grid above do not see: a row read down (its first
//   cell that reads as a label names the cells after it, up to the row's action controls, at any width); a header row
//   written with <td> cells; a role=row line with no grid or table around it; a CSS grid or flex lines of plain boxes, whose
//   cells sit under their header by on-screen position, never by child index. A value is never a name: a long unbroken
//   token never reads as a label, and a first row whose first cell names a secret beside a value is read down, not taken
//   for a header. A bare "Key" names a secret only over values that read as credentials (a legend's "Key" is not).
//   A box's line: its row of cells as a person reads it. A native row's cells; a role=row's cells; a flex line's boxes; a
//   CSS grid's boxes on the same line (by their tops).
//   (A row drawn with display:contents has no box: its cells are its grid's, read through it; at most three such levels.)
//   Each block's lines, read once per read (a long list's every cell shares them; bounded: 400 lines).
//   The header line of a block, found once per block.
//   The block a cell's line belongs to, its lines in reading order, and its own line.
//   A header line drawn outside the lines' container: the container's previous sibling, when it is a line of labels.
//   The column's name first. A native table's declared head (its thead's last row, else its first row of <th>) names its
//   columns as the column rule above reads them, by the table's grid (a head of two rows, a span); elsewhere, the block's
//   first line whose cells all read as labels (never the cell's own line; never a first line read down, whose first cell
//   names a secret beside a value), by index in a native table, else by on-screen position.
//   A column that describes its rows (a Default, a Description, a Name) stays readable, whatever its row is called.
//   (1, 2) The row's own naming cell: its first cell that reads as a label names the cells after it up to an action control.
//   (A cell under a column that names a secret is that secret's value, never its row's name.)
//   A box of a CSS grid or a flex line (a leaf of plain text) is a cell this reading may name.
//   TABLESECRET01431: the shapes above miss, a cell named by its row's label or its column's header (rulings 1, 2, 5, 6);
//   a readonly or disabled box, or a textarea, inside such a cell is named by its cell (ruling 3).
// This source is injected into page-evaluable projections below.  Keeping the
// contract in one function prevents the read, find, extract and describe
// lanes from quietly acquiring different secret semantics.
//   ROUND 2 (verify of 6514d1db2):
//   (A cell holding a box is the box's, and a link whose words read as a value is that value: never action-only.)
//   (Inside a grid or table role, gridOf's placement is the reading: the cells a person sees, never boxes by geometry.)
//   A header line drawn apart from its rows (a sticky head over a scrolling body, a head in its own wrapper, rows placed
//   absolutely): the nearest line of labels above the rows, beside the rows' container or one of its three nearest
//   ancestors, found among the earlier siblings' elements (bounded: three siblings a level, 200 elements each) and aligned
//   with the rows by overlap. Found once per container.
//   A page, or a shadow root, whose words name no secret at all has no cell this reading could name: it is skipped whole
//   (one textContent read per root and per read), so a heavy page with no secret words pays nothing for it.
//   A box of a CSS grid or a flex line is a cell this reading may name when it is cell-sized: at most 24 elements and 400
//   characters, and no heading, form, list, table, paragraph or landmark inside (a layout's column is no cell).
//   ROUND 2 (verify of 6514d1db2): a value is decided by its CELL, whatever the cell holds. An element inside a named cell
//   (a wrapper, a link's words, a split key, a box) takes the cell's kind; a button's name in it stays readable. In a CSS
//   grid or flex cell holding buttons, the elements beside the buttons are its value (piece by piece) and the cell itself
//   is not masked whole, so its buttons keep their names; words set loose beside a button, or held in an element no reader
//   classifies, mask the whole cell, buttons included (the safe side). A <td> or a role cell is always masked whole.
//   (ROUND 2: a cell's own kind, kept for the elements inside it; a CSS grid or flex cell read piece by piece is not
//   masked whole itself.)
//   ROUND 3 (verify of 8ef0038a8):
//   (R2-C: a button whose own name reads as a token is that token's value, not an action)
//   (R2-B: a layout cell past the cell's bounds, a page's section, takes a kind only from a column header, never a row label)
//   N3 (round 3): the cell reading runs only inside a container whose own words, or those of the header line beside it (its
//   earlier siblings, up to three levels up, as the outside-header search looks), name a secret, read with labelKind's
//   normalisation. Once per container; no geometry. Elsewhere on the page, no cell reading at all.
//   (R2-B: a cell past the reading's bounds is never read piece by piece: whole, the safe side)
//   R3-A (follow-up of round 3):
//   (R3-A: a big cell beside a secret ROW label is not masked whole: its key-shaped pieces are, so its help prose stays
//   readable. A piece is key-shaped when its text, or a box's value, is one token-shaped run, or it is a token-named button.)
// HIDDENMARKS01431 (rounds 2 and 3; the routing seat's rulings of 6 Dec 2026): THE TWO READINGS. (Written here, above
// the function: a page function's comments are sent with it, in every text that composes this contract.)
//   A name may hold an invisible format character (a soft hyphen, a zero-width space or joiner, a direction mark), and
//   can then be read two ways: as the base read it, the character PARTING two words ("Client<zero-width space>secret" is
//   "client secret"), or in the one form for compared text (src/pure/compared-text.mjs), the character not there
//   ("Ca<soft hyphen>rd number" is "card number"). Neither reading alone is safe. So every decision of this contract
//   (`bothWays`) is worked out in BOTH, each a whole walk in one reading with its own memory (`twin`), and the MORE SECRET
//   answer stands: never less secret than the base's, never less than the page without the characters.
//     way 0  the base's reading, to the letter and at the base's cost. It is the ONLY walk of a decision unless that
//            walk met such a character (`met`): in a text it read, in an answer of the page-wide question that the two
//            readings give differently, or in something remembered that a first walk that met one, or any second
//            walk, had worked out (`twin` marks those keys; what only first walks that met none worked out is both
//            readings' one value). So a page without one is read exactly as before, and on a page with one only the
//            decisions it can change are worked out twice, with the answers an always-twice rule would give;
//     way 1  the compared form, and nothing of the other reading in it: a name is read as the page without the
//            characters writes it (`normalize`; `asRead` for a name that a pattern of its own reads: a label's
//            phrases, a settings table's label column, a plural). A walk that held both readings would let the first
//            thing either names stand in front of a more secret thing the other names further on.
//   The more secret of two kinds (`moreSecret`): one only the broker may type (a card's, an account's, a key's, a
//   token's, a secret's) over a password or a one-time code (typed by the agent, never shown) over an address (typed
//   and shown) over none. Of two EQUALLY secret the BASE's stands: kinds of one rank are not treated alike everywhere
//   (the fill lets an agent type a card holder's name, never a client secret), so a reader of a kind sees the kind it
//   saw before, or a more secret one. (One corner is left: where the base's reading says a password or a code and the
//   compared reading a card's, the card's stands, so that a card's number is never typed; if the box is the card
//   HOLDER's or the expiry, the fill types it and says back what the agent itself typed, which a password's is not.)
//   MEMORY. The page's structure alone, read by no words (a table's places, a container's lines, an element's
//   display), is remembered once for both readings: tests/compared-text-guard.test.mjs holds that nothing filling such
//   a memory reaches a reading. (A role grid, whose reading names its columns, is read once in each.) The grid a caller
//   reads a page's table by (`gridOf`) is the base's reading's, whole.
//   What a reading works out it remembers for itself (`twin`). A key is `marked` once a first walk that met a format
//   character, or any second walk, has written it: a first walk that reads it has met one. An unmarked key was only
//   ever written by first walks that met none: its one value is both readings'. At the end of a first walk that met a
//   character (`settle`) every key it wrote is marked, and the second reading keeps the value the key had before,
//   which earlier walks that met none had worked out for both.
//   COST. A page with no such character: one test for it per name read, one pass for it per page-wide question; no
//   second walk. A page with one: a second walk for each decision whose first walk met one, at most twice the base's
//   classifier work; and the time the second walks take is no part of the bound `redact` checks between its steps
//   (`owed`: a name's 40 ms are the base's walk's). The layout readers inside it (a private display:contents child,
//   boxes set apart) keep the clock as it runs.
//   THE PAGE-WIDE QUESTION (`saysSecret`: does this text say a secret's word at all?) is asked of up to 2,000,000
//   characters, so it is asked ONCE for both ways: the base's reading first, at the base's cost to the letter; only where
//   that says no, the compared form, and only of the 24 characters each side of a format character: one pass over the
//   text for the characters, at most 256 of them read; a text that holds more may say a secret's word (the safe side:
//   its cells are read, as a page's are that says "token" anywhere). It is asked BEFORE a name's own 40 ms begin
//   (`redactBounded`): on a text-heavy page it took them all, the first name of a read came back '[masked]', a row the
//   page names was left out of the look, and a press on it missed with nothing said. A caller's own bound keeps its
//   own clock, as before.
//   A SECRET WRITTEN IN RUNNING TEXT after its name ("API key: ...", `redactLabelled`): a line that holds a format
//   character is scanned in three readings (as written; the character as the separator it was; the character gone), and
//   masked from the earliest place any of them finds. What is kept of the line is the page's own, characters and all.
//   (Its three other patterns — a password in an address, an Authorization header, a bearer credential — read the text
//   as written, as before.)
export function secretDisplayContractSource(widget = null) {
  const hasRole = (element, ...roles) => `${element?.getAttribute?.('role') ?? ''}`.split(/\s+/u).some(role => roles.includes(role));
  const valueTags = new Set(['input', 'textarea', 'select', 'code', 'pre', 'kbd', 'samp', 'output', 'dd', 'td']);
  // (HIDDENMARKS01431: the two readings; all of it is said above this function)
  let way = 0, walking = false, met = false, owed = 0;
  const owedAt = new WeakMap();
  const written = [];
  const MARK = /\p{Cf}/u;
  const partedForm = value => `${value ?? ''}`.normalize('NFKC').replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
  const comparedForm = value => `${value ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
  const normalize = value => {
    if (way === 1) return comparedForm(value);
    if (!met && MARK.test(`${value ?? ''}`)) met = true;
    return partedForm(value);
  };
  const asRead = text => {
    const said = `${text ?? ''}`;
    if (way === 1) return said.replace(/\p{Cf}+/gu, '');
    if (!met && MARK.test(said)) met = true;
    return said;
  };
  const twin = () => {
    const kept = [new WeakMap(), new WeakMap()], marked = new WeakSet();
    const seen = key => { if (way === 0 && marked.has(key)) met = true; };
    const mine = key => kept[way === 1 && marked.has(key) ? 1 : 0];
    return { has: key => { seen(key); return mine(key).has(key); }, get: key => { seen(key); return mine(key).get(key); },
      set: (key, value) => {
        if (way === 1) { kept[1].set(key, value); marked.add(key); return; }
        if (walking) written.push(kept, marked, key, kept[0].has(key), kept[0].get(key)); else marked.add(key);
        kept[0].set(key, value);
      } };
  };
  const settle = () => {
    if (met) for (let at = 0; at < written.length; at += 5) {
      const kept = written[at], marked = written[at + 1], key = written[at + 2];
      if (marked.has(key)) continue;
      if (written[at + 3] && !kept[1].has(key)) kept[1].set(key, written[at + 4]);
      marked.add(key);
    }
    written.length = 0;
  };
  const weight = kind => (kind === null || kind === undefined ? 0 : kind === 'personal-address' ? 1 : kind === 'one-time-code' || kind === 'password' ? 2 : 3);
  const moreSecret = (parted, compared) => (weight(compared) > weight(parted) ? compared : parted);
  const bothWays = (decide, stronger = moreSecret) => (...given) => {
    if (walking) return decide(...given);
    walking = true; met = false;
    try {
      const parted = decide(...given);
      settle();
      if (!met) return parted;
      const began = Date.now();
      way = 1;
      try { return stronger(parted, decide(...given)); } finally { owed += Date.now() - began; }
    } catch (error) { met = true; settle(); throw error; } finally { way = 0; walking = false; }
  };
  const partedOnly = read => (...given) => {
    if (walking) return read(...given);
    walking = true; met = false;
    try { return read(...given); } catch (error) { met = true; throw error; } finally { settle(); walking = false; }
  };
  // The word right after a secret's name that names another thing about it
  // (its policy, its hashing, the file it is kept in, a token's price): the
  // label names that thing — unless a value's word follows it ("reset code",
  // "recovery link"), which names a secret again.
  const topicWords = new Set(['name', 'label', 'description', 'usage', 'identifier', 'id', 'count', 'expiry', 'expires',
    'expiration', 'policy', 'encryption', 'requirements', 'rules', 'strength', 'length', 'complexity', 'reset', 'change',
    'manager', 'hint', 'rotation', 'format', 'settings', 'method', 'authentication', 'algorithm', 'type', 'file', 'path',
    'command', 'directory', 'location', 'prompt', 'warnings', 'warning', 'hashing', 'hash', 'hasher', 'hashers', 'validation',
    'validator', 'validators', 'storage', 'history', 'age', 'last', 'changed', 'updated', 'created', 'status', 'required',
    'enabled', 'disabled', 'protected', 'protection', 'recovery', 'endpoint', 'url', 'uri', 'flow', 'grant', 'scope', 'scopes',
    'lifetime', 'ttl', 'limit', 'limits', 'deprecation', 'address', 'contract', 'price', 'pricing', 'balance', 'supply',
    'symbol', 'decimals', 'holder', 'holders', 'standard', 'amount', 'cost', 'list', 'tracker', 'transfer', 'transfers', 'info',
    'details', 'overview', 'docs', 'documentation', 'guide', 'example', 'examples', 'request', 'response', 'parameter',
    'parameters', 'based', 'economics']);
  const valueWords = new Set(['code', 'codes', 'link', 'url', 'token', 'key', 'pin', 'otp', 'secret', 'value', 'string', 'password']);
  const containerWords = new Set(['value', 'values', 'field', 'input', 'text', 'box', 'display', 'output', 'cell', 'string',
    'data', 'content', 'here']);
  const compoundNames = /(?:^| )((?:(?:current|new|old|confirm|repeat) )?password|passwd|passphrase|passcode|api key|apikey|access token|refresh token|id token|secret access key|(?:auth|authentication|session|reset|bot|bearer|csrf|xsrf|jwt|oauth|personal access|security|verification|app|application|service|deploy|webhook) token|client secret|(?:app|application|webhook|signing|shared|consumer|oauth|jwt|totp|otp|mfa|recovery|session|cookie|encryption|api) secret|(?:private|secret|signing|master|encryption|license|product) key)(?= |$)/gu;
  const bareNames = /(?:^| )(token|secret|credentials?|bearer)(?= |$)/gu;
  // A value that reads as a credential: one unbroken run of twelve
  // characters and more holding letters and digits both (a key, a token, a
  // signed string) — never a word, a price, a name, a sentence, nor an
  // account's address (0x and forty hex digits: public by design).
  const credentialShaped = text => {
    const run = `${text ?? ''}`.trim().split(/\s+/u)[0] ?? '';
    return run.length >= 12 && run.length <= 4_096 && /\p{L}/u.test(run) && /\d/u.test(run) && !/^0x[0-9a-f]{40}$/iu.test(run);
  };
  const kindOf = name => (/(?:^| )(?:password|passwd|passphrase|passcode)$/u.test(name) ? 'password'
    : /^api ?key$/u.test(name) ? 'api-key' : name === 'access token' ? 'access-token' : name === 'refresh token' ? 'refresh-token'
      : name === 'client secret' ? 'client-secret' : name === 'private key' ? 'private-key' : 'secret');
  // A label names a secret when a secret's name is what it names: a compound
  // name (a password, an API key, a client secret, a reset token) whatever
  // qualifies it ("for production", "2") unless the next word names another
  // thing about it; a bare word (secret, credentials, bearer) as the label's
  // last word ("Your secret", "Secret value", "Secret for webhooks") — "Secret
  // menu" is a menu; and a bare token only over a value that reads as a
  // credential ("Token: USDC", "Price per token: $0.00002" and a coin table's
  // Token column are data). An attribute (name, id, class) keeps its
  // brackets as separators (user[password]); a dotted key is one phrase.
  const labelKind = bothWays((value, { attribute = false, shown = null, joined = false } = {}) => {
    const said = asRead(value);
    if (said.length > 4_096) return 'secret';
    const shaped = shown !== null && credentialShaped(shown);
    const text = attribute ? said : said.replace(/\([^)]*\)|\[[^\]]*\]/gu, ' ');
    for (const phrase of text.split(/[;:,!?\n\r]|\.(?=\s|$)/u)) {
      const words = normalize(phrase);
      if (!words) continue;
      const spans = [];
      for (const match of words.matchAll(compoundNames)) {
        const start = match.index + match[0].length - match[1].length;
        spans.push([start, start + match[1].length]);
        const after = words.slice(start + match[1].length).trim().split(' ').filter(Boolean);
        if (after.length > 0 && topicWords.has(after[0]) && !(after.length > 1 && valueWords.has(after[1]))) continue;
        return kindOf(match[1]);
      }
      for (const match of words.matchAll(bareNames)) {
        const start = match.index + match[0].length - match[1].length;
        if (spans.some(([from, to]) => start >= from && start < to)) continue;
        const after = words.slice(start + match[1].length).trim().split(' ').filter(Boolean);
        const topic = after.length > 0 && topicWords.has(after[0]);
        if (match[1] === 'token' && !joined) {
          if (!topic && shaped) return 'secret';
          continue;
        }
        if (after.length === 0 || after.every(word => containerWords.has(word)) || after[0] === 'for' || (!topic && shaped)) return 'secret';
      }
    }
    return null;
  });
  const explicit = element => element?.hasAttribute?.('data-secret') || element?.hasAttribute?.('data-sensitive') || element?.hasAttribute?.('data-private');
  // A referenced name may wrap a widget whose text is its current private
  // value.  Read only the static wording of that label, never nested controls
  // or picker options. A display's label cut short by its bound fails closed;
  // a field's (a section it is labelled by) is read for the words it holds.
  const staticText = (node, { failClosed = true, buttons = false } = {}) => {
    let text = ''; let nodes = 0; let cut = false; const started = Date.now();
    const walk = (current, depth = 0) => {
      if (!current) return;
      if (depth > 12 || text.length >= 512 || nodes >= 512 || cut) { cut = true; return; }
      for (const child of current.childNodes ?? []) {
        if (text.length >= 512 || ++nodes > 512 || cut || (nodes % 32 === 0 && Date.now() - started > 8)) { cut = true; break; }
        if (child.nodeType === 3) {
          const room = 512 - text.length;
          const value = typeof child.substringData === 'function' ? child.substringData(0, room) : `${child.data ?? ''}`.slice(0, room);
          text += value;
          cut ||= (child.length ?? `${child.data ?? ''}`.length) > room;
        }
        else if (child.nodeType === 1) {
          const tag = child.localName?.toLowerCase();
          if (child.getAttribute?.('aria-hidden') === 'true'
            || ['input', 'textarea', 'select'].includes(tag) || (tag === 'button' && !buttons)
            || hasRole(child, 'combobox', 'listbox', 'option')) continue;
          walk(child, depth + 1);
        }
      }
    };
    walk(node);
    return cut && failClosed ? `${text}\nsecret` : text;
  };
  const labelledNames = (element, { failClosed = false } = {}) => {
    const root = element?.getRootNode?.();
    return `${element?.getAttribute?.('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)
      .map(id => staticText(root?.getElementById?.(id) ?? element?.ownerDocument?.getElementById?.(id), { failClosed }))
      .filter(Boolean);
  };
  // CARDSELECT0812 F1 (a reviewer, 8 Dec 2026): a box that NO word a person reads names (no label given, no aria-label, no
  // labelled-by text, no label element's text) is named by its placeholder, as describe names it; a box with a label keeps
  // it. Read from the box's own attribute, so it holds when the page builds the box again.
  const placeholderName = (element, label = '') => {
    if (`${label ?? ''}`.trim() !== '' || !['input', 'textarea'].includes(element?.localName?.toLowerCase())) return null;
    if (`${element.getAttribute?.('aria-label') ?? ''}`.trim() !== '' || labelledNames(element).length > 0
      || [...(element.labels ?? [])].slice(0, 8).some(node => `${staticText(node, { failClosed: false }) ?? ''}`.trim() !== '')) return null;
    const said = element.getAttribute?.('placeholder') ?? element.getAttribute?.('aria-placeholder') ?? element.getAttribute?.('data-placeholder');
    return typeof said === 'string' && said.trim() !== '' ? said : null;
  };
  const ownedListbox = element => {
    const listbox = hasRole(element, 'listbox') ? element : element?.closest?.('[role~="listbox"]');
    const id = listbox?.id;
    if (!id) return null;
    const controls = [...(document.querySelectorAll?.('[role~="combobox"][aria-controls]') ?? [])];
    if (controls.length > 256) return null;
    const owners = controls.filter(owner => {
      const ids = `${owner.getAttribute('aria-controls') ?? ''}`.split(/\s+/u).filter(Boolean);
      return ids.length === 1 && ids[0] === id;
    });
    return owners.length === 1 ? owners[0] : null;
  };
  // What a person types into: a box, an area, a select, an editor.
  const isControl = element => ['input', 'textarea', 'select'].includes(element?.localName?.toLowerCase())
    || hasRole(element, 'combobox', 'textbox', 'searchbox', 'spinbutton')
    || element?.isContentEditable === true;
  // A box that opens a list to pick from: a component library's
  // autocomplete="new-password" on it only stops the browser's own autofill
  // (measured, round 2b); it holds no password.
  const pickerOf = element => hasRole(element, 'combobox')
    || ['list', 'both'].includes(element?.getAttribute?.('aria-autocomplete'))
    || ['listbox', 'tree', 'grid', 'menu', 'dialog', 'true'].includes(`${element?.getAttribute?.('aria-haspopup') ?? ''}`.toLowerCase());
  // A card's or an account's own details, by their whole names: never a
  // word they share with other things ("Card title", "Swift version", a
  // library card, a customer's account number).
  // LINKTRAPS trap 4 (2 Dec 2026): a box that asks for the same thing again ("Confirm account number", "Re-enter card
  // number", "Account number (again)") is its twin's kind: the twin's value goes into it, so it is never a plain box.
  const twinOf = words => words.replace(/^(?:please )?(?:confirm|re enter|reenter|re type|retype|repeat|verify)(?: (?:your|the))? (?=\S)/u, '')
    .replace(/ (?:again|confirmation|confirm|repeat)$/u, '');
  const paymentKind = said => {
    const words = twinOf(said);
    if (/(?:^| )(?:cardholder(?: name)?|name on card|cvv2?|cvc2?|card (?:security|verification) (?:code|value))(?: |$)/u.test(words)
      || /^(?:(?:your|the|credit|debit|payment) )*card (?:number|no)(?: |$)/u.test(words) || /^(?:credit|debit) card(?: |$)/u.test(words)
      || words === 'security code') return 'payment-card';
    if (/(?:^| )(?:routing number|iban|sort code|bank account)(?: |$)/u.test(words) || /^(?:(?:your|the) )?(?:bank )?account number(?: |$)/u.test(words)
      || /(?:^| )swift (?:code|bic)(?: |$)|^swift$|(?:^| )bic(?: |$)/u.test(words)) return 'bank-account';
    return null;
  };
  const protectedField = bothWays((element, label = '') => {
    if (explicit(element)) return 'secret';
    if (`${element.type ?? ''}`.toLowerCase() === 'password') return 'password';
    if (!isControl(element)) return null;
    // EDGEFRAMES F4: a text box masked with CSS (-webkit-text-security) shows dots as a password box does; it is one for
    // every look (describe, read, find), whatever its type says.
    try {
      if (typeof Element !== 'undefined' && element instanceof Element && typeof getComputedStyle === 'function'
        && ['input', 'textarea'].includes(`${element.localName ?? ''}`.toLowerCase())) {
        const mask = `${getComputedStyle(element).getPropertyValue('-webkit-text-security') ?? ''}`.trim().toLowerCase();
        if (mask !== '' && mask !== 'none') return 'password';
      }
    } catch { /* no style to read: as before */ }
    const tokens = `${element.getAttribute?.('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u);
    // A sign-in's one-time code — a verification, confirmation, MFA or
    // two-factor code — is its own kind: masked when read, typed by the agent
    // that was given it (the owner's word, 12 Oct 2026). Never a password,
    // never a card's security code (one beside a card number stays the card's).
    const cardBeside = () => {
      const scope = element.closest?.('form, fieldset, section, dialog, [role="form"], [role="dialog"]');
      return scope != null && scope.querySelector?.('[autocomplete^="cc-"], [autocomplete*=" cc-"], input[name*="card" i], input[id*="card" i], input[name*="cvv" i], input[name*="cvc" i]') !== null;
    };
    const CODE_WORDS = /(?:^| )(?:(?:verification|verify|confirmation|confirm|authentication|auth|login|log in|sign ?in|one[ -]?time|2fa|mfa|two[ -]?factor|two[ -]?step|second[ -]?factor|sms|text(?:ed)?|email(?:ed)?|\d[ -]?digit|\d) code|code (?:sent|from|we (?:sent|texted|emailed))|(?:enter|type|input)(?: the| your)?(?: \d[ -]?digit)? code|otp|totp)(?: |$)/u;
    if (tokens.includes('one-time-code')) return 'one-time-code';
    if (tokens.includes('current-password') || (tokens.includes('new-password') && !pickerOf(element))) return 'password';
    if (tokens.some(token => token.startsWith('cc-'))) return 'payment-card';
    // Key material in the box itself is a key's, whatever its label says.
    if (/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/u.test(`${element.value ?? ''}`.slice(0, 4_096))) return 'private-key';
    // Its names, a tooltip never among them: an attribute (name, id, a
    // declared kind) and the words a person reads.
    const names = [[label, false], [element.getAttribute?.('aria-label'), false], [element.getAttribute?.('name'), true],
      [element.getAttribute?.('id'), true], [element.getAttribute?.('data-kind'), true], [element.getAttribute?.('data-field'), true],
      ...labelledNames(element).map(text => [text, false]),
      ...[...(element.labels ?? [])].slice(0, 8).map(node => [staticText(node, { failClosed: false }), false]),
      [placeholderName(element, label), false]];
    for (const [name, attribute] of names) {
      if (name === null || name === undefined || name === '') continue;
      const said = normalize(name);
      if (!attribute && (CODE_WORDS.test(said) || (/(?:^| )security code(?: |$)/u.test(said) && !cardBeside()))) return 'one-time-code';
      const kind = labelKind(name, { attribute });
      if (kind) return kind;
      const payment = paymentKind(said);
      if (payment) return payment;
    }
    return null;
  });
  const personalDirect = (element, label = '') => {
    const protectedKind = protectedField(element, label);
    if (protectedKind) return protectedKind;
    // FRICTION23 D9 (the routing seat's ruling of 5 Dec 2026): a box the broker wrote from an entry the agent may not read
    // (hidden by the person, or locked to its site) is an address's box whatever it is named, as one with an address
    // autofill name is: masked in every look. Marked at the write in APC's world of its document
    // (src/apc-broker-browser-port.mjs, maskBox); it stays marked while that box is in its document.
    const unread = globalThis[Symbol.for('apc.broker.unreadFilled')];
    if (unread instanceof WeakSet && element !== null && typeof element === 'object' && unread.has(element)) return 'personal-address';
    const tokens = `${element.getAttribute?.('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u);
    if (tokens.some(token => ['cc-name', 'cc-number', 'cc-exp', 'cc-exp-month', 'cc-exp-year', 'cc-csc'].includes(token))) return 'payment-card';
    if (tokens.some(token => ['street-address', 'address-line1', 'address-line2', 'address-line3', 'address-level1', 'address-level2',
      'postal-code', 'country', 'country-name'].includes(token))
      || tokens.some(token => ['billing', 'shipping'].includes(token))
        && tokens.some(token => ['name', 'given-name', 'family-name', 'organization', 'tel', 'email'].includes(token))) return 'personal-address';
    // (CARDBILLING0912: a trailing "(optional)", "(required)" or "*" is no part of a box's name, as in the broker's box reader.)
    const names = [label, element.getAttribute?.('aria-label'), element.getAttribute?.('name'), element.getAttribute?.('id'),
      ...labelledNames(element), ...[...(element.labels ?? [])].slice(0, 8).map(node => staticText(node, { failClosed: false })),
      placeholderName(element, label) ?? ''].map(name => normalize(`${name ?? ''}`.replace(/\s*(?:\(\s*(?:optional|required)\s*\)|\*+)\s*$/iu, '')));
    if (names.some(name => /^(?:(?:credit|debit) )?card number$|^(?:cardholder(?: name)?|name on card|cvv|cvc|security code|expiry month|expiry year)$/u.test(twinOf(name)))) return 'payment-card';
    if (names.some(name => /^(?:bank account number|account number|routing number|iban|swift)$/u.test(twinOf(name)))) return 'bank-account';
    if (names.some(name => /^(?:(?:billing|shipping) )?(?:street address|address line [123]|postal code|zip code)$/u.test(name))) return 'personal-address';
    // Contact controls are personal only inside an identifiable address block.
    // A newsletter email or ordinary Name box does not become a secret by itself.
    if (['input', 'select', 'textarea'].includes(element.localName?.toLowerCase())
      || hasRole(element, 'combobox')) {
      const scope = element.closest?.('fieldset,section,form');
      const context = normalize([scope?.id, scope?.getAttribute?.('name'), scope?.getAttribute?.('aria-label'),
        element.closest?.('fieldset')?.querySelector?.('legend')?.textContent, ...names, ...tokens].join(' '));
      const hasAddressContext = /(?:^| )(?:billing|shipping)(?: |$)/u.test(context)
        || [...(scope?.querySelectorAll?.('input,select,textarea') ?? [])].slice(0, 256).some(peer =>
          /(?:^|\s)(?:street-address|address-line1|postal-code)(?:\s|$)/u.test(peer.getAttribute('autocomplete') ?? '')
          || [...(peer.labels ?? [])].some(node => /^(?:street address|address line 1|postal code|zip code)$/u.test(normalize(node.textContent)))
          // (CARDBILLING0912: a peer no word names is named by its placeholder, as F1 names it: "Street Address" in an empty label.)
          || /^(?:street address|address line 1|postal code|zip code)$/u.test(normalize(placeholderName(peer) ?? '')));
      if (hasAddressContext && (tokens.some(token => ['name', 'organization', 'tel', 'email'].includes(token))
        || names.some(name => /^(?:(?:billing|shipping) )?(?:full name|name|company|organization|phone|telephone|email|e mail|city|town|locality|state|province|region|country|country name)$/u.test(name)))) return 'personal-address';
    }
    return null;
  };
  const personal = bothWays((element, label = '') => {
    const direct = personalDirect(element, label);
    if (direct !== null) return direct;
    // A listbox is private only when its id is explicitly named by one
    // standards-based combobox.  Nearby lists and arbitrary option prose do
    // not inherit a field's classification.
    const owner = ownedListbox(element);
    return owner === null ? null : personalDirect(owner);
  });
  // Some component libraries rewrite aria-label to include the selected value
  // ("Billing country: Canada").  For an already-private combobox, preserve
  // only a stable name from an explicit label or its autocomplete semantics.
  const privatePickerName = bothWays(element => {
    // Every private picker, a secret's (a key chooser) as well as an
    // address's, a card's or an account's: a value its label says is never
    // its name.
    if (!hasRole(element, 'combobox') || personalDirect(element) === null) return null;
    const aria = normalize(element.getAttribute?.('aria-label'));
    // Treat a private picker's accessible value label as value-bearing even
    // when its display name differs from the stored option code.
    const staticNames = [...labelledNames(element), ...[...(element.labels ?? [])].map(node => staticText(node, { failClosed: false }))]
      .map(value => `${value ?? ''}`.replace(/\s+/gu, ' ').trim()).filter(Boolean);
    if (staticNames.length > 0) return staticNames[0];
    const tokens = `${element.getAttribute?.('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u);
    const field = new Map([
      ['cc-name', 'Cardholder name'], ['cc-number', 'Card number'], ['cc-exp', 'Card expiry'],
      ['cc-exp-month', 'Expiry month'], ['cc-exp-year', 'Expiry year'], ['cc-csc', 'Security code'],
      ['street-address', 'Street address'], ['address-line1', 'Address line 1'], ['address-line2', 'Address line 2'],
      ['address-level1', 'State or province'], ['address-level2', 'City'], ['postal-code', 'Postal code'],
      ['country', 'Country'], ['country-name', 'Country'], ['name', 'Name'], ['organization', 'Organization'],
      ['tel', 'Phone'], ['email', 'Email'],
    ]);
    const name = tokens.map(token => field.get(token)).find(Boolean);
    if (!name) {
      const safeNames = new Set([...field.values()].map(normalize).concat(['state', 'province', 'city', 'country', 'phone', 'email']));
      return safeNames.has(aria) ? element.getAttribute('aria-label').trim() : 'Private choice';
    }
    const scope = tokens.includes('billing') ? 'Billing' : tokens.includes('shipping') ? 'Shipping' : '';
    return scope ? `${scope} ${name.charAt(0).toLowerCase()}${name.slice(1)}` : name;
  }, (parted, compared) => (parted === null ? compared : compared === null || compared === parted ? parted
    : [parted, compared].includes('Private choice') ? 'Private choice' : parted));
  // Each name the element goes by, one by one (an attribute, a label): a
  // secret's when one of them names a secret. A control's tooltip is no name.
  const metadataKind = (element, { shown = null, control = false } = {}) => {
    for (const name of ['aria-label', 'title', 'name', 'id', 'class', 'data-kind', 'data-field']) {
      if (control && name === 'title') continue;
      const value = element.getAttribute?.(name);
      if (value === null || value === undefined || value === '') continue;
      const attribute = name !== 'aria-label' && name !== 'title';
      // A class attribute is several names.
      for (const part of name === 'class' ? `${value}`.split(/\s+/u).slice(0, 32) : [value]) {
        const kind = labelKind(part, { attribute, shown });
        if (kind !== null) return kind;
      }
    }
    for (const id of `${element.getAttribute?.('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)) {
      const kind = labelKind(staticText(element.getRootNode?.()?.getElementById?.(id) ?? element.ownerDocument?.getElementById?.(id),
        { failClosed: !control }), { shown });
      if (kind !== null) return kind;
    }
    for (const label of [...(element.labels ?? [])].slice(0, 8)) {
      const kind = labelKind(staticText(label, { failClosed: !control }), { shown });
      if (kind !== null) return kind;
    }
    return null;
  };
  const candidate = element => explicit(element) || valueTags.has(element?.localName?.toLowerCase())
    || hasRole(element, 'combobox', 'listbox', 'option', 'gridcell', 'cell', 'rowheader') || element?.hasAttribute?.('aria-labelledby')
    || layoutCell(element) || (element?.nodeType === 1 && (enclosingCell(element) !== null || (bigRowCell(element) !== null && keyShaped(element))));
  // A column that describes the row's thing (a manual's "Description", its
  // "Default", its "Type"): never that thing's value.
  const topicHeader = text => /^(?:descriptions?|defaults?|default value|type|data type|notes?|comments?|remarks?|examples?|details|since|deprecated|usage|info|explanation|meaning|summary|purpose|effect|documentation)$/u
    .test(normalize(text));
  // A column of the rows' descriptions or names (a key's "Name", its
  // "Usage", when it "Expires"), or one that describes the row's thing.
  const describes = header => topicHeader(header)
    || /(?:^| )(?:name|label|description|usage|identifier|id|count|expiry|expires|expiration)(?: |$)/u.test(normalize(header));
  // A table cell's kind: its column's, else — under a column that names no
  // kind and describes nothing (a settings table's Value) — its row label's.
  // A label's own words (a key named "prod id") never unmake its column's
  // kind, and a column of descriptions or names stays readable. A bare
  // token (a coin table's Token column) names a secret only over a value
  // that reads as a credential.
  const tokenShaped = text => {
    const value = `${text ?? ''}`.trim();
    return value.length >= 20 && value.length <= 4_096 && !/[\s/]/u.test(value) && /\p{L}/u.test(value) && /\d/u.test(value);
  };
  const singular = name => asRead(name).replace(/(password|passwd|passphrase|passcode|key|token|secret)s(?![\p{L}\p{N}])/giu, '$1');
  const headerKind = (name, shown = null) => {
    const said = singular(name);
    if (/^(?:key|token)$/u.test(normalize(said))) return shown !== null && tokenShaped(shown) ? 'secret' : null;
    return labelKind(said, { shown });
  };
  const columnKind = (header, rowLabel, shown = null) => headerKind(header, shown)
    ?? (describes(header) ? null : headerKind(rowLabel, shown));
  const GRID_ROLES = '[role~="grid"], [role~="treegrid"], [role~="table"]';
  const GRID_CELLS = '[role~="gridcell"], [role~="cell"], [role~="rowheader"]';
  // A settings table's label column: its header names the rows (a setting, a
  // field, a name, a label, an item, a type), or is wholly a key's, a
  // variable's, a property's, an option's or a parameter's — "API Key" names
  // a secret's column, never its rows.
  const LABEL_HEADER = /(?:^|\s)(?:setting|field|name|label|item|type)(?:\s|$)/iu;
  const labelHeader = text => LABEL_HEADER.test(asRead(text)) || /^(?:key|variable|property|option|parameter)s?$/u.test(normalize(text));
  // A native table's cells on one grid, as a person reads the table: a cell
  // spanning rows is its column's cell in each row it covers, one spanning
  // columns each column's — never past its row group (a head's span stops at
  // the body). The one alignment extraction and masking both read: a span
  // never shifts a secret out of its column. `rowsOf` gives each row's cells
  // by column, `cellAt` each cell's first row and column and its spans.
  // Bounded: 2,000 rows, 256 columns (`complete: false` past either).
  const placeRows = (rows, limit = 2_000) => {
    const rowsOf = new Map();
    const cellAt = new Map();
    let width = 0;
    let complete = (rows?.length ?? 0) <= limit;
    let group;
    let taken = [];
    let at = 0;
    let size = 0;
    for (let index = 0; index < Math.min(rows?.length ?? 0, limit); index += 1) {
      const row = rows[index];
      if (!row) continue;
      if (row.parentElement !== group) {
        group = row.parentElement;
        taken = [];
        at = 0;
        size = group && group.tagName !== 'TABLE' && group.rows ? group.rows.length : rows.length;
      }
      const cells = (taken[at] ??= []);
      const own = row.cells ?? [];
      if ((own.length ?? 0) > 256) complete = false;
      let column = 0;
      for (let place = 0; place < Math.min(own.length ?? 0, 256); place += 1) {
        const cell = own[place];
        while (cells[column]) column += 1;
        if (column >= 256) { complete = false; break; }
        const across = Math.max(1, Math.min(Number(cell.colSpan) || 1, 256 - column));
        const span = Number(cell.rowSpan);
        const down = Math.max(1, Math.min(span === 0 ? size - at : span || 1, size - at, limit));
        cellAt.set(cell, { row, column, across, down });
        for (let below = 0; below < down; below += 1) {
          const line = (taken[at + below] ??= []);
          for (let step = 0; step < across; step += 1) line[column + step] ??= cell;
        }
        column += across;
      }
      width = Math.max(width, cells.length);
      rowsOf.set(row, cells);
      at += 1;
    }
    return { rowsOf, cellAt, width, complete };
  };
  const tableGrids = new WeakMap();
  const tableGridOf = table => {
    if (!table || typeof table !== 'object') return { rowsOf: new Map(), cellAt: new Map(), width: 0, complete: true };
    if (!tableGrids.has(table)) tableGrids.set(table, placeRows(table.rows ?? []));
    return tableGrids.get(table);
  };
  // A table's header row — its head's last row, else its first row of header
  // cells among its first 400 — with its cells by column (placed with the
  // head's own rows, so a name spanning rows or columns names each column).
  const headerCells = new WeakMap();
  const headerCellsOf = table => {
    if (!table || typeof table !== 'object') return null;
    if (headerCells.has(table)) return headerCells.get(table);
    const head = table.tHead?.rows ?? null;
    let row = head?.[head.length - 1] ?? null;
    let rows = row ? [...head].slice(0, 16) : [];
    if (!row) {
      const all = table.rows ?? [];
      for (let at = 0; at < Math.min(all.length ?? 0, 400) && !row; at += 1) {
        const cells = all[at]?.cells ?? [];
        if (cells.length > 0 && [...cells].every(cell => cell.tagName === 'TH')) { row = all[at]; rows = [row]; }
      }
    }
    const found = row ? { row, cells: placeRows(rows).rowsOf.get(row) ?? [...(row.cells ?? [])] } : null;
    headerCells.set(table, found);
    return found;
  };
  // A table whose own header names few of its columns may have its header
  // drawn apart, in another table laid over or just above it (a frozen or
  // cloned header, a body that scrolls under a fixed head): that table's
  // header names its columns when it has one cell over each of them — as many
  // columns, each over one's middle, the two tables' edges within a few
  // pixels — and begins at its first row or above it, within 150 pixels.
  // Read once per table per read; bounded: 40 other tables, a header of 16
  // rows.
  const borrowedHeads = new WeakMap();
  const borrowedHead = table => {
    if (!table || typeof table !== 'object' || typeof table.getBoundingClientRect !== 'function') return null;
    if (borrowedHeads.has(table)) return borrowedHeads.get(table);
    borrowedHeads.set(table, null);
    const grid = tableGridOf(table);
    const rows = table.rows ?? [];
    let columns = null;
    // Its columns, by a row of its body whose every column is a cell of its own.
    for (let at = 0; at < Math.min(rows.length ?? 0, 40) && columns === null; at += 1) {
      const cells = grid.rowsOf.get(rows[at]) ?? [];
      if (rows[at]?.parentElement?.tagName === 'THEAD' || cells.length === 0 || cells.length !== grid.width
        || cells.every(cell => cell?.tagName === 'TH') || cells.some(cell => !cell || grid.cellAt.get(cell)?.across !== 1)) continue;
      const boxes = cells.map(cell => cell.getBoundingClientRect());
      if (boxes.every(box => box.width > 0 && box.height > 0)) columns = boxes;
    }
    if (columns === null) return null;
    const top = Math.min(...columns.map(box => box.top));
    const slack = 4;
    const others = [...(table.getRootNode?.()?.querySelectorAll?.('table') ?? [])].slice(0, 41);
    for (const other of others) {
      if (other === table || other.contains?.(table) || table.contains?.(other)) continue;
      const header = headerCellsOf(other);
      if (!header || header.cells.length !== columns.length || header.cells.some(cell => !cell)) continue;
      const boxes = header.cells.map(cell => cell.getBoundingClientRect());
      const over = boxes.every((box, at) => {
        const middle = (columns[at].left + columns[at].right) / 2;
        return box.width > 0 && box.height > 0 && box.left - slack <= middle && middle <= box.right + slack;
      }) && Math.abs(boxes[0].left - columns[0].left) <= slack && Math.abs(boxes.at(-1).right - columns.at(-1).right) <= slack;
      // It begins at the first row or above it, near (it may lie over the
      // table's own empty head, and over its first row).
      const begins = Math.min(...boxes.map(box => box.top));
      const near = begins <= top + slack && top - begins <= 150;
      if (!over || !near) continue;
      const names = header.cells.map(cell => staticText(cell, { buttons: true }).replace(/\s+/gu, ' ').trim());
      if (!names.some(Boolean)) continue;
      const found = { names, row: header.row };
      borrowedHeads.set(table, found);
      return found;
    }
    return null;
  };
  // A native table's header, read once per table per read among its first
  // 400 rows (a table of a hundred thousand rows is never walked per cell):
  // each column's name, from its head's last row, else its first row of
  // header cells — by the table's grid, so a name over two columns names
  // both — or, for the columns it leaves unnamed when they are half or more,
  // a header drawn apart over it; and its label columns. A header's words
  // include a sort button's; a filter's box and a picker's choice are no
  // part of them.
  const tableHeadRows = twin();
  const tableHeads = table => {
    if (!table || typeof table !== 'object') return { names: [], labels: [] };
    if (!tableHeadRows.has(table)) {
      tableHeadRows.set(table, { names: [], labels: [] });
      const grid = tableGridOf(table);
      const last = table.tHead?.rows?.[table.tHead.rows.length - 1] ?? null;
      const rows = table.rows ?? [];
      let first = null;
      for (let at = 0; first === null && at < Math.min(rows.length ?? 0, 400); at += 1) {
        const cells = rows[at]?.cells ?? [];
        if (cells.length > 0 && [...cells].every(cell => cell.tagName === 'TH')) first = rows[at];
      }
      const lastCells = last ? grid.rowsOf.get(last) ?? [...(last.cells ?? [])] : [];
      const firstCells = first ? grid.rowsOf.get(first) ?? [...(first.cells ?? [])] : [];
      let width = Math.min(256, Math.max(lastCells.length, firstCells.length));
      let names = Array.from({ length: width }, (_, at) => {
        const cell = lastCells[at] ?? firstCells[at];
        return cell ? staticText(cell, { buttons: true }) : '';
      });
      if (names.filter(name => !`${name}`.trim()).length * 2 >= Math.max(width, 1)) {
        const borrowed = borrowedHead(table);
        if (borrowed) {
          width = Math.min(256, Math.max(width, borrowed.names.length));
          names = Array.from({ length: width }, (_, at) => (`${names[at] ?? ''}`.trim() ? names[at] : borrowed.names[at] ?? ''));
        }
      }
      const labels = [];
      for (let at = 0; at < width; at += 1) if (labelHeader(names[at])) labels.push(at);
      tableHeadRows.set(table, { names, labels });
    }
    return tableHeadRows.get(table);
  };
  // What a canvas holds for assistive technology (a data grid drawn on a
  // canvas keeps its table there): no box of its own, yet shown when its
  // canvas is and nothing on the way to it is hidden (the hidden attribute,
  // aria-hidden, display none, visibility hidden). Bounded: 32 holders.
  const canvasFallback = element => {
    const canvas = element?.parentElement?.closest?.('canvas');
    if (!canvas || !(canvas.getClientRects?.().length > 0)
      || (typeof canvas.checkVisibility === 'function' && !canvas.checkVisibility({ visibilityProperty: true }))) return false;
    for (let at = element, depth = 0; at && at !== canvas; at = at.parentElement, depth += 1) {
      if (depth > 32 || at.hidden === true || at.hasAttribute?.('hidden') || at.getAttribute?.('aria-hidden') === 'true') return false;
      const style = at.ownerDocument?.defaultView?.getComputedStyle?.(at);
      if (style && (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse')) return false;
    }
    return true;
  };
  // A semantic grid (grid, treegrid or table roles), read once per grid per
  // read by roles and indices — never classes: the one alignment the masking
  // and extraction share. Its columns are named by every header row that
  // names them (a group heading over each column it spans; a filter's own
  // words — its box, its label — are no part of a name). A row of the
  // header's own container (a filter row under the names, when the grid's
  // other rows are elsewhere) is the header's, never data. A data row's
  // cells take their columns from aria-colindex, else their place among the
  // row's shown cells; parts of one row pinned apart are joined by
  // aria-rowindex. A row whose cells cannot be placed one to a column is
  // said (`aligned: false`). Bounded: 60,000 grid elements, 256 header
  // cells, 64 columns, 2,000 rows (`complete: false` past any).
  const grids = twin();
  const gridOf = root => {
    if (grids.has(root)) return grids.get(root);
    // Asked again while it is being read (a cell inside a header's words):
    // an empty grid, never a second reading.
    grids.set(root, { columns: [], rows: [], cellAt: new Map(), complete: false, header: null, totalRows: null,
      credential: null, labelColumn: -1 });
    const shown = element => (element.getClientRects?.().length > 0
      && (typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true })))
      || canvasFallback(element);
    const own = element => element.closest?.(GRID_ROLES) === root && !element.closest?.('[aria-hidden="true"]') && shown(element);
    // A role attribute is a token list ("columnheader button", "row presentation").
    const isRole = (element, role) => `${element.getAttribute?.('role') ?? ''}`.split(/\s+/u).includes(role);
    const indexOf = element => {
      const n = Number(element.getAttribute?.('aria-colindex'));
      return Number.isSafeInteger(n) && n > 0 && n <= 64 ? n - 1 : null;
    };
    const spanOf = element => {
      const n = Number(element.getAttribute?.('aria-colspan'));
      return Number.isSafeInteger(n) && n > 1 ? Math.min(n, 64) : 1;
    };
    let complete = true;
    const found = [...(root.querySelectorAll?.(`[role~="row"], [role~="columnheader"], ${GRID_CELLS}`) ?? [])];
    if (found.length > 60_000) complete = false;
    const all = found.slice(0, 60_000).filter(own);
    const headers = all.filter(element => isRole(element, 'columnheader'));
    if (headers.length > 256) complete = false;
    const headerRows = [];
    const headersOf = new Map();
    for (const header of headers.slice(0, 256)) {
      const row = header.closest('[role~="row"]') ?? header.parentElement;
      if (!headersOf.has(row)) { headersOf.set(row, []); headerRows.push(row); }
      headersOf.get(row).push(header);
    }
    const FIELD = 'input, select, textarea, label, [role="combobox"], [role="searchbox"], [role="textbox"], [role="listbox"]';
    const nameOf = header => {
      let text = redact(header);
      for (const field of header.querySelectorAll?.(FIELD) ?? []) {
        const said = `${field.innerText ?? field.textContent ?? ''}`.trim();
        if (said) text = text.replace(said, ' ');
      }
      return text.replace(/\s+/gu, ' ').trim().slice(0, 120);
    };
    const names = [];
    let width = 0;
    for (const row of headerRows) {
      let at = 0;
      for (const header of headersOf.get(row)) {
        const start = header.hasAttribute('aria-colindex') ? indexOf(header) : at;
        if (start === null) { complete = false; continue; }
        const span = spanOf(header);
        const name = nameOf(header);
        for (let step = 0; step < span && start + step < 64; step += 1) {
          const said = (names[start + step] ??= []);
          if (name && !said.includes(name)) said.push(name);
        }
        at = start + span;
        width = Math.max(width, Math.min(64, at));
      }
    }
    const rows = all.filter(element => isRole(element, 'row'));
    const cellsOf = new Map();
    for (const cell of all) {
      if (!cell.matches?.(GRID_CELLS)) continue;
      const row = cell.closest('[role~="row"]');
      if (!row) continue;
      if (!cellsOf.has(row)) cellsOf.set(row, []);
      cellsOf.get(row).push(cell);
    }
    const headerSet = new Set(headerRows);
    const areas = [];
    for (const row of headerRows) {
      const holder = row?.parentElement;
      if (!holder || holder === root || areas.includes(holder)) continue;
      if (rows.some(other => !headerSet.has(other) && cellsOf.has(other) && !holder.contains(other))) areas.push(holder);
    }
    const inHeader = row => headerSet.has(row) || areas.some(area => area.contains(row));
    const dataRows = rows.filter(row => cellsOf.has(row) && !inHeader(row));
    if (dataRows.length > 2_000) complete = false;
    const members = [];
    const byIndex = new Map();
    const cellAt = new Map();
    for (const row of dataRows.slice(0, 2_000)) {
      const cells = cellsOf.get(row);
      if (cells.length > 64) complete = false;
      const n = Number(row.getAttribute('aria-rowindex'));
      const indexed = Number.isSafeInteger(n) && n > 0;
      let member = indexed ? byIndex.get(n) : undefined;
      const first = member === undefined;
      if (first) {
        member = { element: row, cells: [], aligned: true, index: indexed ? n : 0 };
        members.push(member);
        if (indexed) byIndex.set(n, member);
      }
      let at = 0;
      let implicit = false;
      let spans = 0;
      for (const cell of cells.slice(0, 64)) {
        const explicitAt = cell.hasAttribute('aria-colindex');
        const start = explicitAt ? indexOf(cell) : at;
        if (start === null) { complete = false; member.aligned = false; continue; }
        implicit ||= !explicitAt;
        const span = spanOf(cell);
        spans += span;
        if (!member.cells[start]) member.cells[start] = cell;
        cellAt.set(cell, { row: member, column: start });
        at = start + span;
      }
      // Cells placed only by counting fill the columns exactly, in one part.
      if (implicit && (!first || spans !== width)) member.aligned = false;
    }
    members.sort((a, b) => a.index - b.index);
    const full = Math.min(64, Math.max(width, ...members.map(member => member.cells.length)));
    for (const member of members) {
      member.cells.length = full;
      if (Array.from(member.cells).some(cell => !cell)) complete = false;
    }
    const columns = Array.from({ length: full }, (_, at) => (names[at] ?? []).join(' ').slice(0, 120));
    if (Array.from({ length: width }, (_, at) => names[at]).some(said => said === undefined)) complete = false;
    const declaredColumns = Number(root.getAttribute?.('aria-colcount'));
    if (Number.isSafeInteger(declaredColumns) && declaredColumns > full) complete = false;
    const headerKeys = new Set([...headerRows, ...rows.filter(inHeader)].map(row => row?.getAttribute?.('aria-rowindex') || row));
    const declared = Number(root.getAttribute?.('aria-rowcount'));
    const layout = {
      columns, rows: members, cellAt, complete, header: headerRows[0] ?? null,
      totalRows: Number.isSafeInteger(declared) && declared > 0 ? Math.max(0, declared - headerKeys.size) : null,
      credential: columns.map(name => headerKind(name)).find(Boolean) ?? null,
      labelColumn: columns.findIndex(name => labelHeader(name)),
    };
    grids.set(root, layout);
    return layout;
  };
  // A term a manual sets as code: all its words are in code, var, kbd or
  // samp (brackets and stops aside).
  const codeTerm = node => {
    const all = normalize(staticText(node, { failClosed: false }));
    if (!all) return false;
    const coded = [...(node.querySelectorAll?.('code, var, kbd, samp, tt') ?? [])].slice(0, 16)
      .map(part => normalize(part.textContent)).join(' ').trim();
    return coded.length > 0 && normalize(coded) === all;
  };
  // Prose: a dozen words and more with a sentence's stops.
  const prose = text => (`${text ?? ''}`.match(/\p{L}{2,}/gu) ?? []).length >= 12 && /\p{L}[.;:,!?]\s+\p{L}/u.test(`${text ?? ''}`);
  // Its first 512 characters of textContent (every text node under it, in
  // tree order), read only that far: a page's whole article or results list
  // is never built into one string to keep its start (READTIME, 14 Nov 2026).
  const shownOf = element => {
    const doc = element?.ownerDocument;
    if (element?.nodeType !== 1 || typeof doc?.createTreeWalker !== 'function' || typeof NodeFilter === 'undefined') {
      const text = `${element?.textContent ?? ''}`;
      return text.length > 512 ? text.slice(0, 512) : text;
    }
    const walker = doc.createTreeWalker(element, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_CDATA_SECTION);
    let text = '';
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      text += node.data;
      if (text.length > 512) return text.slice(0, 512);
    }
    return text;
  };
  const longToken = text => /^\S{16,}$/u.test(`${text ?? ''}`.trim()) && /\p{L}/u.test(`${text}`) && /\d/u.test(`${text}`);
  const textOfCell = cell => (cell ? `${staticText(cell, { buttons: true }) ?? ''}`.replace(/\s+/gu, ' ').trim() : '');
  const readsAsLabel = cell => {
    if (!cell || cell.querySelector?.('input, textarea, select')) return false;
    const text = textOfCell(cell);
    return text.length > 0 && text.length <= 60 && /\p{L}/u.test(text) && !longToken(text) && !credentialShaped(text);
  };
  const PRESS_TYPES = ['button', 'submit', 'reset', 'image'];
  const typeOf = element => `${element?.getAttribute?.('type') ?? element?.type ?? ''}`.toLowerCase();
  const tokenNamed = element => { const said = `${element?.localName === 'input' ? element.value ?? '' : element?.textContent ?? ''}`.trim();
    return said.length > 0 && (credentialShaped(said) || longToken(said)); };
  const isAction = element => (element?.localName === 'button' || hasRole(element, 'button')
    || (element?.localName === 'input' && PRESS_TYPES.includes(typeOf(element)))) && !tokenNamed(element);
  const isBox = element => ['textarea', 'select'].includes(element?.localName)
    || (element?.localName === 'input' && !PRESS_TYPES.includes(typeOf(element)) && typeOf(element) !== 'hidden');
  const holdsAction = node => [...(node?.querySelectorAll?.('button, input, [role~="button"]') ?? [])].some(isAction);
  const holdsBox = node => isBox(node) || [...(node?.querySelectorAll?.('input, textarea, select') ?? [])].some(isBox);
  const actionOnly = cell => {
    if (!cell) return false;
    if (holdsBox(cell)) return false;
    const actions = [...(cell.querySelectorAll?.('button, a[href], [role~="button"], [role~="link"]') ?? [])];
    if (cell.matches?.('button, a[href], [role~="button"], [role~="link"]')) actions.push(cell);
    if (actions.some(one => one.matches?.('a[href], [role~="link"]') && !readsAsLabel(one))) return false;
    if (actions.some(tokenNamed)) return false; // (R2-C: a button named by a token is a value)
    return actions.length > 0 && actions.map(one => textOfCell(one)).join(' ').trim() === textOfCell(cell);
  };
  const nameKind = (name, shown) => headerKind(name, shown);
  const boxOf = element => element?.getBoundingClientRect?.() ?? null;
  const overlap = (one, two) => (one && two ? Math.max(0, Math.min(one.right, two.right) - Math.max(one.left, two.left)) : 0);
  const shownBox = element => (element?.getClientRects?.().length ?? 0) > 0;
  const displays = new WeakMap();
  const displayOf = element => {
    if (!element || typeof element !== 'object') return '';
    if (!displays.has(element)) displays.set(element, element.ownerDocument?.defaultView?.getComputedStyle?.(element)?.display ?? '');
    return displays.get(element);
  };
  const layoutParent = element => {
    let parent = element?.parentElement;
    for (let depth = 0; parent && depth < 3 && displayOf(parent) === 'contents'; depth += 1) parent = parent.parentElement;
    if (!parent) return null;
    const display = displayOf(parent);
    return /grid/u.test(display) ? { kind: 'grid', parent } : /flex/u.test(display) ? { kind: 'line', parent } : null;
  };
  const boxedChildren = parent => {
    const out = [];
    const walk = (node, depth) => { for (const child of [...(node.children ?? [])].slice(0, 2_000)) {
      if (depth < 3 && displayOf(child) === 'contents') walk(child, depth + 1); else out.push(child);
    } };
    walk(parent, 0);
    return out;
  };
  const linesOfGrid = new WeakMap();
  const gridLines = parent => {
    if (!linesOfGrid.has(parent)) {
      const lines = [];
      for (const child of boxedChildren(parent).slice(0, 2_000)) {
        if (!shownBox(child)) continue;
        const top = Math.round(boxOf(child).top);
        const line = lines.find(one => Math.abs(one.top - top) <= 2);
        if (line) line.cells.push(child); else lines.push({ top, cells: [child] });
      }
      lines.sort((one, two) => one.top - two.top);
      for (const line of lines) line.cells.sort((one, two) => boxOf(one).left - boxOf(two).left);
      linesOfGrid.set(parent, lines.map(line => line.cells));
    }
    return linesOfGrid.get(parent);
  };
  const roleCells = row => [...(row?.children ?? [])].filter(cell => hasRole(cell, 'cell', 'gridcell', 'rowheader', 'columnheader') || cell.localName === 'td' || cell.localName === 'th');
  const blockLines = new WeakMap();
  const cachedLines = (container, read) => {
    if (!container || typeof container !== 'object') return read();
    if (!blockLines.has(container)) blockLines.set(container, read());
    return blockLines.get(container);
  };
  const blockHeaders = twin();
  const blockOf = cell => {
    if (cell.localName !== 'td' && cell.localName !== 'th' && cell.parentElement?.closest?.(GRID_ROLES)) return null;
    if (cell.localName === 'td' || cell.localName === 'th') {
      const table = cell.closest?.('table');
      const grid = tableGridOf(table);
      const lines = cachedLines(table, () => [...(table?.rows ?? [])].slice(0, 400).map(row => grid.rowsOf.get(row) ?? [...(row.cells ?? [])]));
      const own = grid.cellAt.get(cell)?.row ?? cell.closest?.('tr');
      return { lines, line: grid.rowsOf.get(own) ?? [...(own?.cells ?? [])], byIndex: true };
    }
    const row = cell.closest?.('[role~="row"]');
    if (row && !row.closest?.(GRID_ROLES)) {
      const parent = row.parentElement;
      const lines = cachedLines(parent, () => [...(parent?.children ?? [])].filter(one => hasRole(one, 'row')).slice(0, 400).map(roleCells));
      return { lines, line: roleCells(row), byIndex: false };
    }
    const placed = layoutParent(cell);
    if (placed?.kind === 'grid') {
      const lines = gridLines(placed.parent);
      return { lines, line: lines.find(line => line.includes(cell)) ?? [cell], byIndex: false, container: placed.parent };
    }
    if (placed?.kind === 'line') {
      const container = placed.parent.parentElement;
      const lines = cachedLines(container, () => {
        const siblings = [...(container?.children ?? [])].filter(one => one.childElementCount > 0).slice(0, 400);
        const before = container?.previousElementSibling;
        return (before && before.childElementCount > 1 && [...before.children].every(readsAsLabel) ? [before, ...siblings] : siblings)
          .map(one => [...one.children]);
      });
      return { lines, line: [...placed.parent.children], byIndex: false, container };
    }
    return null;
  };
  const outsideHeads = new WeakMap();
  const outsideHead = (container, line) => {
    if (!container || typeof container !== 'object') return null;
    if (outsideHeads.has(container)) return outsideHeads.get(container);
    outsideHeads.set(container, null);
    const top = Math.min(...line.map(one => boxOf(one)?.top ?? Infinity));
    if (!Number.isFinite(top)) return null;
    let best = null, gap = Infinity;
    for (let level = container, depth = 0; level && depth < 4 && level.localName !== 'body'; level = level.parentElement, depth += 1) {
      for (let before = level.previousElementSibling, count = 0; before && count < 3; before = before.previousElementSibling, count += 1) {
        for (const one of [before, ...[...(before.querySelectorAll?.('*') ?? [])].slice(0, 200)]) {
          const cells = boxedChildren(one);
          if (cells.length < 2 || cells.length > 64 || !cells.every(cell => readsAsLabel(cell) || actionOnly(cell))) continue;
          const box = boxOf(one);
          if (!box || box.bottom > top + 2 || top - box.bottom >= gap) continue;
          if (!cells.some(cell => line.some(own => overlap(boxOf(cell), boxOf(own)) > 0))) continue;
          best = cells; gap = top - box.bottom;
        }
      }
    }
    outsideHeads.set(container, best);
    return best;
  };
  const namedCellKinds = twin();
  const bigRowKinds = twin();
  const namedCellKind = (cell, shown) => {
    if (namedCellKinds.has(cell)) return namedCellKinds.get(cell);
    namedCellKinds.set(cell, null);
    const block = blockOf(cell);
    if (!block || !block.line.includes(cell)) return null;
    let kind = null;
    const own = textOfCell(cell);
    const value = shown ?? own;
    const at = block.line.indexOf(cell);
    if (actionOnly(cell)) { namedCellKinds.set(cell, null); return null; } // an action control is never a value
    let column = null;
    const table = block.byIndex ? cell.closest?.('table') : null;
    const heads = table ? tableHeads(table) : null;
    if (heads && heads.names.some(name => `${name ?? ''}`.trim())) {
      const place = tableGridOf(table).cellAt.get(cell);
      column = `${heads.names[place ? place.column : at] ?? ''}`;
    } else {
      if (!blockHeaders.has(block.lines)) blockHeaders.set(block.lines, block.lines.slice(0, 3)
        .find(line => line.length > 1 && line.every(one => !one || readsAsLabel(one) || actionOnly(one))) ?? null);
      const header = blockHeaders.get(block.lines);
      const first = block.lines[0];
      const readDown = first && first.length > 1 && nameKind(textOfCell(first[0]), textOfCell(first[1])) !== null;
      const lineHeader = header && header !== block.line && !(header === first && readDown) ? header
        : !header && !block.byIndex && !block.line.every(one => !one || readsAsLabel(one)) ? outsideHead(block.container, block.line) : null;
      if (lineHeader) {
        const header = lineHeader;
        let named = null;
        if (block.byIndex) named = header[at] ?? null;
        else {
          const box = boxOf(cell);
          let best = 0;
          for (const one of header) { const width = overlap(boxOf(one), box); if (width > best) { best = width; named = one; } }
        }
        if (named && named !== cell) column = textOfCell(named);
      }
    }
    if (column !== null && describes(column)) { namedCellKinds.set(cell, null); return null; }
    const columnOf = one => {
      if (!heads || !heads.names.some(name => `${name ?? ''}`.trim())) return '';
      const place = tableGridOf(table).cellAt.get(one);
      return `${heads.names[place ? place.column : block.line.indexOf(one)] ?? ''}`;
    };
    const valueOfSecret = one => one.localName !== 'th' && !!columnOf(one) && nameKind(columnOf(one), textOfCell(one)) !== null;
    const labelAt = block.line.findIndex(one => one && (one.localName === 'th' || hasRole(one, 'rowheader') || readsAsLabel(one)) && !valueOfSecret(one));
    const big = !block.byIndex && !hasRole(cell, 'cell', 'gridcell') && !cellish(cell);
    if (labelAt >= 0 && labelAt < at && !block.line.slice(labelAt + 1, at).some(actionOnly) && block.line[labelAt] !== cell) {
      const named = nameKind(textOfCell(block.line[labelAt]), value);
      if (!big) kind = named; else if (named !== null) bigRowKinds.set(cell, named);
    }
    if (kind === null && column) kind = nameKind(column, value);
    namedCellKinds.set(cell, kind);
    return kind;
  };
  const SECRET_WORDS = /pass(?:word|wd|phrase|code)|secret|token|credential|bearer|api ?key|(?:^|[^a-z])keys?(?![a-z])/iu;
  const marksSay = text => {
    let read = 0;
    for (const found of text.matchAll(/\p{Cf}+/gu)) {
      if (++read > 256) return true;
      const after = found.index + found[0].length;
      if (SECRET_WORDS.test(comparedForm(`${text.slice(Math.max(0, found.index - 256), found.index).replace(/\p{Cf}+/gu, '').slice(-24)}${
        text.slice(after, after + 256).replace(/\p{Cf}+/gu, '').slice(0, 24)}`))) return true;
    }
    return false;
  };
  const saysSecret = text => {
    const parted = SECRET_WORDS.test(partedForm(text));
    return [parted, parted || marksSay(text)];
  };
  const rootWords = new WeakMap();
  const wordsOf = root => {
    if (!root || typeof root !== 'object') return true;
    if (!rootWords.has(root)) {
      const holder = root.nodeType === 9 ? root.body : root;
      rootWords.set(root, holder ? saysSecret(`${holder.textContent ?? ''}`.slice(0, 2_000_000)) : [true, true]);
    }
    const said = rootWords.get(root);
    if (way === 0 && said[0] !== said[1]) met = true;
    return said[way];
  };
  const mayHoldSecrets = bothWays(element => {
    const root = element?.getRootNode?.();
    if (!root || typeof root !== 'object') return true;
    return wordsOf(root) || (root !== element.ownerDocument && wordsOf(element.ownerDocument));
  }, (parted, compared) => parted || compared);
  const NOT_IN_CELL = /^(?:h[1-6]|form|ul|ol|dl|table|section|article|nav|header|footer|main|aside|dialog|p|fieldset)$/u;
  const cellish = element => {
    if ((element.childElementCount ?? 0) > 12 || `${element.textContent ?? ''}`.length > 400) return false;
    let count = 0;
    const walk = node => { for (const child of node.children ?? []) { if (++count > 24 || NOT_IN_CELL.test(child.localName ?? '') || !walk(child)) return false; } return true; };
    return walk(element);
  };
  const containerSecret = new WeakMap();
  const containerOf = element => { const placed = layoutParent(element); return !placed ? null : placed.kind === 'grid' ? placed.parent : placed.parent.parentElement ?? placed.parent; };
  const namesSecret = container => {
    if (!container || typeof container !== 'object') return false;
    if (!containerSecret.has(container)) {
      let text = `${container.textContent ?? ''}`.slice(0, 20_000);
      for (let level = container, depth = 0; level && depth < 4 && level.localName !== 'body'; level = level.parentElement, depth += 1) {
        for (let before = level.previousElementSibling, count = 0; before && count < 3; before = before.previousElementSibling, count += 1) text += ` ${`${before.textContent ?? ''}`.slice(0, 2_000)}`;
      }
      containerSecret.set(container, saysSecret(text));
    }
    const said = containerSecret.get(container);
    if (way === 0 && said[0] !== said[1]) met = true;
    return said[way];
  };
  const layoutCells = twin();
  const layoutCell = element => {
    if (!element || !['div', 'span'].includes(element.localName)) return false;
    if (!layoutCells.has(element)) layoutCells.set(element, mayHoldSecrets(element) && layoutParent(element) !== null && namesSecret(containerOf(element)));
    return layoutCells.get(element);
  };
  const cellKinds = twin();
  const cellLike = element => element?.localName === 'td' || hasRole(element, 'cell', 'gridcell') || layoutCell(element);
  const kindOfCell = cell => {
    if (!cellKinds.has(cell)) { cellKinds.set(cell, null); classify(cell); }
    return cellKinds.get(cell) ?? null;
  };
  const enclosingCell = element => {
    if (!element?.parentElement || !mayHoldSecrets(element)) return null;
    for (let at = element.parentElement, depth = 0; at && depth < 6 && at.localName !== 'body'; at = at.parentElement, depth += 1) {
      if (cellLike(at) && kindOfCell(at) !== null) return at;
    }
    return null;
  };
  const bigRowCell = element => {
    if (!element?.parentElement || !mayHoldSecrets(element)) return null;
    for (let at = element.parentElement, depth = 0; at && depth < 6 && at.localName !== 'body'; at = at.parentElement, depth += 1) {
      if (cellLike(at)) { kindOfCell(at); if (bigRowKinds.has(at)) return { cell: at, kind: bigRowKinds.get(at) }; }
    }
    return null;
  };
  const keyShaped = element => {
    if (tokenNamed(element)) return true;
    const said = `${isBox(element) ? element.value ?? '' : textOfCell(element)}`.trim();
    return said.length > 0 && !/\s/u.test(said) && (credentialShaped(said) || longToken(said));
  };
  const cellPieces = new WeakMap();
  const piecesOf = cell => {
    if (!cellPieces.has(cell)) {
      let actions = false, loose = false, visits = 0;
      const pieces = new Set();
      const walk = node => { for (const child of node.childNodes ?? []) {
        if (++visits > 400) { loose = true; return; }
        if (child.nodeType === 3) { if (`${child.data ?? ''}`.trim()) loose = true; continue; }
        if (child.nodeType !== 1) continue;
        if (isAction(child)) { actions = true; continue; }
        const holds = holdsAction(child);
        if (!holds && child.matches?.(selector)) { pieces.add(child); continue; }
        if (!holds) { if (`${child.textContent ?? ''}`.trim() || isBox(child)) loose = true; continue; }
        walk(child);
      } };
      walk(cell);
      cellPieces.set(cell, actions && !loose && pieces.size > 0 && cellish(cell) ? pieces : null);
    }
    return cellPieces.get(cell);
  };
  const between = (element, cell, test) => { for (let at = element; at && at !== cell; at = at.parentElement) if (test(at)) return true; return false; };
  const classify = bothWays(element => {
    if (!element || element.nodeType !== 1 || !candidate(element)) return null;
    const tag = element.localName?.toLowerCase();
    const control = isControl(element);
    const shown = control ? null : shownOf(element);
    // What the element and its wrappers say it is comes first: a secret's
    // name or a declared kind outranks a personal field's (an address box
    // declared a password is a password's).
    let kind = `${element.type ?? ''}`.toLowerCase() === 'password' ? 'password' : null;
    for (let node = element, depth = 0; kind === null && node && depth < 5; node = node.parentElement, depth += 1) {
      const wrapper = depth === 0 || (depth <= 2 && (node.matches?.('label, dt, dd, td, th') || node.hasAttribute?.('data-field')));
      if (wrapper) kind = metadataKind(node, { shown: depth === 0 ? shown : null, control });
    }
    kind ??= personal(element);
    // A component's shadow tree has no parentElement at its host boundary.
    // Explicit privacy markings nevertheless protect every visible descendant.
    let marked = false;
    for (let node = element, depth = 0; node && depth < 8; node = node.parentElement ?? node.getRootNode?.()?.host ?? null, depth += 1) {
      marked ||= explicit(node);
    }
    if (marked && kind === 'personal-address') kind = 'secret';
    if (kind === null && tag === 'dd') {
      const term = element.previousElementSibling?.matches?.('dt') ? element.previousElementSibling : null;
      // A manual's entry: a term set as code (password, password_encryption
      // (enum)) defined in prose is documentation, never that term's value.
      if (!(term && codeTerm(term) && prose(shown))) kind = labelKind(term ? staticText(term) : '', { shown });
    }
    if (kind === null && ['code', 'pre', 'kbd', 'samp', 'output'].includes(tag)) {
      const prior = element.previousElementSibling;
      kind = labelKind(prior?.matches?.('label, dt, h1, h2, h3, h4, h5, h6, [role~="heading"]') ? staticText(prior) : '', { shown });
    }
    if (kind === null && tag === 'td') {
      // Its columns and its row's cells by the table's grid (a cell spanning
      // columns is each one's; a row under a span keeps its columns), else —
      // past the grid's bound — its place among its row's cells.
      const table = element.closest?.('table');
      const grid = tableGridOf(table);
      const place = grid.cellAt.get(element) ?? null;
      let cells = place ? grid.rowsOf.get(place.row) ?? [] : [];
      let columns = place ? Array.from({ length: Math.min(place.across, 64) }, (_, step) => place.column + step) : [];
      if (!place) {
        cells = [...(element.closest?.('tr')?.cells ?? [])];
        for (let at = 0; at < Math.min(cells.length, 256); at += 1) if (cells[at] === element) { columns = [at]; break; }
      }
      const heads = tableHeads(table);
      // A settings table's row is named by its label column: the first
      // column before this one whose header says so (a row number, a
      // checkbox may come first) — never in a column that describes it.
      const index = columns[0] ?? -1;
      const labelAt = index > 0 ? heads.labels.find(at => at < index) ?? -1 : -1;
      const rowLabel = labelAt >= 0 && cells[labelAt] ? staticText(cells[labelAt], { buttons: true }) : '';
      // A cell over several columns is a secret's when one of them is.
      for (const at of columns.length > 0 ? columns : [-1]) {
        kind = columnKind(at >= 0 ? heads.names[at] ?? '' : '', rowLabel, shown);
        if (kind !== null) break;
      }
    }
    const gridValue = hasRole(element, 'gridcell', 'cell', 'rowheader');
    if (kind === null && gridValue) {
      // The grid as extraction reads it (gridOf): the cell's column, its row's
      // label; a cell no column can be given to in a grid that shows a
      // credential column is taken for that credential — a bare token's
      // column's when the cell reads as a credential.
      const grid = element.closest?.(GRID_ROLES);
      const layout = grid ? gridOf(grid) : null;
      const place = layout?.cellAt.get(element) ?? null;
      const unplaced = () => layout.credential ?? layout.columns.map(name => headerKind(name, shown)).find(Boolean) ?? null;
      if (place !== null) {
        const label = layout.labelColumn >= 0 && place.column > layout.labelColumn
          ? staticText(place.row.cells[layout.labelColumn], { buttons: true }) : '';
        kind = columnKind(layout.columns[place.column] ?? '', label, shown);
        if (kind === null && !place.row.aligned) kind = unplaced();
      } else if (layout !== null) {
        kind = unplaced();
      }
    }
    const layoutValue = kind === null && !gridValue && layoutCell(element);
    if (kind === null && !marked && (tag === 'td' || gridValue || layoutValue)) kind = namedCellKind(element, shown);
    if (kind === null && !marked && control && (tag === 'textarea' || element.readOnly === true || element.disabled === true)) {
      const cell = element.closest?.('td, th, [role~="cell"], [role~="gridcell"]') ?? (layoutCell(element.parentElement) ? element.parentElement : null);
      if (cell) kind = namedCellKind(cell, `${element.value ?? ''}`);
    }
    if (tag === 'td' || gridValue || layoutCell(element)) {
      cellKinds.set(element, marked ? kind ?? 'secret' : kind);
      if (kind !== null && !marked && layoutCell(element) && piecesOf(element) !== null) return null;
    }
    let climbed = false;
    if (kind === null && !marked && (!control || tag === 'textarea' || element.readOnly === true || element.disabled === true
      || (tag === 'input' && PRESS_TYPES.includes(typeOf(element))))) {
      const around = enclosingCell(element);
      if (around && !between(element, around, isAction)) {
        const pieces = layoutCell(around) ? piecesOf(around) : null;
        if (pieces === null || between(element, around, at => pieces.has(at))) { kind = kindOfCell(around); climbed = kind !== null; }
      } else if (!around) {
        const big = bigRowCell(element);
        if (big && keyShaped(element)) { kind = big.kind; climbed = true; }
      }
    }
    const ownedPickerValue = hasRole(element, 'combobox', 'listbox', 'option') && kind !== null;
    return kind === null && !marked ? null : { sensitiveKind: kind ?? 'secret', wholeValue: valueTags.has(tag) || gridValue || ownedPickerValue || layoutValue || climbed };
  }, (parted, compared) => (parted === null || compared === null ? parted ?? compared
    : { sensitiveKind: moreSecret(parted.sensitiveKind, compared.sensitiveKind), wholeValue: parted.wholeValue || compared.wholeValue }));
  // Words a page says with a secret's name before a colon or an equals sign
  // ("API key: …", "DB_PASSWORD=…", "githubToken: …"), line by line: an
  // exempt label ("Token type: Bearer") never hides a later one on its line;
  // a label's qualifier ends at a sentence's stop ("… a license key for 1
  // PC. Price: $49.99" is a price). Key material, an Authorization header's
  // credential and a password in an address are masked whatever labels them.
  const pemBlock = /(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----)[\s\S]*?(-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----)/gu;
  const pemOpen = /(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----)(?![\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----)[\s\S]*$/u;
  const placeholder = /^(?:<[^>]*>|\{\{?[^}]*\}\}?|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|[A-Z][A-Z0-9_]*|x{3,}\S*|\.{3}|…)$/u;
  const nameScan = /(?:(?:current|new|old|confirm|repeat)[\s_-]+)?(?:password|passwd|passphrase|passcode)|api[\s_-]*key|access[\s_-]*token|refresh[\s_-]*token|id[\s_-]+token|client[\s_-]*secret|secret[\s_-]+access[\s_-]+key|(?:auth|authentication|session|reset|bot|bearer|csrf|xsrf|jwt|oauth|personal[\s_-]+access|security|verification|app|application|service|deploy|webhook)[\s_-]*token|(?:app|application|webhook|signing|shared|consumer|oauth|jwt|totp|otp|mfa|recovery|session|cookie|encryption|api)[\s_-]*secret|(?:private|secret|signing|master|encryption|license|product)[\s_-]*key|bearer|credentials?|secret|token/giu;
  const cutOf = line => {
    for (let from = 0, turn = 0; turn < 4_096 && from < line.length; turn += 1) {
      nameScan.lastIndex = from;
      const match = nameScan.exec(line);
      if (!match) break;
      const start = match.index; const end = start + match[0].length;
      // A name's own start: after a non-letter (DB_PASSWORD, X-Api-Key) or a
      // lower-case letter before its capital (githubToken) — never inside a word.
      const before = start > 0 ? line[start - 1] : '';
      if (before && /[A-Za-z0-9]/u.test(before) && !(/[a-z]/u.test(before) && /[A-Z]/u.test(line[start]))) { from = start + 1; continue; }
      const labelled = /^([^\n\r:=]{0,96}?)\s*([:=])(?!\/\/)/u.exec(line.slice(end, end + 128));
      const qualifier = labelled?.[1] ?? '';
      if (!labelled || /[.!?;,](?:\s|$)/u.test(qualifier) || qualifier.trim().split(/\s+/u).filter(Boolean).length > 6) { from = end; continue; }
      const shown = line.slice(end + labelled[0].length).trim();
      // A bare token joined to a name (GITHUB_TOKEN, npmToken) names a key's
      // secret, unless what it holds is a number.
      const joined = !!before && /[_-]|[a-z]/u.test(before) && !/^\d+$|^(?:true|false)$/iu.test(shown);
      if (!shown || labelKind(`${match[0]}${qualifier}`, { shown, joined }) === null) { from = end; continue; }
      return end + labelled[0].length;
    }
    return -1;
  };
  const maskLine = (line, marked) => {
    let cut = cutOf(line);
    if (marked && MARK.test(line)) {
      const bare = cutOf(line.replace(/\p{Cf}+/gu, ''));
      let back = -1;
      if (bare >= 0) { back = 0; let seen = 0; for (const sign of line) { if (seen >= bare) break; if (!MARK.test(sign)) seen += sign.length; back += sign.length; } }
      for (const other of [cutOf(line.replace(/\p{Cf}/gu, mark => '-'.repeat(mark.length))), back]) if (other >= 0 && (cut < 0 || other < cut)) cut = other;
    }
    return cut < 0 ? line : `${line.slice(0, cut).trimEnd()} [masked]`;
  };
  const redactLabelled = value => {
    let text = `${value ?? ''}`;
    if (!text) return text;
    if (text.includes('PRIVATE KEY-----')) text = text.replace(pemBlock, '$1\n[masked]\n$2').replace(pemOpen, '$1\n[masked]');
    text = text.replace(/\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/?#@]{1,256}:)[^\s@/?#]{1,512}@/giu, '$1[masked]@');
    text = text.replace(/(?<![A-Za-z0-9])((?:proxy-)?authorization\s*[:=]\s*)(?:(bearer|basic|token|digest|negotiate|apikey)\s+)?([^\s"'`,;]+)/giu,
      (whole, head, scheme, credential) => (placeholder.test(credential) || /^(?:bearer|basic|token|digest|negotiate|apikey)$/iu.test(credential)
        ? whole : `${head}${scheme ? `${scheme} ` : ''}[masked]`));
    text = text.replace(/(?<![A-Za-z0-9])(bearer\s+)([A-Za-z0-9._~+/=-]{12,})/giu,
      (whole, head, credential) => (credentialShaped(credential) || credential.length >= 24 ? `${head}[masked]` : whole));
    const marked = MARK.test(text);
    return text.split('\n').map(line => maskLine(line, marked)).join('\n');
  };
  // A field's shown value is a credential's when a bare name labels it and
  // the value reads as one (a "Token" box holding ghp_…).
  const shownSecret = (element, label, value) => credentialShaped(value) && [[label, false], [element?.getAttribute?.('aria-label'), false],
    [element?.getAttribute?.('name'), true], [element?.getAttribute?.('id'), true]]
    .some(([name, attribute]) => !!name && labelKind(name, { attribute, shown: value }) !== null);
  const selector = 'input, textarea, select, code, pre, kbd, samp, output, dd, td, div, span, [role~="gridcell"], [role~="cell"], [role~="rowheader"], [role~="combobox"], [role~="listbox"], [role~="option"], [data-secret], [data-sensitive], [data-private], [aria-labelledby]';
  const renderedCandidate = element => {
    if (!element) return false;
    if (typeof element.checkVisibility === 'function') return element.checkVisibility({ visibilityProperty: true });
    const style = element.ownerDocument?.defaultView?.getComputedStyle?.(element);
    return !!style && style.display !== 'none' && style.visibility !== 'hidden'
      && style.visibility !== 'collapse' && element.getClientRects?.().length > 0;
  };
  // display:contents owns no CSS box: checkVisibility is false and its
  // innerText falls back to textContent, including hidden descendants. Read
  // its rendered descendants instead, so an invisible suffix cannot prevent
  // matching the private words that the enclosing rendered text does contain.
  const contentsText = (element, budget) => {
    const view = element.ownerDocument?.defaultView;
    if (view?.getComputedStyle?.(element)?.display !== 'contents') return null;
    const parts = [];
    const range = element.ownerDocument?.createRange?.();
    budget.until ??= Date.now() + 20;
    let cut = false;
    const append = value => {
      if (value.length > budget.characters) { cut = true; return false; }
      budget.characters -= value.length;
      parts.push(value);
      return true;
    };
    const stack = [element];
    while (stack.length) {
      if (--budget.visits < 0 || (budget.visits % 32 === 0 && Date.now() >= budget.until)) { cut = true; break; }
      const node = stack.pop();
      if (![1, 3].includes(node.nodeType)) continue;
      const style = view.getComputedStyle(node.nodeType === 3 ? node.parentElement : node);
      if (style.display === 'none') continue;
      if (node.nodeType === 3) {
        if (style.visibility === 'hidden' || style.visibility === 'collapse') continue;
        // Text has boxes even when its display:contents parent does not.
        if (range) {
          range.selectNodeContents(node);
          if (!range.getClientRects().length) continue;
        }
        if (!append(`${node.data ?? node.textContent ?? ''}`)) break;
      } else if (node !== element && renderedCandidate(node)) {
        if (node.localName?.toLowerCase() === 'br') { if (!append('\n')) break; continue; }
        const block = !['inline', 'inline-block', 'inline-flex', 'inline-grid', 'inline-table'].includes(style.display);
        if (!append(`${block ? '\n' : ''}${node.innerText ?? ''}${block ? '\n' : ''}`)) break;
      } else {
        const children = node.childNodes ?? [];
        if (stack.length + children.length > budget.visits) { cut = true; break; }
        for (let index = children.length - 1; index >= 0; index -= 1) stack.push(children[index]);
      }
    }
    range?.detach?.();
    return cut ? false : parts.join('').trim();
  };
  // Boxes set side by side with nothing between them — inline-block cells, a
  // row of badges — run together in rendered text ("Alan Francismale"),
  // while a person sees them apart. A holder whose children are only such
  // boxes has them read apart (a tab between cells — a gridcell, a cell, a
  // header — a space between others): each box read alone and masked, and
  // only where those masked words, run together as the page runs them, are
  // the words already there — a box never brings back what reading the
  // whole masked. Other boxes stand apart only where a word meets a word:
  // a letter or a digit in a box of its own (a heading split for an
  // animation) stays in its word, a number's parts in theirs ("19" ".99").
  // Bounded by the caller's budget (elements looked at, styles read, time).
  const ATOMIC_INLINE = new Set(['inline-block', 'inline-flex', 'inline-grid', 'inline-table']);
  const CELL_ROLE = /(?:^|\s)(?:gridcell|cell|columnheader|rowheader)(?:\s|$)/u;
  const boxesOf = (node, budget) => {
    const kids = node.children ?? [];
    const nodes = node.childNodes ?? [];
    const view = node.ownerDocument?.defaultView;
    if (kids.length < 2 || kids.length > 256 || nodes.length > 600 || typeof view?.getComputedStyle !== 'function') return null;
    for (const child of nodes) if (child.nodeType === 3 && `${child.data ?? ''}`.trim()) return null;
    budget.styles -= 1;
    const lead = view.getComputedStyle(kids[0]).display;
    if (!ATOMIC_INLINE.has(lead) && lead !== 'none') return null;
    const boxes = [];
    let spaced = false;
    for (const child of nodes) {
      if (child.nodeType === 3) { spaced ||= /\s/u.test(`${child.data ?? ''}`); continue; }
      if (child.nodeType !== 1) continue;
      if ((budget.styles -= 1) < 0) return null;
      const style = view.getComputedStyle(child);
      if (style.display === 'none') continue;
      if (!ATOMIC_INLINE.has(style.display)) return null;
      if (style.visibility !== 'visible' || !(child.getClientRects?.().length > 0)) continue;
      boxes.push({ element: child, spaced: boxes.length > 0 && spaced });
      spaced = false;
    }
    return boxes.length >= 2 ? boxes : null;
  };
  const apart = (root, text, budget, read = redact) => {
    if (!text || !root?.children) return text;
    const holders = [];
    const stack = [root];
    while (stack.length > 0 && budget.visits > 0 && budget.styles > 0 && Date.now() < budget.until) {
      const node = stack.pop();
      budget.visits -= 1;
      const boxes = boxesOf(node, budget);
      if (boxes) { holders.push(boxes); continue; }
      const kids = node.children ?? [];
      for (let at = Math.min(kids.length, 2_000) - 1; at >= 0; at -= 1) stack.push(kids[at]);
    }
    let cursor = 0;
    for (const boxes of holders) {
      if (Date.now() >= budget.until) break;
      const joined = boxes.map(box => read(box.element, { rendered: true }));
      const alone = boxes.map(box => read(box.element, { rendered: true, separate: true, budget }));
      let was = joined[0];
      let now = alone[0];
      let before = joined[0].trim();
      let gap = false;
      for (let at = 1; at < boxes.length; at += 1) {
        gap ||= boxes[at].spaced;
        const words = joined[at].trim();
        const cells = CELL_ROLE.test(boxes[at].element.getAttribute?.('role') ?? '') || CELL_ROLE.test(boxes[at - 1].element.getAttribute?.('role') ?? '');
        // Cells always stand apart; other boxes where a word meets a word (a
        // letter one side), never where a number goes on ("19" ".99") or a
        // mark joins them.
        const meet = `${before.slice(-1)}${words.slice(0, 1)}`;
        const split = !boxes[at].spaced && !gap && before.length > 0 && words.length > 0
          && (cells || (before.length >= 2 && words.length >= 2 && /^[\p{L}\p{N}]{2}$/u.test(meet) && !/^\p{N}{2}$/u.test(meet)));
        was += `${boxes[at].spaced ? ' ' : ''}${joined[at]}`;
        now += `${boxes[at].spaced ? ' ' : split ? (cells ? '\t' : ' ') : ''}${alone[at]}`;
        if (words.length > 0) { before = words; gap = false; }
      }
      if (was === now) continue;
      const at = text.indexOf(was, cursor);
      if (at < 0) continue;
      text = `${text.slice(0, at)}${now}${text.slice(at + was.length)}`;
      cursor = at + now.length;
    }
    return text;
  };
  // Whether an element is read from a canvas's fallback: then its rendered
  // text is all its text (none of it is laid out), and every private value in
  // it is masked, laid out or not.
  const inFallback = element => !!element?.parentElement?.closest?.('canvas');
  // One reader and value set for both display and bounded action evidence.
  // `text` borrows an attribute by default; `attribute:false` lends ordinary
  // text instead. `context` additionally checks a text region's ancestors.
  // `separate` reads adjacent boxes apart; `budget` bounds that work. A full
  // `bound` also budgets traversal, classification, values and replacements;
  // incomplete privacy work narrows the region, never a raw prefix.
  // Name readers can lend their already-read `name`, exact composed `elements`,
  // and `readName` values while retaining this classifier on the real nodes.
  // Their private `maskText` marker stays opaque during value replacement.
  const redact = (root, { rendered = true, separate = false, budget = null, text = null,
    attribute = text !== null, context = false, bound = null, name = null,
    readName = null, maskText = null, elements = null } = {}) => {
    if (!root) return '';
    const limits = bound;
    if (limits && !owedAt.has(limits)) owedAt.set(limits, owed);
    const exhausted = (cost = 1) => {
      if (!limits) return false;
      if (limits.exhausted || !(limits.visits >= cost) || !(limits.chars >= 0) || !(Date.now() - (owed - owedAt.get(limits)) < limits.until)) {
        limits.exhausted = true;
        return true;
      }
      limits.visits -= cost;
      return false;
    };
    const narrow = () => { limits.exhausted = true; return '[masked]'; };
    const reserve = value => {
      if (!limits) return true;
      if (value.length > limits.chars) return false;
      limits.chars -= value.length;
      return true;
    };
    // Context and attributes retain their real node's privacy provenance,
    // including a slot or an open shadow root's host. Context does not change
    // the text value set into an attribute value set.
    for (let at = root; at; at = attribute || context ? at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host ?? null : null) {
      if (exhausted()) return '[masked]';
      if (explicit(at)) return '[masked]';
      const own = classify(at);
      if (exhausted(0)) return '[masked]';
      if (own && (own.wholeValue || at.hasAttribute?.('aria-labelledby'))) return '[masked]';
    }
    if (exhausted(0)) return '[masked]';
    const maxChars = limits?.chars ?? Infinity;
    let value = `${name ?? text ?? (rendered ? root.innerText : root.textContent) ?? ''}`;
    // Do this before descendant scans or string replacement. A cut may split
    // a private token, so a character overflow cannot return a raw substring.
    if (!reserve(value)) return narrow();
    const fallback = rendered && inFallback(root);
    const values = new Map();
    const contentsBudget = { visits: 2_000, characters: 16_384 };
    // Advance one child at a time instead of first materializing an unbounded
    // querySelectorAll result. Text nodes also consume a traversal visit.
    const childrenOf = node => {
      if (!attribute) return node.childNodes ?? [];
      if (node.shadowRoot) return node.shadowRoot.childNodes;
      const assigned = node.tagName === 'SLOT' ? node.assignedNodes?.({ flatten: true }) : null;
      return assigned?.length ? assigned : node.childNodes ?? [];
    };
    const stack = [{ children: elements ?? childrenOf(root), index: 0, private: false }];
    while (stack.length) {
      if (exhausted()) return '[masked]';
      const frame = stack[stack.length - 1];
      const child = frame.children[frame.index++];
      if (!child) { stack.pop(); continue; }
      if (child.nodeType !== 1) continue;
      let privateChild = attribute && frame.private;
      const candidate = elements !== null || child.matches?.(selector);
      if (privateChild || candidate) {
        if (exhausted()) return '[masked]';
        const own = candidate ? classify(child) : null;
        if (exhausted(0)) return '[masked]';
        let contents = null;
        let shown = attribute || !rendered || fallback || renderedCandidate(child);
        if (own && !shown) {
          // Keep PRIVACY23's rendered display:contents path in this shared
          // reader; a bounded caller budgets its work as well as traversal.
          if (limits) {
            contentsBudget.visits = Math.min(contentsBudget.visits, limits.visits);
            contentsBudget.characters = Math.min(contentsBudget.characters, limits.chars);
            contentsBudget.until = Math.min(contentsBudget.until ?? Date.now() + 20, limits.until);
          }
          const visits = contentsBudget.visits;
          contents = contentsText(child, contentsBudget);
          if (limits) limits.visits -= visits - contentsBudget.visits;
          // An incomplete private subtree narrows this quoted answer; it
          // never leaks its uninspected suffix or throws away the act.
          if (contents === false) return limits ? narrow() : '[masked]';
          shown = contents !== null;
        }
        if ((own || privateChild) && shown) {
          privateChild ||= attribute && !!own;
          // Whole text values come only from the shared selector/classifier.
          // A private wrapper's ordinary spans never become separate secrets.
          // Borrowed attributes additionally retain their own privacy context.
          const named = own && readName ? readName(child) : null;
          const heldValues = (own ? readName ? Array.isArray(named) ? named : [named]
            : [contents ?? `${(rendered ? child.innerText : child.textContent ?? child.value) ?? ''}`] : [])
            .map(held => [held, contents !== null && !readName]);
          if (attribute) for (const name of ['aria-label', 'title', 'alt']) heldValues.push([child.getAttribute?.(name) ?? '', false]);
          for (const [held, renderedContents] of heldValues) {
            if (!held) continue;
            if (!reserve(held)) return narrow();
            values.set(held, values.get(held) || renderedContents);
          }
        }
      }
      if (elements === null) stack.push({ children: childrenOf(child), index: 0, private: privateChild });
    }
    if (exhausted(0)) return '[masked]';
    for (const [held, contents] of [...values].sort(([left], [right]) => right.length - left.length)) {
      if (exhausted()) return '[masked]';
      const marker = maskText ?? '[masked]';
      // Layout collapses whitespace in a contents element's text nodes; match
      // the same words in the enclosing innerText with its rendered spacing.
      let replace;
      if (contents) {
        try {
          const pattern = held.split(/\s+/u).map(part => part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')).join('\\s+');
          const expression = new RegExp(pattern, 'gu');
          replace = part => part.replace(expression, () => marker);
        } catch { return limits ? narrow() : '[masked]'; }
      } else replace = part => part.split(held).join(marker);
      value = maskText === null ? replace(value) : value.split(maskText).map(replace).join(maskText);
      if (value.length > maxChars || exhausted(0)) return narrow();
    }
    if (exhausted(0)) return '[masked]';
    if (separate && rendered && !fallback && !attribute) {
      const layout = limits ?? budget ?? { visits: 20_000, styles: 3_000, until: Date.now() + 40 };
      layout.styles ??= 3_000;
      value = apart(root, value, layout, (node, options) => redact(node, { ...options, bound: limits }));
      if (limits && (limits.visits <= 0 || limits.styles <= 0 || exhausted(0))) return narrow();
      // A row of stars is read as a person counts it; icon ligatures are read
      // as their markers, using the same shared layout readers.
      if (widget) value = widget.ligaturesRead(root, widget.starsRead(root, value, layout), layout);
    }
    value = redactLabelled(value);
    return value.length > maxChars || exhausted(0) ? narrow() : value;
  };
  const redactBounded = (root, options = {}) => {
    if (!options.bound) { try { mayHoldSecrets(root?.nodeType === 1 ? root : root?.parentElement); } catch { /* the read decides */ } }
    return redact(root, { ...options, bound: options.bound ?? { visits: 6_000, until: Date.now() + 40, chars: 131_072 } });
  };
  // The table a canvas holds for assistive technology, as a person reads the
  // grid it draws: a row to a line, its cells apart, each masked as its
  // column says. '' when it holds none. Bounded: 2,000 rows, 64 cells a row,
  // `limit` characters.
  const canvasText = (canvas, limit = 16_384) => {
    if (!canvas?.querySelectorAll || !(canvas.getClientRects?.().length > 0)) return '';
    const ROW = 'tr, [role~="row"]';
    const lines = [];
    let size = 0;
    for (const row of [...canvas.querySelectorAll(ROW)].slice(0, 2_000)) {
      if (size > limit) break;
      if (!canvasFallback(row)) continue;
      const cells = [...row.querySelectorAll('th, td, [role~="gridcell"], [role~="cell"], [role~="columnheader"], [role~="rowheader"]')]
        .filter(cell => cell.closest?.(ROW) === row && canvasFallback(cell)).slice(0, 64);
      const line = cells.map(cell => redact(cell, { rendered: true }).replace(/\s+/gu, ' ').trim()).join('\t');
      if (!line.replace(/\t/gu, '').trim()) continue;
      lines.push(line);
      size += line.length + 1;
    }
    return lines.join('\n').slice(0, limit);
  };
  // Looks for the widget reader the text reads use (stars by colour, an
  // icon font by its family): only a caller reading unwatched turns them on.
  const useLooks = on => { widget?.useLooks?.(on === true); };
  return { selector, classify, labelKind, protectedField, personal, privatePickerName, explicit, redact, redactBounded, redactLabelled, credentialShaped, shownSecret, mayHoldSecrets,
    gridOf: partedOnly(gridOf), tableGridOf, borrowedHead, canvasFallback, canvasText, useLooks };
}

// A self-contained composed-tree reader, also serialized into page functions.
// Preserve inline adjacency; add boundaries only around structural elements.
export function readControlText(node, { controls = false, looks = false } = {}) {
  const phrasing = new Set(['SPAN', 'SLOT', 'B', 'I', 'EM', 'STRONG', 'MARK', 'U', 'S', 'SMALL', 'SUB', 'SUP', 'CODE', 'ABBR', 'Q',
    'CITE', 'DFN', 'VAR', 'TIME', 'DATA', 'BDI', 'BDO', 'WBR', 'INS', 'DEL']);
  const nestedControls = new Set(['INPUT', 'SELECT', 'TEXTAREA', 'BUTTON']);
  // The words as a person reads them (2026-09-27), when the control itself is
  // shown: nothing inside it a person cannot see — display none, visibility
  // hidden, transparent — is a word of its name; a copy of its words clipped
  // to nothing (a bolder twin that reserves the width a selected tab takes:
  // "24h 24h") is said once; and an icon font's ligature ("open_in_new", a
  // Material Symbol's name drawn as a picture) is a picture, not words. Text
  // clipped out of sight that says something the rest does not (a
  // screen-reader label of an icon) stays: it is the control's name. A
  // control that is itself hidden (a label another control points at) is
  // read whole, as before. Styles are asked only where the caller says the
  // read is unwatched (`looks`: the isolated world); elsewhere only what the
  // markup says (an icon font's class) is left out.
  const styleOf = element => {
    try { return element?.ownerDocument?.defaultView?.getComputedStyle?.(element) ?? null; } catch { return null; }
  };
  // Asked once, and only of a control that holds elements (words alone need
  // no look): a page of a hundred thousand links is read at its old pace.
  let shownRootKnown = null;
  const shownRoot = () => {
    if (shownRootKnown !== null) return shownRootKnown;
    const own = node?.nodeType === 1 ? node : node?.host ?? null;
    try {
      shownRootKnown = !!own && typeof own.checkVisibility === 'function'
        && own.checkVisibility({ visibilityProperty: true, opacityProperty: true });
    } catch { shownRootKnown = false; }
    return shownRootKnown;
  };
  // An icon font's ligature: the text of an element whose tag or class says
  // it is an icon (a word icon, icons, glyph, symbols in its name), or whose
  // font's name says so (never a text family: sans, serif, mono).
  const ICON_WORDS = new Set(['icon', 'icons', 'glyph', 'glyphs', 'symbols']);
  const wordsIn = value => `${value ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().split(/[^a-z0-9]+/u).filter(Boolean);
  const ligature = (element, style) => {
    const words = `${element.textContent ?? ''}`.trim();
    const shaped = (/^[a-z0-9_]{2,40}$/u.test(words) && /[a-z]/u.test(words)) || /^[\uE000-\uF8FF]+$/u.test(words);
    if (!shaped) return false;
    if (wordsIn(element.localName).some(word => ICON_WORDS.has(word))
      || [...(element.classList ?? [])].some(token => wordsIn(token).some(word => ICON_WORDS.has(word)))) return true;
    const family = wordsIn(`${style?.fontFamily ?? ''}`.split(',')[0]);
    return family.some(word => ICON_WORDS.has(word)) && !family.some(word => ['sans', 'serif', 'mono', 'monospace'].includes(word));
  };
  const clippedOut = (element, style) => {
    const clips = ['hidden', 'clip'].includes(style?.overflow) || ['hidden', 'clip'].includes(style?.overflowX)
      || ['hidden', 'clip'].includes(style?.overflowY) || (!!style?.clip && style.clip !== 'auto')
      || (!!style?.clipPath && style.clipPath !== 'none');
    if (!clips || typeof element.getBoundingClientRect !== 'function') return false;
    const box = element.getBoundingClientRect();
    return box.width <= 1 || box.height <= 1;
  };
  const pieces = [];
  let size = 0;
  let group = 0;
  let clippedGroups = 0;
  let remaining = 4_096;
  const seen = new Set();
  const add = text => {
    if (!text) return;
    const room = 2_048 - size;
    if (room <= 0) return;
    const said = text.slice(0, room);
    pieces.push({ text: said, group });
    size += said.length;
  };
  const walk = (parent, depth = 0, shadowed = false) => {
    if (depth > 64 || remaining <= 0 || size >= 2_048) return;
    // Read the rendered tree once: light children enter through slots only.
    if (parent.shadowRoot) { walk(parent.shadowRoot, depth + 1, true); return; }
    const assigned = parent.tagName === 'SLOT' ? parent.assignedNodes?.({ flatten: true }) : null;
    const children = assigned?.length ? assigned : parent.childNodes ?? [];
    for (const child of children) {
      if (remaining-- <= 0 || size >= 2_048) return;
      if (seen.has(child)) continue;
      seen.add(child);
      if (child.nodeType === 3) add(`${child.data ?? ''}`);
      else if (child.nodeType === 1) {
        const tag = `${child.tagName}`.toUpperCase();
        if (['SCRIPT', 'STYLE', 'TEMPLATE'].includes(tag)) continue;
        // A <noscript> of a page that runs scripts holds its markup as one run
        // of text (a lazy picture's fallback "<img src=…>"): no words a person
        // sees. (Scripts off, it holds elements, read as any.)
        if (tag === 'NOSCRIPT' && !(child.children?.length > 0)) continue;
        if (!controls && (nestedControls.has(tag) || child.hasAttribute('contenteditable'))) continue;
        if (child.hidden || child.getAttribute('aria-hidden') === 'true' || child.style?.display === 'none'
          || `${child.getAttribute('role') ?? ''}`.split(/\s+/u).some(role => ['menu', 'menubar', 'listbox', 'tree'].includes(role))) continue;
        if (shadowed) {
          const style = styleOf(child);
          if (style?.display === 'none' || ['hidden', 'collapse'].includes(style?.visibility)) continue;
          // Slots/display:contents have no box of their own, but visible children.
          if (tag !== 'SLOT' && style?.display !== 'contents' && typeof child.checkVisibility === 'function'
            && !child.checkVisibility({ visibilityProperty: true })) continue;
        }
        const seen = looks && shownRoot();
        const seenStyle = seen || phrasing.has(tag) ? styleOf(child) : null;
        let opened = null;
        if (!looks && ligature(child, null)) continue;
        if (seen && seenStyle) {
          if (seenStyle.display === 'none' || ['hidden', 'collapse'].includes(seenStyle.visibility) || seenStyle.opacity === '0') continue;
          if (ligature(child, seenStyle)) continue;
          if (group === 0 && tag !== 'SLOT' && seenStyle.display !== 'contents' && clippedOut(child, seenStyle)) {
            clippedGroups += 1;
            opened = clippedGroups;
          }
        }
        if (opened !== null) group = opened;
        // Words run together only across boxes that are inline and in the flow:
        // a screen-reader span (absolutely placed) or a float is a boundary, as a
        // browser's own accessible name makes it ("Bold (command b)").
        const style = phrasing.has(tag) ? seenStyle : null;
        // display:contents has no box of its own: its children sit in the line.
        const inline = phrasing.has(tag) && (!style || ((`${style.display}`.startsWith('inline') || style.display === 'contents')
          && !['absolute', 'fixed'].includes(style.position) && (style.float ?? 'none') === 'none'));
        if (inline) walk(child, depth + 1, shadowed);
        else { add(' '); walk(child, depth + 1, shadowed); add(' '); }
        if (opened !== null) group = 0;
      }
    }
  };
  walk(node, 0, !!node.getRootNode?.()?.host);
  if (clippedGroups === 0) return pieces.map(piece => piece.text).join('').slice(0, 2_048);
  // A clipped part that only repeats words the rest shows is left out.
  const squash = text => `${text ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const shownWords = squash(pieces.filter(piece => piece.group === 0).map(piece => piece.text).join(''));
  const repeats = new Set();
  for (let at = 1; at <= clippedGroups; at += 1) {
    const words = squash(pieces.filter(piece => piece.group === at).map(piece => piece.text).join(''));
    if (words && shownWords.includes(words)) repeats.add(at);
  }
  return pieces.filter(piece => !repeats.has(piece.group)).map(piece => piece.text).join('').slice(0, 2_048);
}

// Widgets as a person reads them (2026-09-27), self-contained and serialized
// into page functions beside the display contract (read in the isolated world
// wherever the kernel has one):
//   - iconName: what a control with no words of its own is called — its
//     tooltip, its sprite's id, its icon's class, a developer's token for it,
//     its picture's file, a hidden label beside it (`from` says which);
//   - stateOf: the state a widget holds — its ARIA state, else, among
//     controls of one shape side by side (tabs, pills, pagers, range
//     buttons), the one a class token says is chosen or whose look alone
//     differs (`stateFrom`: aria, class or style);
//   - starsRead: a row of stars in words read as filled/total.
// Never a site's names: roles, tokens, computed styles and shapes only.
// The words of a class that say a row is one to choose in (tabs, pills,
// chips, a segmented control, a size or colour picker, a pager…): ONE table,
// read by the page (the widget reader, choiceClassSays) and by the kernel's
// widget-or-not markup query (choiceClassXPath) with the same meaning, so
// that whatever the page's reading holds to its choice the query sends to be
// confirmed. A class is read as its lower-cased ASCII words (hyphens,
// underscores and colons as spaces, whitespace squeezed); a word matches
// whole, or with `affix` at the start or the end of a word (a camel-cased or
// joined name: segmentedControl, ProductSizes_root); `unless`: a next word
// that makes it a modifier instead (size-8, size-lg).
const SIZE_MODIFIERS = Object.freeze(['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '[', 'xs', 'sm', 'md', 'lg', 'xl', 'full', 'auto',
  'px', 'fit', 'min', 'max', 'screen', 'small', 'medium', 'large']);
export const CHOICE_ROW_TABLE = Object.freeze([
  { word: 'tab' }, { word: 'tabs', affix: true }, { word: 'tablist', affix: true },
  { word: 'pill' }, { word: 'pills', affix: true }, { word: 'chip' }, { word: 'chips', affix: true },
  { word: 'segment' }, { word: 'segments', affix: true }, { word: 'segmented', affix: true },
  { word: 'pagination', affix: true }, { word: 'paginator', affix: true }, { word: 'pager', affix: true }, { word: 'paging', affix: true },
  { word: 'stepper', affix: true },
  { word: 'range' }, { word: 'ranges', affix: true }, { word: 'period' }, { word: 'periods', affix: true },
  { word: 'interval' }, { word: 'intervals', affix: true }, { word: 'timeframe', affix: true }, { word: 'timeframes', affix: true },
  { word: 'choice' }, { word: 'choices', affix: true }, { word: 'radio', affix: true }, { word: 'radios', affix: true },
  { word: 'toggle' }, { word: 'toggles', affix: true }, { word: 'switcher', affix: true },
  { word: 'filter' }, { word: 'filters', affix: true },
  { word: 'picker', affix: true }, { word: 'pickers', affix: true }, { word: 'selector', affix: true }, { word: 'selectors', affix: true },
  { word: 'swatch', affix: true }, { word: 'swatches', affix: true }, { word: 'variant' }, { word: 'variants', affix: true },
  { word: 'rating', affix: true }, { word: 'ratings', affix: true },
  { word: 'size', unless: SIZE_MODIFIERS }, { word: 'sizes', affix: true },
].map(entry => Object.freeze({ ...entry, ...(entry.unless ? { unless: Object.freeze([...entry.unless]) } : {}) })));

/**
 * Whether a class attribute says its element is (or holds) a row to choose
 * in, by the table. Self-contained: serialized into page functions as is.
 */
export function choiceClassSays(value, table) {
  const lower = `${value ?? ''}`.replace(/[A-Z]/gu, letter => letter.toLowerCase()).replace(/[-_:]/gu, ' ');
  const words = ` ${lower.replace(/[ \t\r\n]+/gu, ' ').replace(/^ | $/gu, '')} `;
  return table.some(({ word, affix = false, unless = [] }) => (words.includes(` ${word} `)
    || (affix && (words.includes(` ${word}`) || words.includes(`${word} `))))
    && !unless.some(after => words.includes(` ${word} ${after}`)));
}

/** The same predicate over an element's @class, as an XPath 1.0 expression (the kernel's markup query). */
export function choiceClassXPath(table = CHOICE_ROW_TABLE) {
  const words = "concat(' ', normalize-space(translate(@class, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ-_:', 'abcdefghijklmnopqrstuvwxyz   ')), ' ')";
  const has = text => `contains(${words}, '${text}')`;
  return `(${table.map(({ word, affix = false, unless = [] }) => {
    const found = [has(` ${word} `), ...(affix ? [has(` ${word}`), has(`${word} `)] : [])].join(' or ');
    return unless.length > 0 ? `((${found}) and not(${unless.map(after => has(` ${word} ${after}`)).join(' or ')}))` : `(${found})`;
  }).join(' or ')})`;
}

// The page's copy of the predicate, bound to the table.
const choiceClassSource = () => `(value => (${choiceClassSays})(value, ${JSON.stringify(CHOICE_ROW_TABLE)}))`;

// `wordless`: the wordless-name rules (src/pure/wordless-name.mjs; the page copy, pageWordlessName, where the reader is
// serialized): a developer's token read as words, an icon's name in its classes, a nameless control's fallback.
export function widgetReadSource(choiceClass = value => choiceClassSays(value, CHOICE_ROW_TABLE), wordless = wordlessName, isGeneratedId = generatedId) {
  const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  // Looks (computed styles, boxes, rendered text, where the pointer rests)
  // are asked only where the read is unwatched — the isolated world — and
  // only when its caller says so (useLooks(true)); by default, and wherever
  // a read may run in the page's own world, only what the markup says
  // (ARIA, class tokens, attributes).
  let looks = false;
  const useLooks = on => { looks = on === true; };
  const styleOf = element => {
    if (!looks) return null;
    try { return element?.ownerDocument?.defaultView?.getComputedStyle?.(element) ?? null; } catch { return null; }
  };
  const roles = element => `${element?.getAttribute?.('role') ?? ''}`.toLowerCase().split(/\s+/u).filter(Boolean);
  const hasRole = (element, ...names) => roles(element).some(role => names.includes(role));
  const shown = element => {
    if (!element || !(element.getClientRects?.().length > 0)) return false;
    try { return typeof element.checkVisibility !== 'function' || element.checkVisibility({ visibilityProperty: true }); } catch { return true; }
  };
  const hovered = element => { if (!looks) return false; try { return element.matches(':hover'); } catch { return false; } };
  // What holds the keyboard's focus, through open shadow roots.
  const focusedNode = () => {
    let active = globalThis.document?.activeElement ?? null;
    for (let depth = 0; active?.shadowRoot?.activeElement && depth < 16; depth += 1) active = active.shadowRoot.activeElement;
    return active;
  };
  // A member whose look may be the pointer's or the focus's, not its state:
  // under the pointer, holding the focus, or showing a focus ring. Its look
  // and its class tokens say nothing of which one is chosen.
  const suspect = (node, active) => {
    if (!looks || !node) return false;
    if (hovered(node)) return true;
    if (active && (active === node || node.contains?.(active))) return true;
    try { return node.matches(':focus-visible') || node.matches(':focus-within'); } catch { return false; }
  };
  const disabledOf = node => node?.disabled === true || node?.getAttribute?.('aria-disabled') === 'true';
  // The words of a token: its parts split at separators and at a lower-case
  // letter before a capital.
  const partsOf = token => `${token ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().split(/--|__|[-_\s:]+/u).filter(Boolean);
  // A word a build tool made rather than a person: one holding a digit (an
  // index, a hash that mixes digits with letters: a1b2c3, 3f9e2c1d), or four
  // or more letters with no vowel (xkcdqz). Letters alone are a word, hex
  // or not (decade, facade); three are a word too (SKU, BBQ).
  const generatedWord = word => /\d/u.test(word) || (word.length >= 4 && !/[aeiouy]/u.test(word));
  // Words a developer's token says (close-button → close, iconCart → cart):
  // no generated word, no structural word, a word of three letters at least
  // (src/pure/wordless-name.mjs, words).
  const wordsOf = (value, { strict = false } = {}) => wordless({ op: 'words', value: `${value ?? ''}`, strict: strict === true }).words ?? '';
  // Words that say "an icon" in a tag's or a class's name, or in a font's.
  const ICON_WORDS = new Set(['icon', 'icons', 'glyph', 'glyphs', 'symbols']);
  const iconish = node => partsOf(node?.localName).some(word => ICON_WORDS.has(word))
    || [...(node?.classList ?? [])].some(token => partsOf(token).some(word => ICON_WORDS.has(word)));
  // An icon's own name in its classes, by their shape alone (a family's token
  // and its name token, a token whose first word holds "icon", an "i-"
  // token), never a control's layout words (p-button-icon-only) nor a utility
  // class (text-surface-500): src/pure/wordless-name.mjs, tokens. `legacy`:
  // as the rule read them before 17 Oct 2026 (a nameless control's last name).
  const classTokensOf = node => [...(node?.classList ?? [])].slice(0, 64).map(token => `${token}`);
  const iconOfTokens = tokens => wordless({ op: 'tokens', tokens: [...tokens].slice(0, 64).map(token => `${token}`) }).name ?? '';
  const iconOfToken = token => iconOfTokens([token, ...(`${token}`.includes('-') ? [`${token}`.slice(0, `${token}`.indexOf('-'))] : [])]);
  // An icon font's ligature (a picture drawn from a word: "open_in_new"):
  // the text of an element whose tag or class says it is an icon, or — where
  // looks may be asked — whose font's name does (never a text family:
  // sans, serif, mono).
  const ligatureOf = element => {
    const words = squash(element?.textContent);
    if (!(/^[a-z0-9_]{2,40}$/u.test(words) && /[a-z]/u.test(words))) return '';
    if (iconish(element)) return words.replace(/_/gu, ' ');
    const family = partsOf(`${styleOf(element)?.fontFamily ?? ''}`.split(',')[0]?.replace(/["']/gu, ''));
    return family.some(word => ICON_WORDS.has(word)) && !family.some(word => ['sans', 'serif', 'mono', 'monospace'].includes(word))
      ? words.replace(/_/gu, ' ') : '';
  };
  const fileWords = source => {
    if (!source || /^data:/iu.test(source)) return '';
    let file = '';
    try { file = new URL(source, 'https://x.invalid/').pathname.split('/').pop() ?? ''; } catch { return ''; }
    let decoded = file;
    try { decoded = decodeURIComponent(file); } catch { /* as written */ }
    return wordsOf(decoded.replace(/\.[a-z0-9]{2,5}$/iu, '').replace(/@\dx$/u, ''));
  };
  // Clipped out of sight (a screen reader's label): a box of a pixel or none
  // and a style that clips its words — asked only where looks may be.
  const clipped = element => {
    if (!looks) return false;
    const box = element.getBoundingClientRect?.();
    if (!box || !(box.width <= 1 || box.height <= 1)) return false;
    const style = styleOf(element);
    return !!style && (['hidden', 'clip'].includes(style.overflow) || (style.clip && style.clip !== 'auto')
      || (style.clipPath && style.clipPath !== 'none'));
  };
  // Words that describe a control pass the display contract's mask before
  // they name it (`useMask`: the caller's reader); a private one never
  // names it, nor words that read as a credential.
  let mask = null;
  const useMask = given => { mask = given && typeof given === 'object' ? given : null; };
  const markedPrivate = node => {
    for (let at = node, depth = 0; at && depth < 6; at = at.parentElement, depth += 1) {
      if (at.hasAttribute?.('data-secret') || at.hasAttribute?.('data-sensitive') || at.hasAttribute?.('data-private')) return true;
    }
    return false;
  };
  const credentialLike = text => `${text ?? ''}`.split(/\s+/u).some(run => run.length >= 12 && /\p{L}/u.test(run) && /\d/u.test(run));
  const safeName = (text, node = null) => {
    const said = squash(text);
    if (!said || said.length > 80 || credentialLike(said)) return '';
    if (node && (markedPrivate(node) || (mask?.node && `${mask.node(node) ?? ''}`.includes('[masked]')))) return '';
    if (mask?.text && `${mask.text(said) ?? ''}` !== said) return '';
    return said;
  };
  const describedName = element => {
    const root = element.getRootNode?.();
    const parts = [];
    for (const id of `${element.getAttribute('aria-describedby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)) {
      const node = root?.getElementById?.(id) ?? element.ownerDocument?.getElementById?.(id);
      if (!node) continue;
      const said = safeName(node.textContent, node);
      if (!said) return '';
      parts.push(said);
    }
    return squash(parts.join(' ')).slice(0, 80);
  };
  // A tooltip's words: ARIA's description, or any data attribute whose name
  // ends with a tooltip's, a title's or a label's word.
  const TOOLTIP_ATTRIBUTE = /^data-(?:[a-z0-9]+-)*(?:tooltip|title|label)$/u;
  const tooltipName = element => {
    const said = element.getAttribute('aria-description');
    if (said && safeName(said)) return safeName(said);
    for (const attribute of [...(element.attributes ?? [])].slice(0, 64)) {
      if (!TOOLTIP_ATTRIBUTE.test(attribute.name)) continue;
      const named = safeName(attribute.value);
      if (named) return named;
    }
    return '';
  };
  const iconName = element => {
    if (!element?.getAttribute) return null;
    const described = describedName(element);
    if (described) return { name: described, from: 'describedby' };
    const tip = tooltipName(element);
    if (tip) return { name: tip, from: 'tooltip' };
    // Itself and what it holds (its icon, its sprite, its picture), bounded.
    const parts = [element, ...[...(element.querySelectorAll?.('*') ?? [])].slice(0, 24)];
    for (const node of parts) {
      if (node.localName !== 'use') continue;
      const href = node.getAttribute('href') ?? node.getAttribute('xlink:href') ?? '';
      const id = href.includes('#') ? href.slice(href.indexOf('#') + 1) : '';
      const name = wordsOf(id.replace(/^(?:icons?|ico|ic|i|svg|sprite|glyph|symbol|s)[-_:]/u, ''));
      if (name) return { name, from: 'sprite' };
    }
    // Its own classes first (a class that names its action, icon-delete,
    // over the icon it holds, feather-trash-2), then its icons'; a control's
    // own layout, utility and component-slot words name nothing now
    // (p-button-icon-only, MuiIconButton-root), so the icon it holds names
    // it (p-icon-chevron-right).
    for (const node of parts) {
      const ligature = node === element ? '' : ligatureOf(node);
      if (ligature) return { name: ligature, from: 'icon' };
      const name = iconOfTokens(classTokensOf(node));
      if (name) return { name, from: 'icon' };
    }
    for (const node of parts) {
      const said = node.getAttribute?.('data-icon') ?? node.getAttribute?.('icon');
      const name = said ? wordsOf(`${said}`.split(':').pop()) : '';
      if (name) return { name, from: 'data-icon' };
    }
    for (const attribute of ['data-testid', 'data-test-id', 'data-test', 'data-qa', 'data-cy']) {
      const name = wordsOf(element.getAttribute(attribute));
      if (name) return { name, from: 'testid' };
    }
    // An icon it holds that its test id names (an icon component's:
    // data-testid="DeleteIcon"), never a held node's id that says no icon
    // (src/pure/wordless-name.mjs, testid).
    for (const node of parts.slice(1)) {
      for (const attribute of ['data-testid', 'data-test-id', 'data-test', 'data-qa', 'data-cy']) {
        const said = node.getAttribute?.(attribute);
        const name = said ? wordless({ op: 'testid', value: `${said}`, held: true }).words ?? '' : '';
        if (name) return { name, from: 'testid' };
      }
    }
    for (const attribute of ['name', 'id']) {
      const given = `${element.getAttribute(attribute) ?? ''}`;
      // A generated name (a colon, a digit, a hash) changes as the page renders.
      const name = /:/u.test(given) || (attribute === 'id' && isGeneratedId(given)) ? '' : wordsOf(given, { strict: true });
      if (name) return { name, from: attribute };
    }
    for (const node of parts) {
      const name = node.localName === 'img' ? fileWords(node.getAttribute('src')) : '';
      if (name) return { name, from: 'file' };
    }
    // A hidden label beside it: asked only where looks may be (its box).
    if (looks) {
      for (const near of [element.previousElementSibling, element.nextElementSibling]) {
        if (!near || near.querySelector?.('a, button, input, select, textarea') || near.matches?.('label[for]')) continue;
        if (!clipped(near)) continue;
        const said = safeName(near.innerText || near.textContent, near);
        if (said && said.length <= 60) return { name: said, from: 'hidden-label' };
      }
    }
    // Nothing above names it: what its component calls its part (data-part,
    // data-slot), else its place among a carousel's two wordless controls
    // (previous, next), else the name the class rule gave it before
    // (src/pure/wordless-name.mjs, fallback) — a control once listed never
    // drops out of describe.
    const legacy = wordless({ op: 'classes', lists: parts.map(classTokensOf), legacy: true }).name ?? '';
    const kept = wordless({ op: 'fallback', part: element.getAttribute('data-part'), slot: element.getAttribute('data-slot'),
      place: carouselPlace(element), legacy });
    if (kept.name) return { name: kept.name, from: kept.from };
    if (isGeneratedId(element.getAttribute('id'))) {
      const given = safeName(element.getAttribute('placeholder') || element.value, element);
      if (given) return { name: given, from: 'context' };
      for (let at = element, depth = 0; at && depth < 8; at = at.parentElement, depth += 1) {
        if (at !== element && at.matches?.('fieldset, [role~="group"], [role~="radiogroup"]')) {
          const legend = at.querySelector?.('legend');
          const name = safeName(at.getAttribute('aria-label') || legend?.textContent, at);
          if (name) return { name, from: 'context' };
        }
        for (let before = at.previousElementSibling; before; before = before.previousElementSibling) {
          if (!before.matches?.('h1, h2, h3, h4, h5, h6, [role~="heading"]')) continue;
          const name = safeName(before.textContent, before);
          if (name && (!looks || styleOf(before)?.visibility !== 'hidden')) return { name, from: 'context' };
        }
      }
      const role = roles(element)[0];
      return { name: role || (element.localName === 'a' ? 'link' : element.localName === 'input' ? element.type || 'input' : element.localName || 'control'), from: 'type' };
    }
    return null;
  };
  // Where a wordless control stands in a carousel (a holder up to eight
  // levels up whose role description, scope or classes say carousel, slider,
  // slideshow…): its index among the holder's wordless controls (no words,
  // label or title), in the page's order — the first 40.
  const carouselPlace = element => {
    for (let at = element.parentElement, depth = 0; at && depth < 8; at = at.parentElement, depth += 1) {
      if (at.localName === 'body' || at.localName === 'html') return null;
      const said = [at.getAttribute?.('aria-roledescription'), at.getAttribute?.('data-scope'), ...classTokensOf(at)].flatMap(partsOf);
      if (wordless({ op: 'carousel', words: said.slice(0, 512) }).carousel !== true) continue;
      const silent = [...(at.querySelectorAll?.('button, [role~="button"], a[href]') ?? [])].slice(0, 40)
        .filter(node => !squash(node.textContent) && !node.getAttribute('aria-label') && !node.getAttribute('aria-labelledby')
          && !node.getAttribute('title'));
      const index = silent.indexOf(element);
      return index < 0 ? null : { at: index, of: silent.length };
    }
    return null;
  };
  // A class token that says its element is the chosen one: one of the state
  // words whole (active, selected, current, checked, pressed), or as its
  // last word after a separator (is-active, tab--selected, x-selected), a
  // hashed module's (x_active__h4sh), or a camel-cased ending (isActive) —
  // never a word inside a name (active-users), never negated (not-selected);
  // on alone or as a modifier (on, is-on, toggle--on).
  const STATE_WORD = '(?:active|selected|current|checked|pressed)';
  const stateToken = token => {
    const text = `${token ?? ''}`;
    if (/^(?:on|is-on|state-on)$|(?:--|__|_)on$/u.test(text)) return true;
    if (new RegExp(`^${STATE_WORD}$`, 'iu').test(text)) return true;
    const suffix = new RegExp(`(?:^|[a-z0-9])(?:--|__|-|_)(${STATE_WORD})(?:__[a-z0-9]{2,12})?$`, 'iu').exec(text);
    if (suffix) {
      const before = partsOf(text.slice(0, suffix.index + 1)).at(-1);
      return !['not', 'no', 'un', 'in', 'non'].includes(before);
    }
    return /[a-z](?:Active|Selected|Current|Checked|Pressed)$/u.test(text);
  };
  // A token a build tool made (css-1x2y, sc-bdVaJa, a hash): no one's word.
  const generated = token => /\d/u.test(token) || /^(?:css|sc|jsx|emotion|svelte|astro|tw|e)-/u.test(token)
    || (/[a-z][A-Z]|[A-Z][a-z]*[A-Z]/u.test(token) && !/[-_]/u.test(token) && token.length >= 5)
    || partsOf(token).some(word => generatedWord(word) && word.length >= 4);
  const CONTROL = 'a[href], button, [role~="button"], [role~="tab"], [role~="option"], [role~="radio"], [role~="menuitemradio"], '
    + '[role~="menuitemcheckbox"], [role~="menuitem"], [role~="link"], [role~="switch"], [role~="checkbox"], [role~="treeitem"], '
    + 'input[type="button"], input[type="submit"], input[type="radio"], input[type="checkbox"], [tabindex]:not([tabindex="-1"])';
  const shapeOf = node => `${node.localName}|${roles(node).join(' ')}`;
  // The unit a control stands in among its like: itself, or the wrapper it
  // is alone in (a list item holding one link).
  const unitOf = element => {
    let unit = element;
    for (let depth = 0; depth < 3; depth += 1) {
      const parent = unit.parentElement;
      if (!parent || parent.children.length !== 1 || parent === parent.ownerDocument?.body) break;
      // Alone in it, and it says nothing more (a list item holding one
      // link): a card that holds a button among its words is no wrapper.
      if (squash(parent.textContent) !== squash(unit.textContent)) break;
      if (hasRole(parent, 'tablist', 'group', 'radiogroup', 'toolbar', 'menu', 'menubar', 'listbox')
        || /^(?:ul|ol|nav|form|body|main|section|article|table|tbody|thead|tr|header|footer)$/u.test(parent.localName)) break;
      unit = parent;
    }
    return unit;
  };
  const lookCache = new WeakMap();
  const lookOf = node => {
    if (!node) return '';
    if (lookCache.has(node)) return lookCache.get(node);
    const style = styleOf(node);
    const edge = side => (Number.parseFloat(style?.[`border${side}Width`]) > 0 && !['none', 'hidden'].includes(style?.[`border${side}Style`])
      ? `${style[`border${side}Width`]} ${style[`border${side}Color`]}` : '');
    const look = style ? [style.color, style.backgroundColor, style.fontWeight, edge('Bottom'), edge('Top'), edge('Left'),
      style.textDecorationLine, style.backgroundImage === 'none' ? '' : 'image'].join('|') : '';
    lookCache.set(node, look);
    return look;
  };
  const tokensOf = node => [...(node?.classList ?? [])].slice(0, 24);
  // A row that says it is one to choose in — the only row whose chosen one
  // is inferred from a class or a look: the control's or its wrapper's role
  // (tab, option, radio), the row's own role (tablist, radiogroup, listbox,
  // group, navigation) or a nav, or a class that the choice-row table says
  // is one (tabs, pills, a segmented control, a size picker, a pager…) — on
  // the control, a wrapper it stands in, or the row, or on a sibling near
  // the control or its wrapper (a row whose marker only its chosen one
  // carries: `segmented active`). The kernel's markup query asks the same of
  // a superset of these nodes (the control and its four nearest ancestors,
  // and the 64 siblings on each side of the control and its three nearest
  // ancestors), so whatever is read here as a choice is sent to be
  // confirmed. In any other row (a toolbar whose Save is marked active) a
  // press may do something else.
  const MEMBER_ROLES = ['tab', 'option', 'radio', 'menuitemradio'];
  const CHOICE_ROLES = ['tablist', 'radiogroup', 'listbox', 'group', 'navigation'];
  const choiceRowFor = (element, unit, holder) => {
    if (!holder) return false;
    if (hasRole(element, ...MEMBER_ROLES) || hasRole(unit, ...MEMBER_ROLES) || hasRole(holder, ...CHOICE_ROLES) || holder.localName === 'nav') {
      return true;
    }
    for (let at = element, depth = 0; at && depth < 5; at = at.parentElement, depth += 1) {
      if (choiceClass(at.getAttribute?.('class'))) return true;
      if (at === holder) break;
      // Up to the member's own level: its siblings are the row's members.
      if (depth < 4 && (at === unit || unit.contains?.(at) || at === element)) {
        for (let near = at.previousElementSibling, count = 0; near && count < 64; near = near.previousElementSibling, count += 1) {
          if (choiceClass(near.getAttribute?.('class'))) return true;
        }
        for (let near = at.nextElementSibling, count = 0; near && count < 64; near = near.nextElementSibling, count += 1) {
          if (choiceClass(near.getAttribute?.('class'))) return true;
        }
      }
    }
    return false;
  };
  // Controls of one shape side by side, and which of them is chosen: by
  // their ARIA state; else — in a row to choose in — a state token some
  // carry and the rest lack (a member's own word, disabled or not: a
  // current page drawn disabled); else, among the enabled members, three or
  // more alike in every class a person could name, the one whose look alone
  // differs (a sold-out size, greyed, has no vote). A member under the
  // pointer or holding the focus is never read by its class or its look (a
  // hover's or a focus's restyling): with the rest alike it says only that
  // it may be the chosen one (restAlike).
  const groupCache = new WeakMap();
  // The row as a whole, read once per row (every member asks for it); read
  // as if it were one to choose in — groupOf keeps an inferred choice only
  // for a control whose row says it is one.
  const groupRead = element => {
    const unit = unitOf(element);
    const holder = unit.parentElement;
    if (!holder) return null;
    const key = `${shapeOf(unit)}#${unit === element ? '' : shapeOf(element)}`;
    const cached = groupCache.get(holder)?.get(key);
    if (cached !== undefined) return cached;
    const remember = value => {
      if (!groupCache.has(holder)) groupCache.set(holder, new Map());
      groupCache.get(holder).set(key, value);
      return value;
    };
    const members = [];
    for (const sibling of holder.children) {
      if (shapeOf(sibling) !== shapeOf(unit) || !shown(sibling)) continue;
      if (members.length >= 24) return remember(null);
      const control = unit === element ? sibling
        : [...(sibling.querySelectorAll?.(element.localName) ?? [])].find(node => shapeOf(node) === shapeOf(element)) ?? null;
      members.push({ unit: sibling, control });
    }
    if (members.length < 2) return remember(null);
    const controls = members.map(member => member.control);
    const words = member => squash(member.control?.textContent ?? member.unit.textContent ?? '').slice(0, 60);
    const names = members.map(words);
    const base = { size: members.length, controls, names };
    const result = (selected, stateFrom, extra = {}) => remember({ ...base, selected, stateFrom,
      chosen: selected.map(at => names[at]).filter(Boolean), ...extra });
    // ARIA first: any of them saying a state says it for all.
    const aria = members.map(member => {
      const node = member.control ?? member.unit;
      for (const name of ['aria-selected', 'aria-pressed', 'aria-checked']) {
        if (node.hasAttribute(name)) return node.getAttribute(name) === 'true' ? 1 : 0;
      }
      const current = node.getAttribute('aria-current') ?? member.unit.getAttribute('aria-current');
      return current !== null && current !== 'false' ? 1 : null;
    });
    if (aria.some(value => value !== null)) {
      const selected = aria.map((value, at) => (value === 1 ? at : -1)).filter(at => at >= 0);
      if (selected.length > 0 || aria.every(value => value !== null)) return result(selected, 'aria');
    }
    const active = looks ? focusedNode() : null;
    const unread = members.map(member => suspect(member.unit, active) || (member.control !== null && suspect(member.control, active)));
    const unreadAt = unread.map((value, at) => (value ? at : -1)).filter(at => at >= 0);
    const disabled = members.map(member => disabledOf(member.control) || disabledOf(member.unit));
    const restAlike = () => remember({ ...base, selected: [], chosen: [], stateFrom: null, restAlike: true, unreadAt,
      pointedAt: unreadAt[0] });
    const tokenSets = members.map(member => new Set([...tokensOf(member.unit), ...(member.control !== member.unit ? tokensOf(member.control) : [])]));
    const differingAmong = ats => [...new Set(ats.flatMap(at => [...tokenSets[at]]))].filter(token => ats.some(at => !tokenSets[at].has(token)));
    const everyone = members.map((member, at) => at);
    // READING FIVE (0.10.4): the lone one, by structure and never by a word: three or more like members, exactly one of
    // them carrying class tokens none of the others carry (one at least no build tool made); that one enabled and read
    // (not under the pointer or the focus), no submit among them; at either end of the row only when one of those
    // tokens also stands elsewhere on the page between two siblings (a token that only says first or last stands at an
    // end). Only describe's facts take it (widgetFacts), where nothing else says the row's chosen one.
    base.lone = -1;
    if (members.length >= 3 && !members.some(member => /^(?:submit|reset)$/u.test(`${(member.control ?? member.unit).getAttribute?.('type') ?? ''}`)
      && (member.control ?? member.unit).localName === 'button')) {
      const counts = new Map();
      for (const set of tokenSets) for (const token of set) counts.set(token, (counts.get(token) ?? 0) + 1);
      const own = tokenSets.map(set => [...set].filter(token => counts.get(token) === 1));
      const carriers = everyone.filter(at => own[at].length > 0);
      const at = carriers.length === 1 ? carriers[0] : -1;
      const named = at >= 0 ? own[at].filter(token => !generated(token) && stateToken(token)) : [];
      const between = token => {
        try {
          return [...(members[at].unit.ownerDocument?.querySelectorAll?.(`.${CSS.escape(token)}`) ?? [])].slice(0, 64)
            .some(node => !members.some(member => member.unit.contains(node)) && node.previousElementSibling && node.nextElementSibling);
        } catch { return false; }
      };
      if (named.length > 0 && !unread[at] && !disabled[at] && ((at > 0 && at < members.length - 1) || named.some(between))) base.lone = at;
    }
    const stateTokens = differingAmong(everyone).filter(stateToken);
    if (stateTokens.length > 0) {
      const carriers = tokenSets.map((set, at) => (stateTokens.some(token => set.has(token)) ? at : -1)).filter(at => at >= 0);
      const readable = carriers.filter(at => !unread[at]);
      if (readable.length > 0 && readable.length < members.length) {
        return result(readable, 'class', unreadAt.length > 0 ? { unreadAt } : {});
      }
      if (readable.length === 0 && unreadAt.length > 0) { const alike = restAlike(); alike.stateFrom = 'class'; return alike; }
      return result([], null);
    }
    // By look alone: the enabled members alike in every class a person
    // could name (a disabled one's own classes — sold-out — are its own),
    // three or more of them, none a submit; the unreadable ones have no vote.
    const enabled = everyone.filter(at => !disabled[at]);
    if (enabled.length < 3 || differingAmong(enabled).some(token => !generated(token))
      || members.some(member => /^(?:submit|reset)$/u.test(`${(member.control ?? member.unit).getAttribute?.('type') ?? ''}`)
        && (member.control ?? member.unit).localName === 'button')) return result([], null);
    const signatures = members.map(member => `${lookOf(member.control ?? member.unit)}#${member.control && member.control !== member.unit ? lookOf(member.unit) : ''}`);
    if (enabled.some(at => signatures[at] === '#')) return result([], null);
    const voters = enabled.filter(at => !unread[at]);
    const counts = new Map();
    for (const at of voters) counts.set(signatures[at], (counts.get(signatures[at]) ?? 0) + 1);
    if (counts.size === 1 && unreadAt.some(at => !disabled[at]) && voters.length >= 2) {
      const alike = restAlike();
      alike.stateFrom = 'style';
      return alike;
    }
    if (voters.length < 3 || counts.size !== 2) return result([], null);
    const odd = [...counts].find(([, count]) => count === 1)?.[0];
    if (odd === undefined) return result([], null);
    return result([voters.find(at => signatures[at] === odd)], 'style', unreadAt.length > 0 ? { unreadAt } : {});
  };
  // READING FIVE (0.10.4): whether this member is its row's lone one (groupRead's, read once a row).
  const loneOf = element => {
    const group = groupRead(element);
    return !!group && group.restAlike !== true && group.lone >= 0 && group.controls.indexOf(element) === group.lone;
  };
  // One member's place in its row, with the row's reading — a chosen one
  // said by a class or a look kept only where the row is one to choose in.
  const groupOf = element => {
    const group = groupRead(element);
    const index = group ? group.controls.indexOf(element) : -1;
    if (index < 0) return null;
    const unit = unitOf(element);
    const choiceRow = choiceRowFor(element, unit, unit.parentElement);
    if (!choiceRow && group.stateFrom !== 'aria' && (group.stateFrom !== null || group.restAlike === true)) {
      return { size: group.size, controls: group.controls, names: group.names, selected: [], chosen: [], stateFrom: null, index, choiceRow };
    }
    return { ...group, index, choiceRow };
  };
  // The state a widget holds, or null: `kind`, `on` (true, false, or null
  // when it cannot be read), `stateFrom`, and for one of a group the words of
  // the chosen one(s) (`chosen`) and of every member (`names`).
  const stateOf = element => {
    if (!element?.getAttribute) return null;
    const role = roles(element)[0] ?? '';
    const expanded = element.hasAttribute('aria-expanded') ? { expanded: element.getAttribute('aria-expanded') === 'true' } : {};
    if (element.hasAttribute('aria-pressed')) {
      return { kind: 'toggle', on: element.getAttribute('aria-pressed') === 'true', stateFrom: 'aria', ...expanded };
    }
    if (hasRole(element, 'switch', 'checkbox', 'menuitemcheckbox', 'menuitemradio', 'radio') && element.hasAttribute('aria-checked')) {
      return { kind: role, on: element.getAttribute('aria-checked') === 'true', stateFrom: 'aria', ...expanded };
    }
    if (element.localName === 'input' && ['checkbox', 'radio'].includes(`${element.type}`)) {
      return { kind: element.type, on: element.checked === true, stateFrom: 'aria', ...expanded };
    }
    if (hasRole(element, 'tab', 'option', 'treeitem', 'gridcell', 'row') && element.hasAttribute('aria-selected')) {
      const group = groupOf(element);
      return { kind: role, on: element.getAttribute('aria-selected') === 'true', stateFrom: 'aria', ...expanded,
        ...(group?.chosen?.length ? { chosen: group.chosen } : {}), ...(group?.names ? { names: group.names, at: group.index, of: group.size } : {}) };
    }
    const group = groupOf(element);
    if (group && (group.stateFrom !== null || group.restAlike === true)) {
      const kind = hasRole(element, 'tab') ? 'tab' : hasRole(element, 'option') ? 'option' : 'group';
      const unread = (group.unreadAt ?? []).includes(group.index);
      return { kind, on: unread ? null : group.selected.includes(group.index), stateFrom: group.stateFrom, chosen: group.chosen,
        names: group.names, at: group.index, of: group.size, ...(group.choiceRow ? { choiceRow: true } : {}),
        ...(group.restAlike === true ? { restAlike: true, pointed: unread } : unread ? { pointed: true } : {}), ...expanded };
    }
    // A lone switch that says its state only by a class token.
    if (hasRole(element, 'switch', 'checkbox')) {
      const own = tokensOf(element).some(stateToken);
      return { kind: role, on: own ? true : null, ...(own ? { stateFrom: 'class' } : {}), ...expanded };
    }
    if (hasRole(element, 'tab', 'option', 'menuitemradio')) {
      return { kind: role, on: null, ...expanded, ...(group?.names ? { names: group.names, at: group.index, of: group.size } : {}) };
    }
    return Object.keys(expanded).length > 0 ? { kind: 'disclosure', on: null, ...expanded } : null;
  };
  // A row of stars read as filled/total: glyphs that say it (★ and ☆); else
  // a token some carry that says filled (on, active, filled, full…) or empty
  // (off, empty, outline…); else two looks, the first ones' and the rest's.
  // Filled from the start of the row, or it is not said.
  const FULL = /^[★⭐🌟✭✮✯✪]$/u;
  const EMPTY = /^[☆✩✫✬]$/u;
  const STAR = /[★⭐🌟✭✮✯✪☆✩✫✬]/u;
  const FILLED_WORDS = new Set(['on', 'active', 'filled', 'fill', 'full', 'selected', 'checked', 'lit', 'rated', 'gold', 'yellow', 'colored', 'coloured', 'highlighted', 'highlight']);
  const EMPTY_WORDS = new Set(['off', 'empty', 'outline', 'outlined', 'o', 'blank', 'inactive', 'unfilled', 'none', 'gray', 'grey', 'unrated']);
  const ratingOf = stars => {
    const total = stars.length;
    const glyphs = stars.map(star => squash(star.textContent));
    const prefix = filled => filled.every((value, at) => at === 0 || !value || filled[at - 1]);
    const count = filled => (prefix(filled) ? filled.filter(Boolean).length : null);
    if (glyphs.every(glyph => FULL.test(glyph) || EMPTY.test(glyph)) && glyphs.some(glyph => EMPTY.test(glyph))) {
      return count(glyphs.map(glyph => FULL.test(glyph)));
    }
    const sets = stars.map(star => new Set([...tokensOf(star), ...tokensOf(star.firstElementChild)]));
    const differing = [...new Set(sets.flatMap(set => [...set]))].filter(token => sets.some(set => !set.has(token)));
    const full = differing.filter(token => partsOf(token).some(part => FILLED_WORDS.has(part)));
    const empty = differing.filter(token => partsOf(token).some(part => EMPTY_WORDS.has(part)));
    if (full.length > 0 || empty.length > 0) {
      const filled = sets.map(set => (full.length > 0 ? full.some(token => set.has(token)) : !empty.some(token => set.has(token))));
      const halves = sets.filter(set => [...set].some(token => partsOf(token).includes('half'))).length;
      const whole = count(filled);
      return whole === null ? null : whole + (halves === 1 && !filled[whole] ? 0.5 : 0);
    }
    if (!looks) return null;
    const looked = stars.map(star => { const style = styleOf(star); return style ? `${style.color}|${style.fill}|${style.opacity}` : ''; });
    const kinds = [...new Set(looked)];
    if (kinds.length === 2 && looked[0] !== looked[total - 1]) return count(looked.map(look => look === looked[0]));
    if (kinds.length === 1 && glyphs.every(glyph => FULL.test(glyph))) return total;
    return null;
  };
  const starsRead = (root, text, budget = null) => {
    if (!root?.ownerDocument || !STAR.test(text)) return text;
    const doc = root.ownerDocument;
    const until = budget?.until ?? Date.now() + 40;
    const walker = doc.createTreeWalker(root, 4);
    const holders = [];
    const seenHolders = new Set();
    // A small part (a cell) is always read whole; a large one within the
    // caller's time.
    for (let node = walker.nextNode(), visited = 0; node && visited < 6_000 && !(visited % 256 === 255 && Date.now() > until);
      node = walker.nextNode(), visited += 1) {
      if (!FULL.test(squash(node.data)) && !EMPTY.test(squash(node.data))) continue;
      const star = unitOf(node.parentElement);
      const holder = star?.parentElement;
      if (!holder || seenHolders.has(holder)) continue;
      seenHolders.add(holder);
      holders.push(holder);
      if (holders.length >= 400) break;
    }
    let cursor = 0;
    const boxes = holders.map(holder => holder.getBoundingClientRect?.() ?? null);
    for (const [at, holder] of holders.entries()) {
      const stars = [...holder.children].filter(child => STAR.test(squash(child.textContent)) && squash(child.textContent).length <= 2 && shown(child));
      if (stars.length < 3 || stars.length > 10 || new Set(stars.map(star => star.localName)).size !== 1) continue;
      // Two rows laid one over the other (a filled row clipped over an
      // empty one) are read by neither.
      const box = boxes[at];
      if (box && boxes.some((other, index) => index !== at && other && other.width > 0 && Math.abs(other.left - box.left) < 4
        && Math.abs(other.top - box.top) < 4)) continue;
      const filled = ratingOf(stars);
      if (filled === null) continue;
      const pattern = new RegExp(stars.map(star => squash(star.textContent).replace(/[.*+?^${}()|[\]\\]/gu, mark => `\\${mark}`)).join('\\s*'), 'u');
      const found = pattern.exec(text.slice(cursor));
      if (!found) continue;
      const start = cursor + found.index;
      const said = `${filled}/${stars.length} stars`;
      text = `${text.slice(0, start)}${said}${text.slice(start + found[0].length)}`;
      cursor = start + said.length;
    }
    return text;
  };
  // An icon font's ligature in words read (open_in_new, delete): a picture,
  // said as the marker it is ("[open in new]"), in the order the page shows
  // them. Bounded: 6,000 elements looked at, 200 ligatures, the caller's time.
  const LIGATURE_SHAPE = /^[a-z0-9_]{2,40}$/u;
  const ligaturesRead = (root, text, budget = null) => {
    if (!root?.querySelectorAll || !/[a-z]/u.test(text)) return text;
    const until = budget?.until ?? Date.now() + 30;
    const marks = [];
    let looked = 0;
    const TAGS = new Set(['span', 'i', 'em', 'b', 'div']);
    const walker = root.ownerDocument?.createTreeWalker?.(root, 1);
    for (let node = walker?.nextNode(); node; node = walker.nextNode()) {
      if ((looked += 1) > 6_000 || marks.length >= 200 || (looked % 256 === 0 && Date.now() > until)) break;
      if (!(TAGS.has(node.localName) || iconish(node)) || node.childElementCount !== 0) continue;
      const words = squash(node.textContent);
      if (!LIGATURE_SHAPE.test(words) || !/[a-z]/u.test(words)) continue;
      if (ligatureOf(node)) marks.push(words);
    }
    let cursor = 0;
    for (const word of marks) {
      const found = new RegExp(`(^|[^A-Za-z0-9_])${word}(?![A-Za-z0-9_])`, 'u').exec(text.slice(cursor));
      if (!found) continue;
      const start = cursor + found.index + found[1].length;
      const said = `[${word.replace(/_/gu, ' ')}]`;
      text = `${text.slice(0, start)}${said}${text.slice(start + word.length)}`;
      cursor = start + said.length;
    }
    return text;
  };
  // Every reader here is a guess made safe: one that cannot read a page's
  // shape answers nothing (null, the words as they were), never a throw that
  // blinds the look it serves.
  const safely = (read, fallback) => (...args) => { try { return read(...args); } catch { return typeof fallback === 'function' ? fallback(...args) : fallback; } };
  return { iconName: safely(iconName, null), stateOf: safely(stateOf, null), groupOf: safely(groupOf, null), loneOf: safely(loneOf, false),
    starsRead: safely(starsRead, (root, text) => text), ligaturesRead: safely(ligaturesRead, (root, text) => text), ratingOf: safely(ratingOf, null), stateToken, iconOfToken, iconOfTokens, wordsOf,
    ligatureOf: safely(ligatureOf, ''), iconish, useLooks, useMask, CONTROL };
}

// Shared by describe and activation's isolated readers. A picture can name
// its owning control even when it has no text nodes at all.
export function imageControlName(element) {
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  // Whether it says words: its text, but for a <noscript> that holds its
  // markup as one run of text while scripts run (a lazy picture's fallback):
  // no words a person sees, never a name that hides its picture's.
  const saysWords = () => {
    if (!norm(element.textContent)) return false;
    if (!element.querySelector?.('noscript')) return true;
    let looked = 0;
    const walk = (node, depth) => {
      for (const child of node.childNodes ?? []) {
        if ((looked += 1) > 2_000) return true;
        if (child.nodeType === 3 && norm(child.data)) return true;
        if (child.nodeType === 1 && depth < 32 && !(`${child.tagName}`.toUpperCase() === 'NOSCRIPT' && !(child.children?.length > 0))
          && walk(child, depth + 1)) return true;
      }
      return false;
    };
    return walk(element, 0);
  };
  // A picture supplies only a missing name; it is never a second alias for
  // a control already named by its text or explicit label.
  if (!['IMG', 'INPUT'].includes(element.tagName) && (saysWords()
    || norm(element.getAttribute('aria-label')) || norm(element.getAttribute('aria-labelledby'))
    || [...(element.labels ?? [])].some(label => norm(label.textContent)))) return '';
  const picture = element.tagName === 'IMG' || (element.tagName === 'INPUT' && element.type === 'image')
    ? element : element.querySelector?.('img[aria-label], img[alt]');
  return picture ? norm(picture.getAttribute('aria-label')) || norm(picture.getAttribute('alt')) : '';
}

export function openedLayer(layer, active) {
  const holds = (outer, node) => {
    for (let at = node; at; at = at.parentNode ?? at.host ?? null) if (at === outer) return true;
    return false;
  };
  const doc = layer.ownerDocument;
  // O2: a dialog at or inside the box, around the focus — or an open popover.
  const declared = active?.closest?.('[role~="dialog"], [role~="alertdialog"], [aria-modal="true"], dialog[open]') ?? null;
  if (declared !== null && holds(layer, declared)) return true;
  try { if (layer.matches(':popover-open')) return true; } catch { /* an engine without popovers */ }
  // O3: an opener outside it names it, or (a body child) sits beside and lined up with it.
  const box = layer.getBoundingClientRect();
  const portal = layer.parentElement === doc.body
    && !layer.matches('form, aside, [role~="complementary"], [role~="form"]')
    && !layer.querySelector('form, iframe, textarea, [contenteditable="true"]');
  let looked = 0;
  for (const opener of doc.querySelectorAll('input:not([type="hidden"]), textarea, select, [role~="combobox"], [contenteditable="true"], [aria-expanded="true"]')) {
    if ((looked += 1) > 200) break;
    if (holds(layer, opener)) continue;
    const root = opener.getRootNode?.() ?? doc;
    const named = [opener.getAttribute('aria-controls'), opener.getAttribute('aria-owns')].filter(Boolean)
      .flatMap(ids => ids.split(/\s+/u)).map(id => root.getElementById?.(id) ?? doc.getElementById(id)).filter(Boolean);
    if (named.some(target => holds(layer, target))) return true;
    if (!portal) continue;
    const field = opener.getBoundingClientRect();
    if (!(field.width > 0 && field.height > 0)) continue;   // a hidden field anchors nothing
    const beside = box.top - field.bottom <= 24 && field.top - box.bottom <= 24 && box.left < field.right + 24 && box.right > field.left - 24;
    const aligned = Math.abs(box.left - field.left) <= 24 || Math.abs(box.right - field.right) <= 24;
    if (beside && aligned) return true;
  }
  return false;
}

export function picturesSaying(node, phrase, parts = false) {
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const view = node.ownerDocument?.defaultView;
  const shown = part => part.hidden !== true && view?.getComputedStyle(part)?.display !== 'none';
  // Check its own name before walking any descendants.
  if (['aria-label', 'aria-labelledby', 'title'].some(name => normalize(node.getAttribute?.(name)))) return parts ? [] : 0;
  // Its own words (a picture's description is none of them), as imageControlAction reads them.
  const said = part => [...(part.childNodes ?? [])].some(child => child.nodeType === 3 ? normalize(child.data) !== ''
    : child.nodeType === 1 && !['img', 'svg'].includes(child.localName) && shown(child) && said(child));
  // A control named by its own words, label or tooltip is one control, whatever pictures it holds.
  if (said(node)) return parts ? [] : 0;
  const own = node.getBoundingClientRect();
  const meets = (one, other) => one.left < other.right && one.right > other.left && one.top < other.bottom && one.bottom > other.top;
  const kept = [];
  let looked = 0;
  for (const part of node.querySelectorAll('img, svg, [aria-label], [title]')) {
    const name = part.tagName === 'IMG' ? part.getAttribute('aria-label') || part.getAttribute('alt')
      : part.getAttribute('aria-label') ?? part.getAttribute('title') ?? (part.localName === 'svg' ? part.querySelector('title')?.textContent : null);
    if (normalize(name) !== phrase) continue;
    if ((looked += 1) > 64) break;
    if (part.getClientRects().length === 0) continue;
    const style = view?.getComputedStyle(part);
    if (style?.visibility === 'hidden' || style?.pointerEvents === 'none') continue;   // no press can land on it
    const box = part.getBoundingClientRect();
    // A slide clipped outside its wrapper cannot receive a centre press on it.
    if (box.width < 1 || box.height < 1 || !meets(box, own)) continue;
    // One picture: nested in another counted one, or drawn in the same box (within 1 px).
    if (kept.some(other => other.part.contains(part) || part.contains(other.part))) continue;
    if (kept.some(other => ['left', 'top', 'width', 'height'].every(edge => Math.abs(other.box[edge] - box[edge]) < 1))) continue;
    kept.push({ part, box });
  }
  return parts ? kept.map(item => item.part) : kept.length;
}

// Whether a press on this control must show its effect before it is called
// done (browser-page-surface-actions: imageActivationResult): only when its
// name comes from its picture — an img's alt, aria-label or title, or an
// image input's alt. A control named by its own words, aria-label,
// aria-labelledby, title or label is an ordinary control whatever pictures
// it holds (a decorative alt="" names nothing), confirmed as any press is.
// Apart from imageControlName, which says whether a picture lends a name.
export function imageControlAction(element) {
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const shown = node => {
    if (node.hidden === true || node.getAttribute?.('aria-hidden') === 'true') return false;
    const style = node.ownerDocument?.defaultView?.getComputedStyle?.(node);
    return style?.display !== 'none' && style?.visibility !== 'hidden';
  };
  // The words it shows (a picture's description is none of them).
  const said = node => [...(node.childNodes ?? [])].map(child => (child.nodeType === 3 ? child.data ?? ''
    : child.nodeType === 1 && !['img', 'svg'].includes(child.localName) && shown(child) ? said(child) : '')).join(' ');
  const pictureName = node => norm(node.getAttribute('aria-label')) || norm(node.getAttribute('alt')) || norm(node.getAttribute('title'));
  // Words it is labelled by elsewhere (its own picture, pointed at, is not).
  const lent = id => {
    const named = element.getRootNode?.()?.getElementById?.(id) ?? element.ownerDocument?.getElementById?.(id);
    if (!named || (named.tagName === 'IMG' && element.contains(named))) return false;
    return !!(norm(named.textContent) || norm(named.getAttribute?.('aria-label')) || norm(named.getAttribute?.('title')));
  };
  if (element.tagName === 'IMG') return pictureName(element) !== '';
  if (norm(said(element)) || norm(element.getAttribute('aria-label')) || norm(element.getAttribute('title'))
    || `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).some(lent)
    || [...(element.labels ?? [])].some(label => norm(label.textContent))) return false;
  if (element.tagName === 'INPUT') return `${element.type ?? ''}`.toLowerCase() === 'image' && norm(element.getAttribute('alt')) !== '';
  // Any picture in it that has a name, shown or not: imageControlName lends
  // a hidden one's name too, and a press found by it must show its effect.
  return [...(element.querySelectorAll?.('img') ?? [])].some(picture => pictureName(picture) !== '');
}

// A nested calendar label or gridcell names its one native button. Do not
// borrow a row/month label that owns several buttons, or replace the button
// with the larger cell's hit box.
export function owningButtonNames(element) {
  if (element.tagName !== 'BUTTON') return [];
  const names = [...element.querySelectorAll('[aria-label]')]
    .filter(node => node.closest('button') === element && node.tagName !== 'IMG')
    .map(node => `${node.getAttribute('aria-label') ?? ''}`.trim()).filter(Boolean);
  for (let node = element.parentElement, depth = 0; node && depth < 4; node = node.parentElement, depth += 1) {
    if (node.matches('body, html, main, button, a[href], input, form, [role~="grid"], [role~="dialog"]')) break;
    const buttons = node.querySelectorAll('button');
    if (buttons.length !== 1 || buttons[0] !== element) break;
    const name = `${node.getAttribute('aria-label') ?? ''}`.trim();
    if (name) names.push(name);
  }
  return names;
}

// What a control or a link that shows no words is called: a verbatim copy of src/pure/wordless-name.mjs's
// wordlessName (see wordless-name.spec.md there), inlined into the page's reading (__APC_WORDLESS_NAME__). The
// surface model keeps one local dependency (canonical-json), so the rule is copied here rather than imported;
// tests/pure-wordless-name-vectors.test.mjs checks the copy is the module's own source, byte for byte.
function wordlessName(input) {
  const rules = wordlessName.rules ??= (() => {
    const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value);
    // How a wordless control may be named (the widget reader's cascade, src/browser-kernel-surface-model.mjs iconName).
    const SOURCES = ['describedby', 'tooltip', 'sprite', 'icon', 'data-icon', 'testid', 'name', 'id', 'file', 'hidden-label', 'part', 'place', 'context', 'type'];
    // The words as a person reads them: compatibility forms folded, one space.
    const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
    const text = value => value === undefined || value === null || typeof value === 'string';

    // link: { words, hidden?, icon?: { name, from } | null, twinNamed? } → { keep, name?, from? }.
    const link = input => {
      const { words = '', hidden = '', icon = null, twinNamed = false } = input;
      if (!text(words) || !text(hidden) || typeof twinNamed !== 'boolean'
        || !(icon === null || (plain(icon) && typeof icon.name === 'string' && typeof icon.from === 'string'))) return { error: 'bad_input' };
      const own = squash(words);
      // A link that says its words is named by them, as ever.
      if (own) return { keep: true, name: own };
      // A link with no words beside one that says them, to the same address in one item: the card's title link names
      // that destination; the picture is not listed again.
      if (twinNamed) return { keep: false };
      const held = squash(hidden);
      if (held) return { keep: true, name: held };
      const named = icon === null ? '' : squash(icon.name);
      if (named && named.length <= 80 && SOURCES.includes(icon.from)) return { keep: true, name: named, from: icon.from };
      return { keep: false };
    };

    // The words of a token: its parts split at separators and at a lower-case letter before a capital.
    const partsOf = token => `${token ?? ''}`.replace(/([a-z])([A-Z])/gu, '$1 $2').toLowerCase().split(/--|__|[-_\s:]+/u).filter(Boolean);
    // A word a build tool made rather than a person: one holding a digit (an index, a hash that mixes digits with
    // letters: a1b2c3, 3f9e2c1d), or four or more letters with no vowel (xkcdqz). Letters alone are a word, hex or
    // not (decade, facade); three are a word too (SKU, BBQ).
    const generatedWord = word => /\d/u.test(word) || (word.length >= 4 && !/[aeiouy]/u.test(word));
    // Words a developer's token says (close-button → close, iconCart → cart): no generated word, no structural word,
    // a word of three letters at least.
    const NOISE = new Set(['btn', 'button', 'buttons', 'icon', 'icons', 'ico', 'ic', 'svg', 'img', 'image', 'pic', 'link', 'lnk', 'el', 'elem',
      'element', 'component', 'comp', 'wrapper', 'wrap', 'container', 'inner', 'outer', 'js', 'qa', 'test', 'testid', 'cy', 'data', 'id', 'ui',
      'the', 'an', 'of', 'and', 'or', 'for', 'to', 'ctrl', 'control', 'trigger', 'handler', 'clickable', 'sm', 'md', 'lg', 'xl', 'xs',
      'small', 'medium', 'large', 'primary', 'secondary', 'tertiary', 'default', 'outline', 'outlined', 'filled', 'fill', 'solid', 'regular',
      'light', 'dark', 'white', 'black', 'round', 'rounded', 'sharp', 'line', 'bold', 'thin', 'duotone', 'px', 'fw', 'inline', 'glyph',
      'sprite', 'symbol', 'symbols', 'active', 'selected', 'hover', 'focus', 'disabled', 'enabled', 'show', 'hide']);
    const wordsOf = (value, strict = false) => {
      const all = partsOf(value);
      // A value holding a generated word is generated whole (an id a framework made); elsewhere such words are only
      // left out.
      if (strict && all.some(generatedWord)) return '';
      const words = all.filter(word => !NOISE.has(word) && !generatedWord(word));
      if (!words.some(word => word.length >= 3 || word === 'x')) return '';
      return words.slice(0, 4).join(' ');
    };
    // Words that say "an icon" in a class's name.
    const ICON_WORDS = new Set(['icon', 'icons', 'glyph', 'glyphs', 'symbols']);
    // A family's style, size or layout word, never an icon's name: fa-lg, bi-fill, p-button-icon-only.
    const MODIFIERS = '\\d*x|lg|xs|sm|md|xl|\\dxl|fw|spin|pulse|beat|bounce|fade|shake|flip(?:-[a-z]+)?|rotate-\\d+|swap-opacity|border|pull-(?:left|right)'
      + '|inverse|stack(?:-\\dx)?|li|ul|layers(?:-[a-z]+)?|solid|regular|light|thin|duotone|brands|outline|outlined|filled|fill|line|bold|round'
      + '|rounded|sharp|two-?tone|size-[\\w-]+|primary|secondary|white|black|muted|inline|icon|svg|wrapper|container|button|btn|o|s|m|mini|micro';
    const MODIFIER = new RegExp(`^(?:${MODIFIERS})$`, 'u');
    // Before 17 Oct 2026 `only` named a control (p-button-icon-only → "only"): a layout word now.
    const MODIFIER_NOW = new RegExp(`^(?:${MODIFIERS}|only)$`, 'u');
    // A utility framework's class families (Tailwind's: bg-surface-0, text-surface-500, border-surface, p-4): a
    // colour, a size, a place — never an icon family, however many of them a control carries.
    const UTILITIES = new Set(['bg', 'text', 'border', 'ring', 'shadow', 'outline', 'divide', 'fill', 'stroke', 'from', 'via', 'to',
      'decoration', 'accent', 'caret', 'placeholder', 'rounded', 'font', 'leading', 'tracking', 'w', 'h', 'size', 'min', 'max', 'p', 'px',
      'py', 'pt', 'pr', 'pb', 'pl', 'ps', 'pe', 'm', 'mx', 'my', 'mt', 'mr', 'mb', 'ml', 'ms', 'me', 'gap', 'space', 'inset', 'top',
      'right', 'bottom', 'left', 'start', 'end', 'z', 'opacity', 'transition', 'duration', 'ease', 'delay', 'animate', 'scale', 'rotate',
      'translate', 'skew', 'origin', 'cursor', 'select', 'items', 'justify', 'content', 'self', 'place', 'order', 'basis', 'grow',
      'shrink', 'overflow', 'overscroll', 'object', 'aspect', 'columns', 'col', 'row', 'grid', 'flex', 'auto', 'break', 'box', 'float',
      'clear', 'blur', 'brightness', 'contrast', 'drop', 'grayscale', 'hue', 'invert', 'saturate', 'sepia', 'backdrop', 'sr', 'line',
      'underline', 'indent', 'align', 'whitespace', 'list', 'table', 'transform', 'will', 'touch', 'snap', 'scroll', 'pointer', 'resize',
      'appearance', 'isolation', 'mix', 'inline', 'block', 'not', 'group', 'peer', 'focus', 'hover', 'active', 'disabled', 'dark']);
    const cleanIcon = (rest, modifier) => {
      const words = `${rest}`.split('-').filter(Boolean);
      while (words.length > 1 && modifier.test(words[0])) words.shift();
      while (words.length > 1 && /^(?:line|fill|outline|filled|solid|o|alt)$/u.test(words.at(-1))) words.pop();
      const joined = words.join('-');
      return modifier.test(joined) ? '' : wordsOf(joined);
    };
    // An icon's own name in its classes, by their shape alone: a family's token and that family's name token ("x
    // x-trash", "xs x-trash", "x-solid x-trash"), a token whose first word holds "icon" ("myicon-o-trash",
    // "icon-cart", "some-icon-trash"), or an "i-" token ("i-set-trash"). Now: a variant or an arbitrary value
    // (hover:x, [&_i]:x, bg-(--x), w-1/2, size-8!) is no token of a name, a button's style token is none either, and a
    // utility family is no icon family.
    // An icon word inside a component's own name (MuiSvgIcon, MuiIconButton, ActionIcon: written as one word, a capital
    // "Icon" after a letter or before a capital) says which component a token styles, and the words after it name its
    // slot or modifier (MuiIconButton-root, -sizeMedium; mantine-ActionIcon-root): never an icon's name. (Before 17 Oct
    // 2026 the control's own classes were read after its icon's for a day; read first again, "root" named it.)
    const componentIcon = token => {
      const segment = `${token}`.split(/--|__|[-_\s:]+/u).find(part => partsOf(part).some(word => ICON_WORDS.has(word)));
      return segment !== undefined && /[a-z\d]Icon|Icon[A-Z]/u.test(segment);
    };
    const iconOfTokens = (tokens, legacy) => {
      const modifier = legacy ? MODIFIER : MODIFIER_NOW;
      const list = tokens.filter(Boolean).slice(0, 24);
      for (const token of list) {
        if (!legacy && /[:[\]()!/.#]/u.test(token)) continue;
        const dash = token.indexOf('-');
        if (dash <= 0) continue;
        const prefix = token.slice(0, dash);
        const rest = token.slice(dash + 1);
        const family = (legacy || !UTILITIES.has(prefix)) && list.some(other => other !== token && (other === prefix
          || (!other.includes('-') && other.startsWith(prefix) && other.length <= prefix.length + 2)
          || (other.startsWith(`${prefix}-`) && modifier.test(other.slice(prefix.length + 1)))));
        const iconWord = prefix.includes('icon') || ICON_WORDS.has(prefix);
        const inner = partsOf(token);
        // A button's own style token (ant-btn-circle, p-button-secondary, mat-button-wrapper): never its icon's name.
        if (!legacy && !iconWord && ['btn', 'button'].includes(inner[1])) continue;
        const at = inner.findIndex(word => ICON_WORDS.has(word));
        let name = '';
        if (prefix === 'i' && rest.includes('-')) name = cleanIcon(rest.slice(rest.indexOf('-') + 1), modifier);
        else if (family || iconWord) name = cleanIcon(rest, modifier);
        else if (at > 0 && at < inner.length - 1 && (legacy || !componentIcon(token))) name = cleanIcon(inner.slice(at + 1).join('-'), modifier);
        if (name) return name;
      }
      return '';
    };
    const tokenList = value => Array.isArray(value) && value.length <= 256 && value.every(token => typeof token === 'string');

    // controlText: a control's text is words only when it holds a letter or
    // number. A glyph alone (arrows, bullets, close or menu marks) leaves
    // the existing title/ARIA/icon naming tiers to say what it does.
    const controlText = input => typeof input.value === 'string'
      ? { words: /[\p{L}\p{N}]/u.test(squash(input.value)) ? squash(input.value) : '' }
      : { error: 'bad_input' };
    // words: { value, strict? } → { words }.
    const words = input => {
      if (typeof input.value !== 'string' || (input.strict !== undefined && typeof input.strict !== 'boolean')) return { error: 'bad_input' };
      return { words: wordsOf(input.value, input.strict === true) };
    };
    // testid: { value, held? } → { words }. The control's own test id: its words, as `words` reads them (close-button
    // → close); a node it holds (`held`): only an id that says it is an icon names it — an icon component's (MUI's
    // data-testid="DeleteIcon" → delete, icon-close → close) — never a badge's or a wrapper's.
    const testid = input => {
      if (typeof input.value !== 'string' || (input.held !== undefined && typeof input.held !== 'boolean')) return { error: 'bad_input' };
      if (input.held === true && !partsOf(input.value).some(word => ICON_WORDS.has(word))) return { words: '' };
      return { words: wordsOf(input.value) };
    };
    // tokens: { tokens, legacy? } → { name }; classes: { lists, legacy? } → { name, at } (at: the list that named it).
    const tokens = input => {
      if (!tokenList(input.tokens) || (input.legacy !== undefined && typeof input.legacy !== 'boolean')) return { error: 'bad_input' };
      return { name: iconOfTokens(input.tokens, input.legacy === true) };
    };
    const classes = input => {
      if (!Array.isArray(input.lists) || input.lists.length > 64 || !input.lists.every(tokenList)
        || (input.legacy !== undefined && typeof input.legacy !== 'boolean')) return { error: 'bad_input' };
      for (const [at, list] of input.lists.entries()) {
        const name = iconOfTokens(list, input.legacy === true);
        if (name) return { name, at };
      }
      return { name: '', at: null };
    };
    // fallback: { part?, slot?, place?: { at, of } | null, legacy? } → { name, from } or { name: null }.
    // A component's own name for its part (data-part="next"), never a structural one (root, trigger, item…).
    const STRUCTURAL = new Set(['root', 'trigger', 'item', 'items', 'content', 'part', 'slot', 'base', 'main', 'body', 'host', 'wrapper',
      'control', 'container', 'inner', 'outer', 'element', 'component', 'node', 'action', 'actions', 'section', 'start', 'end', 'self']);
    const partName = value => {
      if (typeof value !== 'string') return '';
      const said = wordsOf(value);
      return said && !said.split(' ').every(word => STRUCTURAL.has(word)) ? said : '';
    };
    const fallback = input => {
      const { part = null, slot = null, place = null, legacy = null } = input;
      const finite = value => Number.isSafeInteger(value) && value >= 0;
      if (!text(part) || !text(slot) || !text(legacy)
        || !(place === null || (plain(place) && finite(place.at) && finite(place.of) && place.at < place.of))) return { error: 'bad_input' };
      const named = partName(part) || partName(slot);
      if (named) return { name: named, from: 'part' };
      // Exactly two wordless controls in a carousel: the first goes back, the second on (the page's order).
      if (place !== null && place.of === 2) return { name: place.at === 0 ? 'previous' : 'next', from: 'place' };
      const old = squash(legacy);
      if (old) return { name: old, from: 'icon' };
      return { name: null };
    };
    // carousel: { words } → { carousel }. A holder whose words (its role description's, its data-scope's, its classes'
    // read as words) say a carousel or a slider library's name: its two wordless controls go back and on (fallback's
    // place).
    const CAROUSEL_WORDS = new Set(['carousel', 'slider', 'slideshow', 'swiper', 'slick', 'splide', 'glide', 'flickity', 'embla', 'siema']);
    const carousel = input => (Array.isArray(input.words) && input.words.length <= 512 && input.words.every(word => typeof word === 'string')
      ? { carousel: input.words.some(word => CAROUSEL_WORDS.has(word)) } : { error: 'bad_input' });
    // tier: { from } → { tier }. A name its part or its place gives (fallback's first two steps) says what the
    // control is in its component, not what a person reads on it: the last a phrase reaches.
    const FALLBACK_SOURCES = new Set(['part', 'place', 'context', 'type']);
    const tier = input => (typeof input.from === 'string' && SOURCES.includes(input.from)
      ? { tier: FALLBACK_SOURCES.has(input.from) ? 'fallback' : 'named' } : { error: 'bad_input' });
    // linkRank: { foreground?, download?, fileLike?, region?, unworded? } → { rank }. What an action just opened, then a
    // file to download (marked so, or a link whose words lead to a file), then the main content, the page (a dialog
    // too), its chrome; a link with no words a person sees half a step after the ones of its tier that say words — and
    // its address alone never makes it a download (a gallery's picture leading to its full-size file).
    const REGION_RANKS = { main: 2, page: 3, dialog: 3, nav: 4 };
    const linkRank = input => {
      const { foreground = false, download = false, fileLike = false, unworded = false, region = null } = input;
      if (![foreground, download, fileLike, unworded].every(flag => typeof flag === 'boolean')
        || !(region === null || (typeof region === 'string' && Object.hasOwn(REGION_RANKS, region)))) return { error: 'bad_input' };
      const rank = foreground ? 0 : download || (fileLike && !unworded) ? 1 : REGION_RANKS[region ?? 'page'];
      return { rank: rank + (unworded ? 0.5 : 0) };
    };
    return { plain, link, controlText, words, testid, tokens, classes, fallback, carousel, tier, linkRank };
  })();
  if (!rules.plain(input)) return { error: 'bad_input' };
  switch (input.op) {
    case 'link': return rules.link(input);
    case 'controlText': return rules.controlText(input);
    case 'words': return rules.words(input);
    case 'testid': return rules.testid(input);
    case 'tokens': return rules.tokens(input);
    case 'classes': return rules.classes(input);
    case 'fallback': return rules.fallback(input);
    case 'carousel': return rules.carousel(input);
    case 'tier': return rules.tier(input);
    case 'linkRank': return rules.linkRank(input);
    default: return { error: 'unknown_op' };
  }
}
export const pageWordlessName = wordlessName;

// PRESS27-E's menu opener panel, one test for the compile and for hover
// (COMPILEMENU28): an opener's holder's first child that is a list or block
// holding links or controls, and whether it is laid out but not shown
// (display none, visibility hidden, opacity 0, or clipped to nothing).
// Self-contained: serialized into page functions.
export function openerPanelOf(holder) {
  return [...(holder?.children ?? [])].find(child => child.matches('ul, ol, div, section, nav, [role~="menu"], [role~="group"]')
    && child.querySelector('a[href], button, [role~="menuitem"], [role~="link"], [role~="button"]')) ?? null;
}
export function openerPanelUnshown(panel) {
  const style = panel.ownerDocument.defaultView.getComputedStyle(panel);
  if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) return true;
  const box = panel.getBoundingClientRect();
  const clipped = axis => ['hidden', 'clip'].includes(style[`overflow${axis}`] || style.overflow);
  return clipped('Y') && box.height <= 2 || clipped('X') && box.width <= 2;
}
// COMPILEMENU28 fix 1: whether a compiled item of an open panel is shown now —
// it has a box, its own visibility is not hidden (inherited, so a flyout still
// shut hides its items), and nothing from it up to the panel is display none
// or transparent (a nested flyout still at opacity 0). Fix 2: and a person
// could point at it — its centre hits it (in its own root: a shadow root's
// items hit there), so a flyout shut by position (left: -9999px), a clip-path
// or a zero-height clipping box says nothing, as main did. Self-contained:
// serialized into the hover's one read after its settle.
export function openerItemShown(item, panel) {
  if (!item?.isConnected || !panel?.contains?.(item) || !(item.getClientRects?.().length > 0)) return false;
  const box = item.getBoundingClientRect();
  const view = item.ownerDocument.defaultView;
  if (!(box.width > 0 && box.height > 0) || ['hidden', 'collapse'].includes(view.getComputedStyle(item).visibility)) return false;
  for (let at = item, hops = 0; at && hops < 64; at = at.parentElement, hops += 1) {
    const style = view.getComputedStyle(at);
    if (style.display === 'none' || Number(style.opacity) === 0) return false;
    if (at === panel) {
      // (A document with no layout to hit-test — a DOM built without a page — skips the point test.)
      const root = typeof item.getRootNode === 'function' ? item.getRootNode() : null;
      const where = typeof root?.elementFromPoint === 'function' ? root : item.ownerDocument;
      if (typeof where?.elementFromPoint !== 'function') return true;
      const hit = where.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
      return Boolean(hit) && (hit === item || (typeof item.contains === 'function' && item.contains(hit)));
    }
  }
  return false;
}

// COLDSTART (0.10.3): the text is composed when it is first read (the driver sends it to the page) and compiled here
// only if the function is called here (src/page-function-text.mjs); it was composed and compiled for every call at
// module load, 59 of them at each owner start.
export function composeSecretPageFunction(source) {
  return lazyPageFunction(() => composeSecretPageText(source));
}

function composeSecretPageText(source) {
  // Each part is put in with a function, so no `$` in its source is ever
  // read as a replacement pattern.
  let text = source.toString().replace(/function ([A-Za-z0-9_]+)Source\(/u, 'function $1(');
  // A function that holds its own widget reader (declared `widget`, before
  // the contract) lends it to the contract: one copy of it, not two.
  const lent = /const widget = __APC_WIDGET_READ__;/u.test(text)
    && text.indexOf('__APC_WIDGET_READ__') < text.indexOf('__APC_SECRET_DISPLAY_CONTRACT__');
  text = text
    // GRID23 (FC-0104): the labelled-grid reader (src/browser-page-grid-reader.mjs).
    .replaceAll('__APC_PAGE_GRIDS__', () => PAGE_GRIDS_TEXT)
    .replace('__APC_SECRET_DISPLAY_CONTRACT__', () => `(${secretDisplayContractSource})(${lent ? 'widget' : `(${widgetReadSource})(${choiceClassSource()}, (${wordlessName}), (${generatedId}))`})`)
    .replace('__APC_READ_CONTROL_TEXT__', () => `(${readControlText})`)
    .replace('__APC_WIDGET_READ__', () => `(${widgetReadSource})(${choiceClassSource()}, (${wordlessName}), (${generatedId}))`)
    .replaceAll('__APC_IMAGE_MAP__', () => `(${imageMapReader})()`)
    .replaceAll('__APC_FILE_INPUT_NAME__', () => `(${fileInputName})`)
    .replaceAll('__APC_ELEMENT_VISIBLE__', () => `(${pageElementVisible})`)
    // GHOSTLAYER32 (FC-0282): a dialog that is not on screen is no layer; a wall's words keep it (the vocabulary's own patterns, as sources).
    .replaceAll('__APC_DIALOG_GONE__', () => `(${pageDialogGone})`)
    // ONTOP01015: which modal dialogs are in front (src/pure/dialogs-in-front.mjs), and the census's consent test.
    .replaceAll('__APC_FRONT_DIALOGS__', () => frontDialogsSource())
    // ONTOP01015 D8: which menu is tied to which opener (src/pure/menu-opener.mjs).
    .replaceAll('__APC_MENU_OPENERS__', () => menuOpenersSource())
    .replaceAll('__APC_WALL_READING__', () => `((words) => (${pageWallReading})(words, ${JSON.stringify(wallProbeArgs({ requireNoForm: false }))}))`)
    .replaceAll('__APC_HELPER_FIELD__', () => `(${helperField})`)
    .replaceAll('__APC_SHADOW_DOCUMENT_POSITION__', () => `(${shadowDocumentPosition})`)
    .replaceAll('__APC_OPEN_SHADOW_QUERY__', () => `(${openShadowQuery})`)
    // REL0105-WINDOWS: the one region name rule (clickPhrase's within and describe's within).
    .replaceAll('__APC_NAMED_REGIONS__', () => `(${namedRegionsInPage})`)
    .replaceAll('__APC_REGION_NAME__', () => `(${regionNameInPage})`)
    .replaceAll('__APC_WITHIN_REGIONS__', () => `(${withinRegionsInPage})`)
    .replaceAll('__APC_FRAME_NAMED__', () => `(${frameNamedInPage})`)
    .replaceAll('__APC_WITHIN_MEMBER__', () => `(${withinRegionInPage})`)
    // (ONTOP01015: the page reader holds the one function once, as frontDialogsOf; its membership test shares it.)
    .replaceAll('__APC_WITHIN_MEMBER_SHARED__', () => `(${withinRegionInPageSharing('frontDialogsOf', 'menuOpenersOf')})`)
    .replaceAll('__APC_WITHIN_PRESENT__', () => `(${withinRegionPresentInDocument})`)
    .replaceAll('__APC_WITHIN_WORD_SELECTORS__', () => `(${JSON.stringify(WITHIN_REGION_SELECTORS)})`)
    .replaceAll('__APC_NAMED_REGION_SELECTOR__', () => JSON.stringify(NAMED_REGION_SELECTOR))
    .replaceAll('__APC_PAGE_SURFACES__', () => `(${pageSurfaces})`)
    .replaceAll('__APC_TOKEN_FIELD__', () => `(${tokenFieldState})`)
    .replaceAll('__APC_SEGMENTED_FIELD__', () => `(${segmentedFieldInPage})`)
    .replaceAll('__APC_CODE_ROW__', () => `(${codeBoxInPage})`)
    .replaceAll('__APC_COMPACT_CHOICE__', () => `(${compactChoice})`)
    .replaceAll('__APC_TEXT_STEPPERS__', () => `(${textSteppersInPage})`)
    .replaceAll('__APC_TOKEN_OPTION__', () => `((options, wanted) => (${tokenOptionIndex})(options, wanted, ${JSON.stringify(TOKEN_OPTION_RULES)}))`)
    .replaceAll('__APC_IMAGE_CONTROL_NAME__', () => `(${imageControlName})`)
    .replaceAll('__APC_IMAGE_CONTROL_ACTION__', () => `(${imageControlAction})`)
    .replaceAll('__APC_OPENED_LAYER__', () => `(${openedLayer})`)
    .replaceAll('__APC_LIST_ROWS_SAYING__', () => `((phrase, options) => (${listRowsSaying})(phrase, { ...options, says: ${listRowSays} }))`)
    .replaceAll('__APC_PICTURES_SAYING__', () => `(${picturesSaying})`)
    .replaceAll('__APC_OWNING_BUTTON_NAMES__', () => `(${owningButtonNames})`)
    .replaceAll('__APC_SELECT_SURFACE_BUDGET__', () => `(${selectSurfaceBudget})`)
    .replaceAll('__APC_GENERATED_ID__', () => `(${generatedId})`)
    .replaceAll('__APC_CONTROL_NAME_MATCH__', () => `(${controlNameMatch})`)
    // ONE NAME FORM (0.10.5): the one normal form of a control's name ({name, hint}), for a page's own comparers.
    .replaceAll('__APC_CONTROL_NAME__', () => `(${controlName})`)
    // (The keys built on it: the words' key, a name's keys: nameKeys(name).includes(nameKey(words)).)
    // (H10, additive only: an option list's second tier, the one option a count in words names by its name, and that
    // count's reading itself: src/pure/control-name.mjs.)
    .replaceAll('__APC_COUNTED_CHOICE__', () => `(${countedChoice})`).replaceAll('__APC_OPTION_COUNT__', () => `(${optionCount})`)
    // SELECTFILL01431: the one rule that chooses a dropdown's option by meaning (src/pure/select-option-match.mjs), for the
    // two page functions that read a custom list's options for the agent's own fill.
    .replaceAll('__APC_SELECT_MATCH__', () => `(${matchSelectOption})`)
    .replaceAll('__APC_NAME_KEYS__', () => `(${nameKeys})`)
    .replaceAll('__APC_NAME_KEY__', () => `(${nameKey})`)
    // COUNT33 (FC-0298): extract's conditions and its items' part names, the owner's same rules.
    .replaceAll('__APC_EXTRACT_CONDITION__', () => `(${extractCondition})`)
    .replaceAll('__APC_WORDLESS_NAME__', () => `(${wordlessName})`)
    .replaceAll('__APC_OPENER_PANEL_OF__', () => `(${openerPanelOf})`)
    .replaceAll('__APC_OPENER_PANEL_UNSHOWN__', () => `(${openerPanelUnshown})`)
    .replaceAll('__APC_FIELD_REQUIRED__', () => `(${fieldRequiredReader})`)
    .replaceAll('__APC_FIELD_CAPTION__', () => `(${fieldCaptionReader})`)
    .replaceAll('__APC_OPENER_ITEM_SHOWN__', () => `(${openerItemShown})`)
    // glm's label vocabulary, carried into the page as text (an import never reaches the page; 18 Oct 2026).
    .replaceAll('__APC_NEUTRAL_SURFACE_LABEL__', () => neutralSurfaceLabelPageSource);
  return text;
}

/**
 * Return semantic, value-free metadata for a visible secret display.  This is
 * deliberately a page-world function: callers can pass it to evaluate on an
 * exact ElementHandle without serialising a selector or reading the element's
 * text/value into an agent response.  It classifies labels, headers and
 * attributes only.  A generic high-entropy value is never evidence here.
 *
 * `wholeValue` is intentionally conservative.  It means that the named
 * element itself is the value (rather than prose which merely mentions a
 * credential), so a private broker may safely bind a capture capability to
 * that exact element.
 */
function secretDisplayMetadataSource(element) {
  const secret = __APC_SECRET_DISPLAY_CONTRACT__;
  return secret.classify(element);
}

export const secretDisplayMetadata = composeSecretPageFunction(secretDisplayMetadataSource);

function boundedText(value, limit) {
  if (typeof value !== 'string') return null;
  const normalized = value.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  if (normalized.length === 0) return null;
  return normalized.slice(0, limit);
}

// A phrase an agent acts by, cut when it is long: at a word, and said to be
// cut (…), so the words shown are words the page has and the act that takes
// them knows they are the start of a longer name.
function cutPhrase(value, limit) {
  const text = boundedText(value, Number.MAX_SAFE_INTEGER);
  if (text === null || text.length <= limit) return text;
  const room = text.slice(0, limit - 1);
  const space = room.lastIndexOf(' ');
  return `${(space > limit / 2 ? room.slice(0, space) : room).replace(/[\s,;:.\-–—]+$/u, '')}…`;
}

// This deliberately classifies field metadata only. It never inspects a
// value, token-shaped text elsewhere on the page, or general page content.
function recognizedSensitiveKind(raw) {
  const type = `${raw?.type ?? ''}`.toLowerCase();
  if (type === 'password') return 'password';
  const { protectedField } = secretDisplayContractSource();
  const protectedKind = protectedField({ localName: 'input', type, value: typeof raw?.value === 'string' ? raw.value : '',
    getAttribute: name => raw?.[name] ?? null }, raw?.label);
  // EDGEFRAMES F8a (the routing seat, 2 Dec 2026): a card's security-code box is a card field, never a one-time code. The
  // page's own reading saw its card evidence (autocomplete cc-csc, a card's boxes beside it), which this stand-in, built
  // from the label alone, cannot: that reading outranks "security code" said in words. A real one-time code stays one.
  if (protectedKind === 'one-time-code' && raw?.sensitiveKind === 'payment-card') return 'payment-card';
  return protectedKind ?? (SENSITIVE_KINDS.has(raw?.sensitiveKind) ? raw.sensitiveKind : null);
}

function projectField(raw) {
  if (raw?.segment === true) return null;
  if (!raw || typeof raw !== 'object') return null;
  const label = boundedText(raw.label, LIMITS.labelLength);
  if (label === null) return null;
  const sensitiveKind = recognizedSensitiveKind(raw);
  return Object.freeze({
    kind: 'field',
    label,
    ...(typeof raw.ref === 'string' && /^f-[0-9a-f]{24}$/u.test(raw.ref) ? { ref: raw.ref,
      ...(sensitiveKind === null && raw.labelEnd ? { labelEnd: boundedText(raw.labelEnd, 64) } : {}) } : {}),
    ...(typeof raw.caption === 'string' && raw.caption.length > 0 && raw.caption.length <= 80 ? { caption: raw.caption } : {}),
    ...(Number.isSafeInteger(raw.listingRow) && raw.listingRow >= 0 ? { listingRow: raw.listingRow } : {}),
    type: typeof raw.type === 'string' ? raw.type.slice(0, 24) : 'text',
    role: typeof raw.role === 'string' ? raw.role.slice(0, 24) : null,
    group: boundedText(raw.group, LIMITS.labelLength) ?? 'default',
    required: raw.required === true,
    disabled: raw.disabled === true,
    invalid: raw.invalid === true,
    value: sensitiveKind !== null ? (raw.value === '' ? '' : '[masked]')
      : boundedText(raw.value, LIMITS.valueLength) ?? '',
    ...(sensitiveKind !== null ? { sensitiveKind } : {}),
    ...(raw.tokenField === true && sensitiveKind === null ? { tokenField: true, tokens: Object.freeze((raw.tokens ?? []).slice(0, 64).map(token => boundedText(token, LIMITS.valueLength)).filter(token => token !== null)) } : {}),
    ...(Array.isArray(raw.options)
      ? { options: Object.freeze(raw.options.slice(0, LIMITS.optionsPerField)
          .map(option => boundedText(option, LIMITS.valueLength))
          .filter(option => option !== null)) }
      : {}),
    ...(raw.combobox === true ? { combobox: true, expanded: raw.expanded === true } : {}),
    ...(sensitiveKind === null && raw.confirmedBy === 'identification' && raw.query === '' && raw.selected === raw.value
      && boundedText(raw.value, LIMITS.valueLength) ? { query: '', selected: boundedText(raw.value, LIMITS.valueLength), confirmedBy: 'identification' } : {}),
    ...(raw.type === 'file' && raw.dropzone === true ? { dropzone: true } : {}),
    // A hint the page gives beside the name (a format, an example), and what
    // a picker shows beside its empty input (its chosen value, or its prompt).
    ...(boundedText(raw.placeholder, LIMITS.valueLength) !== null ? { placeholder: boundedText(raw.placeholder, LIMITS.valueLength) } : {}),
    ...(boundedText(raw.shows, LIMITS.valueLength) !== null ? { shows: boundedText(raw.shows, LIMITS.valueLength) } : {}),
    ...(CHOICE_TYPES.has(raw.type) ? { checked: raw.checked === true,
      ...(STATE_SOURCES.has(raw.stateFrom) && raw.stateFrom !== 'aria' ? { stateFrom: raw.stateFrom } : {}) } : {}),
    ...(raw.type === 'checkbox' && typeof raw.verificationNote === 'string' ? { verificationNote: raw.verificationNote } : {}),
    ...(boundedText(raw.name, 96) !== null ? { name: boundedText(raw.name, 96) } : {}),
    // Inside an item of the page's own list (describe's list line).
    ...(raw.listed === true ? { listed: true } : {}),
    // Where a search box stands (the search op's choice among boxes).
    ...(raw.searchLandmark === true ? { searchLandmark: true } : {}),
    ...(raw.inHeader === true ? { inHeader: true } : {}),
    ...(raw.filtersData === true ? { filtersData: true } : {}),
    ...(raw.hidden === true ? { hidden: true } : {}),
    ...(raw.multiple === true ? { multiple: true } : {}),
    ...(boundedText(raw.alias, 64) !== null ? { alias: boundedText(raw.alias, 64) } : {}),
    ...(boundedText(raw.frame, 200) !== null ? { frame: boundedText(raw.frame, 200) } : {}),
    // A frame's human name travels with its controls. Its origin remains the
    // machine-readable scope; this is context for a person choosing among
    // controls in several frames of that origin.
    ...(boundedText(raw.frameName, 128) !== null ? { frameName: boundedText(raw.frameName, 128) } : {}),
    // A slider's (or a number's) bounds: what a value may be.
    ...(Number.isFinite(raw.min) ? { min: raw.min } : {}),
    ...(Number.isFinite(raw.max) ? { max: raw.max } : {}),
    ...(Number.isFinite(raw.step) ? { step: raw.step } : {}),
  });
}

function projectActivation(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const phrase = cutPhrase(raw.phrase, LIMITS.phraseLength);
  if (phrase === null) return null;
  return Object.freeze({
    kind: 'activation',
    phrase,
    ...(Number.isSafeInteger(raw.listingRow) && raw.listingRow >= 0 ? { listingRow: raw.listingRow } : {}),
    type: typeof raw.type === 'string' ? raw.type.slice(0, 24) : 'button',
    disabled: raw.disabled === true,
    ...(['nav', 'dialog', 'main', 'page'].includes(raw.region) ? { region: raw.region } : {}),
    structuralSubmit: raw.structuralSubmit === true,
    ...(raw.disclosure === true ? { disclosure: true } : {}),
    // EXPLORE29 fix r1 (30 Oct 2026): the disclosure flag's sources, each its own fact, and what an arm must see
    // before it presses — `expands` (aria-expanded on the control itself), `opens` (what aria-haspopup names), the
    // explicit role's first token, `anchor` (an <a href> listed here by its role). Additive: absent where the page
    // says nothing; `disclosure` stays as it is.
    ...(raw.expands === true ? { expands: true } : {}),
    ...(raw.pressButton === true ? { pressButton: true } : {}),
    ...(raw.selectionState === true ? { selectionState: true } : {}),
    ...(raw.choiceIdentity === true ? { choiceIdentity: true } : {}),
    ...(raw.activationAncestor === true ? { activationAncestor: true } : {}),
    ...(POPUP_KINDS.has(raw.haspopup) ? { opens: raw.haspopup } : {}),
    ...(PRESS_ROLES.has(raw.role) ? { role: raw.role } : {}),
    ...(raw.anchor === true ? { anchor: true } : {}),
    ...(raw.form != null ? { form: boundedText(raw.form, 64) } : {}),
    ...(raw.fieldset != null ? { fieldset: boundedText(raw.fieldset, LIMITS.labelLength) } : {}),
    ...(boundedText(raw.frame, 200) !== null ? { frame: boundedText(raw.frame, 200) } : {}),
    ...(boundedText(raw.frameName, 128) !== null ? { frameName: boundedText(raw.frameName, 128) } : {}),
    // Context identifies the visible region holding a control without
    // changing the control's accessible name.
    ...(boundedText(raw.context, LIMITS.labelLength) !== null ? { context: boundedText(raw.context, LIMITS.labelLength) } : {}),
    ...(raw.listed === true ? { listed: true } : {}),
    ...(NAME_SOURCES.has(raw.nameFrom) ? { nameFrom: raw.nameFrom } : {}),
    ...stateView(raw),
  });
}

function projectLink(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const phrase = cutPhrase(raw.phrase, LIMITS.phraseLength);
  const href = boundedText(raw.href, LIMITS.hrefLength);
  if (phrase === null || href === null) return null;
  return Object.freeze({
    kind: 'link',
    phrase,
    ...(Number.isSafeInteger(raw.listingRow) && raw.listingRow >= 0 ? { listingRow: raw.listingRow } : {}),
    href,
    ...(raw.download === true ? { download: true } : {}),
    // A link in the modal, menu, or popup the person is working in must not
    // be cut merely because page chrome came first in DOM order.
    ...(raw.foreground === true ? { foreground: true } : {}),
    ...(raw.disclosure === true ? { disclosure: true } : {}),
    // EXPLORE29 fix r1: the flag's sources on a link too (aria-expanded on the link itself; what aria-haspopup names).
    ...(raw.expands === true ? { expands: true } : {}),
    ...(POPUP_KINDS.has(raw.haspopup) ? { opens: raw.haspopup } : {}),
    region: ['main', 'nav', 'dialog', 'page'].includes(raw.region) ? raw.region : 'page',
    ...(boundedText(raw.frame, 200) !== null ? { frame: boundedText(raw.frame, 200) } : {}),
    ...(boundedText(raw.frameName, 128) !== null ? { frameName: boundedText(raw.frameName, 128) } : {}),
    ...(raw.selected === true ? { selected: true, ...(STATE_SOURCES.has(raw.stateFrom) ? { stateFrom: raw.stateFrom } : {}) } : {}),
    // A link with no words, named by its file or its icon (src/pure/wordless-name.mjs, link).
    ...(NAME_SOURCES.has(raw.nameFrom) ? { nameFrom: raw.nameFrom } : {}),
  });
}

function projectStep(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const phrase = cutPhrase(raw.phrase, LIMITS.phraseLength);
  if (phrase === null) return null;
  return Object.freeze({
    kind: 'step',
    phrase,
    ...(Number.isSafeInteger(raw.listingRow) && raw.listingRow >= 0 ? { listingRow: raw.listingRow } : {}),
    current: raw.current === true,
    disabled: raw.disabled === true,
    ...(raw.current === true && STATE_SOURCES.has(raw.stateFrom) ? { stateFrom: raw.stateFrom } : {}),
    // EXPLORE29 fix r1 (30 Oct 2026): an ARIA tab says so (`tab`), with its tablist — an index per list in listing
    // order, the same for every tab of one list — so an arm that switches tabs knows each tab's group and its
    // group's current tab. A step without that structure (a current-navigation link) carries neither.
    ...(raw.tab === true ? { tab: true } : {}),
    ...(raw.activationAncestor === true ? { activationAncestor: true } : {}),
    ...(raw.tab === true && Number.isSafeInteger(raw.tablist) && raw.tablist >= 0 ? { tablist: raw.tablist } : {}),
  });
}

// ONTOP01015 (D11): the page reader's cut is the contract (200 characters, or 2,000 where describe asked for everything:
// at a word, and said by `saysCut`). The bound here is only that reader's largest; a text that still passes it is cut at a
// word and said to be cut, as there.
function dialogSaidOf(raw) {
  const whole = boundedText(raw.says, 4_000);
  if (!whole) return {};
  if (whole.length <= 2_000) return { says: whole, ...(raw.saysCut === true ? { saysCut: true } : {}) };
  const at = whole.lastIndexOf(' ', 2_000);
  return { says: whole.slice(0, at >= 1_000 ? at : 2_000).trim(), saysCut: true };
}

function projectDialog(raw) {
  if (!raw || typeof raw !== 'object') return null;
  return Object.freeze({
    kind: 'dialog',
    label: boundedText(raw.label, LIMITS.labelLength) ?? 'dialog',
    ...(boundedText(raw.context, LIMITS.labelLength) !== null ? { context: boundedText(raw.context, LIMITS.labelLength) } : {}),
    ...dialogSaidOf(raw),
    ...(raw.loadConsent === true ? { loadConsent: true } : {}),
    ...(Array.isArray(raw.buttons)
      ? { buttons: Object.freeze(raw.buttons.slice(0, LIMITS.dialogButtons)
          .map(button => cutPhrase(button, LIMITS.phraseLength))
          .filter(button => button !== null)) }
      : {}),
  });
}

// Shared by the page reader and the pure projector. Only role/name metadata
// determines priority; field values, hostnames and URL paths are never classifiers.
// A full prefix is unchanged unless an excluded protected control can fit.
export function selectSurfaceBudget(entries, cap, kind) {
  const limit = Math.max(0, cap);
  const kept = entries.slice(0, limit);
  if (entries.length <= limit || limit === 0) return kept;
  const norm = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  const refine = row => {
    const label = norm(row?.label ?? row?.phrase), type = norm(row?.type ?? row?.role);
    // Navigation within a slideshow is never a data refiner, even when its
    // labels mention price or its widget happens to expose numeric bounds.
    if (row?.slideshowControl === true || /\b(?:slides?|slideshow|carousel|gallery)\b/u.test(`${label} ${norm(row?.group)}`)) return false;
    if (kind === 'fields' && ['range', 'slider'].includes(type)) {
      return /\b(?:price|pricing|range|minimum|maximum|min|max|from|to|budget|filter)\b|\p{Sc}|\d+(?:[.,]\d+)?\s*(?:[-–—]|to|and)\s*\d/u.test(label)
        || row?.facetGroup === true || /\b(?:facets?|filters?)\b/u.test(norm(row?.group))
        || (Number.isFinite(row?.min) && Number.isFinite(row?.max)
          && (row?.rangeInForm === true || row?.filtersData === true));
    }
    if (/^(?:sort(?:\s+by)?|order\s+by)(?:\b|:)/u.test(label)) return true;
    if (kind === 'fields') {
      return type === 'search' || row?.searchLandmark === true || row?.filtersData === true
        || /\b(?:price|pricing|budget|search)\b/u.test(label)
        || (['select', 'combobox'].includes(type) && /\b(?:relevance|price.*(?:low|high)|newest)\b/u.test(norm((Array.isArray(row?.options) ? row.options : []).join(' '))));
    }
    return /^(?:next(?:\s+(?:page|results?))?|(?:go to\s+)?page\s+\d+|previous\s+page|load more(?:\s+(?:results?|products?))?)\s*[›»→]?$/u.test(label)
      || /^(?:(?:show|open|all|more|advanced)\s+)?filters?(?:\s*\(\d+\))?$/u.test(label);
  };
  const protectedEntry = row => row?.foreground === true || refine(row);
  const groups = new Map();
  const costs = entries.slice(0, limit).map(row => {
    const label = norm(row?.label ?? row?.phrase), type = norm(row?.type ?? row?.role);
    const namedGroup = norm(row?.group ?? row?.fieldset);
    const group = namedGroup && namedGroup !== 'default' ? namedGroup : norm(row?.facetGroupName);
    if (group && group !== 'default' && ['checkbox', 'radio', 'switch', 'menuitemcheckbox', 'menuitemradio'].includes(type)) {
      const key = `${type}:${group}`, count = (groups.get(key) ?? 0) + 1;
      groups.set(key, count);
      // Every explicit choice group keeps its first two; later choices can
      // yield only to an actual refiner, never merely a foreground control.
      if (count <= 2 || protectedEntry(row)) return Infinity;
      return 2;
    }
    if (protectedEntry(row)) return Infinity;
    if (/^(?:(?:up|down)vote|vote(?:[ _-](?:up|down))?|(?:mark (?:this )?(?:review )?(?:as )?)?helpful|not helpful|unhelpful|rate(?: this)?|rating|[1-5] stars?)(?:\b|$)/u.test(label)) return 0;
    if (/^(?:share(?:\b|$)|(?:follow|like) us\b|(?:facebook|twitter|linkedin|pinterest|instagram)$)/u.test(label)) return 1;
    return 3;
  });
  const victims = costs.map((cost, index) => ({ cost, index })).filter(row => row.cost !== Infinity)
    .sort((a, b) => a.cost - b.cost || b.index - a.index);
  const excluded = entries.slice(limit).map((row, index) => ({ row, index: limit + index }))
    .filter(({ row }) => protectedEntry(row))
    .sort((a, b) => (a.row.pageOrder ?? a.index) - (b.row.pageOrder ?? b.index));
  const selected = new Set(kept.map((_, index) => index));
  for (const candidate of excluded) {
    const at = victims.findIndex(victim => victim.cost !== 2 || refine(candidate.row));
    if (at < 0) continue;
    const [victim] = victims.splice(at, 1);
    selected.delete(victim.index);
    selected.add(candidate.index);
  }
  // Preserve the established order of retained entries (including link ranking).
  return entries.filter((_, index) => selected.has(index));
}

// COMPILEMENU28: the closed menus the compile found (PRESS27-E's openers),
// for describe's one line — names and counts (fix 1): at most 8, each by its
// words as describe may say them (`said`: masked by the one private rule)
// and how many items it holds (`capped`: more than the twelve the compile
// kept); a menu said twice in the same words (a drawer's copy of the bar) is
// said once, the first. No items: hover says them when a menu opens.
// Outside the model and its digest; null when the page has none.
export function projectMenus(openers) {
  if (!Array.isArray(openers) || openers.length === 0) return null;
  const menus = [];
  const seen = new Set();
  for (const opener of openers.slice(0, 24)) {
    const phrase = cutPhrase(opener?.said ?? opener?.phrase, 40);
    if (phrase === null) continue;
    const words = phrase.toLowerCase().replace(/\s+/gu, ' ').trim();
    if (seen.has(words)) continue;
    seen.add(words);
    if (menus.length >= 8) continue;
    const count = (Array.isArray(opener.items) ? opener.items : []).slice(0, 12).filter(item => typeof item === 'string' && item.length > 0).length;
    menus.push(Object.freeze({ phrase, ...(count > 0 ? { count, ...(opener.itemsCapped === true ? { capped: true } : {}) } : {}) }));
  }
  if (menus.length === 0) return null;
  return Object.freeze({ menus: Object.freeze(menus), ...(seen.size > menus.length ? { menusTotal: seen.size } : {}) });
}

/**
 * Project raw gathered DOM facts into the frozen surface model. Pure: no
 * browser, no clock, no randomness — identical facts produce an identical
 * digest, so callers and the capability cache can diff models by digest.
 */
// GRID23 (FC-0104): the grids the facts carry, in the reply form (src/pure/axis-grid.mjs compact: 2 KiB together, `more` when
// cut). Bounded words only; a malformed row is dropped, never guessed.
function projectGrids(raw) {
  if (!Array.isArray(raw) || raw.length === 0) return [];
  const words = (value, cap) => (typeof value === 'string' ? boundedText(value, cap) : null);
  const rows = raw.slice(0, 2).map(grid => {
    const name = words(grid?.name, 60);
    const columns = Array.isArray(grid?.columns) ? grid.columns.slice(0, 64).map(label => words(label, 12)) : [];
    const rowLabels = Array.isArray(grid?.rows) ? grid.rows.slice(0, 64).map(label => words(label, 12)) : [];
    const sparse = Array.isArray(grid?.places);
    if (name === null || (!sparse && (columns.length < 3 || rowLabels.length < 3 || columns.includes(null) || rowLabels.includes(null)))) return null;
    const items = (Array.isArray(grid.items) ? grid.items : []).slice(0, 1_024)
      .map(item => ({ at: words(item?.at, 40), item: words(item?.item, 40) })).filter(item => item.at !== null && item.item !== null);
    if (sparse) {
      const places = grid.places.slice(0, 1024);
      if (!places.length || places.some(place => typeof place !== 'string' || !place || words(place, 40) !== place)
          || new Set(places).size !== places.length) return null;
      const valid = new Set(places);
      return { name, places, example: places[0], items: items.filter(item => valid.has(item.at)),
        complete: grid.complete === true && places.length === grid.places.length && Number.isSafeInteger(grid.empty) && grid.empty >= 0,
        empty: grid.empty };
    }
    // H7: the describe line's example is printed by the same printer as every item's address (the kernel's `address`).
    // (T-8: where the squares are not seen, the example is an address where something stands, never a corner that may be no place.)
    // (T-9: where the squares are not seen, the example is an address where something stands; never a corner that may be no place.)
    const corner = axisGridKernel().address({ columnLabels: columns, rowLabels }, 0, rowLabels.length - 1);
    // An item of the reading first; with none, the usual corner when a member stands there, else another standing member.
    const standing = grid.occupancy !== 'unknown' ? null : words(grid.standing, 40) ?? (items.some(item => item.at === corner) ? null : words(grid.standingOther, 40));
    return { name, columns, rows: rowLabels, example: standing ?? corner,
      items, complete: grid.complete === true, ...(grid.occupancy === 'unknown' ? { occupancy: 'unknown' } : { empty: Number.isSafeInteger(grid.empty) && grid.empty >= 0 ? grid.empty : 0 }) };
  }).filter(Boolean);
  return axisGridKernel().compact(rows).map(grid => Object.freeze(grid.places ? { ...grid, places: Object.freeze(grid.places) }
    : { ...grid, columns: Object.freeze(grid.columns), rows: Object.freeze(grid.rows) }));
}

export function projectSurfaceModel(facts) {
  if (arguments.length !== 1 || !facts || typeof facts !== 'object'
    || Array.isArray(facts)) {
    fail('surface_model_facts_invalid', 'surface model requires one facts record');
  }
  const url = boundedText(facts.url, 512);
  const title = boundedText(facts.title, 256);
  if (url === null) fail('surface_model_facts_invalid', 'surface facts carry no url');
  const priority = facts.links !== true && facts.full !== true && facts.query === undefined
    && facts.withElements !== true && facts.refine !== true && facts.integrity !== true
    && !(facts.controlLimit > 1) && (!Number.isSafeInteger(facts.linkLimit) || facts.linkLimit === 8);
  const select = priority ? selectSurfaceBudget : (entries, cap) => entries.slice(0, cap);
  let fileDropzones = null;
  const fields = select(Array.isArray(facts.fields) ? facts.fields : [], LIMITS.fields, 'fields')
    .map(raw => {
      const field = projectField(raw);
      if (field?.dropzone === true) (fileDropzones ??= []).push(field);
      return field;
    })
    .filter(field => field !== null);
  const rawActivations = Array.isArray(facts.activations) ? facts.activations : [];
  const selectedActivations = select(rawActivations, LIMITS.activations, 'activations');
  const activations = selectedActivations
    .map(projectActivation)
    .filter(activation => activation !== null);
  const steps = (Array.isArray(facts.steps) ? facts.steps : [])
    .slice(0, LIMITS.steps)
    .map(projectStep)
    .filter(step => step !== null);
  const dialogs = (Array.isArray(facts.dialogs) ? facts.dialogs : [])
    .slice(0, LIMITS.dialogs)
    .map(projectDialog)
    .filter(dialog => dialog !== null);
  const alerts = (Array.isArray(facts.alerts) ? facts.alerts : [])
    .slice(0, LIMITS.alerts)
    .map(alert => boundedText(alert, LIMITS.textLength))
    .filter(alert => alert !== null);
  const invalidFieldIds = (Array.isArray(facts.invalidFieldIds) ? facts.invalidFieldIds : [])
    .slice(0, LIMITS.invalidIds)
    .map(id => boundedText(id, 96))
    .filter(id => id !== null);
  const linkCap = Math.min(Number.isSafeInteger(facts.linkLimit) ? facts.linkLimit : LIMITS.links, 200);
  // Select using raw ordinals; projection deliberately omits pageOrder.
  const validLinks = (Array.isArray(facts.links) ? facts.links : [])
    .map(raw => ({ raw, projected: projectLink(raw) })).filter(item => item.projected !== null);
  const selectedLinks = new Set(select(validLinks.filter((item, index) => index < linkCap || item.raw.foreground !== true)
    .map(item => item.raw), linkCap, 'links'));
  // Preserve main's separate foreground allowance; refine admission never
  // enlarges the compact prefix or displaces one of those foreground links.
  const links = validLinks.filter(({ raw }, index) => (linkCap === 8 ? selectedLinks.has(raw) : index < linkCap) || raw.foreground === true)
    .map(item => item.projected);
  const images = (Array.isArray(facts.images) ? facts.images : [])
    .slice(0, 12)
    .map(image => boundedText(image?.phrase, LIMITS.phraseLength))
    .filter(image => image !== null);
  // POSITION (0.10.5 row 5): the surfaces, by name and size (at most 8 said; the rest counted).
  const rawSurfaces = (Array.isArray(facts.surfaces) ? facts.surfaces : [])
    .map(surface => ({ name: boundedText(surface?.name, LIMITS.phraseLength),
      width: Number.isSafeInteger(surface?.width) && surface.width > 0 ? surface.width : null,
      height: Number.isSafeInteger(surface?.height) && surface.height > 0 ? surface.height : null }))
    .filter(surface => surface.name !== null && surface.width !== null && surface.height !== null);
  const surfaces = rawSurfaces.slice(0, 8).map(surface => Object.freeze(surface));
  const draggables = (Array.isArray(facts.draggables) ? facts.draggables : [])
    .slice(0, 16)
    .map(item => boundedText(item?.phrase, LIMITS.phraseLength))
    .filter(item => item !== null);
  const headings = (Array.isArray(facts.headings) ? facts.headings : [])
    .slice(0, LIMITS.headings)
    .map(heading => boundedText(heading, LIMITS.textLength))
    .filter(heading => heading !== null);
  // Class metadata rides the existing projection pass, outside page replies.
  if (fileDropzones) projectedFileDropzones(fields, fileDropzones);
  // Exploration needs conservative evidence of projection omissions, but ordinary
  // describe, its digest and consumers must see precisely the established model.
  const rawFields = Array.isArray(facts.fields) ? facts.fields : [];
  const rawSteps = Array.isArray(facts.steps) ? facts.steps : [];
  const rawImages = Array.isArray(facts.images) ? facts.images : [];
  const rawLinks = Array.isArray(facts.links) ? facts.links : [];
  const inventoryCut = (Array.isArray(facts.openers) && (facts.openers.length >= 24 || facts.openers.some(row => row?.itemsCapped === true)))
    || facts.fieldsCapped === true || facts.linksCapped === true || facts.activationsCapped === true
    || facts.activationsScanUncertain === true || facts.activationsMoreInLayers > 0
    || rawFields.length >= LIMITS.fields || rawActivations.length >= LIMITS.activations
    || rawSteps.length >= LIMITS.steps || rawImages.length >= 12 || rawLinks.length >= linkCap
    || (Number.isSafeInteger(facts.linksTotal) && facts.linksTotal > links.length)
    || rawActivations.some(row => typeof row?.phrase === 'string' && row.phrase.length >= LIMITS.phraseLength)
    || rawSteps.some(row => typeof row?.phrase === 'string' && row.phrase.length >= LIMITS.phraseLength)
    || rawLinks.some(row => typeof row?.phrase === 'string' && row.phrase.length >= LIMITS.phraseLength)
    || rawFields.some(row => typeof row?.label === 'string' && row.label.length >= LIMITS.labelLength);
  const model = {
    schema: SURFACE_MODEL_SCHEMA,
    url,
    ...(title !== null ? { title } : {}),
    fields: Object.freeze(fields),
    activations: Object.freeze(activations),
    steps: Object.freeze(steps),
    dialogs: Object.freeze(dialogs),
    ...(links.length > 0 ? { links: Object.freeze(links) } : {}),
    ...(facts.compactLinks === true ? { compactLinks: true } : {}),
    ...(headings.length > 0 ? { headings: Object.freeze(headings) } : {}),
    ...(images.length > 0 ? { images: Object.freeze(images) } : {}),
    // Where a person points (clickPhrase at, drag path): POSITION, 0.10.5 row 5.
    ...(surfaces.length > 0 ? { surfaces: Object.freeze(surfaces), ...(rawSurfaces.length > surfaces.length ? { surfacesMore: rawSurfaces.length - surfaces.length } : {}) } : {}),
    // What can be picked up and moved (drag's phrases).
    ...(draggables.length > 0 ? { draggables: Object.freeze(draggables) } : {}),
    // More links on the page than listed: describe {query} names the rest.
    ...(Number.isSafeInteger(facts.linksTotal) && facts.linksTotal > links.length ? { linksTotal: Math.min(facts.linksTotal, 9_999),
      ...(facts.linksCapped === true ? { linksCapped: true } : {}) } : {}),
    // DOCREAD0105: the page links a PDF (the reader's one page-level fact): describe names readDocument once.
    ...(facts.pdfLinked === true ? { pdfLinked: true } : {}),
    ...(alerts.length > 0 ? { alerts: Object.freeze(alerts) } : {}),
    ...(Number.isSafeInteger(facts.urgentAlerts) && facts.urgentAlerts > 0
      ? { urgentAlerts: Math.min(facts.urgentAlerts, alerts.length) } : {}),
    ...(invalidFieldIds.length > 0 ? { invalidFieldIds: Object.freeze(invalidFieldIds) } : {}),
    ...(facts.busy === true ? { busy: true } : {}),
  };
  // GRID23 (FC-0104): each labelled grid by its name, its axis words and what stands in which cell, within 2 KiB together
  // (drag takes a cell's words). Only on a page that has one: no grid, no key.
  const grids = projectGrids(facts.grids);
  if (grids.length > 0) model.grids = Object.freeze(grids);
  // The final projection reports every cut, including one made by its own cap.
  if (facts.foregroundControls === true) {
    const raw = Array.isArray(facts.activations) ? facts.activations : [];
    const kept = [];
    // Gathered reserve membership travels with each row through frame merges.
    // It must not consume a prefix slot after a newly admitted control moves
    // behind it, nor let an entire merged frame bypass the ordinary budget.
    const prefix = new Set(raw.filter(row => !(row?.foreground === true && row?.activationBudgetReserve === true)).slice(0, LIMITS.activations));
    const reserve = new Set();
    const prefixCount = [...prefix].filter(row => projectActivation(row) !== null).length;
    for (const row of raw) {
      if (reserve.size >= LIMITS.activations * 2 - prefixCount) break;
      if (!prefix.has(row) && row?.foreground === true && projectActivation(row) !== null) reserve.add(row);
    }
    const selected = new Set(select(raw.filter(row => !reserve.has(row)), LIMITS.activations, 'activations'));
    let moreInLayers = 0;
    for (let index = 0; index < raw.length; index += 1) {
      const inLayer = raw[index]?.foreground === true;
      const activation = (selected.has(raw[index]) || reserve.has(raw[index])) && kept.length < LIMITS.activations * 2
        ? projectActivation(raw[index]) : null;
      if (activation !== null) kept.push(activation);
      else if (inLayer) moreInLayers += 1;
    }
    model.activations = Object.freeze(kept);
    if (facts.activationsCapped === true || raw.length > kept.length) model.activationsCapped = true;
    const counted = Number.isSafeInteger(facts.activationsMoreInLayers) && facts.activationsMoreInLayers >= 0;
    if (counted || moreInLayers > 0) {
      model.activationsMoreInLayers = (counted ? facts.activationsMoreInLayers : 0) + moreInLayers;
      if (facts.activationsMoreInLayersIsFloor === true) model.activationsMoreInLayersIsFloor = true;
    }
  }

  // Display hints and document-local random handles are not model identity.
  const digestModel = fields.some(field => field.caption || field.ref)
    ? { ...model, fields: fields.map(({ caption, ref, labelEnd, ...field }) => field) } : model;
  const digest = createHash('sha256')
    .update(`APC-SURFACE-MODEL-V2\u0000${canonicalJson(digestModel)}`)
    .digest('hex');
  exploreInventoryCuts.set(fields, inventoryCut);
  const fresh = parseFreshness(facts, inventoryCut);
  if (fresh) freshnessSidecars.set(fields, fresh);
  const result = { ...model, modelDigest: digest, candidateOnly: true };
  Object.defineProperty(result, Symbol.for('apc.exploreInventoryCut'), { value: inventoryCut });
  return Object.freeze(result);
}

/**
 * The page side of the surface model: ONE self-contained function a kernel
 * hands to page.evaluate / frame.evaluate (Chromium or Firefox alike). It
 * closes over nothing, so it serializes as written. Bounded throughout; reads
 * the document and its open shadow roots; returns raw facts for
 * projectSurfaceModel. A label or phrase is the control's accessible name, in
 * the order an assistive technology computes it (labelled-by, aria-label,
 * <label>, own content for widgets, placeholder, title), so an agent can pass
 * it back to APC's phrase ops unchanged; `name` is reported apart.
 * With `{ withElements: true }` it also returns the elements behind the facts,
 * index for index (for evaluateHandle), so an op that acts on a described
 * control acts on exactly that element — the round trip holds by construction.
 */
// ONTOP01015 (what is on top, D1 to D4: `frontDialogs` below). With no modal dialog or one, the foreground is what it always
// was: the first visible modal, else the dialog holding the focus, the layer over the view's middle, the popup a person works
// in. With two or more visible modals, the ones in front are decided by the one function every reader asks
// (src/pure/dialogs-in-front.mjs: what the page draws, marks and holds; never size, never the order in the document), after
// consent layers are left out by the overlay code's own test. Controls in any dialog that is in front are in front. Where the
// decision leaves none in front (all veiled), the older fallbacks answer. Modal dialogs are found through open shadow roots,
// with the reader's own walk where it has one (a look limited to a region asks the light tree, as before). Before, only the
// light tree was asked: a page whose modal lives in a shadow root now has it as its foreground. (Not yet here: a frame veiling a single modal, the re-read while a dialog
// animates in.)
// ONTOP01015 (what is on top, D8: a menu drawn somewhere else; `menuTies`, `menuRows` and `contextOf` below). A menu is where
// its opener is (src/pure/menu-opener.mjs: tied by naming, or by the opener's own press, `options.menuShown`, which the
// kernel keeps for the document). An item of a tied menu is in its opener's region; it is in front when its opener is in a
// dialog in front; its context is the MENU's name (its own, else its opener's words); and a tied menu's items are listed
// in the order they are SHOWN, by rows (top to bottom, then along the row; right to left where the menu is), never the
// document's: the order the arrow keys follow. A hit that lands in a tied menu counts for its opener's dialog. A menu
// tied to nothing, and every page with none, is read exactly as before.
// ONTOP01015 (what is on top, D11: a dialog's text; written here, above the function, because a page function's comments
// are sent with every text that composes it). What a dialog says (`dialogSaid` below) is cut at a word, never inside one,
// and the cut is SAID (`saysCut`): the text itself carries no mark. A describe that asks for everything (`full`) reads up
// to 2,000 characters. Where no space is in reach (a long address, a script that writes none) the cut is the script's own
// word rule where the browser has one, else a whole character.
function gatherSurfaceFactsSource(options = {}) {
  const documentPosition = __APC_SHADOW_DOCUMENT_POSITION__;
  const generatedId = __APC_GENERATED_ID__;
  const selectBudget = __APC_SELECT_SURFACE_BUDGET__;
  const withElements = options?.withElements === true;
  const priorityScope = !withElements && options?.links !== true && options?.full !== true
    && options?.query === undefined && options?.refine !== true && options?.integrity !== true
    && !(options?.controlLimit > 1) && !Number.isSafeInteger(options?.linkLimit);
  let priority = priorityScope && options?.compactLinks === true;
  // How many links the model lists (24 by default; a caller that needs the
  // whole index asks for up to 200).
  const compactLinks = options?.compactLinks === true && options?.query === undefined
    && !Number.isSafeInteger(options?.linkLimit) && !withElements;
  const linkLimit = compactLinks ? 8
    : Number.isSafeInteger(options?.linkLimit) ? Math.min(Math.max(options.linkLimit, 1), 200) : 24;
  // Actions look at every control a person could name (a table of a hundred
  // rows, each with its Delete); the model lists the first ones.
  const controlLimit = withElements ? 400
    : Number.isSafeInteger(options?.controlLimit) ? Math.min(Math.max(options.controlLimit, 1), 400) : 1;
  // Asked by words (describe {query}): only what says them is kept, as it is
  // gathered — so the bounds hold matches, not the first things on the page.
  // HIDDENMARKS01431 (round 2): the query's words and the names they are looked for in, both in the one form for compared
  // text (src/pure/compared-text.mjs); what describe lists is left as the page writes it.
  const queryText = typeof options?.query === 'string' ? `${options.query}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim().toLowerCase() : '';
  const queryWords = queryText ? queryText.split(' ').filter(Boolean) : [];
  // What describe says in one line instead (the page's own list, whose items'
  // links and headings extract reads): its items found again by where they
  // are (the path from the body to what holds them, their tag and class) and
  // left out of the links and headings — by the elements, never by address
  // or words (a link elsewhere to the same page stays).
  const listMembers = (() => {
    const at = options?.listAt;
    if (!at || !Array.isArray(at.path) || typeof at.tag !== 'string') return [];
    // A list drawn in batches is held by several holders side by side.
    const holders = [];
    for (const path of (Array.isArray(at.paths) ? at.paths : [at.path]).slice(0, 16)) {
      let node = document.body;
      for (const index of Array.isArray(path) ? path.slice(0, 64) : [-1]) {
        node = Number.isSafeInteger(index) ? node?.children?.[index] ?? null : null;
        if (!node) return [];
      }
      holders.push(node);
    }
    const members = holders.flatMap(node => [...node.children]).filter(child => child.tagName === at.tag && (!at.cls || child.classList.contains(at.cls))).slice(0, 2_000);
    // The same list the probe saw, or nothing is left out.
    if (Number.isSafeInteger(at.count) && members.length !== at.count) return [];
    const firstWords = members[0] ? `${members[0].textContent ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 120) : '';
    if (typeof at.first === 'string' && firstWords !== at.first) return [];
    // Every item's first words, as the probe summed them.
    if (typeof at.sum === 'string') {
      let sum = 0x811c9dc5;
      for (const member of members) {
        const words = `${member.textContent ?? ''}`.slice(0, 200).normalize('NFKC').replace(/\s+/gu, ' ').trim().slice(0, 100);
        for (let index = 0; index < words.length; index += 1) sum = Math.imul(sum ^ words.charCodeAt(index), 0x01000193) >>> 0;
      }
      if (sum.toString(36) !== at.sum) return [];
    }
    return members;
  })();
  const inList = element => listMembers.length > 0 && listMembers.some(member => member.contains(element));
  const says = (...texts) => queryWords.length === 0 || texts.some(text => {
    const have = `${text ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '').replace(/\s+/gu, ' ').trim().toLowerCase();
    return have.length > 0 && (have.includes(queryText) || queryWords.every(word => have.includes(word)));
  });
  // Field labels carry the neutral verification words describe prints
  // (surface-label-vocabulary.mjs writes only these two); a query in those
  // words also finds a field by the label it was shown. Only such a query
  // pays the renaming of a field its own words did not match.
  const NEUTRAL_QUERY_WORDS = ['confirm', 'verification'];
  // (By letters, so "(ver" or "confirm," counts; the shown label still decides.)
  const neutralQuery = queryWords.some(word => {
    const letters = word.replace(/[^\p{L}]+/gu, '');
    return letters.length > 0 && NEUTRAL_QUERY_WORDS.some(token => token.includes(letters) || letters.includes(token));
  });
  // The vocabulary's page copy, built once per look (one inlined copy; fields reuse it).
  const shownLabelOf = __APC_NEUTRAL_SURFACE_LABEL__;
  const fieldCap = Math.max(64, controlLimit);
  const activationCap = Math.max(48, controlLimit);
  const fieldElements = [];
  const activationElements = [];
  const stepElements = [];
  const imageElements = [];
  const openerElements = [];
  const normalize = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  // Looks (styles, the pointer) are asked only when the caller reads in the
  // isolated world (`looks`); else only what the markup says.
  const looks = options?.looks === true;
  const widget = __APC_WIDGET_READ__;
  widget.useLooks(looks);
  const captions = __APC_FIELD_CAPTION__();
  const requiredOf = __APC_FIELD_REQUIRED__(captions, node => readCaption(node));
  // The shared scrubber resolves control ownership in its document. Bind that same
  // document when inspecting a peer in a child frame from this gather.
  const displayIn = document => __APC_SECRET_DISPLAY_CONTRACT__;
  const secret = displayIn(document);
  // Words that describe a control pass the display contract before they
  // name it: a private one, or one holding a labelled secret, never does.
  widget.useMask({ node: node => secret.redact(node, { rendered: false }), text: text => secret.redactLabelled(text) });
  const hasRole = (element, role) => `${element.getAttribute('role') ?? ''}`.split(/\s+/u).includes(role);
  // EXPLORE29 fix r1 (30 Oct 2026): the explicit role's first token when its press means something other than a plain
  // button's (a menu item, a tree item: a command or a selection; a tab; a link), for the arms that must tell before
  // they press. Any other role, or none: nothing (the row as it was).
  const explicitRole = element => { const token = `${element.getAttribute('role') ?? ''}`.trim().split(/\s+/u)[0].toLowerCase(); return ['menuitem', 'menuitemcheckbox', 'menuitemradio', 'treeitem', 'tab', 'link'].includes(token) ? token : null; };
  // EXPLORE29 r8: a phrase can represent the same node in several sections (a tab is also a button).
  // Local identity is not a runtime target handle; frame provenance must remain part of its scope.
  const listingRows = new WeakMap();
  const listingTabs = new WeakSet();
  let nextListingRow = 0;
  const listingRow = element => { if (!listingRows.has(element)) listingRows.set(element, nextListingRow++); return listingRows.get(element); };
  const widgetStates = new WeakMap();
  const stateOf = element => {
    if (!widgetStates.has(element)) {
      let state = null;
      try { state = widget.stateOf(element); } catch { /* An unreadable identity cannot establish a choice. */ }
      widgetStates.set(element, state);
    }
    return widgetStates.get(element);
  };
  const selectionAttributes = element => ['aria-checked', 'aria-selected', 'aria-pressed', 'aria-sort']
    .some(name => element.hasAttribute(name));
  const choiceIdentity = element => {
    const state = stateOf(element);
    return state?.choiceRow === true || ['toggle', 'switch', 'checkbox', 'radio', 'menuitemcheckbox', 'menuitemradio',
      'tab', 'option', 'treeitem', 'gridcell', 'row'].includes(state?.kind);
  };
  const selectionState = element => element.hasAttribute('aria-expanded') && (selectionAttributes(element) || choiceIdentity(element));
  const composedParent = element => element.assignedSlot ?? element.parentElement ?? element.getRootNode?.()?.host ?? null;
  const commandRoles = new Set(['option', 'radio', 'radiogroup', 'listbox', 'tree', 'treeitem', 'grid', 'row', 'gridcell',
    'menu', 'menubar', 'menuitem', 'menuitemradio', 'menuitemcheckbox', 'tab', 'tablist', 'checkbox', 'switch', 'link', 'button', 'columnheader']);
  const activationAncestor = (element, { tab = false } = {}) => {
    const seen = new Set();
    let ownTablist = false;
    for (let at = composedParent(element), hops = 0; at; at = composedParent(at), hops += 1) {
      // A bounded/cyclic walk is unknown ancestry, never affirmative button evidence.
      if (hops >= 1_024 || seen.has(at)) return true;
      seen.add(at);
      const roles = `${at.getAttribute?.('role') ?? ''}`.trim().toLowerCase().split(/\s+/u);
      const ownList = tab && roles.includes('tablist') && !ownTablist;
      if (ownList) ownTablist = true;
      if ((['A', 'AREA'].includes(at.tagName) && at.hasAttribute('href'))
        || ['LABEL', 'BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'OPTION'].includes(at.tagName)
        || selectionAttributes(at) || choiceIdentity(at)
        || roles.some(role => commandRoles.has(role) && !(ownList && role === 'tablist'))) return true;
    }
    return false;
  };
  // Only expanded controls need affirmative button identity. Selection and native/declared ancestor activation
  // are independent effects of a press; an expansion flip cannot establish their restoration.
  const pressButton = element => {
    if (!element.hasAttribute('aria-expanded') || selectionState(element) || activationAncestor(element)) return false;
    const role = `${element.getAttribute('role') ?? ''}`.trim().split(/\s+/u)[0].toLowerCase();
    if (role) return role === 'button';
    return element.tagName === 'BUTTON' || (element.tagName === 'INPUT' && ['button', 'submit'].includes(element.type.toLowerCase()));
  };
  // Keep this copy self-contained: gatherSurfaceFacts is serialized into the
  // browser and cannot close over module helpers.
  const sensitiveKindOf = (element, label, display = secret) => {
    return display.protectedField(element, label) ?? display.classify(element)?.sensitiveKind
      ?? display.personal(element, label);
  };
  // One read of an unchanging page: its dialog-layer answers are shared by every element it reads (FIELDFIX21 R10d).
  const layerMemo = new WeakMap();
  const imageMap = __APC_IMAGE_MAP__;
  const visible = element => element.tagName === 'AREA' ? imageMap.shown(element)
    : __APC_ELEMENT_VISIBLE__(element, { labelledNative: true, memo: layerMemo });
  const safeStaticText = (element, rendered = false) => secret.redact(element, { rendered });
  // SHADOWDIALOG28's private-holder check, the one read and find make (an
  // element under a private holder — itself private, or any element above
  // it across hosts and slots, a labelled secret's container among them: a
  // dd after "Password", a Password column's cell, a wrapper labelled
  // "Password"). Each element is asked once a look; the menus below and a
  // dialog's shadow buttons (further on) ask it.
  const heldMemo = new WeakMap();
  const heldPrivate = node => {
    const trail = [];
    let held = false;
    for (let at = node, hops = 0; at && hops < 1_024; at = at.assignedSlot ?? at.parentElement ?? at.getRootNode?.()?.host ?? null, hops += 1) {
      if (heldMemo.has(at)) { held = heldMemo.get(at); break; }
      trail.push(at);
      const classified = secret.explicit(at) ? true : secret.classify(at);
      if (classified === true || (classified && (classified.wholeValue || at.hasAttribute?.('aria-labelledby')))) { held = true; break; }
    }
    for (const at of trail) heldMemo.set(at, held);
    return held;
  };
  const readCaption = node => captions.readText(node, secret, heldPrivate, safeStaticText);
  // A control marked hidden from assistive technology on itself (a framework's
  // mirror input behind an ARIA widget) or inside an inert region is not one
  // the person can operate. An aria-hidden ancestor alone is not trusted:
  // sites misuse it on visible wrappers.
  const hiddenFromPeople = element => element.getAttribute('aria-hidden') === 'true'
    || (element.tagName === 'AREA' ? element.hasAttribute('inert') : element.closest?.('[inert]') !== null);
  // Open shadow roots are part of the page a person sees: walked, bounded by
  // the elements visited across them all (a design system gives every
  // icon, button and input a root of its own: hundreds on one page).
  const readControl = __APC_READ_CONTROL_TEXT__;
  const readText = (node, readOptions = {}) => readControl(node, { ...readOptions, looks });
  // REL0105-WINDOWS (Gap 5, rule A): describe's `within`, by THE within resolution (withinRegionsInPage, shared with
  // read and find; a region word by clickPhrase's own functions, a name by the one name rule); everything describe lists
  // is looked for inside it, its limits applied there. A within that names nothing here lists nothing (never the whole
  // document) and says the names there are.
  const withinWords = typeof options?.within === 'string' && options.within.trim() ? options.within.trim().slice(0, 128) : null;
  const withinWord = withinWords !== null && typeof options?.withinWord === 'string' ? options.withinWord : null;
  const frontDialogsOf = (__APC_FRONT_DIALOGS__);
  const menuOpenersOf = (__APC_MENU_OPENERS__);
  const menuShown = typeof options?.menuShown?.opener === 'string' ? { opener: options.menuShown.opener, items: options.menuShown.items } : null;
  const withinFound = {};
  const withinMember = element => __APC_WITHIN_MEMBER_SHARED__(element, { word: withinWord, menuShown, shared: withinFound })[0] === true;
  const withinScope = withinWords === null ? null : __APC_WITHIN_REGIONS__(document, { words: withinWords, word: withinWord,
    wordSelector: withinWord !== null ? __APC_WITHIN_WORD_SELECTORS__[withinWord] ?? null : null, selector: __APC_NAMED_REGION_SELECTOR__,
    nameOf: region => __APC_REGION_NAME__(region, node => readControl(node, { looks }), document),
    named: __APC_NAMED_REGIONS__, member: withinMember, present: __APC_WITHIN_PRESENT__ });
  // (A region word: every element looked at must be a member, as clickPhrase's own test says; a name or a frame: the
  // region's own elements.)
  const memberScope = withinScope !== null && withinWord !== null && withinWord !== 'frame';
  const wholeQuery = withinScope === null || memberScope ? __APC_OPEN_SHADOW_QUERY__(document) : null;
  const scopeQueries = withinScope === null || memberScope ? null : withinScope.regions.slice(0, 8).map(region => __APC_OPEN_SHADOW_QUERY__(region));
  const { roots, all, budget } = withinScope === null ? wholeQuery : memberScope ? {
    roots: wholeQuery.roots,
    all: (selector, limit) => (withinScope.regions.length === 0 ? [] : wholeQuery.all(selector, Math.min(20_000, limit * 8)).filter(withinMember).slice(0, limit)),
    budget: wholeQuery.budget } : {
    roots: scopeQueries.flatMap(query => query.roots),
    all: (selector, limit) => {
      const out = [];
      for (const query of scopeQueries) {
        if (out.length >= limit) break;
        out.push(...query.all(selector, limit - out.length));
      }
      return out;
    },
    budget: scopeQueries.length === 0 ? 100_000 : Math.min(...scopeQueries.map(query => query.budget)) };
  const textWithoutControls = element => normalize(readText(element));
  const wordless = __APC_WORDLESS_NAME__;
  // A name lent by other elements; a part another part already says (a
  // select button labelled by its label and by itself) is said once.
  const byIds = (element, attribute) => {
    const root = element.getRootNode?.();
    const parts = [];
    for (const id of `${element.getAttribute(attribute) ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)) {
      const named = root?.getElementById?.(id) ?? element.ownerDocument.getElementById(id);
      const text = named ? normalize(readText(named, { controls: true })) : '';
      if (!text || parts.some(part => part.includes(text))) continue;
      for (let index = parts.length - 1; index >= 0; index -= 1) if (text.includes(parts[index])) parts.splice(index, 1);
      parts.push(text);
    }
    return normalize(parts.join(' '));
  };
  // A field with no name of its own is labelled, for a person, by the text
  // beside it: before it in its own table cell, else the cell before it in
  // its row (a label-less legacy form), else before it in its container (two
  // levels up) — for a checkbox or radio, the text right after it. Only the
  // first field after that text takes it (text never crosses another field),
  // and a heading is a section's title, not a field's label.
  const FIELDISH = 'input, select, textarea, button, [contenteditable]';
  const isFieldish = node => node.nodeType === 1 && (node.matches(FIELDISH) || node.querySelector(FIELDISH) !== null);
  // Only the cell fallback below (a field with no label cell) stops at forms
  // and native/ARIA controls too; everywhere else the stop set is 0.10.2's,
  // so a label beside an icon button still names its field.
  const WIDE_FIELDISH = 'form, input, select, textarea, button, [contenteditable], [role~="button"]';
  const isFieldishWide = node => {
    if (node.nodeType !== 1) return false;
    const selector = `${WIDE_FIELDISH}, ${FIELD_SELECTOR}`;
    return node.matches(selector) || node.querySelector(selector) !== null;
  };
  const HEADINGS = new Set(['H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'SCRIPT', 'STYLE', 'TEMPLATE']);
  const textAround = (container, child, after, wide = false) => {
    let text = '';
    let crossed = false;
    let passed = false;
    // A field right under a shadow root (or the page's root) has no element
    // around it: nothing beside it there.
    if (!container?.childNodes) return { text: '', crossed: false };
    for (const node of container.childNodes) {
      if (node === child || node.contains?.(child)) {
        if (!after) break;
        passed = true;
        continue;
      }
      if (after && !passed) continue;
      if ((wide ? isFieldishWide : isFieldish)(node)) {
        if (after) break;
        text = '';
        crossed = true;
        continue;
      }
      if (node.nodeType === 3) text += ` ${node.data}`;
      else if (node.nodeType === 1 && !HEADINGS.has(`${node.tagName}`.toUpperCase())) text += ` ${readText(node)}`;
    }
    return { text: normalize(text).replace(/[\s:*]+$/u, '').slice(0, 80), crossed };
  };
  // Text beside a field names it when it reads as a label: short, and no
  // sentence ("Press a key and see what you inputted." is an instruction).
  const labelish = text => (text.length <= 60 && !/[.!?]\s+\S/u.test(text) ? text : '');
  const besideText = (element, own = '') => labelish(besideTextRaw(element, own));
  // A field inside a layer floated over the page (a calendar, a menu) that
  // does not hold `element` belongs to that popup, not beside `element`.
  const inPopup = (other, element, within) => {
    for (let at = other.parentElement; at && at !== within; at = at.parentElement) {
      if (['absolute', 'fixed'].includes(getComputedStyle(at).position)) return !at.contains(element);
    }
    return false;
  };
  const holdsOther = (container, element) => [...container.querySelectorAll(FIELDS_ONLY)]
    .some(other => other !== element && !inPopup(other, element, container));
  // Out of a person's sight though in the page: a live region for screen
  // readers, a one-pixel visually-hidden text, anything not rendered.
  // (Transparent or visibility hidden too: a notched outline's copy of the
  // label a person never sees is no value a picker shows.)
  const unseen = node => node.hasAttribute('aria-live')
    || (typeof node.checkVisibility === 'function' && !node.checkVisibility({ visibilityProperty: true, opacityProperty: true }))
    || (() => { const box = node.getBoundingClientRect(); return box.width <= 1 || box.height <= 1; })();
  // `own` is what the field's own control shows (a picker's value or
  // prompt): never its name.
  const besideTextRaw = (element, own = '') => {
    const type = `${element.type ?? ''}`.toLowerCase();
    if (element.tagName === 'INPUT' && (type === 'checkbox' || type === 'radio')) {
      const parent = element.parentElement ?? element.parentNode;
      const after = textAround(parent, element, true).text;
      if (after || !parent?.childNodes) return after;
      // TYPEAHEAD GAP 4b (0.10.4): nothing after it in its own parent. A name is words (it holds a letter; a price or a
      // count is a value, never a name). In a table or grid cell: its column's header (th, columnheader) — never a
      // neighbouring cell's value; no header, no name. Elsewhere, while no other field is near: its own parent's text
      // before it; else the text beside its wrapper one or two levels up (the words' own wrapper beside the box's): a text
      // on one side only names it, a text on each side is no name (no guess). Never across another field, a heading, or a
      // form, group, list, table, dialog or section boundary.
      const worded = text => (/\p{L}/u.test(text) ? text : '');
      const tableCell = element.closest('td, th, [role~="cell"], [role~="gridcell"]');
      if (tableCell) {
        const row = tableCell.closest('tr, [role~="row"]');
        const table = row?.closest('table, [role~="table"], [role~="grid"], [role~="treegrid"]');
        if (!row || !table) return '';
        const cellsOf = at => [...at.children].filter(child => child.matches('td, th, [role~="cell"], [role~="gridcell"], [role~="columnheader"], [role~="rowheader"]'));
        const span = at => Math.max(1, Number.parseInt(at.getAttribute('colspan') ?? '1', 10) || 1);
        let column = 0;
        for (const at of cellsOf(row)) { if (at === tableCell) break; column += span(at); }
        const rows = [...table.querySelectorAll('tr, [role~="row"]')].filter(at => at.closest('table, [role~="table"], [role~="grid"], [role~="treegrid"]') === table);
        const head = rows.find(at => { const cells = cellsOf(at); return cells.length > 0 && cells.every(cell => cell.matches('th, [role~="columnheader"]')); });
        if (!head || head === row) return '';
        let from = 0;
        for (const at of cellsOf(head)) {
          if (column >= from && column < from + span(at)) return worded(normalize(readText(at)).replace(/[\s:*]+$/u, '').slice(0, 80));
          from += span(at);
        }
        return '';
      }
      if (holdsOther(parent, element)) return '';
      const before = worded(textAround(parent, element, false).text);
      if (before) return before;
      const firstBlock = node => {
        if (node.nodeType === 3) return node.data ?? '';
        const blocks = [...(node.children ?? [])].filter(child => normalize(readText(child)) !== '');
        return blocks.length >= 2 ? firstBlock(blocks[0]) : readText(node);
      };
      const sideText = (container, child, step) => {
        const nodes = [...container.childNodes];
        for (let at = nodes.indexOf(child) + step; at >= 0 && at < nodes.length; at += step) {
          const node = nodes[at];
          if (node.nodeType === 3) { if (normalize(node.data)) return normalize(node.data); continue; }
          if (node.nodeType !== 1) continue;
          if (isFieldish(node) || HEADINGS.has(`${node.tagName}`.toUpperCase())) return '';
          if (unseen(node)) continue;
          const words = normalize(firstBlock(node));
          if (words) return words;
        }
        return '';
      };
      const BOUNDARY = 'form, fieldset, dialog, [role~="dialog"], [role~="alertdialog"], [role~="group"], [role~="radiogroup"], '
        + 'table, thead, tbody, ul, ol, section, article, main, body';
      for (let node = parent, depth = 0; depth < 2 && node.parentElement; depth += 1, node = node.parentElement) {
        const container = node.parentElement;
        if (container.matches(BOUNDARY) || holdsOther(container, element)) break;
        const next = sideText(container, node, 1), previous = sideText(container, node, -1);
        if (next && previous) return '';
        if (next || previous) return worded((next || previous).replace(/[\s:*]+$/u, '').slice(0, 80));
      }
      return '';
    }
    const cell = element.closest('td, th');
    if (cell) {
      const withinCell = textAround(cell, element, false);
      if (withinCell.text || withinCell.crossed) return withinCell.text;
      const previous = cell.previousElementSibling;
      const beforeCell = previous && !isFieldish(previous) ? normalize(readText(previous)).replace(/[\s:*]+$/u, '').slice(0, 80) : '';
      if (beforeCell) return beforeCell;
      // No label in the cell or in the cell before it: inline text inside
      // the field's own wrappers, up to its own form, names it ("Search: [ ]"
      // in a form nested in a layout cell: the cell's walk stops at the
      // wrapper holding the field and never reads that text). A label cell
      // always wins over this text: a "$" or a hint beside the field is not
      // its name.
      const form = element.closest('form');
      for (let node = element; node !== form && node.parentElement && node.parentElement !== cell; node = node.parentElement) {
        const near = textAround(node.parentElement, node, false, true);
        if (near.text && own && own.includes(near.text)) continue;
        if (near.text || near.crossed) return near.text;
      }
      return '';
    }
    for (let node = element, depth = 0; node.parentElement && depth < 8; node = node.parentElement, depth += 1) {
      if (depth < 2) {
        const around = textAround(node.parentElement, node, false);
        if (around.text && own && own.includes(around.text)) continue;
        if (around.text || around.crossed) return around.text;
        continue;
      }
      // Deeper — a grid of columns, the label in the column before the
      // field's own — only a label element that names no control, right
      // before the column, and only while the column holds no other field
      // (a popup's fields are the popup's).
      if (holdsOther(node, element)) return '';
      for (let before = node.previousSibling; before; before = before.previousSibling) {
        if (before.nodeType === 3) {
          if (before.data.trim()) return '';
          continue;
        }
        if (before.nodeType !== 1 || HEADINGS.has(`${before.tagName}`.toUpperCase()) || unseen(before)) continue;
        if (isFieldish(before)) return '';
        // The column holds that label first (help text may follow it).
        const labels = before.tagName === 'LABEL' ? [before] : [...before.querySelectorAll('label')];
        const text = normalize(readText(before));
        const label = labels.length === 1 && labels[0].control == null ? normalize(readText(labels[0])) : '';
        if (label.length > 0 && text.startsWith(label)) return label.replace(/[\s:*]+$/u, '').slice(0, 80);
        // Or a caption stacked right over the field's block — one short line
        // with a word in it; never a link, a control or a heading (itself or
        // inside it), nor the description a field already points at — as
        // pages title a control.
        const NOT_CAPTION = 'a[href], button, [role~="link"], [role~="button"], h1, h2, h3, h4, h5, h6, [role~="heading"]';
        const describes = [...element.ownerDocument.querySelectorAll('[aria-describedby]')].some(field => `${field.getAttribute('aria-describedby')}`
          .split(/\s+/u).some(id => id && (before.id === id || before.querySelector?.(`#${CSS.escape(id)}`))));
        if (text.length > 0 && text.length <= 40 && /\p{L}{3,}/u.test(text) && !before.matches(NOT_CAPTION)
          && before.querySelector(NOT_CAPTION) === null && !describes) {
          const caption = before.getBoundingClientRect();
          const block = node.getBoundingClientRect();
          if (caption.bottom <= block.top + 4 && block.top - caption.bottom <= 48
            && Math.abs(caption.left - block.left) <= 24) return text.replace(/[\s:*]+$/u, '').slice(0, 80);
        }
        if (text.length > 0) return '';
      }
    }
    return '';
  };
  // A placeholder that shows an example of the value (an address, a link, a
  // number, a date's format, "e.g. …") is no name when a label stands beside
  // the field: the label is what a person reads as its name.
  const exampleLike = text => /@|https?:\/\/|www\./iu.test(text)
    || /^(?:e\.?\s?g\.?|ex\.|example|i\.\s?e\.)[\s:]/iu.test(text)
    || (text.match(/\d/gu) ?? []).length >= 3
    || /^[dmy]{1,4}(?:\s?[/.\-]\s?[dmy]{1,4}){2}$/iu.test(text);
  // What a picker shows beside its (empty) input — the chosen value, a
  // chip, or its own prompt: the words inside the box it draws around its
  // input (the nearest ancestor that paints a border, a background or a
  // shadow, no taller than a control), never its label or its open list. A
  // plain input holds its own value and draws no such box around it.
  const FIELDS_ONLY = 'input:not([type="hidden"]), select, textarea, [contenteditable]:not([contenteditable="false"])';
  const paints = node => {
    const style = getComputedStyle(node);
    const border = ['Top', 'Right', 'Bottom', 'Left'].some(side => Number.parseFloat(style[`border${side}Width`]) > 0
      && !['none', 'hidden'].includes(style[`border${side}Style`]));
    return border || style.boxShadow !== 'none' || !/^(?:transparent|rgba\(0, 0, 0, 0\))$/u.test(style.backgroundColor);
  };
  const controlShows = element => {
    const tall = Math.max(120, 4 * element.getBoundingClientRect().height);
    let around = element.parentElement;
    for (let depth = 0; around && depth < 4; depth += 1, around = around.parentElement) {
      if (holdsOther(around, element) || around.getBoundingClientRect().height > tall) return '';
      if (!paints(around)) continue;
      let out = '';
      const walker = document.createTreeWalker(around, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
        acceptNode: node => {
          if (node.nodeType === 3) return NodeFilter.FILTER_ACCEPT;
          const tag = `${node.tagName}`.toUpperCase();
          if (tag === 'LABEL' || HEADINGS.has(tag) || hasRole(node, 'listbox') || unseen(node)) {
            return NodeFilter.FILTER_REJECT;
          }
          return NodeFilter.FILTER_SKIP;
        },
      });
      for (let node = walker.nextNode(); node && out.length < 200; node = walker.nextNode()) out += ` ${node.data}`;
      return normalize(out).slice(0, 80);
    }
    return '';
  };
  // The prompt a picker shows while it holds nothing ("Please select"): the
  // words of the part of it a library marks as its placeholder.
  const promptShown = element => {
    let around = element.parentElement;
    for (let depth = 0; around && depth < 4; depth += 1, around = around.parentElement) {
      if (holdsOther(around, element)) return '';
      const prompt = around.querySelector('[class*="placeholder" i], [data-placeholder]');
      if (prompt && prompt !== element && !unseen(prompt)) {
        const words = normalize(prompt.textContent || prompt.getAttribute('data-placeholder') || '');
        if (words) return words.slice(0, 80);
      }
    }
    return '';
  };
  // The dialog in front: one that says it is modal, else the one holding
  // the keyboard focus (a dialog a click opened takes it; a cookie banner or
  // a chat widget does not). Controls inside it are marked foreground.
  const DIALOGS = '[role~="dialog"], [role~="alertdialog"], dialog[open]';
  const inside = (container, element) => {
    for (let node = element; node; node = node.parentNode ?? node.host ?? null) if (node === container) return true;
    return false;
  };
  // A layer over the middle of the view (a legacy modal, an interstitial):
  // the topmost element there sits inside a fixed-position layer that holds a
  // heading or a control — a person sees a dialog, whatever role it has.
  const centerOverlay = (() => {
    const middle = document.elementFromPoint(Math.floor((window.innerWidth || 0) / 2), Math.floor((window.innerHeight || 0) / 2));
    // (Not a layer the page closed but left in place: the middle inside one finds no overlay.)
    for (let node = middle && visible(middle) ? middle : null; node && node !== document.body && node !== document.documentElement; node = node.parentElement) {
      if (node.ownerDocument.defaultView.getComputedStyle(node).position !== 'fixed') continue;
      // A fully transparent layer is no overlay a person sees (a closed one left in place, FIELDFIX21 K16).
      try { if (typeof node.checkVisibility === 'function' && !node.checkVisibility({ opacityProperty: true })) return null; } catch { /* as main */ }
      return node.querySelector('h1, h2, h3, h4, h5, h6, [role~="heading"], button, [role~="button"], a[href], input, p') ? node : null;
    }
    return null;
  })();
  // The layer a person is working in when it is no dialog (a date picker's
  // calendar, a suggestion list): a narrow positioned popup holding the focus,
  // else one the focused field opened beside itself or names (aria-controls).
  // Never a full-width bar (a sticky header holding a search box).
  const focusLayer = (() => {
    let active = document.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    if (!active || active === document.body || active === document.documentElement || !visible(active)) return null;
    // A keyboard-opened menu is the active surface even where the library
    // does not position it (or exposes no aria-controls back to its toggle).
    const activeMenu = active.closest?.('[role~="menu"], [role~="listbox"], [role~="tree"], [role~="grid"]') ?? null;
    if (activeMenu !== null && visible(activeMenu)) return activeMenu;
    const width = window.innerWidth || 0;
    const narrow = box => box.width >= 40 && box.height >= 16 && box.width < width * 0.9;
    for (let node = active; node && node !== document.body && node !== document.documentElement; node = node.parentElement) {
      const style = getComputedStyle(node);
      if ((style.position === 'absolute' || style.position === 'fixed') && Number(style.zIndex) > 0 && narrow(node.getBoundingClientRect())) return node;
    }
    if (!active.matches?.('input, textarea, select, [role~="combobox"], [contenteditable="true"]')) return null;
    const field = active.getBoundingClientRect();
    const owned = [active.getAttribute('aria-controls'), active.getAttribute('aria-owns')].filter(Boolean)
      .flatMap(ids => ids.split(/\s+/u)).map(id => document.getElementById(id)).filter(Boolean);
    for (const layer of [...owned, ...document.body.children]) {
      if (layer === active || layer.contains(active) || !visible(layer)) continue;
      const style = getComputedStyle(layer);
      if (!['absolute', 'fixed'].includes(style.position) || style.display === 'none' || style.visibility === 'hidden') continue;
      const box = layer.getBoundingClientRect();
      if (!narrow(box)) continue;
      // Opened by the field: touching it, lined up with one of its edges as
      // a picker or a suggestion list is, and no form or frame of its own (a
      // chat or a sign-up panel beside it has one) — else named by it.
      const beside = box.top - field.bottom <= 24 && field.top - box.bottom <= 24 && box.left < field.right + 24 && box.right > field.left - 24;
      const aligned = Math.abs(box.left - field.left) <= 24 || Math.abs(box.right - field.right) <= 24;
      const own = !layer.matches('form, aside, [role~="complementary"], [role~="form"]') && !layer.querySelector('form, iframe, textarea, [contenteditable="true"]');
      if (owned.includes(layer) || (beside && aligned && own)) return layer;
    }
    return null;
  })();
  const menuTies = menuOpenersOf(document, selector => (wholeQuery ? wholeQuery.all(selector) : document.querySelectorAll(selector)), visible, menuShown);
  const frontDialogs = frontDialogsOf(document, selector => (wholeQuery ? wholeQuery.all(selector) : document.querySelectorAll(selector)), visible, false, menuTies);
  const foregroundDialog = (() => {
    if (frontDialogs.length > 0) return frontDialogs[0];
    let active = document.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    const focused = active && active !== document.body ? active.closest?.(DIALOGS) ?? null : null;
    return (focused && visible(focused) ? focused : null) ?? centerOverlay ?? focusLayer;
  })();
  // In front, and whether that front is only the popup a person is working
  // in (which a caller's own choice — within, pick — overrules).
  const inFrontLayer = element => (frontDialogs.length > 1 ? frontDialogs.some(front => inside(front, element)) : inside(foregroundDialog, element));
  const foreground = element => (foregroundDialog !== null && (inFrontLayer(element) || (menuTies.openerOf(element) !== null && inFrontLayer(menuTies.openerOf(element))))
    ? { foreground: true, ...(foregroundDialog === focusLayer ? { layer: true } : {}) } : {});
  // A field is in front in a dialog or the popup a person is working in —
  // never merely under the middle of the view (a fixed app shell holding
  // the page's fields, beside a picker's own).
  const fieldForeground = element => (foregroundDialog !== null && foregroundDialog === centerOverlay ? {} : foreground(element));
  // Reuse OBS1's bounded opener walk: standalone foreground probes must not
  // add selector sweeps or name the page's tail when there is no popup.
  const foregroundOpeners = options?.foregroundControls === true
    ? all('[aria-expanded="true"]', 200) : [];
  priority ||= priorityScope && options?.foregroundControls === true
    && (foregroundDialog !== null || foregroundOpeners.length > 0);
  const WIDGET_ROLES = new Set(['checkbox', 'switch', 'radio', 'option', 'menuitemcheckbox', 'menuitemradio', 'tab']);
  // A component may put its accessible label on the host while the real
  // keyboard widget (role + tabindex) lives inside its open root. Lend that
  // explicit label only to its sole field; retain the inner element as the
  // action target, never the non-focusable host.
  const hostFieldLabel = element => {
    const selector = 'input:not([type="hidden"]), textarea, select, [contenteditable]:not([contenteditable="false"]), '
      + '[role~="textbox"], [role~="combobox"], [role~="searchbox"], [role~="slider"], [role~="spinbutton"], '
      + '[role~="checkbox"], [role~="radio"], [role~="switch"]';
    let current = element;
    for (let depth = 0; depth < 8; depth += 1) {
      const root = current.getRootNode?.();
      const host = root?.host;
      if (!host) return '';
      const fields = __APC_OPEN_SHADOW_QUERY__(root).all(selector, 2);
      if (fields.length !== 1 || fields[0] !== element) return '';
      const words = byIds(host, 'aria-labelledby') || normalize(host.getAttribute('aria-label'))
        || normalize([...(host.labels ?? [])].map(textWithoutControls).join(' '));
      if (words) return words;
      current = host;
    }
    return '';
  };
  const accessibleName = (element, { widgetContent = false, text = false } = {}) => {
    if (element.tagName === 'AREA') return imageMap.displayName(element, secret);
    // K27: symbols alone ("×", "☰") give way to a title, ARIA or image name,
    // and stay the name when nothing else names the control.
    let symbols = '';
    const candidates = [
      () => byIds(element, 'aria-labelledby'),
      () => normalize(element.getAttribute('aria-label')),
      () => normalize([...(element.labels ?? [])].map(label => normalize(label.getAttribute('aria-label'))
        || byIds(label, 'aria-labelledby') || normalize(readControl(label, { looks }))).join(' ')),
      () => hostFieldLabel(element),
      () => {
        if (!widgetContent && !text) return '';
        const words = textWithoutControls(element);
        if (words && !/[\p{L}\p{N}]/u.test(words)) { symbols = words; return wordless({ op: 'controlText', value: words }).words; }
        return words;
      },
      () => normalize(element.getAttribute('placeholder') ?? element.getAttribute('aria-placeholder')
        ?? element.getAttribute('data-placeholder')),
      // A rich-text editor paints its placeholder from a child (an empty
      // paragraph's data-placeholder): that is the name a person reads.
      () => (element.isContentEditable === true && !['INPUT', 'TEXTAREA'].includes(element.tagName)
        ? normalize(element.querySelector('[data-placeholder], [placeholder], [aria-placeholder]')
          ?.getAttribute('data-placeholder') ?? element.querySelector('[placeholder], [aria-placeholder]')
          ?.getAttribute('placeholder') ?? '') : ''),
      () => normalize(element.getAttribute('value') && ['submit', 'button', 'reset'].includes(element.type)
        ? element.getAttribute('value') : ''),
      () => normalize(element.getAttribute('title')),
      () => __APC_IMAGE_CONTROL_NAME__(element) || normalize(element.querySelector?.('svg title')?.textContent),
      // A submit or reset box with no value shows the browser's own words on
      // it: "Submit", "Reset" — what a person reads, and names it by.
      () => (element.tagName === 'INPUT' && !element.hasAttribute('value')
        ? { submit: 'Submit', image: 'Submit', reset: 'Reset' }[`${element.type ?? ''}`.toLowerCase()] ?? '' : ''),
    ];
    for (const candidate of candidates) {
      const value = candidate();
      if (value.length > 0) return value;
    }
    return symbols;
  };
  const groupOf = element => {
    const group = element.closest('fieldset, [role~="radiogroup"], [role~="group"]');
    if (group) {
      const legend = group.tagName === 'FIELDSET'
        ? normalize([...group.children].find(child => child.tagName === 'LEGEND')?.textContent ?? '') : '';
      const named = legend || byIds(group, 'aria-labelledby') || normalize(group.getAttribute('aria-label'));
      if (named) return named;
    }
    const form = element.closest('form');
    if (form) {
      const name = normalize(form.getAttribute('aria-label') ?? form.getAttribute('name') ?? (generatedId(form.id) ? '' : form.id) ?? '');
      if (name) return name;
    }
    return null;
  };
  // Internal selection evidence, absent from the projected schema. Only
  // inspect range/choice metadata in the compact priority reader; expanded
  // and action readers keep their existing facts and work bounds.
  const refinementContext = (element, type) => {
    if (!priority || (!['range', 'slider', 'checkbox', 'radio', 'switch'].includes(type)
      && !hasRole(element, 'tab') && !hasRole(element, 'radio'))) return {};
    let rangeInForm = false, facetGroup = false, slideshowControl = false, facetGroupName = '';
    // Include the control itself for slideshow exclusion, retaining the same
    // twelve-ancestor bound. Positive form/facet context remains ancestral.
    for (let at = element, depth = 0; at && depth <= 12; at = at.parentElement, depth += 1) {
      const legend = at.tagName === 'FIELDSET'
        ? normalize([...at.children].find(child => child.tagName === 'LEGEND')?.textContent ?? '') : '';
      const description = normalize(`${at.getAttribute('aria-roledescription') ?? ''} ${at.getAttribute('aria-label') ?? ''} ${byIds(at, 'aria-labelledby')} ${legend}`);
      const tokens = normalize(`${description} ${at.id ?? ''} ${at.getAttribute('class') ?? ''} ${at.getAttribute('role') ?? ''}`).replace(/[_-]/gu, ' ');
      rangeInForm ||= at !== element && (at.tagName === 'FORM' || hasRole(at, 'form') || hasRole(at, 'search'));
      if (at !== element && /\b(?:facets?|filters?)\b/iu.test(tokens)) {
        facetGroup = true;
        facetGroupName ||= (description || at.id || tokens).slice(0, 128);
      }
      slideshowControl ||= /\b(?:slides?|slideshow|carousel|gallery)\b/iu.test(tokens);
    }
    return { ...(rangeInForm ? { rangeInForm: true } : {}),
      ...(facetGroup ? { facetGroup: true, facetGroupName } : {}), ...(slideshowControl ? { slideshowControl: true } : {}) };
  };
  // REL0105 PICKER: scope follows ownership. An element of a listbox a PICKER names (a combobox, or a control with
  // aria-haspopup="listbox", by aria-controls / aria-owns) is also where that picker is, wherever the page renders the
  // list; it keeps its own surroundings too. Any other element that names a list re-homes nothing.
  const listOwners = new Map();
  const listPicker = at => `${at.getAttribute?.('role') ?? ''}`.toLowerCase().split(/\s+/u).includes('combobox')
    || `${at.getAttribute?.('aria-haspopup') ?? ''}`.trim().toLowerCase() === 'listbox';
  const ownerOfList = element => {
    const list = element.closest?.('[role~="listbox"][id]');
    if (!list) return menuTies.openerOf(element);
    if (!listOwners.has(list)) {
      let owner = null;
      const root = list.getRootNode?.() ?? list.ownerDocument;
      for (const named of root?.querySelectorAll?.('[aria-controls], [aria-owns]') ?? []) {
        if (list.contains(named) || !listPicker(named)) continue;
        if (`${named.getAttribute('aria-controls') ?? ''} ${named.getAttribute('aria-owns') ?? ''}`.split(/\s+/u).includes(list.id)) { owner = named; break; }
      }
      listOwners.set(list, owner);
    }
    return listOwners.get(list);
  };
  // Its region with its picker's: in a dialog when either is (its own dialog first); else its own landmark, or, where
  // it has none, its picker's. Nothing for any other element, so every other activation keeps its own region's bytes.
  const landmarkOf = at => at.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')
    ? 'nav' : at.closest('[role~="dialog"], [role~="alertdialog"], dialog[open]') ? 'dialog'
      : at.closest('main, article, [role~="main"]') ? 'main' : 'page';
  const ownedRegion = element => {
    const owner = ownerOfList(element);
    if (!owner) return {};
    const own = landmarkOf(element), theirs = landmarkOf(owner);
    const region = own === 'dialog' || theirs === 'dialog' ? 'dialog' : own === 'page' ? theirs : own;
    return region === own ? {} : { region };
  };
  // The words that locate a control inside a dialog. They are reported beside
  // its own accessible name, never folded into it: a screen reader label and
  // the heading a person sees may legitimately differ.
  const contextOf = element => {
    const tiedMenu = menuTies.menuOf(element);
    if (tiedMenu !== null) {
      const menuName = byIds(tiedMenu, 'aria-labelledby') || normalize(tiedMenu.getAttribute('aria-label')) || labelish(normalize(readText(menuTies.openerOf(element))));
      if (menuName) return secret.redactLabelled(menuName);
    }
    const dialog = element.closest(DIALOGS) ?? ownerOfList(element)?.closest(DIALOGS) ?? null;
    if (dialog) {
      const heading = dialog.querySelector('h1, h2, h3, h4, h5, h6, [role~="heading"], [class*="title" i], [id*="title" i]');
      const shown = heading && visible(heading) ? labelish(normalize(readText(heading))) : '';
      const named = byIds(dialog, 'aria-labelledby') || normalize(dialog.getAttribute('aria-label'));
      // A dialog's name is said as every read is: a labelled secret masked.
      return secret.redactLabelled(shown || named || '');
    }
    return groupOf(element) ?? '';
  };
  const typeOf = element => {
    const role = `${element.getAttribute('role') ?? ''}`.split(/\s+/u)
      .find(token => ['checkbox', 'switch', 'radio', 'combobox', 'searchbox', 'slider', 'spinbutton'].includes(token));
    if (element.tagName === 'INPUT') return `${element.type || 'text'}`.toLowerCase();
    if (element.tagName === 'TEXTAREA') return 'textarea';
    if (element.tagName === 'SELECT') return 'select';
    if (['checkbox', 'switch', 'radio', 'combobox', 'searchbox', 'slider', 'spinbutton'].includes(role)) return role;
    return element.isContentEditable ? 'richtext' : 'textbox';
  };
  const FIELD_SELECTOR = [
    'input:not([type="hidden"]):not([type="button"]):not([type="submit"]):not([type="image"]):not([type="reset"])',
    'textarea', 'select', '[role~="textbox"]', '[role~="searchbox"]', '[role~="combobox"]', '[role~="checkbox"]',
    '[role~="switch"]', '[role~="radio"]', '[role~="slider"]', '[role~="spinbutton"]',
    '[contenteditable]:not([contenteditable="false"])',
  ].join(', ');
  // A widget's state as facts: a toggle's pressed state; the chosen one of a
  // row of like controls, or one ARIA marks chosen (selected); and what said
  // so (stateFrom). Nothing for a control that holds no state.
  const widgetFacts = element => {
    const state = stateOf(element);
    // READING FIVE (0.10.4): one of a row whose chosen one nothing else says (no ARIA, no state read for the row): the
    // row's lone one (the widget reader's loneOf), said selected by its class.
    if ((state === null || (['tab', 'option', 'menuitemradio', 'group'].includes(state.kind) && !state.stateFrom && state.restAlike !== true
      && typeof state.on !== 'boolean')) && widget.loneOf?.(element) === true) return { selected: true, stateFrom: 'class' };
    if (state === null) return {};
    if (state.kind === 'toggle') return { pressed: state.on === true, stateFrom: state.stateFrom };
    if (['switch', 'checkbox', 'menuitemcheckbox'].includes(state.kind)) {
      return state.on === null ? {} : { checked: state.on === true, stateFrom: state.stateFrom };
    }
    return state.on === true && state.stateFrom ? { selected: true, stateFrom: state.stateFrom } : {};
  };
  const selectedFacts = element => {
    const facts = widgetFacts(element);
    return facts.selected === true ? { selected: true, stateFrom: facts.stateFrom } : {};
  };
  const fields = [];
  // Local-only identity: no DOM attributes, values, names, or page words.
  // A collision, unavailable isolated-world storage, or untrusted scope fails closed.
  let freshness = null;
  try {
    if (options?.privateFreshness === true && window === window.top && options?.query === undefined) {
      const key = Symbol.for('apc.pageFreshness.reader.v1');
      let state;
      if (Object.hasOwn(globalThis, key)) {
        const descriptor = Object.getOwnPropertyDescriptor(globalThis, key);
        state = descriptor && 'value' in descriptor ? descriptor.value : null;
      } else {
        state = { document: crypto.randomUUID(), controls: new WeakMap(), next: 0 };
        Object.defineProperty(globalThis, key, { value: state, configurable: false, writable: false });
      }
      const doc = state && Object.getOwnPropertyDescriptor(state, 'document');
      const controls = state && Object.getOwnPropertyDescriptor(state, 'controls');
      const next = state && Object.getOwnPropertyDescriptor(state, 'next');
      if (doc && Object.hasOwn(doc, 'value') && typeof doc.value === 'string' && /^[0-9a-f-]{36}$/u.test(doc.value)
          && controls && Object.hasOwn(controls, 'value') && controls.value instanceof WeakMap
          && next && Object.hasOwn(next, 'value') && next.writable === true
          && Number.isSafeInteger(next.value) && next.value >= 0) {
        freshness = { state, document: doc.value, controls: controls.value, codes: [], passwords: 0, ambiguous: false, card: false };
        (__APC_FRESHNESS_EVIDENCE__)('clear');
      }
    }
  } catch { freshness = null; }
  const fieldNodes = new Map();
  let files = 0;
  let editors = 0;
  const nameless = new Map();
  const semanticActivations = new Set();
  // Every activation's element, index for index with activations (withElements
  // or not): what an overlay holds is read from it.
  const activationNodes = [];
  // A single label can name a whole code row. Decide from the live row, not
  // the query-filtered fields or their order. Never promote a peer to a write
  // target, change its routing, or use its digit as a generated field name.
  const codeRows = new WeakMap();
  const inCodeRow = (element, display) => {
    if (codeRows.has(element)) return codeRows.get(element);
    const row = __APC_CODE_ROW__(element, { op: 'maskRow' });
    if (!row) return false;
    const masked = row.some(cell => sensitiveKindOf(cell, accessibleName(cell), display) === 'one-time-code');
    for (const cell of row) codeRows.set(cell, masked);
    return masked;
  };
  // A field outside the requested rows (including in another same-origin document) is
  // named and classified by this same read. Only a normal row allocates an alias or a slot.
  const fieldDetailsRead = new WeakMap();
  const fieldDetails = (element, type, display = secret) => {
    if (fieldDetailsRead.has(element)) return fieldDetailsRead.get(element);
    const choice = ['checkbox', 'radio', 'switch'].includes(type);
    const native = ['INPUT', 'TEXTAREA', 'SELECT'].includes(element.tagName);
    // Different bounds prove a mapping. With matching bounds, a stale
    // accessible value alone does not: require that same amount in text
    // with a currency or unit. An agreeing aria-valuenow stays native.
    const accessibleTextNumber = type === 'range' && element.tagName === 'INPUT' ? Number.parseFloat(
      `${element.getAttribute('aria-valuetext') ?? ''}`.replace(/(?<=\d),(?=\d{3}(?:\D|$))/gu, '')
        .replace(/[^\d.+-]+/gu, ' ').trim().split(' ')[0]) : NaN;
    const ariaMin = type === 'range' ? element.getAttribute('aria-valuemin') : null;
    const ariaMax = type === 'range' ? element.getAttribute('aria-valuemax') : null;
    const unboundedTextNumber = Number.parseFloat(`${element.getAttribute('aria-valuetext') ?? ''}`
      .replace(/[^\d.+-]+/gu, ' ').trim().split(' ')[0]);
    const accessibleNumber = type === 'range' && element.tagName === 'INPUT'
      ? Number.parseFloat(element.getAttribute('aria-valuenow') ?? `${ariaMin === null && ariaMax === null ? unboundedTextNumber : accessibleTextNumber}`) : NaN;
    const nativeMin = Number.parseFloat(type === 'range' ? element.getAttribute('min') ?? '' : '');
    const nativeMax = Number.parseFloat(type === 'range' ? element.getAttribute('max') ?? '' : '');
    const boundDiffers = (stated, nativeBound, fallback) => stated !== null && Number.isFinite(Number.parseFloat(stated))
      && Number.parseFloat(stated) !== (Number.isFinite(nativeBound) ? nativeBound : fallback);
    const amountText = type === 'range' ? element.getAttribute('aria-valuetext') ?? '' : '';
    const statedUnit = /\p{Sc}/u.test(amountText) || /[\p{Nd}][\d.,]*\s*(?:%|[\p{L}]+)/u.test(amountText);
    const initialValue = element.getAttribute('value');
    const staleInitial = initialValue !== null && Number(initialValue) === accessibleNumber
      && Number(element.value) !== accessibleNumber;
    const accessibleSlider = Number.isFinite(accessibleNumber) && (
      boundDiffers(ariaMin, nativeMin, 0) || boundDiffers(ariaMax, nativeMax, 100)
      || accessibleNumber !== Number(element.value) && (ariaMin === null && ariaMax === null
        || !staleInitial && (element.hasAttribute('aria-valuenow') || Number.isFinite(nativeMin) && Number.isFinite(nativeMax))
          && accessibleTextNumber === accessibleNumber && statedUnit));
    let value;
    if (type === 'password') value = element.value === '' ? '' : '[masked]';
    else if (element.tagName === 'SELECT') value = [...element.selectedOptions].map(option => option.textContent).join(', ');
    else if (type === 'file') value = [...(element.files ?? [])].map(file => file.name).join(', ');
    else if ((accessibleSlider || type === 'slider' && !native) && (element.hasAttribute('aria-valuetext') || element.hasAttribute('aria-valuenow'))) {
      value = element.getAttribute('aria-valuetext') || element.getAttribute('aria-valuenow');
    }
    // K24: rendered words belong only to editable content. innerText also
    // includes fully transparent descendants; omit those subtrees while
    // retaining the exact existing read when no such descendant exists.
    else if (!native) {
      const editable = element.isContentEditable === true || element.hasAttribute('contenteditable')
        && `${element.getAttribute('contenteditable')}`.trim().toLowerCase() !== 'false';
      if (!editable) value = element.textContent;
      else {
        // Limit extra visibility work; an incomplete scan uses innerText.
        const walker = element.ownerDocument.createTreeWalker(element, NodeFilter.SHOW_ELEMENT);
        const transparent = new Set();
        const rendered = node => node.checkVisibility?.({ opacityProperty: true,
          visibilityProperty: true, contentVisibilityAuto: true }) !== false;
        const deadline = performance.now() + 4;
        let node, visits = 0, complete = true;
        while ((node = walker.nextNode())) {
          if ((++visits & 63) === 0 && performance.now() >= deadline) { complete = false; break; }
          if (rendered(node) || Number.parseFloat(getComputedStyle(node).opacity) !== 0) continue;
          // A draft's text may be fading in. Only static transparency is a
          // helper signal; active opacity keyframes and transitions stay.
          const fading = (node.getAnimations?.() ?? []).some(animation =>
            ['running', 'pending'].includes(animation.playState) && (animation.transitionProperty === 'opacity'
              || animation.effect?.getKeyframes?.().some(frame => Object.hasOwn(frame, 'opacity'))));
          if (!fading) transparent.add(node);
        }
        if (!complete || transparent.size === 0) value = element.innerText;
        else {
          const affected = new Set();
          for (const node of transparent) for (let at = node.parentElement; at && at !== element; at = at.parentElement) affected.add(at);
          const painted = node => {
            if (node.nodeType === 3) return node.textContent ?? '';
            if (node.nodeType !== 1 || transparent.has(node)) return '';
            // Do not resurrect closed details, until-found content or other
            // unrendered branches when reconstructing around a hidden helper.
            if (node.checkVisibility?.({ visibilityProperty: true, contentVisibilityAuto: true }) === false) return '';
            const style = getComputedStyle(node);
            if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse'
              || style.contentVisibility === 'hidden') return '';
            if (node.tagName === 'BR') return '\n';
            // Older browsers can expose rects for direct closed-details
            // text. Only the first summary belongs to its rendered content.
            if (node.tagName === 'DETAILS' && !node.open) {
              const summary = [...node.children].find(child => child.tagName === 'SUMMARY');
              return summary ? painted(summary) : '';
            }
            const content = affected.has(node) ? [...node.childNodes].map(painted).join('') : node.innerText ?? '';
            return /^(?:block|flow-root|list-item|table|flex|grid)/u.test(style.display) ? `\n${content}\n` : content;
          };
          value = [...element.childNodes].map(painted).join('');
        }
      }
    }
    else value = element.value;
    // A rich-text editor keeps one name whatever it holds (its placeholder
    // goes when it is typed in): the alias. One with no name at all is named
    // by it rather than dropped — a page's main editor is never invisible.
    const editor = type === 'richtext';
    const placeholder = normalize(element.getAttribute('placeholder') ?? element.getAttribute('aria-placeholder') ?? '');
    const tokenState = __APC_TOKEN_FIELD__(element);
    let own = (tokenState?.label && !element.getAttribute('aria-label') && !element.getAttribute('aria-labelledby') ? tokenState.label : '') || accessibleName(element, { widgetContent: `${element.getAttribute('role') ?? ''}`.split(/\s+/u).some(role => WIDGET_ROLES.has(role)) });
    // K22: only a content-named ARIA checkable borrows its inner icon's
    // words. A live duration/count remains beside those words. Keep this at
    // the choice decision: ordinary controls and explicit field names still
    // use precisely the existing accessible-name candidates above.
    // Only where main's name says nothing or only a live value that leads
    // with its number ("7 min", "2"): a checkable main named in words keeps
    // that name ("Wi-Fi 6", "Room 2").
    if (choice && !native && (!own || /^\p{N}/u.test(own) && own.split(/\s+/u).length <= 4) && ['radio', 'checkbox', 'switch'].some(role => hasRole(element, role))
      && !byIds(element, 'aria-labelledby') && !normalize(element.getAttribute('aria-label'))
      && !normalize([...(element.labels ?? [])].map(textWithoutControls).join(' ')) && !hostFieldLabel(element)) {
      let visits = 0, contentNamed = false;
      const checkableContent = node => {
        if (++visits > 128) return '';
        if (node.nodeType === 3) return normalize(node.textContent ?? node.data).slice(0, 2_048);
        if (node.nodeType !== 1 || node.getAttribute('aria-hidden') === 'true' || node.hasAttribute('hidden')) return '';
        if (typeof node.checkVisibility === 'function' && !node.checkVisibility({ visibilityProperty: true })) return '';
        const label = normalize(node.getAttribute('aria-label')).slice(0, 2_048);
        const image = node.tagName === 'IMG' ? normalize(node.getAttribute('alt')).slice(0, 2_048) : '';
        if (label || image) { contentNamed = true; return label || image; }
        const words = normalize([...(node.childNodes ?? [])].map(checkableContent).filter(Boolean).join(' '));
        const title = normalize(node.getAttribute('title'));
        if (!words && title) { contentNamed = true; return title; }
        return words;
      };
      const content = normalize([...(element.childNodes ?? [])].map(checkableContent).filter(Boolean).join(' ')).slice(0, 2_048);
      // A title/tooltip names it only when it shows no words of its own,
      // or only a live number (a duration, a count) beside them.
      const fallback = contentNamed || (content && !/\p{N}/u.test(content)) ? '' : normalize(element.getAttribute('title'))
        || normalize([...element.querySelectorAll('[title]')].slice(0, 16).find(node => node.checkVisibility?.({ visibilityProperty: true }) !== false)?.getAttribute('title'))
        || normalize(element.getAttribute('data-tooltip'))
        || normalize([...element.querySelectorAll('[data-tooltip]')].slice(0, 16).find(node => node.checkVisibility?.({ visibilityProperty: true }) !== false)?.getAttribute('data-tooltip'));
      if (contentNamed || fallback) {
        const alreadySaid = fallback && content.toLocaleLowerCase().includes(fallback.toLocaleLowerCase());
        own = normalize([alreadySaid ? '' : fallback, content].filter(Boolean).join(' '));
      }
    }
    // A picker (an autocomplete select) shows its value or its prompt beside
    // its input: that text is what it holds, never its name. Named by nothing
    // a person reads, it keeps a developer's name that does not change as it
    // is used — its own, else (a library's generated id) its wrapper's.
    const picker = native && element.tagName === 'INPUT' && (hasRole(element, 'combobox')
      || ['list', 'both'].includes(element.getAttribute('aria-autocomplete')));
    const shows = picker ? controlShows(element) : '';
    const developerName = () => {
      const given = normalize(element.getAttribute('name') ?? element.id ?? '');
      if (!picker || (given && !/\d|:/u.test(given))) return given;
      for (let at = element.parentElement, depth = 0; at && depth < 8; at = at.parentElement, depth += 1) {
        if (holdsOther(at, element)) break;
        const id = normalize(at.id ?? '');
        if (id && !/\d|:/u.test(id) && !generatedId(id)) return id;
      }
      return given;
    };
    // An identifier that a framework made is never a fallback name. Keep
    // the words visible around this field, then the value it currently shows.
    const contextName = () => {
      const group = groupOf(element);
      if (group && !generatedId(group)) return group;
      for (let at = element, depth = 0; at && depth < 6; at = at.parentElement, depth += 1) {
        for (let before = at.previousElementSibling; before; before = before.previousElementSibling) {
          const headings = before.matches?.('h1, h2, h3, h4, h5, h6, [role~="heading"]') ? [before]
            : [...(before.querySelectorAll?.('h1, h2, h3, h4, h5, h6, [role~="heading"]') ?? [])];
          const heading = headings.filter(node => !unseen(node)).at(-1);
          if (heading) return normalize(textWithoutControls(heading)).slice(0, 80);
        }
      }
      return '';
    };
    const generated = name => !name || /\d|:|^_/u.test(name);
    const developer = developerName();
    const generatedFallback = generatedId(developer) && !normalize(element.getAttribute('name'));
    const fileName = type === 'file' ? __APC_FILE_INPUT_NAME__(element, { details: true }) : null;
    const primaryName = (fileName?.name ?? '') || (native && own === placeholder && exampleLike(placeholder) ? besideText(element, shows) : '')
      || own || (native ? besideText(element, shows) : '');
    const pickerPrompt = !primaryName && picker && generated(developer) ? promptShown(element) : '';
    const maskCell = element.tagName === 'INPUT' && (withElements || !!value) && element.maxLength <= 1 && inCodeRow(element, display);
    if (maskCell && value) value = '[masked]';
    const named = primaryName || pickerPrompt
      || (generatedFallback ? placeholder || (maskCell ? '' : normalize(shows || value)) || contextName() : developer);
    const sensitiveKind = sensitiveKindOf(element, named, display);
    const details = { choice, native, accessibleSlider, value, editor, placeholder, tokenState, own, picker, shows,
      developer, generatedFallback, fileName, primaryName, pickerPrompt, named, sensitiveKind, maskCell };
    fieldDetailsRead.set(element, details);
    return details;
  };
  // Lazily inventory the whole page once per gather, independent of query, row budget or scope.
  // A null inventory means an opaque frame or incomplete read. Captions then fail closed.
  let mirrorValues;
  const protectedCaptionValues = () => {
    if (mirrorValues !== undefined) return mirrorValues;
    try {
      const topDocument = globalThis.window?.top?.document ?? document;
      const documents = new Set([topDocument]);
      const protectedValues = new Set();
      const remember = value => {
        const raw = String(value ?? '');
        if (raw && raw.length <= 512) protectedValues.add(raw);
        const words = raw.replace(/\s+/gu, ' ').trim();
        if (words && words.length <= 512) protectedValues.add(words);
      };
      let remaining = 2_000;
      for (const doc of documents) {
        const display = doc === document ? secret : displayIn(doc);
        const page = doc === document && wholeQuery ? wholeQuery : __APC_OPEN_SHADOW_QUERY__(doc);
        const controls = page.all(FIELD_SELECTOR + ', input[type="hidden"], [role~="listbox"], iframe, frame', remaining + 1);
        remaining -= controls.length;
        if (page.budget <= 0 || page.roots.length >= 2_000 || remaining < 0) throw new Error();
        for (const field of controls) {
          if (field.matches('iframe, frame')) {
            // No inventory of an opaque frame means no page-wide promise about a caption.
            if (!field.contentDocument || documents.size >= 32) throw new Error();
            documents.add(field.contentDocument);
            continue;
          }
          const values = [field.value, field.getAttribute('aria-valuetext'), field.getAttribute('aria-valuenow')];
          if (field.type === 'file' && field.files) {
            for (const file of field.files) values.push(file.name);
          } else if (!field.matches('input, textarea')) {
            const nativeSelect = field.tagName === 'SELECT';
            if (!nativeSelect) values.push(field.textContent, field.innerText);
            const selected = nativeSelect ? field.selectedOptions
              : field.querySelectorAll('[aria-selected="true"], [role~="option"][aria-checked="true"]');
            for (const option of selected) {
              if (nativeSelect) values.push(option.value, option.label);
              values.push(option.textContent, normalize(option.getAttribute('aria-label')) || byIds(option, 'aria-labelledby')
                || textWithoutControls(option));
            }
          }
          if (!values.some(value => value != null && value !== '')) continue;
          const { named, sensitiveKind, value: displayed } = fieldDetails(field, typeOf(field), display);
          if (displayed) values.push(displayed);
          if (sensitiveKind || captions.masked(field) || heldPrivate(field)
            || values.some(value => value && (display.shownSecret(field, named, value) || display.redactLabelled(value) !== value))) {
            for (const value of values) remember(value);
          }
        }
      }
      mirrorValues = protectedValues;
    } catch { mirrorValues = null; }
    return mirrorValues;
  };
  const fieldScanLimit = Math.max(400, fieldCap * 2);
  const scannedFields = all(FIELD_SELECTOR, fieldScanLimit);
  const mergedComboboxes = new Map();
  const segmentGroups = new Set();
  const segmentStates = new Map();
  let fieldsCapped = scannedFields.length >= fieldScanLimit || budget <= 0 || roots.length >= 2_000;
  for (const element of scannedFields) {
    // One field whose page shape a look cannot read (an input right under a
    // shadow root, a detached node) is left out; it never blinds the look.
    const marks = [fields.length, fieldElements.length];
    try {
      if (fields.length >= fieldCap) { fieldsCapped = true; if (!priority) break; }
      const type = typeOf(element);
      // A file control is often styled out of sight behind a button: it is still
      // the page's upload affordance, and the agent must know it is there.
      const shown = visible(element);
      if (type === 'file' ? files >= 4 : (!shown || hiddenFromPeople(element))) continue;
      // A nameless combobox shell around one named input is the same field,
      // not another field named by the shell's generated identifier. Keep
      // separately named shells and shells containing multiple controls.
      if (type === 'combobox' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(element.tagName)
        && !element.isContentEditable && !element.hasAttribute('contenteditable')
        && !normalize(element.getAttribute('aria-label')) && !byIds(element, 'aria-labelledby')
        && !normalize(element.getAttribute('title')) && !normalize(element.textContent)) {
        const children = [...element.querySelectorAll('input:not([type="hidden"]), textarea, select, [contenteditable]:not([contenteditable="false"]), [role~="textbox"], [role~="searchbox"], [role~="spinbutton"], [role~="combobox"]')].slice(0, 2);
        if (children.length === 1 && (['TEXTAREA', 'SELECT'].includes(children[0].tagName)
          || children[0].tagName === 'INPUT' && ['text', 'search', 'email', 'url', 'tel', 'password', 'number'].includes(children[0].type))
          && visible(children[0]) && !hiddenFromPeople(children[0])
          && (normalize(children[0].getAttribute('name')) || accessibleName(children[0]))) {
          mergedComboboxes.set(children[0], element.getAttribute('aria-expanded'));
          continue;
        }
      }
      // One editor, one field: an editable region inside another is its content.
      if (element.parentElement?.closest('[contenteditable]:not([contenteditable="false"])')
        && !['INPUT', 'TEXTAREA', 'SELECT'].includes(element.tagName)) continue;
      if (type === 'file') files += 1;
      // Only a labelled group of named date/time spinbuttons is composite.
      // The existing field scan supplies candidates; other fields do no work.
      let segmented = null;
      if (type === 'spinbutton' && /^(?:month|day|year|hours?|minutes?|seconds?|ampm|dayperiod)$/u.test(
        (normalize(element.getAttribute('aria-label')) || byIds(element, 'aria-labelledby')).toLowerCase().replace(/[^a-z]+/gu, ''))) {
        const group = element.closest('[role~="group"]');
        if (group) {
          if (!segmentStates.has(group)) segmentStates.set(group, __APC_SEGMENTED_FIELD__(element, { elements: true }));
          segmented = segmentStates.get(group);
        }
      }
      if (segmented && !segmentGroups.has(segmented.element)) {
        segmentGroups.add(segmented.element);
        const composite = { label: segmented.label, type: segmented.type, value: segmented.value,
          segmented: true, group: groupOf(element), ...fieldForeground(element) };
        if (withElements) fieldElements.push(segmented.element);
        fields.push(composite); fieldNodes.set(composite, segmented.element);
      }
      if (segmented && !withElements) continue;
      const { choice, native, accessibleSlider, value, editor, placeholder, tokenState, own, picker, shows,
        developer, generatedFallback, fileName, primaryName, pickerPrompt, named: fieldName, sensitiveKind, maskCell } = fieldDetails(element, type);
      if (editor) editors += 1;
      if (!choice && type !== 'file' && __APC_HELPER_FIELD__(element, own || (native ? besideText(element, shows) : ''))) continue;
      let named = fieldName;
      if (freshness) {
        try {
          if (type === 'password') freshness.passwords++;
          const explicitCode = sensitiveKind === 'one-time-code'
            && `${element.getAttribute('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u).includes('one-time-code');
          if (explicitCode) {
            // Native form ownership includes form= associations outside its
            // subtree. A nearer visual section cannot hide payment siblings.
            const ownerForm = element.form;
            const scope = (ownerForm?.tagName === 'FORM' ? ownerForm : null)
              ?? element.closest('form')
              ?? element.closest('[role="form"]')
              ?? element.closest('fieldset, section, dialog, [role="dialog"]');
            // (:disabled, not only the element's own property: a field inside a disabled fieldset is disabled though
            // its own .disabled is false; a field in that fieldset's first legend is not, and :disabled says so.)
            if (!scope || element.disabled === true || (typeof element.matches === 'function' && element.matches(':disabled'))
              || element.getAttribute('aria-disabled') === 'true') freshness.ambiguous = true;
            else {
              const cardSelector = '[autocomplete^="cc-" i], [autocomplete*=" cc-" i], input[name*="card" i], input[id*="card" i], input[name*="cvv" i], input[name*="cvc" i]';
              let card = scope.querySelector(cardSelector) !== null;
              // form= can associate controls outside the form's descendants.
              // Missing/capped ownership is unknown, never proof of absence.
              if (!card && scope.tagName === 'FORM') {
                const owned = scope.elements;
                const count = owned?.length;
                if (!Number.isSafeInteger(count) || count < 0 || count > 400 || typeof owned?.item !== 'function') freshness.ambiguous = true;
                else {
                  let includesPrompt = false;
                  for (let index = 0; index < count; index++) {
                    const control = owned.item(index);
                    if (!control || control.form !== scope || typeof control.matches !== 'function') { freshness.ambiguous = true; continue; }
                    if (control === element) includesPrompt = true;
                    if (control.matches(cardSelector)) { card = true; break; }
                  }
                  if (!includesPrompt && !card) freshness.ambiguous = true;
                }
              }
              freshness.card ||= card;
              let id = WeakMap.prototype.get.call(freshness.controls, element);
              if (id === undefined) {
                const next = Object.getOwnPropertyDescriptor(freshness.state, 'next');
                if (!next || !Object.hasOwn(next, 'value') || next.writable !== true
                    || !Number.isSafeInteger(next.value) || next.value < 0 || next.value >= Number.MAX_SAFE_INTEGER) throw new Error('freshness identity unavailable');
                id = next.value + 1;
                Object.defineProperty(freshness.state, 'next', { ...next, value: id });
                WeakMap.prototype.set.call(freshness.controls, element, id);
              }
              if (!Number.isSafeInteger(id) || id <= 0) throw new Error('freshness identity unavailable');
              freshness.codes.push({ id, fieldIndex: fields.length });
            }
          } else if (sensitiveKind === 'one-time-code') freshness.ambiguous = true;
        } catch { freshness = null; }
      }
      const stablePrivatePickerName = sensitiveKind !== null ? secret.privatePickerName(element) : null;
      if (stablePrivatePickerName !== null) named = stablePrivatePickerName;
      // A field with no name at all is still addressable: a rich-text editor
      // by its alias, any other by its kind and place among the nameless
      // ("text box 2", "slider") — never dropped from the model.
      let alias = editor ? `rich text editor${editors > 1 ? ` ${editors}` : ''}` : null;
      if (alias === null && named.length === 0) {
        const word = generatedFallback && (picker || type === 'combobox') ? 'combobox' : type === 'textarea' ? 'text area' : type === 'select' ? 'select'
          : ['range', 'slider'].includes(type) ? 'slider' : choice ? type : type === 'file' ? 'file control' : 'text box';
        nameless.set(word, (nameless.get(word) ?? 0) + 1);
        alias = `${word}${nameless.get(word) > 1 ? ` ${nameless.get(word)}` : ''}`;
      }
      const bounds = ['range', 'number', 'slider'].includes(type) ? {
        min: Number.parseFloat(accessibleSlider ? element.getAttribute('aria-valuemin') ?? '' : element.getAttribute('min') ?? element.getAttribute('aria-valuemin') ?? ''),
        max: Number.parseFloat(accessibleSlider ? element.getAttribute('aria-valuemax') ?? '' : element.getAttribute('max') ?? element.getAttribute('aria-valuemax') ?? ''),
        step: Number.parseFloat(accessibleSlider ? '' : element.getAttribute('step') ?? ''),
      } : {};
      // Read display evidence before query matching so a broken association can
      // still answer a question/query without becoming the field's label.
      let caption = '';
      if (stablePrivatePickerName === null
        && !tokenState?.label && !hostFieldLabel(element) && (!own || own === placeholder)) {
        const candidate = captions.find(element, readCaption, value, secret, protectedCaptionValues);
        // Some base names already repeat the adjacent caption, minus its trailing punctuation.
        const fallback = primaryName ? named === placeholder : generatedFallback
          ? named === placeholder : named === developer;
        const repeatsNearby = !own && primaryName && primaryName === normalize(candidate).replace(/[\s:*]+$/u, '');
        const unnamed = !named && /^(?:text box|text area|select)(?: \d+)?$/u.test(alias ?? '');
        if (candidate && !candidate.includes('[masked]') && (named && fallback || unnamed || repeatsNearby)
          && !(shows && normalize(shows).includes(normalize(candidate)))) caption = candidate;
      }
      if (queryWords.length > 0 && !says(named, alias, placeholder, element.getAttribute('name'), caption)
        && !(neutralQuery && says(shownLabelOf(named || alias || ''), caption))) continue;
      if (withElements) fieldElements.push(element);
      fields.push({
        label: shownLabelOf(named || alias || ''),
        ...(caption ? { caption } : {}),
        ...(alias !== null ? { alias } : {}),
        ...bounds,
        name: element.getAttribute('name'),
        ...(segmented ? { segmented: true, segment: true } : {}),
        ...(accessibleSlider ? { accessibleSlider: true } : {}),
        type,
        role: element.getAttribute('role'),
        group: groupOf(element),
        ...refinementContext(element, type),
        required: requiredOf(element),
        disabled: element.disabled === true || element.getAttribute('aria-disabled') === 'true',
        invalid: element.getAttribute('aria-invalid') === 'true',
        // A box's value is masked when it is a secret's (one left empty says
        // so), when a bare name labels a credential-shaped value ("Token"
        // holding ghp_…), and where it holds a labelled secret or key material
        // among other words.
        ...(withElements && maskCell ? { maskCodeCell: true } : {}),
        ...(tokenState && sensitiveKind === null && !maskCell ? { tokenField: true, tokens: tokenState.tokens } : {}),
        value: sensitiveKind !== null || maskCell ? (value === '' ? '' : '[masked]')
          : secret.shownSecret(element, named, `${value ?? ''}`) ? '[masked]' : tokenState ? tokenState.tokens.join(', ') : normalize(secret.redactLabelled(`${value ?? ''}`)),
        ...(sensitiveKind !== null ? { sensitiveKind } : {}),
        ...(placeholder && placeholder.length <= 60 && !placeholder.includes(named) && !named.includes(placeholder)
          ? { placeholder } : {}),
        ...(picker && normalize(value) === '' && shows ? { shows } : {}),
        ...(choice ? (() => {
          if (native || element.hasAttribute('aria-checked')) {
            return { checked: native ? element.checked === true : element.getAttribute('aria-checked') === 'true' };
          }
          // An ARIA choice that says its state only by a class token.
          const seen = widget.stateOf(element);
          return { checked: seen?.on === true, ...(seen?.stateFrom ? { stateFrom: seen.stateFrom } : {}) };
        })() : {}),
        ...(element.tagName === 'SELECT' ? {
          options: [...element.options].slice(0, 32).map(option => normalize(option.textContent)),
          multiple: element.multiple === true,
        } : {}),
        ...(mergedComboboxes.has(element) ? { combobox: true,
          ...(mergedComboboxes.get(element) !== null ? { expanded: mergedComboboxes.get(element) === 'true' } : {}),
        } : {}),
        ...(element.getAttribute('aria-expanded') ? {
          combobox: true, expanded: element.getAttribute('aria-expanded') === 'true',
        } : {}),
        ...(type === 'file' && fileName?.dropzone === true ? { dropzone: true } : {}),
        ...(type === 'file' && !shown ? { hidden: true } : {}),
        ...(type === 'file' && element.multiple ? { multiple: true } : {}),
        ...(inList(element) ? { listed: true } : {}),
        // Where a search box stands: in the page's search landmark, in its
        // header, or filtering one table or list (it names what it controls).
        ...(element.closest('[role~="search"], search') ? { searchLandmark: true } : {}),
        ...(element.closest('header, [role~="banner"], nav, [role~="navigation"]') ? { inHeader: true } : {}),
        ...(`${element.getAttribute('aria-controls') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 4)
          .some(id => element.ownerDocument.getElementById(id)?.matches?.('table, [role~="grid"], [role~="treegrid"], [role~="table"], [role~="list"], ul:not([role]), ol:not([role])'))
          ? { filtersData: true } : {}),
        ...fieldForeground(element),
      });
      const field = fields.at(-1);
      if (field.value === '' && sensitiveKind === null && field.role === 'combobox') {
        const choice = __APC_COMPACT_CHOICE__(element);
        if (choice && secret.redactLabelled(choice.selected) === choice.selected && !secret.shownSecret(element, named, choice.selected)) {
          Object.assign(field, choice, { value: choice.selected });
        }
      }
      fieldNodes.set(field, element);
    } catch {
      fieldsCapped = true;
      fields.length = marks[0];
      fieldElements.length = marks[1];
    }
  }
  // A count between its own decrease/increase controls is a field only
  // when this widget has no real input. Existing input/slider paths stay as is.
  for (const stepper of __APC_TEXT_STEPPERS__(document, { elements: true })) {
    const element = stepper.element;
    if (!visible(element) || hiddenFromPeople(element) || !says(stepper.label)) continue;
    if (fields.length >= fieldCap && !priority) { fieldsCapped = true; break; }
    const field = { label: stepper.label, type: 'stepper', value: stepper.value, group: groupOf(element),
      ...(stepper.min !== undefined ? { min: stepper.min } : {}), ...(stepper.max !== undefined ? { max: stepper.max } : {}),
      ...fieldForeground(element) };
    if (withElements) fieldElements.push(element);
    fields.push(field); fieldNodes.set(field, element);
  }
  if (priority && fields.length > fieldCap) {
    fieldsCapped = true;
    fields.splice(0, fields.length, ...selectBudget(fields, fieldCap, 'fields'));
  }
  // LONGFIELD1812: only in the runtime's isolated main world. Keep identity on the
  // node, not an ordinal or a prefix. An action may recover a ref, never mint one.
  if (options.privateFieldRefs === true && window === window.top && !fieldsCapped) {
    const long = fields.filter(field => field.label.length > 128 && !field.segmented
      && !['checkbox', 'radio', 'switch', 'file', 'color', 'stepper'].includes(field.type));
    if (long.length) try {
      const key = Symbol.for('apc.longFieldRefs.v1');
      if (!withElements && !Object.hasOwn(globalThis, key)) Object.defineProperty(globalThis, key, { value: new WeakMap() });
      const refs = globalThis[key];
      const counts = new Map();
      for (const { label } of long) counts.set(label, (counts.get(label) ?? 0) + 1);
      for (const field of long) {
        const node = fieldNodes.get(field);
        if (!node?.isConnected || !refs) continue;
        if (counts.get(field.label) !== 1 || field.disabled || node.matches(':disabled') || node.readOnly) {
          refs.delete(node);
          continue;
        }
        const details = fieldDetailsRead.get(node);
        const signature = JSON.stringify([field.label, details?.named, field.name, node.id, field.group, field.type,
          field.role, field.sensitiveKind, field.context, node.autocomplete]);
        let entry = refs.get(node);
        if (entry?.signature !== signature || entry.form !== node.form || entry.href !== location.href) {
          refs.delete(node);
          if (withElements) continue;
          const bytes = crypto.getRandomValues(new Uint8Array(12));
          const ref = 'f-' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
          entry = { signature, form: node.form, href: location.href, ref };
          refs.set(node, entry);
        }
        field.ref = entry.ref;
        // Distinguish questions with the same displayed start. Never extend a
        // generated name derived from a value, or a masked field's display.
        if (!withElements && !field.sensitiveKind && details?.own === field.label
            && secret.redactLabelled(field.label) === field.label && !secret.shownSecret(node, '', field.label)) {
          field.labelEnd = field.label.slice(128).slice(-64);
        }
      }
    } catch { for (const field of long) delete field.ref; }
  }
  // A choice and the label bound to it are already described as a field.
  // Retain DOM identity through the field budget: equal words elsewhere are
  // independent controls, and a label for an omitted field remains useful.
  // Action readers retain every candidate and its original element index.
  const representedChoices = new Set();
  if (!withElements) for (const field of fields.slice(0, 64)) {
    if (!['checkbox', 'radio', 'switch', 'select'].includes(field.type) || field.listed === true) continue;
    const element = fieldNodes.get(field);
    if (!element) continue;
    representedChoices.add(element);
    for (const label of element.labels ?? []) representedChoices.add(label);
    for (const id of `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)) {
      const label = element.getRootNode()?.getElementById?.(id);
      if (label) representedChoices.add(label);
    }
    if (field.type === 'select') for (const option of [...element.options].slice(0, 32)) representedChoices.add(option);
  }
  const representedChoiceActivation = element => representedChoices.has(element)
    && !(['BUTTON', 'INPUT'].includes(element.tagName) && ['submit', 'image'].includes(`${element.type}`.toLowerCase()) && element.form);
  const activations = [];
  const activationTail = [];
  const omittedLayerNodes = new Set();
  const retainTail = () => {
    if (!priority || activations.length <= activationCap) return false;
    const row = activations.pop(), element = activationNodes.pop();
    if (selectBudget([{ phrase: '' }, row], 1, 'activations')[0] === row) activationTail.push({ row, element });
    return true;
  };
  const menuRows = found => {
    if (menuTies.any !== true) return found;
    const list = [...found];
    const places = new Map();
    list.forEach((element, index) => { const menu = menuTies.menuOf(element); if (menu !== null) places.set(menu, [...(places.get(menu) ?? []), index]); });
    for (const [menu, indexes] of places) {
      if (indexes.length < 2) continue;
      const rightToLeft = getComputedStyle(menu).direction === 'rtl';
      const boxed = indexes.map(index => ({ element: list[index], box: list[index].getBoundingClientRect() })).sort((a, b) => a.box.top - b.box.top);
      const rows = [];
      for (const one of boxed) {
        const row = rows.at(-1);
        const middle = one.box.top + one.box.height / 2;
        if (row && middle < row.bottom) { row.items.push(one); row.bottom = Math.max(row.bottom, one.box.bottom); } else rows.push({ bottom: one.box.bottom, items: [one] });
      }
      const ordered = rows.flatMap(row => row.items.sort((a, b) => (rightToLeft ? b.box.right - a.box.right : a.box.left - b.box.left)));
      indexes.forEach((index, at) => { list[index] = ordered[at].element; });
    }
    return list;
  };
  // A menu's items, a tree's, and a role link that is no <a href> are pressed
  // like buttons (a hover-opened menu's "Music", a site's drawn nav item);
  // an <a href> with such a role is a link, and listed as one.
  for (const element of menuRows(all(
    'button, [role~="button"], input[type="submit"], input[type="button"], input[type="image"], input[type="reset"], '
      + '[role~="menuitem"]:not(a[href]), [role~="menuitemcheckbox"]:not(a[href]), [role~="menuitemradio"]:not(a[href]), '
      + '[role~="treeitem"]:not(a[href]), [role~="link"]:not(a[href]), '
      + 'th[aria-sort], [role~="columnheader"][aria-sort], th[onclick], '
      + 'a:not([href]):is([title], [aria-label], [onclick], [onmousedown], [onpointerdown], [data-handler], [role], [tabindex])',
    Math.max(400, activationCap * 2),
  ))) {
    if (!priority && activations.length >= activationCap) break;
    if (!visible(element) || hiddenFromPeople(element) || representedChoiceActivation(element)) continue;
    // The effective type: a <button> with no type attribute submits its form.
    const type = element.tagName === 'BUTTON' || element.tagName === 'INPUT'
      ? `${element.type || 'submit'}`.toLowerCase() : 'button';
    semanticActivations.add(element);
    let phrase = accessibleName(element, { text: true });
    const stablePrivatePickerName = secret.privatePickerName(element);
    if (stablePrivatePickerName !== null) phrase = stablePrivatePickerName;
    // A control with no words of its own is named as a person would name
    // it from what it shows or what its page calls it (nameFrom says how):
    // listed and pressed by those words, never left out.
    // Only a control whose own words are truly none: words it holds that a
    // person cannot see now (a transparent label fading in) are still its
    // name, never replaced by a guess.
    let nameFrom = null;
    let symbols = '';
    // K27: a name that is symbols alone waits for an icon name; it stays the
    // name when there is none.
    if (phrase && !/[\p{L}\p{N}]/u.test(phrase)
      && phrase === normalize(readControl(element, { looks: false }))) { symbols = phrase; phrase = ''; }
    if (!phrase) {
      const words = normalize(readControl(element, { looks: false }));
      if (words && !/[\p{L}\p{N}]/u.test(words)) symbols = words;
      phrase = symbols ? wordless({ op: 'controlText', value: words }).words : words;
    }
    if (!phrase) {
      const icon = widget.iconName(element);
      if (icon !== null) { phrase = icon.name; nameFrom = icon.from; }
    }
    if (!phrase && symbols) phrase = symbols;
    if (phrase && (secret.mayHoldSecrets?.(element) ?? true) && (secret.explicit(element) || secret.classify(element)?.wholeValue)) { phrase = '[masked]'; nameFrom = null; }
    if (!says(phrase)) continue;
    const state = widgetFacts(element);
    const context = contextOf(element);
    if (withElements) activationElements.push(element);
    activationNodes.push(element);
    activations.push({
      phrase,
      // (After `phrase`: the frameset describe reader composes this push by its exact opening.)
      ...(element.hasAttribute('aria-expanded') || hasRole(element, 'tab') ? { listingRow: listingRow(element) } : {}),
      region: element.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')
        ? 'nav' : element.closest('[role~="dialog"], [role~="alertdialog"], dialog[open]') ? 'dialog'
          : element.closest('main, article, [role~="main"]') ? 'main' : 'page',
      ...ownedRegion(element),
      type,
      disabled: element.disabled === true || element.getAttribute('aria-disabled') === 'true',
      structuralSubmit: (type === 'submit' || type === 'image') && element.form != null,
      disclosure: element.hasAttribute('aria-expanded')
        || /^(?:true|menu|listbox|tree|grid)$/iu.test(element.getAttribute('aria-haspopup') ?? '')
        || /(?:^|\s)menuitem(?:checkbox|radio)?(?:\s|$)/iu.test(element.getAttribute('role') ?? ''),
      // EXPLORE29 fix r1 (30 Oct 2026): the flag's sources as facts of their own (the flag stays as it is): aria-expanded
      // on the element itself, what aria-haspopup names, the explicit role, an <a href> listed here by its role.
      ...(element.hasAttribute('aria-expanded') ? { expands: true } : {}),
      ...(pressButton(element) ? { pressButton: true } : {}),
      ...(selectionState(element) ? { selectionState: true } : {}),
      ...(element.hasAttribute('aria-expanded') && choiceIdentity(element) ? { choiceIdentity: true } : {}),
      ...((element.hasAttribute('aria-expanded') || hasRole(element, 'tab')) && activationAncestor(element, { tab: hasRole(element, 'tab') })
        ? { activationAncestor: true } : {}),
      ...(/^(?:true|menu|listbox|tree|grid)$/iu.test(element.getAttribute('aria-haspopup') ?? '') ? { haspopup: `${element.getAttribute('aria-haspopup')}`.toLowerCase() } : {}),
      ...(explicitRole(element) !== null ? { role: explicitRole(element) } : {}),
      ...(element.tagName === 'A' && element.hasAttribute('href') ? { anchor: true } : {}),
      form: element.form ? (element.form.id || element.form.getAttribute('name') || null) : null,
      fieldset: groupOf(element),
      ...refinementContext(element, type),
      ...(context ? { context } : {}),
      ...(nameFrom !== null ? { nameFrom } : {}),
      ...state,
      // What it opens when it says it opens a list to pick from (a listbox
      // or menu button, a combobox that is a button): fill's picker (not
      // projected into the model).
      ...(/^(?:listbox|menu|true)$/iu.test(element.getAttribute('aria-haspopup') ?? '') || hasRole(element, 'combobox')
        ? { opens: hasRole(element, 'combobox') ? 'listbox' : `${element.getAttribute('aria-haspopup')}`.toLowerCase() } : {}),
      ...foreground(element),
      ...(inList(element) ? { listed: true } : {}),
    });
    retainTail();
  }
  // Text a person reads as clickable though the page gave it no role: a short
  // run of text where a pointer cursor starts (its parent shows none), with
  // no control inside it and inside none (a modal's "Close" <p>, a
  // div-built "View") — or an icon there with no words, named by its tooltip
  // (a row's pencil titled "Edit"). Listed after the page's own controls.
  const CONTROLISH = 'a, th[aria-sort], [role~="columnheader"][aria-sort], button, input, select, textarea, [role~="button"], [role~="link"], [role~="tab"], [role~="menuitem"], [contenteditable]';
  let clickables = 0;
  for (const element of all('p, span, div, li, td, th, label, strong, b, i, em, h1, h2, h3, h4, h5, h6, img', controlLimit > 1 ? 4_000 : 1_500)) {
    if (clickables >= (controlLimit > 1 ? activationCap : 16) || (!priority && activations.length >= activationCap)) break;
    if (semanticActivations.has(element) || representedChoiceActivation(element) || element.closest(CONTROLISH) || element.querySelector(CONTROLISH)) continue;
    const style = element.ownerDocument.defaultView.getComputedStyle(element);
    if (style.cursor !== 'pointer') continue;
    const parent = element.parentElement;
    if (parent && element.ownerDocument.defaultView.getComputedStyle(parent).cursor === 'pointer') continue;
    const phrase = element.tagName === 'IMG' ? __APC_IMAGE_CONTROL_NAME__(element)
      : normalize(readText(element)) || normalize(element.getAttribute('aria-label') ?? element.getAttribute('title')
        ?? element.querySelector('svg title')?.textContent) || __APC_IMAGE_CONTROL_NAME__(element);
    if (!phrase || phrase.length > 40 || !says(phrase) || !visible(element) || hiddenFromPeople(element)) continue;
    const context = contextOf(element);
    clickables += 1;
    if (withElements) activationElements.push(element);
    activationNodes.push(element);
    activations.push({
      phrase,
      region: element.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')
        ? 'nav' : element.closest('[role~="dialog"], [role~="alertdialog"], dialog[open]') ? 'dialog'
          : element.closest('main, article, [role~="main"]') ? 'main' : 'page',
      ...ownedRegion(element),
      type: 'clickable', disabled: false, structuralSubmit: false, form: null, fieldset: null,
      ...refinementContext(element, 'clickable'),
      ...(context ? { context } : {}),
      ...widgetFacts(element),
      ...foreground(element),
      ...(inList(element) ? { listed: true } : {}),
    });
    if (retainTail()) clickables -= 1;
  }
  const links = [];
  // DOCREAD0105: capturing, so the first of a link's two file tests below is one match that also names its kind.
  const FILE_LIKE = /\.(csv|tsv|json|xml|pdf|zip|gz|xlsx?|docx?|pptx?|txt|md|png|jpe?g|gif|svg|webp|mp3|mp4|ics)(?:$|[?#])/iu;
  let pdfLinked = false;
  const anchorScanLimit = queryWords.length > 0 ? 5_000 : 600;
  const anchors = all('a[href]', anchorScanLimit);
  // Every link counted (a page may have more than are listed); past the
  // scan's bound the count is a floor.
  const linksCapped = anchors.length >= anchorScanLimit;
  // A large background page must not consume the scan before the modal,
  // opened menu, or popup that is in front.  Its links are appended for the
  // same ranking pass, bounded by the protocol's explicit 200-link view.
  if (foregroundDialog !== null && linksCapped) {
    const seenAnchors = new Set(anchors);
    for (const element of foregroundDialog.querySelectorAll('a[href]')) {
      if (anchors.length >= anchorScanLimit + 200) break;
      if (!seenAnchors.has(element)) { seenAnchors.add(element); anchors.push(element); }
    }
  }
  // Maps have a separate budget: even a large map cannot consume ordinary links.
  const mapAreas = all('area[href]', 600);
  anchors.push(...mapAreas);
  // A link with no words a person sees (a gallery's picture, a social icon)
  // is named as a control with none is (src/pure/wordless-name.mjs, link):
  // by its words held out of sight, else by its file, its icon… (nameFrom
  // says how) — never beside a link to the same address that says it in
  // words in the same item (a card's thumbnail and its title). Bounded: the
  // first 120 such links are named; the rest stay unlisted, as before.
  const bareOf = href => {
    try { const url = new URL(href); url.hash = ''; return url.href; } catch { return href; }
  };
  // A link to the same address in the same small item that says words: up to
  // four holders up, while a holder holds at most eight links (past that it
  // is a list, not one item).
  const namedTwin = (element, bare) => {
    for (let at = element.parentElement, depth = 0; at && depth < 4; at = at.parentElement, depth += 1) {
      if (at === document.body || at === document.documentElement) break;
      const near = at.querySelectorAll('a[href]');
      if (near.length > 8) break;
      for (const other of near) {
        if (other === element || bareOf(`${other.href ?? ''}`) !== bare) continue;
        if (accessibleName(other, { text: true })) return true;
      }
    }
    return false;
  };
  let wordlessLinks = 0;
  for (const element of anchors) {
    if (!visible(element) || hiddenFromPeople(element)) continue;
    const href = `${element.href ?? ''}`;
    // CONTACTLINK0106: a link is listed whatever kind of destination it has (a web page, a mail address, a phone number,
    // an app): only an address that is no destination, a script or inline data, is left out. A destination that is not a
    // web page is itself what a reader may be asking for, so a query finds such a link by it too (the last line below).
    const web = /^https?:/iu.test(href);
    if (element.tagName !== 'AREA' && !web && !/^(?!(?:javascript|vbscript|data|blob|about):)[a-z][a-z0-9+.-]*:/iu.test(href)) continue;
    let phrase = accessibleName(element, { text: true });
    let nameFrom = null;
    // Named by what it holds out of sight, or by its file or icon: no words
    // a person sees on it.
    let unworded = false;
    const bare = bareOf(href);
    if (!phrase && wordlessLinks < 120) {
      wordlessLinks += 1;
      const hidden = normalize(readControl(element, { looks: false }));
      const named = wordless({ op: 'link', words: '', hidden, twinNamed: namedTwin(element, bare),
        icon: hidden ? null : widget.iconName(element) });
      if (named.keep === true) { phrase = named.name; nameFrom = named.from ?? null; unworded = true; }
    }
    // (TABLESECRET01431 round 2: a link held in a private place, a secret's cell among them, is listed by no words of it.)
    if (phrase && element.tagName !== 'AREA' && (secret.mayHoldSecrets?.(element) ?? true) && heldPrivate(element)) { phrase = '[masked]'; nameFrom = null; unworded = false; }
    if (!phrase || !says(phrase, web || element.tagName === 'AREA' ? null : href)) continue;
    const region = element.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')
      ? 'nav' : element.closest('[role~="dialog"], [role~="alertdialog"], dialog[open]') ? 'dialog'
        : element.closest('main, article, [role~="main"]') ? 'main' : 'page';
    const download = element.hasAttribute('download');
    // DOCREAD0105: the file test made as a match (the same regex work as the test it replaces); a PDF's address sets the
    // page's one pdfLinked fact, and any other link pays nothing more.
    const fileMatch = FILE_LIKE.exec(bare);
    links.push({ phrase, ...(element.tagName === 'AREA' ? { imageMap: true } : {}), href: element.tagName === 'AREA'
      ? secret.redact(imageMap.imageOf(element), { text: secret.redact(element, { text: imageMap.safeHref(element), context: true }), context: true }) : bare, download, ...refinementContext(element, 'link'), fileLike: fileMatch !== null && (fileMatch[1].toLowerCase() !== 'pdf' || (pdfLinked = true)), region, element, pageOrder: links.length,
      disclosure: element.hasAttribute('aria-expanded')
        || /^(?:true|menu|listbox|tree|grid)$/iu.test(element.getAttribute('aria-haspopup') ?? '')
        || /(?:^|\s)menuitem(?:checkbox|radio)?(?:\s|$)/iu.test(element.getAttribute('role') ?? ''),
      // EXPLORE29 fix r1: the flag's sources on a link too.
      ...(element.hasAttribute('aria-expanded') ? { expands: true } : {}),
      ...(/^(?:true|menu|listbox|tree|grid)$/iu.test(element.getAttribute('aria-haspopup') ?? '') ? { haspopup: `${element.getAttribute('aria-haspopup')}`.toLowerCase() } : {}),
      ...foreground(element),
      ...(inList(element) ? { listed: true } : {}),
      ...selectedFacts(element),
      ...(nameFrom !== null ? { nameFrom } : {}), ...(unworded ? { unworded: true } : {}),
      // What an action just opened is the reader's immediate context, then
      // downloadable artifacts, then the page's main content and chrome; a
      // link with no words a person sees half a step after the links of its
      // tier that say words, and never a download by its address alone (a
      // gallery's picture of its full-size file): src/pure/wordless-name.mjs,
      // linkRank.
      rank: wordless({ op: 'linkRank', foreground: foreground(element).foreground === true, download, fileLike: FILE_LIKE.test(bare),
        region, unworded }).rank ?? 4 });
  }
  const seenLinks = new Set();
  // A link said twice (the same address and words) is listed once; an
  // action's look keeps every one: two links that say "Remove" on one page
  // may be two different acts (their scripts'), and the answer must ask.
  // Every distinct link is counted; one the list holds is left to extract,
  // and never hides an identical link elsewhere (a footer's "Contact").
  const shownKeys = new Set();
  // Those of them that say words (a gallery's pictures named by their files
  // are counted apart: wordlessTotal).
  const wordedLinks = new Set();
  const eligibleLinks = links.sort((a, b) => a.rank - b.rank)
    .filter(link => {
      const key = `${link.href} ${link.phrase}`;
      seenLinks.add(key);
      if (link.unworded !== true) wordedLinks.add(key);
      if (link.listed === true) return false;
      const again = shownKeys.has(key);
      shownKeys.add(key);
      return withElements || !again;
    });
  const selectedLinks = new Set(selectBudget(eligibleLinks.filter((link, index) => index < linkLimit || link.foreground !== true), linkLimit, 'links'));
  const kept = eligibleLinks.filter((link, index) => (!priority || linkLimit !== 8 ? index < linkLimit : selectedLinks.has(link)) || link.foreground === true);
  const linkElements = kept.map(link => link.element);
  const rankedLinks = kept.map(({ rank, pageOrder, element, listed, ...link }) => link);
  // How many links the page offers a person, listed or not (distinct).
  const linksTotal = seenLinks.size;
  // Pictures a person could point at, by what they show (their alt text).
  const images = [];
  for (const element of all('img[alt], [role~="img"][aria-label]', 200)) {
    if (images.length >= 24) break;
    const phrase = normalize(element.getAttribute('alt') ?? element.getAttribute('aria-label') ?? '');
    if (!phrase || !visible(element) || hiddenFromPeople(element)) continue;
    if (withElements) imageElements.push(element);
    images.push({ phrase, ...foreground(element) });
  }
  // POSITION (0.10.5 row 5): the surfaces a person points into (a canvas, an outermost svg, an application region with
  // no named control inside), each by its name ("<kind> <n>" when it has none) and its box on whole CSS pixels, as
  // image pictures it (src/browser-page-surfaces.mjs). Said only when the page has one: no surface, no key.
  // (`element` is named for the frameset display hook, browser-page-surface-actions: getFramesetDescribeReader.) Additive: a
  // page whose surfaces cannot be read is described as before, with no surfaces key.
  let surfaced = [];
  try { surfaced = __APC_PAGE_SURFACES__(all); } catch (error) { surfaced = []; }
  const surfaces = surfaced.map(({ node: element, name: phrase, kind, box }) => ({ name: phrase, kind,
    width: Math.ceil(box.width), height: Math.ceil(box.height) }));
  // PRESS27-E: words a person points at to open a menu, though the page gave
  // them no role, address or pointer cursor (a header's "Products" whose
  // holder's :hover fades its panel in): a navigation item whose own words
  // stand beside a sub-list of links or controls laid out but not shown.
  // Hover's candidates only — never listed as a control, never pressed.
  const openers = [];
  const openerPanelUnshown = __APC_OPENER_PANEL_UNSHOWN__;
  // COMPILEMENU28 (fix 1): one private rule for a menu's words, its opener's
  // and its items' alike — heldPrivate, asked of the element and of each
  // element that lends it its name (aria-labelledby); and the masked reader
  // describe reads words with (safeStaticText: a private part within them,
  // or a labelled secret in their words): either masks them whole.
  const lendersOf = element => `${element.getAttribute?.('aria-labelledby') ?? ''}`.split(/\s+/u).filter(Boolean).slice(0, 8)
    .map(id => element.getRootNode?.()?.getElementById?.(id) ?? document.getElementById(id)).filter(Boolean);
  const menuPrivate = element => [element, ...lendersOf(element)]
    .some(node => heldPrivate(node) || safeStaticText(node) !== `${node.textContent ?? ''}`);
  // COMPILEMENU28: what the closed panel holds — its links', buttons' and
  // menu items' names in order, each `[masked]` by the rule above or its
  // name with a labelled secret masked in it; an item marked hidden from
  // people, or set apart from the panel (hidden, display none on it or
  // between it and the panel), is not one. Deduped (each masked item is
  // its own: counted, never merged), no addresses or values;
  // bounded: 12 names a panel of 80 characters, 60 elements looked at. An
  // action's look keeps each name's element (hover asks, once open, which
  // of them are shown).
  const openerItemElements = [];
  const openerItems = panel => {
    const items = [];
    const elements = [];
    let looked = 0;
    let capped = false;
    for (const item of panel.querySelectorAll('a[href], button, [role~="menuitem"], [role~="link"], [role~="button"]')) {
      if ((looked += 1) > 60) { capped = items.length > 0; break; }
      if (hiddenFromPeople(item)) continue;
      let apart = false;
      for (let at = item; at && at !== panel && !apart; at = at.parentElement) {
        apart = at.hidden === true || at.getAttribute('aria-hidden') === 'true'
          || at.ownerDocument.defaultView.getComputedStyle(at).display === 'none';
      }
      if (apart) continue;
      const name = menuPrivate(item) ? '[masked]' : normalize(secret.redactLabelled(accessibleName(item, { text: true })));
      const said = name.length > 80 ? `${name.slice(0, 79)}…` : name;
      if (!said || (said !== '[masked]' && items.includes(said))) continue;
      if (items.length >= 12) { capped = true; break; }
      items.push(said);
      elements.push(item);
    }
    return { items, capped, elements };
  };
  for (const holder of all('nav li, header li, [role~="navigation"] li, [role~="menubar"] > *, [role~="menuitem"]', 400)) {
    if (openers.length >= 24) break;
    const children = [...holder.children];
    const panel = (__APC_OPENER_PANEL_OF__)(holder);
    if (!panel || !openerPanelUnshown(panel)) continue;
    const words = children.find(child => child !== panel && !child.matches(CONTROLISH) && !child.querySelector(CONTROLISH)
      && normalize(readText(child)));
    if (!words || !visible(words) || hiddenFromPeople(words)) continue;
    const phrase = normalize(readText(words));
    if (!phrase || phrase.length > 40 || !says(phrase)) continue;
    // The words describe may say (`said`, when they differ): `[masked]` by
    // the one private rule. Hover still finds the opener by its own words.
    const said = menuPrivate(words) ? '[masked]' : normalize(secret.redactLabelled(phrase));
    const { items, capped, elements } = openerItems(panel);
    if (withElements) { openerElements.push(words); openerItemElements.push(elements); }
    openers.push({ phrase, ...(said !== phrase ? { said } : {}), region: 'nav', type: 'clickable', ...foreground(words),
      ...(items.length > 0 ? { items, ...(capped ? { itemsCapped: true } : {}) } : {}) });
  }
  // What a person can pick up and move: marked draggable, or showing a grab
  // or move cursor where it starts (a card on a board, an item that sorts,
  // a box to drop somewhere) — by its words. Said only when there are any.
  const draggables = [];
  const grabby = cursor => cursor === 'move' || cursor === 'grab' || cursor === '-webkit-grab';
  for (const element of all('[draggable="true"], [aria-roledescription], li, div, span, article, img, td, tr, section', 1_200)) {
    if (draggables.length >= 16) break;
    const marked = element.getAttribute('draggable') === 'true'
      || /drag/iu.test(element.getAttribute('aria-roledescription') ?? '');
    if (!marked) {
      if (!grabby(element.ownerDocument.defaultView.getComputedStyle(element).cursor)) continue;
      const parent = element.parentElement;
      if (parent && grabby(element.ownerDocument.defaultView.getComputedStyle(parent).cursor)) continue;
    }
    if (!visible(element) || hiddenFromPeople(element)) continue;
    const phrase = normalize(readText(element)) || normalize(element.getAttribute('aria-label') ?? element.getAttribute('title')
      ?? element.getAttribute('alt') ?? '');
    if (!phrase || phrase.length > 80 || draggables.some(known => known.phrase === phrase)) continue;
    draggables.push({ phrase });
  }
  const steps = [];
  // EXPLORE29 fix r1 (30 Oct 2026): each tablist's index, in listing order (the same for every tab of one list).
  const tablists = new Map();
  // A kit's tab that has no tab role: a toggle of a tab or a pill naming its
  // panel, or a short control sharing a data-tab name with its panel. Its
  // panel, or null.
  const kitPanel = element => {
    if (hasRole(element, 'tab')) return null;
    const toggle = `${element.getAttribute('data-bs-toggle') ?? element.getAttribute('data-toggle') ?? ''}`;
    if (/^(?:tab|pill)$/u.test(toggle)) {
      const target = `${element.getAttribute('data-bs-target') ?? element.getAttribute('data-target') ?? element.getAttribute('href') ?? ''}`;
      return /^#[\w:.-]+$/u.test(target) ? element.ownerDocument.getElementById(target.slice(1)) : null;
    }
    if (!element.hasAttribute('data-tab') || !element.matches('a, button, li, span, label, [role~="tab"], [tabindex]')
      || normalize(element.textContent).length > 60 || element.querySelector('p, div, section, table, ul, ol, form')) return null;
    const name = element.getAttribute('data-tab');
    return [...element.ownerDocument.querySelectorAll('[data-tab]')].slice(0, 400).find(other => other !== element
      && other.getAttribute('data-tab') === name && !other.contains(element) && !element.contains(other)) ?? null;
  };
  for (const element of all('[role~="tab"], [aria-current]:not([aria-current="false"]), nav button, [data-tab], '
    + '[data-bs-toggle="tab"], [data-toggle="tab"], [data-bs-toggle="pill"], [data-toggle="pill"]', 200)) {
    if (steps.length >= 16 || !visible(element)) continue;
    const current = element.getAttribute('aria-current');
    const panel = kitPanel(element);
    if (!current && !hasRole(element, 'tab') && panel === null) continue;
    if (withElements) stepElements.push(element);
    // EXPLORE29 fix r1: an ARIA tab (or a kit's tab with its panel) says so; its tablist, when it stands in one.
    const isTab = hasRole(element, 'tab') || panel !== null;
    if (isTab) listingTabs.add(element);
    const tablist = isTab ? element.closest('[role~="tablist"]') : null;
    if (tablist !== null && !tablists.has(tablist)) tablists.set(tablist, tablists.size);
    const ariaCurrent = (current !== null && current !== 'false') || element.getAttribute('aria-selected') === 'true';
    const seenState = ariaCurrent || element.hasAttribute('aria-selected') ? null : widget.stateOf(element);
    const byLook = seenState?.on === true && ['class', 'style'].includes(seenState.stateFrom);
    steps.push({
      phrase: accessibleName(element, { text: true }),
      // (After `phrase`: the frameset describe reader composes this push by its exact opening.)
      ...(isTab ? { listingRow: listingRow(element) } : {}),
      ...(isTab && activationAncestor(element, { tab: true }) ? { activationAncestor: true } : {}),
      current: ariaCurrent || byLook || (!seenState?.stateFrom && panel !== null && visible(panel)),
      ...(ariaCurrent ? { stateFrom: 'aria' } : byLook ? { stateFrom: seenState.stateFrom }
        : panel !== null && visible(panel) ? { stateFrom: 'panel' } : {}),
      disabled: element.disabled === true || element.getAttribute('aria-disabled') === 'true',
      // A tab that is no button too (a <div role="tab">, a kit's <a data-tab>)
      // is pressed as a step.
      ...((hasRole(element, 'tab') || panel !== null) && !element.matches(
        'button, [role~="button"], input[type="submit"], input[type="button"], input[type="image"], input[type="reset"]',
      ) ? { tabOnly: true } : {}),
      ...(isTab ? { tab: true } : {}),
      ...(tablist !== null ? { tablist: tablists.get(tablist) } : {}),
      ...foreground(element),
    });
  }
  const dialogs = [];
  const dialogNodes = [];
  // A layer that asks permission to LOAD content — an embed's consent
  // placeholder ("want to see this content?", "we ask for your permission
  // before anything is loaded", "to view this content, choose Accept") — is
  // a consent, never a check: marked (loadConsent), so the name of what it
  // would load (a captcha service, a video host) is not read as a wall in
  // front of the page. Generic sentences only; APC never presses its Accept.
  const LOAD_CONSENT = new RegExp([
    '\\b(?:want|like) to (?:see|view|watch|load) this content\\b',
    '\\bask(?:s|ing)? for your (?:permission|consent) before (?:any(?:thing| content)?|it|this(?: content)?) (?:is |gets )?load',
    '\\bto (?:view|see|watch|load|show|display) this (?:content|video|map|post|embed|widget)\\b[^.]{0,80}?\\b(?:accept|allow|enable|agree|consent)',
    '\\b(?:we need|requires?|needs?) your (?:consent|permission) to (?:load|show|display|view|play)\\b',
    '\\bcontent (?:is )?(?:blocked|hidden|not (?:loaded|shown|displayed)) (?:until|unless) you (?:accept|consent|allow|agree)',
  ].join('|'), 'iu');
  const asksToLoad = element => LOAD_CONSENT.test(normalize(safeStaticText(element, true)).slice(0, 800));
  // SHADOWDIALOG28 (FC-0203): a dialog's words and buttons through the open
  // shadow roots it holds (a chat whose thread and composer a component draws
  // inside the dialog). innerText and querySelectorAll stop at every shadow
  // root: the dialog's own tree alone said its header's buttons and dropped
  // its thread. Each open root within the dialog (its host the dialog or
  // inside it, through hosts) is read in turn, its shown elements by the same
  // masked reader as the light DOM's, their privacy taken from every ancestor
  // across the hosts (context). Bounded across the look: 6,000 elements
  // visited, 16 roots a dialog, 16,000 characters. A closed root stays unread.
  // A button drawn there under a private holder (itself private, or any
  // element above it across hosts and slots — the check read and find make
  // of a shadow host, heldPrivate) is never named: its words are masked.
  const dialogShadowBudget = { visits: 6_000, chars: 16_000 };
  // (heldPrivate: defined with the menus above, the same check.)
  const dialogShadowOf = element => {
    const found = [];
    const seek = node => {
      if (node.shadowRoot && found.length < 16 && !found.includes(node.shadowRoot)) found.push(node.shadowRoot);
      const walker = document.createTreeWalker(node, 1);
      for (let at = walker.nextNode(); at && dialogShadowBudget.visits > 0 && found.length < 16; at = walker.nextNode()) {
        dialogShadowBudget.visits -= 1;
        if (at.shadowRoot && !found.includes(at.shadowRoot)) found.push(at.shadowRoot);
      }
    };
    seek(element);
    const lines = [];
    const buttons = [];
    const readInto = (container, depth) => {
      for (const child of container.children ?? []) {
        if (dialogShadowBudget.chars <= 0 || depth > 16) return;
        if (['STYLE', 'SCRIPT', 'TEMPLATE', 'LINK', 'META', 'NOSCRIPT', 'SLOT'].includes(`${child.tagName}`.toUpperCase())) continue;
        const style = child.ownerDocument?.defaultView?.getComputedStyle?.(child) ?? null;
        if (style?.display === 'contents') { readInto(child, depth + 1); continue; }
        if (typeof child.checkVisibility === 'function' ? !child.checkVisibility({ visibilityProperty: true }) : style?.display === 'none') continue;
        for (const line of `${secret.redact(child, { rendered: true, context: true })}`.split('\n')) {
          const said = normalize(line);
          if (!said) continue;
          lines.push(said);
          dialogShadowBudget.chars -= said.length;
        }
      }
    };
    for (let index = 0; index < found.length && dialogShadowBudget.chars > 0; index += 1) {
      seek(found[index]);
      readInto(found[index], 0);
      buttons.push(...[...found[index].querySelectorAll('button, [role~="button"]')].filter(button => !heldPrivate(button)));
    }
    return { lines, buttons, roots: found };
  };
  // (The query helper, as the loop below names its own dialog's words `says`.)
  const dialogLineAsked = line => queryWords.length > 0 && says(line);
  const dialogSaid = text => {
    const bound = options?.full === true ? 2_000 : 200;
    if (text.length <= bound) return { says: text, saysCut: false };
    let at = text.lastIndexOf(' ', bound);
    if (at < bound / 2) {
      at = 0;
      try {
        for (const part of new Intl.Segmenter(undefined, { granularity: 'word' }).segment(text.slice(0, bound + 32))) {
          if (part.index > bound) break;
          at = part.index;
        }
      } catch { at = 0; }
      if (at < bound / 2) { const unit = text.charCodeAt(bound - 1); at = unit >= 0xD800 && unit <= 0xDBFF ? bound - 1 : bound; }
    }
    return { says: text.slice(0, at).replace(/[\s·]+$/u, ''), saysCut: true };
  };
  // GHOSTLAYER32 (FC-0282): a dialog a person cannot see — parked past the view's edge, or with no box, no control of its own in
  // view, nothing in motion toward it — is no dialog to say, whatever it is marked (an aria-modal flyout kept shut by a transform
  // blocks nothing). A wall's words (a check, a block, an ad blocker) keep it. The same reading serves the layers describe calls
  // blocking (src/browser-page-overlays.mjs), so the listing and what blocks the page agree.
  const dialogGone = element => (__APC_DIALOG_GONE__)(element, { keep: () => (__APC_WALL_READING__)([
    element.getAttribute('aria-label'), safeStaticText(element, true),
    ...[...element.querySelectorAll('iframe[title], iframe[src], frame[title], frame[src]')].slice(0, 8)
      .map(frame => `${frame.getAttribute('title') ?? ''} ${`${frame.getAttribute('src') ?? ''}`.split('?')[0]}`)].join(' ').slice(0, 4_000)) }).gone;
  const DIALOG_MARKS = '[role~="dialog"], [role~="alertdialog"], dialog[open]';
  const goneDialogs = [];
  for (const element of all(
    '[role~="dialog"], [role~="alertdialog"], dialog[open], [class*="cookie" i], [class*="consent" i], [id*="onetrust" i], [class*="gdpr" i]',
    100,
  )) {
    if (!visible(element)) continue;
    if (goneDialogs.some(gone => gone !== element && gone.contains(element))) continue;
    if (element.matches(DIALOG_MARKS) && dialogGone(element)) { goneDialogs.push(element); continue; }
    // A dialog inside one already said is part of it (a consent tool's
    // wrapper, its banner, its panel): said once, by the best name among them.
    const holder = dialogNodes.findIndex(node => node.contains(element));
    if (holder < 0 && dialogs.length >= 4) continue;
    // A cookie or consent banner never says its words: its open roots are left unread.
    const roleDialog = element.matches('[role~="dialog"], [role~="alertdialog"], dialog[open]');
    const bannerLike = element.matches('[class*="cookie" i], [class*="consent" i], [id*="onetrust" i], [class*="gdpr" i]');
    const shadow = roleDialog && !bannerLike ? dialogShadowOf(element) : { lines: [], buttons: [], roots: [] };
    // Named by what names it, else by the title a person reads at its top:
    // its heading, its title element, or its first line when that reads as
    // a title (short, no sentence) — never a button's words.
    const titled = element.querySelector('h1, h2, h3, h4, h5, h6, [role~="heading"], [class*="title" i], [id*="title" i]');
    const lightText = safeStaticText(element, true);
    const firstLine = normalize(lightText.split('\n').find(line => line.trim()) ?? shadow.lines[0] ?? '');
    const buttonWords = new Set([...element.querySelectorAll('button, [role~="button"], a[href]'),
      ...shadow.roots.flatMap(root => [...root.querySelectorAll('a[href]')]), ...shadow.buttons].map(button => normalize(readText(button))));
    // (Every name said as every read is: a labelled secret — "Password: …" — masked.)
    const named = secret.redactLabelled(byIds(element, 'aria-labelledby') || element.getAttribute('aria-label')
      || (titled && visible(titled) ? labelish(normalize(safeStaticText(titled, true))) : ''));
    const shownContext = secret.redactLabelled(titled && visible(titled) ? labelish(normalize(safeStaticText(titled, true))) : '');
    const shownButtons = [...element.querySelectorAll('button, [role~="button"]'), ...shadow.buttons].filter(visible).slice(0, 8);
    // A dialog's shell that shows nothing a person sees — no name, no words,
    // no button (a consent tool's wrapper left behind after its banner
    // closed) — is no dialog to say; its id is never its name.
    const shownOther = [...element.querySelectorAll('a[href], [role~="link"], img[alt], [aria-label]')].some(visible);
    if (holder < 0 && !named && !firstLine && shownButtons.length === 0 && !shownOther) continue;
    const rawLabel = named || (firstLine && !buttonWords.has(firstLine) ? labelish(firstLine) : '') || element.getAttribute('id');
    const label = rawLabel ? secret.redactLabelled(rawLabel) : rawLabel;
    // What a dialog in front says (a confirmation, its summary), beyond its
    // title and its buttons — never a cookie or consent banner's words.
    const banner = bannerLike;
    const lines = banner || !roleDialog ? []
      : [...lightText.split('\n'), ...shadow.lines].map(line => normalize(line))
        .filter(line => line && line !== normalize(label) && !buttonWords.has(line));
    // Asked by words (describe {query}): the dialog's lines that say them,
    // wherever in it they stand (a reply sent a moment ago is its thread's
    // last line), said in place of its first lines — a match, as a control
    // that says them is. Matched on the masked words only.
    const asked = lines.filter(dialogLineAsked);
    const { says, saysCut } = dialogSaid((asked.length > 0 ? asked : lines).join(' · '));
    // How well it is named: by what names it (2), by its first line (1), by its id (0).
    const nameRank = named ? 2 : rawLabel === element.getAttribute('id') ? 0 : 1;
    if (holder >= 0) {
      const outer = dialogs[holder];
      if (label && nameRank > outer.nameRank) { outer.label = label; outer.nameRank = nameRank; }
      if (!outer.context && shownContext && shownContext !== outer.label) outer.context = shownContext;
      const said = () => { outer.says = says; if (saysCut) outer.saysCut = true; else delete outer.saysCut; };
      if (asked.length > 0 && !outer.asked && !outer.banner) { said(); outer.asked = asked.length; }
      else if (!outer.says && says && !outer.banner) said();
      outer.banner = outer.banner || banner;
      if (!outer.loadConsent && asksToLoad(element)) outer.loadConsent = true;
      if (outer.banner) { delete outer.says; delete outer.saysCut; delete outer.asked; }
      continue;
    }
    dialogs.push({
      nameRank, banner,
      label,
      buttons: shownButtons.map(button => accessibleName(button, { text: true })),
      ...(shownContext && shownContext !== label ? { context: shownContext } : {}),
      ...(says ? { says, ...(saysCut ? { saysCut: true } : {}) } : {}),
      ...(asked.length > 0 ? { asked: asked.length } : {}),
      ...(asksToLoad(element) ? { loadConsent: true } : {}),
    });
    dialogNodes.push(element);
  }
  // The layer over the middle of the view, when the page gave it no dialog
  // role: listed as the dialog a person sees.
  // Once, whatever found it first; a cookie or consent banner never says its words.
  if (centerOverlay !== null && dialogs.length < 4 && !centerOverlay.closest(DIALOGS)
    && !dialogNodes.some(node => node === centerOverlay || node.contains(centerOverlay) || centerOverlay.contains(node))) {
    const bannerLike = centerOverlay.matches('[class*="cookie" i], [class*="consent" i], [id*="onetrust" i], [class*="gdpr" i]')
      || centerOverlay.querySelector('[class*="cookie" i], [class*="consent" i], [id*="onetrust" i], [class*="gdpr" i]') !== null;
    const heading = centerOverlay.querySelector('h1, h2, h3, h4, h5, h6, [role~="heading"]');
    const label = secret.redactLabelled(normalize(heading ? safeStaticText(heading, true) : '') || centerOverlay.getAttribute('aria-label')
      || centerOverlay.getAttribute('id') || 'overlay');
    const buttons = activations.filter((activation, index) => activationNodes[index] && centerOverlay.contains(activationNodes[index]))
      .slice(0, 8).map(activation => activation.phrase);
    const says = bannerLike ? '' : safeStaticText(centerOverlay, true).split('\n').map(line => normalize(line))
      .filter(line => line && line !== normalize(label) && !buttons.includes(line)).join(' · ').slice(0, 200);
    dialogs.push({ label, buttons, ...(says ? { says } : {}), ...(asksToLoad(centerOverlay) ? { loadConsent: true } : {}) });
  }
  const alerts = [];
  // Urgency is structural: an alert or an assertive region interrupts (how
  // errors are announced); a polite region waits its turn (how a result or a
  // status is). Both are reported; only the urgent ones are counted apart.
  let urgentAlerts = 0;
  for (const element of all('[role~="alert"], [aria-live]', 100)) {
    if (alerts.length >= 8 || !visible(element)) continue;
    const text = normalize(safeStaticText(element));
    if (!text) continue;
    alerts.push(text);
    if (hasRole(element, 'alert') || element.getAttribute('aria-live') === 'assertive') urgentAlerts += 1;
  }
  // A short label set beside a heading on its line ("Latest", "Pre-release", a count) is part of the heading's line, as
  // read gives it (C3L 0.10.4). Decided by structure, never by its words: a badge — an element that draws its own box
  // (a border all round, or a background unlike the colour behind it), itself or through the one element it holds —
  // shown next to the heading, or next to the wrapper that holds only it, on the heading's line, of a few short words,
  // with no control, link, heading, list or picture in it. Wordless or aria-hidden parts between (an icon) are passed
  // over; plain words beside a heading (a row's other cells, a sentence) end the run. A heading clipped to a pixel (a
  // card's screen-reader title) takes the labels beside its shown twin in its holder: the first shown element there
  // that says exactly its words.
  const LABEL_PARTS = 'a[href], button, input, select, textarea, summary, [role~="button"], [role~="link"], h1, h2, h3, h4, h5, h6, '
    + '[role~="heading"], ul, ol, table, img, picture, video';
  // (Round 2: a box is one a person can see. A background counts only when it differs from the colour painted behind it
  // — the nearest holder's painted background, else the page's white — and rounded corners paint nothing by themselves.)
  const UNPAINTED = /^(?:transparent|rgba\(0, 0, 0, 0\))$/u;
  const paintedBehind = element => {
    for (let at = element.parentElement ?? element.getRootNode?.()?.host ?? null, hops = 0; at && hops < 64;
      at = at.parentElement ?? at.getRootNode?.()?.host ?? null, hops += 1) {
      const color = getComputedStyle(at).backgroundColor;
      if (!UNPAINTED.test(color)) return color;
    }
    return 'rgb(255, 255, 255)';
  };
  const drawsBox = element => {
    for (let at = element, depth = 0; at && depth < 3; at = at.children.length === 1 ? at.children[0] : null, depth += 1) {
      const style = getComputedStyle(at);
      const px = value => Number.parseFloat(value) || 0;
      if (['Top', 'Right', 'Bottom', 'Left'].every(side => px(style[`border${side}Width`]) > 0 && style[`border${side}Style`] !== 'none')
        || (!UNPAINTED.test(style.backgroundColor) && style.backgroundColor !== paintedBehind(at))) return true;
    }
    return false;
  };
  // (null ends the run; '' is a part passed over: not shown, no box, no words.)
  const labelBeside = (box, element, own) => {
    if (!visible(element)) return '';
    const near = element.getBoundingClientRect();
    if (!(near.width > 0 && near.height > 0)) return '';
    // On the heading's line: the two boxes share most of a band and stand side by side.
    if (Math.min(box.bottom, near.bottom) - Math.max(box.top, near.top) <= Math.min(box.height, near.height) / 2
      || !(near.left >= box.right - 1 || near.right <= box.left + 1)) return null;
    if (element.matches(LABEL_PARTS) || element.querySelector(LABEL_PARTS) !== null || normalize(element.textContent).length > 64) return null;
    const words = normalize(secret.redact(element, { rendered: true, context: true }));
    if (!words || element.getAttribute('aria-hidden') === 'true') return '';
    return words === own || words.length > 24 || words.split(' ').length > 3 || !drawsBox(element) ? null : words;
  };
  const headingLine = heading => {
    const text = normalize(safeStaticText(heading));
    const own = normalize(heading.textContent);
    if (!text || !own) return text;
    let anchor = heading;
    const clipped = heading.getBoundingClientRect();
    if (clipped.width <= 1 || clipped.height <= 1) {
      if (!heading.parentElement) return text;
      anchor = null;
      const walker = document.createTreeWalker(heading.parentElement, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(), visits = 0; node && visits < 2_000 && anchor === null; node = walker.nextNode(), visits += 1) {
        const holder = node.parentElement;
        if (holder && !heading.contains(holder) && normalize(node.data) === own && holder.getBoundingClientRect().width > 1 && visible(holder)) anchor = holder;
      }
      if (anchor === null) return text;
    }
    for (let hops = 0; hops < 3 && anchor.parentElement && anchor.parentElement !== document.body; hops += 1) {
      if ([...anchor.parentElement.children].some(child => child !== anchor && visible(child))) break;
      anchor = anchor.parentElement;
    }
    const box = anchor.getBoundingClientRect();
    const side = step => {
      const found = [];
      for (let at = anchor[step], passed = 0; at && found.length < 2 && passed < 3; at = at[step]) {
        const words = labelBeside(box, at, own);
        if (words === null) break;
        if (words === '') passed += 1; else found.push(words);
      }
      return found;
    };
    const labels = [...side('previousElementSibling').reverse(), text, ...side('nextElementSibling')];
    return labels.length > 1 ? labels.join(' ') : text;
  };
  const headings = [];
  for (const element of all('h1, h2, h3, [role~="heading"]', controlLimit > 1 ? 400 : 100)) {
    if (headings.length >= (controlLimit > 1 ? 200 : 12) || !visible(element)) continue;
    const text = headingLine(element);
    if (text && says(text) && !inList(element)) headings.push(text);
  }
  const invalidFieldIds = [];
  for (const element of all('[aria-invalid="true"]', 64)) {
    if (invalidFieldIds.length >= 16) break;
    if (element.id) invalidFieldIds.push(element.id);
  }
  // READING FIVE (0.10.4): the headings that label a table group (a log's day over each day's table) are listed under
  // headings, as extract attaches them to the group's records, wherever they stand (in the page's list too). A group: two
  // or more shown tables of one class, each with its own label of one shape (tag and class), all different — a label the
  // nearest element with words before the table, or before a wrapper that holds nothing else with words; short (80
  // characters, 12 words), with no control, link, list, table or picture in it, outside the page's navigation. They
  // follow the last heading before the group's first table; one already listed is not listed again. A heading that
  // labels no table, or one table alone, is as before.
  {
    const PARTS = 'a[href], button, input, select, textarea, ul, ol, dl, table, img, picture, svg, [role~="button"], [role~="link"]';
    const NAVISH = 'nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"], [role~="complementary"]';
    const groups = new Map();
    const ofClass = new Map();
    for (const table of all('table', 200)) {
      if (!visible(table) || table.parentElement?.closest('table') || table.closest(NAVISH)) continue;
      const kind = [...table.classList].sort().join('.');
      ofClass.set(kind, (ofClass.get(kind) ?? 0) + 1);
      let unit = table;
      let label = null;
      for (let depth = 0; depth < 6 && label === null && unit; depth += 1) {
        for (let at = unit.previousElementSibling; at && label === null; at = at.previousElementSibling) if (normalize(at.textContent)) label = at;
        const parent = unit.parentElement;
        if (label !== null || !parent || parent === document.body || [...parent.children].some(child => child !== unit && normalize(child.textContent))) break;
        unit = parent;
      }
      const text = label && visible(label) && !label.matches(PARTS) && !label.querySelector(PARTS) && !label.closest(NAVISH)
        ? normalize(safeStaticText(label)) : '';
      if (!text || text.length > 80 || text.split(' ').length > 12) continue;
      const key = `${[...table.classList].sort().join('.')}|${label.localName}.${[...label.classList].sort().join('.')}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push({ table, text });
    }
    const cap = controlLimit > 1 ? 200 : 12;
    const marks = all('h1, h2, h3, [role~="heading"]', controlLimit > 1 ? 400 : 100);
    for (const [key, group] of groups.entries()) {
      const texts = group.map(entry => entry.text);
      if (group.length < 2 || group.length < (ofClass.get(key.split('|')[0]) ?? 0) || new Set(texts).size < texts.length) continue;
      for (const entry of [...group].reverse()) {
        if (!says(entry.text) || headings.includes(entry.text)) continue;
        const before = marks.filter(element => element.compareDocumentPosition(entry.table) & Node.DOCUMENT_POSITION_FOLLOWING)
          .map(element => headings.indexOf(normalize(safeStaticText(element)))).filter(at => at >= 0);
        headings.splice(before.length > 0 ? Math.max(...before) + 1 : 0, 0, entry.text);
      }
    }
    headings.splice(cap);
  }
  const facts = {
    url: location.href, title: document.title, fields, ...(fieldsCapped ? { fieldsCapped: true } : {}), activations, links: rankedLinks, headings, steps, images,
    ...(surfaces.length > 0 ? { surfaces } : {}),
    draggables, dialogs, alerts, urgentAlerts, invalidFieldIds, linksTotal, ...(linksCapped ? { linksCapped: true } : {}), ...(pdfLinked ? { pdfLinked: true } : {}),
    ...(openers.length > 0 ? { openers } : {}),
    ...(seenLinks.size > wordedLinks.size ? { wordlessTotal: seenLinks.size - wordedLinks.size } : {}),
    busy: document.readyState === 'loading' || document.querySelector('[aria-busy="true"]') !== null,
    // Rendered content (headings, paragraphs, list items, cells, images): a
    // page with some is no unrendered shell, however few controls it has —
    // content a person sees, with words in it (or a picture), never a hidden
    // or empty skeleton. Counted to a bound.
    content: (() => {
      let seen = 0;
      const found = document.querySelectorAll('h1, h2, h3, h4, h5, h6, p, li, td, img, figure, article');
      for (let index = 0; index < found.length && index < 400 && seen < 50; index += 1) {
        const element = found[index];
        if (!visible(element) || hiddenFromPeople(element)) continue;
        if (element.tagName === 'IMG' ? (element.naturalWidth > 1 || element.width > 1) : `${element.textContent ?? ''}`.trim().length > 0) seen += 1;
      }
      return seen;
    })(),
    linkLimit, ...(compactLinks ? { compactLinks: true } : {}),
  };
  try { if (freshness && !fieldsCapped && freshness.codes.length === 1) {
    facts._freshness = { document: freshness.document, control: `${freshness.codes[0].id}`,
      fieldIndex: freshness.codes[0].fieldIndex,
      facts: { complete: true, ambiguous: freshness.ambiguous, codeFieldCount: freshness.codes.length,
        passwordFieldCount: freshness.passwords, signInForm: false, cardContext: freshness.card } };
    (__APC_FRESHNESS_EVIDENCE__)('retain', {prompt: fieldNodes.get(fields[freshness.codes[0].fieldIndex]), observation: facts._freshness});
  } } catch { /* optional metadata cannot fail the reader */ }
  // GRID23 (FC-0104): a labelled grid's cells and the items standing in them (src/browser-page-grid-reader.mjs). Read only where
  // the answer is used (cost round, step 2): when the caller asks (`grids`: describe's own reads), by the engine's isolated
  // reader of the main document (looks, or an attested lane: gridReader); a read that gathers again for the same describe
  // takes the first read's grids (`carriedGrids`) and reads none. Said only when the page has one: no grid, no key; a page
  // whose first cheap test fails reads no box for it; a page whose grids cannot be read is described as before. (Above the
  // final activation selection, so the foreground reader's copy of that selection holds no second read.)
  if (Array.isArray(options.carriedGrids)) { if (options.carriedGrids.length > 0) facts.grids = options.carriedGrids; }
  else if (options.grids === true && (looks || options.gridReader === true)) {
    try {
      const grids = __APC_PAGE_GRIDS__({ say: node => safeStaticText(node, true), sayWords: words => secret.redactLabelled(words) }).grids
        .map(grid => ({ name: grid.name, ...(grid.numbered ? { numbered: true } : {}), ...(grid.addresses ? { places: grid.addresses } : { columns: grid.columns, rows: grid.rows }),
          items: [...grid.items.map(item => ({ at: item.address, item: item.item })), ...[...new Set((grid.marks ?? []).map(mark => mark.address))].map(at => ({ at, item: '(marked)' })), ...[...new Map(grid.covers.map(cover => [cover.address, cover])).values()].map(cover => ({
            at: cover.address, item: cover.words ? `(covered by ${cover.words.slice(0, 27)})` : '(covered)' }))],
          ...(grid.occupancy === 'unknown' ? { occupancy: 'unknown', ...(grid.items[0]?.address ? { standing: grid.items[0].address } : (grid.covers[0] ?? (grid.marks ?? [])[0])?.address ? { standingOther: (grid.covers[0] ?? (grid.marks ?? [])[0]).address } : {}) } : grid.partial ? {} : !grid.addresses || grid.complete ? { empty: grid.empty } : {}), complete: grid.complete && grid.partial !== true }));
      if (grids.length > 0) facts.grids = grids;
    } catch (error) { /* described as before */ }
  }
  // Final activation budget selection follows foreground membership marking.
  // Only exploration candidates carry row identity. A kit tab is identified by its step; rescued controls
  // share this final pass without changing the optional foreground reader's collection rules.
  for (let index = 0; index < activations.length; index += 1) {
    const element = activationNodes[index];
    if (!element || (!element.hasAttribute('aria-expanded') && !listingTabs.has(element))) continue;
    if (activations[index].listingRow === undefined) activations[index].listingRow = listingRow(element);
    if (activationAncestor(element, { tab: listingTabs.has(element) })) activations[index].activationAncestor = true;
  }
  if (priority && activationTail.length > 0) {
    const already = new Set(activationNodes);
    const tail = activationTail.filter(item => !already.has(item.element));
    tail.sort((a, b) => {
      const relation = documentPosition(a.element, b.element);
      return relation & 1 ? 0 : relation & 4 ? -1 : relation & 2 ? 1 : 0;
    });
    // The appended foreground reserve belongs to main, not to this prefix.
    const chosen = new Set(selectBudget([...activations.slice(0, activationCap), ...tail.map(item => item.row)], activationCap, 'activations'));
    const allRows = [...activations, ...tail.map(item => item.row)];
    const allNodes = [...activationNodes, ...tail.map(item => item.element)];
    const kept = allRows.map((row, index) => ({ row, element: allNodes[index], index }))
      .filter(item => chosen.has(item.row) || (item.index >= activationCap && item.index < activations.length));
    activations.splice(0, activations.length, ...kept.map(item => item.index >= activationCap && item.index < allRows.length - tail.length
      ? { ...item.row, activationBudgetReserve: true } : item.row));
    activationNodes.splice(0, activationNodes.length, ...kept.map(item => item.element));
    if (Number.isSafeInteger(facts.activationsMoreInLayers)) {
      facts.activationsMoreInLayers -= kept.filter(item => omittedLayerNodes.has(item.element)).length;
    }
  }
  // (The frames inside the region are part of it: their addresses, so describe reads each of them whole.)
  const withinFrames = withinScope === null ? [] : [...new Set(all('iframe, frame', 16).map(frame => `${frame.src ?? ''}`)
    .filter(address => /^https?:/iu.test(address)))].slice(0, 8);
  // (L4: a name that names no region here, but a frame: said so in the refusal.)
  const frameNamed = withinScope !== null && withinWord === null && withinScope.regions.length === 0 && !withinScope.ambiguous
    ? __APC_FRAME_NAMED__(document, withinWords) : null;
  if (withinScope !== null) facts.within = { words: withinWords, ...(withinWord !== null ? { word: withinWord } : {}),
    found: withinWord !== null ? (withinScope.regions.length > 0 ? 1 : 0) : withinScope.regions.length,
    names: withinScope.names, foundNames: withinScope.foundNames, ...(withinScope.ambiguous ? { ambiguous: withinScope.ambiguous } : {}),
    ...(withinFrames.length > 0 ? { frames: withinFrames } : {}), ...(frameNamed ? { frameNamed } : {}),
    ...(Array.isArray(withinScope.candidates) ? { candidates: withinScope.candidates } : {}) }; // (N1: the exact-name choice)
  return withElements ? { facts, fieldElements, activationElements, linkElements, stepElements, imageElements, openerElements, openerItemElements } : facts;
}

// The exported function contains the shared contract in its own source, so
// Playwright's page.evaluate/toString transport needs no module closure.
const freshnessGatherSource = () => gatherSurfaceFactsSource.toString()
  .replaceAll('__APC_FRESHNESS_EVIDENCE__', () => freshnessEvidenceInDocument.toString());
export const gatherSurfaceFacts = composeSecretPageFunction(pageFunctionOfText(freshnessGatherSource()));

// REL0105-WINDOWS (Gap 5, rule A): read's and find's `within`: whether the words name a region here (by the one region
// rule), the names of those that exist, and the addresses of the frames inside the named ones (read whole).
function withinRegionsProbeSource({ words, word = null }) {
  const readControl = __APC_READ_CONTROL_TEXT__;
  const scope = __APC_WITHIN_REGIONS__(document, { words, word, wordSelector: word !== null ? __APC_WITHIN_WORD_SELECTORS__[word] ?? null : null,
    selector: __APC_NAMED_REGION_SELECTOR__, nameOf: region => __APC_REGION_NAME__(region, node => readControl(node, {}), document),
    named: __APC_NAMED_REGIONS__, member: (found => element => __APC_WITHIN_MEMBER__(element, { word, shared: found })[0] === true)({}), present: __APC_WITHIN_PRESENT__ });
  const frames = [...new Set(scope.regions.slice(0, 8).flatMap(region => [...region.querySelectorAll('iframe, frame')])
    .map(frame => `${frame.src ?? ''}`).filter(address => /^https?:/iu.test(address)))].slice(0, 8);
  // (L4: a name that names no region here, but a frame.)
  const frameNamed = word === null && scope.regions.length === 0 && !scope.ambiguous ? __APC_FRAME_NAMED__(document, words) : null;
  return { found: word !== null ? (scope.regions.length > 0 ? 1 : 0) : scope.regions.length, names: scope.names.map(item => item.name),
    foundNames: scope.foundNames, ambiguous: scope.ambiguous, frames, ...(frameNamed ? { frameNamed } : {}),
    ...(Array.isArray(scope.candidates) ? { candidates: scope.candidates } : {}) }; // (N1: the exact-name choice)
}
export const withinRegionsProbe = composeSecretPageFunction(withinRegionsProbeSource);

// Store the opt-in block as source, without serializing or composing it at load.
// The default declaration above remains the original page function byte for byte.
function foregroundControlsBlock() {
  // Only an opted-in reply rescues popup controls and reports its own omissions.
  if (options?.foregroundControls === true) {
    const controlFacts = { ...facts, activations: activations.slice() };
    const controlElementCount = activationElements.length;
    const controlNodes = activationNodes.slice();
    const controlTailRows = activationTail.map(item => item.row);
    facts.foregroundControls = true;
    const selector =
      'button, [role~="button"], input[type="submit"], input[type="button"], input[type="image"], input[type="reset"], '
        + '[role~="menuitem"]:not(a[href]), [role~="menuitemcheckbox"]:not(a[href]), [role~="menuitemradio"]:not(a[href]), '
        + '[role~="treeitem"]:not(a[href]), [role~="link"]:not(a[href]), '
        + 'th[aria-sort], [role~="columnheader"][aria-sort], th[onclick], '
        + 'a:not([href]):is([title], [aria-label], [onclick], [onmousedown], [onpointerdown], [data-handler], [role], [tabindex])';
    const pointerSelector = 'p, span, div, li, td, th, label, strong, b, i, em, h1, h2, h3, h4, h5, h6, img';
    const pageLimit = Math.max(400, activationCap * 2);
    const pointerLimit = controlLimit > 1 ? 4_000 : 1_500;
    const candidates = all(selector, pageLimit);
    const pointers = all(pointerSelector, pointerLimit);
    // This predicate is deliberately confined to the opt-in reader: legacy
    // extraction retains its baseline visibility contract.
    const shown = node => {
      if (!node || !visible(node)) return false;
      const box = node.getBoundingClientRect();
      if (!(box.width > 0 && box.height > 0)) return false;
      let left = Math.max(0, box.left); let top = Math.max(0, box.top);
      let right = Math.min(window.innerWidth, box.right); let bottom = Math.min(window.innerHeight, box.bottom);
      if (!(right > left && bottom > top)) return false;
      for (let at = node; at; at = at.parentNode ?? at.host ?? null) {
        if (at.nodeType !== 1) continue;
        if (at.matches?.('[hidden], [aria-hidden="true"], [inert]')) return false;
        const style = at.ownerDocument?.defaultView?.getComputedStyle(at);
        if (!style || style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility)
          || (style.opacity !== '' && Number(style.opacity) === 0)) return false;
        if (at === node) continue;
        const clipX = /^(hidden|clip|scroll|auto)$/u.test(style.overflowX || style.overflow || '');
        const clipY = /^(hidden|clip|scroll|auto)$/u.test(style.overflowY || style.overflow || '');
        if (clipX || clipY) {
          const clip = at.getBoundingClientRect();
          if (clipX) { left = Math.max(left, clip.left); right = Math.min(right, clip.right); }
          if (clipY) { top = Math.max(top, clip.top); bottom = Math.min(bottom, clip.bottom); }
          if (!(right > left && bottom > top)) return false;
        }
      }
      return true;
    };
    const lastSemantic = activationNodes.filter(node => semanticActivations.has(node)).at(-1);
    const lastPointer = activationNodes.filter(node => !semanticActivations.has(node)).at(-1);
    const pageCut = candidates.length >= pageLimit || pointers.length >= pointerLimit
      || (activations.length - clickables >= activationCap && candidates.indexOf(lastSemantic) < candidates.length - 1)
      || ((activations.length >= activationCap || clickables >= (controlLimit > 1 ? activationCap : 16))
        && pointers.indexOf(lastPointer) < pointers.length - 1);
    // Hitting a scan budget establishes uncertainty, not an omitted control.
    // Prove an omission from an unselected, visible candidate within the bound.
    const selected = new Set(activationNodes);
    const semanticMissing = retained => candidates.some(node => !retained.has(node) && !representedChoiceActivation(node) && shown(node)
      && !hiddenFromPeople(node) && (queryWords.length === 0 || says(accessibleName(node, { text: true }))));
    const pointerMissing = retained => pointers.some(node => {
      if (retained.has(node) || representedChoiceActivation(node) || !shown(node) || hiddenFromPeople(node)
        || node.closest(CONTROLISH) || node.querySelector(CONTROLISH)) return false;
      const style = node.ownerDocument.defaultView.getComputedStyle(node);
      if (style.cursor !== 'pointer' || (node.parentElement
        && node.ownerDocument.defaultView.getComputedStyle(node.parentElement).cursor === 'pointer')) return false;
      const phrase = normalize(readText(node)) || normalize(node.getAttribute('aria-label') ?? node.getAttribute('title'));
      return !!phrase && phrase.length <= 40 && says(phrase);
    });
    if (pageCut && (semanticMissing(selected) || pointerMissing(selected))) facts.activationsCapped = true;
    if (candidates.length >= pageLimit || pointers.length >= pointerLimit) facts.activationsScanUncertain = true;
    // Layer membership is marked on every opted-in gather, cut or not: a frame's
    // popup controls are pushed past the projection's cut only later, when frames
    // are merged. The rescue walk and the counts belong to a cut gather alone.
    {
      const cut = pageCut || activations.length > 48;
      // A fixed application shell under the viewport centre is not a popup.
      const layers = new Set(foregroundDialog !== null && foregroundDialog !== centerOverlay ? [foregroundDialog] : []);
      const openers = foregroundOpeners;
      let discoveryCapped = openers.length >= 200;
      for (const opener of openers) {
        const popup = opener.getAttribute('aria-haspopup');
        if ((!hasRole(opener, 'combobox') && (popup === null || popup.toLowerCase() === 'false')) || !shown(opener)) continue;
        const root = opener.getRootNode?.() ?? document;
        let ids = 0;
        for (const attribute of ['aria-controls', 'aria-owns']) {
          for (const match of (opener.getAttribute(attribute) ?? '').matchAll(/\S+/gu)) {
            if (ids >= 200) { discoveryCapped = true; break; }
            ids += 1;
            const layer = root.getElementById?.(match[0]) ?? document.getElementById(match[0]);
            if (layer && layer !== opener && !inside(layer, opener)
              && !hasRole(layer, 'tabpanel') && !hasRole(layer, 'region') && shown(layer)) layers.add(layer);
            if (layers.size >= 200) { discoveryCapped = true; break; }
          }
          if (ids >= 200 || layers.size >= 200) { discoveryCapped = true; break; }
        }
        if (layers.size >= 200) break;
      }
      const shownLayers = [...layers].filter(shown);
      const inLayer = node => shownLayers.some(layer => inside(layer, node));
      // A wide gather may already carry legacy foreground marks from a fixed
      // shell or invisible modal. They cannot justify keeping rows past the
      // control projection's cut. Preserve the baseline's first 48 verbatim.
      for (let index = 48; index < activations.length; index += 1) {
        if (activations[index].foreground === true && !inLayer(activationNodes[index])) {
          const { foreground: _foreground, layer: _layer, ...ordinary } = activations[index];
          activations[index] = ordinary;
        }
      }
      for (let index = 0; shownLayers.length > 0 && index < activations.length; index += 1) {
        if (activations[index].foreground !== true && inLayer(activationNodes[index])) {
          activations[index] = { ...activations[index], foreground: true };
        }
      }
      // Tail candidates need the same membership as entries inside the cap.
      for (const item of activationTail) {
        if (inLayer(item.element)) item.row = { ...item.row, foreground: true };
      }
      // Outermost layers are walked once in document order, entering open shadow roots at their hosts.
      const path = node => {
        const chain = [];
        for (let at = node; at; at = at.parentNode ?? at.host ?? null) chain.unshift(at);
        return chain;
      };
      const ordered = !pageCut ? [] : shownLayers.filter(layer => !shownLayers.some(other => other !== layer && inside(other, layer)))
        .sort((left, right) => {
          const a = path(left); const b = path(right);
          let index = 0;
          while (a[index] && a[index] === b[index]) index += 1;
          if (a[index]?.host) return -1;
          if (b[index]?.host) return 1;
          return a[index]?.compareDocumentPosition?.(b[index]) & 4 ? -1 : 1;
        });
      const seen = new Set(activationNodes);
      let examined = 0;
      let appended = 0;
      let more = 0;
      let scanCapped = discoveryCapped;
      const readActivation = element => {
        // The effective type: a <button> with no type attribute submits its form.
        const type = element.tagName === 'BUTTON' || element.tagName === 'INPUT'
          ? `${element.type || 'submit'}`.toLowerCase() : 'button';
        let phrase = accessibleName(element, { text: true });
        const stablePrivatePickerName = secret.privatePickerName(element);
        if (stablePrivatePickerName !== null) phrase = stablePrivatePickerName;
        // A control with no words of its own is named as a person would name
        // it from what it shows or what its page calls it (nameFrom says how):
        // listed and pressed by those words, never left out.
        // Only a control whose own words are truly none: words it holds that a
        // person cannot see now (a transparent label fading in) are still its
        // name, never replaced by a guess.
        let nameFrom = null;
        if (!phrase) phrase = normalize(readControl(element, { looks: false }));
        if (!phrase) {
          const icon = widget.iconName(element);
          if (icon !== null) { phrase = icon.name; nameFrom = icon.from; }
        }
        if (!says(phrase)) return null;
        const state = widgetFacts(element);
        const context = contextOf(element);
        return {
          phrase,
          region: element.closest('nav, header, footer, aside, [role~="navigation"], [role~="banner"], [role~="contentinfo"]')
            ? 'nav' : element.closest('[role~="dialog"], [role~="alertdialog"], dialog[open]') ? 'dialog'
              : element.closest('main, article, [role~="main"]') ? 'main' : 'page',
          ...ownedRegion(element),
          type,
          disabled: element.disabled === true || element.getAttribute('aria-disabled') === 'true',
          structuralSubmit: (type === 'submit' || type === 'image') && element.form != null,
          disclosure: element.hasAttribute('aria-expanded')
            || /^(?:true|menu|listbox|tree|grid)$/iu.test(element.getAttribute('aria-haspopup') ?? '')
            || /(?:^|\s)menuitem(?:checkbox|radio)?(?:\s|$)/iu.test(element.getAttribute('role') ?? ''),
          form: element.form ? (element.form.id || element.form.getAttribute('name') || null) : null,
          fieldset: groupOf(element),
          ...refinementContext(element, type),
          ...(context ? { context } : {}),
          ...(nameFrom !== null ? { nameFrom } : {}),
          ...state,
          // What it opens when it says it opens a list to pick from (a listbox
          // or menu button, a combobox that is a button): fill's picker (not
          // projected into the model).
          ...(/^(?:listbox|menu|true)$/iu.test(element.getAttribute('aria-haspopup') ?? '') || hasRole(element, 'combobox')
            ? { opens: hasRole(element, 'combobox') ? 'listbox' : `${element.getAttribute('aria-haspopup')}`.toLowerCase() } : {}),
          ...foreground(element),
          ...(inList(element) ? { listed: true } : {}),
        };
      };
      const pending = ordered.slice().reverse();
      while (pending.length > 0 && examined < 400) {
        const element = pending.pop();
        examined += 1;
        // Sibling continuations avoid materializing an unbounded subtree or child list.
        if (!ordered.includes(element) && element.nextElementSibling) pending.push(element.nextElementSibling);
        if (element.firstElementChild) pending.push(element.firstElementChild);
        if (element.shadowRoot?.firstElementChild) pending.push(element.shadowRoot.firstElementChild);
        if (seen.has(element) || representedChoiceActivation(element) || !shown(element) || hiddenFromPeople(element)) continue;
        let activation;
        if (element.matches(selector)) {
          if (appended >= 48 && queryWords.length === 0) { seen.add(element); omittedLayerNodes.add(element); more += 1; continue; }
          activation = readActivation(element);
        } else if (element.matches(pointerSelector) && !element.closest(CONTROLISH) && !element.querySelector(CONTROLISH)) {
          const style = element.ownerDocument.defaultView.getComputedStyle(element);
          if (style.cursor !== 'pointer' || (element.parentElement
            && element.ownerDocument.defaultView.getComputedStyle(element.parentElement).cursor === 'pointer')) continue;
          const phrase = element.tagName === 'IMG' ? __APC_IMAGE_CONTROL_NAME__(element)
            : normalize(readText(element)) || normalize(element.getAttribute('aria-label') ?? element.getAttribute('title')
              ?? element.querySelector('svg title')?.textContent) || __APC_IMAGE_CONTROL_NAME__(element);
          if (!phrase || phrase.length > 40 || !says(phrase)) continue;
          const context = contextOf(element);
          activation = { phrase, region: 'page', type: 'clickable', disabled: false, structuralSubmit: false,
            form: null, fieldset: null, ...(context ? { context } : {}), ...widgetFacts(element),
            ...(inList(element) ? { listed: true } : {}) };
        }
        if (!activation) continue;
        seen.add(element);
        if (appended >= 48) { omittedLayerNodes.add(element); more += 1; continue; }
        if (withElements) activationElements.push(element);
        activationNodes.push(element);
        activations.push({ ...activation, foreground: true });
        appended += 1;
      }
      scanCapped ||= pending.length > 0;
      if (cut && more > 0) facts.activationsCapped = true;
      if (cut && scanCapped) facts.activationsScanUncertain = true;
      // Rescued candidates are no longer omissions. Recheck the proof after
      // rescue, without converting an unexamined remainder into a claim.
      if (facts.activationsCapped === true && more === 0 && appended > 0 && activations.length <= 48) {
        const delivered = new Set(activationNodes);
        if (!semanticMissing(delivered) && !pointerMissing(delivered)) delete facts.activationsCapped;
      }
      if (cut && shownLayers.length > 0) {
        facts.activationsMoreInLayers = more;
        if (scanCapped) facts.activationsMoreInLayersIsFloor = true;
      }
      const projectedCount = activations.reduce((count, control, index) =>
        count + ((index < 48 || control.foreground === true) && count < 96 ? 1 : 0), 0);
      facts._foregroundEligibility = {
        notice: facts.activationsCapped === true || activations.length > projectedCount,
        rescue: appended > 0 || activations.slice(48).some(control => control.foreground === true),
      };
      if (options?.foregroundControls === true) {
        // Project the untouched baseline rows through the same final priority
        // selection as a real disabled gather, before exposing the snapshot.
        finalizeActivationBudget(controlFacts, controlFacts.activations, controlNodes,
          activationTail.map((item, index) => ({ ...item, row: controlTailRows[index] })));
        // A standalone foreground probe can itself enable priority (unlike
        // describe's explicit compact/links modes). Its disabled reader has
        // different collection bounds, including fields: replay that bounded
        // reader rather than trying to undo already-selected rows.
        facts._foregroundControlFacts = priority && !(priorityScope && options?.compactLinks === true)
          ? gatherSurfaceFacts({ ...options, foregroundControls: false, grids: false, ...(Array.isArray(facts.grids) ? { carriedGrids: facts.grids } : {}) })
          : controlFacts;
      }

    }
  }
}

let foregroundSurfaceFacts;
export function getForegroundSurfaceFacts() {
  if (!foregroundSurfaceFacts) {
    const block = foregroundControlsBlock.toString();
    const marker = '  // Final activation budget selection follows foreground membership marking.';
    const reader = freshnessGatherSource();
    // Reuse the disabled reader's exact final selection source for the shadow;
    // keep the unopted reader and the independently reconstructed base intact.
    const finalSelection = reader.slice(reader.indexOf(marker) + marker.length,
      reader.indexOf('  return withElements ?', reader.indexOf(marker)));
    const source = reader.replace(marker, () =>
      `  function finalizeActivationBudget(facts, activations, activationNodes, activationTail) {${finalSelection}  }\n`
      + block.slice(block.indexOf('\n') + 1, block.lastIndexOf('}')) + marker);
    foregroundSurfaceFacts = composeSecretPageFunction(new Function(`return (${source});`)());
  }
  return foregroundSurfaceFacts;
}

const taskLinksReaders = new WeakMap();
export function taskLinksFactsReader(reader, displayContract) {
  if (reader !== gatherSurfaceFacts && reader !== getForegroundSurfaceFacts()) return reader;
  // Both inputs contribute source. Keep at most one pair per signed reader.
  const known = taskLinksReaders.get(reader);
  if (known && known.displayContract === displayContract) return known.composed;
  const composed = composeTaskLinksFactsReader(reader, displayContract);
  taskLinksReaders.set(reader, { displayContract, composed });
  return composed;
}
export function retainTaskLinksSurface(model, facts) { retainTaskLinksModel(model, facts, projectLink, projectSurfaceModel(facts)); }
