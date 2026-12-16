// BROWSERFILL (owner, 15 Nov 2026): the browser's own autofill as the card filler, on Chromium (and, SELECTFILL01431, as
// the address filler: nativeAddressFill at the end of this file). The broker keeps custody:
// the reviewed plan, the release policy, the vault's per-target release and the guarded write all stay as they are; only the
// hand that fills the pinned card fields changes. Chromium's Autofill.trigger fills a form from card values APC passes ("not
// saved"), using the browser's own form classifier (which field is which, one-box or split expiry, selects, formats).
//
// Custody: the browser is given only the card parts the plan pinned (every other part empty, so it has nothing to put
// anywhere else); it is not used when a frame the scan did not read holds a field; after the fill every pinned card field must
// read back as its released value (the expiry in the page's own shape), and no field outside the plan may have changed. The
// engine's own fill remains the path everywhere else (Firefox, a frame of the same process, an unmapped part) and the
// fallback under 'auto'.
import { personalFieldMeaning } from './apc-broker-personal.mjs';
import { selectWriterSource } from './browser-select-writer.mjs';
import { matchSelectOption } from './pure/select-option-match.mjs';
import { keptWord } from './pure/kept-value.mjs';
import { loadEngineSettings } from './apc-settings.mjs';
import { IsolatedDom } from './browser-kernel-isolated-dom.mjs';
// H9: the broker reads the page through APC's layer; the protocol session is the driver's page's or frame's behind it.
const driverOf = value => IsolatedDom.driverOf(value);

export const CARD_FILL_MODES = Object.freeze(['engine', 'auto', 'browser']);

// The setting (engine.cardFill): 'engine' (the broker's own fill), 'auto' (the browser's where it can, else the engine's;
// the default when unset, OUTOFBOX 30 Nov 2026), 'browser' (the browser's only; a card it cannot fill is refused). A setting
// that cannot be read stays with the engine's own fill.
export function cardFillMode(read = loadEngineSettings) {
  try {
    const mode = read()?.engine?.cardFill;
    if (mode === undefined || mode === null) return 'auto';
    return CARD_FILL_MODES.includes(mode) ? mode : 'engine';
  } catch { return 'engine'; }
}

const year4 = value => {
  const digits = `${value ?? ''}`.replace(/\D/gu, '');
  return digits.length === 2 ? `20${digits}` : digits.length === 4 ? digits : '';
};
const month2 = value => {
  const digits = `${value ?? ''}`.replace(/\D/gu, '');
  return digits.length >= 1 && digits.length <= 2 && Number(digits) >= 1 && Number(digits) <= 12 ? digits.padStart(2, '0') : '';
};

// The card's parts from the reviewed plan and the values released for it, in plan order: only what the plan pinned; every
// other part stays empty. Each card row's read-back expectation beside it. Null when a card row is one this path cannot read.
export function cardOfPlan(plan, values) {
  if (!Array.isArray(plan) || !Array.isArray(values) || plan.length !== values.length) return null;
  const card = { number: '', name: '', expiryMonth: '', expiryYear: '', cvc: '' };
  const rows = [];
  for (const [index, row] of plan.entries()) {
    if (row?.role !== 'card') continue;
    const value = `${values[index] ?? ''}`;
    const meaning = (row.fields ?? []).length === 1 ? personalFieldMeaning('card', row.fields[0]) : null;
    if (row.format === 'cc-exp') {
      const digits = value.replace(/\D/gu, '');
      const month = month2(digits.slice(0, 2)), year = year4(digits.slice(2));
      if (!month || !year) return null;
      card.expiryMonth = month; card.expiryYear = year;
      rows.push({ index, expect: { kind: 'expiry', month, year } });
    } else if (row.format === 'cc-exp-month' || meaning === 'expiry month') {
      const month = month2(value);
      if (!month) return null;
      card.expiryMonth = month;
      rows.push({ index, expect: { kind: 'month', month } });
    } else if (row.format === 'cc-exp-year' || meaning === 'expiry year') {
      const year = year4(value);
      if (!year) return null;
      card.expiryYear = year;
      rows.push({ index, expect: { kind: 'year', year } });
    } else if (meaning === 'card number') {
      const digits = value.replace(/[\s-]/gu, '');
      if (!/^\d{12,19}$/u.test(digits)) return null;
      card.number = digits;
      rows.push({ index, expect: { kind: 'digits', value: digits, part: 'card-number' }, anchor: true });
    } else if (meaning === 'cardholder') {
      card.name = value;
      rows.push({ index, expect: { kind: 'text', value, part: 'name' } });
    } else if (meaning === 'security code') {
      card.cvc = value;
      rows.push({ index, expect: { kind: 'digits', value, part: 'exact' } });
    } else return null;
  }
  const anchor = rows.find(row => row.anchor);
  return anchor ? { card, rows, anchorIndex: anchor.index } : null;
}

// Page functions (run on the pinned element). A plain path from the document root to the element, never into a shadow root.
export function cssPathOf(element) {
  if (!(element instanceof Element) || element.getRootNode() !== element.ownerDocument) return null;
  const parts = [];
  for (let node = element; node && node.nodeType === 1 && node !== node.ownerDocument.documentElement; node = node.parentElement) {
    let index = 1;
    for (let sibling = node.previousElementSibling; sibling; sibling = sibling.previousElementSibling) if (sibling.localName === node.localName) index += 1;
    parts.unshift(`${CSS.escape(node.localName)}:nth-of-type(${index})`);
  }
  return `html > ${parts.join(' > ')}`;
}
// What a filled field holds, read by the ONE kept table (LOSTWRITE01431 round 5, src/pure/kept-value.mjs, composed here by its
// own source): the number by its digits or a mask of its last four, the holder ignoring case, an expiry by its month and year
// (one block or two), a month or a year by its number, a security code exactly. One word back (kept or not), never the value.
// (A row read without its part: a 'digits' row is a card number's, a 'text' row a holder's, as cardOfPlan writes them.)
export const nativeReadBack = Object.defineProperty(new Function(`return (element, expect) => {
  const value = \`\${element?.value ?? ''}\`;
  const keep = (${keptWord});
  const kept = (kind, written) => ['exact', 'reformatted'].includes(keep(kind, written, value));
  switch (expect?.kind) {
    case 'text': return kept(expect.part ?? 'name', \`\${expect.value}\`);
    case 'digits': return kept(expect.part ?? 'card-number', \`\${expect.value}\`);
    case 'month': return kept('month', \`\${expect.month}\`);
    case 'year': return kept('year', \`\${expect.year}\`);
    case 'expiry': return kept('expiry', \`\${expect.month}/\${expect.year}\`);
    default: return false;
  }
}`)(), 'name', { value: 'nativeReadBack' });
// SELECTFILL01431: a month or a year the browser chose in a DROPDOWN is read by the option the one shared rule chooses for
// the released value (src/pure/select-option-match.mjs): a month list valued "Jul" or counted from 0 holds July as one
// valued "07" does. Before, such a list read as unverified and the engine's own fill ran after the browser's.
export const nativeSelectReadBack = Object.defineProperty(new Function(`return (element, expect) => {
  if (element?.localName !== 'select' || !['month', 'year'].includes(expect?.kind)) return false;
  return (${selectWriterSource})(${matchSelectOption}).holds(element, expect.kind === 'month' ? expect.month : expect.year, expect.kind) === 'held';
}`)(), 'name', { value: 'nativeSelectReadBack' });
// The values of a document's fields a person can fill, by position, KEPT IN THE PAGE (the engine holds only a handle), and
// later which positions differ from that snapshot (any change, the same length included; one boolean each, never a value).
// A hidden input is the page's own (a brand, a token): the browser's autofill never fills one.
export function fieldValuesInDocument() {
  return [...document.querySelectorAll('input:not([type="hidden" i]),select,textarea')].map(element => `${element.value ?? ''}`);
}
export function fieldsChangedSince(before) {
  const now = [...document.querySelectorAll('input:not([type="hidden" i]),select,textarea')];
  return Array.isArray(before) && now.length === before.length ? now.map((element, index) => `${element.value ?? ''}` !== before[index]) : null;
}
// SELECTFILL01431 fix round 2 (the verifier's S1): the fields at these places are given back what they held before the
// browser's fill (`before`: the document's own snapshot, fieldValuesInDocument, which never left the page), as a person's
// edit: the prototype's setter, then `input` and `change`. True only when every one of them holds its earlier value again.
export function fieldsPutBack([before, places]) {
  const now = [...document.querySelectorAll('input:not([type="hidden" i]),select,textarea')];
  if (!Array.isArray(before) || now.length !== before.length || !Array.isArray(places)) return false;
  for (const place of places) {
    const element = now[place];
    if (!element) return false;
    const home = element.localName === 'select' ? HTMLSelectElement : element.localName === 'textarea' ? HTMLTextAreaElement : HTMLInputElement;
    const setValue = Object.getOwnPropertyDescriptor(home.prototype, 'value')?.set;
    if (typeof setValue !== 'function') return false;
    Reflect.apply(setValue, element, [before[place]]);
    element.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    element.dispatchEvent(new Event('change', { bubbles: true }));
  }
  return places.every(place => `${now[place].value ?? ''}` === before[place]);
}
// A form control inside a shadow root (open or closed) is one the browser's autofill fills (Chrome 156 does, both kinds) and
// no page-side check can see (a closed root is unreachable from the page). The DevTools DOM, pierced, sees both: any such
// control anywhere in the page and the browser is not used. Unreadable: the same (fail closed).
const CONTROLS = new Set(['INPUT', 'SELECT', 'TEXTAREA']);
function controlInShadow(node, inShadow = false) {
  if (inShadow && CONTROLS.has(node?.nodeName)) return true;
  for (const child of node?.children ?? []) if (controlInShadow(child, inShadow)) return true;
  for (const root of node?.shadowRoots ?? []) if (controlInShadow(root, true)) return true;
  return node?.contentDocument ? controlInShadow(node.contentDocument, false) : false;
}
async function shadowControlInPage(page) {
  const sessions = [];
  try {
    sessions.push(await page.context().newCDPSession(driverOf(page)));
    for (const frame of page.frames()) {
      if (frame === page.mainFrame() || frame.isDetached()) continue;
      // A frame of the page's own process has no session of its own; the page's pierced DOM holds its document.
      try { sessions.push(await page.context().newCDPSession(driverOf(frame))); } catch { /* read through the page's session */ }
    }
    for (const session of sessions) {
      const { root } = await session.send('DOM.getDocument', { depth: -1, pierce: true });
      if (controlInShadow(root)) return true;
    }
    return false;
  } catch { return true; } finally { await Promise.allSettled(sessions.map(session => session.detach())); }
}
export function fieldIndexOf(element) {
  return [...element.ownerDocument.querySelectorAll('input:not([type="hidden" i]),select,textarea')].indexOf(element);
}

// The anchor for Autofill.trigger: the pinned card-number element's backend node in its own frame's CDP session (the page's
// for the main frame, the frame's own for a frame of another site). A frame of the same process, a shadow root or a driver
// with no CDP channel: null (the engine's own fill).
async function anchorOf(page, frame, handle) {
  const path = await handle.evaluate(cssPathOf).catch(() => null);
  if (typeof path !== 'string') return null;
  let session;
  try { session = await page.context().newCDPSession(driverOf(frame === page.mainFrame() ? page : frame)); } catch { return null; }
  try {
    const { frameTree } = await session.send('Page.getFrameTree');
    const { root } = await session.send('DOM.getDocument', { depth: 0 });
    const { nodeId } = await session.send('DOM.querySelector', { nodeId: root.nodeId, selector: path });
    if (!nodeId) throw new Error('anchor not found');
    const { node } = await session.send('DOM.describeNode', { nodeId });
    return { session, frameId: frameTree.frame.id, backendNodeId: node.backendNodeId };
  } catch { await session.detach().catch(() => {}); return null; }
}

/**
 * Fill the plan's pinned card rows through the browser's autofill. `rows`: every card row of the plan as
 * { index, handle, frame }; `scanned`: the frames the scan read; `guard()` runs the write's own guard (its result: false when
 * no secret is being written); `track(handle)` marks a field as holding a secret; `release()` rechecks policy at the plaintext
 * handoff. Returns { filled: Set of plan indexes } when every pinned card row reads back as released and nothing outside the
 * plan changed, else { refused: code, touched } (touched: the browser may have written into the pinned fields).
 */
// (In APC's world of the box's document: the mark browser-kernel-shot-cover.mjs reads.)
const markBrokerFilled = element => { (globalThis[Symbol.for('apc.edgeframes.brokerFilled')] ??= new WeakSet()).add(element); return true; };

export async function nativeCardFill({ page, plan, values, rows, scanned, guard, track, release, settleMs = 1_500 }) {
  const parts = cardOfPlan(plan, values);
  if (!parts || parts.rows.length !== rows.length || parts.rows.some(row => !rows.some(each => each.index === row.index))) return { refused: 'native_fill_unmapped', touched: false };
  // A frame the scan did not read, holding a field: the browser could fill it; not used. Asked again after the fill (a frame
  // that appeared meanwhile).
  const read = new Set(scanned);
  const unscannedField = async () => {
    for (const frame of page.frames()) {
      if (read.has(frame) || frame.isDetached()) continue;
      const fields = await frame.locator('input,select,textarea').count().catch(() => 1);
      if (fields > 0) return true;
    }
    return false;
  };
  if (await unscannedField()) return { refused: 'native_fill_unscanned_frame', touched: false };
  const anchorRow = rows.find(row => row.index === parts.anchorIndex);
  const anchor = await anchorOf(page, anchorRow.frame, anchorRow.handle);
  if (!anchor) return { refused: 'native_fill_unavailable', touched: false };
  const planned = new Map();
  for (const row of rows) {
    const at = await row.handle.evaluate(fieldIndexOf).catch(() => -1);
    if (!planned.has(row.frame)) planned.set(row.frame, new Set());
    planned.get(row.frame).add(at);
  }
  let before = [];
  try {
    if (await shadowControlInPage(page)) return { refused: 'native_fill_shadow_field', touched: false };
    before = await Promise.all([...read].map(frame => frame.evaluateHandle(fieldValuesInDocument).catch(() => null)));
    if (before.some(handle => handle === null)) return { refused: 'native_fill_unavailable', touched: false };
    const guardSecret = await guard();
    if (guardSecret !== false) for (const row of rows) await track(row.handle);
    // EDGEFRAMES F2 (ATTACK-EDGE-FRAMES-BUILD ruling 1): the browser's own autofill fills these boxes for the broker; each is
    // marked broker-filled in APC's world of its document, as the engine's own write marks it, so every cover applies.
    for (const row of rows) await row.handle.evaluate(markBrokerFilled).catch(() => {});
    release();
    try { await anchor.session.send('Autofill.trigger', { fieldId: anchor.backendNodeId, frameId: anchor.frameId, card: parts.card }); }
    // (CARDLADDER R1 review, a reviewer direction 20: an exception from the trigger does not prove the browser received nothing:
    // possibly written, value-free; the caller suppresses its automatic retry, as for the other uncertain answers.)
    catch { return { refused: 'native_fill_failed', touched: true, possiblyWritten: true }; }
    // The page's own handlers may reformat a field; read back until every pinned row holds its value, or the settle ends.
    const expects = new Map(parts.rows.map(row => [row.index, row.expect]));
    const started = Date.now();
    let verified = false, checks = [];
    do {
      await new Promise(resolve => setTimeout(resolve, 60));
      checks = await Promise.all(rows.map(row => row.handle.evaluate(row.select === true && ['month', 'year'].includes(expects.get(row.index)?.kind) ? nativeSelectReadBack : nativeReadBack, expects.get(row.index)).catch(() => false)));
      verified = checks.every(Boolean);
    } while (!verified && Date.now() - started < settleMs);
    for (const [position, frame] of [...read].entries()) {
      // (The review's S4: no snapshot, or a read that FAILS (the frame's document was replaced): refused, as before.)
      if (!before[position]) return { refused: 'native_fill_outside_plan', touched: true };
      let changed;
      try { changed = await frame.evaluate(fieldsChangedSince, before[position]); } catch { return { refused: 'native_fill_outside_plan', touched: true }; }
      if (!Array.isArray(changed)) {
        // STRIPECARD01431 (5 Dec 2026, measured on Stripe's real card element): the document's fields are no longer the ones
        // that were snapshotted, because the PAGE added a box in answer (Stripe's frame has no ZIP box until the number is
        // in; it adds one, empty, within 400 ms). A snapshot by position can say nothing then, and this refused a fill that
        // had filled the card whole. What the BROWSER filled is told by the browser's own mark (:autofill, which no page
        // script can set), exactly as for an address row below: outside the plan only when a field that is no pinned row
        // carries it. A box the page added and the browser left alone is the page's own doing.
        const marked = await frame.evaluate(fieldsAutofilledInDocument).catch(() => null);
        const mine = new Set(await Promise.all(rows.filter(row => row.frame === frame).map(row => row.handle.evaluate(fieldIndexOf).catch(() => -1))));
        if (!Array.isArray(marked) || mine.has(-1) || marked.some((filled, index) => filled && !mine.has(index))) return { refused: 'native_fill_outside_plan', touched: true };
        continue;
      }
      const own = planned.get(frame) ?? new Set();
      if (changed.some((differs, index) => differs && !own.has(index))) return { refused: 'native_fill_outside_plan', touched: true };
    }
    if (await unscannedField()) return { refused: 'native_fill_outside_plan', touched: true };
    if (verified) return { filled: new Set(rows.map(row => row.index)) };
    // LOSTWRITE01431 round 2 (the verify's M3): which boxes do not hold what the browser filled, with one word for what each
    // holds now (empty, other text), never a value; a box gone, or a dropdown, says nothing.
    const unkept = [];
    for (const [position, row] of rows.entries()) {
      if (checks[position] === true || row.select === true) continue;
      const holds = await row.handle.evaluate(element => (!element || element.isConnected !== true || !['input', 'textarea'].includes(element.localName) ? null
        : `${element.value ?? ''}` === '' ? 'empty' : 'other text')).catch(() => null);
      if (holds !== null) unkept.push({ index: row.index, holds });
    }
    return { refused: 'native_fill_unverified', touched: true, ...(unkept.length ? { unkept, held: rows.filter((row, position) => checks[position] === true).map(row => row.index) } : {}) };
  } finally {
    await anchor.session.detach().catch(() => {});
    await Promise.allSettled(before.map(handle => handle?.dispose()));
  }
}

// SELECTFILL01431 (SPEC addendum 1, design 1, the owner's idea; custody as the routing seat ruled it, 5 Dec 2026 01:16Z:
// "ADDRESSES join under the same rule"). An ADDRESS through the browser's own autofill, under the card lane's custody:
//   - the browser is given only the address parts the plan pinned, each under the browser's own name for that part, and
//     nothing else of the entry (a part it was not given it cannot put anywhere);
//   - a frame the scan did not read that holds a field, or a control in a shadow root, and the browser is not used;
//   - afterwards no field outside those rows may have been filled BY THE BROWSER (it marks what it fills, `:autofill`, a
//     mark no page script can set): refused, as for a card. A field the PAGE changed itself in answer (a state list it
//     reloads for the chosen country, a billing box it mirrors) is the page's own doing, as after the engine's own write.
// Unlike a card, the rows are judged ONE BY ONE: a row is the browser's when its box reads back as the engine's own write
// would leave it (the same text, to the character; for a dropdown the same choice BY MEANING, src/pure/select-option-
// match.mjs). Every other row is left to the engine's own write, which follows. So the browser's hand never leaves a value
// the engine would not have written, and a form the browser does not recognize is filled exactly as before.
// A phone number is not given (the browser rewrites it: "+1 775 555 0100" becomes "17755550100"); the engine writes it.
// Measured on the pinned Chrome (probes/addr2.mjs, 5 Dec 2026): the call answers in about 100 ms with the values in place;
// a partial set fills only its own boxes; a form with no names or labels is left untouched.
export const ADDRESS_FILL_TYPES = Object.freeze({ name: 'NAME_FULL', 'given-name': 'NAME_FIRST', 'additional-name': 'NAME_MIDDLE', 'family-name': 'NAME_LAST',
  organization: 'COMPANY_NAME', 'street-address': 'ADDRESS_HOME_STREET_ADDRESS', 'address-line1': 'ADDRESS_HOME_LINE1', 'address-line2': 'ADDRESS_HOME_LINE2',
  'address-level2': 'ADDRESS_HOME_CITY', 'address-level1': 'ADDRESS_HOME_STATE', 'postal-code': 'ADDRESS_HOME_ZIP', country: 'ADDRESS_HOME_COUNTRY',
  'country-name': 'ADDRESS_HOME_COUNTRY', email: 'EMAIL_ADDRESS' });
// What an address row's box holds, against what the engine's own write would leave: one word back, never the value.
export const nativeAddressReadBack = Object.defineProperty(new Function(`return (element, expect) => {
  if (!element || element.isConnected !== true) return false;
  if (element.localName === 'select') {
    return (${selectWriterSource})(${matchSelectOption}).holds(element, expect.value, expect.meaning ?? null, typeof expect['country'] === 'string' ? { country: expect['country'] } : {}) === 'held';
  }
  return \`\${element.value ?? ''}\` === expect.written;
}`)(), 'name', { value: 'nativeAddressReadBack' });
// A TEXT box's read-back, without the dropdown rule's source: this is asked of every row on every read of the settle.
export const nativeAddressTextReadBack = (element, written) => Boolean(element) && element.isConnected === true && element.localName !== 'select' && `${element.value ?? ''}` === written;
const addressReadBack = row => (row.select === true ? row.handle.evaluate(nativeAddressReadBack, row.expect) : row.handle.evaluate(nativeAddressTextReadBack, row.expect.written)).catch(() => false);
// Which of a document's fields the browser marks as filled by its own autofill, by position (booleans only).
export function fieldsAutofilledInDocument() {
  return [...document.querySelectorAll('input:not([type="hidden" i]),select,textarea')].map(element => { try { return element.matches(':autofill'); } catch { return false; } });
}
const isAutofilled = element => { try { return element.matches(':autofill'); } catch { return false; } };

/**
 * Fill the plan's pinned address rows through the browser's autofill. `rows`: each address row as { index, handle, frame,
 * token (what its box is: 'address-line1', 'postal-code', ...), value (the released value), select (the box is a native
 * dropdown), expect: { value, written, meaning, country } }. `scanned`, `guard`, `track`, `release`: as for a card. Returns { filled: Set of the plan indexes
 * the browser filled as the engine would have (possibly none), touched } or { refused: code, touched }.
 */
export async function nativeAddressFill({ page, rows, scanned, guard, track, release, settleMs = 240, preflightMs = 1_000 }) {
  const given = new Map();
  const taken = [];
  for (const row of rows) {
    const name = ADDRESS_FILL_TYPES[row.token];
    const value = `${row.value ?? ''}`;
    // Two boxes of one part must take the same words (a country by code and by name do); else the row is the engine's.
    if (!name || value.trim() === '' || value.length > 512 || (given.has(name) && given.get(name) !== value)) continue;
    given.set(name, value);
    taken.push(row);
  }
  if (!taken.length) return { refused: 'native_fill_unmapped', touched: false };
  const read = new Set(scanned);
  const unscannedField = async () => {
    for (const frame of page.frames()) {
      if (read.has(frame) || frame.isDetached()) continue;
      const fields = await frame.locator('input,select,textarea').count().catch(() => 1);
      if (fields > 0) return true;
    }
    return false;
  };
  if (await unscannedField()) return { refused: 'native_fill_unscanned_frame', touched: false };
  // The browser fills the form of the box it is pointed at: the first row's.
  const anchor = await anchorOf(page, taken[0].frame, taken[0].handle);
  if (!anchor) return { refused: 'native_fill_unavailable', touched: false };
  const held = [];
  try {
    // (A page too large to be read for shadow roots within the limit is left to the engine's own fill, as before.)
    let timer;
    const late = new Promise(resolve => { timer = setTimeout(() => resolve(true), preflightMs); timer.unref?.(); });
    const shadow = await Promise.race([shadowControlInPage(page), late]);
    clearTimeout(timer);
    if (shadow) return { refused: 'native_fill_shadow_field', touched: false };
    const frames = [...read];
    const own = new Map();
    for (const row of taken) {
      const at = await row.handle.evaluate(fieldIndexOf).catch(() => -1);
      if (!own.has(row.frame)) own.set(row.frame, new Set());
      own.get(row.frame).add(at);
    }
    const before = await Promise.all(frames.map(frame => frame.evaluate(fieldsAutofilledInDocument).catch(() => null)));
    if (before.some(flags => !Array.isArray(flags))) return { refused: 'native_fill_unavailable', touched: false };
    // (Fix round 2, S1: each document's own values before the fill, kept in the page, to put a box outside the plan back.)
    held.push(...await Promise.all(frames.map(frame => frame.evaluateHandle(fieldValuesInDocument).catch(() => null))));
    const guardSecret = await guard();
    if (guardSecret !== false) for (const row of taken) await track(row.handle);
    // (EDGEFRAMES F2: marked broker-filled in APC's world of its document, as the engine's own write marks its box.)
    for (const row of taken) await row.handle.evaluate(markBrokerFilled).catch(() => {});
    release();
    try {
      await anchor.session.send('Autofill.trigger', { fieldId: anchor.backendNodeId, frameId: anchor.frameId,
        address: { fields: [...given].map(([name, value]) => ({ name, value })) } });
    } catch { return { refused: 'native_fill_failed', touched: true, possiblyWritten: true }; } // (CARDLADDER R1 review: possibly written; no automatic retry)
    // The values are in place when the call answers; a page's own handlers may still reshape one. Read until every row
    // holds, or two reads 40 ms apart say the same (a row the browser wrote otherwise than the engine would, "United
    // States" for a saved "US", will not come to hold: it is the engine's, and waiting for it is waiting for nothing),
    // or the short settle ends: what holds then is the browser's, the rest is the engine's.
    const started = Date.now();
    let checks = [], last = null;
    for (;;) {
      checks = await Promise.all(taken.map(addressReadBack));
      if (checks.every(Boolean) || Date.now() - started >= settleMs || (last !== null && checks.every((held, index) => held === last[index]))) break;
      last = checks;
      await new Promise(resolve => setTimeout(resolve, 40));
    }
    // Custody: nothing outside the rows given may carry the browser's own mark that did not carry it before.
    // Fix round 2 (the verifier's S1; the owner's "combination of both"): a form with a SECOND box for a part (another
    // city or postal-code box the plan did not pin) was refused whole here, with every box full and nothing said, where
    // the engine's own fill had filled it. Now such a box is PUT BACK to what it held before the browser's fill (in the
    // page, from the page's own snapshot; no value is read out), and the fill goes on: the rows that hold are the
    // browser's, the rest the engine writes, as for any form. Only a box that cannot be put back is still refused, and
    // the refusal then names the rows that hold (`holding`).
    // (The non-author review, D7: the rows are read AGAIN for a refusal that follows a put-back, whose events a page that
    // mirrors boxes may have answered in a planned row; `putBack: 'failed'` only where a put-back was tried and did not hold.)
    let undone = 0, tried = false;
    const refusedOutside = async (putBack = null) => {
      if (tried) checks = await Promise.all(taken.map(addressReadBack));
      return { refused: 'native_fill_outside_plan', touched: true, ...(putBack ? { putBack } : {}),
        holding: taken.filter((row, index) => checks[index] === true).map(row => row.index) };
    };
    for (const [position, frame] of frames.entries()) {
      const now = await frame.evaluate(fieldsAutofilledInDocument).catch(() => null);
      if (!Array.isArray(now)) return refusedOutside();
      const mine = own.get(frame) ?? new Set();
      if (now.length === before[position].length) {
        const outside = now.flatMap((marked, index) => (marked && !before[position][index] && !mine.has(index) ? [index] : []));
        if (!outside.length) continue;
        if (!held[position]) return refusedOutside('failed'); // (no snapshot of that frame to put the box back from)
        tried = true;
        if (await frame.evaluate(fieldsPutBack, [held[position], outside]).catch(() => false) !== true) return refusedOutside('failed');
        undone += outside.length;
        continue;
      }
      // The page added or removed fields in answer (positions no longer compare): no more fields OUTSIDE the rows given
      // may carry the mark than carried it before. (The attack's F13: counted outside the rows on both sides, so a row
      // given that carried the mark before and an outside box that gained it do not cancel out.)
      let rowsMarked = 0;
      for (const row of taken) if (row.frame === frame && await row.handle.evaluate(isAutofilled).catch(() => false)) rowsMarked += 1;
      const rowsMarkedBefore = [...mine].filter(index => before[position][index] === true).length;
      if (now.filter(Boolean).length - rowsMarked > before[position].filter(Boolean).length - rowsMarkedBefore) return refusedOutside();
    }
    if (await unscannedField()) return refusedOutside();
    // (A box put back told the page of its change; a page that mirrors boxes may have answered in a row: read them again.)
    if (undone > 0) checks = await Promise.all(taken.map(addressReadBack));
    return { filled: new Set(taken.filter((row, index) => checks[index] === true).map(row => row.index)), touched: true, ...(undone > 0 ? { undone } : {}) };
  } finally {
    await anchor.session.detach().catch(() => {});
    await Promise.allSettled(held.map(handle => handle?.dispose()));
  }
}

export { nativeReadBack as nativeCardReadBack };
