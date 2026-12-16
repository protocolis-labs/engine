// SIGNUPPW0105 (0.10.5.1, F2 of the 21 Nov sign-up friction trace, reliability-1119/signup-friction/TRACE.md).
//
// A generated password that fits the site's own rules, and a plain report when a submit brings the same form back.
//
// Three halves.
//  - Page side (passwordRulesInDocument, filledFieldsInDocument): each is one self-contained function, evaluated in
//    APC's isolated world of the main document (the runtime's passwordRules and filledFields). They return markup and
//    the page's own words only: a password box's pattern, minlength, maxlength, inputmode, passwordrules and title, the
//    text that describes it, and for a named box whether it is there and empty. Whatever any box holds is cut out of
//    every word read and is never returned.
//  - Pure side (ruleTextRules, passwordPolicy, generateWithinPolicy, formReturnedReport): the rules those facts state,
//    and a value generated within them by the vault's own generator. A pattern is tested here as the browser tests it
//    (anchored, the `v` flag), inside a bounded sandbox: a page's pattern can never hold the owner.
//  - The watch (createFormReturnedWatch): the owner's record of which boxes were filled on which document, and after an
//    act that sends a form, whether the site sent that same form back on a new document (formReturned {says, emptied}).
//
// What never changes here: masking, redaction, the blind-fill guard and its eval pause, the vault's storage and custody.
// No value is read back from a box, returned, journalled or put in a reply: `generated` reports a length, classes and
// where the rules came from; `formReturned` reports the page's words (through the owner's scrubber) and box names.
import { Script, createContext } from 'node:vm';

export const PASSWORD_CLASSES = Object.freeze(['lower', 'upper', 'digits', 'symbols']);
// The vault generator's bounds (src/apc-broker-vault.mjs generatePassword) and its symbols class.
export const PASSWORD_FLOOR = 12;
// ROUND 2 (F2-REVIEW D2, the routing seat's ruling): a value under this many bits is said to be weak (the page's rules are
// still followed: otherwise the account cannot be made).
export const STRENGTH_FLOOR_BITS = 60;
const classWords = (classes, symbols) => {
  const parts = [];
  if (classes.includes('lower') && classes.includes('upper')) parts.push('letters');
  else if (classes.includes('lower')) parts.push('lowercase letters');
  else if (classes.includes('upper')) parts.push('uppercase letters');
  if (classes.includes('digits')) parts.push('digits');
  if (classes.includes('symbols')) parts.push(symbols ? `the symbols ${symbols}` : 'symbols');
  return parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}` : parts[0];
};
const CEILING = 128;
const SITE_MAX_LENGTH = 64;
const SYMBOL_POOL = '!@#$%^&*()-_=+[]{};:,.<>?/~';
// The words a page refuses with (the same list as owner.mjs runFlow's REFUSAL_WORDS).
export const REFUSAL_WORDS = /\b(?:errors?|invalid|required|must|incorrect|wrong|failed|failure|denied|rejected|unable|cannot|can['’]t|not (?:valid|allowed|available|found|supported|recognized)|please (?:enter|provide|select|fill|choose|correct|check|try))\b/iu;

/* eslint-disable no-undef -- the two page-side functions name the document's globals */

/**
 * Page side. The rules a page states for its new password box(es). `argument.fields`: box names to read (optional);
 * otherwise the boxes marked new-password, else the one form holding two password boxes, else the page's one box.
 * @returns {object} facts, JSON only; never a value
 */
export function passwordRulesInDocument(argument) {
  const NODE_LIMIT = 6000;
  const TEXT_LIMIT = 400;
  const text = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const roots = [document];
  const boxes = [];
  let seen = 0, capped = false;
  const walk = (root, depth) => {
    let all;
    try { all = root.querySelectorAll('*'); } catch { return; }
    for (const el of all) {
      if ((seen += 1) > NODE_LIMIT) { capped = true; return; }
      if (['input', 'textarea', 'select'].includes(el.localName)) boxes.push(el);
      if (el.shadowRoot && depth < 8 && roots.length < 64) { roots.push(el.shadowRoot); walk(el.shadowRoot, depth + 1); }
    }
  };
  walk(document, 0);
  const shown = el => {
    if (!el.isConnected) return false;
    try { if (el.closest('[inert], [hidden]')) return false; } catch { /* a root with no closest */ }
    if (el.getClientRects().length === 0) return false;
    const box = el.getBoundingClientRect();
    if (!(box.width >= 2 && box.height >= 2)) return false;
    if (box.right + (globalThis.scrollX || 0) <= 0 || box.bottom + (globalThis.scrollY || 0) <= 0) return false;
    if (getComputedStyle(el).visibility !== 'visible') return false;
    for (let at = el, depth = 0; at && depth < 64; depth += 1) {
      if (at.nodeType === 1 && Number(getComputedStyle(at).opacity) === 0) return false;
      const root = at.parentElement ? null : at.getRootNode?.();
      at = at.parentElement ?? root?.host ?? null;
    }
    return true;
  };
  const disabled = el => { let off = false; try { off = el.matches(':disabled'); } catch { off = el.disabled === true; } return off || el.getAttribute('aria-disabled') === 'true'; };
  const typeOf = el => `${el.type ?? el.getAttribute('type') ?? ''}`.toLowerCase();
  const labelOf = el => {
    const root = el.getRootNode?.() ?? document;
    const labelledBy = text((el.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean).slice(0, 4)
      .map(id => (root.getElementById?.(id) ?? document.getElementById(id))?.textContent ?? '').join(' '));
    const own = text(el.getAttribute('aria-label')) || labelledBy
      || text([...(el.labels ?? [])].slice(0, 2).map(row => row.textContent ?? '').join(' '))
      || text(el.getAttribute('placeholder')) || text(el.getAttribute('title'));
    return (own || text(el.getAttribute('name')) || text(el.getAttribute('id'))).slice(0, 80);
  };
  // What the boxes hold now: cut out of every word read, never returned.
  const held = [];
  for (const el of boxes) { const value = typeof el.value === 'string' ? el.value : ''; if (value.length >= 3 && !held.includes(value)) held.push(value); }
  const cut = words => {
    let out = words;
    for (const value of held) {
      const lowered = value.toLowerCase();
      for (let at = out.toLowerCase().indexOf(lowered); at !== -1; at = out.toLowerCase().indexOf(lowered)) out = `${out.slice(0, at)}[…]${out.slice(at + value.length)}`;
    }
    return out;
  };
  const tokensOf = el => text(el.getAttribute('autocomplete')).toLowerCase().split(' ').filter(Boolean).slice(0, 8);
  const passwords = boxes.filter(el => el.localName === 'input' && typeOf(el) === 'password' && shown(el) && !disabled(el) && el.readOnly !== true);
  // ROUND 2 (F2-REVIEW D3): a PIN, passcode or code box shown as a password box is no new-password target, so its rules
  // stay its own: a one-time-code token, such a word in its name, id, placeholder or label, or a short
  // maxlength the other password boxes do not share.
  const PIN_WORDS = /(?:^|[^\p{L}])(?:pins?|passcodes?|pass[\s_-]?codes?|otp|one[\s_-]?time|security[\s_-]?codes?|cvv|cvc|codes?)(?:[^\p{L}]|$)/iu;
  const maxlengthOf = el => { const value = el.getAttribute('maxlength'); return value !== null && /^\s*\d{1,4}\s*$/u.test(value) ? Number(value) : Infinity; };
  const pinSigns = el => tokensOf(el).includes('one-time-code')
    || [el.getAttribute('name'), el.getAttribute('id'), el.getAttribute('placeholder'), labelOf(el)].some(words => PIN_WORDS.test(`${words ?? ''}`))
    || (maxlengthOf(el) <= 8 && passwords.some(other => other !== el && maxlengthOf(other) > 8));
  // A lone password box remains a target. Compare PIN signs only with boxes of its form.
  const pinLike = el => pinSigns(el) && passwords.some(other => other !== el && (other.form ?? null) === (el.form ?? null) && !pinSigns(other));
  const candidates = passwords.filter(el => !pinLike(el));
  const wanted = (Array.isArray(argument?.fields) ? argument.fields : []).filter(name => typeof name === 'string' && name.trim()).slice(0, 8);
  const folded = value => text(value).toLowerCase();
  let targets = [], ambiguous = false;
  if (wanted.length) {
    targets = passwords.filter(el => wanted.some(name => el.getAttribute('name') === name || el.getAttribute('id') === name || folded(labelOf(el)) === folded(name)));
  } else {
    // The new-password box(es); else the one password-and-confirm pair of a form; else the page's one password box.
    const fresh = candidates.filter(el => tokensOf(el).includes('new-password'));
    if (fresh.length) targets = fresh;
    else {
      const byForm = new Map();
      for (const el of candidates) { const form = el.form ?? null; if (!byForm.has(form)) byForm.set(form, []); byForm.get(form).push(el); }
      const pairs = [...byForm.values()].filter(group => group.length >= 2);
      if (pairs.length === 1 && pairs[0].length === 2) targets = pairs[0];
      else if (pairs.length === 0 && candidates.length === 1) targets = candidates;
      else ambiguous = candidates.length > 0;
    }
  }
  const attribute = (el, name, limit = 80) => { const value = el.getAttribute(name); return value === null || value === '' ? null : text(value).slice(0, limit); };
  const count = el => name => { const value = el.getAttribute(name); return value !== null && /^\s*\d{1,4}\s*$/u.test(value) ? Number(value) : null; };
  const controls = 'input, textarea, select, button';
  const nonEntryTypes = new Set(['hidden', 'submit', 'button', 'image', 'reset', 'checkbox', 'radio', 'file', 'range', 'color']);
  const isEntry = node => ['textarea', 'select'].includes(node.localName)
    || (node.localName === 'input' && !nonEntryTypes.has(typeOf(node)));
  // Descriptions and labels explicitly owned by other fields can be outside
  // those fields' rows. Do not ingest them through an ancestor's aggregate text.
  const foreignTextHolders = new Set();
  for (const box of boxes) {
    if (targets.includes(box)) continue;
    for (const attr of ['aria-describedby', 'aria-labelledby']) {
      const ids = text(box.getAttribute(attr));
      if (!ids) continue;
      const root = box.getRootNode?.() ?? document;
      for (const id of ids.split(' ').slice(0, 4)) {
        for (let node = root.getElementById?.(id); node && !foreignTextHolders.has(node); node = node.parentElement) foreignTextHolders.add(node);
      }
    }
  }
  const otherField = holder => foreignTextHolders.has(holder)
    || [...holder.querySelectorAll(controls)].some(node => isEntry(node) && !targets.includes(node) && shown(node))
    || [...holder.querySelectorAll('label')].some(label => {
      const id = label.getAttribute('for');
      if (!id) return false;
      const box = label.getRootNode().getElementById?.(id);
      return !box || (isEntry(box) && !targets.includes(box) && shown(box));
    });
  const caption = node => node && !node.querySelectorAll(controls).length && /[:：]$/u.test(text(node.textContent));
  const namesPassword = words => /\bpass(?:word|phrase)s?\b/iu.test(words);
  const passwordHeading = node => caption(node) && namesPassword(node.textContent);
  const namesOtherField = /\b(?:user\s?names?|login(?:\s?names?)?|e-?mails?|pins?|passcodes?|pass\s?codes?|codes?|zip|postal|phone|verification|captcha|security\s+questions?|names?|address(?:es)?|birth|dates?)\b/iu;
  const groupText = words => text(words).split(/(?<=[.!?])\s+/u).filter(line => namesPassword(line) || !namesOtherField.test(line)).join(' ');
  // Flat groups can have either label elements or plain text captions. Require a
  // password heading before this group and an independently captioned entry after it.
  const flatCaption = el => {
    const parent = el.parentElement;
    if (!parent || ['body', 'html'].includes(parent.localName)) return '';
    const contents = parent.childNodes ?? parent.children;
    if (contents.length > NODE_LIMIT) return '';
    const siblings = [...contents];
    const index = siblings.indexOf(el);
    const previous = siblings.slice(0, index).reverse().find(node => node.nodeType === 3
      ? /[:：]$/u.test(text(node.textContent)) : node.localName !== 'br' && !targets.includes(node));
    if (previous?.nodeType === 3) {
      if (!/\bpass(?:word|phrase)s?\s*[:：]$/iu.test(text(previous.textContent))) return '';
    } else {
      if (previous?.localName !== 'label') return '';
      const forId = previous.getAttribute('for');
      if (forId ? !targets.some(target => target.getAttribute('id') === forId) : !passwordHeading(previous)) return '';
    }
    const after = siblings.slice(index + 1);
    const boundary = after.findIndex(node => node.nodeType === 1 && node.localName !== 'br');
    if (boundary < 0) return '';
    const next = after[boundary];
    const trailing = after.slice(0, boundary).map(node => text(node.textContent)).filter(Boolean);
    if (next.localName === 'label') {
      const id = next.getAttribute('for');
      const box = next.control ?? (id ? next.getRootNode().getElementById?.(id) : next.querySelectorAll(controls)[0]);
      if (!box || !isEntry(box) || targets.includes(box)) return '';
    } else {
      // The last text node can hold both the rule and the following field's caption.
      const heading = /(?:^|\s)[\p{L}][\p{L}\p{N}_-]*\s*[:：]$/u;
      if (!isEntry(next) || targets.includes(next) || !heading.test(trailing.at(-1) ?? '')) return '';
      trailing[trailing.length - 1] = trailing.at(-1).replace(heading, '');
    }
    // A caption after the input (for example, a confirmation label) identifies
    // which group the following bare text describes. Without it, abstain.
    const ownLabel = trailing.findIndex(namesPassword);
    return ownLabel < 0 ? '' : trailing.slice(ownLabel).map(groupText).join(' ');
  };
  // Some tables continue a labelled group down its heading column. Only the cell
  // directly below that heading belongs to it; the next heading starts a separate field.
  const columnCaption = el => {
    const row = el.closest('tr');
    if (!row || otherField(row)) return '';
    const cells = [...row.children];
    if (!passwordHeading(cells[0]) || !cells[0].matches('th, td')) return '';
    if (!row.parentElement || row.parentElement.children.length > NODE_LIMIT) return '';
    const rows = [...row.parentElement.children];
    const next = rows[rows.indexOf(row) + 1];
    if (next?.localName !== 'tr') return '';
    const [hint, nextHeading, ...rest] = next.children;
    if (!hint?.matches('td, th') || foreignTextHolders.has(hint) || hint.querySelectorAll(controls + ', label').length
      || !caption(nextHeading) || !rest.some(cell => cell.querySelectorAll(controls).length)) return '';
    return groupText(hint.textContent);
  };
  const ruleTexts = el => {
    const out = [];
    const add = words => { const said = cut(text(words)).slice(0, TEXT_LIMIT); if (said && !out.includes(said)) out.push(said); };
    add(el.getAttribute('title'));
    const root = el.getRootNode?.() ?? document;
    for (const id of text(el.getAttribute('aria-describedby')).split(' ').filter(Boolean).slice(0, 4)) {
      const node = root.getElementById?.(id) ?? document.getElementById(id);
      if (node) add(node.innerText ?? node.textContent);
    }
    add(labelOf(el));
    // The nearest holder of this box that holds no box but the targets: its row (at most four up, never past its form).
    let holder = null;
    for (let at = el.parentElement, depth = 0; at && depth < 4; at = at.parentElement, depth += 1) {
      if (['form', 'body', 'html'].includes(at.localName)) break;
      if (otherField(at)) break;
      holder = at;
    }
    if (holder) add(holder.innerText ?? holder.textContent);
    add(flatCaption(el));
    add(columnCaption(el));
    return out.slice(0, 12);
  };
  return { v: 1, origin: `${globalThis.location?.origin ?? ''}`, capped, ambiguous, passwordBoxes: passwords.length,
    boxes: targets.slice(0, 4).map(el => {
      const pattern = el.getAttribute('pattern');
      const of = count(el);
      return { name: attribute(el, 'name'), id: attribute(el, 'id'), label: labelOf(el), tokens: tokensOf(el),
        pattern: pattern !== null && pattern !== '' && pattern.length <= 512 ? pattern : null,
        patternSkipped: pattern !== null && pattern.length > 512,
        minlength: of('minlength'), maxlength: of('maxlength'), inputmode: attribute(el, 'inputmode'),
        passwordrules: attribute(el, 'passwordrules', 512), texts: ruleTexts(el) };
    }) };
}

/**
 * Page side. For each named box (by exact name or id first, as the private fill pins it, else by its label): whether it
 * is shown on this document and whether it is empty. With it, the page's own words of refusal beside those boxes and in
 * its alerts, every box's content cut out.
 * @returns {{v: number, fields: Array<{name: string, found: boolean, empty: boolean}>, said: string[]}}
 */
export function filledFieldsInDocument(argument) {
  const NODE_LIMIT = 6000;
  const text = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const REFUSAL = /\b(?:errors?|invalid|required|must|incorrect|wrong|failed|failure|denied|rejected|unable|cannot|can['’]t|not (?:valid|allowed|available|found|supported|recognized)|please (?:enter|provide|select|fill|choose|correct|check|try)|only|allowed|too (?:short|long|weak))\b/iu;
  const roots = [document];
  const boxes = [], alerts = [];
  let seen = 0;
  const walk = (root, depth) => {
    let all;
    try { all = root.querySelectorAll('*'); } catch { return; }
    for (const el of all) {
      if ((seen += 1) > NODE_LIMIT) return;
      if (['input', 'textarea', 'select'].includes(el.localName)) boxes.push(el);
      else if (el.getAttribute('role') === 'alert' || ['assertive', 'polite'].includes(el.getAttribute('aria-live'))) alerts.push(el);
      if (el.shadowRoot && depth < 8 && roots.length < 64) { roots.push(el.shadowRoot); walk(el.shadowRoot, depth + 1); }
    }
  };
  walk(document, 0);
  const shown = el => {
    if (!el.isConnected) return false;
    try { if (el.closest('[inert], [hidden]')) return false; } catch { /* a root with no closest */ }
    if (el.getClientRects().length === 0) return false;
    const box = el.getBoundingClientRect();
    if (!(box.width >= 2 && box.height >= 2)) return false;
    return getComputedStyle(el).visibility === 'visible';
  };
  const typeOf = el => `${el.type ?? el.getAttribute('type') ?? ''}`.toLowerCase();
  const labelOf = el => {
    const root = el.getRootNode?.() ?? document;
    const labelledBy = text((el.getAttribute('aria-labelledby') ?? '').split(/\s+/u).filter(Boolean).slice(0, 4)
      .map(id => (root.getElementById?.(id) ?? document.getElementById(id))?.textContent ?? '').join(' '));
    return (text(el.getAttribute('aria-label')) || labelledBy
      || text([...(el.labels ?? [])].slice(0, 2).map(row => row.textContent ?? '').join(' '))
      || text(el.getAttribute('placeholder')) || text(el.getAttribute('title'))).slice(0, 80);
  };
  const held = [];
  for (const el of boxes) { const value = typeof el.value === 'string' ? el.value : ''; if (value.length >= 3 && !held.includes(value)) held.push(value); }
  const cut = words => {
    let out = words;
    for (const value of held) {
      const lowered = value.toLowerCase();
      for (let at = out.toLowerCase().indexOf(lowered); at !== -1; at = out.toLowerCase().indexOf(lowered)) out = `${out.slice(0, at)}[…]${out.slice(at + value.length)}`;
    }
    return out;
  };
  const NOT_FILLED = ['hidden', 'submit', 'button', 'image', 'reset', 'checkbox', 'radio', 'file'];
  const fillable = boxes.filter(el => shown(el) && (el.localName !== 'input' || !NOT_FILLED.includes(typeOf(el))));
  const folded = value => text(value).toLowerCase();
  const names = (Array.isArray(argument?.names) ? argument.names : []).filter(name => typeof name === 'string' && name.trim()).slice(0, 32);
  const said = [];
  const say = words => { const line = cut(text(words)).slice(0, 200); if (line && !said.includes(line) && said.length < 4) said.push(line); };
  const fields = names.map(name => {
    let matches = fillable.filter(el => el.getAttribute('name') === name || el.getAttribute('id') === name);
    if (!matches.length) matches = fillable.filter(el => folded(labelOf(el)) === folded(name));
    if (!matches.length) return { name, found: false, empty: false };
    for (const el of matches.slice(0, 2)) {
      const root = el.getRootNode?.() ?? document;
      for (const id of text(el.getAttribute('aria-errormessage')).split(' ').filter(Boolean).slice(0, 2)) {
        const node = root.getElementById?.(id) ?? document.getElementById(id);
        if (node && shown(node)) say(node.innerText ?? node.textContent);
      }
      // The box's own row: its lines of refusal (a small inline error with no role at all).
      const row = el.parentElement && !['form', 'body', 'html'].includes(el.parentElement.localName) ? el.parentElement : null;
      if (row) for (const line of `${row.innerText ?? row.textContent ?? ''}`.split(/\n|(?<=[.!?])\s+/u).map(text)) if (line.length <= 200 && REFUSAL.test(line)) say(line);
    }
    return { name, found: true, empty: matches.every(el => (typeof el.value === 'string' ? el.value : '').length === 0) };
  });
  for (const node of alerts) if (shown(node)) say(node.innerText ?? node.textContent);
  return { v: 1, fields, said };
}

/* eslint-enable no-undef */

// ---- the pure side ----------------------------------------------------------------------------------------------

const NUMBER = '(\\d{1,3})';
const UNIT = '(?:characters?|chars?)';
const LENGTH_RULES = [
  [new RegExp(`\\b${NUMBER}\\s*(?:-|–|—|to)\\s*${NUMBER}\\s*${UNIT}\\b`, 'iu'), match => ({ min: +match[1], max: +match[2] })],
  [new RegExp(`\\bbetween\\s+${NUMBER}\\s+(?:and|-|to)\\s+${NUMBER}\\s*${UNIT}`, 'iu'), match => ({ min: +match[1], max: +match[2] })],
  [new RegExp(`\\b(?:at\\s+least|minimum(?:\\s+of)?|min\\.?|no\\s+(?:fewer|less)\\s+than|not\\s+(?:fewer|less)\\s+than)\\s+${NUMBER}\\s*${UNIT}`, 'iu'), match => ({ min: +match[1] })],
  [new RegExp(`\\b${NUMBER}\\s*(?:\\+|or\\s+more)\\s*${UNIT}`, 'iu'), match => ({ min: +match[1] })],
  [new RegExp(`\\b${NUMBER}\\s*${UNIT}\\s+(?:minimum|min\\b|or\\s+(?:more|longer))`, 'iu'), match => ({ min: +match[1] })],
  [new RegExp(`\\b(?:at\\s+most|maximum(?:\\s+of)?|max\\.?|no\\s+more\\s+than|not\\s+more\\s+than|up\\s+to|no\\s+longer\\s+than)\\s+${NUMBER}\\s*${UNIT}`, 'iu'), match => ({ max: +match[1] })],
  [new RegExp(`(?<!no\\s|not\\s)\\b(?:fewer|less)\\s+than\\s+${NUMBER}\\s*${UNIT}`, 'iu'), match => ({ max: +match[1] - 1 })],
  [new RegExp(`\\b${NUMBER}\\s*${UNIT}\\s+(?:or\\s+(?:fewer|less)|max(?:imum)?\\b)`, 'iu'), match => ({ max: +match[1] })],
];
// "Only these": each names the classes left, and the words said back in `found`.
const ONLY_RULES = [
  [/\bonly\b[^,;:]{0,30}?\b(?:english\s+|latin\s+)?letters?\b[^,;:]{0,15}?\b(?:and|&|or|plus)\s+(?:numbers?|digits?|numerals?)\b/iu, ['lower', 'upper', 'digits'], 'letters and numbers only'],
  [/\bletters?\s+(?:and|&|or)\s+(?:numbers?|digits?|numerals?)\s+only\b/iu, ['lower', 'upper', 'digits'], 'letters and numbers only'],
  [/\b(?:only\s+alpha-?numeric|alpha-?numeric\s+(?:characters?\s+)?only|must\s+be\s+alpha-?numeric)\b/iu, ['lower', 'upper', 'digits'], 'letters and numbers only'],
  [/\bonly\s+lower-?\s?case\s+letters?\s+(?:and|&|or)\s+(?:numbers?|digits?)\b|\blower-?\s?case\s+letters?\s+(?:and|&)\s+(?:numbers?|digits?)\s+only\b/iu, ['lower', 'digits'], 'lowercase letters and numbers only'],
  [/\b(?:only\s+lower-?\s?case(?:\s+letters?)?|lower-?\s?case(?:\s+letters?)?\s+only)\b(?!\s+(?:and|&|or))/iu, ['lower'], 'lowercase only'],
  [/\b(?:letters\s+only|only\s+letters)\b(?!\s*(?:,|and|&|or|plus|\+))/iu, ['lower', 'upper'], 'letters only'],
  [/\b(?:(?<!letters\s(?:and|&|or)\s)(?:digits|numbers|numerals)\s+only|only\s+(?:digits|numbers|numerals)\b(?!\s*(?:,|and|&|or))|numeric\s+only|must\s+be\s+(?:all\s+)?(?:digits|numeric|numbers))\b/iu, ['digits'], 'digits only'],
];
const NEGATED_SYMBOLS = [
  /\b(?:no|not|never|cannot|can['’]t|without|mustn['’]t|must\s+not|may\s+not|do\s+not|don['’]t|does\s+not|doesn['’]t)\s+(?:\w+\s+){0,3}?(?:special\s+characters?|symbols?|punctuation|non-alpha-?numeric)/iu,
  /\b(?:special\s+characters?|symbols?|punctuation)\s+(?:are\s+|is\s+)?(?:not\s+(?:allowed|permitted|accepted|supported)|disallowed|prohibited|forbidden)/iu,
];
const REQUIRE_LEAD = '\\b(?:at\\s+least\\s+(?:one|1|a|an)|must\\s+(?:also\\s+)?(?:contain|include|have|use)|requires?|needs?|include|including|contains?|containing|with)\\b[^,;:.]{0,40}?';
const REQUIRE_RULES = [
  [new RegExp(`${REQUIRE_LEAD}\\b(?:special\\s+characters?|symbols?|non-alpha-?numeric|punctuation(?:\\s+marks?)?)`, 'iu'), 'symbols', 'must include a symbol'],
  [new RegExp(`${REQUIRE_LEAD}\\b(?:numbers?|digits?|numerals?|numeric\\s+characters?)\\b`, 'iu'), 'digits', 'must include a number'],
  [new RegExp(`${REQUIRE_LEAD}\\b(?:upper-?\\s?case|capital)(?:\\s+letters?)?\\b`, 'iu'), 'upper', 'must include an uppercase letter'],
  [new RegExp(`${REQUIRE_LEAD}\\b(?:lower-?\\s?case|small)(?:\\s+letters?)?\\b`, 'iu'), 'lower', 'must include a lowercase letter'],
];
const NEGATION = /\b(?:no|not|never|cannot|can['’]t|without|mustn['’]t|don['’]t|doesn['’]t)\b/iu;
// ROUND 2 (the arXiv text: "Must be made up of letters, digits, and underscores"): every character is one of the kinds
// listed, the symbols named and no other. The list is read item by item and stops at the first item it does not know (a
// subset of what the page allows is always allowed).
const COMPOSED = /\b(?:(?:made|built)\s+up\s+of|consist(?:s|ing)?\s+(?:only\s+)?of|composed\s+(?:only\s+)?of)\s+(?:only\s+)?(.{1,120})$/iu;
const NAMED_SYMBOLS = [[/^underscores?\b/u, '_', 'underscores'], [/^(?:hyphens?|dashes?)\b/u, '-', 'hyphens'],
  [/^(?:periods?|dots?|full\s+stops?)\b/u, '.', 'periods'], [/^at\s+signs?\b/u, '@', 'at signs']];
function composedOf(clause) {
  const match = COMPOSED.exec(clause);
  if (!match) return null;
  const kinds = new Set(), symbols = new Set(), words = [];
  for (const raw of match[1].split(/\s*(?:,|\band\b|\bor\b|&)\s*/u)) {
    const item = raw.replace(/[.!?:;]+$/u, '').trim().toLowerCase();
    if (!item) continue;
    // A known kind at the item's start; any words after it end the list (a run-together "underscores Verification").
    const letters = /^(?:(lower|upper)-?\s?case\s+)?(?:english\s+|latin\s+)?letters?\b/u.exec(item);
    const digits = letters ? null : /^(?:numbers?|digits?|numerals?)\b/u.exec(item);
    const symbol = letters || digits ? null : NAMED_SYMBOLS.map(([rule, character, word]) => [rule.exec(item), character, word]).find(([found]) => found);
    let taken;
    if (letters) {
      if (letters[1] !== 'upper') kinds.add('lower');
      if (letters[1] !== 'lower') kinds.add('upper');
      words.push(letters[1] ? `${letters[1]}case letters` : 'letters');
      taken = letters[0];
    } else if (digits) { kinds.add('digits'); words.push('digits'); taken = digits[0]; }
    else if (symbol) { symbols.add(symbol[1]); words.push(symbol[2]); taken = symbol[0][0]; }
    else break;
    if (item.slice(taken.length).trim()) break;
  }
  if (!kinds.size) return null;
  return { kinds: [...kinds], symbols: [...symbols].sort().join(''),
    label: `${words.length > 1 ? `${words.slice(0, -1).join(', ')} and ${words.at(-1)}` : words[0]} only` };
}

/**
 * The rules a page's own words state about a password: lengths, the classes it allows or asks for, a listed set of
 * symbols. A small generic vocabulary; no site's words. `found`: what was understood, in APC's words.
 * @param {string} words
 * @returns {{min: number|null, max: number|null, forbid: string[], require: string[], symbols: string|null, found: string[]}}
 */
export function ruleTextRules(words) {
  const all = `${words ?? ''}`.normalize('NFKC').slice(0, 8_000);
  const out = { min: null, max: null, forbid: [], require: [], symbols: null, found: [] };
  const found = label => { if (!out.found.includes(label)) out.found.push(label); };
  const forbid = name => { if (!out.forbid.includes(name)) out.forbid.push(name); };
  // A listed set of symbols, read on the whole text (a list holds commas and full stops).
  const listed = /(?:special\s+characters?|symbols?|allowed|permitted|following)[^()[\]\n]{0,40}?[([]\s*([^()[\]\n]{2,60}?)\s*[)\]]|(?:special\s+characters?|symbols?)\s*(?:allowed|permitted|are|include|:)\s*:?\s*((?:[!@#$%^&*()\-_=+[\]{};:,.<>?/~'"`|\\]\s*){2,})/iu.exec(all);
  if (listed) {
    const group = (listed[1] ?? listed[2] ?? '').replace(/[\s,]+/gu, '');
    const ours = [...new Set([...group].filter(ch => SYMBOL_POOL.includes(ch)))].sort().join('');
    if (ours.length >= 2 && ours.length >= group.length * 0.8) { out.symbols = ours; found(`symbols ${ours}`); }
  }
  for (const clause of all.split(/\n|[;•·|]|(?<=[.!?])\s+/u).map(line => line.replace(/\s+/gu, ' ').trim()).filter(Boolean)) {
    for (const [rule, read] of LENGTH_RULES) {
      const match = rule.exec(clause);
      if (!match) continue;
      const { min, max } = read(match);
      if (Number.isSafeInteger(min) && min > 0) { out.min = Math.max(out.min ?? 0, min); }
      if (Number.isSafeInteger(max) && max > 0) { out.max = out.max === null ? max : Math.min(out.max, max); }
      found(min !== undefined && max !== undefined ? `${min}-${max} characters` : min !== undefined ? `at least ${min} characters` : `at most ${max} characters`);
    }
    let only = false;
    for (const [rule, left, label] of ONLY_RULES) {
      if (!rule.test(clause)) continue;
      only = true;
      for (const name of PASSWORD_CLASSES) if (!left.includes(name)) forbid(name);
      found(label);
      break;
    }
    const composed = only ? null : composedOf(clause);
    if (composed) {
      only = true;
      for (const name of ['lower', 'upper', 'digits']) if (!composed.kinds.includes(name)) forbid(name);
      if (composed.symbols) out.symbols = out.symbols === null ? composed.symbols : [...out.symbols].filter(ch => composed.symbols.includes(ch)).join('');
      else forbid('symbols');
      found(composed.label);
    }
    let negatedSymbols = false;
    if (NEGATED_SYMBOLS.some(rule => rule.test(clause))) { negatedSymbols = true; forbid('symbols'); found('no symbols'); }
    if (only) continue;
    for (const [rule, name, label] of REQUIRE_RULES) {
      const match = rule.exec(clause);
      if (!match || NEGATION.test(match[0]) || (name === 'symbols' && negatedSymbols)) continue;
      if (!out.require.includes(name)) out.require.push(name);
      found(label);
    }
  }
  return out;
}

// The `passwordrules` attribute (required: …; allowed: …; minlength: N; maxlength: N).
function passwordRulesAttribute(value) {
  const out = { min: null, max: null, allowed: null, require: [], symbols: null };
  const CLASS = { lower: ['lower'], upper: ['upper'], digit: ['digits'], special: ['symbols'], 'ascii-printable': PASSWORD_CLASSES, unicode: PASSWORD_CLASSES };
  const allowed = new Set();
  let symbols = '';
  for (const rule of `${value ?? ''}`.split(';')) {
    const at = rule.indexOf(':');
    if (at < 0) continue;
    const name = rule.slice(0, at).trim().toLowerCase();
    const body = rule.slice(at + 1).trim();
    if (name === 'minlength' && /^\d{1,3}$/u.test(body)) out.min = Number(body);
    else if (name === 'maxlength' && /^\d{1,3}$/u.test(body)) out.max = Number(body);
    else if (name === 'required' || name === 'allowed') {
      const named = [];
      for (const part of body.match(/\[[^\]]*\]|[^,\s]+/gu) ?? []) {
        if (part.startsWith('[')) {
          const chars = [...part.slice(1, -1)].filter(ch => SYMBOL_POOL.includes(ch)).join('');
          if (chars) { symbols += chars; named.push('symbols'); }
        } else for (const one of CLASS[part.toLowerCase()] ?? []) named.push(one);
      }
      for (const one of named) allowed.add(one);
      if (name === 'required' && new Set(named).size === 1) out.require.push(named[0]);
    }
  }
  if (allowed.size) out.allowed = [...allowed];
  if (symbols) out.symbols = [...new Set(symbols)].sort().join('');
  return out;
}

// Compute a length envelope in generated (ASCII) characters. Sequences add widths,
// alternatives take their union and a quantifier multiplies its atom's width.
// The VM still decides acceptance. Backreferences and string sets have unknown width.
function patternLengthBounds(pattern) {
  if (pattern.length > 512) return { min: 0, max: Infinity };
  const tokens = pattern.match(/\\(?:[pPu]\{[^}]*\}|u[\da-fA-F]{4}|x[\da-fA-F]{2}|c[A-Za-z]|k<[^>]*>|[1-9]\d*|.)|\(\?(?:<[!=]|<[^>]+>|[=!]|[ims-]*:)|\{\d+(?:,\d*)?\}|./gsu);
  let at = 0;
  const number = digits => Math.min(Number(digits), CEILING + 1);
  function alternatives() {
    let min = Infinity, max = 0, needed = Infinity, endLimit = 0;
    for (;;) {
      let low = 0, high = 0, assertedMin = 0, assertedMax = Infinity;
      while (at < tokens.length && ![')', '|'].includes(tokens[at])) {
        const atom = tokens[at++];
        let least = 1, most = 1, mustSee = 0, endsWithin = Infinity;
        if (atom.startsWith('(')) {
          const group = alternatives();
          at++; // closing parenthesis; the browser expression was already validated
          if (['(?=', '(?!', '(?<=', '(?<!'].includes(atom)) {
            if (atom === '(?=') { mustSee = group.needed; endsWithin = group.endLimit; }
            least = most = 0;
          } else {
            least = group.min; most = group.max;
            mustSee = group.needed; endsWithin = group.endLimit;
          }
        } else if (atom === '[') {
          let depth = 1;
          while (at < tokens.length && depth) {
            const item = tokens[at++];
            if (item === '[') depth++;
            if (item === ']') depth--;
            if (item === '\\q') { least = 0; most = Infinity; }
          }
        } else if (['^', '$', '\\b', '\\B'].includes(atom)) {
          least = most = 0;
          if (atom === '$') endsWithin = 0;
        } else if (/^\\(?:[1-9]|k<)/u.test(atom)) {
          least = 0; most = Infinity;
        }
        const repeat = tokens[at];
        if (repeat && (['?', '*', '+'].includes(repeat) || repeat.startsWith('{'))) {
          at++;
          if (tokens[at] === '?') at++; // lazy and greedy repeats have the same bounds
          let from = repeat === '+' ? 1 : 0;
          let to = repeat === '?' ? 1 : Infinity;
          if (repeat.startsWith('{')) {
            const [lower, upper = lower] = repeat.slice(1, -1).split(',');
            from = number(lower);
            to = upper === '' ? Infinity : number(upper);
          }
          if (from === 0) { mustSee = 0; endsWithin = Infinity; }
          least = from === 0 ? 0 : least * from;
          most = most === 0 || to === 0 ? 0 : most * to;
        }
        // An assertion can inspect the suffix outside its group without consuming it.
        assertedMin = Math.max(assertedMin, low + mustSee);
        assertedMax = Math.min(assertedMax, high + endsWithin);
        low += least;
        high += most;
      }
      min = Math.min(min, low);
      max = Math.max(max, Math.min(high, assertedMax));
      needed = Math.min(needed, Math.max(low, assertedMin));
      endLimit = Math.max(endLimit, assertedMax);
      if (tokens[at] !== '|') break;
      at++;
    }
    return { min, max, needed, endLimit };
  }
  const bounds = alternatives();
  return { min: bounds.needed, max: bounds.max };
}

/**
 * The policy a value is generated within: the page's rules (`read`, from passwordRulesInDocument, or {unread: why}),
 * the words the site said when it refused one (`rejection`), the agent's own `asked` {length, classes}, and today's
 * default (`fallback`). Rules that conflict, or that cannot be read, keep today's default, and the note says so.
 */
export function passwordPolicy(read, { asked = {}, fallback = {}, rejection = null } = {}) {
  const askedClasses = Array.isArray(asked?.classes) ? asked.classes : undefined;
  const wasAsked = asked?.length !== undefined || askedClasses !== undefined;
  const length = asked?.length ?? fallback.length ?? 20;
  const classes = askedClasses ?? fallback.classes ?? PASSWORD_CLASSES;
  const base = { length, classes: [...(Array.isArray(classes) ? classes : [])], from: wasAsked ? 'asked' : 'default',
    words: `${wasAsked ? 'generated as asked' : "generated with APC's default"} (${length} characters: ${Array.isArray(classes) ? classes.join(', ') : 'default classes'})` };
  const kept = (readFlag, found, note) => ({ ok: false, read: readFlag, length, classes, symbols: null, patterns: [], required: [],
    from: base.from, found, base, ...(note ? { note } : {}) });
  // An agent's own policy the generator refuses is refused as before: the generator says why.
  if (!Array.isArray(classes) || !classes.length || classes.some(name => !PASSWORD_CLASSES.includes(name))
    || !Number.isSafeInteger(length) || length < PASSWORD_FLOOR || length > CEILING) return kept(false, [], null);
  const boxes = Array.isArray(read?.boxes) ? read.boxes : [];
  // What the site said when it sent the form back: only its lines that name the password (ROUND 2, F2-REVIEW D3: an image
  // check's "Letters only.", a ZIP code's "digits only" or "Verification field is required" are no rule for it).
  const refused = typeof rejection === 'string' && rejection.trim() ? rejection.slice(0, 2_000).split(/\s+·\s+|\n/u)
    .filter(line => /\bpass(?:word|phrase)s?\b/iu.test(line)).join('\n') || null : null;
  const readFlag = boxes.length > 0;
  if (!readFlag && !refused) {
    const why = typeof read?.unread === 'string' ? read.unread : read?.ambiguous ? 'the page shows password boxes in more than one form'
      : read && typeof read === 'object' ? 'the page shows no password box' : 'the page did not answer';
    return kept(false, [], `the page's password rules could not be read (${why}); ${base.words}`);
  }
  const found = [];
  const note = label => { if (!found.includes(label)) found.push(label); };
  const sources = new Set();
  let min = null, max = null, symbols = null;
  let allowed = new Set(PASSWORD_CLASSES);
  const required = new Set();
  const patterns = [];
  const atLeast = n => { min = min === null ? n : Math.max(min, n); };
  const atMost = n => { max = max === null ? n : Math.min(max, n); };
  const narrow = list => { allowed = new Set([...allowed].filter(name => list.includes(name))); };
  const symbolsOnly = list => { symbols = symbols === null ? list : [...symbols].filter(ch => list.includes(ch)).join(''); };
  for (const box of boxes) {
    if (Number.isSafeInteger(box.minlength) && box.minlength > 0) { atLeast(box.minlength); note(`minlength ${box.minlength}`); sources.add('attributes'); }
    if (Number.isSafeInteger(box.maxlength) && box.maxlength > 0) { atMost(box.maxlength); note(`maxlength ${box.maxlength}`); sources.add('attributes'); }
    // ROUND 2 (F2-REVIEW D2): inputmode is a keyboard hint, not a rule: it never narrows the classes.
    if (typeof box.passwordrules === 'string' && box.passwordrules.trim()) {
      const stated = passwordRulesAttribute(box.passwordrules);
      if (stated.min !== null) atLeast(stated.min);
      if (stated.max !== null) atMost(stated.max);
      if (stated.allowed) narrow(stated.allowed);
      for (const name of stated.require) required.add(name);
      if (stated.symbols) symbolsOnly(stated.symbols);
      note('passwordrules'); sources.add('attributes');
    }
    if (typeof box.pattern === 'string' && box.pattern !== '') {
      try {
        new RegExp(`^(?:${box.pattern})$`, 'v');
      } catch { note('pattern ignored (invalid, as the browser ignores it)'); continue; }
      if (!patterns.includes(box.pattern)) {
        patterns.push(box.pattern);
        const bounds = patternLengthBounds(box.pattern);
        atLeast(bounds.min);
        if (Number.isFinite(bounds.max)) atMost(bounds.max);
      }
      note('pattern');
    } else if (box.patternSkipped === true) note('pattern ignored (too long)');
  }
  const said = ruleTextRules([...boxes.flatMap(box => (Array.isArray(box.texts) ? box.texts : [])), ...(refused ? [refused] : [])].join('\n'));
  if (said.found.length) { sources.add('rule text'); for (const label of said.found) note(label); }
  if (said.min !== null) atLeast(said.min);
  if (said.max !== null) atMost(said.max);
  for (const name of said.forbid) allowed.delete(name);
  for (const name of said.require) required.add(name);
  if (said.symbols) symbolsOnly(said.symbols);
  if (symbols !== null && symbols.length === 0) allowed.delete('symbols');
  const named = list => [...list].join(', ');
  const missing = [...required].filter(name => !allowed.has(name));
  const conflict = missing.length ? `it asks for ${named(missing)} but allows only ${allowed.size ? named(allowed) : 'none of the classes APC generates'}`
    : allowed.size === 0 ? 'it allows none of the classes APC generates'
      : max !== null && max < PASSWORD_FLOOR ? `it allows at most ${max} characters, below APC's floor of ${PASSWORD_FLOOR}`
        : min !== null && max !== null && min > max ? `it asks for at least ${min} and at most ${max} characters`
          : min !== null && min > CEILING ? `it asks for at least ${min} characters, above APC's ceiling of ${CEILING}` : null;
  if (conflict) return { ...kept(readFlag, found, `the page's password rules conflict: ${conflict}; ${base.words}: the site may refuse it`), conflict };
  let chosen = classes.filter(name => allowed.has(name));
  for (const name of required) if (!chosen.includes(name)) chosen.push(name);
  if (!chosen.length) chosen = PASSWORD_CLASSES.filter(name => allowed.has(name));
  chosen = PASSWORD_CLASSES.filter(name => chosen.includes(name));
  // An explicit maximum is capped at SITE_MAX_LENGTH, but never below the page's own stated minimum (F2-REVIEW-3 round 5).
  const lo = Math.max(min ?? 0, PASSWORD_FLOOR), hi = max === null ? CEILING : Math.min(max, Math.max(SITE_MAX_LENGTH, lo));
  const from = patterns.length ? 'pattern' : sources.has('rule text') ? 'rule text' : sources.has('attributes') ? 'attributes' : base.from;
  const keptSymbols = chosen.includes('symbols') && symbols ? symbols : null;
  const wanted = asked?.length !== undefined || max === null ? length : hi;
  return { ok: true, read: readFlag, length: Math.min(Math.max(wanted, lo), hi), classes: chosen,
    requestedLength: asked?.length !== undefined, boundedLength: max !== null, symbols: keptSymbols, patterns, required: [...required], min: lo, max: hi, from, found, base,
    ...(from === 'pattern' || from === 'rule text' || from === 'attributes' ? { note: `fitted to the page's ${from}: ${found.join(', ')}` } : {}) };
}

// A page's pattern is tested in its own context with a time bound: a pattern that backtracks without end stops there.
const TESTER = new Script(`(() => {
  const compiled = new Map();
  return (patterns, candidates) => {
    const tests = [];
    for (const pattern of patterns) {
      if (!compiled.has(pattern)) compiled.set(pattern, new RegExp('^(?:' + pattern + ')$', 'v'));
      tests.push(compiled.get(pattern));
    }
    for (let index = 0; index < candidates.length; index += 1) if (tests.every(test => test.test(candidates[index]))) return index;
    return -1;
  };
})()`);
const RUN = new Script('found = tester(patterns, candidates)');

/**
 * A value generated within `policy` by `generate` (the vault's generatePassword), and its report (no value in it).
 * Without a pattern: one value. With one: the value must pass it as the browser tests it; classes the page did not ask
 * for are dropped in turn (symbols, then upper case, ...), a set of symbols the pattern takes is found by trying each,
 * and the length moves within the bounds. A pattern that cannot be met, or that takes too long, keeps today's default.
 * @returns {{password: string, generated: object}}
 */
export function generateWithinPolicy(policy, generate, { budgetMs = 600, batchMs = 100 } = {}) {
  // ROUND 2 (F2-REVIEW D2): a value fitted to the page's rules that comes out under STRENGTH_FLOOR_BITS is still the page's
  // (otherwise the account cannot be made), and the reply SAYS so: `weak` and the note, with the classes, length and bits.
  const report = (made, used, note) => {
    const length = [...made.password].length;
    const fitted = ['pattern', 'rule text', 'attributes'].includes(used.from);
    const weak = fitted && made.entropyBits < STRENGTH_FLOOR_BITS
      ? `the page allows only ${classWords(used.classes, used.symbols)}, ${length} characters: about ${made.entropyBits} bits, below APC's floor of ${STRENGTH_FLOOR_BITS}; the password fits the page` : null;
    const said = [note, weak].filter(Boolean).join('; ');
    return { entropyBits: made.entropyBits, length, classes: [...used.classes],
      ...(used.symbols ? { symbols: used.symbols } : {}), from: used.from, rules: { read: policy.read === true, found: [...(policy.found ?? [])] },
      ...(weak ? { weak: true } : {}), ...(said ? { note: said } : {}) };
  };
  const once = (used, note) => {
    const made = generate({ length: used.length, classes: [...used.classes], ...(used.symbols ? { symbols: used.symbols } : {}) });
    return { password: made.password, generated: report(made, used, note) };
  };
  if (policy.ok !== true || !policy.patterns?.length) return once(policy, policy.note);
  const context = createContext({ patterns: [...policy.patterns], candidates: [], found: -1 });
  context.tester = TESTER.runInContext(context);
  const endsAt = Date.now() + budgetMs;
  let slow = false;
  const first = candidates => {
    if (slow || Date.now() > endsAt) { slow = true; return -1; }
    context.candidates = candidates;
    try { RUN.runInContext(context, { timeout: batchMs }); } catch { slow = true; return -1; }
    return context.found;
  };
  const required = policy.required ?? [];
  const keeps = list => list.length > 0 && required.every(name => list.includes(name));
  // At most four classes. A longer branch of the pattern may accept any
  // subset (including uppercase alone), so prefer richer sets at each length.
  const subsets = [[]];
  for (const name of policy.classes) subsets.push(...subsets.map(names => [...names, name]));
  const stages = [];
  for (const classes of subsets.filter(keeps).sort((a, b) => b.length - a.length)) {
    const hasSymbols = classes.includes('symbols');
    stages.push({ classes, symbols: hasSymbols ? policy.symbols : null });
    if (hasSymbols) stages.push({ classes, symbols: 'probe' });
  }
  // Start at the policy choice. A loose pattern gets the default (or stated
  // minimum); only a stated maximum calls for the longest fitting value.
  const lengths = [policy.length];
  if (policy.boundedLength) {
    for (let n = policy.max; n >= policy.min; n--) if (n !== policy.length) lengths.push(n);
  } else {
    for (let n = policy.length + 1; n <= policy.max; n++) lengths.push(n);
    for (let n = policy.length - 1; n >= policy.min; n--) lengths.push(n);
  }
  for (const length of lengths) {
    if (slow) break;
    for (const row of stages) {
      if (slow) break;
      let symbols = row.symbols;
      if (symbols === 'probe') {
        // The symbols the pattern takes: one at a time in a value it would otherwise take.
        const plain = row.classes.filter(name => name !== 'symbols');
        const base = plain.length ? generate({ length, classes: plain }).password : null;
        const middle = Math.floor(length / 2);
        const pool = policy.symbols ?? SYMBOL_POOL;
        const probes = [...pool].map(ch => base === null ? ch.repeat(length) : `${base.slice(0, middle)}${ch}${base.slice(middle + 1)}`);
        if (first(probes) < 0) continue;
        const taken = [...pool].filter((_ch, i) => first([probes[i]]) === 0);
        if (!taken.length) continue;
        symbols = taken.join('');
      }
      const tries = Array.from({ length: 12 }, () => generate({ length, classes: [...row.classes], ...(symbols ? { symbols } : {}) }));
      const at = first(tries.map(made => made.password));
      if (at >= 0) {
        const made = tries[at];
        for (let index = 0; index < tries.length; index += 1) if (index !== at) tries[index] = null;
        return { password: made.password, generated: report(made, { classes: row.classes, symbols, from: 'pattern' }, policy.note) };
      }
    }
  }
  const why = slow ? "the page's pattern took too long to test" : "the page's pattern could not be met within its other rules";
  return once({ ...policy.base, symbols: null }, `${why}; ${policy.base.words}: the site may refuse it`);
}

/**
 * What a form that came back says, and the boxes it emptied. `before`/`after`: the act's shown lines (owner
 * shownLines views); `fields`: filledFieldsInDocument's rows for the boxes filled before; `said`: its words beside them.
 * Null unless every box filled before is there again (the same form).
 */
export function formReturnedReport({ before = null, after = null, fields = [], said = [], scrub = words => words } = {}) {
  if (!Array.isArray(fields) || fields.length === 0 || fields.some(field => field?.found !== true)) return null;
  const squash = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim();
  const textOf = view => (typeof view?.ownText === 'string' ? view.ownText : typeof view?.text === 'string' ? view.text : null);
  let fresh = [];
  if (textOf(before) !== null && textOf(after) !== null) {
    const had = new Map();
    for (const line of textOf(before).split('\n').map(squash).filter(Boolean)) had.set(line, (had.get(line) ?? 0) + 1);
    for (const line of textOf(after).split('\n').map(squash).filter(Boolean)) {
      const count = had.get(line) ?? 0;
      if (count > 0) had.set(line, count - 1); else fresh.push(line);
    }
  }
  if (!fresh.length) fresh = (Array.isArray(said) ? said : []).map(squash).filter(Boolean);
  const unique = [...new Set(fresh)];
  const first = line => REFUSAL_WORDS.test(line) || ruleTextRules(line).found.length > 0;
  const joined = [...unique.filter(first), ...unique.filter(line => !first(line))].join(' · ');
  const scrubbed = joined ? `${scrub(joined) ?? ''}` : '';
  return { says: scrubbed ? (scrubbed.length <= 300 ? scrubbed : `${scrubbed.slice(0, 299)}…`) : null,
    emptied: fields.filter(field => field.empty === true).map(field => field.name) };
}

export function samePath(a, b) {
  try { const x = new URL(a), y = new URL(b); return x.origin === y.origin && x.pathname === y.pathname; } catch { return false; }
}
const originOf = url => { try { return new URL(url).origin; } catch { return null; } };

/**
 * The owner's watch. beforeAct/afterAct wrap every op (a token each, so an op inside an op keeps its own); noteShown is
 * the act's shown lines before and after (owner appearedSince). It is armed only by a blind fill: it remembers the
 * document brokerFill filled (the boxes and their pinned vault sources) and the boxes fill typed into on that same document (names
 * only). After an act that can send a form (`sendingOps`) from that document, when a NEW document stands at the same
 * address path and every one of those boxes is there again, the reply gains formReturned {says, emptied}, and a `next`
 * when it has none: one read, only then. With no blind fill, nothing is read or kept (a search box sent to its own
 * results page is never a form that "came back").
 */
export function createFormReturnedWatch({ revision = () => null, readFields = async () => null, scrub = words => words,
  sameDocument = (a, b) => a === b, sendingOps = new Set() } = {}) {
  let record = null; // last filled document, with each box's fill-time source
  let blind = null; // last completed blind fill, for brokerSignup {entryId}'s refill
  let returned = null;
  const acts = [];
  const now = () => {
    try { const at = revision(); return at && Number.isSafeInteger(at.documentGeneration) && typeof at.url === 'string' ? at : null; } catch { return null; }
  };
  const kept = op => op === 'brokerFill' || (record !== null && (op === 'fill' || sendingOps.has(op)));
  const release = token => { const at = acts.lastIndexOf(token); if (at >= 0) acts.splice(at, 1); };
  const noteFill = (token, command, response, filledFields) => {
    if (response?.ok !== true || token.generation === null) return;
    if (token.op === 'brokerFill') {
      if (!filledFields?.length) return;
      if (!record || record.generation !== token.generation) record = { url: token.url, generation: token.generation, boxes: new Map() };
      for (const field of filledFields) if (record.boxes.size < 32 || record.boxes.has(field.name)) record.boxes.set(field.name, field);
      blind = { url: token.url, generation: token.generation, fields: filledFields };
      return;
    }
    if (token.op === 'fill' && record && record.generation === token.generation && typeof command?.label === 'string' && command.label
      && command.target === undefined && record.boxes.size < 32 && !record.boxes.has(command.label)) {
      record.boxes.set(command.label, { name: command.label });
    }
  };
  // `pending`: the signup-pending entry the emptied boxes were filled from (its id, never a value), when the owner knows it.
  // ROUND 2 (F2-REVIEW D4): the regenerate is offered only for such an entry (a form filled from a login gets no such offer).
  const nextWords = pending => `the site sent the same form back on a new page: formReturned.says is what it says there; the boxes in formReturned.emptied are empty again. ${
    typeof pending === 'string' ? `If it refused the password, brokerSignup {entryId: ${JSON.stringify(pending)}} makes a new one within the page's rules and fills those boxes again in one call. ` : ''
  }Fill what it emptied, then submit again.`;
  return Object.freeze({
    beforeAct(command) {
      const op = typeof command?.op === 'string' ? command.op : null;
      if (!kept(op)) return null;
      const at = now();
      const token = { op, generation: at?.documentGeneration ?? null, url: at?.url ?? null, shown: null };
      acts.push(token);
      return token;
    },
    noteShown(before, after) {
      if (!record || !before || !after) return;
      for (let index = acts.length - 1; index >= 0; index -= 1) {
        if (!sendingOps.has(acts[index].op)) continue;
        if (!sameDocument(before, after)) acts[index].shown = { before, after };
        return;
      }
    },
    release,
    async afterAct(token, command, response, filledFields) {
      if (!token) return response;
      release(token);
      let reply = response;
      if (sendingOps.has(token.op) && record && token.generation !== null && record.generation === token.generation
        && reply && typeof reply === 'object' && !Array.isArray(reply) && reply.formReturned === undefined) {
        const at = now();
        if (at && at.navigationPending !== true && at.documentGeneration !== token.generation && samePath(at.url, record.url)) {
          let facts = null;
          try { facts = await readFields([...record.boxes.keys()]); } catch { facts = null; }
          const report = facts && Array.isArray(facts.fields)
            ? formReturnedReport({ before: token.shown?.before, after: token.shown?.after, fields: facts.fields, said: facts.said, scrub }) : null;
          if (report) {
            returned = { ...report, origin: originOf(at.url), generation: at.documentGeneration };
            const pending = report.emptied.map(name => record.boxes.get(name)).find(field => field?.kind === 'signup-pending');
            reply = { ...reply, formReturned: report, ...(reply.next === undefined ? { next: nextWords(pending?.entryId) } : {}) };
          }
        }
      }
      noteFill(token, command, response, filledFields);
      return reply;
    },
    lastFill() {
      return blind ? Object.freeze({ url: blind.url, origin: originOf(blind.url), generation: blind.generation,
        fields: Object.freeze(blind.fields.map(field => Object.freeze({ ...field }))) }) : null;
    },
    lastReturned() { return returned ? Object.freeze({ ...returned, emptied: Object.freeze([...returned.emptied]) }) : null; },
  });
}
