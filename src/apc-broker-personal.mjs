import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { brokerDenialDetails } from './apc-broker-denial.mjs';
import { PROFILE_FIELDS, PROFILE_FIELD_LABELS, PROFILE_TYPE, detailKind } from './pure/profile-schema.mjs';
import { CRYPTO_WALLET_FIELDS, CRYPTO_WALLET_TYPE } from './pure/wallet-schema.mjs';
import { selectMeaningOf } from './pure/select-option-match.mjs';
// Personal values stay in KDBX. Agents receive a field reference bound to an
// exact destination origin; only the broker's internal fill path resolves it.
// PROFILES35 (owner's Profiles page, 12 Nov): an email and a phone number are items of their own, as an address is. A crypto
// wallet (owner's Banks & Wallets page, 12 Nov) is personal as a card or a bank account is, no more and no less.
export const PERSONAL_ENTRY_TYPES = new Set(['address', 'bank-account', 'card', PROFILE_TYPE, 'email', 'phone', CRYPTO_WALLET_TYPE]);
// CARDTYPECASE: a personal type as the vault reads it (as isProfileType reads a profile): trimmed, in any case. A type
// another KeePass tool wrote as 'CARD' or ' Card ' is the card everywhere a release is decided. null for any other type.
export const personalEntryType = value => {
  const type = String(value ?? '').trim().toLowerCase();
  return PERSONAL_ENTRY_TYPES.has(type) ? type : null;
};
export const PERSONAL_ENTRY_SCHEMAS = Object.freeze({
  address: Object.freeze({ label: 'Address', fields: Object.freeze([
    'full name', 'company', 'address line 1', 'address line 2', 'city', 'state',
    'postal code', 'country', 'phone', 'email',
  ]) }),
  'bank-account': Object.freeze({ label: 'Bank account', fields: Object.freeze([
    'account holder', 'bank name', 'account number', 'routing number', 'iban',
    'swift', 'account type', 'billing address',
  ]) }),
  card: Object.freeze({ label: 'Payment card', fields: Object.freeze([
    'cardholder', 'card number', 'expiry month', 'expiry year', 'security code', 'billing address',
  ]) }),
  // PROFILES35: one person's details; src/pure/profile-schema.mjs is the table.
  // secretFields: government numbers, security answers, member number — the reply scrub's secrets once filled.
  [PROFILE_TYPE]: Object.freeze({ label: 'Profile', fields: PROFILE_FIELD_LABELS,
    secretFields: Object.freeze(PROFILE_FIELDS.filter(row => row.tier === 'secret').map(row => row.label)) }),
  // PROFILES35: one detail each (src/pure/profile-schema.mjs DETAIL_KINDS); personal tier, as an address's email and phone.
  email: Object.freeze({ label: 'Email', fields: detailKind('email').fields }),
  phone: Object.freeze({ label: 'Phone number', fields: detailKind('phone').fields }),
  [CRYPTO_WALLET_TYPE]: Object.freeze({ label: 'Crypto wallet', fields: CRYPTO_WALLET_FIELDS }),
});

// CARDALIAS (Protocolis payment report, 15 Nov): the Protocolis app saved cards from 28 Oct (b754df776) to 12 Nov (d9cec2aac)
// under the browser autofill names (cc-name, cc-number, cc-csc and one-box cc-exp) and keeps a cardholder and the expiry
// plain; it still shows those cards in the broker's rows (apps/protocolis-ui .../entry-kind.ts CARD_FIELD_ALIASES). One
// meaning table serves every broker layer, so selection, references, release policy and page planning cannot disagree.
// The saved label stays the source's identity end to end; only its meaning is read here, and the vault is never rewritten.
// CARD_EXPIRY is the one-box expiry (the app's "Expiry (MM/YY)" row); it composes from or splits into month and year.
export const CARD_EXPIRY = 'expiry';
// AGENTADDR01431 (the routing seat's ruling 5, 4 Dec 2026): an address, and a phone item, saved under the browser's
// autofill names (as the KeeVault extension and other tools label them: address-line1, address-level2, tel ...) means what
// one saved under the Broker's names means, for filling, for its policy, for what an agent reads of it and for the
// duplicate check: this one table. postal-code, country and email already read as the schema's own names. A given name
// and a family name are the two PARTS of the full name (as CARD_EXPIRY is outside the card's schema): together they
// compose it, "given family"; either alone is the full name; a saved full name stands before both (personalNameLabels).
// address-line3 and address-level3 are given no meaning: the schema has no such part.
// SELECTFILL01431 (the routing seat's rulings on AGENTADDR's limit 9, 5 Dec 2026): `additional-name` is the MIDDLE of the
// composed full name, "given additional family"; `street-address` means address line 1, behind a saved address-line1 (a
// tool that saves both keeps its line 1: the weaker alias never ties with it).
export const NAME_GIVEN = 'given name';
export const NAME_MIDDLE = 'additional name';
export const NAME_FAMILY = 'family name';
export const NAME_PARTS_IN_ORDER = Object.freeze([NAME_GIVEN, NAME_MIDDLE, NAME_FAMILY]);
// CARDFIX1212 (the Advisor's ruling of 12 Dec, point 4): the common spellings of the card parts, admitted once. The list only
// grows: tests/cardfix1212.test.mjs holds it frozen and fails on a removal.
export const CARD_PART_SPELLINGS = Object.freeze({ 'cc name': 'cardholder', 'cc number': 'card number', 'cc csc': 'security code',
  'cc exp month': 'expiry month', 'cc exp year': 'expiry year', 'cc exp': CARD_EXPIRY, expiry: CARD_EXPIRY,
  'cardholder name': 'cardholder', 'name on card': 'cardholder',
  'card no': 'card number', 'card num': 'card number', 'cardnumber': 'card number', 'credit card number': 'card number', 'debit card number': 'card number',
  'cvv': 'security code', 'cvc': 'security code', 'csc': 'security code', 'cv2': 'security code', 'cvv2': 'security code', 'cvc2': 'security code',
  'card verification value': 'security code', 'card verification code': 'security code' });
export const PERSONAL_FIELD_ALIASES = Object.freeze({
  card: CARD_PART_SPELLINGS,
  address: Object.freeze({ name: 'full name', 'given name': NAME_GIVEN, 'additional name': NAME_MIDDLE, 'family name': NAME_FAMILY, organization: 'company',
    'address line1': 'address line 1', 'address line2': 'address line 2', 'address level1': 'state', 'address level2': 'city',
    'country name': 'country', tel: 'phone', 'street address': 'address line 1' }),
  phone: Object.freeze({ tel: 'phone' }),
});
// An alias that stands behind every other label of its meaning (never tied with one).
const WEAKER_ALIASES = Object.freeze({ address: Object.freeze(['street address']) });
const fieldKey = label => `${label ?? ''}`.toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
// The declared meaning of one saved label, or null. A profile keeps its exact labels (PROFILES35 owns that table).
export function personalFieldMeaning(type, label, confirmedFields) {
  const schema = PERSONAL_ENTRY_SCHEMAS[type];
  if (!schema || typeof label !== 'string') return null;
  if (type === PROFILE_TYPE) return schema.fields.includes(label) ? label : null;
  if (type === 'card' && confirmedFields && Object.hasOwn(confirmedFields, label)) {
    const meaning = confirmedFields[label];
    if (meaning === CARD_EXPIRY || (meaning !== 'billing address' && schema.fields.includes(meaning))) return meaning;
  }
  const key = fieldKey(label);
  return schema.fields.find(field => fieldKey(field) === key) ?? (Object.hasOwn(PERSONAL_FIELD_ALIASES[type] ?? {}, key) ? PERSONAL_FIELD_ALIASES[type][key] : null);
}
// SELECTFILL01431: what a saved field's value means to a dropdown (month, year, country, state), by this table's meaning
// of its label (a card's "cc-exp-year" is its expiry year); null where the label says none, and the list speaks for itself.
export const personalSelectMeaning = label => selectMeaningOf(personalFieldMeaning('card', label) ?? personalFieldMeaning('address', label) ?? label);
// One saved label per meaning, as the app shows it: the schema's exact name first, then a variant of its spelling, then an
// alias. Two labels tied for one meaning leave it unchosen (fail closed), never a guess between two saved values.
export function personalFieldChoices(type, fields, confirmedFields) {
  const best = new Map();
  for (const row of Array.isArray(fields) ? fields : []) {
    const label = row?.label;
    const meaning = personalFieldMeaning(type, label, confirmedFields);
    if (meaning === null) continue;
    // One-box expiry was historically offered only under cc-exp spellings. Keep that source on mixed old cards.
    const key = fieldKey(label);
    const rank = meaning === CARD_EXPIRY && key === 'cc exp' ? -1
      : label === meaning ? 0 : key === fieldKey(meaning) ? 1 : WEAKER_ALIASES[type]?.includes(key) ? 3 : 2;
    const held = best.get(meaning);
    if (!held || rank < held.rank) best.set(meaning, { rank, labels: [label] });
    else if (rank === held.rank) held.labels.push(label);
  }
  return new Map([...best].filter(([, held]) => held.labels.length === 1).map(([meaning, held]) => [meaning, held.labels[0]]));
}

// AGENTADDR01431 (ruling 5): the saved labels an address's full name is read from, in the order they are said: its one
// saved full name; else its given name, its additional (middle) name and its family name, those it holds (any alone is
// the name; SELECTFILL01431 added the middle); none when it has no name, or when two labels are tied for the full name or
// for a part (the filler fills neither, so no name is composed around a tie).
export function personalNameLabels(type, fields) {
  if (type !== 'address') return [];
  const list = (Array.isArray(fields) ? fields : []).filter(row => typeof row?.label === 'string');
  const chosen = personalFieldChoices(type, list);
  if (chosen.has('full name')) return [chosen.get('full name')];
  const meant = meaning => list.some(row => personalFieldMeaning(type, row.label) === meaning);
  if (meant('full name') || NAME_PARTS_IN_ORDER.some(part => meant(part) && !chosen.has(part))) return [];
  return NAME_PARTS_IN_ORDER.filter(part => chosen.has(part)).map(part => chosen.get(part));
}
// The saved labels a fill of this entry may use: one per declared meaning (personalFieldChoices); of a name's two parts,
// only those the name is read from, so a part beside a saved full name (or beside a tie for it) is never typed.
export function personalFillLabels(type, fields, confirmedFields) {
  const chosen = personalFieldChoices(type, fields, confirmedFields);
  if (type !== 'address') return [...chosen.values()];
  const name = personalNameLabels(type, fields);
  return [...chosen].filter(([meaning, label]) => !NAME_PARTS_IN_ORDER.includes(meaning) || name.includes(label)).map(([, label]) => label);
}

// CARDREAD (a reviewer ruling, 1 Dec 2026): a person's apps show a card by what each field MEANS, under
// one set of names, whatever label or protection flag is stored. Holder, expiry and billing address read in the clear; only the
// number and the security code sit behind a reveal. Display only: nothing here writes, and no agent reply or fill choice uses it.
// The app mirrors this table (apps/protocolis-ui .../util/card-display.ts); both must give the same rows for the same card.
export const CARD_DISPLAY_ROWS = Object.freeze([
  Object.freeze({ meaning: 'cardholder', title: 'Cardholder', secret: false }),
  Object.freeze({ meaning: 'card number', title: 'Card number', secret: true }),
  Object.freeze({ meaning: CARD_EXPIRY, title: 'Expiry', secret: false }),
  Object.freeze({ meaning: 'security code', title: 'Security code', secret: true }),
  Object.freeze({ meaning: 'billing address', title: 'Billing address', secret: false }),
]);
// A label of only spaces has no name to show; it is shown as this, with rename.
export const UNNAMED_FIELD = '(unnamed field)';
export const fieldDisplayLabel = label => (String(label ?? '').trim() ? String(label) : UNNAMED_FIELD);
// Which part of a card's expiry a saved label holds: 'month', 'year', 'combined' (one box) or null.
export function cardExpiryPart(label) {
  const meaning = personalFieldMeaning('card', label);
  return meaning === 'expiry month' ? 'month' : meaning === 'expiry year' ? 'year' : meaning === CARD_EXPIRY ? 'combined' : null;
}
// The words the screens use for a second saved label (a reviewer, 1 Dec 2026).
export const NOT_FOR_FILLING = 'not used for filling';
export const CARD_TIE_LINE = 'two values are saved for this; the broker fills neither until one is removed';
// The rows a card shows. `fields` is the vault descriptor's [{ label, protected }] in stored order. One truth for what the
// owner sees and what gets typed: each row shows the label the filler uses, chosen by personalFieldChoices itself (the
// exact name, then a spelling of it, then an earlier app name). Any other label of that meaning follows it as its own row
// under its saved label, marked as not used for filling; on a true tie (the filler uses neither) the meaning's row says so
// and both follow. Expiry is one row from the parts the filler uses (month, year, one box). `others` are the labels that
// mean nothing to a card, in stored order.
export function cardDisplayModel(fields, confirmedFields) {
  const list = (Array.isArray(fields) ? fields : []).filter(row => typeof row?.label === 'string');
  const choices = personalFieldChoices('card', list, confirmedFields);
  const used = new Set();
  const rows = [];
  for (const spec of CARD_DISPLAY_ROWS) {
    const meanings = spec.meaning === CARD_EXPIRY ? ['expiry month', 'expiry year', CARD_EXPIRY] : [spec.meaning];
    const matches = list.filter(row => meanings.includes(personalFieldMeaning('card', row.label, confirmedFields))).map(row => row.label);
    const chosen = meanings.map(meaning => choices.get(meaning)).filter(Boolean);
    const tied = meanings.some(meaning => !choices.has(meaning) && matches.some(label => personalFieldMeaning('card', label) === meaning));
    matches.forEach(label => used.add(label));
    rows.push(spec.meaning === CARD_EXPIRY
      ? { ...spec, label: null, expiryLabels: chosen, tie: tied && chosen.length === 0 }
      : { ...spec, label: chosen[0] ?? null, tie: tied });
    for (const label of matches.filter(label => !chosen.includes(label))) {
      rows.push({ ...spec, title: label, label, extra: true, note: NOT_FOR_FILLING });
    }
  }
  return { rows, others: list.filter(row => !used.has(row.label)).map(row => row.label) };
}
// Month-first, compact and year-first expiry text, as the broker's combined expiry reads it: [MM, year] or null.
export function parseCardExpiry(text) {
  const value = String(text ?? '').trim();
  const monthFirst = /^(\d{1,2})\s*[/\-. ]\s*(\d{2}|\d{4})$/u.exec(value) ?? /^(\d{2})(\d{2}|\d{4})$/u.exec(value);
  const yearFirst = monthFirst ? null : /^(\d{4})\s*[/\-.]\s*(\d{1,2})$/u.exec(value);
  const month = monthFirst?.[1] ?? yearFirst?.[2];
  const year = monthFirst?.[2] ?? yearFirst?.[1];
  return month && year && Number(month) >= 1 && Number(month) <= 12 ? [month.padStart(2, '0'), year] : null;
}
// One Expiry from every saved part ([label, text] pairs): "MM/YY", '' when none is saved, or a warning naming the parts that
// disagree or do not read as an expiry (the app's Expiry row says the same: util/card-expiry.ts cardExpiry).
export function composeCardExpiry(parts) {
  const months = new Set();
  const years = new Set();
  const seen = [];
  let invalid = false;
  for (const [label, raw] of Array.isArray(parts) ? parts : []) {
    const part = cardExpiryPart(label);
    const text = String(raw ?? '').trim();
    if (!part || !text) continue;
    seen.push(`${label} = ${text}`);
    if (part === 'combined') {
      const parsed = parseCardExpiry(text);
      if (!parsed) invalid = true; else { months.add(parsed[0]); years.add(parsed[1]); }
    } else if (part === 'month' && /^(?:0?[1-9]|1[0-2])$/u.test(text)) months.add(text.padStart(2, '0'));
    else if (part === 'year' && /^(?:\d{2}|\d{4})$/u.test(text)) years.add(text);
    else invalid = true;
  }
  const distinctYears = new Set([...years].map(year => (year.length === 2 ? `20${year}` : year)));
  const problem = months.size > 1 || distinctYears.size > 1 ? 'Conflicting expiry values' : invalid ? 'Unrecognized expiry value' : '';
  if (problem) return { display: '', warning: `${problem}: ${seen.join(', ')}. Enter an expiry to replace these values.` };
  const month = [...months][0] ?? '';
  const year = [...years].find(value => value.length === 4) ?? [...years][0] ?? '';
  // Only one part saved (a reviewer, 1 Dec 2026): the row shows that part and says the other is not saved; never "07/" or "/32".
  if (month && !year) return { display: '', warning: '', partial: `month ${month} · year not saved` };
  if (year && !month) return { display: '', warning: '', partial: `year ${year} · month not saved` };
  return { display: month || year ? `${month}/${year.slice(-2)}` : '', warning: '' };
}

// An edited Expiry, written back to the fields as they are stored (a reviewer, 1 Dec 2026): each part keeps its stored shape
// whole (its separator or none, the year's length, a month with or without its leading zero); only the digits change, so
// 0731 -> 1032, 07/31 -> 10/32, 07/2031 -> 10/2032, 072031 -> 102032. A card that stores only a month or only a year never
// drops what was typed: the missing part is added under the type's declared name ("expiry month" / "expiry year").
// `parts` are the [label, saved text] pairs the row shows; with none, a new split month and year. null: unreadable.
const monthLike = (stored, month) => (stored.length === 1 ? String(Number(month)) : month);
const yearLike = (stored, full) => (stored.length === 4 ? full : full.slice(-2));
export function rewriteOneBoxExpiry(saved, month, full) {
  const was = String(saved ?? '');
  const monthFirst = /^(\s*)(\d{1,2})(\s*[/\-. ]\s*)(\d{2}|\d{4})(\s*)$/u.exec(was) ?? /^(\s*)(\d{2})()(\d{2}|\d{4})(\s*)$/u.exec(was);
  if (monthFirst && Number(monthFirst[2]) >= 1 && Number(monthFirst[2]) <= 12) {
    const [, lead, m, sep, y, tail] = monthFirst;
    return `${lead}${monthLike(m, month)}${sep}${yearLike(y, full)}${tail}`;
  }
  const yearFirst = /^(\s*)(\d{4})(\s*[/\-.]\s*)(\d{1,2})(\s*)$/u.exec(was);
  if (yearFirst && Number(yearFirst[4]) >= 1 && Number(yearFirst[4]) <= 12) {
    const [, lead, y, sep, m, tail] = yearFirst;
    return `${lead}${yearLike(y, full)}${sep}${monthLike(m, month)}${tail}`;
  }
  return `${month}/${full.slice(-2)}`;
}
export function cardExpiryWrites(parts, typed) {
  const parsed = parseCardExpiry(typed);
  if (!parsed) return null;
  const [month, year] = parsed;
  const full = year.length === 4 ? year : `20${year}`;
  const pairs = Array.isArray(parts) && parts.length ? parts : [['expiry month', ''], ['expiry year', '']];
  const writes = new Map();
  const kinds = new Set();
  for (const [label, saved] of pairs) {
    const part = cardExpiryPart(label);
    const was = String(saved ?? '').trim();
    if (part) kinds.add(part);
    if (part === 'month') writes.set(label, was ? monthLike(was, month) : month);
    else if (part === 'year') writes.set(label, yearLike(was || year, full));
    else if (part === 'combined') writes.set(label, rewriteOneBoxExpiry(saved, month, full));
  }
  if (!kinds.has('combined') && kinds.has('month') !== kinds.has('year')) {
    if (kinds.has('month')) writes.set('expiry year', yearLike(year, full));
    else writes.set('expiry month', month);
  }
  return writes;
}

const fail = (code, message, guidance = brokerDenialDetails(code)) => { throw Object.assign(new Error(message), { code, ...guidance, message }); };
const validId = value => typeof value === 'string' && value.length > 0 && value.length <= 512
  && !/[\x00-\x20\x7f]/u.test(value);
const validField = value => typeof value === 'string' && /^[\w .-]{1,64}$/u.test(value)
  && !['Title', 'URL', 'APC Type', 'APC Verified'].includes(value);
export const isPersonalRef = value => typeof value === 'string' && value.startsWith('broker-personal://');

export function personalOriginOf(value) {
  let url;
  try { url = new URL(value); } catch { fail('broker_destination_invalid', 'Choose an exact website destination.'); }
  if (url.username || url.password || !(url.protocol === 'https:'
    || url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))) {
    fail('broker_destination_invalid', 'Personal fields require HTTPS, or a local fixture origin.');
  }
  return url.origin;
}

export function formatPersonalRef(entryId, field, origin) {
  if (!validId(entryId) || !validField(field)) fail('broker_personal_ref_invalid', 'Choose one saved entry and field.');
  return `broker-personal://${encodeURIComponent(entryId)}/${encodeURIComponent(field)}?origin=${encodeURIComponent(personalOriginOf(origin))}`;
}

export function parsePersonalRef(ref) {
  const match = typeof ref === 'string' && /^broker-personal:\/\/([^/?#]+)\/([^/?#]+)\?origin=([^&#]+)$/u.exec(ref);
  if (!match) fail('broker_personal_ref_invalid', 'Invalid personal field reference.');
  let entryId, field, origin;
  try { [entryId, field, origin] = match.slice(1).map(decodeURIComponent); }
  catch { fail('broker_personal_ref_invalid', 'Invalid personal field reference encoding.'); }
  if (!validId(entryId) || !validField(field)) fail('broker_personal_ref_invalid', 'Invalid personal entry or field.');
  if (personalOriginOf(origin) !== origin) fail('broker_personal_ref_invalid', 'Personal references require a canonical origin.');
  return Object.freeze({ entryId, field, origin });
}

export function createPersonalBrokerBridge({ getVault, confirmTransfer }) {
  const lookup = (entryId, field) => {
    const vault = getVault();
    if (!vault?.isOpen) fail('broker_locked', 'Unlock Broker before using a personal field.');
    const entry = vault.list().entries.find(row => row.id === entryId && PERSONAL_ENTRY_TYPES.has(row.type));
    if (!entry) fail('broker_personal_entry_absent', 'No matching saved personal entry.');
    // CARDALIAS: a declared personal field is personal however another tool stored it (the vault protects every
    // personal value it writes; the app keeps a card's expiry and cardholder plain). Other fields still need protection.
    if (!validField(field) || !entry.fields.some(row => row.label === field
      && (row.protected === true || personalFieldMeaning(entry.type, field, entry.confirmedFields) !== null))) {
      fail('broker_personal_field_invalid', 'Choose a protected field from the saved personal entry.');
    }
    return { vault, entry };
  };
  return Object.freeze({
    ref({ entryId, field, origin }) {
      lookup(entryId, field);
      return { ok: true, entryId, field, origin: personalOriginOf(origin),
        ref: formatPersonalRef(entryId, field, origin), valueMasked: '••••••••' };
    },
    // Internal only. No owner command returns this value to the caller.
    async resolve(ref, { destinationOrigin } = {}) {
      const parsed = parsePersonalRef(ref);
      if (personalOriginOf(destinationOrigin) !== parsed.origin) {
        fail('broker_destination_mismatch', 'This personal reference belongs to a different website.');
      }
      const { vault } = lookup(parsed.entryId, parsed.field);
      const gate = await confirmTransfer({ origin: parsed.origin, action: `fill ${parsed.field}` });
      if (!gate?.allowed) {
        const code = gate?.code === 'broker_relay_required' ? gate.code : 'broker_transfer_refused';
        fail(code, 'Personal field transfer was refused.', code === 'broker_relay_required'
          ? { ...brokerDenialDetails(code), action: 'Use brokerPrivateFill to pin this transfer, then approve through apc relay in your terminal.' }
          : brokerDenialDetails(code));
      }
      return releaseBrokerValue(vault, parsed.entryId, parsed.field);
    },
  });
}
