/**
 * Value-blind personal-autofill transfer port.  Page inspection is bounded and
 * semantic; saved values never enter this module until write(), and never
 * leave it afterwards.
 */
import { keptWord as keptTableWord, keptKindOf } from './pure/kept-value.mjs';
import { elementSelectorInDocument } from './apc-signin-fields.mjs';
import { pinAutofillFrames, personalFramesOf } from './apc-broker-autofill-frames.mjs';
import { privatePickerReadBack } from './apc-broker-private-picker.mjs';
import { secretDisplayMetadata } from './browser-kernel-surface-model.mjs';
import { ApcBrokerBrowserPortError, READ_BACK_SETTLE_MS, SELECT_READ_BACK_SETTLE_MS, markUnreadFilledTarget, pinPrivateBrokerElement, pinPrivateFrame, trackPrivateBrokerFilledTarget } from './apc-broker-browser-port.mjs';
import { MAX_PROFILE_DOCUMENTS, PROFILE_FORMATS, formatProfileValue, inspectProfileCandidate, normalizeProfileWrite, profileFileReadBack,
  profilePageArgument, profileReadBackEquals, profileRowFor, profileRowTier } from './apc-broker-profile-port.mjs';
import { MAX_PROFILE_DOCUMENT_BYTES, PROFILE_DOCUMENT_IDS } from './pure/profile-schema.mjs';
import { CARD_EXPIRY, NAME_FAMILY, NAME_GIVEN, NAME_MIDDLE, NAME_PARTS_IN_ORDER, personalFieldMeaning, personalSelectMeaning } from './apc-broker-personal.mjs';
import { selectWriterSource } from './browser-select-writer.mjs';
import { pressSelectFromPageList } from './browser-page-select-list.mjs';
import { BILLING_SPLIT_PARTS, billingAddressPart, billingPartOfSplit } from './pure/billing-address-split.mjs';
import { matchSelectOption } from './pure/select-option-match.mjs';
import { cardFillMode, cardOfPlan, nativeAddressFill, nativeAddressReadBack, nativeAddressTextReadBack, nativeCardFill, nativeCardReadBack, nativeSelectReadBack } from './apc-broker-native-autofill.mjs';

const MAX_RECORDS = 8;
const MAX_FIELDS = 32;
const MAX_CANDIDATES = 256;
const MAX_VALUE_CHARS = 4096;

const fail = (code, message = 'personal autofill request is invalid') => {
  throw new ApcBrokerBrowserPortError(`apc_broker_autofill_${code}`, message);
};

const sourceField = Object.freeze({
  'cc-name': 'cardholder', 'cc-number': 'card number', 'cc-exp-month': 'expiry month', 'cc-exp-year': 'expiry year', 'cc-csc': 'security code',
  'cc-exp': CARD_EXPIRY,
  name: 'full name', organization: 'company', 'street-address': 'address line 1', 'address-line1': 'address line 1', 'address-line2': 'address line 2',
  'address-level1': 'state', 'address-level2': 'city', 'postal-code': 'postal code', country: 'country', 'country-name': 'country', tel: 'phone', email: 'email',
});
const cardFields = new Set(['cc-name', 'cc-number', 'cc-exp-month', 'cc-exp-year', 'cc-exp', 'cc-csc']);
// (The boxes of a contact, not of a place: what a processor's card frame may ask for its own sign-up.)
const CONTACT_FIELDS = new Set(['email', 'tel']);
const addressFields = new Set(['name', 'organization', 'street-address', 'address-line1', 'address-line2', 'address-level1', 'address-level2', 'postal-code', 'country', 'country-name', 'tel', 'email',
  'given-name', 'additional-name', 'family-name']);
// SELECTFILL01431 (the verifier's F2 on AGENTADDR, ruled into this build): a page's first-name, middle-name and last-name
// boxes, and the part of an address's name each takes.
const NAME_PART_OF = Object.freeze({ 'given-name': NAME_GIVEN, 'additional-name': NAME_MIDDLE, 'family-name': NAME_FAMILY });
// ADDRESSSAVE (owner, 16 Nov 2026): the saved address label a box the reader below names takes, or null. Only an address's,
// an email's or a phone's box has one: a card's box (cc-*), and any box the reader does not name, never.
export const addressFieldForToken = token => (addressFields.has(token) ? sourceField[token] : null);

function requestOf(request) {
  if (request === null || typeof request !== 'object' || Array.isArray(request)
    || Object.keys(request).some(key => !['origin', 'records', 'within', 'identityId', 'frames', 'frame', 'frameName', 'documents', 'addressRoles', 'billingDone', 'cardDone'].includes(key))
    // STRIPECARD01431: the parts of the card's billing address an earlier pass of the SAME fill already wrote (a fill goes on
    // in a second pass where the page added a box in answer to the first): their boxes are left as they are.
    || (request.billingDone !== undefined && (!Array.isArray(request.billingDone) || request.billingDone.length > 8
      || request.billingDone.some(part => !Object.values(BILLING_SPLIT_PARTS).includes(part))))
    // (And the card's own labels they wrote: a box whose every label is among them is left, required or not.)
    || (request.cardDone !== undefined && (!Array.isArray(request.cardDone) || request.cardDone.length > MAX_FIELDS
      || request.cardDone.some(label => typeof label !== 'string' || label.length < 1 || label.length > 256)))
    // FRICTION23: the address roles chosen in the SAME command (an address and a card are filled in two runs): the card's
    // run leaves the boxes those addresses take.
    || (request.addressRoles !== undefined && (!Array.isArray(request.addressRoles) || request.addressRoles.length > 3
      || request.addressRoles.some(role => !['billing', 'shipping', 'address'].includes(role))))
    || Object.hasOwn(request, 'frame') || Object.hasOwn(request, 'frameName')) fail('request_invalid');
  if (typeof request.origin !== 'string' || !Array.isArray(request.records) || request.records.length < 1 || request.records.length > MAX_RECORDS
    || (request.within !== undefined && (typeof request.within !== 'string' || request.within.length < 1 || request.within.length > 4096))
    || (request.identityId !== undefined && (typeof request.identityId !== 'string' || request.identityId.length < 1 || request.identityId.length > 128))) fail('request_invalid');
  const roles = new Set();
  const records = request.records.map(record => {
    if (!record || typeof record !== 'object' || Array.isArray(record) || Object.keys(record).some(key => !['role', 'entryId', 'type', 'fields', 'plain', 'billingAll', 'confirmedFields'].includes(key))
      // FRICTION23 (rule c): `billingAll` on the card, where the command named the same card as `billing` too.
      || (record.billingAll !== undefined && (record.billingAll !== true || record.role !== 'card'))
      // SELECTFILL01431: `plain`, the labels among `fields` whose values the agent may read (a card's holder and expiry).
      || (record.plain !== undefined && (!Array.isArray(record.plain) || record.plain.length > MAX_FIELDS
        || record.plain.some(field => typeof field !== 'string' || !record.fields?.includes?.(field))))
      || !['card', 'billing', 'shipping', 'address', 'profile', 'email', 'phone'].includes(record.role) || typeof record.entryId !== 'string' || record.entryId.length < 1
      || !['card', 'address', 'profile', 'email', 'phone'].includes(record.type) || !Array.isArray(record.fields) || record.fields.length > MAX_FIELDS
      || (record.fields.length < 1 && record.type !== 'profile')
      || record.fields.some(field => typeof field !== 'string' || field.length < 1 || field.length > 256)) fail('request_invalid');
    // PROFILES35: a profile, an email item and a phone item are each their own role; card and address roles are as on main.
    const own = ['profile', 'email', 'phone'];
    if ((own.includes(record.role) || own.includes(record.type)) ? record.role !== record.type
      : ((record.role === 'card') !== (record.type === 'card') || (record.role !== 'card') !== (record.type === 'address'))
      || roles.has(record.role)) fail('request_invalid');
    roles.add(record.role);
    return Object.freeze({ role: record.role, entryId: record.entryId, type: record.type, fields: Object.freeze([...record.fields]),
      ...(record.type === 'card' && record.confirmedFields ? { confirmedFields: Object.freeze({ ...record.confirmedFields }) } : {}),
      plain: Object.freeze([...(record.plain ?? [])]), ...(record.billingAll === true ? { billingAll: true } : {}) });
  });
  // PROFILES35: documents to attach from the profile record, by slot: [{document, name}].
  const profile = records.find(record => record.role === 'profile');
  const documents = request.documents === undefined ? [] : request.documents;
  if (!Array.isArray(documents) || documents.length > MAX_PROFILE_DOCUMENTS || (documents.length && !profile)
    || documents.some(row => !row || typeof row !== 'object' || Array.isArray(row) || Object.keys(row).some(key => !['document', 'name'].includes(key))
      || !PROFILE_DOCUMENT_IDS.includes(row.document) || typeof row.name !== 'string' || row.name.length < 1 || row.name.length > 128)
    || new Set(documents.map(row => row.document)).size !== documents.length
    || (profile && profile.fields.length < 1 && documents.length < 1)) fail('request_invalid');
  return { origin: request.origin, records, within: request.within, frames: personalFramesOf(request.frames), addressRoles: Object.freeze([...(request.addressRoles ?? [])]),
    billingDone: Object.freeze([...(request.billingDone ?? [])]), cardDone: Object.freeze([...(request.cardDone ?? [])]),
    documents: Object.freeze(documents.map(row => Object.freeze({ document: row.document, name: row.name }))) };
}

// CARDALIAS: a saved label answers for its declared meaning (src/apc-broker-personal.mjs), so a card saved under the app's
// earlier autofill names (cc-number, cc-csc, one-box cc-exp) maps as one saved under the broker's names.
function sourceLabel(record, field) {
  const expected = sourceField[field] ?? field;
  const matches = record.fields.filter(label => personalFieldMeaning(record.type, label, record.confirmedFields) === expected);
  return matches.length === 1 ? matches[0] : null;
}

// AGENTADDR01431 (ruling 5): what a name box takes from a record: its saved full name; where an address holds none, its
// given name and family name typed as one name ('full-name'), or the one of them it holds. The record offers a part only
// where the name is read from it (personalFillLabels), so a part beside a saved or a tied full name is not here to take.
export function nameBoxSource(record) {
  const whole = sourceLabel(record, 'name');
  if (whole !== null || record.type !== 'address') return { fields: [whole], format: undefined };
  // (SELECTFILL01431: the additional name between them, "given additional family".)
  const parts = NAME_PARTS_IN_ORDER.map(part => sourceLabel(record, part)).filter(label => label !== null);
  return { fields: parts.length ? parts : [null], format: parts.length >= 2 ? 'full-name' : undefined };
}
// SELECTFILL01431 (F2), the composed rule's inverse: what a first-name, middle-name or last-name box takes from an address.
// Its own saved part where the address keeps the name in parts. Where it keeps one full name: the first-name box takes
// every word but the last and the last-name box the last word (no word of the name is dropped; a one-word name is the
// first name, and the last-name box is then left as it is); a middle-name box takes nothing from a full name.
export function namePartSource(record, token) {
  const part = NAME_PART_OF[token];
  if (!part || record.type !== 'address') return { fields: [null], format: undefined };
  const own = sourceLabel(record, part);
  if (own !== null) return { fields: [own], format: undefined };
  const whole = sourceLabel(record, 'name');
  return whole !== null && part !== NAME_MIDDLE ? { fields: [whole], format: token } : { fields: [null], format: undefined };
}
export const NAME_SPLIT_FORMATS = Object.freeze(['given-name', 'family-name']);
// FRICTION23 (the owner's mail report of 4 Dec 2026, item 2: "the Chase card stores its billing address as one field
// (can't fill street/ZIP boxes)"). A card's ONE saved billing-address text is read into an address's parts at the moment
// of the fill (src/pure/billing-address-split.mjs), for the boxes a form shows; nothing is saved. A planned row for one
// such box carries the card's billing label as its one field and the format `billing-<the box's autofill name>`.
export const BILLING_FORMATS = Object.freeze(Object.keys(BILLING_SPLIT_PARTS).map(token => `billing-${token}`));
/** The part of the billing address a planned row writes ('postal code', 'city' ...), or null for any other row. */
export const billingPartOf = row => (typeof row?.format === 'string' && BILLING_FORMATS.includes(row.format) ? BILLING_SPLIT_PARTS[row.format.slice(8)] : null);
/** A planned row as replies name it: `card:card number`, `address:city`, `card:<billing label>/postal code`. */
export const personalRowName = row => `${row.role}:${(row.fields ?? []).join('+')}${billingPartOf(row) ? `/${billingPartOf(row)}` : ''}`;
const NAME_TITLE = /^(?:mr|mrs|ms|miss|mx|dr|prof|sir|dame|rev|hon|fr|sr|sra|srta|herr|frau|mme|mlle|m)\.?$/iu;
const NAME_SUFFIX = /^(?:jr|sr|ii|iii|iv|2nd|3rd|4th|esq|phd|md|dds|dvm|cpa|rn|mba)\.?$/iu;
const NAME_PARTICLE = /^(?:de|del|della|der|den|di|da|das|do|dos|du|la|le|van|von|zu|ter|ten|bin|ibn|al|el|st|san|santa|mac|mc|o)$/iu;
// [given, family] of one saved full name: every word but the family name, and the family name (the last word, with the
// particles before it). One word is the given name. ['', ''] where the name does not split plainly.
export function splitFullName(name) {
  const text = `${name ?? ''}`.trim();
  const words = text.split(/\s+/u).filter(Boolean);
  if (words.length < 2) return [words.join(' '), ''];
  if (/[,;/]/u.test(text) || NAME_TITLE.test(words[0]) || NAME_SUFFIX.test(words.at(-1))
    || /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u.test(text)) return ['', ''];
  let at = words.length - 1;
  while (at > 1 && NAME_PARTICLE.test(words[at - 1])) at -= 1;
  return [words.slice(0, at).join(' '), words.slice(at).join(' ')];
}

// A target's expiry pattern is independent of how the card stores the date.
export const EXPIRY_PATTERNS = Object.freeze({ 'cc-exp': Object.freeze(['MM/YY', 'MMYY', 'MM/YYYY', 'MMYYYY']),
  'cc-exp-month': Object.freeze(['MM', 'M']), 'cc-exp-year': Object.freeze(['YYYY', 'YY']) });
const expiryPatternOf = (format, said) => (EXPIRY_PATTERNS[format]?.includes(said) ? said : EXPIRY_PATTERNS[format]?.[0]);

// This expression returns only normalized semantic metadata.  It deliberately
// omits labels, values, option text, selectors, and other page prose.
// ADDRESSSAVE: exported so the runtime names a box the agent typed into by this same reader (never a second list).
export const inspectCandidate = element => {
  const visible = node => {
    if (node.hidden || node.closest('[hidden],[inert]') || node.getAttribute('aria-hidden') === 'true') return false;
    const s = getComputedStyle(node);
    return s.display !== 'none' && s.visibility !== 'hidden' && s.visibility !== 'collapse' && node.getClientRects().length > 0;
  };
  // CARDBILLING0912 (a reviewer direction 30): a trailing "(optional)", "(required)" or "*" is no part of a box's name
  // ("City (Optional)" is a city box, "Zip code *" a postal-code box), in every reader that names a box by its words.
  const unmarked = value => `${value ?? ''}`.replace(/\s*(?:\(\s*(?:optional|required)\s*\)|\*+)\s*$/iu, '');
  const text = node => {
    const clone = node?.cloneNode(true);
    for (const value of clone?.querySelectorAll('input,textarea,select,[role="combobox"],[role="listbox"]') ?? []) value.remove();
    return unmarked(clone?.textContent).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  };
  const labelled = () => `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/).filter(Boolean).slice(0, 8)
    .map(id => text(document.getElementById(id))).join(' ');
  const attribute = name => unmarked(element.getAttribute(name)).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
  if (!element.isConnected || element.ownerDocument !== document || !visible(element)) return { state: 'skip' };
  const tag = element.localName;
  const type = tag === 'input' ? `${element.type ?? ''}`.toLowerCase() : tag;
  let picker = element.getAttribute('role') === 'combobox';
  if ((!['input', 'select', 'textarea'].includes(tag) && !picker) || element.disabled || element.readOnly
    || (!picker && ['hidden', 'file', 'button', 'submit', 'reset', 'image', 'checkbox', 'radio', 'range', 'color'].includes(type))) return { state: 'skip' };
  const autocompleteRaw = `${element.getAttribute('autocomplete') ?? ''}`.toLowerCase().trim();
  const autocomplete = autocompleteRaw.split(/\s+/u).filter(Boolean);
  const tokens = new Set(['cc-name', 'cc-number', 'cc-exp-month', 'cc-exp-year', 'cc-exp', 'cc-csc', 'name', 'organization', 'street-address', 'address-line1', 'address-line2', 'address-level1', 'address-level2', 'postal-code', 'country', 'country-name', 'tel', 'email',
    'given-name', 'additional-name', 'family-name']);
  const declared = [...new Set(autocomplete.filter(token => tokens.has(token)))];
  if (declared.length > 1) return { state: 'ambiguous' };
  let field = declared[0] ?? null;
  const namesOf = () => {
    const id = element.id;
    const label = id ? document.querySelector(`label[for="${CSS.escape(id)}"]`) : null;
    return [attribute('name'), attribute('id'), attribute('placeholder'), attribute('aria-label'), text(label), text(element.closest('label')), labelled()]
      .filter(Boolean).map(value => value.replace(/^(?:billing|shipping) /, ''));
  };
  if (!field) {
    const names = namesOf();
    // CARDALIAS: a checkout's own card words ("CVV2", "Card verification value", "Expiration Date (MMYY)", "MM/YY"); still
    // whole names only, and a box is planned only where the shared display contract counts it a card's (a CVV2 already).
    const exact = Object.entries({
      'cc-number': /^(?:card|credit card) number$/, 'cc-name': /^(?:cardholder(?: name)?|name on card)$/,
      'cc-csc': /^(?:cvv2?|cvc2?|cvv2? cvc2?|security code|card (?:security|verification) (?:code|value))$/,
      'cc-exp-month': /^(?:expiry|expiration|exp) month$/, 'cc-exp-year': /^(?:expiry|expiration|exp) year$/,
      'cc-exp': /^(?:card )?(?:expiry|expiration|exp)(?: date)?(?: mm ?yy(?:yy)?)?$|^mm ?yy(?:yy)?$/, email: /^e?mail$/, tel: /^(?:phone|telephone)$/, 'postal-code': /^(?:zip|zip code|postal code)$/,
      'address-line1': /^(?:address line 1|street address|street)$/, 'address-line2': /^(?:address line 2|apt|suite)$/,
      'address-level1': /^(?:state|province|region)$/, 'address-level2': /^(?:city|town|locality)$/, country: /^country$/,
      organization: /^(?:company|organization)$/, name: /^(?:full )?name$/,
      // SELECTFILL01431 (F2): a name's parts, whole names only as above.
      'given-name': /^(?:first ?name|given ?name|fname)$/, 'family-name': /^(?:last ?name|family ?name|surname|lname)$/, 'additional-name': /^(?:middle ?name|additional ?name|mname)$/,
    }).filter(([, expression]) => names.some(name => expression.test(name)))
      // (A box named "name" and labelled "First name" is the first name: the part stands before the whole.)
      .filter(([token], index, all) => token !== 'name' || !all.some(([other]) => ['given-name', 'additional-name', 'family-name'].includes(other)));
    if (exact.length > 1) return { state: 'ambiguous' };
    field = exact[0]?.[0] ?? null;
  }
  // SELECTFILL01431 (F2): a name-part box is an address's only inside an address block: its form, fieldset or section
  // holds a street or a postal-code box (the display contract's own test for a contact box). A sign-up form's "First
  // name" beside a password is no address's.
  let namePart = false;
  if (['given-name', 'additional-name', 'family-name'].includes(field)) {
    const scope = element.closest('fieldset,section,form');
    const says = node => `${node?.textContent ?? ''}`.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
    namePart = /(?:^|\s)(?:billing|shipping)(?:\s|$)/.test(autocompleteRaw) || [...(scope?.querySelectorAll('input,select,textarea') ?? [])].slice(0, 256).some(peer =>
      /(?:^|\s)(?:street-address|address-line1|postal-code)(?:\s|$)/.test(`${peer.getAttribute('autocomplete') ?? ''}`.toLowerCase())
      || [...(peer.labels ?? [])].some(node => /^(?:street address|address line 1|postal code|zip code)$/.test(says(node))));
  }
  // SELECTFILL01431 (ruling 5): a dropdown NO word names is a card expiry's month or year where its OPTIONS say so: the
  // twelve months in order, beside one run of this year's and the coming years (a birthday's years run back, and it has a
  // day list). Only as a pair, each the only list of its shape in the form. No value is read, only what the lists offer.
  let inferred = false;
  if (!field && tag === 'select') {
    const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
    const rowsOf = select => {
      const rows = Array.from(select.options).slice(0, 64).map(option => `${option.textContent ?? ''}`.replace(/\s+/gu, ' ').trim().toLowerCase());
      // A first row that is no month and no year is the list's own prompt ("Month", "YYYY", "--", nothing).
      return rows.length && !/^\d{1,4}$/u.test(rows[0]) && !MONTHS.some(name => rows[0].startsWith(name)) ? rows.slice(1) : rows;
    };
    const monthAt = (text, at) => {
      const number = /^(\d{1,2})(?:\D|$)/u.exec(text)?.[1] ?? /(?:^|\D)(\d{1,2})\)?$/u.exec(text)?.[1] ?? null;
      const name = /[a-z]{3,}/u.exec(text)?.[0] ?? null;
      if (number === null && name === null) return false;
      return (number === null || Number(number) === at + 1) && (name === null || name.startsWith(MONTHS[at]));
    };
    // (The attack's F5: only a dropdown whose own words name nothing else. Its label, aria-label, title, name and id say
    // nothing, or a date or a card ("mm", "expYear", "card-month"), or only what a page builder writes ("select",
    // "field_3"): twelve options 1-12 under "Number of tickets", or named "quantity", are no month.)
    const DATE_WORD = /^(?:m|y|mm|yy|yyyy|mon|mth|month|months|yr|year|years|date|exp|expiry|expires|expiration|expire|valid|validity|until|thru|through|card|credit|debit|cc|payment|pay|billing|checkout|of|the)$|month|year|^(?:cc|card)?exp|(?:mm|yy|yyyy)$/u;
    const BUILDER_WORD = /^(?:select|sel|field|fld|input|dropdown|drop|down|ddl|ctl|form|frm|control|option|opt|list|box|combo|item|el|element|comp|component|data|id|main|content|wrapper|container|group|row|col|native|ui|js|[a-z])$|\d/u;
    const namesNothingElse = select => {
      const id = select.id;
      const said = [select.getAttribute('name'), id, select.getAttribute('aria-label'), select.getAttribute('title')]
        .map(value => `${value ?? ''}`.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim())
        .concat([text(id ? document.querySelector(`label[for="${CSS.escape(id)}"]`) : null), text(select.closest('label')),
          `${select.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/).filter(Boolean).slice(0, 8).map(ref => text(document.getElementById(ref))).join(' ')]).join(' ');
      return said.split(' ').filter(Boolean).every(word => DATE_WORD.test(word) || BUILDER_WORD.test(word));
    };
    const shapeOf = select => {
      if (!namesNothingElse(select)) return null;
      const rows = rowsOf(select);
      if (rows.length === 12 && rows.every(monthAt)) return 'month';
      if (rows.length === 31 && rows.every((text, at) => Number(text) === at + 1)) return 'day';
      if (rows.length >= 3 && rows.length <= 40 && rows.every(text => /^(?:\d{2}|\d{4})$/u.test(text))) {
        const years = rows.map(text => (text.length === 2 ? 2000 + Number(text) : Number(text)));
        const now = new Date().getFullYear();
        if (years.every((year, at) => year === years[0] + at) && years[0] >= now - 1 && years[0] <= now + 1) return 'year';
      }
      return null;
    };
    const own = shapeOf(element);
    if (own === 'month' || own === 'year') {
      const scope = element.closest('form,fieldset,section') ?? document.body;
      const shapes = Array.from(scope.querySelectorAll('select')).slice(0, 32).filter(select => visible(select)).map(shapeOf);
      if (shapes.filter(shape => shape === 'month').length === 1 && shapes.filter(shape => shape === 'year').length === 1 && !shapes.includes('day')) {
        field = own === 'month' ? 'cc-exp-month' : 'cc-exp-year';
        inferred = true;
      }
    }
  }
  if (!field) return { state: 'skip' };
  // CARDALIAS: an expiry box's asked-for shape, from its own words, its length and its options' forms (never a value).
  // A one-box expiry is MM/YY unless its words say MMYY or a four-digit year, or it holds only four characters.
  let expiry;
  if (field === 'cc-exp' || field === 'cc-exp-month' || field === 'cc-exp-year') {
    const said = ` ${namesOf().join(' ')} `;
    const max = tag === 'input' && element.maxLength > 0 ? element.maxLength : 0;
    const options = tag === 'select' ? Array.from(element.options).slice(0, 128)
      .flatMap(option => [`${option.value}`.trim(), `${option.textContent ?? ''}`.trim()]) : [];
    if (field === 'cc-exp') {
      const compact = / mmyy(?:yy)? /.test(said) || max === 4;
      const long = / (?:mm ?)?yyyy /.test(said);
      expiry = `MM${compact ? '' : '/'}${long ? 'YYYY' : 'YY'}`;
    } else if (field === 'cc-exp-month') {
      expiry = options.includes('1') && !options.includes('01') ? 'M' : 'MM';
    } else {
      expiry = max === 2 || (/ yy /.test(said) && !/ (?:mm ?)?yyyy /.test(said))
        || (options.some(value => /^\d{2}$/.test(value)) && !options.some(value => /^\d{4}$/.test(value))) ? 'YY' : 'YYYY';
    }
  }
  if (tag === 'input' && ['text', 'search'].includes(type)
    && autocomplete.some(token => ['street-address', 'address-line1', 'address-line2'].includes(token))) picker = false;
  const scope = element.closest('fieldset,section,form');
  const context = autocomplete.join(' ') + ' ' + text(element.closest('fieldset')?.querySelector('legend')) + ' '
    + `${scope?.getAttribute('name') ?? ''} ${scope?.id ?? ''} ${scope?.getAttribute('aria-label') ?? ''} ${scope?.className ?? ''} ${attribute('name')} ${attribute('id')} ${attribute('aria-label')} ${text(element.id ? document.querySelector(`label[for="${CSS.escape(element.id)}"]`) : null)}`.toLowerCase().replace(/[_-]/g, ' ');
  // (The routing seat's ruling 5 on seal request 1, 5 Dec 2026: a block labelled delivery, ship to or shipping is
  // shipping, never billing, even inside a form classed billing. The block's own label is the nearest legend or heading
  // that stands before the box on the way up to its fieldset, section or form; read only for an address's box.)
  const SHIPPING_SAID = /(?:^|\s)(?:section[- ]?shipping|shipping|delivery|deliver to|ship to)(?:\s|$)/;
  const BILLING_SAID = /(?:^|\s)(?:section[- ]?billing|billing)(?:\s|$)/;
  let blockSays = '';
  if (['street-address', 'address-line1', 'address-line2', 'address-level1', 'address-level2', 'postal-code', 'country', 'country-name'].includes(field)) {
    for (let node = element, depth = 0; node && node !== scope && depth < 12 && blockSays === ''; node = node.parentElement, depth += 1) {
      for (let before = node.previousElementSibling, steps = 0; before && steps < 12 && blockSays === ''; before = before.previousElementSibling, steps += 1) {
        if (/^(?:legend|h[1-6])$/.test(before.localName) || before.getAttribute('role') === 'heading') blockSays = ` ${text(before)} `;
      }
    }
  }
  // (The box's own words come first: its autocomplete section, its name, its id, its label.)
  const ownSays = ` ${attribute('name')} ${attribute('id')} ${attribute('aria-label')} ${text(element.id ? document.querySelector(`label[for="${CSS.escape(element.id)}"]`) : null)} `;
  const ownShipping = (autocomplete.includes('shipping') && !autocomplete.includes('billing')) || (SHIPPING_SAID.test(ownSays) && !BILLING_SAID.test(ownSays));
  const blockShipping = ownShipping || (SHIPPING_SAID.test(blockSays) && !BILLING_SAID.test(blockSays));
  const combinedAddress = !blockShipping && BILLING_SAID.test(context) && SHIPPING_SAID.test(context);
  const role = blockShipping ? 'shipping' : combinedAddress ? null : BILLING_SAID.test(context) ? 'billing'
    : SHIPPING_SAID.test(context) ? 'shipping' : null;
  // Pin semantic identity, not cosmetic labels. Country changes may relabel
  // ZIP to Postal code without changing the writable field or its meaning.
  const basis = `${tag}|${type}|${autocompleteRaw}|${attribute('name')}|${attribute('id')}|${field}|${role ?? ''}|${element.required === true}${inferred ? '|options' : ''}`;
  let hash = 2166136261;
  for (let index = 0; index < basis.length; index += 1) hash = Math.imul(hash ^ basis.charCodeAt(index), 16777619);
  return { state: 'ok', field, role, ...(namePart ? { namePart: true, ...(`${element.value ?? ''}`.trim() !== '' ? { held: true } : {}) } : {}), required: element.required === true || element.getAttribute('aria-required') === 'true', inputType: picker ? 'combobox' : type, signature: `${field}:${role ?? ''}:${hash >>> 0}`,
    ...(expiry ? { expiry } : {}), ...(inferred ? { inferred: true } : {}) };
};
const normalizeWrite = (element, value) => {
  if (element.required && value.trim() === '') return { state: 'invalid' };
  if (element.localName !== 'select') return { state: 'ok', value };
  const exact = Array.from(element.options).filter(option => !option.disabled && !option.closest('optgroup[disabled]')
    && (option.value === value || option.textContent.trim() === value));
  return exact.length === 1 ? { state: 'ok', value: exact[0].value } : { state: 'invalid' };
};
// SELECTFILL01431 (ruling 5): the boxes NO word names that sit in the form of a pinned card box: empty text boxes, and
// dropdowns left on their first choice. A count and nothing else. A card part the plan found no box for is then said in the
// reply (never a plain ok over an empty box), and never typed into a box no plan pinned.
// FRICTION23 (rule b, the routing seat's ruling i): an UNMARKED postal-code or country box is the card's where it stands
// beside the card's own boxes in a form with no street box (a processor's card element with its lone ZIP). Asked of the
// box's own form (else its fieldset, section or group; else its document): whether a card box stands there, and a street.
export const billingScopeOf = new Function(`return element => {
  const inspect = (${inspectCandidate});
  const scope = element.closest('form') ?? element.closest('fieldset,section,[role="form"],[role="group"]') ?? element.ownerDocument.body;
  let card = false, street = false;
  for (const box of Array.from(scope.querySelectorAll('input,select,textarea')).slice(0, 256)) {
    if (box === element) continue;
    let meta;
    try { meta = inspect(box); } catch { continue; }
    if (meta?.state !== 'ok') continue;
    if (['cc-number', 'cc-csc', 'cc-exp', 'cc-exp-month', 'cc-exp-year'].includes(meta.field)) card = true;
    if (['street-address', 'address-line1'].includes(meta.field)) street = true;
  }
  return { card, street };
}`)();
// CARDBILLING0912 (a reviewer direction 30, the ruling of 9 Dec: rule d). The address set an unmarked box stands in: its form
// (or fieldset, section, group), whether that form holds the card's own boxes, how many street and postal-code boxes it
// holds, whether EVERY address box of it is empty, and whether it says shipping anywhere a person reads it: an autocomplete
// section, the boxes' own words, the set's legend, the nearest heading before it. Counts and yes/no only: no value, no word.
export const billingSetOf = new Function(`return element => {
  const inspect = (${inspectCandidate});
  const scope = element.closest('form') ?? element.closest('fieldset,section,[role="form"],[role="group"]') ?? element.ownerDocument.body;
  const ADDRESS = ${JSON.stringify(Object.keys(BILLING_SPLIT_PARTS))};
  const SHIPPING = /(?:^|[^a-z])(?:shipping|ship\\s+to|delivery|deliver\\s+to|recipient)(?:[^a-z]|$)/;
  const words = node => \`\${node?.textContent ?? ''}\`.toLowerCase();
  let card = false, streets = 0, postals = 0, empty = true, shipping = false;
  const set = [], cards = [];
  for (const box of Array.from(scope.querySelectorAll('input,select,textarea')).slice(0, 256)) {
    let meta;
    try { meta = inspect(box); } catch { continue; }
    if (meta?.state !== 'ok') continue;
    if (['cc-number', 'cc-csc', 'cc-exp', 'cc-exp-month', 'cc-exp-year', 'cc-name'].includes(meta.field)) cards.push(box);
    if (['cc-number', 'cc-csc', 'cc-exp', 'cc-exp-month', 'cc-exp-year'].includes(meta.field)) card = true;
    if (!ADDRESS.includes(meta.field)) continue;
    set.push(box);
    if (['street-address', 'address-line1'].includes(meta.field)) streets += 1;
    if (meta.field === 'postal-code') postals += 1;
    // (Mythos, 9 Dec: a box rule d never writes, the country, is no part of the emptiness test: a country the page preselected
    // stays exactly as it is and does not keep the card's billing address out; every box rule d WOULD write must be empty.
    // A select is empty ONLY where its selected option's value is the empty string: one showing any option with a value, the
    // first one included, holds something; a page default is not told from a choice.)
    if (!['country', 'country-name'].includes(meta.field) && \`\${box.value ?? ''}\` !== '') empty = false;
    if (meta.role === 'shipping') shipping = true;
    const said = [box.getAttribute('placeholder'), box.getAttribute('aria-label'), ...Array.from(box.labels ?? []).map(words), words(box.closest('label'))]
      .map(value => \`\${value ?? ''}\`.toLowerCase()).join(' ');
    if (SHIPPING.test(said)) shipping = true;
  }
  if (set.length) {
    if (SHIPPING.test(words(set[0].closest('fieldset')?.querySelector('legend')))) shipping = true;
    const headings = Array.from(element.ownerDocument.querySelectorAll('h1,h2,h3,h4,h5,h6,[role="heading"]')).slice(0, 256)
      .filter(node => set[0].compareDocumentPosition(node) & Node.DOCUMENT_POSITION_PRECEDING);
    if (SHIPPING.test(words(headings[headings.length - 1]))) shipping = true;
    // (Mythos, 9 Dec, on the verify's boundary: the words a person reads that introduce or label the set, wherever they stand:
    // (a) all visible text inside the set's own block, the smallest ancestor holding every address box of the set and none
    // of the card's boxes; (b) the visible text before the set's first box in document order, back to the form's previous
    // box or button or its start, at most 400 characters. A shipping word in either: shipping, not taken.)
    const view = element.ownerDocument.defaultView;
    const seen = text => {
      const holder = text.parentElement;
      // (Visible = RENDERED on screen, by CSS display, visibility and a box, whatever aria-hidden or [hidden] say: an
      // aria-hidden line a person still reads is read here too; the verify's boundary of 9 Dec.)
      if (!holder || holder.closest('select,option,textarea,script,style,template')) return false;
      const style = view.getComputedStyle(holder);
      return style.display !== 'none' && style.visibility !== 'hidden' && style.visibility !== 'collapse' && holder.getClientRects().length > 0;
    };
    let block = set[0].parentElement;
    while (block && block !== scope.parentElement && !set.every(box => block.contains(box))) block = block.parentElement;
    if (block && !cards.some(box => block.contains(box))) {
      const walk = element.ownerDocument.createTreeWalker(block, NodeFilter['SHOW_TEXT']);
      let inside = '';
      for (let node = walk.nextNode(), steps = 0; node && steps < 2_000 && inside.length < 4_000; node = walk.nextNode(), steps += 1) {
        if (seen(node)) inside += \` \${node['data']}\`;
      }
      if (SHIPPING.test(inside.toLowerCase())) shipping = true;
    }
    const back = element.ownerDocument.createTreeWalker(scope, NodeFilter['SHOW_ELEMENT'] | NodeFilter['SHOW_TEXT']);
    back.currentNode = set[0];
    let before = '';
    for (let node = back.previousNode(), steps = 0; node && steps < 2_000 && before.length < 400; node = back.previousNode(), steps += 1) {
      if (node.nodeType === Node.ELEMENT_NODE) {
        if (node.matches('select,textarea,button,input:not([type="hidden"])') && !node.contains(set[0])) break;
        continue;
      }
      if (seen(node)) before = \`\${node['data']} \${before}\`;
    }
    if (SHIPPING.test(before.slice(-400).toLowerCase())) shipping = true;
  }
  return { card, streets, postals, empty, shipping };
}`)();
export const unnamedBoxesBeside = new Function(`return element => {
  const inspect = (${inspectCandidate});
  const scope = element.closest('form') ?? element.closest('fieldset,section,[role="form"],[role="group"]');
  if (!scope) return 0;
  let count = 0;
  for (const box of Array.from(scope.querySelectorAll('input,select')).slice(0, 256)) {
    if (box === element) continue;
    const type = box.localName === 'input' ? \`\${box.type ?? ''}\`.toLowerCase() : 'select';
    if (!['text', 'tel', 'number', 'password', 'select'].includes(type)) continue;
    if (type === 'select' ? box.selectedIndex > 0 : \`\${box.value ?? ''}\` !== '') continue;
    let meta;
    try { meta = inspect(box); } catch { continue; }
    // (inspect answers 'skip' for a hidden, disabled or read-only box too: those are told apart here.)
    if (meta?.state !== 'skip' || box.disabled || box.readOnly || box.getClientRects().length === 0) continue;
    const style = getComputedStyle(box);
    if (style.display === 'none' || style.visibility === 'hidden' || box.closest('[hidden],[inert]')) continue;
    count += 1;
  }
  return count;
}`)();
// CARDFIX1212 (the Advisor's ruling of 12 Dec, point 1): the same boxes, listed, for the reply's recovery: each with a
// selector the private fill accepts and what the box says of itself (its type, name, id, token, placeholder, a short label).
// Never a value: the boxes counted are empty. Bounded to eight.
export const unnamedBoxesBesideDetail = new Function(`return element => {
  const inspect = (${inspectCandidate});
  const selectorOf = (${elementSelectorInDocument});
  const scope = element.closest('form') ?? element.closest('fieldset,section,[role="form"],[role="group"]');
  if (!scope) return [];
  const out = [];
  for (const box of Array.from(scope.querySelectorAll('input,select')).slice(0, 256)) {
    if (box === element) continue;
    const type = box.localName === 'input' ? \`\${box.type ?? ''}\`.toLowerCase() : 'select';
    if (!['text', 'tel', 'number', 'password', 'select'].includes(type)) continue;
    if (type === 'select' ? box.selectedIndex > 0 : \`\${box.value ?? ''}\` !== '') continue;
    let meta;
    try { meta = inspect(box); } catch { continue; }
    if (meta?.state !== 'skip' || box.disabled || box.readOnly || box.getClientRects().length === 0) continue;
    const style = getComputedStyle(box);
    if (style.display === 'none' || style.visibility === 'hidden' || box.closest('[hidden],[inert]')) continue;
    let selector = null;
    try { selector = selectorOf(box)?.selector ?? null; } catch { selector = null; }
    if (!selector || typeof selector !== 'string' || selector.length > 1024) continue;
    const text = node => \`\${node?.textContent ?? ''}\`.replace(/\\s+/g, ' ').trim().slice(0, 60);
    const label = box.getAttribute('aria-label') || text(box.labels?.[0]) || text(box.closest('label')) || '';
    out.push({ selector, origin: location.origin, tag: box.localName, type, name: \`\${box.getAttribute('name') ?? ''}\`.slice(0, 64), id: \`\${box.id ?? ''}\`.slice(0, 64),
      autocomplete: \`\${box.getAttribute('autocomplete') ?? ''}\`.slice(0, 32), placeholder: \`\${box.getAttribute('placeholder') ?? ''}\`.slice(0, 60),
      maxlength: \`\${box.getAttribute('maxlength') ?? ''}\`.slice(0, 8), ...(label ? { label } : {}) });
    if (out.length >= 8) break;
  }
  return out;
}`)();
const readBackEquals = (element, expected) => element.ownerDocument === document && element.isConnected
  && `${element.value ?? ''}` === expected;
// SELECTFILL01431: a dropdown's option, chosen in the page by the one shared rule (src/pure/select-option-match.mjs) from
// the saved value and what it means (an expiry year saved as 2028 chooses the option valued 28). The answer is the chosen
// option's own value AND ITS PLACE in the list, which the write and the read-backs then name exactly (two options may
// carry one value: Washington and Western Australia both valued "WA"; the attack's F1); or which refusal it is, with the
// list's words (never a silent blank). Any other box: the value as given, as normalizeWrite answers.
const normalizeSelectWrite = Object.defineProperty(new Function(`return (element, { value, meaning = null, country = null }) => {
  if (element.required && value.trim() === '') return { state: 'invalid' };
  if (element.localName !== 'select') return { state: 'ok', value };
  const chosen = (${selectWriterSource})(${matchSelectOption}).choose(element, value, meaning, typeof country === 'string' ? { country } : {});
  return chosen.state === 'chosen' ? { state: 'ok', value: chosen.option.value, index: chosen.index } : chosen;
}`)(), 'name', { value: 'normalizeSelectWrite' });
// A written dropdown read back: the option it holds now is the one chosen (at its place), or one that is its same choice.
const selectReadBack = Object.defineProperty(new Function(`return (element, { expected, choice }) => {
  if (element.ownerDocument !== document || !element.isConnected) return false;
  if (element.localName !== 'select') return \`\${element.value ?? ''}\` === expected;
  const writer = (${selectWriterSource})(${matchSelectOption});
  return writer.holds(element, expected, choice?.meaning ?? null, writer.settingsOf(choice)) === 'held';
}`)(), 'name', { value: 'selectReadBack' });
// What a planned row's value means to a dropdown: an expiry part by its pattern, else by its one saved field's meaning.
const rowSelectMeaning = row => (['M', 'MM'].includes(row.splitPattern) || row.format === 'cc-exp-month' ? 'month'
  : ['YY', 'YYYY'].includes(row.splitPattern) || row.format === 'cc-exp-year' ? 'year'
    // (Fix round 2, S4: a one-box expiry, composed of the saved month and year or the saved one-box expiry.)
    : row.format === 'cc-exp' ? 'expiry'
    // (FRICTION23: a part of a card's one-field billing address.)
    : billingPartOf(row) ? (billingPartOf(row) === 'state' ? 'state' : billingPartOf(row) === 'country' ? 'country' : null)
    : Array.isArray(row.fields) && row.fields.length === 1 ? personalSelectMeaning(row.fields[0]) : null);
const rowName = row => personalRowName(row);
const refuseChoice = (result, row) => {
  const error = new ApcBrokerBrowserPortError(`apc_broker_browser_port_${result.state}`, 'no single option of this dropdown is the saved value; nothing was written');
  error.options = Array.isArray(result.options) ? result.options.filter(text => typeof text === 'string').slice(0, 64).map(text => text.slice(0, 80)) : [];
  if (Number.isSafeInteger(result.optionCount)) error.optionCount = result.optionCount;
  error.field = rowName(row);
  throw error;
};

// PROFILES35: the profile pass over what the card/address pass left. Profile targets need not be masked by the
// display contract (a name, a birth date); the owner's reply scrub covers the secret tier once filled.
// A secret-tier value (a government number, a security answer) goes only into a box the display contract masks, so no
// later read shows it; any other box for it is refused by name, and the personal tier still fills (PROFILES35 fix 1).
async function planProfileTargets({ left, profileRecord, documents, addressChosen, planned, handles, refused }) {
  const argument = profilePageArgument(documents.map(row => row.document));
  const files = [];
  for (const item of left) {
    let meta;
    try { meta = await item.handle.evaluate(inspectProfileCandidate, argument); } catch { meta = null; }
    if (meta?.state === 'ambiguous') fail('target_ambiguous');
    if (meta?.state !== 'ok') { await item.handle.dispose(); continue; }
    if (meta.kind === 'file') { files.push({ item, meta }); continue; }
    const row = profileRowFor(meta, profileRecord, { addressChosen });
    if (!row) { await item.handle.dispose(); continue; }
    const secret = profileRowTier(row) === 'secret';
    if (secret && !(await item.handle.evaluate(secretDisplayMetadata))) {
      if (!refused.some(entry => entry.field === row.fields[0])) refused.push(Object.freeze({ field: row.fields[0], code: 'broker_profile_secret_unmasked' }));
      await item.handle.dispose();
      continue;
    }
    if (planned.length >= MAX_FIELDS) fail('scan_bound');
    const part = row.format?.startsWith('bday-') && ['day', 'month', 'year'].includes(row.format.slice(5)) ? row.format.slice(5) : null;
    // A confirm box (email twice) takes the same value; a profile row may repeat.
    planned.push({ role: 'profile', entryId: profileRecord.entryId, fields: row.fields, format: row.format, part, profile: true, secret,
      signature: meta.signature, inputType: meta.inputType, scope: item.candidate.scope });
    handles.push(item.handle);
  }
  const wanted = new Map(documents.map(row => [row.document, row]));
  const assigned = new Map();
  for (const file of files) if (file.meta.doc && wanted.has(file.meta.doc)) {
    if (assigned.has(file.meta.doc)) fail('target_ambiguous', 'two upload boxes take one document');
    assigned.set(file.meta.doc, file);
  }
  const open = files.filter(file => ![...assigned.values()].includes(file));
  const missing = [...wanted.keys()].filter(id => !assigned.has(id));
  // One document and one unnamed box: that box takes it.
  if (missing.length === 1 && open.length === 1) assigned.set(missing.pop(), open.pop());
  if (missing.length) fail('mapping_missing', 'no upload box for a chosen document');
  for (const file of files) if (![...assigned.values()].includes(file)) await file.item.handle.dispose();
  for (const [id, file] of assigned) {
    if (planned.length >= MAX_FIELDS) fail('scan_bound');
    planned.push({ role: 'profile', entryId: profileRecord.entryId, fields: [], document: id, name: wanted.get(id).name, profile: true,
      signature: file.meta.signature, inputType: 'file', scope: file.item.candidate.scope });
    handles.push(file.item.handle);
  }
}

// A file box is never text-writable, so it is not a private element pin: it holds by origin, frame and element.
function pinProfileFileTarget(page, { origin, handle, frame }) {
  let disposed = false;
  const validate = async () => {
    if (disposed) fail('disposed');
    let current = null;
    try { current = new URL(page.url()).origin; } catch { /* a closed page has no origin */ }
    if (current !== origin || (typeof frame?.isDetached === 'function' && frame.isDetached())) fail('target_changed');
    let state = false;
    try {
      state = await handle.evaluate(element => element.ownerDocument === document && element.isConnected
        && element.localName === 'input' && `${element.type}`.toLowerCase() === 'file' && !element.disabled);
    } catch { /* detached */ }
    if (state !== true) fail('target_changed');
  };
  return Object.freeze({ validate, dispose: async () => { disposed = true; await handle.dispose().catch(() => {}); } });
}

async function writeProfileDocument(page, item, file, { beforeWrite, beforeRelease } = {}) {
  await item.target.validate();
  const guard = await beforeWrite?.();
  await item.target.validate();
  if (guard !== false) await trackPrivateBrokerFilledTarget(page, item.handle);
  beforeRelease?.();
  // Bytes go from Node to the box; the agent never holds them.
  try {
    await item.handle.setInputFiles({ name: file.name, mimeType: file.mimeType,
      buffer: Buffer.from(file.bytes.buffer, file.bytes.byteOffset, file.bytes.byteLength) }, { timeout: 10_000 });
  } catch { fail('target_not_writable'); }
  if (await item.handle.evaluate(profileFileReadBack, { name: file.name, size: file.bytes.byteLength }) !== true) fail('target_not_writable');
}

const readBackOf = (item, expected, { settled = false } = {}) => item.row.inputType === 'combobox'
  ? item.handle.evaluate(privatePickerReadBack, rowSelectMeaning(item.row) === null ? expected : { value: expected, choice: { meaning: rowSelectMeaning(item.row), ...(item.country ? { country: item.country } : {}) } })
  : item.row.profile ? item.handle.evaluate(profileReadBackEquals, { expected, part: item.row.part ?? null })
    : item.row.inputType === 'select' && item.choice ? item.handle.evaluate(selectReadBack, { expected, choice: item.choice })
      : settled || item.row.role === 'card' ? item.handle.evaluate(readBackKept, { expected, kind: keptKindOf(rowName(item.row), expected), ...(item.country ? { country: item.country } : {}) })
        : item.handle.evaluate(readBackEquals, expected);
// EDGEFRAMES R18/R19: after focus left the boxes, a page may set a value in its own shape on blur (spaces in a card number,
// a slash in an expiry): the same letters and digits read as written ("reformatted"); anything else does not.
// STRIPECARD01431 (measured on Stripe's real elements, 5 Dec 2026): a processor's card box sets that shape AS IT IS TYPED,
// not on blur: Stripe's number box holds "4242 4242 4242 4242" the moment the last digit is in, and its expiry "07 / 29".
// The read-back right after a card box is written therefore reads by the same rule (the same letters and digits); before,
// it asked for the exact text, so every fill the engine typed into a real Stripe element stopped after the number. The
// settled read at the end of the fill is unchanged and still the last word. Every other box is read exactly, as before.
const leaveBox = element => { if (element.ownerDocument === document && element.isConnected && element.matches(':focus')) element.blur(); return true; };
// LOSTWRITE01431 round 4 (the routing seat's ruling): the same letters and digits are no longer enough: the box keeps the value
// when the kept table's row for the part this box took (src/pure/kept-value.mjs, composed here by its source) reads its form as
// the same value: a card number by its digits or a mask of its last four, an expiry by its month and year, a postal code with its
// zeros, a name ignoring case; a code, a password, an unknown part only exactly. The personal fill and the private fills now
// read one table. (Round 5, the verify's E11: a country or a state TEXT box the page writes as the code of the saved name, or
// the name of the saved code, is the same place by the dropdown rule's code<->name mapping, as in the private fills.)
const readBackKept = new Function(`return (${((element, { expected, kind, country = null }) => {
  if (element.ownerDocument !== document || !element.isConnected) return false;
  const value = `${element.value ?? ''}`;
  if (value === expected) return true;
  if (element.localName === 'select') return false;
  const keep = __APC_KEPT__;
  const matchOption = __APC_SELECT_MATCH__;
  const sameRegion = (box, saved) => ['country', 'state'].some(meaning => {
    try { return matchOption([{ text: box, value: box }], saved, meaning, typeof country === 'string' ? { country } : {})?.state === 'chosen'; } catch { return false; }
  });
  return keep(kind, expected, value, sameRegion) === 'reformatted';
}).toString().replace('__APC_KEPT__', () => `(${keptTableWord})`).replace('__APC_SELECT_MATCH__', () => `(${matchSelectOption})`)})`)();

// BROWSERFILL: a browser-filled card row is read back as the browser writes it (the expiry in the page's own shape).
function browserExpectation(plan, values, index) {
  return cardOfPlan(plan, values)?.rows.find(row => row.index === index)?.expect ?? null;
}

function formatExpiryPart(value, pattern) {
  if (pattern === 'M' || pattern === 'MM') {
    const month = value.trim().padStart(2, '0');
    if (!/^(0[1-9]|1[0-2])$/u.test(month)) fail('format_invalid');
    return pattern === 'M' ? String(Number(month)) : month;
  }
  const year = value.trim();
  if (!/^(?:\d{2}|\d{4})$/u.test(year)) fail('format_invalid');
  if (pattern === 'YY') return year.slice(-2);
  return year.length === 2 ? `20${year}` : year;
}

export function formatPersonalValue(row, sourceValues, { billingSplitOf } = {}) {
  if (!row || typeof row !== 'object' || !sourceValues || typeof sourceValues !== 'object' || Array.isArray(sourceValues)) fail('format_invalid');
  if (row.role === 'profile') {
    if (row.format !== undefined && !PROFILE_FORMATS.includes(row.format)) fail('format_invalid');
    const value = formatProfileValue(row, sourceValues);
    if (typeof value !== 'string') fail('format_invalid');
    return value;
  }
  const values = row.fields?.map(field => sourceValues[field]);
  if (!Array.isArray(values) || values.some(value => typeof value !== 'string')) fail('format_invalid');
  if (row.format === undefined) {
    if (values.length !== 1) fail('format_invalid');
    return values[0];
  }
  if (row.format === 'street-address') {
    if (values.length < 1 || values.length > 2) fail('format_invalid');
    return values.filter(value => value.length > 0).join('\n');
  }
  // AGENTADDR01431 (ruling 5): an address's given name and family name, typed as one full name.
  if (row.format === 'full-name') {
    if (values.length < 2 || values.length > 3) fail('format_invalid');
    return values.map(value => value.trim()).filter(value => value.length > 0).join(' ');
  }
  // SELECTFILL01431 (F2): a first-name or a last-name box from an address's one saved full name: every word but the last,
  // and the last word; a one-word name is the first name (the last-name box then takes nothing: an empty value, which the
  // write leaves unwritten).
  // (The attack's F16: a name that does not split plainly gives NEITHER part, and the reply says so: a comma ("Smith,
  // John"), a title before it or a suffix after it ("Dr. John Smith Jr."), or a script that writes the family name first.
  // A family name's own particles stay with it: "Ludwig van Beethoven" is Ludwig and van Beethoven.)
  // FRICTION23: one part of the card's one-field billing address; '' where the text does not split plainly or has no
  // such part (the write then leaves the box as it is).
  if (billingPartOf(row)) {
    if (values.length !== 1) fail('format_invalid');
    // (The non-author review's N1: a fill that splits its card's text once hands that split in.)
    const options = { countryName: row.format === 'billing-country-name' };
    return (typeof billingSplitOf === 'function' ? billingPartOfSplit(billingSplitOf(values[0]), billingPartOf(row), options) : billingAddressPart(values[0], billingPartOf(row), options)) ?? '';
  }
  if (NAME_SPLIT_FORMATS.includes(row.format)) {
    if (values.length !== 1) fail('format_invalid');
    const [given, family] = splitFullName(values[0]);
    return row.format === 'given-name' ? given : family;
  }
  if (!EXPIRY_PATTERNS[row.format]) fail('format_invalid');
  const pattern = row.pattern ?? (row.format === 'cc-exp' ? 'MM/YY' : undefined);
  if (!EXPIRY_PATTERNS[row.format].includes(pattern)) fail('format_invalid');
  // Saved month and year (one box only), or CARDALIAS: one saved one-box expiry, read as the app labels it (MM/YY).
  const parts = row.format === 'cc-exp' && values.length === 2 ? values
    : values.length === 1 ? combinedExpiryParts(values[0]) : null;
  if (!parts) fail('format_invalid');
  const month = formatExpiryPart(parts[0], pattern === 'M' ? 'M' : 'MM');
  const year = formatExpiryPart(parts[1], pattern.endsWith('YYYY') ? 'YYYY' : 'YY');
  if (row.format === 'cc-exp-month') return month;
  if (row.format === 'cc-exp-year') return year;
  return month + (pattern.includes('/') ? '/' : '') + year;
}

// CARDALIAS: a saved one-box expiry, month first as the app's "Expiry (MM/YY)" row asks: M/YY, MM/YY, MM/YYYY (any of
// / - . or a space between), MMYY, MMYYYY, or a year-first YYYY-MM. Anything else, and any month outside 1-12, is refused;
// a value that could be read two ways is never guessed (YYMM and YYYYMM fail the month check).
function combinedExpiryParts(value) {
  const text = value.trim();
  let match = /^(\d{1,2})\s*[/\-. ]\s*(\d{2}|\d{4})$/u.exec(text) ?? /^(\d{2})(\d{2}|\d{4})$/u.exec(text);
  if (match) return [match[1], match[2]];
  match = /^(\d{4})\s*[/\-.]\s*(\d{1,2})$/u.exec(text);
  return match ? [match[2], match[1]] : null;
}

// EDGEFRAMES F8b (the routing seat, 2 Dec 2026): which card parts sit in the page's frames (named in `frames` or not), by
// each frame's own document's origin. Value-free, in APC's world of each frame, bounded; read only for a card fill, so a fill that leaves
// them can say where they are.
function readCardParts(selectorOf) {
  const candidates = [];
  const parts = new Set();
  const said = value => `${value ?? ''}`.toLowerCase().replace(/[^a-z0-9]+/gu, ' ').trim();
  for (const element of [...document.querySelectorAll('input,select')].slice(0, 64)) {
    if (!element.isConnected || `${element.type ?? ''}`.toLowerCase() === 'hidden') continue;
    const tokens = said(element.getAttribute('autocomplete')).split(' ');
    const names = [said(element.getAttribute('name')), said(element.getAttribute('id'))];
    let part;
    if (tokens.includes('cc') && tokens.includes('number')) part = 'card number';
    else if (tokens.includes('cc') && tokens.includes('csc')) part = 'security code';
    else if (tokens.includes('cc') && tokens.includes('exp')) part = 'expiry';
    else if (names.some(name => /^(?:card ?number|cc ?number|cardnumber)$/u.test(name))) part = 'card number';
    else if (names.some(name => /^(?:cvc2?|cvv2?|csc|security code)$/u.test(name))) part = 'security code';
    else if (names.some(name => /^(?:exp(?:iry|iration)?(?: date)?|cc ?exp)$/u.test(name))) part = 'expiry';
    if (!part) continue;
    parts.add(part);
    if (selectorOf && candidates.length < 16 && !element.disabled && !element.readOnly && !element.value && element.getClientRects().length) {
      const selector = selectorOf(element)?.selector;
      if (selector) candidates.push({ part, selector, tag: element.localName, autocomplete: element.autocomplete, origin: self.origin });
    }
  }
  let origin = null;
  try { origin = typeof self !== 'undefined' && typeof self.origin === 'string' ? self.origin : null; } catch { origin = null; }
  return { origin, parts: [...parts], candidates };
}
const cardPartsInDocument = new Function(`return () => (${readCardParts})()`)();
const cardReferencesInDocument = new Function(`return () => (${readCardParts})(${elementSelectorInDocument})`)();
// STRIPECARD01431 (the owner, 5 Dec 2026: "the agent names the card, APC finds Stripe's card frame and fills it"; the routing
// seat's ruling (a), 23:50Z, on what the Opus review found: with the local defaults the agent's naming of a frame was the
// one step that looked at a frame's origin). Where a fill named NO frame and the card's number has no box in the page's
// own document, the frames that hold the card's boxes are found, under the ruling's own conditions:
//   - child frames of the page's own document that all report exactly ONE origin, each holding a box of the card's own
//     (its number, its expiry, its code), and beside them a frame of that same origin that holds a postal-code box (a
//     processor's split element keeps the ZIP in a frame of its own);
//   - each a frame a person could see and would type into (frameSeenByAPerson): on screen once scrolled to and not
//     covered (five points, see there), at least 100 by 12 pixels (Stripe's own card frame is 520 by 17), not
//     transparent, under no hidden, inert or aria-hidden ancestor, and inside `within` where the agent gave one;
//   - each named by a selector that finds that one iframe (its name, its title or its id), and then pinned exactly as a
//     frame the agent named (pinAutofillFrames: the page's own child, its own origin);
//   - and the reply always says which frames (foundFrames).
// Frames of two origins, a frame that fails one of these, or one no such selector finds: nothing is guessed, and the fill
// says where the boxes are, as before. The gate is told the frame's origin as for a named frame.
// (Follow-up 2, the non-author verify's F1, 6 Dec 2026: one hit-test at the middle chose a frame under an opaque "Loading"
// layer that lets clicks through, and one covered but for a 4 px band. Measured in the pinned Chrome: a hit-test never
// sees a layer with pointer-events:none at all; the browser's own visibility observer does, but it also calls Stripe's
// own split number frame not visible, because Stripe's pay button sits over that frame's right end. So:)
//   - five points in the part of the frame that is on screen (at least 100 by 12 of it must be): the middle, and one
//     sixth in from each edge on the two middle lines. At each, the frame is covered where another element is the
//     topmost one there, or where something that lets clicks through PAINTS over it from above the frame in the page's
//     stacking: an element or its ::before/::after, in the document or in an open shadow tree, drawn half opaque or
//     more (its background colour's alpha, a background image or a picture or frame of its own counting whole, times
//     every opacity above it), where it is not clipped away;
//   - not seen at all: a frame that is masked, blurred or blacked out (itself or by an ancestor), and any frame while a
//     popover's or a modal dialog's ::backdrop paints the window half opaque or more; frosted glass (a backdrop filter)
//     counts as a whole cover whatever its alpha;
//   - NOT looked for (named limits): a cover in a CLOSED shadow tree; a spread box-shadow, an outline or a wide border
//     reaching over the frame from an element beside it; a cover with holes at the five points; a cover that comes
//     after this look (it runs once, when the frame is chosen); a layer made only by container-type or
//     content-visibility; on a page that takes over 150 ms to look through, a frame covered at even one point;
//   - seen: covered at no more than ONE of the five (a processor's own button over one end is one);
//   - a page that takes longer than 150 ms to look through for such layers: the browser's own visibility observer
//     decides alone, which is the stricter answer.
const frameSeenByAPerson = async (element, within) => {
  if (!element || element.localName !== 'iframe' || !element.isConnected || element.ownerDocument !== document) return false;
  if (typeof within === 'string') { let inside = false; try { const holders = document.querySelectorAll(within); inside = holders.length === 1 && holders[0].contains(element); } catch { inside = false; } if (!inside) return false; }
  // (How opaque a node is drawn: every ancestor's opacity, and an opacity() filter, multiplied. -1: not drawn at all.
  // `readable` is asked of the FRAME only (round 3, the non-author verify's M2): a frame that is masked away, blurred or
  // blacked out is one nobody can read; a COVER that is blurred, darkened or masked still hides what is under it, and
  // is measured by its opacity alone.)
  const drawn = (from, readable = false) => {
    let shown = 1;
    for (let node = from; node && node.nodeType === 1; node = node.parentElement ?? node.getRootNode()?.host ?? null) {
      if (node.hidden === true) return -1;
      const style = getComputedStyle(node);
      if (style.display === 'none') return -1;
      shown *= Number(style.opacity);
      for (const [, amount, percent] of `${style.filter ?? ''}`.matchAll(/opacity\(\s*([\d.]+)(%?)\s*\)/gu)) shown *= Number(amount) / (percent ? 100 : 1);
      // (Drawn so that nobody can read it: the frame itself masked (a fading mask on a scrolling holder hides nothing of
      // it); the frame or a holder blurred by more than 2 px, or with next to no brightness or contrast.)
      if (!readable) continue;
      if (node === from && ((style.maskImage && style.maskImage !== 'none') || (style.webkitMaskImage && style.webkitMaskImage !== 'none'))) return -1;
      for (const [, name, amount, unit] of `${style.filter ?? ''}`.matchAll(/(blur|brightness|contrast)\(\s*([\d.]+)(px|%)?\s*\)/gu)) {
        if (name === 'blur' ? Number(amount) > 2 : Number(amount) / (unit === '%' ? 100 : 1) < 0.2) return -1;
      }
    }
    return shown;
  };
  for (let node = element; node && node.nodeType === 1; node = node.parentElement) if (node.hasAttribute('inert') || node.getAttribute('aria-hidden') === 'true') return false;
  if (!(drawn(element, true) >= 0.5) || getComputedStyle(element).visibility !== 'visible') return false;
  let box = element.getBoundingClientRect();
  if (!(box.width >= 100) || !(box.height >= 12)) return false;
  // (x and y are a rectangle's left and upper edge. The part of the frame that is on screen:)
  const part = () => { const x0 = Math.max(box.x, 0), y0 = Math.max(box.y, 0), x1 = Math.min(box.x + box.width, innerWidth), y1 = Math.min(box.y + box.height, innerHeight); return { x: x0, y: y0, width: x1 - x0, height: y1 - y0 }; };
  let seen = part();
  // (Not enough of it on screen: scrolled to as a person scrolls to a form before typing in it; nothing else is touched.
  // And once more where it stood on screen but under something at more than one point: a bar fixed to the window's
  // edge covers a frame near that edge, and not one in the middle.)
  let scrolled = false;
  const centre = () => { try { element.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' }); } catch { return false; } scrolled = true; box = element.getBoundingClientRect(); seen = part(); return true; };
  if ((!(seen.width >= 100) || !(seen.height >= 12)) && !centre()) return false;
  if (!(seen.width >= 100) || !(seen.height >= 12)) return false;
  let points, covered;
  const look = () => {
    const mx = seen.x + seen.width / 2, my = seen.y + seen.height / 2, dx = seen.width / 3, dy = seen.height / 3;
    points = [[mx, my], [mx - dx, my], [mx + dx, my], [mx, my - dy], [mx, my + dy]];
    covered = points.map(([x, y]) => document.elementFromPoint(x, y) !== element);
  };
  look();
  if (covered.filter(Boolean).length > 1 && !scrolled) { if (!centre() || !(seen.width >= 100) || !(seen.height >= 12)) return false; look(); }
  if (covered.filter(Boolean).length > 1) return false;
  const observed = () => {
    if (covered.some(Boolean) || typeof IntersectionObserver !== 'function' || typeof IntersectionObserverEntry === 'undefined' || !('isVisible' in IntersectionObserverEntry.prototype)) return false;
    return new Promise(resolve => {
      let settled = false;
      const finish = value => { if (settled) return; settled = true; try { observer.disconnect(); } catch { /* gone */ } resolve(value); };
      const observer = new IntersectionObserver(entries => finish(entries.at(-1)?.isVisible === true), { threshold: [1], trackVisibility: true, delay: 100 });
      observer.observe(element);
      setTimeout(() => finish(false), 1_500);
    });
  };
  // (How strongly a colour paints, in whatever function the page wrote it: its alpha; 0 for `transparent`.)
  const alphaOf = text => {
    const colour = `${text ?? ''}`.trim().toLowerCase();
    if (colour === '' || colour === 'transparent') return 0;
    const slash = /\/\s*([\d.]+)(%?)\s*\)$/u.exec(colour);
    if (slash) return Number(slash[1]) / (slash[2] ? 100 : 1);
    const commas = /^rgba\(([^)]+)\)$/u.exec(colour)?.[1].split(',') ?? [];
    return commas.length === 4 ? Number(commas[3]) : 1;
  };
  // (How much of what is behind it a layer hides: a picture, a frame or a background image wholly, a colour by its alpha.)
  const paints = (style, name) => (['img', 'canvas', 'video', 'svg', 'iframe', 'object', 'embed', 'picture'].includes(name)
    || (style.backgroundImage && style.backgroundImage !== 'none') || [...`${style.backdropFilter ?? ''}`.matchAll(/blur\(\s*([\d.]+)px\s*\)/gu)].some(([, amount]) => Number(amount) > 2) ? 1 : alphaOf(style.backgroundColor));
  // (Which of two the page draws on top, near enough: under their common ancestor (found across shadow trees), each
  // branch is read down to its first node that makes a stacking context of its own (a z-index that applies, a
  // transform, an opacity under 1, a filter, isolation, a fixed or sticky position, will-change, a blend mode,
  // containment, perspective, a clip path, a mask, a backdrop filter): that node's z-index, 0 if it has
  // none; a branch is "placed" if anything down to there is positioned. The higher z-index is over the lower, a placed
  // branch over one in the flow, otherwise the later one in the document.)
  const up = node => node.parentElement ?? node.getRootNode?.()?.host ?? null;
  const above = new Set();
  for (let node = up(element); node; node = up(node)) above.add(node);
  const branch = (from, stop) => { const chain = []; for (let node = from; node && node !== stop; node = up(node)) chain.unshift(node); return chain; };
  const level = chain => {
    let placed = false;
    for (const node of chain) {
      const style = getComputedStyle(node);
      const item = ['flex', 'inline-flex', 'grid', 'inline-grid'].includes(getComputedStyle(up(node) ?? node).display);
      if (style.position !== 'static') placed = true;
      const z = style.zIndex !== 'auto' && (style.position !== 'static' || item) ? Number(style.zIndex) || 0 : null;
      const own = style.transform !== 'none' || Number(style.opacity) < 1 || (style.filter && style.filter !== 'none') || style.isolation === 'isolate' || ['fixed', 'sticky'].includes(style.position)
        || (style.willChange && /\b(?:transform|opacity|filter|perspective|backdrop-filter)\b/u.test(style.willChange)) || (style.mixBlendMode && style.mixBlendMode !== 'normal')
        || (style.contain && /\b(?:paint|layout|strict|content)\b/u.test(style.contain)) || (style.perspective && style.perspective !== 'none')
        || (style.clipPath && style.clipPath !== 'none') || (style.backdropFilter && style.backdropFilter !== 'none') || (style.maskImage && style.maskImage !== 'none');
      if (z !== null || own) return { placed: true, z: z ?? 0 };
    }
    return { placed, z: 0 };
  };
  const overBranch = (mine, its) => {
    const a = level(its), b = level(mine);
    if (a.z !== b.z) return a.z > b.z;
    if (a.placed !== b.placed) return a.placed;
    return Boolean(mine[0].compareDocumentPosition(its[0]) & Node.DOCUMENT_POSITION_FOLLOWING);
  };
  const drawnOver = other => {
    let common = other;
    while (common && !above.has(common)) common = up(common);
    const mine = branch(element, common), its = branch(other, common);
    return mine.length > 0 && its.length > 0 && overBranch(mine, its);
  };
  const cover = (x0, y0, width, height) => points.forEach(([x, y], index) => { if (x >= x0 && x < x0 + width && y >= y0 && y < y0 + height) covered[index] = true; });
  const clipped = (node, rect) => {
    let x0 = rect.x, y0 = rect.y, x1 = rect.x + rect.width, y1 = rect.y + rect.height;
    for (let holder = up(node); holder && holder !== document.documentElement; holder = up(holder)) {
      const style = getComputedStyle(holder);
      if (style.overflowX === 'visible' && style.overflowY === 'visible') continue;
      const cut = holder.getBoundingClientRect();
      x0 = Math.max(x0, cut.x); y0 = Math.max(y0, cut.y); x1 = Math.min(x1, cut.x + cut.width); y1 = Math.min(y1, cut.y + cut.height);
    }
    return { x: x0, y: y0, width: Math.max(0, x1 - x0), height: Math.max(0, y1 - y0) };
  };
  const meets = rect => rect.width > 0 && rect.height > 0 && rect.x + rect.width > box.x && rect.x < box.x + box.width && rect.y + rect.height > box.y && rect.y < box.y + box.height;
  // (A ::before or ::after that is a layer of its own, half or more opaque, and drawn OVER the frame: of a host beside the
  // frame, where that host is; of an ancestor of the frame, where its own z-index is over the frame's branch below that
  // ancestor (a ::before is drawn before the ancestor's children, so an equal one is over only a branch in the flow).
  // Its place: in the host's box, or in the nearest positioned ancestor's where the host is not positioned.)
  const pseudoLayers = (host, shownHost) => {
    const holds = above.has(host);
    if (!holds && !drawnOver(host)) return;
    const below = holds ? level(branch(element, host)) : null;
    for (const which of ['::before', '::after']) {
      const style = getComputedStyle(host, which);
      if (!style.content || style.content === 'none' || style.content === 'normal' || !['absolute', 'fixed'].includes(style.position)) continue;
      if (style.pointerEvents !== 'none' || style.visibility !== 'visible' || style.display === 'none') continue;
      if (!(shownHost * Number(style.opacity) * paints(style, '') >= 0.5)) continue;
      const z = style.zIndex === 'auto' ? 0 : Number(style.zIndex) || 0;
      if (below !== null && !(z > below.z || (z === below.z && (which === '::after' || !below.placed)))) continue;
      const px = text => (/^-?[\d.]+px$/u.test(text) ? Number.parseFloat(text) : null);
      const left = px(style.getPropertyValue('left')), upper = px(style.getPropertyValue('top')), width = px(style.width), height = px(style.height);
      const frameOf = style.position === 'fixed' ? null : getComputedStyle(host).position !== 'static' ? host : host.offsetParent ?? document.documentElement;
      const at = frameOf === null ? { x: 0, y: 0, width: innerWidth, height: innerHeight } : frameOf.getBoundingClientRect();
      const rect = left === null || upper === null || width === null || height === null ? at : { x: at.x + left, y: at.y + upper, width, height };
      const cut = clipped(host, rect);
      cover(cut.x, cut.y, cut.width, cut.height);
    }
  };
  // (What stands in the browser's top layer, a popover or a modal dialog, draws its ::backdrop over the whole window:
  // unless the frame is itself inside something of the top layer, which is then drawn over those backdrops.)
  const top = [];
  for (const selector of [':popover-open', 'dialog:modal']) { try { top.push(...document.querySelectorAll(selector)); } catch { /* a selector this browser does not know */ } }
  if (!top.some(node => node === element || above.has(node))) {
    for (const node of top) {
      const back = getComputedStyle(node, '::backdrop');
      if (back.display !== 'none' && Number(back.opacity) * paints(back, '') >= 0.5) return false;
    }
  }
  const started = performance.now();
  const queue = [document.documentElement];
  let looked = 0;
  while (queue.length) {
    const other = queue.pop();
    if ((looked += 1) % 256 === 0 && performance.now() - started > 150) return observed();
    for (let child = other.lastElementChild; child; child = child.previousElementSibling) queue.push(child);
    if (other.shadowRoot) for (let child = other.shadowRoot.lastElementChild; child; child = child.previousElementSibling) queue.push(child);
    if (other === element) continue;
    const rect = other.getBoundingClientRect();
    if (!meets(rect)) continue;
    const shown = drawn(other);
    if (!(shown > 0.05)) continue;
    pseudoLayers(other, shown);
    if (above.has(other)) continue;
    const style = getComputedStyle(other);
    if (style.pointerEvents !== 'none' || style.visibility !== 'visible' || !(shown * paints(style, other.localName) >= 0.5) || !drawnOver(other)) continue;
    const cut = clipped(other, rect);
    cover(cut.x, cut.y, cut.width, cut.height);
  }
  return covered.filter(Boolean).length <= 1;
};
const framePostalInDocument = () => {
  for (const element of [...document.querySelectorAll('input')].slice(0, 64)) {
    if (!element.isConnected || `${element.type ?? ''}`.toLowerCase() === 'hidden' || element.disabled) continue;
    if (`${element.getAttribute('autocomplete') ?? ''}`.toLowerCase().split(/\s+/u).includes('postal-code')) return true;
  }
  return false;
};
const uniqueFrameSelector = element => {
  if (!element || element.localName !== 'iframe' || !element.isConnected) return null;
  const quoted = value => JSON.stringify(`${value}`);
  for (const name of ['name', 'title', 'id']) {
    const value = element.getAttribute(name);
    if (typeof value !== 'string' || value === '' || value.length > 256) continue;
    const selector = `iframe[${name}=${quoted(value)}]`;
    try { if (document.querySelectorAll(selector).length === 1) return selector; } catch { /* not a selector: the next name */ }
  }
  return null;
};
async function discoverCardFrames(page, within) {
  let main, frames;
  // (Every frame of the page is read, the nested ones too: card boxes in a frame that is not the page's own child, or more
  // frames than are read, and nothing is chosen.)
  try { main = page.mainFrame(); frames = page.frames().filter(frame => frame !== main && !frame.isDetached?.()); }
  catch { return null; }
  if (frames.length > 24) return null;
  const deadline = Date.now() + 4_000; // (the whole look is bounded: past it, nothing is chosen)
  const bounded = (work, ms = 600) => { let timer; const late = new Promise(resolve => { timer = setTimeout(() => resolve(null), ms); timer.unref?.(); });
    return Promise.race([Promise.resolve().then(work).catch(() => null), late]).finally(() => clearTimeout(timer)); };
  const holding = new Map();
  for (const frame of frames) {
    if (Date.now() > deadline) return null;
    const read = await bounded(() => frame.evaluate(cardPartsInDocument));
    if (!(read && typeof read.origin === 'string' && Array.isArray(read.parts) && read.parts.length)) continue;
    if (read.origin === 'null' || frame.parentFrame() !== main) return null;
    holding.set(frame, read.origin);
  }
  const origins = [...new Set(holding.values())];
  if (origins.length !== 1) return null;
  for (const frame of frames) {
    if (holding.has(frame) || frame.parentFrame() !== main) continue;
    let own = null;
    try { own = new URL(frame.url()).origin; } catch { own = null; }
    if (own === origins[0] && await bounded(() => frame.evaluate(framePostalInDocument)) === true) holding.set(frame, origins[0]);
  }
  const named = [];
  const elements = main.locator('iframe');
  const count = Math.min(await elements.count().catch(() => 0), 48);
  for (let index = 0; index < count && named.length < holding.size; index += 1) {
    const element = await elements.nth(index).elementHandle().catch(() => null);
    if (!element) continue;
    try {
      const frame = await element.contentFrame();
      if (!holding.has(frame)) continue;
      if (Date.now() > deadline || await bounded(() => element.evaluate(frameSeenByAPerson, typeof within === 'string' ? within : null), 2_500) !== true) return null;
      const selector = await element.evaluate(uniqueFrameSelector);
      if (typeof selector !== 'string') return null;
      named.push({ selector, origin: holding.get(frame) });
    } catch { return null; } finally { await element.dispose().catch(() => {}); }
  }
  return named.length === holding.size && named.length > 0 && named.length <= 8 ? named : null;
}
async function cardPartsInOtherFrames(page, scanned) {
  const found = [];
  let frames = [];
  try { const main = page.mainFrame(); frames = page.frames().filter(frame => frame !== main && !frame.isDetached?.()).slice(0, 12); }
  catch { return found; }
  for (const frame of frames) {
    let timer;
    const late = new Promise(resolve => { timer = setTimeout(() => resolve(null), 600); timer.unref?.(); });
    const read = await Promise.race([Promise.resolve().then(() => frame.evaluate(scanned.has(frame) ? cardPartsInDocument : cardReferencesInDocument)).catch(() => null), late]);
    clearTimeout(timer);
    if (read && typeof read.origin === 'string' && read.origin !== 'null' && Array.isArray(read.parts) && read.parts.length) {
      let candidates = [];
      if (read.candidates?.length && frame.parentFrame?.() === page.mainFrame()) {
        const element = await frame.frameElement().catch(() => null);
        if (element) {
          try {
            const selector = await element.evaluate(uniqueFrameSelector);
            if (selector) candidates = read.candidates.map(box => ({ ...box, frame: { selector, origin: read.origin } }));
          } finally { await element.dispose().catch(() => {}); }
        }
      }
      found.push(Object.freeze({ origin: read.origin, named: scanned.has(frame), ...(candidates.length ? { candidates } : {}), parts: Object.freeze(read.parts.filter(part => typeof part === 'string').slice(0, 4)) }));
    }
  }
  return found;
}

export async function pinPersonalAutofill(page, request = {}) {
  const { origin, records, within, frames, documents, addressRoles, billingDone, cardDone } = requestOf(request);
  const profileRecord = records.find(record => record.role === 'profile') ?? null;
  // FRICTION23: the chosen card's one saved billing-address label, and the address boxes of the page that no chosen
  // address takes (rules a to c are judged after the scan). Never a box marked shipping; never beside a profile, whose
  // pass takes what is left.
  const cardRecord = records.find(record => record.type === 'card') ?? null;
  const billingLabel = cardRecord ? sourceLabel(cardRecord, 'billing address') : null;
  const billingLeft = [];
  const boxesIn = new Map();
  const billingNotes = [];
  const addressTakes = meta => addressRoles.includes('address') || (addressRoles.length > 0 && (!meta.role || addressRoles.includes(meta.role)));
  const billingCandidate = meta => billingLabel !== null && !profileRecord && Object.hasOwn(BILLING_SPLIT_PARTS, meta.field)
    && meta.role !== 'shipping' && !addressTakes(meta) && !billingDone.includes(BILLING_SPLIT_PARTS[meta.field]);
  // CARDBILLING0912 (the truth rule): an address box the page marks as shipping is never the card's, but where it stands in
  // the card's own form the reply still says the card's billing address was not written there (not_billing_set).
  const shippedLeft = [];
  const shippedCandidate = meta => billingLabel !== null && !profileRecord && Object.hasOwn(BILLING_SPLIT_PARTS, meta.field)
    && !['country', 'country-name'].includes(meta.field) && meta.role === 'shipping' && !addressTakes(meta);
  // STRIPECARD01431 (follow-up 1, the non-author verify's F3; the owner's rule: never a reply that makes an agent believe
  // something false). A card with NO billing address saved has nothing for a processor's ZIP box, and the fill answered a
  // plain ok while the processor's element stood incomplete. A postal-code box of a FRAME this fill writes the card's own
  // boxes into (beside them in their form with no street box, or alone in a frame of their origin: the two rules a
  // billing part is placed by), left EMPTY, is named in the reply (unplacedBilling: no_billing_address). Nothing is typed.
  const zipLeft = [];
  const cardScopes = new Set(), addressAsks = new Map(), contactLeft = [], contactRows = new Map(), postalIn = new Map(), leftContact = new Set(), contactRecords = new Set();
  // (No label of that meaning at all: a card with TWO such labels has a billing address the fill cannot choose, not none.)
  const noBilling = cardRecord !== null && billingLabel === null && !cardRecord.fields.some(label => personalFieldMeaning(cardRecord.type, label) === (sourceField['billing address'] ?? 'billing address'));
  const zipCandidate = meta => noBilling && !profileRecord && meta.field === 'postal-code'
    && (meta.role === null || meta.role === 'billing') && !addressTakes(meta) && !billingDone.includes('postal code');
  if (!page || typeof page.mainFrame !== 'function' || typeof page.url !== 'function') fail('page_unavailable');
  const framePins = await pinAutofillFrames(page, frames.length ? frames : undefined, within);
  const candidates = [];
  try {
    for (const scope of framePins.scopes) {
      let container = scope.frame;
      if (scope.within) {
        container = scope.frame.locator(scope.within);
        if (await container.count() !== 1) fail('within_invalid');
      }
      const locator = container.locator('input,select,textarea,[role="combobox"]');
      const count = await locator.count();
      if (!Number.isInteger(count) || candidates.length + count > MAX_CANDIDATES) fail('scan_bound');
      for (let index = 0; index < count; index += 1) candidates.push({ locator: locator.nth(index), scope });
    }
  } catch (error) { await framePins.dispose(); if (error instanceof ApcBrokerBrowserPortError) throw error; fail('page_unavailable'); }
  const addressRecords = records.filter(record => record.type === 'address');
  const emailRecord = records.find(record => record.type === 'email') ?? null;
  const phoneRecord = records.find(record => record.type === 'phone') ?? null;
  const planned = [];
  const seen = new Set();
  const handles = [];
  // STRIPECARD01431: the card's boxes an earlier pass of the SAME fill wrote (cardDone). This pass writes none of them; it
  // keeps each by handle and name only to ask, at its end, whether the page marks it invalid (the truth of the whole fill).
  const watched = [];
  const disposeWatched = () => Promise.allSettled(watched.splice(0).map(row => row.handle.dispose()));
  // SELECTFILL01431: the card's parts this plan found a box for (by the box's kind), and the parts it did not place, with why.
  const cardTokens = new Set();
  const unplaced = [];
  // SELECTFILL01431 (the attack's F6 and F11): an address's first-name, middle-name or last-name box this fill could not
  // place. Before this build no such box was read at all, so it NEVER refuses a fill: it is left as it is and named in
  // the reply (a first or last name always; a middle name only where the page requires it; never a box that already
  // holds text). `why`: 'no_source' (the address saves no name for it), 'ambiguous' (two chosen addresses, or two such
  // boxes, and the page does not say which), 'not_readable' (the page would show a name the agent may not read).
  const leftNames = [];
  const namePlanned = new Map();
  const NAME_WORDS = { 'given-name': 'first name', 'additional-name': 'middle name', 'family-name': 'last name' };
  const noteName = (meta, why) => {
    if (meta.held === true || (meta.field === 'additional-name' && meta.required !== true)) return;
    if (!leftNames.some(row => row.part === NAME_WORDS[meta.field] && row.why === why)) leftNames.push({ part: NAME_WORDS[meta.field], why });
  };
  let currentHandle = null;
  // PROFILES35: what the card/address pass leaves, the profile pass may take.
  const left = [];
  const refused = [];
  const leave = async (handle, candidate) => {
    if (profileRecord) left.push({ handle, candidate }); else await handle.dispose();
    currentHandle = null;
  };
  try {
    for (const candidate of candidates) {
      const handle = currentHandle = await candidate.locator.elementHandle();
      if (!handle) continue;
      const meta = await handle.evaluate(inspectCandidate);
      // (FRICTION23, ruling 3: how many boxes a person can use each document holds; a split card element's ZIP is alone in its frame.)
      if (meta?.state === 'ok' || meta?.state === 'ambiguous') boxesIn.set(candidate.scope, (boxesIn.get(candidate.scope) ?? 0) + 1);
      // (Round 2: which scopes hold a box of a card's own, and which parts of an address each scope's form requires.)
      if (meta?.state === 'ok' && cardFields.has(meta.field)) cardScopes.add(candidate.scope);
      if (meta?.state === 'ok' && meta.field === 'postal-code') postalIn.set(candidate.scope, (postalIn.get(candidate.scope) ?? 0) + 1);
      if (meta?.state === 'ok' && meta.required === true && addressFields.has(meta.field) && !CONTACT_FIELDS.has(meta.field) && typeof sourceField[meta.field] === 'string') {
        if (!addressAsks.has(candidate.scope)) addressAsks.set(candidate.scope, new Set());
        addressAsks.get(candidate.scope).add(sourceField[meta.field]);
      }
      if (meta?.state === 'ambiguous' && !profileRecord) fail('target_ambiguous');
      if (meta?.state !== 'ok') { await leave(handle, candidate); continue; }
      // Ignore unrelated contact boxes: every accepted target must also be
      // private in ordinary page views, using the shared semantic contract.
      // (SELECTFILL01431: a dropdown named by its options alone is in no display contract; it is planned below only for a
      // part the agent may read, which no page view needs to hide.)
      const shown = Boolean(await handle.evaluate(secretDisplayMetadata));
      // (SELECTFILL01431, F2: a first-name, middle-name or last-name box is in no display contract either; it is an
      // address's inside an address block (meta.namePart), for a part the agent may read. With a profile in the fill the
      // box is the profile's, as before.)
      const isNamePart = Object.hasOwn(NAME_PART_OF, meta.field);
      if (isNamePart && (profileRecord || meta.namePart !== true)) { await leave(handle, candidate); continue; }
      if (!shown && meta.inferred !== true && !isNamePart) { await leave(handle, candidate); continue; }
      let role = cardFields.has(meta.field) ? 'card' : meta.role;
      // PROFILES35: a chosen email item takes the email box, a chosen phone item the phone box, before any address.
      const item = meta.field === 'email' ? emailRecord : meta.field === 'tel' ? phoneRecord : null;
      if (item) role = item.role;
      else if (addressFields.has(meta.field) && addressRecords.length === 1
        && (!role || addressRecords[0].role === 'address')) role = addressRecords[0].role;
      if (!item && addressFields.has(meta.field) && !role && addressRecords.length > 1) {
        if (isNamePart) { noteName(meta, 'ambiguous'); await leave(handle, candidate); continue; }
        await handle.dispose();
        fail('role_ambiguous', 'personal autofill address role is ambiguous');
      }
      if (!role || (addressFields.has(meta.field) && role === 'card')) {
        // (FRICTION23: an address box no chosen record takes may be the card's billing address's.)
        if (!role && shown && billingCandidate(meta)) { billingLeft.push({ handle, candidate, meta }); currentHandle = null; continue; }
        if (!role && shown && zipCandidate(meta)) { zipLeft.push({ handle, candidate, meta }); currentHandle = null; continue; }
        await leave(handle, candidate);
        continue;
      }
      const record = records.find(candidate => candidate.role === role);
      if (!record || (cardFields.has(meta.field) && record.type !== 'card') || (addressFields.has(meta.field) && record.type !== 'address' && record !== item)) {
        if (!record && shown && billingCandidate(meta)) { billingLeft.push({ handle, candidate, meta }); currentHandle = null; continue; }
        if (!record && shown && shippedCandidate(meta)) { shippedLeft.push({ handle, candidate, meta }); currentHandle = null; continue; }
        if (!record && shown && zipCandidate(meta)) { zipLeft.push({ handle, candidate, meta }); currentHandle = null; continue; }
        await leave(handle, candidate);
        continue;
      }
      if (planned.length >= MAX_FIELDS) fail('scan_bound');
      const dedupe = `${role}:${meta.field}`;
      if (seen.has(dedupe) && isNamePart) {
        // Two boxes for one name part of one address, and the page does not say which is which: both are left.
        const at = namePlanned.get(dedupe);
        if (at !== undefined) {
          planned.splice(at, 1);
          await handles.splice(at, 1)[0]?.dispose?.().catch(() => {});
          namePlanned.delete(dedupe);
          for (const [key, index] of namePlanned) if (index > at) namePlanned.set(key, index - 1);
        }
        noteName(meta, 'ambiguous');
        await leave(handle, candidate);
        continue;
      }
      if (seen.has(dedupe)) { await handle.dispose(); currentHandle = null; fail('target_ambiguous', 'personal autofill target is ambiguous'); }
      seen.add(dedupe);
      // CARDALIAS: one expiry box takes the saved month and year, else the saved one-box expiry; a page's month or
      // year box takes its own saved part, else that part of the saved one-box expiry.
      let fields, splitPattern, format = meta.field === 'street-address' ? 'street-address' : undefined;
      if (meta.field === 'cc-exp') {
        const month = sourceLabel(record, 'cc-exp-month'), year = sourceLabel(record, 'cc-exp-year');
        fields = month && year ? [month, year] : [sourceLabel(record, 'cc-exp')];
        format = 'cc-exp';
      } else if (meta.field === 'cc-exp-month' || meta.field === 'cc-exp-year') {
        const part = sourceLabel(record, meta.field);
        fields = [part ?? sourceLabel(record, 'cc-exp')];
        // A saved part is a single-field release. Keep its write pattern on the pinned target.
        if (part) splitPattern = expiryPatternOf(meta.field, meta.expiry);
        else format = meta.field;
      } else if (meta.field === 'name') ({ fields, format } = nameBoxSource(record));
      else if (isNamePart) ({ fields, format } = namePartSource(record, meta.field));
      else fields = [sourceLabel(record, meta.field)];
      if (meta.field === 'street-address' && sourceLabel(record, 'address-line2')) fields.push(sourceLabel(record, 'address-line2'));
      // (STRIPECARD01431: a further pass of the same fill: a card's box whose every label an earlier pass wrote is left as it is.)
      if (record.type === 'card' && cardDone.length && fields.every(field => field !== null && cardDone.includes(field))) {
        cardTokens.add(meta.field); // (a part an earlier pass placed is a placed part)
        if (watched.length < MAX_FIELDS) watched.push({ handle, name: `card:${fields.join('+')}`, scope: candidate.scope }); else await handle.dispose();
        currentHandle = null; continue;
      }
      if (fields.some(field => field === null)) {
        await handle.dispose(); currentHandle = null;
        if (isNamePart) { noteName(meta, 'no_source'); continue; }
        // (Round 2, the non-author verify's M1: a processor's card frame also holds the processor's OWN sign-up boxes: an
        // email and a mobile number, marked required, beside the card on Stripe's Payment Element. An address has
        // neither, and its fill was refused whole over them, so the frame's ZIP box could not be reached by an address.
        // In a FRAME that holds a box of a card's own, a contact box the address has nothing for is left alone. Judged
        // after the scan (the card's boxes may come later in the frame); on any other form the refusal stands.)
        if (meta.required && record.type !== 'card' && CONTACT_FIELDS.has(meta.field) && typeof candidate.scope?.origin === 'string') { contactLeft.push({ scope: candidate.scope, part: sourceField[meta.field], key: `${record.role}\n${record.entryId}` }); continue; }
        if (meta.required) fail('mapping_missing', 'personal autofill source mapping is incomplete');
        continue;
      }
      if (!shown && !fields.every(field => record.plain.includes(field))) {
        if (isNamePart) noteName(meta, 'not_readable');
        // CARDSELECT0812 (row 8): a card's expiry or holder DROPDOWN for a part the agent may not read (a card with a site
        // lock) is left alone, as before, and now SAID, in the combobox rule's own word: its chosen option would show the
        // value in the page, as a list's row does. The reply is then partial, never ok (cardTruth names the part).
        if (role === 'card' && meta.inputType === 'select' && ['cc-exp', 'cc-exp-month', 'cc-exp-year', 'cc-name'].includes(meta.field)) {
          const part = meta.field === 'cc-name' ? 'cardholder' : 'expiry';
          if (!unplaced.some(row => row.part === part && row.why === 'custom_list')) unplaced.push({ part, why: 'custom_list' });
        }
        seen.delete(dedupe); await leave(handle, candidate); continue;
      }
      // SELECTFILL01431, a SAFETY rule (ruling 1): a card's number or security code is never chosen from a list the page
      // draws itself (the list would hold it in its own words). The box is left alone and the reply says so.
      // (Fix round 2, the verifier's B2: and so is EVERY part of a card the agent may not read: the expiry or the holder of
      // a card with a site lock, a part stored blind from a page. brokerPrivateFill and brokerFill refused those already;
      // this fill chose a locked card's month and year from the page's own lists, where every read then showed them.)
      if (role === 'card' && meta.inputType === 'combobox' && (['cc-number', 'cc-csc'].includes(meta.field) || !fields.every(field => record.plain.includes(field)))) {
        const part = meta.field === 'cc-number' ? 'card number' : meta.field === 'cc-csc' ? 'security code' : meta.field === 'cc-name' ? 'cardholder' : 'expiry';
        if (!unplaced.some(row => row.part === part && row.why === 'custom_list')) unplaced.push({ part, why: 'custom_list' });
        seen.delete(dedupe); await handle.dispose(); currentHandle = null;
        continue;
      }
      if (role === 'card') cardTokens.add(meta.field);
      // The default one-box MM/YY stays unnamed, so its plan row reads as before.
      const pattern = format === 'cc-exp' || format === 'cc-exp-month' || format === 'cc-exp-year' ? expiryPatternOf(format, meta.expiry) : undefined;
      planned.push({ role, entryId: record.entryId, fields, format, splitPattern, ...(pattern && pattern !== 'MM/YY' ? { pattern } : {}),
        ...(role === 'card' ? {paymentField: sourceField[meta.field]} : {}),
        signature: meta.signature, inputType: meta.inputType, scope: candidate.scope, ...(shown ? {} : { unshown: true }) });
      handles.push(handle);
      if (isNamePart) namePlanned.set(dedupe, planned.length - 1);
      // (An email or a phone, of an address or a record of its own (round 3, the verify's N7), planned for a box of a
      // FRAME: judged after the scan, see contactRows below.)
      if (record.type !== 'card' && CONTACT_FIELDS.has(meta.field) && typeof candidate.scope?.origin === 'string') contactRows.set(planned.at(-1), sourceField[meta.field]);
      currentHandle = null;
    }
    // FRICTION23: the card's one-field billing address goes, part by part, into
    //   (a) a box the page marks as billing (on any page: a billing step with no card box too, ruling 2),
    //   (b) an unmarked postal-code or country box beside the card's own boxes in a form with no street box,
    //   (c) every unmarked address box, where the command names the same card as `billing` (billingAll).
    // Two boxes for one part: the page does not say which is the card's, both are left and the reply says so. A list the
    // page draws itself takes a part only where the agent may read the billing address (ruling 1 of SELECTFILL).
    if (billingLeft.length) {
      const takes = [];
      for (const item of billingLeft.splice(0)) {
        let take = item.meta.role === 'billing' || (cardRecord.billingAll === true && item.meta.role === null);
        if (!take && item.meta.role === null && ['postal-code', 'country', 'country-name'].includes(item.meta.field)) {
          const beside = await item.handle.evaluate(billingScopeOf).catch(() => null);
          take = beside?.card === true && beside.street !== true;
        }
        // (The routing seat's ruling 3 on seal request 1, 5 Dec 2026: a processor's SPLIT card element keeps the number,
        // the expiry, the code and the ZIP each in a frame of its own. A postal-code box that is the ONLY box of its frame
        // (the only one the box reader names: a processor's frame also holds helper inputs no person sees), a frame of the
        // same origin as another frame where this fill planned one of the card's own boxes, is the card's.)
        if (!take && item.meta.role === null && item.meta.field === 'postal-code' && typeof item.candidate.scope?.origin === 'string'
          && boxesIn.get(item.candidate.scope) === 1) {
          // (STRIPECARD01431: a further pass of the same fill: the card's own boxes an earlier pass wrote stand for the planned ones.)
          take = [...planned.filter(row => row.role === 'card' && !billingPartOf(row)), ...watched].some(row => row.scope !== item.candidate.scope && row.scope?.origin === item.candidate.scope.origin);
        }
        // CARDBILLING0912 (a reviewer direction 30, rule d): the card ALONE (no address record named in this fill) puts its
        // billing address into the unmarked address boxes of its OWN form where that form holds exactly one address set
        // (one street box, one postal-code box), every box of it empty (nothing the agent or the page put there is
        // overwritten), and nothing says shipping. Anything else is not taken, and the reply says so (never a plain ok over
        // a card's billing address its own form asks for): `not_billing_set`, once.
        // (A country box is never rule d's: on such a form it is often a searchable list, which the agent types with its own
        // ops; the direction left it out.)
        if (!take && item.meta.role === null && !['country', 'country-name'].includes(item.meta.field)) {
          const set = await item.handle.evaluate(billingSetOf).catch(() => null);
          take = set?.card === true && set.streets === 1 && set.postals === 1 && set.empty === true && set.shipping === false
            && !records.some(record => record.type === 'address');
          if (!take && set?.card === true && !billingNotes.some(row => row.why === 'not_billing_set')) billingNotes.push({ part: 'address', why: 'not_billing_set' });
        }
        if (take) takes.push(item); else await item.handle.dispose().catch(() => {});
      }
      const partOf = item => BILLING_SPLIT_PARTS[item.meta.field];
      for (const item of takes) {
        const part = partOf(item);
        const twice = takes.filter(other => partOf(other) === part).length > 1;
        const drawn = item.meta.inputType === 'combobox' && !cardRecord.plain.includes(billingLabel);
        if (twice || drawn) {
          if (!billingNotes.some(row => row.part === part)) billingNotes.push({ part, why: twice ? 'ambiguous' : 'custom_list' });
          await item.handle.dispose().catch(() => {});
          continue;
        }
        // (The non-author review's N4: the boxes not planned yet go back to the list the refusal disposes.)
        if (planned.length >= MAX_FIELDS) { billingLeft.push(...takes.slice(takes.indexOf(item))); fail('scan_bound'); }
        planned.push({ role: 'card', entryId: cardRecord.entryId, fields: [billingLabel], format: `billing-${item.meta.field}`, splitPattern: undefined,
          signature: item.meta.signature, inputType: item.meta.inputType, scope: item.candidate.scope, ...(item.meta.required ? { required: true } : {}) });
        handles.push(item.handle);
      }
    }
    // (CARDBILLING0912, the truth rule: a shipping-marked address set in the card's own form is never taken; it is said.)
    for (const item of shippedLeft.splice(0)) {
      try {
        if (!billingNotes.some(row => row.why === 'not_billing_set') && (await item.handle.evaluate(billingSetOf).catch(() => null))?.card === true) {
          billingNotes.push({ part: 'address', why: 'not_billing_set' });
        }
      } finally { await item.handle.dispose().catch(() => {}); }
    }
    if (contactLeft.some(row => !cardScopes.has(row.scope))) fail('mapping_missing', 'personal autofill source mapping is incomplete');
    // (The review of round 2, M1 and M2. A frame that holds a card's own box is a processor's or a checkout's card form.
    // An email or a mobile number typed there is no part of an address: on Stripe it starts Link's sign-in (a code sent
    // to that email) or enrols the person in Link; nobody asked for either. So an email and a phone are NEVER typed
    // into such a frame by a personal fill: not an address's own, whether it holds them or not, and not one named as a
    // record of its own (round 3); and what was left is carried out by NAME (leftContact), so that the reply says it:
    // an ok must not let an agent believe a required box was filled. The agent's own fill {label, value} types it.)
    for (let index = planned.length - 1; index >= 0; index -= 1) {
      const part = contactRows.get(planned[index]);
      if (part === undefined || !cardScopes.has(planned[index].scope)) continue;
      leftContact.add(part);
      contactRecords.add(`${planned[index].role}\n${planned[index].entryId}`);
      await handles[index].dispose().catch(() => {});
      planned.splice(index, 1); handles.splice(index, 1);
    }
    for (const row of contactLeft) if (typeof row.part === 'string') { leftContact.add(row.part); contactRecords.add(row.key); }
    while (zipLeft.length) {
      const item = zipLeft.shift();
      let its = false;
      try {
        const cards = [...planned.filter(row => row.role === 'card' && !billingPartOf(row)), ...watched];
        if (typeof item.candidate.scope?.origin === 'string') {
          if (boxesIn.get(item.candidate.scope) === 1) its = cards.some(row => row.scope !== item.candidate.scope && row.scope?.origin === item.candidate.scope.origin);
          else if (cards.some(row => row.scope === item.candidate.scope)) { const beside = await item.handle.evaluate(billingScopeOf).catch(() => null); its = beside?.card === true && beside.street !== true; }
        }
        if (its) its = await item.handle.evaluate(element => (`${element?.value ?? ''}` === '' ? 'box-empty' : 'box-holds')).catch(() => null) === 'box-empty';
      } finally { await item.handle.dispose().catch(() => {}); }
      // (With the box's own frame, by selector and origin, so that the reply can say exactly where an address would go;
      // and, round 2, ONLY where an address fill would take this box: a plain text box the planner itself would plan for
      // an address, with the parts of an address that frame's form requires. Anywhere else no address route is named.)
      if (its && !billingNotes.some(row => row.part === 'postal code')) {
        // (ONE postal-code box in that frame: with two, an address fill is refused as ambiguous. `asks`: the parts of an
        // address that frame's form marks REQUIRED, the postal code among them only where its own box is.)
        const takes = typeof item.candidate.scope.selector === 'string' && item.meta.state === 'ok' && !['select', 'combobox'].includes(item.meta.inputType) && item.meta.role !== 'shipping'
          && postalIn.get(item.candidate.scope) === 1;
        billingNotes.push({ part: 'postal code', why: 'no_billing_address',
          ...(takes ? { frame: Object.freeze({ selector: item.candidate.scope.selector, origin: item.candidate.scope.origin }), addressRoute: true,
            asks: Object.freeze([...(addressAsks.get(item.candidate.scope) ?? [])].sort()) } : {}) });
      }
    }
    if (profileRecord) await planProfileTargets({ left, profileRecord, documents, addressChosen: records.some(record => record.type === 'address'),
      planned, handles, refused });
    // (The review of round 3: a profile's rows are planned here, after the judgement above; its email and its phones
    // are held to the same rule: not into a frame that holds a card's own box.)
    for (let index = planned.length - 1; index >= 0; index -= 1) {
      const row = planned[index];
      if (row.role !== 'profile' || typeof row.scope?.origin !== 'string' || !cardScopes.has(row.scope) || !Array.isArray(row.fields)) continue;
      const part = row.fields.some(label => /\bemail\b/u.test(label)) ? 'email' : row.fields.some(label => /\bphone\b/u.test(label)) ? 'phone' : null;
      if (part === null) continue;
      leftContact.add(part);
      contactRecords.add(`${row.role}\n${row.entryId}`);
      await handles[index].dispose().catch(() => {});
      planned.splice(index, 1); handles.splice(index, 1);
    }
  } catch (error) {
    await currentHandle?.dispose?.().catch(() => {});
    await Promise.allSettled([...handles, ...left.map(item => item.handle), ...billingLeft.map(item => item.handle), ...shippedLeft.map(item => item.handle), ...zipLeft.map(item => item.handle)].map(handle => handle.dispose()));
    await disposeWatched();
    await framePins.dispose();
    if (error instanceof ApcBrokerBrowserPortError) throw error;
    fail('scan_failed');
  }
  // SELECTFILL01431 (addendum 2: "every refusal names its reason and a next"): the card found no box in the documents this
  // fill read, and its boxes sit in a frame it was not pointed at: said as that, with the frame's origin.
  const cardElsewhere = async () => {
    // (FRICTION23: a billing-address part is no box of the card's own.)
    const card = records.find(record => record.type === 'card');
    // (A further pass of a fill that already wrote boxes of the card looks for none and finds none.)
    if (!card || cardDone.length > 0 || billingDone.length > 0 || watched.length > 0) return;
    const own = planned.filter(row => row.role === 'card' && !billingPartOf(row));
    // STRIPECARD01431: a page that keeps "Name on card" in its own document and the rest in the processor's frame has a
    // card row planned and still no box for the number: the frames are looked at there too, only where none was named and
    // only where the cardholder is ALL the page's own document takes (a form that asks for a saved card's code alone, or
    // its expiry, is filled as before and no frame is looked for).
    const holderLabel = sourceLabel(card, 'cc-name');
    const holderOnly = own.length > 0 && holderLabel !== null && own.every(row => row.fields.length === 1 && row.fields[0] === holderLabel);
    if (own.length > 0 && (!holderOnly || frames.length > 0 || request.discovered === true)) return;
    const elsewhere = (await cardPartsInOtherFrames(page, new Set(framePins.scopes.map(scope => scope.frame))).catch(() => [])).filter(row => row.named !== true);
    if (!elsewhere.length) return;
    // (No frame was named: the card's own frames, found, are planned as if the agent had named them. Only where this
    // scan and the finder's own agree on the ONE origin that holds card boxes.)
    let found = frames.length === 0 && request.discovered !== true ? await discoverCardFrames(page, within).catch(() => null) : null;
    const origins = new Set(elsewhere.map(row => row.origin));
    if (found !== null && !(origins.size === 1 && found.every(row => origins.has(row.origin)))) found = null;
    if (found === null && own.length > 0) return; // (a card row is planned and no frame is taken: as before, the reply names the parts in frames)
    await Promise.allSettled(handles.map(handle => handle.dispose()));
    await disposeWatched();
    await framePins.dispose();
    const elsewhereError = () => { const error = new ApcBrokerBrowserPortError('apc_broker_autofill_card_in_frame', 'the card\'s boxes are in a frame this fill was not pointed at');
      error.frames = [...origins].slice(0, 4);
      if (frames.length === 0) error.noneNamed = true; // (no frame was named, and the fill chose none itself: the reply says so)
      return error; };
    if (found === null) throw elsewhereError();
    const { discovered, ...rest } = request;
    const again = extra => pinPersonalAutofill(page, Object.defineProperty({ ...rest, ...extra }, 'discovered', { value: true, enumerable: false }));
    let pinned;
    // (A found frame that cannot be pinned or planned was named by no one: the answer is the one a fill with no frame
    // named gave before, the page's own boxes filled where it has any, else the origins.)
    try { pinned = await again({ frames: found }); }
    catch (error) {
      if (!['apc_broker_autofill_frame_invalid', 'apc_broker_autofill_mapping_missing', 'apc_broker_autofill_target_ambiguous'].includes(error?.code)) throw error;
      if (own.length > 0) return again({});
      throw elsewhereError();
    }
    return Object.freeze({ ...pinned, foundFrames: Object.freeze(found.map(row => Object.freeze({ ...row }))) });
  };
  { const found = await cardElsewhere();
    if (found) return found; }
  if (planned.length === 0) {
    await disposeWatched();
    await framePins.dispose();
    if (unplaced.length) fail('secret_custom_widget', 'a part of a card the agent may not read (its number, its security code, any part of a card with a site lock) is never chosen from a list the page draws itself');
    if (refused.length) fail('secret_unmasked', 'the page shows what is typed into these boxes; a profile number or answer goes only into a masked box');
    // (Nothing left to plan because the only boxes were contact boxes of a card frame: said as that, by name.)
    if (leftContact.size) throw Object.assign(new ApcBrokerBrowserPortError('apc_broker_autofill_mapping_missing', 'personal autofill has no recognized targets'),
      { leftContact: Object.freeze([...leftContact].sort().map(part => Object.freeze({ part }))) });
    // (A further pass with no box left to plan still says what it saw: a ZIP box of the card's standing empty.)
    if (billingNotes.length) throw Object.assign(new ApcBrokerBrowserPortError('apc_broker_autofill_mapping_missing', 'personal autofill has no recognized targets'),
      { unplacedBilling: Object.freeze(billingNotes.map(row => Object.freeze({ ...row }))) });
    fail('mapping_missing', 'personal autofill has no recognized targets');
  }
  // (A record whose only boxes were contact boxes of a card frame was not left without a target: its boxes are named in leftContact.)
  if (records.some(record => !planned.some(row => row.role === record.role && row.entryId === record.entryId) && !contactRecords.has(`${record.role}\n${record.entryId}`))) {
    await Promise.allSettled(handles.map(handle => handle.dispose()));
    await disposeWatched();
    await framePins.dispose();
    if (unplaced.length && !planned.some(row => row.role === 'card')) fail('secret_custom_widget', 'a part of a card the agent may not read (its number, its security code, any part of a card with a site lock) is never chosen from a list the page draws itself');
    fail('mapping_missing', 'personal autofill selected record has no target');
  }
  // SELECTFILL01431 (ruling 5): a part the card holds and the plan found no box for, where boxes no word names sit in the
  // form of the card's pinned boxes: said in the reply with their count. Nothing is typed into a box no plan pinned.
  {
    const card = records.find(record => record.type === 'card') ?? null;
    const cardHandles = card ? handles.filter((handle, index) => planned[index].role === 'card' && !billingPartOf(planned[index])) : [];
    const has = token => sourceLabel(card, token) !== null;
    const missing = !cardHandles.length ? [] : [
      ...(has('cc-number') && !cardTokens.has('cc-number') ? ['card number'] : []),
      ...((has('cc-exp') || (has('cc-exp-month') && has('cc-exp-year'))) && !cardTokens.has('cc-exp') && !(cardTokens.has('cc-exp-month') && cardTokens.has('cc-exp-year')) ? ['expiry'] : []),
      ...(has('cc-csc') && !cardTokens.has('cc-csc') ? ['security code'] : []),
    ].filter(part => !unplaced.some(row => row.part === part));
    if (missing.length) {
      let boxes = 0;
      for (const handle of cardHandles) boxes = Math.max(boxes, Number(await handle.evaluate(unnamedBoxesBeside).catch(() => 0)) || 0);
      if (boxes > 0) {
        // CARDFIX1212: the boxes themselves, by selector and what they say of themselves (never a value), for the reply's recovery.
        let candidates = [];
        for (const handle of cardHandles.slice(0, 2)) {
          const listed = await handle.evaluate(unnamedBoxesBesideDetail).catch(() => null);
          if (Array.isArray(listed) && listed.length) {
            const scope = planned[handles.indexOf(handle)].scope;
            candidates = listed.map(box => scope.selector ? { ...box, frame: { selector: scope.selector, origin: scope.origin } } : box);
            break;
          }
        }
        for (const part of missing) unplaced.push({ part, why: 'unnamed', boxes, ...(candidates.length ? { candidates } : {}) });
      }
    }
    // FRICTION23 (the routing seat's ruling 4b, 5 Dec 2026): a card fill on a page with NO card-number box names the
    // number in its reply, never a bare ok. Where the form asks who the card is (its holder or its expiry is planned)
    // and nothing is planned for the number: a form that asks for the security code alone, of a card it already
    // holds, has no number to ask for, and is answered as before.
    if (missing.includes('card number') && !unplaced.some(row => row.part === 'card number')
      && ['cc-name', 'cc-exp', 'cc-exp-month', 'cc-exp-year'].some(token => cardTokens.has(token))) unplaced.push({ part: 'card number', why: 'no_box' });
  }
  // Picker events commonly change the surrounding form. Deliver plain
  // fields first, then verify every retained target after the complete batch.
  const ordered = planned.map((row, index) => ({ row, handle: handles[index] }))
    .sort((a, b) => Number(a.row.inputType === 'combobox') - Number(b.row.inputType === 'combobox'));
  planned.splice(0, planned.length, ...ordered.map(item => item.row));
  handles.splice(0, handles.length, ...ordered.map(item => item.handle));
  let targets;
  try {
    targets = [];
    for (let index = 0; index < handles.length; index += 1) {
      // SELECTFILL01431 (addendum 2, the processor's card element): a box in a NAMED frame of another origin than the page
      // is pinned through the same explicit frame admission a per-field fill uses (pinPrivateFrame: the frame's own iframe
      // element, its document and its exact origin, checked again at every validate). The gate refuses it with Site
      // binding on (src/apc-broker-private-transfer.mjs, prepare); each box's site lock judges its own receiving origin.
      const scope = planned[index].scope;
      let admission = null;
      if (!planned[index].document && typeof scope.origin === 'string' && scope.origin !== origin && typeof scope.selector === 'string') {
        admission = await pinPrivateFrame(page, { selector: scope.selector, origin: scope.origin });
        if (admission.frame !== scope.frame) { await admission.dispose().catch(() => {}); fail('frame_invalid', 'the named frame changed'); }
      }
      let target;
      try {
        target = planned[index].document
          ? pinProfileFileTarget(page, { origin, handle: handles[index], frame: scope.frame })
          : await pinPrivateBrokerElement(page, { origin, handle: handles[index], frame: scope.frame, ...(admission ? { admission } : {}) });
      } catch (error) { await admission?.dispose().catch(() => {}); throw error; }
      targets.push({ handle: handles[index], target, row: planned[index] });
    }
  } catch (error) {
    await Promise.allSettled([...handles.map(handle => handle.dispose()), ...(targets ?? []).map(item => item.target?.dispose?.())]);
    await disposeWatched();
    await framePins.dispose();
    throw error;
  }
  // EDGEFRAMES F8b: for a card fill, the card parts in frames it was not pointed at (said in its reply, never written).
  const framedCard = records.some(record => record.type === 'card')
    ? await cardPartsInOtherFrames(page, new Set(framePins.scopes.map(scope => scope.frame))) : [];
  const plan = Object.freeze(planned.map(({ role, entryId, fields, format, pattern, document, name }) => Object.freeze(document
    ? { role, entryId, fields: Object.freeze([]), document, name }
    : format ? { role, entryId, fields: Object.freeze(fields), format, ...(pattern ? { pattern } : {}) } : { role, entryId, fields: Object.freeze(fields) })));
  let disposed = false;
  let review = null;
  let reviewerText = false;
  let validateDocuments = null;
  const validateItem = async item => {
    await item.target.validate();
    let same;
    if (item.row.profile) {
      try { same = await item.handle.evaluate(inspectProfileCandidate, profilePageArgument(documents.map(row => row.document))); } catch { fail('target_changed'); }
      if (same?.state !== 'ok' || same.signature !== item.row.signature
        || (item.row.secret && !(await item.handle.evaluate(secretDisplayMetadata)))) fail('target_changed');
      return;
    }
    try { same = await item.handle.evaluate(inspectCandidate); } catch { fail('target_changed'); }
    if (same?.state !== 'ok' || same.signature !== item.row.signature
      || (item.row.unshown !== true && !(await item.handle.evaluate(secretDisplayMetadata)))) fail('target_changed');
  };
  const validate = async () => {
    if (disposed) fail('disposed');
    await framePins.validate();
    for (const item of targets) await validateItem(item);
  };
  const captureReview = async ({ redactValues = [], beforeRelease, includePaymentField = false } = {}) => {
    await validate();
    const bases = new Map();
    for (const scope of framePins.scopes) bases.set(scope, await scope.document.captureReview({ redactValues, beforeRelease }));
    const snapshots = [];
    for (const item of targets) {
      if (item.row.document) {
        // A file box adds no page text of its own; it stands on its document's review.
        await item.target.validate();
        snapshots.push({ documentFingerprint: bases.get(item.row.scope).documentFingerprint, validate: () => item.target.validate() });
        continue;
      }
      const snapshot = await item.target.captureReview({ redactValues, beforeRelease, includePaymentField });
      const base = bases.get(item.row.scope);
      if (snapshot.documentFingerprint !== base.documentFingerprint) fail('review_changed');
      snapshots.push(snapshot);
    }
    // Structural evidence always has one slot per writable delivery target.
    const ruleTargets = snapshots.map((snapshot, index) => {
      const target = snapshot.ruleEvidence?.targets?.length === 1 ? snapshot.ruleEvidence.targets[0] : null;
      const field = targets[index].row.paymentField;
      // The semantic planner matched and pinned this exact node. Preserve
      // contradictory control evidence for the gate to refuse.
      const seen = includePaymentField && target && field && !target.paymentField ? {...target, paymentField: field} : target;
      // (FRICTION23, the non-author review's F1: a planned billing row names the part its box takes, by the planner's own
      // reading of that box; the gate lets a card's billing address into a box named zip or postal only as such a part.)
      const part = billingPartOf(targets[index].row);
      return seen && part !== null && typeof seen.addressPart !== 'string' ? {...seen, addressPart: part} : seen;
    });
    reviewerText = false;
    const getPageText = async () => {
      const texts = [];
      for (const [scope, base] of bases) {
        const text = typeof base.getPageText === 'function' ? await base.getPageText() : base.pageText;
        texts.push(`Document origin: ${scope.origin ?? origin}\n${text}`);
      }
      reviewerText = true;
      return texts.join('\n\n');
    };
    validateDocuments = async (options = {}) => {
      if (disposed) fail('disposed');
      await framePins.validate();
      try {
        for (const base of bases.values()) await base.validate({ reviewText: options.reviewText ?? reviewerText });
      } catch (error) { if (error?.code === 'broker_site_locked') throw error; fail('review_changed'); }
    };
    const validateReview = async (options = {}) => {
      await validate();
      await validateDocuments(options);
      try {
        for (const snapshot of snapshots) await snapshot.validate({ reviewText: false });
      } catch (error) { if (error?.code === 'broker_site_locked') throw error; fail('review_changed'); }
    };
    review = Object.freeze({ pageText: '', documentText: '', getPageText,
      documentFingerprint: JSON.stringify([...bases.values()].map(base => base.documentFingerprint)),
      ruleEvidence: { targets: ruleTargets }, validate: validateReview });
    return review;
  };
  // FRICTION23 D9: the plan's rows whose boxes are masked in page reads once written (maskBox: one true or false a row, from
  // the caller, who knows the entries). The browser-port target of a row marks its box in the evaluate that writes it; a
  // row the browser's own autofill takes is marked where its box is tracked, before the browser is asked.
  let masks = null;
  const maskBox = rows => { if (Array.isArray(rows) && rows.length === plan.length && rows.every(row => typeof row === 'boolean')) masks = rows; else fail('write_invalid'); };
  const trackRow = async handle => {
    await trackPrivateBrokerFilledTarget(page, handle);
    if (masks !== null && targets.some((item, index) => masks[index] === true && item.handle === handle)) await markUnreadFilledTarget(handle);
  };
  const write = async (jsonArrayOfStrings, { beforeWrite, beforeRelease, documents: files, contexts = null } = {}) => {
    let values;
    try { values = typeof jsonArrayOfStrings === 'string' ? JSON.parse(jsonArrayOfStrings) : null; } catch { values = null; }
    if (!Array.isArray(values) || values.length !== plan.length || values.some(value => typeof value !== 'string' || value.length > MAX_VALUE_CHARS)
      || (beforeWrite !== undefined && typeof beforeWrite !== 'function')
      || (beforeRelease !== undefined && typeof beforeRelease !== 'function')
      // PROFILES35: a document row's bytes come beside the values, never inside the JSON.
      || plan.some((row, index) => row.document ? !(files?.[index]?.bytes instanceof Uint8Array) || files[index].name !== row.name
        || files[index].bytes.byteLength < 1 || files[index].bytes.byteLength > MAX_PROFILE_DOCUMENT_BYTES || values[index] !== ''
        : files?.[index] !== undefined && files[index] !== null)) fail('write_invalid');
    await validate();
    // SELECTFILL01431: the country a state belongs to, from the same record's own country ("WA" is Washington or Western
    // Australia): its country row of this plan, else (the attack's F3: a form with a state list and no country box) the
    // record's saved country as the caller released it for this row (`contexts`); null where the record saves none.
    const countryOf = index => {
      if (rowSelectMeaning(plan[index]) !== 'state') return null;
      const at = plan.findIndex(row => row.entryId === plan[index].entryId && row.role === plan[index].role && rowSelectMeaning(row) === 'country');
      if (at >= 0 && values[at].trim() !== '' && values[at].length <= 64) return values[at];
      const given = Array.isArray(contexts) ? contexts[index]?.country : null;
      return typeof given === 'string' && given.trim() !== '' && given.length <= 64 ? given : null;
    };
    const normalized = [];
    // SELECTFILL01431 (F2): a split name's part that came out empty (a one-word name has no last name) is not written:
    // its box is left as it is and is not among the fields the reply lists.
    const skipped = new Set();
    for (let index = 0; index < targets.length; index += 1) {
      const item = targets[index];
      let result;
      beforeRelease?.();
      if (item.row.document) { normalized.push(''); continue; }
      if ((NAME_SPLIT_FORMATS.includes(item.row.format) || billingPartOf(item.row)) && values[index].trim() === '') { skipped.add(index); normalized.push(''); continue; }
      const value = item.row.splitPattern ? formatExpiryPart(values[index], item.row.splitPattern) : values[index];
      try {
        result = item.row.profile
          ? await item.handle.evaluate(normalizeProfileWrite, { value, part: item.row.part ?? null })
          : item.row.inputType === 'select' ? await item.handle.evaluate(normalizeSelectWrite, { value, meaning: rowSelectMeaning(item.row), country: countryOf(index) })
            : await item.handle.evaluate(normalizeWrite, value);
      } catch { fail('target_changed'); }
      // SELECTFILL01431: a dropdown the saved value chooses no single option of says which, before anything is written.
      if (['select_option_absent', 'select_option_ambiguous'].includes(result?.state)) refuseChoice(result, item.row);
      if (result?.state !== 'ok' || typeof result.value !== 'string') fail('target_not_writable');
      // (The field writer is told how this row's option is chosen: a select's is now its own value at its own place,
      // exactly; a custom picker's by what the row means.)
      item.country = countryOf(index);
      item.choice = item.row.inputType === 'select' && !item.row.profile
        ? { exact: true, ...(Number.isSafeInteger(result.index) ? { index: result.index } : {}), meaning: rowSelectMeaning(item.row), ...(item.country ? { country: item.country } : {}) } : null;
      if (!item.row.profile) item.target.chooseBy?.(item.choice ?? { meaning: rowSelectMeaning(item.row), ...(item.country ? { country: item.country } : {}) });
      // MM/YY cannot safely acquire a century for a native month control.
      if (item.row.format === 'cc-exp' && item.row.inputType === 'month') fail('write_invalid');
      await item.target.validate({ value: result.value, beforeRelease });
      normalized.push(result.value);
    }
    if (review) await review.validate(); else await validate();
    const writtenFields = [];
    // BROWSERFILL (src/apc-broker-native-autofill.mjs): under engine.cardFill 'auto' or 'browser', the browser's own autofill
    // fills this plan's pinned card rows (its classifier, the values released for them, nothing else); the engine's own write
    // below takes the rest, and under 'auto' the card rows too when the browser cannot fill or confirm them.
    // The setting is read only for a plan with a card row or (SELECTFILL01431) an address row: a profile, email or phone
    // fill reads nothing it did not read before.
    let byBrowser = new Set();
    let filledBy = 'engine';
    let nativeTouched = false;
    // (FRICTION23: a billing-address part is an address's box; the card lane is given the card's own boxes only.)
    const cardRows = targets.map((item, index) => ({ index, handle: item.handle, frame: item.row.scope.frame, role: item.row.role, select: item.row.inputType === 'select', billing: billingPartOf(item.row) !== null }))
      .filter(row => row.role === 'card' && !row.billing);
    // SELECTFILL01431 (addendum 1, design 1): the plan's address rows the browser's own autofill can take: a text box or
    // a native dropdown of an address record, named by what its box is (the first word of the row's signature).
    const addressRows = targets.map((item, index) => ({ index, item })).filter(({ index, item }) => !skipped.has(index) && item.row.role === 'address' && !item.row.profile && !item.row.document
      && ['text', 'search', 'email', 'tel', 'textarea', 'select'].includes(item.row.inputType) && typeof item.row.signature === 'string')
      .map(({ index, item }) => ({ index, handle: item.handle, frame: item.row.scope.frame, token: item.row.signature.slice(0, item.row.signature.indexOf(':')), value: values[index],
        select: item.row.inputType === 'select',
        expect: { value: values[index], written: normalized[index], meaning: rowSelectMeaning(item.row), country: item.country ?? null } }));
    const fillMode = cardRows.length || addressRows.length ? cardFillMode() : 'engine';
    const mode = cardRows.length ? fillMode : 'engine';
    // What the browser left in an address row it filled, for the settled read at the end.
    const addressExpect = new Map();
    // When the browser's own autofill last filled a dropdown of this plan (the settled read at the end waits on it).
    let selectByBrowserAt = null;
    if (mode !== 'engine') {
      for (const row of cardRows) await validateItem(targets[row.index]);
      const native = await nativeCardFill({ page, plan, values, rows: cardRows, scanned: framePins.scopes.map(scope => scope.frame),
        guard: async () => {
          if (disposed) fail('disposed');
          if (review) await validateDocuments(); else await framePins.validate();
          return beforeWrite?.();
        },
        track: trackRow,
        release: () => beforeRelease?.() });
      if (native.filled) {
        byBrowser = native.filled; filledBy = 'browser';
        // (Fix round 2, S3: a card's month or year dropdown the browser filled is read late too.)
        if (cardRows.some(row => row.select && byBrowser.has(row.index))) selectByBrowserAt = Date.now();
      }
      // (CARDLADDER R1 review: a trigger that threw may have written the boxes: partial, exposure unknown, no automatic retry.)
      else if (native.refused === 'native_fill_outside_plan' || native.possiblyWritten === true || mode === 'browser') {
        // (LOSTWRITE01431 round 2, the verify's M3: the browser filled the card and the page emptied or rewrote some of its
        // boxes: those are named, with what each holds; the boxes that hold their values are the written ones.)
        if (native.refused === 'native_fill_unverified' && Array.isArray(native.unkept) && native.unkept.length) {
          const kept = (native.held ?? []).map(index => rowName(plan[index]));
          return { ok: false, code: 'not_kept', partial: true, writtenFields: kept, writtenFieldCount: kept.length,
            notKept: native.unkept.map(row => ({ field: rowName(plan[row.index]), holds: row.holds })), filledBy: 'browser',
            secretExposed: false, retrySafe: false };
        }
        if (native.touched) {
          return { ok: false, code: `broker_personal_autofill_${native.refused}`, partial: true, writtenFields: [], writtenFieldCount: 0,
            secretExposed: native.refused === 'native_fill_outside_plan' || native.possiblyWritten === true ? null : false, retrySafe: false };
        }
        fail(native.refused);
      }
      // 'auto' after a browser attempt that may have written the pinned boxes: if the engine's own fill then stops before its
      // first write, the reply still says the page may hold card parts (partial), never a plain refusal.
      else nativeTouched = native.touched === true;
    }
    // SELECTFILL01431: then the address rows, under the same custody (src/apc-broker-native-autofill.mjs, nativeAddressFill).
    // Row by row: what the browser filled as the engine would have is the browser's; every other row is written below as
    // before. A browser that cannot be used here (another browser, a frame the scan did not read, a shadow root, a form it
    // does not recognize) changes nothing: the engine's own fill, as before. Only a box OUTSIDE the plan filled by the
    // browser is refused, as for a card.
    if (fillMode !== 'engine' && addressRows.length) {
      for (const row of addressRows) await validateItem(targets[row.index]);
      const native = await nativeAddressFill({ page, rows: addressRows, scanned: framePins.scopes.map(scope => scope.frame),
        guard: async () => {
          if (disposed) fail('disposed');
          if (review) await validateDocuments(); else await framePins.validate();
          return beforeWrite?.();
        },
        track: trackRow,
        release: () => beforeRelease?.() });
      if (native.refused === 'native_fill_outside_plan') {
        // (Fix round 2, S1: the rows that hold their saved value are named, never "nothing written" over a full form.)
        const kept = [...new Set([...byBrowser, ...(Array.isArray(native.holding) ? native.holding : [])])].sort((a, b) => a - b).map(index => rowName(plan[index]));
        return { ok: false, code: 'broker_personal_autofill_native_fill_outside_plan', partial: true, writtenFields: kept, writtenFieldCount: kept.length,
          // (The review's D7: "could not be put back" only where a put-back was tried; the other refusals of this custody,
          // a page that changed its boxes in answer, a frame the scan did not read, say what they know.)
          next: `${native.putBack === 'failed' ? 'The browser\'s own autofill also filled a box this fill had not planned, and that box could not be put back.'
            : 'The browser\'s own autofill may have filled a box this fill had not planned (the page changed its boxes in answer, or holds a frame this fill did not read).'
          } The boxes named in writtenFields hold their saved values; nothing else of this fill was written. Read the form with describe before going on, and clear a box that should be empty with fill.`,
          secretExposed: null, retrySafe: false };
      }
      // (CARDLADDER R1 review: a trigger that threw may have written the address boxes: partial, exposure unknown, and the
      // engine's own fill of those rows does not follow it.)
      if (native.possiblyWritten === true) {
        const kept = [...byBrowser].sort((a, b) => a - b).map(index => rowName(plan[index]));
        return { ok: false, code: 'broker_personal_autofill_native_fill_failed', partial: true, writtenFields: kept, writtenFieldCount: kept.length,
          next: 'The browser\'s own autofill was asked to fill the address boxes and did not answer; it may have written some of them. Read the form with describe before going on.',
          secretExposed: null, retrySafe: false };
      }
      if (native.touched === true) nativeTouched = true;
      for (const index of native.filled ?? []) {
        byBrowser.add(index);
        addressExpect.set(index, addressRows.find(row => row.index === index).expect);
        if (targets[index].row.inputType === 'select') selectByBrowserAt = Date.now();
      }
    }
    const leaveAll = async () => { for (const item of targets) if (!item.row.document) await item.handle.evaluate(leaveBox).catch(() => {}); };
    // SELECTFILL01431 (addendum 2): a dropdown the page put back after its option was chosen (a page that keeps its
    // dropdowns in its own state). The rest of the plan is still written; the reply names these and is never ok.
    const notStuck = new Set();
    // LOSTWRITE01431: the engine's own text box the page did not keep: index -> 'empty' | 'other text' (one word, never a value).
    const notKept = new Map();
    const keptWord = async index => {
      const word = await targets[index].handle.evaluate(element => (!element || element.isConnected !== true
        || !['input', 'textarea'].includes(element.localName) ? null : `${element.value ?? ''}` === '' ? 'empty' : 'other text')).catch(() => null);
      if (word === null) return false;
      notKept.set(index, word);
      return true;
    };
    const isSelect = index => targets[index].row.inputType === 'select' && !targets[index].row.profile && !byBrowser.has(index);
    // (Only after a box was written, or the browser's autofill ran: a write that stopped inside its own evaluate left its box
    // itself (browser-port: blur on not_writable), and before any write APC focused no box and touches none.)
    let wroteAny = false;
    const confirmed = new Set(); // (the rows this pass wrote whose read-back held)
    let textWrittenAt = null; // LOSTWRITE01431 round 2: when the last text box was written by the engine (the settled read waits on it)
    let selectWrittenAt = selectByBrowserAt; // SELECTFILL01431: when the last dropdown was written by this fill (the settled read waits on it)
    try {
    for (let index = 0; index < targets.length; index += 1) {
      if (skipped.has(index)) continue;
      if (byBrowser.has(index)) { writtenFields.push(rowName(plan[index])); confirmed.add(index); continue; } // (the browser's own fill, verified by its read-back)
      await validateItem(targets[index]);
      if (targets[index].row.document) {
        await writeProfileDocument(page, targets[index], files[index], { beforeWrite: async () => {
          if (disposed) fail('disposed');
          if (review) await validateDocuments(); else await framePins.validate();
          return beforeWrite?.();
        }, beforeRelease });
        reviewerText = false;
        writtenFields.push(`profile:document:${plan[index].document}`);
        continue;
      }
      await targets[index].target.validate({ value: normalized[index], beforeRelease });
      if (masks?.[index] === true) targets[index].target.maskBox?.(); // FRICTION23 D9
      await targets[index].target.write(normalized[index], { beforeWrite: async () => {
        if (disposed) fail('disposed');
        if (review) await validateDocuments(); else await framePins.validate();
        return beforeWrite?.();
      }, beforeRelease });
      reviewerText = false;
      wroteAny = true;
      if (isSelect(index)) selectWrittenAt = Date.now(); else textWrittenAt = Date.now();
      writtenFields.push(rowName(plan[index])); // (FRICTION23: a billing row with its part, as notStuck names it; every other row as before)
      let readBack;
      beforeRelease?.();
      try { readBack = await readBackOf(targets[index], normalized[index]); } catch { fail('target_changed'); }
      if (readBack !== true && isSelect(index)) { notStuck.add(index); continue; }
      // LOSTWRITE01431: a box that holds nothing or other text a moment after the write is named, with that one word, and is
      // no written box; the fill goes on (as a dropdown put back does). A box gone from the page still stops the fill.
      if (readBack !== true && await keptWord(index)) continue;
      if (readBack !== true) fail('target_not_writable');
      confirmed.add(index); // (STRIPECARD01431, the review's M2: written AND read back as written)
    }
    // EDGEFRAMES R18: each write focused its box (R17); focus leaves the last one in its own document, as a person moves
    // on (the next write's focus already took it from the others). Never a Tab or a click.
    await leaveAll();
    // SELECTFILL01431 (ruling 5, the owner's Handwrytten form): a page that keeps a dropdown in its own state puts a choice
    // it did not accept back on its next render, a moment after the write read back right. The settled read below waits,
    // ONCE for the whole fill and only when this fill wrote a dropdown, until the private fill's own settle time has passed
    // since the last one was written (time the rest of the fill took counts toward it). A fill with no dropdown waits nothing.
    if (selectWrittenAt !== null) {
      const wait = selectWrittenAt + SELECT_READ_BACK_SETTLE_MS - Date.now();
      if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
    }
    // LOSTWRITE01431 round 2 (the verify's N3, measured as LW8 red under playwright-core with cardFill engine): a page that
    // empties or rewrites a text box a moment after its input is read after it has had the private fill's own settle time
    // (READ_BACK_SETTLE_MS since the last text box this fill wrote), as brokerPrivateFill reads it. Time the rest of the
    // fill took counts toward it; a fill that wrote no text box waits nothing more.
    if (textWrittenAt !== null) {
      const wait = textWrittenAt + READ_BACK_SETTLE_MS - Date.now();
      if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
    }
    await validate();
    for (let index = 0; index < targets.length; index += 1) {
      const item = targets[index];
      if (skipped.has(index)) continue;
      beforeRelease?.();
      // (STRIPECARD01431, the second review's MUST 2: a box that does not hold its value at this settled read is no
      // confirmed box, whatever its first read said: a fill that stops here is never gone on from.)
      const unsettled = code => { confirmed.delete(index); fail(code); };
      if (item.row.document) {
        if (await item.handle.evaluate(profileFileReadBack, { name: files[index].name, size: files[index].bytes.byteLength }) !== true) unsettled('target_not_writable');
        continue;
      }
      if (addressExpect.has(index)) {
        // (An address row the browser filled: read again as the engine's own row is, a dropdown the page put back named.)
        if (await (item.row.inputType === 'select' ? item.handle.evaluate(nativeAddressReadBack, addressExpect.get(index))
          : item.handle.evaluate(nativeAddressTextReadBack, addressExpect.get(index).written)).catch(() => false) !== true) {
          if (item.row.inputType === 'select') { notStuck.add(index); continue; }
          // (Round 5: a text box the browser filled is kept by the one table, as the engine's own row is: a state the page
          // writes as its code, a postal code it upper-cases.)
          if (await readBackOf(item, addressExpect.get(index).written, { settled: true }).catch(() => false) === true) continue;
          if (await keptWord(index)) { confirmed.delete(index); continue; } // (LOSTWRITE01431 round 2: as the engine's own row)
          unsettled('target_not_writable');
        }
        continue;
      }
      if (byBrowser.has(index)) {
        const expect = browserExpectation(plan, values, index);
        if (await item.handle.evaluate(item.row.inputType === 'select' && ['month', 'year'].includes(expect?.kind) ? nativeSelectReadBack : nativeCardReadBack, expect) !== true) {
          // (Fix round 2, S3: a month or year dropdown the browser filled and the page then put back is named, as the engine's own is.)
          if (item.row.inputType === 'select' && !item.row.profile) { notStuck.add(index); continue; }
          // (LOSTWRITE01431 round 2, the verify's M3: a box the browser filled that the page emptied or put other text in is
          // named as the engine's own is, never left in writtenFields.)
          if (await keptWord(index)) { confirmed.delete(index); continue; }
          unsettled('target_not_writable');
        }
        continue;
      }
      let settledRead;
      try { settledRead = await readBackOf(item, normalized[index], { settled: true }); } catch { unsettled('target_changed'); }
      if (settledRead !== true) { if (isSelect(index)) { notStuck.add(index); continue; } if (await keptWord(index)) { confirmed.delete(index); continue; } unsettled('target_not_writable'); }
      // (LOSTWRITE01431 round 2, the verify's M2: the settled read is the last word: a box the first, exact read found in
      // another form (a phone the page formats as typed) that holds the value now is kept, and confirmed.)
      if (notKept.delete(index)) confirmed.add(index);
    }
    // CARDSELECT0812 F2: a dropdown the page put back that a person cannot press (a display select under its widget's own
    // overlay) is chosen in the page's own list by the driver's presses (src/browser-page-select-list.mjs, every condition
    // required), then read back as the settled read reads it. Never for a row the agent may not read (a hidden or
    // site-locked entry's, masked): the list would show its value in the page's own words. Those stay not_stuck.
    for (const index of [...notStuck].sort((a, b) => a - b)) {
      const item = targets[index];
      if (typeof pressSelectFromPageList !== 'function' || masks?.[index] === true || item.row.inputType !== 'select'
        || item.row.profile || !Number.isSafeInteger(item.choice?.index)) continue;
      if (disposed) fail('disposed');
      if (review) await validateDocuments(); else await framePins.validate();
      if (await beforeWrite?.() === false) continue;
      beforeRelease?.();
      const listed = await pressSelectFromPageList({ page, select: item.handle, wanted: item.choice.index, until: Date.now() + 4_000 }).catch(() => null);
      if (!listed?.chosen) continue;
      await new Promise(resolve => setTimeout(resolve, SELECT_READ_BACK_SETTLE_MS));
      if (await readBackOf(item, normalized[index], { settled: true }).catch(() => false) === true) { notStuck.delete(index); confirmed.add(index); }
    }
    review = null;
    // STRIPECARD01431 (the owner's truth rule: "no ok on a part the page did not keep"; measured on Stripe's real card
    // element, where a number the processor refuses is marked at once). A box this fill wrote that the PAGE ITSELF marks
    // invalid (aria-invalid="true", the page's own word for "this value is not accepted") is named: the fill is then never
    // answered ok. One word a box, never a value. Read after the boxes were left, as a person moving on.
    const markedInvalid = [];
    // (The card's own boxes only: its number, its expiry, its code, its holder. An address's or a profile's box keeps
    // the answer it had: a page that marks a box while its own check runs must not turn those fills into partials.)
    const ownCardRow = index => plan[index].role === 'card' && !billingPartOf(plan[index]);
    for (let index = 0; index < targets.length; index += 1) {
      if (skipped.has(index) || targets[index].row.document || notStuck.has(index) || !ownCardRow(index)) continue;
      // (The page function answers in its own two words: nothing else, a bare true least of all, reads as "marked".)
      if (await targets[index].handle.evaluate(element => (element?.getAttribute?.('aria-invalid') === 'true' ? 'marked-invalid' : 'not-marked')).catch(() => null) === 'marked-invalid') markedInvalid.push(index);
    }
    // (And the card's boxes the earlier passes of this fill wrote: a number the page refused in the first pass is said by
    // the last; and one that no longer holds anything, a box the page built again and left empty, is said too.)
    const markedBefore = [], emptied = [];
    for (const row of watched) {
      const state = await row.handle.evaluate(element => (!element || element.isConnected !== true ? 'gone'
        : element.getAttribute?.('aria-invalid') === 'true' ? 'invalid'
          : ['input', 'select', 'textarea'].includes(element.localName) && `${element.value ?? ''}` === '' ? 'empty' : 'held')).catch(() => 'gone');
      if (state === 'invalid') markedBefore.push(row.name); else if (state === 'gone' || state === 'empty') emptied.push(row.name);
    }
    if (notKept.size) {
      const lost = [...notKept.keys()].sort((a, b) => a - b);
      const names = [...lost.map(index => rowName(plan[index])), ...[...notStuck].map(index => rowName(plan[index]))];
      const kept = writtenFields.filter(name => !names.includes(name));
      return { ok: false, code: 'not_kept', partial: true, writtenFields: kept, writtenFieldCount: kept.length,
        notKept: lost.map(index => ({ field: rowName(plan[index]), holds: notKept.get(index) })),
        // (Round 2, the verify's N2: a box the page marks invalid, or one it emptied in an earlier pass, is said here too.)
        ...(markedInvalid.length || markedBefore.length ? { markedInvalid: [...markedBefore, ...markedInvalid.map(index => rowName(plan[index]))] } : {}),
        ...(emptied.length ? { emptied } : {}),
        ...(notStuck.size ? { notStuck: [...notStuck].sort((a, b) => a - b).map(index => rowName(plan[index])) } : {}), filledBy,
        ...(skipped.size ? { emptyParts: [...skipped].sort((a, b) => a - b).map(index => plan[index].format) } : {}),
        secretExposed: false, retrySafe: false };
    }
    if (notStuck.size) {
      const names = [...notStuck].sort((a, b) => a - b).map(index => rowName(plan[index]));
      const kept = writtenFields.filter(name => !names.includes(name));
      return { ok: false, code: 'not_stuck', partial: true, writtenFields: kept, writtenFieldCount: kept.length, notStuck: names, filledBy,
        ...(skipped.size ? { emptyParts: [...skipped].sort((a, b) => a - b).map(index => plan[index].format) } : {}),
        secretExposed: false, retrySafe: false };
    }
    if (markedInvalid.length || markedBefore.length || emptied.length) {
      return { ok: false, code: 'marked_invalid', partial: true, writtenFields, writtenFieldCount: writtenFields.length, markedInvalid: [...markedBefore, ...markedInvalid.map(index => rowName(plan[index]))], ...(emptied.length ? { emptied } : {}), filledBy,
        ...(skipped.size ? { emptyParts: [...skipped].sort((a, b) => a - b).map(index => plan[index].format) } : {}),
        secretExposed: false, retrySafe: false };
    }
    // (SELECTFILL01431, F2: a name box that got nothing, a one-word name's last name, is named: the fill's reply says so.)
    return { ok: true, writtenFields, writtenFieldCount: writtenFields.length, filledBy,
      ...(skipped.size ? { emptyParts: [...skipped].sort((a, b) => a - b).map(index => plan[index].format) } : {}) };
    } catch (error) {
      if (wroteAny || nativeTouched || byBrowser.size > 0) await leaveAll(); // (R18: a fill that stopped leaves no box it focused holding the focus either.)
      if (!writtenFields.length && !nativeTouched) throw error;
      // (STRIPECARD01431: `stoppedClean`: every box this pass names as written read back as written (the engine's own
      // read-back, or the browser's verified fill): the pass stopped BETWEEN two boxes. Only then may the fill go on in a
      // further pass, which counts exactly those boxes as done; a box the browser may have touched and did not confirm
      // is no written box, and a further pass writes and reads it back itself.)
      return { ok: false, code: 'broker_personal_autofill_partial', partial: true,
        writtenFields, writtenFieldCount: writtenFields.length, secretExposed: false, retrySafe: false,
        ...(writtenFields.length > 0 && writtenFields.every(name => [...confirmed].some(index => rowName(plan[index]) === name)) ? { stoppedClean: true } : {}) };
    }
  };
  const dispose = async () => {
    if (disposed) return;
    disposed = true;
    await Promise.allSettled([framePins.dispose(), ...targets.map(item => item.target.dispose())]);
    await disposeWatched();
  };
  return Object.freeze({ origin, plan, validate, captureReview, write, maskBox, dispose,
    ...(refused.length ? { refused: Object.freeze([...refused]) } : {}),
    ...(unplaced.length ? { unplacedCard: Object.freeze(unplaced.map(row => Object.freeze({ ...row }))) } : {}),
    ...(leftNames.length ? { unplacedName: Object.freeze(leftNames.map(row => Object.freeze({ ...row }))) } : {}),
    // (Round 2: the contact boxes of a card frame this fill left empty, by name: 'email', 'phone'.)
    ...(leftContact.size ? { leftContact: Object.freeze([...leftContact].sort().map(part => Object.freeze({ part }))) } : {}),
    ...(billingNotes.length ? { unplacedBilling: Object.freeze(billingNotes.map(row => Object.freeze({ ...row }))) } : {}),
    // (FRICTION23: the billing rows whose box the form requires, by format: a part the text lacks is then said.)
    ...(planned.some(row => billingPartOf(row) && row.required) ? { billingRequired: Object.freeze(planned.filter(row => billingPartOf(row) && row.required).map(row => row.format)) } : {}),
    ...(framedCard.length ? { framedCard: Object.freeze(framedCard) } : {}) });
}
