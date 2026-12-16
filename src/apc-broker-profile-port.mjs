// PROFILES35: the profile role of the value-blind personal-autofill port (src/apc-broker-autofill-port.mjs).
// Page functions return closed tokens only (an autocomplete token, a schema label or slot id, a date order); never
// page words or values. Values and document bytes enter only at write.
import { PROFILE_PAGE_TABLE, PROFILE_TOKENS, profileDateValue, profileFieldTier } from './pure/profile-schema.mjs';

export const PROFILE_FORMATS = Object.freeze(['full-name', 'street-address', 'bday-iso', 'bday-mdy', 'bday-dmy', 'bday-ymd',
  'bday-day', 'bday-month', 'bday-year']);
export const MAX_PROFILE_DOCUMENTS = 6;

// Evaluated in the page with PROFILE_PAGE_TABLE and the requested slot ids. Self-contained.
export const inspectProfileCandidate = (element, { table, documents }) => {
  const visible = node => {
    if (node.hidden || node.closest('[hidden],[inert]') || node.getAttribute('aria-hidden') === 'true') return false;
    const s = getComputedStyle(node);
    return s.display !== 'none' && s.visibility !== 'hidden' && s.visibility !== 'collapse' && node.getClientRects().length > 0;
  };
  const clean = value => `${value ?? ''}`.toLowerCase().replace(/[’']/g, "'").replace(/[^a-z0-9']+/g, ' ').trim();
  const text = node => {
    const clone = node?.cloneNode(true);
    for (const value of clone?.querySelectorAll('input,textarea,select,[role="combobox"],[role="listbox"]') ?? []) value.remove();
    return clean(clone?.textContent ?? '');
  };
  const attribute = name => clean(element.getAttribute(name));
  if (!element.isConnected || element.ownerDocument !== document) return { state: 'skip' };
  const tag = element.localName;
  const type = tag === 'input' ? `${element.type ?? ''}`.toLowerCase() : tag;
  const file = tag === 'input' && type === 'file';
  // A file box is often drawn over by its drop zone: hidden is fine for a file box, disabled is not.
  if ((!file && !visible(element)) || element.disabled || element.readOnly) return { state: 'skip' };
  const picker = element.getAttribute('role') === 'combobox';
  if ((!['input', 'select', 'textarea'].includes(tag) && !picker)
    || (!picker && !file && ['hidden', 'button', 'submit', 'reset', 'image', 'checkbox', 'radio', 'range', 'color'].includes(type))) return { state: 'skip' };
  const id = element.id;
  const forLabel = id ? document.querySelector(`label[for="${CSS.escape(id)}"]`) : null;
  const labelled = `${element.getAttribute('aria-labelledby') ?? ''}`.split(/\s+/).filter(Boolean).slice(0, 8)
    .map(ref => text(document.getElementById(ref))).join(' ');
  const zone = file ? text(element.closest('label,[role="button"],fieldset,section,div')) : '';
  const words = [text(forLabel), text(element.closest('label')), labelled, attribute('aria-label'), attribute('placeholder'),
    attribute('name').replace(/[_-]/g, ' '), attribute('id').replace(/[_-]/g, ' '), text(element.closest('fieldset')?.querySelector('legend')), zone]
    .filter(Boolean).join(' | ');
  const longest = rows => {
    let best = null, length = 0;
    for (const row of rows) for (const word of row.words) {
      if (word.length > length && ` ${words} `.includes(` ${word} `)) { best = row; length = word.length; }
    }
    return best;
  };
  const required = element.required === true || element.getAttribute('aria-required') === 'true';
  const sign = basis => {
    let hash = 2166136261;
    for (let index = 0; index < basis.length; index += 1) hash = Math.imul(hash ^ basis.charCodeAt(index), 16777619);
    return hash >>> 0;
  };
  if (file) {
    if (!documents.length) return { state: 'skip' };
    const accept = clean(element.getAttribute('accept'));
    let doc = longest(table.documents.filter(row => documents.includes(row.id)))?.id ?? null;
    // "Front" and "back" decide between the two sides of a license wherever the page says only "ID".
    if (doc === 'drivers-license-front' && / back /.test(` ${words} `) && documents.includes('drivers-license-back')) doc = 'drivers-license-back';
    return { state: 'ok', kind: 'file', doc, multiple: element.multiple === true, accept, required,
      signature: `file:${doc ?? ''}:${sign(`${type}|${attribute('name')}|${attribute('id')}|${accept}|${element.multiple === true}`)}` };
  }
  const tokens = `${element.getAttribute('autocomplete') ?? ''}`.toLowerCase().trim().split(/\s+/u).filter(Boolean);
  const declared = [...new Set(tokens.filter(token => table.tokens.includes(token)))];
  if (declared.length > 1) return { state: 'ambiguous' };
  const token = declared[0] ?? null;
  const work = tokens.includes('work') || (!token ? false : /(?:^| )(?:work|business|office)(?: |$)/.test(words));
  const shipping = tokens.includes('shipping') || tokens.includes('billing');
  const match = token ? null : longest(table.fields)?.label ?? null;
  if (!token && !match) return { state: 'skip' };
  // The page's own date hint decides a one-box date's order; a date box takes ISO.
  const hint = `${attribute('placeholder')} ${attribute('pattern')} ${attribute('aria-label')} ${text(forLabel)}`.replace(/\s+/g, '');
  const order = type === 'date' ? 'iso' : /yyyy(?:mm|\W?mm)(?:dd|\W?dd)|yyyymmdd/.test(hint) ? 'ymd'
    : /dd\W?mm\W?(?:yy|yyyy)/.test(hint) ? 'dmy' : 'mdy';
  // A box of its own for a date's day, month or year, by its own name (not the group's legend).
  const own = [text(forLabel), attribute('aria-label'), attribute('placeholder'), attribute('name').replace(/[_-]/g, ' '), attribute('id').replace(/[_-]/g, ' ')].join(' ');
  // A box that names two parts ("MM/DD/YYYY") or is long enough for a whole date is the whole date.
  const parts = [/(?:^| )(?:month|mm|mon)(?: |$)/, /(?:^| )(?:day|dd)(?: |$)/, /(?:^| )(?:year|yyyy|yy)(?: |$)/].map(re => re.test(own));
  const part = token || match !== 'date of birth' || parts.filter(Boolean).length !== 1 || element.maxLength >= 8 ? null
    : ['month', 'day', 'year'][parts.indexOf(true)];
  return { state: 'ok', kind: 'field', token, match, work, shipping, order, part, required, inputType: picker ? 'combobox' : type,
    maxLength: element.maxLength > 0 ? element.maxLength : null,
    signature: `profile:${token ?? match}:${sign(`${tag}|${type}|${tokens.join(' ')}|${attribute('name')}|${attribute('id')}|${required}`)}` };
};

// Which profile labels and value shape one inspected field takes; null when the profile does not answer it.
// `addressChosen`: an address record stands beside the profile and answers address tokens itself.
export function profileRowFor(meta, record, { addressChosen = false } = {}) {
  if (!meta || meta.state !== 'ok' || meta.kind !== 'field' || meta.shipping === true) return null;
  const row = profileRowOf(meta, record, addressChosen);
  // A password box takes a number or an answer, never a name or an address.
  return row && meta.inputType === 'password' && profileRowTier(row) !== 'secret' ? null : row;
}

function profileRowOf(meta, record, addressChosen) {
  let labels, format;
  if (meta.token) {
    const spec = PROFILE_TOKENS[meta.token];
    if (!spec || (spec.address && addressChosen)) return null;
    labels = meta.work && spec.work ? [...spec.work] : [...spec.fields];
    format = spec.format;
  } else {
    labels = [meta.match];
  }
  const held = labels.filter(label => record.fields.includes(label));
  if (format === 'full-name' || format === 'street-address') {
    if (!held.includes(labels[0])) return null;
    return { fields: held, format };
  }
  if (held.length !== 1) return null;
  if (labels[0] === 'date of birth') {
    const shape = format !== undefined && format !== 'bday' ? format : meta.part ? `bday-${meta.part}` : `bday-${meta.order ?? 'mdy'}`;
    return PROFILE_FORMATS.includes(shape) ? { fields: held, format: shape } : null;
  }
  return { fields: held };
}

export const profileRowTier = row => row.document ? 'secret' : row.fields.some(field => profileFieldTier(field) === 'secret') ? 'secret' : 'personal';

// One value for one profile row, from its source values; null where the row's shape cannot hold it.
export function formatProfileValue(row, sourceValues) {
  const values = row.fields.map(field => sourceValues[field]);
  if (values.some(value => typeof value !== 'string')) return null;
  if (row.format === undefined) return values.length === 1 ? values[0] : null;
  if (row.format === 'full-name') return values.map(value => value.trim()).filter(Boolean).join(' ') || null;
  if (row.format === 'street-address') return values.filter(value => value.length > 0).join('\n') || null;
  if (row.format.startsWith('bday-') && values.length === 1) return profileDateValue(values[0], row.format.slice(5));
  return null;
}

// Evaluated in the page: a select takes the one option its value names; a date part also matches by number or
// month name. Anything else takes the value as given.
export const normalizeProfileWrite = (element, { value, part }) => {
  if (element.required && value.trim() === '') return { state: 'invalid' };
  // A box shorter than the value would keep a piece of it: refused before anything is written.
  if (element.localName !== 'select' && element.maxLength > 0 && value.length > element.maxLength) return { state: 'invalid' };
  if (element.localName !== 'select') return { state: 'ok', value };
  const options = Array.from(element.options).filter(option => !option.disabled && !option.closest('optgroup[disabled]'));
  const one = rows => rows.length === 1 ? { state: 'ok', value: rows[0].value } : null;
  const exact = one(options.filter(option => option.value === value || option.textContent.trim() === value));
  if (exact) return exact;
  const folded = one(options.filter(option => option.value.toLowerCase() === value.toLowerCase()
    || option.textContent.trim().toLowerCase() === value.toLowerCase()));
  if (folded) return folded;
  if (['day', 'month', 'year'].includes(part)) {
    const number = Number(value);
    const numeric = one(options.filter(option => /^\d+$/.test(option.value.trim()) ? Number(option.value) === number
      : /^\d+$/.test(option.textContent.trim()) && Number(option.textContent.trim()) === number));
    if (numeric) return numeric;
    if (part === 'month') {
      const names = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
      const named = one(options.filter(option => option.textContent.trim().toLowerCase().slice(0, 3) === names[number - 1]));
      if (named) return named;
    }
  }
  return { state: 'invalid' };
};

export const profileReadBackEquals = (element, { expected, part }) => {
  if (element.ownerDocument !== document || !element.isConnected) return false;
  if (element.localName === 'select' && part) return `${element.value ?? ''}` === expected;
  return `${element.value ?? ''}` === expected;
};

// Evaluated in the page after a file write: the box holds exactly the one file given.
export const profileFileReadBack = (element, { name, size }) => element.ownerDocument === document && element.isConnected
  && element.files?.length === 1 && element.files[0].name === name && element.files[0].size === size;

export const profilePageArgument = documents => ({ table: PROFILE_PAGE_TABLE, documents: [...documents] });
