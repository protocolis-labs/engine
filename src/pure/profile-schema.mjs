// PROFILES35: one person's details, kept in one vault entry (`APC Type` = profile). The Protocolis app, the TUI and
// the broker read this one table; nothing else names a profile field. Pure data and functions, no I/O.
//
// Field labels are the vault's custom-field names (lower case, the personal schema's convention, and what
// broker-personal:// references carry), so they keep to [\w .-]. Titles are what a person reads.
// Every value is stored protected: the vault forces it for personal types, whatever a caller asks.
//
// tier 'personal': a name, a contact, an address, an employer — the kinds an agent may type itself
//                  (owner 26 Sep), still released from the vault only by the broker's fill.
// tier 'secret':   government numbers, security answers, member numbers and every document — broker fill or
//                  upload only, never typed by an agent, and named as such to the transfer gate.

export const PROFILE_TYPE = 'profile';
export const PROFILE_FOLDER = 'Profiles';

const field = (label, title, { ac = [], tier = 'personal', input = 'text', words = [], always = false } = {}) =>
  Object.freeze({ label, title, autocomplete: Object.freeze(ac), tier, input, words: Object.freeze(words), always });

export const PROFILE_SECTIONS = Object.freeze([
  Object.freeze({ id: 'identity', title: 'Identity', fields: Object.freeze([
    field('first name', 'First name', { ac: ['given-name'], words: ['first name', 'given name', 'forename'], always: true }),
    field('middle name', 'Middle name', { ac: ['additional-name'], words: ['middle name', 'middle initial'], always: true }),
    field('last name', 'Last name', { ac: ['family-name'], words: ['last name', 'surname', 'family name'], always: true }),
    field('name suffix', 'Suffix', { ac: ['honorific-suffix'], words: ['suffix'] }),
    field('preferred name', 'Preferred name', { ac: ['nickname'], words: ['preferred name', 'nickname'] }),
    field('date of birth', 'Date of birth', { ac: ['bday'], input: 'date', words: ['date of birth', 'birth date', 'birthday', 'dob'], always: true }),
    field('place of birth', 'Place of birth', { words: ['place of birth', 'city of birth', 'birthplace', 'country of birth'] }),
    field('sex', 'Sex', { ac: ['sex'], words: ['sex', 'gender'] }),
    field('citizenship', 'Citizenship', { words: ['citizenship', 'nationality'] }),
  ]) }),
  Object.freeze({ id: 'contact', title: 'Contact', fields: Object.freeze([
    field('email', 'Email', { ac: ['email'], input: 'email', words: ['email', 'e-mail', 'email address', 'e-mail address'], always: true }),
    field('email 2', 'Other email', { input: 'email', words: ['alternate email', 'secondary email', 'other email'] }),
    field('mobile phone', 'Mobile phone', { ac: ['tel', 'tel-national', 'mobile tel'], input: 'tel', words: ['mobile', 'cell', 'phone'], always: true }),
    field('home phone', 'Home phone', { ac: ['home tel'], input: 'tel', words: ['home phone'] }),
  ]) }),
  Object.freeze({ id: 'home', title: 'Home address', fields: Object.freeze([
    field('home address line 1', 'Address line 1', { ac: ['address-line1', 'street-address'], words: ['address', 'street'], always: true }),
    field('home address line 2', 'Address line 2', { ac: ['address-line2'], words: ['apartment', 'suite', 'unit'], always: true }),
    field('home city', 'City', { ac: ['address-level2'], words: ['city', 'town'], always: true }),
    field('home state', 'State / region', { ac: ['address-level1'], words: ['state', 'province', 'region'], always: true }),
    field('home postal code', 'Postal code', { ac: ['postal-code'], words: ['zip', 'postal code', 'postcode'], always: true }),
    field('home country', 'Country', { ac: ['country', 'country-name'], words: ['country'], always: true }),
  ]) }),
  Object.freeze({ id: 'work', title: 'Work', fields: Object.freeze([
    field('employer', 'Employer', { ac: ['organization'], words: ['employer', 'company', 'organization'] }),
    field('job title', 'Job title', { ac: ['organization-title'], words: ['job title', 'occupation', 'position'] }),
    field('work email', 'Work email', { ac: ['work email'], input: 'email', words: ['work email', 'business email'] }),
    field('work phone', 'Work phone', { ac: ['work tel'], input: 'tel', words: ['work phone', 'business phone'] }),
    field('work address line 1', 'Address line 1', { ac: ['work address-line1'], words: ['work address', 'business address'] }),
    field('work address line 2', 'Address line 2', { ac: ['work address-line2'] }),
    field('work city', 'City', { ac: ['work address-level2'] }),
    field('work state', 'State / region', { ac: ['work address-level1'] }),
    field('work postal code', 'Postal code', { ac: ['work postal-code'] }),
    field('work country', 'Country', { ac: ['work country-name'] }),
  ]) }),
  Object.freeze({ id: 'ids', title: 'Government IDs', fields: Object.freeze([
    field('ssn', 'Social Security number', { tier: 'secret', words: ['social security', 'ssn', 'taxpayer id', 'tin'] }),
    field('drivers license number', "Driver's license number", { tier: 'secret', words: ["driver's license number", 'drivers license', 'license number', 'dl number'] }),
    field('drivers license state', "Driver's license state", { words: ['license state', 'issuing state', 'state of issue'] }),
    field('drivers license issued', "Driver's license issued", { input: 'date', words: ['license issue date', 'date issued'] }),
    field('drivers license expires', "Driver's license expires", { input: 'date', words: ['license expiration', 'license expiry', 'expiration date'] }),
    field('passport number', 'Passport number', { tier: 'secret', words: ['passport number', 'passport no'] }),
    field('passport country', 'Passport issuing country', { words: ['passport country', 'issuing country', 'country of issue'] }),
    field('passport issued', 'Passport issued', { input: 'date', words: ['passport issue date'] }),
    field('passport expires', 'Passport expires', { input: 'date', words: ['passport expiration', 'passport expiry'] }),
    field('known traveler number', 'Known Traveler Number', { tier: 'secret', words: ['known traveler', 'ktn', 'global entry', 'precheck', 'redress'] }),
  ]) }),
  Object.freeze({ id: 'security', title: 'Security answers', fields: Object.freeze([
    field('mothers maiden name', "Mother's maiden name", { tier: 'secret', words: ["mother's maiden name", 'maiden name'] }),
    field('first pet name', "First pet's name", { tier: 'secret', words: ['first pet', "pet's name"] }),
    field('elementary school', 'Elementary school', { tier: 'secret', words: ['elementary school', 'first school', 'primary school'] }),
    field('childhood street', 'Street you grew up on', { tier: 'secret', words: ['street you grew up', 'childhood street'] }),
  ]) }),
  Object.freeze({ id: 'other', title: 'Emergency and health', fields: Object.freeze([
    field('emergency contact name', 'Emergency contact', { words: ['emergency contact'] }),
    field('emergency contact phone', 'Emergency contact phone', { input: 'tel', words: ['emergency phone', 'emergency contact phone'] }),
    field('emergency contact relation', 'Relationship', { words: ['relationship'] }),
    field('health insurer', 'Health insurer', { words: ['insurance provider', 'insurance company', 'health plan'] }),
    field('health member id', 'Health member ID', { tier: 'secret', words: ['member id', 'policy number', 'subscriber id'] }),
  ]) }),
]);

export const PROFILE_FIELDS = Object.freeze(PROFILE_SECTIONS.flatMap(section =>
  section.fields.map(row => Object.freeze({ ...row, section: section.id }))));
const BY_LABEL = new Map(PROFILE_FIELDS.map(row => [row.label, row]));
export const PROFILE_FIELD_LABELS = Object.freeze(PROFILE_FIELDS.map(row => row.label));
// AGENTADDR01431 (owner, 4 Dec 2026): a profile's home and work address, the six parts of each. An agent reads these as it
// reads an address item's fields, unless the person hides the profile's addresses; nothing else of a profile is read.
export const PROFILE_ADDRESS_LABELS = Object.freeze(PROFILE_FIELD_LABELS.filter(label =>
  /^(?:home|work) (?:address line [12]|city|state|postal code|country)$/u.test(label)));

// Documents are the entry's attachments, named `<stem>.<ext>` so KeePass and KeeVault show them plainly too.
// A name that matches no stem is an "Other document". Every document is tier 'secret'.
export const PROFILE_DOCUMENTS = Object.freeze([
  Object.freeze({ id: 'signature', title: 'Signature', stem: 'signature', accept: Object.freeze(['image/png', 'image/jpeg', 'image/webp']),
    note: 'Stored as a PNG with no background, ready to place on a document.' }),
  Object.freeze({ id: 'drivers-license-front', title: "Driver's license (front)", stem: 'drivers-license-front', accept: Object.freeze(['image/png', 'image/jpeg', 'image/webp', 'application/pdf']) }),
  Object.freeze({ id: 'drivers-license-back', title: "Driver's license (back)", stem: 'drivers-license-back', accept: Object.freeze(['image/png', 'image/jpeg', 'image/webp', 'application/pdf']) }),
  Object.freeze({ id: 'passport', title: 'Passport photo page', stem: 'passport', accept: Object.freeze(['image/png', 'image/jpeg', 'image/webp', 'application/pdf']) }),
  Object.freeze({ id: 'ssn-card', title: 'Social Security card', stem: 'ssn-card', accept: Object.freeze(['image/png', 'image/jpeg', 'image/webp', 'application/pdf']) }),
  Object.freeze({ id: 'photo', title: 'Photo (headshot)', stem: 'photo', accept: Object.freeze(['image/png', 'image/jpeg', 'image/webp']),
    note: 'For applications that ask for a passport-style photo.' }),
]);
// Words a page puts beside a file box, per slot, for matching an upload box to a document. Lower case.
export const PROFILE_DOCUMENT_WORDS = Object.freeze({
  signature: Object.freeze(['signature', 'sign here', 'autograph']),
  'drivers-license-front': Object.freeze(['license front', 'front of license', 'front of your license', 'id front', 'front of id', 'front of your id', 'driver', 'license', 'photo id', 'government id', 'identification']),
  'drivers-license-back': Object.freeze(['license back', 'back of license', 'back of your license', 'id back', 'back of id', 'back of your id']),
  passport: Object.freeze(['passport']),
  'ssn-card': Object.freeze(['social security card', 'ssn card', 'social security']),
  photo: Object.freeze(['headshot', 'passport photo', 'profile photo', 'portrait', 'selfie', 'photo of yourself', 'your photo']),
});

// Autocomplete tokens a profile answers, to its field labels and the value's shape. `work` qualifies contact and
// address tokens; address tokens answer from the profile only when no address record is chosen beside it.
export const PROFILE_TOKENS = Object.freeze({
  'given-name': Object.freeze({ fields: ['first name'] }),
  'additional-name': Object.freeze({ fields: ['middle name'] }),
  'family-name': Object.freeze({ fields: ['last name'] }),
  'honorific-suffix': Object.freeze({ fields: ['name suffix'] }),
  nickname: Object.freeze({ fields: ['preferred name'] }),
  name: Object.freeze({ fields: ['first name', 'middle name', 'last name'], format: 'full-name' }),
  bday: Object.freeze({ fields: ['date of birth'], format: 'bday' }),
  'bday-day': Object.freeze({ fields: ['date of birth'], format: 'bday-day' }),
  'bday-month': Object.freeze({ fields: ['date of birth'], format: 'bday-month' }),
  'bday-year': Object.freeze({ fields: ['date of birth'], format: 'bday-year' }),
  sex: Object.freeze({ fields: ['sex'] }),
  'organization-title': Object.freeze({ fields: ['job title'] }),
  organization: Object.freeze({ fields: ['employer'], address: true }),
  email: Object.freeze({ fields: ['email'], work: ['work email'], address: true }),
  tel: Object.freeze({ fields: ['mobile phone'], work: ['work phone'], address: true }),
  'tel-national': Object.freeze({ fields: ['mobile phone'], work: ['work phone'], address: true }),
  'street-address': Object.freeze({ fields: ['home address line 1', 'home address line 2'], work: ['work address line 1', 'work address line 2'], format: 'street-address', address: true }),
  'address-line1': Object.freeze({ fields: ['home address line 1'], work: ['work address line 1'], address: true }),
  'address-line2': Object.freeze({ fields: ['home address line 2'], work: ['work address line 2'], address: true }),
  'address-level2': Object.freeze({ fields: ['home city'], work: ['work city'], address: true }),
  'address-level1': Object.freeze({ fields: ['home state'], work: ['work state'], address: true }),
  'postal-code': Object.freeze({ fields: ['home postal code'], work: ['work postal code'], address: true }),
  country: Object.freeze({ fields: ['home country'], work: ['work country'], address: true }),
  'country-name': Object.freeze({ fields: ['home country'], work: ['work country'], address: true }),
});

// What the page inspector needs, as plain JSON: field words, document words, tokens. Built once.
export const PROFILE_PAGE_TABLE = Object.freeze({
  fields: Object.freeze(PROFILE_SECTIONS.flatMap(section => section.fields
    .filter(row => row.words.length).map(row => Object.freeze({ label: row.label, words: row.words })))),
  documents: Object.freeze(Object.entries(PROFILE_DOCUMENT_WORDS).map(([id, words]) => Object.freeze({ id, words }))),
  tokens: Object.freeze(Object.keys(PROFILE_TOKENS)),
});

// A saved date of birth as {year, month, day}: ISO YYYY-MM-DD (what the app stores) or M/D/YYYY.
export function profileDateParts(value) {
  const text = String(value ?? '').trim();
  let match = /^(\d{4})-(\d{1,2})-(\d{1,2})$/u.exec(text);
  let year, month, day;
  if (match) [year, month, day] = match.slice(1).map(Number);
  else if ((match = /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/u.exec(text))) [month, day, year] = match.slice(1).map(Number);
  else return null;
  const date = new Date(Date.UTC(year, month - 1, day));
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  return { year, month, day };
}

const pad2 = number => String(number).padStart(2, '0');
// One date-of-birth value in the shape the target takes: iso (a date box), mdy/dmy/ymd (one text box, by the
// page's own hint), or one part.
export function profileDateValue(value, shape) {
  const parts = profileDateParts(value);
  if (!parts) return null;
  const { year, month, day } = parts;
  switch (shape) {
    case 'iso': case 'ymd': return `${year}-${pad2(month)}-${pad2(day)}`;
    case 'mdy': return `${pad2(month)}/${pad2(day)}/${year}`;
    case 'dmy': return `${pad2(day)}/${pad2(month)}/${year}`;
    case 'day': return pad2(day);
    case 'month': return pad2(month);
    case 'year': return String(year);
    default: return null;
  }
}

const DOCUMENT_BY_ID = new Map(PROFILE_DOCUMENTS.map(doc => [doc.id, doc]));
const DOCUMENT_BY_STEM = new Map(PROFILE_DOCUMENTS.map(doc => [doc.stem, doc]));
export const PROFILE_DOCUMENT_IDS = Object.freeze(PROFILE_DOCUMENTS.map(doc => doc.id));
export const MAX_PROFILE_DOCUMENT_BYTES = 15 * 1024 * 1024;

// Standalone Documentation is deliberately NOT a profile upload slot or a
// personal-fill detail kind. Only the unlocked viewer creates or opens one.
export const DOCUMENTATION = Object.freeze({ type: 'document', title: 'Documentation', icon: 'file-image' });
export const DOCUMENT_KIND_FIELD = 'APC Document Kind';
export const DOCUMENT_KINDS = Object.freeze([
  Object.freeze({ id: 'licence', title: 'Driving licence' }),
  Object.freeze({ id: 'passport', title: 'Passport' }),
  Object.freeze({ id: 'signature', title: 'Handwritten signature' }),
  Object.freeze({ id: 'other', title: 'Other document' }),
]);
export const isDocumentType = type => String(type ?? '').trim().toLowerCase() === DOCUMENTATION.type;
export const documentKind = id => DOCUMENT_KINDS.find(row => row.id === id) ?? null;

// No paths, client filenames, active formats or inline-profile slot names.
// Identify the container here; the viewer also decodes the selected image.
export function documentImageName(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 24 || bytes.length > MAX_PROFILE_DOCUMENT_BYTES) return null;
  const at = (offset, signature) => signature.every((byte, i) => bytes[offset + i] === byte);
  if (at(0, [137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82]) && at(bytes.length - 8, [73, 69, 78, 68])) return 'document.png';
  if (at(0, [255, 216, 255]) && at(bytes.length - 2, [255, 217])) return 'document.jpg';
  if (at(0, [82, 73, 70, 70]) && at(8, [87, 69, 66, 80, 86, 80, 56])
      && new DataView(bytes.buffer, bytes.byteOffset).getUint32(4, true) === bytes.length - 8) return 'document.webp';
  return null;
}

const EXTENSION = Object.freeze({ 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/heic': 'heic',
  'application/pdf': 'pdf' });
const MIME = Object.freeze({ png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', heic: 'image/heic',
  pdf: 'application/pdf' });

export const profileField = label => BY_LABEL.get(String(label ?? '').trim().toLowerCase()) ?? null;
export const isProfileFieldLabel = label => BY_LABEL.has(String(label ?? '').trim().toLowerCase());
export const profileFieldTier = label => profileField(label)?.tier ?? 'secret';
export const profileDocument = id => DOCUMENT_BY_ID.get(id) ?? null;

// The file name a document slot stores under, from the type of what was given.
export function profileDocumentName(id, mimeType) {
  const doc = DOCUMENT_BY_ID.get(id);
  const ext = EXTENSION[String(mimeType ?? '').toLowerCase()];
  if (!doc || !ext) return null;
  return `${doc.stem}.${ext}`;
}

// Which slot an attachment fills, by its stem; null for an "Other document".
export function profileDocumentOf(name) {
  const base = String(name ?? '').trim().toLowerCase();
  const dot = base.lastIndexOf('.');
  const stem = dot > 0 ? base.slice(0, dot) : base;
  return DOCUMENT_BY_STEM.get(stem)?.id ?? null;
}

export function profileMimeOf(name) {
  const base = String(name ?? '').trim().toLowerCase();
  const dot = base.lastIndexOf('.');
  return dot > 0 ? MIME[base.slice(dot + 1)] ?? 'application/octet-stream' : 'application/octet-stream';
}

// The name a person reads for a profile: its title, else the given names it holds, else "New profile".
// `has(label)` answers whether a field holds a value; `value(label)` is used only when the caller may read it.
export function profileDisplayName(title, value = () => '') {
  const own = String(title ?? '').trim();
  if (own) return own;
  const parts = ['first name', 'last name'].map(label => String(value(label) ?? '').trim()).filter(Boolean);
  return parts.length ? parts.join(' ') : 'New profile';
}

// Initials for the list's avatar, from the display name.
export function profileInitials(name) {
  const words = String(name ?? '').trim().split(/\s+/u).filter(Boolean);
  if (!words.length) return '?';
  const letters = (words.length > 1 ? [words[0], words[words.length - 1]] : [words[0]]).map(word => [...word][0].toUpperCase());
  return letters.join('');
}

// The rows one section shows: every `always` row, then the rows that hold a value; the rest are offered by "Add".
export function profileSectionRows(sectionId, has = () => false) {
  const section = PROFILE_SECTIONS.find(item => item.id === sectionId);
  if (!section) return { shown: [], addable: [] };
  const shown = section.fields.filter(row => row.always || has(row.label));
  return { shown, addable: section.fields.filter(row => !shown.includes(row)) };
}

// Map one page field (its autocomplete token and the words a person reads beside it) to a profile field label.
// Autocomplete wins; words decide only when no token does. Returns null when nothing in the profile fits.
export function profileFieldForPageField({ autocomplete = '', words = '' } = {}) {
  const token = String(autocomplete ?? '').trim().toLowerCase().replace(/^section-\S+\s+/u, '').replace(/\s+webauthn$/u, '');
  if (token) {
    for (const row of PROFILE_FIELDS) if (row.autocomplete.includes(token)) return row.label;
    const bare = token.split(/\s+/u).pop();
    if (bare !== token && !/^(?:shipping|billing)$/u.test(token.split(/\s+/u)[0])) {
      for (const row of PROFILE_FIELDS) if (row.autocomplete.includes(bare)) return row.label;
    }
  }
  const text = String(words ?? '').toLowerCase().replace(/\s+/gu, ' ').trim();
  if (!text) return null;
  let best = null, bestLength = 0;
  for (const row of PROFILE_FIELDS) for (const word of row.words) {
    if (word.length > bestLength && text.includes(word)) { best = row.label; bestLength = word.length; }
  }
  return best;
}

// PROFILES35 fix round 4 (core's redesign): a profile's removals and re-adds are an event log in the file. The
// profile entry carries a closed protected marker (`APC Purged`): {v: 2, e: [{k, s, at}]}, one row per document key,
//   k  = sha256(name) + ':' + the KDBX binary hash: fixed size, so a name's length never matters;
//   s  = 'removed' | 'restored';
//   at = the entry's modification time at the event (ms), strictly after every earlier event of that entry.
// The state of a key is its latest event across the entry and every history copy (a tie: removed wins). Every save we
// own applies it after any merge: a removed key leaves every copy. A key is pruned when no copy holds its bytes and
// either its last event is a re-add, or its removal is older than PROFILE_REMOVAL_KEEP_MS (a stale writer older than
// that is a residual). Plain JSON in and out.
export const PROFILE_PURGED_FIELD = 'APC Purged';
export const PROFILE_REMOVAL_KEEP_MS = 400 * 24 * 3600 * 1000;
export const MAX_PROFILE_EVENTS = 4096;

// SHA-256 of a string's UTF-8 bytes, hex. Pure, synchronous, the same on the engine and the app.
const K256 = Uint32Array.from([0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb,
  0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f,
  0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
export function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text ?? ''));
  const length = bytes.length, padded = new Uint8Array(((length + 9 + 63) >> 6) << 6);
  padded.set(bytes); padded[length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(length / 0x20000000)); view.setUint32(padded.length - 4, (length * 8) >>> 0);
  const h = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, k] = h;
    for (let i = 0; i < 64; i += 1) {
      const t1 = (k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
  }
  return [...h].map(word => word.toString(16).padStart(8, '0')).join('');
}

export const profileDocumentKey = (name, hash) => `${sha256Hex(name)}:${typeof hash === 'string' && hash ? hash : '-'}`;
const STATES = new Set(['removed', 'restored']);
const validEvent = row => row && typeof row === 'object' && typeof row.k === 'string' && /^[0-9a-f]{64}:[^\s]{1,128}$/u.test(row.k)
  && STATES.has(row.s) && Number.isSafeInteger(row.at) && row.at >= 0;
export function parseProfileMarker(text) {
  let value;
  try { value = JSON.parse(String(text ?? '')); } catch { return []; }
  if (!(value && value.v === 2 && Array.isArray(value.e))) return [];
  // Fix round 6 (delta 6 P3): parsing bounds an abusive field at twice the cap and drops nothing a save needs; the cap
  // itself is pruneProfileEvents', which keeps every held key before the newest.
  return value.e.filter(validEvent).map(row => ({ k: row.k, s: row.s, at: row.at })).sort((a, b) => a.at - b.at).slice(-2 * MAX_PROFILE_EVENTS);
}
// The latest event per key across any number of lists (a tie at the same `at`: removed wins).
export function latestProfileEvents(...lists) {
  const byKey = new Map();
  for (const list of lists) for (const row of list ?? []) {
    if (!validEvent(row)) continue;
    const seen = byKey.get(row.k);
    if (!seen || row.at > seen.at || (row.at === seen.at && row.s === 'removed')) byKey.set(row.k, { k: row.k, s: row.s, at: row.at });
  }
  return [...byKey.values()].sort((a, b) => a.at - b.at || (a.k < b.k ? -1 : 1));
}
export const removedProfileKeys = events => new Set(events.filter(row => row.s === 'removed').map(row => row.k));
// The `at` of a new event: the entry's own time, strictly after every event the entry already carries.
// PROFILES35 fix round 6: KDBX keeps entry times in whole seconds, and kdbxweb's merge keeps one side on an equal time.
// An event is therefore stamped in a whole second strictly after the entry's previous version and every event the entry
// carries, and the entry takes that same time in the same step: the remover's copy is strictly newer than any copy that
// lacks the event, whatever the save order and whether or not the clocks moved.
const SECOND_MS = 1000;
const wholeSecondAfter = ms => (Math.floor(ms / SECOND_MS) + 1) * SECOND_MS;
export function nextProfileEventAt(events, previousAt, now) {
  const previous = Number(previousAt);
  const clock = Number(now);
  return Math.max(
    Number.isFinite(clock) ? Math.ceil(clock / SECOND_MS) * SECOND_MS : 0,
    Number.isFinite(previous) && previous > 0 ? wholeSecondAfter(previous) : 0,
    ...events.map(row => wholeSecondAfter(row.at)),
  );
}
// Fix round 6 (delta 6 P3): one place decides a profile, as the vault's descriptor reads a type: trimmed, lower case.
export const isProfileType = value => String(value ?? '').trim().toLowerCase() === 'profile';
// The time an entry must carry at least: its newest event. A later edit that set the entry's time from a clock behind
// that event is lifted back before any merge or write.
export const profileEntryFloor = events => events.reduce((most, row) => Math.max(most, row.at), 0);
export function pruneProfileEvents(events, heldKeys, now) {
  const kept = events.filter(row => heldKeys.has(row.k) || (row.s === 'removed' && now - row.at < PROFILE_REMOVAL_KEEP_MS));
  if (kept.length <= MAX_PROFILE_EVENTS) return kept;
  // Over the cap, only keys no copy holds are evicted, oldest first; a held key's event is never evicted.
  const spare = kept.filter(row => !heldKeys.has(row.k)).sort((a, b) => a.at - b.at);
  const drop = new Set(spare.slice(0, kept.length - MAX_PROFILE_EVENTS).map(row => row.k));
  return kept.filter(row => !drop.has(row.k));
}
export const profileMarkerText = events => JSON.stringify({ v: 2, e: latestProfileEvents(events) });

// An Other document's name that does not replace another: "scan.pdf", then "scan (2).pdf". A slot's stem is never chosen.
export function profileOtherDocumentName(name, existing = []) {
  const taken = new Set([...existing].map(item => String(item).toLowerCase()));
  const base = String(name ?? '').trim() || 'document';
  const dot = base.lastIndexOf('.');
  const stem = dot > 0 ? base.slice(0, dot) : base, ext = dot > 0 ? base.slice(dot) : '';
  for (let index = 1; index < 1000; index += 1) {
    const candidate = index === 1 ? base : `${stem} (${index})${ext}`;
    if (!taken.has(candidate.toLowerCase()) && !profileDocumentOf(candidate)) return candidate;
  }
  return `${stem} (${Date.now()})${ext}`;
}

// The owner's Profiles page (12 Nov 2026): one item per detail, grouped by kind and by folders the person names, in place
// of one large record per person. Each item is one vault entry: `APC Type` = its kind's type, Title = the item's name
// ("Google email", "Work phone"), its value in the kind's fields (protected, as every personal value). Its folder is a
// KDBX group under `Profiles/<kind folder>/` (`Profiles/Emails/Work`); an item elsewhere still counts in its kind.
// An address is the broker's existing personal address (its fields are PERSONAL_ENTRY_SCHEMAS.address's). The person
// record above (`APC Type` = profile) stays as it was, listed under All profiles, pending the owner's decision.
export const DETAIL_KINDS = Object.freeze([
  Object.freeze({ type: 'email', title: 'Emails', one: 'Email', folder: 'Emails', icon: 'envelope',
    fields: Object.freeze(['email']), titles: Object.freeze({ email: 'Email' }) }),
  Object.freeze({ type: 'phone', title: 'Phone numbers', one: 'Phone number', folder: 'Phone numbers', icon: 'mobile',
    fields: Object.freeze(['phone']), titles: Object.freeze({ phone: 'Phone number' }) }),
  Object.freeze({ type: 'address', title: 'Addresses', one: 'Address', folder: 'Addresses', icon: 'map-pin',
    fields: Object.freeze(['full name', 'company', 'address line 1', 'address line 2', 'city', 'state', 'postal code', 'country', 'phone', 'email']),
    titles: Object.freeze({ 'full name': 'Full name', company: 'Company', 'address line 1': 'Address line 1', 'address line 2': 'Address line 2',
      city: 'City', state: 'State', 'postal code': 'Postal code', country: 'Country', phone: 'Phone', email: 'Email' }) }),
]);
export const DETAIL_TYPES = Object.freeze(DETAIL_KINDS.map(kind => kind.type));
const DETAIL_BY_TYPE = new Map(DETAIL_KINDS.map(kind => [kind.type, kind]));
export const detailKind = type => DETAIL_BY_TYPE.get(String(type ?? '').trim().toLowerCase()) ?? null;
export const isDetailType = type => detailKind(type) !== null;
// The folder path a new item of a kind goes to: the kind's own folder, or a person-named folder inside it.
export function detailFolderPath(type, folder = '') {
  const kind = detailKind(type);
  if (!kind) return null;
  const name = String(folder ?? '').trim();
  return name ? `${PROFILE_FOLDER}/${kind.folder}/${name}` : `${PROFILE_FOLDER}/${kind.folder}`;
}
// The line under an item's name in a list: the email or number itself; an address's street and city.
export function detailSummary(type, value = () => '') {
  const read = label => String(value(label) ?? '').trim();
  const kind = detailKind(type);
  if (!kind) return '';
  if (kind.type !== 'address') return read(kind.fields[0]);
  return [read('address line 1'), read('city'), read('state'), read('country')].filter(Boolean).join(', ');
}
export const PROFILES_EMPTY_TEXT = 'Choose an email, phone number or address to view its details. Profiles are private to you.';
