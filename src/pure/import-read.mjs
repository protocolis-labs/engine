// Reading a file of logins that another program exported: bytes in, a list of items and a list of what could not be
// read out. Nothing here opens a file, a vault or a connection.
//
// The layouts are taken from each program's own description of its file:
//   Chrome (and with it Edge and Brave)  name,url,username,password[,note]
//   Firefox                              url,username,password,httpRealm,formActionOrigin,guid,time…
//   Safari and Apple's Passwords         Title,URL,Username,Password,Notes,OTPAuth
//   Bitwarden, lines                     …,type,name,notes,fields,…,login_uri,login_username,login_password,login_totp
//   Bitwarden, items                     { encrypted: false, folders | collections, items }
//   1Password                            Title, Url, Username, Password, OTPAuth, Favorite, Archived, Tags, Notes
//   LastPass                             url,username,password[,totp],extra,name,grouping,fav
// A file of lines is told by the names in its first line, whatever their order and letter case. A first line that is
// none of these is given back as columns for a person to say what each one is.
//
// A file is read as something anyone may have written. So every value is bounded before anything looks into it, a
// login takes only so many fields, addresses and marks, and nothing here takes longer than the file is long.
//
// What a file holds and a vault does not keep is left behind on purpose, and stays behind without a count: another
// program's ids, times and marks (a favourite, a prompt for the main password, how an address is to be matched), and a
// field that only points at another. What a person would miss is counted instead: a passkey and earlier passwords
// (`left`), a line that cannot be read or is of a kind the vault has no place for (`unread`).

// The one address the vault keeps for a login: https, or http on this machine only.
const SITE = /^(?:https:\/\/[a-z0-9.-]+|http:\/\/(?:127\.0\.0\.1|localhost))(?::[0-9]+)?$/u;
export const IMPORT_VALUE_LIMIT = 8_192;
export const IMPORT_TITLE_LIMIT = 128;
// How many lines, or items, one file may hold.
export const IMPORT_LINE_LIMIT = 10_000;
// One value of a line before it is parted (a column of fields, of addresses); one address; how many columns a file
// has; and how many fields, addresses or marks one login brings.
const CELL_LIMIT = 65_536;
const ADDRESS_LIMIT = 2_048;
const COLUMN_LIMIT = 64;
const PARTS_LIMIT = 64;
const TAG_LIMIT = 16;
const MASK = '••••••';
const ROLES = ['title', 'site', 'user', 'password', 'notes', 'otp', 'field', 'skip'];

// ---------------------------------------------------------------------------------------------------------------------
// Bytes to text
// ---------------------------------------------------------------------------------------------------------------------
const starts = (bytes, ...head) => bytes.length >= head.length && head.every((byte, at) => bytes[at] === byte);

/** The text of an export file, or why it is not one: { text } or { refused }. */
export function importText(bytes) {
  if (!(bytes instanceof Uint8Array)) return { refused: 'import_not_recognised' };
  // A KeePass vault (either generation) chosen by mistake.
  if (starts(bytes, 0x03, 0xd9, 0xa2, 0x9a) && (bytes[4] === 0x67 || bytes[4] === 0x65) && starts(bytes.subarray(5), 0xfb, 0x4b, 0xb5))
    return { refused: 'import_is_kdbx' };
  // An archive: the file of logins is inside it.
  if (starts(bytes, 0x50, 0x4b, 0x03, 0x04) || starts(bytes, 0x50, 0x4b, 0x05, 0x06)) return { refused: 'import_is_archive' };
  let encoding = 'utf-8';
  if (starts(bytes, 0xff, 0xfe)) encoding = 'utf-16le';
  else if (starts(bytes, 0xfe, 0xff)) encoding = 'utf-16be';
  else {
    // No mark: UTF-16 shows as a zero in every other place of text that is mostly Latin letters.
    const look = Math.min(bytes.length, 256) & ~1;
    let even = 0, odd = 0;
    for (let at = 0; at < look; at += 2) { if (bytes[at] === 0) even += 1; if (bytes[at + 1] === 0) odd += 1; }
    if (look >= 8 && odd > look / 4 && even === 0) encoding = 'utf-16le';
    else if (look >= 8 && even > look / 4 && odd === 0) encoding = 'utf-16be';
  }
  // Bytes no text holds: this is not a file of text at all (a picture, a program).
  const unprintable = code => code <= 0x08 || (code >= 0x0e && code <= 0x1a);
  if (encoding === 'utf-8' && bytes.subarray(0, 4_096).some(unprintable)) return { refused: 'import_not_recognised' };
  // The decoder takes a leading mark off. Text of another kind is refused: read anyway, every letter outside the
  // plainest ones would come out as another, in passwords too, and nobody would be told.
  let text;
  try { text = new TextDecoder(encoding, { fatal: true }).decode(bytes); } catch { return { refused: 'import_not_text' }; }
  for (let at = 0; at < Math.min(text.length, 4_096); at += 1) if (unprintable(text.charCodeAt(at))) return { refused: 'import_not_recognised' };
  return { text };
}

// ---------------------------------------------------------------------------------------------------------------------
// Lines
// ---------------------------------------------------------------------------------------------------------------------
/**
 * A file of lines as its records: [{ line, cells, broken }]. `line` is where the record begins, from 1. A value in
 * quotes may hold the separator, a doubled quote and line breaks. A quote that never closes makes its record `broken`,
 * and costs only the lines up to the one it opened on: reading goes on from the next line.
 */
export function readLines(text, separator = ',') {
  const records = [];
  let cells = [], cell = '', quoted = false, wasQuoted = false, line = 1, began = 1, any = false;
  let openedAt = 0, openedLine = 1, again = 0;
  const endCell = () => { cells.push(cell); cell = ''; wasQuoted = false; };
  const endRecord = () => {
    endCell();
    if (any) records.push({ line: began, cells });
    cells = []; any = false;
  };
  for (let at = 0; at <= text.length; at += 1) {
    if (at === text.length) {
      if (!quoted) break;
      // The end of the file inside a quote. What the quote opened is lost; the lines after its own are read again.
      records.push({ line: began, cells: [...cells, cell], broken: true });
      let next = openedAt;
      while (next < text.length && text[next] !== '\n' && text[next] !== '\r') next += 1;
      again += 1;
      if (next >= text.length || again > 32) { cells = []; cell = ''; any = false; quoted = false; break; }
      at = text[next] === '\r' && text[next + 1] === '\n' ? next + 1 : next;
      cells = []; cell = ''; any = false; quoted = false; wasQuoted = false;
      line = openedLine + 1; began = line;
      continue;
    }
    const char = text[at];
    if (quoted) {
      if (char === '"') {
        if (text[at + 1] === '"') { cell += '"'; at += 1; }
        else quoted = false;
      } else {
        if (char === '\n' || (char === '\r' && text[at + 1] !== '\n')) line += 1;
        cell += char;
      }
      continue;
    }
    if (char === '"' && cell === '' && !wasQuoted) { quoted = true; wasQuoted = true; any = true; openedAt = at; openedLine = line; continue; }
    if (char === separator) { any = true; endCell(); continue; }
    if (char === '\n' || char === '\r') {
      if (char === '\r' && text[at + 1] === '\n') at += 1;
      endRecord();
      line += 1; began = line;
      continue;
    }
    cell += char; any = true;
  }
  if (any || cell !== '') endRecord();
  return records;
}

// The separator of a first line: the one of comma, semicolon and tab that parts it most, outside quotes.
function separatorOf(text) {
  const counts = { ',': 0, ';': 0, '\t': 0 };
  let quoted = false;
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at];
    if (char === '"') quoted = !quoted;
    else if (!quoted && (char === '\n' || char === '\r')) break;
    else if (!quoted && Object.hasOwn(counts, char)) counts[char] += 1;
  }
  const [most, times] = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
  return times === 0 ? ',' : most;
}

// ---------------------------------------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------------------------------------
// An address without a scheme is one only where it plainly reads as one: a name that ends in a word of letters, four
// numbers, or this machine; then a port, a path or nothing. Never one word, a number with a point, or initials.
const BARE = /^(?:(?:[\p{L}\p{N}-]+\.)+(?:\p{L}{2,}|xn--[a-z0-9-]+)\.?|(?:\d{1,3}\.){3}\d{1,3}|localhost)(?::\d+)?(?:[/?#]|$)/iu;

/** The site the vault keeps for an address as a person or a program wrote it, or null where it cannot become one. */
export function siteOf(address) {
  const text = `${address ?? ''}`.trim();
  // A backslash reads as a slash to a browser and as itself to whoever wrote it: not an address to guess at.
  if (text === '' || text.length > ADDRESS_LIMIT || text.includes('\\')) return null;
  let candidate = text;
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//iu.exec(text);
  if (scheme) {
    if (!['http', 'https'].includes(scheme[1].toLowerCase())) return null;
  } else {
    if (!BARE.test(text)) return null;
    candidate = `https://${text}`;
  }
  let url;
  try { url = new URL(candidate); } catch { return null; }
  // A name with a point at its end is the same name.
  const name = url.hostname.endsWith('.') ? url.hostname.slice(0, -1) : url.hostname;
  if (name === '' || name.length > 253) return null;
  const here = name === 'localhost' || name === '127.0.0.1';
  const site = `${url.protocol === 'http:' && here ? 'http' : 'https'}://${name}${url.port ? `:${url.port}` : ''}`;
  return SITE.test(site) ? site : null;
}

// Whether an address as written says more than its site does: another scheme, a path, a user name, anything after.
function saysMore(address, site) {
  const text = address.trim().toLowerCase().replace(/^https:\/\//u, '');
  const plain = text.endsWith('/') ? text.slice(0, -1) : text;
  return plain !== site.replace(/^https:\/\//u, '');
}

const withoutEnd = (text, char) => { let end = text.length; while (end > 0 && text[end - 1] === char) end -= 1; return text.slice(0, end); };
const seedText = text => withoutEnd(text.replace(/[\s-]/gu, '').toUpperCase(), '=');

// An address of a code seed in the one form the app makes codes from, or null where the app could make none.
function seedAddress(text) {
  const match = /^otpauth:\/\/([a-z]+)(?:\/([^?#]*))?\?([^#]*)$/iu.exec(text);
  if (!match) return null;
  const type = match[1].toLowerCase();
  if (type !== 'totp' && type !== 'hotp') return null;
  const said = new Map();
  for (const part of match[3].split('&')) {
    const at = part.indexOf('=');
    if (at < 1) continue;
    try { said.set(part.slice(0, at).toLowerCase(), decodeURIComponent(part.slice(at + 1))); } catch { return null; }
  }
  const secret = seedText(said.get('secret') ?? '');
  if (!/^[A-Z2-7]+$/u.test(secret)) return null;
  const algorithm = said.has('algorithm') ? said.get('algorithm').toUpperCase() : null;
  if (algorithm !== null && !['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) return null;
  const whole = name => (said.has(name) ? (/^\d{1,9}$/u.test(said.get(name)) ? Number(said.get(name)) : NaN) : null);
  const digits = whole('digits'), period = whole('period'), counter = whole('counter');
  if ((digits !== null && ![6, 7, 8].includes(digits)) || (period !== null && !(period >= 1)) || Number.isNaN(counter)
    || (type === 'hotp' && counter === null)) return null;
  let label = match[2] ?? '';
  try { if (decodeURIComponent(label).trim() === '') label = 'default'; } catch { label = 'default'; }
  return `otpauth://${type}/${label}?secret=${secret}${said.has('issuer') ? `&issuer=${encodeURIComponent(said.get('issuer'))}` : ''}`
    + `${algorithm ? `&algorithm=${algorithm}` : ''}${digits ? `&digits=${digits}` : ''}${period ? `&period=${period}` : ''}`
    + `${type === 'hotp' ? `&counter=${counter}` : ''}`;
}

/**
 * A one-time-code seed as a program exported it: { otp } is an address the app makes codes from (a bare seed and
 * Steam's own form are put into one; an address is put into the one form the app reads), { raw } is anything the app
 * could make no code from, kept as it is and not as a code. null where there is none.
 */
export function seedOf(value) {
  const text = `${value ?? ''}`.trim();
  if (text === '') return null;
  if (text.length > ADDRESS_LIMIT) return { raw: text };
  if (/^otpauth:\/\//iu.test(text)) { const otp = seedAddress(text); return otp ? { otp } : { raw: text }; }
  const steam = /^steam:\/\/([A-Za-z2-7]+)$/u.exec(text);
  if (steam) return { otp: `otpauth://totp/Steam?secret=${steam[1].toUpperCase()}&issuer=Steam` };
  const bare = seedText(text);
  if (/^[A-Z2-7]{8,}$/u.test(bare)) return { otp: `otpauth://totp/default?secret=${bare}` };
  return { raw: text };
}

// A field's name as the vault takes one: Latin letters, digits, space, dash, dot and underscore, up to 64. Accents
// are taken off their letters; anything else becomes a space. A name that is the vault's own, or one of a login's own
// values, is not given to a field from a file. `taken` counts the names a login has, so none comes twice. Gives the
// name, and whether more than accents and spacing was lost on the way.
const OWN_NAMES = /^(?:title|username|user name|password|url|notes|tags|otp|totp seed|totp settings)$/iu;
const KEPT_BACK = /^(?:apc(?:[ ._]|$)|kp2a_|kpex_)/iu;
function fieldName(name, taken) {
  const written = `${name ?? ''}`.slice(0, 512).normalize('NFKD').replace(/\p{M}+/gu, '').replace(/\s+/gu, ' ').trim();
  let label = written.replace(/[^\w .-]+/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, 56).trim();
  const lost = label !== written;
  if (!/[\w.-]/u.test(label)) label = 'Field';
  if (OWN_NAMES.test(label) || KEPT_BACK.test(label)) label = `Imported ${label}`.slice(0, 56).trim();
  const key = label.toLowerCase();
  const count = (taken.get(key) ?? 0) + 1;
  taken.set(key, count);
  if (count === 1) return { label, lost };
  // A name numbered here may be one the file has too ("PIN 2" beside two called "PIN"): counted as well.
  let unique = `${label} ${count}`;
  for (let n = count + 1; taken.has(unique.toLowerCase()); n += 1) unique = `${label} ${n}`;
  taken.set(unique.toLowerCase(), 1);
  return { label: unique, lost };
}

// A tag as the vault keeps one: no spaces, none of the marks that part tags, up to 64. Never one of the two by which
// the engine knows a login an agent made and a password it may replace: those are the engine's to give.
function tagOf(name) {
  const text = `${name ?? ''}`.slice(0, 256).trim().replace(/[\s;,:\u0000-\u001f]+/gu, '-');
  let from = 0;
  while (text[from] === '-') from += 1;
  const tag = withoutEnd(text.slice(from), '-').slice(0, 64);
  return tag === '' || /^agent-(?:managed|generated)$/iu.test(tag) ? null : tag;
}

// Several addresses in one value, parted by commas. An address may hold a comma of its own, after its name, so a
// part begins a new address only where it has a scheme, or reads as a bare name and what stands before it is a bare
// name or a scheme and a name too: nothing a comma could belong to.
function addressesOf(value) {
  const bareName = part => part.length <= ADDRESS_LIMIT && /^[^\s/?#@,]+$/u.test(part) && BARE.test(part);
  const nameOnly = part => bareName(part) || (part.length <= ADDRESS_LIMIT && /^[a-z][a-z0-9+.-]*:\/\/[^\s/?#,]*$/iu.test(part));
  const out = [];
  for (const each of `${value ?? ''}`.split(',')) {
    const part = each.trim();
    const begins = out.length === 0 || /^[a-z][a-z0-9+.-]*:\/\//iu.test(part) || (bareName(part) && nameOnly(out[out.length - 1].trim()));
    if (begins) out.push(each); else out[out.length - 1] += `,${each}`;
  }
  return out.map(part => part.trim()).filter(Boolean);
}

const text = value => (typeof value === 'string' ? value : typeof value === 'number' || typeof value === 'boolean' ? `${value}` : '');
// What a login or card kept of names the vault could not take as they were, at the end of its notes.
function withNames(notes, kept) {
  return kept.length ? `${notes}${notes ? '\n\n' : ''}As the file had them:\n${kept.join('\n')}` : notes;
}

/**
 * One login from what a file said of it. Gives { item } or { unread: why }.
 * raw: { title, addresses: [text | { text, asWritten }], user, password, notes, otp, fields: [{ name, value }],
 *        tags: [name], archived, passkeys, earlier }
 */
function loginOf(line, raw) {
  const user = text(raw.user).trim();
  const password = text(raw.password);
  const said = text(raw.notes);
  const code = text(raw.otp);
  const named = text(raw.title);
  const given = (raw.fields ?? []).filter(field => text(field.value) !== '');
  const addresses = (raw.addresses ?? []).map(each => (typeof each === 'object' && each !== null ? { text: text(each.text).trim(), asWritten: true } : { text: text(each).trim() }))
    // (LastPass writes "http://" where a login has no address.)
    .filter(each => each.text !== '' && !/^[a-z][a-z0-9+.-]*:\/\/$/iu.test(each.text));
  // Bounds first: nothing below looks into a value longer than the vault would take, or into more of them.
  if ([user, password, said, code, named, ...given.map(field => text(field.value)), ...addresses.map(each => each.text)].some(value => value.length > IMPORT_VALUE_LIMIT)
    || given.length > PARTS_LIMIT || addresses.length > PARTS_LIMIT) return { unread: 'too_long' };
  let notes = said.replace(/\r\n?/gu, '\n').trim();
  const seed = seedOf(code);
  const taken = new Map();
  const fields = [], kept = [];
  for (const { name, value } of given) {
    const { label, lost } = fieldName(name, taken);
    fields.push({ label, value: text(value) });
    if (lost) kept.push(`${label}: ${text(name).replace(/\s+/gu, ' ').trim().slice(0, 512)}`);
  }
  if (user === '' && password === '' && notes === '' && seed === null && fields.length === 0) return { unread: 'empty' };
  // The first address that can be a site is the login's site; the others are kept beside it. An address that says
  // more than its site does (a path, a user name, http) is also kept as it was written.
  const sites = [], written = [];
  for (const address of addresses) {
    const site = address.asWritten ? null : siteOf(address.text);
    if (site !== null && !sites.includes(site)) sites.push(site);
    if (site === null || saysMore(address.text, site)) written.push(address.text);
  }
  const site = sites.shift() ?? null;
  for (const address of written) fields.push({ label: fieldName('Address as written', taken).label, value: address, address: true });
  if (seed?.raw) fields.push({ label: fieldName('One-time code as written', taken).label, value: seed.raw });
  // A login the file gave no name is named by its site, or by the scheme and name of an address that hides nothing
  // (no user name in it); else by its user name.
  let title = named.replace(/\s+/gu, ' ').trim();
  if (title === '') title = site ? site.replace(/^https?:\/\/(?:www\.)?/u, '') : /^[a-z][a-z0-9+.-]*:\/\/[^\s/?#@]+/iu.exec(written.find(address => !address.includes('@')) ?? '')?.[0] ?? user;
  if (title === '') title = 'Login';
  if (title.length > IMPORT_TITLE_LIMIT) { kept.unshift(`Name: ${title.slice(0, 512)}`); title = title.slice(0, IMPORT_TITLE_LIMIT).trim(); }
  notes = withNames(notes, kept);
  const tags = [...new Set([...(raw.tags ?? []).slice(0, PARTS_LIMIT).map(tagOf), raw.archived ? 'archived' : null].filter(Boolean))].slice(0, TAG_LIMIT);
  if (notes.length > IMPORT_VALUE_LIMIT || fields.length > PARTS_LIMIT) return { unread: 'too_long' };
  return { item: { line, kind: 'login', title, site, sites, user, password, notes, otp: seed?.otp ?? '', fields, tags,
    passkeys: raw.passkeys ?? 0, earlier: raw.earlier ?? 0 } };
}

// ---------------------------------------------------------------------------------------------------------------------
// The known layouts of a file of lines
// ---------------------------------------------------------------------------------------------------------------------
// need: names that must all be there. roles: what a named column is. drop: columns that hold nothing a vault keeps
// (ids, times, marks of the other program). only: where true, a column that is none of these makes it another layout.
// Elsewhere such a column is kept as a field under its own name.
const LAYOUTS = Object.freeze([
  { source: 'firefox', need: ['url', 'username', 'password', 'httprealm', 'formactionorigin'],
    roles: { url: 'site', username: 'user', password: 'password' },
    drop: ['httprealm', 'formactionorigin', 'guid', 'timecreated', 'timelastused', 'timepasswordchanged'] },
  { source: 'bitwarden', need: ['type', 'name', 'login_uri', 'login_username', 'login_password'],
    roles: { name: 'title', login_uri: 'sites', login_username: 'user', login_password: 'password', login_totp: 'otp', notes: 'notes',
      fields: 'fields', folder: 'tag', collections: 'tags', type: 'type', archiveddate: 'archived' },
    drop: ['favorite', 'reprompt'] },
  { source: 'lastpass', need: ['url', 'username', 'password', 'extra', 'name'],
    roles: { url: 'site', username: 'user', password: 'password', totp: 'otp', extra: 'notes', name: 'title', grouping: 'tag' },
    drop: ['fav', 'id', 'last_touch', 'last_modified_gmt', 'attachpresent', 'fullname', 'group'] },
  { source: '1password', need: ['title', 'username', 'password'], some: ['favorite', 'archived', 'tags'], site: ['url', 'website', 'websites'],
    roles: { title: 'title', url: 'site', website: 'site', websites: 'sites', username: 'user', password: 'password', otpauth: 'otp',
      'one-time password': 'otp', notes: 'notes', tags: 'tags', archived: 'archived' },
    drop: ['favorite'] },
  { source: 'safari', need: ['title', 'url', 'username', 'password'], only: true,
    roles: { title: 'title', url: 'site', username: 'user', password: 'password', notes: 'notes', otpauth: 'otp' }, drop: [] },
  { source: 'chromium', need: ['name', 'url', 'username', 'password'], only: true,
    roles: { name: 'title', url: 'site', username: 'user', password: 'password', note: 'notes' }, drop: [] },
]);

function layoutOf(names) {
  const lower = names.map(name => name.trim().toLowerCase());
  if (new Set(lower).size !== lower.length) return null;
  for (const layout of LAYOUTS) {
    if (!layout.need.every(name => lower.includes(name))) continue;
    if (layout.some && !layout.some.some(name => lower.includes(name))) continue;
    if (layout.site && !layout.site.some(name => lower.includes(name))) continue;
    if (layout.only && lower.some(name => !Object.hasOwn(layout.roles, name))) continue;
    return { layout, lower };
  }
  return null;
}

// What the name of an unknown column says it is, in the words programs use for it.
const GUESS = Object.freeze([
  ['password', /^(?:password|pass|passwd|pwd|login_password|passwort|kennwort|mot de passe|contraseña|senha|wachtwoord|lösenord|hasło|şifre|parola|пароль|パスワード|密码|密碼|비밀번호)$/iu],
  ['user', /^(?:user ?name|user|login|login_username|login name|e-?mail|email address|account|benutzer(?:name)?|utilisateur|nom d'utilisateur|identifiant|usuario|nome utente|gebruikersnaam|användarnamn|логин|ユーザー名|用户名|使用者名稱|사용자 이름)$/iu],
  ['site', /^(?:url|uri|web ?site|site|address|web address|login_uri|link|webseite|adresse|sitio|sito|website url|login url|网址|網址)$/iu],
  ['title', /^(?:title|name|entry|account name|item name|label|titel|naam|nom|nombre|nome|название|タイトル|名前|标题|名称)$/iu],
  ['notes', /^(?:notes?|comments?|extra|remarks?|description|bemerkung(?:en)?|notiz(?:en)?|commentaire|notas?|メモ|备注)$/iu],
  ['otp', /^(?:otp|totp|otpauth|one-time password|one-time code|2fa|two-factor|authenticator|login_totp|totp secret)$/iu],
]);
const SHOWN = new Set(['title', 'user']);
const isMail = value => value.length <= 254 && /^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/u.test(value);

// The columns of a file whose first line is not a known one, for a person to say what each is. Nothing of a login is
// shown but a site, and a name or a user name where the column is one: never a value because of what it looks like.
function columnsOf(records) {
  const first = records[0].cells.map(cell => cell.trim());
  const words = first.map(cell => (cell.length <= 64 ? GUESS.find(([, said]) => said.test(cell))?.[0] ?? null : null));
  // A line of names is one where two columns at least are called what programs call them. Anything else is read as
  // a login: a line of names in words not known here then comes in as one, which shows; a login taken for names
  // would be lost, and its password shown as the name of a column.
  const header = words.filter(Boolean).length >= 2;
  const width = header ? first.length : Math.max(...records.slice(0, 50).map(record => record.cells.length));
  if (width > COLUMN_LIMIT) return null;
  const names = Array.from({ length: width }, (_, at) => (header && first[at] ? first[at].slice(0, 64) : `Column ${at + 1}`));
  const body = records.slice(header ? 1 : 0).filter(record => !record.broken);
  const guess = names.map((_, at) => (header ? words[at] : null));
  // Without telling names, the values say the two that can be told: every one of them an address, or an e-mail address.
  const valuesOf = at => body.slice(0, 20).map(record => (record.cells[at] ?? '').trim()).filter(Boolean);
  for (let at = 0; at < width; at += 1) {
    if (guess[at] !== null) continue;
    const values = valuesOf(at);
    if (values.length === 0) continue;
    if (!guess.includes('site') && values.every(value => siteOf(value) !== null)) guess[at] = 'site';
    else if (!guess.includes('user') && values.every(isMail)) guess[at] = 'user';
  }
  // One column for each kind: a second guess of the same kind is no guess.
  const seen = new Set();
  for (let at = 0; at < width; at += 1) { if (seen.has(guess[at])) guess[at] = null; else if (guess[at] !== null) seen.add(guess[at]); }
  const samples = body.slice(0, 3).map(record => names.map((_, at) => {
    const value = (record.cells[at] ?? '').trim();
    if (value === '') return '';
    if (guess[at] === 'site') return siteOf(value) ?? MASK;
    return SHOWN.has(guess[at]) ? value.slice(0, 80) : MASK;
  }));
  return { header, names, guess, samples };
}

const validMapping = (mapping, width) => Array.isArray(mapping) && mapping.length === width && mapping.every(role => ROLES.includes(role))
  && mapping.filter(role => role === 'password').length === 1
  && ['title', 'site', 'user', 'notes', 'otp'].every(role => mapping.filter(each => each === role).length <= 1);

function readLinesFile(whole, mapping) {
  const records = readLines(whole, separatorOf(whole));
  // Nothing to read, or a first line that is one long broken quote: not a file of logins.
  if (records.length === 0 || records[0].broken || records[0].cells.length > COLUMN_LIMIT) return { refused: 'import_not_recognised' };
  if (records.length > IMPORT_LINE_LIMIT + 1) return { refused: 'import_too_large' };
  const items = [], unread = [];
  const take = (record, raw) => {
    const made = loginOf(record.line, raw);
    if (made.item) items.push(made.item); else unread.push({ line: record.line, why: made.unread });
  };
  const known = layoutOf(records[0].cells);
  if (known) {
    const { layout, lower } = known;
    const roleAt = lower.map(name => (Object.hasOwn(layout.roles, name) ? layout.roles[name] : layout.drop.includes(name) ? 'drop' : 'field'));
    const names = records[0].cells.map(cell => cell.trim());
    for (const record of records.slice(1)) {
      if (record.broken || record.cells.length > lower.length) { unread.push({ line: record.line, why: 'malformed' }); continue; }
      if (record.cells.some(cell => cell.length > CELL_LIMIT)) { unread.push({ line: record.line, why: 'too_long' }); continue; }
      const raw = { addresses: [], fields: [], tags: [] };
      let type = 'login';
      for (const [at, cell] of record.cells.entries()) {
        const role = roleAt[at];
        if (role === 'site') raw.addresses.push(cell);
        else if (role === 'sites') for (const address of addressesOf(cell)) raw.addresses.push(address);
        else if (role === 'tag') raw.tags.push(cell);
        else if (role === 'tags') for (const tag of cell.split(/[,;]/u)) raw.tags.push(tag);
        else if (role === 'type') type = cell.trim().toLowerCase() || 'login';
        else if (role === 'archived') raw.archived = !['', 'false', '0', 'no'].includes(cell.trim().toLowerCase());
        else if (role === 'field') raw.fields.push({ name: names[at], value: cell });
        else if (role === 'fields') {
          // One "name: value" to a line; a line that does not begin so goes on with the value above it.
          for (const part of cell.replace(/\r\n?/gu, '\n').split('\n')) {
            const named = /^([^:\n]{1,200}): (.*)$/u.exec(part);
            if (named) raw.fields.push({ name: named[1], value: named[2] });
            else if (raw.fields.length) raw.fields[raw.fields.length - 1].value += `\n${part}`;
            else if (part !== '') raw.fields.push({ name: 'Field', value: part });
          }
          for (const field of raw.fields) field.value = withoutEnd(field.value, '\n');
        } else if (role !== 'drop') raw[role] = cell;
      }
      // What the other program keeps as a note, or as the name of a folder, and not as a login.
      if (type !== 'login' || (layout.source === 'lastpass' && /^http:\/\/(?:sn|group)$/iu.test((raw.addresses[0] ?? '').trim()))) {
        unread.push({ line: record.line, why: 'not_taken' });
        continue;
      }
      take(record, raw);
    }
    return { source: layout.source, counted: 'line', items, unread };
  }
  const columns = columnsOf(records);
  if (columns === null) return { refused: 'import_not_recognised' };
  if (mapping === undefined) {
    // One column: nothing a person could sort into a login.
    if (columns.names.length < 2) return { refused: 'import_not_recognised' };
    return { source: 'columns', columns };
  }
  if (!validMapping(mapping, columns.names.length)) return { refused: 'import_mapping_invalid' };
  for (const record of records.slice(columns.header ? 1 : 0)) {
    if (record.broken || record.cells.length > mapping.length) { unread.push({ line: record.line, why: 'malformed' }); continue; }
    const raw = { addresses: [], fields: [], tags: [] };
    for (const [at, cell] of record.cells.entries()) {
      const role = mapping[at];
      if (role === 'site') raw.addresses.push(cell);
      else if (role === 'field') raw.fields.push({ name: columns.names[at], value: cell });
      else if (role !== 'skip') raw[role] = cell;
    }
    take(record, raw);
  }
  return { source: 'columns', counted: 'line', items, unread };
}

// ---------------------------------------------------------------------------------------------------------------------
// Bitwarden's file of items
// ---------------------------------------------------------------------------------------------------------------------
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = value => (Array.isArray(value) ? value : []);

function cardOf(line, item, tags) {
  const card = record(item.card) ? item.card : {};
  const given = list(item.fields).filter(field => record(field) && field.type !== 3 && text(field.value) !== '');
  const said = text(item.notes);
  const named = text(item.name);
  const number = text(card.number).replace(/[\s-]/gu, '');
  const parts = [['cardholder', text(card.cardholderName).trim()], ['card number', number], ['expiry month', text(card.expMonth).trim()],
    ['expiry year', text(card.expYear).trim()], ['security code', text(card.code).trim()]].filter(([, value]) => value !== '');
  if ([said, named, text(card.brand), ...parts.map(([, value]) => value), ...given.map(field => text(field.value))].some(value => value.length > IMPORT_VALUE_LIMIT)
    || given.length > PARTS_LIMIT) return { unread: 'too_long' };
  let notes = said.replace(/\r\n?/gu, '\n').trim();
  if (parts.length === 0 && given.length === 0 && notes === '') return { unread: 'empty' };
  const taken = new Map(['cardholder', 'card number', 'expiry month', 'expiry year', 'security code', 'billing address'].map(label => [label, 1]));
  const fields = parts.map(([label, value]) => ({ label, value }));
  const kept = [];
  if (text(card.brand).trim() !== '') fields.push({ label: fieldName('Brand', taken).label, value: text(card.brand).trim() });
  for (const field of given) {
    const { label, lost } = fieldName(text(field.name), taken);
    fields.push({ label, value: text(field.value) });
    if (lost) kept.push(`${label}: ${text(field.name).replace(/\s+/gu, ' ').trim().slice(0, 512)}`);
  }
  let title = named.replace(/\s+/gu, ' ').trim() || 'Card';
  if (title.length > IMPORT_TITLE_LIMIT) { kept.unshift(`Name: ${title.slice(0, 512)}`); title = title.slice(0, IMPORT_TITLE_LIMIT).trim(); }
  notes = withNames(notes, kept);
  if (notes.length > IMPORT_VALUE_LIMIT) return { unread: 'too_long' };
  return { item: { line, kind: 'card', title, site: null, sites: [], user: '', password: '', notes, otp: '', fields,
    tags: [...new Set(tags.slice(0, PARTS_LIMIT).map(tagOf).filter(Boolean))].slice(0, TAG_LIMIT), number, passkeys: 0, earlier: 0 } };
}

function readItemsFile(parsed) {
  if (parsed.encrypted === true) return { refused: 'import_encrypted' };
  if (!Array.isArray(parsed.items)) return { refused: 'import_not_recognised' };
  if (parsed.items.length > IMPORT_LINE_LIMIT) return { refused: 'import_too_large' };
  const named = each => new Map(list(each).filter(record).map(one => [one.id, text(one.name)]));
  const folders = named(parsed.folders), collections = named(parsed.collections);
  const items = [], unread = [];
  for (const [at, item] of parsed.items.entries()) {
    const line = at + 1;
    if (!record(item)) { unread.push({ line, why: 'malformed' }); continue; }
    const tags = [folders.get(item.folderId), ...list(item.collectionIds).slice(0, PARTS_LIMIT).map(id => collections.get(id))];
    let made;
    if (item.type === 1) {
      const login = record(item.login) ? item.login : {};
      made = loginOf(line, {
        title: item.name, user: login.username, password: login.password, notes: item.notes, otp: login.totp,
        // An address the other program was told never to offer the login on, or one that is a pattern and not an
        // address, is no site of this login: it is kept as it was written.
        addresses: list(login.uris).filter(record).map(each => ([4, 5].includes(each.match) ? { text: each.uri, asWritten: true } : each.uri)),
        // A field that only points at the user name or the password holds nothing of its own.
        fields: list(item.fields).filter(field => record(field) && field.type !== 3).map(field => ({ name: field.name, value: field.value })),
        tags, archived: text(item.archivedDate) !== '',
        passkeys: list(login.fido2Credentials).length, earlier: list(item.passwordHistory).length,
      });
    } else if (item.type === 3) made = cardOf(line, item, tags);
    else made = { unread: Number.isInteger(item.type) ? 'not_taken' : 'malformed' };
    if (made.item) items.push(made.item); else unread.push({ line, why: made.unread });
  }
  return { source: 'bitwarden-json', counted: 'item', items, unread };
}

// ---------------------------------------------------------------------------------------------------------------------
/**
 * Read an export file.
 *   { name, bytes, mapping? }
 * gives one of
 *   { refused }                                    a code: the file is not one that can be read here
 *   { source: 'columns', columns }                 a file of lines whose columns a person has to name
 *   { source, counted, items, unread, left }       what the file holds
 * An item holds the login's own values, so nothing that takes this result may print it. `left` counts what the file
 * held of two kinds no import brings in: passkeys, and passwords a login had before.
 */
export function readImport({ name, bytes, mapping } = {}) {
  const read = importText(bytes);
  if (read.refused) return read;
  const whole = read.text;
  if (whole.trim() === '') return { refused: 'import_not_recognised' };
  const first = whole.trimStart()[0];
  let result;
  if (first === '{' || first === '[') {
    let parsed;
    try { parsed = JSON.parse(whole); } catch { parsed = undefined; }
    // Not items after all: a first line of names may begin with a bracket too.
    if (record(parsed)) result = mapping === undefined ? readItemsFile(parsed) : { refused: 'import_mapping_invalid' };
    else if (parsed !== undefined || /\.json$/iu.test(`${name ?? ''}`)) return { refused: 'import_not_recognised' };
  }
  result ??= readLinesFile(whole, mapping);
  if (!result.items) return result;
  return { ...result, left: { passkeys: result.items.reduce((sum, item) => sum + item.passkeys, 0), earlierPasswords: result.items.reduce((sum, item) => sum + item.earlier, 0) } };
}
