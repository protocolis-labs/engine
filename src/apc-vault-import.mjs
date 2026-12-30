// Bringing a person's logins in from another program's export file: what the app asks and what it is answered.
//
// A person chooses a file in the app. The app sends the file's bytes twice: once to learn what would happen
// (the plan), and once more, with the plan's id, to have it done. Nothing is kept between the two calls: the
// second call reads the file again, plans again on the vault as it then stands, and writes only if that is the
// plan the person was shown. So no password waits in memory here while the person reads the summary, and a
// vault that changed meanwhile stops the import only where the change makes the summary another one.
//
// Both viewer calls carry what every other change to the vault from the app carries: the viewer's token, the bound
// vault's id and the proof that opens it. The agent path wrapper uses the same parser and custody-only import port;
// it does not call these HTTP routes or receive their unlock proof.
//
//   POST /v1/vault/import/plan
//     { boundVaultId, passwordHash, name, base64, mapping? }
//
//     name      the file's name as the person chose it, up to 255 characters; it helps tell the kind of file and
//               is not kept.
//     base64    the file's bytes, at most IMPORT_FILE_LIMIT of them. Bytes and not text: the file may be UTF-16,
//               and a vault file chosen by mistake is told by its first bytes.
//     mapping   only in answer to `columns` (below): one role for each column, from IMPORT_ROLES.
//
//     Answer when the layout is known, or a mapping came with it:
//     { ok: true, source, counted, planId,
//       counts: { new, same, different, unread, noSite, noPassword },
//       lists:  { new: [item], same: [item], different: [item], unread: [{ line, why, words }] },
//       left:   { passkeys, earlierPasswords } }
//
//     source    one of IMPORT_SOURCES.
//     counted   'line' for a file of lines, 'item' for a file of items: what `line` below counts, from 1.
//     planId    64 hex characters that stand for this file, these columns, this vault and this sorting of
//               every line into the four lists.
//     item      { line, kind, title, site, user, noPassword }. `kind` is one of IMPORT_KINDS. `site` is the one
//               address the vault keeps for it, or null where the file's address could not become one; such a
//               login is still brought in, with its address as written kept beside it. `noPassword` is true
//               where the file had none. An item never holds a password, a code seed or a note.
//     new        not in the vault yet: will be added.
//     different  the vault has a login for the same site and user name, and the file's holds something that one
//                does not: another password, or a note, a code seed, a field or a site more. It will be added
//                beside it and marked, and the one in the vault is left as it is. (A card: the same number.)
//     same       the vault has it, with everything the file's holds: left out.
//     unread     could not be read, or is of a kind the vault does not take: left out. `why` is one of
//                IMPORT_UNREAD; `words` says it for a person.
//     counts     `new`, `same`, `different` and `unread` are the lengths of the lists, and together they are
//                everything in the file. `noSite` and `noPassword` count, among `new` and `different`, those
//                without a site and those without a password.
//     What the second call would add is `new` plus `different`.
//     left       what the file holds that no import brings in, counted over all its logins: passkeys (they cannot
//                leave the program that made them) and the passwords a login had before.
//
//     Answer when it is a file of lines whose first line is not one known here:
//     { ok: true, source: 'columns', columns: { header, names, guess, samples } }
//
//     header    false where the first line reads as a login and not as names; then `names` are "Column 1"…
//     names     one for each column.
//     guess     one role or null for each column: what the names and the values suggest.
//     samples   up to three lines. A value is shown only where it is an address or an e-mail address, or its
//               column's name says it is a name, an address or a user name; every other value is IMPORT_MASK,
//               whatever its length, and an empty one is empty.
//     The app sends the same file again with `mapping`.
//
//   POST /v1/vault/import
//     { boundVaultId, passwordHash, name, base64, mapping?, planId }
//
//     { ok: true, rev, imported, marked, skipped, unread, noSite, noPassword, left }
//
//     rev        the vault after the save, as `GET /v1/vault` names it (unchanged where nothing was to add).
//     imported   logins and cards added; `marked` of them are the ones added beside one the vault had;
//                `noSite` and `noPassword` of them, and `left`, as above.
//     skipped    left out because the vault had them; `unread` left out for the other reasons.
//     All of it is one save with the usual copy of the vault before it. Either every one is in the vault
//     afterwards or none is.
//
// Every refusal is the viewer's usual { ok: false, code, error }, and nothing was saved in any of them. Those a
// vault change can always meet keep their codes: `vault_changed` (409: another vault is bound now, or the vault
// changed so that the summary would be another one; plan again), `vault_read_only` (403), `vault_unlock_failed`
// (403), `vault_busy` (409). The ones of an import are IMPORT_REFUSALS.

import { createHash } from 'node:crypto';
import { ApCBrokerVault } from './apc-broker-vault.mjs';
import { IMPORT_LINE_LIMIT, readImport, siteOf } from './pure/import-read.mjs';

export const IMPORT_ROUTES = Object.freeze({ plan: '/v1/vault/import/plan', write: '/v1/vault/import' });

// The file itself, in bytes; the request is larger by its base64 and the rest of the members.
export const IMPORT_FILE_LIMIT = 8 * 1024 * 1024;
export const IMPORT_BODY_LIMIT = 4 * Math.ceil(IMPORT_FILE_LIMIT / 3) + 64 * 1024;
// How many lines, or items, one file may hold.
export const IMPORT_ITEM_LIMIT = IMPORT_LINE_LIMIT;

// 'chromium' is the one layout Chrome, Edge and Brave write; nothing in the file says which of them wrote it.
export const IMPORT_SOURCES = Object.freeze(['chromium', 'firefox', 'safari', 'bitwarden', 'bitwarden-json', '1password', 'lastpass', 'columns']);
export const IMPORT_KINDS = Object.freeze(['login', 'card']);
// What a column can be. 'field' keeps a column under its own name, protected; 'skip' leaves it out.
export const IMPORT_ROLES = Object.freeze(['title', 'site', 'user', 'password', 'notes', 'otp', 'field', 'skip']);
export const IMPORT_UNREAD = Object.freeze({
  empty: 'Nothing to bring in: no user name, no password and no note.',
  malformed: 'This could not be read.',
  too_long: 'It holds more than the vault takes: a value is too long, or there are too many of them.',
  not_taken: 'Only logins and cards are brought in.',
});
export const IMPORT_MASK = '••••••';

export const IMPORT_REFUSALS = Object.freeze({
  import_not_recognised: Object.freeze({ status: 400,
    error: 'This is not a file of logins that can be read here. Nothing was saved.' }),
  import_encrypted: Object.freeze({ status: 400,
    error: 'This export is encrypted. Export it again without encryption, as plain JSON or CSV. Nothing was saved.' }),
  import_is_kdbx: Object.freeze({ status: 400,
    error: 'This is a KeePass vault, which is already the format used here. Open it as a vault instead. Nothing was saved.' }),
  import_is_archive: Object.freeze({ status: 400,
    error: 'This is an archive. Open it and choose the file of passwords inside, a CSV or JSON file. Nothing was saved.' }),
  import_not_text: Object.freeze({ status: 400,
    error: 'This file is not saved as UTF-8 or UTF-16 text, so its letters cannot be read for certain. Export it again, or save it as UTF-8. Nothing was saved.' }),
  import_too_large: Object.freeze({ status: 413,
    error: 'This file is larger than an import takes. Nothing was saved.' }),
  import_mapping_invalid: Object.freeze({ status: 400,
    error: 'Choose one column for the password, and each other kind of column once at most. Nothing was saved.' }),
  import_plan_changed: Object.freeze({ status: 409,
    error: 'The file or its columns are not the ones the summary was made from. Nothing was saved.' }),
});

// ---------------------------------------------------------------------------------------------------------------------

const refusal = code => Object.assign(new Error(IMPORT_REFUSALS[code].error), { status: IMPORT_REFUSALS[code].status, code });
const invalid = () => Object.assign(new Error('Invalid import request. Nothing was saved.'), { status: 400, code: 'invalid_request' });
const sha = (...parts) => parts.reduce((hash, part) => hash.update(part).update('\n'), createHash('sha256')).digest('hex');
const fold = text => `${text ?? ''}`.normalize('NFC').trim().toLowerCase();
const MARK = ' (imported)';
// For how long an import that is in the vault is answered again to the one who asks with its own plan.
const ANSWER_AGAIN_MS = 120_000;

// The request's own shape. The vault's id and proof are checked where every vault change checks them.
function requestOf(input, write) {
  const keys = ['boundVaultId', 'passwordHash', 'name', 'base64', ...(input && Object.hasOwn(input, 'mapping') ? ['mapping'] : []), ...(write ? ['planId'] : [])];
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== keys.length || !keys.every(key => Object.hasOwn(input, key))
      || typeof input.name !== 'string' || input.name.length > 255 || typeof input.base64 !== 'string'
      || (write && (typeof input.planId !== 'string' || !/^[a-f0-9]{64}$/u.test(input.planId)))) throw invalid();
  if (input.base64.length > 4 * Math.ceil(IMPORT_FILE_LIMIT / 3)) throw refusal('import_too_large');
  if (input.base64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/u.test(input.base64)) throw invalid();
  return new Uint8Array(Buffer.from(input.base64, 'base64'));
}

// Every line of the file sorted into what would happen to it, against what the vault holds.
//
// Who a login is: its site and user name; without a site, its name and user name. Who a card is: its number;
// without one, its name. A line is left out as the same only where someone who is it already holds everything the
// line holds: the password, the notes, the code seed, every field, every site. Where the vault has someone who is it
// and none of them holds all of that, the line is added beside and marked. So nothing a file has is dropped because
// the vault has something like it, and the file read a second time adds nothing.
//
// One file brings at most SAME_LIMIT lines for one login or card; a real export has one, or a few.
const SAME_LIMIT = 32;
export function planOf(read, port) {
  const holders = new Map();
  const held = key => holders.get(key) ?? [];
  const hold = (key, holder) => { if (!holders.has(key)) holders.set(key, []); holders.get(key).push(holder); };
  const loginKeys = (sites, user, title) => (sites.length ? sites.map(site => `site\n${site}\n${fold(user)}`) : [`name\n${fold(title)}\n${fold(user)}`]);
  const cardKey = (number, title) => (number ? `number\n${number}` : `card\n${fold(title)}`);
  // What a line holds, by the names the vault keeps it under. A card's number is who it is, not something it holds;
  // and an address as the file wrote it is the login's site said at more length, which no login is another for.
  const valuesOf = item => [['Password', item.password], ['Notes', item.notes], ['otp', item.otp],
    ...item.fields.filter(field => !field.address && !(item.kind === 'card' && field.label === 'card number')).map(field => [field.label, field.value])]
    .filter(([, value]) => value !== '');
  const sitesOf = item => (item.site ? [item.site, ...item.sites] : []);
  const cardsByName = new Map();
  for (const entry of port.held) {
    if (entry.kind === 'card') {
      const name = fold(entry.title.endsWith(MARK) ? entry.title.slice(0, -MARK.length) : entry.title);
      if (!cardsByName.has(name)) cardsByName.set(name, []);
      cardsByName.get(name).push({ entry, sites: [] });
      continue;
    }
    const sites = [...new Set([entry.site, ...entry.sites].map(siteOf).filter(Boolean))];
    // A login this import marked is the one it was added beside, by name.
    const title = entry.title.endsWith(MARK) ? entry.title.slice(0, -MARK.length) : entry.title;
    const holder = { entry, sites };
    for (const key of loginKeys(sites, entry.user, title)) hold(key, holder);
  }
  // Does this holder already hold all the line holds?
  const holds = (holder, item, values) => (holder.entry
    ? values.every(([label, value]) => port.same(holder.entry.id, label, value)) && sitesOf(item).every(site => holder.sites.includes(site))
    : values.every(([label, value]) => holder.values.get(label) === value) && sitesOf(item).every(site => holder.sites.includes(site)));
  const lists = { new: [], same: [], different: [], unread: read.unread.map(({ line, why }) => ({ line, why, words: IMPORT_UNREAD[why] })) };
  const adds = [];
  for (const item of read.items) {
    const values = valuesOf(item);
    let keys, who;
    if (item.kind === 'card') {
      keys = [cardKey(item.number, item.title)];
      who = [...held(keys[0]), ...(item.number ? port.cards(item.number).map(id => ({ entry: { id }, sites: [] })) : cardsByName.get(fold(item.title)) ?? [])];
    } else {
      keys = loginKeys(sitesOf(item), item.user, item.title);
      who = [...new Set(keys.flatMap(held))];
    }
    if (who.filter(holder => holder.item).length >= SAME_LIMIT) { lists.unread.push({ line: item.line, why: 'too_long', words: IMPORT_UNREAD.too_long }); continue; }
    const sort = who.some(holder => holds(holder, item, values)) ? 'same' : who.some(holder => holder.entry) ? 'different' : 'new';
    const holder = { item, values: new Map(values), sites: sitesOf(item) };
    for (const key of keys) hold(key, holder);
    lists[sort].push({ line: item.line, kind: item.kind, title: item.title, site: item.site, user: item.user, noPassword: item.kind === 'login' && item.password === '' });
    if (sort !== 'same') adds.push({ item, marked: sort === 'different' });
  }
  lists.unread.sort((a, b) => a.line - b.line);
  const added = [...lists.new, ...lists.different];
  const counts = { new: lists.new.length, same: lists.same.length, different: lists.different.length, unread: lists.unread.length,
    noSite: added.filter(item => item.kind === 'login' && item.site === null).length, noPassword: added.filter(item => item.noPassword).length };
  const sorting = createHash('sha256');
  for (const name of ['new', 'same', 'different', 'unread']) { sorting.update(`${name}\n`); for (const item of lists[name]) sorting.update(`${item.line}\n`); }
  return { lists, counts, adds, sorting: sorting.digest('hex') };
}

// What the vault is asked to make of one line.
export function entryOf({ item, marked }) {
  const title = marked ? `${item.title.slice(0, 128 - MARK.length)}${MARK}` : item.title;
  const tags = ['imported', ...(marked ? ['differs'] : []), ...item.tags];
  if (item.kind === 'card') return { type: 'card', title, ...(item.notes ? { notes: item.notes } : {}), tags, fields: item.fields.map(({ label, value }) => ({ label, value, secret: true })) };
  return {
    type: 'login', title, tags,
    ...(item.site ? { origin: item.site } : {}),
    ...(item.user ? { username: item.user } : {}),
    ...(item.password ? { password: item.password } : {}),
    ...(item.notes ? { notes: item.notes } : {}),
    fields: [
      // Where the app makes codes from.
      ...(item.otp ? [{ label: 'otp', value: item.otp, secret: true }] : []),
      // The other sites the person had saved it for, as the vault keeps a login's extra sites.
      ...item.sites.map((site, at) => ({ label: at ? `KP2A_URL_${at}` : 'KP2A_URL', value: `${site}/`, secret: false })),
      ...item.fields.map(({ label, value }) => ({ label, value, secret: true })),
    ],
  };
}

async function run(input, options, write) {
  const bytes = requestOf(input, write);
  const fileId = sha('apc-import.v1', input.boundVaultId, createHash('sha256').update(bytes).digest('hex'), JSON.stringify(input.mapping ?? null)).slice(0, 32);
  // The file is read only once the vault has opened to the proof, and once however often the save is tried.
  let read = null;
  try {
    return await ApCBrokerVault.commitViewerFields({ boundVaultId: input.boundVaultId, passwordHash: input.passwordHash, edits: [], importLogins: true }, {
      env: options?.env,
      importLogins: port => {
        read ??= readImport({ name: input.name, bytes, mapping: input.mapping });
        if (read.refused) throw refusal(read.refused);
        if (read.columns) {
          if (write) throw refusal('import_plan_changed');
          return { reply: { ok: true, source: 'columns', columns: read.columns } };
        }
        const plan = planOf(read, port);
        const planId = `${fileId}${plan.sorting.slice(0, 32)}`;
        if (!write) return { reply: { ok: true, source: read.source, counted: read.counted, planId, counts: plan.counts, lists: plan.lists, left: read.left } };
        const done = counts => ({ imported: counts.new + counts.different, marked: counts.different, skipped: counts.same, unread: counts.unread,
          noSite: counts.noSite, noPassword: counts.noPassword, left: read.left });
        if (input.planId !== planId) {
          if (input.planId.slice(0, 32) !== fileId) throw refusal('import_plan_changed');
          // This very import, in the vault a moment ago: its answer was lost on the way and is given again.
          let last = null;
          try { last = JSON.parse(port.receipt() ?? 'null'); } catch { last = null; }
          if (last && last.planId === input.planId && last.counts && typeof last.counts === 'object' && Math.abs(Date.now() - last.at) < ANSWER_AGAIN_MS)
            return { reply: { ok: true, rev: port.rev, ...done(last.counts) } };
          throw Object.assign(new Error('The vault changed, and the summary would now be another one. Nothing was saved.'), { status: 409, code: 'vault_changed' });
        }
        if (plan.adds.length === 0) return { reply: { ok: true, rev: port.rev, ...done(plan.counts) } };
        for (const add of plan.adds) port.create(entryOf(add));
        port.note(JSON.stringify({ planId, counts: plan.counts, at: Date.now() }));
        return { write: true, reply: { ok: true, ...done(plan.counts) } };
      },
    });
  } finally { bytes.fill(0); }
}

/** `POST /v1/vault/import/plan`: what bringing this file in would do. Nothing is written. */
export const planVaultImport = (input, options) => run(input, options, false);
/** `POST /v1/vault/import`: bring it in, if that is still the plan the person was shown. One save, or none. */
export const writeVaultImport = (input, options) => run(input, options, true);
