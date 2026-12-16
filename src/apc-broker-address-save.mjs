// ADDRESSSAVE (owner, 16 Nov 2026): when the agent types an address into a form and the form submits, the broker saves it
// into the vault itself, never into the browser. broker.addressSave: auto (the default) saves it; ask saves it as a
// pending row the person keeps (the vault's PENDING_FIELD; the TUI's pending mark); off saves nothing. A broker op,
// brokerSaveAddress, saves one on request. Only an address, an email or a phone number: never a card's or a bank
// account's details, under any setting.
//
// What is typed is known from the owner's own `fill` (its value, and the surface model's word that the box is an address
// block's: sensitiveKind personal-address). Which part of an address the box is comes from the autofill port's own field
// reader, run on the box in APC's isolated world (runtime.addressCaptureArm); a card's box (cc-*) has no address part.
// Whether the form submitted comes from the browser: a trusted `submit` of that form in the same document, or a main-frame
// navigation the browser requested as that form's submission (its reason and the form's own action) when the document
// was replaced (runtime.addressCaptureTake). Nothing else counts. Values stay in this process until saved; replies and
// receipts carry types and entry ids only.
import { ADDRESS_SAVE_MODES } from './pure/apc-settings-schema.mjs';
import { addressFieldForToken } from './apc-broker-autofill-port.mjs';
import { PERSONAL_ENTRY_SCHEMAS, personalFieldMeaning } from './apc-broker-personal.mjs';
import { detailFolderPath, detailKind } from './pure/profile-schema.mjs';
// A card's number, by the engine's own reader (the one that masks it in every reply): never saved, whatever box it was typed in.
import { cardNumberShaped } from './browser-kernel-playwright-runtime.mjs';

export const ADDRESS_SAVE_DEFAULT = ADDRESS_SAVE_MODES[0];
// The setting as written, its default when absent; an unreadable settings file saves nothing (fail closed).
export function addressSaveMode(settings) {
  const chosen = settings?.broker?.addressSave;
  return chosen === undefined ? ADDRESS_SAVE_DEFAULT : ADDRESS_SAVE_MODES.includes(chosen) ? chosen : 'off';
}

const ADDRESS_LABELS = PERSONAL_ENTRY_SCHEMAS.address.fields;
// A place: what makes the parts one address. Without one, an email and a phone are each their own item (PROFILES35).
const PLACE = new Set(['address line 1', 'address line 2', 'city', 'state', 'postal code', 'country']);
const MAX_VALUE = 256;
const MAX_HELD_FORMS = 8;
const AGENT_TAG = 'agent-managed';

// Parts ({field: an address schema label, value, role: billing | shipping | null}) as vault records: one address per
// section that names a place, else an email item and a phone item. The last value typed for a part stands.
// street: what the engine saves by itself needs the street (address line 1) to call the parts an address; a part alone (a
// payment form's billing postal code, a second line, a ZIP typed again after a refused submit) is no address to keep.
export function addressRecordsOf(parts, { street = false } = {}) {
  const sections = new Map();
  for (const part of Array.isArray(parts) ? parts : []) {
    if (!ADDRESS_LABELS.includes(part?.field) || typeof part.value !== 'string' || !part.value.trim() || part.value.length > MAX_VALUE
      || cardNumberShaped(part.value)) continue;
    const role = ['billing', 'shipping'].includes(part.role) ? part.role : null;
    if (!sections.has(role)) sections.set(role, new Map());
    sections.get(role).set(part.field, part.value.trim());
  }
  const records = [];
  for (const [role, fields] of sections) {
    if (street ? fields.has('address line 1') : [...fields.keys()].some(label => PLACE.has(label))) {
      records.push({ type: 'address', role, fields: ADDRESS_LABELS.filter(label => fields.has(label)).map(label => ({ label, value: fields.get(label) })) });
      continue;
    }
    for (const type of ['email', 'phone']) if (fields.has(type)) records.push({ type, role, fields: [{ label: type, value: fields.get(type) }] });
  }
  return records;
}

const siteOf = address => { try { return new URL(address).host || null; } catch { return null; } };
const titleOf = (type, site) => `${detailKind(type)?.one ?? 'Address'} ${site ? `from ${site}` : 'saved by the agent'}`;

// Each record saved unless one entry of its type already holds all its values (compared inside the vault, never here).
// Receipts carry the type and the entry id only.
async function saveRecords(vault, records, { pending = false, site = null, title = null } = {}) {
  if (!vault?.isOpen) return [{ saved: false, code: 'broker_locked' }];
  const receipts = [];
  let changed = false;
  try {
    for (const record of records) {
      const existing = vault.personalEntryMatching(record.type, record.fields);
      if (existing) { receipts.push({ type: record.type, entryId: existing, duplicate: true }); continue; }
      const made = vault.createEntry({ type: record.type, title: title ?? titleOf(record.type, site), folder: detailFolderPath(record.type),
        tags: [AGENT_TAG], fields: record.fields.map(({ label, value }) => ({ label, value, secret: true })) }, { agent: true });
      if (pending) vault.markPendingSave(made.entry.id);
      changed = true;
      receipts.push({ type: record.type, entryId: made.entry.id, saved: true, ...(pending ? { pending: true } : {}) });
    }
    if (changed) await vault.save();
  } catch (error) {
    const code = error?.code === 'vault_fenced' || /^broker_[a-z_]+$/u.test(error?.code ?? '') ? error.code : 'broker_address_save_failed';
    return [...receipts.filter(row => row.duplicate), { saved: false, code }];
  }
  return receipts;
}

// The broker op: an address, an email or a phone number saved on request. `values` maps address schema labels (any
// spelling of them: "Address line 1", "postal code") to the words; anything else, a card's or a bank's field above all,
// is refused by its name. Saved directly, whatever broker.addressSave says: that setting is the engine's own saving.
// FRICTION23 (the routing seat's ruling iii, 5 Dec 2026): the save also takes the words the page reader already takes for
// an address's box (inspectCandidate, src/apc-broker-autofill-port.mjs: "street", "apt", "town", "zip" ...), and saves
// them under the saved names. For this save and the create below alone: the vault's meaning table is not touched, so a
// saved address with a custom field named "zip" reads exactly as before.
export const ADDRESS_READER_WORDS = Object.freeze({ street: 'address line 1', apt: 'address line 2', suite: 'address line 2',
  town: 'city', locality: 'city', province: 'state', region: 'state', zip: 'postal code', 'zip code': 'postal code' });
// The saved name a given name means, or null: a schema part by its own name, a spelling of it or the browser's name for
// it (ruling 5: address-line1, tel ...), else one of the reader's words. A part of a part (a given name alone) is none.
export function addressSavedNameOf(label) {
  if (typeof label !== 'string' || label.length > 64) return null;
  const meaning = personalFieldMeaning('address', label);
  if (ADDRESS_LABELS.includes(meaning)) return meaning;
  const word = label.trim().toLowerCase().replace(/[\s_-]+/gu, ' ');
  return Object.hasOwn(ADDRESS_READER_WORDS, word) ? ADDRESS_READER_WORDS[word] : null;
}
// Every name the save takes, as a refusal says them: the saved names, then the reader's words with what each is saved as.
const ADDRESS_NAMES_SAID = `${ADDRESS_LABELS.join(', ')}; also ${Object.entries(ADDRESS_READER_WORDS).map(([word, name]) => `${word} (${name})`).join(', ')}`;

export async function brokerSaveAddress(vault, command = {}) {
  const refuse = (code, error, extra = {}) => ({ ok: false, code, error, ...extra, secretExposed: false });
  if (!vault?.isOpen) return refuse('broker_locked', 'Unlock the Broker before saving an address.');
  const values = command?.values;
  const named = ADDRESS_NAMES_SAID;
  if (!values || typeof values !== 'object' || Array.isArray(values) || Object.keys(values).length < 1 || Object.keys(values).length > ADDRESS_LABELS.length) {
    return refuse('broker_address_values_invalid', `values maps an address's fields to their words: ${named}.`);
  }
  const parts = [], taken = new Map();
  for (const [label, value] of Object.entries(values)) {
    const field = addressSavedNameOf(label);
    if (!field) {
      return refuse('broker_address_field_invalid', `Only an address, an email or a phone number is saved here (${named}); a card's or a bank account's details never are.`,
        { field: label.slice(0, 64) });
    }
    // Two names for one saved part ("zip" beside "postal code", "apt" beside "suite"): which words are meant is not said.
    if (taken.has(field)) {
      return refuse('broker_address_field_invalid', `"${taken.get(field).slice(0, 64)}" and "${label.slice(0, 64)}" are both the ${field}; send one of them. The names: ${named}.`,
        { field: label.slice(0, 64) });
    }
    taken.set(field, label);
    if (typeof value !== 'string' || !value.trim() || value.length > MAX_VALUE) {
      return refuse('broker_address_value_invalid', `Each value is words of 1 to ${MAX_VALUE} characters.`, { field: label.slice(0, 64) });
    }
    if (cardNumberShaped(value)) return refuse('broker_address_value_refused', 'A card\'s number is never saved as an address.', { field: label.slice(0, 64) });
    parts.push({ field, role: null, value });
  }
  if (command.title !== undefined && (typeof command.title !== 'string' || !command.title.trim() || command.title.length > 128)) {
    return refuse('broker_address_title_invalid', 'title is words of 1 to 128 characters.');
  }
  const records = addressRecordsOf(parts);
  if (!records.length) return refuse('broker_address_incomplete', 'Name a place (a street, city, state, postal code or country), an email or a phone number.');
  const receipts = await saveRecords(vault, records, { title: command.title?.trim() ?? null });
  const failed = receipts.find(row => row.saved === false);
  return failed ? refuse(failed.code, 'The address was not saved.') : { ok: true, addressSaved: receipts, secretExposed: false };
}

// FRICTION (the owner's mail report of 4 Dec 2026, item 3): brokerCreateEntry for an address, an email item or a phone
// item IS the save above. The agent's create answered an opaque refusal for `fields` sent as a map, made an EMPTY address
// when the words came as `values`, and kept "street" and "zip" as fields no fill or listing uses. Here the words arrive
// as `values` or as `fields` (a map, or rows of {label, value}), are named by the one meaning table, land in the type's
// own folder, and are readable by the agent as any saved address is; the person's hide switch still applies.
export const ADDRESS_CREATE_TYPES = Object.freeze(['address', 'email', 'phone']);
// What a create carries that an address has no place for: named back in `ignored`, never dropped without a word.
const CREATE_ONLY_KEYS = Object.freeze(['origin', 'folder', 'username', 'password', 'notes', 'tags', 'emptySecretFields']);
export async function brokerCreateAddressLike(vault, command = {}) {
  const refuse = (code, error, extra = {}) => ({ ok: false, code, error, ...extra, secretExposed: false });
  const type = command?.type;
  if (!ADDRESS_CREATE_TYPES.includes(type)) return refuse('broker_type_invalid', `Only ${ADDRESS_CREATE_TYPES.join(', ')} are saved here.`);
  const shape = `Send the words as values {"<name>": "<words>"} or as fields [{"label": "<name>", "value": "<words>"}]; the names: ${
    type === 'address' ? ADDRESS_NAMES_SAID : type}.`;
  const given = ['values', 'fields'].filter(key => command[key] !== undefined && command[key] !== null);
  if (given.length !== 1) return refuse('broker_address_values_invalid', shape);
  let values = command[given[0]];
  // (The non-author review's N9: a count no address has is refused before any of it is read.)
  if ((Array.isArray(values) ? values.length : values && typeof values === 'object' ? Object.keys(values).length : 0) > 32) return refuse('broker_address_values_invalid', shape);
  if (Array.isArray(values)) {
    const rows = values;
    values = {};
    for (const row of rows) {
      if (row === null || typeof row !== 'object' || typeof row.label !== 'string' || !row.label.trim()) return refuse('broker_address_values_invalid', shape);
      // (A row that carries no words is a wrong shape, and is answered with the shape.)
      if (Object.hasOwn(values, row.label) || row.value === undefined || row.value === null) return refuse('broker_address_values_invalid', shape, { field: row.label.slice(0, 64) });
      values[row.label] = row.value;
    }
  }
  if (!values || typeof values !== 'object') return refuse('broker_address_values_invalid', shape);
  const meanings = Object.keys(values).map(addressSavedNameOf);
  // An email item holds an email and a phone item a phone; an address names a place (as the save itself decides).
  if (type !== 'address') {
    const other = Object.keys(values).find((label, index) => meanings[index] !== type);
    if (other !== undefined) return refuse('broker_address_field_invalid', `A saved ${type} holds one field, ${type}. ${shape}`, { field: other.slice(0, 64) });
  } else if (meanings.every(meaning => ADDRESS_LABELS.includes(meaning)) && !meanings.some(meaning => PLACE.has(meaning))) {
    return refuse('broker_address_incomplete', 'An address names a place (a street, city, state, postal code or country). An email or a phone number alone is type email or phone.');
  }
  const reply = await brokerSaveAddress(vault, { values, ...(command.title !== undefined ? { title: command.title } : {}) });
  if (reply.ok !== true) return reply.code === 'broker_address_values_invalid' ? refuse(reply.code, shape) : reply;
  const receipt = reply.addressSaved[0];
  let entry = null;
  try { entry = vault.list().entries.find(row => row.id === receipt.entryId) ?? null; } catch { entry = null; }
  const ignored = CREATE_ONLY_KEYS.filter(key => command[key] !== undefined);
  return { ok: true, entry: entry ?? { id: receipt.entryId, type: receipt.type }, generated: false, ...(receipt.duplicate ? { duplicate: true } : {}),
    addressSaved: reply.addressSaved, ...(ignored.length ? { ignored } : {}), secretExposed: false };
}

// The owner's hook, after each op it answers (owner.mjs guardedHandle). A fill into an address block's box (and only
// one that wrote) asks the page which part it is; any other op asks the page only while something typed is held.
// Every other reply is returned as it came: the default route asks nothing, reads nothing and changes nothing.
export function createAddressSave({ runtime, vault, settings, origin }) {
  const held = new Map();
  const mode = () => { try { return addressSaveMode(settings()); } catch { return 'off'; } };
  async function typed(command, reply) {
    // The working page's own fill only: an account lane's page (identityId) is another browser.
    if (reply?.ok !== true || reply.sensitiveKind !== 'personal-address' || typeof command.value !== 'string'
      || command.identityId !== undefined || command.target?.identityId !== undefined
      || !command.value.trim() || command.value.length > MAX_VALUE) return reply;
    if (mode() === 'off') return reply;
    const page = runtime();
    if (typeof page?.addressCaptureArm !== 'function') return reply;
    const armed = await page.addressCaptureArm({ value: command.value }).catch(() => null);
    const field = armed ? addressFieldForToken(armed.field) : null;
    if (!field) return reply;
    const key = `${armed.document}\u0000${armed.form}`;
    let form = held.get(key);
    if (!form) {
      if (held.size >= MAX_HELD_FORMS) held.delete(held.keys().next().value);
      let site = null;
      try { site = siteOf(origin()); } catch { site = null; }
      form = { document: armed.document, form: armed.form, action: armed.action ?? null, method: armed.method === 'post' ? 'post' : 'get',
        at: Number.isFinite(armed.at) ? armed.at : null, site, shared: false, parts: new Map() };
      held.set(key, form);
    }
    // Another form of the document posts to the same address the same way: a navigation there is no proof that THIS form sent.
    if (armed.shared === true) form.shared = true;
    form.parts.set(`${armed.role ?? ''}\u0000${field}`, { field, role: armed.role ?? null, value: command.value });
    return reply;
  }
  async function settled(reply) {
    if (held.size === 0) return reply;
    const page = runtime();
    const taken = typeof page?.addressCaptureTake === 'function' ? await page.addressCaptureTake().catch(() => null) : null;
    const requested = Array.isArray(taken?.requested) ? taken.requested : [];
    const submitted = [];
    for (const [key, form] of held) {
      let outcome;
      if (taken?.document && taken.document === form.document) {
        const row = (taken.forms ?? []).find(item => item.form === form.form);
        outcome = !row ? 'drop' : row.submitted ? 'submitted' : row.connected ? 'keep' : 'drop';
      } else {
        // Another document: only the browser's own word that this form's submission asked for it.
        const reason = form.method === 'post' ? 'formSubmissionPost' : 'formSubmissionGet';
        outcome = form.action !== null && form.shared !== true && requested.some(nav => nav?.reason === reason && nav.target === form.action
          && (form.at === null || !(nav.at < form.at))) ? 'submitted' : 'drop';
      }
      if (outcome !== 'keep') held.delete(key);
      if (outcome === 'submitted') submitted.push(form);
    }
    if (!submitted.length) return reply;
    const now = mode();
    if (now === 'off') return reply;
    const receipts = [];
    for (const form of submitted) {
      const records = addressRecordsOf([...form.parts.values()], { street: true });
      if (records.length) receipts.push(...await saveRecords(await vault(), records, { pending: now === 'ask', site: form.site }));
    }
    return receipts.length ? { ...reply, addressSaved: receipts } : reply;
  }
  return Object.freeze({
    async after(command, reply) {
      try { return command?.op === 'fill' ? await typed(command, reply) : await settled(reply); }
      catch { return reply; }
    },
    held: () => held.size,
  });
}
