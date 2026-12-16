// KEEVERBS28: the vault-management verbs of `apc credentials`, carried over from the retired KeeVault broker with
// its receipt shapes (deck and the agents read them): status, entry-info, group-list, group-create/-rename/-move,
// entry-move, entry-add-url, organize, create, create-manual, create-from-clipboard, update-from-clipboard,
// clipboard-import-begin/-cancel and rotate. Every write goes through ApCBrokerVault and save() (lock, foreign-write
// merge, atomic write, backup). Writes carry agent provenance: informational with Site binding OFF;
// binding ON retains exact-origin adoption. Per-entry site locks always restrict. Receipts never hold a value.
import { closeSync, constants, fstatSync, openSync, readFileSync, readSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import path from 'node:path';
import tty from 'node:tty';
import { parse, refuse, entryIdOfRef, refOfEntryId, agentReading } from './apc-credentials-cli.mjs';
import { generatePassword, GENERATED_TAG } from './apc-broker-vault.mjs';
import { createPasteboard, plainTextItem } from './apc-pasteboard.mjs';

export const MANAGE_ACTIONS = new Set(['status', 'entry-info', 'group-list', 'group-create', 'group-rename', 'group-move',
  'entry-move', 'entry-add-url', 'organize', 'create', 'create-manual', 'create-from-clipboard', 'update-from-clipboard',
  'clipboard-import-begin', 'clipboard-import-cancel', 'rotate']);

export const GROUP_REF_PREFIX = 'keevault-group://';
export const LEASE_SCHEME = 'keevault-clipboard-import://v1/';
const DEFAULT_GROUP = 'Agent Credentials';
const MAX_MATCHES = 20;
const VALUE_LIMIT = 8_192;
const PLAN_LIMIT_BYTES = 128 * 1024;
const REVISION_RE = /^keevault-entry-revision:\/\/[A-Za-z0-9_-]{43}$/u;
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f-\u009f]/u;
const ALIAS_RE = /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/u;

export const USAGE_MANAGE = `
  apc credentials status
  apc credentials entry-info --ref keevault://REF
  apc credentials group-list
  apc credentials group-create --name NAME [--parent-ref keevault-group://REF]
  apc credentials group-rename --group-ref keevault-group://REF --name NAME
  apc credentials group-move --group-ref keevault-group://REF [--parent-ref keevault-group://REF]
  apc credentials entry-move --ref keevault://REF --group-ref keevault-group://REF
  apc credentials entry-add-url --ref keevault://REF --url https://...
  apc credentials organize --file /ABSOLUTE/plan.json [--dry-run yes]
  apc credentials create --title T [--url U] [--username N] [--group NAME | --group-ref G] [--length 16..128]
      [--classes lower,upper,digits,symbols] [--allow-duplicate yes]
  apc credentials create-manual --title T [--url U] [--group NAME | --group-ref G] [--allow-duplicate yes]
  apc credentials clipboard-import-begin [--ttl 5..60]
  apc credentials clipboard-import-cancel --lease ${LEASE_SCHEME}ID
  apc credentials create-from-clipboard --title T [--url U] [--username N] [--group NAME | --group-ref G]
      [--allow-duplicate yes] [--lease ${LEASE_SCHEME}ID] [--expected-characters N]
  apc credentials update-from-clipboard --ref keevault://REF --field-label 'EXACT LABEL'
      [--replace yes --expected-revision keevault-entry-revision://...] [--lease ...] [--expected-characters N]
  apc credentials rotate --ref keevault://REF [--length 16..128] [--classes lower,upper,digits,symbols]

Writes need a vault bound writable in apc broker. Entries and URLs written here are the agent's: they never widen
where a saved login is released. create-manual asks for the value on your own terminal (hidden), never in a window.
create-from-clipboard and update-from-clipboard store one plain-text clipboard item and clear it unless something
newer was copied; with a lease, the value must have been copied after clipboard-import-begin.
`;

// --- references and shapes -------------------------------------------------------------------------------------

// SIGNUPPW0105: the character classes a site takes (a page states them; here there is no page): a comma list the
// generator checks itself (lower, upper, digits, symbols).
const classesOf = value => (value === undefined ? {} : { classes: `${value}`.split(',').map(name => name.trim()).filter(Boolean) });

export function groupRefOf(id) {
  return `${GROUP_REF_PREFIX}${`${id}`.replace(/=+$/u, '').replace(/\+/gu, '-').replace(/\//gu, '_')}`;
}

function groupIdOf(ref, flag) {
  const match = /^keevault-group:\/\/([A-Za-z0-9_-]{22})$/u.exec(`${ref ?? ''}`);
  if (!match) refuse('usage', `${flag} takes a keevault-group:// reference (from apc credentials group-list)`);
  return `${match[1].replace(/-/gu, '+').replace(/_/gu, '/')}==`;
}

function entryIdOf(ref) {
  const id = entryIdOfRef(ref);
  if (!id) refuse('ref_invalid', 'pass --ref keevault://REFERENCE (from apc credentials find)');
  return id;
}

// What a receipt shows of a website: scheme and host only.
export function displayUrl(value) {
  if (!value) return '';
  try {
    const parsed = new URL(value.includes('://') ? value : `https://${value}`);
    return ['http:', 'https:'].includes(parsed.protocol) ? `${parsed.protocol}//${parsed.host}` : '';
  } catch { return ''; }
}

function entryInfo(facts) {
  return {
    ref: refOfEntryId(facts.id),
    title: facts.title,
    url: displayUrl(facts.url),
    additionalUrls: facts.additionalUrls.map(({ field, url }) => ({ field, url: displayUrl(url) })).filter(item => item.url),
    // Sites an agent proposed for a person's entry: shown, never used, until a person makes one the entry's site.
    proposedUrls: facts.proposedUrls.map(({ field, url }) => ({ field, url: displayUrl(url) })).filter(item => item.url),
    groupRef: facts.folderId ? groupRefOf(facts.folderId) : null,
    groupPath: [...facts.folderPath],
    customFields: facts.customFields.map(field => ({ ...field })),
    agentManaged: facts.agentManaged,
    revision: facts.revision,
  };
}

const groupShape = folder => ({ ref: groupRefOf(folder.id), name: folder.name, path: [...folder.path] });

// --- duplicate guard (the retired broker's rule) ----------------------------------------------------------------

const GENERIC_TITLE_TOKENS = new Set(['api', 'auth', 'authentication', 'credential', 'credentials', 'developer', 'key',
  'keys', 'login', 'oauth', 'password', 'secret', 'service', 'token', 'tokens']);

const normalizedTitle = title => `${title}`.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/&/gu, ' and ')
  .replace(/[^a-z0-9]+/gu, ' ').trim().replace(/\s+/gu, ' ');

function titleTokens(title) {
  const tokens = normalizedTitle(title).split(' ').filter(Boolean);
  const core = tokens.filter(token => !GENERIC_TITLE_TOKENS.has(token));
  return core.length ? core : tokens;
}

export function titleSimilarity(left, right) {
  const a = normalizedTitle(left); const b = normalizedTitle(right);
  if (!a || !b) return null;
  if (a === b) return 'exact-title';
  const leftCore = titleTokens(left); const rightCore = titleTokens(right);
  if (leftCore.join(' ') === rightCore.join(' ')) return 'credential-qualified-title';
  const leftSet = new Set(leftCore); const rightSet = new Set(rightCore);
  const overlap = [...leftSet].filter(token => rightSet.has(token)).length;
  const union = new Set([...leftSet, ...rightSet]).size;
  return overlap >= 2 && union > 0 && overlap / union >= 0.75 ? 'similar-title' : null;
}

function hostOf(value) {
  if (!value) return null;
  try { return new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase(); } catch { return null; }
}

function refuseDuplicates(vault, title, url, allowDuplicate) {
  if (allowDuplicate) return;
  const host = hostOf(url);
  const matches = [];
  for (const facts of vault.allEntryFacts()) {
    const similarity = titleSimilarity(title, facts.title);
    const sameOrigin = Boolean(host && host === hostOf(facts.url));
    if (!similarity && !sameOrigin) continue;
    matches.push({ ref: refOfEntryId(facts.id), title: facts.title, url: displayUrl(facts.url), groupPath: [...facts.folderPath],
      reasons: [similarity, sameOrigin ? 'same-origin' : null].filter(Boolean) });
    if (matches.length >= MAX_MATCHES) break;
  }
  if (matches.length) {
    refuse('existing_entry_conflict', 'A matching entry already exists; reuse its exact reference instead of creating another entry', {
      matches, recommendedAction: 'Use update-from-clipboard with the intended exact reference and field label',
      duplicateOverride: 'Only use --allow-duplicate yes when the person explicitly wants a separate entry' });
  }
}

// --- argument checks ---------------------------------------------------------------------------------------------

function text(value, flag, limit) {
  if (typeof value !== 'string' || !value.trim() || value.length > limit || CONTROL_CHARACTERS.test(value)) {
    refuse('usage', `${flag} takes 1-${limit} printable characters`);
  }
  return value.trim();
}

function yes(value, flag) {
  if (value === undefined) return false;
  if (value !== 'yes') refuse('usage', `${flag} takes yes`);
  return true;
}

function bounded(value, flag, low, high, fallback) {
  if (value === undefined) return fallback;
  if (!/^[0-9]{1,4}$/u.test(value) || Number(value) < low || Number(value) > high) refuse('usage', `${flag} takes ${low}..${high}`);
  return Number(value);
}

// The entry origin APC stores: an https origin (or loopback http), from a URL that may carry a path.
function originOf(url) {
  if (url === undefined) return undefined;
  let parsed;
  try { parsed = new URL(url); } catch { refuse('url_invalid', '--url takes one https URL'); }
  const loopback = parsed.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(parsed.hostname);
  if ((parsed.protocol !== 'https:' && !loopback) || parsed.username || parsed.password) {
    refuse('url_invalid', '--url takes one https URL without credentials');
  }
  return parsed.origin;
}

// The folder a new entry goes to: --group-ref, else --group NAME under the root, else the agents' folder.
function folderFor(vault, options) {
  if (options['group-ref'] !== undefined && options.group !== undefined) refuse('usage', 'pass --group or --group-ref, not both');
  if (options['group-ref'] !== undefined) {
    const id = groupIdOf(options['group-ref'], '--group-ref');
    const tree = vault.folderTree();
    if (id === tree.root.id) return { id, name: tree.root.name, path: [] };
    const folder = tree.folders.find(item => item.id === id);
    if (!folder) refuse('folder_absent', 'no folder has that reference');
    return folder;
  }
  return vault.createFolderIn(options.group === undefined ? DEFAULT_GROUP : text(options.group, '--group', 64)).folder;
}

// --- clipboard leases --------------------------------------------------------------------------------------------

const leaseFile = state => path.join(state, 'clipboard-import-lease.json');

function readLease(state) {
  try { return JSON.parse(readFileSync(leaseFile(state), 'utf8')); } catch { return null; }
}

function leaseIdOf(handle) {
  const match = /^keevault-clipboard-import:\/\/v1\/([0-9a-f-]{36})$/u.exec(`${handle ?? ''}`);
  if (!match) refuse('usage', `--lease takes a ${LEASE_SCHEME}... reservation`);
  return match[1];
}

function claimedLease(state, handle, now) {
  if (handle === undefined) return null;
  const id = leaseIdOf(handle);
  const lease = readLease(state);
  if (!lease || lease.id !== id) refuse('lease_absent', 'that clipboard reservation was cancelled, used or never made');
  if (lease.expiresAt <= now()) refuse('lease_expired', 'the clipboard reservation expired; reserve again');
  return lease;
}

// Read the one plain-text item twice and keep it only when both reads agree.
async function clipboardValue(pasteboard, lease, expected) {
  let first; let second;
  try { first = await pasteboard.read(); second = await pasteboard.read(); }
  catch { refuse('clipboard_unavailable', 'the clipboard could not be read'); }
  const stable = second.changeCount === first.changeCount && second.text === first.text;
  second.text = null;
  if (lease && first.changeCount === lease.baseline) refuse('clipboard_not_copied', 'nothing was copied after the reservation; copy the value, then store it');
  if (!plainTextItem(first)) refuse('clipboard_not_plain_text', 'copy exactly one plain-text value');
  if (!stable) refuse('clipboard_unstable', 'the clipboard changed while it was read; copy again');
  const value = first.text;
  first.text = null;
  if (typeof value !== 'string' || value.length === 0) refuse('clipboard_empty', 'the clipboard holds no text');
  if (value.length > VALUE_LIMIT) refuse('clipboard_too_long', `the clipboard holds more than ${VALUE_LIMIT} characters`);
  const characters = [...value].length;
  if (expected !== null && characters !== expected) refuse('clipboard_length_mismatch', 'the clipboard does not hold the expected number of characters');
  return { value, characters, changeCount: first.changeCount };
}

async function clearAfterStore(pasteboard, changeCount) {
  try { return (await pasteboard.clearIfUnchanged(changeCount)).cleared === true; } catch { return false; }
}

// --- the terminal prompt for create-manual ------------------------------------------------------------------------

// The controlling terminal, or null when the command has none (a script, deck, an agent's pipe). The terminal is
// put back to normal on every way out: an answer, Ctrl-C, end of input, an error, exit, or a signal.
const RESTORE_SIGNALS = Object.freeze({ SIGINT: 2, SIGHUP: 1, SIGTERM: 15 });
export const defaultTerminal = Object.freeze({
  open() {
    let readFd; let writeFd;
    try { readFd = openSync('/dev/tty', 'r'); writeFd = openSync('/dev/tty', 'w'); }
    catch { if (readFd !== undefined) closeSync(readFd); return null; }
    if (!tty.isatty(readFd)) { closeSync(readFd); closeSync(writeFd); return null; }
    const input = new tty.ReadStream(readFd);
    const output = new tty.WriteStream(writeFd);
    const restore = () => { try { input.setRawMode(false); } catch { /* already restored */ } };
    const onSignal = signal => { restore(); process.exit(128 + RESTORE_SIGNALS[signal]); };
    process.once('exit', restore);
    for (const signal of Object.keys(RESTORE_SIGNALS)) process.once(signal, onSignal);
    return {
      ask: (prompt, { hidden = false } = {}) => askLine(input, output, prompt, hidden),
      close() {
        restore();
        process.removeListener('exit', restore);
        for (const signal of Object.keys(RESTORE_SIGNALS)) process.removeListener(signal, onSignal);
        input.destroy(); output.destroy();
      },
    };
  },
});

function askLine(input, output, prompt, hidden) {
  return new Promise((resolve, reject) => {
    let line = '';
    const finish = (error, value) => {
      input.removeListener('data', onData); input.removeListener('end', onEnd); input.removeListener('error', onEnd);
      try { input.setRawMode(false); } catch { /* the terminal went away */ }
      input.pause(); output.write('\n');
      if (error) reject(error); else resolve(value);
    };
    const onEnd = () => { line = ''; finish(new Error('cancelled')); };
    const onData = chunk => {
      for (const char of `${chunk}`) {
        if (char === '\r' || char === '\n') { finish(null, line); return; }
        if (char === '\u0003' || (char === '\u0004' && !line)) { line = ''; finish(new Error('cancelled')); return; }
        if (char === '\u007f' || char === '\b') {
          if (line) { line = [...line].slice(0, -1).join(''); if (!hidden) output.write('\b \b'); }
          continue;
        }
        if (char < ' ') continue;
        line += char;
        if (!hidden) output.write(char);
      }
    };
    input.setRawMode(true); input.setEncoding('utf8'); input.on('data', onData); input.once('end', onEnd); input.once('error', onEnd);
    input.resume();
    output.write(prompt);
  });
}

// --- organize ------------------------------------------------------------------------------------------------------

const ORGANIZE_FIELDS = Object.freeze({
  'group-create': { required: ['groupName'], optional: ['parentGroupRef', 'id'] },
  'group-rename': { required: ['groupRef', 'groupName'], optional: [] },
  'group-move': { required: ['groupRef', 'parentGroupRef'], optional: [] },
  'entry-move': { required: ['ref', 'targetGroupRef'], optional: ['expectedRevision'] },
  'entry-rename': { required: ['ref', 'title'], optional: ['expectedRevision'] },
  'entry-add-url': { required: ['ref', 'url'], optional: ['expectedRevision'] },
  'duplicate-merge': { required: ['sourceRef', 'targetRef'], optional: ['sourceRevision', 'targetRevision'] },
});

function readPlan(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file)) refuse('usage', '--file takes an absolute path to a plan');
  let fd;
  try { fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch { refuse('plan_unreadable', 'the plan file could not be opened (no symlinks)'); }
  let bytes;
  try {
    if (!fstatSync(fd).isFile()) refuse('plan_invalid', 'the plan must be a regular file');
    // Read at most one byte past the limit, so a file that grows after the check is still refused.
    const buffer = Buffer.alloc(PLAN_LIMIT_BYTES + 1);
    let size = 0;
    for (let read; size < buffer.length && (read = readSync(fd, buffer, size, buffer.length - size, null)) > 0;) size += read;
    if (size > PLAN_LIMIT_BYTES) refuse('plan_invalid', 'the plan must be a regular file of at most 128 KiB');
    bytes = buffer.subarray(0, size);
  } finally { closeSync(fd); }
  let plan;
  try { plan = JSON.parse(bytes.toString('utf8')); } catch { refuse('plan_invalid', 'the plan is not JSON'); }
  if (!plan || plan.version !== 1 || Object.keys(plan).some(key => !['version', 'operations'].includes(key))
    || !Array.isArray(plan.operations) || plan.operations.length < 1 || plan.operations.length > 500) {
    refuse('plan_invalid', 'a plan is {"version":1,"operations":[1..500 operations]}');
  }
  const aliases = new Set();
  plan.operations.forEach((operation, index) => {
    const shape = Object.hasOwn(ORGANIZE_FIELDS, `${operation?.action}`) ? ORGANIZE_FIELDS[operation.action] : null;
    const bad = message => refuse('plan_invalid', `operation ${index}: ${message}`);
    if (!shape) bad('unsupported action');
    const keys = Object.keys(operation).filter(key => key !== 'action');
    if (shape.required.some(key => !keys.includes(key)) || keys.some(key => ![...shape.required, ...shape.optional].includes(key))
      || keys.some(key => typeof operation[key] !== 'string')) bad('only its documented string fields');
    for (const key of ['ref', 'sourceRef', 'targetRef']) if (operation[key] !== undefined && !entryIdOfRef(operation[key])) bad(`${key} is not a keevault:// reference`);
    for (const key of ['groupRef', 'parentGroupRef', 'targetGroupRef']) {
      const value = operation[key];
      if (value === undefined) continue;
      if (value.startsWith('@') ? !ALIAS_RE.test(value.slice(1)) : !/^keevault-group:\/\/[A-Za-z0-9_-]{22}$/u.test(value)) bad(`${key} is malformed`);
    }
    for (const key of ['expectedRevision', 'sourceRevision', 'targetRevision']) if (operation[key] !== undefined && !REVISION_RE.test(operation[key])) bad(`${key} is malformed`);
    for (const key of ['title', 'groupName', 'url']) if (operation[key] !== undefined && (CONTROL_CHARACTERS.test(operation[key]) || operation[key].length > 2048)) bad(`${key} holds control characters or is too long`);
    if (operation.id !== undefined) {
      if (!ALIAS_RE.test(operation.id) || aliases.has(operation.id)) bad('group ids are unique names');
      aliases.add(operation.id);
    }
  });
  return { operations: plan.operations, sha256: createHash('sha256').update(bytes).digest('hex') };
}

// Apply the whole plan to the open vault, in memory; the caller saves once, or not at all on a dry run.
function applyPlan(vault, operations) {
  const aliases = new Map();
  const folderOf = value => {
    if (value === undefined) return undefined;
    if (value.startsWith('@')) {
      if (!aliases.has(value.slice(1))) refuse('plan_invalid', `${value} names no group created earlier in the plan`);
      return aliases.get(value.slice(1));
    }
    return groupIdOf(value, 'a group reference');
  };
  // A missing entry or a stale revision anywhere rejects the transaction before anything changes.
  const before = new Map(vault.allEntryFacts().map(facts => [facts.id, facts.revision]));
  operations.forEach((operation, index) => {
    for (const [refKey, revisionKey] of [['ref', 'expectedRevision'], ['sourceRef', 'sourceRevision'], ['targetRef', 'targetRevision']]) {
      if (operation[refKey] !== undefined && !before.has(entryIdOfRef(operation[refKey]))) {
        refuse('entry_absent', `operation ${index}: no entry has that reference`, { index });
      }
      if (operation[revisionKey] === undefined) continue;
      const current = before.get(entryIdOfRef(operation[refKey]));
      if (current !== operation[revisionKey]) refuse('revision_conflict', `operation ${index}: the entry changed since the plan was made`, { index });
    }
  });
  return operations.map((operation, index) => {
    const done = (status, reason) => ({ index, action: operation.action, status, ...(reason ? { reason } : {}) });
    try {
      switch (operation.action) {
        case 'group-create': {
          const result = vault.createFolderIn(operation.groupName, folderOf(operation.parentGroupRef));
          if (operation.id !== undefined) aliases.set(operation.id, result.folder.id);
          return { ...done(result.created ? 'applied' : 'unchanged'), groupRef: groupRefOf(result.folder.id) };
        }
        case 'group-rename': return done(vault.renameFolderById(folderOf(operation.groupRef), operation.groupName).changed ? 'applied' : 'unchanged');
        case 'group-move': return done(vault.moveFolderById(folderOf(operation.groupRef), folderOf(operation.parentGroupRef)).changed ? 'applied' : 'unchanged');
        case 'entry-move': return done(vault.moveEntryToFolder(entryIdOfRef(operation.ref), folderOf(operation.targetGroupRef)).changed ? 'applied' : 'unchanged');
        case 'entry-rename': {
          const id = entryIdOfRef(operation.ref);
          if (vault.entryFacts(id).title === operation.title) return done('unchanged');
          // A person's entry keeps the title they gave it; only the agent's own entries are renamed here.
          try { vault.updateEntry(id, { title: operation.title }, { agent: true }); } catch (error) {
            if (error?.code === 'broker_field_reserved') return done('deferred', 'person_title');
            throw error;
          }
          return done('applied');
        }
        case 'entry-add-url': return done(vault.addEntryUrl(entryIdOfRef(operation.ref), operation.url, { agent: true }).alreadyPresent ? 'unchanged' : 'applied');
        case 'duplicate-merge': return done('deferred', 'merge_unsupported');
        default: return refuse('plan_invalid', `operation ${index}: unsupported action`);
      }
    } catch (error) {
      if (error?.name === 'ApCBrokerVaultError') refuse(vaultCode(error.code), `operation ${index}: ${error.message}`, { index });
      throw error;
    }
  });
}

// --- the verbs -------------------------------------------------------------------------------------------------------

export async function runManage(action, args, { withVault, audit, reply, now, state,
  pasteboard = createPasteboard(), terminal = defaultTerminal,
  vaultKeyStatus = () => ({ vaultKey: 'absent', legacyMasterStored: false }) }) {
  const saved = async vault => { await vault.save(); };
  const writable = () => withVault({ write: true });
  try {
    if (action === 'status') {
      parse(args, []);
      let vault;
      try { vault = await withVault(); } catch (error) {
        if (error?.error === 'vault_not_bound') return await reply({ ok: true, action, broker: 'apc', enrolled: false,
          vaultKey: 'absent', legacyMasterStored: false, message: error.message });
        throw error;
      }
      // The vault may be open through another factor (APC_BROKER_PASSPHRASE) while the keychain is locked.
      let keyStatus;
      try { keyStatus = await vaultKeyStatus({ vaultPath: vault.filePath }); }
      catch { keyStatus = { vaultKey: 'unknown', legacyMasterStored: null }; }
      return await reply({ ok: true, action, broker: 'apc', enrolled: true, entries: vault.allEntryFacts().length,
        vaultKey: keyStatus.vaultKey, legacyMasterStored: keyStatus.legacyMasterStored, credentialValueExposed: false });
    }
    if (action === 'entry-info') {
      const { options } = parse(args, ['ref']);
      const vault = await withVault();
      const facts = vault.entryFacts(entryIdOf(options.ref));
      audit({ action, ref: options.ref, outcome: 'success' });
      // AGENTADDR01431 (ruling 5): an address-like entry's readable values, or that it is hidden, as `find` and `metadata` say.
      // credentialValueExposed stays false: an address the person lets the agent read is no credential.
      const described = vault.list().entries.find(row => row.id === facts.id) ?? { id: facts.id };
      return await reply({ ok: true, action, ...entryInfo(facts), credentialValueExposed: false, ...agentReading(vault, described) });
    }
    if (action === 'group-list') {
      parse(args, []);
      const vault = await withVault();
      const tree = vault.folderTree();
      const inventory = vault.allEntryFacts().map(entryInfo);
      const rootRef = groupRefOf(tree.root.id);
      audit({ action, outcome: 'success', groups: tree.folders.length, entries: inventory.length });
      return await reply({ ok: true, action, root: { ref: rootRef, name: tree.root.name },
        groups: tree.folders.map(folder => ({ ...groupShape(folder), parentRef: groupRefOf(folder.parentId), entries: folder.entries, subgroups: folder.subgroups })),
        rootEntries: inventory.filter(entry => entry.groupRef === rootRef), entryInventory: inventory, credentialValueExposed: false });
    }
    if (action === 'group-create') {
      const { options } = parse(args, ['name', 'parent-ref']);
      const vault = await writable();
      const parentId = options['parent-ref'] === undefined ? undefined : groupIdOf(options['parent-ref'], '--parent-ref');
      const result = vault.createFolderIn(text(options.name, '--name', 64), parentId);
      if (!result.created) refuse('group_exists', 'a folder with that name is already there; use its reference', { group: groupShape(result.folder) });
      await saved(vault);
      audit({ action, outcome: 'success' });
      return await reply({ ok: true, action, group: groupShape(result.folder), changed: true });
    }
    if (action === 'group-rename' || action === 'group-move') {
      const { options } = parse(args, action === 'group-rename' ? ['group-ref', 'name'] : ['group-ref', 'parent-ref']);
      const vault = await writable();
      const id = groupIdOf(options['group-ref'], '--group-ref');
      const result = action === 'group-rename' ? vault.renameFolderById(id, text(options.name, '--name', 64))
        : vault.moveFolderById(id, options['parent-ref'] === undefined ? undefined : groupIdOf(options['parent-ref'], '--parent-ref'));
      if (result.changed) await saved(vault);
      audit({ action, outcome: 'success', changed: result.changed });
      return await reply({ ok: true, action, group: groupShape(result.folder), changed: result.changed });
    }
    if (action === 'entry-move') {
      const { options } = parse(args, ['ref', 'group-ref']);
      const vault = await writable();
      const id = entryIdOf(options.ref);
      const result = vault.moveEntryToFolder(id, groupIdOf(options['group-ref'], '--group-ref'));
      if (result.changed) await saved(vault);
      audit({ action, ref: options.ref, outcome: 'success', changed: result.changed });
      return await reply({ ok: true, action, ...entryInfo(vault.entryFacts(id)), changed: result.changed, credentialValueExposed: false });
    }
    if (action === 'entry-add-url') {
      const { options } = parse(args, ['ref', 'url']);
      const vault = await writable();
      const id = entryIdOf(options.ref);
      const result = vault.addEntryUrl(id, text(options.url, '--url', 2048), { agent: true });
      if (!result.alreadyPresent) await saved(vault);
      audit({ action, ref: options.ref, outcome: 'success', alreadyPresent: result.alreadyPresent });
      return await reply({ ok: true, action, ref: options.ref, url: displayUrl(options.url), targetField: result.targetField,
        alreadyPresent: result.alreadyPresent, proposed: result.proposed, revision: vault.entryFacts(id).revision,
        ...(result.proposed ? { note: 'a site an agent adds is a proposal: nothing offers or fills the entry there until a person adds it as one of the entry\'s sites (in apc broker or a KeePass app)' } : {}) });
    }
    if (action === 'organize') {
      const { options } = parse(args, ['file', 'dry-run']);
      const dryRun = yes(options['dry-run'], '--dry-run');
      const plan = readPlan(options.file);
      const vault = dryRun ? await withVault() : await writable();
      const operations = applyPlan(vault, plan.operations);
      const counts = { applied: 0, unchanged: 0, deferred: 0 };
      for (const operation of operations) counts[operation.status] += 1;
      const committed = !dryRun && counts.applied > 0;
      if (committed) await saved(vault);
      audit({ action, outcome: 'success', planSha256: plan.sha256, dryRun, committed, ...counts });
      return await reply({ ok: true, action, dryRun, committed, counts, operations, planSha256: plan.sha256 });
    }
    if (action === 'create' || action === 'create-manual' || action === 'create-from-clipboard') {
      const flags = { create: ['title', 'url', 'username', 'group', 'group-ref', 'length', 'classes', 'allow-duplicate'],
        'create-manual': ['title', 'url', 'group', 'group-ref', 'allow-duplicate'],
        'create-from-clipboard': ['title', 'url', 'username', 'group', 'group-ref', 'allow-duplicate', 'lease', 'expected-characters'] }[action];
      const { options } = parse(args, flags);
      const title = text(options.title, '--title', 128);
      const origin = originOf(options.url);
      let username = options.username === undefined ? undefined : text(options.username, '--username', 256);
      const length = bounded(options.length, '--length', 16, 128, 32);
      const expected = options['expected-characters'] === undefined ? null : bounded(options['expected-characters'], '--expected-characters', 1, VALUE_LIMIT, null);
      const allowDuplicate = yes(options['allow-duplicate'], '--allow-duplicate');
      const lease = claimedLease(state, options.lease, now);
      let terminalHandle = null;
      if (action === 'create-manual') {
        terminalHandle = terminal.open();
        if (!terminalHandle) refuse('terminal_required', 'type the value in your own terminal, or add the entry in apc broker (TUI)');
      }
      try {
        const vault = await writable();
        const folder = folderFor(vault, options);
        // The duplicate check comes before any value is read or typed.
        refuseDuplicates(vault, title, origin, allowDuplicate);
        let password; let clipboard = null;
        if (action === 'create') ({ password } = generatePassword({ length, ...classesOf(options.classes) }));
        if (action === 'create-from-clipboard') { clipboard = await clipboardValue(pasteboard, lease, expected); password = clipboard.value; clipboard.value = null; }
        if (action === 'create-manual') {
          let typedName; let first; let second;
          try {
            // The title is the caller's text: no control characters reach the person's terminal.
            typedName = await terminalHandle.ask(`Username for ${title.replace(CONTROL_CHARACTERS, '')} (Enter for none): `);
            first = await terminalHandle.ask('Password (hidden): ', { hidden: true });
            second = await terminalHandle.ask('Password again (hidden): ', { hidden: true });
          } catch { refuse('cancelled', 'nothing was saved'); }
          if (!first) refuse('value_empty', 'nothing was typed; nothing was saved');
          if (first !== second) refuse('value_mismatch', 'the two entries differ; nothing was saved');
          if (typedName) username = typedName.slice(0, 256);
          password = first; first = null; second = null;
        }
        if (password.length > VALUE_LIMIT) refuse('value_too_long', `a value holds at most ${VALUE_LIMIT} characters`);
        const characters = [...password].length;
        const created = vault.createEntry({ type: 'login', title, origin, username, password,
          tags: action === 'create' ? ['agent-managed', GENERATED_TAG] : ['agent-managed'] }, { agent: true });
        password = null;
        vault.moveEntryToFolder(created.entry.id, folder.id);
        await saved(vault);
        const ref = refOfEntryId(created.entry.id);
        const cleared = clipboard ? await clearAfterStore(pasteboard, clipboard.changeCount) : null;
        if (lease) rmSync(leaseFile(state), { force: true });
        audit({ action, ref, outcome: 'success', ...(clipboard ? { clipboardCleared: cleared } : {}) });
        return await reply({ ok: true, action, ref, title, url: displayUrl(origin), groupRef: groupRefOf(folder.id), groupPath: [...folder.path],
          ...(action === 'create' ? { passwordLength: characters } : {}),
          ...(clipboard ? { clipboardCharacters: clipboard.characters, clipboardCleared: cleared, newerClipboardPreserved: !cleared, reservationUsed: Boolean(lease) } : {}),
          credentialValueExposed: false });
      } finally { terminalHandle?.close(); }
    }
    if (action === 'update-from-clipboard') {
      const { options } = parse(args, ['ref', 'field-label', 'replace', 'expected-revision', 'lease', 'expected-characters']);
      const id = entryIdOf(options.ref);
      const label = text(options['field-label'], '--field-label', 64);
      const replace = yes(options.replace, '--replace');
      if (replace && options['expected-revision'] === undefined) refuse('usage', '--replace yes needs --expected-revision (from entry-info)');
      const expected = options['expected-characters'] === undefined ? null : bounded(options['expected-characters'], '--expected-characters', 1, VALUE_LIMIT, null);
      const lease = claimedLease(state, options.lease, now);
      const vault = await writable();
      const facts = vault.entryFacts(id);
      const existing = facts.customFields.some(field => field.label === label);
      if (existing && !replace) {
        refuse('field_exists', 'the field already exists; pass --replace yes with the --expected-revision shown', { fieldLabel: label, revision: facts.revision });
      }
      if (replace && options['expected-revision'] !== facts.revision) {
        refuse('revision_conflict', 'the entry changed since its revision was read; read it again', { revision: facts.revision });
      }
      const clipboard = await clipboardValue(pasteboard, lease, expected);
      let result;
      try { result = vault.storeSecretField(id, label, clipboard.value, { replace, agent: true }); } finally { clipboard.value = null; }
      await saved(vault);
      const after = vault.entryFacts(id);
      const cleared = await clearAfterStore(pasteboard, clipboard.changeCount);
      if (lease) rmSync(leaseFile(state), { force: true });
      audit({ action, ref: options.ref, field: label, outcome: 'success', clipboardCleared: cleared });
      return await reply({ ok: true, action, ref: options.ref, fieldLabel: label, ...result, stored: true, revision: after.revision,
        agentManaged: after.agentManaged, clipboardCharacters: clipboard.characters, clipboardCleared: cleared,
        newerClipboardPreserved: !cleared, reservationUsed: Boolean(lease), credentialValueExposed: false });
    }
    if (action === 'clipboard-import-begin') {
      const { options } = parse(args, ['ttl']);
      const ttlSeconds = bounded(options.ttl, '--ttl', 5, 60, 30);
      const current = readLease(state);
      if (current && current.expiresAt > now()) refuse('clipboard_busy', 'another clipboard import is reserved; finish or cancel it first');
      let baseline;
      try { baseline = (await pasteboard.state()).changeCount; } catch { refuse('clipboard_unavailable', 'the clipboard could not be read'); }
      const lease = { id: randomUUID(), baseline, expiresAt: now() + ttlSeconds * 1000 };
      const temporary = `${leaseFile(state)}.${process.pid}.tmp`;
      writeFileSync(temporary, JSON.stringify(lease), { mode: 0o600 });
      renameSync(temporary, leaseFile(state));
      audit({ action, outcome: 'success', ttlSeconds });
      return await reply({ ok: true, action, clipboardImportLease: `${LEASE_SCHEME}${lease.id}`, expiresAt: new Date(lease.expiresAt).toISOString(), ttlSeconds });
    }
    if (action === 'clipboard-import-cancel') {
      const { options } = parse(args, ['lease']);
      const id = leaseIdOf(options.lease);
      const current = readLease(state);
      const cancelled = Boolean(current && current.id === id);
      if (cancelled) rmSync(leaseFile(state), { force: true });
      audit({ action, outcome: 'success', cancelled });
      return await reply({ ok: true, action, cancelled });
    }
    if (action === 'rotate') {
      const { options } = parse(args, ['ref', 'length', 'classes']);
      const id = entryIdOf(options.ref);
      const vault = await writable();
      const result = vault.rotatePassword(id, { length: bounded(options.length, '--length', 16, 128, 32), ...classesOf(options.classes) });
      await saved(vault);
      audit({ action, ref: options.ref, outcome: 'success' });
      return await reply({ ok: true, action, ref: options.ref, passwordLength: result.passwordLength, revision: vault.entryFacts(id).revision,
        providerUpdated: false, credentialValueExposed: false });
    }
    return refuse('usage', `unknown action: ${action}`);
  } catch (error) {
    // The vault's own refusals keep their meaning with the broker prefix dropped (field_exists, folder_absent, ...).
    if (error?.name === 'ApCBrokerVaultError') refuse(vaultCode(error.code), error.message);
    throw error;
  }
}

// The vault's refusals keep their meaning with the broker prefix dropped; a read-only save reads as the binding does.
const vaultCode = code => (code === 'broker_read_only' ? 'vault_read_only' : code.replace(/^broker_/u, ''));
