// Opt-in test instrumentation at the KDBX protected-value boundary. Production
// has no guarded values, call scopes or policy state. This is a tripwire for
// executable release coverage, not an authorization mechanism.
import { AsyncLocalStorage, executionAsyncId } from 'node:async_hooks';
import assert from 'node:assert/strict';

const enabled = process.env.APC_SITELOCK_TEST_READ_GUARD === '1';
const calls = new AsyncLocalStorage();
const registered = new WeakMap();
const guardedMaps = new WeakSet();
const metadata = new Set(['Title', 'URL', 'APC Type', 'APC Origin Source',
  'APC Captured From', 'APC Verified', 'KP2A_HideFromAutoFill']);

export function siteLockReadChecked(entry) {
  if (enabled && entry?.id) calls.getStore()?.checked.set(entry.id, executionAsyncId());
}

export function withVaultMetadataRead(label, read) {
  if (!enabled || !metadata.has(label)) return read();
  const current = calls.getStore();
  return calls.run({ checked: current?.checked ?? new Map(), internal: 'descriptor metadata' }, read);
}

// Native discovery reads URL/type/search metadata before selecting a credential.
// Native usernames and other saved values still require the actual lock check.
export function withNativeDiscoveryRead(label, read) {
  if (!['Title', 'URL', 'APC Type', 'KP2A_HideFromAutoFill'].includes(label) && !/^KP2A_URL(?:_\d+)?$/u.test(label)) return read();
  return withVaultCustodyRead('native discovery metadata', read);
}

export function withVaultCustodyRead(reason, read) {
  if (!enabled) return read();
  const current = calls.getStore();
  return calls.run({ checked: current?.checked ?? new Map(), internal: reason }, read);
}

function guardValue(entry, label, value) {
  if (!value || typeof value !== 'object') return;
  if (registered.has(value)) {
    assert.equal(registered.get(value), entry.uuid.id, 'protected value reused across entries without an entry-specific guard');
    return;
  }
  let guarded = false;
  for (const method of ['getText', 'getBinary']) {
    const decode = Reflect.get(value, method);
    if (typeof decode !== 'function') continue;
    Object.defineProperty(value, method, { configurable: true, value: function (...args) {
      assert.equal(this, value, 'protected decoder receiver changed');
      const current = calls.getStore();
      assert.ok(current?.internal || current?.checked.get(entry.uuid.id) === executionAsyncId(),
        `protected read without a same-chain site lock check: ${entry.uuid.id} / ${label}`);
      return Reflect.apply(decode, this, args);
    } });
    guarded = true;
  }
  if (guarded) registered.set(value, entry.uuid.id);
}

export function guardVaultEntryReads(entry) {
  if (!enabled) return;
  for (const [label, value] of entry.fields) guardValue(entry, label, value);
  // Replacements and native authoring writes are guarded before their first
  // read too, even when there is no intervening public vault call.
  const fields = entry.fields;
  if (guardedMaps.has(fields)) return;
  const set = fields.set;
  Object.defineProperty(fields, 'set', { configurable: true, value: function (label, value) {
    guardValue(entry, label, value);
    return Reflect.apply(set, this, [label, value]);
  } });
  guardedMaps.add(fields);
}

export function guardVaultDatabaseReads(db) {
  if (!enabled || !db) return;
  for (const entry of db.getDefaultGroup().allEntries()) guardVaultEntryReads(entry);
}

// Each public call starts empty. A check in a previous call or before an await
// cannot authorize a later decoder. KDBX encryption/merge and the local digest
// audit stay inside custody; their reads do not deliver credential values.
export function installVaultReadGuard(prototype) {
  if (!enabled) return;
  const internal = new Set(['save', 'refresh', 'audit', 'privateTransferStore']);
  for (const [name, descriptor] of Object.entries(Object.getOwnPropertyDescriptors(prototype))) {
    if (name === 'constructor' || typeof descriptor.value !== 'function') continue;
    const original = descriptor.value;
    Object.defineProperty(prototype, name, { ...descriptor, value: function (...args) {
      return calls.run({ checked: new Map(), internal: internal.has(name) ? name : null },
        () => Reflect.apply(original, this, args));
    } });
  }
}
