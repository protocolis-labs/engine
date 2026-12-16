// Person-only adapter for the unlocked Protocolis entry profile. The browser
// supplies its already-held KDBX password hash; plaintext passwords and saved
// values never enter this route or its replies.
import { acquireBindingLock, loadBinding } from './apc-broker-binding.mjs';
import { ApCBrokerVault } from './apc-broker-vault.mjs';
import { VaultKey } from './apc-vault-key.mjs';
import { brokerLockSite } from './apc-broker-site.mjs';
const refuse = (status, code, message) => { throw Object.assign(new Error(message), { status, code }); };

export async function brokerProfileSiteLock(input, options = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)
      || Object.keys(input).some(key => !['entryId', 'passwordHash', 'expectedOrigin', 'locked'].includes(key))
      || typeof input.entryId !== 'string' || !input.entryId.length || input.entryId.length > 128
      || typeof input.passwordHash !== 'string' || !/^[A-Za-z0-9+/]{43}=$/u.test(input.passwordHash)
      || typeof input.expectedOrigin !== 'string' || input.expectedOrigin.length > 2048
      || (Object.hasOwn(input, 'locked') && typeof input.locked !== 'boolean'))
    refuse(400, 'invalid_request', 'Invalid site lock request.');
  const bytes = Buffer.from(input.passwordHash, 'base64');
  if (bytes.length !== 32 || bytes.toString('base64') !== input.passwordHash)
    refuse(400, 'invalid_request', 'Invalid site lock request.');
  let release, vault;
  try {
    release = acquireBindingLock(options);
    const binding = loadBinding(options);
    if (!binding.vaultPath) refuse(409, 'vault_unbound', 'Bind a vault in Broker first.');
    if (Object.hasOwn(input, 'locked') && !binding.writable)
      refuse(403, 'vault_read_only', 'The bound vault is read-only.');
    try {
      vault = await ApCBrokerVault.open(binding.vaultPath, { passphrase: new VaultKey(bytes),
        ...(binding.keyFile ? { keyFile: binding.keyFile } : {}), readOnly: !Object.hasOwn(input, 'locked') });
    } catch { refuse(403, 'vault_unlock_failed', 'Reopen the bound vault before changing its site lock.'); }
    let entry;
    try { entry = vault.list().entries.find(row => row.id === input.entryId); }
    catch { refuse(404, 'entry_missing', 'This entry is no longer in the bound vault.'); }
    if (!entry) refuse(404, 'entry_missing', 'This entry is no longer in the bound vault.');
    if ((entry.origin ?? '') !== input.expectedOrigin)
      refuse(409, 'entry_changed', 'The saved website changed. Refresh this profile before changing its lock.');
    if (Object.hasOwn(input, 'locked')) {
      vault.setSiteLock(input.entryId, input.locked, { who: 'local-owner', channel: 'broker-app' });
      await vault.save();
      entry = vault.list().entries.find(row => row.id === input.entryId);
    }
    return { ok: true, locked: entry.siteLocked === true, site: entry.siteLockSite ?? brokerLockSite(entry.origin), savedSite: brokerLockSite(entry.origin), writable: binding.writable === true };
  } catch (error) {
    if (error.status) throw error;
    refuse(503, 'site_lock_failed', 'The site lock could not be saved. Refresh this profile and try again.');
  } finally { bytes.fill(0); vault?.lock(); release?.(); }
}
