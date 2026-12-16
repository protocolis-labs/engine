// Both forms of proof must unlock the current bound KDBX before the PIN changes.
import { acquireBindingLock, boundVaultId, loadBinding } from './apc-broker-binding.mjs';
import { ApCBrokerVault } from './apc-broker-vault.mjs';
import { VaultKey } from './apc-vault-key.mjs';
import { setBrokerPin } from './apc-settings.mjs';

const refuse = (status, code, message) => { throw Object.assign(new Error(message), { status, code }); };

export async function changeBrokerPin(pin, { masterPassword, vaultKey, boundVaultId: expectedId, ...options } = {}) {
  if (pin !== null && (typeof pin !== 'string' || !/^\d{4}$/u.test(pin)))
    refuse(400, 'settings_invalid', 'The relay PIN must be exactly four digits, or null to clear it.');
  const usingSession = vaultKey !== undefined;
  if (usingSession && (masterPassword !== undefined || typeof expectedId !== 'string' || !expectedId ||
      typeof vaultKey !== 'string' || vaultKey.length !== 44 || !/^[A-Za-z0-9+/]{43}=$/u.test(vaultKey)))
    refuse(400, 'invalid_request', 'Invalid vault credential.');
  if (!usingSession && (typeof masterPassword !== 'string' || !masterPassword.length || masterPassword.length > 8192))
    refuse(400, 'master_password_required', 'Enter the bound vault’s master password to change the relay PIN.');
  // Serializes the binding check with a concurrent rebind and with another
  // PIN change. Never fall back to an environment-selected or cached vault.
  const release = acquireBindingLock(options);
  let vault, sessionKey;
  try {
    const binding = loadBinding(options);
    if (!binding.vaultPath) refuse(409, 'vault_not_bound', 'Bind a KDBX vault in Broker before configuring the relay PIN.');
    if (expectedId !== undefined && expectedId !== boundVaultId(binding))
      refuse(409, 'vault_binding_changed', 'The bound vault changed. Review the binding and try again.');
    if (usingSession) {
      const bytes = Buffer.from(vaultKey, 'base64');
      try {
        if (bytes.length !== 32 || bytes.toString('base64') !== vaultKey) refuse(400, 'invalid_request', 'Invalid vault credential.');
        sessionKey = new VaultKey(bytes);
      } finally { bytes.fill(0); }
    }
    try {
      vault = await ApCBrokerVault.open(binding.vaultPath, {
        passphrase: sessionKey ?? masterPassword, ...(binding.keyFile ? { keyFile: binding.keyFile } : {}), readOnly: true,
      });
    } catch {
      // Never expose a password, key-file contents, a path, or a KDBX exception.
      refuse(403, 'master_password_invalid', 'The bound vault could not be unlocked. Check its master password and key file.');
    }
    return setBrokerPin(pin, options);
  } finally {
    sessionKey?.destroy();
    vaultKey = undefined;
    vault?.lock();
    masterPassword = undefined;
    release();
  }
}
