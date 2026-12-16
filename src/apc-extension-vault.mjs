// Production-only lazy vault opening; tests inject fixture handles, never this function.
export async function openExtensionVault() {
  const { loadBinding } = await import('./apc-broker-binding.mjs');
  const { keychainPassphrase } = await import('./apc-broker-confirm.mjs');
  const { ApCBrokerVault } = await import('./apc-broker-vault.mjs');
  const binding = loadBinding();
  if (!binding?.vaultPath) throw Error('vault_unavailable');
  let passphrase = process.env.APC_BROKER_PASSPHRASE || null;
  try {
    passphrase ??= keychainPassphrase({ vaultPath: binding.vaultPath });
    if (!passphrase) throw Error('vault_unavailable');
    return await ApCBrokerVault.open(binding.vaultPath, { passphrase,
      ...(binding.keyFile ? { keyFile: binding.keyFile } : {}), readOnly: !binding.writable });
  } catch { throw Error('vault_unavailable'); }
  finally { passphrase = null; }
}
// Each service owns a cache. Serial service queues and guarded saves avoid shared-handle mutation races.
export function cachedExtensionVault(openVault = openExtensionVault) {
  let cached, opening, closed = false;
  const get = async () => {
    if (closed) throw Error('vault_unavailable');
    if (!cached?.isOpen) {
      opening ??= Promise.resolve().then(openVault);
      try { cached = await opening; if (closed) { if (cached?.isOpen) cached.lock(); cached = null; throw Error('vault_unavailable'); } } finally { opening = null; }
    }
    return cached;
  };
  get.close = () => { closed = true; if (cached?.isOpen) cached.lock(); cached = null; };
  return get;
}
