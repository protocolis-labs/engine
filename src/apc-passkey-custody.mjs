// A passkey's private key leaves the vault only through the broker's passkey op (src/apc-passkey-broker.mjs), never
// through a value route: fill, private fill, copy, paste, transfer, a reference, the credentials CLI or a TUI copy.
// Released, its private key would sign in anywhere, and (PASSKEYTRUST) its record's vaultTag would let a guess at the
// vault passphrase be checked offline. Every value route refuses these fields with `broker_passkey_field_unreleasable`.
export const PASSKEY_FIELD = 'APC Passkey';
// The passkey op's own read (revealValue's fourth argument); no other caller passes it.
export const PASSKEY_RECORD_READ = Symbol('apc passkey record read');

// The broker's own record, and a KeePassXC/KeeVault passkey's private key (KPEX_PASSKEY_PRIVATE_KEY_PEM), however spelt.
export function isPasskeyKeyField(label) {
  if (typeof label !== 'string') return false;
  const name = label.normalize('NFKC').trim().toLowerCase();
  return name.replace(/\s+/gu, ' ') === 'apc passkey' || name.startsWith('kpex_passkey_private_key');
}

export function refusePasskeyKeyField(label) {
  if (isPasskeyKeyField(label)) {
    throw Object.assign(new Error('a passkey\'s private key is used only by brokerPasskey: no value route releases it'),
      { code: 'broker_passkey_field_unreleasable' });
  }
}
