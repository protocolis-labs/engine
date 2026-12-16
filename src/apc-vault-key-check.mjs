// Private subprocess: preserve the synchronous Keychain API while validating
// one derived key with one asynchronous KDBX load. No value or error is emitted.
import { readFileSync } from 'node:fs';
import { ApCBrokerVault } from './apc-broker-vault.mjs';
import { parseVaultKeyFrame } from './apc-vault-key.mjs';

try {
  const key = parseVaultKeyFrame(readFileSync(0, 'utf8'));
  if (!key) process.exit(64);
  const vault = await ApCBrokerVault.open(process.argv[2], {
    passphrase: key, readOnly: true,
    ...(process.argv[3] ? { keyFile: process.argv[3] } : {}),
  });
  vault.lock();
} catch { process.exit(77); }
