// APC Broker — relay-only transfer approval and deliberate Keychain enrollment.
// Transfer approval never launches an OS dialog. The private transfer owner
// holds the pinned request while apc relay authenticates the human decision.
// Keychain enrollment is a separate, explicit one-time setup command.
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { homedir } from 'node:os';
import path from 'node:path';
import { resolveLegacyApcPaths } from './apc-paths.mjs';
import { loadApcSettings } from './apc-settings.mjs';
import { vaultEnv } from './apc-owner-env.mjs';
// HOSTEDSWITCH C3: the broker's own settings file is not read (nor written) on the hosted service.
import { isHosted } from './apc-hosted.mjs';
import { brokerDenialDetails } from './apc-broker-denial.mjs';
import { loadBinding } from './apc-broker-binding.mjs';
import { deriveVaultKey, parseVaultKeyFrame, vaultKeyFrame } from './apc-vault-key.mjs';
import { readVaultKeyFile, removeVaultKeyFile, vaultKeyFileState, vaultKeyStoreHosted, vaultKeyStorePlatform,
  writeVaultKeyFile } from './apc-vault-key-store.mjs';
import { insideVaultKeyStore } from './apc-protected-paths.mjs';
export { VaultKey } from './apc-vault-key.mjs';

export const APC_BROKER_CONFIRM_SCHEMA = 'apc-broker-confirm.v1';
const KEYCHAIN_SERVICE = 'apc-broker-vault';
const VAULT_KEY_CHECK = fileURLToPath(new URL('./apc-vault-key-check.mjs', import.meta.url));
export const BROKER_RELAY_REQUIRED_MESSAGE = 'Human approval requires the Relay tab in the app or TUI; start apc relay to open it.';

// Compatibility export: desktop/SSH/CI/environment flags cannot enable GUI
// approval. No console inspection or OS process is needed.
export function hasNativeApprovalGui() { return false; }

export class ApCBrokerConfirmError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ApCBrokerConfirmError';
    this.code = code;
    Object.assign(this, brokerDenialDetails(code), { message });
  }
}

function fail(code, message) {
  throw new ApCBrokerConfirmError(code, message);
}

export function brokerStateRoot() {
  return resolveLegacyApcPaths({ home: homedir }).brokerRoot;
}

function settingsPath() {
  return path.join(brokerStateRoot(), 'settings.json');
}

/** Load the broker settings (missing file = defaults). */
export function loadBrokerSettings() {
  if (isHosted()) return Object.freeze({ transferConfirmation: 'off' });
  try {
    const parsed = JSON.parse(readFileSync(settingsPath(), 'utf8'));
    return Object.freeze({
      transferConfirmation: parsed.transferConfirmation === 'on' ? 'on' : 'off',
    });
  } catch {
    return Object.freeze({ transferConfirmation: 'off' });
  }
}

/** Persist the broker settings (bounded surface, no secrets). */
export function saveBrokerSettings({ transferConfirmation }) {
  if (isHosted()) fail('hosted_refused', 'settings are not written on the hosted service');
  if (transferConfirmation !== 'on' && transferConfirmation !== 'off') {
    fail('broker_settings_invalid', 'transferConfirmation must be "on" or "off"');
  }
  mkdirSync(brokerStateRoot(), { recursive: true, mode: 0o700 });
  writeFileSync(settingsPath(), `${JSON.stringify({
    transferConfirmation,
    savedAt: new Date().toISOString(),
  }, null, 2)}\n`, { mode: 0o600 });
  return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, transferConfirmation });
}

// ---------------------------------------------------------------------------
// Login-password verification: stdin-only, no elevation performed, no
// timestamp cached (-k), no argv exposure.
// ---------------------------------------------------------------------------
// Kept for the standalone password-verification API. Transfers never call it.
function runProcess(command, args, { input, timeout = 15_000 } = {}) {
  return new Promise(resolve => {
    let child, timer;
    const finish = result => { clearTimeout(timer); resolve(result); };
    try {
      child = spawn(command, args, { stdio: ['pipe', 'ignore', 'ignore'] });
      timer = setTimeout(() => { child.kill('SIGKILL'); finish({ status: null }); }, timeout);
      child.once('error', () => finish({ status: null }));
      child.once('close', status => finish({ status }));
      child.stdin.on('error', () => {}); child.stdin.end(input);
    } catch { finish({ status: null }); }
  });
}

export async function verifyLoginPassword(password, { validator } = {}) {
  if (typeof password !== 'string' || password.length === 0) return false;
  if (typeof validator === 'function') return await validator(password);
  if (process.platform !== 'darwin') return false;
  const result = await runProcess('sudo', ['-S', '-k', 'true'], { input: `${password}\n`, timeout: 15_000 });
  return result.status === 0;
}

/** Select the terminal relay; never render approval UI or consume a password.
 * Explicit settings are the private owner's policy decision. Legacy callers
 * without that decision follow the modern transferMode, never the legacy
 * transferConfirmation preference. A clipboard yank has no pinned transaction
 * for the relay to approve; protected modes must use the private-transfer API.
 */
export async function confirmTransfer({ settings, env = process.env } = {}) {
  let effective;
  try {
    if (!settings) {
      const mode = loadApcSettings().broker.transferMode;
      if (mode === 'off') {
        return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, allowed: true, mode: 'off' });
      }
      return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, allowed: false, mode: 'on',
        code: 'broker_relay_required',
        reason: 'broker_relay_required', message: 'Direct clipboard copying cannot satisfy the configured transfer protection.',
        action: 'Use brokerPrivateCopy or brokerPrivateFill for a private transfer, and approve any human step through apc relay in your terminal.' });
    }
    effective = settings;
  } catch {
    return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, allowed: false, mode: 'on',
      code: 'broker_settings_unavailable', ...brokerDenialDetails('broker_settings_unavailable') });
  }
  if (effective.transferConfirmation !== 'on') {
    return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, allowed: true, mode: 'off' });
  }
  return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, allowed: false, mode: 'on',
    code: 'broker_relay_required', ...brokerDenialDetails('broker_relay_required'), message: BROKER_RELAY_REQUIRED_MESSAGE,
    ...((env.CI && env.CI !== 'false' && env.CI !== '0') ? { noninteractive: true } : {}) });
}

// ---------------------------------------------------------------------------
// Keychain enrollment (the copied advancement).
// The stored value is the vault's derived key — SHA-256 of the master, which is
// KDBX's own password hash — never the master. Items written before OSKEY28 held
// the master itself under KEYCHAIN_SERVICE; the first unlock migrates them.
// ---------------------------------------------------------------------------
const VAULT_KEY_SERVICE = 'apc-vault-key';

function keychainAccount(vaultPath) {
  return path.resolve(vaultPath);
}

function selectedKeychainPath(keychainPath) {
  const selected = keychainPath ?? path.join(homedir(), 'Library', 'Keychains', 'login.keychain-db');
  if (typeof selected !== 'string' || !path.isAbsolute(selected)) {
    fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
  }
  return selected;
}

function keyOpensVault(vaultPath, key, keyFile) {
  // Callers are synchronous. The child performs exactly one KDBX load, receives
  // the derived key only over stdin, and emits neither values nor native errors.
  const env = { ...process.env, NODE_OPTIONS: '--max-old-space-size=3072' };
  for (const name of ['APC_BROKER_PASSPHRASE', 'APC_BROKER_KEYFILE', 'APC_BROKER_VAULT']) delete env[name];
  const checked = spawnSync(process.execPath, [VAULT_KEY_CHECK, vaultPath, ...(keyFile ? [keyFile] : [])], {
    input: vaultKeyFrame(key), timeout: 60_000, stdio: ['pipe', 'ignore', 'ignore'], env,
  });
  return checked.status === 0;
}

function validationKeyFile({ vaultPath, keychainPath, keyFile }) {
  if (keyFile !== undefined) return keyFile;
  // All existing callers pass the vault path unchanged. Recover the second
  // factor only from its exact binding (or the broker's key-file variable);
  // isolated keychains never consult either.
  if (keychainPath !== undefined) return undefined;
  const binding = loadBinding();
  return binding.vaultPath && path.resolve(binding.vaultPath) === path.resolve(vaultPath)
    ? binding.keyFile || undefined : vaultEnv('APC_BROKER_KEYFILE') || undefined;
}

// Metadata and deletion never request a value. Ruby with interaction disabled
// deletes both item shapes (trusting Ruby, or only security(1)) without a dialog.
function keychainItemOperation(operation, { vaultPath, keychainPath }, service) {
  const script = String.raw`
require 'fiddle/import'
module K
  extend Fiddle::Importer
  dlload '/System/Library/Frameworks/Security.framework/Security'
  extern 'int SecKeychainSetUserInteractionAllowed(char)'
  extern 'int SecKeychainOpen(char*, void*)'
  extern 'int SecKeychainGetStatus(void*, void*)'
  extern 'int SecKeychainFindGenericPassword(void*, unsigned int, char*, unsigned int, char*, void*, void*, void*)'
  extern 'int SecKeychainItemDelete(void*)'
end
exit 77 unless K.SecKeychainSetUserInteractionAllowed(0) == 0
out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
exit 77 unless K.SecKeychainOpen(ARGV[0], out) == 0
keychain = Fiddle::Pointer::new(out[0, Fiddle::SIZEOF_VOIDP].unpack1('J'))
status = Fiddle::Pointer.malloc(4)
exit 77 unless K.SecKeychainGetStatus(keychain, status) == 0
exit 77 unless (status[0, 4].unpack1('I') & 3) == 3
item = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
service, account = ARGV[1], ARGV[2]
result = K.SecKeychainFindGenericPassword(keychain, service.bytesize, service, account.bytesize, account, nil, nil, item)
if result == 0 && ARGV[3] == 'delete'
  result = K.SecKeychainItemDelete(Fiddle::Pointer::new(item[0, Fiddle::SIZEOF_VOIDP].unpack1('J')))
end
exit 44 if result == -25300
exit 78 if [-25293, -25308, -25244].include?(result)
exit(result == 0 ? 0 : 77)
`;
  return spawnSync('/usr/bin/ruby', ['--disable-gems', '-e', script,
    selectedKeychainPath(keychainPath), service, keychainAccount(vaultPath), operation], {
    timeout: 15_000, stdio: ['ignore', 'ignore', 'ignore'],
    env: { ...process.env, RUBYOPT: '', RUBYLIB: '', GEM_HOME: '', GEM_PATH: '' },
  }).status;
}

const removed = status => status === 0 || status === 44;

/** The stored derived key, or null when there is none or it is not a key frame. */
function storedVaultKey(options) {
  let value;
  try { value = keychainValue(options, VAULT_KEY_SERVICE); } catch (error) {
    // A present item whose value is not a readable text frame is malformed, not a
    // locked keychain: fall back to a stored master. A locked keychain still refuses.
    if (keychainItemOperation('status', options, VAULT_KEY_SERVICE) === 0) return null;
    throw error;
  }
  return value === null ? null : parseVaultKeyFrame(`${value}\n`);
}

function sameKey(a, b) {
  const left = a.bytes(), right = b.bytes();
  try { return timingSafeEqual(left, right); }
  finally { left.fill(0); right.fill(0); }
}

// A NEW item, never `add -U`: creating an item needs no authorization, while
// changing an existing item's access list raises a password dialog. The trust
// list is the one enrollment has always used, so the dialog-free Ruby reader
// reads it. security(1) takes the command on stdin, keeping the key off argv.
function storeAndVerifyKey(options, key) {
  // security(1) adds to the default keychain when the named one is unusable.
  if (options.keychainPath !== undefined && !existsSync(selectedKeychainPath(options.keychainPath))) return false;
  // security(1) cannot disable interaction: run it only on a keychain the probe found unlocked.
  const existing = keychainItemOperation('status', options, VAULT_KEY_SERVICE);
  if (existing !== 0 && existing !== 44) return false;
  if (existing === 0) {
    // Idempotent: a concurrent unlock may already have stored this same key.
    let current = null;
    try { current = storedVaultKey(options); } catch { return false; }
    if (current && sameKey(current, key)) return true;
    if (!removed(keychainItemOperation('delete', options, VAULT_KEY_SERVICE))) return false;
  }
  const q = value => `"${value.replace(/([\\"\n])/gu, '\\$1')}"`;
  const frame = vaultKeyFrame(key).slice(0, -1);
  spawnSync('/usr/bin/security', ['-i'], {
    input: `add-generic-password -s ${q(VAULT_KEY_SERVICE)} -a ${q(keychainAccount(options.vaultPath))} -T /usr/bin/security -T /usr/bin/ruby -w ${q(frame)}${options.keychainPath ? ` ${q(selectedKeychainPath(options.keychainPath))}` : ''}\n`,
    timeout: 30_000, stdio: ['pipe', 'ignore', 'ignore'],
  });
  let stored = null;
  try { stored = storedVaultKey(options); } catch { return false; }
  return Boolean(stored) && sameKey(stored, key);
}

// ---------------------------------------------------------------------------
// Linux: APC's own key store (apc-vault-key-store.mjs),
// never an OS key store (owner ruling, memory vault-master-simple-os-neutral.md). Only the
// derived key frame is stored, after it opened the vault. The master is typed once at a
// hidden prompt on the person's own terminal; never argv, env, stdout, a log or a journal.
// Windows keeps refusing until an ACL check exists (never DPAPI or Credential Manager), and so
// do the other platforms.
// ---------------------------------------------------------------------------
function failVaultLocked() {
  fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
}

/** The master, typed once at a hidden prompt on the person's terminal (/dev/tty, echo off).
 *  The prompt goes to the terminal and the answer comes back over this child's stdout pipe:
 *  never argv, env or this process's stdout. Returns { status, stdout }; a non-zero status
 *  is a cancel. Without a terminal it refuses: enroll is the person's own act. */
export function terminalMasterPrompt({ vaultPath, stdinIsTTY = Boolean(process.stdin.isTTY) } = {}) {
  if (!stdinIsTTY || !existsSync('/bin/sh') || !existsSync('/dev/tty')) {
    fail('broker_keychain_unavailable', 'apc broker enroll asks for the vault master at a hidden prompt in your own terminal; run it there');
  }
  const prompt = `APC Broker: vault master for ${path.basename(vaultPath)} (typing is hidden; APC stores only a key derived from it)`;
  const script = 'trap \'stty echo </dev/tty\' EXIT INT TERM HUP; printf \'%s: \' "$1" >/dev/tty; '
    + 'stty -echo </dev/tty || exit 1; IFS= read -r answer </dev/tty || exit 1; printf \'\\n\' >/dev/tty; printf \'%s\' "$answer"';
  const answered = spawnSync('/bin/sh', ['-c', script, 'apc-broker-enroll', prompt], {
    timeout: 300_000, stdio: ['inherit', 'pipe', 'inherit'], encoding: 'utf8',
    env: { PATH: '/usr/bin:/bin', LANG: process.env.LANG ?? 'C' } });
  return { status: answered.status, stdout: answered.stdout ?? '' };
}
// The 0.10.14.5 name; the graphical dialogs are gone.
export const linuxPassphraseDialog = terminalMasterPrompt;

// One-time migration from 0.10.14.4-0.10.14.5, which kept the derived key in the freedesktop
// Secret Service: unenroll removes that item. Only `search` (no --unlock, its stdout, which
// would carry the value, sent to /dev/null; the item's attributes arrive on stderr) and `clear`
// run; nothing is stored, looked up or read back. A locked keyring may show its own unlock
// prompt for the clear: unenroll is the person's own command.
const SECRET_TOOL = '/usr/bin/secret-tool';
const SECRET_SERVICE_ITEM = ['service', 'apc-vault-key'];

/** secret-tool runner for that migration: spawnSync-shaped { status, stdout, stderr }. */
export function runSecretTool(args, { input, discardStdout = false } = {}) {
  if (!existsSync(SECRET_TOOL)) return { status: null, stdout: '', stderr: '' };
  const result = spawnSync(SECRET_TOOL, args, {
    input, encoding: 'utf8', timeout: 30_000,
    stdio: [input === undefined ? 'ignore' : 'pipe', discardStdout ? 'ignore' : 'pipe', 'pipe'],
  });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function oldSecretServiceItemPresent(vaultPath, secretTool) {
  let found;
  try { found = secretTool(['search', ...SECRET_SERVICE_ITEM, 'account', keychainAccount(vaultPath)], { discardStdout: true }); }
  catch { return false; }
  return found?.status === 0
    && `${found.stderr ?? ''}`.split('\n').includes(`attribute.account = ${keychainAccount(vaultPath)}`);
}

function removeOldSecretServiceItem(vaultPath, secretTool) {
  if (!oldSecretServiceItemPresent(vaultPath, secretTool)) return 'absent';
  try { secretTool(['clear', ...SECRET_SERVICE_ITEM, 'account', keychainAccount(vaultPath)]); } catch { /* re-checked below */ }
  return oldSecretServiceItemPresent(vaultPath, secretTool) ? 'kept' : 'removed';
}

function enrollOwnStore({ vaultPath, keyFile, passphrase: enteredPassphrase, passphraseDialog, env }) {
  if (vaultKeyStoreHosted(env)) {
    fail('broker_keychain_unavailable', 'the hosted service never stores a vault key');
  }
  if (typeof vaultPath !== 'string' || !vaultPath.startsWith('/')) {
    fail('broker_input_invalid', 'enroll requires the absolute vault path');
  }
  const secondFactor = validationKeyFile({ vaultPath, keyFile });
  if (insideVaultKeyStore(vaultPath, { env }) || (secondFactor && insideVaultKeyStore(secondFactor, { env }))) {
    fail('broker_input_invalid', 'the vault and its key file cannot live in APC\'s key directory');
  }
  const dialog = enteredPassphrase === undefined ? passphraseDialog({ vaultPath })
    : { status: 0, stdout: enteredPassphrase };
  if (!dialog || dialog.status !== 0) {
    fail('broker_enroll_cancelled', 'enrollment was cancelled');
  }
  const passphrase = enteredPassphrase === undefined
    ? `${dialog.stdout ?? ''}`.replace(/\r?\n$/u, '') : enteredPassphrase;
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    fail('broker_enroll_invalid', 'an empty passphrase cannot be enrolled');
  }
  const key = deriveVaultKey(passphrase);
  try {
    if (!keyOpensVault(vaultPath, key, secondFactor)) {
      fail('broker_enroll_invalid', 'the passphrase does not unlock the vault');
    }
    if (!writeVaultKeyFile({ vaultPath, key, env })) {
      fail('broker_enroll_failed', 'APC\'s key directory refused the key');
    }
  } finally { key.destroy(); }
  // The key is read only for the vault the binding names (H5); say so when this one is not it.
  let bound = false;
  try { const binding = loadBinding({ env }); bound = Boolean(binding.vaultPath) && path.resolve(binding.vaultPath) === keychainAccount(vaultPath); }
  catch { bound = false; }
  return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, enrolled: true, stored: 'derived-key',
    vaultPath: keychainAccount(vaultPath), service: VAULT_KEY_SERVICE, store: 'apc-key-file', boundVault: bound,
    legacyMasterStored: false });
}

/** Value-free status, with no unlock attempt, migration or value read. */
export function vaultKeyStatus({ vaultPath, keychainPath, platform = process.platform, env = process.env } = {}) {
  if (vaultKeyStorePlatform(platform) && typeof vaultPath === 'string' && path.isAbsolute(vaultPath)) {
    // Presence only: the answer never carries the key or the key file's path.
    const state = vaultKeyFileState({ vaultPath, env });
    if (state === 'locked') failVaultLocked();
    return Object.freeze({ vaultKey: state === 'derived-key' ? 'derived-key' : 'absent', legacyMasterStored: false });
  }
  if (platform !== 'darwin' || typeof vaultPath !== 'string' || !path.isAbsolute(vaultPath)) {
    return Object.freeze({ vaultKey: 'absent', legacyMasterStored: false });
  }
  const options = { vaultPath, keychainPath };
  const key = keychainItemOperation('status', options, VAULT_KEY_SERVICE);
  const legacy = keychainItemOperation('status', options, KEYCHAIN_SERVICE);
  if (![0, 44].includes(key) || ![0, 44].includes(legacy)) {
    fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
  }
  return Object.freeze({ vaultKey: key === 0 ? 'derived-key' : legacy === 0 ? 'legacy-master' : 'absent',
    legacyMasterStored: legacy === 0 });
}

/** Retrieve the enrolled vault key without ever allowing Keychain UI: a VaultKey,
 * the master an older enrollment stored (when it cannot be migrated), or null.
 * A legacy master migrates only after its derived key opens the vault and reads
 * back stored; only then is the master's item deleted. Any failure keeps today's
 * behaviour. A locked keychain throws broker_vault_locked. */
export function keychainPassphrase({ vaultPath, keychainPath, keyFile, storeKey = storeAndVerifyKey,
  platform = process.platform, env = process.env } = {}) {
  if (vaultKeyStorePlatform(platform)) {
    if (typeof vaultPath !== 'string' || !path.isAbsolute(vaultPath)) return null;
    const found = readVaultKeyFile({ vaultPath, env });
    if (found.state === 'locked') failVaultLocked();
    return found.state === 'ok' ? found.key : null;
  }
  if (platform !== 'darwin') return null;
  if (typeof vaultPath !== 'string' || !path.isAbsolute(vaultPath)) return null;
  const options = { vaultPath, keychainPath, keyFile };
  const key = storedVaultKey(options);
  const masterStored = keychainItemOperation('status', options, KEYCHAIN_SERVICE) === 0;
  if (key && !masterStored) return key;
  // Both stored: finish a migration whose deletion was refused. Only a stored key
  // that opens the vault authorizes deleting the master's item; a stale one is
  // replaced from the master below.
  if (key && keyOpensVault(vaultPath, key, validationKeyFile(options))) {
    keychainItemOperation('delete', options, KEYCHAIN_SERVICE);
    return key;
  }
  if (!masterStored) return null;
  const legacy = keychainValue(options, KEYCHAIN_SERVICE);
  if (legacy === null) return key;
  const derived = deriveVaultKey(legacy);
  if (!keyOpensVault(vaultPath, derived, validationKeyFile(options))) return legacy;
  if (!storeKey(options, derived)) return legacy;
  keychainItemOperation('delete', options, KEYCHAIN_SERVICE);
  return derived;
}

/** Enroll the vault into the login keychain. The master arrives via the native
 *  hidden-answer dialog — never argv/stdout — and only its derived key is stored. */
export function enrollVaultPassphrase({ vaultPath, keychainPath, passphrase: enteredPassphrase, keyFile,
  platform = process.platform, passphraseDialog = terminalMasterPrompt, env = process.env } = {}) {
  if (vaultKeyStorePlatform(platform)) {
    return enrollOwnStore({ vaultPath, keyFile, passphrase: enteredPassphrase, passphraseDialog, env });
  }
  if (platform !== 'darwin') {
    fail('broker_keychain_unavailable', 'keychain enrollment is macOS-only');
  }
  if (typeof vaultPath !== 'string' || !vaultPath.startsWith('/')) {
    fail('broker_input_invalid', 'enroll requires the absolute vault path');
  }
  const dialog = enteredPassphrase === undefined ? spawnSync('osascript', [
    '-e', 'display dialog "APC Broker: vault passphrase for '
      + `${path.basename(vaultPath)} (APC stores only a key derived from it)" `
      + 'default answer "" with hidden answer buttons {"Cancel", "Enroll"} '
      + 'default button "Enroll" with icon caution',
    '-e', 'text returned of result',
  ], { timeout: 120_000, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' })
    : { status: 0, stdout: enteredPassphrase };
  if (dialog.status !== 0) {
    fail('broker_enroll_cancelled', 'enrollment was cancelled');
  }
  const passphrase = enteredPassphrase === undefined
    ? `${dialog.stdout ?? ''}`.replace(/\r?\n$/u, '') : enteredPassphrase;
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    fail('broker_enroll_invalid', 'an empty passphrase cannot be enrolled');
  }
  const key = deriveVaultKey(passphrase);
  if (!keyOpensVault(vaultPath, key, validationKeyFile({ vaultPath, keychainPath, keyFile }))) {
    fail('broker_enroll_invalid', 'the passphrase does not unlock the vault');
  }
  const options = { vaultPath, keychainPath };
  if (!storeAndVerifyKey(options, key)) fail('broker_enroll_failed', 'the keychain refused the item');
  const legacyGone = removed(keychainItemOperation('delete', options, KEYCHAIN_SERVICE));
  return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, enrolled: true, stored: 'derived-key',
    vaultPath: keychainAccount(vaultPath), service: VAULT_KEY_SERVICE, legacyMasterStored: !legacyGone });
}

/** Read one enrolled item's value without ever allowing Keychain UI.
 * Null means absent. A locked keychain, ACL that needs interaction, or an
 * unavailable noninteractive reader throws broker_vault_locked. The optional
 * keychainPath lets isolated fixtures select only their own temporary keychain.
 * The value travels only over the private child pipe into the engine. */
function keychainValue({ vaultPath, keychainPath } = {}, service) {
  const selectedKeychain = selectedKeychainPath(keychainPath);
  // security(1) cannot suppress all Keychain authentication dialogs. Its read
  // cannot follow a status-only preflight: the lock or item ACL may change.
  // macOS's system Ruby supplies Fiddle without installing a compiler/runtime.
  // Disable interaction before opening the selected keychain, check its status,
  // then keep interaction disabled for the actual read in that SAME process.
  // Missing Ruby/Fiddle or any unsupported API fails closed; never fall back to
  // osascript, an installer, or another potentially interactive read. The one
  // exception is exit 78 below: an unlocked keychain whose item trusts only
  // /usr/bin/security, which that tool then reads without a dialog.
  const script = String.raw`
require 'fiddle/import'
module K
  extend Fiddle::Importer
  dlload '/System/Library/Frameworks/Security.framework/Security'
  extern 'int SecKeychainSetUserInteractionAllowed(char)'
  extern 'int SecKeychainOpen(char*, void*)'
  extern 'int SecKeychainGetStatus(void*, void*)'
  extern 'int SecKeychainFindGenericPassword(void*, unsigned int, char*, unsigned int, char*, void*, void*, void*)'
  extern 'int SecKeychainItemFreeContent(void*, void*)'
end
exit 77 unless K.SecKeychainSetUserInteractionAllowed(0) == 0
out = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
exit 77 unless K.SecKeychainOpen(ARGV[0], out) == 0
keychain = Fiddle::Pointer.new(out[0, Fiddle::SIZEOF_VOIDP].unpack1('J'))
status = Fiddle::Pointer.malloc(4)
exit 77 unless K.SecKeychainGetStatus(keychain, status) == 0
exit 77 unless (status[0, 4].unpack1('I') & 3) == 3
length = Fiddle::Pointer.malloc(4)
data = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP)
service, account = ARGV[1], ARGV[2]
result = K.SecKeychainFindGenericPassword(keychain, service.bytesize, service, account.bytesize, account, length, data, nil)
exit 44 if result == -25300
exit 78 if result == -25293 || result == -25308
exit 77 unless result == 0
value = Fiddle::Pointer.new(data[0, Fiddle::SIZEOF_VOIDP].unpack1('J'))
begin
  STDOUT.write('APCKC1:' + [value[0, length[0, 4].unpack1('I')]].pack('m0') + "\n")
ensure
  K.SecKeychainItemFreeContent(nil, value)
end
`;
  const found = spawnSync('/usr/bin/ruby', ['--disable-gems', '-e', script,
    selectedKeychain, service, keychainAccount(vaultPath)], {
    timeout: 15_000, stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8',
    // Ambient Ruby options must not execute code before interaction is disabled.
    env: { ...process.env, RUBYOPT: '', RUBYLIB: '', GEM_HOME: '', GEM_PATH: '' },
  });
  if (found.status === 44) return null;
  // 78: the keychain is unlocked and readable (checked above, in the same Ruby
  // process), but the item's access list does not trust Ruby. Items enrolled
  // before 5 Oct 2026 trust only /usr/bin/security, the tool that created them,
  // so read with that tool: on an unlocked keychain an item's own trusted
  // application reads it without any dialog. A locked keychain (77) never
  // reaches this branch.
  if (found.status === 78) return trustedToolValue(selectedKeychain, service, keychainAccount(vaultPath));
  if (found.status !== 0) fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
  // Only a framed, strictly decoded, non-empty value is accepted; any other success output refuses.
  const framed = typeof found.stdout === 'string' ? /^APCKC1:([A-Za-z0-9+/]+={0,2})\n?$/u.exec(found.stdout) : null;
  let value = null;
  if (framed) {
    // Canonical base64 only (Node's decoder is lenient), and a leading BOM is part of the value.
    const bytes = Buffer.from(framed[1], 'base64');
    if (bytes.toString('base64') === framed[1]) {
      try { value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch { value = null; }
    }
  }
  if (typeof value !== 'string' || !value.trim()) fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
  return value;
}

/** Read an enrolled item with the application its access list trusts
 *  (/usr/bin/security). Called only after the Ruby preflight found the
 *  keychain unlocked and readable. The value travels only over the pipe. */
function trustedToolValue(keychain, service, account) {
  const read = spawnSync('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account, '-w', keychain], {
    timeout: 15_000, stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8',
  });
  if (read.status !== 0 || typeof read.stdout !== 'string') fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
  // security -w prints the stored value and one newline.
  const value = read.stdout.endsWith('\n') ? read.stdout.slice(0, -1) : read.stdout;
  if (!value.trim() || value.includes('\n')) fail('broker_vault_locked', brokerDenialDetails('broker_vault_locked').message);
  return value;
}

/** Forget the enrolled items (the derived key and any older master) for a vault. */
export function unenrollVaultPassphrase({ vaultPath, keychainPath, platform = process.platform, secretTool = runSecretTool,
  env = process.env } = {}) {
  if (vaultKeyStorePlatform(platform)) {
    if (typeof vaultPath !== 'string' || !path.isAbsolute(vaultPath)) {
      fail('broker_input_invalid', 'unenroll requires the absolute vault path');
    }
    // Hosted: nothing is read, written or asked of any key store.
    if (vaultKeyStoreHosted(env)) {
      return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, removed: false, vaultPath: keychainAccount(vaultPath) });
    }
    const file = removeVaultKeyFile({ vaultPath, env });
    // One-time migration: the Secret Service item 0.10.14.4-0.10.14.5 stored for this vault.
    const secretService = platform === 'linux' ? removeOldSecretServiceItem(vaultPath, secretTool) : 'absent';
    return Object.freeze({ schema: APC_BROKER_CONFIRM_SCHEMA, removed: file.removed || secretService === 'removed',
      keyFileRemoved: file.removed, secretServiceItem: secretService, vaultPath: keychainAccount(vaultPath) });
  }
  if (platform !== 'darwin') {
    fail('broker_keychain_unavailable', 'keychain enrollment is macOS-only');
  }
  if (typeof vaultPath !== 'string' || !path.isAbsolute(vaultPath)) {
    fail('broker_input_invalid', 'unenroll requires the absolute vault path');
  }
  const options = { vaultPath, keychainPath };
  const key = keychainItemOperation('delete', options, VAULT_KEY_SERVICE);
  const legacy = keychainItemOperation('delete', options, KEYCHAIN_SERVICE);
  return Object.freeze({
    schema: APC_BROKER_CONFIRM_SCHEMA,
    removed: removed(key) && removed(legacy) && (key === 0 || legacy === 0),
    vaultPath: keychainAccount(vaultPath),
  });
}
