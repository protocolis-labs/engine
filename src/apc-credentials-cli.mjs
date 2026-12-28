import { siteLockDecision } from './apc-broker-site-lock.mjs';
import { releaseBrokerValue } from './apc-broker-value-release.mjs';
// TERMDELIV28: `apc credentials` — the terminal half of the retired KeeVault agent-broker, on APC's bound vault.
// The same verbs and value-free receipts its callers already use (mailctl's internal-copy/-run/-release, agents'
// `fill --target terminal`), and its keevault:// references: a KeeVault reference is the vault entry's UUID in
// base64url, and APC's bound vault is that same KDBX file, so every saved reference resolves unchanged.
// A value leaves only toward the caller-selected command: on its stdin (newline-terminated by default, or raw), on an
// inherited fd 3 (raw), or typed into a pseudo-terminal after an exact prompt. Never argv, the environment, stdout, a
// receipt or the audit. The command's own output is not relayed. Slots hold a reference, never a value: an
// internal-run reads the value at that moment, provided the entry is still the revision the copy saw; one use each.
import { assertBrokerEntrySite, brokerReservedField } from './apc-broker-site.mjs';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, chmodSync, lstatSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { personalEntryType } from './apc-broker-personal.mjs';
import { mayHoldAgentValues } from './apc-broker-personal-policy.mjs';
import { assertVaultFence, readVaultFenceTokenDigest } from './apc-vault-fence.mjs';

export const SLOT_SCHEME = 'apc-credential-slot://v1/';
export const SLOT_TTL_MS = 10 * 60_000;
export const RUN_TIMEOUT_MS = 600_000;
const PROMPT_TIMEOUT_MS = 60_000;
const PROMPT_WINDOW_BYTES = 4096;
const FIND_LIMIT = 25;
// The engine's own deny list for children (apc-identity-kernel's DAEMON_ENV_DENY): the vault master passphrase, key
// file and vault path never reach a delivered command, on any transport.
export const CHILD_ENV_DENY = Object.freeze(new Set(['APC_BROKER_PASSPHRASE', 'APC_BROKER_KEYFILE', 'APC_BROKER_VAULT']));
export const childEnv = (env = process.env) => Object.fromEntries(Object.entries(env).filter(([key]) => !CHILD_ENV_DENY.has(key)));
const TRANSPORTS = Object.freeze(['stdin', 'stdin-raw', 'fd3', 'pty-prompt']);
// pty-prompt runs COMMAND on a pseudo-terminal through the system Python's pty module (script(1) refuses a socket
// for its input, which is what Node's pipes are): COMMAND's terminal output comes back on stdout, and what arrives
// on stdin is typed into the terminal. The helper never sees anything but bytes; it exits with COMMAND's status.
export const PTY_HELPER = String.raw`
import os, pty, select, sys
pid, fd = pty.fork()
if pid == 0:
    try:
        os.execvp(sys.argv[1], sys.argv[1:])
    finally:
        os._exit(127)
inputs = [fd, 0]
while True:
    try:
        ready = select.select(inputs, [], [])[0]
    except InterruptedError:
        continue
    if fd in ready:
        try:
            data = os.read(fd, 4096)
        except OSError:
            data = b''
        if not data:
            break
        os.write(1, data)
    if 0 in ready:
        data = os.read(0, 4096)
        if data:
            os.write(fd, data)
        else:
            inputs = [fd]
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
sys.exit(code if code >= 0 else 1)
`;

class CredentialRefusal extends Error {
  constructor(error, message, extra = null) { super(message); this.error = error; this.extra = extra; }
}
// extra: value-free facts a caller acts on (an existing reference, the current revision, duplicate candidates).
export const refuse = (error, message, extra = null) => { throw new CredentialRefusal(error, message, extra); };

// keevault://<22 base64url characters> is a KDBX entry UUID; kdbxweb names entries by standard base64 with padding.
export function entryIdOfRef(ref) {
  const match = /^keevault:\/\/([A-Za-z0-9_-]{22})$/u.exec(`${ref ?? ''}`);
  if (!match) return null;
  return `${match[1].replace(/-/gu, '+').replace(/_/gu, '/')}==`;
}
export function refOfEntryId(id) {
  return `keevault://${`${id}`.replace(/=+$/u, '').replace(/\+/gu, '-').replace(/\//gu, '_')}`;
}

const USAGE = `apc credentials — terminal and CLI delivery from the bound broker vault (value-free receipts, except that
find, metadata and entry-info show the values of a saved address, email or phone number, and a person's home and
work address, that the person left readable)

  apc credentials find WORDS...
  apc credentials metadata --ref keevault://REF [--field-label 'EXACT LABEL']
  apc credentials fill --ref keevault://REF --target browser --origin https://EXACT-ORIGIN [--field-label 'EXACT LABEL']
      (the focused field of that tab in the person's browser, through the KeeVault extension; the entry's own URL only;
       with Site binding off, the --origin asked, saved site or not; a site lock still binds)
  apc credentials fill --ref keevault://REF --target terminal [--field-label 'EXACT LABEL']
      [--transport stdin|stdin-raw|fd3|pty-prompt] [--prompt 'EXACT PROMPT'] [--timeout SECONDS] -- COMMAND [ARGS...]
  apc credentials rotation-stage --ref REF --operation ID [--encoding base64url|base64|raw32] [--field-label LABEL] [--timeout SECONDS] -- COMMAND [ARGS...]
  apc credentials rotation-reopen --ref REF --operation ID [--field-label LABEL] [--timeout SECONDS] -- COMMAND [ARGS...]
  apc credentials rotation-complete|rotation-reverse|rotation-retire --ref REF --operation ID [--field-label LABEL]
  apc credentials rotation-status --ref REF [--operation ID] [--field-label LABEL]
  On Linux, the stage command reads the original on FD 3 and writes the replacement on FD 4.
  Each frame ends at EOF: raw32 is 32 bytes, base64 is 44 padded bytes, base64url is 43 unpadded bytes.
  The protected vault field uses base64 for base64 mode and base64url for base64url or raw32.
  After a lost reply, query status with the same operation ID. Repeating a staged request reuses its version.
  The reopen command reads original on FD 3 and replacement on FD 4, including after promotion.
  Complete promotes the replacement. Reverse restores the original. Retire closes the rollback window.

  apc credentials enroll --ref REF --field-label LABEL --operation ID
  apc credentials enroll-status --ref REF --field-label LABEL --operation ID
  Enroll accepts 1–4,096 original bytes on inherited FD 3 through EOF and creates a protected field.
  After a failure before commit, status reports fresh_attempt and the same operation can start a fresh attempt.
  After commit, status recovers the receipt. Replay with the same destination and bytes returns the identical receipt.
  A replay checks equality with the enrolled bytes, which can confirm guesses at short keys.
  EOF ends an in-range frame, including when a producer closes after a partial write.
  Terminal fill and internal-run with --transport fd3 deliver the current raw bytes of an enrolled or raw32-rotated key.
  Rotation promotion delivers the replacement. Reversal restores the original. Rotation requires a 32-byte key.

  apc credentials internal-copy --ref keevault://REF [--field-label 'EXACT LABEL']
  apc credentials internal-status --slot ${SLOT_SCHEME}OPAQUE
  apc credentials internal-run --slot ${SLOT_SCHEME}OPAQUE [--transport ...] [--timeout SECONDS] -- COMMAND [ARGS...]
  apc credentials internal-release --slot ${SLOT_SCHEME}OPAQUE

The field is Password unless --field-label names another. stdin is newline-terminated; stdin-raw and fd3 are not.
pty-prompt types the value and Enter once COMMAND's terminal output shows the exact prompt. COMMAND's output is not
relayed; the receipt says whether it exited 0 (targetSucceeded). A slot is one-use, expires after 10 minutes, and
refuses an entry changed since the copy. Every release follows the broker's settings: under transfer mode off a
saved credential is released; a card, bank account or address, and any mode or sobriety route that calls for a
reviewer or a person, is refused (terminal releases cannot be approved through apc relay yet).
`;

export function parse(argv, flags, { repeatable = [] } = {}) {
  const options = {}; const positionals = []; let command = null;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--') { command = argv.slice(index + 1); break; }
    if (arg.startsWith('--')) {
      const name = arg.slice(2);
      if (!flags.includes(name)) refuse('usage', `unknown argument: ${arg}`);
      const value = argv[index + 1];
      if (typeof value !== 'string' || value.startsWith('--')) refuse('usage', `${arg} takes a value`);
      if (repeatable.includes(name)) (options[name] ??= []).push(value); else options[name] = value;
      index += 1; continue;
    }
    positionals.push(arg);
  }
  return { options, positionals, command };
}

function fieldOf(options) {
  const field = options['field-label'] ?? 'Password';
  if (!field || field.length > 64) refuse('usage', '--field-label takes one exact label');
  // CARDTYPECASE: APC's own fields (the broker's passkey among them) are never released, on any target.
  if (brokerReservedField(field)) refuse('broker_field_reserved', 'APC\'s own fields (APC ..., the broker\'s passkey among them) are never released');
  return field;
}

function timeoutOf(options, fallback = RUN_TIMEOUT_MS) {
  if (options.timeout === undefined) return fallback;
  if (!/^[1-9][0-9]{0,4}$/u.test(options.timeout)) refuse('usage', '--timeout takes whole seconds');
  return Number(options.timeout) * 1000;
}

function deliveryOf(options, command) {
  const transport = options.transport ?? 'stdin';
  if (!TRANSPORTS.includes(transport)) refuse('usage', `--transport is one of ${TRANSPORTS.join(', ')}`);
  if (transport === 'pty-prompt' && !options.prompt) refuse('usage', 'pty-prompt needs --prompt');
  if (transport !== 'pty-prompt' && options.prompt !== undefined) refuse('usage', '--prompt belongs to pty-prompt');
  if (!Array.isArray(command) || !command.length || !command[0]) refuse('usage', 'name the command after --');
  return { transport, prompt: options.prompt ?? null, command, timeoutMs: timeoutOf(options) };
}

const terminalDestination = delivery => delivery.transport === 'fd3' ? { kind: 'terminal-fd3' } : undefined;

async function deliverTerminal(deliverTo, delivery, value, vault, entryId) {
  try {
    return await deliverTo({ ...delivery, value }, { beforeRelease: () => checkTerminalSiteLock(vault, entryId) });
  } finally {
    if (Buffer.isBuffer(value)) value.fill(0);
  }
}

// The entry's value-free revision: its modification time and field labels (a changed value moves the time).
function revisionOf(descriptor) {
  return createHash('sha256').update(JSON.stringify({ modifiedAt: descriptor.modifiedAt, fields: descriptor.fields.map(field => field.label) }))
    .digest('hex').slice(0, 16);
}

function refIdOf(ref) {
  const id = entryIdOfRef(ref);
  if (!id) refuse('ref_invalid', 'pass --ref keevault://REFERENCE (from apc credentials find)');
  return id;
}

function entryOf(vault, ref) {
  const id = refIdOf(ref);
  const descriptor = vault.list().entries.find(entry => entry.id === id);
  if (!descriptor) refuse('entry_absent', 'no entry in the bound vault has that reference');
  return descriptor;
}

// The broker's own settings decide a terminal release, as they decide a page fill (owner, 28 Oct 2026). Under off a
// saved credential goes where it was asked, as a page fill does under off; a personal entry (card, bank account,
// address) still needs a person. A terminal command carries no page evidence, so it never passes the tiered rules on
// its own: every mode or sobriety route that calls for a reviewer or a person refuses until a terminal release can be
// parked for apc relay. Nothing here becomes an automatic pass.
export function terminalReleaseGate(broker, entry, destinationOrigin) {
  if (entry?.siteLocked === true) {
    try { assertBrokerEntrySite(entry, destinationOrigin); }
    catch { return { allowed: false, error: 'broker_site_locked', reason: 'site_locked' }; }
  }
  const mode = releaseModeGate(broker);
  if (mode) return mode;
  if (personalEntryType(entry?.type)) return { allowed: false, error: 'broker_relay_required', reason: 'personal_entry' };
  return { allowed: true };
}

// Terminal spawn/prompt waits happen after extraction. Recheck at the actual
// pipe/fd/PTY handoff, without placing a callback or value in a child argument.
function checkTerminalSiteLock(vault, entryId) {
  const entry = vault.list().entries.find(row => row.id === entryId);
  if (!entry) refuse('entry_absent', 'the entry is gone');
  try { siteLockDecision(entry, undefined); }
  catch (error) {
    if (error?.code === 'broker_site_locked') requireRelease({ allowed: false, error: error.code, reason: 'site_locked' });
    throw error;
  }
}

// The part of the decision that needs no entry, checked before the vault is unlocked: null when the mode releases.
export function releaseModeGate(broker) {
  if (!broker || typeof broker.transferMode !== 'string') return { allowed: false, error: 'broker_settings_unavailable' };
  if (broker.transferMode === 'off') return null;
  const route = broker.transferMode === 'sobriety' ? `sobriety:${broker.sobrietyPolicy}:${broker.sobrietyEscalation}` : broker.transferMode;
  if (broker.transferMode === 'sobriety' && broker.sobrietyPolicy === 'tiered' && broker.sobrietyEscalation === 'none') {
    return { allowed: false, error: 'broker_sobriety_unavailable', reason: 'terminal_destination', route };
  }
  return { allowed: false, error: 'broker_relay_required', reason: 'terminal_destination', route };
}

function requireRelease(gate) {
  if (!gate || gate.allowed) return;
  const why = gate.error === 'broker_site_locked' ? 'This credential is locked to its saved site'
    : gate.reason === 'personal_entry' ? 'A card, bank account or address needs a person for any release'
    : gate.error === 'broker_settings_unavailable' ? 'The broker settings could not be read'
    : `The broker settings (${gate.route}) need a reviewer or a person for this release, and a terminal release cannot be approved through apc relay yet`;
  throw Object.assign(new CredentialRefusal(gate.error, `${why}. Nothing was sent.`), { gate });
}

async function defaultBrokerSettings() {
  const { loadApcSettings } = await import('./apc-settings.mjs');
  return loadApcSettings().broker;
}

function siteOf(origin) {
  try { return origin ? new URL(origin).host : null; } catch { return null; }
}

// The retired broker's find showed scheme and host as `url`; callers written for it still read that.
function originDisplay(origin) {
  try { return origin ? `${new URL(origin).protocol}//${new URL(origin).host}` : ''; } catch { return ''; }
}

// Runs COMMAND and hands it the value once. A late lock refusal stops the child
// before writing and rejects with fixed, value-free guidance.
export function deliver({ command, value, transport, prompt, timeoutMs }, { launch = spawn, python = '/usr/bin/python3', env = process.env, beforeRelease } = {}) {
  return new Promise((resolve, reject) => {
    let secret = value;
    let releaseError = null;
    let child, timedOut = false, promptSeen = transport !== 'pty-prompt', settled = false, delivered = false;
    let timer = null, promptTimer = null, killer = null;
    const finish = result => {
      if (settled) return; settled = true; secret = null;
      clearTimeout(timer); clearTimeout(promptTimer); clearTimeout(killer);
      if (releaseError) reject(releaseError); else resolve(result);
    };
    const stop = () => {
      try { child?.kill('SIGTERM'); } catch { /* already gone */ }
      killer = setTimeout(() => { try { child?.kill('SIGKILL'); } catch { /* already gone */ } }, 5_000);
    };
    const cleanEnv = childEnv(env);
    try {
      if (transport === 'pty-prompt') {
        child = launch(python, ['-I', '-c', PTY_HELPER, ...command], { stdio: ['pipe', 'pipe', 'ignore'], env: cleanEnv });
      } else if (transport === 'fd3') {
        child = launch(command[0], command.slice(1), { stdio: ['ignore', 'ignore', 'ignore', 'pipe'], env: cleanEnv });
      } else {
        child = launch(command[0], command.slice(1), { stdio: ['pipe', 'ignore', 'ignore'], env: cleanEnv });
      }
    } catch {
      finish({ started: false, delivered: false, exitCode: null, timedOut: false });
      return;
    }
    timer = setTimeout(() => { timedOut = true; stop(); }, timeoutMs);
    child.on('error', () => finish({ started: false, delivered, exitCode: null, timedOut }));
    child.on('close', (code, signal) => finish({ started: true, delivered, exitCode: typeof code === 'number' ? code : null,
      signal: signal ?? null, timedOut, promptSeen }));
    const write = (stream, text, end) => {
      try { beforeRelease?.(); }
      catch (error) { releaseError = error; secret = null; stop(); return; }
      stream.on('error', () => {});
      if (end) stream.end(text); else stream.write(text);
      delivered = true;
    };
    // The value is handed over only once the command has started; a command that cannot start never receives it.
    if (transport === 'stdin' || transport === 'stdin-raw') {
      child.once('spawn', () => { if (settled) return; write(child.stdin, transport === 'stdin' ? `${secret}\n` : secret, true); secret = null; });
    } else if (transport === 'fd3') {
      child.once('spawn', () => { if (settled) return; write(child.stdio[3], secret, true); secret = null; });
    } else {
      // Scan only a bounded tail of the terminal's output for the exact prompt; stop reading it once the value is typed.
      let tail = '';
      promptTimer = setTimeout(() => { if (!promptSeen) stop(); }, Math.min(PROMPT_TIMEOUT_MS, timeoutMs));
      child.stdin.on('error', () => {});
      child.stdout.on('data', chunk => {
        if (promptSeen) return;
        tail = (tail + chunk.toString('utf8')).slice(-PROMPT_WINDOW_BYTES);
        if (!tail.includes(prompt)) return;
        promptSeen = true; tail = '';
        write(child.stdin, `${secret}\n`, false);
        secret = null;
      });
    }
  });
}

function slotPaths(stateDir) {
  const dir = path.join(stateDir, 'credential-slots');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || stat.isSymbolicLink()) refuse('slot_store_invalid', 'the slot folder must be a local directory');
  chmodSync(dir, 0o700);
  return dir;
}
function slotIdOf(slot) {
  const match = new RegExp(`^${SLOT_SCHEME.replace(/[/.]/gu, '\\$&')}([0-9a-f]{32})$`, 'u').exec(`${slot ?? ''}`);
  if (!match) refuse('slot_invalid', `pass --slot ${SLOT_SCHEME}OPAQUE (from internal-copy)`);
  return match[1];
}
// A slot never outlives the moment it was written + SLOT_TTL_MS, whatever expiry its file states.
function readSlot(file) {
  const writtenAt = lstatSync(file).mtimeMs;
  const data = JSON.parse(readFileSync(file, 'utf8'));
  if (!data || typeof data.entryId !== 'string' || typeof data.field !== 'string' || typeof data.revision !== 'string'
    || typeof data.expiresAt !== 'number') refuse('slot_invalid', 'the slot is unreadable');
  return { ...data, expiresAt: Math.min(data.expiresAt, writtenAt + SLOT_TTL_MS) };
}
function sweepSlots(dir, now) {
  for (const name of readdirSync(dir)) {
    const file = path.join(dir, name);
    try {
      if (!/^[0-9a-f]{32}\.json$/u.test(name)) { if (/\.claimed-/u.test(name)) rmSync(file, { force: true }); continue; }
      if (readSlot(file).expiresAt <= now) rmSync(file, { force: true });
    } catch { rmSync(file, { force: true }); }
  }
}

async function defaultOpenVault({ write = false, watchBinding,
  fenceTokenDigest,
  bindingChanged = () => refuse('rotation_conflict', 'The vault binding changed. Check rotation-status.') } = {}) {
  const { loadBinding } = await import('./apc-broker-binding.mjs');
  const { keychainPassphrase } = await import('./apc-broker-confirm.mjs');
  const { ApCBrokerVault } = await import('./apc-broker-vault.mjs');
  const binding = loadBinding();
  if (!binding?.vaultPath) refuse('vault_not_bound', 'bind a vault in apc broker first');
  if (write && !binding.writable) refuse('vault_read_only', 'the bound vault is read-only; bind it writable in apc broker to change it');
  if (write) assertVaultFence(binding.vaultPath, fenceTokenDigest);
  // A command can wait for another process or writer between its initial open and its next release or save.
  watchBinding?.(() => {
    const current = loadBinding();
    if (!current?.vaultPath) refuse('vault_not_bound', 'The vault is no longer bound.');
    if (current.vaultPath !== binding.vaultPath || current.keyFile !== binding.keyFile) bindingChanged();
    if (write && !current.writable) refuse('vault_read_only', 'The vault is now bound read-only.');
  });
  let passphrase = process.env.APC_BROKER_PASSPHRASE || null;
  try { passphrase ??= keychainPassphrase({ vaultPath: binding.vaultPath }); } catch { passphrase = null; }
  if (!passphrase) refuse('vault_locked', 'the bound vault could not be unlocked without a prompt');
  try {
    return await ApCBrokerVault.open(binding.vaultPath, { passphrase, ...(binding.keyFile ? { keyFile: binding.keyFile } : {}),
      readOnly: !write, fenceTokenDigest });
  } catch { refuse('vault_locked', 'the bound vault could not be opened'); }
  finally { passphrase = null; }
}
/** The bound vault opened read-only for one terminal command; `apc site` signs in with it. */
export const openBoundVault = () => defaultOpenVault();

async function defaultStateDir() {
  const { brokerStateRoot } = await import('./apc-broker-binding.mjs');
  return brokerStateRoot();
}

// AGENTADDR01431 (the routing seat's ruling 5, 4 Dec 2026): the terminal commands say of an address, an email, a phone
// number and a profile's home and work address what the Broker's own listings say, under the vault's one rule
// (agentReadableValues makes every test itself): `values` where the agent may read them, `hiddenFromAgent: true` where
// the person hid the entry, and nothing at all for every other entry, whose output stays as it was.
export function agentReading(vault, entry) {
  const values = mayHoldAgentValues(entry) ? vault.agentReadableValues(entry.id) : null;
  return { ...(values ? { values: { ...values } } : {}), ...(entry.hiddenFromAgent === true ? { hiddenFromAgent: true } : {}) };
}

export async function runCredentials(argv, { openVault = defaultOpenVault, stateDir = null, now = () => Date.now(),
  brokerSettings: settingsSource = defaultBrokerSettings,
  out = text => new Promise(resolve => { process.stdout.write(text, () => resolve()); }), deliverTo = deliver,
  pasteboard, terminal, httpSend = null, fillBrowser = null,
  // An injected vault handle has no implicit relationship to the host Keychain.
  vaultKeyStatus = openVault === defaultOpenVault
    ? async options => (await import('./apc-broker-confirm.mjs')).vaultKeyStatus(options)
    : () => ({ vaultKey: 'absent', legacyMasterStored: false }) } = {}) {
  const action = argv[0];
  // Each reply is flushed before the command returns, so the receipt is out before either entry point exits.
  if (!action || ['help', '--help', '-h'].includes(action)) {
    await out(`${USAGE}${(await import('./apc-credentials-http.mjs')).USAGE_HTTP}${(await import('./apc-credentials-manage.mjs')).USAGE_MANAGE}${(await import('./apc-credentials-fence.mjs')).USAGE_FENCE}`); return 0;
  }
  const state = stateDir ?? await defaultStateDir();
  const reply = async receipt => { await out(`${JSON.stringify(receipt)}\n`);
    return receipt.error === 'usage' ? 2 : receipt.ok && receipt.targetSucceeded !== false ? 0 : 1; };
  let auditScope;
  const audit = (record, { required = false } = {}) => {
    try { appendFileSync(path.join(state, 'credential-audit.jsonl'), `${JSON.stringify({ time: new Date(now()).toISOString(), ...auditScope, ...record })}\n`, { mode: 0o600 }); }
    catch { if (required) refuse('fence_break_audit_failed', 'The lost-token recovery could not be recorded. The fence stays in place.'); }
  };
  const brokerSettings = async () => { try { return typeof settingsSource === 'function' ? await settingsSource() : settingsSource; } catch { return null; } };
  let vault = null;
  let fenceTokenDigest;
  let fenceTokenRequested = false;
  // One vault per command; a write verb opens it writable (the binding must allow that).
  const withVault = async (options = { write: false }) => {
    if (fenceTokenRequested && !options.write) refuse('usage', '--fence-token-fd belongs to vault writes.');
    return (vault ??= await openVault(fenceTokenRequested ? { ...options, fenceTokenDigest } : options));
  };
  try {
    if (action === 'fence' || action === 'vault-settle') {
      const { runVaultFenceCommand } = await import('./apc-credentials-fence.mjs');
      return await runVaultFenceCommand(action, argv.slice(1), { reply, audit, parse, refuse });
    }
    const separator = argv.indexOf('--');
    const flags = separator === -1 ? argv : argv.slice(0, separator);
    const tokenFlag = flags.indexOf('--fence-token-fd');
    if (tokenFlag !== -1) {
      if (flags[tokenFlag + 1] !== '4' || flags.lastIndexOf('--fence-token-fd') !== tokenFlag)
        refuse('usage', 'Use --fence-token-fd 4 exactly once.');
      fenceTokenRequested = true;
      fenceTokenDigest = readVaultFenceTokenDigest();
      if (!fenceTokenDigest) refuse('vault_fenced', 'Supply exactly 32 raw token bytes on inherited FD 4 through EOF.');
      argv = [...argv.slice(0, tokenFlag), ...argv.slice(tokenFlag + 2)];
    }
    if (['rotation-stage', 'rotation-reopen', 'rotation-status', 'rotation-complete', 'rotation-reverse', 'rotation-retire'].includes(action)) {
      const { runRotation } = await import('./apc-credential-rotation.mjs');
      return await runRotation(action, argv.slice(1), {withVault, brokerSettings, fieldOf, refIdOf, entryOf,
        timeoutOf, requireRelease, audit, reply, now, setAuditScope:scope => { auditScope = scope; }});
    }
    if (action === 'enroll' || action === 'enroll-status') {
      const { runEnrollment } = await import('./apc-credential-enrollment.mjs');
      return await runEnrollment(action, argv.slice(1), { withVault, fieldOf, refIdOf, audit, reply });
    }
    if (action === 'find') {
      const { positionals } = parse(argv.slice(1), []);
      const words = positionals.join(' ').trim().toLowerCase();
      if (!words) refuse('usage', 'apc credentials find WORDS...');
      const found = await withVault();
      const matches = found.list().entries
        .filter(entry => `${entry.title} ${entry.origin ?? ''}`.toLowerCase().includes(words))
        .slice(0, FIND_LIMIT)
        .map(entry => ({ ref: refOfEntryId(entry.id), title: entry.title, url: originDisplay(entry.origin), site: siteOf(entry.origin), account: entry.usernameMasked,
          fields: entry.fields.map(field => field.label), ...agentReading(found, entry) }));
      audit({ action, outcome: 'success', count: matches.length });
      return await reply({ ok: true, matches });
    }
    if (action === 'metadata') {
      const { options } = parse(argv.slice(1), ['ref', 'field-label', 'tenant', 'profile', 'facts']);
      refIdOf(options.ref);
      const entry = entryOf(await withVault(), options.ref);
      const field = fieldOf(options);
      audit({ action, ref: options.ref, outcome: 'success' });
      return await reply({ ok: true, ref: options.ref, title: entry.title, site: siteOf(entry.origin),
        fields: entry.fields.map(item => item.label), hasField: entry.fields.some(item => item.label === field), revision: revisionOf(entry),
        ...agentReading(await withVault(), entry) });
    }
    if (action === 'fill') {
      const { options, command } = parse(argv.slice(1), ['ref', 'target', 'field-label', 'transport', 'prompt', 'timeout', 'origin',
        ...HTTP_FLAGS], { repeatable: ['header'] });
      if (options.target === 'http') {
        if (options.origin !== undefined) refuse('usage', '--origin belongs to --target browser');
        return await fillHttp({ options, command, action, brokerSettings, withVault, audit, reply, httpSend });
      }
      if (options.target === 'browser') return await fillBrowserField({ options, command, brokerSettings, withVault, audit, reply, state, fillBrowser });
      if (options.target !== 'terminal') refuse('target_unsupported', 'apc credentials fills --target terminal, http or browser');
      const stray = [...HTTP_FLAGS, 'origin'].find(flag => options[flag] !== undefined);
      if (stray) refuse('usage', `--${stray} does not belong to --target terminal`);
      const delivery = deliveryOf(options, command);
      const field = fieldOf(options);
      refIdOf(options.ref);
      const settings = await brokerSettings();
      requireRelease(releaseModeGate(settings));
      const current = await withVault();
      const entry = entryOf(current, options.ref);
      if (!entry.fields.some(item => item.label === field)) refuse('field_absent', `the entry has no field "${field}"`);
      requireRelease(terminalReleaseGate(settings, entry));
      const value = releaseBrokerValue(current, entry.id, field, terminalDestination(delivery));
      const result = await deliverTerminal(deliverTo, delivery, value, current, entry.id);
      return await finishDelivery({ action, ref: options.ref, field, delivery, result, audit, reply });
    }
    if (action === 'internal-copy') {
      const { options } = parse(argv.slice(1), ['ref', 'field-label', 'tenant', 'profile', 'role']);
      const field = fieldOf(options);
      refIdOf(options.ref);
      const settings = await brokerSettings();
      requireRelease(releaseModeGate(settings));
      const entry = entryOf(await withVault(), options.ref);
      if (!entry.fields.some(item => item.label === field)) refuse('field_absent', `the entry has no field "${field}"`);
      requireRelease(terminalReleaseGate(settings, entry));
      const dir = slotPaths(state);
      sweepSlots(dir, now());
      const id = randomBytes(16).toString('hex');
      const expiresAt = now() + SLOT_TTL_MS;
      writeFileSync(path.join(dir, `${id}.json`), JSON.stringify({ entryId: entry.id, ref: options.ref, field, revision: revisionOf(entry), expiresAt }),
        { mode: 0o600, flag: 'wx' });
      audit({ action, ref: options.ref, field, outcome: 'success' });
      return await reply({ ok: true, internalClipboardSlot: `${SLOT_SCHEME}${id}`, expiresAt: new Date(expiresAt).toISOString() });
    }
    if (action === 'internal-status') {
      const { options } = parse(argv.slice(1), ['slot']);
      const file = path.join(slotPaths(state), `${slotIdOf(options.slot)}.json`);
      let data = null;
      try { data = readSlot(file); } catch { data = null; }
      const status = data === null ? 'absent' : data.expiresAt <= now() ? 'expired' : 'ready';
      return await reply({ ok: true, slot: options.slot, status, ...(data ? { expiresAt: new Date(data.expiresAt).toISOString() } : {}) });
    }
    if (action === 'internal-release') {
      const { options } = parse(argv.slice(1), ['slot']);
      const file = path.join(slotPaths(state), `${slotIdOf(options.slot)}.json`);
      let existed = true;
      try { lstatSync(file); } catch { existed = false; }
      rmSync(file, { force: true });
      audit({ action, outcome: 'success', released: existed });
      return await reply({ ok: true, released: existed });
    }
    if (action === 'internal-run') {
      const { options, command } = parse(argv.slice(1), ['slot', 'transport', 'prompt', 'timeout']);
      const delivery = deliveryOf(options, command);
      const file = path.join(slotPaths(state), `${slotIdOf(options.slot)}.json`);
      // One use: the slot is claimed by an atomic rename before anything else, so a second run finds it gone.
      const claimed = `${file}.claimed-${process.pid}-${randomBytes(4).toString('hex')}`;
      try { renameSync(file, claimed); } catch { refuse('slot_absent', 'the slot was used, released or never made'); }
      let data;
      try { data = readSlot(claimed); } finally { rmSync(claimed, { force: true }); }
      if (data.expiresAt <= now()) refuse('slot_expired', 'the slot expired; copy again');
      const settings = await brokerSettings();
      requireRelease(releaseModeGate(settings));
      const current = await withVault();
      const entry = entryOf(current, refOfEntryId(data.entryId));
      if (revisionOf(entry) !== data.revision) refuse('entry_changed', 'the entry changed since the copy; copy again');
      if (!entry.fields.some(item => item.label === data.field)) refuse('field_absent', 'the field is gone');
      requireRelease(terminalReleaseGate(settings, entry));
      const value = releaseBrokerValue(current, entry.id, data.field, terminalDestination(delivery));
      const result = await deliverTerminal(deliverTo, delivery, value, current, entry.id);
      return await finishDelivery({ action, ref: data.ref, field: data.field, delivery, result, audit, reply });
    }
    const manage = await import('./apc-credentials-manage.mjs');
    if (manage.MANAGE_ACTIONS.has(action)) {
      return await manage.runManage(action, argv.slice(1), { withVault, audit, reply, now, state, vaultKeyStatus,
        ...(pasteboard ? { pasteboard } : {}), ...(terminal ? { terminal } : {}) });
    }
    refuse('usage', `unknown action: ${action}`);
  } catch (error) {
    if (error?.code === 'vault_fenced') {
      audit({ action, outcome: 'refused', error: 'vault_fenced' });
      return await reply({ ok: false, error: 'vault_fenced', message: error.message });
    }
    if (error instanceof CredentialRefusal) {
      const code = fenceTokenRequested && error.error === 'write_locked' ? 'broker_write_locked' : error.error;
      audit({ action, outcome: 'refused', error: code, ...(error.gate?.route ? { route: error.gate.route } : {}) });
      return await reply({ ok: false, error: code, ...(error.gate?.reason ? { reason: error.gate.reason } : {}),
        message: error.message, ...(error.extra ?? {}), ...(error.gate ? { secretExposed: false } : {}) });
    }
    audit({ action, outcome: 'failed' });
    return await reply({ ok: false, error: 'internal_error', message: 'Credential action failed safely' });
  } finally {
    try { vault?.lock(); } catch { /* locking is best-effort */ }
  }
}

const HTTP_FLAGS = Object.freeze(['url', 'scheme', 'header-name', 'query-name', 'query-parameter', 'basic-key-position', 'basic-key',
  'method', 'header', 'data', 'body-file', 'content-type']);

// KEEEXT28: the focused field of the person's browser tab on --origin, through APC's native host and the KeeVault
// extension. fillBrowserTarget applies the same settings and entry gates, then requires the entry's own saved URL (with Site
// binding off, the asked origin; a site lock still binds).
async function fillBrowserField({ options, command, brokerSettings, withVault, audit, reply, state, fillBrowser }) {
  if (command !== null) refuse('usage', '--target browser names no command');
  const stray = [...HTTP_FLAGS, 'transport', 'prompt', 'timeout'].find(flag => options[flag] !== undefined);
  if (stray) refuse('usage', `--${stray} does not belong to --target browser`);
  if (typeof options.origin !== 'string') refuse('usage', '--target browser needs --origin https://EXACT-ORIGIN');
  refIdOf(options.ref);
  const fill = fillBrowser ?? (await import('./apc-extension-browser-fill.mjs')).fillBrowserTarget;
  const receipt = await fill({ ref: options.ref, origin: options.origin, fieldLabel: fieldOf(options) },
    { openVault: () => withVault(), brokerSettings, stateRoot: state, audit: record => audit({ ...record, ref: options.ref, target: 'browser' }) });
  return await reply(receipt);
}

// KEEHTTP28: the broker sends one request with the value as its credential, only to the entry's saved origin.
async function fillHttp({ options, command, action, brokerSettings, withVault, audit, reply, httpSend }) {
  const http = await import('./apc-credentials-http.mjs');
  if (command !== null) refuse('usage', '--target http names no command');
  for (const flag of ['transport', 'prompt']) if (options[flag] !== undefined) refuse('usage', `--${flag} belongs to --target terminal`);
  const request = http.httpRequestOf(options, options.header ?? [], refuse);
  const field = fieldOf(options);
  const timeoutMs = http.httpTimeoutMs(timeoutOf(options, 60_000));
  const unsafe = http.unsafeEnvironment();
  if (unsafe) refuse('environment_unsafe', `${unsafe} is set; the request would not go directly and verified to the saved site`);
  refIdOf(options.ref);
  const settings = await brokerSettings();
  requireRelease(releaseModeGate(settings));
  const current = await withVault();
  const entry = entryOf(current, options.ref);
  if (!entry.fields.some(item => item.label === field)) refuse('field_absent', `the entry has no field "${field}"`);
  requireRelease(terminalReleaseGate(settings, entry, request.url.origin));
  const destination = http.httpDestinationGate(entry, request.url, settings.siteBinding, field);
  if (!destination.allowed) refuse(destination.error, destination.reason);
  const username = request.scheme === 'basic' && request.basicKeyPosition === null && entry.fields.some(item => item.label === 'UserName')
    ? releaseBrokerValue(current, entry.id, 'UserName', { kind: 'endpoint', url: request.url.href }) : '';
  const result = await (httpSend ?? http.sendHttp)(request, { value: releaseBrokerValue(current, entry.id, field, { kind: 'endpoint', url: request.url.href }), username, timeoutMs });
  // FRICTION01431: the receipt and the audit name the style beside the host; never the path, the query or the value.
  // (In the audit line it comes last, so the fields it already held keep their order.)
  const style = http.httpStyleOf(request);
  audit({ action, ref: options.ref, field, target: 'http', origin: request.url.origin, method: request.method,
    outcome: result.sent ? 'success' : result.error, ...(result.sent ? { status: result.status } : {}), ...style });
  if (!result.sent) return await reply({ ok: false, target: 'http', origin: request.url.origin, ...style, method: request.method, error: result.error,
    ...(typeof result.message === 'string' ? { message: result.message } : {}), credentialValueExposed: false });
  return await reply({ ok: true, target: 'http', origin: request.url.origin, ...style, method: request.method, status: result.status, targetSucceeded: result.ok,
    contentType: result.contentType, body: result.body, truncated: result.truncated, credentialMasked: result.masked,
    ...(result.redirectNotFollowed ? { redirectNotFollowed: true, redirectOrigin: result.redirectOrigin } : {}), credentialValueExposed: false });
}

async function finishDelivery({ action, ref, field, delivery, result, audit, reply }) {
  const targetSucceeded = result.delivered && result.exitCode === 0 && !result.timedOut;
  const error = !result.started ? 'target_not_started' : result.timedOut ? 'target_timeout'
    : !result.promptSeen ? 'prompt_not_seen' : !result.delivered ? 'target_not_reached' : null;
  audit({ action, ref, field, transport: delivery.transport, outcome: error ?? (targetSucceeded ? 'success' : 'target_failed'), targetSucceeded });
  return await reply({ ok: error === null, target: 'terminal', transport: delivery.transport, delivered: result.delivered, targetSucceeded,
    exitCode: result.exitCode, ...(error ? { error } : {}) });
}
