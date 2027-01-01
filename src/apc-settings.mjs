// APC settings — bounded persistence for engine preferences and per-vault
// site-account selections.
//
// One JSON file per OS user (apcSettingsPath), written only through
// writeStateAtomic (private temp + rename, 0600, previous file kept as .bak)
// so a crash never leaves a torn settings file, and only under a per-file
// exclusive lock (<file>.lock, O_EXCL). A lock this process does not own is
// never removed: contention surfaces as apc_settings_busy. Malformed or
// unknown-schema files throw apc_settings_invalid and are never rewritten —
// the bytes stay exactly as found for the owner to inspect.
//
// The schema is strict (apc-settings.v1): no extra fields, no usernames, no
// labels, no secrets. Optional engine.agentModel is absent unless declared;
// no read rewrites settings. Missing broker or optional policy fields also
// gain defaults in memory only. Site binding defaults
// to off; the transfer gate still applies. A site account row is exactly {vaultScope,
// origin, provider, accountId}, where vaultScope is the sha256 of the
// canonical vault location — vault contents are never opened here.
import { acquireVaultFileLock } from './apc-vault-file-lock.mjs';
import { acquireVaultWriteLock } from './apc-vault-fence.mjs';
// HOSTEDSWITCH (10.17.1, 10.16.2, F1, C5): in a hosted process the two loaders answer from the start record and the
// hosted table and never open a settings file; nothing beside it is read; every writer refuses. One constant, read at start.
import { isHosted, hostedSettings } from './apc-hosted.mjs';
import { WINDOW_GROW_DEFAULT } from './pure/window-grow.mjs';
import { entryHintsSettings } from './pure/entry-hints.mjs';
import { stealthMode, browserFeaturesWithStealth, presentationSwitchWithStealth } from './pure/stealth.mjs';
import { chmodSync, closeSync, constants, existsSync, fsyncSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmdirSync, statSync, unlinkSync, writeSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
import { checkLogsPatch, setLogsSettings } from './apc-logs-settings.mjs';
import { checkHistoryPatch, setHistorySettings } from './apc-history-settings.mjs';
import { siteMemoryOpenLabels } from './apc-site-memory.mjs';
import { browserCliPaths } from './apc-browser-session-status.mjs';
import { TYPESAFE_SYSTEM_ONE_URL, OPENROUTER_SYSTEM_ONE_URL, OPENROUTER_KEY_PREFIX, APC_CLOUD_URL, modelIdOf, OAUTH_DEFAULT_PROVIDERS, oauthPreference, oauthIdentityIdValid } from './pure/apc-settings-schema.mjs';
import { ACCOUNT_ORDER_MAX, EMPTY_ACCOUNT_ORDER, applyOrderMove, effectiveOrder, parseAccountOrder, replaceInOrder, serializeAccountOrder, withDefaultOnTop, withoutIds } from './pure/account-order.mjs';
import {
  APC_SETTINGS_SCHEMA, APC_REPLAY_SCHEMA, APC_REPLAY_MODES, SETTINGS_FILENAME, PROVIDERS,
  MAX_ACCOUNT_ID_LENGTH, BROKER_POLICY_FIELDS, LEGACY_CLASSIFIER_IGNORED_WARNING,
  FOUR_DIGIT_PIN, PIN_SCRYPT_OPTIONS, ApcSettingsError, invalid, busy, brief, pathTools, defaultApcSettings,
  normalizeSiteOrigin, validatedEngine, validatedSettings, validatedReplaySettings, compactSettings, knownEngineSettings,
} from './pure/apc-settings-schema.mjs';
export { APC_SETTINGS_SCHEMA, APC_REPLAY_SCHEMA, APC_REPLAY_MODES, ApcSettingsError, defaultApcSettings, canonicalSiteOrigin, normalizeSiteOrigin, LEGACY_CLASSIFIER_IGNORED_WARNING } from './pure/apc-settings-schema.mjs';

// HOSTEDSWITCH C5: a value written to a file nobody reads would be a lie: hosted, every settings writer refuses.
const refuseHostedWrite = () => { if (isHosted()) throw new ApcSettingsError('hosted_refused', 'settings are not written on the hosted service'); };
const hashBrokerPin = (pin, salt) => scryptSync(pin, Buffer.from(salt, 'hex'), 32, PIN_SCRYPT_OPTIONS).toString('hex');

export function apcSettingsPath({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  const tools = pathTools(platform);
  const override = typeof env?.APC_SETTINGS_ROOT === 'string' && env.APC_SETTINGS_ROOT.trim() !== ''
    ? env.APC_SETTINGS_ROOT
    : null;
  let directory;
  if (override !== null) {
    directory = override;
  } else if (platform === 'darwin') {
    directory = tools.join(home, 'Library', 'Application Support', 'apc');
  } else if (platform === 'win32') {
    directory = tools.join(env?.APPDATA || home, 'apc');
  } else if (platform === 'linux') {
    const xdg = env?.XDG_CONFIG_HOME;
    directory = typeof xdg === 'string' && xdg !== '' && tools.isAbsolute(xdg)
      ? tools.join(xdg, 'apc')
      : tools.join(home, '.config', 'apc');
  } else {
    directory = tools.join(home, '.config', 'apc');
  }
  return tools.join(directory, SETTINGS_FILENAME);
}

// Replay preferences remain in a separate schema and file, independent of
// engine settings. Undeclared v1 files remain readable by frozen/rolled-back owners.
export function apcReplaySettingsPath(options = {}) {
  const tools = pathTools(options.platform ?? process.platform);
  return tools.join(tools.dirname(resolveFilePath(options)), 'replay.json');
}

function readReplaySettings(filePath) {
  let raw;
  try { raw = readFileSync(filePath, 'utf8'); }
  catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch { throw invalid('replay settings file is not valid JSON — bytes preserved'); }
  return validatedReplaySettings(parsed);
}

export function loadReplaySettings(options = {}) {
  if (isHosted()) return Object.freeze({ schema: APC_REPLAY_SCHEMA, mode: 'off' }); // F1: the table's, replay.json unread
  return readReplaySettings(apcReplaySettingsPath(options))
    ?? Object.freeze({ schema: APC_REPLAY_SCHEMA, mode: 'on-request' });
}

export function setReplaySettings(mode, options = {}) {
  refuseHostedWrite();
  const next = validatedReplaySettings({ schema: APC_REPLAY_SCHEMA, mode });
  const filePath = apcReplaySettingsPath(options);
  const directory = path.dirname(filePath);
  if (!existsSync(directory)) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    try { chmodSync(directory, 0o700); } catch { /* platform without chmod semantics */ }
  }
  const lockPath = `${filePath}.lock`;
  let descriptor;
  try { descriptor = openSync(lockPath, 'wx', 0o600); }
  catch (error) {
    if (error?.code === 'EEXIST') throw busy(`another update holds the settings lock (${path.basename(lockPath)})`);
    throw error;
  }
  try {
    writeSync(descriptor, `${process.pid}\n`);
    readReplaySettings(filePath); // Unknown/malformed bytes are never overwritten.
    writeStateAtomic(filePath, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  } finally {
    try { closeSync(descriptor); } catch { /* already closed */ }
    try { unlinkSync(lockPath); } catch { /* already released */ }
  }
  return next;
}

/** Resolve once at owner startup; only bounded diagnostic codes leave here. */
export function resolveReplayMode({ env = process.env, warn = code => process.stderr.write(`[apc] ${code}; replay disabled\n`), ...options } = {}) {
  if (isHosted()) return Object.freeze({ mode: 'off', source: 'hosted' }); // F1: neither APC_REPLAY, replay.json nor a record turns it on
  if (Object.hasOwn(env, 'APC_REPLAY')) {
    if (APC_REPLAY_MODES.includes(env.APC_REPLAY)) return Object.freeze({ mode: env.APC_REPLAY, source: 'env' });
    warn('invalid_apc_replay');
    return Object.freeze({ mode: 'off', source: 'env' });
  }
  let configured;
  try { configured = readReplaySettings(apcReplaySettingsPath({ ...options, env })); }
  catch {
    warn('invalid_replay_settings');
    return Object.freeze({ mode: 'off', source: 'settings' });
  }
  return Object.freeze({ mode: configured?.mode ?? 'on-request', source: configured ? 'settings' : 'default' });
}

const cloneSettings = settings => ({
  schema: settings.schema,
  engine: { ...settings.engine },
  broker: { ...settings.broker },
  siteAccounts: settings.siteAccounts.map(row => ({ ...row })),
});

const serializeSettings = settings => `${JSON.stringify(compactSettings(settings), null, 2)}\n`;

// Explicit account choices are optional metadata, never an extension of the
// rollback-readable settings schema. All writes share the settings file's lock.
export const APC_SITE_ACCOUNT_PROVENANCE_SCHEMA = 'apc-site-account-provenance.v1';
const SITE_ACCOUNT_CHOICE = Symbol('siteAccountChoice');
const siteAccountKey = ({ vaultScope, origin, provider, accountId }) =>
  JSON.stringify([vaultScope, origin, provider, accountId]);

export function apcSiteAccountProvenancePath(options = {}) {
  const tools = pathTools(options.platform ?? process.platform);
  const file = resolveFilePath(options);
  return tools.join(tools.dirname(file), `${tools.basename(file)}.provenance.json`);
}

function readSiteAccountProvenance(options) {
  if (isHosted()) return [];
  try {
    const value = JSON.parse(readFileSync(apcSiteAccountProvenancePath(options), 'utf8'));
    if (!value || Object.keys(value).length !== 2
      || value.schema !== APC_SITE_ACCOUNT_PROVENANCE_SCHEMA || !Array.isArray(value.rows)) return [];
    const seen = new Set();
    for (const row of value.rows) {
      if (!row || Array.isArray(row) || Object.keys(row).length !== 5 || row.provenance !== 'explicit_identity') return [];
      const { provenance, ...account } = row;
      validatedSettings({ ...defaultApcSettings(), siteAccounts: [account] });
      const key = siteAccountKey(account);
      if (seen.has(key)) return [];
      seen.add(key);
    }
    return value.rows;
  } catch { return []; } // Absent, unreadable or malformed is never explicit.
}

function writeSiteAccountProvenance(rows, options) {
  refuseHostedWrite();
  writeStateAtomic(apcSiteAccountProvenancePath(options),
    `${JSON.stringify({ schema: APC_SITE_ACCOUNT_PROVENANCE_SCHEMA, rows }, null, 2)}\n`, { mode: 0o600 });
}

// Called under the settings lock, before changing settings. A crash may lose
// provenance, but cannot lend an old explicit choice to a replacement account.
function pruneSiteAccountProvenance(current, next, options) {
  const rows = readSiteAccountProvenance(options);
  const before = new Set(current.siteAccounts.map(siteAccountKey));
  const after = new Set(next.siteAccounts.map(siteAccountKey));
  const choice = options[SITE_ACCOUNT_CHOICE];
  const kept = rows.filter(row => before.has(siteAccountKey(row)) && after.has(siteAccountKey(row))
    && !(choice && row.vaultScope === choice.vaultScope && row.origin === choice.origin && row.provider === choice.provider));
  if (kept.length !== rows.length) writeSiteAccountProvenance(kept, options);
  return kept;
}

// ACCOUNTORDER (ACCOUNT-ORDER-DESIGN.md v2): the person's sign-in account order lives in its own file beside the settings
// file, never inside the validated settings row, so a rolled-back engine (which reads settings.json alone, and refuses an
// unknown key in broker.oauth) is never touched by it. Written only under the settings lock, atomically. A missing,
// damaged or foreign file is NO ORDER: reading it never throws and never stops the settings from loading (6.8).
// HOSTEDSWITCH (the account order's C3 row, 1 Dec): GOVERNED. In hosted mode the order file is never opened: the reader
// answers no order (state 'hosted'), which is today's hosted offers exactly; every caller is covered at this one reader,
// the sign-in offers after a page op (the identity bridge's offerStatus) among them. Writers go through the settings lock
// and refuse hosted (C5).
export { ACCOUNT_ORDER_SCHEMA } from './pure/account-order.mjs';
const ACCOUNT_ORDER_CHANGE = Symbol('accountOrderChange');
const ACCOUNT_ORDER_KEEP_SETTINGS = Symbol('accountOrderKeepSettings');
export function apcAccountOrderPath(options = {}) {
  const tools = pathTools(options.platform ?? process.platform);
  const file = resolveFilePath(options);
  return tools.join(tools.dirname(file), `${tools.basename(file)}.account-order.json`);
}
function readAccountOrderFile(options) {
  if (isHosted()) return { text: null, order: EMPTY_ACCOUNT_ORDER, state: 'hosted' };
  let text;
  try { text = readFileSync(apcAccountOrderPath(options), 'utf8'); }
  catch (error) { return { text: null, order: EMPTY_ACCOUNT_ORDER, state: error?.code === 'ENOENT' ? 'none' : 'unreadable' }; }
  let order = null;
  try { order = parseAccountOrder(JSON.parse(text)); } catch { order = null; }
  return order ? { text, order, state: 'ok' } : { text, order: EMPTY_ACCOUNT_ORDER, state: 'damaged' };
}
/** The stored order per provider ({google: [ids], ...}); never throws, never writes. */
export function readAccountOrder(options = {}) {
  try { return readAccountOrderFile(options).order; } catch { return EMPTY_ACCOUNT_ORDER; }
}
/** The same, with how it was found: ok, none, damaged, unreadable or hosted. */
export function readAccountOrderState(options = {}) {
  try { const { order, state } = readAccountOrderFile(options); return { order, state }; }
  catch { return { order: EMPTY_ACCOUNT_ORDER, state: 'unreadable' }; }
}

// The order of the three sign-in providers, beside settings, never inside them. Missing, damaged, a wrong schema, an
// unknown key, a duplicate or a rank that is not a list of strings is no rank: reading never throws and never writes.
// A name this engine does not know is skipped and the rest kept. A provider the file does not name follows the named ones.
export const PROVIDER_RANK_SCHEMA = 'apc-sign-in-providers.v1';
const PROVIDER_RANK_NAMES = Object.freeze([...OAUTH_DEFAULT_PROVIDERS]);
export function apcProviderRankPath(options = {}) {
  return `${resolveFilePath(options)}.sign-in-providers.json`;
}
function readProviderRankFile(options) {
  if (isHosted()) return { text: null, rank: null, state: 'hosted' };
  let text;
  try { text = readFileSync(apcProviderRankPath(options), 'utf8'); }
  catch (error) { return { text: null, rank: null, state: error?.code === 'ENOENT' ? 'none' : 'unreadable' }; }
  let parsed;
  try { parsed = JSON.parse(text); } catch { return { text, rank: null, state: 'damaged' }; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== PROVIDER_RANK_SCHEMA) return { text, rank: null, state: 'damaged' };
  if (Object.keys(parsed).some(key => key !== 'schema' && key !== 'rank') || !Array.isArray(parsed.rank)) return { text, rank: null, state: 'damaged' };
  if (parsed.rank.some(item => typeof item !== 'string')) return { text, rank: null, state: 'damaged' };
  const known = new Set(PROVIDER_RANK_NAMES);
  const rank = parsed.rank.filter(item => known.has(item));
  if (new Set(rank).size !== rank.length) return { text, rank: null, state: 'damaged' };
  return { text, rank, state: 'ok' };
}
/** The stored rank, or null when there is none. Never throws, never writes. */
export function readProviderRank(options = {}) {
  try { return readProviderRankFile(options).rank; } catch { return null; }
}
function shownProviderRank(stored) {
  const named = Array.isArray(stored) ? stored.filter(item => PROVIDER_RANK_NAMES.includes(item)) : [];
  return [...named, ...PROVIDER_RANK_NAMES.filter(item => !named.includes(item))];
}
/**
 * One move of a known provider: before another, after another, or to the top or the end. The first move writes the
 * whole list this engine knows. Two moves under the settings lock each see the file as it is. Returns that full rank.
 */
export function moveProviderRank({ provider, before, after, to } = {}, options = {}) {
  if (!PROVIDER_RANK_NAMES.includes(provider)) throw invalid(`unknown sign-in provider: ${brief(provider)}`);
  const place = [before, after, to].filter(value => value !== undefined);
  if (place.length !== 1 || (to !== undefined && !['top', 'end'].includes(to))) throw invalid('a provider moves before another, after another, or to the top or the end');
  if (before !== undefined && !PROVIDER_RANK_NAMES.includes(before)) throw invalid('before must name a sign-in provider');
  if (after !== undefined && !PROVIDER_RANK_NAMES.includes(after)) throw invalid('after must name a sign-in provider');
  if ((before !== undefined && before === provider) || (after !== undefined && after === provider)) throw invalid('a provider cannot move relative to itself');
  let stored = null;
  updateApcSettings(current => {
    const found = readProviderRankFile(options);
    const list = shownProviderRank(found.rank).filter(item => item !== provider);
    let index;
    if (to === 'top') index = 0;
    else if (to === 'end') index = list.length;
    else if (before !== undefined) {
      index = list.indexOf(before);
      if (index < 0) throw invalid('the provider to move before is not in this order');
    } else {
      const at = list.indexOf(after);
      if (at < 0) throw invalid('the provider to move after is not in this order');
      index = at + 1;
    }
    list.splice(index, 0, provider);
    stored = list;
    const text = `${JSON.stringify({ schema: PROVIDER_RANK_SCHEMA, rank: list }, null, 2)}\n`;
    if (text !== found.text) writeStateAtomic(apcProviderRankPath(options), text, { mode: 0o600 });
    return current;
  }, { ...options, [ACCOUNT_ORDER_KEEP_SETTINGS]: true });
  return stored;
}
// Called under the settings lock with the settings before and after a change. Choosing a default anywhere puts it on top
// (6.6, 6.4 for an agent); clearing it keeps the order (6.5). Answers the write to make, or null.
function planAccountOrderWrite(current, next, options) {
  const found = readAccountOrderFile(options);
  let order = { ...found.order };
  const change = options[ACCOUNT_ORDER_CHANGE];
  if (typeof change === 'function') order = { ...order, ...change(order) };
  for (const provider of OAUTH_DEFAULT_PROVIDERS) {
    const before = oauthPreference(current, provider).default, after = oauthPreference(next, provider).default;
    if (after !== null && after !== before) {
      // A default chosen elsewhere (the drop-down, an agent) goes on top of what the person ARRANGED, and nothing else
      // moves; the old top stays second (F1, freeze of 1 Dec: a lone top the person placed is stored, so it is kept). A
      // default alone, with nothing arranged, still writes no order file (3.2). A move or a set-up (a change function)
      // already answers the whole arrangement.
      const stored = order[provider];
      const arranged = typeof change !== 'function' && before !== null && stored.includes(before)
        ? [before, ...stored.filter(id => id !== before)] : stored;
      order[provider] = arranged.length ? withDefaultOnTop(arranged, after) : [];
    }
    order[provider] = order[provider].slice(0, ACCOUNT_ORDER_MAX);
  }
  const text = serializeAccountOrder(order);
  // Unchanged content is not rewritten; a damaged file is left as found unless a change gives it real content.
  if (text === serializeAccountOrder(found.order)) return null;
  return [apcAccountOrderPath(options), found.text, text];
}
const writeOrRemove = (file, text) => {
  if (text === null) { try { unlinkSync(file); } catch (error) { if (error?.code !== 'ENOENT') throw error; } }
  else writeStateAtomic(file, text, { mode: 0o600 });
};

// Installed only inside a long-lived owner process. Writers always bypass it.
let ownerEngineRead = null;
export function installOwnerSettingsReader(journal) {
  const seen = new Set();
  ownerEngineRead = value => knownEngineSettings(value, key => {
    if (!seen.has(key)) { seen.add(key); journal('settings.unknownKey', { ok: true, key }); }
  });
  return () => { ownerEngineRead = null; };
}

function resolveFilePath(options = {}) {
  if (options.filePath !== undefined) {
    if (typeof options.filePath !== 'string' || options.filePath === '') {
      throw invalid('filePath must be a non-empty string');
    }
    return options.filePath;
  }
  return apcSettingsPath({ platform: options.platform ?? process.platform, env: options.env ?? process.env, home: options.home });
}

let legacyClassifierWarned = false;

function readCurrentSettings(filePath, ownerRead = false) {
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return validatedSettings(defaultApcSettings());
    throw error;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw invalid('settings file is not valid JSON — bytes preserved');
  }
  const settings = validatedSettings(ownerRead && ownerEngineRead ? ownerEngineRead(parsed) : parsed);
  if (parsed?.broker?.classifier === 'local' && !legacyClassifierWarned) {
    legacyClassifierWarned = true;
    process.emitWarning(LEGACY_CLASSIFIER_IGNORED_WARNING, { code: 'APC_LEGACY_CLASSIFIER_IGNORED' });
  }
  return settings;
}

export function loadApcSettings(options = {}) {
  if (isHosted()) return cloneSettings(hostedSettings());
  return cloneSettings(readCurrentSettings(resolveFilePath(options), true));
}

/** Read only the schema and engine sections, so a bad broker cannot stop APC. */
export function loadEngineSettings(options = {}) {
  if (isHosted()) return { schema: APC_SETTINGS_SCHEMA, engine: { ...hostedSettings().engine } };
  const filePath = resolveFilePath(options);
  let raw;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') return { schema: APC_SETTINGS_SCHEMA, engine: { ...defaultApcSettings().engine } };
    throw error;
  }
  return parseEngineSettings(raw);
}

/** Parse the same host-file snapshot used for its digest. */
export function parseEngineSettings(raw) {
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw invalid('settings file is not valid JSON — bytes preserved');
  }
  return { schema: APC_SETTINGS_SCHEMA, engine: { ...validatedEngine(ownerEngineRead ? ownerEngineRead(parsed) : parsed) } };
}

// KNOWLEDGE32: the root is read once at process start, and the setting cannot change while an owner lease is live. Held
// under the settings lock, for every writer of this file: a change to engine.knowledgeRoot or engine.stateRoot is refused
// while any lease is live in the current state root. A process started with a different root than another live process is
// the person's own doing and is documented as unsupported, not prevented.
function refuseKnowledgeRootChange(current, next, options) {
  const changed = ['knowledgeRoot', 'stateRoot'].some(key => (current.engine?.[key] ?? null) !== (next.engine?.[key] ?? null));
  if (!changed) return;
  // The lease's own liveness test (pid and start time, through the session registry), never pid alone.
  const env = options.env ?? process.env;
  const stateRoot = env.EXP239_STATE_ROOT ?? current.engine?.stateRoot ?? engineHome({ env });
  let live;
  try { live = siteMemoryOpenLabels({ stateRoot, sessionsRoot: browserCliPaths({ env }).sessionsRoot }).length > 0; } catch { live = true; } // the registry where the front door keeps it; an uncertain identity is live
  if (live) throw busy('a session is live; close every session, then change where the engine keeps its state or what it learns');
}

export function updateApcSettings(mutator, options = {}) {
  refuseHostedWrite();
  if (typeof mutator !== 'function') {
    throw invalid('mutator must be a function');
  }
  const filePath = resolveFilePath(options);
  const directory = path.dirname(filePath);
  if (!existsSync(directory)) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    try { chmodSync(directory, 0o700); } catch { /* platform without chmod semantics */ }
  }
  const lockPath = `${filePath}.lock`;
  let descriptor;
  try {
    descriptor = openSync(lockPath, 'wx', 0o600);
  } catch (error) {
    if (error?.code === 'EEXIST') {
      throw busy(`another update holds the settings lock (${path.basename(lockPath)})`);
    }
    throw error;
  }
  let updated;
  let replayLock;
  let provenanceRows;
  try {
    writeSync(descriptor, `${process.pid}\n`);
    const current = readCurrentSettings(filePath);
    const choice = options[SITE_ACCOUNT_CHOICE];
    // An already-recorded explicit choice is a no-op, checked under the same
    // lock as forgetting/replacing it (never by an unlocked caller preflight).
    if (choice?.provenance === 'explicit_identity' && choice.accountId !== null
      && current.siteAccounts.some(row => siteAccountKey(row) === siteAccountKey(choice))
      && readSiteAccountProvenance(options).some(row => siteAccountKey(row) === siteAccountKey(choice))) {
      return cloneSettings(current);
    }
    if (options.agentTransaction) {
      const replayPath = apcReplaySettingsPath(options);
      try { replayLock = openSync(`${replayPath}.lock`, 'wx', 0o600); }
      catch (error) { if (error.code === 'EEXIST') throw busy('another update holds the replay settings lock'); throw error; }
      const snapshot = file => { try { return readFileSync(file, 'utf8'); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
      const before = snapshot(filePath), replayBefore = snapshot(replayPath);
      // Preserve person fields and legacy compatibility bytes as JSON values. Normal
      // TUI writes retain their existing migration/serialization behavior.
      const raw = before === null ? current : JSON.parse(before);
      const replay = loadReplaySettings(options);
      const proposed = mutator({ ...raw, replay });
      const { replay: nextReplay, ...uncompacted } = proposed;
      validatedSettings(uncompacted);
      const next = compactSettings(uncompacted);
      validatedSettings(next); validatedReplaySettings(nextReplay);
      refuseKnowledgeRootChange(current, next, options);
      provenanceRows = pruneSiteAccountProvenance(current, next, options);
      const changes = options.agentTransaction.changed;
      const logPath = path.join(directory, 'settings-changes.jsonl');
      const logBefore = snapshot(logPath);
      const writes = [];
      if (changes.some(row => row.key !== 'replay.mode')) writes.push([filePath, before, `${JSON.stringify(next, null, 2)}\n`]);
      if (changes.some(row => row.key === 'replay.mode')) writes.push([replayPath, replayBefore, `${JSON.stringify(nextReplay, null, 2)}\n`]);
      if (changes.length) writes.push([logPath, logBefore, (logBefore ?? '') + changes.map(row => JSON.stringify({
        time: new Date(options.agentTransaction.now).toISOString(), op: 'settings.agentSet', ...row, session: options.agentTransaction.session,
      }) + '\n').join('')]);
      // ACCOUNTORDER 6.4: an agent's setting of a default moves that account to the top inside the same set of writes,
      // undone together.
      const orderWrite = changes.length ? planAccountOrderWrite(current, validatedSettings(next), options) : null;
      if (orderWrite) writes.push(orderWrite);
      withFastRouteWrite(current, next, options, () => {
        const written = [];
        try {
          for (const [file, previous, text] of writes) { writeOrRemove(file, text); written.push([file, previous]); }
        } catch (error) {
          for (const [file, previous] of written.reverse()) writeOrRemove(file, previous);
          throw error;
        }
      });
      updated = validatedSettings(next);
    } else {
      const proposed = mutator(current);
      // ACCOUNTORDER: a move that leaves the default as it is writes the order file alone; settings.json keeps its bytes.
      const keepSettings = options[ACCOUNT_ORDER_KEEP_SETTINGS] === true && proposed === current;
      updated = validatedSettings(proposed);
      refuseKnowledgeRootChange(current, updated, options);
      provenanceRows = pruneSiteAccountProvenance(current, updated, options);
      const orderWrite = planAccountOrderWrite(current, updated, options);
      const settingsBefore = orderWrite && !keepSettings ? (() => { try { return readFileSync(filePath, 'utf8'); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; } })() : null;
      withFastRouteWrite(current, updated, options, () => {
        if (!keepSettings) writeStateAtomic(filePath, serializeSettings(updated), { mode: 0o600 });
        if (!orderWrite) return;
        // The two files change together: an order that cannot be written puts the settings file back as it was.
        try { writeOrRemove(orderWrite[0], orderWrite[2]); }
        catch (error) { if (!keepSettings) writeOrRemove(filePath, settingsBefore); throw error; }
      });
      updated = validatedSettings(compactSettings(updated));
    }
    if (choice?.accountId !== null && choice?.provenance === 'explicit_identity') {
      writeSiteAccountProvenance([...provenanceRows, choice], options);
    }
  } finally {
    if (replayLock !== undefined) {
      try { closeSync(replayLock); } catch {}
      try { unlinkSync(`${apcReplaySettingsPath(options)}.lock`); } catch {}
    }
    try { closeSync(descriptor); } catch { /* already closed */ }
    try { unlinkSync(lockPath); } catch { /* already released */ }
  }
  return cloneSettings(updated);
}

export function vaultScopeForPath(filePath) {
  if (typeof filePath !== 'string' || filePath === '') {
    throw invalid('vault path must be a non-empty string');
  }
  let canonical;
  try {
    canonical = realpathSync(filePath);
  } catch {
    canonical = path.resolve(filePath);
  }
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

// Per-vault permissions are person-owned metadata. Each mutation takes the same
// file lock as a concurrent clear/save, and never opens the vault.
function paymentApprovalFile(vaultPath, options, directory = 'payment-approvals') {
  return path.join(path.dirname(resolveFilePath(options)), directory, vaultScopeForPath(vaultPath) + '.json');
}
function exactPaymentOrigin(origin) {
  try {
    const site = new URL(origin);
    return site.protocol === 'https:' && site.origin === origin && origin.length <= 2048;
  } catch { return false; }
}
function validPaymentPair(origin, entryId) {
  return exactPaymentOrigin(origin) && typeof entryId === 'string' && entryId.length > 0 && entryId.length <= 512
    && !/[\x00-\x20\x7f]/u.test(entryId);
}
function readPaymentRows(file, validRow) {
  if (isHosted()) return [];
  let raw;
  try { raw = readFileSync(file, 'utf8'); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  let rows;
  try { rows = JSON.parse(raw); } catch { /* refuse malformed bytes below */ }
  if (!Array.isArray(rows) || !rows.every(validRow)) throw invalid('Invalid saved payment permissions.');
  return rows;
}
function updatePaymentRows(vaultPath, file, validRow, change) {
  refuseHostedWrite();
  const unlockVault = acquireVaultWriteLock(vaultPath, { metadataOnly: true });
  let unlock;
  try {
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    unlock = acquireVaultFileLock(file + '.lock', () => busy('Saved payment permissions are busy.'));
    const next = change(readPaymentRows(file, validRow));
    writeStateAtomic(file, JSON.stringify(next) + '\n', {mode: 0o600, durable: true});
    return next;
  } finally { unlock?.(); unlockVault(); }
}
const walletGrant = row => row && validPaymentPair(row.origin, row.entryId)
  && Object.keys(row).every(key => ['origin', 'entryId', 'frameOrigins', 'pinVerified'].includes(key))
  && (row.pinVerified === undefined || row.pinVerified === true)
  && (row.frameOrigins === undefined || (Array.isArray(row.frameOrigins) && row.frameOrigins.every(exactPaymentOrigin)));
const receiverGrant = row => row && Object.keys(row).length === 2
  && exactPaymentOrigin(row.origin) && exactPaymentOrigin(row.receiverOrigin);
export function approvedPaymentReceivers(vaultPath, origin, options = {}) {
  return readPaymentRows(paymentApprovalFile(vaultPath, options, 'payment-receivers'), receiverGrant)
    .filter(row => row.origin === origin).map(row => row.receiverOrigin);
}
export function rememberPaymentReceivers(vaultPath, origin, receivers, options = {}) {
  if (!exactPaymentOrigin(origin) || !Array.isArray(receivers) || !receivers.length || !receivers.every(exactPaymentOrigin))
    throw invalid('Choose exact HTTPS payment origins.');
  updatePaymentRows(vaultPath, paymentApprovalFile(vaultPath, options, 'payment-receivers'), receiverGrant, rows => {
    const prior = rows.filter(row => row.origin === origin).map(row => row.receiverOrigin);
    return [...rows.filter(row => row.origin !== origin),
      ...[...new Set([...prior, ...receivers])].sort().map(receiverOrigin => ({origin, receiverOrigin}))];
  });
}
export function paymentApprovalGrants(vaultPath, options = {}) {
  // A grant saved by the earlier confirmation-only policy still needs its first PIN.
  return readPaymentRows(paymentApprovalFile(vaultPath, options), walletGrant).filter(row => row.pinVerified);
}
const paymentPairs = rows => rows.map(({origin, entryId}) => ({origin, entryId}));
export function listPaymentApprovals(vaultPath, options = {}) {
  return paymentPairs(paymentApprovalGrants(vaultPath, options));
}
export function rememberPaymentApprovals(vaultPath, origin, ids, options = {}, receivers = []) {
  if (!Array.isArray(ids) || !ids.length || !ids.every(id => validPaymentPair(origin, id))
    || !Array.isArray(receivers) || !receivers.every(receiver => ids.includes(receiver?.entryId) && exactPaymentOrigin(receiver.origin)))
    throw invalid('Choose an exact payment origin and wallet item.');
  return paymentPairs(updatePaymentRows(vaultPath, paymentApprovalFile(vaultPath, options), walletGrant, rows => {
    const next = rows.filter(row => row.origin !== origin || !ids.includes(row.entryId));
    for (const entryId of new Set(ids)) {
      const prior = rows.find(row => row.pinVerified && row.origin === origin && row.entryId === entryId);
      const frames = new Set([...(prior?.frameOrigins ?? []), ...receivers.filter(row => row.entryId === entryId).map(row => row.origin)]);
      next.push({ origin, entryId, pinVerified: true, ...(frames.size ? {frameOrigins: [...frames].sort()} : {}) });
    }
    return next;
  }).filter(row => row.pinVerified));
}
export function clearPaymentApproval(vaultPath, origin, entryId, options = {}) {
  if (!validPaymentPair(origin, entryId)) throw invalid('Choose an exact payment origin and wallet item.');
  return paymentPairs(updatePaymentRows(vaultPath, paymentApprovalFile(vaultPath, options), walletGrant,
    rows => rows.filter(row => row.origin !== origin || row.entryId !== entryId)).filter(row => row.pinVerified));
}

function requireProvider(provider) {
  if (typeof provider !== 'string' || !PROVIDERS.has(provider)) {
    throw invalid(`unknown site account provider: ${brief(provider)}`);
  }
  return provider;
}

function requireAccountId(accountId) {
  if (accountId === null) return null;
  if (typeof accountId !== 'string'
      || accountId.length === 0
      || accountId.length > MAX_ACCOUNT_ID_LENGTH
      || /\s/u.test(accountId)) {
    throw invalid('accountId must be null or a non-whitespace string of at most 512 characters');
  }
  return accountId;
}

export function getSiteAccount(settings, { vaultPath, siteOrigin, provider } = {}) {
  const current = validatedSettings(settings);
  if (typeof vaultPath !== 'string' || vaultPath === '') {
    throw invalid('vaultPath must be a non-empty string');
  }
  const scope = vaultScopeForPath(vaultPath);
  const origin = normalizeSiteOrigin(siteOrigin);
  requireProvider(provider);
  const row = current.siteAccounts.find(entry =>
    entry.vaultScope === scope && entry.origin === origin && entry.provider === provider);
  return row ? row.accountId : null;
}

export function listSiteAccounts(settings, vaultPath) {
  const current = validatedSettings(settings);
  const scope = vaultScopeForPath(vaultPath);
  return current.siteAccounts
    .filter(entry => entry.vaultScope === scope)
    .map(entry => ({ origin: entry.origin, provider: entry.provider, accountId: entry.accountId }))
    .sort((a, b) => (a.origin < b.origin ? -1 : a.origin > b.origin ? 1
      : a.provider < b.provider ? -1 : a.provider > b.provider ? 1 : 0));
}

export function listExplicitSiteAccounts(settings, vaultPath, options = {}) {
  const scope = vaultScopeForPath(vaultPath);
  const explicit = new Set(readSiteAccountProvenance(options).map(siteAccountKey));
  return listSiteAccounts(settings, vaultPath)
    .filter(row => explicit.has(siteAccountKey({ ...row, vaultScope: scope })));
}

export function rememberSiteAccount({ vaultPath, siteOrigin, provider, accountId, provenance }, options = {}) {
  if (typeof vaultPath !== 'string' || vaultPath === '') {
    throw invalid('vaultPath must be a non-empty string');
  }
  const scope = vaultScopeForPath(vaultPath);
  const origin = normalizeSiteOrigin(siteOrigin);
  requireProvider(provider);
  const normalizedAccountId = requireAccountId(accountId);
  if (provenance !== undefined && provenance !== 'explicit_identity') throw invalid('invalid site account provenance');
  return updateApcSettings(current => {
    const rows = current.siteAccounts
      .filter(entry => !(entry.vaultScope === scope && entry.origin === origin && entry.provider === provider))
      .map(entry => ({ ...entry }));
    if (normalizedAccountId !== null) {
      rows.push({ vaultScope: scope, origin, provider, accountId: normalizedAccountId });
    }
    return {
      schema: APC_SETTINGS_SCHEMA,
      engine: { ...current.engine },
      broker: { ...current.broker },
      siteAccounts: rows,
    };
  }, { ...options, [SITE_ACCOUNT_CHOICE]: { vaultScope: scope, origin, provider, accountId: normalizedAccountId, provenance } });
}

// D2: signIn merges too, so turning rememberDevice on or off keeps the person preference, and the other way round.
const MERGED_GROUPS = Object.freeze(['fast', 'agentMode', 'apcCloud', 'presentation', 'verification', 'proxy', 'browser', 'signIn', 'entryHints', 'captchaVision']);
export function setEngineSettings(patch, options = {}) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) {
    throw invalid('engine patch must be an object');
  }
  // The logs settings are kept in a file of their own (src/apc-logs-settings.mjs): an engine from before them refuses
  // a settings file that names them. A change to them goes there, and the rest of the patch goes on as before.
  // Checked first and written last: if the rest of the patch is refused, nothing of it has been written.
  // (The same for the history settings: src/apc-history-settings.mjs.)
  if (Object.hasOwn(patch, 'logs') || Object.hasOwn(patch, 'history')) {
    const { logs, history, ...rest } = patch;
    const own = [['logs', checkLogsPatch, setLogsSettings, logs], ['history', checkHistoryPatch, setHistorySettings, history]].filter(([name]) => Object.hasOwn(patch, name));
    for (const [, check, , part] of own) check(part);
    const settings = Object.keys(rest).length === 0 ? null : setEngineSettings(rest, options);
    for (const [, , set, part] of own) set(part, options);
    return settings ?? loadApcSettings(options);
  }
  for (const key of Object.keys(patch)) {
    if (key === 'siteKnowledge') continue; // TUICONTEXT21: strict booleans, defaults omitted.
    if (key === 'signIn') {
      // D2: the group merges, so the patch's own shape is checked first (an empty group is no change, and refused as before).
      const value = patch.signIn;
      if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0
        || Object.keys(value).some(name => !['person', 'rememberDevice'].includes(name))) {
        throw invalid('engine.signIn.person must be "agent" or "window"');
      }
      continue; // TIGHTEN20 A: validated before writing.
    }
    if (key === 'closeAfterMs' || key === 'claimIdleMs' || key === 'useOpenSession' || key === 'keepAwake' || key === 'keepAwakeExcept') continue; // validated before writing
    if (key === 'sites') continue; // TIGHTEN20 B: validated before writing.
    if (key === 'accountLane') continue; // ACCTEVAL: validated before writing (eval on|off).
    if (key === 'presentation' || key === 'verification') continue; // UF24 LEAN: validated before writing (on|off).
    if (key === 'browser') continue; // Browser preferences merge and validate before writing.
    if (key === 'proxy') continue; // PROXY26: validated before writing, credentials stay outside settings.
    if (key === 'fast') continue; // UF24: validated before writing (mode, url, model).
    if (key === 'agentMode') continue; // GEARS36: preference only, validated before writing (enabled, model).
    if (key === 'apcCloud') continue; // APC Cloud server: validated before writing (an https origin).
    if (key === 'replies') continue; // ADAPTIVE30: validated before writing (full or adaptive).
    if (key === 'stealth') continue; // STEALTHSWITCH1612: validated before writing (on or off).
    if (key === 'captchaVision') continue; // CAPTCHAVISION1712: validated before writing (enabled, url, model).
    if (key === 'cookieBanners') continue; // COOKIES: validated before writing (agent, accept or reject).
    if (key === 'cardFill') continue; // BROWSERFILL: validated before writing (engine, auto or browser).
    if (key === 'entryHints') continue; // ENTRYHINTS1112: validated before writing (each key's own words).
    if (key !== 'idleTimeoutMs' && key !== 'stateRoot' && key !== 'knowledgeRoot' && key !== 'agentModel' && key !== 'taskDone' && key !== 'handoff' && key !== 'challenge') {
      throw invalid(`unexpected engine patch field: ${brief(key)}`);
    }
  }
  // ADAPTIVELEAN36, LEANUF36: choosing lean also turns arrival motion and settle waits off (the 25 Oct Lean recipe), unless this
  // patch sets them itself. Both stay person-owned settings the owner reads; no per-call override exists.
  if (patch.fast?.mode === 'lean') {
    if (!Object.hasOwn(patch.presentation ?? {}, 'arrivalMotion')) patch = { ...patch, presentation: { ...(patch.presentation ?? {}), arrivalMotion: 'off' } };
    if (!Object.hasOwn(patch.verification ?? {}, 'settleWaits')) patch = { ...patch, verification: { ...(patch.verification ?? {}), settleWaits: 'off' } };
  }
  // A group of fields (fast, apcCloud, presentation, verification) merges with what is saved: the Engine page saves one
  // field at a time, and saving the TypeSafe endpoint must not drop the chosen mode (null still clears one field).
  const merged = current => Object.fromEntries(Object.entries(patch).map(([key, value]) =>
    [key, MERGED_GROUPS.includes(key) && value && typeof value === 'object' && !Array.isArray(value) && current.engine[key]
      ? { ...current.engine[key], ...value } : value]));
  return updateApcSettings(current => ({
    schema: APC_SETTINGS_SCHEMA,
    engine: { ...current.engine, ...merged(current) },
    broker: { ...current.broker },
    siteAccounts: current.siteAccounts.map(entry => ({ ...entry })),
  }), options);
}

export function setBrokerSettings(patch, options = {}) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) {
    throw invalid('broker patch must be an object');
  }
  for (const key of Object.keys(patch)) {
    if (key !== 'transferMode' && key !== 'siteBinding' && key !== 'oauth' && !Object.hasOwn(BROKER_POLICY_FIELDS, key)) {
      throw invalid(`unexpected broker patch field: ${brief(key)}`);
    }
  }
  // OAUTH16: a provider's default and mode merge into its saved preference; the validator checks the result.
  const oauth = current => {
    if (!Object.hasOwn(patch, 'oauth')) return current.broker.oauth;
    if (patch.oauth === null || typeof patch.oauth !== 'object' || Array.isArray(patch.oauth)) throw invalid('broker.oauth patch must be an object');
    const merged = { ...(current.broker.oauth ?? {}) };
    for (const [provider, row] of Object.entries(patch.oauth)) {
      merged[provider] = row !== null && typeof row === 'object' && !Array.isArray(row) ? { ...(merged[provider] ?? {}), ...row } : row;
    }
    return merged;
  };
  return updateApcSettings(current => ({
    schema: APC_SETTINGS_SCHEMA,
    engine: { ...current.engine },
    broker: { ...current.broker, ...patch, ...(current.broker.oauth !== undefined || Object.hasOwn(patch, 'oauth') ? { oauth: oauth(current) } : {}) },
    siteAccounts: current.siteAccounts.map(entry => ({ ...entry })),
  }), options);
}

// ACCOUNTORDER: every change to the order is ONE of these, applied under the settings lock to the file as it is then. The
// lock does not wait: a busy lock throws apc_settings_busy and the screen says "not saved" (6.8).
const withDefault = (current, provider, identityId) => ({
  ...current,
  broker: { ...current.broker, oauth: { ...(current.broker.oauth ?? {}),
    [provider]: { ...(current.broker.oauth?.[provider] ?? {}), default: identityId } } },
});
function changeAccountOrder(provider, change, options) {
  if (!OAUTH_DEFAULT_PROVIDERS.includes(provider)) throw invalid(`unknown sign-in provider: ${brief(provider)}`);
  let result = null;
  const settings = updateApcSettings(current => {
    result = change(readAccountOrderFile(options).order[provider], oauthPreference(current, provider).default, current);
    return result.default === oauthPreference(current, provider).default ? current : withDefault(current, provider, result.default);
  }, { ...options, [ACCOUNT_ORDER_KEEP_SETTINGS]: true, [ACCOUNT_ORDER_CHANGE]: () => ({ [provider]: result.stored }) });
  const preference = oauthPreference(settings, provider);
  return { ok: true, provider, default: preference.default, mode: preference.mode, stored: [...readAccountOrder(options)[provider]], settings };
}
/**
 * The person's move: `identityId` to the top, the end, or before another account. `listed` are the accounts the screen
 * lists that were never placed (they are placed only as far as this move needs); `aliases` follow set-up vault logins.
 */
// `top` is the default the screen showed (null: none). When given and the stored default is no longer it, the move is
// refused with account_order_changed and nothing is written: the screen redraws (verifier F1, 1 Dec).
// `first` is the account the screen showed in place 1 (null: an empty list): with no default, `top` is null on every screen,
// so a stale screen is told apart by its first row (verifier R1, 1 Dec).
export function moveAccountOrder({ provider, identityId, to, before, after, top, first, listed = [], aliases = {} } = {}, options = {}) {
  if (!oauthIdentityIdValid(provider, identityId)) throw invalid(`a ${brief(provider)} identityId is required`);
  if (before !== undefined && !oauthIdentityIdValid(provider, before)) throw invalid('before must be an identityId of the same provider');
  if (after !== undefined && !oauthIdentityIdValid(provider, after)) throw invalid('after must be an identityId of the same provider');
  if ([before, after, to].filter(value => value !== undefined).length !== 1 || (to !== undefined && !['top', 'end'].includes(to))) {
    throw invalid('a move goes to the top, to the end, before or after another account');
  }
  if (top !== undefined && top !== null && !oauthIdentityIdValid(provider, top)) throw invalid('top must be null or an identityId of the same provider');
  if (first !== undefined && first !== null && !oauthIdentityIdValid(provider, first)) throw invalid('first must be null or an identityId of the same provider');
  const valid = (Array.isArray(listed) ? listed : []).filter(id => oauthIdentityIdValid(provider, id));
  return changeAccountOrder(provider, (stored, defaultId) => {
    const shownFirst = effectiveOrder({ stored, defaultId, aliases, listed: valid })[0] ?? null;
    if ((top !== undefined && (top ?? null) !== defaultId) || (first !== undefined && (first ?? null) !== shownFirst)) {
      throw Object.assign(new Error('The order changed on another screen: it is shown again; make the move there.'), { code: 'account_order_changed' });
    }
    return applyOrderMove({ stored, defaultId, aliases, listed: valid,
      move: before !== undefined ? { identityId, before } : after !== undefined ? { identityId, after } : { identityId, to } });
  }, options);
}
/** An account deleted (or unlinked): it leaves the order; if it was the default there is NO default (6.1 point 3). */
export function forgetAccountsInOrder(identityIds, options = {}) {
  const ids = (Array.isArray(identityIds) ? identityIds : [identityIds]).filter(id => typeof id === 'string');
  if (!ids.length) return { ok: true, changed: false };
  const providers = OAUTH_DEFAULT_PROVIDERS.filter(p => ids.some(id => oauthIdentityIdValid(p, id)));
  let changed = false;
  for (const provider of providers) {
    const stored = readAccountOrder(options)[provider];
    const defaultId = oauthPreference(loadApcSettings(options), provider).default;
    if (!stored.some(id => ids.includes(id)) && !ids.includes(defaultId)) continue;
    changeAccountOrder(provider, (now, current) => ({ stored: withoutIds(now, ids),
      default: ids.includes(current) ? null : current }), options);
    changed = true;
  }
  return { ok: true, changed };
}
/** A vault login set up as an account: its entry follows it in place, under its new identity (6.2). Moves nothing. */
export function replaceAccountInOrder({ provider, from, to } = {}, options = {}) {
  if (!oauthIdentityIdValid(provider, from) || !oauthIdentityIdValid(provider, to) || from === to) return { ok: true, changed: false };
  const stored = readAccountOrder(options)[provider];
  const defaultId = oauthPreference(loadApcSettings(options), provider).default;
  if (!stored.includes(from) && defaultId !== from) return { ok: true, changed: false };
  changeAccountOrder(provider, (now, current) => {
    const nextDefault = current === from ? to : current;
    return { stored: replaceInOrder(now, from, to), default: nextDefault };
  }, options);
  return { ok: true, changed: true };
}

export function setBrokerPin(pin, options = {}) {
  if (pin !== null && (typeof pin !== 'string' || !FOUR_DIGIT_PIN.test(pin))) {
    throw invalid('broker PIN must be exactly four digits or null to clear it');
  }
  const pinSalt = pin === null ? null : randomBytes(16).toString('hex');
  const pinHash = pin === null ? null : hashBrokerPin(pin, pinSalt);
  return updateApcSettings(current => ({
    schema: APC_SETTINGS_SCHEMA,
    engine: { ...current.engine },
    broker: {
      ...current.broker,
      // A PIN may back the human relay while sobriety remains the selected
      // gate. Preserve an explicitly selected pin-only legacy mode.
      transferMode: pin === null && current.broker.transferMode === 'pin' ? 'sobriety' : current.broker.transferMode,
      pinSalt,
      pinHash,
    },
    siteAccounts: current.siteAccounts.map(entry => ({ ...entry })),
  }), options);
}

export function verifyBrokerPin(pin, settings = undefined, purpose = 'login') {
  if (typeof pin !== 'string' || !FOUR_DIGIT_PIN.test(pin)) return false;
  try {
    const current = validatedSettings(settings ?? loadApcSettings());
    const { transferMode, pinSalt, pinHash } = current.broker;
    // The relay is a human authorization channel for sobriety and approval
    // too. Off never gains an authorization path from a configured PIN.
    if ((purpose === 'payment' ? !['pin', 'remember'].includes(current.broker.paymentMode) : transferMode === 'off')
      || pinSalt === null || pinHash === null) return false;
    const expected = Buffer.from(pinHash, 'hex');
    const actual = Buffer.from(hashBrokerPin(pin, pinSalt), 'hex');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

// TUICONTEXT21: one settings snapshot per command, including recursive owner steps.
const siteKnowledgeReads = new WeakMap();
export function readSiteKnowledge(context, options = {}) {
  if (context && siteKnowledgeReads.has(context)) return siteKnowledgeReads.get(context);
  const value = loadEngineSettings(options).engine.siteKnowledge;
  const policy = Object.freeze({ remember: value?.remember !== false, use: value?.use !== false });
  if (context) siteKnowledgeReads.set(context, policy);
  return policy;
}

// ACCTEVAL (23 Oct 2026): whether `eval` runs on an account's signed-in page
// (engine.accountLane.eval). On unless the person set it off; a settings file
// that cannot be read leaves eval ON — the setting is a person's opt-out, and
// an unreadable file is reported where settings are read, not here.
// SETTLEAUTO36: the capability session supplies synchronous, request-scoped
// resolution. Settings imports no capability/lever policy; without registration
// Auto retains main's behavior. The resolver observes explicit overrides too so
// a receipt can retain the setting used at the read, but cannot override them.
let settleResolver = null;
export function setSettleResolver(resolver) {
  if (resolver !== null && typeof resolver !== 'function') throw new TypeError('invalid settle resolver');
  settleResolver = resolver;
}
export function resolveSettleWaits(value = 'auto', options = {}) {
  const resolved = settleResolver?.(value, options);
  // Navigation is a separate held site, including explicit Off. Only the
  // registered capability resolver may release it; settings alone stays On.
  if (options.site === 'navigate') return resolved === 'off' ? 'off' : 'on';
  return value === 'on' || value === 'off' ? value : resolved === 'off' ? 'off' : 'on';
}
// Missing preferences use their normal defaults; an unreadable settings file disables both.
export function readBrowserFeatures(options = {}) {
  try {
    const engine = loadEngineSettings(options).engine, browser = engine.browser ?? {};
    const graphics = browser.hostGraphics;
    // STEALTHSWITCH1612: with stealth features off, no fake graphics report and no key-by-key search typing.
    return browserFeaturesWithStealth({ hostGraphics: graphics === 'on' || graphics === 'fake' || graphics === 'off' ? graphics : 'fake',
      searchTyping: browser.searchTyping ?? 'off' }, stealthMode(engine));
  } catch { return { hostGraphics: 'off', searchTyping: 'off' }; }
}
// CAPTCHAVISION1712: the typed-code reader's local vision model, as the person set it. Off (null) unless enabled and a
// loopback url are both set; unreadable settings are off.
export function readCaptchaVision(options = {}) {
  try {
    const vision = loadEngineSettings(options).engine.captchaVision ?? {};
    return vision.enabled === 'on' && typeof vision.url === 'string' ? { url: vision.url, model: vision.model ?? null } : null;
  } catch { return null; }
}
// STEALTHSWITCH1612: the person's stealth choice, "on" (the default, and for settings that cannot be read: nothing changes
// from before the switch existed) or "off".
export function readStealth(options = {}) {
  try { return stealthMode(loadEngineSettings(options).engine); } catch { return 'on'; }
}
// WEBRTCPREF (17 Nov 2026): the WebRTC address policy, proxied (the default, and for settings that cannot be read), all
// or off. Read at each browser launch (src/browser-kernel-profile-preferences.mjs decides with the lane's egress).
export function readWebrtcPolicy(options = {}) {
  try {
    const policy = loadEngineSettings(options).engine.browser?.webrtcPolicy;
    return policy === 'all' || policy === 'off' ? policy : 'proxied';
  } catch { return 'proxied'; }
}
export function readNavigationRanker(options = {}) {
  try {
    const mode = loadEngineSettings(options).engine.presentation?.navigationRanker;
    return mode === 'model2vec' ? mode : 'off';
  } catch { return 'off'; }
}
// WINDOWGROW (16 Nov 2026): the elastic window, all (the default, and for settings that cannot be read: WINDOW_GROW_DEFAULT in
// src/pure/window-grow.mjs), run or off.
export function readWindowGrow(options = {}) {
  try {
    const mode = loadEngineSettings(options).engine.presentation?.windowGrow;
    return mode === 'off' || mode === 'run' || mode === 'all' ? mode : WINDOW_GROW_DEFAULT;
  } catch { return WINDOW_GROW_DEFAULT; }
}
// ENTRYHINTS1112 (ruling 215): engine.entryHints as the engine acts on it now ({ enabled, outside, landing, probe, shared,
// waitMs }, absent keys at their defaults). Read on every call: a change takes effect on the next navigate. Settings
// that cannot be read turn the feature off (nothing is looked up for a person whose choices are unknown).
export function readEntryHints(options = {}) {
  try { return entryHintsSettings(loadEngineSettings(options).engine.entryHints); }
  catch { return entryHintsSettings({ enabled: 'off', outside: 'off', landing: 'off', probe: 'off', shared: 'off' }); }
}
// Existing owner sites keep receiving only on/off. No await, timer or new async context.
export function readEngineSwitch(group, name, options = {}) {
  if (group === 'presentation' && name === 'taskLinks') {
    // ENTRYHINTS1112 (ruling 215): a choice made stands; with none made, task links follow entry hints (on by default).
    try {
      const engine = loadEngineSettings(options).engine, chosen = engine.presentation?.taskLinks;
      return chosen === 'on' || chosen === 'off' ? chosen : engine.entryHints?.enabled === 'off' ? 'off' : 'on';
    } catch { return 'off'; }
  }
  if (group === 'verification' && name === 'settleWaits') {
    let value;
    try { value = loadEngineSettings(options).engine.verification?.settleWaits ?? 'auto'; }
    catch { value = 'on'; } // Unreadable settings retain main's conservative behavior.
    return resolveSettleWaits(value, options);
  }
  // (1.0.23: arrival motion is off unless a person turned it on. A bot check still gets its own motion from the challenge gate.)
  const motion = group === 'presentation' && name === 'arrivalMotion';
  try {
    const engine = loadEngineSettings(options).engine, chosen = engine[group]?.[name];
    const value = motion ? (chosen === 'on' ? 'on' : 'off') : chosen === 'off' ? 'off' : 'on';
    // STEALTHSWITCH1612: arrival motion is off while the person has stealth features off.
    return group === 'presentation' ? presentationSwitchWithStealth(name, value, stealthMode(engine)) : value;
  } catch { return motion ? 'off' : 'on'; }
}
// ADAPTIVE30 (31 Oct 2026): how replies are sized — "full" (the default) or "adaptive" (engine.replies). APC_REPLIES in
// the owner's environment wins (a test, a measurement); a settings file that cannot be read means full.
export function readRepliesSetting(options = {}) {
  const env = options.env ?? process.env;
  if (env.APC_REPLIES === 'adaptive' || env.APC_REPLIES === 'full') return env.APC_REPLIES;
  try { return loadEngineSettings(options).engine.replies === 'adaptive' ? 'adaptive' : 'full'; } catch { return 'full'; }
}
// UF24 (25 Oct 2026): fast mode from the person's settings — engine.fast {mode, url, model} and the TypeSafe key in a file
// of its own beside the settings file (0600, written from the Engine tab, never shown or logged). Mode absent: fast while
// a key is set, else standard; without a key the mode is standard whatever was chosen (the choice waits for a key).
// A host's APC_FAST_* environment still takes precedence (apc-fast-provider fastConfig).
// API keys the person pastes (TypeSafe, APC Cloud): each a one-line 0600 file beside settings.json, never in it. The
// interface learns only whether a key is saved and its last four characters (keys of 12 or more), never the key.
const keyFile = (name, options) => path.join(path.dirname(apcSettingsPath(options)), name);
const keySaved = (name, options) => { if (isHosted()) return false; try { return statSync(keyFile(name, options)).size > 0; } catch { return false; } };
function writeKey(name, secret, options) {
  refuseHostedWrite();
  const file = keyFile(name, options);
  if (secret === null) { try { unlinkSync(file); } catch (error) { if (error?.code !== 'ENOENT') throw error; } return false; }
  if (typeof secret !== 'string' || !secret.trim() || secret.length > 4096 || /[\r\n\u0000]/u.test(secret)) throw invalid('the key is one line of text');
  mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const fd = openSync(file, name === 'fast-key.check' || name === 'openrouter-key.check' ? 'wx' : 'w', 0o600);
  try {
    try { writeSync(fd, secret.trim()); if (name === 'fast-key.check' || name === 'openrouter-key.check') fsyncSync(fd); } finally { closeSync(fd); }
    chmodSync(file, 0o600);
    return true;
  } catch (error) {
    // Exclusive open succeeded, so only this writer owns this failed candidate.
    if (name === 'fast-key.check' || name === 'openrouter-key.check') { try { unlinkSync(file); } catch { /* preserve original I/O failure */ } }
    throw error;
  }
}
function keyHint(name, options) {
  if (isHosted()) return null;
  try { const key = readFileSync(keyFile(name, options), 'utf8').trim(); return key.length >= 12 ? key.slice(-4) : null; } catch { return null; }
}
// Proxy credentials never offer a hint: even the last characters could disclose a password.
export function apcProxyAuthPath(options = {}) { return keyFile('proxy-auth', options); }
export function proxyAuthConfigured(options = {}) { return keySaved('proxy-auth', options); }
export function setProxyAuth(auth, options = {}) {
  if (auth !== null && (typeof auth !== 'string' || !/^[^:\r\n\u0000]+:[^\r\n\u0000]+$/u.test(auth) || auth !== auth.trim()))
    throw invalid('proxy credentials must be one line of user:password');
  return writeKey('proxy-auth', auth, options);
}
export function readProxySettings(options = {}) {
  // Do not silently disable the configured route if settings cannot be read.
  const proxy = loadEngineSettings(options).engine.proxy ?? {};
  const server = proxy.server ?? null;
  return { enabled: Boolean(server) && proxy.enabled !== 'off', server, bypass: proxy.bypass ?? null,
    authFile: proxyAuthConfigured(options) ? apcProxyAuthPath(options) : null };
}
// TWOKEYS36: resolution is shared by the engine and both human interfaces. Only
// paths leave this function; key text is never a setting, fact or diagnostic.
export function resolveFastKeys(options = {}) {
  const fast = keySaved('fast-key', options) ? apcFastKeyPath(options) : null;
  let legacy = false;
  if (fast) {
    try { legacy = readFileSync(fast, 'utf8').trim().startsWith(OPENROUTER_KEY_PREFIX); }
    catch { /* retain the landed TypeSafe default for an unreadable file */ }
  }
  return { typesafeKey: legacy ? null : fast,
    openRouterKey: keySaved('openrouter-key', options) ? apcOpenRouterKeyPath(options) : legacy ? fast : null };
}
// Closed presence facts, separate from every pinned engine configuration object.
export function fastKeySlots(options = {}) {
  const keys = resolveFastKeys(options);
  return { typesafeKeySet: keys.typesafeKey !== null, openRouterKeySet: keys.openRouterKey !== null };
}
export function apcFastKeyPath(options = {}) { return keyFile('fast-key', options); }
// Retain the old physical-slot predicate for callers inspecting legacy storage.
export function fastKeyConfigured(options = {}) { return keySaved('fast-key', options); }
export function apcOpenRouterKeyPath(options = {}) { return keyFile('openrouter-key', options); }
export function openRouterKeyConfigured(options = {}) { return resolveFastKeys(options).openRouterKey !== null; }
const keyBusy = () => Object.assign(new Error('An API key check is already in progress.'), { code: 'apc_settings_busy' });
function keyUnreserved(name, options) {
  refuseHostedWrite();
  if (existsSync(keyFile(`${name}.check`, options))) throw keyBusy();
}
// Only preferences used by a key probe join the key transaction. The existing
// settings lock is already held; fast-lock acquisition never waits. Run the
// validated write (including rollback) once, without re-running the mutator.
// C14: the key transaction pairs the keys with the settings file beside them (apcSettingsPath). A write to
// any other settings file is serialized by that file's own lock, already held, and never takes engine-keys.lock.
function withFastRouteWrite(current, next, options, write) {
  const changed = ['url', 'model', 'handbackModel'].some(name =>
    current.engine.fast?.[name] !== next.engine.fast?.[name]);
  return changed && pairedWithKeys(options) ? withFastKeyLock(options, write) : write();
}
function pairedWithKeys(options) {
  if (options.filePath === undefined) return true;
  // .native returns the on-disk letter case; a case-only difference counts as the same file (a case-insensitive
  // disk), which on a case-sensitive disk only over-serializes, never under-locks.
  const canonical = file => {
    const resolved = path.resolve(file);
    try { return realpathSync.native(resolved); } catch { /* not yet written */ }
    try { return path.join(realpathSync.native(path.dirname(resolved)), path.basename(resolved)); } catch { return resolved; }
  };
  return canonical(resolveFilePath(options)).toLowerCase() === canonical(apcSettingsPath(options)).toLowerCase();
}
// Mutations serialize, but a network probe holds only its own candidate. A
// crashed mutation leaves a lock for recovery rather than guessing its owner.
function withFastKeyLock(options, action) {
  refuseHostedWrite();
  const lock = keyFile('engine-keys.lock', options);
  mkdirSync(path.dirname(lock), { recursive: true, mode: 0o700 });
  // Publish an already-populated directory, so a crash cannot leave an
  // anonymous held lock. Empty release remnants and proven dead PIDs recover; age never evicts
  // a live or paused writer. Tokens prevent an old release removing a new lock.
  const token = `${process.pid}-${randomBytes(16).toString('hex')}`, marker = `${token}.owner`;
  const candidate = `${lock}.tmp-${token}`;
  const release = (directory, owned) => {
    try { unlinkSync(path.join(directory, owned)); }
    catch (error) { if (!['ENOENT', 'ENOTDIR'].includes(error?.code)) throw error; }
    try { rmdirSync(directory); }
    catch (error) { if (!['ENOENT', 'ENOTDIR', 'ENOTEMPTY', 'EEXIST'].includes(error?.code)) throw error; }
  };
  const held = file => {
    try { return lstatSync(file); }
    catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  };
  const reap = () => {
    const stat = held(lock);
    if (!stat) return;
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw keyBusy();
    let names;
    try { names = readdirSync(lock); }
    catch (error) { if (error?.code === 'ENOENT') return; throw error; }
    if (names.length === 0) {
      // Release may die after unlinking its marker. Atomic rmdir cannot evict
      // a replacement live owner: valid writers publish populated directories.
      try { rmdirSync(lock); }
      catch (error) {
        if (error?.code === 'ENOENT') return;
        if (['ENOTEMPTY', 'EEXIST', 'ENOTDIR'].includes(error?.code)) throw keyBusy();
        throw error;
      }
      return;
    }
    if (names.length !== 1 || !/^[1-9][0-9]*-[a-f0-9]{32}\.owner$/u.test(names[0])) throw keyBusy();
    const owned = names[0], file = path.join(lock, owned), owner = held(file);
    if (!owner) return;
    if (!owner.isFile() || owner.isSymbolicLink()) throw keyBusy();
    const pid = Number(owned.split('-')[0]);
    let recorded;
    try { recorded = readFileSync(file, 'utf8'); }
    catch (error) { if (error?.code === 'ENOENT') return; throw error; }
    if (!Number.isSafeInteger(pid) || recorded !== `${pid}\n`) throw keyBusy();
    try { process.kill(pid, 0); }
    catch (error) {
      if (error?.code === 'ESRCH') { release(lock, owned); return; }
      throw keyBusy();
    }
    throw keyBusy();
  };
  mkdirSync(candidate, { mode: 0o700 });
  let acquired = false;
  try {
    const fd = openSync(path.join(candidate, marker), 'wx', 0o600);
    try { writeSync(fd, `${process.pid}\n`); fsyncSync(fd); } finally { closeSync(fd); }
    if (process.platform !== 'win32') {
      const directory = openSync(candidate, 'r');
      try { fsyncSync(directory); } finally { closeSync(directory); }
    }
    for (let attempt = 0; attempt < 3 && !acquired; attempt++) {
      reap();
      try { renameSync(candidate, lock); acquired = true; }
      catch (error) {
        if (!['EEXIST', 'ENOTEMPTY', 'ENOTDIR', 'EISDIR', 'EPERM', 'EACCES'].includes(error?.code)) throw error;
      }
    }
    if (!acquired) throw keyBusy();
    syncKeyDirectory(options);
    return action();
  } finally { release(acquired ? lock : candidate, marker); }
}
function syncKeyDirectory(options) {
  if (process.platform !== 'win32') {
    const fd = openSync(path.dirname(apcFastKeyPath(options)), 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
  }
}
function writeFastKeyAtomic(name, secret, options) {
  refuseHostedWrite();
  if (secret === null) { writeKey(name, null, options); syncKeyDirectory(options); return false; }
  if (typeof secret !== 'string' || !secret.trim() || secret.length > 4096 || /[\r\n\u0000]/u.test(secret)) throw invalid('the key is one line of text');
  const file = keyFile(name, options), temp = `${file}.tmp-${process.pid}-${randomBytes(8).toString('hex')}`;
  let fd;
  try {
    fd = openSync(temp, 'wx', 0o600);
    writeSync(fd, secret.trim()); fsyncSync(fd); closeSync(fd); fd = undefined;
    renameSync(temp, file); syncKeyDirectory(options);
    return true;
  } finally {
    if (fd !== undefined) closeSync(fd);
    try { unlinkSync(temp); } catch (error) { if (error?.code !== 'ENOENT') throw error; }
  }
}
function preserveLegacyFastKey(options) {
  const keys = resolveFastKeys(options);
  if (keys.openRouterKey !== apcFastKeyPath(options)) return;
  keyUnreserved('openrouter-key', options);
  // Durable destination FIRST. At every interruption the old credential remains
  // readable in fast-key, openrouter-key, or both. Never overwrite a new slot.
  writeFastKeyAtomic('openrouter-key', readFileSync(keys.openRouterKey, 'utf8'), options);
}
export function setFastKey(secret, options = {}) {
  return withFastKeyLock(options, () => {
    keyUnreserved('fast-key', options);
    if (secret === null && !resolveFastKeys(options).typesafeKey) return false;
    if (secret !== null) preserveLegacyFastKey(options);
    return writeFastKeyAtomic('fast-key', secret, options);
  });
}
export function setOpenRouterKey(secret, options = {}) {
  return withFastKeyLock(options, () => {
    keyUnreserved('openrouter-key', options);
    if (secret === null) {
      const keys = resolveFastKeys(options);
      // Remove the legacy fallback before the authoritative slot so clear cannot
      // resurrect a superseded credential, even if interrupted between unlinks.
      if (!keys.typesafeKey && keySaved('fast-key', options)) {
        keyUnreserved('fast-key', options);
        writeFastKeyAtomic('fast-key', null, options);
      }
    }
    return writeFastKeyAtomic('openrouter-key', secret, options);
  });
}
function setKeyCandidate(name, secret, options) {
  if (secret === null) throw invalid('the candidate key must be one line of text');
  return withFastKeyLock(options, () => {
    try { writeKey(`${name}.check`, secret, options); }
    catch (error) { if (error.code === 'EEXIST') throw keyBusy(); throw error; }
    return keyFile(`${name}.check`, options);
  });
}
export function setFastKeyCandidate(secret, options = {}) { return setKeyCandidate('fast-key', secret, options); }
export function setOpenRouterKeyCandidate(secret, options = {}) { return setKeyCandidate('openrouter-key', secret, options); }
export function promoteFastKeyCandidate(options = {}, validate) {
  withFastKeyLock(options, () => {
    validate?.(); // Synchronous stamp check before preservation or promotion.
    preserveLegacyFastKey(options);
    renameSync(keyFile('fast-key.check', options), apcFastKeyPath(options));
    syncKeyDirectory(options);
  });
}
export function promoteOpenRouterKeyCandidate(options = {}, validate) {
  withFastKeyLock(options, () => {
    validate?.(); // Same transaction as every route dependency mutation.
    renameSync(keyFile('openrouter-key.check', options), apcOpenRouterKeyPath(options));
    syncKeyDirectory(options);
  });
}
export function discardFastKeyCandidate(options = {}) { writeKey('fast-key.check', null, options); }
export function discardOpenRouterKeyCandidate(options = {}) { writeKey('openrouter-key.check', null, options); }
export function fastKeyHint(options = {}) { return resolveFastKeys(options).typesafeKey ? keyHint('fast-key', options) : null; }
export function openRouterKeyHint(options = {}) {
  const file = resolveFastKeys(options).openRouterKey;
  return file ? keyHint(path.basename(file), options) : null;
}
export function apcCloudKeyPath(options = {}) { return keyFile('apc-cloud-key', options); }
export function apcCloudKeyBindingPath(options = {}) { return keyFile('apc-cloud-key-origin', options); }
// Cloud key files never follow links, including on clear. Read through a checked
// descriptor too, so replacing the path with a symlink after lstat cannot expose a key.
function cloudFileStat(file) {
  if (isHosted()) return null; // 10.16.2 / C3: hosted, no key file beside the settings file exists for the engine
  try {
    const stat = lstatSync(file, { bigint: true });
    if (stat.isSymbolicLink()) throw invalid('the APC Cloud key and binding must not be symbolic links');
    if (!stat.isFile()) throw invalid('the APC Cloud key and binding must be regular files');
    return stat;
  } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
}
const sameCloudFile = (a, b) => a && b && a.dev === b.dev && a.ino === b.ino;
const cloudFileVersion = stat => `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}`;
function readCloudFile(file) {
  if (isHosted()) return { missing: true, value: null, version: null };
  const before = cloudFileStat(file);
  if (!before) return { missing: true, value: null, version: null };
  let fd;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
    const opened = fstatSync(fd, { bigint: true });
    if (!sameCloudFile(before, opened)) throw invalid('the APC Cloud key files changed during the read');
    const value = readFileSync(fd, 'utf8');
    const after = fstatSync(fd, { bigint: true });
    if (cloudFileVersion(opened) !== cloudFileVersion(after)) throw invalid('the APC Cloud key files changed during the read');
    return { missing: false, value, version: cloudFileVersion(after) };
  } finally { if (fd !== undefined) closeSync(fd); }
}
// Atomic replacement avoids torn key reads; no backup of a replaced secret is retained.
function writeCloudFile(file, value, assertHeld) {
  refuseHostedWrite();
  cloudFileStat(file);
  assertHeld();
  if (value === null) { try { unlinkSync(file); } catch (error) { if (error?.code !== 'ENOENT') throw error; } return; }
  const temp = `${file}.tmp-${process.pid}-${randomBytes(8).toString('hex')}`;
  let fd;
  try {
    fd = openSync(temp, 'wx', 0o600);
    writeSync(fd, value);
    closeSync(fd); fd = undefined;
    cloudFileStat(file);
    assertHeld();
    renameSync(temp, file);
  } finally {
    if (fd !== undefined) closeSync(fd);
    try { unlinkSync(temp); } catch (error) { if (error?.code !== 'ENOENT') throw error; }
  }
}
export function cloudKeyConfigured(options = {}) {
  try { return (cloudFileStat(apcCloudKeyPath(options))?.size ?? 0n) > 0n; } catch { return false; }
}
const CLOUD_KEY_LOCK_WAIT_MS = 2000;
const CLOUD_KEY_LOCK_STALE_MS = 30_000;
const cloudLockSleep = new Int32Array(new SharedArrayBuffer(4));
function cloudLockOwnerGone(value) {
  if (!/^[1-9][0-9]*\s*$/u.test(value)) return false;
  const pid = Number(value.trim());
  if (!Number.isSafeInteger(pid)) return false;
  try { process.kill(pid, 0); return false; }
  catch (error) { return error?.code === 'ESRCH'; }
}
function cloudLockStat(lock) {
  try {
    const stat = lstatSync(lock, { bigint: true });
    if (stat.isSymbolicLink()) throw invalid('the APC Cloud key lock must not be a symbolic link');
    return stat;
  } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
}
function releaseCloudLock(lock, marker) {
  // Every published directory already contains a unique owner marker. Removing
  // an old marker cannot remove a replacement owner's marker, and rmdir cannot
  // remove its nonempty directory. No lstat/unlink race can evict a fresh owner.
  try { unlinkSync(path.join(lock, marker)); }
  catch (error) { if (!['ENOENT', 'ENOTDIR'].includes(error?.code)) throw error; }
  try { rmdirSync(lock); }
  catch (error) { if (!['ENOENT', 'ENOTDIR', 'ENOTEMPTY', 'EEXIST'].includes(error?.code)) throw error; }
}
function reapCloudKeyLock(lock) {
  const held = cloudLockStat(lock);
  if (!held) return;
  if (held.isFile()) {
    // Compatibility with old file locks. New owners always publish directories,
    // which unlink cannot remove, even if two legacy-lock reapers race.
    let record;
    try { record = readCloudFile(lock); }
    catch (error) {
      if (['ENOENT', 'EISDIR', 'apc_settings_invalid'].includes(error?.code)) return;
      throw error;
    }
    if (record.version !== cloudFileVersion(held)
      || !(cloudLockOwnerGone(record.value ?? '') || Date.now() - Number(held.mtimeMs) > CLOUD_KEY_LOCK_STALE_MS)) return;
    const current = cloudLockStat(lock);
    if (!sameCloudFile(current, held) || cloudFileVersion(current) !== cloudFileVersion(held)) return;
    try { unlinkSync(lock); }
    catch (error) {
      if (error?.code === 'ENOENT') return;
      if (['EISDIR', 'EPERM'].includes(error?.code) && cloudLockStat(lock)?.isDirectory()) return;
      throw error;
    }
    return;
  }
  if (!held.isDirectory()) throw invalid('the APC Cloud key lock must be a file or directory');
  let names;
  try { names = readdirSync(lock); } catch (error) { if (error?.code === 'ENOENT') return; throw error; }
  if (names.length !== 1 || !/^[1-9][0-9]*-[a-f0-9]{32}\.owner$/u.test(names[0])) return;
  const marker = names[0];
  let owner;
  try { owner = cloudFileStat(path.join(lock, marker)); } catch (error) { if (error?.code === 'ENOTDIR') return; throw error; }
  if (owner && (cloudLockOwnerGone(marker.split('-')[0]) || Date.now() - Number(owner.mtimeMs) > CLOUD_KEY_LOCK_STALE_MS)) {
    releaseCloudLock(lock, marker);
  }
}
// Only saves, clears, and the one-time legacy binding write take this lock.
function withCloudKeyLock(options, run) {
  refuseHostedWrite();
  const lock = `${apcCloudKeyPath(options)}.lock`;
  mkdirSync(path.dirname(lock), { recursive: true, mode: 0o700 });
  const token = `${process.pid}-${randomBytes(16).toString('hex')}`, marker = `${token}.owner`;
  const candidate = `${lock}.tmp-${token}`;
  mkdirSync(candidate, { mode: 0o700 });
  let acquired = false;
  const deadline = performance.now() + CLOUD_KEY_LOCK_WAIT_MS;
  try {
    const fd = openSync(path.join(candidate, marker), 'wx', 0o600);
    try { writeSync(fd, `${process.pid}\n`); } finally { closeSync(fd); }
    while (!acquired) {
      if (performance.now() >= deadline) throw busy('another update holds the APC Cloud key lock; please try again');
      cloudLockStat(lock); // Refuse symlinks before attempting the directory rename.
      try { renameSync(candidate, lock); acquired = true; }
      catch (error) {
        if (!['EEXIST', 'ENOTEMPTY', 'ENOTDIR', 'EISDIR', 'EPERM', 'EACCES'].includes(error?.code)) throw error;
        reapCloudKeyLock(lock);
        Atomics.wait(cloudLockSleep, 0, 0, Math.min(20, Math.max(1, deadline - performance.now())));
      }
    }
    const assertHeld = () => {
      if (!cloudFileStat(path.join(lock, marker))) throw busy('the APC Cloud key lock expired; please try again');
    };
    assertHeld();
    return run(assertHeld);
  } finally { releaseCloudLock(acquired ? lock : candidate, marker); }
}
function cloudOrigin(url) {
  try {
    const parsed = new URL(url);
    return ['https:', 'http:'].includes(parsed.protocol) && !parsed.username && !parsed.password
      && parsed.pathname === '/' && !parsed.search && !parsed.hash ? parsed.origin : null;
  } catch { return null; }
}
function cloudKeyBinding(options) {
  try {
    const snapshot = readCloudFile(apcCloudKeyBindingPath(options));
    const value = snapshot.value?.trim(), origin = cloudOrigin(value);
    return { ...snapshot, origin: origin === value ? origin : null };
  } catch { return { origin: null, missing: false, value: null, version: null }; }
}
export function cloudKeyUpdateStamp(options = {}) {
  const settings = cloudFileStat(resolveFilePath(options));
  return JSON.stringify([readCloudFile(apcCloudKeyPath(options)).version, readCloudFile(apcCloudKeyBindingPath(options)).version, settings ? cloudFileVersion(settings) : null]);
}
export function setCloudKey(secret, options = {}) {
  if (secret !== null && (typeof secret !== 'string' || !secret.trim() || secret.length > 4096 || /[\r\n\u0000]/u.test(secret)))
    throw invalid('the key is one line of text');
  return withCloudKeyLock(options, assertHeld => {
    let settingsGuard;
    if (options.expectedStamp !== undefined) {
      try { settingsGuard = openSync(`${resolveFilePath(options)}.lock`, 'wx', 0o600); }
      catch (error) { if (error.code === 'EEXIST') throw busy('settings changed during connection; check settings before trying again'); throw error; }
    }
    try {
    // Read strictly before changing either file: a failed/mismatched confirmation saves nothing.
    const origin = secret === null ? null : cloudOrigin(loadEngineSettings(options).engine.apcCloud?.url ?? APC_CLOUD_URL);
    const confirmed = options.for === undefined ? cloudOrigin(APC_CLOUD_URL) : cloudOrigin(options.for);
    if (secret !== null && (!origin || confirmed !== origin
      || (options.for !== undefined && confirmed !== options.for))) {
      throw new ApcSettingsError('apc_cloud_key_address_changed',
        'The APC Cloud address changed or has not been confirmed. Please confirm the address in Engine settings before saving the key.');
    }
    if (options.expectedStamp !== undefined && cloudKeyUpdateStamp(options) !== options.expectedStamp)
      throw new ApcSettingsError('apc_cloud_key_changed', 'The saved key changed during connection. Check settings before trying again.');
    cloudFileStat(apcCloudKeyPath(options));
    cloudFileStat(apcCloudKeyBindingPath(options));
    // An exchanged device key can replace an existing key atomically only when its binding is already this origin.
    if (options.expectedStamp !== undefined && secret !== null) {
      const prior = readCloudFile(apcCloudKeyPath(options));
      const binding = cloudKeyBinding(options);
      if (!prior.missing && prior.value?.trim() && binding.origin !== origin)
        throw new ApcSettingsError('apc_cloud_key_unbound', 'The existing key is bound to another or unknown address. Resolve that binding before connecting.');
      if (binding.origin !== origin) writeCloudFile(apcCloudKeyBindingPath(options), origin, assertHeld);
      writeCloudFile(apcCloudKeyPath(options), secret.trim(), assertHeld);
      return true;
    }
    // Remove the old secret first. Even an interrupted save cannot pair it with the new origin.
    writeCloudFile(apcCloudKeyPath(options), null, assertHeld);
    writeCloudFile(apcCloudKeyBindingPath(options), origin, assertHeld);
    if (secret !== null) { writeCloudFile(apcCloudKeyPath(options), secret.trim(), assertHeld); }
    return secret !== null;
    } finally { if (settingsGuard !== undefined) {
      const lock = `${resolveFilePath(options)}.lock`;
      try { const held = fstatSync(settingsGuard, { bigint: true });
        const current = cloudFileStat(lock);
        if (sameCloudFile(held, current)) unlinkSync(lock);
      } finally { closeSync(settingsGuard); }
    } }
  });
}
function unboundCloudKey(binding, origin, currentOrigin) {
  const savedFor = binding.origin ?? (binding.missing ? 'unknown (legacy binding missing)' : 'unknown (binding unreadable)');
  const requested = binding.origin === origin ? currentOrigin : origin;
  return { ok: false, code: 'apc_cloud_key_unbound',
    error: `The APC Cloud key was saved for ${savedFor}; the requested address is ${requested ?? 'invalid (only HTTP(S) is allowed)'}. Please enter the APC Cloud key again in Engine settings for the new address.` };
}
// The only secret read for cloud requests. Binding/key/binding snapshots are
// lock-free; inode + timestamps also detect replacement by the same origin (ABA).
export function readBoundCloudKey(url, options = {}) {
  if (isHosted()) return null; // hosted: no APC Cloud key is ever read or returned (its only caller sees keySet false first)
  const origin = cloudOrigin(url);
  let binding = cloudKeyBinding(options), currentOrigin;
  for (let attempt = 0; attempt < 3; attempt++) {
    currentOrigin = cloudOrigin(loadEngineSettings(options).engine.apcCloud?.url ?? APC_CLOUD_URL);
    // A changed public default cannot prove where an older unbound key was saved.
    // Refuse until the person saves it again for the explicitly confirmed origin.
    if (!origin || binding.origin !== origin || binding.origin !== currentOrigin) return unboundCloudKey(binding, origin, currentOrigin);
    let key;
    try { key = readCloudFile(apcCloudKeyPath(options)).value?.trim(); } catch { key = null; }
    const after = cloudKeyBinding(options);
    const latestOrigin = cloudOrigin(loadEngineSettings(options).engine.apcCloud?.url ?? APC_CLOUD_URL);
    if (binding.version === after.version && binding.value === after.value && latestOrigin === currentOrigin) {
      return key ? { ok: true, key } : unboundCloudKey(after, origin, latestOrigin);
    }
    binding = after;
  }
  return unboundCloudKey(binding, origin, currentOrigin);
}
export function cloudKeyHint(options = {}) {
  try { const key = readCloudFile(apcCloudKeyPath(options)).value?.trim(); return key?.length >= 12 ? key.slice(-4) : null; }
  catch { return null; }
}
export function readCloudSettings(options = {}) {
  let cloud = {};
  try { cloud = loadEngineSettings(options).engine.apcCloud ?? {}; } catch { /* unreadable settings: as absent */ }
  const saved = cloudKeyConfigured(options), use = cloud.use ?? 'local';
  const binding = saved ? cloudKeyBinding(options) : null;
  // route: where agents' page commands go now — the cloud only when it was chosen AND a key is saved.
  return { url: cloud.url ?? APC_CLOUD_URL, chosenUrl: cloud.url ?? null, keyFile: saved ? apcCloudKeyPath(options) : null, keySet: saved,
    boundOrigin: binding?.origin ?? null, bindingMissing: binding?.missing ?? false, use, route: use === 'cloud' && saved ? 'cloud' : 'local' };
}
// LEANUF36: lean = the ultrafast chooser drive, unverified (apc-drive-cli.mjs); it reads as fast plus lean:true, never a default.
export const FAST_MODES = Object.freeze(['standard', 'fast', 'ultrafast', 'lean']);
export function readFastSettings(options = {}) {
  let fast = {};
  try { fast = loadEngineSettings(options).engine.fast ?? {}; } catch { /* unreadable settings: as absent */ }
  const keys = resolveFastKeys(options);
  const keyFile = keys.typesafeKey ?? keys.openRouterKey;
  const keyPrefix = keys.typesafeKey ? 'unknown' : keys.openRouterKey ? 'openrouter' : null;
  const lean = fast.mode === 'lean';
  const chosen = fast.mode === 'off' ? 'standard' : fast.mode === 'ultrafast' || lean ? 'fast' : fast.mode ?? null;
  const asked = chosen ?? (keyFile ? 'fast' : 'standard');
  const why = asked === 'standard' ? null : !keyFile ? 'no TypeSafe key is set (Engine settings)' : null;
  // An explicit proxy always wins; otherwise the saved key's prefix chooses the public endpoint.
  return { mode: why ? 'standard' : asked, setMode: lean ? 'lean' : chosen, ...(lean && !why ? { lean: true } : {}),
    url: fast.url ?? (keyPrefix === 'openrouter' ? OPENROUTER_SYSTEM_ONE_URL : TYPESAFE_SYSTEM_ONE_URL),
    // Additive fields appear ONLY when they carry news (an OpenRouter key; a chosen hand-back model), so every configuration
    // base accepts reads back byte-equal to base (the snapshot is exposed through fastSettingsSnapshot).
    model: fast.model ?? null, ...(fast.handbackModel ? { handbackModel: fast.handbackModel } : {}), keyFile, keySet: keyFile !== null,
    ...(keyPrefix === 'openrouter' ? { keyPrefix } : {}),
    ...(keys.typesafeKey && keys.openRouterKey ? { openRouterKeyFile: keys.openRouterKey } : {}), ...(why ? { why } : {}) };
}

// GEARS36: a preference and status fact only; no drive behavior reads this setting yet.
export function readAgentModeSettings(options = {}) {
  const env = options.env ?? process.env;
  let agentMode = {};
  try { agentMode = loadEngineSettings(options).engine.agentMode ?? {}; } catch { /* unreadable settings: as absent */ }
  const enabled = ['on', 'off'].includes(env.APC_AGENT_MODE) ? env.APC_AGENT_MODE : agentMode.enabled;
  const given = typeof env.APC_AGENT_MODE_MODEL === 'string' && env.APC_AGENT_MODE_MODEL.trim()
    ? env.APC_AGENT_MODE_MODEL.trim() : agentMode.model ?? null;
  const model = modelIdOf(given);   // (Sol r8) a value that is not a model id is not a model
  return { enabled: enabled === 'on', model };
}
export const ACCOUNT_LANE_EVAL_SETTING = 'engine.accountLane.eval';
export function readAccountLaneEval(options = {}) {
  try { return loadEngineSettings(options).engine.accountLane?.eval === 'off' ? 'off' : 'on'; }
  catch { return 'on'; }
}
