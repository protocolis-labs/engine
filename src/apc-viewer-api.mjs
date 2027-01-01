import { loadGraphicalSettings, setGraphicalSettings } from './apc-broker-graphical-settings.mjs';
// The human interfaces' HTTP adapter. All state and actions belong to the TUI's ports.
import { ENTRY_METADATA_KINDS, planEntryMetadata } from './apc-viewer-entry-metadata.mjs';
import { MAX_PROFILE_DOCUMENT_BYTES } from './pure/profile-schema.mjs';
import { attachmentIdentity, MAX_LOGIN_ATTACHMENT_BYTES, validAttachmentName } from './pure/login-attachment.mjs';
import { createServer } from 'node:http';
import { DRAFT_BODY_LIMIT, reviewedNavigation, reviewNavigation } from './apc-reviewed-navigation.mjs';
import { viewerRuntimeStop } from './apc-viewer-runtime-stop.mjs';
import { acquireVaultWriteLock } from './apc-vault-fence.mjs';
import { connectCloudKey } from './apc-device-connect.mjs';
import { cloudCall } from './apc-cloud-call.mjs';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync,
  readSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createSessionsTabBackend, sessionStatus, sessionIdle, sessionCloses, sessionSummary,
  sessionDetails, siteRuleWords, siteContextLines, sessionClock, sessionDate,
} from './apc-sessions-tab.mjs';
import { apcSettingsPath, loadApcSettings, loadReplaySettings, setEngineSettings, setBrokerSettings, setReplaySettings, fastKeyConfigured, setFastKey,
  readFastSettings, resolveFastKeys, fastKeySlots, apcOpenRouterKeyPath, setOpenRouterKey, setOpenRouterKeyCandidate, promoteOpenRouterKeyCandidate, discardOpenRouterKeyCandidate, openRouterKeyHint, setFastKeyCandidate, promoteFastKeyCandidate, discardFastKeyCandidate, apcFastKeyPath,
  proxyAuthConfigured, setProxyAuth, fastKeyHint, cloudKeyConfigured, setCloudKey, cloudKeyHint, readCloudSettings, listSiteAccounts } from './apc-settings.mjs';
import { fastStatus, fastConfig, fastProbe, DEFAULT_COMPACT_MODEL, OPENROUTER_CHAT_URL, OPENROUTER_SYSTEM_ONE_URL, OPENROUTER_KEY_PREFIX } from './apc-fast-provider.mjs';
import { listHandbackModels, cachedHandbackModels } from './apc-handback-models.mjs';
import { gearsStatusLine, ENGINE_SETTINGS_TABLE } from './apc-settings-model.mjs';
import { loadLogsSettings } from './apc-logs-settings.mjs';
import { loadHistorySettings } from './apc-history-settings.mjs';
import { loadSiteRouterSettings, setSiteRouterSettings } from './apc-site-router-settings.mjs';
import { loadAutoMapSettings, setAutoMapSettings } from './apc-auto-map-settings.mjs';
import { isHosted } from './apc-hosted.mjs';
import { TYPESAFE_SYSTEM_ONE_URL, APC_CLOUD_URL, OAUTH_DEFAULT_PROVIDERS } from './pure/apc-settings-schema.mjs';
import { identityKernelRequest, readIdentityKernelStatus } from './apc-identity-kernel.mjs';
import { IDLE_CHOICES, TRANSFER_MODE_CHOICES, REPLAY_CHOICES, REPLAY_AUTOMATIC_TEXT, SOBRIETY_CHOICES, PERSON_CHOICES, settingsSectionRows, keepAwakeRow, keepAwakeExceptRow, keepAwakeSites, FAST_MODE_CHOICES, ON_OFF_CHOICES, SETTLE_CHOICES, REPLIES_CHOICES, COOKIE_BANNER_CHOICES, WINDOW_GROW_CHOICES, CARD_FILL_CHOICES, cloudKeyBindingRow } from './apc-settings-model.mjs';
import { boundVaultId, loadBinding, createBoundVault, validateNewVault, NEW_VAULT_LIMIT } from './apc-broker-binding.mjs';
import { insideVaultKeyStore } from './apc-protected-paths.mjs';
import { replaceVault } from './apc-viewer-vault-write.mjs';
import { vaultRecoverySalts } from './apc-viewer-vault-recovery.mjs';
import { nativeVaultHash, recoverVaultNative } from './apc-viewer-crypto.mjs';
import { durationWords } from './pure/session-life.mjs';
import { siteOfAddress } from './pure/task-scope.mjs';
import { createFailuresPanel } from './apc-failures-panel.mjs';
import { createRelayPanel } from './apc-relay-panel.mjs';
import { ApCBrokerVault } from './apc-broker-vault.mjs';
// URLSEARCH1112 (Advisor rulings 141-142): the owner's login-site logic is loaded on the first LOCAL owner route, never at
// viewer start and never hosted (the route below does not exist there). Not a static import of this file.
// Bringing a file of logins in: loaded when a person first asks for it, never at start and never hosted.
let vaultImport = null;
const loadVaultImport = () => (vaultImport ??= import('./apc-vault-import.mjs'));
let ownerLoginSiteLogic = null;
function loadOwnerLoginSiteLogic() {
  if (!ApCBrokerVault.supportsOwnerLoginSites) throw Object.assign(new Error('not_found'), { status: 404, code: 'not_found' });
  ownerLoginSiteLogic ??= import('./apc-owner-login-site-logic.mjs');
  return ownerLoginSiteLogic;
}
import { brokerProfileSiteLock } from './apc-broker-site-lock-settings.mjs';
import { changeBrokerPin } from './apc-broker-pin-settings.mjs';
import { moveAccountOrder, forgetAccountsInOrder, moveProviderRank, readProviderRank, PROVIDER_RANK_SCHEMA } from './apc-settings.mjs';
import { accountOrderRegistryRows, accountOrderView, orderIdsForEntry, vaultOrderIds } from './apc-account-order.mjs';

const ENGINE_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const APP_ROOT = fileURLToPath(new URL('../apps/protocolis-ui/dist/', import.meta.url));
const CONTENT_TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.webmanifest': 'application/manifest+json',
  '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.woff': 'font/woff', '.woff2': 'font/woff2',
  '.ttf': 'font/ttf', '.wasm': 'application/wasm', '.xml': 'application/xml', '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8' };
const BODY_LIMIT = 64 * 1024;
const CHANGED = 'This session changed. Refresh before acting.';
const failure = (status, code, message) => Object.assign(new Error(message), { status, code, exitCode: code === 'usage_error' ? 2 : 1 });
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// A process exists when signal 0 reaches it, or reaching it is only not permitted (another user's process).
const PID_MAX = 4_194_304;
const alive = pid => {
  if (!Number.isSafeInteger(pid) || pid <= 0 || pid > PID_MAX) return false;
  try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
};

// LIVEVIEW1112 fix 4: what a view request for an account row must repeat of the row it was shown (all on the row).
export function accountViewExpectation(row) {
  return { identityId: row.identityId ?? null, kernelPid: row.kernelPid ?? null, browser: row.browser ?? null, pinned: row.pinned === true };
}

export function sessionExpectation(row) {
  return { sessionId: row.session?.id ?? null, generation: row.session?.generation ?? null, pid: row.session?.pid ?? null };
}

// What a row is displayed with, for a caller to send back as it is. An account row carries its account binding beside
// the session keys (null for it, as before): its Close reads the session keys as it always did, and its view reads the
// account's, so the row as displayed starts its own view (LIVEVIEW1112 fix 4, A13; Packaging's hold on 491a77914).
export function displayedExpectation(row) {
  return row?.kind === 'account' ? { ...sessionExpectation(row), ...accountViewExpectation(row) } : sessionExpectation(row);
}

// These words mirror the TUI's SessionsTab / SiteMemoryTab. The web client only renders them.
const SESSION_UI = {
  tabs: [['sessions', 'Sessions'], ['procedures', 'Procedures'], ['sites', 'Sites'], ['adapters', 'Site mapping']],
  sections: [['running', 'Running', 'No running sessions.'], ['accounts', 'Account pages', 'No account pages reported.'],
    ['closed', 'Recently closed', 'None in the last 7 days.']],
  empty: { procedures: 'No procedures recorded.', sites: 'No site knowledge or procedures recorded.', adapters: 'No site mappings yet. Mapper drafts are not saved here automatically, and no API catalog is connected.' },
  labels: { status: 'Status', idle: 'Idle', closes: 'Closes', activity: 'Activity', details: 'Details',
    noActivity: 'No recent actions recorded.', knowledge: 'Knowledge', procedures: 'Procedures', rule: 'Rule', lastUsed: 'Last used' },
  deadline: { label: 'Close in…', note: 'A duration such as 1h30m. Enter clear to remove the close time.',
    choices: [['1h', '1 hour'], ['3h', '3 hours'], ['6h', '6 hours'], ['custom', 'Custom…'], [null, 'Clear close time']] },
  results: { forgotten: '✓ forgotten; saved sign-ins stay', kept: 'Kept in {labels} while open', saved: '✓ saved', closed: '✓ close requested; saved sign-ins stay' },
  site: { label: 'Session rule', note: 'idle=keep / idle=5h / closeAfter=3h / closeAfter=never' },
};
function rowActions(row, snapshot) {
  const actions = [];
  const kept = kind => {
    const labels = new Set(row.files?.filter(file => ['everything', 'both'].includes(kind) || file.kind === kind)
      .map(file => file.label) ?? (row.sessionLabel ? [row.sessionLabel] : snapshot.openLabels ?? []));
    return (snapshot.openLabels ?? []).filter(label => labels.has(label)).map(label => `kept in ${label} while it is open`).join('; ');
  };
  if (row.kind === 'session' || (row.kind === 'account' && row.browser === 'running'))
    actions.push({ action: 'close', label: 'Close', confirm: `Close ${row.label} now? Its saved sign-ins stay.` });
  // LIVEVIEW1112 fix 4 (A1, A13): a running account's page can be watched from its row. The confirmation is the
  // person's yes for the window (ruling 190: no new prompt beside it). After Close, which stays the row's first action.
  if (row.kind === 'account' && row.browser === 'running') {
    actions.push({ action: row.pinned ? 'unpin' : 'pin', label: row.pinned ? 'Unpin' : 'Pin', confirm: row.pinned
      ? `Unpin ${row.label}? It will close when it reaches the idle limit.`
      : `Pin ${row.label} open? It will stay open until you unpin it.`,
      done: row.pinned ? '✓ unpinned; idle close is enabled' : '✓ pinned; it will stay open' });
    actions.push({ action: 'watch', label: 'Watch', confirm: `Open a window to watch ${row.label}? You can take control there; the agent waits while you have it.`,
      done: '✓ watching in its own window' }); // what the viewer says once it has opened: nothing was saved
  }
  if (row.kind === 'session' && row.answering && !row.olderOwner) actions.push(
    { action: 'keep', label: 'Keep open', confirm: `Keep ${row.label} open when idle? Its close time still applies.` },
    { action: 'deadline', label: SESSION_UI.deadline.label, confirm: `Set to {value} the close time for ${row.label}?`, clearConfirm: `Clear the close time for ${row.label}?` });
  if (row.origin) actions.push({ action: 'site', label: SESSION_UI.site.label, confirm: `Always for ${row.origin}: {value}?` });
  if (row.kind === 'procedure') actions.push({ action: 'forgetProcedure', label: 'Forget',
    confirm: [`Delete procedure ${row.name} for ${row.site}?`, kept('procedures'), 'Saved sign-ins stay.'].filter(Boolean).join('\n') });
  if (snapshot.siteMemory?.includes(row)) for (const [kind, label] of [['knowledge', 'Site knowledge'], ['procedures', 'Procedures'], ['rule', 'Session rule'], ['everything', 'Everything for this site']]) {
    const contents = kind === 'everything' ? `${row.knowledge ?? 0} learned pages, ${row.procedures} procedures${row.rule ? ', and the session rule' : ''}` : label.toLowerCase();
    actions.push({ action: 'forget', kind, label: `Forget ${label.toLowerCase()}`, confirm:
      [`Forget ${contents} for ${row.origin}?`, kind === 'rule' ? '' : kept(kind), 'Saved sign-ins stay.'].filter(Boolean).join('\n') });
  }
  return actions;
}

export function sessionsView(snapshot) {
  const at = snapshot.at ?? Date.now();
  const displayRow = row => ({ ...row, expect: displayedExpectation(row), display: {
    actions: rowActions(row, snapshot),
    statusText: row.kind === 'account' ? row.statusLabel : row.kind === 'closed' ? row.reason : !row.answering ? 'not answering' : row.holder || row.queueDepth > 0 || row.busyMs > 0 || row.plan?.leased ? 'active' : 'idle',
    status: sessionStatus(row), idle: sessionIdle(row, at), closes: sessionCloses(row),
    summary: sessionSummary(row), details: sessionDetails(row, at),
    context: siteContextLines(snapshot, row.origin ?? row.site),
    ...(row.kind === 'closed' ? { closed: sessionClock(row.closedAt) } : {}),
    ...(row.kind === 'procedure' ? { recorded: sessionDate(row.recordedAt), lastUsed: sessionDate(row.lastUsed) } : {}),
  } });
  const view = { ...snapshot, ui: SESSION_UI, adapters: snapshot.adapters ?? [],
    running: snapshot.running.map(displayRow), accounts: snapshot.accounts.map(displayRow),
    closed: snapshot.closed.map(displayRow), procedures: snapshot.procedures.map(displayRow),
    siteMemory: (snapshot.siteMemory ?? []).map(row => ({ ...row, expect: sessionExpectation(row), display: {
      actions: rowActions(row, snapshot), rule: siteRuleWords(row.rule), context: siteContextLines(snapshot, row.origin, { editable: true }),
      lastUsed: sessionDate(row.lastUsed), knowledgeLastUsed: sessionDate(row.knowledgeLastUsed),
    } })),
    activities: Object.fromEntries(Object.entries(snapshot.activities ?? {}).map(([id, rows]) => [id,
      rows.map(row => ({ ...row, display: { clock: sessionClock(row.at),
        text: `${sessionClock(row.at)} · ${row.action} · ${row.outcome} · ${row.site}${row.result}` } })),
    ])),
  };
  // Sampling time alone is not a change. Display timers and all backend data still participate.
  const { at: sampledAt, ...content } = view;
  const version = createHash('sha256').update(JSON.stringify(content)).digest('hex');
  return { ok: true, ...view, version };
}

// Group for navigation only. Map and replay evidence is attached to exact origins,
// never inherited by a sibling. This deliberately does not spread any store row.
export function siteProfilesView({ siteMemory, procedures, memoryReported } = {}, reviewed = null) {
  const sites = new Map();
  const count = n => Number.isSafeInteger(n) && n >= 0 ? n : null;
  const originRow = origin => {
    const site = siteOfAddress(origin);
    if (!site || new URL(origin).origin !== origin) return null;
    if (!sites.has(site)) sites.set(site, new Map());
    const origins = sites.get(site);
    if (!origins.has(origin)) origins.set(origin, { origin, reviewedMap: reviewed?.get(origin) ?? null,
      savedMap: Array.isArray(siteMemory) && memoryReported !== false ? 'absent' : 'unreported',
      entryHints: null, procedures: Array.isArray(procedures) && memoryReported !== false ? [] : null });
    return origins.get(origin);
  };
  for (const memory of siteMemory ?? []) {
    const row = originRow(memory.origin);
    if (!row || memoryReported === false) continue;
    row.savedMap = memory.hasSavedSiteMap === true ? 'saved' : memory.hasSavedSiteMap === false ? 'absent' : 'unreported';
    if (row.savedMap === 'saved') row.entryHints = count(memory.savedEntryHints);
  }
  for (const procedure of procedures ?? []) {
    const row = originRow(procedure.site);
    row?.procedures?.push({ steps: count(procedure.stepsCount), recordedAt: count(procedure.recordedAt),
      replay: procedure.replayable === false ? 'unavailable' : ['opening', 'partial', 'unavailable'].includes(procedure.replayExtent)
        ? procedure.replayExtent : procedure.replayable === true && procedure.replayExtent === 'full' ? 'full' : 'unreported' });
  }
  if (reviewed) for (const origin of reviewed.keys()) originRow(origin);
  // Some memory rows refer to an envelope the passive listing could not report.
  for (const memory of siteMemory ?? []) {
    const row = originRow(memory.origin);
    if (memory.procedures > 0 && row?.procedures?.length === 0) row.procedures = null;
  }
  return { ok: true, reviewedMapsAvailable: reviewed !== null, memoryReported: memoryReported !== false && Array.isArray(siteMemory) && Array.isArray(procedures),
    profiles: [...sites].sort(([a], [b]) => a.localeCompare(b)).map(([site, origins]) => ({ site,
      origins: [...origins.values()].sort((a, b) => a.origin.localeCompare(b.origin)).map(row => ({ ...row,
        procedures: row.procedures?.sort((a, b) => (b.recordedAt ?? 0) - (a.recordedAt ?? 0)) ?? null,
      })),
    })) };
}

// The Engine tab's pages in the Protocolis UI (owner, 26 Oct 2026: no page of one or two rows). Each lists its
// groups in order; the TUI keeps one scrolling list of these groups.
export const ENGINE_PAGES = Object.freeze([
  ['Engine and speed', [...new Set(ENGINE_SETTINGS_TABLE.map(row => row.group)), 'Proxy', 'APC engine']],
  ['Agents and consent', ['Person and consent', 'Sign-in accounts']],
  ['Secret transfers', ['Secret transfers']],
  ['Sessions and site memory', ['Session defaults', 'Site knowledge', 'Procedures']],
]);
// A section heading the page shows for a TUI group whose name reads oddly beside its page's title.
const SECTION_LABELS = Object.freeze({ 'Person and consent': 'Consent' });
// Check the live hosted API with its authenticated model catalogue, not the retired client profile.
export async function checkCloudConnection(options = {}, fetchImpl = fetch) {
  const { url, keyFile } = readCloudSettings(options);
  if (!keyFile) return { ok: false, reason: 'no_key', message: 'Save your APC Cloud API key first.' };
  const host = new URL(url).host;
  const answer = await cloudCall({ url, keyFile, options }, '/v1/models', { fetchImpl, timeoutMs: 10000 });
  if (answer.failure) return { ok: false, code: answer.failure.code, reason: answer.failure.code, message: answer.failure.error };
  if (answer.status === 0) return { ok: false, reason: 'unreachable', message: `Could not reach ${host}.` };
  if (answer.status === 401 && (() => { try { return JSON.parse(answer.text)?.error === 'device_revoked'; } catch { return false; } })()) return { ok:false, reason:'device_revoked', message:'This machine was disconnected; paste your key again to reconnect.' };
  if (answer.status === 401 || answer.status === 403) return { ok: false, reason: 'rejected', status: answer.status, message: `${host} did not accept this key.` };
  if (answer.status !== 200) return { ok: false, reason: 'server', status: answer.status, message: `${host} answered ${answer.status}.` };
  let models;
  try { models = JSON.parse(answer.text); } catch { models = null; }
  if (!Array.isArray(models?.data) || models.data.some(model => !model || typeof model.id !== 'string')) return { ok: false, reason: 'protocol', message: `${host} did not return the cloud model catalogue.` };
  return { ok: true, reason: 'connected', validUntil: null, message: `Connected to ${host} API. Browser readiness is checked when a task starts.` };
}

const recentFastProbe = new Map();
const probeChooserHosts = new WeakMap();
const probeSlotKey = (options, slot) => `${apcSettingsPath(options)}/${slot}`;
function fastProbeStamp(options, slot = 'fast-key', legacy = false) {
  const stamp = file => { try { const s = statSync(file); return `${s.ino}:${s.size}:${s.mtimeMs}:${s.ctimeMs}`; } catch { return ''; } };
  const keys = resolveFastKeys(options), fast = loadApcSettings(options).engine.fast ?? {};
  // TypeSafe never depends on a writer key or preference. OpenRouter depends on
  // whether it owns System One, not on the other slot's credential bytes.
  return slot === 'fast-key' ? JSON.stringify([stamp(apcFastKeyPath(options)), fast.url, fast.model,
    legacy || keys.openRouterKey === apcFastKeyPath(options) ? fast.handbackModel : null])
    : JSON.stringify([stamp(keys.openRouterKey), !!keys.typesafeKey, keys.typesafeKey ? null : fast.url,
      keys.typesafeKey ? null : fast.model, fast.handbackModel]);
}
function rememberFastProbe(options, answer, slot = 'fast-key') {
  recentFastProbe.set(probeSlotKey(options, slot), { stamp: fastProbeStamp(options, slot),
    route: [answer.writerHost, answer.writerModel].join('/'), fallback: {
    writerFallback: answer.writerFallback, writerServedModel: answer.writerServedModel,
  } });
}
function settingsProbeConfig(options, fetchImpl, candidate = {}, slot = 'fast-key') {
  const env = { ...(options.env ?? process.env) };
  // A viewer owns only its field; no host route may divert its candidate.
  for (const name of Object.keys(env)) if (name.startsWith('APC_FAST_') || name.startsWith('APC_AGENT_') || name === 'APC_DRIVE_MODE') delete env[name];
  const keys = resolveFastKeys(options), saved = readFastSettings(options);
  let settings, config, probeOptions;
  if (slot === 'openrouter-key') {
    const keyFile = candidate.keyFile ?? keys.openRouterKey;
    if (!keyFile) return { config: { error: 'no configuration' } };
    if (keys.typesafeKey) {
      // Writer only: constructing this config never opens the TypeSafe key.
      config = fastConfig({ env: { ...env, APC_FAST_API: 'chat', APC_FAST_URL: OPENROUTER_CHAT_URL,
        APC_FAST_KEY_FILE: keyFile, APC_FAST_ROUTE: 'openrouter', APC_FAST_MODEL: DEFAULT_COMPACT_MODEL,
        ...(saved.handbackModel ? { APC_FAST_HANDBACK_MODEL: saved.handbackModel } : {}) }, fetchImpl });
      probeOptions = { chooser: false };
    } else {
      settings = { ...saved, keyFile, keySet: true, keyPrefix: 'openrouter', mode: 'fast' };
      delete settings.openRouterKeyFile;
      const fast = loadApcSettings(options).engine.fast ?? {};
      settings.url = fast.url ?? OPENROUTER_SYSTEM_ONE_URL;
      config = fastConfig({ env, settings, fetchImpl });
    }
  } else {
    const savedLegacy = !candidate.keyFile && !keys.typesafeKey
      && keys.openRouterKey === apcFastKeyPath(options);
    const keyFile = candidate.keyFile ?? keys.typesafeKey ?? (savedLegacy ? keys.openRouterKey : null);
    if (!keyFile) return { config: { error: 'no configuration' } };
    settings = { ...saved, ...candidate, keyFile, keySet: true, mode: 'fast' };
    delete settings.openRouterKeyFile;
    // Legacy clients can still submit an OpenRouter-prefixed key to the old
    // endpoint. New TypeSafe field probes never touch the saved writer.
    const legacy = candidate.legacy === true || savedLegacy;
    delete settings.legacy;
    if (!legacy) {
      settings.url = loadApcSettings(options).engine.fast?.url ?? TYPESAFE_SYSTEM_ONE_URL;
      delete settings.keyPrefix;
      probeOptions = { writer: false };
    }
    config = fastConfig({ env, settings, fetchImpl });
  }
  try { if (settings) probeChooserHosts.set(config, new URL(settings.url).host); } catch { /* closed configuration error */ }
  return { config, probeOptions };
}
function fastProbeMessage(answer, config) {
  // Provider errors are closed tokens. Add the actual chooser host for proxy
  // diagnostics, never raw response text or a key.
  const match = /^(chooser|writer) route (typesafe|openrouter|xai|other) rejected the key \((http [0-9]{3}|timeout|network|bad_reply|bad_prompt)\)$/.exec(answer.error ?? '');
  if (!match) return 'The saved API key could not be checked (configuration).';
  const publicHosts = { typesafe: 'api.typesafe.ai', openrouter: 'openrouter.ai', xai: 'api.x.ai' };
  const routeHost = match[1] === 'chooser' ? probeChooserHosts.get(config) : null;
  return `${match[1]} route ${routeHost ?? publicHosts[match[2]] ?? match[2]} rejected the key (${match[3]})`;
}

// OAUTH16: the identity registry's browser accounts (never API clients), read passively: the running kernel's own
// answer or its saved registry. No vault is opened, no daemon or browser started.
// ACCOUNTORDER: `withAccountId` adds each account's vault entry id, so the app can find its own account in the order.
function accountKernelOptions(env) {
  const state = env.EXP239_STATE_ROOT ?? loadApcSettings({ env }).engine.stateRoot;
  const root = env.APC_IDENTITY_STATE_ROOT ?? (state ? path.join(state, 'identity-kernel') : null);
  return root ? { stateRoot: root } : {};
}
export async function savedOAuthAccounts({ env = process.env, read = readIdentityKernelStatus, withAccountId = false } = {}) {
  const status = await read({ passive: true, ...accountKernelOptions(env) });
  return accountOrderRegistryRows(status).map(({ accountId, ...row }) => withAccountId ? { ...row, accountId } : row);
}
export function settingsView(options = {}) {
  const settings = loadApcSettings(options), replay = loadReplaySettings(options);
  const pinSet = typeof settings.broker.pinSalt === 'string' && typeof settings.broker.pinHash === 'string';
  const keySlots = fastKeySlots(options), fastKeySet = keySlots.typesafeKeySet || keySlots.openRouterKeySet, proxyAuthSet = proxyAuthConfigured(options), cloud = readCloudSettings(options);
  // Inspect what the saved key unlocks even when the person selects Standard.
  // selectedMode builds facts only: no drive runs and no preference is written.
  const facts = fastKeySet ? fastStatus({ env: options.env, settings: readFastSettings(options), selectedMode: 'fast' }) : null;
  const probe = recentFastProbe.get(probeSlotKey(options, 'openrouter-key')) ?? recentFastProbe.get(probeSlotKey(options, 'fast-key'));
  if (facts && (probe?.stamp === fastProbeStamp(options, 'openrouter-key') || probe?.stamp === fastProbeStamp(options))
    && probe.route === [facts.writerHost, facts.writerModel].join('/')) Object.assign(facts, probe.fallback);
  const choices = {
    'engine.presentation.arrivalMotion': ON_OFF_CHOICES, 'engine.presentation.windowGrow': WINDOW_GROW_CHOICES, 'engine.verification.settleWaits': SETTLE_CHOICES,
    'engine.replies': REPLIES_CHOICES, 'engine.stealth': ON_OFF_CHOICES, 'engine.cookieBanners': COOKIE_BANNER_CHOICES, 'engine.cardFill': CARD_FILL_CHOICES, 'engine.signIn.person': PERSON_CHOICES.signIn,
    'engine.handoff': PERSON_CHOICES.handoff, 'engine.taskDone.items': PERSON_CHOICES.taskDone,
    'engine.accountLane.eval': PERSON_CHOICES.accountLaneEval,
    'engine.challenge.autoSolve': PERSON_CHOICES.challengeAutoSolve,
    'engine.captchaVision.enabled': ON_OFF_CHOICES,
    'broker.transferMode': TRANSFER_MODE_CHOICES, 'broker.siteBinding': [false, true],
    'engine.siteKnowledge.remember': [false, true], 'engine.siteKnowledge.use': [false, true],
    ...Object.fromEntries(SOBRIETY_CHOICES.map(row => [`broker.${row.key}`, row.choices])),
  };
  const keys = { transfer: 'broker.transferMode', 'site-binding': 'broker.siteBinding', pin: 'broker.pinSet',
    sobrietyPolicy: 'broker.sobrietyPolicy', sobrietyEscalation: 'broker.sobrietyEscalation' };
  const rows = settingsSectionRows(settings, { ...options, fastKeySet, keySlots, facts, handbackModels: cachedHandbackModels(), proxyAuthSet, logs: loadLogsSettings(options), history: loadHistorySettings(options), siteRouter: loadSiteRouterSettings(options), autoMap: loadAutoMapSettings(options) }).map(row => {
    const key = row.key ?? keys[row.id];
    let current = key?.split('.').reduce((value, field) => value?.[field], settings);
    if (row.kind === 'readonly') return { ...row, key, choices: null };
    // Only the retired saved Drive value changes its reading (Core ruling 1).
    // Other choice rows retain the landed raw GET value, including absence.
    if (row.id === 'fast-mode' && current === 'ultrafast') current = 'fast';
    if (row.kind === 'secret-key') return { ...row, choices: null };
    if (row.id === 'proxy-enabled' || (row.id === 'replies' && row.enabled === false) || row.id === 'site-router') current = row.current;
    if (row.kind === 'payment-gate' || row.logs === true) current = row.current;
    if (row.kind === 'pin') current = pinSet;
    else if (row.kind === 'fast-key') current = row.current;
    if (row.kind === 'fast-key') return { ...row, key, current,
      hint: current ? (row.id === 'openrouter-key' ? openRouterKeyHint(options) : fastKeyHint(options)) : null,
      endpoint: `/v1/settings/${row.id}`, check: `/v1/settings/${row.id}-check`, choices: null };
    else if (row.kind === 'verification') current = row.value;
    else if (row.kind === 'model') current ??= null;
    else if (row.kind === 'knowledge') current = current !== false;
    else if (row.kind !== 'choice' && row.kind !== 'text') current ??= row.value;   // UF24 rows keep the raw value (unset = absent)
    return { ...row, key, current, choices: row.choices ?? choices[key] ?? null };
  });
  if (!isHosted() && existsSync(new URL('./apc-site-router.mjs', import.meta.url))) rows.push(
    { id: 'site-router', group: 'APC engine', kind: 'choice', setting: 'siteRouter', field: 'enabled', key: 'engine.siteRouter.enabled',
      label: 'Run mapped sites without browser', current: loadSiteRouterSettings(options).enabled, effective: loadSiteRouterSettings(options).enabled,
      chosen: loadSiteRouterSettings(options).enabled === 'off' ? null : 'on', defaultChoice: 'off',
      value: loadSiteRouterSettings(options).enabled === 'on' ? 'On' : 'Off (default)', choices: [['off', 'Off'], ['on', 'On']],
      explanation: 'Runs the operations of a site you installed (apc site add) without opening a browser. A site that needs a browser to sign in opens one briefly for that. Off: agents use the browser as before.' },
    { id: 'auto-map', group: 'APC engine', kind: 'choice', setting: 'autoMap', field: 'enabled', key: 'engine.autoMap.enabled',
      label: 'Learn from visits', current: loadAutoMapSettings(options).enabled, effective: loadAutoMapSettings(options).enabled,
      chosen: loadAutoMapSettings(options).enabled === 'off' ? null : 'on', defaultChoice: 'off',
      value: loadAutoMapSettings(options).enabled === 'on' ? 'On' : 'Off (default)', choices: [['off', 'Off'], ['on', 'On']],
      explanation: 'APC remembers which reads a site answers while you or an agent use it, and sends the site a few requests of its own to check them. It also keeps a task it saw you do there as a draft: a draft sends nothing by itself and runs only after you have added it (apc site drafts, apc site add-draft). It keeps your sign-in for those sites, encrypted on this computer, to run them later without a browser. See or delete what it learned: apc site list, apc site remove.' });
  rows.push(
    { id: 'idle', group: 'Session defaults', key: 'engine.idleTimeoutMs', label: 'Close idle sessions after',
      current: settings.engine.idleTimeoutMs, value: durationWords(settings.engine.idleTimeoutMs), choices: IDLE_CHOICES },
    { id: 'claimIdle', group: 'Session defaults', key: 'engine.claimIdleMs', label: 'Release idle agent claims after',
      current: settings.engine.claimIdleMs ?? 300_000, value: durationWords(settings.engine.claimIdleMs ?? 300_000),
      choices: [{ id: 'm1', label: '1 minute', ms: 60_000 }, ...IDLE_CHOICES.filter(row => row.ms && row.ms <= 3_600_000)] },
    { id: 'useOpenSession', group: 'Session defaults', key: 'engine.useOpenSession', label: 'Use an open session that is free',
      current: settings.engine.useOpenSession, value: settings.engine.useOpenSession === false ? 'Off' : 'On',
      choices: [['true', 'On'], ['false', 'Off']], defaultChoice: 'true' },
    { ...keepAwakeRow(settings), group: 'Session defaults', current: settings.engine.keepAwake },
    { ...keepAwakeExceptRow(settings), group: 'Session defaults', current: settings.engine.keepAwakeExcept?.join(', ') ?? null, choices: null },
    { id: 'life', group: 'Session defaults', key: 'engine.closeAfterMs', label: 'Close all sessions after',
      inputScale: 60000, inputUnit: 'minutes', current: settings.engine.closeAfterMs ?? null, value: durationWords(settings.engine.closeAfterMs), choices: null },
    { id: 'replay', group: 'Procedures', key: 'replay.mode', label: 'Replay', current: replay.mode,
      value: REPLAY_CHOICES.find(([mode]) => mode === replay.mode)?.[1], choices: REPLAY_CHOICES, explanation: REPLAY_AUTOMATIC_TEXT },
    // Where APC runs (owner, 26 Oct 2026): agents' page commands go to this computer's engine or to APC Cloud. APC Cloud
    // needs a saved API key, so without one it is locked with that reason (never offer what cannot work).
    { id: 'engine-location', group: 'APC engine', kind: 'choice', setting: 'apcCloud', field: 'use', key: 'engine.apcCloud.use', label: 'Where APC runs',
      current: cloud.route, effective: cloud.route, chosen: cloud.use === 'cloud' ? 'cloud' : null, enabled: cloud.keySet, defaultChoice: 'local',
      value: cloud.route === 'cloud' ? 'APC Cloud' : 'This computer', choices: [['local', 'This computer'], ['cloud', 'APC Cloud']],
      note: !cloud.keySet ? 'Save an APC Cloud API key to enable APC Cloud.'
        : cloud.route === 'cloud' ? `Tasks and supported page commands run on ${new URL(cloud.url).host}. Unsupported local-only options are refused before submission.` : null,
      explanation: "This computer: your agents drive the APC engine installed here. APC Cloud: the same page commands run on the APC Cloud server, authorised by your API key, and answer the same way." },
    { id: 'cloud-key', group: 'APC engine', kind: 'secret-key', key: 'engine.apcCloud.key', label: 'Key from your email',
      current: cloud.keySet, hint: cloud.keySet ? cloudKeyHint(options) : null, endpoint: '/v1/settings/cloud-key', check: '/v1/settings/cloud-check',
      for: new URL(cloud.url).origin,
      value: cloud.keySet ? 'Saved' : 'Not saved',
      explanation: 'The key you were given for APC Cloud, kept in a file only APC reads and never shown in full. Check connection asks the server whether it accepts the key.' },
    cloudKeyBindingRow(cloud),
    { id: 'cloud-url', group: 'APC engine', kind: 'text', setting: 'apcCloud', field: 'url', key: 'engine.apcCloud.url', label: 'APC Cloud server',
      current: cloud.chosenUrl, value: cloud.chosenUrl ?? `${APC_CLOUD_URL} (default)`,
      explanation: "Protocolis's server. Leave the default unless you were given another address." },
  );
  // Engine pages: related groups share a page and keep their names as its section headings (row.group stays the
  // TUI's group). A group not listed here gets a page of its own after these.
  const groups = ENGINE_PAGES.map(([label]) => ({ label, rows: [] }));
  for (const [label, members] of ENGINE_PAGES) {
    const page = groups.find(group => group.label === label);
    for (const member of members) page.rows.push(...rows.filter(row => row.group === member));
  }
  for (const row of rows) {
    if (ENGINE_PAGES.some(([, members]) => members.includes(row.group))) continue;
    let group = groups.find(group => group.label === row.group);
    if (!group) groups.push(group = { label: row.group, rows: [] });
    group.rows.push(row);
  }
  for (let i = groups.length - 1; i >= 0; i--) if (!groups[i].rows.length) groups.splice(i, 1);
  for (const row of rows) row.section = SECTION_LABELS[row.group] ?? row.group;
  for (const group of groups) for (const row of group.rows) {
    row.options = row.choices?.map(choice => Array.isArray(choice) ? { value: choice[0], label: choice[1] }
      : object(choice) ? { value: Object.hasOwn(choice, 'ms') ? choice.ms : choice.mode ?? choice.id, label: choice.label ?? choice.name }
        : { value: choice, label: typeof choice === 'boolean' ? choice ? 'On' : 'Off' : choice }) ?? null;
  }
  const binding = loadBinding(options);
  return { ok: true, pinSet, pinVault: { id: boundVaultId(binding), keyFile: Boolean(binding.keyFile) }, fastKeySet, proxyAuthSet, cloudKeySet: cloud.keySet, groups };
}

function prepareLoginAttachment(input, protect) {
  const a = input.attachment;
  const refuse = () => { throw failure(400, 'invalid_request', 'Invalid login attachment.'); };
  const digest = v => typeof v === 'string' && /^[a-f0-9]{64}$/u.test(v);
  if (!object(a)) refuse();
  const keys = ['entry', 'name', 'operation', 'before', 'after', ...(a.after === null ? [] : ['bytes'])];
  if (Object.keys(a).length !== keys.length || !keys.every(key => Object.hasOwn(a, key))
      || typeof a.entry !== 'string' || !/^[A-Za-z0-9+/]{22}==$/u.test(a.entry)
      || !validAttachmentName(a.name) || !digest(a.operation) || (a.before !== null && !digest(a.before))
      || (a.after === null ? a.before === null : !digest(a.after) || typeof a.bytes !== 'string'
        || !a.bytes.length || a.bytes.length > 4 * Math.ceil(MAX_LOGIN_ATTACHMENT_BYTES / 3))) refuse();
  const bytes = a.after === null ? null : Buffer.from(a.bytes, 'base64');
  try {
    if (bytes && (!bytes.length || bytes.length > MAX_LOGIN_ATTACHMENT_BYTES || bytes.toString('base64') !== a.bytes)) refuse();
    const identity = attachmentIdentity(input.boundVaultId, a.entry, a.name, a.before, a.after);
    if ((bytes && createHash('sha256').update(bytes).digest('hex') !== a.after)
        || createHash('sha256').update(identity).digest('hex') !== a.operation)
      throw failure(409, 'attachment_conflict', 'The login attachment changed.');
    return {entry:a.entry, name:a.name, before:a.before, after:a.after, value:bytes && protect(bytes)};
  } finally { bytes?.fill(0); }
}

async function body(req, clearBuffers = false, limit = BODY_LIMIT, refused = null) {
  const tooLarge = () => refused?.() ?? failure(413, 'body_too_large', limit === BODY_LIMIT ? 'JSON body exceeds 64 KiB.' : 'Document request too large.');
  if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json')
    throw failure(415, 'unsupported_media_type', 'Use content-type: application/json.');
  if (Number(req.headers['content-length']) > limit) throw tooLarge();
  const chunks = []; let size = 0;
  const release = () => {
    if (clearBuffers) for (const chunk of chunks) chunk.fill(0);
    chunks.length = 0;
  };
  // Do not destroy the request when rejecting: the client must receive the JSON error.
  const raw = await new Promise((resolve, reject) => {
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        if (clearBuffers) chunk.fill(0);
        release();
        reject(tooLarge());
      } else chunks.push(chunk);
    });
    req.on('end', () => {
      if (size > limit) return;
      const bytes = Buffer.concat(chunks);
      try { resolve(bytes.toString('utf8')); }
      finally { if (clearBuffers) bytes.fill(0); release(); }
    });
    req.on('error', error => { release(); reject(error); });
    req.on('aborted', () => { release(); reject(failure(400, 'invalid_request', 'Request aborted.')); });
  });
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw failure(400, 'invalid_json', 'Invalid JSON body.'); }
  if (!object(parsed)) throw failure(400, 'invalid_request', 'JSON body must be an object.');
  return parsed;
}

// Encrypted vault uploads may grow by 25%, with a minimum 1 MiB margin.
export const VAULT_BODY_MARGIN = 1024 * 1024;
const vaultRev = bytes => createHash('sha256').update(bytes).digest('hex');
function vaultSnapshot(binding) {
  if (!binding.vaultPath) throw failure(404, 'vault_unbound', 'No vault is bound to the broker.');
  let fd;
  try {
    fd = openSync(binding.vaultPath, constants.O_RDONLY | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw failure(404, 'vault_missing', 'The bound vault file could not be found.');
    const bytes = readFileSync(fd);
    return { bytes, stat, rev: vaultRev(bytes) };
  } catch (error) {
    if (error.status) throw error;
    throw failure(error.code === 'ENOENT' ? 404 : 503, error.code === 'ENOENT' ? 'vault_missing' : 'vault_unavailable',
      error.code === 'ENOENT' ? 'The bound vault file could not be found.' : 'The bound vault file could not be read.');
  } finally { if (fd !== undefined) closeSync(fd); }
}
function vaultMetadata(binding, snapshot) {
  return { bound: Boolean(binding.vaultPath), name: binding.vaultPath ? path.basename(binding.vaultPath).replace(/\.kdbx$/iu, '') : null,
    size: snapshot?.size ?? snapshot?.bytes.length ?? null, modified: snapshot?.modified ?? snapshot?.stat.mtime.toISOString() ?? null,
    rev: snapshot?.rev ?? null, writable: binding.writable, keyFile: Boolean(binding.vaultPath && binding.keyFile),
    path: binding.vaultPath ?? null };
}

async function vaultBody(req, limit) {
  if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/octet-stream')
    throw failure(415, 'unsupported_media_type', 'Use content-type: application/octet-stream.');
  const tooLarge = () => failure(413, 'body_too_large', `Vault upload exceeds its ${limit}-byte limit.`);
  if (Number(req.headers['content-length']) > limit) throw tooLarge();
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0, rejected = false;
    req.on('data', chunk => {
      if (rejected) return;
      size += chunk.length;
      if (size > limit) { rejected = true; chunks.length = 0; reject(tooLarge()); }
      else chunks.push(chunk);
    });
    req.on('end', () => { if (!rejected) resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
    req.on('aborted', () => reject(failure(400, 'invalid_request', 'Request aborted.')));
  });
}
function localDateRange(date) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(String(date ?? ''));
  if (!match) return null;
  const start = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
  if (!Number.isFinite(start.getTime())) return null;
  const end = new Date(start.getFullYear(), start.getMonth(), start.getDate() + 1);
  return { since: start.toISOString(), until: end.toISOString() };
}
function errorStatus(error) {
  if (error.status) return error.status;
  if (error.message === CHANGED || error.code === 'apc_settings_busy' || error.code === 'apc_cloud_key_address_changed') return 409;
  if (error.code === 'apc_settings_invalid') return 400;
  return error.code && /^E[A-Z]+$/u.test(error.code) ? 500 : 400;
}

/** A socket alone disables TCP; no options uses an ephemeral loopback port. */
/** Where viewers publish their discovery records (one per running viewer), beside the APC settings. */
export function viewersDirectory(options = {}) {
  return path.join(path.dirname(apcSettingsPath(options)), 'viewers');
}

// What a published record holds; anything else (valid JSON or not) is not a running viewer's record.
function viewerRecord(value, directory) {
  if (object(value) && Object.hasOwn(value, 'tokenRef')) {
    const held = heldTokenPath(directory, value.port);
    if (Object.hasOwn(value, 'token') || !held || value.tokenRef !== path.basename(held) || !privateFolder(directory)) return null;
    value = { ...value, token: readHeldToken(held) };
  }
  if (!object(value) || !alive(value.pid) || typeof value.token !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(value.token)
    || typeof value.startedAt !== 'string' || !Number.isFinite(Date.parse(value.startedAt))) return null;
  const tcp = typeof value.url === 'string' && Number.isInteger(value.port) && value.url === `http://127.0.0.1:${value.port}`;
  const socket = typeof value.socket === 'string' && path.isAbsolute(value.socket);
  if (!tcp && !(value.url === null && value.port === null)) return null;
  if (!tcp && !socket) return null;
  return { url: value.url, socket: socket ? value.socket : null, port: value.port, token: value.token, pid: value.pid, startedAt: value.startedAt };
}

// One record read through its own descriptor: never following a link, never waiting on a FIFO or device,
// never more than the cap — whatever the name pointed at when it was listed.
function readRecordFile(file) {
  let fd;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    if (!fstatSync(fd).isFile()) return null;
    const buffer = Buffer.alloc(BODY_LIMIT + 1), length = readSync(fd, buffer, 0, buffer.length, 0);
    return length > BODY_LIMIT ? null : buffer.subarray(0, length).toString('utf8');
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ } }
}

/** The running viewers, newest first: complete records of live processes only. */
export function listViewers(options = {}) {
  const directory = viewersDirectory(options);
  let names = []; try { names = readdirSync(directory); } catch { return []; }
  const viewers = [];
  for (const name of names) {
    if (!/^\d+-[0-9a-f]{12}\.json$/u.test(name)) continue;
    const file = path.join(directory, name), text = readRecordFile(file);
    let record = null; try { record = text === null ? null : viewerRecord(JSON.parse(text), directory); } catch { /* not JSON */ }
    if (record) viewers.push({ ...record, recordPath: file });
  }
  return viewers.sort((a, b) => Date.parse(b.startedAt) - Date.parse(a.startedAt));
}

// VIEWERTOKEN0912: a viewer started on a port a person named (--port N) keeps its token across its own restarts, so a
// window already open on that address never notices one (the owner, 9 Dec 2026: his open window asked him for "a viewer
// token" after the viewer service restarted). The token is held in one small file per port beside the discovery records:
// same private folder, same owner-only mode, read only when it is a plain file of this user that no one else can read.
// A viewer on a port the system picks, or on a socket alone (no page can open one; its clients read the record), mints a
// fresh token as before. No endpoint gives a token out.
// Three rules keep that honest. The folder is checked first: unless it is a real folder of this user that no one else can
// enter, a viewer on a named port reads no token from it and writes none into it, not even its own discovery record
// (the viewer still serves, and says what to do). The port is held first: the token is chosen only once this viewer listens
// there, so no other start can replace it in between. And a replacement a person asked for (--new-token) either is kept
// or the start fails: the token it replaces is removed first and is never answered again.
const HELD_TOKEN = /^[A-Za-z0-9_-]{43}$/u;
const heldTokenPath = (recordsDir, port) => (Number.isInteger(port) && port > 0 ? path.join(recordsDir, `held-port-${port}.json`) : null);
function readHeldToken(file) {
  let fd;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    // (Windows has no mode bits to read: there the folder under the person's own profile is what keeps the file private.)
    if (!stat.isFile() || stat.size > 512 || (process.platform !== 'win32' && (stat.mode & 0o077) !== 0)) return null;
    if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) return null;
    const buffer = Buffer.alloc(513), length = readSync(fd, buffer, 0, buffer.length, 0);
    const value = JSON.parse(buffer.subarray(0, length).toString('utf8'));
    return object(value) && typeof value.token === 'string' && HELD_TOKEN.test(value.token) ? value.token : null;
  } catch { return null; } finally { if (fd !== undefined) try { closeSync(fd); } catch { /* closed */ } }
}
// The folder the held token lives in: a real folder (not a link), this user's, and no one else's to enter (0700 exactly).
// Making a folder with that mode does not correct one that already stood looser, so it is looked at, not assumed.
function privateFolder(directory) {
  try {
    const stat = lstatSync(directory);
    if (!stat.isDirectory()) return false;
    if (process.platform === 'win32') return true; // no mode bits or uid to read there
    return (stat.mode & 0o777) === 0o700 && (typeof process.getuid !== 'function' || stat.uid === process.getuid());
  } catch { return false; }
}
// Whole or absent: a private temporary name of this process, then renamed over the address's file.
function writeHeldToken(file, token) {
  const temporary = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}-${randomBytes(6).toString('hex')}.tmp`);
  try { writeFileSync(temporary, `${JSON.stringify({ token, heldAt: new Date().toISOString() })}\n`, { flag: 'wx', mode: 0o600 }); renameSync(temporary, file); }
  catch (error) { try { unlinkSync(temporary); } catch { /* never created */ } throw error; }
}

function rotateHeldToken(directory, file, current, store) {
  if (!file || !privateFolder(directory) || readHeldToken(file) !== current)
    throw failure(409, 'token_not_replaced', 'The viewer credential changed. Reopen the window.');
  const next = randomBytes(32).toString('base64url');
  store(file, next);
  return next;
}

// 'stale': nothing listens (refused) — the only answer that lets a start replace the socket file.
// 'live': it accepted, or stayed silent past the bound. 'unknown': any other error (no descriptors, no
// permission): the path is kept.
function probeSocket(socketPath) {
  return new Promise(resolve => {
    const probe = connect(socketPath);
    const done = state => { probe.destroy(); resolve(state); };
    probe.setTimeout(1000, () => done('live'));
    probe.once('connect', () => done('live'));
    probe.once('error', error => done(error.code === 'ECONNREFUSED' ? 'stale' : 'unknown'));
  });
}

/** A socket alone disables TCP; no options uses an ephemeral loopback port. */
export async function startViewerApi({ env = process.env, backend = createSessionsTabBackend({ env }), failures = createFailuresPanel({ env }), relay = createRelayPanel({ env }),
  port, socket = null, newToken = false, holdToken = writeHeldToken, allowOrigins = [], entryMetadataKinds = ENTRY_METADATA_KINDS, staticDir = APP_ROOT, writeRecord = (file, text) => writeFileSync(file, text, { flag: 'wx', mode: 0o600 }), fetchImpl = fetch,
  oauthAccounts = () => savedOAuthAccounts({ env }), orderAccounts = () => savedOAuthAccounts({ env, withAccountId: true }) } = {}) {
  if (port !== undefined && (!Number.isInteger(port) || port < 0 || port > 65535))
    throw failure(400, 'usage_error', 'Port must be an integer from 0 to 65535.');
  const origins = new Set(allowOrigins);
  const metadataKinds = ApCBrokerVault.supportsEntryMetadata
    ? ENTRY_METADATA_KINDS.filter(kind => entryMetadataKinds.includes(kind)) : [];
  const entryMetadataWriter = metadataKinds.length
    ? (metadata, entry, hooks) => planEntryMetadata(metadata, entry, metadataKinds, hooks) : undefined;
  for (const origin of origins) {
    let url; try { url = new URL(origin); } catch { /* rejected below */ }
    if (!url || !['http:', 'https:'].includes(url.protocol) || url.origin !== origin)
      throw failure(400, 'usage_error', 'Allow-origin must be an exact HTTP(S) origin.');
  }
  const settingsOptions = { env };
  // OAUTH16: the default-account rows list the saved accounts, read passively from the identity registry for each view.
  const settingsReply = async () => {
    let accounts = [];
    try { accounts = await oauthAccounts(); } catch { /* the rows still show the saved choice and None */ }
    return settingsView({ ...settingsOptions, oauthAccounts: accounts });
  };
  // One discovery record per viewer, named for this viewer alone: no viewer ever reads, replaces or removes
  // another's, so starting and stopping need no coordination; readers skip records whose process is gone.
  const recordsDir = viewersDirectory(settingsOptions), recordId = `${process.pid}-${randomBytes(6).toString('hex')}`;
  const recordPath = path.join(recordsDir, `${recordId}.json`);
  const socketPath = socket === null ? null : path.resolve(socket);
  // VIEWERTOKEN0912: where a named port's token is held. The token itself is chosen below, once this viewer listens;
  // until then no request is answered (no token is the right one).
  const heldPath = heldTokenPath(recordsDir, port);
  if (newToken && heldPath === null) throw failure(400, 'usage_error', '--new-token replaces the token of a named port: give --port N (not 0) with it.');
  let token = null, authorization = null;
  const servers = []; let metadata, published = false, closing;
  let held = false;
  const runtimeStop = viewerRuntimeStop({
    backend,
    lockAndRead(revision) {
      const binding = loadBinding({ env });
      if (!binding.vaultPath) {
        if (revision) throw failure(409, 'vault_changed', 'The vault binding changed during Stop.');
        return null;
      }
      const unlock = acquireVaultWriteLock(binding.vaultPath, {});
      try {
        const current = vaultSnapshot(binding).rev;
        if (revision && revision !== current)
          throw failure(409, 'vault_changed', 'The vault revision changed during Stop.');
        return unlock;
      } catch (cause) { unlock(); throw cause; }
    },
    rotate() {
      const next = rotateHeldToken(recordsDir, held && heldPath, token, holdToken);
      token = next;
      metadata.token = next;
      authorization = Buffer.from(`Bearer ${next}`);
    },
  });
  const outcomes = new WeakMap();
  const reply = (res, status, data) => {
    outcomes.set(res, { ok: status < 400 && data.ok !== false, code: data.code || (data.conflict !== undefined ? 'field_conflict' : null), rev: data.rev });
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(data));
  };
  const routes = {
    '/v1/health': ['GET'], '/v1/crypto/argon2': ['POST'], '/v1/vault/recover': ['POST'], '/v1/sessions': ['GET'], '/v1/history': ['GET'], '/v1/history/export': ['GET'], '/v1/sessions/action': ['POST'], '/v1/sessions/view': ['POST'],
    '/v1/site-profiles/draft': ['POST'], '/v1/site-profiles/reviewed-map': ['PUT', 'DELETE'],
    '/v1/site-profiles': ['GET'], '/v1/site-memory/forget': ['POST'], '/v1/procedures/forget': ['POST'], '/v1/accounts/sites': ['GET'],
    '/v1/accounts/order': ['GET'], '/v1/accounts/order/view': ['POST'], '/v1/accounts/order/move': ['POST'], '/v1/accounts/order/forget': ['POST'],
    '/v1/accounts/providers': ['GET'], '/v1/accounts/providers/move': ['POST'],
    '/v1/settings/graphical': ['GET', 'PATCH'], '/v1/settings': ['GET', 'PATCH'], '/v1/settings/pin': ['PUT'], '/v1/settings/fast-key': ['PUT'], '/v1/settings/fast-key-check': ['POST'], '/v1/settings/openrouter-key': ['PUT'], '/v1/settings/openrouter-key-check': ['POST'], '/v1/settings/handback-models': ['GET'], '/v1/settings/proxy-auth': ['PUT'], '/v1/settings/cloud-key': ['PUT'], '/v1/settings/cloud-check': ['POST'], '/v1/relay': ['GET'], '/v1/relay/approve': ['POST'], '/v1/relay/decline': ['POST'], '/v1/relay/forget-payment': ['POST'],
    ...(ApCBrokerVault.supportsOwnerLoginSites ? { '/v1/vault/login-sites': ['POST'] } : {}),
    ...(ApCBrokerVault.supportsDocumentation ? { '/v1/vault/document': ['POST'] } : {}),
    ...(ApCBrokerVault.supportsDocumentation ? { '/v1/vault/import/plan': ['POST'], '/v1/vault/import': ['POST'] } : {}),
    '/v1/vault/edits': ['POST'], '/v1/vault/site-lock': ['POST'], '/v1/vault': ['GET'], '/v1/vault/file': ['GET', 'PUT'], '/v1/vault/key-file': ['GET'], '/v1/vault/recovery-salts': ['GET'], '/v1/failures': ['GET'], '/v1/failures/log': ['POST'],
  };
  const handle = async (req, res, { viaSocket = false } = {}) => {
    res.setHeader('Cache-Control', ['/v1/site-profiles', '/v1/site-profiles/draft', '/v1/site-profiles/reviewed-map', '/v1/failures', '/v1/failures/log', '/v1/relay', '/v1/relay/approve', '/v1/relay/decline', '/v1/relay/forget-payment', '/v1/settings/pin', '/v1/settings/fast-key', '/v1/settings/fast-key-check', '/v1/settings/openrouter-key', '/v1/settings/openrouter-key-check', '/v1/settings/proxy-auth', '/v1/settings/cloud-key', '/v1/settings/cloud-check'].includes(req.url?.split('?')[0]) ? 'no-store' : 'private, no-cache');
    res.setHeader('Vary', 'Origin');
    try {
      // The Host rule guards the TCP listener against DNS rebinding; a Unix socket has no host to rebind.
      const hostPort = metadata?.port ?? 0;
      if (!viaSocket && ![ `127.0.0.1:${hostPort}`, `localhost:${hostPort}` ].includes(req.headers.host))
        throw failure(421, 'invalid_host', 'Host must name this local viewer.');
      const route = req.url?.split('?')[0];
      if (route && route !== '/v1' && !route.startsWith('/v1/')) {
        if (!['GET', 'HEAD'].includes(req.method)) {
          res.setHeader('Allow', 'GET, HEAD');
          throw failure(405, 'method_not_allowed', 'Static files accept GET and HEAD only.');
        }
        let decoded;
        try { decoded = decodeURIComponent(route); } catch { throw failure(400, 'invalid_path', 'Invalid static path.'); }
        if (!decoded.startsWith('/') || /[\\\x00%]/u.test(decoded) || decoded.split('/').some(part => part === '..' || part === '.'))
          throw failure(400, 'invalid_path', 'Invalid static path.');
        let file, stat;
        try {
          const root = realpathSync(staticDir);
          file = realpathSync(path.join(root, decoded === '/' ? 'index.html' : decoded));
          if (!file.startsWith(root + path.sep)) throw failure(404, 'not_found', 'File not found.');
          stat = statSync(file);
        } catch (error) {
          if (error.status) throw error;
          throw failure(404, 'not_found', 'File not found.');
        }
        if (!stat.isFile()) throw failure(404, 'not_found', 'File not found.');
        res.setHeader('Content-Type', CONTENT_TYPES[path.extname(file).toLowerCase()] ?? 'application/octet-stream');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Length', stat.size);
        res.writeHead(200); res.end(req.method === 'HEAD' ? undefined : readFileSync(file)); return;
      }
      if (route === '/v1/attach-proof') {
        res.setHeader('Cache-Control', 'no-store');
        if (viaSocket || req.headers.host !== `127.0.0.1:${hostPort}` || Object.hasOwn(req.headers, 'origin'))
          throw failure(403, 'attach_refused', 'Attach proof requires the named loopback listener.');
        if (req.url !== route || req.method !== 'POST' || !held || !token || !published)
          throw failure(400, 'attach_refused', 'Invalid attach proof request.');
        const message = await body(req);
        if (Object.keys(message).length !== 1 || typeof message.nonce !== 'string' || !/^[a-f0-9]{64}$/u.test(message.nonce))
          throw failure(400, 'invalid_nonce', 'Expected a 32-byte challenge.');
        return reply(res, 200, { mac: createHmac('sha256', token).update('protocolis-attach-v1').update(Buffer.from(message.nonce, 'hex')).digest('hex') });
      }
      const origin = req.headers.origin;
      if (origin !== undefined && !origins.has(origin) && !(hostPort && [`http://127.0.0.1:${hostPort}`, `http://localhost:${hostPort}`].includes(origin))) throw failure(403, 'origin_refused', 'Origin is not allowed.');
      if (origin !== undefined) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Access-Control-Expose-Headers', 'ETag');
      }
      const methods = routes[route];
      // A browser's CORS preflight never carries the token: an allowed origin's preflight is answered
      // without it. It reveals only the methods and headers; every actual request still needs the token.
      if (req.method === 'OPTIONS' && origin !== undefined && req.headers['access-control-request-method'] !== undefined) {
        if (!methods) throw failure(404, 'not_found', 'Unknown viewer endpoint.');
        res.setHeader('Access-Control-Allow-Methods', methods.join(', '));
        res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, If-None-Match, If-Match, X-Vault-Name');
        res.setHeader('Access-Control-Max-Age', '600');
        res.writeHead(204); res.end(); return;
      }
      const supplied = Buffer.from(req.headers.authorization ?? '');
      if (!authorization || supplied.length !== authorization.length || !timingSafeEqual(supplied, authorization)) {
        res.setHeader('WWW-Authenticate', 'Bearer');
        throw failure(401, 'unauthorized', 'A viewer Bearer token is required.');
      }
      if (!methods) throw failure(404, 'not_found', 'Unknown viewer endpoint.');
      const trackMutation = () => {
        const finish = runtimeStop.track();
        const complete = () => {
          res.off('close', complete);
          res.off('finish', complete);
          finish(res.writableFinished ? outcomes.get(res) ?? { ok: res.statusCode < 400 } : { ok: false, code: 'save_unconfirmed' });
        };
        res.once('close', complete);
        res.once('finish', complete);
      };
      const mutation = methods.includes(req.method) && ['PUT', 'PATCH', 'POST', 'DELETE'].includes(req.method);
      if (mutation && route !== '/v1/sessions/action') trackMutation();
      const hasBody = Number(req.headers['content-length']) > 0 || req.headers['transfer-encoding'] !== undefined;
      const vaultUpload = route === '/v1/vault/file' && req.method === 'PUT';
      // Only this authenticated local route needs space for one base64 image.
      // Keep the 64 KiB ceiling on all generic edits and settings requests.
      if (route === '/v1/vault/document' && req.method === 'POST') {
        res.setHeader('Cache-Control', 'no-store');
        if (req.url !== route || viaSocket) throw failure(400, 'invalid_request', 'Use the local document editor.');
        const input = await body(req, true, 4 * Math.ceil(MAX_PROFILE_DOCUMENT_BYTES / 3) + 4096);
        if (!Object.hasOwn(input, 'document') || Object.keys(input).length !== 3)
          throw failure(400, 'invalid_request', 'Invalid document request.');
        return reply(res, 200, await ApCBrokerVault.commitViewerFields({ ...input, edits: [] }, { env, localDocument: true }));
      }
      // A file of logins is larger than any other request here, so it is read under a bound of its own, and its
      // bytes are wiped as the edits' are.
      if ((route === '/v1/vault/import/plan' || route === '/v1/vault/import') && req.method === 'POST') {
        res.setHeader('Cache-Control', 'no-store');
        if (req.url !== route) throw failure(400, 'invalid_request', 'An import takes no query parameters.');
        const { IMPORT_BODY_LIMIT, IMPORT_REFUSALS, planVaultImport, writeVaultImport } = await loadVaultImport();
        const input = await body(req, true, IMPORT_BODY_LIMIT, () => failure(413, 'import_too_large', IMPORT_REFUSALS.import_too_large.error));
        return reply(res, 200, await (route === '/v1/vault/import' ? writeVaultImport : planVaultImport)(input, { env }));
      }
      if (mutation && (route === '/v1/site-profiles/draft' || route === '/v1/site-profiles/reviewed-map')) {
        if (req.url !== route) throw failure(400, 'invalid_request', 'Site profiles take no query parameters.');
        const request = await body(req, true, route === '/v1/site-profiles/draft' ? DRAFT_BODY_LIMIT : BODY_LIMIT);
        return reply(res, 200, await reviewNavigation(env, req.method, request));
      }
      const input = !vaultUpload && (hasBody || ['POST', 'PATCH', 'PUT'].includes(req.method)) ? await body(req, route === '/v1/vault/edits') : null;
      if (req.method === 'OPTIONS') {
        res.setHeader('Allow', [...methods, 'OPTIONS'].join(', '));
        res.writeHead(204); res.end(); return;
      }
      if (!methods.includes(req.method)) {
        res.setHeader('Allow', methods.join(', '));
        throw failure(405, 'method_not_allowed', 'Method is not allowed for this endpoint.');
      }
      if (route === '/v1/sessions/action' && mutation) {
        if (typeof input?.action === 'string' && input.action.startsWith('runtime-stop-')) {
          if (!held || viaSocket || req.url !== route || req.headers.host !== `127.0.0.1:${hostPort}` || Object.hasOwn(req.headers, 'origin'))
            throw failure(403, 'stop_refused', 'Stop requires the native managed viewer.');
          res.setHeader('Cache-Control', 'no-store');
          return reply(res, 200, await runtimeStop.command(input));
        }
        trackMutation();
      }
      if (route === '/v1/crypto/argon2') {
        res.setHeader('Cache-Control', 'no-store');
        const hash = await nativeVaultHash(input);
        try { return reply(res, 200, { hash: hash.toString('base64') }); } finally { hash.fill(0); }
      }
      if (route.startsWith('/v1/vault')) {
        res.setHeader('Cache-Control', 'no-store');
        if (route === '/v1/vault/login-sites') {
          if (req.url !== route) throw failure(400, 'invalid_request', 'Login sites do not accept query parameters.');
          await loadOwnerLoginSiteLogic();
          return reply(res, 200, await ApCBrokerVault.ownerLoginSites(input, { env }));
        }
        if (route === '/v1/vault/edits') {
          if (req.url !== route) throw failure(400, 'invalid_request', 'Vault edits do not accept query parameters.');
          const saved = await ApCBrokerVault.commitViewerFields(input, { env, prepareLoginAttachment, planEntryMetadata: entryMetadataWriter });
          if (input.linkAccount) {
            // Publish only the durable identity, never a username, password or sign-in command.
            const { provider, identityId, accountId } = saved;
            let registered = false;
            try {
              const result = await identityKernelRequest({ op: 'register', provider, identityId, accountId, profileKind: 'browser' },
                { ...accountKernelOptions(env), noRestart: true });
              registered = result?.ok === true && result.identity?.id === identityId && result.identity.accountId === accountId;
            } catch { /* The alias is saved even if the registry is unavailable. Don't repeat the write. */ }
            return reply(res, 200, { ok: true, rev: saved.rev, accountId, registered });
          }
          return reply(res, 200, saved);
        }
        if (route === '/v1/vault/site-lock') {
          if (req.url !== route) throw failure(400, 'invalid_request', 'Site lock requests do not accept query parameters.');
          return reply(res, 200, await brokerProfileSiteLock(input, { env }));
        }
        const binding = loadBinding({ env });
        if (vaultUpload && req.headers['if-none-match'] !== undefined) {
          if (req.headers['if-none-match'] !== '*' || req.headers['if-match'] !== undefined)
            throw failure(400, 'invalid_precondition', 'Create a vault with If-None-Match: * only.');
          if (binding.vaultPath) throw failure(409, 'vault_exists', 'A vault binding already exists.');
          let name;
          try { name = decodeURIComponent(req.headers['x-vault-name'] ?? 'Protocolis'); }
          catch { throw failure(400, 'invalid_vault_name', 'Invalid vault name.'); }
          const bytes = await vaultBody(req, NEW_VAULT_LIMIT);
          validateNewVault(bytes);
          let created;
          try { created = await createBoundVault(name, file => writeFileSync(file, bytes, { flag: 'wx', mode: 0o600 }), { env }); }
          catch (error) {
            if (error.status) throw error;
            throw failure(503, 'vault_create_failed', 'The vault could not be created. Check the broker state folder.');
          }
          const saved = created.publication;
          res.setHeader('ETag', `"${saved.rev}"`);
          res.setHeader('X-APC-Vault-Id', boundVaultId(created));
          if (metadataKinds.length) res.setHeader('X-APC-Entry-Metadata', metadataKinds.join(','));
          if (ApCBrokerVault.supportsLoginAttachments) res.setHeader('X-APC-Login-Attachments', '1');
          if (ApCBrokerVault.supportsOwnerLoginSites) res.setHeader('X-APC-Owner-Login-Sites', '1');
          return reply(res, 201, vaultMetadata(created, saved));
        }
        if (route === '/v1/vault' && !binding.vaultPath) return reply(res, 200, vaultMetadata(binding));
        if (!binding.vaultPath) throw failure(404, 'vault_unbound', 'No vault is bound to the broker.');
        if (route === '/v1/vault/recover') return reply(res, 200, await recoverVaultNative(binding, input, env));
        if (route === '/v1/vault/recovery-salts') return reply(res, 200, vaultRecoverySalts(binding, env));
        if (route === '/v1/vault/key-file') {
          if (!binding.keyFile) throw failure(404, 'key_file_unbound', 'The bound vault does not use a key file.');
          // H6: a binding that points into APC's vault-key folder never serves what is there.
          if (insideVaultKeyStore(binding.keyFile, { env })) throw failure(404, 'key_file_missing', 'The bound key file could not be read.');
          let bytes;
          try {
            const fd = openSync(binding.keyFile, constants.O_RDONLY | constants.O_NONBLOCK);
            try { if (!fstatSync(fd).isFile()) throw new Error(); bytes = readFileSync(fd); } finally { closeSync(fd); }
          } catch { throw failure(404, 'key_file_missing', 'The bound key file could not be read.'); }
          res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length });
          res.end(bytes); return;
        }
        const target = path.resolve(binding.vaultPath);
        const snapshot = vaultSnapshot({ ...binding, vaultPath: target });
        if (route === '/v1/vault') return reply(res, 200, vaultMetadata(binding, snapshot));
        if (vaultUpload) {
          if (!binding.writable) throw failure(403, 'vault_read_only', 'The bound vault is read-only.');
          if (!req.headers['if-match']) throw failure(428, 'revision_required', 'Send the vault revision in If-Match.');
          if (req.headers['if-match'] !== `"${snapshot.rev}"`) throw failure(412, 'vault_changed', 'The vault changed. Reload and merge before saving.');
          const limit = snapshot.bytes.length + Math.max(VAULT_BODY_MARGIN, Math.ceil(snapshot.bytes.length / 4));
          const bytes = await vaultBody(req, limit);
          const saved = replaceVault({ binding, revision: req.headers['if-match'], bytes, env });
          res.setHeader('ETag', `"${saved.rev}"`);
          return reply(res, 200, vaultMetadata(binding, saved));
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': snapshot.bytes.length, 'X-APC-Vault-Id': boundVaultId(binding), ...(binding.writable && metadataKinds.length ? { 'X-APC-Entry-Metadata': metadataKinds.join(',') } : {}), ...(ApCBrokerVault.supportsLoginAttachments ? { 'X-APC-Login-Attachments': '1' } : {}), ...(ApCBrokerVault.supportsOwnerLoginSites ? { 'X-APC-Owner-Login-Sites': '1' } : {}), 'ETag': `"${snapshot.rev}"` });
        res.end(snapshot.bytes); return;
      }
      if (route === '/v1/health') return reply(res, 200, { ok: true, apiVersion: 1, engine: ENGINE_VERSION });
      if (route === '/v1/relay' || route === '/v1/relay/approve' || route === '/v1/relay/decline' || route === '/v1/relay/forget-payment') {
        if (req.url !== route) throw failure(400, 'invalid_request', 'Relay requests do not accept query parameters.');
        if (route === '/v1/relay/forget-payment') return reply(res, 200, relay.forgetPayment(input));
        return reply(res, 200, route === '/v1/relay' ? await relay.snapshot() : route === '/v1/relay/approve' ? await relay.approve(input) : await relay.decline(input));
      }
      // Read-only: FAILLOG22's reader as an agent caller sees it (apc-failures-panel.mjs). One optional class.
      if (route === '/v1/failures') {
        const query = new URL(req.url, 'http://viewer').searchParams;
        if ([...query.keys()].some(key => key !== 'class') || query.getAll('class').length > 1)
          throw failure(400, 'invalid_request', 'Failures accepts one optional class parameter.');
        return reply(res, 200, await failures.read(query.get('class')));
      }
      // The person's failure-log switch: exactly `apc failures on|off`, nothing else, never while the env decides.
      if (route === '/v1/failures/log') {
        if (req.url !== route || !object(input) || Object.keys(input).join() !== 'mode' || !['on', 'off'].includes(input.mode))
          throw failure(400, 'invalid_request', 'Send {"mode": "on"} or {"mode": "off"}.');
        return reply(res, 200, await failures.setMode(input.mode));
      }
      if (route === '/v1/site-profiles') {
        if (req.url !== route) throw failure(400, 'invalid_request', 'Site profiles take no query parameters.');
        let view;
        try { view = siteProfilesView(await backend.siteInventory?.(), reviewedNavigation(env)); }
        catch { throw failure(503, 'site_profiles_unavailable', 'Local site profiles could not be read.'); }
        return reply(res, 200, view);
      }
      if (route === '/v1/sessions') {
        const view = sessionsView(await backend.snapshot()), etag = `"${view.version}"`;
        res.setHeader('ETag', etag);
        if (req.headers['if-none-match']?.split(',').some(tag => tag.trim().replace(/^W\//u, '') === etag || tag.trim() === '*')) {
          res.writeHead(304); res.end(); return;
        }
        return reply(res, 200, view);
      }
      if (route === '/v1/history' || route === '/v1/history/export') {
        let readHistory, readHistoryAll, historyFolder, HISTORY_RESULT_VALUES;
        try { ({ readHistory, readHistoryAll, historyFolder, HISTORY_RESULT_VALUES } = await import('./apc-history.mjs')); } catch { throw failure(501, 'history_unavailable', 'The history record is not available yet.'); }
        if (typeof readHistory !== 'function' || typeof historyFolder !== 'function') throw failure(501, 'history_unavailable', 'The history record is not available yet.');
        if (route === '/v1/history') {
          const pageQuery = new URL(req.url, 'http://viewer').searchParams;
          if ([...pageQuery.keys()].some(key => !['before', 'limit'].includes(key))) throw failure(400, 'invalid_request', 'History accepts only before and limit for paging.');
          const page = {};
          if (pageQuery.has('before')) page.before = pageQuery.get('before');
          if (pageQuery.has('limit')) {
            if (!/^[1-9]\d*$/u.test(pageQuery.get('limit') ?? '')) throw failure(400, 'invalid_request', 'History limit must be a positive integer.');
            page.limit = Number(pageQuery.get('limit'));
          }
          return reply(res, 200, await readHistory({ dir: historyFolder({ env }), ...page }));
        }
        const query = new URL(req.url, 'http://viewer').searchParams;
        const format = query.get('format');
        if (!['html', 'csv', 'jsonl'].includes(format ?? '')) throw failure(400, 'invalid_request', 'History export needs format=html, csv, or jsonl.');
        const filters = {};
        for (const key of ['site', 'agent', 'session', 'result']) if (query.has(key)) filters[key] = query.get(key);
        if (query.has('result') && (!HISTORY_RESULT_VALUES || !HISTORY_RESULT_VALUES.includes(filters.result)))
          throw failure(400, 'invalid_request', `Unknown history result: ${filters.result}.`);
        if (query.has('limit')) {
          if (!/^[1-9]\d*$/u.test(query.get('limit') ?? '')) throw failure(400, 'invalid_request', 'History limit must be a positive integer.');
          filters.limit = Number(query.get('limit'));
        }
        if (query.has('before')) filters.before = query.get('before');
        if (query.get('writes') === 'true') filters.writes = true;
        if (query.has('since')) filters.since = query.get('since');
        if (query.has('until')) filters.until = query.get('until');
        const date = query.get('date');
        if (date) {
          const range = localDateRange(date);
          if (!range) throw failure(400, 'invalid_request', 'History date must be YYYY-MM-DD.');
          filters.since = range.since; filters.until = range.until;
        }
        // The list and export use the same person-facing substring filters.
        filters.siteMatch = 'contains'; filters.agentMatch = 'contains';
        const result = typeof readHistoryAll === 'function'
          ? readHistoryAll({ dir: historyFolder({ env }), ...filters })
          : await readHistory({ dir: historyFolder({ env }), ...filters });
        let historyExportText;
        try { ({ historyExportText } = await import('./apc-history-cli.mjs')); } catch { throw failure(501, 'history_export_unavailable', 'History export is not available yet.'); }
        if (typeof historyExportText !== 'function') throw failure(501, 'history_export_unavailable', 'History export is not available yet.');
        const content = historyExportText(result, { format, ...filters });
        return reply(res, 200, { content, filename: `history.${format}`, mime: format === 'html' ? 'text/html' : format === 'csv' ? 'text/csv' : 'application/x-ndjson' });
      }
      // PROFILES35 (the owner's Accounts page, 12 Nov): which websites sign in with which saved account, for the bound vault —
      // each link's origin, provider and the account entry's vault id; read-only, nothing secret.
      if (route === '/v1/accounts/sites') {
        if (req.url !== route) throw failure(400, 'invalid_request', 'Account sites take no query parameters.');
        const binding = loadBinding({ env });
        return reply(res, 200, { links: binding.vaultPath ? listSiteAccounts(loadApcSettings(settingsOptions), binding.vaultPath) : [] });
      }
      if (route === '/v1/accounts/providers' || route === '/v1/accounts/providers/move') {
        res.setHeader('Cache-Control', 'no-store');
        if (req.url !== route) throw failure(400, 'invalid_request', 'Provider order takes no query parameters.');
        const cloud = readCloudSettings(settingsOptions).route === 'cloud';
        if (isHosted() || cloud) {
          if (route.endsWith('/move')) throw failure(409, 'rank_not_here', 'The order of sign-in providers applies to the engine on this computer.');
          return reply(res, 200, { schema: PROVIDER_RANK_SCHEMA, control: false,
            line: 'The order of sign-in providers applies to the engine on this computer.', rank: [] });
        }
        if (route.endsWith('/move')) {
          if (!object(input) || Object.keys(input).some(key => !['provider', 'before', 'after', 'to'].includes(key))
            || typeof input.provider !== 'string' || [input.before, input.after, input.to].filter(value => value !== undefined).length > 1
            || (input.before !== undefined && typeof input.before !== 'string') || (input.after !== undefined && typeof input.after !== 'string')
            || (input.to !== undefined && !['top', 'end'].includes(input.to)))
            throw failure(400, 'invalid_request', 'Send provider and one before, after, top or end target.');
          try { moveProviderRank({ provider: input.provider, before: input.before, after: input.after, to: input.to }, settingsOptions); }
          catch (error) { if (error?.code === 'apc_settings_busy') throw failure(409, 'settings_busy', error.message); throw failure(400, 'invalid_request', error.message); }
        }
        return reply(res, 200, { schema: PROVIDER_RANK_SCHEMA, control: true,
          rank: readProviderRank(settingsOptions) ?? [...OAUTH_DEFAULT_PROVIDERS] });
      }
      // ACCOUNTORDER (the owner, 30 Nov 2026; ACCOUNT-ORDER-DESIGN.md v2): the sign-in order per provider. The engine
      // supplies every identity and row (6.6: the app never computes one); a change is ONE move applied under the settings
      // lock to the file as it is (6.4), and the reply is the order as stored, which the app redraws from.
      if (route === '/v1/accounts/order' || route === '/v1/accounts/order/view' || route === '/v1/accounts/order/move' || route === '/v1/accounts/order/forget') {
        res.setHeader('Cache-Control', 'no-store');
        if (req.url !== route) throw failure(400, 'invalid_request', 'The sign-in order takes no query parameters.');
        // The app may send its vault's entry ids (never secrets): the engine computes their identities and marks a stored one
        // the vault no longer holds, so a deleted top is never drawn as a default in use.
        const entryIds = object(input) && Array.isArray(input.entryIds) ? input.entryIds : null;
        if (entryIds && (entryIds.length > 20000 || entryIds.some(id => typeof id !== 'string' || !id || id.length > 256)))
          throw failure(400, 'invalid_request', 'entryIds must be a list of vault entry ids.');
        const present = entryIds ? vaultOrderIds(entryIds) : null;
        const orderReply = async () => {
          let accounts = [];
          try { accounts = await orderAccounts(); } catch { /* the stored order still shows, masked */ }
          return accountOrderView({ accounts, present, unsure: present === null, placeholder: 'Saved login (arranged in the Broker terminal app)' }, settingsOptions);
        };
        const refused = error => {
          if (error?.code === 'apc_settings_busy') return failure(409, 'settings_busy', 'Not saved: the settings are busy. Try again.');
          if (error?.code === 'account_order_move_invalid' || error?.code === 'apc_settings_invalid') return failure(400, 'invalid_request', error.message);
          // The screen showed another top: nothing is written; the app redraws from the order as stored (verifier F1).
          if (error?.code === 'account_order_changed') return failure(409, 'order_changed', error.message);
          return error;
        };
        if (route === '/v1/accounts/order') return reply(res, 200, await orderReply());
        if (route === '/v1/accounts/order/view') {
          if (!object(input) || Object.keys(input).join() !== 'entryIds' || !Array.isArray(input.entryIds)) throw failure(400, 'invalid_request', 'Send {"entryIds": [<the vault\'s entry ids>]}.');
          return reply(res, 200, await orderReply());
        }
        if (route === '/v1/accounts/order/forget') {
          // A removed entry by its id; or a stored identity the vault no longer holds (the person's "forget it").
          const keys = object(input) ? Object.keys(input).filter(key => key !== 'entryIds') : [];
          const byEntry = keys.join() === 'accountId' && typeof input.accountId === 'string' && input.accountId && input.accountId.length <= 256;
          const byIdentity = keys.join() === 'identityId' && typeof input.identityId === 'string' && /^(?:google|microsoft|github)-[0-9a-f]{24}$/u.test(input.identityId);
          if (!byEntry && !byIdentity)
            throw failure(400, 'invalid_request', 'Send {"accountId": "<the removed account entry id>"} or {"identityId": "<a stored identity>"}.');
          try { forgetAccountsInOrder(byEntry ? orderIdsForEntry(input.accountId) : [input.identityId], settingsOptions); } catch (error) { throw refused(error); }
          return reply(res, 200, await orderReply());
        }
        const keys = object(input) ? Object.keys(input).filter(key => key !== 'entryIds') : [];
        // A move always says what the screen showed (its default and its first row): never let through unchecked (R1).
        if (!object(input) || keys.some(key => !['provider', 'identityId', 'to', 'before', 'after', 'top', 'first'].includes(key)) || typeof input.provider !== 'string'
          || typeof input.identityId !== 'string' || [input.to, input.before, input.after].filter(value => value !== undefined).length !== 1
          || !Object.hasOwn(input, 'top') || !Object.hasOwn(input, 'first')
          || (input.top !== null && typeof input.top !== 'string') || (input.first !== null && typeof input.first !== 'string'))
          throw failure(400, 'invalid_request', 'Send {"provider", "identityId", "top": <the default the screen showed, or null>, "first": <the account it showed first, or null>, and "to": "top" or "end", or "before"/"after": "<identityId>"}.');
        const view = await orderReply();
        const group = view.providers?.find(row => row.provider === input.provider);
        const listed = group ? group.rows.filter(row => row.shown).map(row => row.identityId) : [];
        try { moveAccountOrder({ provider: input.provider, identityId: input.identityId, to: input.to, before: input.before, after: input.after, top: input.top, first: input.first, listed }, settingsOptions); }
        catch (error) { throw refused(error); }
        return reply(res, 200, await orderReply());
      }
      if (route === '/v1/settings/graphical') {
        res.setHeader('Cache-Control', 'no-store');
        return reply(res, 200, { values: req.method === 'GET' ? loadGraphicalSettings(settingsOptions) : setGraphicalSettings(input, settingsOptions) });
      }
      if (route === '/v1/settings/handback-models') return reply(res, 200, await listHandbackModels({ fetchImpl }));
      if (route === '/v1/settings' && req.method === 'GET') return reply(res, 200, await settingsReply());
      if (route === '/v1/settings') {
        if (Object.keys(input).some(key => !['engine', 'broker', 'replay'].includes(key)))
          throw failure(400, 'invalid_request', 'Settings body accepts engine, broker and replay.');
        if (object(input.engine?.fast) && Object.hasOwn(input.engine.fast, 'mode') && !['standard', 'fast', 'lean'].includes(input.engine.fast.mode))
          throw failure(400, 'invalid_request', 'Drive accepts standard, fast (Adaptive) or lean (Lean, fast and unverified).');
        // The router switch is kept out of settings.json for rollback compatibility.
        // The exceptions are one line of addresses on the page: each is taken down to its site here.
        if (object(input.engine) && typeof input.engine.keepAwakeExcept === 'string') input.engine.keepAwakeExcept = keepAwakeSites(input.engine.keepAwakeExcept);
        if (Object.hasOwn(input, 'engine') && object(input.engine?.siteRouter)) {
          if (Object.keys(input.engine.siteRouter).length !== 1 || !['on', 'off'].includes(input.engine.siteRouter.enabled))
            throw failure(400, 'invalid_request', 'Browserless site operations accepts on or off.');
          setSiteRouterSettings({ enabled: input.engine.siteRouter.enabled }, settingsOptions);
          const { siteRouter: _siteRouter, ...engine } = input.engine;
          if (Object.keys(engine).length) setEngineSettings(engine, settingsOptions);
        } else if (Object.hasOwn(input, 'engine') && object(input.engine?.autoMap)) {
          if (Object.keys(input.engine.autoMap).length !== 1 || !['on', 'off'].includes(input.engine.autoMap.enabled))
            throw failure(400, 'invalid_request', 'Automatic site learning accepts on or off.');
          setAutoMapSettings({ enabled: input.engine.autoMap.enabled }, settingsOptions);
          const { autoMap: _autoMap, ...engine } = input.engine;
          if (Object.keys(engine).length) setEngineSettings(engine, settingsOptions);
        } else if (Object.hasOwn(input, 'engine')) setEngineSettings(input.engine, settingsOptions);
        if (Object.hasOwn(input, 'broker')) setBrokerSettings(input.broker, settingsOptions);
        if (Object.hasOwn(input, 'replay')) setReplaySettings(input.replay, settingsOptions);
        return reply(res, 200, await settingsReply());
      }
      if (route === '/v1/settings/proxy-auth') {
        if (req.url !== route || Object.keys(input).some(key => key !== 'auth') || !Object.hasOwn(input, 'auth') || (input.auth !== null && typeof input.auth !== 'string'))
          throw failure(400, 'invalid_request', 'Send proxy credentials as auth (or null to clear them).');
        try { setProxyAuth(input.auth, settingsOptions); } finally { delete input.auth; }
        return reply(res, 200, await settingsReply());
      }
      if (route === '/v1/settings/fast-key' || route === '/v1/settings/openrouter-key') {
        const slot = route.endsWith('/openrouter-key') ? 'openrouter-key' : 'fast-key';
        const router = slot === 'openrouter-key';
        if (req.url !== route || Object.keys(input).some(key => key !== 'key') || !Object.hasOwn(input, 'key') || (input.key !== null && typeof input.key !== 'string'))
          throw failure(400, 'invalid_request', 'Send the API key as key (or null to clear it).');
        let candidate = false;
        const legacyCandidate = !router && typeof input.key === 'string' && input.key.trim().startsWith(OPENROUTER_KEY_PREFIX);
        const beforeProbe = fastProbeStamp(settingsOptions, slot, legacyCandidate);
        try {
          if (input.key === null) {
            if (existsSync(path.join(path.dirname(apcFastKeyPath(settingsOptions)), `${slot}.check`)))
              throw failure(409, 'apc_settings_busy', 'An API key check is already in progress.');
            (router ? setOpenRouterKey : setFastKey)(null, settingsOptions);
            recentFastProbe.delete(probeSlotKey(settingsOptions, slot));
          } else {
            const keyFile = (router ? setOpenRouterKeyCandidate : setFastKeyCandidate)(input.key, settingsOptions); candidate = true;
            const saved = loadApcSettings(settingsOptions).engine.fast ?? {};
            const legacy = legacyCandidate;
            const url = saved.url ?? (legacy ? OPENROUTER_SYSTEM_ONE_URL : TYPESAFE_SYSTEM_ONE_URL);
            delete input.key;
            const { config, probeOptions } = settingsProbeConfig(settingsOptions, fetchImpl, { keyFile, url, legacy }, slot);
            const answer = await fastProbe(config, probeOptions);
            if (!answer.ok) return reply(res, 400, { error: 'key_rejected', message: fastProbeMessage(answer, config) });
            const validate = () => {
              if (fastProbeStamp(settingsOptions, slot, legacyCandidate) !== beforeProbe)
                throw failure(409, 'settings_changed', 'The key or settings changed during the check. Check the new settings again.');
            };
            (router ? promoteOpenRouterKeyCandidate : promoteFastKeyCandidate)(settingsOptions, validate); candidate = false;
            rememberFastProbe(settingsOptions, answer, slot);
          }
        } finally { delete input.key; if (candidate) (router ? discardOpenRouterKeyCandidate : discardFastKeyCandidate)(settingsOptions); }
        return reply(res, 200, await settingsReply());
      }
      if (route === '/v1/settings/fast-key-check' || route === '/v1/settings/openrouter-key-check') {
        const slot = route.endsWith('/openrouter-key-check') ? 'openrouter-key' : 'fast-key';
        if (req.url !== route || Object.keys(input).length) throw failure(400, 'invalid_request', 'Send an empty JSON object.');
        const beforeProbe = fastProbeStamp(settingsOptions, slot);
        const { config, probeOptions } = settingsProbeConfig(settingsOptions, fetchImpl, {}, slot);
        const answer = await fastProbe(config, probeOptions);
        if (fastProbeStamp(settingsOptions, slot) !== beforeProbe)
          return reply(res, 200, { ok: false, message: 'The key or settings changed during the check. Check the new settings again.' });
        if (answer.ok) rememberFastProbe(settingsOptions, answer, slot);
        return reply(res, 200, { ok: answer.ok === true, message: answer.ok
          ? gearsStatusLine(loadApcSettings(settingsOptions), answer) : fastProbeMessage(answer, config) });
      }
      if (route === '/v1/settings/cloud-key') {
        // The APC Cloud API key, to a 0600 file only APC reads (null clears it); the value is never echoed or logged.
        if (req.url !== route || Object.keys(input).some(key => !['key', 'for'].includes(key)) || !Object.hasOwn(input, 'key')
          || (input.key !== null && typeof input.key !== 'string') || (Object.hasOwn(input, 'for') && typeof input.for !== 'string'))
          throw failure(400, 'invalid_request', 'Send the APC Cloud API key as key (or null to clear it), and the confirmed server origin as for.');
        try { if (input.key?.trim().startsWith('prk_')) await connectCloudKey(input.key.trim(), { ...settingsOptions, for: input.for }, fetchImpl); else setCloudKey(input.key, { ...settingsOptions, for: input.for }); } finally { delete input.key; }
        return reply(res, 200, await settingsReply());
      }
      if (route === '/v1/settings/cloud-check') {
        if (req.url !== route || Object.keys(input).length) throw failure(400, 'invalid_request', 'Send an empty JSON object.');
        return reply(res, 200, await checkCloudConnection(settingsOptions, fetchImpl));
      }
      if (route === '/v1/settings/pin') {
        try {
          if (req.url !== route || Object.keys(input).some(key => !['pin', 'masterPassword', 'vaultKey', 'boundVaultId'].includes(key))
            || !Object.hasOwn(input, 'pin') || (input.pin !== null && typeof input.pin !== 'string'))
            throw failure(400, 'invalid_request', 'Send a relay PIN (or null to clear it) and the bound vault credential.');
          await changeBrokerPin(input.pin, { ...settingsOptions, masterPassword: input.masterPassword,
            vaultKey: input.vaultKey, boundVaultId: input.boundVaultId });
        } finally { delete input.masterPassword; delete input.vaultKey; delete input.pin; }
        return reply(res, 200, await settingsReply());
      }
      if (route === '/v1/site-memory/forget') {
        if (input.all !== undefined && typeof input.all !== 'boolean')
          throw failure(400, 'invalid_request', 'all must be a boolean.');
        return reply(res, 200, { ok: true, ...await backend.forget(input.origin, input.kind, input.all ?? false) });
      }
      const snapshot = await backend.snapshot();
      if (route === '/v1/procedures/forget') {
        const row = snapshot.procedures.find(row => row.id === input.id);
        if (!row) throw failure(404, 'not_found', 'Procedure not found. Refresh before acting.');
        return reply(res, 200, { ok: true, ...await backend.forgetProcedure(row) });
      }
      // LIVEVIEW1112 (Advisor rulings 190 to 194): the operator's start, stop and state of a session's live view.
      // Bound to the exact session displayed, like every session action. A start for an embedding names its origin and
      // gets the one-use frame address in this reply, and nowhere else; the person's yes travels with the call under
      // window consent `ask`. There is no route that returns a frame.
      if (route === '/v1/sessions/view') {
        if (!['start', 'stop', 'state'].includes(input.action) || Object.keys(input).some(key => !['id', 'expect', 'action', 'personSaidYes', 'embedOrigin', 'viewId'].includes(key))
          || (input.personSaidYes !== undefined && typeof input.personSaidYes !== 'boolean') || (input.embedOrigin !== undefined && typeof input.embedOrigin !== 'string')
          || (input.viewId !== undefined && typeof input.viewId !== 'string'))
          throw failure(400, 'invalid_request', 'Send { id, expect, action: "start" | "stop" | "state" }; a start may add personSaidYes and embedOrigin, a stop viewId.');
        // (Fix 4, A13: an account row too, bound to the exact identity, kernel and browser state displayed.)
        const row = snapshot.running.find(row => row.id === input.id && row.kind === 'session') ?? snapshot.accounts.find(row => row.id === input.id && row.kind === 'account');
        if (!row) throw failure(409, 'session_changed', CHANGED);
        const expected = row.kind === 'account' ? accountViewExpectation(row) : sessionExpectation(row);
        if (!object(input.expect) || Object.entries(expected).some(([key, value]) => input.expect[key] !== value))
          throw failure(409, 'session_changed', CHANGED);
        const answer = await backend.view(row, input.action === 'start' ? { view: 'start', ...(input.personSaidYes === true ? { personSaidYes: true } : {}), ...(input.embedOrigin !== undefined ? { embedOrigin: input.embedOrigin } : {}) }
          : input.action === 'stop' ? { view: 'stop', ...(input.viewId !== undefined ? { viewId: input.viewId } : {}) } : { view: 'state' });
        return reply(res, answer?.ok === true ? 200 : 409, answer ?? { ok: false, code: 'view_unreachable' });
      }
      // LIVEVIEW1112 fix 4 (A1, A13; Packaging's hold on 491a77914): Watch, from the account row as displayed, through
      // the same action call every row action uses. Bound to the exact identity, kernel and browser state displayed;
      // the confirmed click is the person's yes. It opens the view's own window and returns no address.
      if (input.action === 'watch') {
        const row = snapshot.accounts.find(row => row.id === input.id && row.kind === 'account');
        if (!row || row.browser !== 'running') throw failure(409, 'session_changed', CHANGED);
        if (!object(input.expect) || Object.entries(displayedExpectation(row)).some(([key, value]) => input.expect[key] !== value))
          throw failure(409, 'session_changed', CHANGED);
        const answer = await backend.view(row, { view: 'start', personSaidYes: true });
        // A view of this account that is already open is the window he asked for.
        if (answer?.ok === true || answer?.code === 'view_open') return reply(res, 200, { ok: true });
        if (answer?.code === 'session_changed') throw failure(409, 'session_changed', CHANGED);
        throw failure(503, typeof answer?.code === 'string' ? answer.code : 'view_unreachable', typeof answer?.error === 'string' ? answer.error : 'The view could not be opened.');
      }
      if (!['close', 'keep', 'deadline', 'site', 'pin', 'unpin'].includes(input.action))
        throw failure(400, 'invalid_action', 'Unknown session action.');
      const row = [...snapshot.running, ...snapshot.accounts, ...snapshot.closed, ...(snapshot.siteMemory ?? [])]
        .find(row => row.id === input.id);
      if (!row) throw failure(409, 'session_changed', CHANGED);
      if (['pin', 'unpin'].includes(input.action) && (row.kind !== 'account' || row.browser !== 'running'))
        throw failure(409, 'session_changed', CHANGED);
      const expected = row.kind === 'account' && ['pin', 'unpin'].includes(input.action)
        ? displayedExpectation(row) : sessionExpectation(row);
      if (!object(input.expect) || Object.entries(expected).some(([key, value]) => input.expect[key] !== value))
        throw failure(409, 'session_changed', CHANGED);
      await backend.act(row, input.action, input.value);
      // A site/pin action returns the settings store internally, including PIN material. Never serialize it.
      return reply(res, 200, { ok: true });
    } catch (error) {
      if (!res.headersSent) reply(res, errorStatus(error), { ok: false,
        code: error.code ?? (error.message === CHANGED ? 'session_changed' : 'action_failed'), error: error.message,
        ...(Number.isInteger(error.metadataIndex) ? { index: error.metadataIndex, rev: error.metadataRevision } : {}) });
      req.resume();
    }
  };
  const close = () => closing ??= (async () => {
    runtimeStop.close();
    await Promise.all(servers.map(server => new Promise(resolve => {
      server.close(resolve); server.closeAllConnections();
    })));
    // This viewer's own record, by its own name; nothing is read, so no replacement can stall shutdown.
    if (published) try { unlinkSync(recordPath); } catch { /* already gone */ }
  })();
  const listen = async address => {
    const viaSocket = typeof address.path === 'string';
    const server = createServer((req, res) => { void handle(req, res, { viaSocket }); });
    servers.push(server);
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(address, () => { server.off('error', reject); resolve(); });
    });
    return server;
  };
  try {
    mkdirSync(recordsDir, { recursive: true, mode: 0o700 });
    let actualPort = 0;
    if (port !== undefined || !socketPath) actualPort = (await listen({ host: '127.0.0.1', port: port ?? 0 })).address().port;
    if (socketPath) {
      // A socket left by a viewer that died answers nothing: it is replaced. A socket that answers, or any
      // path that is not a socket, is never touched.
      // Known edge, accepted: two starts racing on the same stranded path can both see it refused; the
      // later unlink then removes the earlier start's fresh socket, and that viewer is restarted. Closing it
      // fully needs an OS lock per path, more machinery than this local convenience warrants.
      if (existsSync(socketPath)) {
        if (!lstatSync(socketPath).isSocket() || await probeSocket(socketPath) !== 'stale')
          throw failure(409, 'socket_exists', 'Viewer socket already exists.');
        unlinkSync(socketPath);
      }
      // Restrict the socket at creation, including the interval before chmod.
      const mask = process.umask(0o177);
      try { await listen({ path: socketPath }); } finally { process.umask(mask); }
      chmodSync(socketPath, 0o600);
    }
    // VIEWERTOKEN0912: this viewer now listens at the named address (a start that lost it never gets here), so the
    // address's token is its to read, replace and hold; nothing else can change it while this viewer listens.
    let custody = true;
    const say = line => { try { process.stderr.write(`APC viewer: ${line}\n`); } catch { /* never fails a start */ } };
    const NOT_KEPT = 'a window open on it will need reopening after the next restart.';
    if (heldPath !== null && !privateFolder(recordsDir)) {
      // No custody in a folder that is not this user's alone: no token is read from it and none is written into it,
      // neither the held token nor this viewer's discovery record. A window then finds no token and says to reopen.
      if (newToken) throw failure(500, 'token_not_replaced', `The new token was not kept, so the viewer did not start: the viewers folder ${recordsDir} is not private to you. Make it a folder only you can open (e.g. chmod 700), then start again.`);
      custody = false;
      say(`the viewers folder ${recordsDir} is not private to you: make it a folder only you can open, e.g. chmod 700, then restart. Until then this viewer writes no token there, and a window cannot be opened on it.`);
    } else if (heldPath !== null && newToken) {
      // The person asked for a replacement: the old token goes first, and the new one is kept or the start fails.
      try { unlinkSync(heldPath); } catch (error) {
        if (error?.code !== 'ENOENT') throw failure(500, 'token_not_replaced', `The held token could not be removed (${error?.code ?? 'failed'}), so the viewer did not start.`);
      }
      token = randomBytes(32).toString('base64url');
      try { holdToken(heldPath, token); held = true; }
      catch (error) { throw failure(500, 'token_not_replaced', `The new token could not be kept (${error?.code ?? 'write failed'}), so the viewer did not start. The token it replaces is gone: the next start mints one.`); }
    } else if (heldPath !== null) {
      token = readHeldToken(heldPath);
      held = token !== null;
      if (!held) {
        token = randomBytes(32).toString('base64url');
        // Not holding it stops nothing here: the viewer serves, and its next start mints again.
        try { holdToken(heldPath, token); held = true; }
        catch (error) { say(`this address's token could not be kept (${error?.code ?? 'write failed'}); ${NOT_KEPT}`); }
      }
    }
    token ??= randomBytes(32).toString('base64url');
    authorization = Buffer.from(`Bearer ${token}`);
    // Socket-only: no TCP address to name (url and port null).
    metadata = { url: actualPort ? `http://127.0.0.1:${actualPort}` : null, socket: socketPath,
      port: actualPort || null, token, pid: process.pid, startedAt: new Date().toISOString() };
    // Written whole to a private temporary name, then renamed into place: a record is either complete or
    // absent. A failed write (a full disk) leaves only the temporary file, which is removed.
    const temporary = path.join(recordsDir, `.${recordId}.tmp`);
    if (custody) {
      const diskRecord = held ? { ...metadata, token: undefined, tokenRef: path.basename(heldPath) } : metadata;
      try { writeRecord(temporary, JSON.stringify(diskRecord) + '\n'); renameSync(temporary, recordPath); }
      catch (error) { try { unlinkSync(temporary); } catch { /* never created */ } throw error; }
      published = true;
    }
    return { ...metadata, recordPath: custody ? recordPath : null, heldTokenPath: held ? heldPath : null, servers, close, appAvailable: existsSync(path.join(staticDir, 'index.html')) };
  } catch (error) { await close(); throw error; }
}

// systemd names the stream it gave a service as "<device>:<inode>" in JOURNAL_STREAM; output goes to the journal exactly
// when standard output still is that stream (a pipe or a file a parent opened is not).
function writesToJournal(env, descriptor = 1) {
  const named = /^(\d+):(\d+)$/u.exec(env.JOURNAL_STREAM ?? '');
  if (!named) return false;
  try { const stat = fstatSync(descriptor, { bigint: true }); return String(stat.dev) === named[1] && String(stat.ino) === named[2]; }
  catch { return false; }
}

export const VIEWER_HELP = `apc viewer — open the local web interface

Starts the local Protocolis viewer and prints its URL and access token.
Usage: apc viewer [--port N] [--socket PATH] [--allow-origin ORIGIN]... [--new-token]
`;

export async function runViewerCli(argv, apiOptions = {}) {
  if (argv.length === 1 && ['--help', '-h'].includes(argv[0])) { process.stdout.write(VIEWER_HELP); return 0; }
  const options = { allowOrigins: [] };
  for (let i = 0; i < argv.length; i++) {
    // VIEWERTOKEN0912: the one flag without a value. It ends what windows hold: this start mints a new token for its port.
    if (argv[i] === '--new-token') { options.newToken = true; continue; }
    const flag = argv[i], value = argv[++i];
    if (!['--port', '--socket', '--allow-origin'].includes(flag) || value === undefined || value.startsWith('--'))
      throw failure(400, 'usage_error', 'Usage: apc viewer [--port N] [--socket PATH] [--allow-origin ORIGIN]... [--new-token]');
    if (flag === '--allow-origin') options.allowOrigins.push(value);
    else if (flag === '--socket') options.socket = value;
    else {
      if (!/^\d+$/u.test(value)) throw failure(400, 'usage_error', 'Port must be an integer from 0 to 65535.');
      options.port = Number(value);
    }
  }
  const viewer = await startViewerApi({ ...apiOptions, ...options });
  await new Promise((resolve, reject) => {
    const stop = () => { viewer.close().then(resolve, reject); };
    process.once('SIGINT', stop); process.once('SIGTERM', stop);
    // VIEWERTOKEN0912: a service's output is kept in the system journal, which is no place for an access token. There
    // the start lines name the address and the file that holds the token; everywhere else they are what they were.
    process.stdout.write(writesToJournal(apiOptions.env ?? process.env)
      ? `${viewer.url ?? viewer.socket}\nThe token is not written to the journal. ${viewer.heldTokenPath ?? viewer.recordPath ? `It is in ${viewer.heldTokenPath ?? viewer.recordPath}` : 'It is kept nowhere: the viewers folder is not private to you.'}\n`
      : `${viewer.url ?? viewer.socket}\n${viewer.token}\n${viewer.appAvailable && viewer.url ? `open ${viewer.url}/#token=${viewer.token}\n` : ''}`);
    viewer.closeOnSignal = () => { process.off('SIGINT', stop); process.off('SIGTERM', stop); };
  }).finally(() => viewer.closeOnSignal());
  return 0;
}
