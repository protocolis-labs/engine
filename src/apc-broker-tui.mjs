import { connectCloudKey } from './apc-device-connect.mjs';
import { releaseBrokerValue } from './apc-broker-value-release.mjs';
import { brokerStateRoot, loadBinding, saveBinding, createBoundVault } from './apc-broker-binding.mjs';
import { copyToClipboard } from './apc-broker-clipboard.mjs';
export { loadBinding, saveBinding } from './apc-broker-binding.mjs';
import { IDLE_CHOICES, TRANSFER_MODE_CHOICES, REPLAY_CHOICES, SOBRIETY_CHOICES, PERSON_CHOICES, idleLimitLabel, settingsSectionRows, keepAwakeRow, keepAwakeExceptRow, keepAwakeSites, verificationSummary } from './apc-settings-model.mjs';
import { loadLogsSettings } from './apc-logs-settings.mjs';
import { loadHistorySettings } from './apc-history-settings.mjs';
import { loadSiteRouterSettings, setSiteRouterSettings } from './apc-site-router-settings.mjs';
import { loadAutoMapSettings, setAutoMapSettings } from './apc-auto-map-settings.mjs';
import { isHosted } from './apc-hosted.mjs';
export { idleLimitLabel } from './apc-settings-model.mjs';
import { createSessionsTabBackend, sessionDetails, sessionWords, sessionClock, sessionHost, sessionStatus, sessionIdle, sessionCloses, sessionSummary, siteContextLines, sessionDate, OLDER_OWNER_TIMERS } from './apc-sessions-tab.mjs';
import { readAgentChanges } from './apc-agent-settings.mjs';
import { parseDuration, durationWords } from './pure/session-life.mjs';
import { createFailuresPanel, FAILURES_REFRESH_MS } from './apc-failures-panel.mjs';
import { createRelayPanel } from './apc-relay-panel.mjs';
import { changeBrokerPin } from './apc-broker-pin-settings.mjs';
import { HISTORY_RESULTS, historyActionText, historyIsSessionBoundary, historyAgent, historyDate, historyDetailLines, filterHistory, historyResultText, historySession, historySite, historySiteDisplay, historyState, historyStateSentence, historyTime, loadHistory } from './apc-history-screen.mjs';
// APC Broker TUI — the one human-facing surface of the engine.
// Implementation of research/APC_BROKER_TUI_DESIGN.md v1.0 (Opus
// commission) in the three-pane arrangement of a desktop password
// manager: folders | entries (with a live search box) | details of the
// selected entry. Terminal-only, Ink + React via createElement (the
// engine is zero-build plain ESM). Visual-less engine untouched: a
// VIEWER over the same vault module the engine's blind ops use. The
// human sees values on explicit per-field reveal; the model side never
// does.
//
// Terminal model (design §7.3, §7.4, §7.7): the app owns the alternate
// screen and SGR mouse tracking. Raw stdin passes through a filter that
// strips mouse reports BEFORE Ink's key parser sees them — a click can
// never land as text in a blind field — and forwards everything else
// byte-for-byte, so multi-char bursts still arrive as one input event.
// The mouse is additive: every mouse action has a key.
import React, {
  useState, useEffect, useLayoutEffect, useMemo, useCallback, useRef, useContext, createContext,
} from 'react';
import { render, Box, Text, useInput, useApp, useStdout, measureElement } from 'ink';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { readFileSync, writeFileSync, mkdirSync, statSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { ApCBrokerVault, KEY_SECRET_FIELDS, generatePassword, generatePassphrase } from './apc-broker-vault.mjs';
import { brokerDisplaySite, brokerLockSite } from './apc-broker-site.mjs';
import { AGENT_HIDE_TYPES } from './apc-broker-personal-policy.mjs';
import { persistedSessions } from './apc-broker-sessions.mjs';
import { listBrokerIdentities, providerForEntry, identityIdForAccount, OAUTH_PROVIDER_DESCRIPTORS } from './apc-broker-identities.mjs';
import { readIdentityKernelStatus } from './apc-identity-kernel.mjs';
import { oauthVaultLogins } from './apc-identity-broker-bridge.mjs';
import { confirmTransfer, keychainPassphrase } from './apc-broker-confirm.mjs';
import { PERSONAL_ENTRY_SCHEMAS, PERSONAL_ENTRY_TYPES, personalFieldMeaning, personalEntryType, CARD_EXPIRY, cardDisplayModel,
  composeCardExpiry, cardExpiryWrites, fieldDisplayLabel, CARD_TIE_LINE } from './apc-broker-personal.mjs';
import { ADDRESS_PLACE_PARTS, NEW_ADDRESS_KEY, addressFieldTarget, addressPartWrites, addressSuggestionRows } from './pure/address-suggestions.mjs';
import { PROFILE_TYPE, PROFILE_FOLDER, PROFILE_SECTIONS, PROFILE_DOCUMENTS, PROFILE_FIELD_LABELS, MAX_PROFILE_DOCUMENT_BYTES,
  profileSectionRows, profileDisplayName, profileInitials, profileDocumentOf, profileMimeOf, profileOtherDocumentName, detailFolderPath } from './pure/profile-schema.mjs';
import { BROKER_OAUTH_PROVIDERS, createBrokerOAuthFlow } from './apc-broker-oauth-flow.mjs';
import { canonicalSiteOrigin, loadApcSettings, loadReplaySettings, setReplaySettings, setEngineSettings, setBrokerSettings, listSiteAccounts, rememberSiteAccount, setFastKey, fastKeySlots, setOpenRouterKey, proxyAuthConfigured, setProxyAuth, readCloudSettings, setCloudKey, moveAccountOrder, forgetAccountsInOrder, moveProviderRank, apcSettingsPath, apcAccountOrderPath, apcProviderRankPath } from './apc-settings.mjs';
import { accountOrderRegistryRows, accountOrderView, forgetRemovedEntry, vaultOrderIds } from './apc-account-order.mjs';

const PACKAGE_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const PROTOCOLIS_GLYPHS = [
  ['█▀█', '█▀▀'], ['█▀█', '█▀▄'], ['█▀█', '█▄█'], ['▀█▀', ' █ '], ['█▀█', '█▄█'],
  ['█▀▀', '█▄▄'], ['█▀█', '█▄█'], ['█  ', '█▄▄'], ['▀█▀', '▄█▄'], ['█▀▀', '▄▄█'],
];
export function protocolisLogo(width) {
  const rows = [0, 1].map(line => PROTOCOLIS_GLYPHS.map(glyph => glyph[line]).join(' '));
  return width >= Math.max(...rows.map(row => row.length)) ? rows : ['Protocolis'];
}
const h = React.createElement;
const B = (props, ...kids) => h(Box, props ?? {}, ...kids);
const T = (props, ...kids) => h(Text, props ?? {}, ...kids);

// ---------------------------------------------------------------------------
// Theme. Color marks roles (design §2.1). `sel`/`selIdle` paint the
// selection band (focused / unfocused pane), `well` the search field,
// `pop` the raised surface of sheets and menus.

const PALETTES = Object.freeze({
  tungsten: Object.freeze({
    mute: '#949CA8', faint: '#3B4250', focus: '#86B0FF', secret: '#C4A3FF',
    agent: '#6CCAD6', ok: '#6FD3A0', warn: '#F0C36A', danger: '#FF8B8B',
    sel: '#25324B', selIdle: '#1E242F', well: '#1A202A', pop: '#151A22',
  }),
  vellum: Object.freeze({
    mute: '#5B6370', faint: '#CDD2DA', focus: '#2F63D8', secret: '#7447D1',
    agent: '#0E7C88', ok: '#1D8753', warn: '#9A6200', danger: '#C23434',
    sel: '#D5E1F7', selIdle: '#E8ECF2', well: '#EDF0F4', pop: '#FBFCFD',
  }),
  mono: Object.freeze({}),
});
const THEMES = Object.freeze(['tungsten', 'vellum', 'mono']);
// Ink paints a Box background as spaces run through the color; a name
// chalk does not know comes back as plain spaces. That makes an opaque
// surface with no color codes, so mono sheets still cover what is under.
const OPAQUE = 'opaque';
function detectTheme(preferred) {
  const forced = { dark: 'tungsten', light: 'vellum', mono: 'mono', tungsten: 'tungsten', vellum: 'vellum' }[
    `${process.env.APC_BROKER_THEME ?? ''}`.toLowerCase()];
  if (forced) return forced;
  if (process.env.NO_COLOR) return 'mono';
  if (THEMES.includes(preferred)) return preferred;
  const fgbg = `${process.env.COLORFGBG ?? ''}`;
  if (fgbg) return Number.parseInt(fgbg.split(';').pop() ?? '', 10) >= 15 ? 'vellum' : 'tungsten';
  return 'tungsten';
}
function makeC(theme) {
  const palette = PALETTES[theme] ?? PALETTES.mono;
  const c = role => (palette[role] ? { color: palette[role] } : {});
  c.bg = role => palette[role];
  c.fill = role => palette[role] ?? OPAQUE;
  c.mono = theme === 'mono';
  return c;
}

const PULSE = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
const randomPulse = () => PULSE[Math.floor(Math.random() * PULSE.length)];
const MASK = '••••••••'; // always 8: a secret's length is itself a secret
const TYPE_GLYPH = Object.freeze({
  login: '◇', 'signup-pending': '◌', 'email-identity': '@', card: '▭',
  address: '⌂', 'bank-account': '▤',
  'oauth-profile': '◎', 'api-key': '⌗', 'totp-seed': '◷', profile: '○', email: '@', phone: '#', 'crypto-wallet': '◈',
  'private-key': '⌬', 'access-token': '⊸', 'client-secret': '⊛',
});
// Personal types sit after `card` so the existing relative order of the
// credential types (and the TYPES rows of the folder column) is unchanged.
const TYPE_ORDER = Object.freeze(['login', 'signup-pending', 'email-identity', 'api-key', 'oauth-profile',
  'card', 'address', 'bank-account', 'totp-seed', 'profile', 'email', 'phone', 'crypto-wallet',
  'private-key', 'access-token', 'client-secret']);
const TYPE_LABEL = Object.freeze({
  login: 'Logins', 'signup-pending': 'Pending signups', 'email-identity': 'Identities',
  card: 'Cards', address: 'Addresses', 'bank-account': 'Bank accounts',
  'oauth-profile': 'OAuth profiles', 'api-key': 'API keys', 'totp-seed': 'TOTP seeds', profile: 'Profiles',
  email: 'Emails', phone: 'Phone numbers', 'crypto-wallet': 'Crypto wallets',
  'private-key': 'Private keys', 'access-token': 'Access tokens', 'client-secret': 'Client secrets',
});
const TYPE_NAME = Object.freeze({
  login: 'login', 'signup-pending': 'pending signup', 'email-identity': 'identity',
  card: 'card', address: 'address', 'bank-account': 'bank account',
  'oauth-profile': 'OAuth profile', 'api-key': 'API key', 'totp-seed': 'TOTP seed', profile: 'profile',
  email: 'email', phone: 'phone number', 'crypto-wallet': 'crypto wallet',
  'private-key': 'private key', 'access-token': 'access token', 'client-secret': 'client secret',
});
// TABS15 (owner, 15 Nov): the Keys tab holds an API key and the other key-like secrets the engine already names
// (src/apc-sensitive-kinds.mjs): a private key, an access token, a client secret. Each is an API key's kind of entry:
// one protected secret field, made empty with the entry, as the app's Keys tab makes an API key.
export const KEY_TYPES = Object.freeze(['api-key', 'private-key', 'access-token', 'client-secret']);
// The vault's table (it stores each of these protected whatever an editor asks).
export const KEY_SECRET_FIELD = KEY_SECRET_FIELDS;
const glyphOf = entry => TYPE_GLYPH[entry.type] ?? '◇';

// ---------------------------------------------------------------------------
// Sections (top navigation) and Broker categories (left-column tabs).
// A category is a partition of the vault's entry types: every entry lands
// in exactly one, so nothing can disappear by switching tabs.

// OAuth accounts have ONE home, Broker › OAuth, whose detail pane also
// carries the per-site defaults. `accounts` survives only as a legacy name
// that opens that home (`apc accounts`, initialSection: 'accounts').
export const SECTIONS = Object.freeze([
  { id: 'broker', label: 'Broker', key: '⌥1' },
  { id: 'relay', label: 'Relay', key: '⌥2' },
  { id: 'sessions', label: 'Sessions', key: '⌥3' },
  { id: 'engine', label: 'Engine', key: '⌥4' },
  { id: 'history', label: 'History', key: '⌥5' },
]);
const SECTION_IDS = Object.freeze(SECTIONS.map(section => section.id));
const LEGACY_ACCOUNTS = 'accounts';
// Owner, 26 Oct 2026: Broker · Relay · Sessions · Engine, the same order as the Protocolis app (Relay, the vault's
// approval inbox, beside Broker; Engine, configuration, last).
const SECTION_KEYS = Object.freeze({ 1: 'broker', 2: 'relay', 3: 'sessions', 4: 'engine', 5: 'history' });

// TABS15 (owner, 15 Nov): the app's tabs, by its names and in its order (Passwords · Accounts · Wallet · Keys). The ids
// stay as they were, so saved preferences, commands and `apc accounts` keep working.
export const CATEGORIES = Object.freeze([
  { id: 'passwords', label: 'Passwords', mid: 'Pass', short: 'Pass' },
  { id: 'oauth', label: 'Accounts', short: 'Acct' },
  { id: 'personal', label: 'Wallet', short: 'Wallet' },
  { id: 'keys', label: 'Keys', short: 'Keys' },
]);
const CATEGORY_IDS = Object.freeze(CATEGORIES.map(category => category.id));
const CATEGORY_LABEL = Object.freeze(Object.fromEntries(CATEGORIES.map(category => [category.id, category.label])));
// The creation type each tab starts from, and the personal types the
// Personal tab owns (the vault forces every custom field of these
// protected, whatever the generic UI asks for).
// PROFILES35: a profile is made from the Profiles tab, never offered as a personal record kind; so are an email, a phone
// number and an address (the owner's Profiles page, 12 Nov: one item per detail, under Profiles). Round 11 (the owner,
// 12 Nov ~6 AM): addresses move to Profiles in the terminal too, matching the app.
const PROFILE_ITEM_TYPES = Object.freeze(['email', 'phone', 'address']);
const PERSONAL_TYPES = Object.freeze([...PERSONAL_ENTRY_TYPES].filter(type => type !== PROFILE_TYPE && !PROFILE_ITEM_TYPES.includes(type)));
/** Which Broker tab an entry belongs to. Total over every type. */
export function categoryOf(entry) {
  if (entry?.type === 'oauth-profile') return 'oauth';
  if (KEY_TYPES.includes(entry?.type)) return 'keys';
  if (entry?.type === PROFILE_TYPE || PROFILE_ITEM_TYPES.includes(entry?.type)) return 'profiles';
  if (PERSONAL_ENTRY_TYPES.has(entry?.type)) return 'personal';
  return 'passwords';
}
// Fields the detail pane lays out itself (Title and URL never appear in
// descriptors; the type rides the plain `APC Type` field).
const HIDDEN_FIELDS = new Set(['Title', 'URL', 'APC Type', 'APC Site Lock']);
const STANDARD_FIELDS = new Set(['UserName', 'Password', 'Notes']);
// The app's link from a card to its bank account (apps/protocolis-ui .../wallet-account-fields.ts LINKED_ACCOUNT_FIELD).
const CARD_BANK_FIELD = 'linked account';
const AGENT_TAG = 'agent-managed';
const isAgentEntry = entry => (entry.tags ?? []).includes(AGENT_TAG);
const isExpired = entry => Boolean(entry.expiresAt) && Date.parse(entry.expiresAt) <= Date.now();
const hasTotp = entry => (entry.fields ?? []).some(f => /totp|otp|mfa|2fa|authenticator/iu.test(f.label));
// TABS15: states of a login, shown on its row and chosen in Sort & show, never a type heading. A pending signup is an
// account the agent began making whose site has not confirmed it yet; a passkey is the broker's own (`APC Passkey`,
// src/apc-passkey-broker.mjs) or one KeePassXC saved on the entry (its KPEX_PASSKEY_ fields).
// ADDRESSSAVE: an address, email or phone the broker saved from a submitted form under broker.addressSave "ask" is pending
// too, until the person accepts it (the vault's descriptor says pending: true); it takes the same mark and filter.
const isPending = entry => entry?.type === 'signup-pending' || entry?.pending === true;
const hasPasskey = entry => (entry?.fields ?? []).some(f => f.label === 'APC Passkey' || /^KPEX_PASSKEY_/u.test(f.label ?? ''));
export const SHOWS = Object.freeze([
  { id: 'all', label: 'Every entry', command: 'show every entry' },
  { id: 'pending', label: 'Pending signups', short: 'pending', command: 'show only pending signups' },
  { id: 'passkey', label: 'With a passkey', short: 'passkey', command: 'show only entries with a passkey' },
  { id: 'totp', label: 'With two-factor', short: 'two-factor', command: 'show only entries with two-factor' },
]);
export function showsEntry(entry, showId) {
  if (showId === 'pending') return isPending(entry);
  if (showId === 'passkey') return hasPasskey(entry);
  if (showId === 'totp') return hasTotp(entry);
  return true;
}
/** The state marks on a row's right, in order: agent, pending, passkey, two-factor. */
// Only offer a manual mapping for custom labels the card schema does not recognize.
export const CARD_UNCONFIRMED_NOTE = 'Custom field: assign card part (C)';
export function cardFieldUnconfirmed(entry, label) {
  if (typeof label !== 'string' || label === '' || personalEntryType(entry?.type) !== 'card') return false;
  return !/^apc /iu.test(label.trim()) && personalFieldMeaning('card', label, entry.confirmedFields) === null;
}

export function entryFlags(entry) {
  return [isAgentEntry(entry) ? { glyph: '⇄', tone: 'agent' } : null, isPending(entry) ? { glyph: '⧖', tone: 'warn' } : null,
    hasPasskey(entry) ? { glyph: '⚿', tone: 'agent' } : null, hasTotp(entry) ? { glyph: '◷', tone: 'agent' } : null,
    entry?.type === 'address' && entry.tags?.includes('from-card') ? { glyph: '↳', tone: 'mute' } : null].filter(Boolean);
}

// ---------------------------------------------------------------------------
// Small pure helpers.

const clamp = (value, low, high) => Math.max(low, Math.min(high, value));
const keepVisible = (offset, cursor, visible) => {
  if (cursor < offset) return cursor;
  if (cursor >= offset + visible) return cursor - visible + 1;
  return offset;
};
const collator = new Intl.Collator('en', { sensitivity: 'base', numeric: true });
// Terminal cell width of one code point: wide East Asian and emoji take
// two cells, combining marks and joiners none. Vault titles come from
// other tools (KeeVault, KeePass) and may carry either.
const WIDE = /[\u1100-\u115F\u2E80-\u303E\u3041-\u33FF\u3400-\u4DBF\u4E00-\u9FFF\uA000-\uA4CF\uAC00-\uD7A3\uF900-\uFAFF\uFE30-\uFE4F\uFF00-\uFF60\uFFE0-\uFFE6\u{1F300}-\u{1F64F}\u{1F900}-\u{1F9FF}\u{1F680}-\u{1F6FF}\u{1FA70}-\u{1FAFF}\u{20000}-\u{3FFFD}]/u;
function cellWidth(ch) {
  if (/[\p{M}\u200B-\u200F\uFE00-\uFE0F]/u.test(ch)) return 0;
  return WIDE.test(ch) ? 2 : 1;
}
export function textWidth(value) {
  let width = 0;
  for (const ch of String(value ?? '')) width += cellWidth(ch);
  return width;
}
// Fit a string into exactly `width` cells: truncates with an ellipsis,
// pads with spaces. Row geometry and hit boxes depend on it.
export function fit(value, width) {
  if (width <= 0) return '';
  const text = String(value ?? '').replace(/[\x00-\x1f\x7f]/gu, ' ');
  const total = textWidth(text);
  if (total <= width) return text + ' '.repeat(width - total);
  let out = '';
  let used = 0;
  for (const ch of text) {
    const w = cellWidth(ch);
    if (used + w > width - 1) break;
    out += ch;
    used += w;
  }
  return `${out}…${' '.repeat(Math.max(0, width - 1 - used))}`;
}
// Break prose onto as many lines as `width` cells allow, on word
// boundaries. Explanatory copy in the settings sections is longer than a
// 60-column pane, and a sentence cut mid-word reads as a rendering fault.
export function wrapWords(value, width) {
  const text = String(value ?? '').replace(/[\x00-\x1f\x7f]/gu, ' ').trim();
  if (width <= 0) return [''];
  if (text === '') return [''];
  const out = [];
  let line = '';
  for (const word of text.split(/\s+/u)) {
    const candidate = line === '' ? word : `${line} ${word}`;
    if (textWidth(candidate) <= width) { line = candidate; continue; }
    if (line !== '') out.push(line);
    // A single word wider than the pane truncates rather than overflowing.
    line = textWidth(word) <= width ? word : fit(word, width).trimEnd();
  }
  if (line !== '') out.push(line);
  return out.length === 0 ? [''] : out;
}
function fitStart(value, width) {
  if (width <= 0) return '';
  const chars = [...String(value ?? '').replace(/[\x00-\x1f\x7f]/gu, ' ')];
  const total = textWidth(chars.join(''));
  if (total <= width) return ' '.repeat(width - total) + chars.join('');
  let out = '';
  let used = 0;
  for (let index = chars.length - 1; index >= 0; index -= 1) {
    const w = cellWidth(chars[index]);
    if (used + w > width - 1) break;
    out = chars[index] + out;
    used += w;
  }
  return `…${' '.repeat(Math.max(0, width - 1 - used))}${out}`;
}
function padStart(value, width) {
  const text = String(value ?? '');
  return text.length >= width ? text.slice(0, width) : ' '.repeat(width - text.length) + text;
}
function chunks(text, width, maxLines) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const chars = [...line];
    if (chars.length === 0) out.push('');
    for (let at = 0; at < chars.length; at += Math.max(1, width)) out.push(chars.slice(at, at + width).join(''));
  }
  if (out.length > maxLines) return { lines: out.slice(0, maxLines), more: out.length - maxLines };
  return { lines: out, more: 0 };
}
// CARDREAD: text read in the clear wraps at spaces, keeping its own line breaks; only a word wider than the row is cut.
function wordChunks(text, width, maxLines) {
  const out = [];
  const room = Math.max(1, width);
  for (const line of String(text).split('\n')) {
    let current = '';
    for (const word of line.split(/(?<= )/u)) {
      if (textWidth(current + word.trimEnd()) <= room) { current += word; continue; }
      if (current.trim()) out.push(current.trimEnd());
      current = '';
      let rest = [...word];
      while (textWidth(rest.join('').trimEnd()) > room) { out.push(rest.slice(0, room).join('')); rest = rest.slice(room); }
      current = rest.join('');
    }
    out.push(current.trimEnd());
  }
  if (out.length > maxLines) return { lines: out.slice(0, maxLines), more: out.length - maxLines };
  return { lines: out, more: 0 };
}
function timeOf(iso) {
  const time = Date.parse(iso ?? '');
  return Number.isFinite(time) ? time : null;
}
export function ageOf(iso, now = Date.now()) {
  const time = timeOf(iso);
  if (time === null) return '';
  const minutes = Math.max(0, Math.floor((now - time) / 60_000));
  if (minutes < 60) return 'now';
  if (minutes < 1_440) return `${Math.floor(minutes / 60)}h`;
  const days = Math.floor(minutes / 1_440);
  if (days < 30) return `${days}d`;
  if (days < 365) return `${Math.floor(days / 30)}mo`;
  return `${Math.floor(days / 365)}y`;
}
function longAgeOf(iso, now = Date.now()) {
  const time = timeOf(iso);
  if (time === null) return '';
  const minutes = Math.max(0, Math.floor((now - time) / 60_000));
  const plural = (n, unit) => `${n} ${unit}${n === 1 ? '' : 's'} ago`;
  if (minutes < 2) return 'just now';
  if (minutes < 60) return plural(minutes, 'minute');
  if (minutes < 1_440) return plural(Math.floor(minutes / 60), 'hour');
  const days = Math.floor(minutes / 1_440);
  if (days === 1) return 'yesterday';
  if (days < 30) return plural(days, 'day');
  if (days < 365) return plural(Math.floor(days / 30), 'month');
  return plural(Math.floor(days / 365), 'year');
}
const DATE_FORMAT = new Intl.DateTimeFormat('en-US', {
  month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit',
});
function dateLine(iso) {
  const time = timeOf(iso);
  return time === null ? '—' : `${DATE_FORMAT.format(time)} · ${longAgeOf(iso)}`;
}
function parseUrl(origin) {
  if (!origin) return null;
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//iu.test(origin) ? origin : `https://${origin}`);
  } catch { return null; }
}
export function hostOf(origin) {
  const url = parseUrl(brokerDisplaySite(origin));
  return url ? url.host.replace(/^www\./u, '') : '';
}
function siteOf(origin) {
  return brokerDisplaySite(origin) ?? '';
}
// The vault masks usernames before the TUI ever sees them (first char +
// domain); an empty KeePass UserName masks to a bare `***`.
const userOf = entry => (entry.usernameMasked && entry.usernameMasked !== '***' ? entry.usernameMasked : '');
const documentsNote = entry => { const n = entry.documents?.length ?? 0; return `${n} document${n === 1 ? '' : 's'}`; };
// PROFILES35: an email or phone item reads as its kind and folder (its value stays protected, as every personal value).
const itemNote = entry => [TYPE_NAME[entry.type], String(entry.folder ?? '').split('/').slice(2).join('/')].filter(Boolean).join(' · ');
export const subtitleOf = entry => (entry.type === PROFILE_TYPE ? documentsNote(entry) : PROFILE_ITEM_TYPES.includes(entry.type) ? itemNote(entry) : userOf(entry)) || hostOf(entry.origin) || TYPE_NAME[entry.type] || '';
const docKind = type => ({ 'image/png': 'PNG', 'image/jpeg': 'JPEG', 'image/webp': 'WebP', 'image/heic': 'HEIC', 'application/pdf': 'PDF' })[type] ?? 'file';
const docSize = bytes => (bytes >= 1048576 ? `${(bytes / 1048576).toFixed(1)} MB` : bytes >= 1024 ? `${Math.round(bytes / 1024)} KB` : `${bytes} B`);
// What a file is, from its first bytes (a name proves nothing). null = not a type a profile document can be.
export function sniffDocumentType(bytes) {
  const b = bytes;
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'image/png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b.length >= 12 && b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  if (b.length >= 5 && b.toString('latin1', 0, 5) === '%PDF-') return 'application/pdf';
  if (b.length >= 12 && b.toString('latin1', 4, 8) === 'ftyp' && /^(heic|heix|mif1|msf1)$/u.test(b.toString('latin1', 8, 12))) return 'image/heic';
  return null;
}
const typedPath = raw => {
  const clean = String(raw ?? '').trim().replace(/^(['"])(.*)\1$/u, '$2').replace(/\\ /gu, ' ');
  return path.resolve(clean.startsWith('~') ? path.join(homedir(), clean.slice(1)) : clean);
};
const folderTrail = folder => (folder ? folder.split('/').join(' › ') : 'Unfiled');

// ---------------------------------------------------------------------------
// Search: live, ranked, scoped. Indexed: title, website, masked username,
// tags, folder path, and field LABELS. Never indexed: notes or any value.

export const SEARCH_FIELDS = Object.freeze([
  { id: 'title', label: 'Title' },
  { id: 'website', label: 'Website' },
  { id: 'user', label: 'Username (masked)' },
  { id: 'tags', label: 'Tags' },
  { id: 'folder', label: 'Folder path' },
  { id: 'labels', label: 'Field names' },
]);
export const DEFAULT_SEARCH = Object.freeze({
  fuzzy: false,
  caseSensitive: false,
  allFolders: true,
  fields: Object.freeze(Object.fromEntries(SEARCH_FIELDS.map(field => [field.id, true]))),
});
const TYPE_ALIASES = Object.freeze({
  login: 'login', logins: 'login', password: 'login', pending: 'signup-pending', signup: 'signup-pending',
  identity: 'email-identity', email: 'email-identity', card: 'card', cards: 'card',
  address: 'address', addresses: 'address', bank: 'bank-account', 'bank-account': 'bank-account',
  oauth: 'oauth-profile', key: 'api-key', api: 'api-key', apikey: 'api-key', 'api-key': 'api-key',
  totp: 'totp-seed', otp: 'totp-seed',
  'private-key': 'private-key', privatekey: 'private-key', ssh: 'private-key', 'access-token': 'access-token', token: 'access-token',
  'client-secret': 'client-secret', secret: 'client-secret',
});

export function parseQuery(raw) {
  const terms = [];
  const filters = [];
  for (const token of String(raw ?? '').trim().split(/\s+/u).filter(Boolean)) {
    const match = /^(type|in|tag|is):(.+)$/iu.exec(token);
    if (match) filters.push({ kind: match[1].toLowerCase(), value: match[2].toLowerCase() });
    else terms.push(token);
  }
  return { terms, filters };
}

function passesFilter(entry, { kind, value }) {
  if (kind === 'type') {
    const wanted = TYPE_ALIASES[value];
    return wanted ? entry.type === wanted : String(entry.type ?? 'none').includes(value);
  }
  if (kind === 'in') return (value === 'root' && entry.folder === '') || entry.folder.toLowerCase().includes(value);
  if (kind === 'tag') return (entry.tags ?? []).some(tag => tag.toLowerCase().startsWith(value));
  if (kind === 'is') {
    if (value === 'agent') return isAgentEntry(entry);
    if (value === 'pending') return isPending(entry);
    if (value === 'passkey') return hasPasskey(entry);
    if (value === 'mfa' || value === 'totp') return hasTotp(entry);
    return false;
  }
  return true;
}

// First occurrence, preferring one that starts a word.
function wordIndex(haystack, needle) {
  let first = -1;
  for (let from = 0; ;) {
    const index = haystack.indexOf(needle, from);
    if (index === -1) return { index: first, word: false };
    if (first === -1) first = index;
    if (index === 0 || /[^\p{L}\p{N}]/u.test(haystack[index - 1])) return { index, word: true };
    from = index + 1;
  }
}
function subsequence(haystack, needle) {
  const at = [];
  let next = 0;
  for (let index = 0; index < haystack.length && next < needle.length; index += 1) {
    if (haystack[index] === needle[next]) { at.push(index); next += 1; }
  }
  return next === needle.length ? at : null;
}
const span = (start, length) => Array.from({ length }, (_, offset) => start + offset);

/** Rank entries against a query. Returns [{entry, score, titleHits, subHits}]. */
export function searchEntries(entries, raw, options = DEFAULT_SEARCH) {
  const { terms, filters } = parseQuery(raw);
  const fold = options.caseSensitive ? value => value : value => value.toLowerCase();
  const on = { ...DEFAULT_SEARCH.fields, ...(options.fields ?? {}) };
  const results = [];
  for (const entry of entries) {
    if (!filters.every(filter => passesFilter(entry, filter))) continue;
    const title = fold(entry.title ?? '');
    const sub = fold(subtitleOf(entry));
    const website = fold(siteOf(entry.origin));
    const user = fold(userOf(entry));
    const tags = (entry.tags ?? []).map(fold);
    const folder = fold(entry.folder ?? '');
    const labels = (entry.fields ?? []).filter(f => !HIDDEN_FIELDS.has(f.label)).map(f => fold(f.label)).join(' ');
    let score = 0;
    const titleHits = new Set();
    const subHits = new Set();
    let matched = true;
    for (const rawTerm of terms) {
      const term = fold(rawTerm);
      let best = 0;
      let bestTitle = [];
      let bestSub = [];
      const consider = (points, inTitle = [], inSub = []) => {
        if (points > best) { best = points; bestTitle = inTitle; bestSub = inSub; }
      };
      const inSubtitle = () => {
        const index = sub.indexOf(term);
        return index === -1 ? [] : span(index, term.length);
      };
      if (on.title) {
        const { index, word } = wordIndex(title, term);
        if (index !== -1) consider(index === 0 ? 100 : word ? 80 : 60, span(index, term.length));
      }
      if (on.website && website) {
        const index = website.indexOf(term);
        if (index !== -1) consider(index === 0 ? 55 : 45, [], inSubtitle());
      }
      if (on.user && user && user.includes(term)) consider(35, [], inSubtitle());
      if (on.tags) {
        for (const tag of tags) {
          if (tag === term) consider(50);
          else if (tag.startsWith(term)) consider(40);
          else if (tag.includes(term)) consider(30);
        }
      }
      if (on.folder && folder.includes(term)) consider(25);
      if (on.labels && labels.includes(term)) consider(20);
      if (best === 0 && options.fuzzy) {
        const inTitle = on.title ? subsequence(title, term) : null;
        if (inTitle) {
          const gaps = inTitle.at(-1) - inTitle[0] - (inTitle.length - 1);
          consider(Math.max(2, 15 - gaps), inTitle);
        } else if (on.website && website && subsequence(website, term)) {
          consider(1, [], subsequence(sub, term) ?? []);
        }
      }
      if (best === 0) { matched = false; break; }
      score += best;
      for (const index of bestTitle) titleHits.add(index);
      for (const index of bestSub) subHits.add(index);
    }
    if (matched) results.push({ entry, score, titleHits, subHits });
  }
  if (terms.length > 0) {
    results.sort((a, b) => b.score - a.score
      || a.entry.title.length - b.entry.title.length
      || collator.compare(a.entry.title, b.entry.title));
  }
  return results;
}

export const SORTS = Object.freeze([
  { id: 'title', label: 'Title A → Z', short: 'A→Z' },
  { id: 'title-desc', label: 'Title Z → A', short: 'Z→A' },
  { id: 'website', label: 'Website', short: 'site' },
  { id: 'user', label: 'Username', short: 'user' },
  { id: 'updated', label: 'Recently updated', short: 'updated' },
  { id: 'created', label: 'Recently created', short: 'created' },
  { id: 'type', label: 'Type', short: 'type' },
]);
export function sortEntries(list, sortId) {
  const byTitle = (a, b) => collator.compare(a.title, b.title);
  const newest = key => (a, b) => ((timeOf(b[key] ?? b.createdAt) ?? 0) - (timeOf(a[key] ?? a.createdAt) ?? 0)) || byTitle(a, b);
  const blankLast = (a, b, pick) => (pick(a) === '') - (pick(b) === '') || collator.compare(pick(a), pick(b)) || byTitle(a, b);
  const typeRank = entry => {
    const rank = TYPE_ORDER.indexOf(entry.type);
    return rank === -1 ? TYPE_ORDER.length : rank;
  };
  const compare = {
    title: byTitle,
    'title-desc': (a, b) => byTitle(b, a),
    website: (a, b) => blankLast(a, b, entry => hostOf(entry.origin)),
    user: (a, b) => blankLast(a, b, userOf),
    updated: newest('modifiedAt'),
    created: newest('createdAt'),
    type: (a, b) => typeRank(a) - typeRank(b) || byTitle(a, b),
  }[sortId] ?? byTitle;
  return [...list].sort(compare);
}

// ---------------------------------------------------------------------------
// Folder column model: All items, the typed conventions present, the
// KDBX group tree (root hidden, root entries as "Unfiled"), then tags.

// `profiles` (a count) adds the pinned Profiles row above the Recycle Bin; omitted, the tree is the tab's alone.
// TABS15: `types: false` leaves out the TYPES rows (the Passwords tab: logins only; a pending signup is a state shown on
// its row and in Sort & show, not a heading).
export function buildTree(listing, expanded, profiles, { types = true } = {}) {
  const entries = listing?.entries ?? [];
  const folders = listing?.folders ?? [];
  const counts = new Map();
  const tagCounts = new Map();
  const typeCounts = new Map();
  let unfiled = 0;
  for (const entry of entries) {
    const parts = (entry.folder ?? '').split('/').filter(Boolean);
    if (parts.length === 0) unfiled += 1;
    for (let depth = 1; depth <= parts.length; depth += 1) {
      const key = parts.slice(0, depth).join('/');
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    for (const tag of entry.tags ?? []) tagCounts.set(tag, (tagCounts.get(tag) ?? 0) + 1);
    if (entry.type) typeCounts.set(entry.type, (typeCounts.get(entry.type) ?? 0) + 1);
  }
  const rows = [{ key: 'all', kind: 'all', label: 'All items', count: entries.length }];
  if (types && typeCounts.size > 0) {
    rows.push({ key: '-gap-types', kind: 'gap' }, { key: '-types', kind: 'label', label: 'TYPES' });
    for (const type of TYPE_ORDER) {
      if (typeCounts.has(type)) rows.push({ key: `y:${type}`, kind: 'type', type, label: TYPE_LABEL[type], count: typeCounts.get(type) });
    }
  }
  rows.push({ key: '-gap-folders', kind: 'gap' }, { key: '-folders', kind: 'label', label: 'FOLDERS' });
  const parents = new Set(folders.filter(f => f.includes('/')).map(f => f.slice(0, f.lastIndexOf('/'))));
  for (const folder of folders) {
    const segments = folder.split('/');
    let visible = true;
    for (let depth = 1; depth < segments.length && visible; depth += 1) {
      if (!expanded.has(segments.slice(0, depth).join('/'))) visible = false;
    }
    if (!visible) continue;
    rows.push({
      key: `f:${folder}`, kind: 'folder', path: folder, depth: segments.length, label: segments.at(-1),
      hasKids: parents.has(folder), expanded: expanded.has(folder), count: counts.get(folder) ?? 0,
    });
  }
  if (unfiled > 0) rows.push({ key: 'unfiled', kind: 'unfiled', label: 'Unfiled', count: unfiled });
  if (folders.length === 0 && unfiled === 0) rows.push({ key: '-nofolders', kind: 'note', label: 'no folders yet' });
  if (tagCounts.size > 0) {
    rows.push({ key: '-gap-tags', kind: 'gap' }, { key: '-tags', kind: 'label', label: 'TAGS' });
    for (const tag of [...tagCounts.keys()].sort(collator.compare)) {
      rows.push({ key: `t:${tag}`, kind: 'tag', tag, label: tag, count: tagCounts.get(tag) });
    }
  }
  if (profiles !== undefined) rows.push({ key: 'profiles', kind: 'profiles', label: 'Profiles', count: profiles });
  if (listing?.hasBin) {
    rows.push({ key: '-gap-bin', kind: 'gap' }, { key: 'bin', kind: 'bin', label: 'Recycle Bin', count: (listing.bin ?? []).length });
  }
  return rows;
}
// The folders a Broker tab draws. A folder belongs to a tab when an entry
// of that tab lives in it or below it, so its ancestors come along only
// because they lead there. A folder with no entry of ANY tab under it is a
// password-manager folder (that is where custom folders are made), unless
// it was just created on another tab this session (`made`: tab → paths).
export function categoryFolders(listing, category, made = {}) {
  const keep = made[category] ?? [];
  const madeElsewhere = new Set(Object.entries(made).filter(([tab]) => tab !== category).flatMap(([, paths]) => paths));
  const folders = listing?.folders ?? [];
  const lead = new Set();
  const occupied = new Set();
  const trail = (set, folder) => {
    const parts = String(folder ?? '').split('/').filter(Boolean);
    for (let depth = 1; depth <= parts.length; depth += 1) set.add(parts.slice(0, depth).join('/'));
  };
  for (const entry of listing?.entries ?? []) {
    trail(occupied, entry.folder);
    if (categoryOf(entry) === category) trail(lead, entry.folder);
  }
  if (category === 'passwords') {
    for (const folder of folders) if (!occupied.has(folder) && !madeElsewhere.has(folder)) trail(lead, folder);
  }
  for (const folder of keep) if (folders.includes(folder)) trail(lead, folder);
  return folders.filter(folder => lead.has(folder));
}
const SELECTABLE = new Set(['all', 'type', 'folder', 'unfiled', 'tag', 'bin', 'profiles']);
function inScope(entry, key) {
  if (key === 'all') return true;
  if (key === 'unfiled') return entry.folder === '';
  if (key.startsWith('f:')) {
    const folder = key.slice(2);
    return entry.folder === folder || entry.folder.startsWith(`${folder}/`);
  }
  if (key.startsWith('t:')) return (entry.tags ?? []).includes(key.slice(2));
  if (key.startsWith('y:')) return entry.type === key.slice(2);
  return true;
}
function scopeName(key) {
  if (key === 'all') return 'All items';
  if (key === 'bin') return 'Recycle Bin';
  if (key === 'profiles') return 'Profiles';
  if (key === 'unfiled') return 'Unfiled';
  if (key.startsWith('f:')) return key.slice(2).split('/').pop();
  if (key.startsWith('t:')) return `#${key.slice(2)}`;
  if (key.startsWith('y:')) return TYPE_LABEL[key.slice(2)] ?? key.slice(2);
  return key;
}
const folderOfScope = key => (key.startsWith('f:') ? key.slice(2) : '');

// ---------------------------------------------------------------------------
// Clipboard. Copies clear themselves: a detached helper empties the
// clipboard after the delay IF it still holds what we put there. It
// outlives lock and quit, and learns only a salted digest, via stdin.

const CLIPBOARD_SECONDS = (() => {
  const value = Number.parseInt(process.env.APC_BROKER_CLIPBOARD_SECONDS ?? '', 10);
  return Number.isFinite(value) && value >= 0 ? value : 30;
})();
// Item 1: how often the unlocked app checks the vault file's stamp (a stat; the vault is decrypted only when it moved).
const VAULT_STAMP_MS = 1_000;
// A mutate change that decided to save nothing.
const UNCHANGED = Symbol('unchanged');
// The digest of a field's value (never the value): how an edit tells that its field moved underneath it.
const fieldDigestOf = text => createHash('sha256').update(String(text)).digest('hex');
// The same for an expiry's parts ([label, text] pairs), read together.
const expiryDigestOf = parts => fieldDigestOf(JSON.stringify(parts));
// (merge read C): a site-locked card's clear row, whose read the lock refuses: it says so, and shows no value.
const CARD_LOCKED_LINE = 'locked to its saved site';
const REVEAL_SECONDS = (() => {
  const value = Number.parseInt(process.env.APC_BROKER_REVEAL_SECONDS ?? '', 10);
  return Number.isFinite(value) && value > 0 ? value : 30;
})();
// Idle auto-lock, like a desktop vault: 0 disables.
const IDLE_LOCK_MS = (() => {
  const value = Number.parseFloat(process.env.APC_BROKER_IDLE_LOCK_MINUTES ?? '');
  return (Number.isFinite(value) && value >= 0 ? value : 10) * 60_000;
})();
const UTF8_ENV = () => ({ ...process.env, LANG: 'en_US.UTF-8' });
function yankText(value) {
  if (process.platform !== 'darwin') return false;
  try {
    return spawnSync('pbcopy', [], { input: value, env: UTF8_ENV() }).status === 0;
  } catch { return false; }
}
function scheduleClipboardClear(value, seconds) {
  if (process.platform !== 'darwin' || seconds <= 0) return;
  try {
    const salt = randomBytes(16).toString('hex');
    const want = createHash('sha256').update(salt + value).digest('hex');
    const child = spawn('/bin/sh', ['-c',
      'IFS= read -r salt; IFS= read -r want; sleep "$0"; '
      + 'have=$( { printf %s "$salt"; pbpaste; } | shasum -a 256 | cut -d" " -f1 ); '
      + '[ "$have" = "$want" ] && printf "" | pbcopy', String(seconds)],
    { detached: true, stdio: ['pipe', 'ignore', 'ignore'], env: UTF8_ENV() });
    child.stdin.on('error', () => {});
    child.stdin.end(`${salt}\n${want}\n`);
    child.unref();
  } catch { /* clearing is best-effort */ }
}

// ---------------------------------------------------------------------------
// State files: binding (paths only), recents, UI preferences.

const stateRoot = brokerStateRoot;
// External vaults (outside the engine's own state root) open READ-ONLY:
// another system owns the file and a whole-file rewrite would clobber it.
function isExternalVault(vaultFilePath) {
  return !vaultFilePath.startsWith(`${stateRoot()}/`);
}
function pushRecent(vaultPath) {
  try {
    const file = path.join(stateRoot(), 'recents.json');
    let vaults = [];
    try { vaults = JSON.parse(readFileSync(file, 'utf8')).vaults ?? []; } catch {}
    vaults = [vaultPath, ...vaults.filter(v => v !== vaultPath)].slice(0, 8);
    mkdirSync(stateRoot(), { recursive: true });
    writeFileSync(file, `${JSON.stringify({ vaults }, null, 2)}\n`, { mode: 0o600 });
  } catch { /* recents are a convenience */ }
}
// Display preferences only (theme, sort, search options) — never vault
// content: folder names stay inside the KDBX.
function prefsPath() { return path.join(stateRoot(), 'tui-prefs.json'); }
function loadPrefs() {
  try {
    const prefs = JSON.parse(readFileSync(prefsPath(), 'utf8'));
    return prefs && typeof prefs === 'object' ? prefs : {};
  } catch { return {}; }
}
function savePrefs(prefs) {
  try {
    mkdirSync(stateRoot(), { recursive: true });
    writeFileSync(prefsPath(), `${JSON.stringify(prefs, null, 2)}\n`, { mode: 0o600 });
  } catch { /* preferences are a convenience */ }
}
function normalizeSearch(value) {
  const fields = { ...DEFAULT_SEARCH.fields };
  for (const field of SEARCH_FIELDS) {
    if (typeof value?.fields?.[field.id] === 'boolean') fields[field.id] = value.fields[field.id];
  }
  return {
    fuzzy: value?.fuzzy === true,
    caseSensitive: value?.caseSensitive === true,
    allFolders: value?.allFolders !== false,
    fields,
  };
}
function fuzzy(needle, haystack) {
  const n = needle.toLowerCase(); const hay = haystack.toLowerCase();
  let i = 0;
  for (const ch of hay) { if (i < n.length && ch === n[i]) i += 1; }
  return i === n.length;
}
// Filter + rank: word-start hits, then substrings, then fuzzy letters.
function rankFilter(list, query, labelOf) {
  if (!query) return list;
  const needle = query.toLowerCase();
  const scored = [];
  list.forEach((item, order) => {
    const label = labelOf(item).toLowerCase();
    const { index, word } = wordIndex(label, needle);
    const score = index === 0 ? 4 : word ? 3 : index > 0 ? 2 : fuzzy(needle, label) ? 1 : 0;
    if (score > 0) scored.push({ item, score, order });
  });
  return scored.sort((a, b) => b.score - a.score || a.order - b.order).map(entry => entry.item);
}

// ---------------------------------------------------------------------------
// Terminal session: alternate screen, mouse tracking, filtered stdin.

const TERM_ENTER = '\x1b[?1049h\x1b[H\x1b[2J\x1b[?25l';
const TERM_LEAVE = '\x1b[?25h\x1b[?1049l';
const MOUSE_ON = '\x1b[?1000h\x1b[?1006h';
const MOUSE_OFF = '\x1b[?1006l\x1b[?1000l';
const SGR_MOUSE = /^\x1b\[<(\d+);(\d+);(\d+)([Mm])/;
const X10_MOUSE = /^\x1b\[M([\s\S])([\s\S])([\s\S])/;
// A chunk may end mid-report; hold these tails until the rest arrives.
const MOUSE_PREFIX = /^\x1b(?:\[(?:<[\d;]*|M[\s\S]{0,2})?)?$/;

function mouseEvent(code, column, row, release) {
  const horizontal = (code & 64) !== 0 && (code & 2) !== 0;
  return {
    x: column - 1,
    y: row - 1,
    button: code & 3,
    wheel: (code & 64) !== 0 && !horizontal ? ((code & 1) ? 1 : -1) : 0,
    horizontal,
    motion: (code & 32) !== 0,
    release,
    shift: (code & 4) !== 0,
    meta: (code & 8) !== 0,
    ctrl: (code & 16) !== 0,
  };
}

// Splits raw terminal input into (text for Ink, mouse events). Everything
// that is not a mouse report is forwarded unchanged and in order.
export function createMouseFilter(onMouse) {
  let pending = '';
  return {
    push(chunk) {
      const text = pending + chunk;
      pending = '';
      let out = '';
      let index = 0;
      while (index < text.length) {
        const esc = text.indexOf('\x1b', index);
        if (esc === -1) { out += text.slice(index); break; }
        out += text.slice(index, esc);
        const rest = text.slice(esc);
        const sgr = SGR_MOUSE.exec(rest);
        if (sgr) {
          onMouse(mouseEvent(Number(sgr[1]), Number(sgr[2]), Number(sgr[3]), sgr[4] === 'm'));
          index = esc + sgr[0].length;
          continue;
        }
        const x10 = X10_MOUSE.exec(rest);
        if (x10) {
          const code = x10[1].codePointAt(0) - 32;
          const column = x10[2].codePointAt(0) - 32;
          const row = x10[3].codePointAt(0) - 32;
          if (code >= 0 && column > 0 && row > 0) onMouse(mouseEvent(code, column, row, (code & 3) === 3 && (code & 64) === 0));
          index = esc + x10[0].length;
          continue;
        }
        if (MOUSE_PREFIX.test(rest)) { pending = rest; break; }
        out += '\x1b';
        index = esc + 1;
      }
      return out;
    },
    hasPending() { return pending.length > 0; },
    flush() { const held = pending; pending = ''; return held; },
  };
}

function createTerminalSession({ stdin = process.stdin, stdout = process.stdout, mouse = true } = {}) {
  const bus = new EventEmitter();
  const filter = createMouseFilter(event => bus.emit('mouse', event));
  // Ink reads this stream; it never sees a mouse report.
  const input = new Readable({ read() {}, encoding: 'utf8' });
  input.isTTY = Boolean(stdin.isTTY);
  input.setRawMode = mode => { if (typeof stdin.setRawMode === 'function') stdin.setRawMode(mode); return input; };
  input.ref = () => { stdin.ref?.(); return input; };
  input.unref = () => { stdin.unref?.(); return input; };
  const write = data => { try { stdout.write(data); } catch { /* stream gone */ } };
  let flushTimer = null;
  const onData = chunk => {
    clearTimeout(flushTimer);
    const text = filter.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8'));
    if (text) input.push(text);
    if (filter.hasPending()) {
      // A bare ESC (or a split key sequence) is not a mouse report after
      // all: hand it to Ink, which does its own ESC disambiguation.
      flushTimer = setTimeout(() => {
        const held = filter.flush();
        if (held) input.push(held);
      }, 25);
    }
  };
  stdin.setEncoding?.('utf8');
  stdin.on('data', onData);
  write(TERM_ENTER + (mouse ? MOUSE_ON : ''));
  let restored = false;
  // Idempotent. Runs after Ink's final frame (layout cleanup), after
  // waitUntilExit, and on process exit — whichever comes first wins.
  const restore = () => {
    if (restored) return;
    restored = true;
    clearTimeout(flushTimer);
    stdin.off('data', onData);
    try { if (stdin.isTTY && typeof stdin.setRawMode === 'function') stdin.setRawMode(false); } catch {}
    try { stdin.pause?.(); } catch {}
    write((mouse ? MOUSE_OFF : '') + TERM_LEAVE);
  };
  return { input, bus, restore };
}

// ---------------------------------------------------------------------------
// Mouse hit-testing. A <Hit> is a Box that registers its node; on a mouse
// event the registered box under the pointer on the TOPMOST layer wins
// (overlays sit on layer 1), then the smallest one that has a handler for
// that event. Geometry comes from Ink's own layout, so it follows resizes
// and content changes. Root box = terminal (0,0) on the alt screen.

const MouseContext = createContext(null);
const LayerContext = createContext(0);
const DOUBLE_CLICK_MS = 400;

function MouseLayer({ bus, children }) {
  const registry = useMemo(() => new Set(), []);
  const lastClick = useRef({ token: null, at: 0 });
  useEffect(() => {
    if (!bus) return undefined;
    const onMouse = event => {
      if (event.motion || event.horizontal) return;
      // ACCOUNTORDER: a release reaches only a box that asks for it (the order view's rows); everything else ignores it.
      // Only a LEFT-button release can drop (verifier F2): another button's release, or an X10 release that cannot say
      // which button, reaches nothing.
      const kind = event.release ? (event.button === 0 ? 'onRelease' : null) : event.wheel !== 0 ? 'onWheel' : event.button === 0 ? 'onClick' : null;
      if (!kind) return;
      let best = null;
      for (const token of registry) {
        const handler = token.handlers.current[kind];
        const node = token.ref.current;
        if (!handler || !node) continue;
        const box = measureElement(node);
        if (box.width <= 0 || box.height <= 0) continue;
        if (event.x < box.x || event.x >= box.x + box.width) continue;
        if (event.y < box.y || event.y >= box.y + box.height) continue;
        const area = box.width * box.height;
        const layer = token.layer.current;
        if (!best || layer > best.layer || (layer === best.layer && area < best.area)) {
          best = { token, box, area, layer, handler };
        }
      }
      if (!best) return;
      let double = false;
      if (kind === 'onClick') {
        const now = Date.now();
        double = lastClick.current.token === best.token && now - lastClick.current.at < DOUBLE_CLICK_MS;
        lastClick.current = double ? { token: null, at: 0 } : { token: best.token, at: now };
      }
      best.handler({ ...event, localX: event.x - best.box.x, localY: event.y - best.box.y, double });
    };
    bus.on('mouse', onMouse);
    return () => { bus.off('mouse', onMouse); };
  }, [bus, registry]);
  return h(MouseContext.Provider, { value: registry }, children);
}

function Hit({ onClick, onWheel, onRelease, children, ...box }) {
  const registry = useContext(MouseContext);
  const layer = useRef(0);
  layer.current = useContext(LayerContext);
  const ref = useRef(null);
  const handlers = useRef({});
  handlers.current = { onClick, onWheel, onRelease };
  useEffect(() => {
    if (!registry) return undefined;
    const token = { ref, handlers, layer };
    registry.add(token);
    return () => { registry.delete(token); };
  }, [registry]);
  const kids = Array.isArray(children) ? children : [children];
  return h(Box, { ref, ...box }, ...kids);
}
const swallow = () => {};

// ---------------------------------------------------------------------------
// Layout. Every width is an explicit integer derived from the real window,
// so truncation is deterministic and row hit boxes match what is drawn.
// three: folders | entries | details (≥ 100 cols)
// two:   entries | details, sliding to folders | entries on tree focus
// one:   a single pane with a back chip (narrow terminals)

const MIN_COLS = 60;
const MIN_ROWS = 18;
export function computeLayout(columns, rows) {
  const cols = Math.max(1, columns);
  const height = Math.max(1, rows);
  const bodyH = Math.max(3, height - 2); // header + one footer row
  // The folder column also carries the Broker tab strip, so its floor is
  // the width of those three tabs rather than the widest folder name.
  const treeW = clamp(Math.round(cols * 0.2), 26, 36);
  const detailW = clamp(Math.round(cols * 0.4), 38, 96);
  const twoTree = clamp(Math.round(cols * 0.36), 24, 34);
  const twoList = Math.round(cols * 0.47);
  return {
    cols,
    rows: height,
    tooSmall: cols < MIN_COLS || height < MIN_ROWS,
    bodyH,
    mode: cols >= 100 ? 'three' : cols >= 76 ? 'two' : 'one',
    three: { tree: treeW, list: cols - treeW - detailW, detail: detailW },
    twoTree: { tree: twoTree, list: cols - twoTree },
    twoList: { list: twoList, detail: cols - twoList },
    listItems: Math.max(1, Math.floor((bodyH - 4) / 2)), // 2 rows each under search + gap
    treeRows: Math.max(1, bodyH - 3), // frame, minus the pinned tab strip
    detailRows: Math.max(1, bodyH - 3), // minus the pinned action row
    sheetW: Math.max(24, Math.min(cols - 4, 72)),
  };
}
export function paneWidths(layout, focus) {
  if (layout.mode === 'three') return layout.three;
  if (layout.mode === 'two') return focus === 'tree' ? layout.twoTree : layout.twoList;
  const pane = focus === 'tree' ? 'tree' : focus === 'detail' ? 'detail' : 'list';
  return { [pane]: layout.cols };
}

function useTerminalSize() {
  const { stdout } = useStdout();
  const read = useCallback(() => ({ columns: stdout.columns || 80, rows: stdout.rows || 24 }), [stdout]);
  const [size, setSize] = useState(read);
  const current = useRef(size);
  useEffect(() => {
    let timer = null;
    const onResize = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        const next = read();
        if (next.columns === current.current.columns && next.rows === current.current.rows) return;
        current.current = next;
        // Ink leaves artifacts when the width shrinks (§7.3): wipe, then
        // the size change guarantees a differing frame gets written.
        try { stdout.write('\x1b[2J\x1b[H'); } catch {}
        setSize(next);
      }, 50);
    };
    stdout.on('resize', onResize);
    return () => { clearTimeout(timer); stdout.off('resize', onResize); };
  }, [stdout, read]);
  return size;
}

// ---------------------------------------------------------------------------
// Chrome components.

// A key/label affordance. With `run` it is clickable; without, a legend.
function Chip({ c, k, label, run, tone, button, disabled }) {
  const parts = [];
  if (k) parts.push(T({ key: 'k', bold: !disabled, ...(button ? {} : c(disabled ? 'mute' : 'focus')) }, k));
  if (label) parts.push(T({ key: 'l', ...(button ? {} : c(disabled ? 'mute' : tone ?? 'mute')) }, k ? ` ${label}` : label));
  const content = button
    ? T({ inverse: true, bold: true, ...c(tone ?? 'focus') }, ' ', ...parts, ' ')
    : T(null, ...parts);
  return run
    ? h(Hit, { paddingX: 1, flexShrink: 0, onClick: () => run() }, content)
    : B({ paddingX: 1, flexShrink: 0 }, content);
}
const chipsOf = (c, chips) => chips.filter(Boolean).map((chip, index) => h(Chip, { key: `${index}:${chip.k ?? ''}${chip.label ?? ''}`, c, ...chip }));

const chipWidth = chip => 2 + (chip.k ? [...chip.k].length : 0) + (chip.label ? (chip.k ? 1 : 0) + [...chip.label].length : 0);

// The section tabs ride the header row itself, so the body keeps every
// line it had before. Each tab is clickable; the ⌥-key that reaches it
// is printed beside the label once the window is wide enough to say so.
// Short names are the last resort of a very narrow window, for all five alike; how many wait in Relay always shows.
const sectionLabel = (item, relayCount = 0, short = false) => `${short ? item.label.slice(0, 4) : item.label}${
  item.id === 'relay' && relayCount ? ` (${relayCount > 99 ? '99+' : relayCount})` : ''}`;
function SectionNav({ c, section, onSection, withKeys, relayCount, compact, short }) {
  return B({ flexShrink: 0, flexDirection: 'row' },
    ...SECTIONS.map(item => {
      const on = item.id === section;
      const label = withKeys ? `${item.key} ${sectionLabel(item, relayCount, short)}` : sectionLabel(item, relayCount, short);
      return h(Hit, {
        key: item.id, paddingX: compact ? 0 : 1, flexShrink: 0,
        onClick: () => onSection(item.id),
      }, T(on
        ? { inverse: true, bold: true, ...c('focus') }
        : { ...c('mute') }, on ? ` ${label} ` : ` ${label} `));
    }));
}
// The brand, widest first. A narrow window spends these words before it
// spends a single cell of the vault name or the lock badge.
const BRANDS = Object.freeze(['◆ Protocolis · APC broker', '◆ Protocolis', '◆ APC', '◆']);
const sectionNavWidth = (withKeys, relayCount, compact, short) => SECTIONS.reduce(
  (sum, item) => sum + (compact ? 2 : 4) + [...sectionLabel(item, relayCount, short)].length + (withKeys ? [...item.key].length + 1 : 0), 0);

function Header({ c, cols, vaultPath, badge, badgeTone, buttons, section, onSection, relayCount }) {
  // Brand, section tabs, vault identity, then buttons. The tabs are the
  // engine's primary navigation, so they are the last thing to give way:
  // buttons drop from the left of their list first, then the ⌥ hints,
  // and only the brand and vault name truncate.
  // The lock badge is the one thing on this row that must never be cut:
  // a truncated "UNLOC…" reads as "UNLOCKED" and "LOCKED" alike. So the
  // badge and the brand hold their width and the vault NAME is what
  // truncates — the name is repeated in the footer, the badge is not.
  // The brand gives up its own words first, before the name loses any.
  const name = path.basename(vaultPath ?? '') || '(no vault)';
  let withKeys = cols >= 118;
  const compact = cols < 100;
  // Everything on the row except the vault name and the section tabs.
  const fixedW = brandText => 1 + textWidth(brandText) + 2 + 2 + 2 + textWidth(badge) + 1;
  // The tabs keep their whole names while the vault name can give way for them: first to 16 cells, then to none.
  const least = fixedW(BRANDS.at(-1)), full = least + sectionNavWidth(false, relayCount, compact, false);
  const short = full > cols;
  const nameFloor = Math.min(textWidth(name), 16, short ? 16 : Math.max(0, cols - full));
  const pickBrand = keys => BRANDS.find(
    candidate => fixedW(candidate) + nameFloor + sectionNavWidth(keys, relayCount, compact, short) <= cols) ?? BRANDS.at(-1);
  if (withKeys && fixedW(BRANDS.at(-1)) + nameFloor + sectionNavWidth(true, relayCount, compact, short) > cols) withKeys = false;
  const brand = pickBrand(withKeys);
  const identityW = fixedW(brand) + nameFloor;
  const kept = [...buttons];
  const buttonsW = () => kept.reduce((sum, chip) => sum + chipWidth(chip), 0);
  while (kept.length > 0 && identityW + sectionNavWidth(withKeys, relayCount, compact, short) + buttonsW() > cols) kept.shift();
  return B({ height: 1, width: cols, flexDirection: 'row', overflow: 'hidden' },
    B({ paddingX: 1, flexShrink: 1, flexGrow: 1, overflow: 'hidden', flexDirection: 'row' },
      B({ flexShrink: 0 }, T(null,
        T({ bold: true, ...c('focus') }, brand),
        T({ ...c('mute') }, '  '),
        T({ ...c(badgeTone) }, '● '))),
      B({ flexShrink: 1, overflow: 'hidden' }, T({ wrap: 'truncate-end' }, name)),
      B({ flexShrink: 0 }, T(null,
        T({ ...c('mute') }, '  '),
        T({ bold: true, ...c(badgeTone) }, badge)))),
    h(SectionNav, { c, section, onSection, withKeys, relayCount, compact, short }),
    B({ flexShrink: 0 }, ...chipsOf(c, kept)));
}

// One footer row (design §2.7): status or toast on the left; countdown
// and key hints on the right. Hints are listed most important first and
// drop from the right end when the row runs out; the status keeps a
// floor share (larger for a toast, so a warning stays readable), and a
// status too long for what is left falls back to its short form.
function FooterBar({ c, cols, text, shortText, tone, countdown, chips }) {
  const hints = chips.filter(Boolean);
  const widthOf = list => list.reduce((sum, chip) => sum + chipWidth(chip), 0);
  const countdownW = countdown ? textWidth(countdown) + 2 : 0;
  const toastShare = tone && tone !== 'mute' ? 0.55 : 0.35;
  const leftFloor = Math.min(textWidth(shortText ?? text) + 2, Math.max(12, Math.floor(cols * toastShare)));
  const kept = [...hints];
  while (kept.length > 0 && leftFloor + countdownW + widthOf(kept) > cols) kept.pop();
  const leftW = Math.max(0, cols - countdownW - widthOf(kept));
  const shown = shortText && textWidth(text) + 2 > leftW ? shortText : text;
  return B({ height: 1, width: cols, flexDirection: 'row', overflow: 'hidden' },
    B({ width: leftW, paddingX: 1, flexShrink: 0, overflow: 'hidden' },
      T({ wrap: 'truncate-end', ...c(tone ?? 'mute') }, shown)),
    countdown ? B({ paddingX: 1, flexShrink: 0 }, T({ ...c('mute') }, countdown)) : null,
    ...chipsOf(c, kept));
}

// Title rides the top edge: ╭─ Title ─────────── right ─╮
function PanelTop({ c, width, title, right, rightNode, focus, border, heavy }) {
  const [tl, hz, tr] = heavy ? ['┏', '━', '┓'] : ['╭', '─', '╮'];
  return B({ height: 1, width, flexDirection: 'row', flexShrink: 0 },
    B({ flexShrink: 0 }, T({ color: border }, `${tl}${hz}`)),
    title ? B({ flexShrink: 1 }, T({ wrap: 'truncate-end', bold: focus, ...(focus ? c('focus') : c('mute')) }, ` ${title} `)) : null,
    B({ flexGrow: 1, flexShrink: 1, flexBasis: 0, height: 1, overflow: 'hidden' }, T({ color: border }, hz.repeat(Math.max(1, width ?? 1)))),
    right ? B({ flexShrink: 0 }, T({ ...c('mute') }, ` ${right} `)) : null,
    rightNode ? B({ flexShrink: 0 }, rightNode) : null,
    B({ flexShrink: 0 }, T({ color: border }, `${hz}${tr}`)));
}

// A fixed-height panel draws its own frame so its scrollbar can ride the
// right edge (thumb over the border) instead of eating a content column.
// `scroll` = { start, track, total, visible, top, active, onJump }: the
// track spans rows [start, start + track) of the body; units are items.
const column = (glyph, count) => Array.from({ length: Math.max(0, count) }, () => glyph).join('\n');
function Panel({ c, title, right, rightNode, focus, width, height, tone, onClick, onWheel, paddingX = 0, scroll, children }) {
  const border = c(tone ?? (focus ? 'focus' : 'faint')).color;
  const heavy = c.mono && focus;
  const kids = (Array.isArray(children) ? children : [children]).filter(kid => kid !== null && kid !== undefined && kid !== false);
  const top = h(PanelTop, { c, width, title, right, rightNode, focus, border, heavy });
  if (height === undefined) {
    // Auto-height panel (unlock): Ink draws the sides and the bottom.
    return h(Hit, { flexDirection: 'column', width, flexShrink: 0, onClick, onWheel },
      top,
      B({ flexDirection: 'column', paddingX, borderStyle: heavy ? 'bold' : 'round', borderTop: false, borderColor: border }, ...kids));
  }
  const inner = Math.max(0, height - 2);
  const side = heavy ? '┃' : '│';
  let rightEdge = B({ width: 1, flexShrink: 0 }, T({ color: border }, column(side, inner)));
  if (scroll && scroll.total > scroll.visible && scroll.track > 0) {
    const { start, track, total, visible, top: at, active, onJump } = scroll;
    const maxTop = Math.max(0, total - visible);
    const thumb = clamp(Math.round((track * visible) / total), 1, track);
    const thumbTop = maxTop > 0 ? Math.round((clamp(at, 0, maxTop) / maxTop) * (track - thumb)) : 0;
    const before = start + thumbTop;
    const segments = [
      [before, side, border],
      [thumb, heavy ? '█' : '┃', c(active ? 'focus' : 'mute').color],
      [inner - before - thumb, side, border],
    ].filter(([count]) => count > 0);
    const parts = [];
    segments.forEach(([count, glyph, color], index) => {
      if (index > 0) parts.push('\n');
      parts.push(T({ key: index, color }, column(glyph, count)));
    });
    rightEdge = h(Hit, {
      width: 1, flexShrink: 0,
      onClick: event => {
        const y = event.localY - start;
        if (y >= 0 && y < track) onJump(clamp(Math.round((y / Math.max(1, track - 1)) * maxTop), 0, maxTop));
      },
    }, T(null, ...parts));
  }
  return h(Hit, { flexDirection: 'column', width, height, flexShrink: 0, onClick, onWheel },
    top,
    B({ flexDirection: 'row', height: inner, flexShrink: 0 },
      B({ width: 1, flexShrink: 0 }, T({ color: border }, column(side, inner))),
      B({ flexDirection: 'column', width: Math.max(0, width - 2), flexShrink: 0, overflow: 'hidden', paddingX }, ...kids),
      rightEdge),
    B({ height: 1, flexShrink: 0 },
      T({ color: border }, `${heavy ? '┗' : '╰'}${(heavy ? '━' : '─').repeat(Math.max(0, width - 2))}${heavy ? '┛' : '╯'}`)));
}

// Text in exactly `width` cells with the characters at `hits` emphasized.
function Marked({ text, width, hits, base, mark }) {
  const shown = fit(text, width);
  if (!hits || hits.size === 0) return T(base, shown);
  const chars = [...shown];
  const clipped = [...String(text ?? '')].length > width;
  const parts = [];
  let run = '';
  let runOn = false;
  chars.forEach((ch, index) => {
    const on = hits.has(index) && !(clipped && index === width - 1);
    if (on !== runOn && run) {
      parts.push(T({ key: parts.length, ...(runOn ? mark : {}) }, run));
      run = '';
    }
    runOn = on;
    run += ch;
  });
  if (run) parts.push(T({ key: parts.length, ...(runOn ? mark : {}) }, run));
  return T(base, ...parts);
}

// Look-alike characters render underlined inside a revealed secret.
function SecretText({ c, value }) {
  const parts = [];
  let run = '';
  let ambiguous = false;
  for (const ch of [...value]) {
    const isAmb = /[lI1|O0]/u.test(ch);
    if (isAmb !== ambiguous && run) {
      parts.push(T({ key: parts.length, underline: ambiguous }, run));
      run = '';
    }
    ambiguous = isAmb;
    run += ch;
  }
  if (run) parts.push(T({ key: parts.length, underline: ambiguous }, run));
  return T({ ...c('secret') }, ...parts);
}

function EntropyBar({ bits, c }) {
  const blocks = Math.min(16, Math.round(bits / 8));
  const tone = bits >= 100 ? 'ok' : bits >= 60 ? 'warn' : 'danger';
  return T(null,
    T({ ...c(tone) }, '█'.repeat(blocks)),
    T({ ...c('faint') }, '░'.repeat(16 - blocks)),
    T({ ...c('mute') }, ` ≈${bits} bits`));
}

function Sheet({ title, c, width, onClose, footer, tone, children }) {
  const body = (Array.isArray(children) ? children : [children]).filter(Boolean);
  const border = c(tone ?? 'focus').color;
  // The wrapper swallows clicks on the sheet's own blank areas so they
  // never reach the backdrop (which may dismiss) or the view beneath.
  return h(Hit, { flexShrink: 0, onClick: swallow, onWheel: swallow },
    B({
      flexDirection: 'column', borderStyle: 'round', borderColor: border,
      paddingX: 2, paddingY: 1, width, flexShrink: 0, backgroundColor: c.fill('pop'),
    },
      B({ height: 1, flexDirection: 'row', justifyContent: 'space-between', marginBottom: 1 },
        B({ flexShrink: 1 }, T({ bold: true, wrap: 'truncate-end', ...c(tone ?? 'focus') }, title)),
        onClose ? h(Chip, { c, k: '✕', run: onClose }) : null),
      ...body,
      footer && footer.filter(Boolean).length > 0
        ? B({ marginTop: 1, flexDirection: 'row', flexWrap: 'wrap' }, ...chipsOf(c, footer))
        : null));
}

// ---------------------------------------------------------------------------
// Sheets and menus.

const HELP_ROWS = [
  ['sections', '⌥1 Broker · ⌥2 Relay · ⌥3 Sessions · ⌥4 Engine · ⌥5 History — or click a tab in the header. Engine and Relay stay available while the vault is locked'],
  ['tabs', '] next tab · [ previous tab — Passwords, OAuth, Personal. Folders, counts and search stay inside the tab. Profiles is the row above the Recycle Bin'],
  ['oauth', 'n add account · c open sign-in window · ⏎ done, check sign-in · x close window · s check status · v account / fields / site defaults · d site defaults · digits then ⏎ submit a code'],
  ['anywhere', 'Tab/⇧Tab next pane · / or ^F search · : or ^P commands · ^G generator · n new · t theme · ^L lock · ? keys · q quit'],
  ['folders', 'j/k move · ⏎ or space expand · l/→ into entries · h/← collapse, parent · + new folder · r rename'],
  ['entries', 'j/k move · ⏎ or l details · y copy password · u copy user · w copy website · s sort · S sort menu · D delete (to the bin) · R restore (in the bin) · m move · r rename'],
  ['search', 'type to filter · ↑/↓ pick · ⏎ results · ^A this folder / all · ^O options · ^U clear · Esc clear and leave · type: in: tag: is:'],
  ['details', 'j/k field · space show/hide · 1-9 show field n · y copy · e edit · a add field · m move · r rename · D delete · Esc back'],
  ['unlock', 'type blind · Tab (or k from empty) keyfile · ⏎ unlock · ^K keychain (apc broker enroll) · q quit'],
  ['mouse', 'click select · double-click open · wheel scrolls the pane under the pointer · click buttons and hints · masked values never reveal on click · shift-drag selects text'],
];
function HelpBody({ c }) {
  return B({ flexDirection: 'column' },
    ...HELP_ROWS.map(([context, keys]) => B({ key: context, flexDirection: 'row', marginBottom: 0 },
      B({ width: 10, flexShrink: 0 }, T({ ...c('mute') }, context)),
      B({ flexShrink: 1 }, T(null, keys)))));
}

function HealthBody({ audit, c, maxRows }) {
  const s = audit.summary;
  const shown = audit.entries.filter(e => e.weak || e.reused || e.stale).slice(0, Math.max(1, maxRows));
  return B({ flexDirection: 'column' },
    T(null,
      T(null, `${s.logins}`), T({ ...c('mute') }, ' logins · '),
      T({ ...(s.weak ? c('warn') : c('ok')) }, `${s.weak} weak`),
      T({ ...c('mute') }, ' · '),
      T({ ...(s.reused ? c('danger') : c('ok')) }, `${s.reused} reused`),
      T({ ...c('mute') }, ` · ${s.stale ?? 0} older than 6 months · ${s.withoutMfa} without an MFA seed`)),
    shown.length === 0 ? T({ ...c('ok') }, '✓ nothing to fix') : null,
    ...shown.map(e => B({ key: e.id },
      T({ wrap: 'truncate-end' },
        T({ ...(e.reused ? c('danger') : e.weak ? c('warn') : c('mute')) },
          `${e.reused ? '! reused ' : e.weak ? '! weak   ' : '  old    '}`),
        T(null, e.title.slice(0, 28)),
        T({ ...c('mute') }, `  ${hostOf(e.origin ?? '')} ${e.modifiedAt ? ageOf(e.modifiedAt) : ''}`)))),
    audit.entries.length > shown.length && shown.length > 0
      ? T({ ...c('mute') }, `… and more`) : null);
}

function PaletteSheet({ c, width, commands, onClose }) {
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const matches = rankFilter(commands, query, cmd => `${cmd.label} ${cmd.aliases ?? ''}`);
  const runAt = index => {
    const chosen = matches[index];
    onClose();
    if (chosen) chosen.run();
  };
  useInput((input, key) => {
    if (key.escape) { onClose(); return; }
    if (key.return) { runAt(cursor); return; }
    if (key.upArrow || (key.ctrl && input === 'p')) { setCursor(i => Math.max(0, i - 1)); return; }
    if (key.downArrow || (key.ctrl && input === 'n')) { setCursor(i => Math.min(matches.length - 1, i + 1)); return; }
    if (key.backspace || key.delete) { setQuery(q => q.slice(0, -1)); setCursor(0); return; }
    if (key.ctrl && input === 'u') { setQuery(''); setCursor(0); return; }
    if (input && !key.ctrl && !key.meta) { setQuery(q => q + input); setCursor(0); }
  });
  const inner = width - 6;
  return h(Sheet, {
    title: 'Commands', c, width, onClose,
    footer: [{ k: '⏎', label: 'run', run: () => runAt(cursor) }, { k: '↑↓', label: 'choose' }, { k: 'Esc', label: 'close', run: onClose }],
  },
    B(null, T({ bold: true, ...c('focus') }, `› ${query}`), T({ ...c('focus') }, '▏')),
    h(Hit, {
      flexDirection: 'column', marginTop: 1,
      onWheel: event => setCursor(i => clamp(i + event.wheel, 0, Math.max(0, matches.length - 1))),
    },
      ...(matches.length === 0 ? [T({ key: 'none', ...c('mute') }, 'no matching command')] : []),
      ...matches.map((cmd, index) => h(Hit, {
        key: cmd.id, height: 1,
        onClick: () => runAt(index),
        width: inner, backgroundColor: index === cursor && !c.mono ? c.bg('sel') : undefined,
      }, T({ inverse: index === cursor && c.mono },
        T({ bold: index === cursor }, fit(` ${cmd.label}`, Math.max(4, inner - 8))),
        T({ ...c(index === cursor ? 'focus' : 'mute') }, padStart(cmd.keys ?? '', 7), ' '))))));
}

function GeneratorSheet({ c, width, onClose, onCopy }) {
  const [mode, setMode] = useState('password');
  const [length, setLength] = useState(20);
  const [current, setCurrent] = useState(() => generatePassword({ length: 20 }));
  const [shown, setShown] = useState(false);
  const regenerate = useCallback(() => {
    setCurrent(mode === 'password'
      ? generatePassword({ length }) : generatePassphrase({ words: 5 }));
  }, [mode, length]);
  // Changing mode or length shows a matching value immediately.
  const firstRun = useRef(true);
  useEffect(() => {
    if (firstRun.current) { firstRun.current = false; return; }
    regenerate();
  }, [regenerate]);
  const toggleMode = () => setMode(m => (m === 'password' ? 'passphrase' : 'password'));
  const longer = () => setLength(l => Math.min(64, l + 4));
  const shorter = () => setLength(l => Math.max(12, l - 4));
  const value = current.password ?? current.passphrase;
  const copy = () => onCopy(value);
  useInput((input, key) => {
    if (key.escape) { onClose(); return; }
    if (input === 'r' || key.return) { regenerate(); return; }
    if (input === 'm' || input === 's') { toggleMode(); return; }
    if (input === ' ') { setShown(v => !v); return; }
    if (input === '+' || input === '=') { longer(); return; }
    if (input === '-') { shorter(); return; }
    if (input === 'y' || input === 'c') copy();
  });
  return h(Sheet, {
    title: 'Generator', c, width, onClose,
    footer: [
      { k: '⏎', label: 'regenerate', run: regenerate },
      { k: '␣', label: shown ? 'hide' : 'show', run: () => setShown(v => !v) },
      { k: 'm', label: mode === 'password' ? 'passphrase' : 'password', run: toggleMode },
      mode === 'password' ? { k: '−', label: 'shorter', run: shorter } : null,
      mode === 'password' ? { k: '+', label: 'longer', run: longer } : null,
      { k: 'y', label: 'copy', run: copy },
      { k: 'Esc', label: 'close', run: onClose },
    ],
  },
    shown ? h(SecretText, { c, value }) : T({ ...c('secret') }, MASK, T({ ...c('mute') }, '  hidden · space shows')),
    B({ marginTop: 1 },
      h(EntropyBar, { bits: current.entropyBits, c }),
      T({ ...c('mute') }, ` ${mode}${mode === 'password' ? ` · ${length} chars` : ' · 5 words'}`)));
}

// ADDRSUGGEST01431: the saved addresses a sheet offers, read once after the sheet is drawn (`addresses.read` is the
// screen's own cached read), never again while the person types. Round 2, F3: a big vault is read a few milliseconds at a
// time (`read(budgetMs)` gives null until it is done), so the sheet is drawn at once and keys still work meanwhile.
const ADDRESS_READ_STEP_MS = 25;
function useAddressSources(addresses) {
  const [sources, setSources] = useState(null);
  useEffect(() => {
    if (!addresses) return undefined;
    let timer = setTimeout(function step() {
      const done = addresses.read(ADDRESS_READ_STEP_MS);
      if (done) setSources(done); else timer = setTimeout(step, 0);
    }, 40);
    return () => clearTimeout(timer);
  }, []);
  return sources;
}
// The list under a box: a window of rows around the highlighted one, each its title and one-line summary.
function AddressChoices({ c, inner, rows, pick, onTake, reading, heading, said, note, shown = 7 }) {
  if (reading) return B({ marginTop: 1 }, T({ ...c('mute') }, 'Reading saved addresses…'));
  const from = clamp(pick - Math.floor(shown / 2), 0, Math.max(0, rows.length - shown));
  const saved = rows.filter(row => row.key !== NEW_ADDRESS_KEY).length;
  return B({ flexDirection: 'column', marginTop: 1 },
    T({ ...c('mute') }, heading),
    ...rows.slice(from, from + shown).map((row, offset) => {
      const index = from + offset;
      const here = index === pick;
      return h(Hit, { key: row.key, width: inner, height: 1, backgroundColor: here && !c.mono ? c.bg('sel') : undefined,
        onClick: () => onTake(row, index) },
      T({ inverse: here && c.mono, wrap: 'truncate-end' },
        T({ ...c(here || row.key === NEW_ADDRESS_KEY ? 'focus' : null), bold: here }, ` ${row.title}`),
        row.summary ? T({ ...c(row.locked ? 'warn' : 'mute') }, `  ${row.summary}`) : ''));
    }),
    rows.length > shown ? T({ ...c('mute') }, ` ${saved} saved · ↑↓ for more`) : null,
    said ? T({ ...c('warn') }, said) : null,
    note ? T({ ...c('mute') }, note) : null);
}
const STOP_READING = Symbol('the address read stops for this step');
const LOCKED_CHOICE = row => `${row.title} is ${CARD_LOCKED_LINE}: turn off "This site only" on it to use it here.`;
const NEW_HERE = 'Type the new address in this field: it is saved with this record.';

// One-line text input. `blind` hides what is typed (pulse glyph only;
// ctrl+r shows it) — used for protected values.
// ADDRSUGGEST01431 (the owner, 5 Dec 2026): with `suggest` ({ read, choose, chosenNote }), an address field lists the saved
// addresses as soon as the sheet opens, before anything is typed (src/pure/address-suggestions.mjs, read once through
// `read`), narrowed by what is typed; ↑↓ move, ⏎ takes the row (`choose` says what it puts in the box), Esc cancels.
// A choice writes only this box (and remembers the row, for a field that takes every part) until the save.
function InputSheet({ title, c, width, onClose, onSubmit, placeholder, initial = '', blind = false, note, tone, submitLabel = 'save', multiline = false, choices = [], allowEmpty = false, suggest = null, initialChosen = null }) {
  const [value, setValue] = useState(initial);
  const [choice, setChoice] = useState(0);
  const choose = index => { setChoice(index); setValue(''); };
  const [pulse, setPulse] = useState('⠶');
  const [show, setShow] = useState(false);
  // Read once, just after the sheet opens (it is drawn first): the vault is not read again while the person types.
  const sources = useAddressSources(suggest);
  const [pick, setPick] = useState(-1);
  const [chosen, setChosen] = useState(initialChosen);
  const [said, setSaid] = useState(null);
  const rows = sources ? addressSuggestionRows({ ...sources, query: value === initial ? '' : value }) : [];
  const typed = update => { setValue(update); setPick(-1); setSaid(null); };
  const takeRow = row => {
    const taken = suggest.choose(row, value);
    if (!taken) return;
    if (taken.say) { setSaid(taken.say); return; }
    setValue(taken.value ?? value); setChosen(taken.chosen ?? null); setPick(-1); setSaid(null);
  };
  // A chosen place saves its other parts even when this box is empty (round 2, F1: the sheet says what this part keeps).
  const submit = () => {
    if (!allowEmpty && value.trim().length === 0 && !chosen) return;
    onSubmit(value, choices[choice]?.id, chosen);
  };
  useInput((input, key) => {
    if (key.escape) { onClose(); return; }
    if (key.return) { if (pick >= 0 && rows[pick]) takeRow(rows[pick]); else submit(); return; }
    if (rows.length && (key.downArrow || key.upArrow)) {
      setPick(at => (key.downArrow ? (at + 1) % rows.length : at <= 0 ? rows.length - 1 : at - 1)); setSaid(null); return;
    }
    if (choices.length && (key.tab || key.downArrow || key.rightArrow || key.upArrow || key.leftArrow)) {
      choose((choice + (key.upArrow || key.leftArrow ? choices.length - 1 : 1)) % choices.length); return;
    }
    if (key.ctrl && input === 'r' && blind) { setShow(s => !s); return; }
    if (key.ctrl && input === 'u') { typed(''); setPulse(randomPulse()); return; }
    if (key.ctrl && input === 'w' && !blind) { typed(v => v.replace(/\S+\s*$/u, '')); return; }
    if (key.backspace || key.delete) { typed(v => v.slice(0, -1)); setPulse(randomPulse()); return; }
    if (multiline && input === '\n') { typed(v => `${v}\n`); setPulse(randomPulse()); return; }
    if (input && !key.ctrl && !key.meta) {
      const clean = input.replace(multiline ? /[\x00-\x09\x0b-\x1f\x7f]/gu : /[\x00-\x1f\x7f]/gu, '');
      if (clean) { typed(v => v + clean); setPulse(randomPulse()); }
    }
  });
  const visible = !blind || show;
  const inner = width - 6;
  let field;
  if (visible) {
    const lines = value.split('\n');
    field = B({ flexDirection: 'column' },
      ...lines.map((line, index) => B({ key: index },
        T({ wrap: 'truncate-start' },
          line.length === 0 && lines.length === 1 ? T({ ...c('mute') }, placeholder || '') : T(blind ? c('secret') : null, line),
          index === lines.length - 1 ? T({ ...c('focus') }, '▏') : ''))));
  } else {
    field = T(null, T({ ...c('secret') }, value.length > 0 ? pulse : '⠶'), T({ ...c('focus') }, '▏'),
      T({ ...c('mute') }, `   hidden · ctrl+r shows`));
  }
  // The saved addresses under the box.
  const list = suggest ? h(AddressChoices, { c, inner, rows, pick, reading: !sources, said,
    heading: value === initial ? 'Saved addresses' : 'Saved addresses matching what you typed',
    note: chosen && suggest.chosenNote ? suggest.chosenNote(chosen, value) : null,
    onTake: (row, index) => { setPick(index); takeRow(row); } }) : null;
  return h(Sheet, {
    title, c, width, onClose, tone,
    footer: [
      { k: '⏎', label: pick >= 0 && rows[pick] ? (rows[pick].key === 'new' ? 'new address' : 'use this address') : submitLabel,
        run: () => (pick >= 0 && rows[pick] ? takeRow(rows[pick]) : submit()), tone: tone === 'danger' ? 'danger' : undefined },
      sources ? { k: '↑↓', label: 'saved addresses' } : null,
      choices.length ? { k: 'Tab', label: 'memory kind', run: () => choose((choice + 1) % choices.length) } : null,
      blind ? { k: '^R', label: show ? 'hide' : 'show', run: () => setShow(s => !s) } : null,
      multiline ? { k: '^J', label: 'new line' } : null,
      { k: 'Esc', label: 'cancel', run: onClose },
    ],
  },
    ...choices.map((item, index) => h(Hit, { key: item.id, width: inner, height: 1, onClick: () => choose(index) },
      T({ ...(index === choice ? c('focus') : c('mute')), bold: index === choice }, fit(` ${index === choice ? '◉' : '○'} ${item.label}`, inner)))),
    B({ width: inner, flexDirection: 'column', backgroundColor: c.bg('well'), paddingX: 1 }, field),
    list,
    note ? B({ marginTop: 1 }, T({ ...c('mute') }, note)) : null);
}

// ADDRSUGGEST01431: the saved addresses as this screen reads them. Only an address item's place fields and a profile's
// home and work address are read, each through `read` (the detail editor's own read, with its site-lock check), never
// around it: when that read refuses an entry (a site-locked item), the entry is listed as site-locked, with no value.
// `self` leaves out the entry being edited (of a profile, only the address being edited). `read(entry, label)` gives
// { value } or { refused: true }.
export function brokerAddressSources(entries, read, self = {}) {
  const items = [];
  const profiles = [];
  for (const entry of Array.isArray(entries) ? entries : []) {
    const type = personalEntryType(entry?.type);
    const own = Boolean(self.id) && entry.id === self.id;
    if ((type !== 'address' && type !== PROFILE_TYPE) || (own && type === 'address')) continue;
    const labels = (entry.fields ?? []).map(field => field?.label).filter(label => typeof label === 'string' && (type === PROFILE_TYPE
      ? ['home', 'work'].some(which => ADDRESS_PLACE_PARTS.some(part => label === `${which} ${part}`)) && !(own && label.startsWith(`${self.profile} `))
      : ADDRESS_PLACE_PARTS.includes(personalFieldMeaning('address', label))));
    const fields = [];
    let refused = false;
    for (const label of labels) {
      const result = read(entry, label);
      if (result?.refused) { refused = true; break; }
      fields.push({ label, value: result?.value ?? '' });
    }
    // Round 2, F8: an address an agent saved and the person has not kept yet (the vault's pending mark) is offered, marked.
    const pending = type === 'address' && entry.pending === true ? { pending: true } : {};
    (type === 'address' ? items : profiles).push(refused ? { title: entry.title, type, readRefused: true, ...pending }
      : { title: entry.title, type, fields, ...pending });
  }
  return { entries: items, profiles };
}
const PART_TITLES = Object.freeze({ 'address line 1': 'line 1', 'address line 2': 'line 2', city: 'city', state: 'state', 'postal code': 'postal code', country: 'country' });
const partTitle = label => PART_TITLES[ADDRESS_PLACE_PARTS.find(part => label === part || label.endsWith(` ${part}`))
  ?? personalFieldMeaning('address', label)] ?? label;
const wordList = words => (words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} and ${words.at(-1)}`);

// ADDRSUGGEST01431 round 2 (F2): with `addresses` ({ read }), a field whose label reads as an address ('Billing address',
// an address's 'city') lists the saved addresses at its value, before typing; ↑↓ move, ⏎ takes the row into the value
// (its one line, or that part), and the next ⏎ saves, as before.
function AddFieldSheet({ c, width, entry, onClose, onSubmit, addresses = null }) {
  const [stage, setStage] = useState('label');
  const [label, setLabel] = useState('');
  const [value, setValue] = useState('');
  const [secret, setSecret] = useState(true);
  const [pulse, setPulse] = useState('⠶');
  const [show, setShow] = useState(false);
  const labelOk = /^[\w \-.]{1,64}$/u.test(label.trim());
  const taken = entry.fields.some(f => f.label === label.trim());
  const sources = useAddressSources(addresses);
  const [pick, setPick] = useState(-1);
  const [said, setSaid] = useState(null);
  const target = stage === 'value' && addresses ? addressFieldTarget(entry.type, label.trim()) : null;
  const choices = target && sources ? addressSuggestionRows({ ...sources, query: value }) : [];
  const takeChoice = item => {
    if (item.locked) { setSaid(LOCKED_CHOICE(item)); return; }
    if (item.key === NEW_ADDRESS_KEY) { setSaid(NEW_HERE); setPick(-1); return; }
    setValue(target.fill === 'line' ? item.oneLine : item.parts[target.part] ?? ''); setPick(-1); setSaid(null); setPulse(randomPulse());
  };
  const advance = () => {
    if (stage === 'label') { if (labelOk && !taken) setStage('value'); return; }
    if (value.length === 0) return;
    onSubmit({ label: label.trim(), value, secret });
  };
  useInput((input, key) => {
    if (key.escape) { if (stage === 'value') { setStage('label'); setPick(-1); } else onClose(); return; }
    if (key.return && pick >= 0 && choices[pick]) { takeChoice(choices[pick]); return; }
    if (key.return) { advance(); return; }
    if (choices.length && (key.downArrow || key.upArrow)) {
      setPick(at => (key.downArrow ? Math.min(choices.length - 1, at + 1) : Math.max(-1, at - 1))); setSaid(null); return;
    }
    if (key.tab) { setSecret(s => !s); return; }
    if (key.ctrl && input === 'r') { setShow(s => !s); return; }
    const setter = stage === 'label' ? setLabel : setValue;
    if (key.backspace || key.delete) { setter(v => v.slice(0, -1)); setPulse(randomPulse()); setPick(-1); return; }
    if (key.ctrl && input === 'u') { setter(''); setPick(-1); return; }
    if (input && !key.ctrl && !key.meta) {
      const clean = input.replace(/[\x00-\x1f\x7f]/gu, '');
      if (clean) { setter(v => v + clean); setPulse(randomPulse()); setPick(-1); }
    }
  });
  const valueVisible = !secret || show;
  return h(Sheet, {
    title: `Add field to ${entry.title}`, c, width, onClose,
    footer: [
      { k: '⏎', label: stage === 'label' ? 'next' : pick >= 0 && choices[pick] ? 'use this address' : 'save', run: advance },
      target ? { k: '↑↓', label: 'saved addresses' } : null,
      { k: 'Tab', label: secret ? 'protected' : 'plain', run: () => setSecret(s => !s) },
      stage === 'value' && secret ? { k: '^R', label: show ? 'hide' : 'show', run: () => setShow(s => !s) } : null,
      { k: 'Esc', label: stage === 'value' ? 'back' : 'cancel', run: () => (stage === 'value' ? setStage('label') : onClose()) },
    ],
  },
    h(Hit, { onClick: () => setStage('label') },
      T({ ...c('mute') }, 'label     '),
      T({ ...(stage === 'label' ? c('focus') : {}) }, label), stage === 'label' ? T({ ...c('focus') }, '▏') : ''),
    stage === 'label' && label.trim().length > 0 && (!labelOk || taken)
      ? T({ ...c('warn') }, taken ? '          ! that label already exists on this entry' : '          ! letters, digits, space, - . _ only')
      : null,
    B(null, T({ ...c('mute') }, 'value     '),
      stage === 'value'
        ? (valueVisible ? T(null, T(secret ? c('secret') : null, value), T({ ...c('focus') }, '▏'))
          : T(null, T({ ...c('secret') }, value.length > 0 ? pulse : '⠶'), T({ ...c('focus') }, '▏'), T({ ...c('mute') }, '  blind · ctrl+r shows')))
        : T({ ...c(value.length > 0 ? 'secret' : 'mute') }, value.length > 0 ? 'entered' : '—')),
    h(Hit, { onClick: () => setSecret(s => !s) },
      T({ ...c('mute') }, 'storage   '),
      T({ ...(secret ? c('secret') : {}) }, secret ? '● protected' : '○ protected'),
      T({ ...c('mute') }, '   '),
      T({ ...(!secret ? c('focus') : c('mute')) }, !secret ? '● plain' : '○ plain')),
    target ? h(AddressChoices, { c, inner: width - 6, rows: choices, pick, reading: !sources, said, shown: 5,
      heading: value ? 'Saved addresses matching what you typed' : 'Saved addresses',
      onTake: (item, index) => { setPick(index); takeChoice(item); } }) : null);
}

// Cards, addresses and bank accounts have a schema of their own and are
// created through PersonalFormSheet, so this wizard covers the
// credential types only.
// TABS15: an API key is made on the Keys tab now (its own wizard types, KEY_TYPES).
const WIZARD_TYPES = ['login', 'signup-pending', 'email-identity', 'oauth-profile'];
function WizardSheet({ c, width, identities, defaultFolder, initialType, onClose, onCreate, types = WIZARD_TYPES }) {
  const keyTypes = types.every(type => KEY_TYPES.includes(type));
  const [step, setStep] = useState(0);
  const [form, setForm] = useState({
    type: types.includes(initialType) ? initialType : types[0],
    title: '', origin: '', folder: defaultFolder ?? '',
  });
  const [field, setField] = useState('');
  const [identityIndex, setIdentityIndex] = useState(0);
  const [generated, setGenerated] = useState(() => generatePassword({ length: 20 }));
  const names = ['title', 'origin', 'folder'];
  const shiftType = delta => setForm(f => ({
    ...f, type: types[(types.indexOf(f.type) + delta + types.length) % types.length],
  }));
  const shiftIdentity = delta => setIdentityIndex(i => clamp(i + delta, 0, Math.max(0, identities.length - 1)));
  const regenerate = () => setGenerated(generatePassword({ length: 20 }));
  const goto = next => {
    // Entering a text step starts from what that step already holds, so
    // back/forward never loses typing.
    if (next >= 1 && next <= 3) setField(form[names[next - 1]] ?? '');
    setStep(next);
  };
  const advance = () => {
    if (step === 0) { goto(1); return; }
    if (step >= 1 && step <= 3) {
      const name = names[step - 1];
      const nextForm = { ...form, [name]: field.trim() };
      setForm(nextForm);
      if (step + 1 <= 3) setField(nextForm[names[step]] ?? '');
      setStep(step + 1);
      return;
    }
    if (step === 4) {
      onCreate({ ...form, identity: identities[identityIndex] ?? null, password: generated.password });
    }
  };
  const back = () => {
    if (step === 0) { onClose(); return; }
    if (step >= 1 && step <= 3) setForm(f => ({ ...f, [names[step - 1]]: field.trim() }));
    goto(step - 1);
  };
  useInput((input, key) => {
    if (key.escape) { back(); return; }
    if (step === 0) {
      if (key.downArrow || key.rightArrow || input === 'j' || input === 'l') { shiftType(1); return; }
      if (key.upArrow || key.leftArrow || input === 'k' || input === 'h') { shiftType(-1); return; }
      if (key.return) advance();
      return;
    }
    if (step >= 1 && step <= 3) {
      if (key.return) { advance(); return; }
      if (key.backspace || key.delete) { setField(v => v.slice(0, -1)); return; }
      if (key.ctrl && input === 'u') { setField(''); return; }
      if (input && !key.ctrl && !key.meta) setField(v => v + input.replace(/[\x00-\x1f\x7f]/gu, ''));
      return;
    }
    if (step === 4) {
      if (key.downArrow || input === 'j') { shiftIdentity(1); return; }
      if (key.upArrow || input === 'k') { shiftIdentity(-1); return; }
      if (input === 'g' || input === 'r') { regenerate(); return; }
      if (key.return) advance();
    }
  });
  const steps = ['type', 'title', 'website', 'folder', 'review'];
  const typeRow = step === 0
    ? B({ flexDirection: 'row', flexWrap: 'wrap' },
      T({ ...c('mute') }, 'type     '),
      ...types.map(type => h(Hit, {
        key: type, marginRight: 1,
        onClick: event => { setForm(f => ({ ...f, type })); if (event.double) advance(); },
      }, T(type === form.type ? { inverse: true, bold: true, ...c('focus') } : { ...c('mute') }, ` ${TYPE_GLYPH[type]} ${TYPE_NAME[type]} `))))
    : B(null, T({ ...c('mute') }, 'type     '), T({ bold: true, ...c('focus') }, `${TYPE_GLYPH[form.type]} ${TYPE_NAME[form.type]}`));
  const textRow = (index, label, fallback) => B(null,
    T({ ...c('mute') }, label),
    step === index + 1 ? T(null, field, T({ ...c('focus') }, '▏')) : T(form[names[index]] ? null : c('mute'), form[names[index]] || fallback));
  const needsPassword = ['login', 'signup-pending'].includes(form.type);
  return h(Sheet, {
    title: `${keyTypes ? 'New key' : 'New entry'} · ${step + 1}/5 ${steps[step]}`, c, width, onClose,
    footer: [
      { k: 'Esc', label: step > 0 ? 'back' : 'cancel', run: back },
      { k: '⏎', label: step === 4 ? 'create' : 'next', run: advance },
      step === 0 ? { k: '←→', label: 'type' } : null,
      step === 4 && needsPassword ? { k: 'r', label: 'regenerate', run: regenerate } : null,
      step === 4 && identities.length > 1 && !keyTypes ? { k: 'j/k', label: 'identity' } : null,
    ],
  },
    typeRow,
    textRow(0, 'title    ', 'Untitled'),
    textRow(1, 'website  ', '— none —'),
    textRow(2, 'folder   ', 'Unfiled (root)'),
    step === 4 ? B({ flexDirection: 'column', marginTop: 1 },
      keyTypes ? B(null, T({ ...c('mute') }, 'secret   '), T({ ...c('mute') }, `${KEY_SECRET_FIELD[form.type]}, empty: add it after creating`))
      : form.type === 'email-identity' ? null : h(Hit, { onWheel: event => shiftIdentity(event.wheel), onClick: () => shiftIdentity(1) },
        T({ ...c('mute') }, 'user     '),
        identities.length > 0
          ? T(null, `${identities[identityIndex]?.title} `,
            T({ ...c('mute') }, identities[identityIndex]?.usernameMasked ?? ''),
            identities.length > 1 ? T({ ...c('mute') }, `  ${identityIndex + 1}/${identities.length}`) : '')
          : T({ ...c('mute') }, 'no identity stored — username left empty')),
      needsPassword ? B(null, T({ ...c('mute') }, 'password '), T({ ...c('secret') }, MASK), T({ ...c('mute') }, '  generated  '), h(EntropyBar, { bits: generated.entropyBits, c })) : null) : null);
}

// Guided creation for the personal types. One form, one cursor: the
// schema's own field names are the rows, every one of them optional, and
// a value stays hidden while it is typed unless the human asks to see it
// (^R). The vault stores all of them protected regardless of what any
// generic editor asks for, so nothing here can opt a personal value into
// a plain KDBX field.
// ADDRSUGGEST01431 round 2 (F2): with `addresses` ({ read }), a new record's address field (a card's or bank account's
// billing address, an address's own place fields) lists the saved addresses while the cursor is on it, before typing;
// typing narrows it; ↓ enters the list, ↑↓ move, ⏎ takes the row (the one line, or every part of the place); Tab and
// ⇧Tab still move between fields. Nothing is saved until ^S, as before.
function PersonalFormSheet({ c, width, initialType, maxRows, onClose, onCreate, types = PERSONAL_TYPES, heading = 'New personal record',
  hint = 'Use distinct names: Travel Visa, Home billing, Work shipping. Values stay protected.', initialValues, addresses = null }) {
  const PERSONAL_TYPE_ROWS = types.map(item => ({ type: item, label: PERSONAL_ENTRY_SCHEMAS[item].label }));
  const chooseFirst = !types.includes(initialType);
  const [stage, setStage] = useState(chooseFirst ? 'type' : 'form');
  const [type, setType] = useState(types.includes(initialType) ? initialType : types[0]);
  // ADDRSUGGEST01431: "New address…" opens this form with what the person typed already in line 1.
  const [values, setValues] = useState(() => ({ ...(initialValues ?? {}) }));
  const [cursor, setCursor] = useState(0);
  const [show, setShow] = useState(false);
  const [pulse, setPulse] = useState('⠶');
  const schema = PERSONAL_ENTRY_SCHEMAS[type];
  const rows = useMemo(
    () => [{ key: 'Title', label: 'title', plain: true }, ...schema.fields.map(label => ({ key: label, label }))],
    [schema]);
  const at = clamp(cursor, 0, rows.length - 1);
  const row = rows[at];
  const valueOf = key => values[key] ?? '';
  const title = valueOf('Title').trim();
  const filled = schema.fields.filter(label => valueOf(label).trim().length > 0);
  const ready = title.length > 0 && filled.length > 0;
  const edit = update => {
    setValues(current => ({ ...current, [row.key]: update(current[row.key] ?? '') }));
    setPulse(randomPulse());
  };
  const save = () => {
    if (!ready) return;
    onCreate({
      type,
      title,
      fields: schema.fields
        .filter(label => valueOf(label).trim().length > 0)
        .map(label => ({ label, value: valueOf(label), secret: true })),
    });
  };
  const sources = useAddressSources(addresses);
  const [pick, setPick] = useState(-1);
  const [said, setSaid] = useState(null);
  const [filledFrom, setFilledFrom] = useState(null);
  const target = stage === 'form' && addresses ? addressFieldTarget(type, row.key) : null;
  const choices = target && sources ? addressSuggestionRows({ ...sources, query: valueOf(row.key) }) : [];
  const take = item => {
    if (item.locked) { setSaid(LOCKED_CHOICE(item)); return; }
    // In a form being filled, "New address…" is the address typed here: it is saved with this record.
    if (item.key === NEW_ADDRESS_KEY) { setSaid(NEW_HERE); setPick(-1); return; }
    setValues(current => (target.fill === 'line' ? { ...current, [row.key]: item.oneLine }
      : { ...current, ...Object.fromEntries(ADDRESS_PLACE_PARTS.filter(part => schema.fields.includes(part)).map(part => [part, item.parts[part] ?? ''])) }));
    setFilledFrom(item); setPick(-1); setSaid(null); setPulse(randomPulse());
  };
  const move = delta => { setCursor(current => clamp(current + delta, 0, rows.length - 1)); setShow(false); setPick(-1); setSaid(null); };
  const shiftType = delta => setType(current => types[(types.indexOf(current) + delta + types.length) % types.length]);
  useInput((input, key) => {
    if (stage === 'type') {
      if (key.escape) { onClose(); return; }
      if (key.downArrow || key.rightArrow) { shiftType(1); return; }
      if (key.upArrow || key.leftArrow) { shiftType(-1); return; }
      if (key.return) { setValues({}); setCursor(0); setStage('form'); }
      return;
    }
    if (key.escape) { if (chooseFirst) setStage('type'); else onClose(); return; }
    if (key.ctrl && input === 's') { save(); return; }
    if (key.ctrl && input === 'r') { if (!row.plain) setShow(current => !current); return; }
    // The saved addresses of an address field: ↓ enters and moves down the list, ↑ moves up and back out of it.
    if (choices.length && !key.tab && key.downArrow) { setPick(current => Math.min(choices.length - 1, current + 1)); setSaid(null); return; }
    if (choices.length && !key.tab && key.upArrow && pick >= 0) { setPick(current => current - 1); setSaid(null); return; }
    if (key.return && pick >= 0 && choices[pick]) { take(choices[pick]); return; }
    if (key.upArrow || (key.tab && key.shift)) { move(-1); return; }
    if (key.downArrow || key.tab) { move(1); return; }
    if (key.return) { if (at === rows.length - 1) save(); else move(1); return; }
    if (key.backspace || key.delete) { edit(value => value.slice(0, -1)); setPick(-1); return; }
    if (key.ctrl && input === 'u') { edit(() => ''); setPick(-1); return; }
    if (input && !key.ctrl && !key.meta) {
      const clean = input.replace(/[\x00-\x1f\x7f]/gu, '');
      if (clean) { edit(value => value + clean); setPick(-1); }
    }
  });
  const inner = width - 6;
  if (stage === 'type') {
    return h(Sheet, {
      title: heading, c, width, onClose,
      footer: [{ k: '⏎', label: 'continue', run: () => { setValues({}); setCursor(0); setStage('form'); } },
        { k: '↑↓', label: 'kind' }, { k: 'Esc', label: 'cancel', run: onClose }],
    },
      ...PERSONAL_TYPE_ROWS.map(option => h(Hit, {
        key: option.type, height: 1, width: inner,
        backgroundColor: option.type === type && !c.mono ? c.bg('sel') : undefined,
        onClick: event => { setType(option.type); if (event.double) { setValues({}); setCursor(0); setStage('form'); } },
      }, T({ inverse: option.type === type && c.mono },
        T({ ...c(option.type === type ? 'focus' : 'mute') }, ` ${TYPE_GLYPH[option.type]} `),
        T({ bold: option.type === type }, fit(option.label, Math.max(4, inner - 4)))))),
      B({ marginTop: 1 }, T({ ...c('mute') }, hint)));
  }
  // Window the rows around the cursor so a ten-field address still fits
  // a short terminal (and its saved addresses under it).
  const listShown = target ? 5 : 0;
  const visible = Math.max(3, Math.min(rows.length, maxRows - (target ? listShown + 3 : 0)));
  const from = clamp(at - Math.floor(visible / 2), 0, Math.max(0, rows.length - visible));
  const labelW = Math.min(18, Math.max(...rows.map(item => [...item.label].length)) + 1);
  const valueW = Math.max(6, inner - labelW - 1);
  return h(Sheet, {
    title: `New ${schema.label.toLowerCase()} · ${filled.length} of ${schema.fields.length} filled`, c, width, onClose,
    footer: [
      { k: '^S', label: ready ? 'save' : 'save (needs title + a field)', run: save, tone: ready ? undefined : 'mute' },
      target ? { k: '↓', label: 'saved addresses' } : null,
      { k: target ? 'Tab' : '↑↓', label: 'field' },
      row.plain ? null : { k: '^R', label: show ? 'hide' : 'show', run: () => setShow(current => !current) },
      { k: 'Esc', label: chooseFirst ? 'back' : 'cancel', run: () => (chooseFirst ? setStage('type') : onClose()) },
    ].filter(Boolean),
  },
    ...rows.slice(from, from + visible).map((item, offset) => {
      const index = from + offset;
      const here = index === at;
      const text = valueOf(item.key);
      let valueNode;
      if (item.plain) {
        valueNode = here
          ? T(null, fit(text, valueW - 1), T({ ...c('focus') }, '▏'))
          : T({ ...c(text ? null : 'mute') }, fit(text || '— required —', valueW));
      } else if (here && show) {
        valueNode = T(null, h(SecretText, { c, value: fit(text, valueW - 1) }), T({ ...c('focus') }, '▏'));
      } else if (here) {
        valueNode = T(null, T({ ...c('secret') }, text.length > 0 ? pulse : '⠶'), T({ ...c('focus') }, '▏'),
          T({ ...c('mute') }, fit('  hidden · ^R shows', Math.max(0, valueW - 2))));
      } else {
        valueNode = T({ ...c(text.length > 0 ? 'secret' : 'mute') }, fit(text.length > 0 ? 'entered' : '—', valueW));
      }
      return h(Hit, {
        key: item.key, height: 1, width: inner, flexDirection: 'row',
        backgroundColor: here && !c.mono ? c.bg('sel') : undefined,
        onClick: () => { setCursor(index); setShow(false); },
      },
        B({ width: labelW, flexShrink: 0 },
          T({ ...c(here ? 'focus' : 'mute'), bold: here }, fit(item.label, labelW))),
        B({ width: valueW, flexShrink: 0 }, valueNode));
    }),
    rows.length > visible
      ? B({ marginTop: 1 }, T({ ...c('mute') }, `field ${at + 1} of ${rows.length}`))
      : null,
    target ? h(AddressChoices, { c, inner, rows: choices, pick, reading: !sources, said, shown: listShown,
      heading: valueOf(row.key) ? 'Saved addresses matching what you typed' : 'Saved addresses (↓ to choose)',
      note: filledFrom ? `Filled from ${filledFrom.title}: ${filledFrom.oneLine}` : null,
      onTake: (item, index) => { setPick(index); take(item); } }) : null);
}

// New OAuth account: provider, an optional label, and the sign-in the
// account uses — typed here (the password stays blind) or an existing
// saved login of that provider, chosen by its title and masked user. The
// backend writes both records under Identities/OAuth/<Provider>; this sheet
// only collects them. Save and Save-and-connect are separate, explicit
// buttons: nothing here opens a browser unless the second one is pressed.
const OAUTH_ROWS_LABEL = Object.freeze({
  provider: 'provider', label: 'label', source: 'sign-in', username: 'email/user', password: 'password', saved: 'saved login',
});
function OAuthAccountSheet({ c, width, providers, initialProvider, listLogins, readOnly, onClose, onSave }) {
  const [provider, setProvider] = useState(
    providers.some(row => row.id === initialProvider) ? initialProvider : providers[0]?.id);
  const [label, setLabel] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [source, setSource] = useState('new');
  const [savedIndex, setSavedIndex] = useState(0);
  const [cursor, setCursor] = useState(0);
  const [show, setShow] = useState(false);
  const [pulse, setPulse] = useState('⠶');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const logins = useMemo(() => {
    try { return listLogins(provider) ?? []; } catch { return []; }
  }, [listLogins, provider]);
  const useSaved = source === 'saved' && logins.length > 0;
  const rows = [
    'provider', 'label', ...(logins.length > 0 ? ['source'] : []),
    ...(useSaved ? ['saved'] : ['username', 'password']), 'save', 'connect',
  ];
  const at = clamp(cursor, 0, rows.length - 1);
  const row = rows[at];
  const chosen = useSaved ? logins[clamp(savedIndex, 0, logins.length - 1)] : null;
  const ready = !busy && !readOnly && Boolean(provider)
    && (useSaved ? Boolean(chosen) : username.trim().length > 0 && password.length > 0);
  const providerLabel = providers.find(item => item.id === provider)?.label ?? 'provider';
  // A password typed for one provider or sign-in source is never carried
  // to another: changing either empties it and hides it again.
  const forgetPassword = () => { setPassword(''); setShow(false); };
  const chooseProvider = id => {
    if (id !== provider) forgetPassword();
    setProvider(id);
    setSavedIndex(0);
    setError(null);
  };
  const shiftProvider = delta => {
    const index = providers.findIndex(item => item.id === provider);
    chooseProvider(providers[(index + delta + providers.length) % providers.length].id);
  };
  const chooseSource = id => {
    if (id !== source) forgetPassword();
    setSource(id);
    setError(null);
  };
  const submit = async connect => {
    if (!ready) {
      setError(readOnly ? 'This vault is read-only. Nothing was saved.'
        : useSaved ? 'Choose a saved login.' : 'Enter the account name and password, or choose a saved login.');
      return;
    }
    const input = useSaved
      ? { provider, label: label.trim(), credentialEntryId: chosen.id }
      : { provider, label: label.trim(), username: username.trim(), password };
    // The typed password leaves the form the moment it is handed over;
    // a failed save asks for it again rather than keeping it around.
    setPassword('');
    setShow(false);
    setBusy(true);
    setError(null);
    try {
      await onSave(input, { connect });
    } catch (failure) {
      setBusy(false);
      setError(safeFlowMessage(failure));
    }
  };
  const move = delta => { setCursor(current => clamp(current + delta, 0, rows.length - 1)); setShow(false); };
  const editText = update => {
    if (row === 'label') setLabel(value => update(value).slice(0, 128));
    else if (row === 'username') setUsername(value => update(value).slice(0, 512));
    else if (row === 'password') { setPassword(value => update(value).slice(0, 8192)); setPulse(randomPulse()); }
    setError(null);
  };
  useInput((input, key) => {
    if (busy) return;
    if (key.escape) { onClose(); return; }
    if (key.ctrl && input === 's') { void submit(false); return; }
    if (key.ctrl && input === 'r') { if (row === 'password') setShow(value => !value); return; }
    if (key.upArrow || (key.tab && key.shift)) { move(-1); return; }
    if (key.downArrow || key.tab) { move(1); return; }
    if (key.return) {
      if (row === 'save') void submit(false);
      else if (row === 'connect') void submit(true);
      else move(1);
      return;
    }
    if (row === 'provider' && (key.leftArrow || key.rightArrow || input === ' ')) { shiftProvider(key.leftArrow ? -1 : 1); return; }
    if (row === 'source' && (key.leftArrow || key.rightArrow || input === ' ')) { chooseSource(source === 'new' ? 'saved' : 'new'); return; }
    if (row === 'saved' && (key.leftArrow || key.rightArrow || input === ' ' || input === 'j' || input === 'k')) {
      const delta = key.leftArrow || input === 'k' ? -1 : 1;
      setSavedIndex(index => (index + delta + logins.length) % Math.max(1, logins.length));
      return;
    }
    if (!['label', 'username', 'password'].includes(row)) return;
    if (key.backspace || key.delete) { editText(value => value.slice(0, -1)); return; }
    if (key.ctrl && input === 'u') { editText(() => ''); return; }
    if (input && !key.ctrl && !key.meta) {
      const clean = input.replace(/[\x00-\x1f\x7f]/gu, '');
      if (clean) editText(value => value + clean);
    }
  });
  const inner = width - 6;
  const labelW = 12;
  const valueW = Math.max(6, inner - labelW);
  const line = (name, index, valueNode) => {
    const here = index === at;
    return h(Hit, {
      key: name, height: 1, width: inner, flexDirection: 'row',
      backgroundColor: here && !c.mono ? c.bg('sel') : undefined,
      onClick: () => { setCursor(index); setShow(false); },
    },
      B({ width: labelW, flexShrink: 0 }, T({ inverse: here && c.mono, ...c(here ? 'focus' : 'mute'), bold: here }, fit(OAUTH_ROWS_LABEL[name], labelW))),
      B({ width: valueW, flexShrink: 0, flexDirection: 'row', overflow: 'hidden' }, valueNode));
  };
  const caret = on => (on ? T({ ...c('focus') }, '▏') : '');
  const nodes = rows.map((name, index) => {
    const here = index === at;
    if (name === 'provider') {
      return line(name, index, B({ flexDirection: 'row' }, ...providers.map(item => h(Hit, {
        key: item.id, flexShrink: 0, marginRight: 1,
        onClick: () => { setCursor(index); chooseProvider(item.id); },
      }, T(item.id === provider ? { inverse: true, bold: true, ...c('focus') } : { ...c('mute') }, item.label)))));
    }
    if (name === 'label') {
      return line(name, index, T(null, label ? T(null, fit(label, Math.max(1, valueW - 1)).trimEnd())
        : T({ ...c('mute') }, here ? '' : `optional · ${providerLabel} - <account>`), caret(here)));
    }
    if (name === 'source') {
      const option = (id, text) => h(Hit, {
        key: id, flexShrink: 0, marginRight: 1, onClick: () => { setCursor(index); chooseSource(id); },
      }, T(source === id ? { inverse: true, bold: true, ...c('focus') } : { ...c('mute') }, text));
      return line(name, index, B({ flexDirection: 'row' }, option('new', 'New login'), option('saved', `Saved (${logins.length})`)));
    }
    if (name === 'username') {
      return line(name, index, T(null, username ? T(null, fit(username, Math.max(1, valueW - 1)).trimEnd())
        : T({ ...c('mute') }, here ? '' : 'required'), caret(here)));
    }
    if (name === 'password') {
      let node;
      if (here && show) node = T(null, h(SecretText, { c, value: fit(password, Math.max(1, valueW - 1)).trimEnd() }), caret(true));
      else if (here) node = T(null, T({ ...c('secret') }, password.length > 0 ? pulse : '⠶'), caret(true), T({ ...c('mute') }, '  hidden · ^R shows'));
      else node = T({ ...c(password.length > 0 ? 'secret' : 'mute') }, password.length > 0 ? 'entered' : 'required');
      return line(name, index, node);
    }
    if (name === 'saved') {
      return line(name, index, chosen
        ? T(null, T({ bold: here }, `${chosen.title} `), T({ ...c('mute') }, chosen.usernameMasked ?? ''),
          logins.length > 1 ? T({ ...c('mute') }, `  ${clamp(savedIndex, 0, logins.length - 1) + 1}/${logins.length} ←→`) : '')
        : T({ ...c('mute') }, 'none'));
    }
    const connect = name === 'connect';
    return h(Hit, {
      key: name, height: 1, width: inner, flexDirection: 'row', marginTop: connect ? 0 : 1,
      onClick: () => { setCursor(index); void submit(connect); },
    },
      B({ width: labelW, flexShrink: 0 }, T({ ...c('focus') }, here ? '  › ' : '    ')),
      T(here ? { inverse: true, bold: true, ...c(ready ? 'focus' : 'mute') } : { ...c(ready ? 'focus' : 'mute') },
        connect ? ' Save and connect ' : ' Save '),
      T({ ...c('mute') }, connect ? '  opens a window' : '  no browser'));
  });
  return h(Sheet, {
    title: busy ? 'New OAuth account · saving…' : `New ${providerLabel} account`, c, width, onClose: busy ? undefined : onClose,
    tone: readOnly ? 'warn' : undefined,
    footer: [
      { k: '^S', label: 'save', run: () => { void submit(false); } },
      { k: '↑↓', label: 'field' },
      row === 'password' ? { k: '^R', label: show ? 'hide' : 'show', run: () => setShow(value => !value) } : null,
      { k: 'Esc', label: 'cancel', run: () => { if (!busy) onClose(); } },
    ],
  },
    ...nodes,
    error ? B({ marginTop: 1 }, T({ ...c('danger'), wrap: 'truncate-end' }, `✕ ${error}`))
      : readOnly ? B({ marginTop: 1 }, T({ ...c('warn'), wrap: 'truncate-end' }, 'Read-only vault — nothing can be saved.')) : null);
}

// A checklist/radio menu (sort order, search options).
function MenuSheet({ c, width, title, items, onClose, onPick, closeOnPick = true, note }) {
  const choosable = items.map((item, index) => (item.kind === 'label' ? -1 : index)).filter(i => i >= 0);
  const [cursor, setCursor] = useState(() => {
    const active = items.findIndex(item => item.checked && item.kind !== 'label');
    return active >= 0 ? active : choosable[0] ?? 0;
  });
  const move = delta => {
    const at = choosable.indexOf(cursor);
    setCursor(choosable[clamp(at + delta, 0, choosable.length - 1)] ?? cursor);
  };
  const pick = index => {
    const item = items[index];
    if (!item || item.kind === 'label') return;
    onPick(item);
    if (closeOnPick) onClose();
  };
  useInput((input, key) => {
    if (key.escape || input === 'q') { onClose(); return; }
    if (key.downArrow || input === 'j') { move(1); return; }
    if (key.upArrow || input === 'k') { move(-1); return; }
    if (key.return || input === ' ') { pick(cursor); }
  });
  const inner = width - 6;
  return h(Sheet, { title, c, width, onClose },
    ...items.map((item, index) => {
      if (item.kind === 'label') return B({ key: `l${index}`, marginTop: index === 0 ? 0 : 1 }, T({ ...c('mute') }, item.label));
      const selected = index === cursor;
      const mark = item.checked ? '✓' : ' ';
      return h(Hit, { key: item.id, height: 1, width: inner, backgroundColor: selected && !c.mono ? c.bg('sel') : undefined, onClick: () => { setCursor(index); pick(index); } },
        T({ inverse: selected && c.mono },
          T({ ...c('focus') }, ` ${mark} `),
          T({ bold: selected }, fit(item.label, Math.max(4, inner - 4))), ' '));
    }),
    note ? B({ marginTop: 1 }, T({ ...c('mute') }, note)) : null);
}

function VerificationSheet({ c, width, initial, onClose, onSave }) {
  const [policy, setPolicy] = useState(() => ({ ...initial, methods: [...initial.methods] }));
  const [cursor, setCursor] = useState(0);
  const [error, setError] = useState('');
  const methods = [...policy.methods, ...['chat', 'window'].filter(method => !policy.methods.includes(method))];
  const labels = { chat: 'In chat', window: 'In a verification window' };
  const saveAt = 4;
  const toggle = index => {
    setError('');
    if (index === 0) setPolicy(value => ({ ...value, enabled: !value.enabled }));
    else if (index === 1 || index === 2) {
      const method = methods[index - 1];
      if (policy.methods.length === 1 && policy.methods.includes(method)) {
        setError('Keep one method selected. Turn help off to stop requests.'); return;
      }
      setPolicy(value => ({ ...value, methods: value.methods.includes(method)
        ? value.methods.filter(item => item !== method) : [...value.methods, method] }));
    } else if (index === saveAt) onSave(policy);
    else setPolicy(value => ({ ...value, window: value.window === 'ask' ? 'auto' : 'ask' }));
  };
  const move = (method, delta) => {
    const index = policy.methods.indexOf(method), target = index + delta;
    if (index < 0 || target < 0 || target >= policy.methods.length) return;
    const ordered = [...policy.methods];
    [ordered[index], ordered[target]] = [ordered[target], ordered[index]];
    setPolicy(value => ({ ...value, methods: ordered }));
    setCursor(target + 1);
  };
  useInput((input, key) => {
    if (key.escape || input === 'q') { onClose(); return; }
    if (input === 's') { onSave(policy); return; }
    if (key.downArrow || input === 'j') { setCursor(value => Math.min(saveAt, value + 1)); return; }
    if (key.upArrow || input === 'k') { setCursor(value => Math.max(0, value - 1)); return; }
    if ((input === '[' || key.leftArrow) && (cursor === 1 || cursor === 2)) { move(methods[cursor - 1], -1); return; }
    if ((input === ']' || key.rightArrow) && (cursor === 1 || cursor === 2)) { move(methods[cursor - 1], 1); return; }
    if (key.return || input === ' ') toggle(Math.min(cursor, saveAt));
  });
  const row = (index, label, extra) => B({ key: index, flexDirection: 'row' },
    h(Hit, { flexGrow: 1, onClick: () => { setCursor(index); toggle(index); } },
      T({ inverse: cursor === index && c.mono, ...(cursor === index ? c('focus') : {}) }, fit(`${cursor === index ? '›' : ' '} ${label}`, width - (extra ? 24 : 8)))), extra);
  return h(Sheet, { title: 'Verification consent', c, width, onClose,
    footer: [{ k: '↑↓', label: 'choose' }, { k: '⏎', label: 'change' }, { k: '[ ]', label: 'preference' }, { k: 's', label: 'save', run: () => onSave(policy) }, { k: 'Esc', label: 'cancel', run: onClose }] },
  T({ ...c('mute'), wrap: 'wrap' }, 'For remaining puzzles in new sessions. Simple checkbox, hold and wait checks stay automatic.'),
  B({ marginTop: 1 }, row(0, `${policy.enabled ? '[✓]' : '[ ]'} Allow verification help`)),
  B({ marginTop: 1 }, T({ bold: true }, 'Ways I can help')),
  ...methods.map((method, index) => {
    const rank = policy.methods.indexOf(method), selected = rank >= 0;
    return row(index + 1, `${selected ? '[✓]' : '[ ]'} ${selected ? `${rank + 1}.` : '— '} ${labels[method]}`,
      selected && policy.methods.length > 1 ? B({ flexDirection: 'row' },
        h(Chip, { c, label: rank === 0 ? '↓ later' : '↑ earlier', run: () => move(method, rank === 0 ? 1 : -1) })) : null);
  }),
  T({ ...c('mute'), wrap: 'wrap' }, 'Order is a preference. The agent can use another selected method when it fits better.'),
  B({ marginTop: 1 }, T({ bold: true, wrap: 'wrap' }, 'Before APC opens a browser window on my screen'),
    row(3, policy.window === 'ask' ? 'Ask me first' : 'Allow opening without asking')),
  B({ marginTop: 1 }, row(saveAt, 'Save changes')),
  error ? T({ ...c('warn'), wrap: 'wrap' }, error) : T({ ...c('mute'), wrap: 'wrap' }, policy.enabled
    ? 'Turning help off keeps your methods and window permission.' : 'Help is off. These choices are saved for when you turn it on.'));
}

const relayRequestKey = row => JSON.stringify([row.id, row.expect]);
const relayExpiry = row => typeof row.expiresAt === 'number' ? row.expiresAt : Date.parse(row.expiresAt);
const relayLive = row => Number.isFinite(relayExpiry(row)) && relayExpiry(row) > Date.now();
const relayDestination = row => row.display.tidy === true ? (row.display.lines.find(line => line.startsWith('Saved entry: '))?.slice(13) ?? 'a saved entry')
  : row.display.lines.find(line => line.startsWith('Destination: '))?.slice(13) ?? 'Unknown destination';

const canReview = (snapshot, request) => request?.display.unreviewable !== true && (snapshot.pinSet || request?.display.pinRequired === false);
// PET0912: a line that must be read whole (a change to a saved entry, its site line). A word wider than the pane is
// carried over onto further lines in full; wrapWords alone would cut it.
export function wrapWhole(value, width) {
  const limit = Math.max(1, width);
  const pieces = String(value ?? '').split(/\s+/u).flatMap(word => {
    const parts = []; let rest = word;
    while (textWidth(rest) > limit) { let cut = Math.min(rest.length, limit); while (cut > 1 && textWidth(rest.slice(0, cut)) > limit) cut -= 1; parts.push(rest.slice(0, cut)); rest = rest.slice(cut); }
    return [...parts, rest];
  });
  return wrapWords(pieces.join(' '), limit);
}

function RelayTab({ c, layout, snapshot, error, sheet, openRequest, managePayments, declineRequest, undoChange, actionsRef }) {
  const [selected, setSelected] = useState(null), [top, setTop] = useState(0);
  const positions = useRef(new Map()), lineCount = useRef(0);
  const visible = Math.max(1, layout.bodyH - 3);
  const requests = snapshot.requests.filter(relayLive);
  const row = requests.find(item => relayRequestKey(item) === selected);
  useEffect(() => { if (selected && !row) { setSelected(null); setTop(0); } }, [selected, row]);
  const choose = item => {
    const key = relayRequestKey(item), line = positions.current.get(key) ?? 0;
    setSelected(key);
    setTop(value => line < value ? line : line >= value + visible ? line - visible + 1 : value);
  };
  const act = action => {
    if (sheet) return;
    const index = requests.findIndex(item => relayRequestKey(item) === selected);
    if (action === 'next' || action === 'previous') {
      const next = requests[clamp(index + (action === 'next' ? 1 : -1), 0, requests.length - 1)];
      if (next) choose(next);
    } else if (action === 'approve' && row && !error && canReview(snapshot, row)) openRequest(row);
    else if (action === 'down') setTop(value => Math.min(Math.max(0, lineCount.current - visible), value + Math.max(1, layout.bodyH - 5)));
    else if (action === 'up') setTop(value => Math.max(0, value - Math.max(1, layout.bodyH - 5)));
  };
  actionsRef.current = act;
  useInput((input, key) => {
    if (sheet || key.ctrl || key.meta) return;
    if (key.downArrow || input === 'j') act('next');
    else if (key.upArrow || input === 'k') act('previous');
    else if (key.return) act('approve');
    else if (input === 'm' && snapshot.rememberedPayments?.length && !error) managePayments();
    else if (input === 'd' && (row?.display.tidy === true || row?.display.import) && !error) declineRequest?.(row);
    else if (input === 'u' && snapshot.entryChanges?.some(item => item.undoableHere) && !error) undoChange?.();
    else if (key.pageDown) act('down');
    else if (key.pageUp) act('up');
  });
  const lines = [], width = Math.max(1, layout.cols - 4);
  const note = (text, tone = 'mute', bold = false, whole = false) => {
    for (const line of (whole ? wrapWhole : wrapWords)(text, width)) lines.push({ node: T({ ...c(tone), bold }, ` ${line}`) });
  };
  note('Approve a specific request here. The PIN stays in this terminal.', 'mute');
  if (error) note(error, 'warn');
  if (!snapshot.pinSet && requests.some(item => !canReview(snapshot, item))) note('Set a Relay PIN in Engine settings for requests that require it.', 'warn');
  if (snapshot.rememberedPaymentsError) note(snapshot.rememberedPaymentsError, 'warn');
  if (snapshot.rememberedPayments?.length && !error) lines.push({ node: h(Chip, { c, k: 'm', label: 'Manage remembered payments…', run: managePayments, button: true }) });
  note(`Sessions: ${snapshot.sessions.map(item => `${item.label} (${item.pending})`).join(' · ') || 'none connected'}`);
  note(`Pending requests (${requests.length})`, 'focus', true);
  if (!requests.length) note('No requests need approval. This tab updates automatically.');
  positions.current = new Map();
  for (const item of requests) {
    const active = row === item;
    positions.current.set(relayRequestKey(item), lines.length);
    lines.push({ node: h(Hit, { key: relayRequestKey(item), width: layout.cols - 2, height: 1, onClick: () => choose(item) },
      T({ inverse: active && c.mono, ...(active ? c('focus') : c('mute')) }, fit(` ${active ? '›' : ' '} ${item.session} · ${item.display.action} · ${relayDestination(item)}`, layout.cols - 3))) });
  }
  note('');
  if (row) {
    note(`Selected: ${row.session} · ${row.display.action}`, 'focus', true);
    for (const line of row.display.lines) note(line, 'mute', false, row.display.whole === true);
    note(`Expires: ${new Date(relayExpiry(row)).toLocaleTimeString()}`);
    if (!error && canReview(snapshot, row)) lines.push({ node: h(Chip, { c, k: '⏎', label: row.display.tidy === true ? (row.display.pinRequired === false ? 'Confirm this change…' : 'Approve this change with PIN…')
      : row.display.pinRequired === false ? 'Review payment approval…' : 'Approve this request with PIN…', run: () => openRequest(row), button: true }) });
    if (!error && (row.display.tidy === true || row.display.import)) lines.push({ node: h(Chip, { c, k: 'd', label: row.display.import ? 'Not now (nothing is saved)' : 'Decline this change (nothing is changed)', run: () => declineRequest?.(row), button: true }) });
  } else if (requests.length) note('Select a request to review its source, destination and risk before approving.');
  // PET0912: what agents changed in the person's saved entries, with the exact before and after, and Undo.
  if (snapshot.entryChanges?.length) {
    note('');
    note(`Changes agents made to your saved entries (${snapshot.entryChanges.length})`, 'focus', true);
    if (!error && snapshot.entryChanges.some(item => item.undoableHere)) lines.push({ node: h(Chip, { c, k: 'u', label: 'Undo a change…', run: () => undoChange?.(), button: true }) });
    for (const change of snapshot.entryChanges) {
      note(`${change.changedAt} · ${change.requester} · entry ${change.entryId} · ${change.undone ? 'undone' : change.undoableHere ? 'can be undone here' : 'not undoable here (made on another computer or before the vault moved)'}`, 'mute', true, true);
      for (const line of change.lines) note(`  ${line}`, 'mute', false, true);
    }
  }
  lineCount.current = lines.length;
  return h(DetailPane, { c, width: layout.cols, height: layout.bodyH, focus: true, title: 'Relay', right: `${requests.length} pending`,
    lines, top, onScrollTo: setTop, onFocus: () => {}, footer: [T(c('mute'), ' j/k choose · Enter approve selected · PgUp/PgDn review all details'), ...(row?.display.tidy === true || snapshot.entryChanges?.length ? [T(c('mute'), ' · d decline a change · u undo a change')] : [])] });
}

function RelayPinSheet({ c, width, height, request, onClose, onSubmit }) {
  const [pin, setPin] = useState(''), [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [top, setTop] = useState(0);
  const needsPin = request.display.pinRequired !== false;
  const details = [`Session: ${request.session}`, ...request.display.lines]
    .flatMap(line => (request.display.whole === true ? wrapWhole : wrapWords)(line, Math.max(1, width - 6)));
  const visible = Math.max(2, height - 13);
  const submit = async () => {
    if (busy || !relayLive(request)) return;
    if (needsPin && !/^\d{4}$/u.test(pin)) { setError('Enter exactly four digits.'); return; }
    const value = pin; setPin(''); setBusy(true); setError('');
    // PET0912: a change to a saved entry offers no remembered permission, so its approval carries no such field at all.
    try { await onSubmit({ ...(needsPin ? { pin: value } : {}), ...(request.display.tidy === true ? {} : { rememberOrigin: remember }) }); }
    catch (failure) { setError(failure?.code === 'broker_pin_incorrect' ? 'Incorrect PIN. Try again.'
      : failure?.code === 'broker_pin_locked' ? 'Too many incorrect PIN attempts. Try again in five minutes.'
        : 'Approval failed or the request changed. Review the current request and try again.'); }
    finally { setBusy(false); }
  };
  useInput((input, key) => {
    if (key.escape) { onClose(); return; }
    if (busy || key.meta) return;
    if (key.pageDown) { setTop(value => Math.min(Math.max(0, details.length - visible), value + visible)); return; }
    if (key.pageUp) { setTop(value => Math.max(0, value - visible)); return; }
    if (input === 'm' && request.display.rememberLabel) { setRemember(value => !value); return; }
    if (key.return) { void submit(); return; }
    if (!needsPin) return;
    if (key.ctrl && input === 'u') { setPin(''); return; }
    if (key.backspace || key.delete) { setPin(value => value.slice(0, -1)); return; }
    if (!key.ctrl && /^\d+$/u.test(input)) setPin(value => (value + input).slice(0, 4));
  });
  return h(Sheet, { title: busy ? 'Approving request…' : 'Approve selected request', c, width, onClose,
    footer: [{ k: '⏎', label: busy ? 'waiting' : 'approve', run: busy ? undefined : () => { void submit(); } }, { k: 'Esc', label: 'cancel', run: onClose }] },
  T({ bold: true, ...c('focus') }, request.display.action),
  ...details.slice(top, top + visible).map((line, index) => T({ key: index, ...c('mute') }, line)),
  details.length > visible ? T(c('mute'), `PgUp/PgDn · details ${top + 1}–${Math.min(details.length, top + visible)} of ${details.length}`) : null,
  needsPin ? B({ marginTop: 1 }, T(null, 'Relay PIN: ', T(c('secret'), pin ? MASK : '____'), busy ? '' : T(c('focus'), ' ▏'))) : null,
  request.display.rememberLabel ? h(Hit, { onClick: () => { if (!busy) setRemember(value => !value); } },
    T(c('mute'), `[${remember ? '✓' : ' '}] ${request.display.rememberLabel} · m toggles`)) : null,
  error ? T(c('warn'), error) : needsPin ? T(c('mute'), 'The PIN is never shown or retained after submission.') : null);
}

function BrokerPinSheet({ c, width, clear, onClose, onSave }) {
  const [password, setPassword] = useState(''), [pin, setPin] = useState('');
  const [field, setField] = useState(0), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const submit = async () => {
    if (busy) return;
    if (!password) { setError('Enter the bound vault\'s master password.'); setField(0); return; }
    if (!clear && !/^\d{4}$/u.test(pin)) { setError('Enter exactly four digits for the new PIN.'); setField(1); return; }
    const masterPassword = password, newPin = clear ? null : pin;
    setPassword(''); setPin(''); setBusy(true); setError(''); setField(0);
    try { await onSave(newPin, masterPassword); }
    catch { setError('Could not verify the bound vault or save the PIN. Enter the master password again.'); }
    finally { setBusy(false); }
  };
  useInput((input, key) => {
    if (key.escape) { onClose(); return; }
    if (busy || key.meta) return;
    if (key.tab || key.downArrow || key.upArrow) { if (!clear) setField(value => 1 - value); return; }
    if (key.return) { if (!clear && field === 0) setField(1); else void submit(); return; }
    const update = field === 0 ? setPassword : setPin;
    if (key.ctrl && input === 'u') { update(''); return; }
    if (key.backspace || key.delete) { update(value => value.slice(0, -1)); return; }
    if (input && !key.ctrl) {
      const clean = input.replace(/[\x00-\x1f\x7f]/gu, '');
      if (field === 0) setPassword(value => (value + clean).slice(0, 8192));
      else if (/^\d+$/u.test(clean)) setPin(value => (value + clean).slice(0, 4));
    }
  });
  return h(Sheet, { title: clear ? 'Clear Relay PIN' : 'Configure Relay PIN', c, width, onClose,
    footer: [{ k: 'Tab', label: 'field' }, { k: '⏎', label: busy ? 'checking vault…' : clear ? 'verify and clear' : 'verify and save', run: busy ? undefined : () => { void submit(); } }, { k: 'Esc', label: 'cancel', run: onClose }] },
  T(c('mute'), 'A fresh master-password check of the bound KDBX vault is required, even when Broker is unlocked.'),
  B({ marginTop: 1 }, h(Hit, { onClick: () => { if (!busy) setField(0); } }, T(field === 0 ? c('focus') : c('mute'), `Master password: ${password ? MASK : '________'}${field === 0 ? ' ▏' : ''}`))),
  clear ? null : B({ marginTop: 1 }, h(Hit, { onClick: () => { if (!busy) setField(1); } }, T(field === 1 ? c('focus') : c('mute'), `New PIN: ${pin ? MASK : '____'}${field === 1 ? ' ▏' : ''}`))),
  B({ marginTop: 1 }, T(c(error ? 'warn' : 'mute'), error || 'Both values stay masked and are cleared on submit or cancel.')));
}

function ConfirmSheet({ c, width, title, lines, confirmLabel, onClose, onConfirm, tone = 'danger' }) {
  useInput((input, key) => {
    if (key.escape || input === 'n' || input === 'q') { onClose(); return; }
    // A destructive action needs the explicit y — a stray Enter never fires it.
    if (input === 'y' || (key.return && tone !== 'danger' && tone !== 'warn')) onConfirm();
  });
  return h(Sheet, {
    title, c, width, onClose, tone,
    footer: [
      { k: 'y', label: confirmLabel, run: onConfirm, tone },
      { k: 'n', label: 'keep it', run: onClose },
    ],
  }, ...lines.map((line, index) => T({ key: index, ...(index === 0 ? {} : c('mute')) }, line)));
}

// Destination picker for moving an entry.
function FolderPickerSheet({ c, width, title, folders, current, onClose, onPick, maxRows }) {
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);
  const options = useMemo(() => {
    const all = [{ path: '', label: 'Unfiled (root)' }, ...folders.map(f => ({ path: f, label: f.split('/').join(' › ') }))];
    return rankFilter(all, query, option => option.label);
  }, [folders, query]);
  const rows = Math.max(3, maxRows);
  const top = clamp(cursor - rows + 1, 0, Math.max(0, options.length - rows));
  useInput((input, key) => {
    if (key.escape) { onClose(); return; }
    if (key.return) { if (options[cursor]) onPick(options[cursor].path); return; }
    if (key.upArrow || (key.ctrl && input === 'p')) { setCursor(i => Math.max(0, i - 1)); return; }
    if (key.downArrow || (key.ctrl && input === 'n')) { setCursor(i => Math.min(options.length - 1, i + 1)); return; }
    if (key.backspace || key.delete) { setQuery(q => q.slice(0, -1)); setCursor(0); return; }
    if (input && !key.ctrl && !key.meta) { setQuery(q => q + input); setCursor(0); }
  });
  const inner = width - 6;
  return h(Sheet, {
    title, c, width, onClose,
    footer: [{ k: '⏎', label: 'move here', run: () => options[cursor] && onPick(options[cursor].path) }, { k: 'Esc', label: 'cancel', run: onClose }],
  },
    B(null, T({ bold: true, ...c('focus') }, `› ${query}`), T({ ...c('focus') }, '▏'), T({ ...c('mute') }, '   type to filter')),
    B({ flexDirection: 'column', marginTop: 1 },
      ...(options.length === 0 ? [T({ key: 'none', ...c('mute') }, 'no folder matches')] : []),
      ...options.slice(top, top + rows).map((option, offset) => {
        const index = top + offset;
        const here = option.path === current;
        return h(Hit, {
          key: option.path || '__root__', height: 1, width: inner,
          backgroundColor: index === cursor && !c.mono ? c.bg('sel') : undefined,
          onClick: event => { setCursor(index); if (event.double) onPick(option.path); },
        }, T({ inverse: index === cursor && c.mono, bold: index === cursor },
          fit(` ${option.label}${here ? '  (current)' : ''}`, inner)));
      })));
}

function TooSmall({ c, layout, unlock = false }) {
  return B({ width: layout.cols, height: layout.rows, flexDirection: 'column', alignItems: 'center', justifyContent: 'center' },
    unlock && layout.rows >= 26 ? B({ flexDirection: 'column', alignItems: 'center', marginBottom: 1 },
      ...protocolisLogo(Math.max(1, layout.cols - 4)).map((line, index) => T({ key: index, bold: true, ...c('focus') }, line)),
      T({ ...c('mute') }, fit(`APC broker · Application Protocol Compiler ${PACKAGE_VERSION}`, Math.max(1, layout.cols - 4)))) : null,
    T({ bold: true, ...c('warn') }, 'Terminal too small'),
    T({ ...c('mute') }, `Make it at least ${MIN_COLS} × ${MIN_ROWS} (now ${layout.cols} × ${layout.rows})`),
    T({ ...c('mute') }, 'q quit · Ctrl+L lock'));
}

// ---------------------------------------------------------------------------
// The three panes.

// The Broker's category tabs, pinned to the top of the folder column.
// They are a partition, not a filter stack: whatever is not an OAuth
// profile or a personal record is a password-manager entry, so no entry
// can fall out of every tab. Labels shorten before the strip wraps.
function CategoryTabs({ c, width, category, onCategory }) {
  const variants = [
    { pick: tab => tab.label, gap: '  ' },
    { pick: tab => tab.label, gap: ' ' },
    // TABS15: four tabs fit a 26-cell column as "Pass Accounts Wallet Keys"; the shortest names only where narrower.
    { pick: tab => tab.mid ?? tab.label, gap: ' ' },
    { pick: tab => tab.short, gap: ' ' },
  ];
  const widthOf = ({ pick, gap }) => 1 + CATEGORIES.reduce(
    (sum, tab, index) => sum + [...pick(tab)].length + (index > 0 ? gap.length : 0), 0);
  const { pick, gap } = variants.find(variant => widthOf(variant) <= width) ?? variants.at(-1);
  return h(Hit, { height: 1, width, flexDirection: 'row', flexShrink: 0, onClick: swallow },
    B({ width: 1, flexShrink: 0 }),
    ...CATEGORIES.flatMap((tab, index) => {
      const on = tab.id === category;
      const cell = h(Hit, {
        key: tab.id, flexShrink: 0, onClick: () => onCategory(tab.id),
      }, T(on ? { inverse: true, bold: true, ...c('focus') } : { ...c('mute') }, pick(tab)));
      return index === 0 ? [cell] : [B({ key: `${tab.id}-gap`, width: gap.length, flexShrink: 0 }), cell];
    }));
}

function TreePane({ c, width, height, focus, rows: allRows, cursorKey, top, onScrollTo, onPick, onToggle, onOpen, onFocus, category, onCategory }) {
  const rowW = width - 2;
  // The Recycle Bin rides the bottom edge, outside the scrolling rows.
  // The Profiles row rides directly above it (PROFILES35); both sit outside the scrolling rows.
  const binAt = allRows.at(-1)?.kind === 'bin' ? allRows.length - 1 : -1;
  const profilesAt = allRows.findIndex(row => row.kind === 'profiles');
  const pinnedAt = [profilesAt, binAt].filter(index => index >= 0);
  const pinned = pinnedAt.length > 0;
  const rows = pinned ? allRows.slice(0, Math.min(...pinnedAt) - (profilesAt < 0 ? 1 : 0)) : allRows;
  const visible = Math.max(1, height - 3 - pinnedAt.length);
  const maxTop = Math.max(0, rows.length - visible);
  const from = clamp(top, 0, maxTop);
  const countW = Math.max(1, ...allRows.map(row => (row.count === undefined ? 0 : String(row.count).length)));
  const lines = [];
  const indices = [];
  for (let index = from; index < Math.min(rows.length, from + visible); index += 1) indices.push(index);
  if (pinned) {
    while (indices.length < visible) indices.push(-1); // blank filler keeps the bin at the bottom
    indices.push(...pinnedAt);
  }
  for (const index of indices) {
    if (index === -1) { lines.push(B({ key: `pad${lines.length}`, height: 1 })); continue; }
    const row = allRows[index];
    if (row.kind === 'gap') { lines.push(B({ key: row.key, height: 1 })); continue; }
    if (row.kind === 'label') { lines.push(B({ key: row.key, height: 1 }, T({ ...c('mute') }, fit(`  ${row.label}`, rowW)))); continue; }
    if (row.kind === 'note') { lines.push(B({ key: row.key, height: 1 }, T({ ...c('mute') }, fit(`    ${row.label}`, rowW)))); continue; }
    const selected = row.key === cursorKey;
    const band = selected && !c.mono ? c.bg(focus ? 'sel' : 'selIdle') : undefined;
    let lead;
    let leadTone = 'mute';
    if (row.kind === 'folder') {
      lead = `${'  '.repeat(row.depth - 1)}${row.hasKids ? (row.expanded ? '▾' : '▸') : ' '} `;
    } else if (row.kind === 'all') { lead = '≡ '; leadTone = 'focus'; }
    else if (row.kind === 'type') { lead = `${TYPE_GLYPH[row.type] ?? '·'} `; leadTone = row.type === 'signup-pending' ? 'warn' : 'mute'; }
    else if (row.kind === 'tag') { lead = '# '; leadTone = row.tag === AGENT_TAG ? 'agent' : 'mute'; }
    else if (row.kind === 'bin') { lead = '⊘ '; }
    else if (row.kind === 'profiles') { lead = '○ '; }
    else lead = '  ';
    // bar · space · lead · name · space · count · space
    const nameW = Math.max(1, rowW - 2 - lead.length - 1 - countW - 1);
    const twistyEnd = row.kind === 'folder' ? 2 + lead.length : 0;
    lines.push(h(Hit, {
      key: row.key, height: 1, width: rowW, backgroundColor: band,
      onClick: event => {
        const onTwisty = row.kind === 'folder' && row.hasKids && event.localX >= 2 && event.localX < twistyEnd;
        onFocus();
        onPick(row.key);
        if (onTwisty || (event.double && row.hasKids)) onToggle(row);
        else if (event.double) onOpen();
      },
    }, T({ inverse: selected && c.mono },
      T({ ...c(focus ? 'focus' : 'mute') }, selected ? '▌' : ' '),
      ' ',
      T({ ...c(leadTone) }, lead),
      T({ bold: selected }, fit(row.label, nameW)),
      ' ',
      T({ ...c(selected ? 'focus' : 'mute') }, padStart(row.count ?? '', countW)),
      ' ')));
  }
  const scrollTo = next => onScrollTo(clamp(next, 0, maxTop));
  return h(Panel, {
    c, title: 'Folders', focus, width, height,
    onClick: onFocus,
    onWheel: event => scrollTo(from + event.wheel * 3),
    // The track starts below the pinned tab strip.
    scroll: { start: 1, track: visible, total: rows.length, visible, top: from, active: focus, onJump: scrollTo },
  }, h(CategoryTabs, { key: 'tabs', c, width: rowW, category, onCategory }), ...lines);
}


// Two rows per entry, like a desktop vault list: title (with type glyph,
// agent/TOTP flags, age) over the masked user or site and its folder.
function EntryItem({ c, item, width, selected, focus, showFolder, relativeTo, onClick }) {
  const { entry, titleHits, subHits } = item;
  const band = selected && !c.mono ? c.bg(focus ? 'sel' : 'selIdle') : undefined;
  const expired = isExpired(entry);
  // TABS15: agent ⇄, pending signup ⧖, passkey ⚿, two-factor ◷ (each one cell).
  const flags = entryFlags(entry);
  const flagW = (flags.length ? flags.length + 1 : 0) + (expired ? 2 : 0);
  const rank = Number.isSafeInteger(item.accountRank) ? String(item.accountRank) : '';
  const ageW = Math.max(4, rank.length + 1);
  // bar · space · glyph · space · title · flags · rank (Accounts) or age · space
  const person = entry.type === PROFILE_TYPE;
  const titleW = Math.max(4, width - 4 - flagW - ageW - 1 - (person ? 1 : 0));
  let folderLabel = '';
  if (showFolder && entry.folder !== relativeTo) {
    folderLabel = entry.folder ? entry.folder.split('/').pop() : 'Unfiled';
  }
  const folderW = folderLabel ? Math.min([...folderLabel].length, Math.floor((width - 6) * 0.45)) + 1 : 0;
  // bar · 3 spaces · subtitle · folder · space
  const subW = Math.max(1, width - 4 - folderW - 1);
  const mark = { bold: true, ...c('focus') };
  const bar = T({ ...c(focus ? 'focus' : 'mute') }, selected ? '▌' : ' ');
  const typeTone = entry.type === 'signup-pending' ? 'warn' : selected ? 'focus' : 'mute';
  return h(Hit, { flexDirection: 'column', width, height: 2, backgroundColor: band, onClick },
    B({ height: 1 }, T({ inverse: selected && c.mono },
      bar, ' ',
      T({ ...c(typeTone) }, person ? profileInitials(profileDisplayName(entry.title)).padEnd(2) : glyphOf(entry)), ' ',
      h(Marked, { text: person ? profileDisplayName(entry.title) : entry.title || '(untitled)', width: titleW, hits: titleHits, base: { bold: selected }, mark }),
      expired ? T({ ...c('warn') }, ' !') : '',
      flags.length ? T(null, ' ', ...flags.map((flag, index) => T({ key: index, ...c(flag.tone) }, flag.glyph))) : '',
      T({ ...c('mute') }, padStart(rank || ageOf(entry.deletedAt ?? entry.modifiedAt ?? entry.createdAt), ageW)),
      ' ')),
    B({ height: 1 }, T({ inverse: selected && c.mono },
      bar, person ? '    ' : '   ',
      h(Marked, { text: subtitleOf(entry), width: person ? Math.max(1, subW - 1) : subW, hits: subHits, base: c('mute'), mark }),
      folderLabel ? T({ ...c('mute') }, ` ${fit(folderLabel, folderW - 1)}`) : '',
      ' ')));
}

function ListPane(props) {
  const {
    c, width, height, focus, searchFocus, title, right, rightNode, query, sortLabel, items, top, visibleItems,
    selectedIndex, showFolder, relativeTo, onScrollTo, onSelect, onOpen, onSearchClick, onOptions, onSortMenu, onNew,
    empty, onFocus, hint,
  } = props;
  const rowW = width - 2;
  const itemsH = Math.max(1, height - 4);
  const maxTop = Math.max(0, items.length - visibleItems);
  const from = clamp(top, 0, maxTop);
  const well = searchFocus ? c.bg('sel') : c.bg('well');
  const searchRow = B({ height: 1, width: rowW, flexDirection: 'row', backgroundColor: well },
    h(Hit, { flexShrink: 0, onClick: onOptions }, T({ ...c(searchFocus ? 'focus' : 'mute') }, ' ⌕', T({ ...c('mute') }, '▾'))),
    h(Hit, { flexGrow: 1, flexShrink: 1, flexBasis: 0, height: 1, overflow: 'hidden', onClick: onSearchClick },
      T({ wrap: 'truncate-start' }, ' ',
        query ? T({ bold: searchFocus }, query) : T({ ...c(searchFocus ? 'mute' : 'mute') }, searchFocus ? 'type to filter…' : 'Search'),
        searchFocus ? T({ ...c('focus') }, '▏') : '')),
    h(Hit, { flexShrink: 0, onClick: onSortMenu }, T({ ...c('mute') }, ' ⇅ ', T(null, sortLabel), ' ')),
    h(Hit, { flexShrink: 0, onClick: onNew }, T({ bold: true, ...c('focus') }, ' + ')));
  const rows = [];
  for (let index = from; index < Math.min(items.length, from + visibleItems); index += 1) {
    rows.push(h(EntryItem, {
      key: items[index].entry.id, c, item: items[index], width: rowW,
      selected: index === selectedIndex, focus, showFolder, relativeTo,
      onClick: event => {
        onFocus();
        onSelect(index);
        if (event.double) onOpen(index);
      },
    }));
  }
  const scrollTo = next => onScrollTo(clamp(next, 0, maxTop));
  return h(Panel, {
    c, title, right, rightNode, focus: focus || searchFocus, width, height, onClick: onFocus,
    onWheel: event => scrollTo(from + event.wheel * 2),
    scroll: { start: 2, track: Math.min(itemsH, visibleItems * 2), total: items.length, visible: visibleItems, top: from, active: focus, onJump: scrollTo },
  },
    searchRow,
    // 0.10.15 item 5b: the line under the search box says how many matches the tab or the filters hide, with Show them.
    hint ? B({ height: 1, width: rowW, flexDirection: 'row', overflow: 'hidden' },
      B({ flexShrink: 1, overflow: 'hidden' }, T({ ...c('mute'), wrap: 'truncate-end' }, ` ${hint.line} · `)),
      h(Hit, { flexShrink: 0, onClick: hint.onShow }, T({ bold: true, ...c('focus') }, 'Show them')))
      : c.mono ? B({ height: 1 }, T({ ...c('faint') }, '─'.repeat(rowW))) : B({ height: 1 }),
    items.length === 0
      ? B({ width: rowW, height: itemsH, flexDirection: 'column', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }, ...empty)
      : B({ flexDirection: 'column', width: rowW, height: itemsH, flexShrink: 0 }, ...rows));
}

function DetailPane({ c, width, height, focus, title, right, rightNode, lines, top, onScrollTo, footer, empty, onFocus }) {
  const rowW = width - 2;
  const visible = Math.max(1, height - 3);
  const maxTop = Math.max(0, lines.length - visible);
  const from = clamp(top, 0, maxTop);
  const shown = lines.slice(from, from + visible).map(line => line.node);
  const scrollTo = next => onScrollTo(clamp(next, 0, maxTop));
  return h(Panel, {
    c, title, right, rightNode, focus, width, height, onClick: onFocus,
    onWheel: event => scrollTo(from + event.wheel * 3),
    scroll: { start: 0, track: visible, total: lines.length, visible, top: from, active: focus, onJump: scrollTo },
  },
    lines.length === 0
      ? B({ width: rowW, height: visible, flexDirection: 'column', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }, ...empty)
      : B({ flexDirection: 'column', width: rowW, height: visible, flexShrink: 0 }, ...shown),
    B({ height: 1, flexDirection: 'row', overflow: 'hidden' }, ...(footer ?? [])));
}

function EmptyState({ c, glyph, title, line, actions }) {
  return [
    T({ key: 'g', ...c('mute') }, glyph),
    T({ key: 't', bold: true }, title),
    line ? T({ key: 'l', ...c('mute') }, line) : null,
    actions ? B({ key: 'a', marginTop: 1 }, ...actions) : null,
  ].filter(Boolean);
}

// ---------------------------------------------------------------------------
// The app.

const EMPTY_REVEALS = Object.freeze({ id: null, until: new Map() });
const EMPTY_ROWS = Object.freeze([]);
const FAILURE_SWITCH = Object.freeze({ kind: 'failure-log-switch' });
const FAILURE_ROWS = 8;
const TOAST_MS = Object.freeze({ ok: 3_000, info: 3_000, warn: 6_000, danger: 10_000 });

// Engine › Failures: the panel's view (apc-failures-panel.mjs) as pane lines, appended after `offset` lines.
// The log switch takes cursor index `first` (when the reader gave a status), then the class rows; their pane lines
// go into `rowLines` so the scroller can find them.
function failureLines({ c, width, failures, rows, open, first, at, offset, rowLines, pick }) {
  const lines = [{ node: T({ bold: true }, fit('  Failures', width)) }];
  const note = (text, tone = 'mute') => lines.push({ node: T(c(tone), fit(`    ${text}`, width)) });
  const where = row => `${row.site ?? 'no address'}${row.area ? ` ${row.area}` : ''}`;
  if (!failures) { note('Loading…'); return lines; }
  const log = failures.log;
  if (log) {
    const here = first === at;
    rowLines[first] = offset + lines.length;
    lines.push({ node: h(Hit, { key: 'failure:switch', width, height: 1, onClick: () => pick(first) },
      T({ inverse: here && c.mono, ...(here ? c('focus') : {}) }, fit(`${here ? ' ▌' : '  '} Failure log: ${log.label}${log.switchable ? `   ⏎ turn ${log.next}` : ''}`, width))) });
    if (!log.switchable) note(log.why, 'warn');
  }
  const classFirst = first + (log ? 1 : 0);
  // Anything but on/off (no reader, membership unresolved, reader failed) is one sentence and no lists.
  if (failures.state !== 'on' && failures.state !== 'off') { note(failures.message, failures.state === 'refused' ? 'warn' : 'mute'); return lines; }
  if (failures.state === 'off' && failures.message) note(failures.message);
  if (failures.window?.records) note(`${failures.window.records} records · ${sessionClock(failures.window.first)} – ${sessionClock(failures.window.last)} · ${failures.classes} classes`);
  if (!rows.length) { if (failures.state !== 'off') note('No failures recorded.'); return lines; }
  const numbers = [7, 7, 7, 11], classW = Math.max(12, width - numbers.reduce((a, b) => a + b, 0));
  const columns = (head, values) => fit(head, classW) + values.map((value, i) => fit(String(value).padStart(numbers[i]), numbers[i])).join('');
  lines.push({ node: T(c('mute'), columns('     class', ['count', 'turns', 'sites', 'last seen'])) });
  for (const [i, row] of rows.entries()) {
    const index = classFirst + i, here = index === at;
    rowLines[index] = offset + lines.length;
    lines.push({ node: h(Hit, { key: `failure:${row.id}`, width, height: 1, onClick: () => pick(index) },
      T({ inverse: here && c.mono, ...(here ? c('focus') : {}) }, columns(`${here ? ' ▌' : '  '} ${open === row.id ? '▾' : '▸'} ${row.id}`,
        [row.count, row.turnsLost, row.sites, sessionClock(row.lastSeen)]))) });
    if (open !== row.id) continue;
    if (failures.detail?.id !== row.id) { note('  Loading…'); continue; }
    for (const item of failures.detail.rows) {
      note(`  ${item.count} occurrences · ${item.turnsLost} turns lost · ${item.runs} runs · ${item.chains} recovery chains · APC ${(item.engineMs / 1000).toFixed(2)} s`);
      for (const site of item.sites) note(`  ${where(site)} ×${site.n}`);
      for (const pointer of item.pointers) note(`  ${sessionClock(pointer.at)} · ${pointer.pointer ?? '—'} · ${pointer.op ?? '—'} · ${where(pointer)}`);
    }
  }
  // `classes` is the reader's total; the API itself sends only its top few.
  if (failures.classes > rows.length) note(`… ${failures.classes - rows.length} more classes · apc failures top lists them all`);
  if (failures.recent.length) {
    lines.push({ node: T({ bold: true }, fit('  Recent failures', width)) });
    for (const row of failures.recent.slice(0, FAILURE_ROWS)) note(`${sessionClock(row.at).padStart(8)}  ${row.op ?? '—'} · ${row.cls} · ${where(row)}${row.recovered === null ? '' : row.recovered ? ' · recovered' : ' · not recovered'}`);
  }
  return lines;
}

// ---------------------------------------------------------------------------
// OAuth account connection: what the right pane may say about an account.
// Only the backend's own safe sentences are shown — never provider page
// text, selectors, URLs beyond an origin, or debug fields.

const OAUTH_POLL_MS = (() => {
  const value = Number.parseInt(process.env.APC_BROKER_OAUTH_POLL_MS ?? '', 10);
  return Number.isFinite(value) && value >= 50 ? value : 5_000;
})();
// Passive checks while a person approves on their device: bounded, so a
// forgotten prompt does not keep asking forever.
const OAUTH_POLL_LIMIT = 36;
const OAUTH_VIEWS = Object.freeze([
  { id: 'account', label: 'Account' },
  { id: 'fields', label: 'Fields' },
  { id: 'defaults', label: 'Site defaults' },
  // ACCOUNTORDER (the owner, 30 Nov 2026): the sign-in order per provider; its top is the default.
  { id: 'order', label: 'Order' },
]);
// ACCOUNTORDER: a move that meets a busy settings lock says "not saved" and tries again, a bounded few times (6.8).
const ORDER_RETRIES = 3;
const ORDER_RETRY_MS = 150;
const ORDER_WATCH_MS = 1_000;
// The five states the pane names, plus the two a result can also be.
const OAUTH_BADGE = Object.freeze({
  saved: { glyph: '●', text: 'Saved', tone: 'mute' },
  saving: { glyph: '◌', text: 'Saving…', tone: 'focus' },
  connecting: { glyph: '◌', text: 'Connecting…', tone: 'focus' },
  checking: { glyph: '◌', text: 'Checking…', tone: 'focus' },
  closing: { glyph: '◌', text: 'Closing window…', tone: 'focus' },
  window_open: { glyph: '◧', text: 'Sign-in window open', tone: 'warn' },
  waiting: { glyph: '◐', text: 'Waiting for you', tone: 'warn' },
  attention: { glyph: '!', text: 'Needs your attention', tone: 'warn' },
  blocked: { glyph: '✕', text: 'Blocked', tone: 'danger' },
  verified: { glyph: '✓', text: 'Verified', tone: 'ok' },
  error: { glyph: '✕', text: 'Could not complete', tone: 'danger' },
});
const STEP_TITLE = Object.freeze({
  number_match: 'Number match', enter_code: 'Verification code', approve_on_device: 'Approve on your device',
  consent: 'Provider permission request', verify: 'Provider verification',
});
const EMPTY_CODE = Object.freeze({ accountId: null, stepId: null, value: '' });
const cleanText = (value, max = 200) => String(value ?? '').replace(/[\x00-\x1f\x7f]/gu, ' ').trim().slice(0, max);
// A thrown flow error carries a typed code and a sentence written for
// people; anything else is summarized rather than echoed.
export function safeFlowMessage(error) {
  if (typeof error?.code === 'string' && /^[a-z_]{1,80}$/u.test(error.code) && typeof error.message === 'string' && error.message) {
    return cleanText(error.message, 160);
  }
  return 'The account operation failed. Check its status before retrying.';
}
function countdownOf(iso, now) {
  const time = timeOf(iso);
  if (time === null) return null;
  const left = Math.ceil((time - now) / 1000);
  if (left <= 0) return 'expired';
  return `expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`;
}

function SessionDetailSheet({ c, width, height, item, at, onClose }) {
  const [top, setTop] = useState(0);
  const wrap = item.kind === 'text' && item.splitLongWords ? wrapWhole : wrapWords;
  const lines = (item.kind === 'text' ? item.lines : sessionDetails(item, at)).flatMap(text => wrap(sessionWords(text), width - 4))
    .map((text, index) => ({ node: T({ key: index }, ` ${text}`) }));
  const visible = Math.max(1, height - 3);
  useInput((input, key) => {
    const delta = key.pageDown ? visible : key.pageUp ? -visible : key.downArrow || input === 'j' ? 1 : key.upArrow || input === 'k' ? -1 : 0;
    if (delta) setTop(value => clamp(value + delta, 0, Math.max(0, lines.length - visible)));
    if (key.home || input === 'g') setTop(0);
    if (key.end || input === 'G') setTop(Math.max(0, lines.length - visible));
  });
  return h(DetailPane, { c, width, height, title: 'Details', focus: true, lines, top, onScrollTo: setTop,
    onFocus: () => {}, empty: [], footer: chipsOf(c, [{ k: '↑↓', label: 'scroll' }, { k: 'Esc', label: 'close', run: onClose }]) });
}

const HISTORY_TONES = Object.freeze({ confirmed: 'ok', done: 'focus', unclear: 'warn', failed: 'danger', refused: 'danger', held: 'warn', none: 'mute' });
const HISTORY_GLYPHS = Object.freeze({ confirmed: '✓', done: '·', unclear: '?', failed: '✕', refused: '!', held: '‖', none: ' ' });
const historyFilterText = filters => [
  filters.site ? `site:${filters.site}` : null,
  filters.agent ? `agent:${filters.agent}` : null,
  filters.date ? `date:${filters.date}` : null,
  filters.result !== 'all' ? `result:${filters.result}` : null,
  filters.writes ? 'changes only' : null,
].filter(Boolean).join(' · ') || 'all actions';
const parseHistoryFilter = value => {
  const text = String(value ?? '').trim();
  const read = key => text.match(new RegExp(`(?:^|\\s)${key}:([^\\s]+)`, 'iu'))?.[1] ?? '';
  const result = read('result').toLowerCase();
  return { site: read('site'), agent: read('agent'), date: read('date'), result: HISTORY_RESULTS.includes(result) ? result : 'all', writes: /(?:^|\\s)(?:writes|changes)(?:\\s+only)?(?:\\s|$)/iu.test(text) };
};

function HistoryTab({ c, layout, sheet, openSheet, closeSheet, toast, actionsRef, historyReader, locked }) {
  const [record, setRecord] = useState({ rows: [], files: [], gaps: [], state: 'gap', unavailable: true });
  const [filters, setFilters] = useState({ site: '', agent: '', date: '', result: 'all', writes: false });
  const [selected, setSelected] = useState(null);
  const [tops, setTops] = useState([0, 0]);
  const live = useRef(true), busy = useRef(false);
  const refresh = useCallback(async () => {
    if (!live.current || busy.current) return;
    busy.current = true;
    try { const next = await loadHistory(filters, historyReader); if (live.current) setRecord(next); }
    finally { busy.current = false; }
  }, [filters, historyReader]);
  useEffect(() => {
    live.current = true; void refresh(); const timer = setInterval(refresh, 5000);
    return () => { live.current = false; clearInterval(timer); };
  }, [refresh]);
  const rows = filterHistory(record.rows, filters);
  const selectedIndex = Math.max(0, rows.findIndex(row => row.id === selected));
  const row = rows[selectedIndex];
  const { wide, leftW, rightW } = sessionsTableLayout(layout.cols);
  const heights = wide ? [layout.bodyH, layout.bodyH] : [Math.max(8, layout.bodyH - 11), 11];
  const lines = [[], []], positions = new Map();
  const note = (pane, text, bold = false, tone = 'mute') => lines[pane].push({ node: T({ key: `${pane}:${lines[pane].length}`, bold, ...c(tone) }, fit(` ${text}`, (pane === 0 ? leftW : rightW) - 2)) });
  const choose = next => { setSelected(next?.id ?? null); setTops(current => [next?.id === rows[0]?.id ? 0 : current[0], 0]); };
  const openFilter = () => openSheet({ kind: 'sessioninput', title: 'Filter history', note: `${record.rows?.some(item => item?.agent?.name || item?.agent?.model) ? 'Use site:shop.example agent:demo-agent date:YYYY-MM-DD result:held changes only.' : 'Use site:shop.example date:YYYY-MM-DD result:held changes only.'} Empty shows all.`, allowEmpty: true,
    onSubmit: value => { setFilters(parseHistoryFilter(value)); setSelected(null); closeSheet(); } });
  const cycleResult = () => setFilters(current => ({ ...current, result: HISTORY_RESULTS[(HISTORY_RESULTS.indexOf(current.result) + 1) % HISTORY_RESULTS.length] }));
  const add = item => {
    const code = historyIsSessionBoundary(item) ? 'none' : item.result ?? 'none';
    const result = code === 'none' ? '' : historyResultText(item.result), on = row?.id === item.id;
    const style = { inverse: on && c.mono, ...(on && !c.mono ? { backgroundColor: c.bg('sel') } : {}) };
    positions.set(item.id, lines[0].length);
    lines[0].push({ node: h(Hit, { key: item.id, width: leftW - 2, height: 1, onClick: () => choose(item) },
      T(style, T({ ...c(HISTORY_TONES[code] ?? 'mute') }, ` ${HISTORY_GLYPHS[code] ?? '?'} `),
        T({ bold: on }, fit([historyTime(item), historySiteDisplay(item), historyActionText(item), result].filter(Boolean).join(' · '), leftW - 8)))) });
  };
  const state = historyState(record), stateTone = state === 'whole' ? 'ok' : state === 'edited' ? 'warn' : 'danger';
  if (state !== 'whole') note(0, `Record: ${state} · ${historyStateSentence(state, record)}`, false, stateTone);
  note(0, `Filter: ${historyFilterText(filters)}`);
  note(0, `${rows.length} action${rows.length === 1 ? '' : 's'} · newest first${state === 'whole' ? ' · No edits found' : ''}`, true);
  if (record.sample) note(0, 'Sample rows — waiting for the history record reader.', false, 'warn');
  if (Array.isArray(record.removals) && record.removals.length) note(0, `${record.removals.length} older history record${record.removals.length === 1 ? '' : 's'} removed after retention.`);
  let date = '', session = '';
  for (const item of rows) {
    const nextDate = historyDate(item), nextSession = historySession(item);
    if (nextDate !== date) { date = nextDate; session = ''; note(0, date, true, 'focus'); }
    if (nextSession !== session) { session = nextSession; note(0, `  ${session}`, true); }
    add(item);
  }
  if (!rows.length) note(0, record.sample ? 'No sample actions match these filters.' : 'No history yet — no session has written a record.');
  if (row) {
    note(1, `${historyTime(row)} · ${historySite(row)}`, true);
    for (const text of historyDetailLines(row)) note(1, text);
  } else note(1, 'Select an action for details.');
  const visible = Math.max(1, heights[0] - 3);
  const position = positions.get(row?.id);
  useEffect(() => {
    if (position !== undefined) setTops(current => [keepVisible(current[0], position, visible), current[1]]);
  }, [row?.id, position, visible]);
  const exportHistory = () => openSheet({ kind: 'sessioninput', title: 'Export history', note: 'Enter a new .html, .csv, or .jsonl file path. The same export is used by apc history export.', onSubmit: async value => {
    try {
      const target = value.trim(), format = path.extname(target).slice(1).toLowerCase();
      if (!['html', 'csv', 'jsonl'].includes(format) || !target) throw Error('Use a new .html, .csv, or .jsonl file path.');
      if (existsSync(target)) throw Error('That file already exists; choose a new path.');
      const { historyExportText } = await import('./apc-history-cli.mjs');
      writeFileSync(target, historyExportText(record, { format, to: target }), { mode: 0o600, flag: 'wx' });
      closeSheet(); toast(`✓ history exported as ${format.toUpperCase()}`, 'ok');
    } catch (error) { toast(sessionWords(error?.message ?? error), 'warn'); }
  } });
  const act = key => {
    if (key === 'filter') { openFilter(); return; }
    if (key === 'export') { exportHistory(); return; }
    if (key === 'result') { cycleResult(); return; }
    if (key === 'writes') { setFilters(current => ({ ...current, writes: !current.writes })); return; }
    if (key === 'clear') { setFilters({ site: '', agent: '', date: '', result: 'all', writes: false }); setSelected(null); return; }
    if (key === 'enter' && row) openSheet({ kind: 'activitydetail', text: historyDetailLines(row).join('\n') });
  };
  actionsRef.current = key => act(key);
  useInput((input, key) => {
    if (sheet || locked) return;
    if (input === '/' || input === 'f') { act('filter'); return; }
    if (input === 'r') { act('result'); return; }
    if (input === 'w') { act('writes'); return; }
    if (input === 'c') { act('clear'); return; }
    if (input === 'e') { act('export'); return; }
    if (key.return) { act('enter'); return; }
    if (!rows.length) return;
    const next = input === 'j' || key.downArrow ? selectedIndex + 1 : key.upArrow ? selectedIndex - 1
      : input === 'g' || key.home ? 0 : input === 'G' || key.end ? rows.length - 1 : null;
    if (next !== null) choose(rows[Math.max(0, Math.min(rows.length - 1, next))]);
  });
  const pane = (index, width, title, footer = '') => h(DetailPane, { c, width, height: heights[index], title, right: index === 0 ? `${rows.length}` : undefined,
    lines: lines[index], top: tops[index], focus: index === 0, footer: footer ? [T(c('mute'), fit(` ${footer}`, width - 2))] : [], empty: [],
    onScrollTo: top => setTops(current => current.map((value, i) => i === index ? top : value)), onFocus: () => {} });
  return B({ flexDirection: wide ? 'row' : 'column', width: layout.cols, height: layout.bodyH },
    pane(0, leftW, 'History', '↑↓ choose · / filter · r result · w changes only · c clear'),
    pane(1, rightW, 'Action details', row ? [row.agent?.name || row.agent?.model ? historyAgent(row) : '', historySession(row)].filter(Boolean).join(' · ') : 'record of actions'));
}

// SESSIONSLAYOUT21: table geometry is independent of the Broker's three panes.
export function sessionsTableLayout(cols) {
  const wide = cols >= 112; // 80-column table + fixed 32-column procedures pane.
  const leftW = wide ? cols - 32 : cols, rowW = leftW - 2;
  // Use window breakpoints so a column never reappears when the sidebar stacks.
  const page = cols >= 140, site = cols >= 100;
  const columns = [
    { key: 'label', title: 'SESSION' },
    ...(site ? [{ key: 'site', title: 'SITE', width: page ? 23 : 24 }] : []),
    ...(page ? [{ key: 'page', title: 'PAGE' }] : []),
    { key: 'idle', title: 'IDLE', width: 7, right: true },
    { key: 'closes', title: 'CLOSES', width: 11, right: true },
  ];
  const room = rowW - 3 - 6 - (columns.length - 1) - columns.reduce((sum, col) => sum + (col.width ?? 0), 0);
  columns[0].width = page ? Math.min(30, Math.floor(room / 2)) : room;
  if (page) columns.find(col => col.key === 'page').width = room - columns[0].width;
  return { wide, leftW, rightW: wide ? 32 : cols, rowW, page, site, columns };
}

function siteContextText(item, width) {
  if (!item.procedure || item.heading) return item.text;
  const count = ` · ${item.procedure.stepsCount} steps`;
  return fit(sessionWords(item.procedure.name), Math.max(1, width - textWidth(count))).trimEnd() + count;
}

const SESSION_VIEWS = [['running', 'Sessions'], ['procedures', 'Procedures'], ['memory', 'Sites'], ['adapters', 'Site mapping']];

// A mounted tab owns one bounded refresh, stopped on navigation.
function SessionsTab({ c, layout, backend, sheet, openSheet, closeSheet, toast, actionsRef, listing,
  view, setView, settings, replayMode, replayError, writeReplayMode, editDefaults, openHistory }) {
  const [snapshot, setSnapshot] = useState({ running: [], accounts: [], closed: [], procedures: [], at: Date.now() });
  const [showAllClosed, setShowAllClosed] = useState(false);
  const [selected, setSelected] = useState(null);
  const [tops, setTops] = useState([0, 0]);
  const [error, setError] = useState(null);
  const live = useRef(true), busy = useRef(false), acting = useRef(false);
  const refresh = useCallback(async () => {
    if (busy.current || !live.current) return;
    busy.current = true;
    try { const next = await backend.snapshot(); if (live.current) { setSnapshot(next); setError(null); } }
    catch { if (live.current) setError('Status unavailable; the last snapshot is shown.'); }
    finally { busy.current = false; }
  }, [backend]);
  useEffect(() => {
    live.current = true; void refresh(); const timer = setInterval(refresh, 5000);
    return () => { live.current = false; clearInterval(timer); };
  }, [refresh]);
  const accounts = snapshot.accounts.map(row => ({ ...row,
    label: listing?.entries?.find(entry => entry.id === row.accountId)?.title ?? row.label }));
  const closed = [...snapshot.closed].sort((a, b) => b.closedAt - a.closedAt);
  const shownClosed = showAllClosed ? closed : closed.slice(0, 8);
  const all = [...snapshot.running, ...accounts, ...shownClosed];
  const at = Math.max(0, all.findIndex(row => row.id === selected)), row = all[at];
  const { wide, leftW, rightW, rowW, site, columns } = sessionsTableLayout(layout.cols);
  const height = layout.bodyH - 2;
  const siteLines = row ? siteContextLines(snapshot, row.origin).flatMap(line => line.text.startsWith('Rule:') ? wrapWords(line.text, rightW - 4).map(text => ({ ...line, text })) : [line]) : [];
  const accountStateLines = row?.kind === 'account' ? wrapWords(`${row.provider} · ${row.statusLabel}`, rightW - 4) : [];
  const contextH = Math.min(height - 8, Math.max(13, siteLines.length + 7, siteLines.length + accountStateLines.length + 5));
  const heights = wide ? [height, height] : [height - contextH, contextH];
  const positionPane = row?.kind === 'procedure' ? 1 : 0;
  const visible = Math.max(1, heights[positionPane] - 3);
  const lines = [[], []], positions = new Map();
  const choose = id => { setSelected(id); setTops(current => [id === all[0]?.id ? 0 : current[0], 0]); };
  const details = item => openSheet({ kind: 'sessiondetail', item, at: snapshot.at });
  const note = (pane, text, bold = false) => lines[pane].push({ node: T({ key: `note-${pane}-${lines[pane].length}`, bold, ...c('mute') },
    fit(` ${text}`, (pane === 1 ? rightW : leftW) - 2)) });
  const cell = (value, col) => {
    const text = fit(sessionWords(value), col.width);
    return col.right ? text.trimEnd().padStart(col.width) : text;
  };
  const cells = (values, cols) => cols.map(col => cell(values[col.key] ?? '', col)).join(' ');
  const header = cols => note(0, `  ${cells(Object.fromEntries(cols.map(col => [col.key, col.title])), cols)}`, true);
  const add = (item, cols, values, buttons = []) => {
    const on = row?.id === item.id, status = item.kind === 'closed' ? { symbol: ' ', tone: 'mute' } : sessionStatus(item);
    const style = { inverse: on && c.mono, ...(on && !c.mono ? { backgroundColor: c.bg('sel') } : {}) };
    positions.set(item.id, { pane: 0, line: lines[0].length });
    const button = (key, glyph, dim = false) => h(Hit, { key, width: 3, height: 1, flexShrink: 0,
      onClick: () => { choose(item.id); act(key, item); } }, T({ ...style, ...(dim ? c('mute') : c('focus')),
        // A theme without colours (mono) has no mute colour: the terminal's dim attribute is the only de-emphasis there.
        ...(dim && c.mono ? { dimColor: true } : {}) }, ` ${glyph} `));
    const mainW = rowW - 6;
    lines[0].push({ node: h(Hit, { key: item.id, height: 1, width: rowW, flexShrink: 0,
      onClick: event => { choose(item.id); if (event.double) details(item); } },
      T({ ...style }, T({ ...c(status.tone) }, ` ${status.symbol} `), T({ bold: on }, fit(cells(values, cols), mainW - 3))),
      buttons.includes('t') ? button('t', '◷', item.olderOwner) : T(style, '   '),
      buttons.includes('c') ? button('c', '✕') : T(style, '   ')) });
  };
  note(0, `Running (${snapshot.running.length})`, true);
  header(columns);
  if (!snapshot.running.length) note(0, 'No running sessions.');
  for (const item of snapshot.running) add(item, columns, {
    label: !site && !item.answering ? `${item.label} · not answering` : item.label, site: item.answering ? sessionHost(item.origin) : 'not answering',
    page: item.page?.title ?? '—', idle: sessionIdle(item, snapshot.at), closes: sessionCloses(item),
  }, item.answering ? ['t', 'c'] : ['c']);
  note(0, '');
  note(0, `Account pages (${accounts.length})`, true);
  const accountColumns = [
    { key: 'label', title: 'ACCOUNT', width: rowW - 9 - 12 - 20 - (site ? 25 : 0) - (site ? 3 : 2) },
    { key: 'provider', title: 'PROVIDER', width: 12 },
    ...(site ? [{ key: 'site', title: 'SITE', width: 25 }] : []),
    { key: 'state', title: 'STATE', width: 20 },
  ];
  header(accountColumns);
  if (!accounts.length) note(0, 'No account pages reported.');
  for (const item of accounts) add(item, accountColumns, { label: item.label, provider: item.provider,
    site: sessionHost(item.origin), state: item.pinned ? 'pinned' : item.statusLabel?.split(' · ')[0] }, item.browser === 'running' ? ['p', 'c'] : []);
  note(0, '');
  note(0, 'Recently closed', true);
  const closedColumns = [
    { key: 'label', title: 'SESSION', width: rowW - 9 - 10 - 25 - (site ? 23 : 0) - (site ? 3 : 2) },
    { key: 'closed', title: 'CLOSED', width: 10 },
    { key: 'why', title: 'WHY', width: 25 },
    ...(site ? [{ key: 'site', title: 'SITE', width: 23 }] : []),
  ];
  header(closedColumns);
  if (!closed.length) note(0, 'None in the last 7 days.');
  for (const item of shownClosed) add(item, closedColumns, { label: item.label,
    closed: `${item.estimatedTime ? '~' : ''}${sessionClock(item.closedAt)}`, why: item.reason, site: sessionHost(item.origin) });
  const toggleClosed = () => {
    setShowAllClosed(value => !value);
    if (row?.kind === 'closed' && !closed.slice(0, 8).some(item => item.id === row.id)) choose(closed[0].id);
  };
  if (closed.length > 8) lines[0].push({ node: h(Hit, { key: 'more', width: rowW, height: 1, onClick: toggleClosed },
    T(c('mute'), fit(showAllClosed ? ' m to show newest 8' : ` +${closed.length - 8} more · m to show all`, rowW))) });
  if (row) {
    note(1, `${row.label} · ${sessionHost(row.origin)}${row.page?.title ? ` · ${row.page.title}` : ''}`, true);
    if (row.kind === 'account') {
      for (const text of accountStateLines) note(1, text); note(1, `Browser ${row.browser}`);
      if (row.pinned) note(1, 'Pinned; stays open until you unpin it');
    } else {
      note(1, 'Activity · a · h full history', true);
      const activity = snapshot.activities?.[row.id] ?? [];
      const room = Math.max(1, heights[1] - 3 - lines[1].length - siteLines.length);
      const count = activity.length > room ? Math.max(0, room - 1) : room;
      for (const [index, item] of activity.slice(0, count).entries()) {
        const text = `${sessionClock(item.at)} · ${item.action} · ${item.outcome} · ${item.site}${item.result}`;
        lines[1].push({ node: h(Hit, { key: index, width: rightW - 2, height: 1,
          onClick: () => openSheet({ kind: 'activitydetail', text }) }, T(c('mute'), fit(` ${text}`, rightW - 2))) });
      }
      if (activity.length > count) note(1, `+${activity.length - count} more · a`);
      if (!activity.length) note(1, 'No recent actions recorded.');
    }
    for (const line of siteLines) note(1, siteContextText(line, rightW - 3), line.heading);
  } else note(1, 'Select a row.');
  if (error) note(0, error);
  const position = positions.get(row?.id);
  useEffect(() => {
    if (position) setTops(current => current.map((top, pane) => pane === position.pane ? keepVisible(top, position.line, visible) : top));
  }, [row?.id, position?.line, position?.pane, visible, wide]);
  const confirm = (item, action, value, sentence) => openSheet({ kind: 'sessionconfirm', sentence, onConfirm: async () => {
    if (acting.current) return; acting.current = true; closeSheet();
    try {
      await backend.act(item, action, value);
      const result = action === 'close' ? '✓ close requested; saved sign-ins stay' : action === 'pin' ? '✓ pinned; it will stay open'
        : action === 'unpin' ? '✓ unpinned; idle close is enabled' : '✓ saved';
      toast(result, 'ok'); await refresh();
    }
    catch (failure) { toast(sessionWords(failure.message), 'warn'); }
    finally { acting.current = false; }
  } });
  const act = (key, row = all[at]) => {
    if (!row) return;
    if (key === 'a') { openSheet({ kind: 'activitydetail', text: (snapshot.activities?.[row.id] ?? []).map(item => `${sessionClock(item.at)} · ${item.action} · ${item.outcome} · ${item.site}${item.result}`).join('\n') || 'No recent actions recorded.' }); return; }
    if (key === 'h') { if (row) openHistory(row); return; }
    if (key === 'enter') { details(row); return; }
    if (!['session', 'account'].includes(row.kind) && key !== 's') { toast('Choose a running session or account page.', 'info'); return; }
    if (key === 'c') { confirm(row, 'close', undefined, `Close ${row.label} now? Its saved sign-ins stay.`); return; }
    if (key === 'p') {
      if (row.kind !== 'account' || row.browser !== 'running') { toast('Choose a running account page.', 'info'); return; }
      const action = row.pinned ? 'unpin' : 'pin';
      confirm(row, action, undefined, row.pinned ? `Unpin ${row.label}? It will close when it reaches the idle limit.` : `Pin ${row.label} open? It will stay open until you unpin it.`);
      return;
    }
    if (key === 's') {
      if (!row.origin) { toast('This row has no known web origin.', 'warn'); return; }
      openSheet({ kind: 'sessioninput', title: `Always for ${hostOf(row.origin)}`, note: 'idle=keep / idle=5h / closeAfter=3h / closeAfter=never',
        onSubmit: value => { try {
          const match = /^(idle|closeAfter)=(.+)$/u.exec(value.trim()); if (!match) throw Error('Use idle=keep, idle=5h or closeAfter=3h.');
          parseDuration(match[2], { idle: match[1] === 'idle', max: match[1] === 'idle' ? Number.MAX_SAFE_INTEGER : undefined });
          confirm(row, 'site', value, `Always for ${row.origin}: ${value}?`);
        } catch (failure) { toast(failure.message, 'warn'); } } }); return;
    }
    if (row.kind !== 'session') { toast('Account pages have close; timers apply to sessions.', 'info'); return; }
    if (row.olderOwner && ['k', 't'].includes(key)) { openSheet({ kind: 'sessionnotice', text: OLDER_OWNER_TIMERS }); return; }
    if (key === 'k') { confirm(row, 'keep', undefined, `Keep ${row.label} open when idle? Its close time still applies.`); return; }
    if (key === 't') openSheet({ kind: 'sessiontime', pick: value => {
      if (value === 'custom') openSheet({ kind: 'sessioninput', title: 'Close in…', note: 'A duration such as 1h30m. Enter clear to remove the close time.',
        onSubmit: text => { try { const ms = text.trim() === 'clear' ? null : parseDuration(text); confirm(row, 'deadline', ms, `Set ${row.label}'s close time to ${ms === null ? 'none' : `in ${durationWords(ms)}`}?`); }
          catch (failure) { toast(failure.message, 'warn'); } } });
      else confirm(row, 'deadline', value, `${value === null ? 'Clear' : `Set to ${value}`} the close time for ${row.label}?`);
    } });
  };
  // Older snapshot providers omit adapters; an empty inventory still gets the tab.
  const views = Array.isArray(snapshot.adapters) || view === 'adapters' ? SESSION_VIEWS : SESSION_VIEWS.slice(0, -1);
  if (view === 'running') actionsRef.current = key => key === 'd' ? editDefaults() : key === 'm' ? toggleClosed() : act(key);
  useInput((input, key) => {
    if (sheet || key.meta || key.ctrl) return;
    if (input === ']' || input === '[' || key.tab) {
      const index = views.findIndex(([id]) => id === view), step = input === '[' || key.shift ? -1 : 1;
      setView(views[(index + step + views.length) % views.length][0]); return;
    }
    if (view !== 'running') return;
    if (input === 'd') { editDefaults(); return; }
    if (input === 'm') { toggleClosed(); return; }
    if (['a', 'c', 'h', 'k', 'p', 't', 's'].includes(input)) { act(input); return; }
    if (key.return) { act('enter'); return; }
    let next = null;
    if (input === 'j' || key.downArrow) next = at + 1;
    if (key.upArrow) next = at - 1;
    if (input === 'g' || key.home) next = 0;
    if (input === 'G' || key.end) next = all.length - 1;
    if (key.pageDown) next = at + Math.max(1, Math.floor(visible / 2));
    if (key.pageUp) next = at - Math.max(1, Math.floor(visible / 2));

    if (next !== null && all.length) choose(all[clamp(next, 0, all.length - 1)].id);
  });
  const pane = (index, width, title) => h(DetailPane, { c, width, height: heights[index], title, lines: lines[index], top: tops[index], focus: position?.pane === index,
    footer: index === 0 ? [T({ key: 'summary', ...c('mute') }, fit(` ${sessionWords(sessionSummary(row))}`, rowW - 12)),
      h(Hit, { key: 'details', width: 12, height: 1, onClick: () => row && details(row) }, T(c('mute'), '  ⏎ details '))] : [],
    empty: [], onScrollTo: top => setTops(current => current.map((value, i) => i === index ? top : value)), onFocus: () => {} });
  const strip = B({ height: 1, width: layout.cols }, ...views.map(([id, label]) =>
    h(Hit, { key: id, width: label.length + 4, height: 1, onClick: () => setView(id) }, T({ bold: view === id, inverse: view === id && c.mono, ...c(view === id ? 'focus' : 'mute') }, `  ${label}  `))));
  return B({ flexDirection: 'column', width: layout.cols, height: layout.bodyH }, strip,
    view === 'adapters' ? h(AdaptersTab, { c, layout, sites: snapshot.adapters ?? [], error, sheet, openSheet, actionsRef }) :
    view !== 'running' ? h(SiteMemoryTab, { c, layout, view, snapshot, backend, sheet, openSheet, closeSheet, toast,
      refresh, actionsRef, replayMode, replayError, writeReplayMode }) : B({ flexDirection: 'column' },
      h(Hit, { height: 1, width: layout.cols, onClick: editDefaults }, T(c('mute'), fit(` d  Close idle sessions after ${durationWords(settings?.engine?.idleTimeoutMs)} · close all sessions after ${durationWords(settings?.engine?.closeAfterMs)}`, layout.cols))),
      B({ flexDirection: wide ? 'row' : 'column', width: layout.cols, height, flexShrink: 0 }, pane(0, leftW, 'Sessions'), pane(1, rightW, 'Context'))));

}

const ADAPTER_TITLE = 'Methods available for known tasks';
const ADAPTER_FILTERS = [['all', 'All'], ['mapped', 'Mapped API'], ['replay', 'Replay'], ['both', 'Both']];
const adapterCoverage = ({ covered, total }) => total > 0 && covered != null
  ? `${covered}/${total} (${covered === total ? 100 : Math.min(99, Math.round(100 * covered / total))}%)` : 'coverage unknown';

// This view only receives the projected inventory, never the backend or settings actions.
function AdaptersTab({ c, layout, sites, error, sheet, openSheet, actionsRef }) {
  const [filter, setFilter] = useState(0), [selected, setSelected] = useState(null), [top, setTop] = useState(0);
  const [field, label] = ADAPTER_FILTERS[filter];
  const rows = field === 'all' ? sites : sites.filter(site => site[field] > 0);
  const at = Math.max(0, rows.findIndex(site => site.id === selected)), row = rows[at];
  const width = layout.cols - 2, height = layout.bodyH - 2, visible = height - 4;
  const from = clamp(top, 0, Math.max(0, rows.length - visible));
  const choose = index => {
    const next = clamp(index, 0, rows.length - 1);
    setSelected(rows[next]?.id); setTop(keepVisible(from, next, visible));
  };
  useEffect(() => { setTop(value => keepVisible(value, at, visible)); }, [at, visible]);
  const selectFilter = index => {
    setFilter((index + ADAPTER_FILTERS.length) % ADAPTER_FILTERS.length); setSelected(null); setTop(0);
  };
  const details = site => {
    if (!site) return;
    const tasks = items => items.flatMap(item => {
      const methods = [`Mapped API: ${sessionWords(item.api)}`, `Replay: ${sessionWords(item.replay)}`];
      const line = methods.join(' · ');
      return [`• ${sessionWords(item.name)}`, ...(textWidth(line) <= layout.sheetW - 4 ? [line] : methods)];
    });
    const lines = [sessionWords(site.origin), ADAPTER_TITLE, `Either: ${adapterCoverage(site)}`, '',
      ...(site.tasks.length ? tasks(site.tasks) : ['No known tasks.']),
      ...(site.unmatched.length ? ['', 'Unmatched methods', ...tasks(site.unmatched)] : [])];
    openSheet({ kind: 'sessiondetail', item: { kind: 'text', lines, splitLongWords: true } });
  };
  const action = key => {
    if (key === 'f') selectFilter(filter + 1);
    if (key === 'enter') details(row);
  };
  actionsRef.current = action;
  useInput((input, key) => {
    if (sheet || key.meta || key.ctrl) return;
    if (key.return) action('enter');
    else if (input === 'f' || key.rightArrow) action('f');
    else if (key.leftArrow) selectFilter(filter - 1);
    else if (key.downArrow || input === 'j') choose(at + 1);
    else if (key.upArrow || input === 'k') choose(at - 1);
    else if (key.home || input === 'g') choose(0);
    else if (key.end || input === 'G') choose(rows.length - 1);
    else if (key.pageDown || key.pageUp) choose(at + (key.pageDown ? visible : -visible));
  });
  // Keep the method headings and unknown coverage intact even at 60 columns.
  const barWidth = width >= 78 ? 11 : 0;
  const gap = clamp(Math.floor((width - barWidth - 58) / 5), 1, 14);
  const columns = (site, mapped, replay, both, either, row) => {
    const filled = row?.total ? Math.floor(10 * row.covered / row.total) : 0;
    const bar = barWidth && row?.total ? ` ${'█'.repeat(filled)}${'░'.repeat(10 - filled)}` : '';
    return [fit(` ${site}`, width - barWidth - 36 - gap * 4), fit(mapped, 10), fit(replay, 6), fit(both, 4),
      fit(either, 16) + bar].join(' '.repeat(gap));
  };
  const empty = sites.length ? ` No sites match ${label}.` : ' No site mappings yet. Mapper drafts are not saved here automatically, and no API catalog is connected.';
  return B({ flexDirection: 'column', width: layout.cols, height: layout.bodyH - 1 },
    B({ height: 1, width: layout.cols }, T(c('mute'), ' Filter: '), ...ADAPTER_FILTERS.map(([id, name], index) =>
      h(Hit, { key: id, height: 1, width: name.length + 4, onClick: () => selectFilter(index) },
        T({ bold: index === filter, ...c(index === filter ? 'focus' : 'mute') }, index === filter ? ` [${name}] ` : `  ${name}  `)))),
    h(Panel, { c, width: layout.cols, height, title: ADAPTER_TITLE, focus: true,
      right: `${rows.length} ${rows.length === 1 ? 'site' : 'sites'}`,
      onWheel: event => setTop(clamp(from + event.wheel * 3, 0, rows.length - visible)),
      scroll: { start: 1, track: visible, total: rows.length, visible, top: from, active: true, onJump: setTop } },
    T({ bold: true, ...c('mute') }, columns('Site', 'Mapped API', 'Replay', 'Both', 'Either')),
    B({ flexDirection: 'column', height: visible, width },
      !rows.length && T(c('mute'), empty),
      ...rows.slice(from, from + visible).map(site => h(Hit, { key: site.id, height: 1, width,
        onClick: event => { setSelected(site.id); if (event.double) details(site); } },
        T({ bold: row === site, inverse: row === site && c.mono, ...(row === site ? c('focus') : {}) },
          columns(sessionHost(site.origin), site.mapped, site.replay, site.both, adapterCoverage(site), site))))),
    T(c('mute'), fit(` ${error ?? sessionWords(row?.origin)}`, width))));
}

function SiteMemoryTab({ c, layout, view, snapshot, backend, sheet, openSheet, closeSheet, toast, refresh, actionsRef, replayMode, replayError, writeReplayMode }) {
  const proceduresView = view === 'procedures';
  const rows = proceduresView ? snapshot.procedures : snapshot.siteMemory ?? [];
  const [selection, setSelection] = useState({}), [top, setTop] = useState(0), [contextTop, setContextTop] = useState(0);
  const at = Math.max(0, rows.findIndex(item => item.id === selection[view])), row = rows[at];
  const choose = index => { if (index === 0) setTop(0); setSelection(current => ({ ...current, [view]: rows[index]?.id })); setContextTop(0); };
  const { wide, leftW, rightW } = sessionsTableLayout(layout.cols), width = leftW - 2, height = layout.bodyH - 2;
  const acting = useRef(false);
  const kinds = [['knowledge', 'Site knowledge'], ['procedures', 'Procedures'], ['rule', 'Session rule'], ['everything', 'Everything for this site']];
  const kept = (item, kind = 'everything') => {
    const labels = new Set(item?.files?.filter(file => ['everything', 'both'].includes(kind) || file.kind === kind).map(file => file.label) ?? (item?.sessionLabel ? [item.sessionLabel] : snapshot.openLabels ?? []));
    return (snapshot.openLabels ?? []).filter(label => labels.has(label)).map(label => `kept in ${label} while it is open`).join('; ');
  };
  const perform = async action => {
    if (acting.current) return; acting.current = true;
    try { const result = await action(); closeSheet(); toast(result?.keptLabels?.length ? `Kept in ${result.keptLabels.join(', ')} while open` : '✓ forgotten; saved sign-ins stay', 'ok'); await refresh(); }
    catch (error) { toast(sessionWords(error.message), 'warn'); }
    finally { acting.current = false; }
  };
  const forgetProcedure = item => openSheet({ kind: 'sessionconfirm', lines: [`Delete procedure ${item.name} for ${item.site}?`, kept(item), 'Saved sign-ins stay.'].filter(Boolean),
    onConfirm: () => perform(() => backend.forgetProcedure(item)) });
  const confirmKind = (item, kind) => {
    const contents = kind === 'everything' ? `${item.knowledge ?? 0} learned pages, ${item.procedures} procedures${item.rule ? ', and the session rule' : ''}` : kinds.find(([id]) => id === kind)?.[1].toLowerCase();
    openSheet({ kind: 'sessionconfirm', lines: [`Forget ${contents} for ${item.origin}?`, kind === 'rule' ? '' : kept(item, kind), 'Saved sign-ins stay.'].filter(Boolean),
      onConfirm: () => perform(() => backend.forget(item.origin, kind, false)) });
  };
  const forgetSite = item => { if (item) openSheet({ kind: 'settingmenu', title: `Forget ${sessionHost(item.origin)}`,
    items: kinds.map(([id, label]) => ({ id, label })), pick: choice => confirmKind(item, choice.id) }); };
  const deleteAll = () => openSheet({ kind: 'sessioninput', title: 'Delete all', tone: 'danger', submitLabel: 'delete',
    choices: (proceduresView ? [['procedures', 'All procedures']] : [['knowledge', 'All site knowledge'], ['procedures', 'All procedures'], ['both', 'Both']]).map(([id, label]) => ({ id, label })),
    note: `Type delete exactly, then Enter. ${(snapshot.openLabels ?? []).map(label => `kept in ${label} while it is open`).join('; ')}. Saved sign-ins stay.`,
    onSubmit: (text, kind) => { if (text === 'delete') void perform(() => backend.forget(null, kind, true)); else toast('Type delete exactly; nothing was removed.', 'warn'); } });
  const replay = () => { if (!replayError) writeReplayMode(REPLAY_CHOICES[(REPLAY_CHOICES.findIndex(([id]) => id === replayMode) + 1) % REPLAY_CHOICES.length][0]); };
  const details = item => { if (item) openSheet(proceduresView ? { kind: 'sessiondetail', item, at: snapshot.at }
    : { kind: 'activitydetail', text: [item.origin, ...siteContextLines(snapshot, item.origin).map(line => line.text)].join('\n') }); };
  const rule = () => { if (!row) { openSheet({ kind: 'sitelife' }); return; } openSheet({ kind: 'sessioninput', title: `Always for ${sessionHost(row.origin)}`, note: 'idle=keep / idle=5h / closeAfter=3h / closeAfter=never',
    onSubmit: value => { try {
      const match = /^(idle|closeAfter)=(.+)$/u.exec(value.trim()); if (!match) throw Error('Use idle=keep, idle=5h or closeAfter=3h.');
      parseDuration(match[2], { idle: match[1] === 'idle', max: match[1] === 'idle' ? Number.MAX_SAFE_INTEGER : undefined });
      openSheet({ kind: 'sessionconfirm', sentence: `Always for ${row.origin}: ${value}?`, onConfirm: () => perform(() => backend.act(row, 'site', value)) });
    } catch (error) { toast(error.message, 'warn'); } } }); };
  const action = key => {
    if (key === 'x' && row) proceduresView ? forgetProcedure(row) : forgetSite(row);
    if (key === 'D') deleteAll(); if (key === 'r' && proceduresView) replay(); if (key === 's' && !proceduresView) rule(); if (key === 'enter') details(row);
  };
  actionsRef.current = action;
  useInput((input, key) => {
    if (sheet || key.meta || key.ctrl) return;
    if (key.return) { details(row); return; }
    if (['x', 'D', 'r', 's'].includes(input)) { action(input); return; }
    if (key.downArrow || input === 'j') choose(Math.min(rows.length - 1, at + 1));
    if (key.upArrow || input === 'k') choose(Math.max(0, at - 1));
    if (key.home || input === 'g') choose(0);
    if (key.end || input === 'G') choose(rows.length - 1);
  });
  const context = [];
  if (row && proceduresView) {
    context.push({ text: row.name, heading: true, procedure: row },
      { text: sessionHost(row.site) }, { text: `${row.slotsCount ?? 0} values requested` },
      { text: row.replayable ? 'Can replay' : row.refusal ?? 'Cannot replay' },
      { text: `Recorded: ${sessionDate(row.recordedAt)}` }, { text: `Last used: ${sessionDate(row.lastUsed)}` },
      { text: 'Steps', heading: true }, ...row.steps.map((step, i) => ({ text: `${i + 1}. ${step.kind}${step.target ? ` · ${step.target}` : ''}` })));
  } else if (row) {
    context.push({ text: sessionHost(row.origin), heading: true }, ...siteContextLines(snapshot, row.origin, { editable: true }).flatMap(line => line.text.startsWith('Rule:') ? wrapWords(line.text, rightW - 7).map((text, index) => ({ ...line, text, action: index === 0 ? line.action : null })) : [line]),
      ...wrapWords('Forget everything for this site', rightW - 6).map((text, index) => ({ text, action: index === 0 ? 'everything' : null })));
  } else context.push({ text: 'Select a row.' });
  const contextH = Math.min(height - 8, Math.max(12, context.length + 3));
  const heights = wide ? [height, height] : [height - contextH, contextH];
  useEffect(() => { setTop(value => keepVisible(value, at + 1, Math.max(1, heights[0] - 3))); }, [at, view, heights[0]]);
  useEffect(() => { setContextTop(0); }, [view, row?.id]);
  const nameW = width - (proceduresView ? 31 : 41);
  const lines = [{ node: T({ bold: true, ...c('mute') }, fit((fit(proceduresView ? ' PROCEDURE' : ' SITE', nameW) +
    (proceduresView ? ' STEPS  REPLAY     LAST USED    ' : ' KNOWLEDGE PROCS RULE LAST USED           ')).trimEnd(), width)) }];
  for (const [index, item] of rows.entries()) {
    const text = proceduresView ? fit(` ${item.name}`, nameW) + String(item.stepsCount).padStart(5) + fit(item.replayable ? '  Yes' : '  No', 9) + fit(sessionDate(item.lastUsed), 14)
      : fit(` ${sessionHost(item.origin)}`, nameW) + String(item.knowledge ?? 0).padStart(10) + String(item.procedures).padStart(6) + fit(item.rule ? ' set' : ' —', 5) + fit(sessionDate(item.lastUsed), 17);
    lines.push({ node: B({ width, height: 1 },
      h(Hit, { width: width - 3, height: 1, onClick: event => { choose(index); if (event.double) details(item); } },
        T({ inverse: at === index && c.mono, ...(at === index ? c('focus') : {}) }, fit(text, width - 3))),
      h(Hit, { width: 3, height: 1, onClick: () => { choose(index); proceduresView ? forgetProcedure(item) : forgetSite(item); } }, T(c('danger'), ' ✕ '))) });
  }
  if (!rows.length) lines.push({ node: T(c('mute'), proceduresView ? ' No procedures recorded.' : ' No site knowledge or procedures recorded.') });
  const contextLines = context.map((item, index) => {
    const remove = item.procedure ? () => forgetProcedure(item.procedure) : item.action ? () => confirmKind(row, item.action) : null;
    return { node: B({ key: index, height: 1, width: rightW - 2 },
      T({ bold: item.heading, ...c('mute') }, fit(` ${sessionWords(siteContextText(item, rightW - 3 - (remove ? 3 : 0)))}`, rightW - 2 - (remove ? 3 : 0))),
      ...(remove ? [h(Hit, { width: 3, height: 1, onClick: remove }, T(c('danger'), ' ✕ '))] : [])) };
  });
  return B({ flexDirection: 'column', height: layout.bodyH - 1, width: layout.cols },
    B({ width: layout.cols, height: 1 },
      h(Hit, { width: layout.cols - 16, height: 1, onClick: proceduresView ? replay : () => {} }, T(c('mute'), fit(proceduresView ? ` r  Replay: ${replayError ? 'Invalid file (new sessions use Off)' : REPLAY_CHOICES.find(([id]) => id === replayMode)?.[1]} · applies at next launch` : ' Site knowledge, procedures and session rules', layout.cols - 16))),
      h(Hit, { width: 16, height: 1, onClick: deleteAll }, T(c('danger'), ' D  Delete all  '))),
    B({ flexDirection: wide ? 'row' : 'column', width: layout.cols, height },
      h(DetailPane, { c, width: leftW, height: heights[0], title: proceduresView ? 'Procedures' : 'Sites', right: `${rows.length} ${proceduresView ? 'procedures' : 'sites'}`, lines, top, focus: true,
        onFocus: () => {}, onScrollTo: setTop, empty: [], footer: [T(c('mute'), fit(row ? ` ${proceduresView ? row.site : row.origin} · Enter details` : ' Saved sign-ins survive forgetting.', width))] }),
      h(DetailPane, { c, width: rightW, height: heights[1], title: 'Context', lines: contextLines, top: contextTop, onScrollTo: setContextTop, focus: false, onFocus: () => {}, empty: [], footer: [] })));
}

function BrokerTui({ initialVaultPath, initialSection, bus, sessionsBackend, historyReader, failuresPanel, relayPanel, createOAuthFlow = createBrokerOAuthFlow }) {
  const { exit } = useApp();
  const { columns, rows } = useTerminalSize();
  const layout = useMemo(() => computeLayout(columns, rows), [columns, rows]);
  const prefs = useRef(loadPrefs());
  const [theme, setTheme] = useState(() => detectTheme(prefs.current.theme));
  const c = useMemo(() => makeC(theme), [theme]);
  const [sortId, setSortId] = useState(() => (SORTS.some(s => s.id === prefs.current.sort) ? prefs.current.sort : 'title'));
  // TABS15: Sort & show's SHOW choice (Passwords only). Held for this run, never written to preferences.
  const [showChoice, setShowId] = useState('all');
  const [searchOpts, setSearchOpts] = useState(() => normalizeSearch(prefs.current.search));
  useEffect(() => {
    prefs.current = { ...prefs.current, theme, sort: sortId, search: searchOpts };
    savePrefs(prefs.current);
  }, [theme, sortId, searchOpts]);
  const cycleTheme = useCallback(() => {
    setTheme(current => THEMES[(THEMES.indexOf(current) + 1) % THEMES.length]);
  }, []);

  const [vaultPath, setVaultPath] = useState(initialVaultPath);
  const [vault, setVault] = useState(null);
  const [listing, setListing] = useState(null);
  const [unlockError, setUnlockError] = useState(null);
  const [screen, setScreen] = useState(initialVaultPath ? 'unlock' : 'create');
  const [vaultName, setVaultName] = useState('Protocolis');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [createField, setCreateField] = useState('name');
  const [passphrase, setPassphrase] = useState('');
  const [keyFile, setKeyFile] = useState(
    process.env.APC_BROKER_KEYFILE ?? loadBinding().keyFile ?? '');
  const [unlockField, setUnlockField] = useState('pass');
  const [unlockBusy, setUnlockBusy] = useState(false);
  const [pulse, setPulse] = useState('⠶');
  const [lockNote, setLockNote] = useState(null);

  // Top navigation. A section is independent of the vault's lock state,
  // so Engine settings stay reachable without unlocking; the Broker's
  // category tab partitions the vault by entry type.
  // The legacy Accounts entry point lands in the one OAuth home, on the
  // site defaults it used to show.
  const legacyAccounts = initialSection === LEGACY_ACCOUNTS;
  const [section, setSection] = useState(() => (SECTION_IDS.includes(initialSection) ? initialSection : 'broker'));
  const [tabCategory, setCategory] = useState(legacyAccounts ? 'oauth' : 'passwords');
  // What the OAuth tab's detail pane shows: the account and its sign-in,
  // the raw fields (the generic editor), or the per-site defaults.
  const [oauthView, setOauthView] = useState(legacyAccounts ? 'defaults' : 'account');
  const [defaultsCursor, setDefaultsCursor] = useState(0);
  // Folders made on a tab this session stay on that tab while still empty.
  const [madeFolders, setMadeFolders] = useState({});
  // The account connection flow: its last safe state, which of OUR
  // operations is running (so a passive check never overlaps one), a
  // failure it threw, and the verification code being typed — bound to the
  // account and the exact challenge it was typed for.
  const [flowState, setFlowState] = useState(() => Object.freeze({ phase: 'idle' }));
  const [pending, setPending] = useState(null);
  const [opError, setOpError] = useState(null);
  const [code, setCode] = useState(EMPTY_CODE);
  const [settings, setSettings] = useState(null);
  const [replayMode, setReplayMode] = useState('on-request');
  const [replayError, setReplayError] = useState(null);
  const [settingsError, setSettingsError] = useState(null);
  const [sectionCursor, setSectionCursor] = useState(0);
  const [sectionTop, setSectionTop] = useState(0);
  const sessionsPort = useMemo(() => sessionsBackend ?? createSessionsTabBackend(), [sessionsBackend]);
  const historyPort = useMemo(() => historyReader ?? (async filters => {
    const { historyFolder, readHistory } = await import('./apc-history.mjs');
    const options = { dir: historyFolder(), ...filters };
    if (!filters?.result || filters.result === 'all') delete options.result;
    if (!filters?.writes) delete options.writes;
    delete options.date;
    return readHistory(options);
  }), [historyReader]);
  const relayPort = useMemo(() => relayPanel ?? createRelayPanel(), [relayPanel]);
  const [relay, setRelay] = useState({ sessions: [], requests: [], pinSet: false });
  const [relayError, setRelayError] = useState(null);
  const [relayBusy, setRelayBusy] = useState(false), relayActing = useRef(false);
  const relayRef = useRef(relay), relayActions = useRef(() => {});
  relayRef.current = relay;
  const relayCount = relay.requests.filter(relayLive).length;
  // Engine › Failures: FAILLOG22's reader as an agent sees it (apc-failures-panel.mjs), read-only, polled while open.
  const failuresPort = useMemo(() => failuresPanel ?? createFailuresPanel(), [failuresPanel]);
  const [failures, setFailures] = useState(null);
  const [failureOpen, setFailureOpen] = useState(null);
  const sessionsActions = useRef(() => {}), actionsHistory = useRef(() => {});
  const [sessionsView, setSessionsView] = useState('running');

  const [focus, setFocus] = useState('list'); // tree | search | list | detail
  const [treeKey, setTreeKey] = useState('all');
  // PROFILES35: the Profiles row of the folder column is a place of its own; while it is selected no tab is active.
  const onProfiles = treeKey === 'profiles';
  // Round 12 (Sol, F2): Profiles stays the area when the Recycle Bin is chosen from it, so the bin lists and restores
  // the Profiles items; choosing any other row or a tab leaves it.
  const [profilesArea, setProfilesArea] = useState(false);
  useEffect(() => {
    if (treeKey === 'profiles') setProfilesArea(true);
    else if (treeKey !== 'bin') setProfilesArea(false);
  }, [treeKey]);
  const inProfilesArea = onProfiles || (profilesArea && treeKey === 'bin');
  const category = inProfilesArea ? 'profiles' : tabCategory;
  const [treeTop, setTreeTop] = useState(0);
  const [expanded, setExpanded] = useState(new Set());
  const [query, setQuery] = useState('');
  const [selection, setSelection] = useState({ id: null, sig: '' });
  const [listView, setListView] = useState({ top: 0, sig: '' });
  const [fieldSel, setFieldSel] = useState({ index: 0, id: null });
  const [detailView, setDetailView] = useState({ top: 0, id: null });
  const [revealed, setRevealed] = useState(EMPTY_REVEALS);
  const [sheet, setSheet] = useState(null);
  const [toastState, setToastState] = useState(null);
  const [clipUntil, setClipUntil] = useState(0);
  const [, setTick] = useState(0);
  // Detail line index of each field row, published by the last render
  // so key handlers can scroll a field into view.
  const detailLineOf = useRef(() => 0);
  // The same for the OAuth site-default rows.
  const oauthLineOf = useRef(() => 0);

  // Lock on teardown (quit, signal): layout cleanup runs synchronously.
  const vaultRef = useRef(null);
  vaultRef.current = vault;
  useLayoutEffect(() => () => {
    try { if (vaultRef.current?.isOpen) vaultRef.current.lock(); } catch {}
  }, []);

  const toast = useCallback((text, tone = 'info') => {
    setToastState({ text, tone, until: Date.now() + (TOAST_MS[tone] ?? 3_000) });
  }, []);

  useEffect(() => {
    let live = true, polling = false;
    const refresh = async () => {
      if (polling) return;
      polling = true;
      try { const next = await relayPort.snapshot(); if (live) { setRelay(next); setRelayError(null); } }
      catch { if (live) {
        setRelayError('Relay is unavailable. Refreshing automatically; approvals are paused.');
        setRelay(value => ({ ...value, requests: [] }));
        setSheet(value => value?.kind === 'relaypin' ? null : value);
      } }
      finally { polling = false; }
    };
    void refresh(); const timer = setInterval(refresh, 1000);
    return () => { live = false; clearInterval(timer); };
  }, [relayPort]);
  useEffect(() => {
    if (sheet?.kind === 'relaypin' && (!canReview(relay, sheet.request) || !relay.requests.some(row => relayLive(row) && relayRequestKey(row) === relayRequestKey(sheet.request)))) {
      setSheet(null); toast('The selected request changed or expired. Select it again before approving.', 'warn');
    }
  }, [relay, sheet, toast]);

  const readListing = v => ({ ...v.list(), bin: v.listRecycleBin().entries, hasBin: v.hasRecycleBin() });
  const refreshListing = useCallback(() => {
    if (vault && vault.isOpen) setListing(readListing(vault));
  }, [vault]);
  // 0.10.14 item 1: never act on a stale copy. Another process (an agent's owner, `apc credentials rotate`, the viewer)
  // may save the vault while this app is unlocked. The file's stamp is checked, as the web viewer checks its key file
  // (apc-viewer-api.mjs fastProbeStamp): the vault is decrypted again only when the file changed. Every re-read and every
  // write runs on one queue, so a re-read never lands between a change and its save.
  const vaultQueue = useRef(Promise.resolve());
  const serialVault = useCallback(fn => {
    const run = vaultQueue.current.then(fn, fn);
    vaultQueue.current = run.catch(() => {});
    return run;
  }, []);
  const rereadVault = useCallback(async v => {
    if (!v?.isOpen) return false;
    let answer;
    try { answer = await v.refresh(); } catch { return false; }
    if (answer?.refreshed !== true) return false;
    if (vaultRef.current === v && v.isOpen) setListing(readListing(v));
    return true;
  }, []);
  const freshen = useCallback(() => serialVault(() => rereadVault(vaultRef.current)), [serialVault, rereadVault]);
  useEffect(() => {
    if (!vault?.isOpen) return undefined;
    const timer = setInterval(() => { void freshen(); }, VAULT_STAMP_MS);
    timer.unref?.();
    return () => clearInterval(timer);
  }, [vault, freshen]);

  // --- settings ---------------------------------------------------------
  // Read from disk, never written back on a read failure: a malformed or
  // unknown-schema file surfaces as a message and keeps its bytes.
  const [agentChanges, setAgentChanges] = useState([]);
  const reloadSettings = useCallback(() => {
    try { setAgentChanges(readAgentChanges({}, Number.MAX_SAFE_INTEGER)); } catch { setAgentChanges([]); }
    try {
      setSettings(loadApcSettings());
      setSettingsError(null);
    } catch (error) {
      setSettings(null);
      setSettingsError(String(error?.message ?? error).slice(0, 120));
    }
    try {
      setReplayMode(loadReplaySettings().mode);
      setReplayError(null);
    } catch (error) {
      setReplayMode(null);
      setReplayError(String(error?.message ?? error).slice(0, 120));
    }
  }, []);
  useEffect(() => { reloadSettings(); }, [reloadSettings]);
  useEffect(() => {
    if (!['engine', 'sessions'].includes(section)) return;
    const timer = setInterval(reloadSettings, 2000);
    return () => clearInterval(timer);
  }, [section, reloadSettings]);
  useEffect(() => {
    if (section !== 'engine') return;
    let live = true;
    const load = () => failuresPort.read(failureOpen).then(view => { if (live) setFailures(view); }, () => {});
    void load();
    const timer = setInterval(load, FAILURES_REFRESH_MS);
    return () => { live = false; clearInterval(timer); };
  }, [section, failuresPort, failureOpen]);


  const chooseSection = useCallback(next => {
    if (!SECTION_IDS.includes(next)) return;
    setSection(next);
    setRevealed(EMPTY_REVEALS);
    setSheet(null);
    setSectionCursor(0);
    setSectionTop(0);
  }, []);

  // --- derived: tree, scope, list --------------------------------------
  // The Broker tab partitions the vault BEFORE any folder scope or search
  // ranking, so a search can never surface an entry from another tab —
  // not even with "search all folders" on.
  const treeListing = useMemo(() => (listing === null ? null : {
    ...listing,
    entries: listing.entries.filter(entry => categoryOf(entry) === tabCategory),
    folders: categoryFolders(listing, tabCategory, madeFolders),
    // Round 12: the bin row counts, and the bin lists, the area's own: the Profiles items while Profiles is the area.
    bin: (listing.bin ?? []).filter(entry => categoryOf(entry) === (inProfilesArea ? 'profiles' : tabCategory)),
  }), [listing, tabCategory, madeFolders, inProfilesArea]);
  const profileCount = listing === null ? 0 : listing.entries.filter(entry => categoryOf(entry) === 'profiles').length;
  // The list is the Profiles alone while that row is selected, the tab's entries otherwise.
  const categoryListing = useMemo(() => (treeListing === null || !onProfiles ? treeListing : {
    ...listing,
    entries: listing.entries.filter(entry => categoryOf(entry) === 'profiles'),
    folders: [],
    bin: treeListing.bin,
  }), [treeListing, listing, onProfiles]);
  const tree = useMemo(() => buildTree(treeListing, expanded, profileCount, { types: tabCategory !== 'passwords' }),
    [treeListing, expanded, profileCount, tabCategory]);
  // The SHOW choice narrows the Passwords tab only; elsewhere it reads as every entry.
  const showId = tabCategory === 'passwords' && !onProfiles ? showChoice : 'all';
  const treeIndex = Math.max(0, tree.findIndex(row => row.key === treeKey));
  const scopeKey = onProfiles ? 'all' : tree.some(row => row.key === treeKey) ? treeKey : 'all';
  const searching = query.trim().length > 0;
  const searchSig = `${searchOpts.fuzzy}${searchOpts.caseSensitive}${searchOpts.allFolders}${Object.values(searchOpts.fields).join('')}`;
  // Every hand-made selection signature below carries the same five parts (TABS15 added showId).
  const filterSig = JSON.stringify([scopeKey, query, searchSig, sortId, showId]);
  const allEntries = useMemo(() => (categoryListing?.entries ?? []).filter(entry => showsEntry(entry, showId)), [categoryListing, showId]);
  const vaultEntryCount = listing?.entries.length ?? 0;
  const inBin = scopeKey === 'bin';
  const scoped = useMemo(() => (inBin ? categoryListing?.bin ?? [] : allEntries.filter(entry => inScope(entry, scopeKey))),
    [inBin, categoryListing, allEntries, scopeKey]);
  const [accounts, setAccounts] = useState(null);
  const [rankAccounts, setRankAccounts] = useState([]);
  const [orderTick, setOrderTick] = useState(0);
  // Compute ranks from the whole vault, not the terminal's search or folder results.
  const linkedOrder = useMemo(() => {
    if (category !== 'oauth' || !vault?.isOpen) return new Map();
    const present = vaultOrderIds((listing?.entries ?? []).map(entry => entry.id));
    const view = accountOrderView({ accounts: rankAccounts, present });
    return new Map((view.providers ?? []).flatMap((group, providerIndex) => group.rows.filter(row => row.rank).map(row => [row.accountId,
      { ...row, group, provider: group.provider, visiblePosition: providerIndex * 1000 + row.rank }])));
  }, [category, vault, listing, rankAccounts, settings, orderTick, searching]);
  const items = useMemo(() => {
    const withRank = item => linkedOrder.has(item.entry.id) ? { ...item, accountRank: linkedOrder.get(item.entry.id).rank } : item;
    if (!searching) {
      const slot = entry => linkedOrder.get(entry.id)?.visiblePosition ?? Number.MAX_SAFE_INTEGER;
      return sortEntries(scoped, sortId).sort((a, b) => slot(a) - slot(b)).map(entry => withRank({ entry }));
    }
    const pool = searchOpts.allFolders && !inBin ? allEntries : scoped;
    const found = searchEntries(pool, query, searchOpts);
    const ranked = parseQuery(query).terms.length > 0;
    if (ranked) return found.map(withRank);
    const byId = new Map(found.map(result => [result.entry.id, result]));
    return sortEntries(found.map(result => result.entry), sortId).map(entry => withRank(byId.get(entry.id)));
  }, [searching, scoped, allEntries, query, searchOpts, sortId, inBin, linkedOrder]);
  // What a search would find beyond the current folder (empty-state hint).
  const elsewhere = useMemo(() => {
    if (!searching || searchOpts.allFolders || inBin || items.length > 0) return 0;
    return searchEntries(allEntries, query, searchOpts).length;
  }, [searching, searchOpts, items.length, allEntries, query, inBin]);
  // 0.10.15 item 5b (the owner, 1 Dec: "Stripe" searched on one tab, the agent's login was on another): matches of the
  // search text alone, across every tab and the Profiles, that the tab, the Show filter or the folder scope hide. The
  // Recycle Bin never counts. Names only ever reach the screen, as the list shows them; `tab` is where Show them goes.
  const otherHits = useMemo(() => {
    if (!searching || inBin || listing === null) return null;
    const shown = new Set(items.map(item => item.entry.id));
    const hidden = searchEntries(listing.entries, query, searchOpts).filter(result => !shown.has(result.entry.id));
    if (hidden.length === 0) return null;
    const here = onProfiles ? 'profiles' : tabCategory;
    const perTab = new Map();
    for (const result of hidden) { const tab = categoryOf(result.entry); perTab.set(tab, (perTab.get(tab) ?? 0) + 1); }
    const away = [...perTab.keys()].filter(tab => tab !== here);
    // The tab holding most of them (the tabs' own order on a tie); the current one when they are all on it.
    const order = [...CATEGORY_IDS, 'profiles'];
    const tab = away.length === 0 ? here
      : away.sort((a, b) => (perTab.get(b) - perTab.get(a)) || (order.indexOf(a) - order.indexOf(b)))[0];
    const where = away.length === 0 ? 'hidden by your filters' : perTab.has(here) ? 'on other tabs or hidden by your filters' : 'on other tabs';
    const count = hidden.length;
    return { count, tab, line: `${count} more ${count === 1 ? 'match' : 'matches'} ${where}` };
  }, [searching, inBin, listing, items, query, searchOpts, onProfiles, tabCategory]);
  // Show them: the tab (or the Profiles) holding the hidden matches, every folder, every entry; the search text stays.
  const showOtherHits = useCallback(() => {
    if (!otherHits) return;
    if (otherHits.tab === 'profiles') setTreeKey('profiles');
    else {
      if (otherHits.tab !== tabCategory || inProfilesArea) setCategory(otherHits.tab);
      setTreeKey('all');
      if (otherHits.tab === 'oauth') setOauthView('account');
    }
    setShowId('all');
    setTreeTop(0);
    setSelection({ id: null, sig: '' });
    setListView({ top: 0, sig: '' });
    setFieldSel({ index: 0, id: null });
    setRevealed(EMPTY_REVEALS);
    setFocus('list');
  }, [otherHits, tabCategory, inProfilesArea]);
  const selIndex = selection.sig === filterSig
    ? Math.max(0, items.findIndex(item => item.entry.id === selection.id)) : 0;
  const selected = items[selIndex]?.entry ?? null;
  const listTop = listView.sig === filterSig ? listView.top : keepVisible(0, selIndex, layout.listItems);
  const visibleItems = layout.listItems;

  const selectIndex = useCallback((index, { scroll = true } = {}) => {
    if (items.length === 0) return;
    const next = clamp(index, 0, items.length - 1);
    setSelection({ id: items[next].entry.id, sig: filterSig });
    if (scroll) setListView(view => ({ top: keepVisible(view.sig === filterSig ? view.top : 0, next, visibleItems), sig: filterSig }));
  }, [items, filterSig, visibleItems]);
  const scrollListTo = useCallback(top => setListView({ top, sig: filterSig }), [filterSig]);
  // Leaving a search keeps the entry it found selected when the folder
  // view still lists it (as a desktop vault does).
  const clearSearch = useCallback(() => {
    setSelection({ id: items[selIndex]?.entry.id ?? null, sig: JSON.stringify([scopeKey, '', searchSig, sortId, showId]) });
    setQuery('');
  }, [items, selIndex, scopeKey, searchSig, sortId, showId]);
  // Switching tab drops the folder scope, the query and the selection that
  // belonged to the previous tab rather than carrying a stale key across.
  const chooseCategory = useCallback(next => {
    if (!CATEGORY_IDS.includes(next) || (next === tabCategory && !inProfilesArea)) return;
    setCategory(next);
    setTreeKey('all');
    setTreeTop(0);
    setQuery('');
    setSelection({ id: null, sig: '' });
    setListView({ top: 0, sig: '' });
    setFieldSel({ index: 0, id: null });
    setRevealed(EMPTY_REVEALS);
    setFocus('list');
    if (next === 'oauth') setOauthView('account');
  }, [tabCategory, inProfilesArea]);
  const showProfiles = useCallback(() => {
    setTreeKey('profiles');
    setTreeTop(0);
    setQuery('');
    setSelection({ id: null, sig: '' });
    setListView({ top: 0, sig: '' });
    setFieldSel({ index: 0, id: null });
    setRevealed(EMPTY_REVEALS);
    setFocus('list');
  }, []);
  const cycleCategory = useCallback(delta => {
    const at = CATEGORY_IDS.indexOf(tabCategory);
    chooseCategory(CATEGORY_IDS[(at + delta + CATEGORY_IDS.length) % CATEGORY_IDS.length]);
  }, [tabCategory, chooseCategory]);

  // --- reveals and ticking ---------------------------------------------
  const selectedId = selected?.id ?? null;
  useEffect(() => { setRevealed(EMPTY_REVEALS); }, [selectedId]);
  const reveals = revealed.id === selectedId ? revealed.until : EMPTY_REVEALS.until;
  const now = Date.now();
  const needsTick = reveals.size > 0 || clipUntil > now || (toastState && toastState.until > now) || unlockBusy;
  useEffect(() => {
    if (!needsTick) return undefined;
    const timer = setInterval(() => {
      const at = Date.now();
      setTick(t => t + 1);
      setRevealed(current => {
        if (current.until.size === 0) return current;
        const next = new Map([...current.until].filter(([, until]) => until > at));
        return next.size === current.until.size ? current : { id: current.id, until: next };
      });
    }, unlockBusy ? 120 : 1000); // the key-derivation spinner animates
    return () => clearInterval(timer);
  }, [needsTick, unlockBusy]);

  // --- vault lifecycle -------------------------------------------------
  const external = isExternalVault(vaultPath ?? '');
  const summary = vault?.isOpen
    ? `${path.basename(vaultPath)} · ${vaultEntryCount} entries${external ? (vault.readOnly === true ? ' · read-only' : ' · shared, read-write') : ''}`
    : 'locked';

  const doUnlock = useCallback(async ({ fromKeychain = false } = {}) => {
    if (unlockBusy) return;
    let secret = passphrase;
    setUnlockBusy(true); setUnlockError(null);
    try {
      if (fromKeychain) {
        // The noninteractive read may refuse a locked keychain or item ACL.
        // Its passphrase goes straight to the vault, never component state.
        secret = keychainPassphrase({ vaultPath: path.resolve(vaultPath) });
        if (!secret) {
          setUnlockError('no keychain enrollment for this vault (apc broker enroll)');
          return;
        }
      }
      const opened = await ApCBrokerVault.open(vaultPath, {
        passphrase: secret,
        keyFile: keyFile.trim().length > 0 ? keyFile.trim() : undefined,
        readOnly: isExternalVault(vaultPath) && !loadBinding().writable,
      });
      pushRecent(vaultPath);
      const fresh = readListing(opened);
      setVault(opened);
      setListing(fresh);
      setPassphrase('');
      setLockNote(null);
      setToastState(null);
      setScreen('browser');
      setFocus('list');
      // Folders open expanded, like a desktop vault's group tree.
      setExpanded(new Set(fresh.folders.filter(f => fresh.folders.some(g => g.startsWith(`${f}/`)))));
    } catch (error) {
      setUnlockError(error?.code === 'broker_vault_locked'
        ? `${error.message} ${error.action}`
        : String(error?.message ?? error).slice(0, 90));
      setPassphrase('');
    } finally {
      setUnlockBusy(false);
    }
  }, [vaultPath, passphrase, keyFile, unlockBusy]);

  const doCreate = useCallback(async () => {
    if (unlockBusy) return;
    if (passphrase.length < 8) { setUnlockError('Use at least 8 characters for your master password.'); return; }
    if (passphrase !== confirmPassword) { setUnlockError('The master passwords do not match.'); return; }
    setUnlockBusy(true); setUnlockError(null);
    try {
      const binding = await createBoundVault(vaultName, async temporary => {
        const created = await ApCBrokerVault.create(temporary, { passphrase });
        created.lock();
      });
      // Reopen at the published path so future saves use the bound destination.
      setVaultPath(binding.vaultPath); setKeyFile('');
      const opened = await ApCBrokerVault.open(binding.vaultPath, { passphrase });
      pushRecent(binding.vaultPath);
      setVault(opened); setListing(readListing(opened));
      setPassphrase(''); setConfirmPassword(''); setLockNote(null); setToastState(null);
      setScreen('browser'); setFocus('list');
    } catch (error) {
      setUnlockError(String(error?.message ?? error).slice(0, 90));
    } finally { setUnlockBusy(false); }
  }, [vaultName, passphrase, confirmPassword, unlockBusy]);

  const doLock = useCallback(() => {
    try { if (vault?.isOpen) vault.lock(); } catch {}
    setVault(null); setListing(null); setSelection({ id: null, sig: '' });
    setRevealed(EMPTY_REVEALS); setSheet(null); setScreen(vaultPath ? 'unlock' : 'create'); setQuery('');
    setPassphrase(''); setConfirmPassword('');
    setUnlockField('pass'); setToastState(null);
    // A typed verification code never outlives the unlocked session. The
    // account flow itself is disposed by its effect once the vault is gone.
    setCode(EMPTY_CODE); setMadeFolders({});
  }, [vault, vaultPath]);

  const quit = useCallback(() => {
    try { if (vault?.isOpen) vault.lock(); } catch {}
    exit();
  }, [vault, exit]);

  // Idle auto-lock: any key or mouse event counts as activity.
  const lastActivity = useRef(Date.now());
  const lockRef = useRef(doLock);
  lockRef.current = doLock;
  useEffect(() => {
    if (!bus) return undefined;
    const bump = () => { lastActivity.current = Date.now(); };
    bus.on('mouse', bump);
    return () => { bus.off('mouse', bump); };
  }, [bus]);
  useEffect(() => {
    if (screen !== 'browser' || IDLE_LOCK_MS === 0) return undefined;
    lastActivity.current = Date.now();
    const timer = setInterval(() => {
      if (Date.now() - lastActivity.current < IDLE_LOCK_MS) return;
      lockRef.current();
      const at = new Date();
      const idle = IDLE_LOCK_MS >= 60_000 ? `${Math.round(IDLE_LOCK_MS / 60_000)} min` : `${Math.round(IDLE_LOCK_MS / 1000)} s`;
      setLockNote(`Locked after ${idle} idle · ${String(at.getHours()).padStart(2, '0')}:${String(at.getMinutes()).padStart(2, '0')}`);
    }, clamp(Math.round(IDLE_LOCK_MS / 4), 250, 5_000));
    return () => clearInterval(timer);
  }, [screen]);

  // Every vault write: mutate in memory, then the single-writer save
  // (lease, re-read, merge, atomic write). Failures surface as a toast.
  // Item 1: the change is made on the copy read just now, never on the one read at unlock.
  const mutate = useCallback((what, change, { done } = {}) => serialVault(async () => {
    if (!vault?.isOpen) return null;
    if (vault.readOnly === true) { toast(`read-only vault — ${what} refused (apc broker bind --write)`, 'warn'); return null; }
    await rereadVault(vault);
    if (!vault.isOpen) return null;
    let result;
    try {
      result = change(vault);
    } catch (error) {
      toast(`${what} failed: ${String(error?.message ?? error).slice(0, 80)}`, 'danger');
      refreshListing();
      return null;
    }
    if (result === UNCHANGED) { refreshListing(); return null; }
    try {
      await vault.save();
    } catch (error) {
      toast(`${what} not saved: ${String(error?.message ?? error).slice(0, 80)}`, 'danger');
      refreshListing();
      return null;
    }
    refreshListing();
    done?.(result);
    return result;
  }), [vault, toast, refreshListing, serialVault, rereadVault]);

  // A person opening Profiles opts into the normal vault view. Run the
  // automatic import once on that transition, never from rendering or a read API.
  useEffect(() => {
    if (!onProfiles || screen !== 'browser' || !vault?.isOpen || vault.readOnly === true) return undefined;
    let binding;
    try { binding = loadBinding(); } catch { return undefined; }
    if (!binding.writable || !binding.vaultPath || path.resolve(binding.vaultPath) !== path.resolve(vaultPath ?? '')) return undefined;
    let active = true;
    void serialVault(async () => {
      if (!active || vaultRef.current !== vault || !vault.isOpen) return;
      const result = await vault.personTidyStore().importCardAddresses();
      if (result.made) await rereadVault(vault);
    }).catch(() => { if (active) toast('Billing addresses were not saved. Open Profiles again to retry.', 'warn'); });
    return () => { active = false; };
  }, [onProfiles, screen, vault, vaultPath, serialVault, rereadVault, toast]);

  // --- clipboard -------------------------------------------------------
  const copyValue = useCallback(async (value, what, { secret = true, origin } = {}) => {
    if (!value) { toast(`${what} is empty`, 'warn'); return; }
    if (origin !== undefined) {
      // A vault value leaving for the clipboard: the owner's transfer-
      // transfer mode controls it without opening an OS dialog.
      const gate = await confirmTransfer({ origin: origin || undefined, action: `copy the ${what} to the clipboard` });
      if (!gate.allowed) { toast(`copy refused (${gate.message ?? 'denied'}). ${gate.action ?? ''}`, 'warn'); return; }
    }
    // BROKERLEARN28: a secret goes current-host-only (never Universal Clipboard) and marked concealed for clipboard
    // managers; plain pbcopy stays for everything else and as the fallback where AppKit cannot be reached.
    const copied = secret ? copyToClipboard(value) : null;
    if (!copied && !yankText(value)) { toast('clipboard unavailable (pbcopy)', 'warn'); return; }
    if (secret && CLIPBOARD_SECONDS > 0) {
      scheduleClipboardClear(value, CLIPBOARD_SECONDS);
      setClipUntil(Date.now() + CLIPBOARD_SECONDS * 1000);
      toast(`✓ copied ${what}`, 'ok'); // the footer counts the clear down
    } else {
      toast(`✓ copied ${what}`, 'ok');
    }
  }, [toast]);
  const readField = useCallback((entry, label) => {
    try { return releaseBrokerValue(vault, entry.id, label); } catch { return ''; }
  }, [vault]);
  // ADDRSUGGEST01431: the saved-address list reads as the detail editor reads (readField, the release with its site-lock
  // check), and tells a lock's refusal as the editor does (merge read C): a site-locked entry whose saved, non-empty value
  // reads empty is refused. Nothing is read around it.
  const readForList = useCallback((entry, label) => {
    const value = readField(entry, label);
    if (value === '' && entry.siteLocked === true) {
      let empty = true;
      try { empty = vault.fieldIsEmpty(entry.id, label); } catch {}
      if (!empty) return { refused: true };
    }
    return { value };
  }, [readField, vault]);
  // Round 2, F3: each place field is read once per state of the vault, not once per sheet: the reads are kept until the
  // vault changes (any save, re-read or lock gives a new listing), then dropped.
  // A read may stop after `budgetMs` (null: not done yet; what it read is kept, and the next call goes on from there).
  const addressReads = useRef(new Map());
  useEffect(() => { addressReads.current = new Map(); }, [vault, listing]);
  const readAddressSources = useCallback((self, budgetMs = Infinity) => {
    if (!vault?.isOpen) return { entries: [], profiles: [] };
    const reads = addressReads.current;
    const deadline = performance.now() + budgetMs;
    let fresh = 0;
    const read = (entry, label) => {
      const key = `${entry.id}\u0000${label}`;
      if (!reads.has(key)) {
        // Every step reads at least one field, so a step always moves the read on.
        if (fresh > 0 && performance.now() > deadline) throw STOP_READING;
        reads.set(key, readForList(entry, label));
        fresh += 1;
      }
      return reads.get(key);
    };
    try {
      return brokerAddressSources(listing?.entries ?? vault.list().entries, read, self);
    } catch (error) {
      if (error === STOP_READING) return null;
      throw error;
    }
  }, [vault, listing, readForList]);
  // Item 1: a copy reads the vault as it is now on disk (re-read first when the file changed).
  const copyEntryField = useCallback(async (entry, label, what) => {
    if (!entry) { toast('no entry selected', 'warn'); return; }
    if (label === 'URL') { copyValue(entry.origin ?? '', 'website', { secret: false }); return; }
    if (inBin) { toast('in the Recycle Bin — restore it first (R)', 'warn'); return; }
    await freshen();
    const current = vault?.isOpen ? (vault.list().entries.find(row => row.id === entry.id) ?? null) : null;
    if (!current) { toast(`${entry.title} is no longer in the vault`, 'warn'); return; }
    if (!current.fields.some(f => f.label === label)) { toast(`${current.title} has no ${what}`, 'warn'); return; }
    let blank = true;
    try { blank = vault.fieldIsEmpty(current.id, label); } catch {}
    if (blank) { toast(`${what} is empty`, 'warn'); return; }
    copyValue(readField(current, label), what, { origin: hostOf(current.origin) });
  }, [copyValue, readField, toast, vault, inBin, freshen]);

  // --- sheets ------------------------------------------------------------
  // Item 1: an edit remembers the digest of the value it replaces, so a save can tell when the same field changed
  // underneath it (the person is then shown both values and chooses). Read through the app's one value read.
  const fieldDigest = useCallback((entryId, label) => fieldDigestOf(readField({ id: entryId }, label)), [readField]);
  const openSheet = useCallback(next => {
    setRevealed(EMPTY_REVEALS);
    if (next?.kind === 'edit' && next.row?.expiry && next.entry?.id && next.base === undefined) {
      next = { ...next, base: expiryDigestOf(next.row.expiry.map(([label]) => [label, readField({ id: next.entry.id }, label)])) };
    } else if (next?.kind === 'edit' && next.row?.field && next.entry?.id && next.base === undefined) {
      next = { ...next, base: fieldDigest(next.entry.id, next.row.field) };
    }
    setSheet(next);
  }, [fieldDigest, readField]);
  const closeSheet = useCallback(() => setSheet(null), []);
  const writable = vault?.isOpen && vault.readOnly !== true;
  const refuseReadOnly = useCallback(what => {
    toast(`read-only vault — ${what} refused (apc broker bind --write)`, 'warn');
  }, [toast]);

  // The tab you are on chooses the creation form: personal records get
  // their schema-guided form, OAuth gets the account form (provider and
  // sign-in, no tokens), and Passwords keeps the wizard. The wizard stays
  // reachable for an OAuth profile from the palette, as the advanced path.
  const newEntry = useCallback(() => {
    if (!writable) { refuseReadOnly(category === 'oauth' ? 'new account' : category === 'profiles' ? 'new profile' : 'new entry'); return; }
    if (category === 'personal') { openSheet({ kind: 'personal' }); return; }
    // PROFILES35 (the owner's Profiles page): Profiles' New makes an email or a phone number; a person record is the
    // palette's "new person profile".
    if (category === 'profiles') { openSheet({ kind: 'personal', types: PROFILE_ITEM_TYPES }); return; }
    if (category === 'oauth') {
      openSheet({ kind: 'oauthnew', provider: selected?.type === 'oauth-profile' ? providerForEntry(selected) : null });
      return;
    }
    // TABS15: the Keys tab's New makes an API key, a private key, an access token or a client secret.
    if (category === 'keys') { openSheet({ kind: 'wizard', type: 'api-key', types: KEY_TYPES }); return; }
    openSheet({ kind: 'wizard', type: 'login' });
  }, [writable, refuseReadOnly, openSheet, category, selected]);
  const newFolder = useCallback(() => {
    if (!writable) { refuseReadOnly('new folder'); return; }
    openSheet({ kind: 'newfolder', parent: folderOfScope(scopeKey) });
  }, [writable, refuseReadOnly, openSheet, scopeKey]);
  const renameFolder = useCallback(() => {
    if (!writable) { refuseReadOnly('rename'); return; }
    if (!scopeKey.startsWith('f:')) { toast('select a folder to rename', 'warn'); return; }
    openSheet({ kind: 'renamefolder', path: scopeKey.slice(2) });
  }, [writable, refuseReadOnly, scopeKey, toast, openSheet]);
  const binRefuse = useCallback(() => toast('in the Recycle Bin — restore it first (R)', 'warn'), [toast]);
  const deleteEntry = useCallback(() => {
    if (!selected) return;
    if (inBin) { toast('the broker never purges — empty the Recycle Bin in KeeVault', 'warn'); return; }
    if (!writable) { refuseReadOnly('delete'); return; }
    openSheet({ kind: 'delete', entry: selected });
  }, [selected, inBin, writable, refuseReadOnly, openSheet, toast]);
  const renameEntry = useCallback(() => {
    if (!selected) return;
    if (inBin) { binRefuse(); return; }
    if (!writable) { refuseReadOnly('rename'); return; }
    openSheet({ kind: 'renameentry', entry: selected });
  }, [selected, inBin, binRefuse, writable, refuseReadOnly, openSheet]);
  const moveEntry = useCallback(() => {
    if (!selected) return;
    if (inBin) { binRefuse(); return; }
    if (!writable) { refuseReadOnly('move'); return; }
    openSheet({ kind: 'move', entry: selected });
  }, [selected, inBin, binRefuse, writable, refuseReadOnly, openSheet]);
  const addField = useCallback(section => {
    if (!selected) return;
    if (inBin) { binRefuse(); return; }
    if (!writable) { refuseReadOnly('edits'); return; }
    // A profile offers the rest of the section it was asked from; anywhere else the free-form editor.
    if (selected.type === PROFILE_TYPE) {
      if (typeof section === 'string' && PROFILE_SECTIONS.some(item => item.id === section)) openSheet({ kind: 'profilefield', entry: selected, section });
      else openSheet({ kind: 'addfield', entry: selected });
      return;
    }
    // A personal record offers the rest of its schema by name first; the
    // free-form editor stays one keystroke away behind "Other…".
    if (PERSONAL_ENTRY_TYPES.has(selected.type)) { openSheet({ kind: 'personalfield', entry: selected }); return; }
    openSheet({ kind: 'addfield', entry: selected });
  }, [selected, inBin, binRefuse, writable, refuseReadOnly, openSheet]);

  // PROFILES35 documents: read what the person points at, check it, store it as an attachment; or write a copy out.
  const storeDocument = useCallback(async (entry, row, rawPath) => {
    if (!vault?.isOpen) return;
    if (vault.readOnly === true) { refuseReadOnly('add document'); return; }
    try {
      const file = typedPath(rawPath);
      const info = statSync(file);
      if (!info.isFile()) throw new Error('that is not a file');
      if (info.size === 0 || info.size > MAX_PROFILE_DOCUMENT_BYTES) throw new Error(`a document is 1 byte to ${MAX_PROFILE_DOCUMENT_BYTES / 1048576} MB`);
      const bytes = readFileSync(file);
      const sniffed = sniffDocumentType(bytes);
      const named = profileMimeOf(path.basename(file));
      const slot = row.slot ? PROFILE_DOCUMENTS.find(item => item.id === row.slot) : null;
      if (slot) {
        if (!sniffed || !slot.accept.includes(sniffed)) throw new Error(`${slot.title} takes ${slot.accept.map(type => ({ 'image/png': 'PNG', 'image/jpeg': 'JPEG', 'image/webp': 'WebP', 'application/pdf': 'PDF' })[type] ?? type).join(', ')}`);
        if (named !== 'application/octet-stream' && named !== sniffed) throw new Error('the file name does not match what the file is');
      }
      const given = slot ? { document: slot.id, mimeType: sniffed, bytes: new Uint8Array(bytes) }
        // A new Other document never replaces another of the same name (scan.pdf, then scan (2).pdf), as the app does.
        : { name: row.doc?.name ?? profileOtherDocumentName(path.basename(file), (entry.documents ?? []).map(doc => doc.name)),
          mimeType: sniffed ?? named, bytes: new Uint8Array(bytes) };
      await vault.setProfileDocument(entry.id, given);
      await vault.save();
      refreshListing();
      toast(`✓ ${row.doc ? 'replaced' : 'added'} ${slot?.title ?? given.name}`, 'ok');
    } catch (error) {
      refreshListing();
      toast(`document not stored: ${String(error?.code === 'ENOENT' ? 'no such file' : error?.message ?? error).slice(0, 80)}`, 'danger');
    }
  }, [vault, toast, refreshListing, refuseReadOnly]);
  const saveDocumentCopy = useCallback((entry, row, rawPath) => {
    try {
      let target = typedPath(rawPath);
      try { if (statSync(target).isDirectory()) target = path.join(target, row.doc.name); } catch { /* a new file name */ }
      const stored = vault.profileDocumentBytes(entry.id, row.doc.name);
      writeFileSync(target, stored.bytes, { mode: 0o600, flag: 'wx' });
      toast(`✓ saved a copy of ${row.doc.name}`, 'ok');
    } catch (error) {
      toast(`copy not saved: ${String(error?.code === 'EEXIST' ? 'that file already exists' : error?.message ?? error).slice(0, 80)}`, 'danger');
    }
  }, [vault, toast]);

  const restoreEntry = useCallback(() => {
    if (!selected || !inBin) { toast('restore works in the Recycle Bin', 'info'); return; }
    if (!writable) { refuseReadOnly('restore'); return; }
    const entry = selected;
    void mutate('restore', v => v.restoreEntry(entry.id), {
      done: result => toast(`✓ ${entry.title} restored to ${folderTrail(result?.folder ?? '')}`, 'ok'),
    });
  }, [selected, inBin, writable, refuseReadOnly, mutate, toast]);

  // --- tree actions ----------------------------------------------------
  const selectableTree = useMemo(() => tree.map((row, index) => (SELECTABLE.has(row.kind) ? index : -1)).filter(i => i >= 0), [tree]);
  const treeVisible = layout.treeRows - (listing?.hasBin ? 1 : 0);
  const pickTree = useCallback((key, { scroll = true } = {}) => {
    setTreeKey(key);
    const index = tree.findIndex(row => row.key === key);
    if (scroll && index >= 0) setTreeTop(top => keepVisible(top, index, treeVisible));
  }, [tree, treeVisible]);
  const moveTree = useCallback(delta => {
    if (selectableTree.length === 0) return;
    const at = selectableTree.indexOf(treeIndex);
    let next;
    if (delta === -Infinity) next = selectableTree[0];
    else if (delta === Infinity) next = selectableTree.at(-1);
    else if (at === -1) next = selectableTree[0];
    else next = selectableTree[clamp(at + delta, 0, selectableTree.length - 1)];
    pickTree(tree[next].key);
  }, [selectableTree, treeIndex, tree, pickTree]);
  const toggleFolder = useCallback((row, force) => {
    if (!row || row.kind !== 'folder' || !row.hasKids) return;
    const open = force ?? !expanded.has(row.path);
    setExpanded(before => {
      const next = new Set(before);
      if (open) next.add(row.path); else next.delete(row.path);
      return next;
    });
    // Collapsing over the cursor moves it up to the collapsed folder.
    if (!open && treeKey.startsWith(`f:${row.path}/`)) setTreeKey(`f:${row.path}`);
  }, [expanded, treeKey]);
  // Make a folder's row visible: every ancestor opens.
  const revealFolder = useCallback(folder => {
    if (!folder) return;
    const parts = folder.split('/');
    setExpanded(before => {
      const next = new Set(before);
      for (let depth = 1; depth < parts.length; depth += 1) next.add(parts.slice(0, depth).join('/'));
      return next;
    });
  }, []);
  const setAllExpanded = useCallback(open => {
    const folders = listing?.folders ?? [];
    setExpanded(open ? new Set(folders.filter(f => folders.some(g => g.startsWith(`${f}/`)))) : new Set());
    if (!open && treeKey.startsWith('f:')) setTreeKey(`f:${treeKey.slice(2).split('/')[0]}`);
  }, [listing, treeKey]);

  // A resize (or a pane sliding in) re-seats each cursor in its window;
  // plain wheel scrolling is left alone.
  useEffect(() => { setTreeTop(top => keepVisible(top, treeIndex, treeVisible)); },
    [treeVisible, layout.mode, focus === 'tree']);
  useEffect(() => {
    setListView(view => ({ top: keepVisible(view.sig === filterSig ? view.top : 0, selIndex, visibleItems), sig: filterSig }));
  }, [visibleItems, layout.mode]);

  // The OAuth accounts beside the sessions sheet, read passively: the identity
  // kernel's own status when it runs, its saved registry when it does not —
  // opening the sheet never starts a daemon, a browser or a sign-in.
  // Where the identity kernel keeps its registry. The environment always
  // wins: APC_IDENTITY_STATE_ROOT names the root outright and
  // EXP239_STATE_ROOT names the engine state it hangs under, and the
  // kernel resolves both itself. Passing the saved setting on top of
  // either would silently point the UI at a different registry than every
  // other reader of the same environment, so we pass nothing at all then.
  const envStateRoot = process.env.APC_IDENTITY_STATE_ROOT || process.env.EXP239_STATE_ROOT;
  const identityStateRoot = !envStateRoot && typeof settings?.engine?.stateRoot === 'string'
    ? path.join(settings.engine.stateRoot, 'identity-kernel') : null;
  const oauthHome = section === 'broker' && category === 'oauth';
  useEffect(() => {
    // OAUTH16: the Engine section's default-account rows list the same saved accounts.
    const wanted = sheet?.kind === 'sessions' || sheet?.kind === 'sitedefault' || oauthHome || section === 'engine';
    if (!wanted || !vault?.isOpen) { setAccounts(null); setRankAccounts([]); return undefined; }
    let live = true;
    const list = status => {
      if (!live || !vault.isOpen) return;
      setAccounts(listBrokerIdentities(vault.list(), status));
      setRankAccounts(accountOrderRegistryRows(status));
    };
    readIdentityKernelStatus({ passive: true, ...(identityStateRoot === null ? {} : { stateRoot: identityStateRoot }) })
      .then(list, () => list({ unavailable: true }));
    return () => { live = false; };
  }, [sheet?.kind, oauthHome, section === 'engine', vault, listing, identityStateRoot]);

  // Remembered per-site defaults, scoped to THIS vault file: an origin, a
  // provider, and the id of the account that site signs in with. No
  // labels, no usernames, no values.
  const siteRows = useMemo(() => {
    if (settings === null || !vaultPath) return [];
    try { return listSiteAccounts(settings, vaultPath); } catch { return []; }
  }, [settings, vaultPath]);
  const accountById = useMemo(
    () => new Map((accounts ?? []).map(account => [account.accountId, account])), [accounts]);

  const saveFailed = useCallback(error => {
    toast(`settings not saved: ${String(error?.message ?? error).slice(0, 80)}`, 'danger');
  }, [toast]);
  const writeSiteAccount = useCallback((origin, provider, accountId) => {
    try {
      setSettings(rememberSiteAccount({ vaultPath, siteOrigin: origin, provider, accountId }));
      setSettingsError(null);
      toast(accountId === null
        ? `✓ ${hostOf(origin)} no longer has a default account`
        : `✓ ${hostOf(origin)} now signs in with the chosen account`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [vaultPath, toast, saveFailed]);
  const writeIdleLimit = useCallback(ms => {
    try {
      setSettings(setEngineSettings({ idleTimeoutMs: ms }));
      setSettingsError(null);
      toast(ms === null
        ? '✓ sessions now stay open until the agent closes them'
        : `✓ sessions now close after ${idleLimitLabel(ms).toLowerCase()} idle`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [toast, saveFailed]);
  // TIGHTEN20 C: these choices never start a browser or unlock a vault.
  const writePersonSetting = useCallback(patch => {
    try {
      setSettings(setEngineSettings(patch));
      setSettingsError(null);
      toast('✓ person preference saved', 'ok'); return true;
    } catch (error) { saveFailed(error); return false; }
  }, [toast, saveFailed]);
  const writeTransferMode = useCallback(mode => {
    try {
      setSettings(setBrokerSettings({ transferMode: mode }));
      setSettingsError(null);
      toast(`✓ transfer gate set to ${TRANSFER_MODE_CHOICES.find(choice => choice.mode === mode)?.label ?? mode}`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [toast, saveFailed]);
  const writeReplayMode = useCallback(replay => {
    try {
      setReplayMode(setReplaySettings(replay).mode);
      setSettingsError(null);
      toast(`✓ replay set to ${REPLAY_CHOICES.find(([mode]) => mode === replay)?.[1] ?? replay}; applies to sessions started afterwards`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [toast, saveFailed]);
  const writeBrokerPin = useCallback(async (pin, masterPassword) => {
    setSettings(await changeBrokerPin(pin, { masterPassword }));
    setSettingsError(null);
    toast(pin === null ? '✓ Relay PIN cleared' : '✓ Relay PIN saved for relay approval', 'ok');
  }, [toast]);
  const writeSiteBinding = useCallback(siteBinding => {
    try {
      setSettings(setBrokerSettings({ siteBinding }));
      setSettingsError(null);
      toast(`✓ site binding ${siteBinding ? 'on' : 'off'}`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [toast, saveFailed]);
  const writeSobrietySetting = useCallback((key, value) => {
    try {
      setSettings(setBrokerSettings({ [key]: value }));
      setSettingsError(null);
      toast(`✓ ${SOBRIETY_CHOICES.find(choice => choice.key === key).title} updated`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [toast, saveFailed]);

  // --- section row models ------------------------------------------------
  const locked = !(vault && vault.isOpen);
  const transferMode = settings?.broker?.transferMode ?? 'sobriety';
  const siteBinding = settings?.broker?.siteBinding ?? false;
  const sobrietyPolicy = settings?.broker?.sobrietyPolicy ?? 'tiered';
  const sobrietyEscalation = settings?.broker?.sobrietyEscalation ?? 'human';
  const pinConfigured = typeof settings?.broker?.pinSalt === 'string' && typeof settings?.broker?.pinHash === 'string';
  const [keySlots, setKeySlots] = useState(() => fastKeySlots());
  const [proxyAuthSet, setProxyAuthSet] = useState(() => { try { return proxyAuthConfigured(); } catch { return false; } });
  // (narrow, R-D integrity) the broker TUI is an integrity module: it must not import the fast provider (→ capability profile), so
  // it shows the Engine rows without the derived gears status line (facts: null); the app page shows that line.
  // OAUTH16: default-account choices are the vault's saved accounts and its provider logins not yet set up (masked by the model).
  const oauthAccounts = useMemo(() => {
    if (section !== 'engine' || !vault?.isOpen) return [];
    // ACCOUNTORDER 6.6: the same recognizer and site-binding setting as the sign-in offers, so this lists what offers list.
    const logins = oauthVaultLogins(vault, { siteBinding: settings?.broker?.siteBinding === true });
    return [...(accounts ?? []).filter(row => row.id).map(row => ({ identityId: row.id, provider: row.provider, label: row.usernameMasked ?? row.label })),
      ...(logins.available ? Object.values(logins.providers).flatMap(group => group.logins.map(login => ({ identityId: login.identityId,
        provider: login.provider, label: login.usernameMasked || login.title, source: 'vault' }))) : [])];
  }, [section, vault, listing, accounts, settings?.broker?.siteBinding]);
  // ACCOUNTORDER (the owner, 30 Nov 2026; ACCOUNT-ORDER-DESIGN.md v2): Broker › Accounts › Order. Per provider, the accounts
  // this tab lists, in the person's order, read from the order file; the top is the default. An identity the tab cannot show
  // keeps its place as one masked row. Redrawn from the file after every move, so the screen never shows an order the file
  // does not hold.
  const [orderCursor, setOrderCursor] = useState(0);
  const orderDrag = useRef(null);
  const orderShown = oauthHome && oauthView === 'order';
  const orderVault = useMemo(() => {
    if (!orderShown || !vault?.isOpen) return { aliases: {}, logins: [], present: null };
    // What this vault holds: a stored identity it does not hold was deleted outside the engine (a reviewer, 1 Dec).
    let present = null;
    try { present = vaultOrderIds(vault.list().entries.map(entry => entry.id)); } catch { present = null; }
    try {
      const found = oauthVaultLogins(vault, { siteBinding: settings?.broker?.siteBinding === true });
      return found.available ? { aliases: found.aliases ?? {}, logins: Object.values(found.providers).flatMap(group => group.logins), present } : { aliases: {}, logins: [], present };
    } catch { return { aliases: {}, logins: [], present }; }
  }, [orderShown, vault, listing, settings?.broker?.siteBinding]);
  const orderView = useMemo(() => {
    if (!orderShown) return null;
    const listed = (accounts ?? []).filter(row => row.id).map(row => ({ identityId: row.id, provider: row.provider,
      label: row.usernameMasked ?? row.label, accountId: row.accountId }));
    // A vault login already in the order is named (masked) in its place; the tab lists accounts, not logins (6.6).
    const first = accountOrderView({ accounts: listed, aliases: orderVault.aliases, present: orderVault.present });
    const placedLogins = orderVault.logins.filter(login => first.providers?.some(group => group.provider === login.provider
      && group.rows.some(row => !row.shown && row.identityId === login.identityId)))
      .map(login => ({ identityId: login.identityId, provider: login.provider, label: `${login.usernameMasked || login.title || 'Saved login'} (vault login)` }));
    return placedLogins.length ? accountOrderView({ accounts: [...listed, ...placedLogins], aliases: orderVault.aliases, present: orderVault.present }) : first;
  }, [orderShown, accounts, orderVault, settings, orderTick]);
  // One row list for the cursor: the provider headings first, then each account under its provider.
  const providerRows = useMemo(() => (orderView?.providers ?? []).map((group, index) => ({ kind: 'provider', provider: group.provider, name: group.name, index, group })), [orderView]);
  const orderRowsFlat = useMemo(() => (orderView?.providers ?? []).flatMap(group => [
    { kind: 'provider', provider: group.provider, name: group.name, group },
    ...group.rows.map((row, index) => ({ ...row, kind: 'account', provider: group.provider, index, group })),
  ]), [orderView]);
  const orderAt = clamp(orderCursor, 0, Math.max(0, orderRowsFlat.length - 1));
  const orderFollow = useRef(null);
  const orderPlaced = useRef(false);
  useEffect(() => {
    const follow = orderFollow.current;
    if (follow) {
      orderFollow.current = null;
      const index = follow.kind === 'provider'
        ? orderRowsFlat.findIndex(item => item.kind === 'provider' && item.provider === follow.provider)
        : orderRowsFlat.findIndex(item => item.kind === 'account' && item.provider === follow.provider && item.identityId === follow.identityId);
      if (index >= 0) { setOrderCursor(index); return; }
    }
    // Once per opening, the cursor starts on the first account, if there is one. After that the keys reach every row,
    // the provider headings too.
    if (orderRowsFlat.length === 0) { orderPlaced.current = false; return; }
    if (orderPlaced.current) return;
    orderPlaced.current = true;
    const firstAccount = orderRowsFlat.findIndex(item => item.kind === 'account');
    if (firstAccount >= 0) setOrderCursor(firstAccount);
  }, [orderRowsFlat]);
  const moveProvider = useCallback(async (row, move) => {
    if (!row || orderView?.available === false) return;
    const providers = providerRows;
    const at = providers.findIndex(item => item.provider === row.provider);
    if (at < 0) return;
    let result = null, error = null;
    for (let attempt = 0; attempt <= ORDER_RETRIES; attempt += 1) {
      try { result = moveProviderRank({ provider: row.provider, ...move }); error = null; break; }
      catch (caught) {
        error = caught;
        if (caught?.code !== 'apc_settings_busy' || attempt === ORDER_RETRIES) break;
        toast('order not saved: settings busy · trying again', 'warn');
        await new Promise(resolve => setTimeout(resolve, ORDER_RETRY_MS));
      }
    }
    setOrderTick(tick => tick + 1);
    if (!result) { toast(`order not saved${error?.code === 'apc_settings_busy' ? ': settings busy' : `: ${String(error?.message ?? error).slice(0, 60)}`}`, 'danger'); return; }
    toast('✓ order saved', 'ok');
    orderFollow.current = { kind: 'provider', provider: row.provider };
  }, [orderView, providerRows, toast]);
  const moveProviderBy = useCallback(delta => {
    const row = orderRowsFlat[orderAt];
    if (row?.kind !== 'provider') return;
    const at = providerRows.findIndex(item => item.provider === row.provider);
    if (delta < 0) {
      if (at <= 0) { toast('already at the top', 'info'); return; }
      void moveProvider(row, { before: providerRows[at - 1].provider });
    } else {
      if (at < 0 || at >= providerRows.length - 1) { toast('already at the end', 'info'); return; }
      void moveProvider(row, { after: providerRows[at + 1].provider });
    }
  }, [orderRowsFlat, orderAt, providerRows, moveProvider, toast]);
  const setProviderMode = useCallback(row => {
    if (row?.kind !== 'provider') return;
    const next = row.group.mode === 'use' ? 'ask' : 'use';
    const words = next === 'use' ? 'Use without asking' : 'Ask first';
    try {
      setSettings(setBrokerSettings({ oauth: { [row.provider]: { mode: next } } }));
      setSettingsError(null);
      setOrderTick(tick => tick + 1);
      toast(`✓ ${row.name}: ${words}`, 'ok');
    } catch (error) { saveFailed(error); }
  }, [toast, saveFailed]);
  const moveOrder = useCallback(async (row, move) => {
    if (!row || row.kind === 'provider') return;
    if (!vault?.isOpen) { toast('unlock the vault to arrange the sign-in order', 'warn'); return; }
    const group = row.group;
    // The accounts this tab lists that were never placed: placed only as far as this one move needs.
    const listed = group.rows.filter(item => item.shown).map(item => item.identityId);
    let result = null, error = null;
    for (let attempt = 0; attempt <= ORDER_RETRIES; attempt += 1) {
      // `top`: the default this screen showed. If another screen or an agent changed it, nothing is written (verifier F1).
      try { result = moveAccountOrder({ provider: row.provider, identityId: row.identityId, ...move, top: group.default ?? null, first: group.rows[0]?.identityId ?? null, listed, aliases: orderVault.aliases }); error = null; break; }
      catch (caught) {
        error = caught;
        if (caught?.code !== 'apc_settings_busy' || attempt === ORDER_RETRIES) break;
        toast('order not saved: settings busy · trying again', 'warn');
        await new Promise(resolve => setTimeout(resolve, ORDER_RETRY_MS));
      }
    }
    setOrderTick(tick => tick + 1);
    if (!result && error?.code === 'account_order_changed') {
      setSettings(current => { try { return loadApcSettings(); } catch { return current; } });
      toast('not saved: the order changed on another screen · shown again', 'warn'); return;
    }
    if (!result) { toast(`order not saved${error?.code === 'apc_settings_busy' ? ': settings busy' : `: ${String(error?.message ?? error).slice(0, 60)}`}`, 'danger'); return; }
    setSettings(result.settings);
    setSettingsError(null);
    const name = row.label;
    if (result.default === row.identityId && group.default !== row.identityId) {
      toast(`✓ ${name} is the default · ${result.mode === 'use' ? 'used without asking' : 'suggested first'}`, 'ok');
    } else if (group.default !== null && result.default === null) toast('✓ order saved · no default now: every sign-in asks', 'ok');
    else toast('✓ order saved', 'ok');
    // The cursor follows the account it moved, once the view is redrawn from the file.
    orderFollow.current = { provider: row.provider, identityId: row.identityId };
  }, [vault, orderVault, toast]);
  // An account no longer in this vault: F forgets it (if it was the default, there is then no default).
  const forgetOrderRow = useCallback(async row => {
    if (!row?.gone) { toast('only an account no longer in this vault can be forgotten here', 'info'); return; }
    let result = null, error = null;
    for (let attempt = 0; attempt <= ORDER_RETRIES; attempt += 1) {
      try { result = forgetAccountsInOrder([row.identityId]); error = null; break; }
      catch (caught) {
        error = caught;
        if (caught?.code !== 'apc_settings_busy' || attempt === ORDER_RETRIES) break;
        toast('not saved: settings busy · trying again', 'warn');
        await new Promise(resolve => setTimeout(resolve, ORDER_RETRY_MS));
      }
    }
    setOrderTick(tick => tick + 1);
    if (!result) { toast(`not saved${error?.code === 'apc_settings_busy' ? ': settings busy' : `: ${String(error?.message ?? error).slice(0, 60)}`}`, 'danger'); return; }
    setSettings(current => { try { return loadApcSettings(); } catch { return current; } });
    toast(row.default ? '✓ forgotten · no default now: every sign-in asks' : '✓ forgotten', 'ok');
  }, [toast]);
  const moveOrderBy = useCallback(delta => {
    const row = orderRowsFlat[orderAt];
    if (!row || row.kind === 'provider') return;
    const rows = row.group.rows;
    if (delta < 0) {
      if (row.index === 0) { toast('already at the top', 'info'); return; }
      void moveOrder(row, { before: rows[row.index - 1].identityId });
    } else {
      if (row.index === rows.length - 1) { toast('already at the end', 'info'); return; }
      // Down is "after the row below": it can never land in the top place (verifier F1).
      void moveOrder(row, { after: rows[row.index + 1].identityId });
    }
  }, [orderRowsFlat, orderAt, moveOrder, toast]);
  // A drag in a terminal is a press on one row and a release on another (its mouse reports no motion, 6.8): the account
  // takes the place of the row it is released on. A release outside the list reaches nothing, and the next press starts over.
  // Verifier F2: every release disarms the drag, after the rows have seen it, wherever it lands and whichever button.
  useEffect(() => {
    if (!bus) return undefined;
    const disarm = event => { if (event?.release) queueMicrotask(() => { orderDrag.current = null; }); };
    bus.on('mouse', disarm);
    return () => { bus.off('mouse', disarm); };
  }, [bus]);
  // Another screen or an agent may write the order or the default: while the view is open, look at the two files now and
  // then and redraw when either changed (a stat, nothing read otherwise).
  useEffect(() => {
    if (!orderShown) return undefined;
    const stamp = () => {
      try {
        const files = [apcSettingsPath(), apcAccountOrderPath(), apcProviderRankPath()];
        return files.map(file => { try { const s = statSync(file); return `${s.mtimeMs}:${s.size}:${s.ino}`; } catch { return '-'; } }).join('|');
      } catch { return ''; }
    };
    let last = stamp();
    const timer = setInterval(() => {
      const now = stamp();
      if (now === last) return;
      last = now;
      setSettings(current => { try { return loadApcSettings(); } catch { return current; } });
      setOrderTick(tick => tick + 1);
    }, ORDER_WATCH_MS);
    return () => clearInterval(timer);
  }, [orderShown]);
  const dropOrder = useCallback(target => {
    const from = orderDrag.current;
    orderDrag.current = null;
    if (!from || !target || from.kind === 'provider' || target.kind === 'provider' || from.identityId === target.identityId) return;
    if (from.provider !== target.provider) { toast('accounts move within their own provider', 'info'); return; }
    const rows = target.group.rows;
    const fromIndex = rows.findIndex(item => item.identityId === from.identityId);
    if (fromIndex < 0) return;
    void moveOrder({ ...from, group: target.group, index: fromIndex }, fromIndex > target.index ? { before: target.identityId }
      : { after: target.identityId });
  }, [moveOrder, toast]);
  const sectionRows = useMemo(() => [...settingsSectionRows(settings, { keySlots, facts: null, proxyAuthSet, cloud: readCloudSettings(), oauthAccounts, logs: loadLogsSettings(), history: loadHistorySettings() }),
    ...(!isHosted() && existsSync(new URL('./apc-site-router.mjs', import.meta.url)) ? [
      { id: 'site-router', group: 'APC engine', kind: 'choice', setting: 'siteRouter', field: 'enabled', key: 'engine.siteRouter.enabled',
        label: 'Run mapped sites without browser', current: loadSiteRouterSettings().enabled, effective: loadSiteRouterSettings().enabled,
        defaultChoice: 'off', choices: [['off', 'Off'], ['on', 'On']], value: loadSiteRouterSettings().enabled === 'on' ? 'On' : 'Off (default)',
        explanation: 'Runs the operations of a site you installed (apc site add) without opening a browser. A site that needs a browser to sign in opens one briefly for that. Off: agents use the browser as before.' },
      { id: 'auto-map', group: 'APC engine', kind: 'choice', setting: 'autoMap', field: 'enabled', key: 'engine.autoMap.enabled',
        label: 'Learn from visits', current: loadAutoMapSettings().enabled, effective: loadAutoMapSettings().enabled,
        defaultChoice: 'off', choices: [['off', 'Off'], ['on', 'On']], value: loadAutoMapSettings().enabled === 'on' ? 'On' : 'Off (default)',
        explanation: 'APC remembers which reads a site answers while you or an agent use it, and sends the site a few requests of its own to check them. It also keeps a task it saw you do there as a draft: a draft sends nothing by itself and runs only after you have added it (apc site drafts, apc site add-draft). It keeps your sign-in for those sites, encrypted on this computer, to run them later without a browser. See or delete what it learned: apc site list, apc site remove.' },
    ] : [])], [settings, keySlots, proxyAuthSet, oauthAccounts]);
  // The cursor walks the settings rows, then the failure-log switch, then the failure classes; ⏎ on the switch
  // turns the log on or off (off asks first and says what it does), ⏎ on a class shows or hides its detail.
  // The pane lists a bounded few; the CLI (apc failures top) lists the rest.
  const failureRows = useMemo(() => failures?.top?.slice(0, FAILURE_ROWS) ?? EMPTY_ROWS, [failures]);
  const failureItems = useMemo(() => (failures?.log ? [FAILURE_SWITCH, ...failureRows] : failureRows), [failures, failureRows]);
  const sectionRowCount = section === 'engine' ? sectionRows.length + failureItems.length : 0;
  const sectionAt = clamp(sectionCursor, 0, Math.max(0, sectionRowCount - 1));
  const switchFailureLog = useCallback(() => {
    const log = failures?.log;
    if (!log) return;
    if (!log.switchable) { toast(log.why, 'warn'); return; }
    const apply = () => failuresPort.setMode(log.next).then(() => failuresPort.read(failureOpen)).then(view => {
      setFailures(view); toast(`✓ failure log ${log.next}`, 'ok');
    }, error => toast(String(error?.message ?? error).slice(0, 160), 'danger'));
    if (log.next === 'on') { void apply(); return; }
    openSheet({ kind: 'sessionconfirm', lines: ['Turn the failure log off?', log.effect],
      onConfirm: () => { closeSheet(); void apply(); } });
  }, [failures, failuresPort, failureOpen, toast, openSheet, closeSheet]);
  const activateSectionRow = useCallback(index => {
    if (section !== 'engine') return;
    if (index >= sectionRows.length) {
      const item = failureItems[index - sectionRows.length];
      if (item === FAILURE_SWITCH) switchFailureLog();
      else if (item) setFailureOpen(open => (open === item.id ? null : item.id));
      return;
    }
    const row = sectionRows[index];
    if (!row) return;
    if (settingsError !== null) return;
    if (row.kind === 'verification') {
      openSheet({ kind: 'verification', initial: row.value }); return;
    }
    if (row.kind === 'gate') { openSheet({ kind: 'settingmenu', title: 'Secret-transfer gate', items: TRANSFER_MODE_CHOICES,
      pick: item => { if (item.mode === 'pin' && !pinConfigured) { toast('configure a PIN in Settings before selecting Relay PIN', 'warn'); return; } writeTransferMode(item.mode); closeSheet(); } }); return; }
    if (row.kind === 'payment-gate') {
      openSheet({ kind: 'settingmenu', title: row.label, note: row.explanation, items: row.choices.map(([id, label]) => ({ id, label, checked: id === row.current })),
        pick: item => {
          try { setSettings(setBrokerSettings({ paymentMode: item.id })); closeSheet(); toast('✓ Payment release setting saved', 'ok'); }
          catch (error) { saveFailed(error); }
        } });
      return;
    }
    if (row.kind === 'pin') { openSheet({ kind: 'settingmenu', title: 'Relay PIN', items: [
      { id: 'configure', label: pinConfigured ? 'Change Relay PIN…' : 'Configure Relay PIN…' },
      { id: 'clear', label: 'Clear Relay PIN' }], pick: item => {
        if (item.id === 'configure') openSheet({ kind: 'brokerpin' });
        else if (!pinConfigured) toast('no Relay PIN is configured', 'info');
        else openSheet({ kind: 'brokerpin', clear: true });
      } }); return; }
    if (row.kind === 'knowledge') { writePersonSetting({ siteKnowledge: { ...settings?.engine?.siteKnowledge, [row.setting]: row.value === 'Off' } }); return; }
    if (row.kind === 'handoff') { writePersonSetting({ handoff: row.value === PERSON_CHOICES.handoff[0] ? PERSON_CHOICES.handoff[1] : PERSON_CHOICES.handoff[0] }); return; }
    if (row.kind === 'account-eval') { writePersonSetting({ accountLane: { eval: row.value === PERSON_CHOICES.accountLaneEval[0] ? PERSON_CHOICES.accountLaneEval[1] : PERSON_CHOICES.accountLaneEval[0] } }); return; }
    // CAPTCHASOLVER: the solver's toggle replaces the whole challenge object
    // (the setting rides on it), so the current values ride along. On is the
    // default: only an explicit off is stored.
    if (row.kind === 'challenge-solver') {
      const current = settings?.engine?.challenge ?? { person: 'off' };
      writePersonSetting({ challenge: { ...current, autoSolve: current.autoSolve === 'off' ? 'on' : 'off' } }); return;
    }
    if (row.kind === 'model') { openSheet({ kind: 'sessioninput', title: 'Driving model override', allowEmpty: true, note: row.explanation, onSubmit: text => {
      try { if (writePersonSetting({ agentModel: text.trim().startsWith('{') ? JSON.parse(text) : text.trim() || null })) closeSheet(); } catch (error) { saveFailed(error); }
    } }); return; }
    if (row.kind === 'person') {
      writePersonSetting({ [row.setting]: { person: row.choices[(row.choices.indexOf(row.value) + 1) % row.choices.length] } });
      return;
    }
    // OAUTH16: a provider's default account or mode cycles through its choices into the broker settings.
    // ADDRESSSAVE: a broker word of its own (broker.addressSave) cycles the same way into its one field.
    if (row.broker === true) {
      const ids = row.choices.map(choice => choice[0]);
      const next = ids[(ids.indexOf(row.current) + 1) % ids.length];
      try {
        setSettings(setBrokerSettings(row.provider === undefined ? { [row.setting]: next } : { oauth: { [row.provider]: { [row.field]: next } } }));
        setSettingsError(null);
        toast(`✓ ${row.label}: ${row.choices.find(choice => choice[0] === next)[1]}`, 'ok');
      } catch (error) { saveFailed(error); }
      return;
    }
    // UF24 (25 Oct): the Fast mode group and the two person switches — a choice cycles, a text opens an input, the key
    // is pasted into a sheet and written to its file (never shown again).
    if (row.kind === 'choice') {
      if (row.id === 'site-router' || row.id === 'auto-map') {
        const next = row.current === 'on' ? 'off' : 'on';
        try {
          if (row.id === 'site-router') setSiteRouterSettings({ enabled: next });
          else setAutoMapSettings({ enabled: next });
          reloadSettings(); toast(`✓ ${row.label}: ${next === 'on' ? 'On' : 'Off'}`, 'ok');
        } catch (error) { saveFailed(error); }
        return;
      }
      if (row.enabled === false) { toast(row.note ?? 'not available yet', 'warn'); return; }
      if (row.select) {
        openSheet({ kind: 'sessioninput', title: row.label, allowEmpty: true, note: row.explanation, onSubmit: text => {
          try { if (writePersonSetting({ [row.setting]: { ...(settings?.engine?.[row.setting] ?? {}), [row.field]: text.trim() || null } })) closeSheet(); } catch (error) { saveFailed(error); }
        } }); return;
      }
      const ids = row.choices.map(choice => (Array.isArray(choice) ? choice[0] : choice));
      const next = ids[(ids.indexOf(row.current ?? row.defaultChoice) + 1) % ids.length];
      // ADAPTIVE30: a row that is one word of its own (engine.replies) has no field.
      if (row.field === undefined) { writePersonSetting({ [row.setting]: next }); return; }
      writePersonSetting({ [row.setting]: { ...(settings?.engine?.[row.setting] ?? {}), [row.field]: next } }); return;
    }
    if (row.kind === 'text') { openSheet({ kind: 'sessioninput', title: row.label, allowEmpty: true, note: row.explanation, onSubmit: text => {
      try { if (writePersonSetting({ [row.setting]: { ...(settings?.engine?.[row.setting] ?? {}), [row.field]: text.trim() || null } })) closeSheet(); } catch (error) { saveFailed(error); }
    } }); return; }
    if (row.id === 'proxy-auth') { openSheet({ kind: 'sessioninput', title: row.label, allowEmpty: true, blind: true,
      note: 'Paste user:password; an empty entry clears it. Kept in a file only APC reads. Applies to the next session start.', onSubmit: text => {
        try { setProxyAuth(text || null); setProxyAuthSet(proxyAuthConfigured()); toast(text ? '✓ Proxy credentials saved' : 'Proxy credentials cleared', 'ok'); closeSheet(); }
        catch (error) { saveFailed(error); }
      } }); return; }
    if (row.kind === 'cloud-key') { openSheet({ kind: 'sessioninput', title: row.label, allowEmpty: true, blind: true,
      note: `Save key for ${row.for}. An empty entry clears it.`, onSubmit: async text => {
        try { if (text.trim().startsWith('prk_')) await connectCloudKey(text.trim(), { for: row.for }); else setCloudKey(text.trim() || null, { for: row.for }); setSettings(loadApcSettings()); toast(text.trim() ? '✓ APC Cloud key saved' : 'APC Cloud key cleared', 'ok'); closeSheet(); }
        catch (error) { saveFailed(error); }
      } }); return; }
    if (row.kind === 'fast-key') { openSheet({ kind: 'sessioninput', title: row.label, allowEmpty: true, blind: true,
      note: `Paste the ${row.label}; an empty entry clears only this key. Kept in a file only APC reads.`, onSubmit: text => {
        try { (row.id === 'openrouter-key' ? setOpenRouterKey : setFastKey)(text.trim() || null); setKeySlots(fastKeySlots()); toast(text.trim() ? `✓ ${row.label} saved` : `${row.label} cleared`, 'ok'); closeSheet(); }
        catch (error) { saveFailed(error); }
      } }); return; }
    if (row.kind === 'site-binding') { writeSiteBinding(!siteBinding); return; }
    if (row.kind === 'sobriety-setting') { writeSobrietySetting(row.setting, row.next); return; }
  }, [section, sectionRows, failureItems, switchFailureLog, openSheet, writeTransferMode, pinConfigured, toast, writeBrokerPin,
    writeSiteBinding, siteBinding, writeSobrietySetting, settings, settingsError, writePersonSetting, saveFailed]);

  // Site defaults live in the OAuth tab's detail pane. They are the only
  // rows it will ever act on, and locking the vault empties them, so
  // nothing hidden stays reachable by keyboard. A default whose account
  // left the vault stays listed so it can be changed or cleared.
  const defaultRows = locked ? EMPTY_ROWS : siteRows;
  const defaultsAt = clamp(defaultsCursor, 0, Math.max(0, defaultRows.length - 1));
  const changeDefault = useCallback(index => {
    if (locked) { toast('unlock the vault to change site defaults', 'warn'); return; }
    const row = defaultRows[index];
    if (row) openSheet({ kind: 'sitedefault', row });
  }, [locked, defaultRows, openSheet, toast]);
  const clearDefault = useCallback(index => {
    if (locked) { toast('unlock the vault to change site defaults', 'warn'); return; }
    const row = defaultRows[index];
    if (!row) { toast('no site default selected', 'warn'); return; }
    if (settings === null) { toast('settings are unreadable — nothing was changed', 'warn'); return; }
    writeSiteAccount(row.origin, row.provider, null);
  }, [locked, defaultRows, settings, writeSiteAccount, toast]);

  // --- section body -------------------------------------------------------
  // Engine draws as one full-width detail pane. The body is built here
  // rather than in the render path because the cursor has to be scrollable
  // into view, and the pane line a row lands on depends on how many
  // headings and notes precede it. `rowLines[i]` is the line the i-th
  // selectable row drew on — the one fact the scroller needs.
  const sectionBody = useMemo(() => {
    if (section !== 'engine') return null;
    const width = layout.cols - 2, lines = [], rowLines = [];
    let group;
    // 0.10.14 (a reviewer 23:13Z finding 3): the value column is sized from the longest value the page shows, within what the
    // labels leave, so no value is cut where the width holds it (80 columns: labels 25, values 46).
    const shown = row => String((row.kind === 'verification' ? verificationSummary(row.value) : sessionWords(row.displayValue ?? row.value)) ?? '');
    const labelCol = Math.max(0, ...sectionRows.map(row => [...row.label].length)) + 4;
    const valueW = Math.max(Math.min(32, Math.floor(width / 2)),
      Math.min(Math.max(0, ...sectionRows.map(row => [...shown(row)].length)), width - labelCol));
    for (const [index, row] of sectionRows.entries()) {
      if (row.group !== group) { group = row.group; lines.push({ node: T({ bold: true }, fit(`  ${group}`, width)) }); }
      rowLines[index] = lines.length;
      const here = index === sectionAt;
      lines.push({ node: h(Hit, { key: row.id, width, height: 1, onClick: () => { setSectionCursor(index); activateSectionRow(index); } },
        T({ inverse: here && c.mono, ...(here ? c('focus') : {}) }, fit(`${here ? ' ▌' : '  '} ${row.label}`, width - valueW), fit(shown(row), valueW).trimEnd().padStart(valueW))) });
    }
    lines.push(...failureLines({ c, width, failures, rows: failureRows, open: failureOpen, first: sectionRows.length, at: sectionAt, offset: lines.length, rowLines,
      pick: index => { setSectionCursor(index); activateSectionRow(index); } }));
    const row = sectionRows[sectionAt], change = [...agentChanges].reverse().find(change => change.key === row?.key);
    const item = failureItems[sectionAt - sectionRows.length];
    const detail = item === FAILURE_SWITCH ? (failures.log.switchable ? failures.log.effect : failures.log.why)
      : item ? 'Read-only: what the engine recorded about its own failures (apc failures). ⏎ shows or hides a class\'s detail.'
      : settingsError ? `Settings unreadable: ${settingsError}` : `${change ? `last changed by an agent at ${sessionClock(change.time)} · ` : ''}${row?.explanation ?? ''}`;
    return { title: 'Engine', lines, rowLines, right: 'settings', detail };
  }, [agentChanges, section, layout.cols, c, settingsError, sectionRows, sectionAt, activateSectionRow, failures, failureRows, failureItems, failureOpen]);

  // Keyboard movement pulls the selected row into the pane; the wheel and
  // the scrollbar do not touch the cursor, so a reader who scrolled away
  // by hand stays where they put themselves until they press a key.
  const sectionVisible = Math.max(1, layout.bodyH - 3);
  const moveSectionCursor = useCallback(next => {
    const index = clamp(next, 0, Math.max(0, sectionRowCount - 1));
    setSectionCursor(index);
    const line = sectionBody?.rowLines[index];
    if (line !== undefined) setSectionTop(top => keepVisible(top, line, sectionVisible));
  }, [sectionRowCount, sectionBody, sectionVisible]);
  // A resize re-seats the cursor in its window, exactly as the tree and
  // the entry list do.
  useEffect(() => {
    const line = sectionBody?.rowLines[sectionAt];
    if (line !== undefined) setSectionTop(top => keepVisible(top, line, sectionVisible));
  }, [sectionVisible, section]);

  // --- focus -----------------------------------------------------------
  const cycleFocus = useCallback(delta => {
    const order = ['tree', 'list', 'detail'];
    const at = order.indexOf(focus === 'search' ? 'list' : focus);
    setFocus(order[(at + delta + order.length) % order.length]);
  }, [focus]);
  const openDetail = useCallback(index => {
    if (index !== undefined) selectIndex(index);
    if (items.length > 0) setFocus('detail');
  }, [selectIndex, items.length]);

  // --- detail model ------------------------------------------------------
  // Which fields are empty, from their lengths alone: nothing is
  // decrypted to draw a masked row.
  const emptyFields = useMemo(() => {
    const empty = new Set();
    if (!selected || !vault?.isOpen || inBin) return empty;
    for (const field of selected.fields) {
      if (HIDDEN_FIELDS.has(field.label)) continue;
      let blank = true;
      try { blank = vault.fieldIsEmpty(selected.id, field.label); } catch {}
      if (blank) empty.add(field.label);
    }
    return empty;
  }, [selected, vault, inBin]);
  const fieldRows = useMemo(() => {
    if (!selected) return [];
    const has = label => selected.fields.some(f => f.label === label);
    const present = label => has(label) && !emptyFields.has(label);
    const loginish = selected.type === null || selected.type === undefined
      || ['login', 'signup-pending', 'email-identity'].includes(selected.type);
    const rows = [];
    if (selected.type === PROFILE_TYPE) {
      // PROFILES35: the sections of src/pure/profile-schema.mjs, each with its always rows and the rows that hold a value.
      for (const section of PROFILE_SECTIONS) {
        const { shown, addable } = profileSectionRows(section.id, present);
        let heading = section.title;
        for (const item of shown) {
          rows.push({ key: `p:${item.label}`, label: item.title, field: item.label, kind: 'secret', empty: !present(item.label), what: item.title, section: section.id, heading });
          heading = undefined;
        }
        if (addable.length > 0) rows.push({ key: `padd:${section.id}`, label: '+ add field', kind: 'add', section: section.id, heading });
      }
      const documents = selected.documents ?? [];
      const slotted = new Set();
      let heading = 'Documents';
      for (const slot of PROFILE_DOCUMENTS) {
        const doc = documents.find(item => profileDocumentOf(item.name) === slot.id) ?? null;
        if (doc) slotted.add(doc.name);
        rows.push({ key: `d:${slot.id}`, label: slot.title, kind: 'doc', slot: slot.id, doc, empty: !doc, what: slot.title, heading });
        heading = undefined;
      }
      for (const doc of documents.filter(item => !slotted.has(item.name))) {
        rows.push({ key: `d:other:${doc.name}`, label: doc.name, kind: 'doc', slot: null, doc, empty: false, what: doc.name });
      }
      rows.push({ key: 'd:new', label: '+ other document', kind: 'doc', slot: null, doc: null, empty: true, what: 'document', adding: true });
      const known = new Set(PROFILE_FIELD_LABELS);
      heading = 'Custom fields';
      for (const field of selected.fields) {
        if (HIDDEN_FIELDS.has(field.label) || known.has(field.label)) continue;
        if (STANDARD_FIELDS.has(field.label) && emptyFields.has(field.label)) continue;
        rows.push({ key: `c:${field.label}`, label: field.label, field: field.label, kind: 'secret', empty: emptyFields.has(field.label), what: field.label, custom: true, plain: field.protected === false, heading });
        heading = undefined;
      }
      rows.push({ key: 'padd:custom', label: '+ custom field', kind: 'add', section: 'custom', heading });
      if (!inBin) rows.push({ key: 'ref', label: 'Use with APC', kind: 'ref', empty: false, what: 'autofill request', heading: 'Agent use' });
      // AGENTADDR01431: one switch for the profile's home and work address (nothing else of a profile is read by the agent).
      if (!inBin) rows.push({ key: 'hide-agent', label: 'Hide addresses from agent', kind: 'hide-agent', empty: false, what: 'hide from agent' });
      return inBin ? rows.map(row => ({ ...row, locked: row.kind !== 'website' })) : rows;
    }
    // ADDRESSSAVE: a row the broker saved under "ask" says so first; Enter keeps it (deleting it is the ordinary delete).
    if (selected.pending === true && !inBin) rows.push({ key: 'pending', label: 'Pending', kind: 'pending', empty: false, what: 'pending save' });
    // CARDREAD (a reviewer rulings, 1 Dec 2026): a card reads by meaning, under one set of names, whatever label or flag is
    // stored. Holder, expiry and billing address are read here for the screen (reading writes nothing); the number and the
    // security code stay masked until a reveal. Each row is the label the filler uses (personalFieldChoices); another label
    // of that meaning follows it, marked, and a tie says the broker fills neither.
    const card = personalEntryType(selected.type) === 'card' ? cardDisplayModel(selected.fields, selected.confirmedFields) : null;
    const cardUsed = new Set();
    if (card) {
      // (merge read C, routing seat 1 Dec): on a site-locked card the read is refused; the row says the card is locked to its
      // saved site (never blank, which reads as "not saved"), and shows no value.
      const lockedRead = label => Boolean(label) && selected.siteLocked === true && !emptyFields.has(label);
      const textOf = label => (label && !emptyFields.has(label) ? readField(selected, label) : '');
      const bankField = selected.fields.find(f => f.label.trim().toLowerCase() === CARD_BANK_FIELD)?.label ?? null;
      const oldBank = selected.fields.find(f => f.label.trim().toLowerCase() === 'bank name')?.label ?? null;
      if (bankField || oldBank) {
        // The app's Bank row: the linked bank account by its title; an older free-text bank name only as the app's hint.
        const id = bankField ? textOf(bankField).trim() : '';
        const bank = id ? (listing?.entries ?? []).find(item => item.id === id) : null;
        const was = !bankField && oldBank ? textOf(oldBank).trim() : '';
        rows.push({ key: 'card:bank', label: 'Bank', field: bankField ?? CARD_BANK_FIELD, kind: 'clear', bank: true, empty: false, what: 'bank',
          text: bank ? (bank.title || 'Untitled account') : was ? `No bank (was: ${was})` : 'No bank', muted: !bank });
        if (bankField) cardUsed.add(bankField);
        if (oldBank) cardUsed.add(oldBank);
      }
      for (const spec of card.rows) {
        if (spec.label) cardUsed.add(spec.label);
        if (spec.expiryLabels) {
          spec.expiryLabels.forEach(label => cardUsed.add(label));
          const pendingMeaning = spec.expiryLabels.find(label => cardFieldUnconfirmed(selected, label));
          const mark = pendingMeaning ? { unconfirmed: true, confirmField: pendingMeaning, note: CARD_UNCONFIRMED_NOTE } : {};
          const parts = spec.expiryLabels.map(label => [label, textOf(label)]);
          if (spec.expiryLabels.some(label => lockedRead(label) && textOf(label) === '')) {
            rows.push({ key: 'card:expiry', ...mark, label: spec.title, field: spec.expiryLabels[0] ?? 'expiry month', kind: 'clear', expiry: parts, what: 'expiry',
              text: CARD_LOCKED_LINE, muted: true, siteLockedRead: true, empty: false });
            continue;
          }
          const { display, warning, partial } = composeCardExpiry(parts.map(([label, text]) => [selected.confirmedFields?.[label] ?? label, text]));
          // Only a month or only a year saved: the row shows that part and says the other is not saved (a reviewer, 1 Dec).
          rows.push({ key: 'card:expiry', ...mark, label: spec.title, field: spec.expiryLabels[0] ?? 'expiry month', kind: 'clear', expiry: parts, what: 'expiry',
            text: spec.tie ? CARD_TIE_LINE : warning || partial || display, warning: Boolean(warning) || spec.tie, muted: Boolean(partial),
            empty: !spec.tie && !warning && !partial && !display });
        } else if (spec.extra) {
          rows.push({ key: `c:${spec.label}`, label: spec.title, field: spec.label, kind: spec.secret ? 'secret' : 'clear', custom: true, unconfirmed: cardFieldUnconfirmed(selected, spec.label), note: cardFieldUnconfirmed(selected, spec.label) ? CARD_UNCONFIRMED_NOTE : spec.note,
            empty: emptyFields.has(spec.label), text: spec.secret ? undefined : textOf(spec.label), what: spec.label });
        } else if (spec.tie) {
          rows.push({ key: `card:${spec.meaning}`, label: spec.title, kind: 'clear', tie: true, text: CARD_TIE_LINE, warning: true, empty: false, what: spec.title.toLowerCase() });
        } else if (!spec.secret && lockedRead(spec.label) && textOf(spec.label) === '') {
          rows.push({ key: `card:${spec.meaning}`, label: spec.title, field: spec.label, kind: 'clear', custom: true, empty: false,
            text: CARD_LOCKED_LINE, muted: true, siteLockedRead: true, what: spec.title.toLowerCase() });
        } else {
          const unconfirmed = cardFieldUnconfirmed(selected, spec.label);
          rows.push({ key: `card:${spec.meaning}`, label: spec.title, field: spec.label ?? spec.meaning, kind: spec.secret ? 'secret' : 'clear', custom: true,
            empty: !spec.label || emptyFields.has(spec.label), text: spec.secret ? undefined : textOf(spec.label), what: spec.title.toLowerCase(),
            unconfirmed, ...(unconfirmed ? { note: CARD_UNCONFIRMED_NOTE } : {}) });
        }
      }
      for (const spec of card.rows) if (spec.extra) cardUsed.add(spec.label);
    }
    if (present('UserName') || loginish) {
      rows.push({ key: 'UserName', label: 'User', field: 'UserName', kind: 'user', empty: !present('UserName'), what: 'username' });
    }
    if (present('Password') || (loginish && selected.type !== 'email-identity')) {
      rows.push({ key: 'Password', label: 'Password', field: 'Password', kind: 'secret', empty: !present('Password'), what: 'password' });
    }
    if (selected.origin) rows.push({ key: 'URL', label: 'Website', field: 'URL', kind: 'website', empty: false, what: 'website' });
    if (loginish || selected.origin) rows.push({ key: 'APC Allowed Origins', label: 'Allowed origins', field: 'APC Allowed Origins', kind: 'allowed-origins', empty: !(selected.allowedOrigins?.length), what: 'allowed origins' });
    // A card without a website has no site to lock: no "Disabled: add a website" row on it.
    if (!card || selected.origin) rows.push({ key: 'site-lock', label: 'This site only', kind: 'site-lock', empty: false, disabled: !brokerLockSite(selected.origin), what: 'site lock' });
    // AGENTADDR01431 (owner, 4 Dec 2026): one switch for the whole address, email or phone number; no field's lock decides it.
    if (AGENT_HIDE_TYPES.has(selected.type)) rows.push({ key: 'hide-agent', label: 'Hide from agent', kind: 'hide-agent', empty: false, what: 'hide from agent' });
    if (present('Notes')) rows.push({ key: 'Notes', label: 'Notes', field: 'Notes', kind: 'notes', empty: false, what: 'notes' });
    for (const field of selected.fields) {
      if (HIDDEN_FIELDS.has(field.label) || STANDARD_FIELDS.has(field.label) || field.label === 'APC Allowed Origins' || cardUsed.has(field.label)) continue;
      // A label of only spaces has no name to show (CARDREAD): it reads "(unnamed field)"; its value stays masked.
      const unconfirmed = cardFieldUnconfirmed(selected, field.label);
      rows.push({ key: `c:${field.label}`, label: fieldDisplayLabel(field.label), field: field.label, kind: 'secret', empty: emptyFields.has(field.label), what: field.label, custom: true, plain: field.protected === false,
        unconfirmed, ...(unconfirmed ? { note: CARD_UNCONFIRMED_NOTE } : {}) });
    }
    if (inBin) return rows.map(row => ({ ...row, locked: row.kind !== 'website' }));
    if (PERSONAL_ENTRY_TYPES.has(selected.type)) rows.push({ key: 'ref', label: 'Use with APC', kind: 'ref', empty: false, what: 'autofill request' });
    else if (selected.origin) rows.push({ key: 'ref', label: 'Agent ref', kind: 'ref', empty: false, what: 'agent ref' });
    rows.push({ key: 'add', label: '+ add field', kind: 'add' });
    return rows;
  }, [selected, emptyFields, inBin, readField, listing]);
  const fieldIndex = fieldSel.id === selectedId ? clamp(fieldSel.index, 0, Math.max(0, fieldRows.length - 1)) : 0;
  const currentField = fieldRows[fieldIndex] ?? null;
  const detailTop = detailView.id === selectedId ? detailView.top : 0;
  const refOf = entry => PERSONAL_ENTRY_TYPES.has(entry.type)
    ? `Use my saved ${TYPE_NAME[entry.type] ?? entry.type} "${entry.title}" to fill this page.`
    : `broker://${hostOf(entry.origin)}`;

  const toggleReveal = useCallback(row => {
    if (row?.locked) { binRefuse(); return; }
    if (!row || !selected || row.empty || !['user', 'secret', 'notes'].includes(row.kind)) return;
    void freshen(); // item 1: a reveal draws the value the vault holds now
    setRevealed(current => {
      const until = new Map(current.id === selected.id ? current.until : []);
      if (until.has(row.field)) until.delete(row.field); else until.set(row.field, Date.now() + REVEAL_SECONDS * 1000);
      return { id: selected.id, until };
    });
  }, [selected, binRefuse, freshen]);
  const toggleSiteLock = useCallback(() => {
    if (!selected || inBin) { if (inBin) binRefuse(); return; }
    if (!writable) { refuseReadOnly('edits'); return; }
    if (!brokerLockSite(selected.origin)) { toast('Add a website before enabling the site lock.', 'warn'); return; }
    const locked = !selected.siteLocked;
    openSheet({ kind: 'sessionconfirm', lines: [
      `${locked ? 'Only allow' : 'Remove the site lock for'} ${selected.siteLockSite || brokerLockSite(selected.origin)}${locked ? ' and its subdomains?' : '?'}`,
      `Saved website: ${siteOf(selected.origin)}`,
      'The configured transfer gate and Site binding still apply.',
    ], onConfirm: () => {
      closeSheet();
      void mutate('change site lock', v => editBrokerSiteLock(v, selected.id, locked),
        { done: () => toast(`✓ Site lock ${locked ? 'on' : 'off'}`, 'ok') });
    } });
  }, [selected, inBin, binRefuse, writable, refuseReadOnly, toast, openSheet, closeSheet, mutate]);
  // AGENTADDR01431: the person's switch, confirmed as the site lock is; it writes through the vault's own person-only method.
  const toggleHideFromAgent = useCallback(() => {
    if (!selected || inBin) { if (inBin) binRefuse(); return; }
    if (!writable) { refuseReadOnly('edits'); return; }
    if (!AGENT_HIDE_TYPES.has(selected.type)) return;
    const hidden = selected.hiddenFromAgent !== true;
    const what = hideFromAgentWhat(selected.type);
    openSheet({ kind: 'sessionconfirm', lines: [
      hidden ? `Hide ${what} from your agent?` : `Let your agent read ${what}?`,
      hidden ? 'It will see the field names only. It can still fill it into a page.' : 'It will see the saved words when it looks in the Broker.',
      // The routing seat's ruling (1b), 23:35Z: said plainly where the person decides. An email or a phone item has no such parts.
      hidden && HIDE_SHORT_PARTS_TYPES.has(selected.type) ? HIDE_SHORT_PARTS_LINE : '',
    ].filter(Boolean), onConfirm: () => {
      closeSheet();
      void mutate('change hide from agent', v => editBrokerHideFromAgent(v, selected.id, hidden),
        { done: () => toast(`✓ ${hidden ? 'Hidden from your agent' : 'Your agent can read it'}`, 'ok') });
    } });
  }, [selected, inBin, binRefuse, writable, refuseReadOnly, toast, openSheet, closeSheet, mutate]);
  const acceptPending = useCallback(() => {
    if (!selected || inBin) { if (inBin) binRefuse(); return; }
    if (!writable) { refuseReadOnly('edits'); return; }
    openSheet({ kind: 'sessionconfirm', lines: [
      `Keep this ${TYPE_NAME[selected.type] ?? 'entry'} the agent saved from a form?`,
      'It stays in your vault. To remove it instead, delete the entry.',
    ], onConfirm: () => {
      closeSheet();
      void mutate('keep saved entry', v => acceptBrokerPendingEntry(v, selected.id), { done: () => toast('✓ Kept', 'ok') });
    } });
  }, [selected, inBin, binRefuse, writable, refuseReadOnly, toast, openSheet, closeSheet, mutate]);
  // (merge read A, routing seat 1 Dec): a card's clear row (holder, expiry, billing address) copies what the vault holds
  // now, through item 1's freshness check and a re-read, never the text drawn on screen.
  const copyClearRow = useCallback(async (entry, row) => {
    await freshen();
    const current = vault?.isOpen ? (vault.list().entries.find(item => item.id === entry.id) ?? null) : null;
    if (!current) { toast(`${entry.title} is no longer in the vault`, 'warn'); return; }
    let text;
    if (row.expiry) {
      const { display, warning, partial } = composeCardExpiry(row.expiry.map(([label]) => [label, readField(current, label)]));
      if (warning || partial || !display) { toast(`${row.label} is not complete in the vault`, 'warn'); return; }
      text = display;
    } else text = row.field ? readField(current, row.field) : (row.text ?? '');
    copyValue(text, row.what, { origin: hostOf(current.origin) });
  }, [freshen, vault, toast, readField, copyValue]);
  // CARDFIX1212: the person says what a card's field is, once, here. The vault binds the answer to the value it confirmed;
  // the release policy reads it from the entry's own descriptor (never from the page, the agent or the field's digits).
  const confirmMeaning = useCallback(row => {
    if (!selected || !row?.unconfirmed || !row.field) return;
    if (row.locked) { binRefuse(); return; }
    if (!writable) { refuseReadOnly('edits'); return; }
    const label = row.confirmField ?? row.field;
    const title = selected.title;
    const run = meaning => {
      void mutate('confirm field', v => { v.confirmFieldMeaning(selected.id, label, meaning); return { confirmed: true }; },
        { done: () => toast(`"${label}" of "${title}" is the card's ${meaning}: APC can fill it now`, 'ok') });
    };
    const parts = [...PERSONAL_ENTRY_SCHEMAS.card.fields.filter(field => field !== 'billing address').map(field => [field, field]),
      [CARD_EXPIRY, 'expiry, in one box (MM/YY)']];
    openSheet({ kind: 'confirmmeaning', title: `What is "${label}" of "${title}"?`,
      note: 'Pick the card part stored in this custom field.',
      items: parts.map(([value, text]) => ({ id: value, label: `the card's ${text}`, value })), onPick: item => { closeSheet(); if (item?.value) run(item.value); } });
  }, [selected, writable, refuseReadOnly, toast, openSheet, closeSheet, mutate, binRefuse]);
  const copyRow = useCallback(row => {
    if (!row || !selected) return;
    if (row.locked) { binRefuse(); return; }
    if (row.kind === 'add') { addField(row.section); return; }
    if (row.kind === 'doc') {
      if (!row.doc) { toast(`${row.label} has no document`, 'warn'); return; }
      openSheet({ kind: 'docsave', entry: selected, row }); return;
    }
    if (row.kind === 'ref') { copyValue(refOf(selected), row.what, { secret: false }); return; }
    if (row.kind === 'site-lock') { toggleSiteLock(); return; }
    if (row.kind === 'hide-agent') { toggleHideFromAgent(); return; }
    if (row.kind === 'pending') return;
    if (row.kind === 'allowed-origins') {
      if (!writable) { refuseReadOnly('edits'); return; }
      openSheet({ kind: 'edit', entry: selected, row }); return;
    }
    if (row.empty) { toast(`${row.label} is empty`, 'warn'); return; }
    if (row.bank || row.tie || row.warning || (row.expiry && row.muted)) return;
    if (row.siteLockedRead) { toast(`${row.label} is ${CARD_LOCKED_LINE}`, 'warn'); return; }
    if (row.kind === 'clear') { void copyClearRow(selected, row); return; }
    copyEntryField(selected, row.field, row.what);
  }, [selected, addField, copyValue, copyEntryField, copyClearRow, toast, binRefuse, writable, refuseReadOnly, openSheet, toggleSiteLock, toggleHideFromAgent]);
  const editRow = useCallback(row => {
    if (!row || !selected) return;
    if (inBin) { binRefuse(); return; }
    if (!writable) { refuseReadOnly('edits'); return; }
    if (row.kind === 'site-lock') { toggleSiteLock(); return; }
    if (row.kind === 'hide-agent') { toggleHideFromAgent(); return; }
    if (row.kind === 'pending') { acceptPending(); return; }
    if (row.kind === 'add') { addField(row.section); return; }
    if (row.kind === 'doc') { openSheet({ kind: 'docmenu', entry: selected, row }); return; }
    if (row.kind === 'ref') { toast(PERSONAL_ENTRY_TYPES.has(selected?.type)
      ? 'Ask APC to use this saved record by name.' : 'the agent ref follows the website', 'info'); return; }
    if (row.tie) { toast('Two values are saved for this. Edit the rows below it; the broker fills neither until one is removed.', 'warn'); return; }
    // (merge read C): the lock refuses this row's read, so there is no current value to edit from; nothing is prefilled.
    if (row.siteLockedRead) { toast(`${row.label} is ${CARD_LOCKED_LINE}: turn off "This site only" to see or edit it here.`, 'warn'); return; }
    // The Bank row is read-only here (a reviewer, 1 Dec 2026): the bank is chosen in the Protocolis app.
    if (row.bank) { toast('Choose the bank in the Protocolis app.', 'info'); return; }
    openSheet({ kind: 'edit', entry: selected, row });
  }, [selected, writable, refuseReadOnly, addField, toast, openSheet, inBin, binRefuse, toggleSiteLock, toggleHideFromAgent, acceptPending]);
  const detailLineCount = useRef(0);
  const detailVisible = layout.detailRows;
  const selectField = useCallback((index, lineStart) => {
    const next = clamp(index, 0, Math.max(0, fieldRows.length - 1));
    setFieldSel({ index: next, id: selectedId });
    if (lineStart !== undefined) {
      setDetailView(view => ({ id: selectedId, top: keepVisible(view.id === selectedId ? view.top : 0, lineStart, detailVisible) }));
    }
  }, [fieldRows.length, selectedId, detailVisible]);

  // --- OAuth account flow ---------------------------------------------------
  // One controller per unlocked vault. It reads the vault through a ref, so
  // it never holds a stale handle. Locking disposes it and closes any temporary
  // Broker window; headless agent sessions are left alone. The next unlock
  // makes a fresh controller.
  const flowRef = useRef(null);
  const [flowGen, setFlowGen] = useState(0);
  const inFlight = useRef(new Set());
  const opSeq = useRef(0);
  const latestOp = useRef(new Map());
  useEffect(() => {
    if (!vault?.isOpen) return undefined;
    let flow;
    try {
      flow = createOAuthFlow({
        getVault: () => vaultRef.current,
        ...(identityStateRoot === null ? {} : { stateRoot: identityStateRoot }),
        confirmTransfer,
      });
    } catch { return undefined; }
    flowRef.current = flow;
    setFlowState(flow.getState?.() ?? Object.freeze({ phase: 'idle' }));
    const off = flow.subscribe?.(next => setFlowState(next ?? Object.freeze({ phase: 'idle' })));
    setFlowGen(gen => gen + 1);
    return () => {
      try { off?.(); } catch { /* the controller is going away regardless */ }
      try { flow.dispose?.(); } catch { /* ditto */ }
      if (flowRef.current === flow) flowRef.current = null;
      inFlight.current = new Set();
      setFlowState(Object.freeze({ phase: 'idle' }));
      setPending(null);
      setOpError(null);
      setCode(EMPTY_CODE);
    };
  }, [vault, identityStateRoot, createOAuthFlow]);

  // The account the OAuth pane is about, and ONLY its own flow state: a
  // reply that arrives for an account no longer selected is never drawn
  // on the one that is.
  const oauthAccount = useMemo(() => (category === 'oauth' && selected?.type === 'oauth-profile'
    ? { accountId: selected.id, provider: providerForEntry(selected) } : null), [category, selected]);
  const accountKey = oauthAccount?.accountId ?? null;
  const live = accountKey !== null && flowState.accountId === accountKey && flowState.phase !== 'idle' ? flowState : null;
  const livePending = accountKey !== null && pending?.accountId === accountKey ? pending : null;
  const liveError = accountKey !== null && opError?.accountId === accountKey ? opError : null;
  const step = live && ['waiting', 'attention'].includes(live.phase) && live.humanStep ? live.humanStep : null;
  // The separate sign-in window belongs to exactly one account: Done and
  // Close window exist only while the backend says THIS account's window
  // (same account, provider and identity) is open.
  const windowOpen = useMemo(() => {
    if (!live || live.phase !== 'window_open' || !oauthAccount?.provider || live.provider !== oauthAccount.provider) return null;
    try { return live.identityId === identityIdForAccount(oauthAccount.provider, oauthAccount.accountId) ? live : null; } catch { return null; }
  }, [live, oauthAccount]);
  const stepExpired = step !== null && (timeOf(step.expiresAt) ?? Infinity) <= now;
  // A code field and passive checks exist only while the account view is
  // actually on screen. Engine, Site defaults, Fields, another tab, a
  // narrow layout showing the list instead, or the unlock screen all end
  // them; coming back shows the still-current step with an empty field.
  const accountViewShown = section === 'broker' && screen === 'browser' && category === 'oauth'
    && oauthView === 'account' && paneWidths(layout, focus).detail !== undefined;
  const codeStep = accountViewShown && step && live.phase === 'waiting' && step.kind === 'enter_code'
    && step.canSubmitCode === true && step.status !== 'expired' && !stepExpired ? step : null;
  const codeKey = codeStep ? `${accountKey}\u0000${codeStep.id}` : '';
  const codeValue = codeKey && `${code.accountId}\u0000${code.stepId}` === codeKey ? code.value : '';
  // A code belongs to one challenge of one account. Another selection, a
  // new challenge id, expiry or any end of the code step wipes it — but a
  // passive refresh that reports the SAME challenge keeps what was typed.
  useEffect(() => {
    setCode(current => (current === EMPTY_CODE || `${current.accountId}\u0000${current.stepId}` === codeKey ? current : EMPTY_CODE));
  }, [codeKey]);
  // Countdown for a step with an expiry.
  useEffect(() => {
    if (!step?.expiresAt || stepExpired) return undefined;
    const timer = setInterval(() => setTick(t => t + 1), 1000);
    return () => clearInterval(timer);
  }, [step?.expiresAt, stepExpired]);

  const runFlow = useCallback(async (kind, account, work) => {
    const flow = flowRef.current;
    if (!flow) { toast('unlock the vault to connect an account', 'warn'); return null; }
    if (inFlight.current.has(account.accountId)) { toast('this account is still being checked — try again in a moment', 'info'); return null; }
    const seq = ++opSeq.current;
    const busy = inFlight.current;
    busy.add(account.accountId);
    latestOp.current.set(account.accountId, seq);
    setPending({ accountId: account.accountId, kind, seq });
    setOpError(current => (current?.accountId === account.accountId ? null : current));
    try {
      return await work(flow);
    } catch (error) {
      if (flowRef.current === flow && latestOp.current.get(account.accountId) === seq) {
        setOpError({ accountId: account.accountId, message: safeFlowMessage(error), seq });
      }
      return null;
    } finally {
      busy.delete(account.accountId);
      setPending(current => (current?.seq === seq ? null : current));
    }
  }, [toast]);
  // Connect and Check are the only ways a sign-in starts or is looked at:
  // nothing retries a blocked or unclear result on its own. Connect opens a
  // separate, temporary APC sign-in window on the account's own profile;
  // only Done (finish) or Close window (cancel) ends it.
  const connectAccount = useCallback(() => {
    if (!oauthAccount) { toast('select an OAuth account first', 'warn'); return; }
    if (!oauthAccount.provider) { toast('this profile’s website is not a supported provider', 'warn'); return; }
    if (windowOpen) { toast('the sign-in window is already open — finish there, then press ⏎ Done', 'info'); return; }
    const account = oauthAccount;
    void runFlow('connect', account, flow => flow.connect(account));
  }, [oauthAccount, windowOpen, runFlow, toast]);
  const finishWindow = useCallback(() => {
    if (!oauthAccount || !windowOpen) return;
    const account = oauthAccount;
    void runFlow('finish', account, flow => flow.finishWindow(account));
  }, [oauthAccount, windowOpen, runFlow]);
  const cancelWindow = useCallback(() => {
    if (!oauthAccount || !windowOpen) return;
    const account = oauthAccount;
    void runFlow('cancel', account, flow => flow.cancelWindow(account));
  }, [oauthAccount, windowOpen, runFlow]);
  const checkAccount = useCallback(() => {
    if (!oauthAccount) { toast('select an OAuth account first', 'warn'); return; }
    if (!oauthAccount.provider) { toast('this profile’s website is not a supported provider', 'warn'); return; }
    const account = oauthAccount;
    void runFlow('observe', account, flow => flow.observe(account));
  }, [oauthAccount, runFlow, toast]);
  const typeCode = useCallback(digits => {
    if (!codeStep) return;
    const id = accountKey;
    const stepId = codeStep.id;
    setCode(current => {
      const before = current.accountId === id && current.stepId === stepId ? current.value : '';
      return { accountId: id, stepId, value: `${before}${digits}`.replace(/\D/gu, '').slice(0, 10) };
    });
  }, [codeStep, accountKey]);
  const eraseCode = useCallback(() => {
    setCode(current => (current.value.length <= 1 ? EMPTY_CODE : { ...current, value: current.value.slice(0, -1) }));
  }, []);
  const submitCode = useCallback(() => {
    if (!oauthAccount || !codeStep) return;
    const value = codeValue;
    if (!/^\d{4,10}$/u.test(value)) { toast('enter the 4 to 10 digit code', 'warn'); return; }
    // Cleared before the request leaves: whatever happens next, the
    // field no longer holds it.
    setCode(EMPTY_CODE);
    const account = oauthAccount;
    const challengeId = codeStep.id;
    void runFlow('submit', account, flow => flow.submitCode({ accountId: account.accountId, challengeId, code: value }));
  }, [oauthAccount, codeStep, codeValue, runFlow, toast]);

  // While a person approves on their device, look again now and then —
  // passively, one request at a time, for a bounded while, and only for the
  // account on screen. A code step waits for the person instead; consent,
  // unknown steps and blocked results wait for an explicit Check.
  const pollStepId = accountViewShown && live?.phase === 'waiting' && step && !stepExpired
    && ['approve_on_device', 'number_match'].includes(step.kind) ? step.id : null;
  const [pollStopped, setPollStopped] = useState(null);
  useEffect(() => {
    const flow = flowRef.current;
    if (!pollStepId || !oauthAccount || !flow) return undefined;
    const account = oauthAccount;
    let polls = 0;
    let stopped = false;
    const timer = setInterval(async () => {
      if (stopped || inFlight.current.has(account.accountId)) return;
      if (polls >= OAUTH_POLL_LIMIT) { clearInterval(timer); setPollStopped(pollStepId); return; }
      polls += 1;
      const busy = inFlight.current;
      busy.add(account.accountId);
      try { await flow.observe(account); } catch { clearInterval(timer); } finally { busy.delete(account.accountId); }
    }, OAUTH_POLL_MS);
    return () => { stopped = true; clearInterval(timer); };
  }, [pollStepId, accountKey, flowGen]);

  const chooseOAuthView = useCallback(view => {
    setOauthView(view);
    setDetailView({ id: selectedId, top: 0 });
  }, [selectedId]);
  const cycleOAuthView = useCallback(delta => {
    // ACCOUNTORDER: v keeps cycling Account · Fields · Site defaults; Order is reached by o or its tab, and v leaves it.
    const views = OAUTH_VIEWS.map(view => view.id).filter(id => (id !== 'fields' || selected) && id !== 'order');
    if (oauthView === 'order') { chooseOAuthView(delta > 0 ? views[0] : views.at(-1)); return; }
    const at = Math.max(0, views.indexOf(oauthView));
    chooseOAuthView(views[(at + delta + views.length) % views.length]);
  }, [oauthView, selected, chooseOAuthView]);
  // Site defaults are part of the OAuth home, reachable from anywhere.
  const openSiteDefaults = useCallback(() => {
    setSection('broker');
    setSheet(null);
    if (category !== 'oauth') chooseCategory('oauth');
    setOauthView('defaults');
    setDetailView({ id: category === 'oauth' ? selectedId : null, top: 0 });
    setFocus('detail');
  }, [category, chooseCategory, selectedId]);
  // ACCOUNTORDER: Broker › Accounts › Order, reachable from anywhere in the tab (o).
  const openSignInOrder = useCallback(() => {
    setSection('broker');
    setSheet(null);
    if (category !== 'oauth') chooseCategory('oauth');
    setOauthView('order');
    setDetailView({ id: category === 'oauth' ? selectedId : null, top: 0 });
    setFocus('detail');
  }, [category, chooseCategory, selectedId]);
  const newOAuthAccount = useCallback(() => {
    if (!writable) { refuseReadOnly('new account'); return; }
    if (category !== 'oauth') chooseCategory('oauth');
    openSheet({ kind: 'oauthnew', provider: oauthAccount?.provider ?? null });
  }, [writable, refuseReadOnly, category, chooseCategory, openSheet, oauthAccount]);
  // OAUTHACCT part 2: Unlink account removes the selected account when it is only an alias of a saved login; the login
  // stays in Passwords. An account holding a secret of its own is deleted as an entry instead (D), knowingly.
  const unlinkOAuthAccount = useCallback(async () => {
    if (!writable) { refuseReadOnly('unlink account'); return; }
    const flow = flowRef.current;
    if (!flow || selected?.type !== 'oauth-profile') { toast('select an account to unlink', 'warn'); return; }
    try {
      await flow.unlinkAccount({ accountId: selected.id });
      refreshListing();
      setSettings(current => { try { return loadApcSettings(); } catch { return current; } });
      setOrderTick(tick => tick + 1);
      toast('✓ account unlinked · its login stays in Passwords', 'ok');
    } catch (error) {
      toast(error?.code === 'broker_oauth_not_alias' ? 'this account holds a secret of its own: delete the entry instead (D)'
        : `unlink failed (${error?.code ?? 'error'})`, 'warn');
    }
  }, [writable, refuseReadOnly, selected, toast, refreshListing]);
  const listOAuthLogins = useCallback(provider => {
    try { return flowRef.current?.listLogins(provider) ?? []; } catch { return []; }
  }, [flowGen]);
  const saveOAuthAccount = useCallback(async (input, { connect }) => {
    const flow = flowRef.current;
    if (!flow) throw Object.assign(new Error('Unlock Broker to add an account.'), { code: 'broker_locked' });
    const result = await flow.saveAccount(input);
    // Locked (or relocked) while saving: the records are in the vault, but
    // this view is gone and must not select or connect anything.
    if (flowRef.current !== flow || !vaultRef.current?.isOpen) return;
    closeSheet();
    refreshListing();
    setTreeKey('all');
    setQuery('');
    setSelection({ id: result.accountId, sig: JSON.stringify(['all', '', searchSig, sortId, showId]) });
    setOauthView('account');
    setDetailView({ id: result.accountId, top: 0 });
    setFocus('detail');
    toast('✓ account saved', 'ok');
    if (connect) {
      const account = { accountId: result.accountId, provider: result.provider };
      void runFlow('connect', account, next => next.connect(account));
    }
  }, [closeSheet, refreshListing, searchSig, sortId, showId, toast, runFlow]);

  // --- commands (palette) --------------------------------------------
  const commands = useMemo(() => [
    { id: 'search', label: 'search entries', keys: '/', run: () => setFocus('search') },
    { id: 'new', label: category === 'oauth' ? 'add OAuth account' : 'new entry', keys: 'n', run: newEntry },
    { id: 'new-account', label: 'add OAuth account (Google, Microsoft, GitHub, Apple)', keys: '', run: newOAuthAccount },
    { id: 'connect', label: 'open sign-in window for the selected OAuth account', keys: 'c', run: connectAccount },
    ...(windowOpen ? [
      { id: 'finish-window', label: 'done — close the sign-in window and check sign-in', keys: '⏎', run: finishWindow },
      { id: 'cancel-window', label: 'close the sign-in window without checking', keys: 'x', run: cancelWindow },
    ] : []),
    { id: 'check', label: 'check OAuth account status', keys: 's', run: checkAccount },
    { id: 'site-defaults', label: 'site defaults (which account each site signs in with)', keys: 'd', run: openSiteDefaults },
    ...(category === 'oauth' ? [{ id: 'unlink-account', label: 'unlink the selected account (the login stays in Passwords)', keys: '', run: unlinkOAuthAccount }] : []),
    ...(category === 'oauth' ? [{ id: 'new-advanced', label: 'new OAuth profile entry (advanced wizard)', keys: '',
      run: () => { if (writable) openSheet({ kind: 'wizard', type: 'oauth-profile' }); else refuseReadOnly('new entry'); } }] : []),
    { id: 'copy-pass', label: 'copy password', keys: 'y', run: () => copyEntryField(selected, 'Password', 'password') },
    { id: 'copy-user', label: 'copy username', keys: 'u', run: () => copyEntryField(selected, 'UserName', 'username') },
    { id: 'copy-site', label: 'copy website', keys: 'w', run: () => copyEntryField(selected, 'URL', 'website') },
    { id: 'rename-entry', label: 'rename entry', keys: 'r', run: renameEntry },
    { id: 'move-entry', label: 'move entry to folder', keys: 'm', run: moveEntry },
    { id: 'add-field', label: 'add field to entry', keys: 'a', run: () => addField() },
    { id: 'delete-entry', label: 'delete entry (to the Recycle Bin)', keys: 'D', run: deleteEntry },
    { id: 'restore-entry', label: 'restore from the Recycle Bin', keys: 'R', run: restoreEntry },
    { id: 'sort', label: 'sort entries by…', keys: 'S', run: () => openSheet({ kind: 'sort' }) },
    { id: 'search-opts', label: 'search options', keys: '^O', run: () => openSheet({ kind: 'searchopts' }) },
    { id: 'scope', label: searchOpts.allFolders ? 'search this folder only' : 'search all folders', keys: '^A', run: () => setSearchOpts(o => ({ ...o, allFolders: !o.allFolders })) },
    { id: 'new-folder', label: 'new folder', keys: '+', run: newFolder },
    { id: 'rename-folder', label: 'rename folder', keys: 'r', run: renameFolder },
    { id: 'expand', label: 'expand all folders', keys: '', run: () => setAllExpanded(true) },
    { id: 'collapse', label: 'collapse all folders', keys: '', run: () => setAllExpanded(false) },
    { id: 'gen', label: 'password generator', keys: '^G', run: () => openSheet({ kind: 'generator' }) },
    { id: 'health', label: 'health / audit', keys: '', run: () => openSheet({ kind: 'health' }) },
    { id: 'sessions', label: 'saved sign-ins', aliases: 'authenticated sessions', keys: '', run: () => openSheet({ kind: 'sessions' }) },
    { id: 'attach', label: 'attach vault file', keys: '', run: () => openSheet({ kind: 'attach' }) },
    { id: 'tab-passwords', label: 'show passwords', keys: '[ ]', run: () => chooseCategory('passwords') },
    // TABS15: the app's tab names; the earlier names still find them.
    { id: 'tab-oauth', label: 'show accounts', aliases: 'show OAuth profiles', keys: '[ ]', run: () => chooseCategory('oauth') },
    { id: 'tab-personal', label: 'show wallet', aliases: 'show personal records cards banks crypto', keys: '[ ]', run: () => chooseCategory('personal') },
    { id: 'tab-keys', label: 'show keys', aliases: 'show API keys private keys tokens client secrets', keys: '[ ]', run: () => chooseCategory('keys') },
    // TABS15: Sort & show's SHOW choices, from the keyboard too; each opens Passwords, where they apply.
    ...SHOWS.map(item => ({ id: `show-${item.id}`, label: item.command, keys: 'S', run: () => { chooseCategory('passwords'); setShowId(item.id); } })),
    { id: 'tab-profiles', label: 'show profiles', keys: '[ ]', run: showProfiles },
    // PROFILES35: the earlier one-record-per-person profile, kept for the owner's decision (Profiles' New makes items).
    { id: 'new-person', label: 'new person profile (date of birth, ID numbers, documents)', keys: '', run: () => (writable ? openSheet({ kind: 'profilenew' }) : refuseReadOnly('new profile')) },
    { id: 'go-broker', label: 'go to Broker', keys: '⌥1', run: () => chooseSection('broker') },
    { id: 'go-sessions', label: 'go to Sessions', keys: '⌥3', run: () => chooseSection('sessions') },
    { id: 'go-history', label: 'go to History', keys: '⌥5', run: () => chooseSection('history') },
    { id: 'go-engine', label: 'go to Engine settings', keys: '⌥4', run: () => chooseSection('engine') },
    { id: 'go-relay', label: 'go to Relay approvals', keys: '⌥2', run: () => chooseSection('relay') },
    { id: 'theme', label: 'theme', keys: 't', run: cycleTheme },
    { id: 'lock', label: 'lock vault', keys: '^L', run: doLock },
    { id: 'quit', label: 'quit', keys: 'q', run: quit },
  ], [newEntry, copyEntryField, selected, renameEntry, moveEntry, addField, deleteEntry, restoreEntry, openSheet, searchOpts.allFolders,
    newFolder, renameFolder, setAllExpanded, cycleTheme, doLock, quit, chooseCategory, chooseSection,
    category, writable, refuseReadOnly, newOAuthAccount, connectAccount, checkAccount, openSiteDefaults, windowOpen, finishWindow, cancelWindow,
    unlinkOAuthAccount]);

  // --- keys ------------------------------------------------------------
  const page = Math.max(1, visibleItems - 1);
  useInput((input, key) => {
    lastActivity.current = Date.now();
    if (screen === 'browser') void freshen(); // item 1: any key sees another writer's save (a stamp check, no decrypt)
    if (sheet !== null) {
      // ^L locks from every sheet — an editable one included. Locking
      // unmounts the sheet, and with it anything typed into it.
      if (key.ctrl && input === 'l') { doLock(); return; }
      if (['relaypin', 'brokerpin'].includes(sheet.kind) && key.meta && SECTION_KEYS[input]) { chooseSection(SECTION_KEYS[input]); return; }
      // Help, Health and Sessions have no inputs of their own; close them here.
      if (sheet.kind === 'help' || sheet.kind === 'health' || sheet.kind === 'sessions' || sheet.kind === 'sessiondetail' || sheet.kind === 'sessionnotice' || sheet.kind === 'activitydetail') {
        if (key.escape || key.return || input === 'q' || input === '?') closeSheet();
      }
      return;
    }
    if (layout.tooSmall) {
      if (key.ctrl && input === 'l') { doLock(); return; }
      if (input === 'q' && !key.ctrl) quit();
      return;
    }
    if (key.ctrl && input === 'l') { doLock(); return; }

    // Section navigation. ⌥1/2/3/4 carries the meta flag, so it can never be
    // mistaken for a passphrase character or a search term — the tabs stay
    // reachable while the vault is locked.
    if (key.meta && SECTION_KEYS[input]) { chooseSection(SECTION_KEYS[input]); return; }

    if (section !== 'broker') {
      if (key.escape) { chooseSection('broker'); return; }
      if (input === 'q' && !key.ctrl) { quit(); return; }
      if (input === ':' || (key.ctrl && input === 'p')) { openSheet({ kind: 'palette' }); return; }
      if (input === '?') { openSheet({ kind: 'help' }); return; }
      if (section === 'sessions' || section === 'history') return;
      if (section === 'relay') { if (input === 't') cycleTheme(); return; }
      if (input === 't' && !key.ctrl) { cycleTheme(); return; }
      if (input === 'o' && !key.ctrl) { switchFailureLog(); return; }
      if (sectionRowCount === 0) return;
      if (input === 'j' || key.downArrow) { moveSectionCursor(sectionAt + 1); return; }
      if (input === 'k' || key.upArrow) { moveSectionCursor(sectionAt - 1); return; }
      if (input === 'g' || key.home) { moveSectionCursor(0); return; }
      if (input === 'G' || key.end) { moveSectionCursor(sectionRowCount - 1); return; }
      if (key.pageDown) { moveSectionCursor(sectionAt + sectionVisible); return; }
      if (key.pageUp) { moveSectionCursor(sectionAt - sectionVisible); return; }
      if (key.return || input === ' ') activateSectionRow(sectionAt);
      return;
    }

    if (screen === 'create') {
      if (unlockBusy) return;
      const fields = ['name', 'pass', 'confirm'];
      if (key.escape) { quit(); return; }
      if (key.tab) { setCreateField(f => fields[(fields.indexOf(f) + (key.shift ? 2 : 1)) % 3]); return; }
      if (key.return) {
        if (createField === 'confirm') void doCreate();
        else setCreateField(fields[fields.indexOf(createField) + 1]);
        return;
      }
      const set = createField === 'name' ? setVaultName : createField === 'pass' ? setPassphrase : setConfirmPassword;
      if (key.ctrl && input === 'u') { set(''); return; }
      if (key.backspace || key.delete) { set(v => v.slice(0, -1)); return; }
      const typed = (input ?? '').replace(/[\x00-\x1f\x7f]/gu, '');
      if (typed && !key.ctrl && !key.meta) { set(v => (v + typed).slice(0, createField === 'name' ? 80 : 1024)); setPulse(randomPulse()); }
      return;
    }

    if (screen === 'unlock') {
      // Quit outranks field handling (q is a letter the passphrase may
      // legitimately contain) — only from an empty passphrase field.
      if (input === 'q' && passphrase.length === 0 && unlockField === 'pass' && !key.ctrl) { exit(); return; }
      // Tab always toggles fields; 'k' toggles ONLY from an empty
      // passphrase — a letter shortcut must never eat passphrase
      // characters mid-entry (the live smoke caught exactly that). For
      // the same reason 't' (theme) is not a shortcut on this screen.
      if (key.tab) { setUnlockField(f => (f === 'pass' ? 'key' : 'pass')); return; }
      if (key.ctrl && input === 'k' && process.platform === 'darwin') { void doUnlock({ fromKeychain: true }); return; }
      if (unlockField === 'pass') {
        if (key.return) { void doUnlock(); return; }
        if (key.backspace || key.delete) { setPassphrase(p => p.slice(0, -1)); setPulse(randomPulse()); return; }
        if (key.ctrl && input === 'u') { setPassphrase(''); setPulse(randomPulse()); return; }
        if (input === 'k' && passphrase.length === 0) { setUnlockField('key'); return; }
        const typed = (input ?? '').replace(/[\x00-\x1f\x7f]/gu, '');
        if (typed && !key.ctrl) { setPassphrase(p => p + typed); setPulse(randomPulse()); return; }
      } else {
        if (key.return || key.escape) { setUnlockField('pass'); return; }
        if (key.backspace || key.delete) { setKeyFile(k => k.slice(0, -1)); return; }
        const typed = (input ?? '').replace(/[\x00-\x1f\x7f]/gu, '');
        if (typed && !key.ctrl) { setKeyFile(k => k + typed); return; }
      }
      return;
    }

    // Search is a text field: every printable key is query text.
    if (focus === 'search') {
      if (key.escape) { clearSearch(); setFocus('list'); return; }
      if (key.return) { setFocus('list'); return; }
      if (key.tab) { setFocus(key.shift ? 'tree' : 'list'); return; }
      if (key.downArrow || (key.ctrl && input === 'n')) { selectIndex(selIndex + 1); return; }
      if (key.upArrow || (key.ctrl && input === 'p')) { selectIndex(selIndex - 1); return; }
      if (key.pageDown) { selectIndex(selIndex + page); return; }
      if (key.pageUp) { selectIndex(selIndex - page); return; }
      if (key.ctrl && input === 'a') { setSearchOpts(o => ({ ...o, allFolders: !o.allFolders })); return; }
      if (key.ctrl && input === 'o') { openSheet({ kind: 'searchopts' }); return; }
      if (key.ctrl && input === 'u') { setQuery(''); return; }
      if (key.ctrl && input === 'w') { setQuery(q => q.replace(/\S+\s*$/u, '')); return; }
      if (key.backspace || key.delete) { setQuery(q => q.slice(0, -1)); return; }
      if (input && !key.ctrl && !key.meta) {
        const clean = input.replace(/[\x00-\x1f\x7f]/gu, ' ');
        if (clean) setQuery(q => q + clean);
      }
      return;
    }

    if (key.tab) { cycleFocus(key.shift ? -1 : 1); return; }
    if (input === '/' || (key.ctrl && input === 'f')) { setFocus('search'); return; }
    if (input === ':' || (key.ctrl && input === 'p')) { openSheet({ kind: 'palette' }); return; }
    if (input === '?') { openSheet({ kind: 'help' }); return; }
    if (key.ctrl && input === 'g') { openSheet({ kind: 'generator' }); return; }
    if (input === 't' && !key.ctrl) { cycleTheme(); return; }
    if (input === 'n' && !key.ctrl) { newEntry(); return; }
    // Category tabs. Below the search field, so a bracket typed into a
    // query stays a query character.
    if (input === ']') { cycleCategory(1); return; }
    if (input === '[') { cycleCategory(-1); return; }

    if (focus === 'tree') {
      const row = tree[treeIndex];
      const pageTree = Math.max(1, treeVisible - 1);
      if (input === 'q') { quit(); return; }
      if (input === 'j' || key.downArrow) { moveTree(1); return; }
      if (input === 'k' || key.upArrow) { moveTree(-1); return; }
      if (key.pageDown) { moveTree(pageTree); return; }
      if (key.pageUp) { moveTree(-pageTree); return; }
      if (input === 'g' || key.home) { moveTree(-Infinity); return; }
      if (input === 'G' || key.end) { moveTree(Infinity); return; }
      if (key.return || input === ' ') {
        if (row?.hasKids) toggleFolder(row); else setFocus('list');
        return;
      }
      if (input === 'l' || key.rightArrow) {
        if (row?.hasKids && !row.expanded) toggleFolder(row, true); else setFocus('list');
        return;
      }
      if (input === 'h' || key.leftArrow) {
        if (row?.hasKids && row.expanded) { toggleFolder(row, false); return; }
        if (row?.kind === 'folder' && row.depth > 1) pickTree(`f:${row.path.slice(0, row.path.lastIndexOf('/'))}`);
        return;
      }
      if (input === '+' || input === 'N') { newFolder(); return; }
      if (input === 'r') { renameFolder(); return; }
      if (input === 'y') { copyEntryField(selected, 'Password', 'password'); return; }
      if (input === 'u') { copyEntryField(selected, 'UserName', 'username'); return; }
      if (input === 'w') { copyEntryField(selected, 'URL', 'website'); return; }
      return;
    }

    if (focus === 'list') {
      if (input === 'q') { quit(); return; }
      if (category === 'oauth' && input === 'd') { openSiteDefaults(); return; }
      if (category === 'oauth' && input === 'o') { openSignInOrder(); return; }
      if (category === 'oauth' && (input === 'K' || input === 'J' || (key.shift && (key.upArrow || key.downArrow)))) {
        const current = linkedOrder.get(selected?.id);
        if (!current) { toast('Select a linked account to move it', 'info'); return; }
        const up = input === 'K' || key.upArrow;
        const other = current.group.rows.find(row => row.rank === current.rank + (up ? -1 : 1));
        if (other) void moveOrder(current, up ? { before: other.identityId } : { after: other.identityId });
        return;
      }
      if (key.escape) {
        if (searching) { clearSearch(); return; }
        if (layout.mode === 'one') setFocus('tree');
        return;
      }
      if (input === 'j' || key.downArrow) { selectIndex(selIndex + 1); return; }
      if (input === 'k' || key.upArrow) { selectIndex(selIndex - 1); return; }
      if (key.pageDown || (key.ctrl && input === 'd')) { selectIndex(selIndex + page); return; }
      if (key.pageUp || (key.ctrl && input === 'u')) { selectIndex(selIndex - page); return; }
      if (input === 'g' || key.home) { selectIndex(0); return; }
      if (input === 'G' || key.end) { selectIndex(items.length - 1); return; }
      if (key.return || input === 'l' || key.rightArrow) { openDetail(); return; }
      if (input === 'h' || key.leftArrow) { setFocus('tree'); return; }
      if (input === 's') { setSortId(id => SORTS[(SORTS.findIndex(s => s.id === id) + 1) % SORTS.length].id); return; }
      if (input === 'S') { openSheet({ kind: 'sort' }); return; }
      if (input === 'y' || input === 'c') { copyEntryField(selected, 'Password', 'password'); return; }
      if (input === 'u') { copyEntryField(selected, 'UserName', 'username'); return; }
      if (input === 'w') { copyEntryField(selected, 'URL', 'website'); return; }
      if (input === 'D' || key.delete) { deleteEntry(); return; }
      if (input === 'R') { restoreEntry(); return; }
      if (input === 'r') { renameEntry(); return; }
      if (input === 'm') { moveEntry(); return; }
      if (input === 'a') { addField(); return; }
      return;
    }

    if (focus === 'detail' && category === 'oauth' && (oauthView !== 'fields' || !selected)) {
      // A code being typed takes digits, erase and ⏎ before anything else;
      // no letter key ever lands in it.
      if (oauthView === 'account' && codeStep) {
        if (/^\d+$/u.test(input ?? '') && !key.ctrl && !key.meta) { typeCode(input); return; }
        if (key.backspace || key.delete) { eraseCode(); return; }
        if (key.ctrl && input === 'u') { setCode(EMPTY_CODE); return; }
        if (key.return) { submitCode(); return; }
      }
      if (key.escape || input === 'h' || input === 'q' || key.leftArrow) { setFocus('list'); return; }
      if (input === 'v') { cycleOAuthView(1); return; }
      if (input === 'V') { cycleOAuthView(-1); return; }
      if (input === 'f' && selected) { chooseOAuthView('fields'); return; }
      if (input === 'd') { chooseOAuthView('defaults'); return; }
      if (input === 'o') { chooseOAuthView('order'); return; }
      const detailId = selectedId;
      const lineOf = oauthLineOf.current;
      // ACCOUNTORDER: the keyboard is the main route (6.8). j/k choose; K/J or shift+↑/↓ move the account one place;
      // T puts it on top, which makes it the default; E puts it at the end.
      if (oauthView === 'order') {
        orderDrag.current = null;
        if (input === 'a' && selected) { chooseOAuthView('account'); return; }
        if (orderRowsFlat.length === 0) return;
        const here = orderRowsFlat[orderAt];
        const moveTo = next => {
          const index = clamp(next, 0, orderRowsFlat.length - 1);
          setOrderCursor(index);
          const line = lineOf(index);
          setDetailView(view => ({ id: detailId, top: keepVisible(view.id === detailId ? view.top : 0, line, detailVisible) }));
        };
        if (here?.kind === 'provider') {
          if (input === 'K' || (key.shift && key.upArrow)) { moveProviderBy(-1); return; }
          if (input === 'J' || (key.shift && key.downArrow)) { moveProviderBy(1); return; }
          if (input === 'j' || key.downArrow) { moveTo(orderAt + 1); return; }
          if (input === 'k' || key.upArrow) { moveTo(orderAt - 1); return; }
          if (input === 'g' || key.home) { moveTo(Math.max(0, orderRowsFlat.findIndex(item => item.kind === 'account'))); return; }
          if (input === 'G' || key.end) { moveTo(orderRowsFlat.length - 1); return; }
          if (input === 'T') { void moveProvider(here, { to: 'top' }); return; }
          if (input === 'E') { void moveProvider(here, { to: 'end' }); return; }
          if (input === 'U') { setProviderMode(here); return; }
          return;
        }
        if (input === 'K' || (key.shift && key.upArrow)) { moveOrderBy(-1); return; }
        if (input === 'J' || (key.shift && key.downArrow)) { moveOrderBy(1); return; }
        if (input === 'j' || key.downArrow) { moveTo(orderAt + 1); return; }
        if (input === 'k' || key.upArrow) { moveTo(orderAt - 1); return; }
        if (input === 'g' || key.home) { moveTo(Math.max(0, orderRowsFlat.findIndex(item => item.kind === 'account'))); return; }
        if (input === 'G' || key.end) { moveTo(orderRowsFlat.length - 1); return; }
        if (input === 'T') { void moveOrder(here, { to: 'top' }); return; }
        if (input === 'E') { void moveOrder(here, { to: 'end' }); return; }
        if (input === 'F') { void forgetOrderRow(here); return; }
        return;
      }
      if (oauthView === 'defaults') {
        const moveTo = next => {
          const index = clamp(next, 0, Math.max(0, defaultRows.length - 1));
          setDefaultsCursor(index);
          const line = lineOf(index);
          setDetailView(view => ({ id: detailId, top: keepVisible(view.id === detailId ? view.top : 0, line, detailVisible) }));
        };
        if (input === 'a') { chooseOAuthView('account'); return; }
        if (defaultRows.length === 0) return;
        if (input === 'j' || key.downArrow) { moveTo(defaultsAt + 1); return; }
        if (input === 'k' || key.upArrow) { moveTo(defaultsAt - 1); return; }
        if (input === 'g' || key.home) { moveTo(0); return; }
        if (input === 'G' || key.end) { moveTo(defaultRows.length - 1); return; }
        if (key.return || input === ' ') { changeDefault(defaultsAt); return; }
        if (input === 'x' || input === 'D') clearDefault(defaultsAt);
        return;
      }
      if (!selected) return;
      if (oauthView === 'account' && windowOpen) {
        if (key.return) { finishWindow(); return; }
        if (input === 'x') { cancelWindow(); return; }
      }
      if (input === 'c') { connectAccount(); return; }
      if (input === 's') { checkAccount(); return; }
      const maxTop = Math.max(0, detailLineCount.current - detailVisible);
      const scrollBy = delta => setDetailView(view => ({ id: detailId, top: clamp((view.id === detailId ? view.top : 0) + delta, 0, maxTop) }));
      if (input === 'j' || key.downArrow) { scrollBy(1); return; }
      if (input === 'k' || key.upArrow) { scrollBy(-1); return; }
      if (key.pageDown) { scrollBy(detailVisible - 1); return; }
      if (key.pageUp) { scrollBy(-(detailVisible - 1)); return; }
      if (input === 'g' || key.home) { setDetailView({ id: detailId, top: 0 }); return; }
      if (input === 'G' || key.end) { setDetailView({ id: detailId, top: maxTop }); }
      return;
    }

    if (focus === 'detail') {
      if (category === 'oauth' && (input === 'v' || input === 'V')) { cycleOAuthView(input === 'v' ? 1 : -1); return; }
      if (category === 'oauth' && input === 'd') { chooseOAuthView('defaults'); return; }
      if (category === 'oauth' && input === 'o') { chooseOAuthView('order'); return; }
      if (!selected) {
        if (key.escape || input === 'h' || input === 'q' || key.leftArrow) setFocus('list');
        return;
      }
      if (key.escape || input === 'h' || input === 'q' || key.leftArrow) { setFocus('list'); return; }
      const lineOf = detailLineOf.current;
      if (input === 'j' || key.downArrow) { const next = Math.min(fieldRows.length - 1, fieldIndex + 1); selectField(next, lineOf(next)); return; }
      if (input === 'k' || key.upArrow) { const next = Math.max(0, fieldIndex - 1); selectField(next, lineOf(next)); return; }
      if (input === 'g' || key.home) { selectField(0, 0); return; }
      if (input === 'G' || key.end) { selectField(fieldRows.length - 1, lineOf(fieldRows.length - 1)); return; }
      if (key.pageDown) { setDetailView({ id: selectedId, top: detailTop + detailVisible - 1 }); return; }
      if (key.pageUp) { setDetailView({ id: selectedId, top: Math.max(0, detailTop - detailVisible + 1) }); return; }
      if (input === ' ' || key.return) {
        if (currentField?.kind === 'add') addField(currentField.section);
        else if (currentField?.kind === 'doc') editRow(currentField);
        else if (currentField?.kind === 'site-lock') toggleSiteLock();
        else if (currentField?.kind === 'hide-agent') toggleHideFromAgent();
        else if (currentField?.kind === 'pending') acceptPending();
        else if (currentField?.kind === 'website' || currentField?.kind === 'ref') copyRow(currentField);
        else toggleReveal(currentField);
        return;
      }
      if (input === 'C') { confirmMeaning(currentField); return; }
      if (input === 'y' || input === 'c') { copyRow(currentField); return; }
      if (input === 'e') { editRow(currentField); return; }
      if (input === 'a') { addField(currentField?.section); return; }
      if (input === 'r') { renameEntry(); return; }
      if (input === 'm') { moveEntry(); return; }
      if (input === 'D' || key.delete) { deleteEntry(); return; }
      if (input === 'R') { restoreEntry(); return; }
      if (input === 'u') { copyEntryField(selected, 'UserName', 'username'); return; }
      if (input === 'w') { copyEntryField(selected, 'URL', 'website'); return; }
      const slot = Number.parseInt(input ?? '', 10);
      if (Number.isInteger(slot) && slot >= 1 && slot <= 9) {
        const revealable = fieldRows.map((row, index) => ({ row, index })).filter(({ row }) => ['user', 'secret', 'notes'].includes(row.kind));
        const target = revealable[slot - 1];
        if (target) { selectField(target.index, lineOf(target.index)); toggleReveal(target.row); }
      }
    }
  });

  // --- chrome -------------------------------------------------------------
  const badge = locked ? 'LOCKED' : vault.readOnly === true ? 'READ-ONLY' : 'UNLOCKED';
  const badgeTone = locked ? 'warn' : vault.readOnly === true ? 'agent' : 'ok';
  const headerButtons = screen !== 'browser'
    ? [{ k: 't', label: 'theme', run: cycleTheme }, { k: 'q', label: 'quit', run: () => exit() }]
    : section !== 'broker'
      ? [
        { k: ':', label: 'commands', run: () => openSheet({ kind: 'palette' }) },
        { k: '?', label: 'keys', run: () => openSheet({ kind: 'help' }) },
        { k: 't', label: 'theme', run: cycleTheme },
        { k: '^L', label: 'lock', run: doLock },
        { k: 'q', label: 'quit', run: quit },
      ]
      : [
      { k: '^G', label: 'generator', run: () => openSheet({ kind: 'generator' }) },
      { k: ':', label: 'commands', run: () => openSheet({ kind: 'palette' }) },
      { k: '?', label: 'keys', run: () => openSheet({ kind: 'help' }) },
      { k: 't', label: 'theme', run: cycleTheme },
      { k: '^L', label: 'lock', run: doLock },
      { k: 'q', label: 'quit', run: quit },
    ];

  let hints;
  if (sheet !== null) {
    hints = [{ k: 'Esc', label: 'close', run: closeSheet }];
  } else if (section === 'sessions') {
    const actions = {
      running: [['c', 'close'], ['p', 'pin/unpin'], ['k', 'keep open'], ['t', 'close in…'], ['s', 'site rule'], ['a', 'activity'], ['h', 'full history'], ['⏎', 'details']],
      procedures: [['x', 'delete'], ['D', 'delete all'], ['r', 'replay'], ['⏎', 'details']],
      memory: [['x', 'forget'], ['D', 'delete all'], ['s', 'site rule'], ['⏎', 'details']],
      adapters: [['f', 'filter'], ['⏎', 'details']],
    };
    hints = actions[sessionsView].map(([k, label]) => ({ k, label, run: () => sessionsActions.current(k === '⏎' ? 'enter' : k) }));
    if (sessionsView === 'adapters') hints.push({ k: 'Tab', label: 'next', run: () => setSessionsView('running') }, { k: 'j/k', label: 'choose' });
  } else if (section === 'history') {
    hints = [['/', 'filter'], ['r', 'result'], ['w', 'changes only'], ['e', 'export'], ['c', 'clear'], ['⏎', 'details']].map(([k, label]) => ({ k, label, run: () => actionsHistory.current(k === '⏎' ? 'enter' : k) }));
  } else if (section === 'engine') {
    hints = [
      { k: 'j/k', label: 'choose' },
      { k: '⏎', label: 'set', run: () => activateSectionRow(sectionAt) },
      { k: 'o', label: 'failure log on/off', run: switchFailureLog },
      { k: '⌥1', label: 'broker', run: () => chooseSection('broker') },
      { k: 'q', label: 'quit', run: quit },
    ];
  } else if (section === 'relay') {
    hints = [{ k: 'j/k', label: 'select request' }, { k: '⏎', label: 'approve selected', run: () => relayActions.current('approve') },
      { k: 'PgUp/PgDn', label: 'details' }, { k: 'q', label: 'quit', run: quit }];
  } else if (screen === 'create') {
    hints = [{ k: 'Tab', label: 'next field' }, { k: '⏎', label: 'Create', run: () => { void doCreate(); } },
      { k: '^U', label: 'clear field' }, { k: 'Esc', label: 'quit', run: quit }];
  } else if (screen === 'unlock') {
    hints = [
      { k: '⏎', label: 'unlock', run: () => { void doUnlock(); } },
      { k: 'Tab', label: unlockField === 'pass' ? 'keyfile' : 'passphrase', run: () => setUnlockField(f => (f === 'pass' ? 'key' : 'pass')) },
      { k: '^U', label: 'clear', run: () => setPassphrase('') },
      process.platform === 'darwin' ? { k: '^K', label: 'keychain', run: () => { void doUnlock({ fromKeychain: true }); } } : null,
      { k: 'q', label: 'quit', run: () => exit() },
    ].filter(Boolean);
  } else if (focus === 'search') {
    hints = [
      { k: '↑↓', label: 'pick' },
      { k: '⏎', label: 'results', run: () => setFocus('list') },
      { k: '^A', label: searchOpts.allFolders ? 'this folder only' : 'all folders', run: () => setSearchOpts(o => ({ ...o, allFolders: !o.allFolders })) },
      { k: '^O', label: 'options', run: () => openSheet({ kind: 'searchopts' }) },
      { k: 'Esc', label: 'clear', run: () => { clearSearch(); setFocus('list'); } },
    ];
  } else if (focus === 'tree') {
    hints = [
      { k: 'j/k', label: 'move' },
      { k: '⏎', label: tree[treeIndex]?.hasKids ? (tree[treeIndex]?.expanded ? 'collapse' : 'expand') : 'entries', run: () => { const row = tree[treeIndex]; if (row?.hasKids) toggleFolder(row); else setFocus('list'); } },
      { k: '+', label: 'folder', run: newFolder },
      { k: 'r', label: 'rename', run: renameFolder },
      { k: '/', label: 'search', run: () => setFocus('search') },
      { k: 'Tab', label: 'entries', run: () => setFocus('list') },
    ];
  } else if (focus === 'detail' && category === 'oauth' && oauthView === 'order') {
    const onProvider = orderRowsFlat[orderAt]?.kind === 'provider';
    hints = onProvider ? [
      { k: 'K/J', label: 'move up/down', run: () => moveProviderBy(-1), disabled: providerRows.length === 0 },
      { k: 'T', label: 'to top', run: () => void moveProvider(orderRowsFlat[orderAt], { to: 'top' }), disabled: providerRows.length === 0 },
      { k: 'E', label: 'to end', run: () => void moveProvider(orderRowsFlat[orderAt], { to: 'end' }), disabled: providerRows.length === 0 },
      { k: 'U', label: orderRowsFlat[orderAt]?.group?.mode === 'use' ? 'Ask first' : 'Use without asking', run: () => setProviderMode(orderRowsFlat[orderAt]), disabled: providerRows.length === 0 },
      { k: 'v', label: 'view', run: () => cycleOAuthView(1) },
      { k: 'Esc', label: 'back', run: () => setFocus('list') },
    ] : [
      { k: 'K/J', label: 'move up/down', run: () => moveOrderBy(-1), disabled: orderRowsFlat.length === 0 },
      { k: 'T', label: 'to top (default)', run: () => void moveOrder(orderRowsFlat[orderAt], { to: 'top' }), disabled: orderRowsFlat.length === 0 },
      { k: 'E', label: 'to end', run: () => void moveOrder(orderRowsFlat[orderAt], { to: 'end' }), disabled: orderRowsFlat.length === 0 },
      orderRowsFlat[orderAt]?.gone ? { k: 'F', label: 'forget it', run: () => void forgetOrderRow(orderRowsFlat[orderAt]) } : null,
      { k: 'v', label: 'view', run: () => cycleOAuthView(1) },
      { k: 'Esc', label: 'back', run: () => setFocus('list') },
    ];
  } else if (focus === 'detail' && category === 'oauth' && oauthView === 'defaults') {
    hints = [
      { k: '⏎', label: 'change default', run: () => changeDefault(defaultsAt), disabled: defaultRows.length === 0 },
      { k: 'x', label: 'clear default', run: () => clearDefault(defaultsAt), disabled: defaultRows.length === 0 },
      { k: 'v', label: 'view', run: () => cycleOAuthView(1) },
      { k: 'Esc', label: 'back', run: () => setFocus('list') },
    ];
  } else if (focus === 'detail' && category === 'oauth' && (oauthView === 'account' || !selected)) {
    hints = [
      codeStep ? { k: '⏎', label: 'submit code', run: submitCode } : null,
      codeStep ? { k: '^U', label: 'clear', run: () => setCode(EMPTY_CODE) } : null,
      windowOpen && !livePending ? { k: '⏎', label: 'done, check sign-in', run: finishWindow } : null,
      windowOpen && !livePending ? { k: 'x', label: 'close window', run: cancelWindow } : null,
      selected && !windowOpen ? { k: 'c', label: 'open sign-in window', run: connectAccount } : null,
      selected && !windowOpen ? { k: 's', label: 'check status', run: checkAccount } : null,
      { k: 'v', label: 'view', run: () => cycleOAuthView(1) },
      { k: 'n', label: 'add account', run: newEntry, disabled: !writable },
      { k: 'Esc', label: 'back', run: () => setFocus('list') },
    ];
  } else if (focus === 'detail') {
    hints = [
      { k: '␣', label: currentField && ['website', 'ref'].includes(currentField.kind) ? 'copy' : 'show/hide', run: () => { if (currentField && ['website', 'ref'].includes(currentField.kind)) copyRow(currentField); else toggleReveal(currentField); } },
      { k: 'y', label: 'copy', run: () => copyRow(currentField) },
      { k: 'e', label: 'edit', run: () => editRow(currentField) },
      { k: 'a', label: 'add field', run: () => addField() },
      currentField?.unconfirmed ? { k: 'C', label: 'assign card part', run: () => confirmMeaning(currentField) } : null,
      category === 'oauth' ? { k: 'v', label: 'view', run: () => cycleOAuthView(1) } : null,
      { k: 'Esc', label: 'back', run: () => setFocus('list') },
    ];
  } else if (inBin) {
    hints = [
      { k: 'R', label: 'restore', run: restoreEntry, disabled: !writable },
      { k: '⏎', label: 'details', run: () => openDetail() },
      { k: '/', label: 'search the bin', run: () => setFocus('search') },
      { k: 'h', label: 'folders', run: () => setFocus('tree') },
    ];
  } else {
    // Below the three-pane width the folder column — and with it the
    // Passwords/OAuth/Personal tab strip — is off screen. The list title
    // still names the active tab, but nothing would say how to leave it,
    // so the footer carries the key. It rides near the front because
    // hints drop from the right end as the row narrows.
    const tabHint = paneWidths(layout, focus).tree === undefined
      ? { k: '[ ]', label: 'tab', run: () => cycleCategory(1) } : null;
    hints = category === 'oauth' ? [
      { k: '⏎', label: 'account', run: () => openDetail() },
      tabHint,
      { k: 'n', label: 'add account', run: newEntry, disabled: !writable },
      { k: 'd', label: 'site defaults', run: openSiteDefaults },
      { k: 'o', label: 'sign-in order', run: openSignInOrder },
      { k: '/', label: 'search', run: () => setFocus('search') },
      { k: 's', label: 'sort', run: () => openSheet({ kind: 'sort' }) },
    ] : [
      { k: '⏎', label: 'details', run: () => openDetail() },
      tabHint,
      { k: 'y', label: 'copy pass', run: () => copyEntryField(selected, 'Password', 'password') },
      { k: 'u', label: 'copy user', run: () => copyEntryField(selected, 'UserName', 'username') },
      { k: '/', label: 'search', run: () => setFocus('search') },
      { k: 'n', label: 'new', run: newEntry, disabled: !writable },
      { k: 's', label: 'sort', run: () => openSheet({ kind: 'sort' }) },
      { k: 'D', label: 'delete', run: deleteEntry, disabled: !writable },
    ];
  }

  const liveToast = toastState && toastState.until > now ? toastState : null;
  const clipLeft = Math.ceil((clipUntil - now) / 1000);
  const statusText = liveToast ? liveToast.text
    : screen === 'unlock' ? (unlockError ? 'locked · unlock failed' : 'locked')
      : summary;
  // The header already names the vault; a tight footer keeps the count.
  if (sheet === null && ['sessions', 'relay', 'history'].includes(section) && layout.cols < 118) hints = [{ k: '⌥1–5', label: 'tabs' }, ...hints];
  const statusShort = !liveToast && screen !== 'unlock' && vault?.isOpen ? `${vaultEntryCount} entries` : undefined;
  const countdown = clipLeft > 0 ? `clipboard clears ${clipLeft}s` : '';

  const frame = (body, overlay) => B({ width: layout.cols, height: layout.rows, flexDirection: 'column' },
    h(Header, {
      c, cols: layout.cols, vaultPath, badge, badgeTone, buttons: section === 'sessions' ? headerButtons.filter(button => button.k !== 't') : headerButtons,
      section, onSection: chooseSection, relayCount,
    }),
    B({ height: layout.bodyH, flexDirection: 'row', overflow: 'hidden' }, body),
    h(FooterBar, {
      c, cols: layout.cols, text: statusText, shortText: statusShort, chips: hints, countdown,
      tone: liveToast?.tone === 'info' ? 'mute' : liveToast?.tone,
    }),
    overlay ? h(LayerContext.Provider, { value: 1 },
      B({ position: 'absolute', top: 0, left: 0, width: layout.cols, height: layout.rows },
        h(Hit, {
          position: 'absolute', top: 0, left: 0, width: layout.cols, height: layout.rows,
          onClick: overlay.dismiss ? closeSheet : swallow, onWheel: swallow,
        }),
        overlay.anchor
          ? B({ position: 'absolute', top: overlay.anchor.top, left: overlay.anchor.left }, overlay.node)
          : B({ position: 'absolute', top: 0, left: 0, width: layout.cols, height: layout.rows, alignItems: 'center', justifyContent: 'center' }, overlay.node))) : null);

  if (layout.tooSmall) return h(TooSmall, { c, layout, unlock: screen === 'unlock' });

  // Sheets every section can raise, built once so the Broker panes and the
  // settings sections open the same ones.
  const sharedOverlay = kind => {
    if (kind === 'verification') return { node: h(VerificationSheet, { c, width: layout.sheetW, initial: sheet.initial, onClose: closeSheet,
      onSave: challenge => { if (writePersonSetting({ challenge })) closeSheet(); } }) };
    if (kind === 'activitydetail') return { node: h(SessionDetailSheet, { c, width: layout.sheetW, height: Math.min(layout.rows - 4, 38), item: { kind: 'text', lines: sheet.text.split('\n') }, onClose: closeSheet }) };
    if (kind === 'settingmenu') return { node: h(MenuSheet, { c, width: layout.sheetW, title: sheet.title, note: sheet.note, closeOnPick: false, onClose: closeSheet, items: sheet.items, onPick: sheet.pick }) };
    if (kind === 'sessiondefaults') return { node: h(MenuSheet, { c, width: layout.sheetW, title: 'Session defaults', closeOnPick: false, onClose: closeSheet,
      items: [{ id: 'idle', label: 'Close idle sessions after…' }, { id: 'life', label: 'Close all sessions after…' }, { id: 'reuse', label: 'Use an open session that is free…' },
        { id: 'awake', label: 'Keep signed-in sessions awake…' }, { id: 'awake-except', label: 'Never keep awake on these sites…' }],
      onPick: item => item.id === 'awake' ? openSheet({ kind: 'settingmenu', title: `Keep signed-in sessions awake (now: ${keepAwakeRow(settings).value})`, items: keepAwakeRow(settings).choices.map(([id, label]) => ({ id, label, value: id })), pick: choice => { writePersonSetting({ keepAwake: choice.value }); closeSheet(); } })
        : item.id === 'awake-except' ? openSheet({ kind: 'sessioninput', title: 'Never keep awake on these sites', allowEmpty: true, initial: (settings?.engine?.keepAwakeExcept ?? []).join(', '), note: keepAwakeExceptRow(settings).explanation, onSubmit: text => {
          try {
            const origins = keepAwakeSites(text);
            if (origins.some(origin => canonicalSiteOrigin(origin) !== origin)) throw Error('enter the addresses of the sites, such as www.bank.com, separated by commas');
            if (writePersonSetting({ keepAwakeExcept: origins })) closeSheet();
          } catch (error) { saveFailed(error); }
        } }) : item.id === 'reuse' ? openSheet({ kind: 'settingmenu', title: 'Use an open session that is free', items: [{ id: 'on', label: 'On', value: true }, { id: 'off', label: 'Off', value: false }], pick: choice => { writePersonSetting({ useOpenSession: choice.value }); closeSheet(); } }) : item.id === 'life' ? openSheet({ kind: 'lifetime' }) : openSheet({ kind: 'settingmenu', title: 'Session idle limit',
        items: [...IDLE_CHOICES, { id: 'custom', label: 'Custom…' }], pick: item => { if (item.id === 'custom') openSheet({ kind: 'idleminutes' }); else { writeIdleLimit(item.ms); closeSheet(); } } }) }) };
    if (kind === 'sessionnotice') return { node: h(Sheet, { c, width: layout.sheetW, title: 'Close timers', onClose: closeSheet,
      footer: [{ k: 'Esc', label: 'close', run: closeSheet }] }, T(null, sheet.text)) };
    if (kind === 'sessionconfirm') return { node: h(ConfirmSheet, { c, width: layout.sheetW, title: sheet.title ?? 'Confirm', lines: sheet.lines ?? [sheet.sentence], confirmLabel: 'confirm', onClose: closeSheet, onConfirm: sheet.onConfirm, ...(sheet.tone ? { tone: sheet.tone } : {}) }) };
    // CARDFIX1212: the person says which card part a field of theirs holds; the choice goes to the vault, never to a page.
    if (kind === 'confirmmeaning') return { node: h(MenuSheet, { c, width: layout.sheetW, title: sheet.title, note: sheet.note, onClose: closeSheet, items: sheet.items, onPick: sheet.onPick }) };
    if (kind === 'sessioninput') return { node: h(InputSheet, { c, width: layout.sheetW, title: sheet.title, note: sheet.note, choices: sheet.choices, allowEmpty: sheet.allowEmpty, tone: sheet.tone, onClose: closeSheet, onSubmit: sheet.onSubmit, submitLabel: sheet.submitLabel ?? 'continue', blind: sheet.blind === true, ...(typeof sheet.initial === 'string' ? { initial: sheet.initial } : {}) }) };
    if (kind === 'sessiontime') return { node: h(MenuSheet, { c, width: layout.sheetW, title: 'Close in…', closeOnPick: false, onClose: closeSheet,
      items: [['1h', '1 hour'], ['3h', '3 hours'], ['6h', '6 hours'], ['custom', 'Custom…'], [null, 'Clear close time']].map(([value, label], index) => ({ id: index, label, value })), onPick: item => sheet.pick(item.value) }) };
    if (kind === 'sessiondetail') {
      const node = h(SessionDetailSheet, { c, width: layout.sheetW, height: Math.min(layout.rows - 4, 38), item: sheet.item, at: sheet.at, onClose: closeSheet });
      return { node: sessionsView === 'adapters' ? B({ backgroundColor: c.fill('pop') }, node) : node };
    }

    if (kind === 'palette') {
      return {
        node: h(PaletteSheet, { c, width: layout.sheetW, commands, onClose: closeSheet }),
        anchor: { top: 2, left: Math.max(0, Math.floor((layout.cols - layout.sheetW) / 2)) },
        dismiss: true,
      };
    }
    if (kind === 'help') {
      return {
        node: h(Sheet, {
          title: 'Keys', c, width: Math.min(layout.cols - 4, 96), onClose: closeSheet,
          footer: [{ k: 'Esc', label: 'close', run: closeSheet }],
        }, h(HelpBody, { c })),
        dismiss: true,
      };
    }
    if (kind === 'lifetime') {
      return { node: h(InputSheet, {
        title: 'Close sessions after', c, width: layout.sheetW, placeholder: 'never / 3 hours / 4 hours / 6 hours / Custom…',
        note: 'Enter never, 3h, 4h, 6h or a custom duration such as 1h30m. A deadline also closes a leased session after its command finishes.',
        onClose: closeSheet, submitLabel: 'set', onSubmit: text => {
          try { const closeAfterMs = parseDuration(text); writePersonSetting({ closeAfterMs }); closeSheet(); }
          catch (error) { saveFailed(error); }
        },
      }) };
    }
    if (kind === 'sitelife') {
      return {
        node: h(InputSheet, {
          title: 'Per-site session life', c, width: layout.sheetW,
          placeholder: 'https://example.com idle=5h closeAfter=6h',
          note: 'Origin then idle=duration/keep and/or closeAfter=duration/never. Or keep, minutes, or remove.',
          onClose: closeSheet, submitLabel: 'set',
          onSubmit: text => {
            const match = text.trim().match(/^(\S+)\s+(.+)$/u);
            if (!match) { toast('enter an origin and its session life rule', 'warn'); return; }
            const [, origin, value] = match;
            try {
              if (canonicalSiteOrigin(origin) !== origin) throw Error('enter a canonical web origin');
              const current = loadApcSettings();
              const previous = (current.engine.sites ?? []).find(row => row.origin === origin);
              const rule = { ...previous, origin };
              if (value !== 'remove') {
                if (value.includes('=')) {
                  const fields = [...value.matchAll(/(idle|closeAfter)=(.*?)(?=\s+(?:idle|closeAfter)=|$)/gu)];
                  if (!fields.length || fields.map(field => field[0]).join(' ') !== value || new Set(fields.map(field => field[1])).size !== fields.length) throw Error('use idle=duration and/or closeAfter=duration');
                  for (const [, key, duration] of fields) rule[key] = parseDuration(duration.trim(), { idle: key === 'idle', max: key === 'idle' ? Number.MAX_SAFE_INTEGER : undefined }) ?? (key === 'idle' ? 'keep' : null);
                } else rule.idle = parseDuration(/^\d+(?:\.\d+)?$/u.test(value) ? Number(value) * 60000 : value, { idle: true, max: Number.MAX_SAFE_INTEGER }) ?? 'keep';
              }
              const sites = (current.engine.sites ?? []).filter(row => row.origin !== origin);
              if (value !== 'remove') sites.push(rule);
              setSettings(setEngineSettings({ sites }));
              setSettingsError(null); closeSheet(); toast('✓ per-site session life saved', 'ok');
            } catch (error) { saveFailed(error); }
          },
        }),
      };
    }
    if (kind === 'idleminutes') {
      return {
        node: h(InputSheet, {
          title: 'Idle limit in minutes', c, width: layout.sheetW, placeholder: 'e.g. 45',
          note: 'Browser sessions only. The vault keeps its own auto-lock.',
          onClose: closeSheet, submitLabel: 'set',
          onSubmit: text => {
            closeSheet();
            const minutes = Number(text.trim());
            const ms = Math.round(minutes * 60_000);
            if (!Number.isFinite(minutes) || minutes <= 0 || !Number.isSafeInteger(ms) || ms > 2_147_483_647) {
              toast('enter a positive number of minutes', 'warn');
              return;
            }
            writeIdleLimit(ms);
          },
        }),
      };
    }
    if (kind === 'brokerpin') {
      const opened = sheet;
      return { node: h(BrokerPinSheet, { c, width: layout.sheetW, clear: sheet.clear === true, onClose: closeSheet,
        onSave: async (pin, masterPassword) => {
          await writeBrokerPin(pin, masterPassword);
          setSheet(current => current === opened ? null : current);
        } }) };
    }
    if (kind === 'relaypin') {
      const request = sheet.request;
      return { node: h(RelayPinSheet, { key: relayRequestKey(request), c, width: layout.sheetW, height: layout.bodyH - 2, request, onClose: closeSheet,
        onSubmit: async input => {
          if (relayActing.current || !canReview(relayRef.current, request) || !relayRef.current.requests.some(row => relayLive(row) && relayRequestKey(row) === relayRequestKey(request)))
            throw new Error('request changed');
          relayActing.current = true; setRelayBusy(true);
          try {
            await relayPort.approve({ id: request.id, expect: request.expect, ...input });
            setRelay(value => ({ ...value, requests: value.requests.filter(row => relayRequestKey(row) !== relayRequestKey(request)) }));
            setSheet(current => current?.kind === 'relaypin' && relayRequestKey(current.request) === relayRequestKey(request) ? null : current);
            toast(request.display.import ? '✓ Approved. The agent finishes the import now.' : request.display.tidy === true ? '✓ Change made to the saved entry' : '✓ Selected relay request approved', 'ok');
          } finally { relayActing.current = false; setRelayBusy(false); }
        } }) };
    }
    if (kind === 'sitedefault') {
      const { row } = sheet;
      const candidates = (accounts ?? []).filter(account => account.provider === row.provider);
      return {
        node: h(MenuSheet, {
          c, width: Math.min(layout.sheetW, 60), title: `Default account for ${hostOf(row.origin)}`,
          onClose: closeSheet,
          items: [
            { kind: 'label', label: `${row.provider} accounts in this vault` },
            ...(candidates.length === 0
              ? [{ kind: 'label', label: '  none — add one in Broker › OAuth' }]
              : candidates.map(account => ({
                id: account.accountId, label: account.label, checked: account.accountId === row.accountId,
              }))),
            { kind: 'label', label: ' ' },
            { id: '__clear__', label: 'Clear this default' },
          ],
          onPick: item => writeSiteAccount(row.origin, row.provider, item.id === '__clear__' ? null : item.id),
          note: 'The site signs in with this account. No value is read to show this list.',
        }),
        dismiss: true,
      };
    }
    return null;
  };

  if (section === 'sessions') return frame(h(SessionsTab, { c, layout, backend: sessionsPort, sheet, openSheet, closeSheet, toast, actionsRef: sessionsActions, listing, view: sessionsView, setView: setSessionsView, settings, replayMode, replayError, writeReplayMode, editDefaults: () => openSheet({ kind: 'sessiondefaults' }), openHistory: () => chooseSection('history') }), sharedOverlay(sheet?.kind));
  if (section === 'history') return frame(h(HistoryTab, { c, layout, sheet, openSheet, closeSheet, toast, actionsRef: actionsHistory, historyReader: historyPort, locked: screen !== 'browser' }), sharedOverlay(sheet?.kind));
  if (section === 'relay') return frame(h(RelayTab, { c, layout, snapshot: relay, error: relayError ?? (relayBusy ? 'An approval is being checked. Wait for its result.' : null), sheet, actionsRef: relayActions,
    managePayments: () => openSheet({ kind: 'settingmenu', title: 'Forget a remembered payment',
      items: relay.rememberedPayments.map(({ id, origin, entryId }) => ({ id, label: `${origin} · ${entryId}` })),
      pick: item => {
        try { relayPort.forgetPayment({ id: item.id }); closeSheet(); toast('✓ Payment permission forgotten', 'ok'); }
        catch { closeSheet(); toast('Could not clear this payment permission. Review the current list.', 'warn'); }
      } }),
    declineRequest: request => {
      if (relayActing.current || relayError || !relayLive(request) || typeof relayPort.decline !== 'function') return;
      relayActing.current = true; setRelayBusy(true);
      Promise.resolve(relayPort.decline({ id: request.id, expect: request.expect }))
        .then(() => { setRelay(value => ({ ...value, requests: value.requests.filter(row => relayRequestKey(row) !== relayRequestKey(request)) })); toast(request.display.import ? '✓ Import refused. Nothing was saved.' : '✓ Change declined. Nothing was changed.', 'ok'); })
        .catch(() => toast('Could not decline this change. Review the current list.', 'warn'))
        .finally(() => { relayActing.current = false; setRelayBusy(false); });
    },
    undoChange: () => openSheet({ kind: 'settingmenu', title: 'Undo a change to a saved entry',
      items: (relay.entryChanges ?? []).filter(item => item.undoableHere).map(item => ({ id: item.id, label: `${item.changedAt} · ${item.lines[0] ?? ''}`.slice(0, 160) })),
      pick: item => {
        closeSheet();
        if (relayActing.current || typeof relayPort.undoEntryChange !== 'function') return;
        relayActing.current = true; setRelayBusy(true);
        Promise.resolve(relayPort.undoEntryChange({ id: item.id }))
          .then(() => toast('✓ Change undone', 'ok'))
          .catch(() => toast('The entry changed since, so nothing was undone or overwritten.', 'warn'))
          .finally(() => { relayActing.current = false; setRelayBusy(false); });
      } }),
    openRequest: request => { if (canReview(relay, request) && relayLive(request) && !relayError && !relayActing.current) openSheet({ kind: 'relaypin', request }); } }), sharedOverlay(sheet?.kind));

  // --- Engine section --------------------------------------------------------
  // It reaches the whole body width and reuses the details pane, so wheel,
  // scrollbar and hit-testing behave exactly as they do in the Broker. The
  // lines themselves were built above, where the cursor scroller can see
  // which pane line each selectable row landed on.
  if (sectionBody !== null) {
    const body = h(DetailPane, {
      key: 'section', c, width: layout.cols, height: layout.bodyH, focus: true,
      title: sectionBody.title, right: sectionBody.right,
      lines: sectionBody.lines, top: sectionTop, footer: [T(c('mute'), fit(` ${sectionBody.detail}`, layout.cols - 2))],
      onScrollTo: setSectionTop,
      onFocus: () => {},
      empty: EmptyState({ c, glyph: '*', title: sectionBody.title, line: 'Nothing to show yet.' }),
    });
    return frame(body, sharedOverlay(sheet?.kind));
  }

  if (screen === 'create') {
    const panelW = Math.min(72, layout.cols - 4);
    const field = (id, label, value) => h(Hit, { key: id, marginTop: 1, onClick: () => setCreateField(id) },
      B({ flexDirection: 'row' },
        B({ width: 26, flexShrink: 0 }, T({ ...(createField === id ? c('focus') : c('mute')) }, `${createField === id ? '› ' : '  '}${label}`)),
        T({ wrap: 'truncate-end', ...(id === 'name' ? c('focus') : c('secret')) },
          (id === 'name' ? value : value ? pulse : '—') + (createField === id ? '▏' : ''))));
    const body = B({ flexGrow: 1, flexDirection: 'column', alignItems: 'center', justifyContent: 'center' },
      // The owner (1 Dec 2026): the wordmark alone, centred; no tagline under it.
      layout.rows >= 26 ? B({ flexDirection: 'column', alignItems: 'center', marginBottom: 1 },
        ...protocolisLogo(panelW).map((line, index) => T({ key: index, bold: true, ...c('focus') }, line))) : null,
      h(Panel, { c, title: 'Create your vault', focus: true, width: panelW, paddingX: 2 },
        T(c('mute'), 'Choose a master password to protect your vault.'),
        field('name', 'Vault name', vaultName), field('pass', 'Master password', passphrase),
        T(c('mute'), '  Use at least 8 characters.'), field('confirm', 'Confirm master password', confirmPassword),
        unlockError ? B({ marginTop: 1 }, T({ ...c('danger'), wrap: 'wrap' }, unlockError)) : null,
        B({ marginTop: 1, marginBottom: 1, flexDirection: 'row' },
          h(Chip, { c, k: '⏎', label: unlockBusy ? 'Creating…' : 'Create', button: true, run: () => { void doCreate(); } }),
          h(Chip, { c, label: 'Quit', tone: 'mute', run: quit }))));
    return frame(body, null);
  }

  // --- unlock -------------------------------------------------------------
  if (screen === 'unlock') {
    const panelW = Math.min(72, layout.cols - 4);
    const active = field => unlockField === field;
    // Every row: 2-col gutter (cursor) · 11-col label · value. Fixed
    // boxes never shrink, so long paths truncate instead of shoving labels.
    const row = (key, gutter, label, labelOn, ...value) => B({ key, flexDirection: 'row' },
      B({ width: 2, flexShrink: 0 }, T({ ...c('focus') }, gutter)),
      B({ width: 12, flexShrink: 0 }, T({ ...(labelOn ? c('focus') : c('mute')), bold: labelOn }, label)),
      B({ flexShrink: 1, flexGrow: 1 }, ...value));
    const body = B({ flexGrow: 1, flexDirection: 'column', alignItems: 'center', justifyContent: 'center' },
      layout.rows >= 26 ? B({ flexDirection: 'column', alignItems: 'center', marginBottom: 1 },
        ...protocolisLogo(panelW).map((line, index) => T({ key: index, bold: true, ...c('focus') }, line)),
        T({ ...c('mute') }, fit(`APC broker · Application Protocol Compiler ${PACKAGE_VERSION}`, panelW))) : null,
      h(Panel, { c, title: 'Unlock', right: external ? 'external' : 'engine-local', focus: true, width: panelW, paddingX: 2 },
        lockNote ? B({ height: 1 }, T({ ...c('warn'), wrap: 'truncate-end' }, `  ${lockNote}`)) : B({ height: 1 }),
        row('vault', '', 'Vault', false, T({ wrap: 'truncate-end', bold: true }, path.basename(vaultPath ?? ''))),
        row('dir', '', '', false, T({ wrap: 'truncate-middle', ...c('mute') }, path.dirname(vaultPath ?? ''))),
        h(Hit, { marginTop: 1, onClick: () => setUnlockField('key') },
          row('key', active('key') ? '› ' : '  ', 'Keyfile', active('key'),
            active('key')
              ? T({ ...c('focus'), wrap: 'truncate-start' }, `${keyFile}▏`)
              : T({ wrap: 'truncate-end' },
                T({ ...(keyFile.trim() ? c('ok') : c('mute')) }, keyFile.trim() ? path.basename(keyFile.trim()) : '— none —'),
                T({ ...c('mute') }, '   Tab')))),
        h(Hit, { marginTop: 1, onClick: () => setUnlockField('pass') },
          row('pass', active('pass') ? '› ' : '  ', 'Passphrase', active('pass'),
            T(null,
              T({ ...c('secret') }, passphrase.length > 0 ? pulse : '⠶'),
              active('pass') ? T({ ...c('focus') }, '▏') : '',
              T({ ...c('mute') }, unlockBusy ? `   deriving key ${PULSE[Math.floor(now / 100) % PULSE.length]}` : '   ctrl+u clears')))),
        unlockError ? B({ marginTop: 1 }, T({ ...c('danger'), wrap: 'truncate-end' }, `✕ ${unlockError}`)) : null,
        B({ marginTop: 1, marginBottom: 1, flexDirection: 'row' },
          h(Chip, { c, k: '⏎', label: unlockBusy ? 'deriving key…' : 'Unlock', button: true, run: () => { void doUnlock(); } }),
          process.platform === 'darwin' ? h(Chip, { c, k: '^K', label: 'Keychain', run: () => { void doUnlock({ fromKeychain: true }); } }) : null,
          h(Chip, { c, label: 'Quit', tone: 'mute', run: () => exit() }))));
    return frame(body, null);
  }

  // --- panes --------------------------------------------------------------
  const widths = paneWidths(layout, focus);
  const bodyH = layout.bodyH;
  const listFocused = focus === 'list';
  const back = (label, run) => h(Hit, { flexShrink: 0, onClick: run }, T({ ...c('focus') }, ` ‹ ${label} `));

  // Folders.
  const treePane = widths.tree ? h(TreePane, {
    key: 'tree', c, width: widths.tree, height: bodyH, focus: focus === 'tree', rows: tree, cursorKey: onProfiles ? 'profiles' : scopeKey,
    top: treeTop, onScrollTo: setTreeTop,
    onPick: key => pickTree(key, { scroll: false }),
    onToggle: row => toggleFolder(row),
    onOpen: () => setFocus('list'),
    onFocus: () => setFocus('tree'),
    category: inProfilesArea ? null : tabCategory, onCategory: chooseCategory,
  }) : null;

  // Entries.
  let listTitle = scopeName(scopeKey);
  if (searching) listTitle = `Search · ${searchOpts.allFolders ? 'all folders' : scopeName(scopeKey)}`;
  // With the folder column hidden the tab strip is off screen, so the list
  // says which tab it is showing.
  if (onProfiles) listTitle = 'Profiles';
  if (!widths.tree && !onProfiles) listTitle = `${inProfilesArea ? 'Profiles' : CATEGORY_LABEL[category]} · ${listTitle}`;
  const showing = SHOWS.find(item => item.id === showId && item.id !== 'all');
  if (showing) listTitle = `${listTitle} · ${showing.short}`;
  const baseCount = searching ? (searchOpts.allFolders ? allEntries.length : scoped.length) : scoped.length;
  const listRight = searching ? `${items.length} of ${baseCount}`
    : category === 'oauth' && (widths.list ?? 0) >= 32 && linkedOrder.size > 0 ? `${items.length} · Shift ↑/↓ move` : `${items.length}`;
  const sortLabel = searching && parseQuery(query).terms.length > 0 ? 'best match' : (SORTS.find(s => s.id === sortId)?.short ?? 'A→Z');
  let empty;
  if (showing && listing && allEntries.length === 0) {
    empty = EmptyState({ c, glyph: showId === 'pending' ? '⧖' : showId === 'passkey' ? '⚿' : '◷', title: `No ${showing.label.toLowerCase()}`,
      line: 'Sort & show (S) chooses what this list shows.',
      actions: [h(Chip, { key: 'all', c, k: 'S', label: 'show every entry', run: () => setShowId('all') })] });
  } else if ((!listing || allEntries.length === 0) && category === 'keys') {
    empty = EmptyState({ c, glyph: '⌗', title: 'No keys yet', line: 'API keys, private keys, access tokens and client secrets live here.',
      actions: [h(Chip, { key: 'n', c, k: 'n', label: 'new key', run: newEntry })] });
  } else if ((!listing || allEntries.length === 0) && category === 'oauth') {
    empty = EmptyState({ c, glyph: '◎', title: 'No accounts yet', line: 'Add a Google, Microsoft, GitHub or Apple account.', actions: [
      h(Chip, { key: 'n', c, k: 'n', label: 'add account', run: newEntry }),
      h(Chip, { key: 'd', c, k: 'd', label: 'site defaults', run: openSiteDefaults })] });
  } else if ((!listing || allEntries.length === 0) && category === 'personal') {
    empty = EmptyState({ c, glyph: '▭', title: 'Nothing in your wallet yet', line: 'Cards, bank accounts and crypto wallets live here.', actions: [h(Chip, { key: 'n', c, k: 'n', label: 'new record', run: newEntry })] });
  } else if ((!listing || allEntries.length === 0) && category === 'profiles') {
    empty = EmptyState({ c, glyph: '○', title: 'No profiles yet', line: 'One item per email, phone number or address, named as you know it.', actions: [h(Chip, { key: 'n', c, k: 'n', label: 'new item', run: newEntry })] });
  } else if (!listing || allEntries.length === 0) {
    empty = EmptyState({ c, glyph: '◇', title: 'Nothing here yet', line: 'Signups need an address — an identity is a good first entry.', actions: [h(Chip, { key: 'n', c, k: 'n', label: 'new entry', run: newEntry })] });
  } else if (searching) {
    empty = EmptyState({
      c, glyph: '⌕', title: `No entries match “${query.trim().slice(0, 24)}”`,
      line: elsewhere > 0 ? `${elsewhere} in other folders` : 'Titles, sites, masked users, tags, folders, field names.',
      actions: [
        elsewhere > 0 ? h(Chip, { key: 'a', c, k: '^A', label: 'search all folders', run: () => setSearchOpts(o => ({ ...o, allFolders: true })) }) : null,
        h(Chip, { key: 'esc', c, k: 'Esc', label: 'clear', run: clearSearch }),
      ].filter(Boolean),
    });
  } else {
    empty = EmptyState({ c, glyph: '▭', title: `${scopeName(scopeKey)} is empty`, line: 'Add an entry here, or move one in.', actions: [h(Chip, { key: 'n', c, k: 'n', label: 'new entry', run: newEntry })] });
  }
  const scopeFolder = folderOfScope(scopeKey);
  const showFolder = searching || !scopeKey.startsWith('f:') || tree.some(row => row.kind === 'folder' && row.path.startsWith(`${scopeFolder}/`));
  const listPane = widths.list ? h(ListPane, {
    key: 'list', c, width: widths.list, height: bodyH, focus: listFocused, searchFocus: focus === 'search',
    title: listTitle, right: listRight,
    rightNode: layout.mode === 'one' ? back('Folders', () => setFocus('tree')) : null,
    query, sortLabel, items, top: listTop, visibleItems, selectedIndex: selIndex,
    showFolder, relativeTo: searching ? '' : scopeFolder,
    onScrollTo: scrollListTo,
    onSelect: index => selectIndex(index, { scroll: false }),
    onOpen: index => openDetail(index),
    onSearchClick: () => setFocus('search'),
    onOptions: () => openSheet({ kind: 'searchopts' }),
    onSortMenu: () => openSheet({ kind: 'sort' }),
    onNew: newEntry,
    onFocus: () => setFocus('list'),
    empty,
    hint: otherHits ? { line: otherHits.line, onShow: showOtherHits } : null,
  }) : null;

  // Details.
  let detailPane = null;
  if (widths.detail) {
    const width = widths.detail;
    const rowW = width - 2;
    const detailFocused = focus === 'detail';
    const lines = [];
    const firstLine = [];
    let detailTitle = 'Details';
    let detailRight = '';
    let footer = [];
    // The action row fits the pane: full labels, then short ones, then the
    // least-used actions drop.
    const fitActions = (list, room) => {
      const widthOf = row => row.reduce((sum, action) => sum + chipWidth(action), 0);
      let kept = list.filter(Boolean);
      if (widthOf(kept) > room) kept = kept.map(action => ({ ...action, label: action.short ?? action.label }));
      while (kept.length > 1 && widthOf(kept) > room) {
        const least = kept.reduce((low, action) => (action.keep < low.keep ? action : low));
        kept = kept.filter(action => action !== least);
      }
      return kept.map(action => h(Chip, { key: action.id, c, k: action.k, label: action.label, tone: action.tone, disabled: action.disabled, run: action.run }));
    };
    const oauthPane = category === 'oauth' && (oauthView !== 'fields' || !selected);
    // Normal account details no longer duplicate the list's order controls.
    // Keep the explicit `o` recovery view for old stored rows a vault cannot show.
    const stripWidth = views => 1 + views.reduce((sum, view) => sum + textWidth(view.label) + 2, 0);
    const fitted = OAUTH_VIEWS.filter(view => view.id !== 'order' || oauthView === 'order');
    const stripViews = stripWidth(fitted) <= rowW ? fitted : fitted.map(view => (view.id === 'defaults' ? { ...view, label: 'Sites' } : view));
    const stripGaps = stripWidth(stripViews) + stripViews.length - 1 <= rowW;
    const viewStrip = () => lines.push({
      key: 'views',
      node: B({ key: 'views', height: 1, width: rowW, flexDirection: 'row' },
        B({ width: 1, flexShrink: 0 }),
        ...stripViews.flatMap((view, index) => {
          const on = view.id === oauthView;
          const off = !['defaults', 'order'].includes(view.id) && !selected;
          const cell = h(Hit, {
            key: view.id, flexShrink: 0,
            onClick: () => { if (!off) { setFocus('detail'); chooseOAuthView(view.id); } },
          }, T(on ? { inverse: true, bold: true, ...c('focus') } : { ...c(off ? 'mute' : 'mute') }, ` ${view.label} `));
          return index === 0 || !stripGaps ? [cell] : [B({ key: `${view.id}-gap`, width: 1, flexShrink: 0 }), cell];
        })),
    });
    if (oauthPane) {
      const add = (key, node, onClick) => lines.push({ key, node: onClick ? h(Hit, { key, height: 1, width: rowW, onClick }, node) : B({ key, height: 1, width: rowW }, node) });
      const gap = key => add(key, T(null, ' '));
      const note = (key, text, tone = 'mute', indent = 4) => {
        wrapWords(text, Math.max(8, rowW - indent - 1)).forEach((part, index) => {
          add(`${key}:${index}`, T({ ...c(tone) }, fit(`${' '.repeat(indent)}${part}`, rowW)));
        });
      };
      const rowLines = [];
      if (oauthView === 'defaults') {
        detailTitle = 'Site defaults';
        detailRight = `${defaultRows.length} saved`;
        viewStrip();
        gap('d0');
        // The heading gives up its indent before it gives up a line.
        const heading = 'Which account each site signs in with';
        const headingIndent = textWidth(heading) + 2 <= rowW ? '  ' : ' ';
        wrapWords(heading, Math.max(8, rowW - headingIndent.length)).forEach((part, index) => {
          add(`dh:${index}`, T({ bold: true }, fit(`${headingIndent}${part}`, rowW)));
        });
        if (settingsError !== null) {
          note('derr', `Settings unreadable: ${settingsError}`, 'danger');
          note('derr2', 'The file was left exactly as found.');
        } else if (defaultRows.length === 0) {
          note('d1', 'No site remembers an account yet. A site remembers the account it last signed in with.');
        } else {
          // The site is the row's name: it keeps its full width until the
          // account column would drop below a readable dozen cells.
          const providerW = rowW >= 64 ? 11 : 0;
          const hostW = clamp(Math.max(...defaultRows.map(row => textWidth(hostOf(row.origin)))), 10,
            Math.max(10, rowW - 7 - providerW - 12));
          const accountW = Math.max(6, rowW - 7 - hostW - providerW);
          defaultRows.forEach((row, index) => {
            const here = index === defaultsAt;
            const account = accountById.get(row.accountId);
            const mine = selected && row.accountId === selected.id;
            const pick = () => { setFocus('detail'); setDefaultsCursor(index); changeDefault(index); };
            rowLines[index] = lines.length;
            add(`s:${row.origin}:${row.provider}`, T({ inverse: here && detailFocused && c.mono },
              T({ ...c(here ? 'focus' : 'mute') }, here ? '  ▌ ' : '    '),
              T({ bold: here }, fit(hostOf(row.origin), hostW)),
              providerW ? T({ ...c('mute') }, `  ${fit(row.provider, providerW - 2)}`) : '',
              T({ ...c(mine ? 'focus' : 'mute') }, mine ? ' ● ' : '   '),
              T({ ...c(account ? null : 'warn') }, fit(account ? account.label : `${row.provider} · missing`, accountW))),
            pick);
            // A default whose account left the vault says so in full, on
            // a line of its own, so no width can cut the reason short.
            if (!account) {
              add(`s:${row.origin}:${row.provider}:why`, T({ ...c('warn') }, fit(`      account is no longer in this vault`, rowW)), pick);
            }
          });
          gap('d2');
          note('d3', `⏎ changes the account for the selected site · x clears it${selected ? ' · ● is this account' : ''}.`);
        }
        footer = fitActions([
          { id: 'change', k: '⏎', label: 'change', keep: 3, disabled: defaultRows.length === 0, run: () => { setFocus('detail'); changeDefault(defaultsAt); } },
          { id: 'clear', k: 'x', label: 'clear', keep: 2, disabled: defaultRows.length === 0, run: () => { setFocus('detail'); clearDefault(defaultsAt); } },
          selected ? { id: 'account', k: 'a', label: 'account', keep: 1, run: () => chooseOAuthView('account') } : null,
        ], rowW);
      } else if (oauthView === 'order') {
        // ACCOUNTORDER: per provider, the accounts in the person's order. The top row says what it is (6.1 point 6), so
        // a move into the top place is made with that line in view.
        detailTitle = 'Sign-in order';
        detailRight = orderView?.available === false ? '' : 'top = default';
        viewStrip();
        gap('o0');
        const heading = 'Which account sign-in offers suggest first';
        const headingIndent = textWidth(heading) + 2 <= rowW ? '  ' : ' ';
        wrapWords(heading, Math.max(8, rowW - headingIndent.length)).forEach((part, index) => {
          add(`oh:${index}`, T({ bold: true }, fit(`${headingIndent}${part}`, rowW)));
        });
        if (locked) note('o1', 'Unlock the vault to arrange the sign-in order.');
        else if (orderView?.available === false) {
          note('o1', `Settings unreadable: ${orderView.error ?? ''}`, 'danger');
        } else if (!orderView?.providers?.length) {
          note('o1', 'No sign-in accounts yet. Add a Google, Microsoft or GitHub account with n.');
        } else {
          if (orderView?.file === 'damaged' || orderView?.file === 'unreadable') note('odmg', 'The saved order could not be read, so there is none: your next move starts a new one.', 'warn');
          gap('ph-gap');
          add('ph-title', T({ bold: true }, fit('  Sign-in providers', rowW)));
          let flat = 0;
          for (const group of orderView.providers) {
            const headingAt = flat;
            flat += 1;
            const headingHere = headingAt === orderAt;
            rowLines[headingAt] = lines.length;
            const useWords = group.mode === 'use' ? 'Use without asking' : 'Ask first';
            const listed = group.rows.filter(row => row.shown && !row.gone);
            const chosen = listed.find(row => row.default) ?? null;
            const pickHeading = () => { setFocus('detail'); setOrderCursor(headingAt); };
            add(`ogh:${group.provider}`, T({ inverse: headingHere && detailFocused && c.mono },
              T({ ...c(headingHere ? 'focus' : 'mute') }, headingHere ? '  \u258c ' : '    '),
              T({ bold: true }, fit(group.name, Math.max(1, rowW - 6)))),
            pickHeading);
            add(`ouse:${group.provider}`, T({ ...c(headingHere ? 'focus' : 'mute') }, fit(`      ${useWords}`, rowW)), pickHeading);
            if (listed.length) add(`odef:${group.provider}`, T({ ...c(headingHere ? 'focus' : 'mute') }, fit(`      Default account: ${chosen ? chosen.label : 'None'}`, rowW)), pickHeading);
            if (!group.rows.length) continue;
            if (!group.rows[0]?.default) note(`onone:${group.provider}`, group.top, 'mute', 6);
            const numberW = String(group.rows.length).length;
            group.rows.forEach((row, index) => {
              const at = flat;
              flat += 1;
              const here = at === orderAt;
              const target = orderRowsFlat[at];
              rowLines[at] = lines.length;
              const press = () => { setFocus('detail'); setOrderCursor(at); orderDrag.current = target; };
              const release = () => { if (orderDrag.current) dropOrder(target); };
              const labelW = Math.max(6, rowW - 6 - numberW);
              lines.push({ key: `o:${group.provider}:${row.identityId}`, node: h(Hit, { key: `o:${group.provider}:${row.identityId}`, height: 1, width: rowW, onClick: press, onRelease: release },
                T({ inverse: here && detailFocused && c.mono },
                  T({ ...c(here ? 'focus' : 'mute') }, here ? '  ▌ ' : '    '),
                  T({ ...c('mute') }, `${String(index + 1).padStart(numberW)} `),
                  T({ bold: here || (row.default === true && !row.gone), ...c(row.gone ? 'warn' : row.shown ? null : 'mute') }, fit(row.label, labelW)))) });
              if (row.default) add(`otop:${group.provider}`, T({ ...c(row.gone ? 'warn' : 'focus') }, fit(`${' '.repeat(5 + numberW)}${row.words}`, rowW)), press);
              if (row.gone) add(`ogone:${group.provider}:${row.identityId}`, T({ ...c('warn') }, fit(`${' '.repeat(5 + numberW)}F forgets it`, rowW)), press);
            });
          }
          gap('o2');
          note('o3', 'On a provider: K/J moves it, T to the top, E to the end, U Ask first or Use without asking. On an account: K/J moves it, T makes it the default account, E to the end.');
          note('o5', 'With the mouse, press an account and release it on another of the same provider.');
        }
        const onProvider = orderRowsFlat[orderAt]?.kind === 'provider';
        footer = fitActions(onProvider ? [
          { id: 'up', k: 'K', label: 'up', keep: 4, disabled: providerRows.length === 0, run: () => { setFocus('detail'); moveProviderBy(-1); } },
          { id: 'down', k: 'J', label: 'down', keep: 4, disabled: providerRows.length === 0, run: () => { setFocus('detail'); moveProviderBy(1); } },
          { id: 'top', k: 'T', label: 'to top', short: 'top', keep: 3, disabled: providerRows.length === 0, run: () => { setFocus('detail'); void moveProvider(orderRowsFlat[orderAt], { to: 'top' }); } },
          { id: 'end', k: 'E', label: 'to end', short: 'end', keep: 2, disabled: providerRows.length === 0, run: () => { setFocus('detail'); void moveProvider(orderRowsFlat[orderAt], { to: 'end' }); } },
          { id: 'use', k: 'U', label: orderRowsFlat[orderAt]?.group?.mode === 'use' ? 'Ask first' : 'Use without asking', short: 'use', keep: 5, disabled: providerRows.length === 0, run: () => { setFocus('detail'); setProviderMode(orderRowsFlat[orderAt]); } },
        ] : [
          { id: 'up', k: 'K', label: 'up', keep: 4, disabled: orderRowsFlat.length === 0, run: () => { setFocus('detail'); moveOrderBy(-1); } },
          { id: 'down', k: 'J', label: 'down', keep: 4, disabled: orderRowsFlat.length === 0, run: () => { setFocus('detail'); moveOrderBy(1); } },
          { id: 'top', k: 'T', label: 'to top (default)', short: 'top', keep: 3, disabled: orderRowsFlat.length === 0, run: () => { setFocus('detail'); void moveOrder(orderRowsFlat[orderAt], { to: 'top' }); } },
          { id: 'end', k: 'E', label: 'to end', short: 'end', keep: 2, disabled: orderRowsFlat.length === 0, run: () => { setFocus('detail'); void moveOrder(orderRowsFlat[orderAt], { to: 'end' }); } },
          orderRowsFlat[orderAt]?.gone ? { id: 'forget', k: 'F', label: 'forget it', short: 'forget', keep: 5, tone: 'warn', run: () => { setFocus('detail'); void forgetOrderRow(orderRowsFlat[orderAt]); } } : null,
        ], rowW);
      } else if (selected) {
        const provider = BROKER_OAUTH_PROVIDERS.find(row => row.id === oauthAccount?.provider) ?? null;
        const providerName = provider?.label ?? 'the provider';
        const registry = accountById.get(selected.id);
        // Our own running request outranks an older result, except a step
        // that is still waiting for the person.
        let badgeKey = 'saved';
        const stillWaiting = live && ['waiting', 'attention'].includes(live.phase);
        if (livePending && !stillWaiting) {
          badgeKey = { observe: 'checking', finish: 'checking', cancel: 'closing' }[livePending.kind] ?? 'connecting';
        }
        else if (live) {
          badgeKey = live.phase === 'connecting' && livePending?.kind === 'observe' ? 'checking'
            : live.phase === 'window_open' && !windowOpen ? 'attention'
              : Object.hasOwn(OAUTH_BADGE, live.phase) ? live.phase : 'attention';
        }
        const badge = OAUTH_BADGE[badgeKey];
        const fallback = {
          saved: 'Saved in this vault. Sign-in has not been checked here yet.',
          saving: 'Saving the account…',
          connecting: 'Opening a separate APC sign-in window with this account’s own browser profile.',
          checking: livePending?.kind === 'finish'
            ? 'Closing the sign-in window and checking the sign-in without a window.'
            : 'Reading the account’s current page. Nothing is clicked or sent.',
          closing: 'Closing the sign-in window. Nothing is checked or sent.',
          window_open: 'The sign-in window is open.',
          waiting: 'The provider is waiting for you.',
          attention: 'The account needs your attention. Check its status before continuing.',
          blocked: 'The provider rejected sign-in. No verification was completed.',
          verified: 'Sign-in verified.',
          error: 'The account operation could not complete. Check its status before retrying.',
        }[badgeKey];
        const fresh = live && (!livePending || stillWaiting);
        const message = fresh && live.message ? cleanText(live.message) : fallback;
        detailTitle = 'OAuth account';
        detailRight = badge.text;
        viewStrip();
        gap('a0');
        add('title', T({ wrap: 'truncate-end' },
          T(null, '  '), T({ ...c('focus') }, glyphOf(selected)), T(null, ' '),
          T({ bold: true }, fit(selected.title || '(untitled)', Math.max(1, rowW - 5)))));
        add('where', T({ ...c('mute') }, fit(`    ${provider ? provider.label : 'Unknown provider'} · ${folderTrail(selected.folder)}`, rowW)));
        gap('a1');
        add('badge', T(null, T(null, '  '), T({ bold: true, ...c(badge.tone) }, `${badge.glyph} ${badge.text}`)));
        if (message) note('msg', message, badgeKey === 'error' || badgeKey === 'blocked' ? 'danger' : 'mute');
        if (liveError && liveError.message !== message) note('err', `✕ ${liveError.message}`, 'danger');
        if (!oauthAccount?.provider) note('noprov', 'This profile’s website is not Google, Microsoft, GitHub or Apple, so it cannot connect. Fix its website under Fields.', 'warn');
        if (badgeKey === 'window_open') {
          gap('w0');
          note('w1', `Finish signing in to ${providerName} in the separate APC sign-in window.`);
          note('w2', 'When you are done, press ⏎ Done — the window closes and the sign-in is checked here.');
          note('w3', 'Or press x to close it without checking; the account stays saved.');
        }
        if (step) {
          const stepHost = step.origin ? hostOf(step.origin) : '';
          const left = countdownOf(step.expiresAt, now);
          gap('s0');
          add('stepTitle', T({ wrap: 'truncate-end' },
            T(null, '  '), T({ bold: true, ...c('warn') }, STEP_TITLE[step.kind] ?? 'Provider step')));
          // Where and until when; the expiry takes a line of its own
          // rather than being cut off in a narrow pane.
          const where = stepHost ? `at ${stepHost}` : '';
          const leftTone = c(stepExpired ? 'danger' : 'mute');
          if (where && left && textWidth(`    ${where} · ${left}`) <= rowW) {
            add('stepWhere', T(null, T({ ...c('mute') }, `    ${where} · `), T(leftTone, left)));
          } else {
            if (where) add('stepWhere', T({ ...c('mute') }, fit(`    ${where}`, rowW)));
            if (left) add('stepLeft', T(leftTone, fit(`    ${left}`, rowW)));
          }
          if (stepExpired || step.status === 'expired') {
            note('expired', 'This step has expired. Press s to check the current status.', 'warn');
          } else if (step.kind === 'number_match') {
            if (step.number) {
              const n = String(step.number);
              const inside = ` ${n.split('').join(' ')} `;
              const boxW = inside.length + 4;
              const pad = ' '.repeat(6);
              gap('n0');
              note('n1', 'Choose this number on your phone:', null);
              add('nTop', T({ bold: true, ...c('warn') }, fit(`${pad}╔${'═'.repeat(boxW)}╗`, rowW)));
              add('nMid', T({ bold: true, ...c('warn') }, fit(`${pad}║  ${inside}  ║`, rowW)));
              add('nBot', T({ bold: true, ...c('warn') }, fit(`${pad}╚${'═'.repeat(boxW)}╝`, rowW)));
              note('n2', `Open the ${providerName} sign-in prompt on your phone and tap ${n}. Nothing is sent from here.`);
            } else {
              note('n3', 'The number could not be read from the page. Do not guess one — press s to look again.', 'warn');
            }
            note('poll', pollStopped === pollStepId && pollStepId
              ? 'Automatic checks stopped. Press s to check again.'
              : `Checking again every ${Math.max(1, Math.round(OAUTH_POLL_MS / 1000))}s · s checks now.`);
          } else if (step.kind === 'enter_code') {
            if (codeStep) {
              const dots = codeValue.length > 0 ? '•'.repeat(codeValue.length) : '';
              const typing = detailFocused;
              add('code', T(null,
                T(null, '    '),
                T({ ...c('mute') }, 'Code  '),
                T({ ...c('secret') }, dots || (typing ? '' : '······')),
                typing ? T({ ...c('focus') }, '▏') : '',
                T({ ...c('mute') }, typing ? '   ⏎ submit' : '   click or Tab here to type')),
              () => setFocus('detail'));
              note('codeNote', 'Digits only. The code is sent once and cleared; it is never copied or saved.');
            }
          } else if (step.kind === 'approve_on_device') {
            note('approve', `Approve the sign-in in the ${providerName} prompt on your phone or other signed-in device.`);
            note('poll', pollStopped === pollStepId && pollStepId
              ? 'Automatic checks stopped. Press s to check again.'
              : `Checking again every ${Math.max(1, Math.round(OAUTH_POLL_MS / 1000))}s · s checks now.`);
          } else {
            note('consent', 'Review it with the provider yourself. Nothing is approved or granted automatically. Press s to check again when done.');
          }
        }
        if (badgeKey === 'blocked') {
          note('blocked', 'No new attempt starts on its own.');
          note('blocked2', 'Check status looks at the rejection again without retrying.');
        }
        gap('m0');
        const labelW = 15;
        // A long value continues under itself instead of being cut.
        const meta = (key, label, value, tone) => {
          wrapWords(value, Math.max(4, rowW - labelW - 3)).forEach((part, index) => add(`${key}:${index}`, T({ wrap: 'truncate-end' },
            T(null, '  '), T({ ...c('mute') }, fit(index === 0 ? label : '', labelW)), T(tone ? c(tone) : null, part))));
        };
        const verifiedAt = live ? (live.verifiedAt ?? null) : (registry?.lastVerifiedAt ?? null);
        const lastOrigin = live ? (live.origin ?? null) : (registry?.lastOrigin ?? null);
        meta('provider', 'Provider', provider ? provider.label : '—');
        meta('label', 'Account', selected.title || '(untitled)');
        meta('origin', 'Origin', lastOrigin ? hostOf(lastOrigin) : hostOf(selected.origin) || '—');
        meta('verified', 'Last verified', verifiedAt ? dateLine(verifiedAt) : 'not verified', verifiedAt ? null : 'mute');
        // What the identity registry last recorded, read passively. It is
        // history, not a result of this session, so it never wears a badge.
        if (!live && registry) {
          const known = registry.statusLabel === 'Sign-in verified' ? 'signed in when last checked' : registry.statusLabel;
          meta('known', 'Last known', known, registry.state === 'blocked' ? 'danger' : registry.state === 'challenge' ? 'warn' : 'mute');
        }
        let linked = null;
        try {
          if (selected.fields.some(field => field.label === 'credential entry')) {
            const id = releaseBrokerValue(vault, selected.id, 'credential entry');
            linked = listing?.entries.find(entry => entry.id === id) ?? null;
          }
        } catch { linked = null; }
        if (linked) meta('login', 'Login', `${linked.title} · in Passwords`);
        if (badgeKey !== 'verified') {
          gap('m1');
          note('proof', 'A saved profile is not proof of sign-in: only a check that reaches the account shows Verified.');
        }
        const working = Boolean(livePending) || ['connecting', 'checking', 'closing'].includes(badgeKey);
        const windowShown = badgeKey === 'window_open';
        footer = fitActions([
          codeStep ? { id: 'submit', k: '⏎', label: 'submit code', short: 'submit', keep: 9, tone: 'focus', run: () => { setFocus('detail'); submitCode(); } } : null,
          windowShown ? { id: 'done', k: '⏎', label: 'Done, check sign-in', short: 'Done', keep: 9, tone: 'focus', run: () => { setFocus('detail'); finishWindow(); } } : null,
          windowShown ? { id: 'x', k: 'x', label: 'Close window', short: 'Close window', keep: 8, run: () => { setFocus('detail'); cancelWindow(); } } : null,
          windowShown ? null : { id: 'c', k: 'c', label: 'Open sign-in window', short: 'sign-in window', keep: 8, disabled: working || !oauthAccount?.provider, run: () => { setFocus('detail'); connectAccount(); } },
          windowShown ? null : { id: 's', k: 's', label: 'check status', short: 'check', keep: 7, disabled: working || !oauthAccount?.provider, run: () => { setFocus('detail'); checkAccount(); } },
          { id: 'd', k: 'd', label: 'site defaults', short: 'sites', keep: 2, run: () => { setFocus('detail'); chooseOAuthView('defaults'); } },
          { id: 'f', k: 'f', label: 'fields', short: 'flds', keep: 1, run: () => { setFocus('detail'); chooseOAuthView('fields'); } },
        ], rowW);
      }
      oauthLineOf.current = index => rowLines[index] ?? 0;
    } else if (selected) {
      detailTitle = selected.type ? TYPE_NAME[selected.type] : 'entry';
      detailTitle = detailTitle[0].toUpperCase() + detailTitle.slice(1);
      detailRight = isAgentEntry(selected) ? '⇄ agent-managed' : '';
      const labelW = clamp(Math.max(8, ...fieldRows.filter(r => r.kind !== 'add').map(r => [...r.label].length)), 8, Math.max(8, Math.floor(rowW * (selected.type === PROFILE_TYPE ? 0.46 : 0.34))));
      const chipsW = rowW >= 44 ? 12 : 0;
      const valueW = Math.max(6, rowW - 2 - labelW - 2 - chipsW - 1);
      const add = (key, node, onClick) => lines.push({ key, node: onClick ? h(Hit, { key, height: 1, width: rowW, onClick }, node) : B({ key, height: 1, width: rowW }, node) });
      // Header: glyph + title, then where it lives. An OAuth profile's
      // fields sit under the same view strip as its account view.
      if (category === 'oauth') viewStrip(); else add('gap0', T(null, ' '));
      add('title', T({ wrap: 'truncate-end' },
        T(null, '  '),
        T({ ...c(selected.type === 'signup-pending' ? 'warn' : 'focus') }, selected.type === PROFILE_TYPE ? profileInitials(profileDisplayName(selected.title)) : glyphOf(selected)),
        T(null, ' '),
        T({ bold: true }, fit(selected.type === PROFILE_TYPE ? profileDisplayName(selected.title) : selected.title || '(untitled)', Math.max(1, rowW - 5)))));
      add('where', inBin
        ? T({ ...c('warn') }, fit(`    ⊘ In the Recycle Bin · restores to ${folderTrail(selected.folder)}`, rowW))
        : T({ ...c('mute') }, fit(`    ${folderTrail(selected.folder)}`, rowW)));
      add('gap1', T(null, ' '));
      fieldRows.forEach((row, index) => {
        const isSel = index === fieldIndex;
        const band = isSel && detailFocused && !c.mono ? c.bg('sel') : undefined;
        const bar = T({ ...c('focus') }, isSel && detailFocused ? '▌' : ' ');
        const onRow = event => {
          setFocus('detail');
          selectField(index);
          if (event.double) {
            if (row.kind === 'add') addField(row.section);
            else if (row.kind === 'website' || row.kind === 'ref') copyRow(row);
            else editRow(row);
          }
        };
        firstLine[index] = lines.length;
        if (row.heading) {
          if (index > 0) add(`gap:${row.key}`, T(null, ' '));
          firstLine[index] = lines.length;
          add(`h:${row.key}`, T({ bold: true, ...c('focus') }, fit(`  ${row.heading}`, rowW)));
        }
        if (row.kind === 'add') {
          lines.push({
            key: row.key,
            node: h(Hit, { key: row.key, height: 1, width: rowW, backgroundColor: band, onClick: onRow },
              T({ inverse: isSel && detailFocused && c.mono }, bar, ' ', T({ ...c(isSel && detailFocused ? 'focus' : 'mute') }, fit(row.label ?? '+ add field', rowW - 2)))),
          });
          return;
        }
        const until = reveals.get(row.field);
        const shownValue = until && !row.empty ? readField(selected, row.field) : null;
        let valueNode;
        let continuation = [];
        if (row.kind === 'website') {
          valueNode = T({ ...c('focus') }, fit(siteOf(selected.origin), valueW));
        } else if (row.kind === 'allowed-origins') {
          valueNode = T({ ...c('focus') }, fit(selected.allowedOrigins?.length ? selected.allowedOrigins.join(', ') : '(none)', valueW));
        } else if (row.kind === 'site-lock') {
          valueNode = T({ ...c(row.disabled ? 'mute' : 'focus') }, fit(row.disabled ? 'Disabled: add a website' : `[${selected.siteLocked ? 'x' : ' '}] Only on ${selected.siteLockSite || brokerLockSite(selected.origin)} and its subdomains`, valueW));
        } else if (row.kind === 'hide-agent') {
          valueNode = T({ ...c('focus') }, fit(selected.hiddenFromAgent === true
            ? `[x] Your agent cannot read ${hideFromAgentWhat(selected.type)}; it can still fill it into a page`
            : `[ ] Your agent can read ${hideFromAgentWhat(selected.type)}`, valueW));
        } else if (row.kind === 'pending') {
          valueNode = T({ ...c('warn') }, fit('⧖ Saved by the agent from a form. Enter keeps it.', valueW));
        } else if (row.kind === 'doc') {
          valueNode = row.adding
            ? T({ ...c('mute') }, fit('a PDF or image, by file path', valueW + chipsW))
            : row.doc
              ? T(null, fit(`${docKind(row.doc.type)} · ${docSize(row.doc.bytes)}${row.slot ? ` · ${row.doc.name}` : ''}`, valueW + chipsW))
              : T({ ...c('mute') }, fit('—', valueW + chipsW));
        } else if (row.kind === 'ref') {
          valueNode = T({ ...c('agent') }, fit(refOf(selected), valueW));
        } else if (row.kind === 'clear' && !row.empty) {
          // CARDREAD: read in the clear, as stored: its own line breaks kept, long lines wrapped, nothing reformatted.
          const { lines: parts, more } = wordChunks(row.text ?? '', valueW, 4);
          valueNode = T(row.warning ? c('warn') : row.muted ? c('mute') : null, fit(parts[0] ?? '', valueW));
          continuation = parts.slice(1).map(part => fit(part, valueW));
          if (more > 0) continuation.push(fit(`… ${more} more line${more === 1 ? '' : 's'}`, valueW));
        } else if (row.empty) {
          valueNode = T({ ...c('mute') }, fit('—', valueW));
        } else if (shownValue !== null) {
          const left = Math.max(0, Math.ceil((until - now) / 1000));
          const tag = ` ${left}s`;
          const room = Math.max(1, valueW - tag.length);
          const { lines: parts, more } = chunks(shownValue, room, row.kind === 'notes' ? 8 : 4);
          valueNode = T(null, h(SecretText, { c, value: fit(parts[0] ?? '', room) }), T({ ...c('mute') }, tag));
          continuation = parts.slice(1).map(part => fit(part, room));
          if (more > 0) continuation.push(fit(`… ${more} more line${more === 1 ? '' : 's'}`, room));
        } else if (row.kind === 'user') {
          valueNode = T(null, fit(userOf(selected) || MASK, valueW));
        } else {
          valueNode = T({ ...c('secret') }, fit(row.plain ? `${MASK}` : MASK, valueW));
        }
        // CARDREAD: a second saved label of one meaning says, on its own line, that the filler does not use it.
        if (row.note) continuation.push({ text: fit(row.note, valueW), tone: 'mute' });
        const canReveal = !row.empty && !row.locked && ['user', 'secret', 'notes'].includes(row.kind);
        const canCopy = !row.empty && !row.locked && !row.bank && !row.tie && !row.warning && !(row.expiry && row.muted) && !['allowed-origins', 'site-lock', 'hide-agent', 'doc'].includes(row.kind);
        const chips = chipsW > 0 && (canReveal || canCopy)
          ? B({ flexShrink: 0, width: chipsW, flexDirection: 'row', justifyContent: 'flex-end' },
            canReveal ? h(Chip, { c, label: until ? 'hide' : 'show', tone: 'focus', run: () => { setFocus('detail'); selectField(index); toggleReveal(row); } }) : null,
            canCopy ? h(Chip, { c, label: 'copy', tone: 'focus', run: () => { selectField(index); copyRow(row); } }) : null)
          : (chipsW > 0 ? B({ width: chipsW, flexShrink: 0 }) : null);
        lines.push({
          key: row.key,
          node: h(Hit, { key: row.key, height: 1, width: rowW, flexDirection: 'row', backgroundColor: band, onClick: onRow },
            B({ flexShrink: 0 }, T({ inverse: isSel && detailFocused && c.mono },
              bar, ' ',
              T({ ...c(isSel && detailFocused ? 'focus' : 'mute'), bold: isSel && detailFocused }, fit(row.label, labelW)),
              '  ')),
            B({ flexShrink: 0, width: row.kind === 'doc' ? valueW + chipsW : valueW }, valueNode),
            row.kind === 'doc' ? null : chips,
            B({ width: 1, flexShrink: 0 })),
        });
        continuation.forEach((part, offset) => lines.push({
          key: `${row.key}+${offset}`,
          node: h(Hit, { key: `${row.key}+${offset}`, height: 1, width: rowW, backgroundColor: band, onClick: onRow },
            T(null, bar, ' ', ' '.repeat(labelW), '  ', typeof part === 'object' ? T({ ...c(part.tone) }, part.text)
              : row.kind === 'clear' ? T(row.warning ? c('warn') : null, part) : h(SecretText, { c, value: part }))),
        }));
      });
      add('gap2', T(null, ' '));
      if ((selected.tags ?? []).length > 0) {
        add('tags', T({ wrap: 'truncate-end' },
          T(null, '  '), T({ ...c('mute') }, fit('Tags', labelW)), T(null, '  '),
          ...selected.tags.map((tag, index) => T({ key: tag, ...c(tag === AGENT_TAG ? 'agent' : 'focus') }, `${index ? '  ' : ''}#${tag}`))));
      }
      const meta = (key, label, value, tone) => add(key, T({ wrap: 'truncate-end' },
        T(null, '  '), T({ ...c('mute') }, fit(label, labelW)), T(null, '  '), T(tone ? c(tone) : null, value)));
      meta('folder', 'Folder', folderTrail(selected.folder));
      meta('created', 'Created', dateLine(selected.createdAt));
      meta('updated', 'Updated', dateLine(selected.modifiedAt));
      if (inBin) meta('deleted', 'Deleted', dateLine(selected.deletedAt), 'warn');
      if (selected.expiresAt) {
        const time = timeOf(selected.expiresAt);
        const when = time === null ? '—' : DATE_FORMAT.format(time);
        meta('expires', 'Expires', isExpired(selected) ? `${when} · expired` : when, isExpired(selected) ? 'warn' : null);
      }
      if (selected.historyCount > 0) {
        meta('history', 'History', `${selected.historyCount} earlier version${selected.historyCount === 1 ? '' : 's'}`, 'mute');
      }
      meta('file', 'File', path.basename(vaultPath ?? ''), 'mute');
      // The action row fits the pane: full labels, then short ones, then
      // the least-used actions drop (edit and delete always stay).
      const ro = !writable;
      let actions = [
        { id: 'e', k: 'e', label: 'edit', short: 'edit', keep: 5, run: () => { setFocus('detail'); editRow(currentField); } },
        { id: 'a', k: 'a', label: 'field', short: 'fld', keep: 1, run: () => addField(currentField?.section) },
        { id: 'r', k: 'r', label: 'rename', short: 'ren', keep: 2, run: renameEntry },
        { id: 'm', k: 'm', label: 'move', short: 'mv', keep: 3, run: moveEntry },
        { id: 'D', k: 'D', label: 'delete', short: 'del', keep: 4, tone: 'danger', run: deleteEntry },
      ];
      const room = rowW - (ro ? chipWidth({ label: 'read-only' }) : 0);
      const widthOf = list => list.reduce((sum, action) => sum + chipWidth(action), 0);
      if (widthOf(actions) > room) actions = actions.map(action => ({ ...action, label: action.short }));
      while (actions.length > 2 && widthOf(actions) > room) {
        const least = actions.reduce((low, action) => (action.keep < low.keep ? action : low));
        actions = actions.filter(action => action !== least);
      }
      footer = [
        ...(inBin
          ? [h(Chip, { key: 'R', c, k: 'R', label: 'restore', disabled: ro, run: restoreEntry })]
          : actions.map(action => h(Chip, { key: action.id, c, k: action.k, label: action.label, tone: action.tone, disabled: ro, run: action.run }))),
        ro ? h(Chip, { key: 'ro', c, label: 'read-only', tone: 'agent' }) : null,
      ].filter(Boolean);
    }
    detailLineOf.current = index => firstLine[index] ?? 0;
    detailLineCount.current = lines.length;
    detailPane = h(DetailPane, {
      key: 'detail', c, width, height: bodyH, focus: detailFocused, title: detailTitle, right: detailRight,
      rightNode: layout.mode === 'one' ? back('Entries', () => setFocus('list')) : null,
      lines, top: detailTop, footer,
      onScrollTo: top => setDetailView({ id: selectedId, top }),
      onFocus: () => setFocus('detail'),
      empty: category === 'oauth'
        ? EmptyState({ c, glyph: '◎', title: 'No account selected', line: items.length > 0 ? 'Pick one from the list.' : 'Add an account to connect it.', actions: [
          h(Chip, { key: 'n', c, k: 'n', label: 'add account', run: newEntry }),
          h(Chip, { key: 'd', c, k: 'd', label: 'site defaults', run: openSiteDefaults })] })
        : EmptyState({ c, glyph: '◇', title: 'No entry selected', line: items.length > 0 ? 'Pick one from the list.' : 'Nothing to show here yet.' }),
    });
  }

  const body = [treePane, listPane, detailPane].filter(Boolean);

  // --- overlays -------------------------------------------------------------
  const sheetW = layout.sheetW;
  const listX = layout.mode === 'three' ? layout.three.tree : 0;
  const listW = widths.list ?? layout.cols;
  let overlay = sharedOverlay(sheet?.kind);
  const kind = overlay === null ? sheet?.kind : null;
  if (kind === 'generator') {
    overlay = { node: h(GeneratorSheet, { c, width: sheetW, onClose: closeSheet, onCopy: value => copyValue(value, 'generated value') }) };
  } else if (kind === 'health') {
    const audit = vault?.isOpen ? vault.audit() : null;
    overlay = {
      node: h(Sheet, { title: 'Health', c, width: sheetW, onClose: closeSheet, footer: [{ k: 'Esc', label: 'close', run: closeSheet }] },
        audit ? h(HealthBody, { audit, c, maxRows: layout.bodyH - 10 }) : T(null, 'vault locked')),
      dismiss: true,
    };
  } else if (kind === 'sessions') {
    const state = persistedSessions();
    overlay = {
      node: h(Sheet, {
        title: 'Saved sign-ins — what the browser retains', c,
        width: sheetW, onClose: closeSheet,
        footer: [{ k: 'Esc', label: 'close', run: closeSheet }],
      },
        B({ flexDirection: 'column' },
          state.sessions.length === 0
            ? T(null, 'no durable session cookies in the jar yet — log in once and it persists')
            : B({ flexDirection: 'column' },
              ...state.sessions.map(s => B({ key: s.origin },
                T({ ...c('ok') }, '✓ '),
                T(null, s.origin.slice(0, 34).padEnd(34)),
                T({ ...c(s.persistent ? 'ok' : 'warn') }, s.persistent ? 'persistent' : 'session  '),
                T({ ...c('mute') }, `  ${s.sessionCookies.slice(0, 3).join(', ')}`)))),
          // Each OAuth account lives in a browser profile of its own. Its label
          // says what was last observed, and where: a saved profile or a
          // running browser is never shown as a verified sign-in.
          accounts === null ? null : B({ flexDirection: 'column', marginTop: 1 },
            T({ bold: true }, 'Accounts — each in its own browser profile'),
            ...(accounts.length === 0 ? [T({ key: 'none', ...c('mute') }, 'no OAuth accounts in this vault')]
              : accounts.map(a => B({ key: a.accountId, flexDirection: 'column' },
                B(null, T(null, fit(a.label, Math.max(8, sheetW - 24))),
                  T({ ...c('mute') }, ` ${a.provider ?? '—'}`)),
                T({ ...c(a.statusLabel === 'Sign-in verified' ? 'ok' : a.state === 'challenge' ? 'warn'
                  : a.state === 'blocked' ? 'danger' : 'mute') }, `  ${a.statusLabel}`),
                // The last observed success: where, and how long ago.
                a.lastVerifiedAt && a.lastOrigin
                  ? T({ ...c('mute') }, `  last verified at ${hostOf(a.lastOrigin)}, ${longAgeOf(a.lastVerifiedAt)}`)
                  : null))))),
      ),
      dismiss: true,
    };
  } else if (kind === 'wizard') {
    overlay = {
      node: h(WizardSheet, {
        c, width: sheetW, identities: vault?.isOpen ? vault.entriesByType('email-identity') : [],
        defaultFolder: folderOfScope(scopeKey), initialType: sheet.type, onClose: closeSheet,
        ...(sheet.types ? { types: sheet.types } : {}),
        onCreate: form => {
          closeSheet();
          let origin;
          if (form.origin) {
            const url = parseUrl(form.origin.toLowerCase());
            origin = url ? url.origin : undefined;
          }
          // TABS15: a key takes no identity's username; it starts with its one protected secret field, empty.
          const isKey = KEY_TYPES.includes(form.type);
          void mutate('new entry', v => {
            const username = form.type !== 'email-identity' && !isKey && form.identity
              ? releaseBrokerValue(v, form.identity.id, 'UserName') : undefined;
            return v.createEntry({
              type: form.type, title: form.title || 'Untitled', origin,
              folder: form.folder || undefined,
              username,
              password: ['login', 'signup-pending'].includes(form.type) ? form.password : undefined,
              ...(isKey ? { emptySecretFields: [KEY_SECRET_FIELD[form.type]] } : {}),
            });
          }, {
            done: result => {
              const created = result?.entry;
              if (!created) return;
              const scope = inScope(created, scopeKey) ? scopeKey : (created.folder ? `f:${created.folder}` : 'unfiled');
              const nextSig = JSON.stringify([scope, '', searchSig, sortId, showId]);
              setQuery('');
              if (scope.startsWith('f:')) revealFolder(scope.slice(2));
              setTreeKey(scope);
              setSelection({ id: created.id, sig: nextSig });
              setFocus('list');
              toast(`✓ created ${created.title}`, 'ok');
            },
          });
        },
      }),
    };
  } else if (kind === 'oauthnew') {
    overlay = {
      node: h(OAuthAccountSheet, {
        c, width: sheetW, providers: BROKER_OAUTH_PROVIDERS, initialProvider: sheet.provider,
        listLogins: listOAuthLogins, readOnly: !writable, onClose: closeSheet, onSave: saveOAuthAccount,
      }),
    };
  } else if (kind === 'personal') {
    overlay = {
      node: h(PersonalFormSheet, {
        c, width: sheetW, initialType: sheet.type, maxRows: Math.max(3, layout.bodyH - 10), initialValues: sheet.initialValues,
        // ADDRSUGGEST01431 round 2 (F2): a new card's or bank account's billing address and a new address's own fields list
        // the saved addresses.
        addresses: { read: budgetMs => readAddressSources({}, budgetMs) },
        ...(sheet.types ? { types: sheet.types, heading: 'New profile item', hint: 'Name it as you know it: Work email, Personal phone, Home. Values stay protected.' } : {}),
        onClose: closeSheet,
        onCreate: form => {
          closeSheet();
          void mutate('new entry', v => v.createEntry({
            type: form.type,
            title: form.title,
            // PROFILES35: an email, a phone number or an address goes to its kind's folder under Profiles, as the app files it.
            folder: (PROFILE_ITEM_TYPES.includes(form.type) ? detailFolderPath(form.type) : folderOfScope(scopeKey)) || undefined,
            fields: form.fields,
          }), {
            done: result => {
              const created = result?.entry;
              if (!created) return;
              // ADDRSUGGEST01431: an address made from an address field's "New address…" goes back to that field, filled
              // with it (its one line, or its parts), for the person to save as any edit.
              if (sheet.fillBack) {
                const { entry, row } = sheet.fillBack;
                const target = addressFieldTarget(entry.type, row.field);
                const [made] = addressSuggestionRows({ entries: [{ title: form.title, type: 'address', fields: form.fields }] });
                const current = vault?.isOpen ? vault.list().entries.find(item => item.id === entry.id) : null;
                toast(`✓ created ${created.title}`, 'ok');
                if (!current || !target || !made || made.key === NEW_ADDRESS_KEY) return;
                openSheet({ kind: 'edit', entry: current, row, prefill: target.fill === 'line' ? { value: made.oneLine }
                  : { value: made.parts[target.part] ?? '', chosen: made } });
                return;
              }
              setQuery('');
              setSelection({ id: created.id, sig: JSON.stringify([scopeKey, '', searchSig, sortId, showId]) });
              setFocus('list');
              toast(`✓ created ${created.title}`, 'ok');
            },
          });
        },
      }),
    };
  } else if (kind === 'profilenew') {
    overlay = {
      node: h(InputSheet, {
        title: 'New profile', c, width: sheetW, placeholder: 'Whose details? e.g. Jordan Avery',
        note: 'One profile per person. Details are added in the next step and stay protected.',
        onClose: closeSheet, submitLabel: 'create',
        onSubmit: name => {
          closeSheet();
          void mutate('new profile', v => v.createEntry({ type: PROFILE_TYPE, title: name.trim(), folder: PROFILE_FOLDER }), {
            done: result => {
              const created = result?.entry;
              if (!created) return;
              setQuery('');
              setTreeKey('profiles');
              setSelection({ id: created.id, sig: JSON.stringify(['all', '', searchSig, sortId, showId]) });
              setFocus('detail');
              toast(`✓ created ${created.title}`, 'ok');
            },
          });
        },
      }),
    };
  } else if (kind === 'profilefield') {
    const { entry } = sheet;
    const section = PROFILE_SECTIONS.find(item => item.id === sheet.section);
    const hasValue = label => {
      if (!entry.fields.some(field => field.label === label)) return false;
      try { return !vault.fieldIsEmpty(entry.id, label); } catch { return false; }
    };
    const { addable } = profileSectionRows(sheet.section, hasValue);
    overlay = {
      node: h(MenuSheet, {
        c, width: Math.min(sheetW, 52), title: `Add to ${section?.title ?? 'profile'}`, onClose: closeSheet, closeOnPick: false,
        items: [
          ...(addable.length === 0
            ? [{ kind: 'label', label: 'every field of this section is already here' }]
            : addable.map(item => ({ id: `s:${item.label}`, label: item.title }))),
          { kind: 'label', label: ' ' },
          { id: '__other__', label: 'Other…' },
        ],
        onPick: item => {
          if (item.id === '__other__') { openSheet({ kind: 'addfield', entry }); return; }
          const picked = addable.find(row => `s:${row.label}` === item.id);
          openSheet({ kind: 'edit', entry, row: { label: picked.title, field: picked.label, kind: 'secret' } });
        },
        note: 'Profile values are always stored protected.',
      }),
      dismiss: true,
    };
  } else if (kind === 'docmenu') {
    const { entry, row } = sheet;
    overlay = {
      node: h(MenuSheet, {
        c, width: Math.min(sheetW, 52), title: row.adding ? 'Add a document' : row.label, onClose: closeSheet, closeOnPick: false,
        items: [
          { id: 'add', label: row.doc ? 'Replace…' : 'Add…' },
          ...(row.doc ? [{ id: 'save', label: 'Save a copy…' }, { id: 'remove', label: 'Remove…' }] : []),
        ],
        onPick: item => openSheet({ kind: item.id === 'add' ? 'docpath' : item.id === 'save' ? 'docsave' : 'docremove', entry, row }),
      }),
      dismiss: true,
    };
  } else if (kind === 'docpath') {
    const { entry, row } = sheet;
    overlay = {
      node: h(InputSheet, {
        title: `${row.doc ? 'Replace' : 'Add'} ${row.adding ? 'document' : row.label} · ${profileDisplayName(entry.title)}`, c, width: sheetW,
        placeholder: '~/Documents/scan.jpg',
        note: row.slot === 'signature'
          ? 'Type the path to a PNG, JPEG or WebP. The background is removed when you add the signature in the Protocolis app.'
          : row.slot ? 'Type the path to a PNG, JPEG, WebP or PDF, up to 15 MB. It is stored encrypted in the vault.'
            : 'Type the path to any file, up to 15 MB. It is stored encrypted in the vault.',
        onClose: closeSheet, submitLabel: row.doc ? 'replace' : 'add',
        onSubmit: value => { closeSheet(); void storeDocument(entry, row, value); },
      }),
    };
  } else if (kind === 'docsave') {
    const { entry, row } = sheet;
    overlay = {
      node: h(InputSheet, {
        title: `Save a copy of ${row.doc.name}`, c, width: sheetW, placeholder: '~/Desktop',
        note: 'Type a folder or a new file name. The copy is not encrypted, is readable by you only, and never overwrites a file.',
        onClose: closeSheet, submitLabel: 'save a copy',
        onSubmit: value => { closeSheet(); saveDocumentCopy(entry, row, value); },
      }),
    };
  } else if (kind === 'docremove') {
    const { entry, row } = sheet;
    overlay = {
      node: h(ConfirmSheet, {
        c, width: Math.min(sheetW, 64), title: 'Remove document', tone: 'danger',
        lines: [`Remove ${row.doc.name} from ${profileDisplayName(entry.title)}?`, 'It is deleted from the vault. Save a copy first if you need it.'],
        confirmLabel: 'remove', onClose: closeSheet,
        onConfirm: () => {
          closeSheet();
          void mutate('remove document', v => v.removeProfileDocument(entry.id, row.doc.name), { done: () => toast(`✓ ${row.doc.name} removed`, 'ok') });
        },
      }),
    };
  } else if (kind === 'personalfield') {
    const { entry } = sheet;
    // CARDALIAS: a field the entry already holds under another name (the app's earlier cc-number) is not offered again.
    const remaining = (PERSONAL_ENTRY_SCHEMAS[entry.type]?.fields ?? [])
      .filter(label => !entry.fields.some(field => field.label === label || personalFieldMeaning(entry.type, field.label) === label));
    overlay = {
      node: h(MenuSheet, {
        c, width: Math.min(sheetW, 52), title: `Add to ${entry.title}`, onClose: closeSheet, closeOnPick: false,
        items: [
          ...(remaining.length === 0
            ? [{ kind: 'label', label: 'every field of this kind is already here' }]
            : remaining.map(label => ({ id: `s:${label}`, label }))),
          { kind: 'label', label: ' ' },
          { id: '__other__', label: 'Other…' },
        ],
        onPick: item => (item.id === '__other__'
          ? openSheet({ kind: 'addfield', entry })
          : openSheet({ kind: 'personalvalue', entry, label: item.id.slice(2) })),
        note: 'Personal fields are always stored protected.',
      }),
      dismiss: true,
    };
  } else if (kind === 'personalvalue') {
    // ADDRSUGGEST01431 round 2 (F2): adding a card's or bank account's billing address, or a missing part of an address,
    // lists the saved addresses (typed in the clear; still stored protected). A choice is this field's value.
    const address = addressFieldTarget(sheet.entry.type, sheet.label);
    const suggest = address ? {
      read: budgetMs => readAddressSources({ id: sheet.entry.id }, budgetMs),
      choose: (choice, typed) => {
        if (choice.key === NEW_ADDRESS_KEY) {
          closeSheet();
          openSheet({ kind: 'personal', type: 'address', types: ['address'], initialValues: { 'address line 1': typed.trim() },
            fillBack: { entry: sheet.entry, row: { label: sheet.label, field: sheet.label, kind: 'secret' } } });
          return null;
        }
        if (choice.locked) return { say: LOCKED_CHOICE(choice) };
        return { value: address.fill === 'line' ? choice.oneLine : choice.parts[address.part] ?? '' };
      },
    } : null;
    overlay = {
      node: h(InputSheet, {
        title: `${sheet.label} · ${sheet.entry.title}`, c, width: sheetW, blind: !address, suggest,
        placeholder: address ? 'type to narrow the saved addresses' : '',
        note: address ? 'Stored protected.' : 'Stored protected. It stays hidden while you type — ^R shows it.',
        onClose: closeSheet, submitLabel: 'save',
        onSubmit: value => {
          closeSheet();
          void mutate(`add ${sheet.label}`,
            v => v.addFieldToEntry(sheet.entry.id, { label: sheet.label, value, secret: true }),
            { done: () => toast(`✓ ${sheet.label} saved`, 'ok') });
        },
      }),
    };
  } else if (kind === 'renamefolder') {
    overlay = {
      node: h(InputSheet, {
        title: `Rename folder “${sheet.path.split('/').pop()}”`, c, width: sheetW, initial: sheet.path.split('/').pop(),
        onClose: closeSheet, submitLabel: 'rename',
        onSubmit: name => {
          closeSheet();
          const clean = name.trim();
          void mutate('rename', v => v.renameFolder(sheet.path, clean), {
            done: () => {
              const parent = sheet.path.includes('/') ? `${sheet.path.slice(0, sheet.path.lastIndexOf('/'))}/` : '';
              const renamed = `${parent}${clean}`;
              const follow = p => (p === sheet.path ? renamed : p.startsWith(`${sheet.path}/`) ? renamed + p.slice(sheet.path.length) : p);
              setExpanded(before => new Set([...before].map(follow)));
              setMadeFolders(before => Object.fromEntries(Object.entries(before).map(([tab, paths]) => [tab, paths.map(follow)])));
              setTreeKey(`f:${renamed}`);
              toast(`✓ folder renamed to ${clean}`, 'ok');
            },
          });
        },
      }),
    };
  } else if (kind === 'newfolder') {
    overlay = {
      node: h(InputSheet, {
        title: `New folder in ${sheet.parent ? sheet.parent.split('/').join(' › ') : 'the vault root'}`, c, width: sheetW,
        placeholder: 'folder name', onClose: closeSheet, submitLabel: 'create',
        onSubmit: name => {
          closeSheet();
          const clean = name.trim();
          const full = sheet.parent ? `${sheet.parent}/${clean}` : clean;
          void mutate('new folder', v => v.ensureFolder(full), {
            done: () => {
              if (sheet.parent) setExpanded(before => new Set([...before, sheet.parent]));
              revealFolder(full);
              setMadeFolders(before => ({ ...before, [tabCategory]: [...(before[tabCategory] ?? []), full] }));
              setTreeKey(`f:${full}`);
              toast(`✓ folder ${clean} created`, 'ok');
            },
          });
        },
      }),
    };
  } else if (kind === 'addfield') {
    overlay = {
      node: h(AddFieldSheet, {
        c, width: sheetW, entry: sheet.entry, onClose: closeSheet,
        // ADDRSUGGEST01431 round 2 (F2): a field named as an address lists the saved addresses (this entry's own left out).
        addresses: { read: budgetMs => readAddressSources({ id: sheet.entry.id }, budgetMs) },
        onSubmit: field => {
          closeSheet();
          void mutate('add field', v => v.addFieldToEntry(sheet.entry.id, field), {
            done: () => toast(`✓ field ${field.label} added`, 'ok'),
          });
        },
      }),
    };
  } else if (kind === 'edit' && sheet.row.expiry) {
    // CARDREAD: one Expiry, written back to the fields as they are stored (nothing is converted). The format is only the
    // hint inside the box.
    const { entry, row } = sheet;
    overlay = {
      node: h(InputSheet, {
        title: `Edit Expiry · ${entry.title}`, c, width: sheetW, placeholder: 'MM/YY',
        note: row.expiry.length ? 'Saved back as it is stored on this card.' : 'Saved as an expiry month and year.',
        onClose: closeSheet,
        onSubmit: value => {
          const writes = cardExpiryWrites(row.expiry, value);
          if (!writes) { toast('Enter a month and year, for example 07/31.', 'warn'); return; }
          closeSheet();
          const base = sheet.base;
          void mutate('edit Expiry', v => {
            // (merge read B, routing seat 1 Dec): item 1's same-field clash, for the expiry's parts: re-read them in the save
            // step; if another writer moved them since the sheet opened, nothing is saved and the person sees both.
            const now = row.expiry.map(([label]) => [label, readField({ id: entry.id }, label)]);
            if (base !== undefined && expiryDigestOf(now) !== base) {
              const theirs = composeCardExpiry(now);
              openSheet({ kind: 'editclash', entry, row, mine: value, theirs: theirs.display || theirs.partial || theirs.warning || '—',
                secret: false, expiryParts: now });
              return UNCHANGED;
            }
            for (const [label, text] of writes) {
              const secret = entry.fields.find(f => f.label === label)?.protected !== false;
              try { v.updateField(entry.id, label, text, { secret }); } catch (error) {
                if (error?.code !== 'broker_field_absent') throw error;
                v.addFieldToEntry(entry.id, { label, value: text, secret });
              }
            }
          }, { done: () => toast('✓ Expiry updated', 'ok') });
        },
      }),
    };
  } else if (kind === 'edit') {
    const { entry, row } = sheet;
    // CARDREAD: a field a card shows in the clear is edited in the clear, from what it holds (its own line breaks kept).
    const clearRow = row.kind === 'clear';
    const allowedOrigins = row.kind === 'allowed-origins';
    const plainText = row.kind === 'website' || allowedOrigins;
    // ADDRSUGGEST01431 (the owner, 5 Dec 2026): an address field (a card's or bank's billing address, an address item's
    // place, a profile's home or work address, a custom field named as an address) lists the saved addresses on open,
    // and is typed in the clear (an address is no secret; the list shows them).
    const address = ['secret', 'clear'].includes(row.kind) && !row.expiry && typeof row.field === 'string' ? addressFieldTarget(entry.type, row.field) : null;
    const writeField = (v, label, text, secret = entry.fields.find(f => f.label === label)?.protected !== false) => {
      try {
        return v.updateField(entry.id, label, text, { secret });
      } catch (error) {
        if (error?.code !== 'broker_field_absent') throw error;
        return v.addFieldToEntry(entry.id, { label, value: text, secret });
      }
    };
    // A choice into a set of parts: every part of the chosen place, this field as typed. A part the place does not hold
    // and the entry does: kept (this screen cannot empty a field), and the sheet says so before the save.
    const partWrites = chosen => addressPartWrites(address, entry.fields.map(f => f.label), chosen);
    const filled = label => { try { return !vault.fieldIsEmpty(entry.id, label); } catch { return false; } };
    const kept = chosen => partWrites(chosen).filter(([label, text]) => !text && label !== row.field && entry.fields.some(f => f.label === label)
      && filled(label)).map(([label]) => label);
    const suggest = address ? {
      read: budgetMs => readAddressSources({ id: entry.id, profile: address.profile }, budgetMs),
      choose: (choice, typed) => {
        if (choice.key === NEW_ADDRESS_KEY) {
          closeSheet();
          openSheet({ kind: 'personal', type: 'address', types: ['address'], initialValues: { 'address line 1': typed.trim() },
            fillBack: { entry, row } });
          return null;
        }
        if (choice.locked) return { say: LOCKED_CHOICE(choice) };
        if (address.fill === 'line') return { value: choice.oneLine };
        // Round 2, F1: a place without the part being edited leaves this field as it is saved: the box shows that value
        // (read as the editor reads it), the sheet says so, and the save writes the other parts.
        const part = choice.parts[address.part];
        return { value: part || readField(entry, row.field), chosen: choice };
      },
      chosenNote: (chosen, box) => {
        const others = partWrites(chosen).filter(([label, text]) => text && label !== row.field).map(([label]) => partTitle(label));
        const held = kept(chosen).map(partTitle);
        const own = partTitle(row.field);
        let missing = '';
        if (!chosen.parts?.[address.part]) {
          // Round 2, F1: what this part holds after the save, said before it: its saved value (the box shows it), nothing,
          // or what was typed in the box instead.
          const typedHere = String(box ?? '').trim();
          const savedHere = typedHere ? String(readField(entry, row.field) ?? '').trim() : '';
          missing = `${chosen.title} has no ${own}: ${own} ${!typedHere ? (filled(row.field) ? 'keeps its saved value' : 'stays empty')
            : typedHere === savedHere ? 'keeps its saved value (in the box)' : 'is saved as typed in the box'}.`;
        }
        return [others.length ? `Saving also fills ${wordList(others)} from ${chosen.title}.` : '', missing,
          held.length ? `${wordList(held)} keep${held.length === 1 ? 's' : ''} its saved value (this screen cannot empty a field).` : '']
          .filter(Boolean).join(' ');
      },
    } : null;
    overlay = {
      node: h(InputSheet, {
        title: `Edit ${row.label} · ${entry.title}`, c, width: sheetW,
        blind: !plainText && !clearRow && !address,
        initial: sheet.prefill?.value ?? (allowedOrigins ? (entry.allowedOrigins ?? []).join('\n') : plainText ? (entry.origin ?? '') : clearRow ? (row.text ?? '') : ''),
        initialChosen: sheet.prefill?.chosen ?? null,
        placeholder: plainText ? 'https://example.com' : address ? 'type to narrow the saved addresses' : '',
        multiline: row.kind === 'notes' || allowedOrigins || (clearRow && row.key === 'card:billing address'),
        suggest,
        note: allowedOrigins ? 'One exact origin per line. Empty clears the list. Only you can change this trust setting.' : plainText ? null
          : clearRow || address ? 'The new value replaces the old one.' : 'The new value replaces the old one. It stays hidden while you type.',
        onClose: closeSheet,
        onSubmit: (value, _choice, chosen) => {
          closeSheet();
          if (allowedOrigins) {
            void mutate('edit allowed origins', v => editBrokerAllowedOrigins(v, entry.id, value),
              { done: () => toast('✓ Allowed origins updated', 'ok') });
            return;
          }
          const label = row.field;
          const next = plainText && !/^[a-z][a-z0-9+.-]*:\/\//iu.test(value.trim()) ? `https://${value.trim()}` : value;
          const secret = plainText ? false : entry.fields.find(f => f.label === label)?.protected !== false;
          const base = sheet.base;
          const place = address?.fill === 'parts' && chosen ? chosen : null;
          void mutate(`edit ${row.label}`, v => {
            // Item 1: the same field changed underneath this edit. Nothing is saved: the person sees both values.
            const theirs = readField({ id: entry.id }, label);
            const now = fieldDigestOf(theirs);
            if (base !== undefined && now !== base && now !== fieldDigestOf(next)) {
              openSheet({ kind: 'editclash', entry, row, mine: next, theirs, secret });
              return UNCHANGED;
            }
            // ADDRSUGGEST01431: a chosen address fills its other parts with this one, in the same save. This field is
            // written unless the place has no such part and the box is empty or unchanged (round 2, F1).
            let written = place && (!next.trim() || next === theirs) ? null : writeField(v, label, next, secret);
            if (place) {
              for (const [part, text] of partWrites(place)) if (part !== label && text) written = writeField(v, part, text) ?? written;
            }
            return written ?? UNCHANGED;
          }, { done: () => toast(`✓ ${row.label} updated`, 'ok') });
        },
      }),
    };
  } else if (kind === 'editclash') {
    const { entry, row, mine, theirs, secret } = sheet;
    overlay = {
      node: h(ConfirmSheet, {
        c, width: sheetW, tone: 'warn', title: `${row.label} changed while you were editing · ${entry.title}`,
        lines: [`${row.label} was changed in the vault by someone else while you were editing it.`,
          `In the vault now: ${theirs}`, `Yours:            ${mine}`,
          'y saves yours (the vault keeps the other in the entry\'s history); n keeps the one in the vault.'],
        confirmLabel: 'save yours', onClose: closeSheet,
        onConfirm: () => {
          closeSheet();
          // An expiry is written back in the shape the vault holds now (its parts as re-read), as its own sheet writes it.
          const expiryWrites = sheet.expiryParts ? cardExpiryWrites(sheet.expiryParts, mine) : null;
          void mutate(`edit ${row.label}`, v => {
            if (!expiryWrites) return v.updateField(entry.id, row.field, mine, { secret });
            for (const [label, text] of expiryWrites) {
              const protectedField = entry.fields.find(f => f.label === label)?.protected !== false;
              try { v.updateField(entry.id, label, text, { secret: protectedField }); } catch (error) {
                if (error?.code !== 'broker_field_absent') throw error;
                v.addFieldToEntry(entry.id, { label, value: text, secret: protectedField });
              }
            }
            return null;
          }, { done: () => toast(`✓ ${row.label} updated`, 'ok') });
        },
      }),
    };
  } else if (kind === 'renameentry') {
    overlay = {
      node: h(InputSheet, {
        title: `Rename “${sheet.entry.title}”`, c, width: sheetW, initial: sheet.entry.title,
        onClose: closeSheet, submitLabel: 'rename',
        onSubmit: title => {
          closeSheet();
          void mutate('rename', v => v.updateEntry(sheet.entry.id, { title: title.trim() }), {
            done: () => toast(`✓ renamed to ${title.trim()}`, 'ok'),
          });
        },
      }),
    };
  } else if (kind === 'move') {
    overlay = {
      node: h(FolderPickerSheet, {
        c, width: sheetW, title: `Move “${sheet.entry.title}” to…`, folders: listing?.folders ?? [],
        current: sheet.entry.folder, maxRows: layout.bodyH - 12, onClose: closeSheet,
        onPick: folder => {
          closeSheet();
          if (folder === sheet.entry.folder) return;
          void mutate('move', v => v.updateEntry(sheet.entry.id, { folder }), {
            done: () => toast(`✓ moved to ${folderTrail(folder)}`, 'ok'),
          });
        },
      }),
    };
  } else if (kind === 'delete') {
    // KeePass semantics: a vault with a Recycle Bin (KeeVault's do) moves
    // the entry there; one without deletes it for good. Say which.
    const binned = vault?.isOpen ? vault.hasRecycleBin() : false;
    overlay = {
      node: h(ConfirmSheet, {
        c, width: Math.min(sheetW, 64), title: binned ? 'Move to Recycle Bin' : 'Delete entry',
        tone: binned ? 'warn' : 'danger',
        lines: binned
          ? [`Move “${sheet.entry.title}” to the Recycle Bin?`, 'Restore it from KeeVault or any KeePass app. Binned entries never resolve as broker:// refs.']
          : [`Delete “${sheet.entry.title}” permanently?`, 'This vault has no Recycle Bin — the entry is gone for good.'],
        confirmLabel: binned ? 'move to bin' : 'delete', onClose: closeSheet,
        onConfirm: () => {
          closeSheet();
          void mutate('delete', v => v.removeEntry(sheet.entry.id), {
            done: () => {
              // ACCOUNTORDER 6.1 point 3: a deleted account leaves the sign-in order; a deleted default leaves none.
              const forgot = forgetRemovedEntry(sheet.entry.id);
              if (forgot?.changed) { setSettings(current => { try { return loadApcSettings(); } catch { return current; } }); setOrderTick(tick => tick + 1); }
              toast(binned ? `✓ ${sheet.entry.title} moved to the Recycle Bin` : `✓ ${sheet.entry.title} deleted`, 'ok');
            },
          });
        },
      }),
    };
  } else if (kind === 'sort') {
    const width = 30;
    overlay = {
      node: h(MenuSheet, {
        c, width, title: tabCategory === 'passwords' && !inProfilesArea ? 'Sort & show' : 'Sort entries by', onClose: closeSheet,
        // TABS15 (owner, 15 Nov): a pending signup, a passkey and two-factor are states of a login, chosen here.
        items: [
          ...(tabCategory === 'passwords' && !inProfilesArea ? [{ kind: 'label', label: 'SORT BY' }] : []),
          ...SORTS.map(s => ({ id: s.id, label: s.label, checked: s.id === sortId })),
          ...(tabCategory === 'passwords' && !inProfilesArea ? [{ kind: 'label', label: ' ' }, { kind: 'label', label: 'SHOW' },
            ...SHOWS.map(item => ({ id: `show:${item.id}`, label: item.label, checked: item.id === showChoice }))] : []),
        ],
        onPick: item => (item.id.startsWith('show:') ? setShowId(item.id.slice(5)) : setSortId(item.id)),
        note: searching ? 'Search results rank by best match.' : null,
      }),
      anchor: { top: 3, left: clamp(listX + listW - width - 1, 0, layout.cols - width) },
      dismiss: true,
    };
  } else if (kind === 'searchopts') {
    const width = 36;
    const fieldItems = SEARCH_FIELDS.map(field => ({ id: `f:${field.id}`, label: field.label, checked: searchOpts.fields[field.id] }));
    overlay = {
      node: h(MenuSheet, {
        c, width, title: 'Search options', onClose: closeSheet, closeOnPick: false,
        items: [
          { kind: 'label', label: 'SEARCH IN' },
          ...fieldItems,
          { kind: 'label', label: 'MATCHING' },
          { id: 'allFolders', label: 'Search all folders', checked: searchOpts.allFolders },
          { id: 'fuzzy', label: 'Fuzzy (letters in order)', checked: searchOpts.fuzzy },
          { id: 'caseSensitive', label: 'Match case', checked: searchOpts.caseSensitive },
        ],
        onPick: item => setSearchOpts(o => {
          if (item.id.startsWith('f:')) {
            const id = item.id.slice(2);
            const fields = { ...o.fields, [id]: !o.fields[id] };
            if (!Object.values(fields).some(Boolean)) return o; // keep one on
            return { ...o, fields };
          }
          return { ...o, [item.id]: !o[item.id] };
        }),
        note: 'Never searched: notes and secret values.',
      }),
      anchor: { top: 3, left: clamp(listX + 1, 0, layout.cols - width) },
      dismiss: true,
    };
  } else if (kind === 'attach') {
    overlay = {
      node: h(InputSheet, {
        title: 'Attach vault (absolute path to .kdbx)', c, width: sheetW,
        placeholder: '/path/to/vault.kdbx', onClose: closeSheet, submitLabel: 'attach',
        onSubmit: target => {
          closeSheet();
          doLock();
          setVaultPath(target.trim());
          saveBinding({ vaultPath: target.trim(), keyFile: keyFile.trim() || null });
          toast(`bound ${target.trim()}${isExternalVault(target.trim()) ? ' · external (read-only)' : ''} — unlock below`, 'info');
        },
      }),
    };
  }

  return frame(body, overlay);
}

function App({ session, initialVaultPath, initialSection, createOAuthFlow, sessionsBackend, historyReader, failuresPanel, relayPanel }) {
  // Layout cleanup runs synchronously inside Ink's unmount, after the
  // final frame is written — so the primary screen comes back only once
  // nothing else will draw on the alternate one (secrets stay out of
  // scrollback), on q, palette quit, and signal teardown alike.
  useLayoutEffect(() => () => session.restore(), [session]);
  return h(MouseLayer, { bus: session.bus },
    h(BrokerTui, { initialVaultPath, initialSection, sessionsBackend, historyReader, failuresPanel, relayPanel, bus: session.bus, ...(createOAuthFlow ? { createOAuthFlow } : {}) }));
}

/**
 * The engine's one terminal surface: Broker (Passwords, OAuth, Personal)
 * and Engine settings under a single top navigation. `initialSection` only
 * chooses what opens first — every section stays reachable from the
 * header; the legacy `accounts` opens Broker › OAuth. `createOAuthFlow`
 * replaces the account-connection backend (tests inject a fake one), and
 * `failuresPanel` the Engine › Failures reader, and `relayPanel` the shared Relay queue.
 */
export async function runApcTui({
  initialSection = 'broker', vaultPath, stdin = process.stdin, stdout = process.stdout, createOAuthFlow, sessionsBackend, historyReader, failuresPanel, relayPanel,
} = {}) {
  const binding = loadBinding();
  const resolved = vaultPath
    ?? process.env.APC_BROKER_VAULT
    ?? binding.vaultPath
    ?? null;
  const session = createTerminalSession({ stdin, stdout, mouse: process.env.APC_BROKER_NO_MOUSE !== '1' });
  const accountFlows = new Set();
  const makeAccountFlow = options => {
    const flow = (createOAuthFlow ?? createBrokerOAuthFlow)(options);
    accountFlows.add(flow);
    return flow;
  };
  const onProcessExit = () => session.restore();
  process.once('exit', onProcessExit);
  try {
    const instance = render(h(App, { session, initialVaultPath: resolved, initialSection, sessionsBackend, historyReader, failuresPanel, relayPanel, createOAuthFlow: makeAccountFlow }), {
      exitOnCtrlC: false,
      stdin: session.input,
      stdout,
      interactive: Boolean(stdout.isTTY),
    });
    await instance.waitUntilExit();
  } finally {
    session.restore();
    process.off('exit', onProcessExit);
    // The CLI explicitly exits after this function returns. Await custody
    // release, including a window whose launch was still pending at Quit.
    await Promise.allSettled([...accountFlows].map(flow => flow.dispose?.()));
  }
}

/** Compatibility entry point: the same app, opened on the Broker. */
export function runBrokerTui(options = {}) {
  return runApcTui({ ...options, initialSection: 'broker' });
}

// Used only by the human Broker detail editor, never an agent command.
export function editBrokerAllowedOrigins(vault, entryId, text) {
  return vault.setAllowedOrigins(entryId, text.trim() ? text.trim().split(/\s+/u) : [], { who: 'local-owner', channel: 'broker-app' });
}

// A confirmed person decision in the selected Broker profile.
export function editBrokerSiteLock(vault, entryId, locked) {
  return vault.setSiteLock(entryId, locked, { who: 'local-owner', channel: 'broker-app' });
}

// AGENTADDR01431: the person's "Hide from agent" switch on an address, an email, a phone number or a profile's addresses.
// Used only by the human Broker detail view, never an agent command.
export function editBrokerHideFromAgent(vault, entryId, hidden) {
  return vault.setHideFromAgent(entryId, hidden, { who: 'local-owner', channel: 'broker-app' });
}
// What the switch covers, in the screen's words.
// What hiding an address does not cover (the reply scrub masks a filled value of six characters or more; a shorter part
// only in its own box), in the person's words.
export const HIDE_SHORT_PARTS_LINE = 'A page it fills may still show short parts (city, state, ZIP, apartment) in its own text.';
export const HIDE_SHORT_PARTS_TYPES = new Set(['address', 'profile']);
export const hideFromAgentWhat = type => ({ address: 'this address', email: 'this email', phone: 'this phone number', profile: 'the home and work address' })[type] ?? 'this item';

// ADDRESSSAVE: the person keeps a pending saved address (removing it is the Broker's ordinary delete).
export function acceptBrokerPendingEntry(vault, entryId) {
  return vault.acceptPendingEntry(entryId, { who: 'local-owner', channel: 'broker-app' });
}
