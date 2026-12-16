// Durable consent belongs to the supervised session, not a reused label alone.
import { createHash } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync, rmSync, statSync } from 'node:fs';
import path from 'node:path';
import { apcSettingsPath, parseEngineSettings } from './apc-settings.mjs';
import { writeStateAtomic } from './browser-kernel-state-store.mjs';
import { WINDOW_KINDS, windowConsent } from './pure/window-consent.mjs';
// HOSTEDSWITCH census K / C3 / §3.5: hosted, the settings file is not read; a window is never consented ("ask" with no person
// to ask, and the launch is headless whatever this says); the revision is the settings in effect.
import { isHosted, hostedSettingsDigest } from './apc-hosted.mjs';

export function readWindowConsentSettings({ filePath = apcSettingsPath() } = {}) {
  if (isHosted()) return { setting: 'ask', settingsRevision: hostedSettingsDigest() };
  let descriptor;
  try {
    descriptor = openSync(filePath, 'r');
    const raw = readFileSync(descriptor, 'utf8');
    const stat = fstatSync(descriptor, { bigint: true });
    const settings = parseEngineSettings(raw);
    // Rewriting even the same policy invalidates the old yes. A replacement
    // owner sees the same revision until the file actually changes.
    const settingsRevision = createHash('sha256').update(raw)
      .update(`\0${stat.dev}:${stat.ino}:${stat.mtimeNs}:${stat.ctimeNs}`).digest('hex');
    return { setting: windowConsent(settings), settingsRevision };
  } catch (error) {
    if (error?.code === 'ENOENT') {
      // Absence has a revision too: creating then deleting settings must not
      // revive a yes given before that policy change. The nearest existing
      // directory's metadata changes across either transition.
      let directory = path.dirname(filePath);
      while (true) {
        try {
          const stat = statSync(directory, { bigint: true });
          const settingsRevision = createHash('sha256')
            .update(`absent\0${directory}\0${stat.dev}:${stat.ino}:${stat.mtimeNs}:${stat.ctimeNs}`).digest('hex');
          return { setting: 'ask', settingsRevision };
        } catch (missing) {
          const parent = path.dirname(directory);
          if (missing?.code !== 'ENOENT' || parent === directory) break;
          directory = parent;
        }
      }
    }
    return { setting: 'ask', settingsRevision: null };
  } finally { if (descriptor !== undefined) closeSync(descriptor); }
}

const ownerStartedAtMs = String(Math.round(Date.now() - process.uptime() * 1000));

export function createWindowConsentStore({ identityPath, label, sessionId, supervisorPid = String(process.pid),
  supervisorStartedAtMs = ownerStartedAtMs, readSettings = readWindowConsentSettings, clock = Date.now }) {
  const filePath = path.join(path.dirname(identityPath), 'window-consent.json');
  const snapshot = () => {
    try { return readSettings(); } catch { return { setting: 'ask', settingsRevision: null }; }
  };
  const binding = () => ({ label, sessionId, supervisorPid, supervisorStartedAtMs });
  const bound = record => record?.label === label && record.sessionId === sessionId
    && record.supervisorPid === supervisorPid && record.supervisorStartedAtMs === supervisorStartedAtMs;
  // WINDOWS01013 W1: a yes belongs to one kind of window (the session's browser; an account, by its identity; the
  // verification view) and is read with no fallback to another record.
  const kindOf = ({ kind = 'session', identityId } = {}) => {
    if (!WINDOW_KINDS.includes(kind)) throw new TypeError('invalid window consent kind');
    if (kind === 'account' && (typeof identityId !== 'string' || !identityId)) throw new TypeError('an account window needs its identityId');
    return kind === 'account' ? { kind, identityId } : { kind };
  };
  const same = (record, which) => record?.kind === which.kind && (which.kind !== 'account' || record.identityId === which.identityId);
  function readFile() {
    try {
      const file = JSON.parse(readFileSync(filePath, 'utf8'));
      return file && typeof file === 'object' && !Array.isArray(file) ? file : null;
    } catch { return null; }
  }
  function readRecords(current, file = readFile()) {
    if (!current.settingsRevision || !file) return [];
    const { verification, visibility, accounts, closedByPerson, otherClosedByPerson, ...session } = file;
    const accountRecords = accounts && typeof accounts === 'object' && !Array.isArray(accounts) ? Object.values(accounts) : [];
    return [session, verification, ...accountRecords].filter(record => bound(record) && record.assertedBy === 'agent'
      && WINDOW_KINDS.includes(record.kind) && (record.kind !== 'account' || (typeof record.identityId === 'string' && record.identityId))
      && typeof record.at === 'string' && Number.isFinite(Date.parse(record.at))
      && record.setting === current.setting && record.settingsRevision === current.settingsRevision);
  }
  // W4 step 1 / W3a: "closed by the person", with the time and the kind of window. Bound to this session (a restarted
  // owner of the same supervisor keeps it), not to the settings revision: rewriting the settings is no new ask.
  // The session's own mark is `closedByPerson`; an account's (and the verification view's) are kept beside it.
  function readMarks(file = readFile()) {
    const marks = [file?.closedByPerson, ...(Array.isArray(file?.otherClosedByPerson) ? file.otherClosedByPerson : [])];
    return marks.filter(mark => mark && typeof mark === 'object' && bound(mark) && WINDOW_KINDS.includes(mark.kind)
      && (mark.kind !== 'account' || (typeof mark.identityId === 'string' && mark.identityId))
      && typeof mark.at === 'string' && Number.isFinite(Date.parse(mark.at)));
  }
  function read(current = snapshot(), which = {}) {
    const wanted = kindOf(which);
    return readRecords(current).find(record => same(record, wanted)) ?? null;
  }
  function visibility(current = snapshot(), file = readFile()) {
    if (!current.settingsRevision || !file) return null;
    const state = file.visibility;
    return bound(state) && state.setting === current.setting && state.settingsRevision === current.settingsRevision
      && typeof state.shown === 'boolean' ? state : null;
  }
  // The file keeps its base layout (the session's record at the top, the verification view's beside it, the
  // visibility); accounts and close marks are written only when there are some.
  function save(records, state, marks = readMarks()) {
    const saved = records.find(record => record.kind === 'session') ?? records.find(record => record.kind !== 'account' && record.kind !== 'verification')
      ?? records.find(record => record.kind === 'verification') ?? binding();
    const verification = records.find(record => record.kind === 'verification' && record !== saved);
    const accounts = Object.fromEntries(records.filter(record => record.kind === 'account').map(record => [record.identityId, record]));
    const sessionMark = marks.find(mark => mark.kind === 'session');
    const otherMarks = marks.filter(mark => mark.kind !== 'session');
    writeStateAtomic(filePath, `${JSON.stringify({ ...saved, ...(verification ? { verification } : {}),
      ...(Object.keys(accounts).length ? { accounts } : {}), ...(state ? { visibility: state } : {}),
      ...(sessionMark ? { closedByPerson: sessionMark } : {}), ...(otherMarks.length ? { otherClosedByPerson: otherMarks } : {}) })}\n`,
    { mode: 0o600, durable: true });
  }
  return { filePath, snapshot, read,
    shown: () => visibility()?.shown ?? null,
    setShown(shown) {
      const current = snapshot();
      if (typeof shown !== 'boolean' || !current.settingsRevision) return;
      save(readRecords(current), { ...binding(), setting: current.setting, settingsRevision: current.settingsRevision, shown });
    },
    grant(current = snapshot(), which = {}) {
      const wanted = kindOf(which);
      if (!current.settingsRevision) throw Object.assign(new Error('window consent settings are unreadable'), { code: 'window_consent_settings_unreadable' });
      const record = { at: new Date(clock()).toISOString(), ...binding(), ...wanted, assertedBy: 'agent',
        setting: current.setting, settingsRevision: current.settingsRevision };
      // Keep every grant in the same cleanup-owned file; one kind's yes never replaces another's.
      const records = [...readRecords(current).filter(saved => !same(saved, wanted)), record];
      save(records, visibility(current));
      return record;
    },
    // W1/W4 step 3: drop one kind's yes. The record file stays (its close marks and other yeses with it).
    drop(which = {}) {
      const wanted = kindOf(which);
      const current = snapshot();
      if (!readRecords(current).some(record => same(record, wanted))) return false;
      save(readRecords(current).filter(record => !same(record, wanted)), visibility(current));
      return true;
    },
    // W4 steps 1 and 3 / W3a: the mark "closed by the person" (its time and kind), written BEFORE any recovery, and that
    // kind's yes dropped with it, in one write. The record file stays.
    markClosedByPerson(which = {}, { at = new Date(clock()).toISOString() } = {}) {
      const wanted = kindOf(which);
      const mark = { at, ...binding(), ...wanted };
      const current = snapshot();
      save(readRecords(current).filter(record => !same(record, wanted)), visibility(current),
        [...readMarks().filter(saved => !same(saved, wanted)), mark]);
      return { at, ...wanted };
    },
    closedByPerson(which = {}) {
      const wanted = kindOf(which);
      const mark = readMarks().find(saved => same(saved, wanted));
      return mark ? { at: mark.at, kind: mark.kind, ...(mark.kind === 'account' ? { identityId: mark.identityId } : {}) } : null;
    },
    // W5: the person asked again after the close: its mark goes.
    clearClosed(which = {}) {
      const wanted = kindOf(which);
      const marks = readMarks();
      if (!marks.some(saved => same(saved, wanted))) return false;
      const current = snapshot();
      save(readRecords(current), visibility(current), marks.filter(saved => !same(saved, wanted)));
      return true;
    },
    clear() {
      // WINDOWS01013 W1: every yes and the visibility go, where they went before (the session's close, deadline, idle
      // close, a fresh start); the record file stays, holding only the person's close marks (bound to their session).
      // Never restore consent from an older backup after a close: the backup goes.
      const file = readFile();
      const marks = readMarks(file);
      const sessionMark = marks.find(mark => mark.kind === 'session');
      const otherMarks = marks.filter(mark => mark.kind !== 'session');
      try {
        if (file !== null || marks.length) {
          writeStateAtomic(filePath, `${JSON.stringify({ ...(sessionMark ? { closedByPerson: sessionMark } : {}),
            ...(otherMarks.length ? { otherClosedByPerson: otherMarks } : {}) })}\n`, { mode: 0o600, durable: true });
        }
      } catch {
        // A file that cannot be rewritten must not keep a yes: removed whole, as before.
        rmSync(filePath, { force: true });
      }
      rmSync(`${filePath}.bak`, { force: true });
    },
  };
}

// Runs in the page realm; only a boolean leaves it. Relaunch cannot preserve
// an unfinished credential/factor form even before the agent has observed it.
export function windowSignInPending() {
  return [...document.querySelectorAll('input[type="password"],input[type="email"],input[autocomplete="username"],input[autocomplete="one-time-code"]')]
    .some(field => field.getClientRects().length > 0 && !field.closest('[inert]'));
}

// WINDOWS01013 W7: how many fields on the page hold something typed (a value other than the page's own default). Runs
// in the page realm; only a count leaves it, never a value or a name.
export function windowTypedFields() {
  let count = 0;
  for (const field of document.querySelectorAll('input,textarea')) {
    if (field.closest('[inert]') || field.getClientRects().length === 0) continue;
    const type = String(field.type || '').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'image', 'file', 'checkbox', 'radio', 'range', 'color'].includes(type)) continue;
    if (field.value !== field.defaultValue && field.value !== '') count += 1;
  }
  return count;
}
