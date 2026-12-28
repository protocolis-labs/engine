import { projectSessionActivity, isSessionAction } from './apc-session-activity.mjs';
import { siteMemoryInventory, forgetSiteMemory, siteMemoryOpenLabels } from './apc-site-memory.mjs';
import { knowledgeDesignatedRoot, knowledgeMemoryRoot } from './apc-knowledge.mjs';
// Sessions tab ports: passive snapshots and explicit person actions. No launcher.
import { readFileSync, readdirSync, lstatSync, statSync, openSync, readSync, closeSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { engineHome } from './engine-home.mjs';
import { browserCliPaths, browserProcessAlive, runningBrowserSessions, probe } from './apc-browser-session-status.mjs';
import { viewRequest, viewSocketPathOf } from './apc-view-endpoint.mjs'; // LIVEVIEW1112
import { readIdentityKernelStatus, closeIdentityPage, shutdownExistingIdentityKernel, identityKernelPaths, identityKernelRequest } from './apc-identity-kernel.mjs';
import { identityStatusLabel } from './apc-broker-identities.mjs';
import { apcSettingsPath, loadApcSettings, setEngineSettings, canonicalSiteOrigin, resolveReplayMode } from './apc-settings.mjs';
import { siteAdapters } from './pure/site-adapters.mjs';
import { listRecordedProcedures } from './apc-recipe-store.mjs';
import { parseDuration, durationWords } from './pure/session-life.mjs';

const root = path.resolve(import.meta.dirname, '..');
// What an owner from before close timers can say through its ping alone (its idle monitor's own figures).
export const OLDER_OWNER_TIMERS = 'This session started before close timers; close it and open the label again to use keep open or close in.';
export const planFromPing = idle => ({
  idle: { limit: idle?.idleTimeoutMs == null ? 'never' : durationWords(idle.idleTimeoutMs), source: 'started before close timers',
    timeLeft: idle?.remainingMs == null ? 'never' : durationWords(Math.round(idle.remainingMs / 1000) * 1000) },
  deadline: { at: 'never', source: 'none: started before close timers', timeLeft: 'never' },
});
const labelOK = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,48}$/u.test(value) && !['.', '..'].includes(value);
export const sessionWords = value => String(value ?? '').replace(/[\x00-\x1f\x7f-\x9f]/gu, ' ').slice(0, 240);
export function sessionOrigin(value) { try { const url = new URL(value); return /^https?:$/u.test(url.protocol) ? url.origin : null; } catch { return null; } }
export function sessionClock(value) { const at = new Date(value); return Number.isFinite(+at) ? at.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', hour12: true }).toLowerCase() : 'unknown time'; }
// Display projections only: use the existing snapshot, never ask an owner again.
export function sessionHost(value) { try { return new URL(value).host || '—'; } catch { return '—'; } }
export function sessionStatus(row) {
  if (row.kind === 'account') return row.browser === 'running' ? { symbol: '●', tone: 'ok' } : { symbol: '○', tone: 'mute' };
  if (!row.answering) return { symbol: '!', tone: 'warn' };
  // queueDepth includes the in-flight command, not just commands waiting behind it.
  return row.queueDepth > 0 || row.busyMs > 0 || row.holder || row.plan?.leased
    ? { symbol: '>', tone: 'focus' } : { symbol: '○', tone: 'mute' };
}
function compactDuration(ms) {
  if (!Number.isFinite(ms)) return '—';
  const minutes = Math.floor(Math.max(0, ms) / 60000);
  if (minutes < 1) return 'now';
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  return hours < 24 ? `${hours}h${minutes % 60 ? ` ${minutes % 60}m` : ''}`
    : `${Math.floor(hours / 24)}d${hours % 24 ? ` ${hours % 24}h` : ''}`;
}
export function sessionIdle(row, now) {
  if (row.kind === 'account') return compactDuration(row.idleTime);
  if (!row.answering || !Number.isFinite(row.idle?.lastActivityAt)) return '—';
  return compactDuration(now - row.idle.lastActivityAt);
}
export function sessionCloses(row) {
  if (row.kind === 'account') {
    if (row.pinned) return 'stays open';
    const left = row.idle?.timeLeft;
    if (typeof left === 'string' && left !== 'unknown' && left !== 'never') return `in ${left}`;
    const deadline = row.deadline?.timeLeft;
    if (typeof deadline === 'string' && deadline !== 'unknown' && deadline !== 'never') return `in ${deadline}`;
    return left === 'never' && deadline === 'never' ? 'never' : '—';
  }
  if (!row.answering) return '—';
  const deadline = row.plan?.deadline, setAt = Date.parse(deadline?.at);
  const limit = Object.hasOwn(row.plan?.idle ?? {}, 'milliseconds') ? row.plan.idle.milliseconds : row.idle?.idleTimeoutMs;
  const idleAt = Number.isFinite(limit) && Number.isFinite(row.idle?.lastActivityAt) ? row.idle.lastActivityAt + limit : NaN;
  const times = [idleAt, setAt].filter(Number.isFinite);
  const explicit = Number.isFinite(setAt) && /this session|person|agent/iu.test(deadline?.source ?? '');
  return `${times.length ? sessionClock(Math.min(...times)) : 'never'}${explicit ? ' ◷' : ''}`;
}
export function sessionSummary(row) {
  if (!row) return 'Select a row for details';
  if (row.kind !== 'session') return sessionDetails(row).join(' · ');
  const opened = row.plan?.opened ?? row.session?.startedAt;
  return [row.label, `limit ${row.plan?.idle?.limit ?? 'unknown'} (${row.plan?.idle?.source ?? 'source unknown'})`,
    row.holder ? `held by ${sessionWords(row.holder.agent ?? 'an agent')}` : row.plan?.leased ? 'held by an agent' : 'no lease',
    `opened ${opened ? sessionClock(opened) : 'unknown'}`,
    ...(row.plan?.deadline?.at && row.plan.deadline.at !== 'never' ? [`close ${sessionClock(row.plan.deadline.at)} (${row.plan.deadline.source})`] : []),
    ...(row.olderOwner && row.plan?.idle?.source !== 'started before close timers' ? ['started before close timers'] : []),
  ].join(' · ');
}
const json = file => { try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; } };
// Read only a bounded tail; ignore an incomplete line after a concurrent append.
export function tail(file, bytes = 256 * 1024) {
  let fd;
  try {
    fd = openSync(file, 'r'); const size = statSync(file).size, start = Math.max(0, size - bytes);
    const data = Buffer.alloc(Math.min(size, bytes)); readSync(fd, data, 0, data.length, start);
    const lines = data.toString('utf8').split('\n'); if (start) lines.shift();
    return lines.flatMap(line => { try { return [JSON.parse(line)]; } catch { return []; } });
  } catch { return []; } finally { if (fd !== undefined) closeSync(fd); }
}
const actionsPath = env => path.join(path.dirname(apcSettingsPath({ env })), 'tui-actions.jsonl');
export function logTuiAction(label, action, { env = process.env, now = Date.now } = {}) {
  const file = actionsPath(env); mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const rows = tail(file).slice(-199); rows.push({ time: new Date(now()).toISOString(), action, label });
  writeFileSync(file, rows.map(row => JSON.stringify(row)).join('\n') + '\n', { mode: 0o600 });
}

export function recentlyClosedSessions({ env = process.env, now = Date.now, alive = browserProcessAlive } = {}) {
  const { sessionsRoot } = browserCliPaths({ env });
  const actions = tail(actionsPath(env)); const rows = [];
  let names = []; try { names = readdirSync(sessionsRoot, { withFileTypes: true }); } catch { return rows; }
  const since = now() - 7 * 86400_000;
  for (const item of names) {
    if (!item.isDirectory() || !item.name.startsWith('warm-')) continue;
    const dir = path.join(sessionsRoot, item.name), record = json(path.join(dir, 'session.json'));
    if (!labelOK(record?.label) || alive(record.pid)) continue;
    const events = tail(path.join(dir, 'journal.jsonl'));
    const closed = events.findLast(row => ['session.deadlineClose', 'session.idleClose', 'close'].includes(row.op) && row.ok === true);
    const last = events.at(-1);
    let at = Date.parse(closed?.at ?? last?.at ?? record.startedAt);
    if (!Number.isFinite(at)) { try { at = statSync(path.join(dir, 'session.json')).mtimeMs; } catch { continue; } }
    if (at < since || at > now()) continue;
    const own = closed?.op === 'close' && actions.some(row => row.action === 'close' && row.label === record.label
      && Math.abs(Date.parse(row.time) - at) < 30_000 && Date.parse(row.time) >= Date.parse(record.startedAt));
    rows.push({ kind: 'closed', id: item.name, label: record.label, origin: sessionOrigin(events.findLast(row => row.page?.origin)?.page.origin),
      startedAt: record.startedAt, closedAt: at, estimatedTime: !closed, reason: own ? 'closed by you' : ({ 'session.deadlineClose': 'closed at its close time', 'session.idleClose': 'closed for being idle', close: 'closed by an agent' }[closed?.op] ?? 'ended') });
  }
  for (const item of names) {
    if (!item.isFile() || !item.name.endsWith('.session.json')) continue;
    const label = item.name.slice(0, -13); if (!labelOK(label)) continue;
    const record = json(path.join(sessionsRoot, item.name));
    if (record?.schema === 'apc-warm-session-registry.v1' && record.label === label && record.socketPath === browserCliPaths({ env, label }).socketPath
      && typeof record.id === 'string' && Number.isSafeInteger(record.generation) && Number.isSafeInteger(record.pid) && record.pid > 0) continue;
    const at = statSync(path.join(sessionsRoot, item.name)).mtimeMs;
    if (at >= since) rows.push({ kind: 'closed', id: item.name, label, origin: null, closedAt: at, estimatedTime: true, reason: 'unreachable' });
  }
  return rows.sort((a, b) => b.closedAt - a.closedAt).slice(0, 20);
}

// The longest a Close waits for the kernel while a view of the account is open: the release's re-read and its two saves
// (8 s each, src/apc-account-view.mjs), the moment the window is told, and the browser's own close.
export const ACCOUNT_CLOSE_WITH_VIEW_MS = 30_000;

export function createSessionsTabBackend({ env = process.env, now = Date.now, discover = runningBrowserSessions,
  transport = probe, viewTransport = viewRequest, readAccounts = readIdentityKernelStatus, closeAccount = closeIdentityPage,
  identityRequest = identityKernelRequest, readClosed = recentlyClosedSessions, readProcedures = listRecordedProcedures,
  readPortalAdapters = () => [], adapterChecklists = [] } = {}) {
  const paths = label => browserCliPaths({ env, label });
  const settingsOptions = { env };
  const memoryOptions = () => {
    const stateRoot = env.EXP239_STATE_ROOT ?? loadApcSettings(settingsOptions).engine.stateRoot ?? engineHome({ env });
    const settings = () => loadApcSettings(settingsOptions);
    return { stateRoot, memoryRoot: knowledgeMemoryRoot({ stateRoot, env, settings }), designatedRoot: knowledgeDesignatedRoot({ env, settings }), sessionsRoot: paths('default').sessionsRoot, settingsOptions };
  };
  const identityOptions = () => {
    const state = env.EXP239_STATE_ROOT ?? loadApcSettings(settingsOptions).engine.stateRoot;
    return env.APC_IDENTITY_STATE_ROOT ? { stateRoot: env.APC_IDENTITY_STATE_ROOT, timeoutMs: 1500 }
      : state ? { stateRoot: path.join(state, 'identity-kernel'), timeoutMs: 1500 } : { timeoutMs: 1500 };
  };
  async function procedureInventory(memoryRoot) {
    if (memoryRoot === null) return [];
    let labels = []; try { labels = readdirSync(path.join(memoryRoot, 'labels'), { withFileTypes: true }).filter(item => item.isDirectory() && labelOK(item.name)).map(item => item.name); } catch {}
    const procedures = [];
    for (const label of ['default', ...labels]) {
      for (const row of await readProcedures({ sessionScopeRoot: label === 'default' ? memoryRoot : path.join(memoryRoot, 'labels', label) }))
        procedures.push({ ...row, kind: 'procedure', id: `${label}:${row.id}`, procedureId: row.id, label: row.name, sessionLabel: label });
    }
    return procedures;
  }
  return {
    // Site controls needs neither account/session status nor an owner round-trip.
    async siteInventory() {
      const options = memoryOptions();
      return { siteMemory: siteMemoryInventory({ ...options, includeEntryHints: true }), procedures: await procedureInventory(options.memoryRoot),
        memoryReported: options.memoryRoot !== null };
    },
    async snapshot() {
      const [sessions, accounts, closed] = await Promise.all([
        discover({ env, includeUnresponsive: true, concurrency: 4 }), readAccounts(identityOptions()), readClosed({ env, now }),
      ]);
      const running = []; let next = 0;
      await Promise.all(Array.from({ length: Math.min(4, sessions.length) }, async () => {
        while (next < sessions.length) {
          const row = sessions[next++];
          const plan = row.state === 'ready' ? await transport(paths(row.label).socketPath, 1500, { op: 'session' }) : null;
          const planned = plan?.state === 'answered' && plan.response?.ok === true ? plan.response : null;
          // A session whose ping answers is answering. One started before close timers existed refuses the
          // session op: its idle figures come from its ping, it has no close time, and its timer actions say why.
          const olderOwner = row.state === 'ready' && planned === null;
          running.push({ ...row, kind: 'session', id: `session:${row.label}`, origin: sessionOrigin(row.page?.origin),
            plan: planned ?? (olderOwner ? planFromPing(row.idle) : null), olderOwner,
            answering: row.state === 'ready' });
        }
      }));
      const procedures = await procedureInventory(memoryOptions().memoryRoot);
      const accountRows = (accounts.identities ?? []).filter(row => row.accountId).map(row => {
        const item = { ...row, kind: 'account', label: row.label || row.provider || 'Saved account', identityId: row.id,
          id: `account:${row.id}`, statusAvailable: !accounts.unavailable, online: accounts.online === true,
          browser: accounts.online && row.browser === 'running' ? 'running' : 'stopped', origin: sessionOrigin(row.lastOrigin) };
        return { ...item, statusLabel: identityStatusLabel(item) };
      });
      const changes = tail(path.join(path.dirname(apcSettingsPath({ env })), 'settings-changes.jsonl'));
      const lastUsed = new Map(), knowledgeLastUsed = new Map(), activities = {};
      for (const item of [...running, ...closed]) {
        const registry = item.kind === 'session' ? json(paths(item.label).registry) : null;
        const directory = item.kind === 'closed' ? path.join(paths('default').sessionsRoot, item.id) : registry?.sessionDirectory;
        // Bind journal reads to a direct warm-* child of the selected sessions root.
        const safe = typeof directory === 'string' && path.dirname(directory) === paths('default').sessionsRoot && path.basename(directory).startsWith('warm-');
        const events = safe ? tail(path.join(directory, 'journal.jsonl')) : [];
        const started = Date.parse(registry?.startedAt ?? item.startedAt ?? item.session?.startedAt);
        const ended = item.kind === 'closed' ? item.closedAt : Infinity;
        const ownChanges = changes.filter(change => {
          const at = Date.parse(change.time);
          return Number.isFinite(started) && at >= started && at <= ended;
        });
        activities[item.id] = projectSessionActivity(events, ownChanges, item.label);
        for (const event of events.filter(event => isSessionAction(event.op))) { const origin = sessionOrigin(event.page?.origin), at = Date.parse(event.at); if (origin && Number.isFinite(at)) lastUsed.set(origin, Math.max(lastUsed.get(origin) ?? 0, at)); }
        for (const event of events) {
          const origin = sessionOrigin(event.page?.origin), at = Date.parse(event.at);
          if (event.capabilityReused === true && origin && Number.isFinite(at)) knowledgeLastUsed.set(origin, Math.max(knowledgeLastUsed.get(origin) ?? 0, at));
        }
      }
      const siteMemory = siteMemoryInventory({ ...memoryOptions(), lastUsed, knowledgeLastUsed });
      // No second owner query. Only the trusted host can connect a public catalog;
      // never look up a state directory or derive a checklist from successes.
      let operations;
      try { operations = readPortalAdapters(); } catch { operations = []; }
      const replayEnabled = resolveReplayMode({ env, warn: () => {} }).mode !== 'off';
      // 1.0.0 (a reviewer's boundary): memory-only sites are not maps, so remembered pages establish no Site mapping row.
      const adapters = siteAdapters({ operations: Array.isArray(operations) ? operations : [], siteMemory: [], procedures, replayEnabled, checklists: adapterChecklists });
      return { activities, siteMemory, adapters, openLabels: siteMemoryOpenLabels(memoryOptions(), { forDisplay: true }), running: running.sort((a, b) => a.label.localeCompare(b.label)), accounts: accountRows, closed, procedures, at: now() };
    },
    async forget(origin, kind, all = false) { return forgetSiteMemory({ ...memoryOptions(), origin, kind, all }); },
    async forgetProcedure(row) { return forgetSiteMemory({ ...memoryOptions(), origin: row.site, kind: 'procedures', procedure: { label: row.sessionLabel, id: row.procedureId } }); },
    async endRuntimeSessions(rows) {
      const unreachable = [];
      const accountRows = rows.filter(row => row.kind === 'account');
      await Promise.all(rows.filter(row => row.kind === 'session').map(async row => {
        try {
          if (!row.answering || !labelOK(row.label)) throw Error();
          const target = paths(row.label);
          const registry = lstatSync(target.registry), socket = lstatSync(target.socketPath);
          const current = json(target.registry);
          if (!registry.isFile() || !socket.isSocket() || current?.socketPath !== target.socketPath ||
              (typeof process.getuid === 'function' && [registry.uid, socket.uid].some(uid => uid !== process.getuid()))) throw Error();
          await this.act(row, 'close');
        } catch { unreachable.push(sessionWords(row.label)); }
      }));
      if (accountRows.length) {
        try {
          if ((await shutdownExistingIdentityKernel(identityOptions()))?.ok !== true) throw Error();
        } catch { unreachable.push(...accountRows.map(row => sessionWords(row.label))); }
      }
      return unreachable.sort();
    },
    // LIVEVIEW1112: the view door of the exact owner displayed (its own endpoint, never an agent operation); never
    // launches or retries.
    async view(row, request) {
      // Fix 4 (A13): an account row goes to the identity kernel's own view door, for the exact account and kernel
      // displayed. A row that is no longer what was shown (another kernel, a browser that stopped) is `session_changed`,
      // and nothing is started for any other account.
      if (row.kind === 'account') {
        const changed = { ok: false, code: 'session_changed', error: 'This account\'s session changed. Refresh before acting.' };
        const now = await readAccounts(identityOptions());
        const live = now?.online === true ? (now.identities ?? []).find(item => item.id === row.identityId) : null;
        if (!live || !Number.isSafeInteger(row.kernelPid) || live.kernelPid !== row.kernelPid || (row.browser === 'running' && live.browser !== 'running')) return changed;
        return viewTransport(viewSocketPathOf(identityKernelPaths(identityOptions()).socketPath), { ...request, identityId: row.identityId, kernelPid: row.kernelPid }, { accounts: true });
      }
      if (row.kind !== 'session') throw Error('Choose a running session.');
      const record = json(paths(row.label).registry);
      if (!record || record.id !== row.session?.id || record.generation !== row.session?.generation || record.pid !== row.session?.pid) throw Error('This session changed. Refresh before acting.');
      return viewTransport(viewSocketPathOf(paths(row.label).socketPath), request);
    },
    async act(row, action, value) {
      if (action === 'site') {
        const origin = canonicalSiteOrigin(row.origin); if (!origin || origin !== row.origin) throw Error('Choose a row with a web origin.');
        const match = /^(idle|closeAfter)=(.+)$/u.exec(value.trim());
        if (!match) throw Error('Use idle=keep, idle=5h or closeAfter=3h.');
        const [, key, duration] = match, settings = loadApcSettings(settingsOptions);
        const rule = { ...settings.engine.sites?.find(item => item.origin === origin), origin,
          [key]: parseDuration(duration, { idle: key === 'idle', max: key === 'idle' ? Number.MAX_SAFE_INTEGER : undefined }) ?? (key === 'idle' ? 'keep' : null) };
        return setEngineSettings({ sites: [...(settings.engine.sites ?? []).filter(item => item.origin !== origin), rule] }, settingsOptions);
      }
      let response;
      if (row.kind === 'account') {
        if (action === 'pin' || action === 'unpin') {
          if (row.browser !== 'running') throw Error('Choose a running account page.');
          const current = await readAccounts(identityOptions());
          const live = current?.online === true ? (current.identities ?? []).find(item => item.id === row.identityId) : null;
          if (!live || live.browser !== 'running' || live.kernelPid !== row.kernelPid)
            throw Error('This account changed. Refresh before acting.');
          response = await identityRequest({ op: 'pin', identityId: row.identityId, idle: action === 'pin' ? 'keep' : 'default' }, identityOptions());
        } else {
          if (action !== 'close') throw Error('Account pages offer close, pin and unpin; timers apply to sessions.');
          // A view of this account ends first. Its window is told why, and what
          // the person did by hand is saved while the browser is still there; the kernel answers after that, so with a
          // view on the row this call waits that long. With none it waits what it always did.
          response = await closeAccount(row.identityId, row.view ? { ...identityOptions(), timeoutMs: ACCOUNT_CLOSE_WITH_VIEW_MS } : identityOptions());
        }
      } else if (row.kind === 'session') {
        const command = action === 'close' ? { op: 'close' } : action === 'keep' ? { op: 'session', idle: 'keep' }
          : action === 'deadline' ? { op: 'session', closeIn: value } : null;
        if (!command) throw Error('Unknown session action.');
        if (command.op === 'session' && row.olderOwner) throw Error(OLDER_OWNER_TIMERS);
        // Bind the action to the exact owner displayed; never launch or retry.
        const record = json(paths(row.label).registry);
        if (!record || record.id !== row.session?.id || record.generation !== row.session?.generation || record.pid !== row.session?.pid) throw Error('This session changed. Refresh before acting.');
        const result = await transport(paths(row.label).socketPath, 5000, command);
        if (result.state !== 'answered') throw Error('Not answering. Check its status before retrying.');
        response = result.response;
      } else throw Error('Choose a running session or account page.');
      if (response?.ok !== true) throw Error(sessionWords(response?.error ?? response?.code ?? 'The action was refused.'));
      if (row.kind === 'account' && (action === 'pin' || action === 'unpin')) logTuiAction(row.label, 'identityPin', { env, now });
      else if (action === 'close') logTuiAction(row.label, row.kind === 'account' ? 'identityClose' : 'close', { env, now });
      return response;
    },
  };
}

export function sessionDetails(row, now = Date.now()) {
  if (row.kind === 'procedure') return [row.name, row.site ?? 'Site unknown', `${row.slotsCount ?? 0} values requested`, `Recorded: ${sessionDate(row.recordedAt)}`, `Last successful use: ${row.lastUsed ? `${new Date(row.lastUsed).toLocaleDateString('en-US')} ${sessionClock(row.lastUsed)}` : 'not recorded'}`, `${row.stepsCount} steps · ${row.replayable ? 'can be replayed' : row.refusal}`,
    // REPLAYDESIGN27: said plainly where a replay asks the agent's permission (the page writes on its own).
    ...row.steps.map((step, index) => `${index + 1}. ${step.kind}${step.target ? ` · ${step.target}` : ''}${step.landingWrites ? ' · its page writes on its own; replay asks permission' : ''}`)];
  if (row.kind === 'closed') return [row.label, row.origin ?? 'Origin unknown', `${row.estimatedTime ? 'Last seen about ' : 'Closed at '}${sessionClock(row.closedAt)} · ${row.reason}`];
  if (row.kind === 'account') return [row.label, `${row.provider} · account page · Firefox · ${row.browser}`, row.statusLabel,
    ...(row.idle ? [`Idle ${sessionIdle(row, now)} · limit ${row.idle.limit ?? 'unknown'}`, `Closes: ${sessionCloses(row)}`] : []),
    ...(row.pinned ? ['Pinned; stays open until you unpin it'] : []), row.origin ?? 'Origin unknown',
    ...(row.accountTabs ?? []).map(tab => `Tab: ${sessionHost(tab.origin)} · ${tab.state}${tab.expiresAt ? ` until ${sessionClock(tab.expiresAt)}` : ''}`)];
  const opened = row.plan?.opened ?? row.session?.startedAt;
  return [row.label, `${row.origin ?? 'Page unknown'}${row.page?.title ? ` · ${sessionWords(row.page.title)}` : ''}`,
    row.answering ? `Idle ${durationWords(Math.floor(Math.max(0, now - (row.idle?.lastActivityAt ?? now)) / 1000) * 1000)} · ${row.lane?.state === 'healthy' ? 'Chrome + Firefox' : 'Chrome'}` : 'not answering',
    `Idle limit: ${row.plan?.idle?.limit ?? 'unknown'} · ${row.plan?.idle?.source ?? 'source unknown'}`,
    `Idle time left: ${row.plan?.idle?.timeLeft ?? 'unknown'}${row.holder ? ' · held by an agent; idle closing waits' : ''}`,
    `Close time: ${row.plan?.deadline?.at === 'never' ? 'none' : row.plan?.deadline?.at ? sessionClock(row.plan.deadline.at) : 'unknown'} · ${row.plan?.deadline?.source ?? 'source unknown'}`,
    `Close time left: ${row.plan?.deadline?.timeLeft ?? 'unknown'} · waits for the current command`,
    `Lease holder: ${sessionWords(row.holder?.agent ?? 'none')}`,
    `Opened: ${opened ? `${new Date(opened).toLocaleDateString('en-US')} ${sessionClock(opened)}` : 'unknown'}`,
    `Replay: ${row.replay?.mode ?? 'unreported'} · ${row.replay?.source ?? 'unknown source'}`];
}

export function sessionDate(at) { return at ? `${new Date(at).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })} ${sessionClock(at)}` : 'unknown'; }
export function siteRuleWords(rule) {
  if (!rule) return 'session defaults';
  return [rule.idle === undefined ? null : rule.idle === 'keep' ? 'keep open when idle' : `close after ${durationWords(rule.idle)} idle`,
    rule.closeAfter === undefined ? null : rule.closeAfter === null ? 'no lifetime limit' : `close after ${durationWords(rule.closeAfter)}`].filter(Boolean).join('; ');
}
// Counts and times only; never a learned pattern or record label.
export function siteContextLines(snapshot, origin, { editable = false } = {}) {
  const site = snapshot.siteMemory?.find(item => item.origin === origin);
  const procedures = snapshot.procedures.filter(item => item.site === origin);
  return [{ text: 'This site', heading: true },
    { text: `Replays (${procedures.length})`, heading: true },
    ...procedures.map(procedure => ({ text: `${procedure.name} · ${procedure.stepsCount} steps`, procedure })),
    ...(!procedures.length ? [{ text: 'No procedures' }] : []),
    // Replay's re-record budget for a task outlives its recording (only time or forgetting the site's procedures gives it
    // back), so a site can be listed with no procedure and no learned page: this line says why.
    // (Short on purpose: the terminal app draws these lines unwrapped in a 32-column pane.)
    ...(site?.replayCounts >= 1 ? [{ text: `Replay re-record counts: ${site.replayCounts}`, muted: true }] : []),
    { text: `Knowledge: ${site?.knowledge ?? 0} learned pages`, action: editable && site?.knowledge ? 'knowledge' : null },
    { text: `Last used: ${sessionDate(site?.knowledgeLastUsed)}` },
    { text: `Rule: ${siteRuleWords(site?.rule)}`, action: editable && site?.rule ? 'rule' : null },
    { text: editable ? 's sets the session rule' : 'Forget in Sites', muted: true }];
}
